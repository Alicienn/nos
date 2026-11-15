//! Journal durable des entrées Raft et machine d'états du magasin.

use std::{
    collections::BTreeMap,
    path::Path,
    sync::{Arc, Mutex},
};

use nos_yang::contexte::EmpreinteSchema;
use redb::{ReadableDatabase, ReadableTable};

const PLAFOND_MEMOIRE_J8: usize = 570_425_344;
const PLAFOND_EXTENSION: usize = 4_194_304;

use crate::{
    erreurs::ErreurStockage,
    format::FournisseurSchemas,
    moteur::{
        ChangementEquipement, EcritureRepliquee, Magasin, NouveauCommit, NumeroCommit,
        OperationAux, ResultatApplication,
    },
    replication::PairConfigure,
};

openraft::declare_raft_types!(
    /// Configuration des types utilisés par le journal `openraft`.
    pub TypeConfigNos:
        D = Vec<u8>,
        R = Vec<u8>,
        NodeId = u64,
        Node = openraft::BasicNode,
        SnapshotData = std::io::Cursor<Vec<u8>>,
);

/// Entrée déterministe appliquée par tous les membres dans le même ordre.
#[derive(Debug, Clone)]
pub enum EntreeRepliquee {
    /// Entrée sans changement métier, mais qui avance le journal appliqué.
    Vide,
    /// Configuration de la liste des membres de la grappe.
    Adhesion {
        /// Ensemble ordonné des membres configurés.
        membres: Vec<PairConfigure>,
    },
    /// Commit du magasin et opérations auxiliaires atomiques.
    Ecriture(EcritureRepliquee),
    /// Activation d'une version de protocole.
    ActivationProtocole(u16),
    /// Activation ou désactivation de la lecture seule.
    LectureSeule(bool),
    /// Extension réservée aux versions ultérieures.
    Etendue {
        /// Version minimale nécessaire pour décoder la charge utile.
        version_min: u16,
        /// Données opaques bornées de l'extension.
        donnees: Vec<u8>,
    },
}

/// Encode une entrée avec version, longueur et CRC-32 déterministes.
pub fn encoder_entree_repliquee(_entree: &EntreeRepliquee) -> Result<Vec<u8>, ErreurStockage> {
    let mut corps = Vec::new();
    match _entree {
        EntreeRepliquee::Vide => corps.push(0),
        EntreeRepliquee::Adhesion { membres } => {
            if membres.len() > 5 {
                return Err(ErreurStockage::EspaceInsuffisant {
                    message: "une adhésion Raft dépasse cinq membres".to_owned(),
                });
            }
            corps.push(1);
            ecrire_u32(&mut corps, membres.len())?;
            for p in membres {
                ecrire_u64(&mut corps, p.id);
                ecrire_texte(&mut corps, &p.adresse)?;
                ecrire_texte(&mut corps, &p.nom)?;
            }
        }
        EntreeRepliquee::Ecriture(e) => {
            corps.push(2);
            let entree = crate::format::EntreeJournal {
                index: 1,
                terme: 0,
                commit: crate::format::CommitEnregistre::depuis_commit(&e.commit),
            };
            let annexes = e
                .auxiliaires
                .iter()
                .map(|op| crate::format::AnnexeEnregistree {
                    cle: format!("{}/{}", op.espace, op.cle),
                    octets: op.valeur.clone(),
                })
                .collect::<Vec<_>>();
            let journal = crate::format::encoder_entree_avec_annexes(&entree, &annexes)?;
            ecrire_octets(&mut corps, &journal)?;
            ecrire_u32(&mut corps, e.auxiliaires.len())?;
            for op in &e.auxiliaires {
                ecrire_texte(&mut corps, &op.espace)?;
                ecrire_texte(&mut corps, &op.cle)?;
                ecrire_option_u64(&mut corps, op.version_attendue);
            }
        }
        EntreeRepliquee::ActivationProtocole(v) => {
            corps.push(3);
            corps.extend_from_slice(&v.to_le_bytes());
        }
        EntreeRepliquee::LectureSeule(b) => {
            corps.push(4);
            corps.push(u8::from(*b));
        }
        EntreeRepliquee::Etendue {
            version_min,
            donnees,
        } => {
            if donnees.len() > PLAFOND_EXTENSION {
                return Err(ErreurStockage::EspaceInsuffisant {
                    message: "extension Raft supérieure à 4 Mio".to_owned(),
                });
            }
            corps.push(5);
            corps.extend_from_slice(&version_min.to_le_bytes());
            ecrire_octets(&mut corps, donnees)?;
        }
    }
    let taille = u32::try_from(corps.len()).map_err(|_| ErreurStockage::EspaceInsuffisant {
        message: "charge Raft trop volumineuse".to_owned(),
    })?;
    if corps.len() > PLAFOND_MEMOIRE_J8 {
        return Err(ErreurStockage::EspaceInsuffisant {
            message: "entrée Raft supérieure au plafond mémoire J8".to_owned(),
        });
    }
    let mut resultat = Vec::with_capacity(corps.len().saturating_add(10));
    resultat.extend_from_slice(&crate::format::VERSION_FORMAT.to_le_bytes());
    resultat.extend_from_slice(&taille.to_le_bytes());
    resultat.extend_from_slice(&corps);
    let crc = crate::format::somme_controle(&resultat);
    resultat.extend_from_slice(&crc.to_le_bytes());
    Ok(resultat)
}

/// Décode une entrée après contrôle des longueurs, du format et du schéma requis.
pub fn decoder_entree_repliquee(
    octets: &[u8],
    schemas: &dyn FournisseurSchemas,
) -> Result<EntreeRepliquee, ErreurStockage> {
    if octets.len() > PLAFOND_MEMOIRE_J8 {
        return Err(ErreurStockage::EspaceInsuffisant {
            message: "entrée Raft supérieure au plafond mémoire J8".to_owned(),
        });
    }
    if octets.len() < 10 {
        return Err(corrompu("enregistrement trop court"));
    }
    let version = u16::from_le_bytes([octets[0], octets[1]]);
    if version != crate::format::VERSION_FORMAT {
        return Err(ErreurStockage::FormatInconnu {
            trouvee: version,
            attendue: crate::format::VERSION_FORMAT,
        });
    }
    let longueur = u32::from_le_bytes([octets[2], octets[3], octets[4], octets[5]]) as usize;
    if longueur != octets.len().saturating_sub(10) {
        return Err(corrompu("longueur annoncée incohérente"));
    }
    let crc_pos = octets.len() - 4;
    let crc = u32::from_le_bytes(
        octets[crc_pos..]
            .try_into()
            .map_err(|_| corrompu("CRC tronqué"))?,
    );
    if crc != crate::format::somme_controle(&octets[..crc_pos]) {
        return Err(corrompu("somme de contrôle invalide"));
    }
    let mut l = Lecteur {
        data: &octets[6..crc_pos],
        pos: 0,
    };
    let tag = l.u8()?;
    let valeur = match tag {
        0 => EntreeRepliquee::Vide,
        1 => {
            let n = l.u32()? as usize;
            if n > 5 || n > l.restant() / 12 {
                return Err(corrompu("nombre de membres supérieur aux octets restants"));
            }
            let mut membres = Vec::with_capacity(n);
            for _ in 0..n {
                membres.push(PairConfigure {
                    id: l.u64()?,
                    adresse: l.texte()?,
                    nom: l.texte()?,
                });
            }
            EntreeRepliquee::Adhesion { membres }
        }
        2 => {
            let encoded = l.octets()?;
            let (j, annexes) = crate::format::decoder_entree_avec_annexes(encoded, schemas)?;
            let n = l.u32()? as usize;
            if n > l.restant() / 8 {
                return Err(corrompu(
                    "nombre d'opérations auxiliaires supérieur aux octets restants",
                ));
            }
            let mut auxiliaires = Vec::with_capacity(n);
            for _ in 0..n {
                auxiliaires.push(OperationAux {
                    espace: l.texte()?,
                    cle: l.texte()?,
                    valeur: None,
                    version_attendue: l.option_u64()?,
                });
            }
            for (op, annexe) in auxiliaires.iter_mut().zip(annexes) {
                let Some((espace, cle)) = annexe.cle.split_once('/') else {
                    return Err(corrompu("clé auxiliaire invalide"));
                };
                op.espace = espace.to_owned();
                op.cle = cle.to_owned();
                op.valeur = annexe.octets;
            }
            let changements = j
                .commit
                .changements
                .into_iter()
                .map(|c| match c {
                    crate::format::ChangementEnregistre::Fiche { equipement, fiche } => {
                        Ok(ChangementEquipement::Fiche { equipement, fiche })
                    }
                    crate::format::ChangementEnregistre::Config {
                        equipement,
                        base,
                        difference,
                        ..
                    } => Ok(ChangementEquipement::Config {
                        equipement,
                        base,
                        difference,
                    }),
                })
                .collect::<Result<Vec<_>, ErreurStockage>>()?;
            EntreeRepliquee::Ecriture(EcritureRepliquee {
                commit: NouveauCommit {
                    auteur: j.commit.auteur,
                    message: j.commit.message,
                    horodatage: j.commit.horodatage,
                    changements,
                },
                auxiliaires,
                audit: Vec::new(),
            })
        }
        3 => EntreeRepliquee::ActivationProtocole(l.u16()?),
        4 => EntreeRepliquee::LectureSeule(match l.u8()? {
            0 => false,
            1 => true,
            _ => return Err(corrompu("valeur booléenne invalide")),
        }),
        5 => EntreeRepliquee::Etendue {
            version_min: l.u16()?,
            donnees: l.octets()?.to_vec(),
        },
        _ => return Err(corrompu("type d'entrée Raft inconnu")),
    };
    if l.restant() != 0 {
        return Err(corrompu("octets superflus après l'entrée"));
    }
    Ok(valeur)
}

/// Réglages du journal Raft séparé du journal historique du magasin.
#[derive(Debug, Clone, Default)]
pub struct OptionsJournal {
    /// Limite totale d'octets; dépassement refusé avant écriture.
    pub plafond_octets: Option<u64>,
}

/// Journal Raft persistant, distinct de la base historique du magasin.
#[derive(Debug)]
pub struct JournalRaft {
    data: Mutex<EtatJournal>,
    disque: Option<Arc<redb::Database>>,
    plafond: Option<u64>,
}

#[derive(Debug, Default)]
struct EtatJournal {
    entrees: BTreeMap<u64, EntreeJournalRaft>,
    purge: Option<u64>,
    vote: Option<VotePersistant>,
}

const TABLE_RAFT_JOURNAL: redb::TableDefinition<u64, &[u8]> =
    redb::TableDefinition::new("raft_journal");
const TABLE_RAFT_VOTE: redb::TableDefinition<&str, &[u8]> = redb::TableDefinition::new("raft_vote");
const TABLE_RAFT_META: redb::TableDefinition<&str, &[u8]> = redb::TableDefinition::new("raft_meta");

/// Entrée stockée avec son index et son terme Raft.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntreeJournalRaft {
    /// Index Raft, à partir de 1 dans le journal persistant.
    pub index: u64,
    /// Terme de l'entrée.
    pub terme: u64,
    /// Charge utile encodée et vérifiée avant décodage.
    pub charge: Vec<u8>,
}

/// Vote et terme durablement enregistrés pour un membre.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VotePersistant {
    /// Terme du vote.
    pub terme: u64,
    /// Identifiant du candidat, s'il y en a un.
    pub candidat: Option<u64>,
}

impl JournalRaft {
    /// Ouvre ou initialise le fichier de journal Raft.
    pub fn ouvrir(chemin: &Path, options: OptionsJournal) -> Result<Self, ErreurStockage> {
        let db = redb::Database::create(chemin).map_err(|e| ErreurStockage::Io {
            chemin: chemin.to_path_buf(),
            message: e.to_string(),
        })?;
        {
            let tx = db.begin_write().map_err(|e| err_moteur(e.to_string()))?;
            let _ = tx
                .open_table(TABLE_RAFT_JOURNAL)
                .map_err(|e| err_moteur(e.to_string()))?;
            let _ = tx
                .open_table(TABLE_RAFT_VOTE)
                .map_err(|e| err_moteur(e.to_string()))?;
            let _ = tx
                .open_table(TABLE_RAFT_META)
                .map_err(|e| err_moteur(e.to_string()))?;
            tx.commit().map_err(|e| err_moteur(e.to_string()))?;
        }
        let mut state = EtatJournal::default();
        let mut octets_charges = 0u64;
        {
            let tx = db.begin_read().map_err(|e| err_moteur(e.to_string()))?;
            let table = tx
                .open_table(TABLE_RAFT_JOURNAL)
                .map_err(|e| err_moteur(e.to_string()))?;
            for row in table.iter().map_err(|e| err_moteur(e.to_string()))? {
                let (k, v) = row.map_err(|e| err_moteur(e.to_string()))?;
                let bytes = v.value();
                octets_charges = octets_charges
                    .checked_add(bytes.len() as u64)
                    .ok_or_else(|| corrompu("taille totale du journal débordée"))?;
                if octets_charges > PLAFOND_MEMOIRE_J8 as u64
                    || options
                        .plafond_octets
                        .is_some_and(|plafond| octets_charges > plafond)
                {
                    return Err(ErreurStockage::EspaceInsuffisant {
                        message: "journal Raft existant supérieur au plafond configuré".to_owned(),
                    });
                }
                if bytes.len() < 8 {
                    return Err(corrompu("entrée persistée trop courte"));
                }
                let term = u64::from_le_bytes(
                    bytes[..8]
                        .try_into()
                        .map_err(|_| corrompu("terme tronqué"))?,
                );
                state.entrees.insert(
                    k.value(),
                    EntreeJournalRaft {
                        index: k.value(),
                        terme: term,
                        charge: bytes[8..].to_vec(),
                    },
                );
            }
            let mt = tx
                .open_table(TABLE_RAFT_META)
                .map_err(|e| err_moteur(e.to_string()))?;
            if let Some(v) = mt.get("purge").map_err(|e| err_moteur(e.to_string()))? {
                let b = v.value();
                if b.len() == 8 {
                    state.purge = Some(u64::from_le_bytes(
                        b.try_into()
                            .map_err(|_| corrompu("métadonnée purge invalide"))?,
                    ));
                }
            }
            let vt = tx
                .open_table(TABLE_RAFT_VOTE)
                .map_err(|e| err_moteur(e.to_string()))?;
            if let Some(v) = vt.get("vote").map_err(|e| err_moteur(e.to_string()))? {
                let b = v.value();
                if b.len() == 17 {
                    let term = u64::from_le_bytes(
                        b[..8].try_into().map_err(|_| corrompu("vote invalide"))?,
                    );
                    let cand = u64::from_le_bytes(
                        b[9..17].try_into().map_err(|_| corrompu("vote invalide"))?,
                    );
                    state.vote = Some(VotePersistant {
                        terme: term,
                        candidat: if b[8] == 1 { Some(cand) } else { None },
                    });
                }
            }
        }
        Ok(Self {
            data: Mutex::new(state),
            disque: Some(Arc::new(db)),
            plafond: options.plafond_octets,
        })
    }
    /// Crée un journal Raft sans durabilité, principalement pour les tests.
    pub fn en_memoire(_options: OptionsJournal) -> Self {
        Self {
            data: Mutex::new(EtatJournal::default()),
            disque: None,
            plafond: _options.plafond_octets,
        }
    }

    /// Ajoute atomiquement une entrée contiguë; l'index attendu est dernier + 1 (premier = 1).
    pub fn ajouter(&self, entrees: &[EntreeJournalRaft]) -> Result<(), ErreurStockage> {
        if entrees.len() > 10_000 {
            return Err(ErreurStockage::EspaceInsuffisant {
                message: "ajout Raft supérieur à 10 000 entrées".to_owned(),
            });
        }
        let mut state = self.data.lock().unwrap_or_else(|p| p.into_inner());
        let mut attendu = state
            .entrees
            .last_key_value()
            .map_or(state.purge.unwrap_or(0).saturating_add(1), |(i, _)| {
                i.saturating_add(1)
            });
        for e in entrees {
            if e.charge.len() > u32::MAX as usize || e.charge.len() > PLAFOND_MEMOIRE_J8 {
                return Err(ErreurStockage::EspaceInsuffisant {
                    message: "charge d'entrée Raft supérieure à la limite".to_owned(),
                });
            }
            if e.index != attendu {
                return Err(corrompu("index Raft non contigu"));
            }
            attendu = attendu.saturating_add(1);
        }
        let total = state
            .entrees
            .values()
            .fold(0u64, |a, e| a.saturating_add(e.charge.len() as u64 + 16))
            .saturating_add(
                entrees
                    .iter()
                    .fold(0u64, |a, e| a.saturating_add(e.charge.len() as u64 + 16)),
            );
        if self.plafond.is_some_and(|p| total > p) {
            return Err(ErreurStockage::EspaceInsuffisant {
                message: "plafond du journal Raft atteint".to_owned(),
            });
        }
        if let Some(db) = &self.disque {
            let tx = db.begin_write().map_err(|e| err_moteur(e.to_string()))?;
            {
                let mut table = tx
                    .open_table(TABLE_RAFT_JOURNAL)
                    .map_err(|e| err_moteur(e.to_string()))?;
                for e in entrees {
                    let mut b = e.terme.to_le_bytes().to_vec();
                    b.extend_from_slice(&e.charge);
                    table
                        .insert(e.index, b.as_slice())
                        .map_err(|e| err_moteur(e.to_string()))?;
                }
            }
            tx.commit().map_err(|e| err_moteur(e.to_string()))?;
        }
        for e in entrees {
            state.entrees.insert(e.index, e.clone());
        }
        Ok(())
    }
    /// Lit l'intervalle semi-ouvert `[debut, fin)` dans l'ordre croissant.
    pub fn lire(&self, debut: u64, fin: u64) -> Result<Vec<EntreeJournalRaft>, ErreurStockage> {
        let s = self.data.lock().unwrap_or_else(|p| p.into_inner());
        Ok(s.entrees
            .range(debut..fin)
            .map(|(_, e)| e.clone())
            .collect())
    }
    /// Supprime atomiquement les entrées strictement après `index`.
    pub fn tronquer_apres(&self, index: u64) -> Result<(), ErreurStockage> {
        let mut s = self.data.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(db) = &self.disque {
            let tx = db.begin_write().map_err(|e| err_moteur(e.to_string()))?;
            {
                let mut t = tx
                    .open_table(TABLE_RAFT_JOURNAL)
                    .map_err(|e| err_moteur(e.to_string()))?;
                let keys = t
                    .iter()
                    .map_err(|e| err_moteur(e.to_string()))?
                    .map(|r| {
                        r.map(|(k, _)| k.value())
                            .map_err(|e| err_moteur(e.to_string()))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                for k in keys.into_iter().filter(|k| *k > index) {
                    t.remove(k).map_err(|e| err_moteur(e.to_string()))?;
                }
            }
            tx.commit().map_err(|e| err_moteur(e.to_string()))?;
        }
        s.entrees.retain(|i, _| *i <= index);
        Ok(())
    }
    /// Purge les entrées jusqu'à `index` inclus et conserve durablement le dernier index purgé.
    pub fn purger_jusqua(&self, index: u64) -> Result<(), ErreurStockage> {
        let mut s = self.data.lock().unwrap_or_else(|p| p.into_inner());
        let purge = s.purge.unwrap_or(0).max(index);
        if let Some(db) = &self.disque {
            let tx = db.begin_write().map_err(|e| err_moteur(e.to_string()))?;
            {
                let mut t = tx
                    .open_table(TABLE_RAFT_JOURNAL)
                    .map_err(|e| err_moteur(e.to_string()))?;
                let keys = t
                    .iter()
                    .map_err(|e| err_moteur(e.to_string()))?
                    .map(|r| {
                        r.map(|(k, _)| k.value())
                            .map_err(|e| err_moteur(e.to_string()))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                for k in keys.into_iter().filter(|k| *k <= purge) {
                    t.remove(k).map_err(|e| err_moteur(e.to_string()))?;
                }
            }
            {
                let mut t = tx
                    .open_table(TABLE_RAFT_META)
                    .map_err(|e| err_moteur(e.to_string()))?;
                t.insert("purge", purge.to_le_bytes().as_slice())
                    .map_err(|e| err_moteur(e.to_string()))?;
            }
            tx.commit().map_err(|e| err_moteur(e.to_string()))?;
        }
        s.entrees.retain(|i, _| *i > purge);
        s.purge = Some(purge);
        Ok(())
    }
    /// Enregistre atomiquement le vote et son terme avant de répondre au candidat.
    pub fn enregistrer_vote(&self, vote: VotePersistant) -> Result<(), ErreurStockage> {
        let mut s = self.data.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(old) = s.vote
            && (vote.terme < old.terme
                || (vote.terme == old.terme
                    && old.candidat.is_some()
                    && old.candidat != vote.candidat))
        {
            return Err(corrompu(
                "vote qui recule ou candidat différent dans le même terme",
            ));
        }
        if let Some(db) = &self.disque {
            let tx = db.begin_write().map_err(|e| err_moteur(e.to_string()))?;
            {
                let mut t = tx
                    .open_table(TABLE_RAFT_VOTE)
                    .map_err(|e| err_moteur(e.to_string()))?;
                let mut b = vote.terme.to_le_bytes().to_vec();
                b.push(u8::from(vote.candidat.is_some()));
                b.extend_from_slice(&vote.candidat.unwrap_or(0).to_le_bytes());
                t.insert("vote", b.as_slice())
                    .map_err(|e| err_moteur(e.to_string()))?;
            }
            tx.commit().map_err(|e| err_moteur(e.to_string()))?;
        }
        s.vote = Some(vote);
        Ok(())
    }
    /// Relit le vote et le terme persistants, ou `None` si aucun vote n'a été fait.
    pub fn lire_vote(&self) -> Result<Option<VotePersistant>, ErreurStockage> {
        Ok(self.data.lock().unwrap_or_else(|p| p.into_inner()).vote)
    }
    /// Rend le dernier index présent, y compris l'index purgé s'il est supérieur.
    pub fn dernier_index(&self) -> Result<Option<u64>, ErreurStockage> {
        let s = self.data.lock().unwrap_or_else(|p| p.into_inner());
        Ok(s.entrees.last_key_value().map(|(i, _)| *i).or(s.purge))
    }
    /// Rend l'index inclus purgé le plus récent.
    pub fn dernier_index_purge(&self) -> Result<Option<u64>, ErreurStockage> {
        Ok(self.data.lock().unwrap_or_else(|p| p.into_inner()).purge)
    }
}

fn corrompu(raison: &str) -> ErreurStockage {
    ErreurStockage::Corrompu {
        table: "raft_journal".to_owned(),
        cle: "entrée".to_owned(),
        raison: raison.to_owned(),
    }
}
fn genre_entree(entree: &EntreeRepliquee) -> &'static str {
    match entree {
        EntreeRepliquee::Vide => "vide",
        EntreeRepliquee::Adhesion { .. } => "adhesion",
        EntreeRepliquee::Ecriture(_) => "ecriture",
        EntreeRepliquee::ActivationProtocole(_) => "activation-protocole",
        EntreeRepliquee::LectureSeule(_) => "lecture-seule",
        EntreeRepliquee::Etendue { .. } => "etendue",
    }
}
fn err_moteur(message: String) -> ErreurStockage {
    ErreurStockage::Moteur { message }
}
fn ecrire_u32(b: &mut Vec<u8>, n: usize) -> Result<(), ErreurStockage> {
    let n = u32::try_from(n).map_err(|_| ErreurStockage::EspaceInsuffisant {
        message: "liste Raft trop longue".to_owned(),
    })?;
    b.extend_from_slice(&n.to_le_bytes());
    Ok(())
}
fn ecrire_u64(b: &mut Vec<u8>, n: u64) {
    b.extend_from_slice(&n.to_le_bytes());
}
fn ecrire_texte(b: &mut Vec<u8>, s: &str) -> Result<(), ErreurStockage> {
    ecrire_octets(b, s.as_bytes())
}
fn ecrire_octets(b: &mut Vec<u8>, s: &[u8]) -> Result<(), ErreurStockage> {
    ecrire_u32(b, s.len())?;
    b.extend_from_slice(s);
    Ok(())
}
fn ecrire_option_u64(b: &mut Vec<u8>, n: Option<u64>) {
    b.push(u8::from(n.is_some()));
    ecrire_u64(b, n.unwrap_or(0));
}
struct Lecteur<'a> {
    data: &'a [u8],
    pos: usize,
}
impl Lecteur<'_> {
    fn restant(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }
    fn lit(&mut self, n: usize) -> Result<&[u8], ErreurStockage> {
        if n > self.restant() {
            return Err(corrompu("champ tronqué"));
        }
        let debut = self.pos;
        self.pos += n;
        Ok(&self.data[debut..self.pos])
    }
    fn u8(&mut self) -> Result<u8, ErreurStockage> {
        Ok(self.lit(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, ErreurStockage> {
        Ok(u16::from_le_bytes(
            self.lit(2)?
                .try_into()
                .map_err(|_| corrompu("u16 tronqué"))?,
        ))
    }
    fn u32(&mut self) -> Result<u32, ErreurStockage> {
        Ok(u32::from_le_bytes(
            self.lit(4)?
                .try_into()
                .map_err(|_| corrompu("u32 tronqué"))?,
        ))
    }
    fn u64(&mut self) -> Result<u64, ErreurStockage> {
        Ok(u64::from_le_bytes(
            self.lit(8)?
                .try_into()
                .map_err(|_| corrompu("u64 tronqué"))?,
        ))
    }
    fn octets(&mut self) -> Result<&[u8], ErreurStockage> {
        let n = self.u32()? as usize;
        self.lit(n)
    }
    fn texte(&mut self) -> Result<String, ErreurStockage> {
        String::from_utf8(self.octets()?.to_vec()).map_err(|_| corrompu("texte non UTF-8"))
    }
    fn option_u64(&mut self) -> Result<Option<u64>, ErreurStockage> {
        let present = self.u8()?;
        let valeur = self.u64()?;
        match present {
            0 => Ok(None),
            1 => Ok(Some(valeur)),
            _ => Err(corrompu("option u64 invalide")),
        }
    }
}

/// Machine qui traduit chaque index Raft en exactement un commit du magasin.
pub struct MachineEtats {
    magasin: Arc<Magasin>,
    schemas: Arc<dyn FournisseurSchemas>,
    decalage: u64,
    protocole: Mutex<u16>,
}

impl MachineEtats {
    /// Construit une machine d'états pour le magasin et son fournisseur de schémas.
    pub fn nouvelle(magasin: Arc<Magasin>, schemas: Arc<dyn FournisseurSchemas>) -> Self {
        Self {
            magasin,
            schemas,
            decalage: 0,
            protocole: Mutex::new(1),
        }
    }
    /// Reprend avec le décalage relu dans les métadonnées persistantes du journal Raft.
    pub fn nouvelle_avec_decalage(
        magasin: Arc<Magasin>,
        schemas: Arc<dyn FournisseurSchemas>,
        decalage: u64,
    ) -> Self {
        Self {
            magasin,
            schemas,
            decalage,
            protocole: Mutex::new(1),
        }
    }
    /// Applique l'entrée une fois; un index déjà appliqué est idempotent.
    pub fn appliquer(
        &self,
        index_raft: u64,
        entree: &EntreeRepliquee,
    ) -> Result<ResultatApplication, ErreurStockage> {
        let numero = index_raft
            .checked_add(self.decalage)
            .and_then(|n| n.checked_add(1))
            .ok_or_else(|| corrompu("débordement de l'index appliqué"))?;
        let dernier = self.magasin.dernier_commit()?.map_or(0, |n| n.0);
        if dernier >= numero {
            return Ok(ResultatApplication::DejaApplicable);
        }
        let attendu = if dernier == 0 {
            self.decalage.saturating_add(1)
        } else {
            dernier.saturating_add(1)
        };
        if numero != attendu {
            return Err(ErreurStockage::Moteur {
                message: format!(
                    "trou dans les index appliqués : attendu {attendu}, reçu {numero}"
                ),
            });
        }
        if let EntreeRepliquee::Etendue { version_min, .. } = entree {
            let active = *self.protocole.lock().unwrap_or_else(|p| p.into_inner());
            if *version_min > active {
                return Err(ErreurStockage::VersionProtocole {
                    locale: active,
                    distante: *version_min,
                });
            }
        }
        if let EntreeRepliquee::ActivationProtocole(v) = entree {
            let active = *self.protocole.lock().unwrap_or_else(|p| p.into_inner());
            if *v < active {
                return Err(ErreurStockage::VersionProtocole {
                    locale: active,
                    distante: *v,
                });
            }
        }
        let (commit, auxiliaires) = match entree {
            EntreeRepliquee::Ecriture(e) => (e.commit.clone(), e.auxiliaires.clone()),
            autre => (
                NouveauCommit {
                    auteur: "raft".to_owned(),
                    message: format!("raft : {}", genre_entree(autre)),
                    horodatage: crate::moteur::Horodatage(0),
                    changements: Vec::new(),
                },
                Vec::new(),
            ),
        };
        let readonly = self.magasin.est_en_lecture_seule();
        self.magasin.definir_lecture_seule(false);
        let resultat = self.magasin.appliquer_entree_repliquee(
            NumeroCommit(numero),
            &EcritureRepliquee {
                commit,
                auxiliaires,
                audit: Vec::new(),
            },
        );
        self.magasin.definir_lecture_seule(readonly);
        resultat?;
        if let EntreeRepliquee::ActivationProtocole(v) = entree {
            let mut active = self.protocole.lock().unwrap_or_else(|p| p.into_inner());
            *active = *v;
        }
        if let EntreeRepliquee::LectureSeule(v) = entree {
            self.magasin.definir_lecture_seule(*v);
        }
        Ok(ResultatApplication::Appliquee)
    }
    /// Installe un flux complet seulement s'il prolonge le préfixe local.
    pub fn installer_instantane(&self, flux: FluxInstantane) -> Result<(), ErreurStockage> {
        if flux.version_format != crate::format::VERSION_FORMAT {
            return Err(ErreurStockage::InstantaneInvalide {
                raison: "version de format inconnue".to_owned(),
            });
        }
        let mut records = Vec::new();
        let mut octets_flux = 0usize;
        for morceau in &flux.morceaux {
            if morceau.len() > 8 * 1024 * 1024 {
                return Err(ErreurStockage::InstantaneInvalide {
                    raison: "morceau supérieur à 8 Mio".to_owned(),
                });
            }
            let mut pos = 0usize;
            while pos < morceau.len() {
                if morceau.len() - pos < 4 {
                    return Err(ErreurStockage::InstantaneInvalide {
                        raison: "longueur tronquée".to_owned(),
                    });
                }
                let n = u32::from_le_bytes(
                    morceau[pos..pos + 4]
                        .try_into()
                        .map_err(|_| corrompu("longueur tronquée"))?,
                ) as usize;
                pos += 4;
                if n > morceau.len() - pos {
                    return Err(ErreurStockage::InstantaneInvalide {
                        raison: "entrée tronquée".to_owned(),
                    });
                }
                octets_flux = octets_flux.checked_add(n).ok_or_else(|| {
                    ErreurStockage::InstantaneInvalide {
                        raison: "taille totale du flux débordée".to_owned(),
                    }
                })?;
                if octets_flux > PLAFOND_MEMOIRE_J8 {
                    return Err(ErreurStockage::InstantaneInvalide {
                        raison: "flux supérieur au plafond mémoire J8".to_owned(),
                    });
                }
                records.push(morceau[pos..pos + n].to_vec());
                pos += n;
                if records.len() > 1_000_000 {
                    return Err(ErreurStockage::InstantaneInvalide {
                        raison: "instantané trop grand".to_owned(),
                    });
                }
            }
        }
        if flux.dernier_applique.0 != records.len() as u64 {
            return Err(ErreurStockage::InstantaneInvalide {
                raison: "index final incohérent".to_owned(),
            });
        }
        for (i, bytes) in records.iter().enumerate() {
            let (entree, annexes) =
                crate::format::decoder_entree_avec_annexes(bytes, self.schemas.as_ref()).map_err(
                    |e| ErreurStockage::InstantaneInvalide {
                        raison: e.to_string(),
                    },
                )?;
            if entree.index != i as u64 + 1 {
                return Err(ErreurStockage::InstantaneInvalide {
                    raison: "trou dans les index du flux".to_owned(),
                });
            }
            if annexes.iter().any(|a| a.cle.split_once('/').is_none()) {
                return Err(ErreurStockage::InstantaneInvalide {
                    raison: "clé auxiliaire sans espace".to_owned(),
                });
            }
        }
        let local = self.magasin.lire_journal_brut()?;
        if local.len() > records.len()
            || local
                .iter()
                .enumerate()
                .any(|(i, (_, bytes))| records.get(i) != Some(bytes))
        {
            return Err(ErreurStockage::InstantaneInvalide {
                raison: "le magasin local diverge du préfixe".to_owned(),
            });
        }
        for (i, bytes) in records.iter().enumerate().skip(local.len()) {
            let (entry, annexes) =
                crate::format::decoder_entree_avec_annexes(bytes, self.schemas.as_ref()).map_err(
                    |e| ErreurStockage::InstantaneInvalide {
                        raison: e.to_string(),
                    },
                )?;
            let changes = entry
                .commit
                .changements
                .into_iter()
                .map(|c| match c {
                    crate::format::ChangementEnregistre::Fiche { equipement, fiche } => {
                        Ok(ChangementEquipement::Fiche { equipement, fiche })
                    }
                    crate::format::ChangementEnregistre::Config {
                        equipement,
                        base,
                        difference,
                        ..
                    } => Ok(ChangementEquipement::Config {
                        equipement,
                        base,
                        difference,
                    }),
                })
                .collect::<Result<Vec<_>, ErreurStockage>>()?;
            let auxiliaires = annexes
                .into_iter()
                .filter_map(|a| {
                    a.cle.split_once('/').map(|(espace, cle)| OperationAux {
                        espace: espace.to_owned(),
                        cle: cle.to_owned(),
                        valeur: a.octets,
                        version_attendue: None,
                    })
                })
                .collect();
            let e = EcritureRepliquee {
                commit: NouveauCommit {
                    auteur: entry.commit.auteur,
                    message: entry.commit.message,
                    horodatage: entry.commit.horodatage,
                    changements: changes,
                },
                auxiliaires,
                audit: Vec::new(),
            };
            self.magasin
                .appliquer_entree_repliquee(NumeroCommit(i as u64 + 1), &e)?;
        }
        Ok(())
    }
}

/// Flux borné d'entrées historiques utilisé comme instantané Raft.
#[derive(Debug, Clone)]
pub struct FluxInstantane {
    /// Version d'encodage du flux.
    pub version_format: u16,
    /// Décalage entre index Raft et numéro de commit.
    pub decalage: u64,
    /// Dernier numéro de commit présent dans le flux.
    pub dernier_applique: NumeroCommit,
    /// Morceaux déterministes, chacun limité à 8 Mio.
    pub morceaux: Vec<Vec<u8>>,
}

/// Fabrique un instantané à partir du journal appliqué du magasin.
#[derive(Debug)]
pub struct ConstructeurInstantane {
    magasin: Arc<Magasin>,
    decalage: u64,
}

impl ConstructeurInstantane {
    /// Associe le journal métier et le décalage persistant à sérialiser dans le flux.
    pub fn nouveau(magasin: Arc<Magasin>, decalage: u64) -> Self {
        Self { magasin, decalage }
    }
    /// Construit le flux jusqu'au dernier commit appliqué sans trou.
    pub fn construire(&self) -> Result<FluxInstantane, ErreurStockage> {
        let mut morceaux = Vec::new();
        let mut courant = Vec::new();
        let mut compteur = 0usize;
        for (_, bytes) in self.magasin.lire_journal_brut()? {
            let taille = bytes.len().saturating_add(4);
            if !courant.is_empty()
                && (compteur >= 1000 || courant.len().saturating_add(taille) > 8 * 1024 * 1024)
            {
                morceaux.push(std::mem::take(&mut courant));
                compteur = 0;
            }
            let n = u32::try_from(bytes.len()).map_err(|_| ErreurStockage::EspaceInsuffisant {
                message: "entrée trop grande pour un instantané".to_owned(),
            })?;
            courant.extend_from_slice(&n.to_le_bytes());
            courant.extend_from_slice(&bytes);
            compteur += 1;
        }
        if !courant.is_empty() {
            morceaux.push(courant);
        }
        let dernier = self.magasin.dernier_commit()?.map_or(0, |n| n.0);
        Ok(FluxInstantane {
            version_format: crate::format::VERSION_FORMAT,
            decalage: self.decalage,
            dernier_applique: NumeroCommit(dernier),
            morceaux,
        })
    }
}

/// Empreintes présentes dans une entrée pour la validation de décodage.
#[derive(Debug, Clone)]
pub struct EmpreintesEntree {
    /// Schéma utilisé par la configuration écrite.
    pub schema: EmpreinteSchema,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contexte() -> Arc<nos_yang::contexte::ContexteYang> {
        Arc::new(
            nos_yang::contexte::ConstructeurContexte::nouveau()
                .compiler()
                .expect("contexte de test"),
        )
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn codec_encode_adhesion_auxiliaires_et_config() {
        let membre = PairConfigure {
            id: 9,
            adresse: "node:7000".to_owned(),
            nom: "node".to_owned(),
        };
        let adhesion = EntreeRepliquee::Adhesion {
            membres: vec![membre.clone()],
        };
        let octets = encoder_entree_repliquee(&adhesion).expect("encoder adhésion");
        let decodee = decoder_entree_repliquee(&octets, &contexte()).expect("décoder adhésion");
        assert!(
            matches!(decodee, EntreeRepliquee::Adhesion { membres } if membres == vec![membre])
        );

        let schema = contexte();
        let ecriture = EntreeRepliquee::Ecriture(EcritureRepliquee {
            commit: NouveauCommit {
                auteur: "test".to_owned(),
                message: "codec".to_owned(),
                horodatage: crate::moteur::Horodatage(2),
                changements: vec![ChangementEquipement::Config {
                    equipement: crate::moteur::IdEquipement::nouveau("codec").expect("identifiant"),
                    base: None,
                    difference: nos_data::diff::Difference::vide(Arc::clone(&schema)),
                }],
            },
            auxiliaires: vec![OperationAux {
                espace: "file".to_owned(),
                cle: "42".to_owned(),
                valeur: Some(vec![4, 2]),
                version_attendue: Some(3),
            }],
            audit: Vec::new(),
        });
        let octets = encoder_entree_repliquee(&ecriture).expect("encoder écriture");
        let decodee = decoder_entree_repliquee(&octets, &schema).expect("décoder écriture");
        assert_eq!(
            std::mem::discriminant(&decodee),
            std::mem::discriminant(&ecriture)
        );
        let EntreeRepliquee::Ecriture(e) = decodee else {
            return;
        };
        assert_eq!(e.auxiliaires[0].espace, "file");
        assert_eq!(e.auxiliaires[0].cle, "42");
        assert_eq!(e.auxiliaires[0].version_attendue, Some(3));
        assert_eq!(
            encoder_entree_repliquee(&EntreeRepliquee::Ecriture(e)).expect("réencoder"),
            octets
        );
    }

    // exigence: NSO-HA-REPLICATION-01
    #[test]
    fn journal_en_memoire_tronque_et_refuse_un_vote_incoherent() {
        let journal = JournalRaft::en_memoire(OptionsJournal::default());
        let charge = encoder_entree_repliquee(&EntreeRepliquee::Vide).expect("charge vide");
        let entrees = (1..=4)
            .map(|index| EntreeJournalRaft {
                index,
                terme: 1,
                charge: charge.clone(),
            })
            .collect::<Vec<_>>();
        assert!(journal.ajouter(&entrees).is_ok());
        assert!(journal.tronquer_apres(2).is_ok());
        assert_eq!(journal.dernier_index().expect("dernier index"), Some(2));
        assert!(
            journal
                .ajouter(&[EntreeJournalRaft {
                    index: 4,
                    terme: 2,
                    charge
                }])
                .is_err()
        );
        assert!(
            journal
                .enregistrer_vote(VotePersistant {
                    terme: 3,
                    candidat: Some(1)
                })
                .is_ok()
        );
        assert!(
            journal
                .enregistrer_vote(VotePersistant {
                    terme: 3,
                    candidat: Some(2)
                })
                .is_err()
        );
        assert_eq!(journal.dernier_index_purge().expect("index purgé"), None);
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn decoder_refuse_crc_et_booleen_hors_domaine() {
        let mut octets = encoder_entree_repliquee(&EntreeRepliquee::Vide).expect("entrée vide");
        octets[6] = 77;
        let fin = octets.len() - 4;
        let crc = crate::format::somme_controle(&octets[..fin]);
        octets[fin..].copy_from_slice(&crc.to_le_bytes());
        assert!(matches!(
            decoder_entree_repliquee(&octets, &contexte()),
            Err(ErreurStockage::Corrompu { .. })
        ));

        let mut bool_invalide = encoder_entree_repliquee(&EntreeRepliquee::LectureSeule(true))
            .expect("entrée lecture seule");
        bool_invalide[7] = 2;
        let fin = bool_invalide.len() - 4;
        let crc = crate::format::somme_controle(&bool_invalide[..fin]);
        bool_invalide[fin..].copy_from_slice(&crc.to_le_bytes());
        assert!(matches!(
            decoder_entree_repliquee(&bool_invalide, &contexte()),
            Err(ErreurStockage::Corrompu { .. })
        ));
    }
}
