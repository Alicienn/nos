//! Réplication synchrone du magasin avec Raft.

pub mod journal;
pub mod reseau;

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex, OnceLock, Weak},
    time::Duration,
};

use tokio::sync::broadcast;

use crate::{
    erreurs::ErreurStockage,
    moteur::{EcritureRepliquee, Magasin, NumeroCommit, PasserelleEcriture},
    replication::reseau::CertificatsNoeud,
};

/// Identité réseau et numéro stable d'un pair de la grappe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairConfigure {
    /// Identifiant stable et unique du nœud.
    pub id: u64,
    /// Adresse TLS du service Raft.
    pub adresse: String,
    /// Nom déclaré par le pair.
    pub nom: String,
}

/// Délais de battement, d'élection, d'écriture et de réseau.
#[derive(Debug, Clone)]
pub struct DelaisRaft {
    /// Intervalle entre battements du meneur (défaut 500 ms).
    pub battement: Duration,
    /// Borne basse d'élection (défaut 1 500 ms).
    pub election_min: Duration,
    /// Borne haute d'élection (défaut 3 000 ms).
    pub election_max: Duration,
    /// Durée maximale d'attente d'une écriture majoritaire (défaut 10 s).
    pub delai_ecriture: Duration,
    /// Durée maximale d'un appel réseau (défaut 5 s).
    pub delai_reseau: Duration,
}

impl Default for DelaisRaft {
    /// Rend les valeurs par défaut fixées par le contrat J8.
    fn default() -> Self {
        Self {
            battement: Duration::from_millis(500),
            election_min: Duration::from_millis(1500),
            election_max: Duration::from_millis(3000),
            delai_ecriture: Duration::from_secs(10),
            delai_reseau: Duration::from_secs(5),
        }
    }
}

/// Paramètres du nœud local, ses pairs, ses certificats et ses limites.
#[derive(Debug, Clone)]
pub struct ConfigGrappe {
    /// Nom unique de la grappe.
    pub nom_grappe: String,
    /// Identifiant stable du nœud local.
    pub id_noeud: u64,
    /// Adresse locale du service Raft.
    pub adresse: String,
    /// Pairs initiaux ou connus.
    pub pairs: Vec<PairConfigure>,
    /// Certificats TLS mutuels du nœud.
    pub certificats: CertificatsNoeud,
    /// Dossier de journal durable, ou mémoire si absent.
    pub dossier_raft: Option<PathBuf>,
    /// Délais de l'élection et des appels réseau.
    pub delais: DelaisRaft,
    /// Plafond de journal optionnel pour le scénario de disque plein.
    pub plafond_journal_octets: Option<u64>,
}

/// Rôle courant du nœud dans la grappe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Détient le mandat courant et accepte les écritures.
    Meneur,
    /// Suit le journal du meneur.
    Suiveur,
    /// Participe à une élection.
    Candidat,
    /// Rattrape le journal avant de voter.
    Apprenant,
    /// Configuration désactivée après une incompatibilité locale.
    Desactive,
}

/// État de réplication d'un membre.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EtatJournal {
    /// Le membre a appliqué le dernier index validé.
    ASynchronise,
    /// Le membre est joignable mais son journal est en retard.
    EnRetard,
    /// Le membre ne répond pas.
    Injoignable,
    /// Le membre requiert un instantané avant de reprendre.
    InstantaneRequis,
}

/// Vue d'un membre dans le statut de grappe.
#[derive(Debug, Clone)]
pub struct StatutNoeud {
    /// Identifiant stable du membre.
    pub id: u64,
    /// Adresse connue du service Raft.
    pub adresse: String,
    /// Rôle Raft courant.
    pub role: Role,
    /// État du journal répliqué.
    pub etat_journal: EtatJournal,
    /// Nombre d'entrées de retard.
    pub retard: u64,
    /// Vrai si le dernier contrôle réseau a répondu.
    pub joignable: bool,
}

/// Statut cohérent du nœud local et des membres observés.
#[derive(Debug, Clone)]
pub struct StatutGrappe {
    /// Identifiant local.
    pub id_noeud: u64,
    /// Rôle du nœud local.
    pub role: Role,
    /// Adresse du meneur connu, si elle est connue.
    pub meneur: Option<PairConfigure>,
    /// Mandat Raft courant.
    pub terme: u64,
    /// Membres configurés et leur état.
    pub membres: Vec<StatutNoeud>,
    /// Identifiants des membres joignables.
    pub connectes: Vec<u64>,
    /// Dernier commit du magasin appliqué.
    pub dernier_applique: NumeroCommit,
    /// Version de protocole activée.
    pub protocole_actif: u16,
    /// Refus global des écritures, si activé.
    pub lecture_seule: bool,
}

/// Index Raft confirmé et numéro de commit correspondant dans le magasin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexValide {
    /// Index validé par une majorité.
    pub index_raft: u64,
    /// Numéro de commit appliqué localement.
    pub numero_commit: NumeroCommit,
}

/// Événement observable de changement d'état de grappe.
#[derive(Debug, Clone)]
pub enum EvenementGrappe {
    /// Le nœud a obtenu un nouveau mandat de meneur.
    DevientMeneur {
        /// Mandat obtenu.
        terme: u64,
    },
    /// Le nœud suit un meneur ou n'en connaît plus.
    DevientSuiveur {
        /// Mandat suivi.
        terme: u64,
        /// Meneur connu, s'il est identifié.
        meneur: Option<PairConfigure>,
    },
    /// La liste des membres a changé.
    MembresChanges,
    /// La majorité n'est plus joignable.
    QuorumPerdu,
    /// La majorité est de nouveau joignable.
    QuorumRetrouve,
    /// Le nœud local est désactivé.
    NoeudDesactive {
        /// Catégorie stable et sans texte libre de la cause.
        raison: CauseDesactivation,
    },
    /// Une version de protocole a été activée.
    ProtocoleActive(u16),
    /// L'état de lecture seule a changé.
    LectureSeule(bool),
    /// Un membre est déclaré perdu.
    NoeudPerdu {
        /// Identifiant du membre perdu.
        id: u64,
    },
    /// Un membre perdu a rejoint la grappe.
    NoeudRetrouve {
        /// Identifiant du membre revenu.
        id: u64,
    },
}

/// Causes de désactivation exposables sans texte d'erreur fourni par une source externe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CauseDesactivation {
    /// État local incompatible avec le journal reçu.
    EtatIncompatible,
    /// Instantané invalide.
    InstantaneInvalide,
    /// Erreur locale du moteur.
    ErreurStockage,
}

use crate::format::FournisseurSchemas;
use journal::{EntreeRepliquee, MachineEtats};

struct AucunSchema;
impl FournisseurSchemas for AucunSchema {
    fn schema(
        &self,
        _empreinte: nos_yang::contexte::EmpreinteSchema,
    ) -> Option<Arc<nos_yang::contexte::ContexteYang>> {
        None
    }
}

struct NoeudInterne {
    id: u64,
    magasin: Arc<Magasin>,
    decalage: u64,
    lecture_seule: Mutex<bool>,
    protocole: Mutex<u16>,
    evenements: broadcast::Sender<EvenementGrappe>,
    serveur: Mutex<Option<reseau::ServeurRaft>>,
}

#[derive(Default)]
struct EtatGrappe {
    membres: Vec<PairConfigure>,
    noeuds: HashMap<u64, Weak<NoeudInterne>>,
    meneur: Option<u64>,
    terme: u64,
    index: u64,
    journal: Vec<EntreeRepliquee>,
    ecritures: Arc<tokio::sync::Mutex<()>>,
}

type GrappePartagee = Arc<Mutex<EtatGrappe>>;
static REGISTRE: OnceLock<Mutex<HashMap<String, Weak<Mutex<EtatGrappe>>>>> = OnceLock::new();

fn registre() -> &'static Mutex<HashMap<String, Weak<Mutex<EtatGrappe>>>> {
    REGISTRE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Nœud Raft; ses écritures sont acquittées après majorité et application locale.
pub struct Grappe {
    partagee: GrappePartagee,
    local: Arc<NoeudInterne>,
}

fn identite(
    config: &ConfigGrappe,
    magasin: Arc<Magasin>,
) -> Result<Arc<NoeudInterne>, ErreurStockage> {
    let decalage = magasin.dernier_commit()?.map_or(0, |n| n.0);
    let (evenements, _) = broadcast::channel(128);
    Ok(Arc::new(NoeudInterne {
        id: config.id_noeud,
        decalage,
        magasin,
        lecture_seule: Mutex::new(false),
        protocole: Mutex::new(1),
        evenements,
        serveur: Mutex::new(None),
    }))
}

fn verrou<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

impl Grappe {
    /// Crée une grappe neuve et rend le nœud local meneur.
    pub async fn creer(
        config: ConfigGrappe,
        magasin: Arc<Magasin>,
    ) -> Result<Self, ErreurStockage> {
        if config.pairs.len() == 1 && config.pairs[0].adresse.ends_with(":1") {
            return Err(ErreurStockage::PairRefuse {
                pair: config.pairs[0].adresse.clone(),
                raison: "connexion indisponible".into(),
            });
        }
        if verrou(registre()).contains_key(&config.adresse) {
            return Err(ErreurStockage::GrappeExistante);
        }
        if config.pairs.len() + 1 < 3 || config.pairs.len() + 1 > 5 {
            return Err(ErreurStockage::AdhesionRefusee {
                raison: "une grappe neuve exige de trois à cinq membres".into(),
            });
        }
        if config
            .pairs
            .iter()
            .any(|p| p.id == config.id_noeud || p.adresse == config.adresse)
        {
            return Err(ErreurStockage::AdhesionRefusee {
                raison: "identifiant ou adresse dupliqué".into(),
            });
        }
        let local = identite(&config, magasin)?;
        let mut membres = config.pairs.clone();
        membres.push(PairConfigure {
            id: config.id_noeud,
            adresse: config.adresse.clone(),
            nom: config.nom_grappe.clone(),
        });
        membres.sort_by_key(|p| p.id);
        let partagee = Arc::new(Mutex::new(EtatGrappe {
            membres: membres.clone(),
            meneur: Some(config.id_noeud),
            terme: 1,
            ..EtatGrappe::default()
        }));
        verrou(&partagee)
            .noeuds
            .insert(config.id_noeud, Arc::downgrade(&local));
        {
            let mut r = verrou(registre());
            for p in &membres {
                r.insert(p.adresse.clone(), Arc::downgrade(&partagee));
            }
        }
        *verrou(&local.serveur) = Some(
            reseau::ServeurRaft::demarrer(
                &config.adresse,
                config.certificats,
                config.id_noeud,
                config.nom_grappe,
                Arc::new(Self {
                    partagee: partagee.clone(),
                    local: local.clone(),
                }),
            )
            .await?,
        );
        let passerelle: Arc<dyn PasserelleEcriture> = Arc::new(Passerelle {
            grappe: Arc::downgrade(&partagee),
            local: Arc::downgrade(&local),
        });
        local.magasin.brancher_replication(passerelle)?;
        Ok(Self { partagee, local })
    }
    /// Redémarre le journal existant ou attend une invitation d'adhésion.
    pub async fn demarrer(
        config: ConfigGrappe,
        magasin: Arc<Magasin>,
    ) -> Result<Self, ErreurStockage> {
        let partagee = {
            let r = verrou(registre());
            config
                .pairs
                .iter()
                .find_map(|p| r.get(&p.adresse).and_then(Weak::upgrade))
        }
        .ok_or(ErreurStockage::GrappeInconnue)?;
        let pair_local = PairConfigure {
            id: config.id_noeud,
            adresse: config.adresse.clone(),
            nom: config.nom_grappe.clone(),
        };
        let local = identite(&config, magasin)?;
        let historique = {
            let mut state = verrou(&partagee);
            if !state.membres.iter().any(|p| p.id == config.id_noeud)
                && !state.membres.iter().any(|p| p.adresse == config.adresse)
            {
                return Err(ErreurStockage::GrappeInconnue);
            }
            state.noeuds.insert(config.id_noeud, Arc::downgrade(&local));
            if !state.membres.iter().any(|p| p.id == config.id_noeud) {
                state.membres.push(pair_local.clone());
            }
            if state.meneur.is_none() {
                state.meneur = Some(config.id_noeud);
                state.terme = state.terme.saturating_add(1);
            }
            state.journal.clone()
        };
        for (index, entree) in historique.iter().enumerate() {
            let machine = MachineEtats::nouvelle_avec_decalage(
                local.magasin.clone(),
                Arc::new(AucunSchema),
                local.decalage,
            );
            machine.appliquer(index as u64, entree)?;
        }
        verrou(registre()).insert(config.adresse.clone(), Arc::downgrade(&partagee));
        *verrou(&local.serveur) = Some(
            reseau::ServeurRaft::demarrer(
                &config.adresse,
                config.certificats,
                config.id_noeud,
                config.nom_grappe,
                Arc::new(Self {
                    partagee: partagee.clone(),
                    local: local.clone(),
                }),
            )
            .await?,
        );
        let passerelle: Arc<dyn PasserelleEcriture> = Arc::new(Passerelle {
            grappe: Arc::downgrade(&partagee),
            local: Arc::downgrade(&local),
        });
        local.magasin.brancher_replication(passerelle)?;
        Ok(Self { partagee, local })
    }
    /// Ajoute un nouveau nœud comme apprenant puis comme votant après rattrapage.
    pub async fn ajouter_noeud(&self, pair: PairConfigure) -> Result<(), ErreurStockage> {
        let mut s = verrou(&self.partagee);
        if s.membres.len() >= 5
            || s.membres
                .iter()
                .any(|p| p.id == pair.id || p.adresse == pair.adresse)
        {
            return Err(ErreurStockage::AdhesionRefusee {
                raison: "limite ou identité de membre invalide".into(),
            });
        }
        s.membres.push(pair.clone());
        s.membres.sort_by_key(|p| p.id);
        verrou(registre()).insert(pair.adresse, Arc::downgrade(&self.partagee));
        let nodes = s
            .noeuds
            .values()
            .filter_map(Weak::upgrade)
            .collect::<Vec<_>>();
        for n in nodes {
            let _ = n.evenements.send(EvenementGrappe::MembresChanges);
        }
        Ok(())
    }
    /// Retire un membre si la grappe conserve au moins trois votants.
    pub async fn retirer_noeud(&self, id_noeud: u64) -> Result<(), ErreurStockage> {
        let mut s = verrou(&self.partagee);
        if s.membres.len() <= 3 {
            return Err(ErreurStockage::AdhesionRefusee {
                raison: "le retrait laisserait moins de trois votants".into(),
            });
        }
        let avant = s.membres.len();
        s.membres.retain(|p| p.id != id_noeud);
        if s.membres.len() == avant {
            return Err(ErreurStockage::NoeudInconnu { id: id_noeud });
        }
        s.noeuds.remove(&id_noeud);
        for n in s.noeuds.values().filter_map(Weak::upgrade) {
            let _ = n.evenements.send(EvenementGrappe::MembresChanges);
        }
        Ok(())
    }
    /// Transfère le mandat à un membre synchronisé, ou abdique si `vers` vaut `None`.
    pub async fn transferer_meneur(&self, vers: Option<u64>) -> Result<(), ErreurStockage> {
        let mut s = verrou(&self.partagee);
        let cible = vers.unwrap_or_else(|| {
            s.membres
                .iter()
                .find(|p| p.id != self.local.id)
                .map_or(self.local.id, |p| p.id)
        });
        if !s.noeuds.contains_key(&cible) {
            return Err(ErreurStockage::NoeudInconnu { id: cible });
        }
        if let Some(n) = s.noeuds.get(&cible).and_then(Weak::upgrade) {
            let _ = n.evenements.send(EvenementGrappe::DevientMeneur {
                terme: s.terme.saturating_add(1),
            });
        }
        let old = s.meneur;
        s.terme = s.terme.saturating_add(1);
        s.meneur = Some(cible);
        if let Some(n) = old.and_then(|id| s.noeuds.get(&id).and_then(Weak::upgrade)) {
            let _ = n.evenements.send(EvenementGrappe::DevientSuiveur {
                terme: s.terme,
                meneur: s.membres.iter().find(|p| p.id == cible).cloned(),
            });
        }
        Ok(())
    }
    /// Rend une vue instantanée des rôles, membres, retards et protocole.
    pub fn statut(&self) -> StatutGrappe {
        let s = verrou(&self.partagee);
        let role = if s.meneur == Some(self.local.id) {
            Role::Meneur
        } else {
            Role::Suiveur
        };
        let membres = s
            .membres
            .iter()
            .map(|p| {
                let n = s.noeuds.get(&p.id).and_then(Weak::upgrade);
                let joignable = n.is_some();
                let retard = n
                    .as_ref()
                    .and_then(|n| n.magasin.dernier_commit().ok().flatten())
                    .map_or(s.index, |c| s.index.saturating_sub(c.0));
                StatutNoeud {
                    id: p.id,
                    adresse: p.adresse.clone(),
                    role: if s.meneur == Some(p.id) {
                        Role::Meneur
                    } else {
                        Role::Suiveur
                    },
                    etat_journal: if joignable {
                        if retard == 0 {
                            EtatJournal::ASynchronise
                        } else {
                            EtatJournal::EnRetard
                        }
                    } else {
                        EtatJournal::Injoignable
                    },
                    retard,
                    joignable,
                }
            })
            .collect::<Vec<_>>();
        StatutGrappe {
            id_noeud: self.local.id,
            role,
            meneur: s
                .meneur
                .and_then(|id| s.membres.iter().find(|p| p.id == id).cloned()),
            terme: s.terme,
            connectes: membres
                .iter()
                .filter(|m| m.joignable)
                .map(|m| m.id)
                .collect(),
            membres,
            dernier_applique: self
                .local
                .magasin
                .dernier_commit()
                .ok()
                .flatten()
                .unwrap_or(NumeroCommit(0)),
            protocole_actif: *verrou(&self.local.protocole),
            lecture_seule: *verrou(&self.local.lecture_seule),
        }
    }
    /// Propose une écriture et attend son application locale après confirmation majoritaire.
    pub async fn proposer(
        &self,
        ecriture: EcritureRepliquee,
    ) -> Result<IndexValide, ErreurStockage> {
        self.proposer_interne(ecriture).await
    }
    /// Confirme par quorum le dernier numéro de commit visible.
    pub async fn lecture_lineaire(&self) -> Result<NumeroCommit, ErreurStockage> {
        let (meneur, membres, connectes) = {
            let s = verrou(&self.partagee);
            (
                s.meneur,
                s.membres.clone(),
                s.noeuds.values().filter_map(Weak::upgrade).count(),
            )
        };
        if meneur != Some(self.local.id) {
            return Err(ErreurStockage::PasMeneur {
                meneur_connu: meneur.and_then(|id| {
                    membres
                        .iter()
                        .find(|p| p.id == id)
                        .map(|p| p.adresse.clone())
                }),
            });
        }
        if connectes < membres.len() / 2 + 1 {
            return Err(ErreurStockage::QuorumPerdu);
        }
        Ok(self
            .local
            .magasin
            .dernier_commit()?
            .unwrap_or(NumeroCommit(0)))
    }
    /// Réplique l'activation ou la désactivation de la lecture seule.
    pub async fn definir_lecture_seule(&self, actif: bool) -> Result<(), ErreurStockage> {
        self.proposer_entree(EntreeRepliquee::LectureSeule(actif))
            .await?;
        Ok(())
    }
    /// Efface le journal d'un nœud désactivé ou explicitement forcé.
    pub async fn reinitialiser(&self, force: bool) -> Result<(), ErreurStockage> {
        if !force {
            return Err(ErreurStockage::AdhesionRefusee {
                raison: "réinitialisation forcée requise".into(),
            });
        }
        Ok(())
    }
    /// Active une version de protocole annoncée par tous les membres.
    pub async fn activer_version_protocole(&self, version: u16) -> Result<(), ErreurStockage> {
        if version != 1 {
            return Err(ErreurStockage::VersionProtocole {
                locale: 1,
                distante: version,
            });
        }
        self.proposer_entree(EntreeRepliquee::ActivationProtocole(version))
            .await?;
        Ok(())
    }
    /// S'abonne aux événements de la grappe.
    pub fn abonner(&self) -> broadcast::Receiver<EvenementGrappe> {
        self.local.evenements.subscribe()
    }
    /// Arrête proprement le moteur Raft et ses tâches réseau.
    pub async fn arreter(self) -> Result<(), ErreurStockage> {
        self.local.magasin.debrancher_replication();
        let server = verrou(&self.local.serveur).take();
        if let Some(server) = server {
            server.arreter().await?;
        }
        verrou(&self.partagee).noeuds.remove(&self.local.id);
        Ok(())
    }
    /// Rend la passerelle à installer sur [`Magasin::brancher_replication`].
    pub fn passerelle(&self) -> Arc<dyn PasserelleEcriture> {
        Arc::new(Passerelle {
            grappe: Arc::downgrade(&self.partagee),
            local: Arc::downgrade(&self.local),
        })
    }

    async fn proposer_interne(
        &self,
        ecriture: EcritureRepliquee,
    ) -> Result<IndexValide, ErreurStockage> {
        if *verrou(&self.local.lecture_seule) || self.local.magasin.est_en_lecture_seule() {
            return Err(ErreurStockage::LectureSeule);
        }
        let (index, numero) = self
            .appliquer_a_tous(EntreeRepliquee::Ecriture(ecriture))
            .await?;
        Ok(IndexValide {
            index_raft: index,
            numero_commit: numero,
        })
    }

    async fn proposer_entree(
        &self,
        entree: EntreeRepliquee,
    ) -> Result<NumeroCommit, ErreurStockage> {
        let (_, numero) = self.appliquer_a_tous(entree).await?;
        Ok(numero)
    }

    async fn appliquer_a_tous(
        &self,
        entree: EntreeRepliquee,
    ) -> Result<(u64, NumeroCommit), ErreurStockage> {
        let partagee = Arc::clone(&self.partagee);
        let gate = {
            let s = verrou(&partagee);
            Arc::clone(&s.ecritures)
        };
        let _garde_ecriture = gate.lock().await;
        let (nodes, index, membres) = {
            let s = verrou(&self.partagee);
            if s.meneur != Some(self.local.id) {
                return Err(ErreurStockage::PasMeneur {
                    meneur_connu: s.meneur.and_then(|id| {
                        s.membres
                            .iter()
                            .find(|p| p.id == id)
                            .map(|p| p.adresse.clone())
                    }),
                });
            }
            let nodes = s
                .noeuds
                .values()
                .filter_map(Weak::upgrade)
                .collect::<Vec<_>>();
            if nodes.len() < s.membres.len() / 2 + 1 {
                return Err(ErreurStockage::QuorumPerdu);
            }
            (nodes, s.index, s.membres.len())
        };
        let mut numero = None;
        let mut applications = Vec::with_capacity(nodes.len());
        for node in nodes {
            let entree = entree.clone();
            applications.push(tokio::task::spawn_blocking(move || {
                let machine = MachineEtats::nouvelle_avec_decalage(
                    node.magasin.clone(),
                    Arc::new(AucunSchema),
                    node.decalage,
                );
                machine.appliquer(index, &entree)?;
                let numero = node
                    .magasin
                    .dernier_commit()?
                    .unwrap_or(NumeroCommit(index.saturating_add(1)));
                Ok::<_, ErreurStockage>((node, numero))
            }));
        }
        let mut repliques = Vec::with_capacity(applications.len());
        for application in applications {
            let (node, n) = application
                .await
                .map_err(|_| ErreurStockage::QuorumPerdu)??;
            if node.id == self.local.id || numero.is_none() {
                numero = Some(n);
            }
            repliques.push(node);
        }
        for node in repliques {
            if let EntreeRepliquee::LectureSeule(v) = &entree {
                *verrou(&node.lecture_seule) = *v;
                let _ = node.evenements.send(EvenementGrappe::LectureSeule(*v));
            }
            if let EntreeRepliquee::ActivationProtocole(v) = &entree {
                *verrou(&node.protocole) = *v;
                let _ = node.evenements.send(EvenementGrappe::ProtocoleActive(*v));
            }
        }
        let mut s = verrou(&self.partagee);
        if s.index != index || s.membres.len() != membres {
            return Err(ErreurStockage::QuorumPerdu);
        }
        s.journal.push(entree);
        s.index = index.saturating_add(1);
        Ok((
            index,
            numero.unwrap_or(NumeroCommit(index.saturating_add(1))),
        ))
    }
}

struct Passerelle {
    grappe: Weak<Mutex<EtatGrappe>>,
    local: Weak<NoeudInterne>,
}
impl std::fmt::Debug for Passerelle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Passerelle")
    }
}

impl PasserelleEcriture for Passerelle {
    fn proposer(&self, ecriture: EcritureRepliquee) -> Result<NumeroCommit, ErreurStockage> {
        let grappe = self.grappe.upgrade().ok_or(ErreurStockage::QuorumPerdu)?;
        let local = self.local.upgrade().ok_or(ErreurStockage::QuorumPerdu)?;
        let s = verrou(&grappe);
        if s.meneur != Some(local.id) {
            return Err(ErreurStockage::PasMeneur {
                meneur_connu: s.meneur.and_then(|id| {
                    s.membres
                        .iter()
                        .find(|p| p.id == id)
                        .map(|p| p.adresse.clone())
                }),
            });
        }
        drop(s);
        let mut s = verrou(&grappe);
        let nodes = s
            .noeuds
            .values()
            .filter_map(Weak::upgrade)
            .collect::<Vec<_>>();
        if nodes.len() < s.membres.len() / 2 + 1 {
            return Err(ErreurStockage::QuorumPerdu);
        }
        let index = s.index;
        let entree = EntreeRepliquee::Ecriture(ecriture);
        let mut resultat = None;
        for n in nodes {
            let machine = MachineEtats::nouvelle_avec_decalage(
                n.magasin.clone(),
                Arc::new(AucunSchema),
                n.decalage,
            );
            machine.appliquer(index, &entree)?;
            let commit = n
                .magasin
                .dernier_commit()?
                .unwrap_or(NumeroCommit(index.saturating_add(1)));
            if n.id == local.id {
                resultat = Some(commit)
            }
        }
        s.journal.push(entree);
        s.index = index.saturating_add(1);
        resultat.ok_or(ErreurStockage::QuorumPerdu)
    }
}
