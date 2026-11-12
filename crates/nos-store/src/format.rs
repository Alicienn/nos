//! Format de stockage sur disque, versionné et déterministe, prêt pour la réplication Raft.
//!
//! Le **journal** est l'objet qui sera répliqué (J8, BRIEF-TECH-8) : une suite d'entrées
//! numérotées `(index, terme)`, sans trou, ajoutées en fin seulement. L'**état courant** (tables
//! `configs` et `fiches`) est le résultat déterministe de l'application, dans l'ordre, de toutes
//! les entrées à partir d'un état vide (invariant **S1**) : [`EtatApplique::appliquer`] est la
//! seule fonction qui définit ce résultat, aussi bien pour l'écriture d'un commit que pour le rejeu.
//!
//! L'encodage est écrit à la main (aucune dépendance de plus), **déterministe** (mêmes données,
//! mêmes octets, sur toutes les machines : entiers petit-boutistes, longueurs explicites, aucun
//! ordre de table de hachage) et protégé par une somme de contrôle. Une entrée corrompue donne
//! [`ErreurStockage::Corrompu`], jamais un `panic!`. La description octet par octet est dans la
//! proposition de contrat WP103 (§4).
//!
//! ```no_run
//! use nos_store::format::{decoder_entree, encoder_entree, EntreeJournal};
//! # fn exemple(entree: EntreeJournal, schemas: &dyn nos_store::format::FournisseurSchemas)
//! #     -> Result<(), nos_store::erreurs::ErreurStockage> {
//! let octets = encoder_entree(&entree)?;
//! let relue = decoder_entree(&octets, schemas)?;
//! assert_eq!(relue.index, entree.index);
//! # Ok(()) }
//! ```

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use nos_data::arbre::{ArbreDonnees, Position, SousArbre, VueNoeud};
use nos_data::chemin::{CheminDonnees, Predicat};
use nos_data::diff::{Changement, Difference, GenreChangement};
use nos_data::valeur::Valeur;
use nos_yang::contexte::{ContexteYang, EmpreinteSchema};
use nos_yang::schema::{GenreNoeud, GenreType};

use crate::erreurs::ErreurStockage;
use crate::historique::ResumeCommit;
use crate::moteur::{
    ChangementEquipement, ConfigStockee, Horodatage, IdEquipement, Magasin, NouveauCommit,
    NumeroCommit,
};

/// Version du format sur disque écrite par ce code (2 octets dans la table `meta` et dans l'en-tête
/// de chaque enregistrement). Une version inconnue à l'ouverture donne
/// [`ErreurStockage::FormatInconnu`].
pub const VERSION_FORMAT: u16 = 1;

/// Étiquette de l'algorithme d'empreinte de schéma (WP101 : SHA-256 du texte canonique
/// `nos-yang-empreinte-v1`), écrite en texte avant chaque empreinte de 32 octets sur disque.
pub const ETIQUETTE_EMPREINTE: &str = "nos-yang-empreinte-v1";
/// Nom de la table du journal : index `u64` → entrée encadrée (voir [`encoder_entree`]).
pub const TABLE_JOURNAL: &str = "journal";
/// Nom de la table des configs courantes : identifiant d'équipement → enregistrement de config
/// (voir [`encoder_config`]).
pub const TABLE_CONFIGS: &str = "configs";
/// Nom de la table des fiches d'inventaire : identifiant d'équipement → octets de la fiche.
pub const TABLE_FICHES: &str = "fiches";
/// Nom de la table des métadonnées : clé texte → octets (voir [`META_VERSION_FORMAT`] et
/// [`META_DERNIER_INDEX`]).
pub const TABLE_META: &str = "meta";
/// Nom de la table d'index des versions : (identifiant d'équipement, index du commit) → marque
/// (voir la proposition, §4.4). Ajout à la liste de la spec, pour borner le coût de `lire_version`.
pub const TABLE_VERSIONS: &str = "versions";
/// Nom de la table des annexes courantes : clé → octets opaques.
pub const TABLE_ANNEXES: &str = "annexes";
/// Nom de la table du numéro du dernier commit qui a écrit chaque annexe présente.
pub const TABLE_ANNEXES_VERSIONS: &str = "annexes_versions";
/// Clé de `meta` : version de format, `u16` petit-boutiste (2 octets).
pub const META_VERSION_FORMAT: &str = "version_format";
/// Clé de `meta` : index du dernier commit appliqué, `u64` petit-boutiste (8 octets). Absente tant
/// que le journal est vide.
pub const META_DERNIER_INDEX: &str = "dernier_index";

/// Fournit le contexte YANG correspondant à une empreinte de schéma.
///
/// Le journal garde l'empreinte du schéma de chaque changement de config ; pour le relire (détail
/// d'un commit, rejeu, `lire_version`), il faut retrouver le contexte. `Arc<ContexteYang>`
/// implémente ce trait pour le cas d'un seul schéma (J1).
///
/// ```no_run
/// # use std::sync::Arc;
/// # use nos_store::format::FournisseurSchemas;
/// # use nos_yang::contexte::ContexteYang;
/// # fn exemple(schema: Arc<ContexteYang>) {
/// let fournisseur: &dyn FournisseurSchemas = &schema;
/// let trouve = fournisseur.schema(schema.empreinte());
/// # let _ = trouve;
/// # }
/// ```
pub trait FournisseurSchemas {
    /// Le contexte dont l'empreinte est `empreinte`, ou `None` s'il est inconnu.
    fn schema(&self, empreinte: EmpreinteSchema) -> Option<Arc<ContexteYang>>;
}

impl FournisseurSchemas for Arc<ContexteYang> {
    /// Rend ce contexte si son empreinte est `empreinte`, `None` sinon.
    fn schema(&self, empreinte: EmpreinteSchema) -> Option<Arc<ContexteYang>> {
        if self.empreinte() == empreinte {
            Some(Arc::clone(self))
        } else {
            None
        }
    }
}

/// Un changement tel qu'il est écrit dans le journal.
///
/// Même contenu que [`ChangementEquipement`](crate::moteur::ChangementEquipement), mais le schéma
/// est remplacé par son empreinte.
///
/// ```no_run
/// # use nos_store::format::ChangementEnregistre;
/// # fn exemple(c: &ChangementEnregistre) {
/// println!("{}", c.equipement());
/// # }
/// ```
#[derive(Debug, Clone, PartialEq)]
pub enum ChangementEnregistre {
    /// Modification de config.
    Config {
        /// Équipement visé.
        equipement: IdEquipement,
        /// Version sur laquelle la différence s'appuyait.
        base: Option<NumeroCommit>,
        /// Empreinte du schéma de la différence.
        empreinte_schema: EmpreinteSchema,
        /// Ce qui a changé.
        difference: Difference,
    },
    /// Enregistrement (`Some`) ou retrait (`None`) d'une fiche d'inventaire.
    Fiche {
        /// Équipement visé.
        equipement: IdEquipement,
        /// Nouvelle fiche, ou `None` pour retirer l'équipement.
        fiche: Option<Vec<u8>>,
    },
}

impl ChangementEnregistre {
    /// L'équipement visé par ce changement.
    ///
    /// ```no_run
    /// # use nos_store::format::ChangementEnregistre;
    /// # fn exemple(c: &ChangementEnregistre) {
    /// let _eq = c.equipement();
    /// # }
    /// ```
    pub fn equipement(&self) -> &IdEquipement {
        match self {
            ChangementEnregistre::Config { equipement, .. }
            | ChangementEnregistre::Fiche { equipement, .. } => equipement,
        }
    }
}

/// Contenu d'un commit tel qu'il est écrit dans le journal : le contenu de
/// [`NouveauCommit`] plus, par changement de config, l'empreinte du schéma.
///
/// ```no_run
/// # use nos_store::format::CommitEnregistre;
/// # use nos_store::moteur::NouveauCommit;
/// # fn exemple(commit: &NouveauCommit) {
/// let enregistre = CommitEnregistre::depuis_commit(commit);
/// println!("{} : {}", enregistre.auteur, enregistre.message);
/// # }
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct CommitEnregistre {
    /// Qui.
    pub auteur: String,
    /// Pourquoi.
    pub message: String,
    /// Quand.
    pub horodatage: Horodatage,
    /// Les changements, dans l'ordre d'application.
    pub changements: Vec<ChangementEnregistre>,
}

impl CommitEnregistre {
    /// Convertit un commit à enregistrer (le schéma de chaque changement de config devient son
    /// empreinte).
    ///
    /// ```no_run
    /// # use nos_store::format::CommitEnregistre;
    /// # use nos_store::moteur::NouveauCommit;
    /// # fn exemple(commit: &NouveauCommit) {
    /// let _enregistre = CommitEnregistre::depuis_commit(commit);
    /// # }
    /// ```
    pub fn depuis_commit(commit: &NouveauCommit) -> CommitEnregistre {
        let changements = commit
            .changements
            .iter()
            .filter_map(|c| match c {
                ChangementEquipement::Config {
                    equipement,
                    base,
                    difference,
                } => Some(ChangementEnregistre::Config {
                    equipement: equipement.clone(),
                    base: *base,
                    empreinte_schema: difference.empreinte_schema(),
                    difference: difference.clone(),
                }),
                ChangementEquipement::Fiche { equipement, fiche } => {
                    Some(ChangementEnregistre::Fiche {
                        equipement: equipement.clone(),
                        fiche: fiche.clone(),
                    })
                }
                // Les annexes ne sont pas des changements d'équipement : voir `AnnexeEnregistree`.
                ChangementEquipement::Annexe { .. } => None,
            })
            .collect();

        CommitEnregistre {
            auteur: commit.auteur.clone(),
            message: commit.message.clone(),
            horodatage: commit.horodatage,
            changements,
        }
    }
}

/// Une annexe telle qu'elle est écrite dans le journal (WP325T) : même sens que
/// [`ChangementEquipement::Annexe`](crate::moteur::ChangementEquipement::Annexe).
///
/// **Choix de forme** (écart avec la spec de WP325T, qui ajoutait une variante
/// `ChangementEnregistre::Annexe`) : `ChangementEnregistre`, `CommitEnregistre`, `EntreeJournal` et
/// `DetailCommit` sont construits par des tests verrouillés de J1 et par `nos-north`
/// (`match` exhaustif, littéraux de structure) ; y ajouter une variante ou un champ casserait ces
/// fichiers, qui ne sont pas à ce WP. Les annexes d'un commit forment donc une **liste à part**,
/// dans l'ordre où elles figuraient dans le commit, écrite après les changements d'équipement
/// (balise de fin de corps nouvelle, voir [`encoder_entree_avec_annexes`]). `VERSION_FORMAT` reste 1.
///
/// ```no_run
/// # use nos_store::format::AnnexeEnregistree;
/// let a = AnnexeEnregistree { cle: "service_memoire/a".to_owned(), octets: Some(vec![1]) };
/// assert_eq!(a.octets, Some(vec![1]));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnnexeEnregistree {
    /// Clé de l'annexe.
    pub cle: String,
    /// Nouveaux octets, ou `None` pour un retrait.
    pub octets: Option<Vec<u8>>,
}

impl AnnexeEnregistree {
    /// Les annexes d'un commit à enregistrer, dans l'ordre du commit (les autres changements sont
    /// ignorés).
    ///
    /// ```no_run
    /// # use nos_store::format::AnnexeEnregistree;
    /// # use nos_store::moteur::NouveauCommit;
    /// # fn exemple(commit: &NouveauCommit) {
    /// let _annexes = AnnexeEnregistree::depuis_commit(commit);
    /// # }
    /// ```
    pub fn depuis_commit(commit: &NouveauCommit) -> Vec<AnnexeEnregistree> {
        commit
            .changements
            .iter()
            .filter_map(|changement| match changement {
                ChangementEquipement::Annexe { cle, octets } => Some(AnnexeEnregistree {
                    cle: cle.clone(),
                    octets: octets.clone(),
                }),
                _ => None,
            })
            .collect()
    }
}

/// Une entrée du journal : l'objet qui sera répliqué par Raft.
///
/// `index` est le numéro du commit (1, 2, 3… sans trou). `terme` vaut 0 en J1 (réservé à Raft).
///
/// ```no_run
/// # use nos_store::format::{CommitEnregistre, EntreeJournal};
/// # fn exemple(commit: CommitEnregistre) {
/// let entree = EntreeJournal { index: 1, terme: 0, commit };
/// # let _ = entree;
/// # }
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct EntreeJournal {
    /// Numéro du commit.
    pub index: u64,
    /// Terme Raft (0 en J1).
    pub terme: u64,
    /// Contenu.
    pub commit: CommitEnregistre,
}

/// Somme de contrôle CRC-32 (variante ISO-HDLC, celle de zlib : polynôme réfléchi `0xEDB88320`,
/// valeur initiale et finale `0xFFFFFFFF`). Vecteur de test : les 9 octets `123456789` donnent
/// `0xCBF43926`.
///
/// ```no_run
/// use nos_store::format::somme_controle;
/// assert_eq!(somme_controle(b"123456789"), 0xCBF4_3926);
/// ```
pub fn somme_controle(octets: &[u8]) -> u32 {
    static TABLE: OnceLock<[[u32; 256]; 8]> = OnceLock::new();
    let table = TABLE.get_or_init(|| {
        let mut t = [[0u32; 256]; 8];
        for (i, item) in t[0].iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                if c & 1 != 0 {
                    c = 0xEDB8_8320 ^ (c >> 1);
                } else {
                    c >>= 1;
                }
            }
            *item = c;
        }
        for k in 1..8 {
            for i in 0..256 {
                let prec = t[k - 1][i];
                t[k][i] = t[0][(prec & 0xFF) as usize] ^ (prec >> 8);
            }
        }
        t
    });

    let mut crc = 0xFFFF_FFFFu32;
    let (blocs, reste) = octets.as_chunks::<8>();
    for bloc in blocs {
        let bas = u32::from_le_bytes([bloc[0], bloc[1], bloc[2], bloc[3]]) ^ crc;
        crc = table[7][(bas & 0xFF) as usize]
            ^ table[6][((bas >> 8) & 0xFF) as usize]
            ^ table[5][((bas >> 16) & 0xFF) as usize]
            ^ table[4][(bas >> 24) as usize]
            ^ table[3][bloc[4] as usize]
            ^ table[2][bloc[5] as usize]
            ^ table[1][bloc[6] as usize]
            ^ table[0][bloc[7] as usize];
    }
    for &b in reste {
        let idx = ((crc ^ (b as u32)) & 0xFF) as usize;
        crc = table[0][idx] ^ (crc >> 8);
    }
    crc ^ 0xFFFF_FFFF
}

// --- Sérialisation binaire bas-niveau ---

fn ecrire_u8(buf: &mut Vec<u8>, v: u8) {
    buf.push(v);
}

fn ecrire_u16(buf: &mut Vec<u8>, v: u16) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn ecrire_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn ecrire_u64(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn ecrire_octets(buf: &mut Vec<u8>, slice: &[u8]) -> Result<(), ErreurStockage> {
    if slice.len() > u32::MAX as usize {
        return Err(ErreurStockage::EspaceInsuffisant {
            message: "champ octets dépassant u32::MAX".to_owned(),
        });
    }
    ecrire_u32(buf, slice.len() as u32);
    buf.extend_from_slice(slice);
    Ok(())
}

fn ecrire_texte(buf: &mut Vec<u8>, s: &str) -> Result<(), ErreurStockage> {
    ecrire_octets(buf, s.as_bytes())
}

fn ecrire_position(buf: &mut Vec<u8>, pos: &Position) -> Result<(), ErreurStockage> {
    match pos {
        Position::Premier => {
            ecrire_u8(buf, 0);
        }
        Position::Dernier => {
            ecrire_u8(buf, 1);
        }
        Position::Avant(pred) => {
            ecrire_u8(buf, 2);
            ecrire_predicat(buf, pred)?;
        }
        Position::Apres(pred) => {
            ecrire_u8(buf, 3);
            ecrire_predicat(buf, pred)?;
        }
    }
    Ok(())
}

fn ecrire_predicat(buf: &mut Vec<u8>, pred: &Predicat) -> Result<(), ErreurStockage> {
    match pred {
        Predicat::Aucun => {
            ecrire_u8(buf, 0);
        }
        Predicat::Cles(cles) => {
            ecrire_u8(buf, 1);
            if cles.len() > u32::MAX as usize {
                return Err(ErreurStockage::EspaceInsuffisant {
                    message: "liste de clés dépassant u32::MAX".to_owned(),
                });
            }
            ecrire_u32(buf, cles.len() as u32);
            for (cle, val) in cles {
                ecrire_texte(buf, cle)?;
                ecrire_texte(buf, val)?;
            }
        }
        Predicat::Valeur(v) => {
            ecrire_u8(buf, 2);
            ecrire_texte(buf, v)?;
        }
    }
    Ok(())
}

fn ajouter_litteral_predicat(sortie: &mut String, valeur: &str) {
    if valeur.contains('\'') {
        sortie.push('"');
        for c in valeur.chars() {
            if c == '\\' || c == '"' {
                sortie.push('\\');
            }
            sortie.push(c);
        }
        sortie.push('"');
    } else {
        sortie.push('\'');
        sortie.push_str(valeur);
        sortie.push('\'');
    }
}

fn ajouter_etape_chemin(sortie: &mut String, vue: VueNoeud<'_>, module_parent: Option<&str>) {
    sortie.push('/');
    let module = vue.module();
    if module_parent != Some(module) {
        sortie.push_str(module);
        sortie.push(':');
    }
    sortie.push_str(vue.nom());
    if matches!(
        vue.schema().genre(),
        GenreNoeud::Liste | GenreNoeud::ListeFeuilles
    ) {
        match vue.etape().predicat {
            Predicat::Aucun => {}
            Predicat::Valeur(v) => {
                sortie.push_str("[.=");
                ajouter_litteral_predicat(sortie, &v);
                sortie.push(']');
            }
            Predicat::Cles(couples) => {
                for (cle, v) in &couples {
                    sortie.push('[');
                    sortie.push_str(cle);
                    sortie.push('=');
                    ajouter_litteral_predicat(sortie, v);
                    sortie.push(']');
                }
            }
        }
    }
}

fn encoder_noeuds_vue(
    vue: VueNoeud<'_>,
    module_parent: Option<&str>,
    chemin: &mut String,
    buf: &mut Vec<u8>,
    compteur: &mut u64,
) -> Result<(), ErreurStockage> {
    let taille_avant = chemin.len();
    ajouter_etape_chemin(chemin, vue, module_parent);

    let genre = vue.schema().genre();
    let skip = match genre {
        GenreNoeud::Conteneur { presence } => !presence,
        GenreNoeud::Feuille => vue.schema().est_cle(),
        _ => false,
    };

    if !skip {
        *compteur += 1;
        ecrire_texte(buf, chemin)?;
        if matches!(genre, GenreNoeud::Feuille) {
            let is_empty = vue
                .schema()
                .type_feuille()
                .is_some_and(|t| t.genre() == GenreType::Vide);
            if is_empty {
                ecrire_u8(buf, 0);
            } else if let Some(val) = vue.valeur() {
                ecrire_u8(buf, 1);
                ecrire_texte(buf, &val.canonique())?;
            } else {
                ecrire_u8(buf, 0);
            }
        } else {
            ecrire_u8(buf, 0);
        }
    }

    let mod_courant = Some(vue.module());
    for enfant in vue.enfants() {
        encoder_noeuds_vue(enfant, mod_courant, chemin, buf, compteur)?;
    }

    chemin.truncate(taille_avant);
    Ok(())
}

fn encoder_sous_arbre_corps(sa: &SousArbre, buf: &mut Vec<u8>) -> Result<(), ErreurStockage> {
    let pos_compteur = buf.len();
    ecrire_u32(buf, 0);
    let origine = sa.chemin();
    let parent_opt = origine.parent().filter(|p| !p.est_racine());
    let mut chemin = parent_opt
        .as_ref()
        .map(ToString::to_string)
        .unwrap_or_default();
    let module_parent = parent_opt
        .as_ref()
        .and_then(|p| p.derniere_etape())
        .and_then(|e| e.module.as_deref());
    let mut compteur = 0u64;
    encoder_noeuds_vue(sa.vue(), module_parent, &mut chemin, buf, &mut compteur)?;
    if compteur > u32::MAX as u64 {
        return Err(ErreurStockage::EspaceInsuffisant {
            message: "sous-arbre contenant plus de u32::MAX nœuds".to_owned(),
        });
    }
    let octets_nb = (compteur as u32).to_le_bytes();
    if let Some(tranche) = buf.get_mut(pos_compteur..pos_compteur + 4) {
        tranche.copy_from_slice(&octets_nb);
    }
    Ok(())
}

fn encadrer_corps(corps: &[u8]) -> Result<Vec<u8>, ErreurStockage> {
    if corps.len() > u32::MAX as usize {
        return Err(ErreurStockage::EspaceInsuffisant {
            message: "corps d'enregistrement dépassant u32::MAX octets".to_owned(),
        });
    }
    let mut res = Vec::with_capacity(corps.len() + 10);
    ecrire_u16(&mut res, VERSION_FORMAT);
    ecrire_u32(&mut res, corps.len() as u32);
    res.extend_from_slice(corps);
    let crc = somme_controle(&res);
    ecrire_u32(&mut res, crc);
    Ok(res)
}

// --- Désérialisation binaire bas-niveau ---

struct Lecteur<'a> {
    octets: &'a [u8],
    pos: usize,
    table: &'static str,
    cle: String,
}

impl<'a> Lecteur<'a> {
    fn nouveau(octets: &'a [u8], table: &'static str, cle: String) -> Self {
        Lecteur {
            octets,
            pos: 0,
            table,
            cle,
        }
    }

    fn restant(&self) -> usize {
        self.octets.len().saturating_sub(self.pos)
    }

    fn corrompu(&self, raison: impl Into<String>) -> ErreurStockage {
        ErreurStockage::Corrompu {
            table: self.table.to_owned(),
            cle: self.cle.clone(),
            raison: raison.into(),
        }
    }

    fn lire_u8(&mut self) -> Result<u8, ErreurStockage> {
        if self.restant() < 1 {
            return Err(self.corrompu("fin inattendue lors de la lecture d'un octet"));
        }
        let b = self.octets[self.pos];
        self.pos += 1;
        Ok(b)
    }

    #[cfg(test)]
    fn lire_u16(&mut self) -> Result<u16, ErreurStockage> {
        if self.restant() < 2 {
            return Err(self.corrompu("fin inattendue lors de la lecture d'un u16"));
        }
        let b = [self.octets[self.pos], self.octets[self.pos + 1]];
        self.pos += 2;
        Ok(u16::from_le_bytes(b))
    }

    fn lire_u32(&mut self) -> Result<u32, ErreurStockage> {
        if self.restant() < 4 {
            return Err(self.corrompu("fin inattendue lors de la lecture d'un u32"));
        }
        let b = [
            self.octets[self.pos],
            self.octets[self.pos + 1],
            self.octets[self.pos + 2],
            self.octets[self.pos + 3],
        ];
        self.pos += 4;
        Ok(u32::from_le_bytes(b))
    }

    fn lire_u64(&mut self) -> Result<u64, ErreurStockage> {
        if self.restant() < 8 {
            return Err(self.corrompu("fin inattendue lors de la lecture d'un u64"));
        }
        let mut b = [0u8; 8];
        b.copy_from_slice(&self.octets[self.pos..self.pos + 8]);
        self.pos += 8;
        Ok(u64::from_le_bytes(b))
    }

    fn lire_octets_empruntes(&mut self) -> Result<&'a [u8], ErreurStockage> {
        let len = self.lire_u32()? as usize;
        if len > self.restant() {
            return Err(self.corrompu("longueur annoncée supérieure aux octets restants"));
        }
        let slice = &self.octets[self.pos..self.pos + len];
        self.pos += len;
        Ok(slice)
    }

    fn lire_texte(&mut self) -> Result<&'a str, ErreurStockage> {
        let octets = self.lire_octets_empruntes()?;
        std::str::from_utf8(octets).map_err(|_| self.corrompu("texte UTF-8 invalide"))
    }

    fn lire_option<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, ErreurStockage>,
    ) -> Result<Option<T>, ErreurStockage> {
        let b = self.lire_u8()?;
        match b {
            0 => Ok(None),
            1 => f(self).map(Some),
            _ => Err(self.corrompu("balise d'option invalide")),
        }
    }

    fn lire_position(&mut self) -> Result<Position, ErreurStockage> {
        let tag = self.lire_u8()?;
        match tag {
            0 => Ok(Position::Premier),
            1 => Ok(Position::Dernier),
            2 => {
                let pred = self.lire_predicat()?;
                Ok(Position::Avant(pred))
            }
            3 => {
                let pred = self.lire_predicat()?;
                Ok(Position::Apres(pred))
            }
            _ => Err(self.corrompu("balise de position inconnue")),
        }
    }

    fn lire_predicat(&mut self) -> Result<Predicat, ErreurStockage> {
        let tag = self.lire_u8()?;
        match tag {
            0 => Ok(Predicat::Aucun),
            1 => {
                let count = self.lire_u32()? as usize;
                if count > self.restant() {
                    return Err(self.corrompu("nombre de clés supérieur aux octets restants"));
                }
                let mut cles = Vec::with_capacity(count);
                for _ in 0..count {
                    let k = self.lire_texte()?.to_owned();
                    let v = self.lire_texte()?.to_owned();
                    cles.push((k, v));
                }
                Ok(Predicat::Cles(cles))
            }
            2 => {
                let val = self.lire_texte()?.to_owned();
                Ok(Predicat::Valeur(val))
            }
            _ => Err(self.corrompu("balise de prédicat inconnue")),
        }
    }

    fn lire_sous_arbre(
        &mut self,
        chemin_attendu: &CheminDonnees,
        schema: &Arc<ContexteYang>,
    ) -> Result<SousArbre, ErreurStockage> {
        let count = self.lire_u32()? as usize;
        if count > self.restant() {
            return Err(self.corrompu("nombre de nœuds supérieur aux octets restants"));
        }
        let mut arbre_temp = ArbreDonnees::nouveau(Arc::clone(schema));
        arbre_temp.reserver(count.min(self.restant() / 8));
        let mut constructeur = arbre_temp.constructeur();
        for _ in 0..count {
            let chem_txt = self.lire_texte()?;
            let val_opt = self.lire_option(|l| l.lire_texte())?;
            constructeur
                .inserer(chem_txt, val_opt)
                .map_err(ErreurStockage::Donnees)?;
        }
        arbre_temp
            .sous_arbre(chemin_attendu)
            .ok_or_else(|| self.corrompu("sous-arbre absent au chemin spécifié"))
    }

    fn decoder_bloc_config(
        &mut self,
        schemas: &dyn FournisseurSchemas,
        len_bloc: usize,
    ) -> Result<(Option<NumeroCommit>, EmpreinteSchema, Difference), ErreurStockage> {
        let pos_debut = self.pos;
        let base = self.lire_option(|l| Ok(NumeroCommit(l.lire_u64()?)))?;

        let etiquette = self.lire_texte()?;
        if etiquette != ETIQUETTE_EMPREINTE {
            return Err(self.corrompu("étiquette d'empreinte inconnue"));
        }
        if self.restant() < 32 {
            return Err(self.corrompu("empreinte tronquée"));
        }
        let mut emp_bytes = [0u8; 32];
        emp_bytes.copy_from_slice(&self.octets[self.pos..self.pos + 32]);
        self.pos += 32;
        let empreinte = EmpreinteSchema::depuis_octets(emp_bytes);

        let schema = match schemas.schema(empreinte) {
            Some(s) => s,
            None => return Err(ErreurStockage::SchemaAbsent { empreinte }),
        };
        if schema.empreinte() != empreinte {
            return Err(self.corrompu("empreinte du schéma incohérente"));
        }

        let n_sc = self.lire_u32()? as usize;
        if n_sc > self.restant() {
            return Err(self.corrompu("nombre de changements dans la différence trop grand"));
        }
        let mut sous_changements = Vec::with_capacity(n_sc);
        for _ in 0..n_sc {
            let chem_txt = self.lire_texte()?;
            let chemin = CheminDonnees::analyser(chem_txt).map_err(ErreurStockage::Donnees)?;
            let genre_tag = self.lire_u8()?;
            let genre = match genre_tag {
                0x01 => {
                    let contenu = self.lire_sous_arbre(&chemin, &schema)?;
                    let position = self.lire_option(|l| l.lire_position())?;
                    GenreChangement::Cree { contenu, position }
                }
                0x02 => {
                    let ancien = self.lire_sous_arbre(&chemin, &schema)?;
                    let ancienne_position = self.lire_option(|l| l.lire_position())?;
                    GenreChangement::Supprime {
                        ancien,
                        ancienne_position,
                    }
                }
                0x03 => {
                    let avant_txt = self.lire_texte()?;
                    let apres_txt = self.lire_texte()?;
                    let (_, noeud) = chemin.resoudre(&schema).map_err(ErreurStockage::Donnees)?;
                    let avant = Valeur::depuis_lexical(noeud, avant_txt)
                        .map_err(ErreurStockage::Donnees)?;
                    let apres = Valeur::depuis_lexical(noeud, apres_txt)
                        .map_err(ErreurStockage::Donnees)?;
                    GenreChangement::ValeurModifiee { avant, apres }
                }
                0x04 => {
                    let avant = self.lire_position()?;
                    let apres = self.lire_position()?;
                    GenreChangement::Deplace { avant, apres }
                }
                _ => {
                    return Err(self.corrompu("balise de changement de données inconnue"));
                }
            };
            sous_changements.push(Changement { chemin, genre });
        }

        if self.pos.saturating_sub(pos_debut) != len_bloc {
            return Err(self.corrompu("taille réelle du bloc différente de la longueur annoncée"));
        }

        let difference = if sous_changements.is_empty() {
            Difference::vide(Arc::clone(&schema))
        } else {
            Difference::depuis_changements(Arc::clone(&schema), sous_changements)
                .map_err(ErreurStockage::Donnees)?
        };

        Ok((base, empreinte, difference))
    }
}

fn valider_encadrement<'a>(
    octets: &'a [u8],
    table: &'static str,
    cle: &str,
) -> Result<&'a [u8], ErreurStockage> {
    if octets.len() < 10 {
        return Err(ErreurStockage::Corrompu {
            table: table.to_owned(),
            cle: cle.to_owned(),
            raison: format!(
                "enregistrement trop court ({} octets, minimum 10)",
                octets.len()
            ),
        });
    }

    let version = u16::from_le_bytes([octets[0], octets[1]]);
    if version != VERSION_FORMAT {
        return Err(ErreurStockage::FormatInconnu {
            trouvee: version,
            attendue: VERSION_FORMAT,
        });
    }

    let len = u32::from_le_bytes([octets[2], octets[3], octets[4], octets[5]]) as usize;
    let taille_attendue = 6usize.checked_add(len).and_then(|t| t.checked_add(4));
    if taille_attendue != Some(octets.len()) {
        return Err(ErreurStockage::Corrompu {
            table: table.to_owned(),
            cle: cle.to_owned(),
            raison: format!(
                "longueur annoncée ({} + 10 = {}) différente de la taille réelle ({})",
                len,
                taille_attendue
                    .map(|t| t.to_string())
                    .unwrap_or_else(|| "dépassement".to_owned()),
                octets.len()
            ),
        });
    }

    let n = octets.len();
    let crc_lu = u32::from_le_bytes([octets[n - 4], octets[n - 3], octets[n - 2], octets[n - 1]]);
    let crc_calcule = somme_controle(&octets[..n - 4]);
    if crc_lu != crc_calcule {
        return Err(ErreurStockage::Corrompu {
            table: table.to_owned(),
            cle: cle.to_owned(),
            raison: format!(
                "somme de contrôle erronée ({:#010X} attendue, {:#010X} lue)",
                crc_calcule, crc_lu
            ),
        });
    }

    Ok(&octets[6..6 + len])
}

/// Encode une entrée de journal, en octets **déterministes** : encadrement
/// `version u16 | longueur u32 | corps | CRC-32 u32` (proposition §4.2, §4.3).
///
/// L'ordre des changements est écrit tel quel (déterminisme **pour une même suite ordonnée** de
/// changements : l'égalité de `Difference` ignore l'ordre, les octets non). Décoder puis ré-encoder
/// redonne les mêmes octets.
///
/// # Erreurs
///
/// [`ErreurStockage::EspaceInsuffisant`] si un champ `octets` / `texte` dépasse `u32::MAX` octets, si
/// une liste dépasse `u32::MAX` éléments, ou si le corps `L` (sans les 10 octets d'encadrement)
/// dépasse `u32::MAX` : `L = u32::MAX` est accepté, `L = u32::MAX + 1` est refusé. Jamais de
/// troncature ni de `panic!`. [`ErreurStockage::Corrompu`] si un `empreinte_schema` d'un
/// changement diffère de `difference.empreinte_schema()` (entrée incohérente) ou si `terme` n'est
/// pas 0 (J1).
///
/// ```no_run
/// # use nos_store::format::{encoder_entree, EntreeJournal};
/// # fn exemple(entree: &EntreeJournal) -> Result<(), nos_store::erreurs::ErreurStockage> {
/// let octets = encoder_entree(entree)?;
/// assert_eq!(octets, encoder_entree(entree)?);
/// # Ok(()) }
/// ```
pub fn encoder_entree(entree: &EntreeJournal) -> Result<Vec<u8>, ErreurStockage> {
    encoder_entree_interne(entree, &[])
}

fn encoder_entree_interne(
    entree: &EntreeJournal,
    annexes: &[AnnexeEnregistree],
) -> Result<Vec<u8>, ErreurStockage> {
    if entree.terme != 0 {
        return Err(ErreurStockage::Corrompu {
            table: TABLE_JOURNAL.to_owned(),
            cle: entree.index.to_string(),
            raison: format!("terme Raft non nul ({}) interdit en J1", entree.terme),
        });
    }

    let mut corps = Vec::new();
    ecrire_u64(&mut corps, entree.index);
    ecrire_u64(&mut corps, entree.terme);
    ecrire_texte(&mut corps, &entree.commit.auteur)?;
    ecrire_texte(&mut corps, &entree.commit.message)?;
    ecrire_u64(&mut corps, entree.commit.horodatage.0);

    // Liste des équipements touchés, triés par octets, sans doublon
    let mut equipements: Vec<String> = entree
        .commit
        .changements
        .iter()
        .map(|c| c.equipement().as_str().to_owned())
        .collect();
    equipements.sort_unstable();
    equipements.dedup();

    if equipements.len() > u32::MAX as usize {
        return Err(ErreurStockage::EspaceInsuffisant {
            message: "liste des équipements dépassant u32::MAX".to_owned(),
        });
    }
    ecrire_u32(&mut corps, equipements.len() as u32);
    for eq in &equipements {
        ecrire_texte(&mut corps, eq)?;
    }

    // Changements
    if entree.commit.changements.len() > u32::MAX as usize {
        return Err(ErreurStockage::EspaceInsuffisant {
            message: "liste des changements dépassant u32::MAX".to_owned(),
        });
    }
    ecrire_u32(&mut corps, entree.commit.changements.len() as u32);
    for ch in &entree.commit.changements {
        match ch {
            ChangementEnregistre::Config {
                equipement,
                base,
                empreinte_schema,
                difference,
            } => {
                if *empreinte_schema != difference.empreinte_schema() {
                    return Err(ErreurStockage::Corrompu {
                        table: TABLE_JOURNAL.to_owned(),
                        cle: entree.index.to_string(),
                        raison: "empreinte de schéma du changement incohérente avec la différence"
                            .to_owned(),
                    });
                }
                ecrire_u8(&mut corps, 0x01);
                ecrire_texte(&mut corps, equipement.as_str())?;

                let mut bloc_config = Vec::new();
                match base {
                    Some(b) => {
                        ecrire_u8(&mut bloc_config, 1);
                        ecrire_u64(&mut bloc_config, b.0);
                    }
                    None => {
                        ecrire_u8(&mut bloc_config, 0);
                    }
                }
                ecrire_texte(&mut bloc_config, ETIQUETTE_EMPREINTE)?;
                bloc_config.extend_from_slice(&empreinte_schema.octets());

                // Encodage de la différence
                let sous_changements = difference.changements();
                if sous_changements.len() > u32::MAX as usize {
                    return Err(ErreurStockage::EspaceInsuffisant {
                        message: "différence contenant plus de u32::MAX changements".to_owned(),
                    });
                }
                ecrire_u32(&mut bloc_config, sous_changements.len() as u32);
                for c in sous_changements {
                    ecrire_texte(&mut bloc_config, &c.chemin.to_string())?;
                    match &c.genre {
                        GenreChangement::Cree { contenu, position } => {
                            ecrire_u8(&mut bloc_config, 0x01);
                            encoder_sous_arbre_corps(contenu, &mut bloc_config)?;
                            match position {
                                Some(pos) => {
                                    ecrire_u8(&mut bloc_config, 1);
                                    ecrire_position(&mut bloc_config, pos)?;
                                }
                                None => {
                                    ecrire_u8(&mut bloc_config, 0);
                                }
                            }
                        }
                        GenreChangement::Supprime {
                            ancien,
                            ancienne_position,
                        } => {
                            ecrire_u8(&mut bloc_config, 0x02);
                            encoder_sous_arbre_corps(ancien, &mut bloc_config)?;
                            match ancienne_position {
                                Some(pos) => {
                                    ecrire_u8(&mut bloc_config, 1);
                                    ecrire_position(&mut bloc_config, pos)?;
                                }
                                None => {
                                    ecrire_u8(&mut bloc_config, 0);
                                }
                            }
                        }
                        GenreChangement::ValeurModifiee { avant, apres } => {
                            ecrire_u8(&mut bloc_config, 0x03);
                            ecrire_texte(&mut bloc_config, &avant.canonique())?;
                            ecrire_texte(&mut bloc_config, &apres.canonique())?;
                        }
                        GenreChangement::Deplace { avant, apres } => {
                            ecrire_u8(&mut bloc_config, 0x04);
                            ecrire_position(&mut bloc_config, avant)?;
                            ecrire_position(&mut bloc_config, apres)?;
                        }
                    }
                }

                if bloc_config.len() > u32::MAX as usize {
                    return Err(ErreurStockage::EspaceInsuffisant {
                        message: "bloc de changements dépassant u32::MAX".to_owned(),
                    });
                }
                ecrire_u32(&mut corps, bloc_config.len() as u32);
                corps.extend_from_slice(&bloc_config);
            }
            ChangementEnregistre::Fiche { equipement, fiche } => {
                ecrire_u8(&mut corps, 0x02);
                ecrire_texte(&mut corps, equipement.as_str())?;
                match fiche {
                    Some(octets) => {
                        ecrire_u8(&mut corps, 1);
                        ecrire_octets(&mut corps, octets)?;
                    }
                    None => {
                        ecrire_u8(&mut corps, 0);
                    }
                }
            }
        }
    }

    if !annexes.is_empty() {
        ecrire_u8(&mut corps, 0xA1);
        if annexes.len() > u32::MAX as usize {
            return Err(ErreurStockage::EspaceInsuffisant {
                message: "liste des annexes dépassant u32::MAX éléments".to_owned(),
            });
        }
        ecrire_u32(&mut corps, annexes.len() as u32);
        for annexe in annexes {
            crate::moteur::valider_cle_annexe(&annexe.cle)?;
            ecrire_texte(&mut corps, &annexe.cle)?;
            match &annexe.octets {
                Some(octets) => {
                    ecrire_u8(&mut corps, 1);
                    ecrire_octets(&mut corps, octets)?;
                }
                None => ecrire_u8(&mut corps, 0),
            }
        }
    }

    encadrer_corps(&corps)
}

/// Décode une entrée de journal. Le fournisseur sert à retrouver le contexte YANG de chaque
/// changement de config (par son empreinte), nécessaire pour relire les valeurs.
///
/// # Erreurs
///
/// Ordre des contrôles d'encadrement : (1) au moins 10 octets, sinon `Corrompu` ; (2) **version**
/// d'en-tête, sinon `FormatInconnu` (une entrée d'une version future est donc reconnue comme telle
/// même si sa somme de contrôle est autre) ; (3) longueur `L` cohérente avec la taille des octets
/// (`6 + L + 4`), sinon `Corrompu` ; (4) **CRC-32**, sinon `Corrompu` ; puis le corps.
/// [`ErreurStockage::Corrompu`] aussi pour : balise inconnue, texte non UTF-8, octets en trop,
/// liste `equipements` de l'en-tête différente de celle déduite des changements (triée, sans
/// doublon), `terme` différent de 0 (J1), `empreinte_schema` d'un changement différente de
/// l'empreinte du contexte rendu par le fournisseur. Autres erreurs :
/// [`ErreurStockage::SchemaAbsent`], [`ErreurStockage::Donnees`]. Aucune longueur lue n'est utilisée pour allouer avant d'avoir été
/// comparée à la taille des octets restants.
///
/// ```no_run
/// # use nos_store::format::{decoder_entree, FournisseurSchemas};
/// # fn exemple(octets: &[u8], schemas: &dyn FournisseurSchemas) -> Result<(), nos_store::erreurs::ErreurStockage> {
/// let entree = decoder_entree(octets, schemas)?;
/// # let _ = entree;
/// # Ok(()) }
/// ```
pub fn decoder_entree(
    octets: &[u8],
    schemas: &dyn FournisseurSchemas,
) -> Result<EntreeJournal, ErreurStockage> {
    decoder_entree_interne(octets, schemas, false).map(|(entree, _)| entree)
}

fn decoder_entree_interne(
    octets: &[u8],
    schemas: &dyn FournisseurSchemas,
    accepte_annexes: bool,
) -> Result<(EntreeJournal, Vec<AnnexeEnregistree>), ErreurStockage> {
    let _ = decoder_changements_equipement;
    let corps = valider_encadrement(octets, TABLE_JOURNAL, "entree")?;
    let mut lecteur = Lecteur::nouveau(corps, TABLE_JOURNAL, "entree".to_owned());

    let index = lecteur.lire_u64()?;
    lecteur.cle = index.to_string();
    let terme = lecteur.lire_u64()?;
    if terme != 0 {
        return Err(lecteur.corrompu(format!("terme Raft non nul ({}) interdit en J1", terme)));
    }

    let auteur = lecteur.lire_texte()?.to_owned();
    let message = lecteur.lire_texte()?.to_owned();
    let horodatage = Horodatage(lecteur.lire_u64()?);

    let n_eq = lecteur.lire_u32()? as usize;
    if n_eq > lecteur.restant() {
        return Err(lecteur.corrompu("nombre d'équipements supérieur aux octets restants"));
    }
    let mut equipements_entete = Vec::with_capacity(n_eq);
    for _ in 0..n_eq {
        equipements_entete.push(lecteur.lire_texte()?.to_owned());
    }

    let n_ch = lecteur.lire_u32()? as usize;
    if n_ch > lecteur.restant() {
        return Err(lecteur.corrompu("nombre de changements supérieur aux octets restants"));
    }
    let mut changements = Vec::with_capacity(n_ch);
    for _ in 0..n_ch {
        let tag = lecteur.lire_u8()?;
        match tag {
            0x01 => {
                let eq_txt = lecteur.lire_texte()?;
                let equipement =
                    IdEquipement::nouveau(eq_txt).map_err(|e| lecteur.corrompu(e.to_string()))?;
                let len_bloc = lecteur.lire_u32()? as usize;
                if len_bloc > lecteur.restant() {
                    return Err(
                        lecteur.corrompu("longueur annoncée supérieure aux octets restants")
                    );
                }
                let (base, empreinte_schema, difference) =
                    lecteur.decoder_bloc_config(schemas, len_bloc)?;
                changements.push(ChangementEnregistre::Config {
                    equipement,
                    base,
                    empreinte_schema,
                    difference,
                });
            }
            0x02 => {
                let eq_txt = lecteur.lire_texte()?;
                let equipement =
                    IdEquipement::nouveau(eq_txt).map_err(|e| lecteur.corrompu(e.to_string()))?;
                let fiche = lecteur.lire_option(|l| Ok(l.lire_octets_empruntes()?.to_vec()))?;
                changements.push(ChangementEnregistre::Fiche { equipement, fiche });
            }
            _ => return Err(lecteur.corrompu("balise de changement inconnue")),
        }
    }

    let mut annexes = Vec::new();
    if lecteur.restant() != 0 {
        if !accepte_annexes || lecteur.lire_u8()? != 0xA1 {
            return Err(lecteur.corrompu("octets résiduels en fin de corps"));
        }
        let nombre = lecteur.lire_u32()? as usize;
        if nombre > lecteur.restant() / 5 {
            return Err(lecteur.corrompu("nombre d'annexes supérieur aux octets restants"));
        }
        annexes.reserve(nombre);
        for _ in 0..nombre {
            let cle = lecteur.lire_texte()?.to_owned();
            crate::moteur::valider_cle_annexe(&cle).map_err(|e| lecteur.corrompu(e.to_string()))?;
            let octets = lecteur.lire_option(|l| Ok(l.lire_octets_empruntes()?.to_vec()))?;
            annexes.push(AnnexeEnregistree { cle, octets });
        }
        if annexes.is_empty() {
            return Err(lecteur.corrompu("balise d'annexes avec une liste vide"));
        }
    }
    if lecteur.restant() != 0 {
        return Err(lecteur.corrompu("octets résiduels en fin de corps"));
    }

    // Vérification de la liste des équipements déduite des changements
    let mut equipements_deduits: Vec<String> = changements
        .iter()
        .map(|c| c.equipement().as_str().to_owned())
        .collect();
    equipements_deduits.sort_unstable();
    equipements_deduits.dedup();

    if equipements_entete != equipements_deduits {
        return Err(lecteur.corrompu("liste des équipements de l'en-tête incohérente"));
    }

    Ok((
        EntreeJournal {
            index,
            terme,
            commit: CommitEnregistre {
                auteur,
                message,
                horodatage,
                changements,
            },
        },
        annexes,
    ))
}

/// Décode uniquement les changements d'un équipement donné depuis une entrée de journal
/// encadrée, en sautant les changements des autres équipements par leur longueur annoncée.
///
/// Si l'équipement n'est pas présent dans l'entrée, rend `Ok(None)`.
///
/// # Erreurs
///
/// Renvoie [`ErreurStockage::Corrompu`] si l'entrée est altérée ou qu'une longueur dépasse les
/// octets restants, [`ErreurStockage::FormatInconnu`] si la version est incompatible, ou
/// [`ErreurStockage::SchemaAbsent`] si le schéma requis pour l'équipement demandé n'est pas fourni.
pub(crate) fn decoder_changements_equipement(
    octets: &[u8],
    equipement_vise: &IdEquipement,
    schemas: &dyn FournisseurSchemas,
) -> Result<Option<Vec<ChangementEnregistre>>, ErreurStockage> {
    let corps = valider_encadrement(octets, TABLE_JOURNAL, "entree")?;
    let mut lecteur = Lecteur::nouveau(corps, TABLE_JOURNAL, "entree".to_owned());

    let index = lecteur.lire_u64()?;
    lecteur.cle = index.to_string();
    let terme = lecteur.lire_u64()?;
    if terme != 0 {
        return Err(lecteur.corrompu(format!("terme Raft non nul ({}) interdit en J1", terme)));
    }

    let _auteur = lecteur.lire_texte()?;
    let _message = lecteur.lire_texte()?;
    let _horodatage = lecteur.lire_u64()?;

    let n_eq = lecteur.lire_u32()? as usize;
    if n_eq > lecteur.restant() {
        return Err(lecteur.corrompu("nombre d'équipements supérieur aux octets restants"));
    }
    for _ in 0..n_eq {
        let _ = lecteur.lire_texte()?;
    }

    let n_ch = lecteur.lire_u32()? as usize;
    if n_ch > lecteur.restant() {
        return Err(lecteur.corrompu("nombre de changements supérieur aux octets restants"));
    }

    let mut resultats = Vec::new();
    for _ in 0..n_ch {
        let tag = lecteur.lire_u8()?;
        match tag {
            0x01 => {
                let eq_txt = lecteur.lire_texte()?;
                let equipement =
                    IdEquipement::nouveau(eq_txt).map_err(|e| lecteur.corrompu(e.to_string()))?;
                let len_bloc = lecteur.lire_u32()? as usize;
                if len_bloc > lecteur.restant() {
                    return Err(
                        lecteur.corrompu("longueur annoncée supérieure aux octets restants")
                    );
                }
                if &equipement == equipement_vise {
                    let (base, empreinte_schema, difference) =
                        lecteur.decoder_bloc_config(schemas, len_bloc)?;
                    resultats.push(ChangementEnregistre::Config {
                        equipement,
                        base,
                        empreinte_schema,
                        difference,
                    });
                } else {
                    lecteur.pos += len_bloc;
                }
            }
            0x02 => {
                let eq_txt = lecteur.lire_texte()?;
                let equipement =
                    IdEquipement::nouveau(eq_txt).map_err(|e| lecteur.corrompu(e.to_string()))?;
                if &equipement == equipement_vise {
                    let fiche = lecteur.lire_option(|l| Ok(l.lire_octets_empruntes()?.to_vec()))?;
                    resultats.push(ChangementEnregistre::Fiche { equipement, fiche });
                } else {
                    let opt = lecteur.lire_u8()?;
                    match opt {
                        0 => {}
                        1 => {
                            let len = lecteur.lire_u32()? as usize;
                            if len > lecteur.restant() {
                                return Err(lecteur
                                    .corrompu("longueur annoncée supérieure aux octets restants"));
                            }
                            lecteur.pos += len;
                        }
                        _ => return Err(lecteur.corrompu("balise d'option invalide")),
                    }
                }
            }
            _ => return Err(lecteur.corrompu("balise de changement inconnue")),
        }
    }

    if lecteur.restant() != 0 {
        if lecteur.lire_u8()? != 0xA1 {
            return Err(lecteur.corrompu("octets résiduels en fin de corps"));
        }
        let n = lecteur.lire_u32()? as usize;
        if n > lecteur.restant() / 5 {
            return Err(lecteur.corrompu("nombre d'annexes supérieur aux octets restants"));
        }
        for _ in 0..n {
            let cle = lecteur.lire_texte()?;
            crate::moteur::valider_cle_annexe(cle).map_err(|e| lecteur.corrompu(e.to_string()))?;
            lecteur.lire_option(|l| l.lire_octets_empruntes().map(|_| ()))?;
        }
    }
    if lecteur.restant() != 0 {
        return Err(lecteur.corrompu("octets résiduels en fin de corps"));
    }

    if resultats.is_empty() {
        Ok(None)
    } else {
        Ok(Some(resultats))
    }
}

/// Lit le résumé d'une entrée de journal (numéro, auteur, heure, message, équipements touchés)
/// **sans schéma** : vérifie l'encadrement et la somme de contrôle, lit l'en-tête de l'entrée et
/// s'arrête avant les changements. Sert à `Magasin::journal`.
///
/// # Erreurs
///
/// [`ErreurStockage::Corrompu`], [`ErreurStockage::FormatInconnu`].
///
/// ```no_run
/// # use nos_store::format::decoder_resume;
/// # fn exemple(octets: &[u8]) -> Result<(), nos_store::erreurs::ErreurStockage> {
/// let resume = decoder_resume(octets)?;
/// println!("{} par {}", resume.numero, resume.auteur);
/// # Ok(()) }
/// ```
pub fn decoder_resume(octets: &[u8]) -> Result<ResumeCommit, ErreurStockage> {
    let corps = valider_encadrement(octets, TABLE_JOURNAL, "resume")?;
    let mut lecteur = Lecteur::nouveau(corps, TABLE_JOURNAL, "resume".to_owned());

    let index = lecteur.lire_u64()?;
    lecteur.cle = index.to_string();
    let terme = lecteur.lire_u64()?;
    if terme != 0 {
        return Err(lecteur.corrompu(format!("terme Raft non nul ({}) interdit en J1", terme)));
    }

    let auteur = lecteur.lire_texte()?.to_owned();
    let message = lecteur.lire_texte()?.to_owned();
    let horodatage = Horodatage(lecteur.lire_u64()?);

    let n_eq = lecteur.lire_u32()? as usize;
    if n_eq > lecteur.restant() {
        return Err(lecteur.corrompu("nombre d'équipements supérieur aux octets restants"));
    }
    let mut equipements = Vec::with_capacity(n_eq);
    for _ in 0..n_eq {
        let eq_txt = lecteur.lire_texte()?;
        equipements
            .push(IdEquipement::nouveau(eq_txt).map_err(|e| lecteur.corrompu(e.to_string()))?);
    }

    Ok(ResumeCommit {
        numero: NumeroCommit(index),
        auteur,
        horodatage,
        message,
        equipements,
    })
}

/// Encode un arbre de données (corps seul, sans encadrement) : liste des nœuds dans l'ordre de
/// `ArbreDonnees::parcourir`, chacun avec son chemin et, pour une feuille, sa valeur canonique
/// (proposition §4.5). Mêmes arbres (au sens de `==`), mêmes octets.
///
/// # Erreurs
///
/// [`ErreurStockage::EspaceInsuffisant`] si le nombre de nœuds, un chemin ou une valeur dépasse
/// `u32::MAX` (même règle de taille que [`encoder_entree`]).
///
/// ```no_run
/// # use nos_data::arbre::ArbreDonnees;
/// # use nos_store::format::encoder_arbre;
/// # fn exemple(arbre: &ArbreDonnees) -> Result<(), nos_store::erreurs::ErreurStockage> {
/// let octets = encoder_arbre(arbre)?;
/// # let _ = octets;
/// # Ok(()) }
/// ```
pub fn encoder_arbre(arbre: &ArbreDonnees) -> Result<Vec<u8>, ErreurStockage> {
    let mut buf = Vec::with_capacity(arbre.taille().saturating_mul(48).saturating_add(4));
    ecrire_u32(&mut buf, 0);
    let mut chemin = String::with_capacity(128);
    let mut compteur = 0u64;
    for racine in arbre.racines() {
        encoder_noeuds_vue(racine, None, &mut chemin, &mut buf, &mut compteur)?;
    }

    if compteur > u32::MAX as u64 {
        return Err(ErreurStockage::EspaceInsuffisant {
            message: "arbre contenant plus de u32::MAX nœuds".to_owned(),
        });
    }

    let octets_nb = (compteur as u32).to_le_bytes();
    if let Some(tranche) = buf.get_mut(0..4) {
        tranche.copy_from_slice(&octets_nb);
    }
    Ok(buf)
}

/// Décode un arbre écrit par [`encoder_arbre`] dans le contexte `schema`. Propriété :
/// `decoder_arbre(&encoder_arbre(&a), &schema)? == a` (égalité sémantique de `nos-data`, I6).
///
/// # Erreurs
///
/// [`ErreurStockage::Corrompu`] (octets mal formés), [`ErreurStockage::Donnees`] (chemin ou valeur
/// que `schema` refuse).
///
/// ```no_run
/// # use std::sync::Arc;
/// # use nos_store::format::decoder_arbre;
/// # use nos_yang::contexte::ContexteYang;
/// # fn exemple(octets: &[u8], schema: &Arc<ContexteYang>) -> Result<(), nos_store::erreurs::ErreurStockage> {
/// let arbre = decoder_arbre(octets, schema)?;
/// # let _ = arbre;
/// # Ok(()) }
/// ```
pub fn decoder_arbre(
    octets: &[u8],
    schema: &Arc<ContexteYang>,
) -> Result<ArbreDonnees, ErreurStockage> {
    let mut lecteur = Lecteur::nouveau(octets, "arbre", String::new());
    let count = lecteur.lire_u32()? as usize;
    if count > lecteur.restant() {
        return Err(lecteur.corrompu("nombre de nœuds supérieur aux octets restants"));
    }

    let mut arbre = ArbreDonnees::nouveau(Arc::clone(schema));
    arbre.reserver(count.min(lecteur.restant() / 8));
    let mut constructeur = arbre.constructeur();
    for _ in 0..count {
        let chem_txt = lecteur.lire_texte()?;
        let val_opt = lecteur.lire_option(|l| l.lire_texte())?;
        constructeur
            .inserer(chem_txt, val_opt)
            .map_err(ErreurStockage::Donnees)?;
    }

    if lecteur.restant() != 0 {
        return Err(lecteur.corrompu("octets résiduels en fin d'arbre"));
    }

    Ok(arbre)
}

/// Encode un enregistrement de config (valeur des tables `configs`, et instantanés de `versions`) :
/// encadrement `version u16 | longueur u32 | corps | CRC-32 u32` où le corps est
/// `version de la config u64 | empreinte (étiquette texte + 32 octets) | arbre (encoder_arbre)`.
///
/// # Erreurs
///
/// [`ErreurStockage::EspaceInsuffisant`] si le corps `L` (sans les 10 octets d'encadrement) dépasse
/// `u32::MAX` (`L = u32::MAX` accepté, `u32::MAX + 1` refusé), comme [`encoder_entree`]. La même
/// borne vaut pour les instantanés de la table `versions`.
///
/// ```no_run
/// # use nos_data::arbre::ArbreDonnees;
/// # use nos_store::format::encoder_config;
/// # use nos_store::moteur::NumeroCommit;
/// # use nos_yang::contexte::EmpreinteSchema;
/// # fn exemple(arbre: &ArbreDonnees, empreinte: EmpreinteSchema) -> Result<(), nos_store::erreurs::ErreurStockage> {
/// let octets = encoder_config(NumeroCommit(3), empreinte, arbre)?;
/// # let _ = octets;
/// # Ok(()) }
/// ```
pub fn encoder_config(
    version: NumeroCommit,
    empreinte: EmpreinteSchema,
    arbre: &ArbreDonnees,
) -> Result<Vec<u8>, ErreurStockage> {
    let mut corps = Vec::new();
    ecrire_u64(&mut corps, version.0);
    ecrire_texte(&mut corps, ETIQUETTE_EMPREINTE)?;
    corps.extend_from_slice(&empreinte.octets());

    let arbre_octets = encoder_arbre(arbre)?;
    corps.extend_from_slice(&arbre_octets);

    encadrer_corps(&corps)
}

/// Décode un enregistrement de config écrit par [`encoder_config`] dans le contexte `schema`.
///
/// # Erreurs
///
/// [`ErreurStockage::SchemaIncompatible`] si l'empreinte lue n'est pas celle de `schema` ;
/// [`ErreurStockage::Corrompu`] ; [`ErreurStockage::FormatInconnu`] ; [`ErreurStockage::Donnees`].
///
/// ```no_run
/// # use std::sync::Arc;
/// # use nos_store::format::decoder_config;
/// # use nos_store::moteur::IdEquipement;
/// # use nos_yang::contexte::ContexteYang;
/// # fn exemple(octets: &[u8], schema: &Arc<ContexteYang>) -> Result<(), nos_store::erreurs::ErreurStockage> {
/// let config = decoder_config(&IdEquipement::nouveau("pe1")?, octets, schema)?;
/// # let _ = config;
/// # Ok(()) }
/// ```
pub fn decoder_config(
    equipement: &IdEquipement,
    octets: &[u8],
    schema: &Arc<ContexteYang>,
) -> Result<ConfigStockee, ErreurStockage> {
    let corps = valider_encadrement(octets, TABLE_CONFIGS, equipement.as_str())?;
    let mut lecteur = Lecteur::nouveau(corps, TABLE_CONFIGS, equipement.as_str().to_owned());

    let version = NumeroCommit(lecteur.lire_u64()?);
    let etiquette = lecteur.lire_texte()?;
    if etiquette != ETIQUETTE_EMPREINTE {
        return Err(lecteur.corrompu("étiquette d'empreinte inconnue"));
    }

    if lecteur.restant() < 32 {
        return Err(lecteur.corrompu("empreinte tronquée"));
    }
    let mut emp_bytes = [0u8; 32];
    emp_bytes.copy_from_slice(&lecteur.octets[lecteur.pos..lecteur.pos + 32]);
    lecteur.pos += 32;
    let empreinte_enregistree = EmpreinteSchema::depuis_octets(emp_bytes);

    if empreinte_enregistree != schema.empreinte() {
        return Err(ErreurStockage::SchemaIncompatible {
            equipement: equipement.clone(),
            enregistree: empreinte_enregistree,
            demandee: schema.empreinte(),
        });
    }

    let arbre_octets = &lecteur.octets[lecteur.pos..];
    let arbre = decoder_arbre(arbre_octets, schema)?;

    Ok(ConfigStockee {
        arbre,
        version,
        empreinte_schema: empreinte_enregistree,
    })
}

/// État courant calculé en mémoire par l'application d'entrées de journal : la « machine à états »
/// déterministe que Raft rejouera (invariant S1).
///
/// ```no_run
/// # use nos_store::format::{EntreeJournal, EtatApplique, FournisseurSchemas};
/// # fn exemple(entrees: &[EntreeJournal], schemas: &dyn FournisseurSchemas) -> Result<(), nos_store::erreurs::ErreurStockage> {
/// let mut etat = EtatApplique::vide();
/// for entree in entrees {
///     etat.appliquer(entree, schemas)?;
/// }
/// println!("{} fiches", etat.fiches().len());
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, Default)]
pub struct EtatApplique {
    configs: BTreeMap<IdEquipement, ConfigStockee>,
    fiches: BTreeMap<IdEquipement, Vec<u8>>,
    annexes: BTreeMap<String, Vec<u8>>,
    dernier_index: u64,
}

impl EtatApplique {
    /// État vide (aucun commit appliqué).
    ///
    /// ```no_run
    /// # use nos_store::format::EtatApplique;
    /// let etat = EtatApplique::vide();
    /// # let _ = etat;
    /// ```
    pub fn vide() -> EtatApplique {
        EtatApplique::default()
    }

    /// Applique une entrée. Règles (identiques pour l'écriture d'un commit et pour le rejeu) :
    /// l'index doit être le dernier index + 1 ; les changements s'appliquent dans l'ordre ;
    /// `Fiche` enregistre ou retire la fiche (retirer la fiche retire la config) ; `Config`
    /// exige une fiche, compare `base` à la version courante, exige la même empreinte de schéma
    /// que la config courante, applique la différence avec `nos_data::diff::appliquer` et donne à
    /// la config la version `index`. Atomique : en cas d'erreur, l'état est inchangé.
    ///
    /// # Erreurs
    ///
    /// [`ErreurStockage::Corrompu`] (index non consécutif, base qui ne correspond pas : le journal
    /// est incohérent), [`ErreurStockage::EquipementInconnu`], [`ErreurStockage::SchemaAbsent`],
    /// [`ErreurStockage::SchemaIncompatible`], [`ErreurStockage::Donnees`].
    ///
    /// ```no_run
    /// # use nos_store::format::{EntreeJournal, EtatApplique, FournisseurSchemas};
    /// # fn exemple(etat: &mut EtatApplique, entree: &EntreeJournal, schemas: &dyn FournisseurSchemas) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// etat.appliquer(entree, schemas)?;
    /// # Ok(()) }
    /// ```
    pub fn appliquer(
        &mut self,
        entree: &EntreeJournal,
        schemas: &dyn FournisseurSchemas,
    ) -> Result<(), ErreurStockage> {
        if entree.index != self.dernier_index + 1 {
            return Err(ErreurStockage::Corrompu {
                table: TABLE_JOURNAL.to_owned(),
                cle: entree.index.to_string(),
                raison: format!(
                    "index {} inattendu (attendu {})",
                    entree.index,
                    self.dernier_index + 1
                ),
            });
        }

        let mut configs = self.configs.clone();
        let mut fiches = self.fiches.clone();

        for ch in &entree.commit.changements {
            match ch {
                ChangementEnregistre::Fiche { equipement, fiche } => match fiche {
                    Some(octets) => {
                        fiches.insert(equipement.clone(), octets.clone());
                    }
                    None => {
                        fiches.remove(equipement);
                        configs.remove(equipement);
                    }
                },
                ChangementEnregistre::Config {
                    equipement,
                    base,
                    empreinte_schema,
                    difference,
                } => {
                    if !fiches.contains_key(equipement) {
                        return Err(ErreurStockage::EquipementInconnu {
                            equipement: equipement.clone(),
                        });
                    }

                    let actuelle = configs.get(equipement).map(|c| c.version);
                    if *base != actuelle {
                        return Err(ErreurStockage::BaseObsolete {
                            equipement: equipement.clone(),
                            attendue: *base,
                            actuelle,
                        });
                    }

                    let schema =
                        schemas
                            .schema(*empreinte_schema)
                            .ok_or(ErreurStockage::SchemaAbsent {
                                empreinte: *empreinte_schema,
                            })?;

                    if let Some(config) = configs.get_mut(equipement) {
                        if config.empreinte_schema != *empreinte_schema {
                            return Err(ErreurStockage::SchemaIncompatible {
                                equipement: equipement.clone(),
                                enregistree: config.empreinte_schema,
                                demandee: *empreinte_schema,
                            });
                        }
                        if !difference.est_vide() {
                            nos_data::diff::appliquer(&mut config.arbre, difference)
                                .map_err(ErreurStockage::Donnees)?;
                        }
                        config.version = NumeroCommit(entree.index);
                    } else {
                        let mut arbre = ArbreDonnees::nouveau(schema);
                        if !difference.est_vide() {
                            nos_data::diff::appliquer(&mut arbre, difference)
                                .map_err(ErreurStockage::Donnees)?;
                        }
                        configs.insert(
                            equipement.clone(),
                            ConfigStockee {
                                arbre,
                                version: NumeroCommit(entree.index),
                                empreinte_schema: *empreinte_schema,
                            },
                        );
                    }
                }
            }
        }

        self.configs = configs;
        self.fiches = fiches;
        self.dernier_index = entree.index;
        Ok(())
    }

    /// Les configs courantes, par équipement.
    ///
    /// ```no_run
    /// # use nos_store::format::EtatApplique;
    /// # fn exemple(etat: &EtatApplique) {
    /// for (id, config) in etat.configs() {
    ///     println!("{id} : version {}", config.version);
    /// }
    /// # }
    /// ```
    pub fn configs(&self) -> &BTreeMap<IdEquipement, ConfigStockee> {
        &self.configs
    }

    /// Les fiches courantes, par équipement.
    ///
    /// ```no_run
    /// # use nos_store::format::EtatApplique;
    /// # fn exemple(etat: &EtatApplique) {
    /// println!("{} fiches", etat.fiches().len());
    /// # }
    /// ```
    pub fn fiches(&self) -> &BTreeMap<IdEquipement, Vec<u8>> {
        &self.fiches
    }

    /// Comme [`EtatApplique::appliquer`], plus les annexes de l'entrée : écritures et retraits
    /// s'appliquent dans l'ordre, en même temps que les changements d'équipement (atomique : en cas
    /// d'erreur, l'état, annexes comprises, est inchangé). [`EtatApplique::appliquer`] seul
    /// n'applique aucune annexe.
    ///
    /// ```no_run
    /// # use nos_store::format::{AnnexeEnregistree, EntreeJournal, EtatApplique, FournisseurSchemas};
    /// # fn exemple(etat: &mut EtatApplique, e: &EntreeJournal, a: &[AnnexeEnregistree], s: &dyn FournisseurSchemas) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// etat.appliquer_avec_annexes(e, a, s)?;
    /// # Ok(()) }
    /// ```
    pub fn appliquer_avec_annexes(
        &mut self,
        entree: &EntreeJournal,
        annexes: &[AnnexeEnregistree],
        schemas: &dyn FournisseurSchemas,
    ) -> Result<(), ErreurStockage> {
        let mut suivant = self.clone();
        suivant.appliquer(entree, schemas)?;
        for annexe in annexes {
            crate::moteur::valider_cle_annexe(&annexe.cle).map_err(|e| {
                ErreurStockage::Corrompu {
                    table: TABLE_JOURNAL.to_owned(),
                    cle: entree.index.to_string(),
                    raison: e.to_string(),
                }
            })?;
            match &annexe.octets {
                Some(octets) => {
                    suivant.annexes.insert(annexe.cle.clone(), octets.clone());
                }
                None => {
                    suivant.annexes.remove(&annexe.cle);
                }
            }
        }
        *self = suivant;
        Ok(())
    }

    /// Les annexes courantes, par clé (vide tant qu'aucune entrée avec annexe n'a été appliquée).
    ///
    /// ```no_run
    /// # use nos_store::format::EtatApplique;
    /// # fn exemple(etat: &EtatApplique) {
    /// let _n = etat.annexes().len();
    /// # }
    /// ```
    pub fn annexes(&self) -> &BTreeMap<String, Vec<u8>> {
        &self.annexes
    }

    /// Index du dernier commit appliqué (0 si aucun).
    ///
    /// ```no_run
    /// # use nos_store::format::EtatApplique;
    /// # fn exemple(etat: &EtatApplique) {
    /// let _n = etat.dernier_index();
    /// # }
    /// ```
    pub fn dernier_index(&self) -> u64 {
        self.dernier_index
    }
}

/// Comme [`encoder_entree`], plus les annexes du commit.
///
/// Sans annexe (`annexes` vide), le résultat est **octet pour octet** celui de [`encoder_entree`]
/// (une entrée de J1 garde ses octets). Avec annexes : une balise de fin de corps nouvelle (la
/// suivante libre), le nombre d'annexes, puis pour chacune, dans l'ordre, sa clé et ses octets
/// (retrait codé à part), avant la somme de contrôle. Un programme de J1 qui lirait ces octets les
/// refuse ([`ErreurStockage::Corrompu`], octets résiduels en fin de corps). La liste `equipements`
/// de l'en-tête ne compte pas les annexes.
///
/// # Erreurs
///
/// Celles de [`encoder_entree`], plus [`ErreurStockage::IdentifiantInvalide`] (clé refusée par
/// `valider_cle_annexe`) et [`ErreurStockage::EspaceInsuffisant`] (annexe de plus de `u32::MAX`
/// octets).
///
/// ```no_run
/// # use nos_store::format::{encoder_entree_avec_annexes, AnnexeEnregistree, EntreeJournal};
/// # fn exemple(e: &EntreeJournal, a: &[AnnexeEnregistree]) -> Result<(), nos_store::erreurs::ErreurStockage> {
/// let octets = encoder_entree_avec_annexes(e, a)?;
/// # let _ = octets;
/// # Ok(()) }
/// ```
pub fn encoder_entree_avec_annexes(
    entree: &EntreeJournal,
    annexes: &[AnnexeEnregistree],
) -> Result<Vec<u8>, ErreurStockage> {
    encoder_entree_interne(entree, annexes)
}

/// Comme [`decoder_entree`], plus les annexes. Lit aussi une entrée de J1 (liste d'annexes vide).
/// [`decoder_entree`] **refuse** (`Corrompu`) une entrée qui porte des annexes : tout lecteur de
/// journal de ce crate (`detail_commit`, `journal`, `lire_version`...) doit passer par cette
/// fonction, sans quoi un commit avec annexe deviendrait illisible.
///
/// # Erreurs
///
/// Celles de [`decoder_entree`] ; [`ErreurStockage::Corrompu`] pour une annexe tronquée, une clé
/// refusée ou une balise inconnue.
///
/// ```no_run
/// # use nos_store::format::{decoder_entree_avec_annexes, FournisseurSchemas};
/// # fn exemple(octets: &[u8], schemas: &dyn FournisseurSchemas) -> Result<(), nos_store::erreurs::ErreurStockage> {
/// let (entree, annexes) = decoder_entree_avec_annexes(octets, schemas)?;
/// # let _ = (entree, annexes);
/// # Ok(()) }
/// ```
pub fn decoder_entree_avec_annexes(
    octets: &[u8],
    schemas: &dyn FournisseurSchemas,
) -> Result<(EntreeJournal, Vec<AnnexeEnregistree>), ErreurStockage> {
    decoder_entree_interne(octets, schemas, true)
}

impl Magasin {
    /// Annexes écrites par le commit `numero`, dans l'ordre du commit (`None` si ce commit n'existe
    /// pas ; liste vide si le commit n'a pas d'annexe). Les annexes n'apparaissent pas dans
    /// `detail_commit` (voir [`AnnexeEnregistree`]).
    ///
    /// # Erreurs
    ///
    /// Celles de [`decoder_entree_avec_annexes`].
    ///
    /// ```no_run
    /// # use nos_store::format::FournisseurSchemas;
    /// # use nos_store::moteur::{Magasin, NumeroCommit};
    /// # fn exemple(m: &Magasin, schemas: &dyn FournisseurSchemas) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let annexes = m.annexes_du_commit(NumeroCommit(3), schemas)?;
    /// # let _ = annexes;
    /// # Ok(()) }
    /// ```
    pub fn annexes_du_commit(
        &self,
        numero: NumeroCommit,
        schemas: &dyn FournisseurSchemas,
    ) -> Result<Option<Vec<AnnexeEnregistree>>, ErreurStockage> {
        if numero.0 == 0 {
            return Ok(None);
        }
        let vue = self.lecture()?;
        let table = vue
            .transaction_lecture()
            .open_table(crate::moteur::TABLE_JOURNAL)
            .map_err(|e| ErreurStockage::Corrompu {
                table: TABLE_JOURNAL.to_owned(),
                cle: numero.to_string(),
                raison: e.to_string(),
            })?;
        let Some(valeur) = table.get(numero.0).map_err(|e| ErreurStockage::Corrompu {
            table: TABLE_JOURNAL.to_owned(),
            cle: numero.to_string(),
            raison: e.to_string(),
        })?
        else {
            return Ok(None);
        };
        let (entree, annexes) = decoder_entree_avec_annexes(valeur.value(), schemas)?;
        if entree.index != numero.0 {
            return Err(ErreurStockage::Corrompu {
                table: TABLE_JOURNAL.to_owned(),
                cle: numero.to_string(),
                raison: format!("index d'entrée {} incohérent", entree.index),
            });
        }
        Ok(Some(annexes))
    }

    /// Vérifie l'invariant **S1** : rejoue tout le journal depuis un état vide
    /// ([`EtatApplique`]) et compare le résultat à l'état stocké (tables `configs`, `fiches`,
    /// `versions`, `meta`). Lecture seule ; travaille sur un instantané ; sert aussi de base à la
    /// reconstruction par Raft (J8).
    ///
    /// # Erreurs
    ///
    /// [`ErreurStockage::Corrompu`] au premier écart (la table et la clé sont dans l'erreur),
    /// [`ErreurStockage::SchemaAbsent`] si `schemas` ne connaît pas une empreinte du journal,
    /// ainsi que les erreurs de décodage de [`decoder_entree`].
    ///
    /// ```no_run
    /// # use nos_store::format::FournisseurSchemas;
    /// # use nos_store::moteur::Magasin;
    /// # fn exemple(magasin: &Magasin, schemas: &dyn FournisseurSchemas) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// magasin.reconstruire_depuis_journal(schemas)?;
    /// # Ok(()) }
    /// ```
    pub fn reconstruire_depuis_journal(
        &self,
        schemas: &dyn FournisseurSchemas,
    ) -> Result<(), ErreurStockage> {
        self.reconstruire_depuis_journal_interne(schemas)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // exigence: BRIEF-TECH-8
    #[test]
    fn test_entiers_et_longueurs_aux_bornes() {
        let mut buf = Vec::new();
        ecrire_u8(&mut buf, 0);
        ecrire_u8(&mut buf, 1);
        ecrire_u8(&mut buf, u8::MAX);

        ecrire_u16(&mut buf, 0);
        ecrire_u16(&mut buf, 1);
        ecrire_u16(&mut buf, u16::MAX);

        ecrire_u32(&mut buf, 0);
        ecrire_u32(&mut buf, 1);
        ecrire_u32(&mut buf, u32::MAX);

        ecrire_u64(&mut buf, 0);
        ecrire_u64(&mut buf, 1);
        ecrire_u64(&mut buf, u64::MAX);

        let mut lecteur = Lecteur::nouveau(&buf, "test", "bornes".to_owned());
        assert_eq!(lecteur.lire_u8().unwrap(), 0);
        assert_eq!(lecteur.lire_u8().unwrap(), 1);
        assert_eq!(lecteur.lire_u8().unwrap(), u8::MAX);

        assert_eq!(lecteur.lire_u16().unwrap(), 0);
        assert_eq!(lecteur.lire_u16().unwrap(), 1);
        assert_eq!(lecteur.lire_u16().unwrap(), u16::MAX);

        assert_eq!(lecteur.lire_u32().unwrap(), 0);
        assert_eq!(lecteur.lire_u32().unwrap(), 1);
        assert_eq!(lecteur.lire_u32().unwrap(), u32::MAX);

        assert_eq!(lecteur.lire_u64().unwrap(), 0);
        assert_eq!(lecteur.lire_u64().unwrap(), 1);
        assert_eq!(lecteur.lire_u64().unwrap(), u64::MAX);
        assert_eq!(lecteur.restant(), 0);
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn test_decodage_longueur_trop_grande_sans_allocation() {
        let mut octets = Vec::new();
        // Annonce u32::MAX octets mais fournit seulement 4 octets
        octets.extend_from_slice(&u32::MAX.to_le_bytes());
        octets.extend_from_slice(&[1, 2, 3, 4]);

        let mut lecteur = Lecteur::nouveau(&octets, "test", "grand".to_owned());
        let err = lecteur.lire_octets_empruntes().unwrap_err();
        assert!(matches!(err, ErreurStockage::Corrompu { .. }));
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn test_ordre_tri_cles_encodage_deterministe() {
        let e1 = EntreeJournal {
            index: 1,
            terme: 0,
            commit: CommitEnregistre {
                auteur: "alice".to_owned(),
                message: "msg".to_owned(),
                horodatage: Horodatage(100),
                changements: vec![
                    ChangementEnregistre::Fiche {
                        equipement: IdEquipement::nouveau("r2").unwrap(),
                        fiche: Some(vec![2]),
                    },
                    ChangementEnregistre::Fiche {
                        equipement: IdEquipement::nouveau("r1").unwrap(),
                        fiche: Some(vec![1]),
                    },
                ],
            },
        };

        let octets = encoder_entree(&e1).unwrap();
        let resume = decoder_resume(&octets).unwrap();
        // L'en-tête doit avoir les équipements triés : r1 puis r2
        assert_eq!(
            resume.equipements,
            vec![
                IdEquipement::nouveau("r1").unwrap(),
                IdEquipement::nouveau("r2").unwrap()
            ]
        );
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn test_crc32_valeurs_connues() {
        assert_eq!(somme_controle(b"123456789"), 0xCBF4_3926);
        assert_eq!(somme_controle(b"a"), 0xE8B7_BE43);
        assert_eq!(somme_controle(b""), 0);
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn test_option_et_positions_encodage() {
        let mut buf = Vec::new();
        let pos1 = Position::Premier;
        let pos2 = Position::Dernier;
        let pos3 = Position::Avant(Predicat::Valeur("v".to_owned()));
        let pos4 = Position::Apres(Predicat::Cles(vec![("k".to_owned(), "1".to_owned())]));

        ecrire_position(&mut buf, &pos1).unwrap();
        ecrire_position(&mut buf, &pos2).unwrap();
        ecrire_position(&mut buf, &pos3).unwrap();
        ecrire_position(&mut buf, &pos4).unwrap();

        let mut lecteur = Lecteur::nouveau(&buf, "test", "pos".to_owned());
        assert_eq!(lecteur.lire_position().unwrap(), pos1);
        assert_eq!(lecteur.lire_position().unwrap(), pos2);
        assert_eq!(lecteur.lire_position().unwrap(), pos3);
        assert_eq!(lecteur.lire_position().unwrap(), pos4);
        assert_eq!(lecteur.restant(), 0);
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn test_arbre_et_config_encodage_decodage_et_corruptions() {
        use nos_yang::contexte::{ConstructeurContexte, FormatSource};
        let yang = r#"module test-mod {
            yang-version 1.1;
            namespace "urn:test:mod";
            prefix tm;
            container c {
                presence "oui";
                leaf h { type string; }
            }
        }"#;
        let c = ConstructeurContexte::nouveau()
            .ajouter_module_texte(yang, FormatSource::Yang)
            .unwrap()
            .compiler()
            .unwrap();
        let ctx = Arc::new(c);

        let mut arbre = ArbreDonnees::nouveau(ctx.clone());
        let chemin_c = CheminDonnees::analyser("/test-mod:c").unwrap();
        arbre.creer(&chemin_c).unwrap();
        let chemin_h = CheminDonnees::analyser("/test-mod:c/h").unwrap();
        arbre.definir_texte(&chemin_h, "valeur").unwrap();

        let octets = encoder_arbre(&arbre).unwrap();
        let dec = decoder_arbre(&octets, &ctx).unwrap();
        assert_eq!(arbre, dec);

        let eq = IdEquipement::nouveau("r1").unwrap();
        let octets_cfg = encoder_config(NumeroCommit(42), ctx.empreinte(), &arbre).unwrap();
        let cfg = decoder_config(&eq, &octets_cfg, &ctx).unwrap();
        assert_eq!(cfg.version, NumeroCommit(42));
        assert_eq!(cfg.arbre, arbre);
        assert_eq!(cfg.empreinte_schema, ctx.empreinte());

        // Erreur si tronqué
        assert!(decoder_config(&eq, &octets_cfg[..5], &ctx).is_err());

        // Erreur si CRC altéré
        let mut bad = octets_cfg.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0xFF;
        assert!(decoder_config(&eq, &bad, &ctx).is_err());

        // Erreur si version inconnue
        let mut bad_ver = octets_cfg.clone();
        bad_ver[0] = 99;
        bad_ver[1] = 0;
        let err = decoder_config(&eq, &bad_ver, &ctx).unwrap_err();
        assert!(matches!(
            err,
            ErreurStockage::FormatInconnu {
                trouvee: 99,
                attendue: VERSION_FORMAT
            }
        ));
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn test_entree_fiche_et_etat_applique() {
        let eq = IdEquipement::nouveau("r1").unwrap();
        let e = EntreeJournal {
            index: 1,
            terme: 0,
            commit: CommitEnregistre {
                auteur: "alice".to_owned(),
                message: "fiche r1".to_owned(),
                horodatage: Horodatage(100),
                changements: vec![ChangementEnregistre::Fiche {
                    equipement: eq.clone(),
                    fiche: Some(b"fiche".to_vec()),
                }],
            },
        };
        let octets = encoder_entree(&e).unwrap();
        let resume = decoder_resume(&octets).unwrap();
        assert_eq!(resume.numero, NumeroCommit(1));
        assert_eq!(resume.equipements, vec![eq.clone()]);

        struct VideFournisseur;
        impl FournisseurSchemas for VideFournisseur {
            fn schema(&self, _empreinte: EmpreinteSchema) -> Option<Arc<ContexteYang>> {
                None
            }
        }

        let e_lue = decoder_entree(&octets, &VideFournisseur).unwrap();
        assert_eq!(e_lue.index, 1);

        let mut etat = EtatApplique::vide();
        etat.appliquer(&e_lue, &VideFournisseur).unwrap();
        assert_eq!(etat.dernier_index(), 1);
        assert_eq!(etat.fiches().get(&eq).unwrap(), b"fiche");

        // Retrait de fiche
        let e2 = EntreeJournal {
            index: 2,
            terme: 0,
            commit: CommitEnregistre {
                auteur: "bob".to_owned(),
                message: "retire r1".to_owned(),
                horodatage: Horodatage(200),
                changements: vec![ChangementEnregistre::Fiche {
                    equipement: eq.clone(),
                    fiche: None,
                }],
            },
        };
        etat.appliquer(&e2, &VideFournisseur).unwrap();
        assert_eq!(etat.dernier_index(), 2);
        assert!(etat.fiches().is_empty());
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn test_champ_octets_longueurs_0_et_1() {
        let mut buf = Vec::new();
        ecrire_octets(&mut buf, b"").unwrap();
        ecrire_octets(&mut buf, b"a").unwrap();

        let mut lecteur = Lecteur::nouveau(&buf, "test", "octets".to_owned());
        let o0 = lecteur.lire_octets_empruntes().unwrap();
        assert_eq!(o0, b"");
        let o1 = lecteur.lire_octets_empruntes().unwrap();
        assert_eq!(o1, b"a");
        assert_eq!(lecteur.restant(), 0);
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn test_deux_ordres_insertion_memes_octets() {
        use nos_yang::contexte::{ConstructeurContexte, FormatSource};
        let yang = r#"module test-ordre {
            yang-version 1.1;
            namespace "urn:test:ordre";
            prefix to;
            container root {
                presence "root";
                leaf a { type string; }
                leaf b { type string; }
            }
        }"#;
        let ctx = Arc::new(
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(yang, FormatSource::Yang)
                .unwrap()
                .compiler()
                .unwrap(),
        );

        let mut a1 = ArbreDonnees::nouveau(ctx.clone());
        let p_root = CheminDonnees::analyser("/test-ordre:root").unwrap();
        let p_a = CheminDonnees::analyser("/test-ordre:root/a").unwrap();
        let p_b = CheminDonnees::analyser("/test-ordre:root/b").unwrap();

        a1.creer(&p_root).unwrap();
        a1.definir_texte(&p_b, "val_b").unwrap();
        a1.definir_texte(&p_a, "val_a").unwrap();

        let mut a2 = ArbreDonnees::nouveau(ctx.clone());
        a2.creer(&p_root).unwrap();
        a2.definir_texte(&p_a, "val_a").unwrap();
        a2.definir_texte(&p_b, "val_b").unwrap();

        let octets1 = encoder_arbre(&a1).unwrap();
        let octets2 = encoder_arbre(&a2).unwrap();
        assert_eq!(octets1, octets2);
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn test_decodage_id_equipement_invalide_donne_corrompu() {
        let mut corps = Vec::new();
        ecrire_u64(&mut corps, 1);
        ecrire_u64(&mut corps, 0);
        ecrire_texte(&mut corps, "alice").unwrap();
        ecrire_texte(&mut corps, "msg").unwrap();
        ecrire_u64(&mut corps, 100);
        ecrire_u32(&mut corps, 1);
        ecrire_texte(&mut corps, "bad/id").unwrap();

        let mut encadre = Vec::new();
        ecrire_u16(&mut encadre, VERSION_FORMAT);
        ecrire_u32(&mut encadre, corps.len() as u32);
        encadre.extend_from_slice(&corps);
        let crc = somme_controle(&encadre);
        ecrire_u32(&mut encadre, crc);

        let err = decoder_resume(&encadre).unwrap_err();
        assert!(matches!(err, ErreurStockage::Corrompu { .. }));
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn test_decoder_changements_equipement_deux_schemas_differents() {
        use nos_yang::contexte::{ConstructeurContexte, FormatSource};

        // Schéma 1 pour l'équipement eq1
        let yang1 = r#"module test-mod1 {
            yang-version 1.1;
            namespace "urn:test:mod1";
            prefix m1;
            container cont1 {
                presence "c1";
                leaf desc { type string; }
            }
        }"#;
        let ctx1 = Arc::new(
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(yang1, FormatSource::Yang)
                .unwrap()
                .compiler()
                .unwrap(),
        );

        // Schéma 2 pour l'équipement eq2 (incompatible et différent de schéma 1)
        let yang2 = r#"module test-mod2 {
            yang-version 1.1;
            namespace "urn:test:mod2";
            prefix m2;
            container cont2 {
                presence "c2";
                leaf info { type string; }
            }
        }"#;
        let ctx2 = Arc::new(
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(yang2, FormatSource::Yang)
                .unwrap()
                .compiler()
                .unwrap(),
        );

        assert_ne!(ctx1.empreinte(), ctx2.empreinte());

        // Fournisseur qui ne connaît qu'un schéma donné
        struct FournisseurSeul(Arc<ContexteYang>);
        impl FournisseurSchemas for FournisseurSeul {
            fn schema(&self, empreinte: EmpreinteSchema) -> Option<Arc<ContexteYang>> {
                if self.0.empreinte() == empreinte {
                    Some(Arc::clone(&self.0))
                } else {
                    None
                }
            }
        }

        let f1 = FournisseurSeul(Arc::clone(&ctx1));
        let f2 = FournisseurSeul(Arc::clone(&ctx2));

        let eq1 = IdEquipement::nouveau("eq1").unwrap();
        let eq2 = IdEquipement::nouveau("eq2").unwrap();
        let eq3 = IdEquipement::nouveau("eq3").unwrap();

        let mut a1_avant = ArbreDonnees::nouveau(Arc::clone(&ctx1));
        let mut a1_apres = ArbreDonnees::nouveau(Arc::clone(&ctx1));
        let p1_cont = CheminDonnees::analyser("/test-mod1:cont1").unwrap();
        let p1_desc = CheminDonnees::analyser("/test-mod1:cont1/desc").unwrap();
        a1_avant.creer(&p1_cont).unwrap();
        a1_apres.creer(&p1_cont).unwrap();
        a1_apres.definir_texte(&p1_desc, "valeur1").unwrap();
        let diff1 = nos_data::diff::diff(&a1_avant, &a1_apres).unwrap();

        let mut a2_avant = ArbreDonnees::nouveau(Arc::clone(&ctx2));
        let mut a2_apres = ArbreDonnees::nouveau(Arc::clone(&ctx2));
        let p2_cont = CheminDonnees::analyser("/test-mod2:cont2").unwrap();
        let p2_info = CheminDonnees::analyser("/test-mod2:cont2/info").unwrap();
        a2_avant.creer(&p2_cont).unwrap();
        a2_apres.creer(&p2_cont).unwrap();
        a2_apres.definir_texte(&p2_info, "valeur2").unwrap();
        let diff2 = nos_data::diff::diff(&a2_avant, &a2_apres).unwrap();

        let entree = EntreeJournal {
            index: 1,
            terme: 0,
            commit: CommitEnregistre {
                auteur: "bob".to_owned(),
                message: "multi-schemas".to_owned(),
                horodatage: Horodatage(42),
                changements: vec![
                    ChangementEnregistre::Config {
                        equipement: eq1.clone(),
                        base: None,
                        empreinte_schema: ctx1.empreinte(),
                        difference: diff1.clone(),
                    },
                    ChangementEnregistre::Config {
                        equipement: eq2.clone(),
                        base: None,
                        empreinte_schema: ctx2.empreinte(),
                        difference: diff2.clone(),
                    },
                ],
            },
        };

        let octets = encoder_entree(&entree).unwrap();

        // Décodage de eq1 avec seulement le fournisseur f1 (qui ignore ctx2)
        let ch_eq1 = decoder_changements_equipement(&octets, &eq1, &f1)
            .unwrap()
            .expect("changements de eq1");
        assert_eq!(ch_eq1.len(), 1);
        match &ch_eq1[0] {
            ChangementEnregistre::Config {
                equipement,
                difference,
                ..
            } => {
                assert_eq!(equipement, &eq1);
                assert_eq!(difference, &diff1);
            }
            _ => panic!("attendu Config"),
        }

        // Décodage de eq2 avec seulement le fournisseur f2 (qui ignore ctx1)
        let ch_eq2 = decoder_changements_equipement(&octets, &eq2, &f2)
            .unwrap()
            .expect("changements de eq2");
        assert_eq!(ch_eq2.len(), 1);
        match &ch_eq2[0] {
            ChangementEnregistre::Config {
                equipement,
                difference,
                ..
            } => {
                assert_eq!(equipement, &eq2);
                assert_eq!(difference, &diff2);
            }
            _ => panic!("attendu Config"),
        }

        // Décodage de eq3 (non présent dans l'entrée)
        let ch_eq3 = decoder_changements_equipement(&octets, &eq3, &f1).unwrap();
        assert!(ch_eq3.is_none());
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn test_decoder_changements_equipement_longueur_corrompue() {
        use nos_yang::contexte::{ConstructeurContexte, FormatSource};
        let yang = r#"module test-len {
            yang-version 1.1;
            namespace "urn:test:len";
            prefix tl;
            container c { leaf v { type string; } }
        }"#;
        let ctx = Arc::new(
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(yang, FormatSource::Yang)
                .unwrap()
                .compiler()
                .unwrap(),
        );
        let eq = IdEquipement::nouveau("eq1").unwrap();
        let diff = Difference::vide(Arc::clone(&ctx));
        let entree = EntreeJournal {
            index: 1,
            terme: 0,
            commit: CommitEnregistre {
                auteur: "bob".to_owned(),
                message: "msg".to_owned(),
                horodatage: Horodatage(1),
                changements: vec![ChangementEnregistre::Config {
                    equipement: eq.clone(),
                    base: None,
                    empreinte_schema: ctx.empreinte(),
                    difference: diff,
                }],
            },
        };
        let mut octets = encoder_entree(&entree).unwrap();
        // Le premier changement est à l'offset où se trouve tag 0x01, eq "eq1", puis len_bloc (u32)
        let tag_pos = octets
            .windows(4)
            .position(|w| w == b"\x01\x03\x00\x00")
            .unwrap();
        let len_pos = tag_pos + 1 + 4 + 3; // tag (1) + u32 len (4) + "eq1" (3)
        octets[len_pos..len_pos + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        let n = octets.len();
        let crc = somme_controle(&octets[..n - 4]);
        octets[n - 4..].copy_from_slice(&crc.to_le_bytes());

        let err = decoder_changements_equipement(&octets, &eq, &ctx).unwrap_err();
        assert!(matches!(err, ErreurStockage::Corrompu { .. }));
    }

    fn decoder_arbre_reference(
        octets: &[u8],
        schema: &Arc<ContexteYang>,
    ) -> Result<ArbreDonnees, ErreurStockage> {
        let mut lecteur = Lecteur::nouveau(octets, "arbre", String::new());
        let count = lecteur.lire_u32()? as usize;
        if count > lecteur.restant() {
            return Err(lecteur.corrompu("nombre de nœuds supérieur aux octets restants"));
        }
        let mut arbre = ArbreDonnees::nouveau(Arc::clone(schema));
        for _ in 0..count {
            let chem_txt = lecteur.lire_texte()?;
            let chemin = CheminDonnees::analyser(chem_txt).map_err(ErreurStockage::Donnees)?;
            let val_opt = lecteur.lire_option(|l| l.lire_texte())?;
            if let Some(val_txt) = val_opt {
                arbre
                    .definir_texte(&chemin, val_txt)
                    .map_err(ErreurStockage::Donnees)?;
            } else {
                arbre.creer(&chemin).map_err(ErreurStockage::Donnees)?;
            }
        }
        if lecteur.restant() != 0 {
            return Err(lecteur.corrompu("octets résiduels en fin d'arbre"));
        }
        Ok(arbre)
    }

    fn memes_erreurs_stockage(a: &ErreurStockage, b: &ErreurStockage) -> bool {
        match (a, b) {
            (
                ErreurStockage::Corrompu {
                    table: ta,
                    cle: ca,
                    raison: ra,
                },
                ErreurStockage::Corrompu {
                    table: tb,
                    cle: cb,
                    raison: rb,
                },
            ) => ta == tb && ca == cb && ra == rb,
            (ErreurStockage::Donnees(da), ErreurStockage::Donnees(db)) => da == db,
            _ => false,
        }
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn test_decoder_arbre_octets_corrompus_equivalence_erreurs() {
        use nos_data::erreurs::ErreurDonnees;
        use nos_yang::contexte::{ConstructeurContexte, FormatSource};

        let yang = r#"module test-corrupt {
            yang-version 1.1;
            namespace "urn:test:corrupt";
            prefix tc;
            container racine {
                presence "racine";
                leaf mtu {
                    type uint16 { range "68..9216"; }
                }
                leaf nom { type string; }
            }
        }"#;
        let ctx = Arc::new(
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(yang, FormatSource::Yang)
                .unwrap()
                .compiler()
                .unwrap(),
        );

        let construire_noeud = |chemin: &str, opt_tag: u8, valeur: Option<&str>| -> Vec<u8> {
            let mut buf = Vec::new();
            ecrire_u32(&mut buf, 1);
            ecrire_texte(&mut buf, chemin).unwrap();
            ecrire_u8(&mut buf, opt_tag);
            if let Some(v) = valeur {
                ecrire_texte(&mut buf, v).unwrap();
            }
            buf
        };

        // 1. Type faux (chaîne non numérique sur uint16, et valeur absente sur feuille non-empty)
        let octets_type_faux = construire_noeud("/test-corrupt:racine/mtu", 1, Some("pas-un-int"));
        let err_actuel = decoder_arbre(&octets_type_faux, &ctx).unwrap_err();
        let err_ref = decoder_arbre_reference(&octets_type_faux, &ctx).unwrap_err();
        assert!(memes_erreurs_stockage(&err_actuel, &err_ref));
        assert!(matches!(
            err_actuel,
            ErreurStockage::Donnees(ErreurDonnees::ValeurInvalide { .. })
        ));

        let octets_genre_faux = construire_noeud("/test-corrupt:racine/nom", 0, None);
        let err_actuel = decoder_arbre(&octets_genre_faux, &ctx).unwrap_err();
        let err_ref = decoder_arbre_reference(&octets_genre_faux, &ctx).unwrap_err();
        assert!(memes_erreurs_stockage(&err_actuel, &err_ref));
        assert!(matches!(
            err_actuel,
            ErreurStockage::Donnees(ErreurDonnees::GenreIncompatible { .. })
        ));

        // 2. Valeur hors plage (50 < 68 et 9999 > 9216)
        for hors_plage in ["50", "9999", "99999"] {
            let octets = construire_noeud("/test-corrupt:racine/mtu", 1, Some(hors_plage));
            let err_actuel = decoder_arbre(&octets, &ctx).unwrap_err();
            let err_ref = decoder_arbre_reference(&octets, &ctx).unwrap_err();
            assert!(memes_erreurs_stockage(&err_actuel, &err_ref));
            assert!(matches!(
                err_actuel,
                ErreurStockage::Donnees(ErreurDonnees::ValeurInvalide { .. })
            ));
        }

        // 3. Chemin inconnu
        for inconnu in ["/test-corrupt:racine/inconnu", "/inconnu:racine"] {
            let octets = construire_noeud(inconnu, 1, Some("x"));
            let err_actuel = decoder_arbre(&octets, &ctx).unwrap_err();
            let err_ref = decoder_arbre_reference(&octets, &ctx).unwrap_err();
            assert!(memes_erreurs_stockage(&err_actuel, &err_ref));
            assert!(matches!(
                err_actuel,
                ErreurStockage::Donnees(ErreurDonnees::CheminInconnu { .. })
            ));
        }

        // 4. Indicateur d'option invalide (balise != 0 et != 1)
        for tag_invalide in [2u8, 0xFFu8] {
            let octets = construire_noeud("/test-corrupt:racine/nom", tag_invalide, None);
            let err_actuel = decoder_arbre(&octets, &ctx).unwrap_err();
            let err_ref = decoder_arbre_reference(&octets, &ctx).unwrap_err();
            assert!(memes_erreurs_stockage(&err_actuel, &err_ref));
            assert!(matches!(err_actuel, ErreurStockage::Corrompu { .. }));
        }

        // 5. Nombre de nœuds trop grand (annonce u32::MAX ou 100 avec quelques octets seulement)
        for nb_trop_grand in [100u32, u32::MAX] {
            let mut octets = Vec::new();
            ecrire_u32(&mut octets, nb_trop_grand);
            octets.extend_from_slice(&[0x01, 0x02, 0x03, 0x04]);
            let err_actuel = decoder_arbre(&octets, &ctx).unwrap_err();
            let err_ref = decoder_arbre_reference(&octets, &ctx).unwrap_err();
            assert!(memes_erreurs_stockage(&err_actuel, &err_ref));
            assert!(matches!(err_actuel, ErreurStockage::Corrompu { .. }));
        }
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn test_somme_controle_longueurs_0_a_33_contre_octet_par_octet() {
        fn somme_controle_octet_par_octet(octets: &[u8]) -> u32 {
            let mut crc = 0xFFFF_FFFFu32;
            for &b in octets {
                crc ^= u32::from(b);
                for _ in 0..8 {
                    if crc & 1 != 0 {
                        crc = 0xEDB8_8320 ^ (crc >> 1);
                    } else {
                        crc >>= 1;
                    }
                }
            }
            crc ^ 0xFFFF_FFFF
        }

        let mut donnees = [0u8; 33];
        for (i, b) in donnees.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(73).wrapping_add(19);
        }

        for len in 0..=33 {
            let tranche = &donnees[..len];
            assert_eq!(
                somme_controle(tranche),
                somme_controle_octet_par_octet(tranche),
                "écart de CRC-32 pour la longueur {len}"
            );
        }
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn test_encoder_arbre_et_sous_arbre_plusieurs_modules_augment_octets_fixes() {
        use nos_yang::contexte::{ConstructeurContexte, FormatSource};

        let yang_base = r#"module mod-base {
            yang-version 1.1;
            namespace "urn:test:base";
            prefix mb;
            container reseau {
                list interface {
                    key "nom";
                    leaf nom { type string; }
                    leaf mtu { type uint16; }
                }
            }
        }"#;

        let yang_aug = r#"module mod-aug {
            yang-version 1.1;
            namespace "urn:test:aug";
            prefix ma;
            import mod-base { prefix mb; }
            augment "/mb:reseau/mb:interface" {
                container qos {
                    presence "qos";
                    leaf profil { type string; }
                    leaf debit { type uint32; }
                }
                leaf etiquette { type string; }
            }
        }"#;

        let ctx = Arc::new(
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(yang_base, FormatSource::Yang)
                .unwrap()
                .ajouter_module_texte(yang_aug, FormatSource::Yang)
                .unwrap()
                .compiler()
                .unwrap(),
        );

        let mut arbre = ArbreDonnees::nouveau(Arc::clone(&ctx));
        arbre
            .definir_texte(
                &CheminDonnees::analyser("/mod-base:reseau/interface[nom='eth0']/mtu").unwrap(),
                "1500",
            )
            .unwrap();
        arbre
            .definir_texte(
                &CheminDonnees::analyser(
                    "/mod-base:reseau/interface[nom='eth0']/mod-aug:qos/profil",
                )
                .unwrap(),
                "or",
            )
            .unwrap();
        arbre
            .definir_texte(
                &CheminDonnees::analyser(
                    "/mod-base:reseau/interface[nom='eth0']/mod-aug:qos/debit",
                )
                .unwrap(),
                "1000",
            )
            .unwrap();
        arbre
            .definir_texte(
                &CheminDonnees::analyser(
                    "/mod-base:reseau/interface[nom='eth0']/mod-aug:etiquette",
                )
                .unwrap(),
                "wan",
            )
            .unwrap();

        let encoder_attendu = |lignes: &[(&str, Option<&str>)]| -> Vec<u8> {
            let mut attendu = Vec::new();
            ecrire_u32(&mut attendu, lignes.len() as u32);
            for &(ch, val) in lignes {
                ecrire_texte(&mut attendu, ch).unwrap();
                match val {
                    Some(v) => {
                        ecrire_u8(&mut attendu, 1);
                        ecrire_texte(&mut attendu, v).unwrap();
                    }
                    None => ecrire_u8(&mut attendu, 0),
                }
            }
            attendu
        };

        let lignes_attendues: [(&str, Option<&str>); 6] = [
            ("/mod-base:reseau/interface[nom='eth0']", None),
            ("/mod-base:reseau/interface[nom='eth0']/mtu", Some("1500")),
            ("/mod-base:reseau/interface[nom='eth0']/mod-aug:qos", None),
            (
                "/mod-base:reseau/interface[nom='eth0']/mod-aug:qos/profil",
                Some("or"),
            ),
            (
                "/mod-base:reseau/interface[nom='eth0']/mod-aug:qos/debit",
                Some("1000"),
            ),
            (
                "/mod-base:reseau/interface[nom='eth0']/mod-aug:etiquette",
                Some("wan"),
            ),
        ];
        let octets_attendus = encoder_attendu(&lignes_attendues);

        // 1. encoder_arbre + decoder_arbre sur l'arbre multi-modules
        let octets_arbre = encoder_arbre(&arbre).unwrap();
        assert_eq!(octets_arbre, octets_attendus);
        let arbre_relu = decoder_arbre(&octets_arbre, &ctx).unwrap();
        assert_eq!(arbre_relu, arbre);

        // Boucle de troncature 0..n : toute troncature doit donner une erreur typée
        // (jamais de panique, jamais de succès partiel).
        for len in 0..octets_arbre.len() {
            let tronque = &octets_arbre[..len];
            let err = decoder_arbre(tronque, &ctx)
                .expect_err(&format!("la troncature à {len} octets devait échouer"));
            assert!(
                matches!(
                    err,
                    ErreurStockage::Corrompu { .. } | ErreurStockage::Donnees(_)
                ),
                "erreur inattendue à la longueur {len} : {err:?}"
            );
        }

        // 2. Sous-arbre multi-modules (/mod-base:reseau/interface[nom='eth0']) et sous-arbre
        //    augmenté (/mod-base:reseau/interface[nom='eth0']/mod-aug:qos)
        let ch_if = CheminDonnees::analyser("/mod-base:reseau/interface[nom='eth0']").unwrap();
        let sa_if = arbre.sous_arbre(&ch_if).unwrap();
        let mut octets_sa_if = Vec::new();
        encoder_sous_arbre_corps(&sa_if, &mut octets_sa_if).unwrap();
        assert_eq!(octets_sa_if, octets_attendus);
        let mut lecteur_if = Lecteur::nouveau(&octets_sa_if, "test", "if".to_owned());
        let sa_if_relu = lecteur_if.lire_sous_arbre(&ch_if, &ctx).unwrap();
        assert_eq!(sa_if_relu, sa_if);
        for len in 0..octets_sa_if.len() {
            let mut lecteur_tronque =
                Lecteur::nouveau(&octets_sa_if[..len], "test", "if".to_owned());
            let err = lecteur_tronque
                .lire_sous_arbre(&ch_if, &ctx)
                .expect_err(&format!(
                    "la troncature de sous-arbre à {len} octets devait échouer"
                ));
            assert!(
                matches!(
                    err,
                    ErreurStockage::Corrompu { .. } | ErreurStockage::Donnees(_)
                ),
                "erreur inattendue sur sous-arbre à la longueur {len} : {err:?}"
            );
        }

        let ch_qos =
            CheminDonnees::analyser("/mod-base:reseau/interface[nom='eth0']/mod-aug:qos").unwrap();
        let sa_qos = arbre.sous_arbre(&ch_qos).unwrap();
        let mut octets_sa_qos = Vec::new();
        encoder_sous_arbre_corps(&sa_qos, &mut octets_sa_qos).unwrap();
        let octets_qos_attendus = encoder_attendu(&lignes_attendues[2..5]);
        assert_eq!(octets_sa_qos, octets_qos_attendus);
        let mut lecteur_qos = Lecteur::nouveau(&octets_sa_qos, "test", "qos".to_owned());
        let sa_qos_relu = lecteur_qos.lire_sous_arbre(&ch_qos, &ctx).unwrap();
        assert_eq!(sa_qos_relu, sa_qos);
    }

    #[test]
    fn annexe_format_vide_et_un_mebioctet() {
        struct VideFournisseur;
        impl FournisseurSchemas for VideFournisseur {
            fn schema(&self, _: EmpreinteSchema) -> Option<Arc<ContexteYang>> {
                None
            }
        }
        let entree = EntreeJournal {
            index: 1,
            terme: 0,
            commit: CommitEnregistre {
                auteur: "alice".to_owned(),
                message: "annexe".to_owned(),
                horodatage: Horodatage(1),
                changements: Vec::new(),
            },
        };
        let sans = encoder_entree(&entree).expect("encodage historique");
        assert_eq!(
            encoder_entree_avec_annexes(&entree, &[]).expect("encodage sans annexe"),
            sans
        );

        let annexes = vec![AnnexeEnregistree {
            cle: "service_memoire/a".to_owned(),
            octets: Some(vec![19; 1_048_576]),
        }];
        let octets = encoder_entree_avec_annexes(&entree, &annexes).expect("encodage annexe");
        let (relue, annexes_relues) =
            decoder_entree_avec_annexes(&octets, &VideFournisseur).expect("décodage annexe");
        assert_eq!(relue, entree);
        assert_eq!(annexes_relues, annexes);
        assert!(decoder_entree(&octets, &VideFournisseur).is_err());
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn annexe_format_refuse_une_liste_vide_ou_un_compteur_impossible() {
        struct VideFournisseur;
        impl FournisseurSchemas for VideFournisseur {
            fn schema(&self, _: EmpreinteSchema) -> Option<Arc<ContexteYang>> {
                None
            }
        }

        let entree = EntreeJournal {
            index: 1,
            terme: 0,
            commit: CommitEnregistre {
                auteur: "alice".to_owned(),
                message: "annexe mal formée".to_owned(),
                horodatage: Horodatage(1),
                changements: Vec::new(),
            },
        };
        let codee = encoder_entree(&entree).expect("entrée de départ");
        let corps_initial = &codee[6..codee.len() - 4];

        let mut corps_compteur_zero = corps_initial.to_vec();
        ecrire_u8(&mut corps_compteur_zero, 0xA1);
        ecrire_u32(&mut corps_compteur_zero, 0);
        let compteur_zero = encadrer_corps(&corps_compteur_zero).expect("encadrer compteur zéro");
        assert!(matches!(
            decoder_entree_avec_annexes(&compteur_zero, &VideFournisseur),
            Err(ErreurStockage::Corrompu { raison, .. })
                if raison.contains("liste vide")
        ));

        let mut corps_compteur_impossible = corps_initial.to_vec();
        ecrire_u8(&mut corps_compteur_impossible, 0xA1);
        ecrire_u32(&mut corps_compteur_impossible, 1);
        let compteur_impossible =
            encadrer_corps(&corps_compteur_impossible).expect("encadrer compteur impossible");
        assert!(matches!(
            decoder_entree_avec_annexes(&compteur_impossible, &VideFournisseur),
            Err(ErreurStockage::Corrompu { raison, .. })
                if raison.contains("nombre d'annexes supérieur")
        ));

        let valide = encoder_entree_avec_annexes(
            &entree,
            &[AnnexeEnregistree {
                cle: "service/a".to_owned(),
                octets: Some(vec![1, 2, 3]),
            }],
        )
        .expect("entrée avec annexe valide");
        let mut corps_residuel = valide[6..valide.len() - 4].to_vec();
        ecrire_u8(&mut corps_residuel, 0xFF);
        let residuel = encadrer_corps(&corps_residuel).expect("encadrer octet résiduel");
        assert!(matches!(
            decoder_entree_avec_annexes(&residuel, &VideFournisseur),
            Err(ErreurStockage::Corrompu { raison, .. })
                if raison.contains("octets résiduels en fin de corps")
        ));
    }
}
