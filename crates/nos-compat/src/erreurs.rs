//! Erreurs typées de `nos-compat` (contrat de WP301).
//!
//! Toutes les fonctions faillibles de M9 rendent une [`ErreurCompat`]. Le tableau « fonction →
//! erreurs possibles » est au §5 de la proposition de contrat WP301. Les messages disent quel
//! fichier, quel paquet ou quel équipement, et pourquoi.
//!
//! ```
//! use nos_compat::erreurs::ErreurCompat;
//!
//! let e = ErreurCompat::DependanceManquante {
//!     paquet: "l3vpn".to_owned(),
//!     requis: "outils".to_owned(),
//! };
//! assert!(e.to_string().contains("l3vpn"));
//! assert!(e.to_string().contains("outils"));
//! ```

use std::path::PathBuf;

use nos_data::erreurs::ErreurDonnees;
use nos_yang::erreurs::ErreurYang;
use thiserror::Error;

/// Écrit ` (ligne L, colonne C)` quand la position est connue, rien sinon.
fn suffixe_position(ligne: &Option<u32>, colonne: &Option<u32>) -> String {
    match (ligne, colonne) {
        (Some(l), Some(c)) => format!(" (ligne {l}, colonne {c})"),
        (Some(l), None) => format!(" (ligne {l})"),
        _ => String::new(),
    }
}

/// Erreur du module M9 (`nos-compat`).
///
/// `Clone`, `PartialEq` et `Eq` permettent aux tests de comparer des valeurs exactes.
///
/// ```
/// use nos_compat::erreurs::ErreurCompat;
///
/// let e = ErreurCompat::CycleDependances { paquets: vec!["a".to_owned(), "b".to_owned()] };
/// assert_eq!(e.to_string(), "cycle de dépendances entre paquets : a -> b -> a");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ErreurCompat {
    /// Le contexte YANG ne contient pas les modèles `ncs` (module `tailf-ncs` absent).
    #[error("modèles ncs absents du contexte YANG (module tailf-ncs ; voir NOS_MODELES_NCS)")]
    ModelesAbsents,

    /// Le dossier des modèles `ncs`, ou l'un de ses fichiers `tailf-common.yang` /
    /// `tailf-ncs.yang`, manque ou est vide.
    #[error("modèle ncs introuvable : {}", .fichier.display())]
    ModeleIntrouvable {
        /// Dossier ou fichier manquant, tel que construit à partir du chemin donné.
        fichier: PathBuf,
    },

    /// La première ligne d'un modèle `ncs` n'est pas l'en-tête de provenance exigé.
    #[error("en-tête de provenance absent dans {}", .fichier.display())]
    EnteteProvenanceAbsent {
        /// Le fichier fautif.
        fichier: PathBuf,
    },

    /// Erreur de M1 (lecture ou compilation d'un modèle).
    #[error("erreur YANG : {0}")]
    Yang(Box<ErreurYang>),

    /// Erreur de M2 (construction de l'arbre d'inventaire).
    #[error("erreur de données : {0}")]
    Donnees(Box<ErreurDonnees>),

    /// Une ligne d'inventaire est refusée.
    #[error("inventaire invalide pour l'équipement « {equipement} » : {raison}")]
    InventaireInvalide {
        /// Nom de l'équipement de la ligne fautive (peut être vide).
        equipement: String,
        /// Explication, jamais vide.
        raison: String,
    },

    /// Un chemin de données sous `ncs:devices` est inutilisable.
    #[error("chemin invalide « {chemin} » : {raison}")]
    CheminInvalide {
        /// Le chemin, en texte.
        chemin: String,
        /// Explication, jamais vide.
        raison: String,
    },

    /// Le dossier d'un paquet (ou de paquets) n'existe pas ou n'est pas un dossier.
    #[error("dossier de paquet introuvable : {}", .dossier.display())]
    PaquetIntrouvable {
        /// Le dossier tel que donné.
        dossier: PathBuf,
    },

    /// Le nom du dossier n'est pas un nom de paquet valide (`NSO-PKG-STRUCTURE-05`).
    #[error("nom de paquet invalide : « {nom} »")]
    NomPaquetInvalide {
        /// Le nom refusé.
        nom: String,
    },

    /// `package-meta-data.xml` est absent, mal formé ou incomplet.
    #[error("descripteur de paquet invalide {}{} : {raison}", .fichier.display(), suffixe_position(.ligne, .colonne))]
    DescripteurInvalide {
        /// Le fichier descripteur.
        fichier: PathBuf,
        /// Ligne (à partir de 1), quand elle est connue.
        ligne: Option<u32>,
        /// Colonne (à partir de 1), quand elle est connue.
        colonne: Option<u32>,
        /// Explication, jamais vide.
        raison: String,
    },

    /// Un paquet requiert un paquet qui n'est pas dans l'ensemble chargé.
    #[error("le paquet {paquet} requiert {requis}, qui est absent")]
    DependanceManquante {
        /// Le paquet qui requiert.
        paquet: String,
        /// Le paquet requis et absent.
        requis: String,
    },

    /// Les dépendances forment un cycle (une auto-dépendance est un cycle d'un paquet).
    #[error("cycle de dépendances entre paquets : {} -> {}", .paquets.join(" -> "), .paquets.first().map(String::as_str).unwrap_or(""))]
    CycleDependances {
        /// Les paquets du cycle dans l'ordre des dépendances, en commençant par le plus petit
        /// nom ; le premier n'est pas répété à la fin.
        paquets: Vec<String>,
    },

    /// Deux paquets de l'ensemble portent le même nom.
    #[error("paquet en double : {nom}")]
    PaquetEnDouble {
        /// Le nom en double.
        nom: String,
    },

    /// Un lien symbolique du paquet mène hors du dossier du paquet.
    #[error("lien symbolique hors du paquet : {}", .chemin.display())]
    LienHorsPaquet {
        /// Le lien fautif.
        chemin: PathBuf,
    },

    /// Lecture impossible d'un fichier ou d'un dossier.
    #[error("erreur d'entrée-sortie sur {} : {message}", .chemin.display())]
    Io {
        /// Le chemin tel que construit à partir du chemin donné par l'appelant.
        chemin: PathBuf,
        /// Message de l'erreur système.
        message: String,
    },
}

impl From<ErreurYang> for ErreurCompat {
    fn from(e: ErreurYang) -> ErreurCompat {
        ErreurCompat::Yang(Box::new(e))
    }
}

impl From<ErreurDonnees> for ErreurCompat {
    fn from(e: ErreurDonnees) -> ErreurCompat {
        ErreurCompat::Donnees(Box::new(e))
    }
}
