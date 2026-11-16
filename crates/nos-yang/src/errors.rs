//! Erreurs typées de `nos-yang` (définitives pour J1).
//!
//! Toutes les fonctions faillibles du module M1 rendent une [`YangError`]. Les messages disent
//! quel module, quel chemin et pourquoi (brief, « Rust »). Une erreur de libyang n'est jamais
//! convertie en `panic!` : elle devient l'une des variantes ci-dessous.
//!
//! Les variantes portent des champs publics pour que les appelants (et les tests) puissent les
//! comparer exactement ; l'énumération n'est volontairement pas `#[non_exhaustive]` : toute
//! variante ajoutée plus tard (WP301) est une modification de contrat relue par un humain.
//!
//! ```
//! use nos_yang::errors::YangError;
//!
//! let e = YangError::ModuleMissing {
//!     name: "ex-types".to_owned(),
//!     revision: Some("2024-01-10".to_owned()),
//! };
//! assert_eq!(e.to_string(), "module YANG introuvable : ex-types@2024-01-10");
//! ```

use std::path::PathBuf;

use thiserror::Error;

/// Écrit `@revision` quand une révision est connue, rien sinon (aide de formatage des messages).
fn revision_suffix(revision: &Option<String>) -> String {
    match revision {
        Some(r) => format!("@{r}"),
        None => String::new(),
    }
}

/// Écrit ` (line N)` quand la ligne est connue, rien sinon.
fn line_suffix(line: &Option<u32>) -> String {
    match line {
        Some(n) => format!(" (ligne {n})"),
        None => String::new(),
    }
}

/// Écrit ` at path X` quand un chemin est connu, rien sinon.
fn path_suffix(path: &Option<String>) -> String {
    match path {
        Some(c) => format!(" au chemin {c}"),
        None => String::new(),
    }
}

/// Erreur du module M1 (`nos-yang`).
///
/// Chaque variante dit **quel module**, **quel chemin** et **pourquoi**. `Clone`, `PartialEq` et
/// `Eq` permettent aux tests de comparer des valeurs exactes.
///
/// # Où une erreur est rendue
///
/// Pour la construction d'un contexte, une erreur due à un module (syntaxe, import absent,
/// compilation, révision en conflit, fonctionnalité inconnue) est rendue **soit** par la méthode
/// qui introduit le module (`ajouter_*`, `load_module`), **soit** par `compile()`. La variante
/// et ses champs ne dépendent pas de l'endroit. Voir la documentation de
/// [`crate::context::ContextBuilder`].
///
/// ```
/// use nos_yang::errors::YangError;
///
/// let e = YangError::UnknownFeature {
///     module: "ex-option".to_owned(),
///     name: "inexistante".to_owned(),
/// };
/// assert!(e.to_string().contains("ex-option"));
/// assert!(e.to_string().contains("inexistante"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum YangError {
    /// Un module (ou un sous-module) demandé, importé ou inclus n'existe pas dans les sources
    /// disponibles. Une révision demandée explicitement (`revision-date` d'un `import`, ou
    /// `load_module(name, Some(rev))`) qui n'existe pas est aussi une erreur de ce type
    /// (RFC 7950 §5.1, §7.1.5) : le contexte ne se rabat jamais sur une autre révision.
    #[error("module YANG introuvable : {name}{}", revision_suffix(.revision))]
    ModuleMissing {
        /// Nom du module ou du sous-module.
        name: String,
        /// Révision demandée (`AAAA-MM-JJ`), ou `None` si aucune n'était demandée.
        revision: Option<String>,
    },

    /// Le texte d'un module n'est pas du YANG (ou du YIN) syntaxiquement valide.
    #[error("erreur de syntaxe dans le module {module}{} : {message}", line_suffix(.line))]
    Syntax {
        /// Nom du module fautif ; si le nom n'a pas pu être lu, le nom du fichier sans extension,
        /// ou `"<text>"` pour un texte fourni directement.
        module: String,
        /// Numéro de ligne (à partir de 1) quand libyang l'indique.
        line: Option<u32>,
        /// Explication, jamais vide.
        message: String,
    },

    /// Le module est syntaxiquement correct mais ne se compile pas (cible d'`augment` ou de
    /// `deviation` absente, type invalide, référence non résolue...).
    #[error("erreur de compilation du module {module}{} : {message}", path_suffix(.path))]
    Compilation {
        /// Nom du module fautif.
        module: String,
        /// Chemin de schéma du nœud en cause, quand libyang le donne.
        path: Option<String>,
        /// Explication, jamais vide.
        message: String,
    },

    /// Deux révisions du même module sont demandées en tant que modules **implémentés**
    /// (RFC 7950 §5.6.5 : un serveur n'en implémente qu'une).
    #[error("plusieurs révisions implémentées du module {name} : {}", .revisions.join(", "))]
    RevisionConflict {
        /// Nom du module.
        name: String,
        /// Les révisions en conflit, triées par ordre lexicographique croissant. Un module sans
        /// énoncé `revision` est représenté par la chaîne `"without-revision"`.
        revisions: Vec<String>,
    },

    /// Une fonctionnalité à activer n'est pas définie par le module (RFC 7950 §7.20.1).
    #[error("fonctionnalité inconnue {name} dans le module {module}")]
    UnknownFeature {
        /// Nom du module.
        module: String,
        /// Nom de la fonctionnalité demandée.
        name: String,
    },

    /// Un chemin de schéma texte est mal formé (pas absolu, pas vide, premier pas sans module,
    /// caractère interdit...). Ne dit rien de l'existence du nœud.
    #[error("chemin de schéma invalide « {path} » : {reason}")]
    InvalidSchemaPath {
        /// Le chemin reçu, tel quel.
        path: String,
        /// Pourquoi il est refusé.
        reason: String,
    },

    /// Un chemin de schéma bien formé ne désigne aucun nœud du contexte (module inconnu, nœud
    /// absent, nœud supprimé par une déviation, nœud d'une fonctionnalité non activée...).
    #[error("nœud de schéma introuvable : {path}")]
    NodeMissing {
        /// Le chemin reçu, tel quel.
        path: String,
    },

    /// Une valeur texte ne respecte pas le type du nœud (RFC 7950 §9).
    #[error("valeur « {value} » invalide pour {path} : {reason}")]
    InvalidValue {
        /// Chemin de schéma du nœud (`NodeSchema::schema_path`).
        path: String,
        /// La valeur reçue, telle quelle.
        value: String,
        /// La règle violée, jamais vide (plage, longueur, motif, membre d'énumération...).
        reason: String,
    },

    /// Un document ou une liste de capacités de YANG library est invalide (RFC 8525, RFC 7895,
    /// RFC 7950 §5.6.4) : XML mal formé, `DOCTYPE`, mauvais espace de noms, champ obligatoire
    /// absent, datastore ou schéma inconnu, paramètre de capacité manquant...
    #[error("YANG library invalide : {reason}")]
    InvalidLibrary {
        /// Ce qui est faux ; nomme l'élément, le paramètre, le module ou le datastore en cause.
        reason: String,
    },

    /// Lecture impossible d'un fichier ou d'un répertoire.
    #[error("erreur d'entrée-sortie sur {} : {message}", .path.display())]
    Io {
        /// Le chemin tel que l'appelant l'a donné (jamais canonisé ni réécrit).
        path: PathBuf,
        /// Message de l'erreur système.
        message: String,
    },

    /// Erreur interne de libyang qui n'entre dans aucune autre catégorie. À éviter : toute
    /// erreur classable doit l'être.
    #[error("erreur libyang : {message}")]
    Libyang {
        /// Message de libyang.
        message: String,
    },

    /// Une instance d'extension YANG est invalide (RFC 7950 §6.3.1, §7.19) : l'extension n'est pas
    /// définie, ou son argument ne correspond pas à sa définition. Rendue par `compile()`, comme
    /// les autres erreurs de module (variante ajoutée par WP301).
    #[error(
        "extension {extension} invalide dans le module {module}{} : {reason}",
        line_suffix(.line)
    )]
    InvalidExtension {
        /// Module (ou sous-module) dans le texte duquel l'extension est écrite.
        module: String,
        /// L'extension telle qu'elle est écrite dans le texte : `préfixed:name`.
        extension: String,
        /// Pourquoi l'instance est refusée.
        reason: ExtensionReason,
        /// Numéro de ligne (à partir de 1) de l'instance, quand libyang l'indique.
        line: Option<u32>,
    },
}

/// Raison pour laquelle une instance d'extension est refusée ([`YangError::InvalidExtension`]).
///
/// ```
/// use nos_yang::errors::ExtensionReason;
///
/// assert_eq!(ExtensionReason::NotDefined.to_string(), "extension non définie");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExtensionReason {
    /// Le préfixe ne mène à aucun module importé (ni au module lui-même), ou le module désigné ne
    /// déclare pas d'`extension` de ce nom (RFC 7950 §6.3.1).
    NotDefined,
    /// La définition déclare un `argument`, l'instance n'en donne pas.
    MissingArgument,
    /// La définition ne déclare pas d'`argument`, l'instance en donne un.
    UnexpectedArgument,
}

impl std::fmt::Display for ExtensionReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ExtensionReason::NotDefined => "extension non définie",
            ExtensionReason::MissingArgument => "argument manquant",
            ExtensionReason::UnexpectedArgument => "argument inattendu",
        })
    }
}
