//! Erreurs typées de `nos-yang` (définitives pour J1).
//!
//! Toutes les fonctions faillibles du module M1 rendent une [`ErreurYang`]. Les messages disent
//! quel module, quel chemin et pourquoi (brief, « Rust »). Une erreur de libyang n'est jamais
//! convertie en `panic!` : elle devient l'une des variantes ci-dessous.
//!
//! Les variantes portent des champs publics pour que les appelants (et les tests) puissent les
//! comparer exactement ; l'énumération n'est volontairement pas `#[non_exhaustive]` : toute
//! variante ajoutée plus tard (WP301) est une modification de contrat relue par un humain.
//!
//! ```
//! use nos_yang::erreurs::ErreurYang;
//!
//! let e = ErreurYang::ModuleIntrouvable {
//!     nom: "ex-types".to_owned(),
//!     revision: Some("2024-01-10".to_owned()),
//! };
//! assert_eq!(e.to_string(), "module YANG introuvable : ex-types@2024-01-10");
//! ```

use std::path::PathBuf;

use thiserror::Error;

/// Écrit `@revision` quand une révision est connue, rien sinon (aide de formatage des messages).
fn suffixe_revision(revision: &Option<String>) -> String {
    match revision {
        Some(r) => format!("@{r}"),
        None => String::new(),
    }
}

/// Écrit ` (ligne N)` quand la ligne est connue, rien sinon.
fn suffixe_ligne(ligne: &Option<u32>) -> String {
    match ligne {
        Some(n) => format!(" (ligne {n})"),
        None => String::new(),
    }
}

/// Écrit ` au chemin X` quand un chemin est connu, rien sinon.
fn suffixe_chemin(chemin: &Option<String>) -> String {
    match chemin {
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
/// qui introduit le module (`ajouter_*`, `charger_module`), **soit** par `compiler()`. La variante
/// et ses champs ne dépendent pas de l'endroit. Voir la documentation de
/// [`ConstructeurContexte`](crate::contexte::ConstructeurContexte).
///
/// ```
/// use nos_yang::erreurs::ErreurYang;
///
/// let e = ErreurYang::FonctionnaliteInconnue {
///     module: "ex-option".to_owned(),
///     nom: "inexistante".to_owned(),
/// };
/// assert!(e.to_string().contains("ex-option"));
/// assert!(e.to_string().contains("inexistante"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ErreurYang {
    /// Un module (ou un sous-module) demandé, importé ou inclus n'existe pas dans les sources
    /// disponibles. Une révision demandée explicitement (`revision-date` d'un `import`, ou
    /// `charger_module(nom, Some(rev))`) qui n'existe pas est aussi une erreur de ce type
    /// (RFC 7950 §5.1, §7.1.5) : le contexte ne se rabat jamais sur une autre révision.
    #[error("module YANG introuvable : {nom}{}", suffixe_revision(.revision))]
    ModuleIntrouvable {
        /// Nom du module ou du sous-module.
        nom: String,
        /// Révision demandée (`AAAA-MM-JJ`), ou `None` si aucune n'était demandée.
        revision: Option<String>,
    },

    /// Le texte d'un module n'est pas du YANG (ou du YIN) syntaxiquement valide.
    #[error("erreur de syntaxe dans le module {module}{} : {message}", suffixe_ligne(.ligne))]
    Syntaxe {
        /// Nom du module fautif ; si le nom n'a pas pu être lu, le nom du fichier sans extension,
        /// ou `"<texte>"` pour un texte fourni directement.
        module: String,
        /// Numéro de ligne (à partir de 1) quand libyang l'indique.
        ligne: Option<u32>,
        /// Explication, jamais vide.
        message: String,
    },

    /// Le module est syntaxiquement correct mais ne se compile pas (cible d'`augment` ou de
    /// `deviation` absente, type invalide, référence non résolue...).
    #[error("erreur de compilation du module {module}{} : {message}", suffixe_chemin(.chemin))]
    Compilation {
        /// Nom du module fautif.
        module: String,
        /// Chemin de schéma du nœud en cause, quand libyang le donne.
        chemin: Option<String>,
        /// Explication, jamais vide.
        message: String,
    },

    /// Deux révisions du même module sont demandées en tant que modules **implémentés**
    /// (RFC 7950 §5.6.5 : un serveur n'en implémente qu'une).
    #[error("plusieurs révisions implémentées du module {nom} : {}", .revisions.join(", "))]
    RevisionEnConflit {
        /// Nom du module.
        nom: String,
        /// Les révisions en conflit, triées par ordre lexicographique croissant. Un module sans
        /// énoncé `revision` est représenté par la chaîne `"sans-revision"`.
        revisions: Vec<String>,
    },

    /// Une fonctionnalité à activer n'est pas définie par le module (RFC 7950 §7.20.1).
    #[error("fonctionnalité inconnue {nom} dans le module {module}")]
    FonctionnaliteInconnue {
        /// Nom du module.
        module: String,
        /// Nom de la fonctionnalité demandée.
        nom: String,
    },

    /// Un chemin de schéma texte est mal formé (pas absolu, pas vide, premier pas sans module,
    /// caractère interdit...). Ne dit rien de l'existence du nœud.
    #[error("chemin de schéma invalide « {chemin} » : {raison}")]
    CheminSchemaInvalide {
        /// Le chemin reçu, tel quel.
        chemin: String,
        /// Pourquoi il est refusé.
        raison: String,
    },

    /// Un chemin de schéma bien formé ne désigne aucun nœud du contexte (module inconnu, nœud
    /// absent, nœud supprimé par une déviation, nœud d'une fonctionnalité non activée...).
    #[error("nœud de schéma introuvable : {chemin}")]
    NoeudIntrouvable {
        /// Le chemin reçu, tel quel.
        chemin: String,
    },

    /// Une valeur texte ne respecte pas le type du nœud (RFC 7950 §9).
    #[error("valeur « {valeur} » invalide pour {chemin} : {raison}")]
    ValeurInvalide {
        /// Chemin de schéma du nœud (`NoeudSchema::chemin_schema`).
        chemin: String,
        /// La valeur reçue, telle quelle.
        valeur: String,
        /// La règle violée, jamais vide (plage, longueur, motif, membre d'énumération...).
        raison: String,
    },

    /// Un document ou une liste de capacités de YANG library est invalide (RFC 8525, RFC 7895,
    /// RFC 7950 §5.6.4) : XML mal formé, `DOCTYPE`, mauvais espace de noms, champ obligatoire
    /// absent, datastore ou schéma inconnu, paramètre de capacité manquant...
    #[error("YANG library invalide : {raison}")]
    BibliothequeInvalide {
        /// Ce qui est faux ; nomme l'élément, le paramètre, le module ou le datastore en cause.
        raison: String,
    },

    /// Lecture impossible d'un fichier ou d'un répertoire.
    #[error("erreur d'entrée-sortie sur {} : {message}", .chemin.display())]
    Io {
        /// Le chemin tel que l'appelant l'a donné (jamais canonisé ni réécrit).
        chemin: PathBuf,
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
    /// définie, ou son argument ne correspond pas à sa définition. Rendue par `compiler()`, comme
    /// les autres erreurs de module (variante ajoutée par WP301).
    #[error(
        "extension {extension} invalide dans le module {module}{} : {raison}",
        suffixe_ligne(.ligne)
    )]
    ExtensionInvalide {
        /// Module (ou sous-module) dans le texte duquel l'extension est écrite.
        module: String,
        /// L'extension telle qu'elle est écrite dans le texte : `préfixe:nom`.
        extension: String,
        /// Pourquoi l'instance est refusée.
        raison: RaisonExtension,
        /// Numéro de ligne (à partir de 1) de l'instance, quand libyang l'indique.
        ligne: Option<u32>,
    },
}

/// Raison pour laquelle une instance d'extension est refusée ([`ErreurYang::ExtensionInvalide`]).
///
/// ```
/// use nos_yang::erreurs::RaisonExtension;
///
/// assert_eq!(RaisonExtension::NonDefinie.to_string(), "extension non définie");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RaisonExtension {
    /// Le préfixe ne mène à aucun module importé (ni au module lui-même), ou le module désigné ne
    /// déclare pas d'`extension` de ce nom (RFC 7950 §6.3.1).
    NonDefinie,
    /// La définition déclare un `argument`, l'instance n'en donne pas.
    ArgumentManquant,
    /// La définition ne déclare pas d'`argument`, l'instance en donne un.
    ArgumentInattendu,
}

impl std::fmt::Display for RaisonExtension {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            RaisonExtension::NonDefinie => "extension non définie",
            RaisonExtension::ArgumentManquant => "argument manquant",
            RaisonExtension::ArgumentInattendu => "argument inattendu",
        })
    }
}
