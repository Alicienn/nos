//! Erreurs typées de `nos-data` (contrat de WP102).
//!
//! [`DataError`] est l'unique type d'erreur des opérations sur les données. Chaque variante
//! sait dire quel `error-tag` NETCONF (RFC 6241 annexe A) et quel `error-app-tag` (RFC 7950 §15)
//! elle produit : M6 et M7 s'en servent pour construire un `<rpc-error>` sans table de
//! correspondance de leur côté.
//!
//! # Table des étiquettes
//!
//! | Variante | `error-tag` | `error-app-tag` |
//! |---|---|---|
//! | `SyntaxPath` | `invalid-value` | — |
//! | `UnknownPath` | `unknown-element` | — |
//! | `UnknownNamespace` | `unknown-namespace` | — |
//! | `MissingKeys` | `missing-element` | — |
//! | `InvalidPredicate` | `bad-element` | — |
//! | `InvalidValue` | `invalid-value` | `label_app` (toujours `None` en J1) |
//! | `IncompatibleKind` | `bad-element` | — |
//! | `ImmutableKey` | `invalid-value` | — |
//! | `MultipleCases` | `bad-element` | — |
//! | `DuplicatedItem` | `bad-element` | — |
//! | `NodeNotConfig` | `bad-element` | — |
//! | `ExistingData` | `data-exists` | — |
//! | `MissingData` | `data-missing` | — |
//! | `InstanceMissing` | `bad-attribute` | `missing-instance` |
//! | `UnknownAttribute` | `unknown-attribute` | — |
//! | `MissingAttribute` | `missing-attribute` | — |
//! | `InvalidAttribute` | `bad-attribute` | — |
//! | `XmlMalformed` | `malformed-message` | — |
//! | `ForbiddenDoctype` | `malformed-message` | — |
//! | `ExcessiveDepth` | `malformed-message` | — |
//! | `JsonMalformed` | `malformed-message` | — |
//! | `DuplicateJsonMember` | `malformed-message` | — |
//! | `ExcessiveSize` | `too-big` | — |
//! | `Conflict` | `operation-failed` | — |
//! | `SchemaDifferent` | `operation-failed` | — |
//! | `InvalidCapability` | `invalid-value` | — |
//! | `Validation` | celle de la première erreur du rapport (`operation-failed` si le rapport est vide) | celle de la première erreur |
//! | `Schema(YangError::InvalidValue)` | `invalid-value` | — |
//! | `Schema(YangError::NodeMissing)` | `unknown-element` | — |
//! | `Schema(other)` | `operation-failed` | — |
//!
//! Pour [`ValidationKind`] : `MissingMandatory` `missing-element` ; `MissingMandatoryChoice`
//! `data-missing` avec `missing-choice` (RFC 7950 §15.6) ; `NodeNotConfig` `bad-element` ;
//! `NodeUnknown` `unknown-element` ; `InvalidValue` `invalid-value` ; `MissingKey`
//! `missing-element`.
//!
//! Ajouts de J2 (WP201, corps à écrire par WP211) pour [`ValidationKind`] :
//!
//! | Genre | `error-tag` | `error-app-tag` par défaut | RFC 7950 |
//! |---|---|---|---|
//! | `MustViolation` | `operation-failed` | `must-violation` (ou celui du modèle, voir `final_application_label`) | §15.4 |
//! | `WhenFalse` | `operation-failed` | — | §7.21.5 (aucune erreur normalisée) |
//! | `InstanceRequired` | `data-missing` | `instance-required` | §15.5 |
//! | `NonUniqueValue` | `operation-failed` | `data-not-unique` | §15.1 |
//! | `TooFewElements` | `operation-failed` | `too-few-elements` | §15.3 |
//! | `TooManyElements` | `operation-failed` | `too-many-elements` | §15.2 |
//! | `InvalidExpression` | `operation-failed` | — | §6.4 |
//! | `SchemaDifferent` | `operation-failed` | — | (RFC 6241 annexe A) |
//!
//! [`XPathError`] (erreur de l'évaluateur de [`crate::xpath`]) n'a pas d'étiquette NETCONF : elle ne
//! sort jamais telle quelle vers un client, la validation la convertit en `InvalidExpression`.

use std::fmt;

use nos_yang::context::SchemaFingerprint;
use nos_yang::errors::YangError;
use thiserror::Error;

use crate::path::DataPath;

/// Genre d'une erreur trouvée par la validation (voir [`crate::validation`]).
///
/// L'ordre `Ord` est celui de la déclaration des variantes, puis des champs.
///
/// ```
/// use nos_data::errors::ValidationKind;
///
/// let g = ValidationKind::MissingMandatoryChoice { name: "mode".to_owned() };
/// assert_eq!(g.netconf_label(), "data-missing");
/// assert_eq!(g.application_label(), Some("missing-choice"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ValidationKind {
    /// Une feuille `mandatory true` manque (RFC 7950 §7.6.5). `path` de l'erreur : celui du nœud
    /// sous lequel la feuille devrait se trouver (chemin vide pour une feuille de premier niveau).
    MissingMandatory {
        /// Nom de la feuille manquante.
        name: String,
    },
    /// Un `choice` `mandatory true` n'a aucun cas présent (RFC 7950 §7.9.4, §15.6). `path` de
    /// l'erreur : celui du nœud sous lequel le choix se trouve.
    MissingMandatoryChoice {
        /// Nom du choix.
        name: String,
    },
    /// Un nœud `config false` est présent alors que la portée est `Config`.
    NodeNotConfig,
    /// Le nœud n'existe pas dans le schéma (revalidation dans un autre contexte).
    NodeUnknown,
    /// La valeur n'est plus valide pour le type du nœud (revalidation dans un autre contexte).
    InvalidValue {
        /// Valeur en forme canonique de l'ancien contexte.
        value: String,
        /// La règle violée (celle de `YangError::InvalidValue`).
        reason: String,
    },
    /// Une entrée de liste n'a pas toutes ses clés (revalidation : une clé a été ajoutée au
    /// modèle). `path` de l'erreur : celui de l'entrée.
    MissingKey {
        /// Nom de la clé manquante.
        name: String,
    },
    /// Un `must` du modèle est faux (RFC 7950 §7.5.3, §15.4). `path` de l'erreur : le nœud qui
    /// porte le `must`. Le `message` de l'[`ValidationError`] est l'`error-message` du modèle
    /// s'il existe, sinon un message par défaut.
    MustViolation {
        /// Texte de l'expression du `must`, tel qu'écrit dans le modèle.
        expression: String,
        /// `error-message` du modèle, s'il existe.
        model_message: Option<String>,
        /// `error-app-tag` du modèle, s'il existe (il remplace `must-violation`).
        app_model_label: Option<String>,
    },
    /// Un nœud est présent alors que son `when` est faux (RFC 7950 §7.21.5, §8.1). `path` de
    /// l'erreur : le nœud présent.
    WhenFalse {
        /// Texte de l'expression du `when`.
        expression: String,
    },
    /// Un `leafref` (ou un `instance-identifier`) avec `require-instance true` désigne une
    /// instance absente (RFC 7950 §9.9, §15.5). `path` de l'erreur : la feuille.
    InstanceRequired {
        /// Valeur de la feuille, en forme canonique.
        value: String,
    },
    /// Deux entrées de liste ont les mêmes valeurs pour une clause `unique` (RFC 7950 §7.8.3,
    /// §15.1). `path` de l'erreur : l'entrée la plus tardive en ordre du document.
    ///
    /// Format du `message` de l'[`ValidationError`] (fixé, les tests peuvent le comparer) :
    /// `unicité violée : les entrées {other_entry} and {path} ont les mêmes values purpose {leaves}`,
    /// où `{leaves}` est la liste des chemins des feuilles de la clause **relatifs à l'entrée**
    /// (comme écrits dans le modèle, par exemple `serial` ou `a/b`), séparés par `, `. Le message
    /// cite donc les deux entrées.
    NonUniqueValue {
        /// Chemin de la première entrée du groupe, en ordre du document.
        other_entry: DataPath,
        /// Chemins (absolus, normalisés) des feuilles de la clause pour l'entrée fautive, dans
        /// l'ordre de la clause du modèle (`error-info` de RFC 7950 §15.1 : les feuilles en cause).
        leaves: Vec<DataPath>,
    },
    /// Une liste ou liste de feuilles a moins d'entrées que `min-elements` (RFC 7950 §7.7.5,
    /// §15.3). `path` de l'erreur : celui du nœud sous lequel la liste devrait se trouver.
    TooFewElements {
        /// Nom de la liste ou liste de feuilles.
        name: String,
        /// Valeur de `min-elements`.
        minimum: u32,
        /// Nombre d'entrées trouvées.
        found: u32,
    },
    /// Une liste ou liste de feuilles a plus d'entrées que `max-elements` (RFC 7950 §7.7.6, §15.2).
    /// `path` de l'erreur : celui du nœud sous lequel la liste se trouve.
    TooManyElements {
        /// Nom de la liste ou liste de feuilles.
        name: String,
        /// Valeur de `max-elements`.
        maximum: u32,
        /// Nombre d'entrées trouvées.
        found: u32,
    },
    /// Une expression XPath du modèle (`must`, `when`, `path`) est invalide ou ne peut pas être
    /// évaluée : erreur du modèle, pas des données (`XPathError` convertie en texte, ou
    /// dépendance circulaire entre `when`, RFC 7950 §7.21.5). `path` de l'erreur : le nœud
    /// concerné.
    InvalidExpression {
        /// Cause, jamais vide.
        reason: String,
    },
    /// L'arbre et la différence ne viennent pas du même jeu de modèles (`validate_modifications`).
    /// `path` de l'erreur : la racine.
    SchemaDifferent {
        /// Empreinte du schéma de l'arbre (premier argument).
        expected: SchemaFingerprint,
        /// Empreinte du schéma de la différence.
        found: SchemaFingerprint,
    },
}

impl ValidationKind {
    /// Valeur de `error-tag` (RFC 6241 annexe A) pour ce genre.
    ///
    /// ```
    /// use nos_data::errors::ValidationKind;
    ///
    /// assert_eq!(ValidationKind::NodeNotConfig.netconf_label(), "bad-element");
    /// assert_eq!(ValidationKind::NodeUnknown.netconf_label(), "unknown-element");
    /// ```
    pub fn netconf_label(&self) -> &'static str {
        match self {
            ValidationKind::MissingMandatory { .. } | ValidationKind::MissingKey { .. } => {
                "missing-element"
            }
            ValidationKind::MissingMandatoryChoice { .. } => "data-missing",
            ValidationKind::InstanceRequired { .. } => "data-missing",
            ValidationKind::NodeNotConfig => "bad-element",
            ValidationKind::NodeUnknown => "unknown-element",
            ValidationKind::InvalidValue { .. } => "invalid-value",
            ValidationKind::MustViolation { .. }
            | ValidationKind::WhenFalse { .. }
            | ValidationKind::NonUniqueValue { .. }
            | ValidationKind::TooFewElements { .. }
            | ValidationKind::TooManyElements { .. }
            | ValidationKind::InvalidExpression { .. }
            | ValidationKind::SchemaDifferent { .. } => "operation-failed",
        }
    }

    /// Valeur de `error-app-tag` (RFC 7950 §15), si le genre en a une.
    ///
    /// **Attention** : cette méthode rend l'étiquette par défaut du genre (`&'static str`) et
    /// **ignore** l'`error-app-tag` du modèle d'un `must` : pour construire une réponse, utiliser
    /// [`ValidationKind::final_application_label`] (`RFC7950-15.4-MUST-1`).
    ///
    /// ```
    /// use nos_data::errors::ValidationKind;
    ///
    /// assert_eq!(ValidationKind::NodeUnknown.application_label(), None);
    /// ```
    pub fn application_label(&self) -> Option<&'static str> {
        match self {
            ValidationKind::MissingMandatoryChoice { .. } => Some("missing-choice"),
            ValidationKind::MustViolation { .. } => Some("must-violation"),
            ValidationKind::InstanceRequired { .. } => Some("instance-required"),
            ValidationKind::NonUniqueValue { .. } => Some("data-not-unique"),
            ValidationKind::TooFewElements { .. } => Some("too-few-elements"),
            ValidationKind::TooManyElements { .. } => Some("too-many-elements"),
            _ => None,
        }
    }

    /// `error-app-tag` final : celui du modèle pour un `must` qui en a un (`app_model_label`),
    /// sinon celui de [`ValidationKind::application_label`]. Existe parce que ce dernier rend
    /// un `&'static str` (signature de J1, inchangée) et ne peut pas porter un texte du modèle.
    ///
    /// ```no_run
    /// use nos_data::errors::ValidationKind;
    ///
    /// let g = ValidationKind::MustViolation {
    ///     expression: "../mtu > 0".to_owned(),
    ///     model_message: None,
    ///     app_model_label: Some("mtu-trop-petit".to_owned()),
    /// };
    /// assert_eq!(g.final_application_label(), Some("mtu-trop-petit"));
    /// ```
    pub fn final_application_label(&self) -> Option<&str> {
        if let ValidationKind::MustViolation {
            app_model_label: Some(tag),
            ..
        } = self
        {
            Some(tag)
        } else {
            self.application_label()
        }
    }
}

/// Une erreur de validation : où, quoi, et un message lisible.
///
/// `message` est une phrase qui nomme le chemin, la valeur éventuelle et la cause ; son texte exact
/// n'est pas figé (les tests ne le comparent pas). L'ordre `Ord` compare `path`, puis `kind`,
/// puis `message`.
///
/// ```
/// use nos_data::path::DataPath;
/// use nos_data::errors::{ValidationError, ValidationKind};
///
/// let e = ValidationError {
///     path: DataPath::root(),
///     kind: ValidationKind::MissingMandatory { name: "nom".to_owned() },
///     message: "feuille obligatoire absente".to_owned(),
/// };
/// assert_eq!(e.netconf_label(), "missing-element");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ValidationError {
    /// Chemin du nœud en cause (voir chaque [`ValidationKind`]).
    pub path: DataPath,
    /// Ce qui est faux.
    pub kind: ValidationKind,
    /// Phrase lisible, jamais vide.
    pub message: String,
}

impl ValidationError {
    /// `error-tag` de cette erreur (celui de son genre).
    ///
    /// ```
    /// use nos_data::path::DataPath;
    /// use nos_data::errors::{ValidationError, ValidationKind};
    ///
    /// let e = ValidationError {
    ///     path: DataPath::root(),
    ///     kind: ValidationKind::NodeUnknown,
    ///     message: "inconnu".to_owned(),
    /// };
    /// assert_eq!(e.netconf_label(), "unknown-element");
    /// ```
    pub fn netconf_label(&self) -> &'static str {
        self.kind.netconf_label()
    }

    /// `error-app-tag` de cette erreur (celui de son genre).
    ///
    /// **Attention** : ignore l'`error-app-tag` du modèle d'un `must` ; pour construire une réponse,
    /// utiliser [`ValidationError::final_application_label`] (`RFC7950-15.4-MUST-1`).
    ///
    /// ```
    /// use nos_data::path::DataPath;
    /// use nos_data::errors::{ValidationError, ValidationKind};
    ///
    /// let e = ValidationError {
    ///     path: DataPath::root(),
    ///     kind: ValidationKind::NodeUnknown,
    ///     message: "inconnu".to_owned(),
    /// };
    /// assert_eq!(e.application_label(), None);
    /// ```
    pub fn application_label(&self) -> Option<&'static str> {
        self.kind.application_label()
    }

    /// `error-app-tag` final de cette erreur : celui du modèle s'il existe (`must` avec
    /// `error-app-tag`), sinon celui de [`ValidationError::application_label`]. C'est cette
    /// méthode que M6 et M8 appellent pour construire un `<rpc-error>` (RFC 7950 §15.4,
    /// `RFC7950-15.4-MUST-1`).
    ///
    /// ```no_run
    /// # fn exemple(e: &nos_data::errors::ValidationError) {
    /// let _tag: Option<&str> = e.final_application_label();
    /// # }
    /// ```
    pub fn final_application_label(&self) -> Option<&str> {
        self.kind.final_application_label()
    }
}

/// Résultat complet d'une validation : **toutes** les erreurs, pas seulement la première.
///
/// Invariants garantis par `validate` et `revalidate_in` : le rapport rendu en `Err` n'est jamais
/// vide ; `errors` est trié (ordre `Ord` de [`ValidationError`]) et sans doublon exact.
///
/// ```
/// use nos_data::errors::ValidationReport;
///
/// let r = ValidationReport { errors: Vec::new() };
/// assert!(r.is_empty());
/// assert!(r.first_one().is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ValidationReport {
    /// Les erreurs, triées.
    pub errors: Vec<ValidationError>,
}

impl ValidationReport {
    /// `true` s'il n'y a aucune erreur.
    ///
    /// ```
    /// use nos_data::errors::ValidationReport;
    ///
    /// assert!(ValidationReport { errors: Vec::new() }.is_empty());
    /// ```
    pub fn is_empty(&self) -> bool {
        self.errors.is_empty()
    }

    /// La première erreur (dans l'ordre trié), si elle existe.
    ///
    /// ```
    /// use nos_data::errors::ValidationReport;
    ///
    /// assert!(ValidationReport { errors: Vec::new() }.first_one().is_none());
    /// ```
    pub fn first_one(&self) -> Option<&ValidationError> {
        self.errors.first()
    }
}

impl fmt::Display for ValidationReport {
    /// Une ligne par erreur : `<path> : <message>`, séparées par `\n`. Rapport vide :
    /// `validation without error`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.errors.is_empty() {
            return write!(f, "validation sans erreur");
        }
        for (i, e) in self.errors.iter().enumerate() {
            if i > 0 {
                writeln!(f)?;
            }
            write!(f, "{} : {}", e.path, e.message)?;
        }
        Ok(())
    }
}

impl std::error::Error for ValidationReport {}

/// Limite de [`crate::xpath::XPathLimits`] qui a été dépassée.
///
/// ```
/// use nos_data::errors::XPathLimit;
///
/// assert_ne!(XPathLimit::Depth, XPathLimit::Steps);
/// assert_eq!(XPathLimit::Steps.to_string(), "nombre maximal d'étapes d'évaluation");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Error)]
pub enum XPathLimit {
    /// `depth`.
    #[error("profondeur d'imbrication maximale")]
    Depth,
    /// `steps`.
    #[error("nombre maximal d'étapes d'évaluation")]
    Steps,
    /// `set_size`.
    #[error("taille maximale d'un ensemble de nœuds")]
    SetSize,
    /// `text_length`.
    #[error("longueur maximale du texte")]
    TextLength,
}

/// Erreur de l'analyse ou de l'évaluation d'une expression XPath (voir [`crate::xpath`], qui donne
/// le tableau « fonction → erreurs »).
///
/// ```
/// use nos_data::errors::XPathError;
///
/// let e = XPathError::UnknownPrefix { path_prefix: "x".to_owned() };
/// assert_eq!(e.to_string(), "préfixe XPath inconnu : « x »");
///
/// let l = XPathError::LimitExceeded { limit: nos_data::errors::XPathLimit::Depth };
/// assert_eq!(l.to_string(), "limite XPath dépassée : profondeur d'imbrication maximale");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum XPathError {
    /// L'expression est mal formée.
    #[error("expression XPath mal formée à l'octet {position} : {reason}")]
    Syntax {
        /// Décalage en octets UTF-8 du premier caractère fautif (longueur du texte si
        /// l'expression se termine trop tôt).
        position: usize,
        /// Explication, jamais vide.
        reason: String,
    },
    /// Un préfixe n'est pas dans la table (RFC 7950 §6.4) ou son module n'est pas dans le schéma.
    #[error("préfixe XPath inconnu : « {path_prefix} »")]
    UnknownPrefix {
        /// Le préfixe fautif.
        path_prefix: String,
    },
    /// Appel d'une fonction qui n'existe pas (ni de base, ni de RFC 7950 §10, ni ajoutée).
    #[error("fonction XPath inconnue : « {name} »")]
    UnknownFunction {
        /// Nom de la fonction.
        name: String,
    },
    /// Une variable `$name` n'est pas définie.
    #[error("variable XPath absente : « ${name} »")]
    AbsentVariable {
        /// Nom de la variable, sans le `$`.
        name: String,
    },
    /// Mauvais type ou mauvais nombre d'arguments, ou ensemble de nœuds attendu.
    #[error("erreur de type XPath : {reason}")]
    Type {
        /// Explication, jamais vide.
        reason: String,
    },
    /// Une limite de [`crate::xpath::XPathLimits`] est dépassée.
    #[error("limite XPath dépassée : {limit}")]
    LimitExceeded {
        /// La limite dépassée.
        limit: XPathLimit,
    },
    /// Le nœud de contexte (ou un nœud d'un ensemble) n'est pas dans l'arbre.
    #[error("nœud XPath absent de l'arbre : {path}")]
    NodeUnknown {
        /// Chemin du nœud.
        path: DataPath,
    },
}

/// Erreur d'une opération de `nos-data`.
///
/// `Debug + Clone + PartialEq + Eq`, pas de `#[non_exhaustive]`. Les messages (`Display`) disent le
/// chemin, la valeur et la cause. Les variantes ci-dessous sont **définitives** pour J1 ; le tableau
/// des étiquettes est dans la documentation du module.
///
/// ```
/// use nos_data::errors::DataError;
///
/// let e = DataError::ForbiddenDoctype;
/// assert_eq!(e.netconf_label(), "malformed-message");
/// assert_eq!(e.application_label(), None);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DataError {
    /// Un chemin texte est mal formé.
    #[error("chemin « {text} » mal formé à l'octet {position} : {reason}")]
    SyntaxPath {
        /// Le texte reçu, tel quel.
        text: String,
        /// Décalage en octets UTF-8 (à partir de 0) du premier caractère fautif ; égal à la
        /// longueur du texte si le chemin se termine trop tôt.
        position: usize,
        /// Explication, jamais vide.
        reason: String,
    },

    /// Un chemin bien formé désigne un nœud absent du schéma (nom ou module inconnu, nœud d'un
    /// `choice` mal placé...).
    #[error("nœud inconnu dans le schéma : {path}")]
    UnknownPath {
        /// Le chemin fautif (jusqu'au pas inconnu compris).
        path: DataPath,
    },

    /// Un espace de noms XML ne correspond à aucun module implémenté.
    #[error("espace de noms inconnu : « {space} »")]
    UnknownNamespace {
        /// En XML : l'URI reçue, chaîne vide pour un élément sans espace de noms. En JSON : le nom du
        /// module reçu comme préfixe du membre (RFC 7951 §4), chaîne vide pour un membre de premier
        /// niveau sans préfixe.
        space: String,
    },

    /// Une entrée de liste n'a pas toutes ses clés (RFC 7950 §9.13, §7.8.6, §8.3.1).
    #[error("clés manquantes pour {path} : {}", .keys.join(", "))]
    MissingKeys {
        /// Chemin de l'entrée (ou de la liste si le prédicat manque entièrement).
        path: DataPath,
        /// Noms des clés absentes, dans l'ordre de `key` (`"."` pour une liste de feuilles).
        keys: Vec<String>,
    },

    /// Un prédicat ne convient pas au nœud (nom de clé inconnu, clé répétée, prédicat sur un
    /// conteneur ou une feuille, `[.='v']` sur une liste, clés sur une liste de feuilles...).
    #[error("prédicat invalide sur {path} : {reason}")]
    InvalidPredicate {
        /// Chemin du pas fautif.
        path: DataPath,
        /// Explication, jamais vide.
        reason: String,
    },

    /// Une valeur ne respecte pas le type de la feuille (RFC 7950 §8.1, §8.3.1).
    ///
    /// Le chemin est celui de l'instance quand elle est connue ; pour `DataValue::from_lexical` il
    /// est celui du nœud de schéma, sans prédicat.
    #[error("valeur « {value} » invalide pour {path} : {reason}")]
    InvalidValue {
        /// Chemin de la feuille.
        path: DataPath,
        /// La valeur reçue, telle quelle (texte).
        value: String,
        /// La règle violée, jamais vide.
        reason: String,
        /// `error-app-tag` associé à la contrainte violée. **Toujours `None` en J1** : M1 n'expose
        /// pas les `error-app-tag` des énoncés `range`, `length` et `pattern`.
        label_app: Option<String>,
    },

    /// Le nœud n'a pas le genre attendu par l'opération (valeur sur un conteneur, conteneur sans
    /// valeur, liste sans clé, `anydata`, `rpc`...).
    #[error("genre de nœud incompatible pour {path} : {reason}")]
    IncompatibleKind {
        /// Chemin du nœud.
        path: DataPath,
        /// Explication, jamais vide.
        reason: String,
    },

    /// Tentative de changer ou de supprimer seule la clé d'une entrée de liste (RFC 7950 §7.8.2).
    #[error("la clé {path} ne peut être ni modifiée ni supprimée seule")]
    ImmutableKey {
        /// Chemin de la feuille clé.
        path: DataPath,
    },

    /// Des nœuds de plusieurs cas d'un même `choice` sont présents (RFC 7950 §8.1, §8.3.1).
    #[error("plusieurs cas du même choix présents sous {path}")]
    MultipleCases {
        /// Chemin du nœud parent du choix.
        path: DataPath,
    },

    /// Le même nœud apparaît deux fois (feuille, conteneur, entrée de liste ou de liste de
    /// feuilles).
    #[error("élément dupliqué : {path}")]
    DuplicatedItem {
        /// Chemin du second exemplaire.
        path: DataPath,
    },

    /// Un nœud `config false` est présent alors que seule la configuration est permise.
    #[error("le nœud {path} n'est pas de la configuration")]
    NodeNotConfig {
        /// Chemin du nœud.
        path: DataPath,
    },

    /// `create` sur un nœud qui existe (RFC 6241 §7.2, RFC 7950 §7.6.7, §8.3.2).
    #[error("les données existent déjà : {path}")]
    ExistingData {
        /// Chemin du nœud.
        path: DataPath,
    },

    /// `delete` (ou niveau absent avec l'opération par défaut `none`) sur un nœud absent.
    #[error("données absentes : {path}")]
    MissingData {
        /// Chemin du nœud.
        path: DataPath,
    },

    /// `insert="before"` ou `"after"` vise une entrée qui n'existe pas (RFC 7950 §15.7).
    #[error("l'entrée de référence {reference} n'existe pas sous {path}")]
    InstanceMissing {
        /// Chemin de l'entrée à placer.
        path: DataPath,
        /// Texte du prédicat de référence, par exemple `[id='2']` ou `[.='v']`.
        reference: String,
    },

    /// Un attribut n'est pas permis ici (par exemple `insert` hors d'une liste `ordered-by user`,
    /// RFC 7950 §8.3.1).
    #[error("attribut « {attribute} » inconnu ou interdit sur {path}")]
    UnknownAttribute {
        /// Chemin de l'élément.
        path: DataPath,
        /// Nom de l'attribut (`operation`, `insert`, `key`, `value`, `default`...).
        attribute: String,
    },

    /// Un attribut obligatoire manque (`key` ou `value` avec `insert="before"` / `"after"`).
    #[error("attribut « {attribute} » manquant sur {path}")]
    MissingAttribute {
        /// Chemin de l'élément.
        path: DataPath,
        /// Nom de l'attribut manquant.
        attribute: String,
    },

    /// La valeur d'un attribut est invalide (opération inconnue, `insert` inconnu, `key` qui ne
    /// convient pas aux clés de la liste, RFC 7950 §8.3.1).
    #[error("valeur « {value} » invalide pour l'attribut « {attribute} » sur {path}")]
    InvalidAttribute {
        /// Chemin de l'élément.
        path: DataPath,
        /// Nom de l'attribut.
        attribute: String,
        /// La valeur reçue.
        value: String,
    },

    /// Le XML est mal formé ou n'est pas de l'UTF-8 (RFC 6241 §3).
    #[error("XML mal formé (ligne {line}, colonne {column}) : {reason}")]
    XmlMalformed {
        /// Ligne (à partir de 1) ; `0` si la position est inconnue.
        line: u32,
        /// Colonne en caractères (à partir de 1) ; `0` si la position est inconnue.
        column: u32,
        /// Explication, jamais vide.
        reason: String,
    },

    /// Le document contient `<!DOCTYPE` (RFC 6241 §3.2).
    #[error("déclaration de type de document interdite")]
    ForbiddenDoctype,

    /// L'imbrication des éléments dépasse `DecodingOptions::max_depth`.
    #[error("profondeur d'imbrication supérieure à {limit}")]
    ExcessiveDepth {
        /// La limite appliquée.
        limit: usize,
    },

    /// Le JSON est mal formé ou n'est pas de l'UTF-8 (RFC 7951 §5, RFC 7493). Ajout de J4 (WP401).
    #[error("JSON mal formé (ligne {line}, colonne {column}) : {reason}")]
    JsonMalformed {
        /// Ligne (à partir de 1) ; `0` si la position est inconnue.
        line: u32,
        /// Colonne en caractères (à partir de 1) ; `0` si la position est inconnue.
        column: u32,
        /// Explication, jamais vide.
        reason: String,
    },

    /// Un même objet JSON contient deux fois le même nom de membre (I-JSON, RFC 7493 §2.3).
    /// Ajout de J4 (WP401).
    #[error("membre JSON en double « {name} » sous {path}")]
    DuplicateJsonMember {
        /// Chemin du nœud dont l'objet contient le doublon (racine pour le premier niveau).
        path: DataPath,
        /// Le nom du membre tel qu'écrit (avec son préfixe de module éventuel).
        name: String,
    },

    /// Le texte reçu dépasse la taille maximale permise. Ajout de J4 (WP401).
    #[error("texte supérieur à {limit} octets")]
    ExcessiveSize {
        /// La limite appliquée, en octets.
        limit: usize,
    },

    /// L'état de l'arbre ne correspond pas à ce que la différence ou l'opération attend (valeur
    /// `prior` différente, nœud à créer déjà présent, nœud à supprimer absent ou différent...).
    #[error("conflit sur {path} : {reason}")]
    Conflict {
        /// Chemin du nœud en conflit.
        path: DataPath,
        /// Explication, jamais vide.
        reason: String,
    },

    /// Deux objets ne viennent pas du même jeu de modèles (empreintes différentes).
    #[error("schémas différents : attendu {expected}, trouvé {found}")]
    SchemaDifferent {
        /// Empreinte du schéma de l'objet principal (premier argument).
        expected: SchemaFingerprint,
        /// Empreinte du schéma de l'autre objet.
        found: SchemaFingerprint,
    },

    /// La validation a échoué ; le rapport contient toutes les erreurs.
    #[error("validation échouée : {0}")]
    Validation(ValidationReport),

    /// Erreur venue du contrat de M1 (autre que `InvalidValue`, convertie en
    /// [`DataError::InvalidValue`]).
    #[error("erreur de schéma : {0}")]
    Schema(YangError),

    /// Une URI de capacité `with-defaults` est mal formée (RFC 6243 §4.3). Ajout de WP102 à la
    /// liste de la spécification (voir la proposition de contrat).
    #[error("capacité with-defaults invalide « {uri} » : {reason}")]
    InvalidCapability {
        /// L'URI reçue, telle quelle.
        uri: String,
        /// Explication, jamais vide.
        reason: String,
    },
}

impl DataError {
    /// Valeur de `error-tag` (RFC 6241 annexe A) : voir le tableau du module.
    ///
    /// ```
    /// use nos_data::errors::DataError;
    ///
    /// let e = DataError::XmlMalformed { line: 1, column: 3, reason: "balise non fermée".to_owned() };
    /// assert_eq!(e.netconf_label(), "malformed-message");
    /// ```
    pub fn netconf_label(&self) -> &'static str {
        match self {
            DataError::SyntaxPath { .. }
            | DataError::InvalidValue { .. }
            | DataError::ImmutableKey { .. }
            | DataError::InvalidCapability { .. } => "invalid-value",
            DataError::UnknownPath { .. } => "unknown-element",
            DataError::UnknownNamespace { .. } => "unknown-namespace",
            DataError::MissingKeys { .. } => "missing-element",
            DataError::InvalidPredicate { .. }
            | DataError::IncompatibleKind { .. }
            | DataError::MultipleCases { .. }
            | DataError::DuplicatedItem { .. }
            | DataError::NodeNotConfig { .. } => "bad-element",
            DataError::ExistingData { .. } => "data-exists",
            DataError::MissingData { .. } => "data-missing",
            DataError::InstanceMissing { .. } | DataError::InvalidAttribute { .. } => {
                "bad-attribute"
            }
            DataError::UnknownAttribute { .. } => "unknown-attribute",
            DataError::MissingAttribute { .. } => "missing-attribute",
            DataError::XmlMalformed { .. }
            | DataError::ForbiddenDoctype
            | DataError::ExcessiveDepth { .. }
            | DataError::JsonMalformed { .. }
            | DataError::DuplicateJsonMember { .. } => "malformed-message",
            DataError::ExcessiveSize { .. } => "too-big",
            DataError::Conflict { .. } | DataError::SchemaDifferent { .. } => {
                "operation-failed"
            }
            DataError::Validation(report) => match report.first_one() {
                Some(e) => e.netconf_label(),
                None => "operation-failed",
            },
            DataError::Schema(YangError::InvalidValue { .. }) => "invalid-value",
            DataError::Schema(YangError::NodeMissing { .. }) => "unknown-element",
            DataError::Schema(_) => "operation-failed",
        }
    }

    /// Valeur de `error-app-tag` (RFC 7950 §15) : `missing-instance` pour `InstanceMissing`,
    /// `label_app` pour `InvalidValue`, celle de la première erreur pour `Validation`, sinon
    /// `None`.
    ///
    /// ```
    /// use nos_data::path::DataPath;
    /// use nos_data::errors::DataError;
    ///
    /// let e = DataError::InstanceMissing {
    ///     path: DataPath::root(),
    ///     reference: "[id='2']".to_owned(),
    /// };
    /// assert_eq!(e.application_label(), Some("missing-instance"));
    /// ```
    pub fn application_label(&self) -> Option<&str> {
        match self {
            DataError::InstanceMissing { .. } => Some("missing-instance"),
            DataError::InvalidValue { label_app, .. } => label_app.as_deref(),
            DataError::Validation(report) => report
                .first_one()
                .and_then(|e| e.final_application_label()),
            _ => None,
        }
    }

    /// Chemin du nœud en cause, pour les variantes qui en ont un (`None` pour `SyntaxPath`,
    /// `UnknownNamespace`, `XmlMalformed`, `ForbiddenDoctype`, `ExcessiveDepth`,
    /// `JsonMalformed`, `ExcessiveSize`, `SchemaDifferent`, `Validation`, `Schema`, `InvalidCapability`).
    ///
    /// ```
    /// use nos_data::path::DataPath;
    /// use nos_data::errors::DataError;
    ///
    /// let e = DataError::MissingData { path: DataPath::root() };
    /// assert!(e.path().is_some());
    /// assert!(DataError::ForbiddenDoctype.path().is_none());
    /// ```
    pub fn path(&self) -> Option<&DataPath> {
        match self {
            DataError::UnknownPath { path }
            | DataError::MissingKeys { path, .. }
            | DataError::InvalidPredicate { path, .. }
            | DataError::InvalidValue { path, .. }
            | DataError::IncompatibleKind { path, .. }
            | DataError::ImmutableKey { path }
            | DataError::MultipleCases { path }
            | DataError::DuplicatedItem { path }
            | DataError::NodeNotConfig { path }
            | DataError::ExistingData { path }
            | DataError::MissingData { path }
            | DataError::InstanceMissing { path, .. }
            | DataError::UnknownAttribute { path, .. }
            | DataError::MissingAttribute { path, .. }
            | DataError::InvalidAttribute { path, .. }
            | DataError::DuplicateJsonMember { path, .. }
            | DataError::Conflict { path, .. } => Some(path),
            DataError::SyntaxPath { .. }
            | DataError::UnknownNamespace { .. }
            | DataError::XmlMalformed { .. }
            | DataError::ForbiddenDoctype
            | DataError::ExcessiveDepth { .. }
            | DataError::JsonMalformed { .. }
            | DataError::ExcessiveSize { .. }
            | DataError::SchemaDifferent { .. }
            | DataError::Validation(_)
            | DataError::Schema(_)
            | DataError::InvalidCapability { .. } => None,
        }
    }
}

// Assertions de compilation : ces types passent d'un fil à l'autre.
const _: fn() = || {
    fn sendable<T: Send + Sync>() {}
    sendable::<XPathError>();
    sendable::<XPathLimit>();
    sendable::<ValidationError>();
    sendable::<ValidationReport>();
};
