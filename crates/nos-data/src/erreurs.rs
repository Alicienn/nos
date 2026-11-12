//! Erreurs typées de `nos-data` (contrat de WP102).
//!
//! [`ErreurDonnees`] est l'unique type d'erreur des opérations sur les données. Chaque variante
//! sait dire quel `error-tag` NETCONF (RFC 6241 annexe A) et quel `error-app-tag` (RFC 7950 §15)
//! elle produit : M6 et M7 s'en servent pour construire un `<rpc-error>` sans table de
//! correspondance de leur côté.
//!
//! # Table des étiquettes
//!
//! | Variante | `error-tag` | `error-app-tag` |
//! |---|---|---|
//! | `CheminSyntaxe` | `invalid-value` | — |
//! | `CheminInconnu` | `unknown-element` | — |
//! | `EspaceDeNomsInconnu` | `unknown-namespace` | — |
//! | `ClesManquantes` | `missing-element` | — |
//! | `PredicatInvalide` | `bad-element` | — |
//! | `ValeurInvalide` | `invalid-value` | `etiquette_app` (toujours `None` en J1) |
//! | `GenreIncompatible` | `bad-element` | — |
//! | `CleImmuable` | `invalid-value` | — |
//! | `CasMultiples` | `bad-element` | — |
//! | `ElementDuplique` | `bad-element` | — |
//! | `NoeudNonConfig` | `bad-element` | — |
//! | `DonneesExistantes` | `data-exists` | — |
//! | `DonneesManquantes` | `data-missing` | — |
//! | `InstanceManquante` | `bad-attribute` | `missing-instance` |
//! | `AttributInconnu` | `unknown-attribute` | — |
//! | `AttributManquant` | `missing-attribute` | — |
//! | `AttributInvalide` | `bad-attribute` | — |
//! | `XmlMalForme` | `malformed-message` | — |
//! | `DoctypeInterdit` | `malformed-message` | — |
//! | `ProfondeurExcessive` | `malformed-message` | — |
//! | `JsonMalForme` | `malformed-message` | — |
//! | `MembreJsonEnDouble` | `malformed-message` | — |
//! | `TailleExcessive` | `too-big` | — |
//! | `Conflit` | `operation-failed` | — |
//! | `SchemaDifferent` | `operation-failed` | — |
//! | `CapaciteInvalide` | `invalid-value` | — |
//! | `Validation` | celle de la première erreur du rapport (`operation-failed` si le rapport est vide) | celle de la première erreur |
//! | `Schema(ErreurYang::ValeurInvalide)` | `invalid-value` | — |
//! | `Schema(ErreurYang::NoeudIntrouvable)` | `unknown-element` | — |
//! | `Schema(autre)` | `operation-failed` | — |
//!
//! Pour [`GenreValidation`] : `ObligatoireManquant` `missing-element` ; `ChoixObligatoireManquant`
//! `data-missing` avec `missing-choice` (RFC 7950 §15.6) ; `NoeudNonConfig` `bad-element` ;
//! `NoeudInconnu` `unknown-element` ; `ValeurInvalide` `invalid-value` ; `CleManquante`
//! `missing-element`.
//!
//! Ajouts de J2 (WP201, corps à écrire par WP211) pour [`GenreValidation`] :
//!
//! | Genre | `error-tag` | `error-app-tag` par défaut | RFC 7950 |
//! |---|---|---|---|
//! | `MustViolation` | `operation-failed` | `must-violation` (ou celui du modèle, voir `etiquette_application_finale`) | §15.4 |
//! | `WhenFaux` | `operation-failed` | — | §7.21.5 (aucune erreur normalisée) |
//! | `InstanceRequise` | `data-missing` | `instance-required` | §15.5 |
//! | `ValeurNonUnique` | `operation-failed` | `data-not-unique` | §15.1 |
//! | `TropPeuDElements` | `operation-failed` | `too-few-elements` | §15.3 |
//! | `TropDElements` | `operation-failed` | `too-many-elements` | §15.2 |
//! | `ExpressionInvalide` | `operation-failed` | — | §6.4 |
//! | `SchemaDifferent` | `operation-failed` | — | (RFC 6241 annexe A) |
//!
//! [`ErreurXPath`] (erreur de l'évaluateur de [`crate::xpath`]) n'a pas d'étiquette NETCONF : elle ne
//! sort jamais telle quelle vers un client, la validation la convertit en `ExpressionInvalide`.

use std::fmt;

use nos_yang::contexte::EmpreinteSchema;
use nos_yang::erreurs::ErreurYang;
use thiserror::Error;

use crate::chemin::CheminDonnees;

/// Genre d'une erreur trouvée par la validation (voir [`crate::validation`]).
///
/// L'ordre `Ord` est celui de la déclaration des variantes, puis des champs.
///
/// ```
/// use nos_data::erreurs::GenreValidation;
///
/// let g = GenreValidation::ChoixObligatoireManquant { nom: "mode".to_owned() };
/// assert_eq!(g.etiquette_netconf(), "data-missing");
/// assert_eq!(g.etiquette_application(), Some("missing-choice"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum GenreValidation {
    /// Une feuille `mandatory true` manque (RFC 7950 §7.6.5). `chemin` de l'erreur : celui du nœud
    /// sous lequel la feuille devrait se trouver (chemin vide pour une feuille de premier niveau).
    ObligatoireManquant {
        /// Nom de la feuille manquante.
        nom: String,
    },
    /// Un `choice` `mandatory true` n'a aucun cas présent (RFC 7950 §7.9.4, §15.6). `chemin` de
    /// l'erreur : celui du nœud sous lequel le choix se trouve.
    ChoixObligatoireManquant {
        /// Nom du choix.
        nom: String,
    },
    /// Un nœud `config false` est présent alors que la portée est `Config`.
    NoeudNonConfig,
    /// Le nœud n'existe pas dans le schéma (revalidation dans un autre contexte).
    NoeudInconnu,
    /// La valeur n'est plus valide pour le type du nœud (revalidation dans un autre contexte).
    ValeurInvalide {
        /// Valeur en forme canonique de l'ancien contexte.
        valeur: String,
        /// La règle violée (celle de `ErreurYang::ValeurInvalide`).
        raison: String,
    },
    /// Une entrée de liste n'a pas toutes ses clés (revalidation : une clé a été ajoutée au
    /// modèle). `chemin` de l'erreur : celui de l'entrée.
    CleManquante {
        /// Nom de la clé manquante.
        nom: String,
    },
    /// Un `must` du modèle est faux (RFC 7950 §7.5.3, §15.4). `chemin` de l'erreur : le nœud qui
    /// porte le `must`. Le `message` de l'[`ErreurValidation`] est l'`error-message` du modèle
    /// s'il existe, sinon un message par défaut.
    MustViolation {
        /// Texte de l'expression du `must`, tel qu'écrit dans le modèle.
        expression: String,
        /// `error-message` du modèle, s'il existe.
        message_modele: Option<String>,
        /// `error-app-tag` du modèle, s'il existe (il remplace `must-violation`).
        etiquette_app_modele: Option<String>,
    },
    /// Un nœud est présent alors que son `when` est faux (RFC 7950 §7.21.5, §8.1). `chemin` de
    /// l'erreur : le nœud présent.
    WhenFaux {
        /// Texte de l'expression du `when`.
        expression: String,
    },
    /// Un `leafref` (ou un `instance-identifier`) avec `require-instance true` désigne une
    /// instance absente (RFC 7950 §9.9, §15.5). `chemin` de l'erreur : la feuille.
    InstanceRequise {
        /// Valeur de la feuille, en forme canonique.
        valeur: String,
    },
    /// Deux entrées de liste ont les mêmes valeurs pour une clause `unique` (RFC 7950 §7.8.3,
    /// §15.1). `chemin` de l'erreur : l'entrée la plus tardive en ordre du document.
    ///
    /// Format du `message` de l'[`ErreurValidation`] (fixé, les tests peuvent le comparer) :
    /// `unicité violée : les entrées {autre_entree} et {chemin} ont les mêmes valeurs pour {feuilles}`,
    /// où `{feuilles}` est la liste des chemins des feuilles de la clause **relatifs à l'entrée**
    /// (comme écrits dans le modèle, par exemple `serial` ou `a/b`), séparés par `, `. Le message
    /// cite donc les deux entrées.
    ValeurNonUnique {
        /// Chemin de la première entrée du groupe, en ordre du document.
        autre_entree: CheminDonnees,
        /// Chemins (absolus, normalisés) des feuilles de la clause pour l'entrée fautive, dans
        /// l'ordre de la clause du modèle (`error-info` de RFC 7950 §15.1 : les feuilles en cause).
        feuilles: Vec<CheminDonnees>,
    },
    /// Une liste ou liste de feuilles a moins d'entrées que `min-elements` (RFC 7950 §7.7.5,
    /// §15.3). `chemin` de l'erreur : celui du nœud sous lequel la liste devrait se trouver.
    TropPeuDElements {
        /// Nom de la liste ou liste de feuilles.
        nom: String,
        /// Valeur de `min-elements`.
        minimum: u32,
        /// Nombre d'entrées trouvées.
        trouve: u32,
    },
    /// Une liste ou liste de feuilles a plus d'entrées que `max-elements` (RFC 7950 §7.7.6, §15.2).
    /// `chemin` de l'erreur : celui du nœud sous lequel la liste se trouve.
    TropDElements {
        /// Nom de la liste ou liste de feuilles.
        nom: String,
        /// Valeur de `max-elements`.
        maximum: u32,
        /// Nombre d'entrées trouvées.
        trouve: u32,
    },
    /// Une expression XPath du modèle (`must`, `when`, `path`) est invalide ou ne peut pas être
    /// évaluée : erreur du modèle, pas des données (`ErreurXPath` convertie en texte, ou
    /// dépendance circulaire entre `when`, RFC 7950 §7.21.5). `chemin` de l'erreur : le nœud
    /// concerné.
    ExpressionInvalide {
        /// Cause, jamais vide.
        raison: String,
    },
    /// L'arbre et la différence ne viennent pas du même jeu de modèles (`valider_modifications`).
    /// `chemin` de l'erreur : la racine.
    SchemaDifferent {
        /// Empreinte du schéma de l'arbre (premier argument).
        attendu: EmpreinteSchema,
        /// Empreinte du schéma de la différence.
        trouve: EmpreinteSchema,
    },
}

impl GenreValidation {
    /// Valeur de `error-tag` (RFC 6241 annexe A) pour ce genre.
    ///
    /// ```
    /// use nos_data::erreurs::GenreValidation;
    ///
    /// assert_eq!(GenreValidation::NoeudNonConfig.etiquette_netconf(), "bad-element");
    /// assert_eq!(GenreValidation::NoeudInconnu.etiquette_netconf(), "unknown-element");
    /// ```
    pub fn etiquette_netconf(&self) -> &'static str {
        match self {
            GenreValidation::ObligatoireManquant { .. } | GenreValidation::CleManquante { .. } => {
                "missing-element"
            }
            GenreValidation::ChoixObligatoireManquant { .. } => "data-missing",
            GenreValidation::InstanceRequise { .. } => "data-missing",
            GenreValidation::NoeudNonConfig => "bad-element",
            GenreValidation::NoeudInconnu => "unknown-element",
            GenreValidation::ValeurInvalide { .. } => "invalid-value",
            GenreValidation::MustViolation { .. }
            | GenreValidation::WhenFaux { .. }
            | GenreValidation::ValeurNonUnique { .. }
            | GenreValidation::TropPeuDElements { .. }
            | GenreValidation::TropDElements { .. }
            | GenreValidation::ExpressionInvalide { .. }
            | GenreValidation::SchemaDifferent { .. } => "operation-failed",
        }
    }

    /// Valeur de `error-app-tag` (RFC 7950 §15), si le genre en a une.
    ///
    /// **Attention** : cette méthode rend l'étiquette par défaut du genre (`&'static str`) et
    /// **ignore** l'`error-app-tag` du modèle d'un `must` : pour construire une réponse, utiliser
    /// [`GenreValidation::etiquette_application_finale`] (`RFC7950-15.4-MUST-1`).
    ///
    /// ```
    /// use nos_data::erreurs::GenreValidation;
    ///
    /// assert_eq!(GenreValidation::NoeudInconnu.etiquette_application(), None);
    /// ```
    pub fn etiquette_application(&self) -> Option<&'static str> {
        match self {
            GenreValidation::ChoixObligatoireManquant { .. } => Some("missing-choice"),
            GenreValidation::MustViolation { .. } => Some("must-violation"),
            GenreValidation::InstanceRequise { .. } => Some("instance-required"),
            GenreValidation::ValeurNonUnique { .. } => Some("data-not-unique"),
            GenreValidation::TropPeuDElements { .. } => Some("too-few-elements"),
            GenreValidation::TropDElements { .. } => Some("too-many-elements"),
            _ => None,
        }
    }

    /// `error-app-tag` final : celui du modèle pour un `must` qui en a un (`etiquette_app_modele`),
    /// sinon celui de [`GenreValidation::etiquette_application`]. Existe parce que ce dernier rend
    /// un `&'static str` (signature de J1, inchangée) et ne peut pas porter un texte du modèle.
    ///
    /// ```no_run
    /// use nos_data::erreurs::GenreValidation;
    ///
    /// let g = GenreValidation::MustViolation {
    ///     expression: "../mtu > 0".to_owned(),
    ///     message_modele: None,
    ///     etiquette_app_modele: Some("mtu-trop-petit".to_owned()),
    /// };
    /// assert_eq!(g.etiquette_application_finale(), Some("mtu-trop-petit"));
    /// ```
    pub fn etiquette_application_finale(&self) -> Option<&str> {
        if let GenreValidation::MustViolation {
            etiquette_app_modele: Some(tag),
            ..
        } = self
        {
            Some(tag)
        } else {
            self.etiquette_application()
        }
    }
}

/// Une erreur de validation : où, quoi, et un message lisible.
///
/// `message` est une phrase qui nomme le chemin, la valeur éventuelle et la cause ; son texte exact
/// n'est pas figé (les tests ne le comparent pas). L'ordre `Ord` compare `chemin`, puis `genre`,
/// puis `message`.
///
/// ```
/// use nos_data::chemin::CheminDonnees;
/// use nos_data::erreurs::{ErreurValidation, GenreValidation};
///
/// let e = ErreurValidation {
///     chemin: CheminDonnees::racine(),
///     genre: GenreValidation::ObligatoireManquant { nom: "nom".to_owned() },
///     message: "feuille obligatoire absente".to_owned(),
/// };
/// assert_eq!(e.etiquette_netconf(), "missing-element");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ErreurValidation {
    /// Chemin du nœud en cause (voir chaque [`GenreValidation`]).
    pub chemin: CheminDonnees,
    /// Ce qui est faux.
    pub genre: GenreValidation,
    /// Phrase lisible, jamais vide.
    pub message: String,
}

impl ErreurValidation {
    /// `error-tag` de cette erreur (celui de son genre).
    ///
    /// ```
    /// use nos_data::chemin::CheminDonnees;
    /// use nos_data::erreurs::{ErreurValidation, GenreValidation};
    ///
    /// let e = ErreurValidation {
    ///     chemin: CheminDonnees::racine(),
    ///     genre: GenreValidation::NoeudInconnu,
    ///     message: "inconnu".to_owned(),
    /// };
    /// assert_eq!(e.etiquette_netconf(), "unknown-element");
    /// ```
    pub fn etiquette_netconf(&self) -> &'static str {
        self.genre.etiquette_netconf()
    }

    /// `error-app-tag` de cette erreur (celui de son genre).
    ///
    /// **Attention** : ignore l'`error-app-tag` du modèle d'un `must` ; pour construire une réponse,
    /// utiliser [`ErreurValidation::etiquette_application_finale`] (`RFC7950-15.4-MUST-1`).
    ///
    /// ```
    /// use nos_data::chemin::CheminDonnees;
    /// use nos_data::erreurs::{ErreurValidation, GenreValidation};
    ///
    /// let e = ErreurValidation {
    ///     chemin: CheminDonnees::racine(),
    ///     genre: GenreValidation::NoeudInconnu,
    ///     message: "inconnu".to_owned(),
    /// };
    /// assert_eq!(e.etiquette_application(), None);
    /// ```
    pub fn etiquette_application(&self) -> Option<&'static str> {
        self.genre.etiquette_application()
    }

    /// `error-app-tag` final de cette erreur : celui du modèle s'il existe (`must` avec
    /// `error-app-tag`), sinon celui de [`ErreurValidation::etiquette_application`]. C'est cette
    /// méthode que M6 et M8 appellent pour construire un `<rpc-error>` (RFC 7950 §15.4,
    /// `RFC7950-15.4-MUST-1`).
    ///
    /// ```no_run
    /// # fn exemple(e: &nos_data::erreurs::ErreurValidation) {
    /// let _tag: Option<&str> = e.etiquette_application_finale();
    /// # }
    /// ```
    pub fn etiquette_application_finale(&self) -> Option<&str> {
        self.genre.etiquette_application_finale()
    }
}

/// Résultat complet d'une validation : **toutes** les erreurs, pas seulement la première.
///
/// Invariants garantis par `valider` et `revalider_dans` : le rapport rendu en `Err` n'est jamais
/// vide ; `erreurs` est trié (ordre `Ord` de [`ErreurValidation`]) et sans doublon exact.
///
/// ```
/// use nos_data::erreurs::RapportValidation;
///
/// let r = RapportValidation { erreurs: Vec::new() };
/// assert!(r.est_vide());
/// assert!(r.premiere().is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RapportValidation {
    /// Les erreurs, triées.
    pub erreurs: Vec<ErreurValidation>,
}

impl RapportValidation {
    /// `true` s'il n'y a aucune erreur.
    ///
    /// ```
    /// use nos_data::erreurs::RapportValidation;
    ///
    /// assert!(RapportValidation { erreurs: Vec::new() }.est_vide());
    /// ```
    pub fn est_vide(&self) -> bool {
        self.erreurs.is_empty()
    }

    /// La première erreur (dans l'ordre trié), si elle existe.
    ///
    /// ```
    /// use nos_data::erreurs::RapportValidation;
    ///
    /// assert!(RapportValidation { erreurs: Vec::new() }.premiere().is_none());
    /// ```
    pub fn premiere(&self) -> Option<&ErreurValidation> {
        self.erreurs.first()
    }
}

impl fmt::Display for RapportValidation {
    /// Une ligne par erreur : `<chemin> : <message>`, séparées par `\n`. Rapport vide :
    /// `validation sans erreur`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.erreurs.is_empty() {
            return write!(f, "validation sans erreur");
        }
        for (i, e) in self.erreurs.iter().enumerate() {
            if i > 0 {
                writeln!(f)?;
            }
            write!(f, "{} : {}", e.chemin, e.message)?;
        }
        Ok(())
    }
}

impl std::error::Error for RapportValidation {}

/// Limite de [`crate::xpath::LimitesXPath`] qui a été dépassée.
///
/// ```
/// use nos_data::erreurs::LimiteXPath;
///
/// assert_ne!(LimiteXPath::Profondeur, LimiteXPath::Etapes);
/// assert_eq!(LimiteXPath::Etapes.to_string(), "nombre maximal d'étapes d'évaluation");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Error)]
pub enum LimiteXPath {
    /// `profondeur`.
    #[error("profondeur d'imbrication maximale")]
    Profondeur,
    /// `etapes`.
    #[error("nombre maximal d'étapes d'évaluation")]
    Etapes,
    /// `taille_ensemble`.
    #[error("taille maximale d'un ensemble de nœuds")]
    TailleEnsemble,
    /// `longueur_texte`.
    #[error("longueur maximale du texte")]
    LongueurTexte,
}

/// Erreur de l'analyse ou de l'évaluation d'une expression XPath (voir [`crate::xpath`], qui donne
/// le tableau « fonction → erreurs »).
///
/// ```
/// use nos_data::erreurs::ErreurXPath;
///
/// let e = ErreurXPath::PrefixeInconnu { prefixe: "x".to_owned() };
/// assert_eq!(e.to_string(), "préfixe XPath inconnu : « x »");
///
/// let l = ErreurXPath::LimiteDepassee { limite: nos_data::erreurs::LimiteXPath::Profondeur };
/// assert_eq!(l.to_string(), "limite XPath dépassée : profondeur d'imbrication maximale");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ErreurXPath {
    /// L'expression est mal formée.
    #[error("expression XPath mal formée à l'octet {position} : {raison}")]
    Syntaxe {
        /// Décalage en octets UTF-8 du premier caractère fautif (longueur du texte si
        /// l'expression se termine trop tôt).
        position: usize,
        /// Explication, jamais vide.
        raison: String,
    },
    /// Un préfixe n'est pas dans la table (RFC 7950 §6.4) ou son module n'est pas dans le schéma.
    #[error("préfixe XPath inconnu : « {prefixe} »")]
    PrefixeInconnu {
        /// Le préfixe fautif.
        prefixe: String,
    },
    /// Appel d'une fonction qui n'existe pas (ni de base, ni de RFC 7950 §10, ni ajoutée).
    #[error("fonction XPath inconnue : « {nom} »")]
    FonctionInconnue {
        /// Nom de la fonction.
        nom: String,
    },
    /// Une variable `$nom` n'est pas définie.
    #[error("variable XPath absente : « ${nom} »")]
    VariableAbsente {
        /// Nom de la variable, sans le `$`.
        nom: String,
    },
    /// Mauvais type ou mauvais nombre d'arguments, ou ensemble de nœuds attendu.
    #[error("erreur de type XPath : {raison}")]
    Type {
        /// Explication, jamais vide.
        raison: String,
    },
    /// Une limite de [`crate::xpath::LimitesXPath`] est dépassée.
    #[error("limite XPath dépassée : {limite}")]
    LimiteDepassee {
        /// La limite dépassée.
        limite: LimiteXPath,
    },
    /// Le nœud de contexte (ou un nœud d'un ensemble) n'est pas dans l'arbre.
    #[error("nœud XPath absent de l'arbre : {chemin}")]
    NoeudInconnu {
        /// Chemin du nœud.
        chemin: CheminDonnees,
    },
}

/// Erreur d'une opération de `nos-data`.
///
/// `Debug + Clone + PartialEq + Eq`, pas de `#[non_exhaustive]`. Les messages (`Display`) disent le
/// chemin, la valeur et la cause. Les variantes ci-dessous sont **définitives** pour J1 ; le tableau
/// des étiquettes est dans la documentation du module.
///
/// ```
/// use nos_data::erreurs::ErreurDonnees;
///
/// let e = ErreurDonnees::DoctypeInterdit;
/// assert_eq!(e.etiquette_netconf(), "malformed-message");
/// assert_eq!(e.etiquette_application(), None);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ErreurDonnees {
    /// Un chemin texte est mal formé.
    #[error("chemin « {texte} » mal formé à l'octet {position} : {raison}")]
    CheminSyntaxe {
        /// Le texte reçu, tel quel.
        texte: String,
        /// Décalage en octets UTF-8 (à partir de 0) du premier caractère fautif ; égal à la
        /// longueur du texte si le chemin se termine trop tôt.
        position: usize,
        /// Explication, jamais vide.
        raison: String,
    },

    /// Un chemin bien formé désigne un nœud absent du schéma (nom ou module inconnu, nœud d'un
    /// `choice` mal placé...).
    #[error("nœud inconnu dans le schéma : {chemin}")]
    CheminInconnu {
        /// Le chemin fautif (jusqu'au pas inconnu compris).
        chemin: CheminDonnees,
    },

    /// Un espace de noms XML ne correspond à aucun module implémenté.
    #[error("espace de noms inconnu : « {espace} »")]
    EspaceDeNomsInconnu {
        /// En XML : l'URI reçue, chaîne vide pour un élément sans espace de noms. En JSON : le nom du
        /// module reçu comme préfixe du membre (RFC 7951 §4), chaîne vide pour un membre de premier
        /// niveau sans préfixe.
        espace: String,
    },

    /// Une entrée de liste n'a pas toutes ses clés (RFC 7950 §9.13, §7.8.6, §8.3.1).
    #[error("clés manquantes pour {chemin} : {}", .cles.join(", "))]
    ClesManquantes {
        /// Chemin de l'entrée (ou de la liste si le prédicat manque entièrement).
        chemin: CheminDonnees,
        /// Noms des clés absentes, dans l'ordre de `key` (`"."` pour une liste de feuilles).
        cles: Vec<String>,
    },

    /// Un prédicat ne convient pas au nœud (nom de clé inconnu, clé répétée, prédicat sur un
    /// conteneur ou une feuille, `[.='v']` sur une liste, clés sur une liste de feuilles...).
    #[error("prédicat invalide sur {chemin} : {raison}")]
    PredicatInvalide {
        /// Chemin du pas fautif.
        chemin: CheminDonnees,
        /// Explication, jamais vide.
        raison: String,
    },

    /// Une valeur ne respecte pas le type de la feuille (RFC 7950 §8.1, §8.3.1).
    ///
    /// Le chemin est celui de l'instance quand elle est connue ; pour `Valeur::depuis_lexical` il
    /// est celui du nœud de schéma, sans prédicat.
    #[error("valeur « {valeur} » invalide pour {chemin} : {raison}")]
    ValeurInvalide {
        /// Chemin de la feuille.
        chemin: CheminDonnees,
        /// La valeur reçue, telle quelle (texte).
        valeur: String,
        /// La règle violée, jamais vide.
        raison: String,
        /// `error-app-tag` associé à la contrainte violée. **Toujours `None` en J1** : M1 n'expose
        /// pas les `error-app-tag` des énoncés `range`, `length` et `pattern`.
        etiquette_app: Option<String>,
    },

    /// Le nœud n'a pas le genre attendu par l'opération (valeur sur un conteneur, conteneur sans
    /// valeur, liste sans clé, `anydata`, `rpc`...).
    #[error("genre de nœud incompatible pour {chemin} : {raison}")]
    GenreIncompatible {
        /// Chemin du nœud.
        chemin: CheminDonnees,
        /// Explication, jamais vide.
        raison: String,
    },

    /// Tentative de changer ou de supprimer seule la clé d'une entrée de liste (RFC 7950 §7.8.2).
    #[error("la clé {chemin} ne peut être ni modifiée ni supprimée seule")]
    CleImmuable {
        /// Chemin de la feuille clé.
        chemin: CheminDonnees,
    },

    /// Des nœuds de plusieurs cas d'un même `choice` sont présents (RFC 7950 §8.1, §8.3.1).
    #[error("plusieurs cas du même choix présents sous {chemin}")]
    CasMultiples {
        /// Chemin du nœud parent du choix.
        chemin: CheminDonnees,
    },

    /// Le même nœud apparaît deux fois (feuille, conteneur, entrée de liste ou de liste de
    /// feuilles).
    #[error("élément dupliqué : {chemin}")]
    ElementDuplique {
        /// Chemin du second exemplaire.
        chemin: CheminDonnees,
    },

    /// Un nœud `config false` est présent alors que seule la configuration est permise.
    #[error("le nœud {chemin} n'est pas de la configuration")]
    NoeudNonConfig {
        /// Chemin du nœud.
        chemin: CheminDonnees,
    },

    /// `create` sur un nœud qui existe (RFC 6241 §7.2, RFC 7950 §7.6.7, §8.3.2).
    #[error("les données existent déjà : {chemin}")]
    DonneesExistantes {
        /// Chemin du nœud.
        chemin: CheminDonnees,
    },

    /// `delete` (ou niveau absent avec l'opération par défaut `none`) sur un nœud absent.
    #[error("données absentes : {chemin}")]
    DonneesManquantes {
        /// Chemin du nœud.
        chemin: CheminDonnees,
    },

    /// `insert="before"` ou `"after"` vise une entrée qui n'existe pas (RFC 7950 §15.7).
    #[error("l'entrée de référence {reference} n'existe pas sous {chemin}")]
    InstanceManquante {
        /// Chemin de l'entrée à placer.
        chemin: CheminDonnees,
        /// Texte du prédicat de référence, par exemple `[id='2']` ou `[.='v']`.
        reference: String,
    },

    /// Un attribut n'est pas permis ici (par exemple `insert` hors d'une liste `ordered-by user`,
    /// RFC 7950 §8.3.1).
    #[error("attribut « {attribut} » inconnu ou interdit sur {chemin}")]
    AttributInconnu {
        /// Chemin de l'élément.
        chemin: CheminDonnees,
        /// Nom de l'attribut (`operation`, `insert`, `key`, `value`, `default`...).
        attribut: String,
    },

    /// Un attribut obligatoire manque (`key` ou `value` avec `insert="before"` / `"after"`).
    #[error("attribut « {attribut} » manquant sur {chemin}")]
    AttributManquant {
        /// Chemin de l'élément.
        chemin: CheminDonnees,
        /// Nom de l'attribut manquant.
        attribut: String,
    },

    /// La valeur d'un attribut est invalide (opération inconnue, `insert` inconnu, `key` qui ne
    /// convient pas aux clés de la liste, RFC 7950 §8.3.1).
    #[error("valeur « {valeur} » invalide pour l'attribut « {attribut} » sur {chemin}")]
    AttributInvalide {
        /// Chemin de l'élément.
        chemin: CheminDonnees,
        /// Nom de l'attribut.
        attribut: String,
        /// La valeur reçue.
        valeur: String,
    },

    /// Le XML est mal formé ou n'est pas de l'UTF-8 (RFC 6241 §3).
    #[error("XML mal formé (ligne {ligne}, colonne {colonne}) : {raison}")]
    XmlMalForme {
        /// Ligne (à partir de 1) ; `0` si la position est inconnue.
        ligne: u32,
        /// Colonne en caractères (à partir de 1) ; `0` si la position est inconnue.
        colonne: u32,
        /// Explication, jamais vide.
        raison: String,
    },

    /// Le document contient `<!DOCTYPE` (RFC 6241 §3.2).
    #[error("déclaration de type de document interdite")]
    DoctypeInterdit,

    /// L'imbrication des éléments dépasse `OptionsDecodage::profondeur_max`.
    #[error("profondeur d'imbrication supérieure à {limite}")]
    ProfondeurExcessive {
        /// La limite appliquée.
        limite: usize,
    },

    /// Le JSON est mal formé ou n'est pas de l'UTF-8 (RFC 7951 §5, RFC 7493). Ajout de J4 (WP401).
    #[error("JSON mal formé (ligne {ligne}, colonne {colonne}) : {raison}")]
    JsonMalForme {
        /// Ligne (à partir de 1) ; `0` si la position est inconnue.
        ligne: u32,
        /// Colonne en caractères (à partir de 1) ; `0` si la position est inconnue.
        colonne: u32,
        /// Explication, jamais vide.
        raison: String,
    },

    /// Un même objet JSON contient deux fois le même nom de membre (I-JSON, RFC 7493 §2.3).
    /// Ajout de J4 (WP401).
    #[error("membre JSON en double « {nom} » sous {chemin}")]
    MembreJsonEnDouble {
        /// Chemin du nœud dont l'objet contient le doublon (racine pour le premier niveau).
        chemin: CheminDonnees,
        /// Le nom du membre tel qu'écrit (avec son préfixe de module éventuel).
        nom: String,
    },

    /// Le texte reçu dépasse la taille maximale permise. Ajout de J4 (WP401).
    #[error("texte supérieur à {limite} octets")]
    TailleExcessive {
        /// La limite appliquée, en octets.
        limite: usize,
    },

    /// L'état de l'arbre ne correspond pas à ce que la différence ou l'opération attend (valeur
    /// `avant` différente, nœud à créer déjà présent, nœud à supprimer absent ou différent...).
    #[error("conflit sur {chemin} : {raison}")]
    Conflit {
        /// Chemin du nœud en conflit.
        chemin: CheminDonnees,
        /// Explication, jamais vide.
        raison: String,
    },

    /// Deux objets ne viennent pas du même jeu de modèles (empreintes différentes).
    #[error("schémas différents : attendu {attendu}, trouvé {trouve}")]
    SchemaDifferent {
        /// Empreinte du schéma de l'objet principal (premier argument).
        attendu: EmpreinteSchema,
        /// Empreinte du schéma de l'autre objet.
        trouve: EmpreinteSchema,
    },

    /// La validation a échoué ; le rapport contient toutes les erreurs.
    #[error("validation échouée : {0}")]
    Validation(RapportValidation),

    /// Erreur venue du contrat de M1 (autre que `ValeurInvalide`, convertie en
    /// [`ErreurDonnees::ValeurInvalide`]).
    #[error("erreur de schéma : {0}")]
    Schema(ErreurYang),

    /// Une URI de capacité `with-defaults` est mal formée (RFC 6243 §4.3). Ajout de WP102 à la
    /// liste de la spécification (voir la proposition de contrat).
    #[error("capacité with-defaults invalide « {uri} » : {raison}")]
    CapaciteInvalide {
        /// L'URI reçue, telle quelle.
        uri: String,
        /// Explication, jamais vide.
        raison: String,
    },
}

impl ErreurDonnees {
    /// Valeur de `error-tag` (RFC 6241 annexe A) : voir le tableau du module.
    ///
    /// ```
    /// use nos_data::erreurs::ErreurDonnees;
    ///
    /// let e = ErreurDonnees::XmlMalForme { ligne: 1, colonne: 3, raison: "balise non fermée".to_owned() };
    /// assert_eq!(e.etiquette_netconf(), "malformed-message");
    /// ```
    pub fn etiquette_netconf(&self) -> &'static str {
        match self {
            ErreurDonnees::CheminSyntaxe { .. }
            | ErreurDonnees::ValeurInvalide { .. }
            | ErreurDonnees::CleImmuable { .. }
            | ErreurDonnees::CapaciteInvalide { .. } => "invalid-value",
            ErreurDonnees::CheminInconnu { .. } => "unknown-element",
            ErreurDonnees::EspaceDeNomsInconnu { .. } => "unknown-namespace",
            ErreurDonnees::ClesManquantes { .. } => "missing-element",
            ErreurDonnees::PredicatInvalide { .. }
            | ErreurDonnees::GenreIncompatible { .. }
            | ErreurDonnees::CasMultiples { .. }
            | ErreurDonnees::ElementDuplique { .. }
            | ErreurDonnees::NoeudNonConfig { .. } => "bad-element",
            ErreurDonnees::DonneesExistantes { .. } => "data-exists",
            ErreurDonnees::DonneesManquantes { .. } => "data-missing",
            ErreurDonnees::InstanceManquante { .. } | ErreurDonnees::AttributInvalide { .. } => {
                "bad-attribute"
            }
            ErreurDonnees::AttributInconnu { .. } => "unknown-attribute",
            ErreurDonnees::AttributManquant { .. } => "missing-attribute",
            ErreurDonnees::XmlMalForme { .. }
            | ErreurDonnees::DoctypeInterdit
            | ErreurDonnees::ProfondeurExcessive { .. }
            | ErreurDonnees::JsonMalForme { .. }
            | ErreurDonnees::MembreJsonEnDouble { .. } => "malformed-message",
            ErreurDonnees::TailleExcessive { .. } => "too-big",
            ErreurDonnees::Conflit { .. } | ErreurDonnees::SchemaDifferent { .. } => {
                "operation-failed"
            }
            ErreurDonnees::Validation(rapport) => match rapport.premiere() {
                Some(e) => e.etiquette_netconf(),
                None => "operation-failed",
            },
            ErreurDonnees::Schema(ErreurYang::ValeurInvalide { .. }) => "invalid-value",
            ErreurDonnees::Schema(ErreurYang::NoeudIntrouvable { .. }) => "unknown-element",
            ErreurDonnees::Schema(_) => "operation-failed",
        }
    }

    /// Valeur de `error-app-tag` (RFC 7950 §15) : `missing-instance` pour `InstanceManquante`,
    /// `etiquette_app` pour `ValeurInvalide`, celle de la première erreur pour `Validation`, sinon
    /// `None`.
    ///
    /// ```
    /// use nos_data::chemin::CheminDonnees;
    /// use nos_data::erreurs::ErreurDonnees;
    ///
    /// let e = ErreurDonnees::InstanceManquante {
    ///     chemin: CheminDonnees::racine(),
    ///     reference: "[id='2']".to_owned(),
    /// };
    /// assert_eq!(e.etiquette_application(), Some("missing-instance"));
    /// ```
    pub fn etiquette_application(&self) -> Option<&str> {
        match self {
            ErreurDonnees::InstanceManquante { .. } => Some("missing-instance"),
            ErreurDonnees::ValeurInvalide { etiquette_app, .. } => etiquette_app.as_deref(),
            ErreurDonnees::Validation(rapport) => rapport
                .premiere()
                .and_then(|e| e.etiquette_application_finale()),
            _ => None,
        }
    }

    /// Chemin du nœud en cause, pour les variantes qui en ont un (`None` pour `CheminSyntaxe`,
    /// `EspaceDeNomsInconnu`, `XmlMalForme`, `DoctypeInterdit`, `ProfondeurExcessive`,
    /// `JsonMalForme`, `TailleExcessive`, `SchemaDifferent`, `Validation`, `Schema`, `CapaciteInvalide`).
    ///
    /// ```
    /// use nos_data::chemin::CheminDonnees;
    /// use nos_data::erreurs::ErreurDonnees;
    ///
    /// let e = ErreurDonnees::DonneesManquantes { chemin: CheminDonnees::racine() };
    /// assert!(e.chemin().is_some());
    /// assert!(ErreurDonnees::DoctypeInterdit.chemin().is_none());
    /// ```
    pub fn chemin(&self) -> Option<&CheminDonnees> {
        match self {
            ErreurDonnees::CheminInconnu { chemin }
            | ErreurDonnees::ClesManquantes { chemin, .. }
            | ErreurDonnees::PredicatInvalide { chemin, .. }
            | ErreurDonnees::ValeurInvalide { chemin, .. }
            | ErreurDonnees::GenreIncompatible { chemin, .. }
            | ErreurDonnees::CleImmuable { chemin }
            | ErreurDonnees::CasMultiples { chemin }
            | ErreurDonnees::ElementDuplique { chemin }
            | ErreurDonnees::NoeudNonConfig { chemin }
            | ErreurDonnees::DonneesExistantes { chemin }
            | ErreurDonnees::DonneesManquantes { chemin }
            | ErreurDonnees::InstanceManquante { chemin, .. }
            | ErreurDonnees::AttributInconnu { chemin, .. }
            | ErreurDonnees::AttributManquant { chemin, .. }
            | ErreurDonnees::AttributInvalide { chemin, .. }
            | ErreurDonnees::MembreJsonEnDouble { chemin, .. }
            | ErreurDonnees::Conflit { chemin, .. } => Some(chemin),
            ErreurDonnees::CheminSyntaxe { .. }
            | ErreurDonnees::EspaceDeNomsInconnu { .. }
            | ErreurDonnees::XmlMalForme { .. }
            | ErreurDonnees::DoctypeInterdit
            | ErreurDonnees::ProfondeurExcessive { .. }
            | ErreurDonnees::JsonMalForme { .. }
            | ErreurDonnees::TailleExcessive { .. }
            | ErreurDonnees::SchemaDifferent { .. }
            | ErreurDonnees::Validation(_)
            | ErreurDonnees::Schema(_)
            | ErreurDonnees::CapaciteInvalide { .. } => None,
        }
    }
}

// Assertions de compilation : ces types passent d'un fil à l'autre.
const _: fn() = || {
    fn envoyable<T: Send + Sync>() {}
    envoyable::<ErreurXPath>();
    envoyable::<LimiteXPath>();
    envoyable::<ErreurValidation>();
    envoyable::<RapportValidation>();
};
