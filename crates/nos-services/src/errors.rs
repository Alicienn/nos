//! Erreurs typées de `nos-services` (contrat de WP302, jalon J3).
//!
//! Ce fichier est **complet** (aucun `unimplemented!()`) : aucun paquet de code ne le possède après
//! WP302, donc les types, les messages, [`PositionTemplate`] et [`ServiceError::error_code`] sont
//! écrits ici. La proposition `agentwork/proposals/contrats/WP302-contrat-j3-services.md` (§10)
//! donne le tableau « fonction → erreurs possibles » et l'**ordre** dans lequel une fonction rend ses
//! erreurs.
//!
//! - [`TemplateError`] : tout ce qui peut aller mal en lisant ou en évaluant un template XML ; chaque
//!   variante porte une [`PositionTemplate`] (`file:line:column`).
//! - [`ServiceError`] : l'erreur de toutes les autres fonctions du module (mémoire, cycle, registre,
//!   prévisualisation, bac à sable). Elle range les erreurs de `nos-data` et de `nos-txn` **sans
//!   conversion implicite** (pas de `From`).
//!
//! `ServiceError` n'est ni `Clone` ni `PartialEq` : `TxnError` (J1, J2) ne l'est pas, et ce contrat ne
//! peut pas changer `nos-txn`. Les tests comparent avec `matches!`.

use std::fmt;

use nos_data::path::DataPath;
use nos_data::errors::{DataError, XPathError};
use nos_txn::errors::TxnError;
use thiserror::Error;

use crate::memory::IdInstance;
use crate::preview::PreviewFormat;

/// Position dans un fichier de template : ligne et colonne **à partir de 1**, colonne comptée en
/// **caractères** (valeurs scalaires Unicode) et non en octets. `Display` : `file:line:column`,
/// comme les messages de NSO (`NSO-TEMPLATE-MACRO-07`).
///
/// Règles de position (valables pour toutes les erreurs de template) : celle d'une **instruction** de
/// traitement est celle de son `<?`, celle d'une **expression** est celle de son `{`, celle d'un
/// **élément** est celle de son `<`. Un saut de ligne est `\n`, `\r\n` ou un `\r` seul ; un octet
/// d'ordre des octets (BOM) en tête de fichier n'est pas compté.
///
/// ```
/// use nos_services::errors::PositionTemplate;
///
/// let p = PositionTemplate::new_value("service.xml", 19, 8);
/// assert_eq!(p.to_string(), "service.xml:19:8");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PositionTemplate {
    /// Nom du fichier (ou nom du template) tel que donné à `Template::parse`.
    pub file: String,
    /// Ligne, à partir de 1.
    pub line: u32,
    /// Colonne en caractères, à partir de 1.
    pub column: u32,
}

impl PositionTemplate {
    /// Construit une position (sans contrôle).
    ///
    /// ```
    /// use nos_services::errors::PositionTemplate;
    ///
    /// let p = PositionTemplate::new_value("t.xml", 1, 1);
    /// assert_eq!((p.line, p.column), (1, 1));
    /// ```
    pub fn new_value(file: &str, line: u32, column: u32) -> PositionTemplate {
        PositionTemplate {
            file: file.to_owned(),
            line,
            column,
        }
    }
}

impl fmt::Display for PositionTemplate {
    /// `file:line:column`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}:{}", self.file, self.line, self.column)
    }
}

/// Limite dépassée par un template ou par une demande de service.
///
/// ```
/// use nos_services::errors::TemplateLimit;
///
/// assert_eq!(TemplateLimit::Iterations.to_string(), "nombre d'itérations");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TemplateLimit {
    /// Taille du fichier de template (plus de 8 Mio).
    Size,
    /// Profondeur d'imbrication (éléments, blocs d'instructions, macros, appels de `foreach`).
    Depth,
    /// Nombre total de tours de `foreach` et de `for`.
    Iterations,
    /// Nombre d'effets produits par une application de template.
    Effects,
    /// Nombre de nœuds produits par l'expansion des macros.
    Expansion,
    /// Nombre d'opérations d'une demande de service (plus de 1 000 000).
    Operations,
    /// Taille de la mémoire de service sérialisée (plus de 256 Mio).
    MemorySize,
}

impl fmt::Display for TemplateLimit {
    /// Nom de la limite, en français.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            TemplateLimit::Size => "taille du template",
            TemplateLimit::Depth => "profondeur d'imbrication",
            TemplateLimit::Iterations => "nombre d'itérations",
            TemplateLimit::Effects => "nombre d'effets",
            TemplateLimit::Expansion => "expansion des macros",
            TemplateLimit::Operations => "nombre d'opérations",
            TemplateLimit::MemorySize => "taille de la mémoire de service",
        };
        f.write_str(text)
    }
}

/// Erreur de lecture (`Template::parse`) ou d'évaluation (`Template::apply`) d'un template.
///
/// Les 21 premières variantes sont celles du contrat ; les trois dernières (`ReservedVariable`,
/// `MacroAlreadyDefined`, `UnknownDevice`) sont ajoutées à la fin. Toutes portent une position (voir
/// [`TemplateError::position`]). `Clone + PartialEq + Eq` : deux analyses du même texte donnent des
/// erreurs égales.
///
/// ```
/// use nos_services::errors::{TemplateError, PositionTemplate};
///
/// let e = TemplateError::InvalidRoot { position: PositionTemplate::new_value("t.xml", 1, 1) };
/// assert_eq!(e.position().to_string(), "t.xml:1:1");
/// assert!(e.to_string().starts_with("t.xml:1:1"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TemplateError {
    /// Le texte n'est pas du XML bien formé (voir la proposition §3.2 pour la position).
    #[error("{position} : XML invalide : {reason}")]
    XmlInvalid {
        /// Où.
        position: PositionTemplate,
        /// Ce qui est invalide, sans recopier le texte du template.
        reason: String,
    },
    /// La racine n'est pas `config-template` dans l'espace de noms de config Tail-f, ou le document
    /// n'a pas de racine (position `1:1`).
    #[error(
        "{position} : la racine doit être config-template dans l'espace de noms http://tail-f.com/ns/config/1.0"
    )]
    InvalidRoot {
        /// Où.
        position: PositionTemplate,
    },
    /// Instruction de traitement inconnue.
    #[error("{position} : instruction inconnue « {name} »")]
    UnknownInstruction {
        /// Où (le `<?`).
        position: PositionTemplate,
        /// Nom de l'instruction.
        name: String,
    },
    /// Instruction ouverte (`if`, `foreach`, `for`, `macro`, `if-ned-id*`) sans `end` / `endmacro`.
    #[error("{position} : l'instruction « {instruction} » n'est pas fermée")]
    InstructionNotClosed {
        /// Où : l'**ouverture**.
        position: PositionTemplate,
        /// Nom de l'instruction ouverte.
        instruction: String,
    },
    /// `elif`, `else`, `end` ou `endmacro` sans ouverture correspondante, ou `macro` hors de la tête.
    #[error("{position} : instruction « {name} » inattendue")]
    UnexpectedInstruction {
        /// Où (le `<?`).
        position: PositionTemplate,
        /// Nom de l'instruction.
        name: String,
    },
    /// Instruction connue mais hors du jalon J3 : `if-ned-id*`, `cbtype` autre que `create`.
    #[error("{position} : « {name} » n'est pas pris en charge dans cette version")]
    InstructionNotSupported {
        /// Où.
        position: PositionTemplate,
        /// Nom de l'instruction ou de l'attribut.
        name: String,
    },
    /// Argument d'instruction ou valeur `{...}` mal formé : accolade non fermée, expression vide, `=`
    /// manquant, clause de `for` absente, argument en trop.
    #[error("{position} : expression mal formée « {expression} » : {reason}")]
    MalformedExpression {
        /// Où (l'accolade ouvrante, ou le `<?` quand l'erreur est celle de l'instruction).
        position: PositionTemplate,
        /// Le texte fautif (jamais une valeur secrète : un template n'en contient pas).
        expression: String,
        /// Explication.
        reason: String,
    },
    /// Valeur d'attribut refusée (`tags`, `child-tags`, `inherit`, `insert`, `value`, `guard`,
    /// `servicepoint`, `cbtype`, `xmlns`) ou attribut inconnu.
    #[error("{position} : attribut {name}=« {value} » invalide")]
    InvalidAttribute {
        /// Où (le `<` de l'élément).
        position: PositionTemplate,
        /// Nom de l'attribut.
        name: String,
        /// Valeur donnée.
        value: String,
    },
    /// `expand` d'une macro qui n'existe pas (ou pas encore).
    #[error("{position} : macro inconnue « {name} »")]
    MacroUnknown {
        /// Où (le `<?` de l'`expand`).
        position: PositionTemplate,
        /// Nom de la macro.
        name: String,
    },
    /// Définition de macro à l'intérieur d'une autre définition.
    #[error("{position} : une macro ne peut pas être définie dans une autre macro")]
    MacroNested {
        /// Où (le `<?macro` intérieur).
        position: PositionTemplate,
    },
    /// `expand` sans valeur pour un paramètre qui n'a pas de valeur par défaut.
    #[error("{position} : la macro « {macro_name} » demande le paramètre « {parameter} »")]
    MacroMissingParameter {
        /// Où (le `<?` de l'`expand`).
        position: PositionTemplate,
        /// Nom de la macro.
        macro_name: String,
        /// Paramètre sans valeur.
        parameter: String,
    },
    /// Élément de config dont l'espace de noms n'est connu d'**aucun** équipement (mode strict ;
    /// rendue par `Template::apply` avant tout effet, `NSO-TEMPLATE-NAMESPACE-02`).
    #[error("{position} : espace de noms « {space} » inconnu de tous les équipements")]
    UnknownNamespace {
        /// Où (le `<` de l'élément).
        position: PositionTemplate,
        /// L'espace de noms.
        space: String,
    },
    /// Élément absent du schéma de l'équipement.
    #[error("{position} : nœud « {path} » inconnu du schéma de l'équipement")]
    NodeUnknown {
        /// Où (le `<` de l'élément).
        position: PositionTemplate,
        /// Chemin textuel du nœud fautif, relatif à la config de l'équipement.
        path: String,
    },
    /// Valeur refusée pour son type YANG. La raison ne recopie **jamais** la valeur refusée
    /// (elle peut être une valeur de config sensible) : elle dit le type attendu et la règle violée.
    #[error("{position} : valeur refusée pour {path} : {reason}")]
    InvalidValue {
        /// Où (l'élément feuille).
        position: PositionTemplate,
        /// Chemin de la feuille, relatif à la config de l'équipement.
        path: DataPath,
        /// Explication (celle de `nos-data`).
        reason: String,
    },
    /// Erreur de l'évaluateur XPath, avec la position de l'expression.
    #[error("{position} : {error}")]
    ExpressionXPath {
        /// Où (l'accolade ouvrante de l'expression).
        position: PositionTemplate,
        /// L'erreur de `nos-data` (`Syntax`, `UnknownPrefix`, `Type`, `NodeUnknown`…).
        error: Box<XPathError>,
    },
    /// Variable utilisée sans avoir été définie (ni par le contexte, ni par `set` / `for`, ni prédéfinie).
    #[error("{position} : variable « ${name} » absente")]
    AbsentVariable {
        /// Où (l'expression).
        position: PositionTemplate,
        /// Nom de la variable, sans le `$`.
        name: String,
    },
    /// `switch-context` d'un nom jamais sauvé par `save-context`.
    #[error("{position} : contexte « {name} » inconnu")]
    UnknownContext {
        /// Où (le `<?`).
        position: PositionTemplate,
        /// Nom demandé.
        name: String,
    },
    /// `set-root-node`, `set-context-node` ou `copy-tree` dont l'expression ne donne pas exactement
    /// un nœud.
    #[error("{position} : « {instruction} » demande exactement un nœud, {found_all} trouvé(s)")]
    NonUniqueSet {
        /// Où (le `<?`).
        position: PositionTemplate,
        /// Nom de l'instruction.
        instruction: String,
        /// Nombre de nœuds obtenus.
        found_all: usize,
    },
    /// `tags="create"` sur un nœud qui existe déjà.
    #[error("{position} : create sur un nœud existant : {path}")]
    ExistingCreation {
        /// Où (l'élément).
        position: PositionTemplate,
        /// Chemin du nœud, relatif à la config de l'équipement.
        path: DataPath,
    },
    /// Une limite est dépassée (`TemplateLimits`, taille du fichier, expansion des macros).
    #[error("{position} : limite dépassée : {limit}")]
    LimitExceeded {
        /// Où.
        position: PositionTemplate,
        /// La limite.
        limit: TemplateLimit,
    },
    /// Erreur dans le texte d'une macro : `call` est la position de l'`expand`, `source` l'erreur
    /// trouvée dans le corps (position dans le fichier qui définit la macro).
    #[error("{call} : dans la macro appelée ici : {source}")]
    InMacro {
        /// Position de l'`expand`.
        call: PositionTemplate,
        /// L'erreur du corps de la macro.
        source: Box<TemplateError>,
    },
    /// `set` ou `for` qui affecte une variable prédéfinie (`DEVICE`, `TEMPLATE_NAME`).
    #[error("{position} : la variable « {name} » est prédéfinie et ne se modifie pas")]
    ReservedVariable {
        /// Où (le `<?`).
        position: PositionTemplate,
        /// Nom de la variable.
        name: String,
    },
    /// Deux définitions de la même macro dans un template.
    #[error("{position} : la macro « {name} » est déjà définie")]
    MacroAlreadyDefined {
        /// Où (le second `<?macro`).
        position: PositionTemplate,
        /// Nom de la macro.
        name: String,
    },
    /// Équipement nommé par le template qui n'est pas fourni par `SchemasProvider`
    /// (`Template::apply` ; `CycleServices::compute` la range en `AbsentDeviceSchema`).
    #[error("{position} : équipement « {device} » inconnu")]
    UnknownDevice {
        /// Où (l'élément `device`).
        position: PositionTemplate,
        /// Nom de l'équipement.
        device: String,
    },
}

impl TemplateError {
    /// Position de l'erreur ; pour `InMacro`, celle de l'appel. Fonction écrite.
    ///
    /// ```
    /// use nos_services::errors::{TemplateError, PositionTemplate};
    ///
    /// let call = PositionTemplate::new_value("t.xml", 19, 1);
    /// let source = TemplateError::MacroNested { position: PositionTemplate::new_value("t.xml", 3, 1) };
    /// let e = TemplateError::InMacro { call: call.clone(), source: Box::new(source) };
    /// assert_eq!(e.position(), &call);
    /// ```
    pub fn position(&self) -> &PositionTemplate {
        match self {
            TemplateError::XmlInvalid { position, .. }
            | TemplateError::InvalidRoot { position }
            | TemplateError::UnknownInstruction { position, .. }
            | TemplateError::InstructionNotClosed { position, .. }
            | TemplateError::UnexpectedInstruction { position, .. }
            | TemplateError::InstructionNotSupported { position, .. }
            | TemplateError::MalformedExpression { position, .. }
            | TemplateError::InvalidAttribute { position, .. }
            | TemplateError::MacroUnknown { position, .. }
            | TemplateError::MacroNested { position }
            | TemplateError::MacroMissingParameter { position, .. }
            | TemplateError::UnknownNamespace { position, .. }
            | TemplateError::NodeUnknown { position, .. }
            | TemplateError::InvalidValue { position, .. }
            | TemplateError::ExpressionXPath { position, .. }
            | TemplateError::AbsentVariable { position, .. }
            | TemplateError::UnknownContext { position, .. }
            | TemplateError::NonUniqueSet { position, .. }
            | TemplateError::ExistingCreation { position, .. }
            | TemplateError::LimitExceeded { position, .. }
            | TemplateError::ReservedVariable { position, .. }
            | TemplateError::MacroAlreadyDefined { position, .. }
            | TemplateError::UnknownDevice { position, .. } => position,
            TemplateError::InMacro { call, .. } => call,
        }
    }
}

/// Erreur d'une fonction de `nos-services` hors lecture de template.
///
/// Les erreurs des modules voisins sont dans une `Box` (lint `result_large_err`) et rangées
/// **explicitement** (aucun `From`). `Debug` + `Error` seulement : voir la documentation du module.
///
/// ```
/// use nos_services::errors::ServiceError;
///
/// let e = ServiceError::UnknownServicePoint { point: "vpn".to_owned() };
/// assert_eq!(e.error_code(), "PointServiceInconnu");
/// assert!(e.to_string().contains("vpn"));
/// ```
#[derive(Debug, Error)]
pub enum ServiceError {
    /// Erreur de lecture ou d'évaluation d'un template.
    #[error("template : {0}")]
    Template(Box<TemplateError>),
    /// Point de service absent du registre (ou nom vide).
    #[error("point de service « {point} » inconnu")]
    UnknownServicePoint {
        /// Le point demandé (ou, pour une instance, le chemin de schéma sans point de service).
        point: String,
    },
    /// Une seconde implémentation pour un point déjà enregistré, quelle que soit sa nature.
    #[error("point de service « {point} » déjà enregistré")]
    ServicePointAlreadyRecorded {
        /// Le point.
        point: String,
    },
    /// Instance absente de la mémoire (ou des données pour `Create` et `Modify`).
    #[error("instance de service {instance} inconnue")]
    InstanceUnknown {
        /// L'instance.
        instance: IdInstance,
    },
    /// Instance déjà dans la mémoire (`record`, `Create`).
    #[error("instance de service {instance} déjà existante")]
    InstanceAlreadyExisting {
        /// L'instance.
        instance: IdInstance,
    },
    /// Une même instance nommée deux fois dans une demande (par exemple modifiée et supprimée).
    #[error("l'instance {instance} figure plusieurs fois dans la demande")]
    OperationsConflict {
        /// L'instance.
        instance: IdInstance,
    },
    /// Erreur de `nos-data` (chemin, valeur, validation).
    #[error("données : {0}")]
    Data(Box<DataError>),
    /// Erreur de `nos-txn` (planification, application). Code selon `exit_code_transaction`.
    #[error("{0}")]
    Transaction(Box<TxnError>),
    /// Octets de mémoire de service illisibles (troncature, version inconnue, incohérence).
    #[error("mémoire de service corrompue : {reason}")]
    CorruptedMemory {
        /// Explication (dit la version quand c'est la cause).
        reason: String,
    },
    /// Équipement sans schéma dans `SchemasProvider` (ou dans le bac à sable).
    #[error("schéma de l'équipement « {device} » absent")]
    AbsentDeviceSchema {
        /// Nom de l'équipement.
        device: String,
    },
    /// Un rappel Rust de point de service a échoué.
    #[error("le rappel du point de service « {point} » a échoué : {reason}")]
    CallbackFailed {
        /// Le point.
        point: String,
        /// Pourquoi.
        reason: String,
    },
    /// Format de prévisualisation impossible avec les éléments donnés (`Native` sans `PlanTransaction`).
    #[error("format de prévisualisation « {format} » indisponible")]
    UnavailableFormat {
        /// Le format demandé.
        format: PreviewFormat,
    },
    /// Le stockage de la mémoire de service a refusé de charger ou de préparer l'annexe.
    #[error("stockage de la mémoire de service : {reason}")]
    MemoryStorage {
        /// Pourquoi.
        reason: String,
    },
    /// Limite dépassée (`Operations`, `MemorySize`).
    #[error("limite dépassée : {limit}")]
    LimitExceeded {
        /// La limite.
        limit: TemplateLimit,
    },
    /// Équipement refusé (nom invalide pour l'inventaire, profil vide, doublon, schéma différent de
    /// celui de la config) par le bac à sable ou par la construction de la transaction.
    #[error("équipement « {device} » refusé : {reason}")]
    InvalidDevice {
        /// Nom de l'équipement.
        device: String,
        /// Pourquoi.
        reason: String,
    },
    /// Fraîcheur : sous les verrous, une copie d'équipement ou une annexe de mémoire lue par `compute`
    /// a changé depuis ; rien n'est écrit (code 5, comme `TransactionConflict`).
    #[error("conflit : {element} a changé depuis le calcul du plan")]
    ServiceConflict {
        /// Ce qui a changé : `device <name>` ou `annex <clusteré>`.
        element: String,
    },
}

impl ServiceError {
    /// Nom stable de la variante, pour les journaux et les scénarios. Fonction écrite.
    ///
    /// ```
    /// use nos_services::errors::{ServiceError, TemplateLimit};
    ///
    /// let e = ServiceError::LimitExceeded { limit: TemplateLimit::Operations };
    /// assert_eq!(e.error_code(), "LimiteDepassee");
    /// ```
    pub fn error_code(&self) -> &'static str {
        match self {
            ServiceError::Template(_) => "Template",
            ServiceError::UnknownServicePoint { .. } => "PointServiceInconnu",
            ServiceError::ServicePointAlreadyRecorded { .. } => "PointServiceDejaEnregistre",
            ServiceError::InstanceUnknown { .. } => "InstanceInconnue",
            ServiceError::InstanceAlreadyExisting { .. } => "InstanceDejaExistante",
            ServiceError::OperationsConflict { .. } => "ConflitOperations",
            ServiceError::Data(_) => "Donnees",
            ServiceError::Transaction(_) => "Transaction",
            ServiceError::CorruptedMemory { .. } => "MemoireCorrompue",
            ServiceError::AbsentDeviceSchema { .. } => "SchemaEquipementAbsent",
            ServiceError::CallbackFailed { .. } => "RappelEchoue",
            ServiceError::UnavailableFormat { .. } => "FormatIndisponible",
            ServiceError::MemoryStorage { .. } => "StockageMemoire",
            ServiceError::LimitExceeded { .. } => "LimiteDepassee",
            ServiceError::InvalidDevice { .. } => "EquipementInvalide",
            ServiceError::ServiceConflict { .. } => "ConflitService",
        }
    }
}
