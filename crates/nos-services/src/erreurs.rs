//! Erreurs typées de `nos-services` (contrat de WP302, jalon J3).
//!
//! Ce fichier est **complet** (aucun `unimplemented!()`) : aucun paquet de code ne le possède après
//! WP302, donc les types, les messages, [`PositionTemplate`] et [`ErreurService::code_erreur`] sont
//! écrits ici. La proposition `agentwork/propositions/contrats/WP302-contrat-j3-services.md` (§10)
//! donne le tableau « fonction → erreurs possibles » et l'**ordre** dans lequel une fonction rend ses
//! erreurs.
//!
//! - [`ErreurTemplate`] : tout ce qui peut aller mal en lisant ou en évaluant un template XML ; chaque
//!   variante porte une [`PositionTemplate`] (`fichier:ligne:colonne`).
//! - [`ErreurService`] : l'erreur de toutes les autres fonctions du module (mémoire, cycle, registre,
//!   prévisualisation, bac à sable). Elle range les erreurs de `nos-data` et de `nos-txn` **sans
//!   conversion implicite** (pas de `From`).
//!
//! `ErreurService` n'est ni `Clone` ni `PartialEq` : `ErreurTxn` (J1, J2) ne l'est pas, et ce contrat ne
//! peut pas changer `nos-txn`. Les tests comparent avec `matches!`.

use std::fmt;

use nos_data::chemin::CheminDonnees;
use nos_data::erreurs::{ErreurDonnees, ErreurXPath};
use nos_txn::erreurs::ErreurTxn;
use thiserror::Error;

use crate::memoire::IdInstance;
use crate::previsualisation::FormatPrevisualisation;

/// Position dans un fichier de template : ligne et colonne **à partir de 1**, colonne comptée en
/// **caractères** (valeurs scalaires Unicode) et non en octets. `Display` : `fichier:ligne:colonne`,
/// comme les messages de NSO (`NSO-TEMPLATE-MACRO-07`).
///
/// Règles de position (valables pour toutes les erreurs de template) : celle d'une **instruction** de
/// traitement est celle de son `<?`, celle d'une **expression** est celle de son `{`, celle d'un
/// **élément** est celle de son `<`. Un saut de ligne est `\n`, `\r\n` ou un `\r` seul ; un octet
/// d'ordre des octets (BOM) en tête de fichier n'est pas compté.
///
/// ```
/// use nos_services::erreurs::PositionTemplate;
///
/// let p = PositionTemplate::nouvelle("service.xml", 19, 8);
/// assert_eq!(p.to_string(), "service.xml:19:8");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PositionTemplate {
    /// Nom du fichier (ou nom du template) tel que donné à `Template::analyser`.
    pub fichier: String,
    /// Ligne, à partir de 1.
    pub ligne: u32,
    /// Colonne en caractères, à partir de 1.
    pub colonne: u32,
}

impl PositionTemplate {
    /// Construit une position (sans contrôle).
    ///
    /// ```
    /// use nos_services::erreurs::PositionTemplate;
    ///
    /// let p = PositionTemplate::nouvelle("t.xml", 1, 1);
    /// assert_eq!((p.ligne, p.colonne), (1, 1));
    /// ```
    pub fn nouvelle(fichier: &str, ligne: u32, colonne: u32) -> PositionTemplate {
        PositionTemplate {
            fichier: fichier.to_owned(),
            ligne,
            colonne,
        }
    }
}

impl fmt::Display for PositionTemplate {
    /// `fichier:ligne:colonne`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}:{}", self.fichier, self.ligne, self.colonne)
    }
}

/// Limite dépassée par un template ou par une demande de service.
///
/// ```
/// use nos_services::erreurs::LimiteTemplate;
///
/// assert_eq!(LimiteTemplate::Iterations.to_string(), "nombre d'itérations");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LimiteTemplate {
    /// Taille du fichier de template (plus de 8 Mio).
    Taille,
    /// Profondeur d'imbrication (éléments, blocs d'instructions, macros, appels de `foreach`).
    Profondeur,
    /// Nombre total de tours de `foreach` et de `for`.
    Iterations,
    /// Nombre d'effets produits par une application de template.
    Effets,
    /// Nombre de nœuds produits par l'expansion des macros.
    Expansion,
    /// Nombre d'opérations d'une demande de service (plus de 1 000 000).
    Operations,
    /// Taille de la mémoire de service sérialisée (plus de 256 Mio).
    TailleMemoire,
}

impl fmt::Display for LimiteTemplate {
    /// Nom de la limite, en français.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let texte = match self {
            LimiteTemplate::Taille => "taille du template",
            LimiteTemplate::Profondeur => "profondeur d'imbrication",
            LimiteTemplate::Iterations => "nombre d'itérations",
            LimiteTemplate::Effets => "nombre d'effets",
            LimiteTemplate::Expansion => "expansion des macros",
            LimiteTemplate::Operations => "nombre d'opérations",
            LimiteTemplate::TailleMemoire => "taille de la mémoire de service",
        };
        f.write_str(texte)
    }
}

/// Erreur de lecture (`Template::analyser`) ou d'évaluation (`Template::appliquer`) d'un template.
///
/// Les 21 premières variantes sont celles du contrat ; les trois dernières (`VariableReservee`,
/// `MacroDejaDefinie`, `EquipementInconnu`) sont ajoutées à la fin. Toutes portent une position (voir
/// [`ErreurTemplate::position`]). `Clone + PartialEq + Eq` : deux analyses du même texte donnent des
/// erreurs égales.
///
/// ```
/// use nos_services::erreurs::{ErreurTemplate, PositionTemplate};
///
/// let e = ErreurTemplate::RacineInvalide { position: PositionTemplate::nouvelle("t.xml", 1, 1) };
/// assert_eq!(e.position().to_string(), "t.xml:1:1");
/// assert!(e.to_string().starts_with("t.xml:1:1"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ErreurTemplate {
    /// Le texte n'est pas du XML bien formé (voir la proposition §3.2 pour la position).
    #[error("{position} : XML invalide : {raison}")]
    XmlInvalide {
        /// Où.
        position: PositionTemplate,
        /// Ce qui est invalide, sans recopier le texte du template.
        raison: String,
    },
    /// La racine n'est pas `config-template` dans l'espace de noms de config Tail-f, ou le document
    /// n'a pas de racine (position `1:1`).
    #[error(
        "{position} : la racine doit être config-template dans l'espace de noms http://tail-f.com/ns/config/1.0"
    )]
    RacineInvalide {
        /// Où.
        position: PositionTemplate,
    },
    /// Instruction de traitement inconnue.
    #[error("{position} : instruction inconnue « {nom} »")]
    InstructionInconnue {
        /// Où (le `<?`).
        position: PositionTemplate,
        /// Nom de l'instruction.
        nom: String,
    },
    /// Instruction ouverte (`if`, `foreach`, `for`, `macro`, `if-ned-id*`) sans `end` / `endmacro`.
    #[error("{position} : l'instruction « {instruction} » n'est pas fermée")]
    InstructionNonFermee {
        /// Où : l'**ouverture**.
        position: PositionTemplate,
        /// Nom de l'instruction ouverte.
        instruction: String,
    },
    /// `elif`, `else`, `end` ou `endmacro` sans ouverture correspondante, ou `macro` hors de la tête.
    #[error("{position} : instruction « {nom} » inattendue")]
    InstructionInattendue {
        /// Où (le `<?`).
        position: PositionTemplate,
        /// Nom de l'instruction.
        nom: String,
    },
    /// Instruction connue mais hors du jalon J3 : `if-ned-id*`, `cbtype` autre que `create`.
    #[error("{position} : « {nom} » n'est pas pris en charge dans cette version")]
    InstructionNonSupportee {
        /// Où.
        position: PositionTemplate,
        /// Nom de l'instruction ou de l'attribut.
        nom: String,
    },
    /// Argument d'instruction ou valeur `{...}` mal formé : accolade non fermée, expression vide, `=`
    /// manquant, clause de `for` absente, argument en trop.
    #[error("{position} : expression mal formée « {expression} » : {raison}")]
    ExpressionMalFormee {
        /// Où (l'accolade ouvrante, ou le `<?` quand l'erreur est celle de l'instruction).
        position: PositionTemplate,
        /// Le texte fautif (jamais une valeur secrète : un template n'en contient pas).
        expression: String,
        /// Explication.
        raison: String,
    },
    /// Valeur d'attribut refusée (`tags`, `child-tags`, `inherit`, `insert`, `value`, `guard`,
    /// `servicepoint`, `cbtype`, `xmlns`) ou attribut inconnu.
    #[error("{position} : attribut {nom}=« {valeur} » invalide")]
    AttributInvalide {
        /// Où (le `<` de l'élément).
        position: PositionTemplate,
        /// Nom de l'attribut.
        nom: String,
        /// Valeur donnée.
        valeur: String,
    },
    /// `expand` d'une macro qui n'existe pas (ou pas encore).
    #[error("{position} : macro inconnue « {nom} »")]
    MacroInconnue {
        /// Où (le `<?` de l'`expand`).
        position: PositionTemplate,
        /// Nom de la macro.
        nom: String,
    },
    /// Définition de macro à l'intérieur d'une autre définition.
    #[error("{position} : une macro ne peut pas être définie dans une autre macro")]
    MacroImbriquee {
        /// Où (le `<?macro` intérieur).
        position: PositionTemplate,
    },
    /// `expand` sans valeur pour un paramètre qui n'a pas de valeur par défaut.
    #[error("{position} : la macro « {macro_nom} » demande le paramètre « {parametre} »")]
    MacroParametreManquant {
        /// Où (le `<?` de l'`expand`).
        position: PositionTemplate,
        /// Nom de la macro.
        macro_nom: String,
        /// Paramètre sans valeur.
        parametre: String,
    },
    /// Élément de config dont l'espace de noms n'est connu d'**aucun** équipement (mode strict ;
    /// rendue par `Template::appliquer` avant tout effet, `NSO-TEMPLATE-NAMESPACE-02`).
    #[error("{position} : espace de noms « {espace} » inconnu de tous les équipements")]
    EspaceDeNomsInconnu {
        /// Où (le `<` de l'élément).
        position: PositionTemplate,
        /// L'espace de noms.
        espace: String,
    },
    /// Élément absent du schéma de l'équipement.
    #[error("{position} : nœud « {chemin} » inconnu du schéma de l'équipement")]
    NoeudInconnu {
        /// Où (le `<` de l'élément).
        position: PositionTemplate,
        /// Chemin textuel du nœud fautif, relatif à la config de l'équipement.
        chemin: String,
    },
    /// Valeur refusée pour son type YANG. La raison ne recopie **jamais** la valeur refusée
    /// (elle peut être une valeur de config sensible) : elle dit le type attendu et la règle violée.
    #[error("{position} : valeur refusée pour {chemin} : {raison}")]
    ValeurInvalide {
        /// Où (l'élément feuille).
        position: PositionTemplate,
        /// Chemin de la feuille, relatif à la config de l'équipement.
        chemin: CheminDonnees,
        /// Explication (celle de `nos-data`).
        raison: String,
    },
    /// Erreur de l'évaluateur XPath, avec la position de l'expression.
    #[error("{position} : {erreur}")]
    ExpressionXPath {
        /// Où (l'accolade ouvrante de l'expression).
        position: PositionTemplate,
        /// L'erreur de `nos-data` (`Syntaxe`, `PrefixeInconnu`, `Type`, `NoeudInconnu`…).
        erreur: Box<ErreurXPath>,
    },
    /// Variable utilisée sans avoir été définie (ni par le contexte, ni par `set` / `for`, ni prédéfinie).
    #[error("{position} : variable « ${nom} » absente")]
    VariableAbsente {
        /// Où (l'expression).
        position: PositionTemplate,
        /// Nom de la variable, sans le `$`.
        nom: String,
    },
    /// `switch-context` d'un nom jamais sauvé par `save-context`.
    #[error("{position} : contexte « {nom} » inconnu")]
    ContexteInconnu {
        /// Où (le `<?`).
        position: PositionTemplate,
        /// Nom demandé.
        nom: String,
    },
    /// `set-root-node`, `set-context-node` ou `copy-tree` dont l'expression ne donne pas exactement
    /// un nœud.
    #[error("{position} : « {instruction} » demande exactement un nœud, {trouves} trouvé(s)")]
    EnsembleNonUnique {
        /// Où (le `<?`).
        position: PositionTemplate,
        /// Nom de l'instruction.
        instruction: String,
        /// Nombre de nœuds obtenus.
        trouves: usize,
    },
    /// `tags="create"` sur un nœud qui existe déjà.
    #[error("{position} : create sur un nœud existant : {chemin}")]
    CreationExistante {
        /// Où (l'élément).
        position: PositionTemplate,
        /// Chemin du nœud, relatif à la config de l'équipement.
        chemin: CheminDonnees,
    },
    /// Une limite est dépassée (`LimitesTemplate`, taille du fichier, expansion des macros).
    #[error("{position} : limite dépassée : {limite}")]
    LimiteDepassee {
        /// Où.
        position: PositionTemplate,
        /// La limite.
        limite: LimiteTemplate,
    },
    /// Erreur dans le texte d'une macro : `appel` est la position de l'`expand`, `source` l'erreur
    /// trouvée dans le corps (position dans le fichier qui définit la macro).
    #[error("{appel} : dans la macro appelée ici : {source}")]
    DansMacro {
        /// Position de l'`expand`.
        appel: PositionTemplate,
        /// L'erreur du corps de la macro.
        source: Box<ErreurTemplate>,
    },
    /// `set` ou `for` qui affecte une variable prédéfinie (`DEVICE`, `TEMPLATE_NAME`).
    #[error("{position} : la variable « {nom} » est prédéfinie et ne se modifie pas")]
    VariableReservee {
        /// Où (le `<?`).
        position: PositionTemplate,
        /// Nom de la variable.
        nom: String,
    },
    /// Deux définitions de la même macro dans un template.
    #[error("{position} : la macro « {nom} » est déjà définie")]
    MacroDejaDefinie {
        /// Où (le second `<?macro`).
        position: PositionTemplate,
        /// Nom de la macro.
        nom: String,
    },
    /// Équipement nommé par le template qui n'est pas fourni par `FournisseurSchemas`
    /// (`Template::appliquer` ; `CycleServices::calculer` la range en `SchemaEquipementAbsent`).
    #[error("{position} : équipement « {equipement} » inconnu")]
    EquipementInconnu {
        /// Où (l'élément `device`).
        position: PositionTemplate,
        /// Nom de l'équipement.
        equipement: String,
    },
}

impl ErreurTemplate {
    /// Position de l'erreur ; pour `DansMacro`, celle de l'appel. Fonction écrite.
    ///
    /// ```
    /// use nos_services::erreurs::{ErreurTemplate, PositionTemplate};
    ///
    /// let appel = PositionTemplate::nouvelle("t.xml", 19, 1);
    /// let source = ErreurTemplate::MacroImbriquee { position: PositionTemplate::nouvelle("t.xml", 3, 1) };
    /// let e = ErreurTemplate::DansMacro { appel: appel.clone(), source: Box::new(source) };
    /// assert_eq!(e.position(), &appel);
    /// ```
    pub fn position(&self) -> &PositionTemplate {
        match self {
            ErreurTemplate::XmlInvalide { position, .. }
            | ErreurTemplate::RacineInvalide { position }
            | ErreurTemplate::InstructionInconnue { position, .. }
            | ErreurTemplate::InstructionNonFermee { position, .. }
            | ErreurTemplate::InstructionInattendue { position, .. }
            | ErreurTemplate::InstructionNonSupportee { position, .. }
            | ErreurTemplate::ExpressionMalFormee { position, .. }
            | ErreurTemplate::AttributInvalide { position, .. }
            | ErreurTemplate::MacroInconnue { position, .. }
            | ErreurTemplate::MacroImbriquee { position }
            | ErreurTemplate::MacroParametreManquant { position, .. }
            | ErreurTemplate::EspaceDeNomsInconnu { position, .. }
            | ErreurTemplate::NoeudInconnu { position, .. }
            | ErreurTemplate::ValeurInvalide { position, .. }
            | ErreurTemplate::ExpressionXPath { position, .. }
            | ErreurTemplate::VariableAbsente { position, .. }
            | ErreurTemplate::ContexteInconnu { position, .. }
            | ErreurTemplate::EnsembleNonUnique { position, .. }
            | ErreurTemplate::CreationExistante { position, .. }
            | ErreurTemplate::LimiteDepassee { position, .. }
            | ErreurTemplate::VariableReservee { position, .. }
            | ErreurTemplate::MacroDejaDefinie { position, .. }
            | ErreurTemplate::EquipementInconnu { position, .. } => position,
            ErreurTemplate::DansMacro { appel, .. } => appel,
        }
    }
}

/// Erreur d'une fonction de `nos-services` hors lecture de template.
///
/// Les erreurs des modules voisins sont dans une `Box` (lint `result_large_err`) et rangées
/// **explicitement** (aucun `From`). `Debug` + `Error` seulement : voir la documentation du module.
///
/// ```
/// use nos_services::erreurs::ErreurService;
///
/// let e = ErreurService::PointServiceInconnu { point: "vpn".to_owned() };
/// assert_eq!(e.code_erreur(), "PointServiceInconnu");
/// assert!(e.to_string().contains("vpn"));
/// ```
#[derive(Debug, Error)]
pub enum ErreurService {
    /// Erreur de lecture ou d'évaluation d'un template.
    #[error("template : {0}")]
    Template(Box<ErreurTemplate>),
    /// Point de service absent du registre (ou nom vide).
    #[error("point de service « {point} » inconnu")]
    PointServiceInconnu {
        /// Le point demandé (ou, pour une instance, le chemin de schéma sans point de service).
        point: String,
    },
    /// Une seconde implémentation pour un point déjà enregistré, quelle que soit sa nature.
    #[error("point de service « {point} » déjà enregistré")]
    PointServiceDejaEnregistre {
        /// Le point.
        point: String,
    },
    /// Instance absente de la mémoire (ou des données pour `Creer` et `Modifier`).
    #[error("instance de service {instance} inconnue")]
    InstanceInconnue {
        /// L'instance.
        instance: IdInstance,
    },
    /// Instance déjà dans la mémoire (`enregistrer`, `Creer`).
    #[error("instance de service {instance} déjà existante")]
    InstanceDejaExistante {
        /// L'instance.
        instance: IdInstance,
    },
    /// Une même instance nommée deux fois dans une demande (par exemple modifiée et supprimée).
    #[error("l'instance {instance} figure plusieurs fois dans la demande")]
    ConflitOperations {
        /// L'instance.
        instance: IdInstance,
    },
    /// Erreur de `nos-data` (chemin, valeur, validation).
    #[error("données : {0}")]
    Donnees(Box<ErreurDonnees>),
    /// Erreur de `nos-txn` (planification, application). Code selon `code_sortie_transaction`.
    #[error("{0}")]
    Transaction(Box<ErreurTxn>),
    /// Octets de mémoire de service illisibles (troncature, version inconnue, incohérence).
    #[error("mémoire de service corrompue : {raison}")]
    MemoireCorrompue {
        /// Explication (dit la version quand c'est la cause).
        raison: String,
    },
    /// Équipement sans schéma dans `FournisseurSchemas` (ou dans le bac à sable).
    #[error("schéma de l'équipement « {equipement} » absent")]
    SchemaEquipementAbsent {
        /// Nom de l'équipement.
        equipement: String,
    },
    /// Un rappel Rust de point de service a échoué.
    #[error("le rappel du point de service « {point} » a échoué : {raison}")]
    RappelEchoue {
        /// Le point.
        point: String,
        /// Pourquoi.
        raison: String,
    },
    /// Format de prévisualisation impossible avec les éléments donnés (`Natif` sans `PlanTransaction`).
    #[error("format de prévisualisation « {format} » indisponible")]
    FormatIndisponible {
        /// Le format demandé.
        format: FormatPrevisualisation,
    },
    /// Le stockage de la mémoire de service a refusé de charger ou de préparer l'annexe.
    #[error("stockage de la mémoire de service : {raison}")]
    StockageMemoire {
        /// Pourquoi.
        raison: String,
    },
    /// Limite dépassée (`Operations`, `TailleMemoire`).
    #[error("limite dépassée : {limite}")]
    LimiteDepassee {
        /// La limite.
        limite: LimiteTemplate,
    },
    /// Équipement refusé (nom invalide pour l'inventaire, profil vide, doublon, schéma différent de
    /// celui de la config) par le bac à sable ou par la construction de la transaction.
    #[error("équipement « {equipement} » refusé : {raison}")]
    EquipementInvalide {
        /// Nom de l'équipement.
        equipement: String,
        /// Pourquoi.
        raison: String,
    },
    /// Fraîcheur : sous les verrous, une copie d'équipement ou une annexe de mémoire lue par `calculer`
    /// a changé depuis ; rien n'est écrit (code 5, comme `ConflitTransaction`).
    #[error("conflit : {element} a changé depuis le calcul du plan")]
    ConflitService {
        /// Ce qui a changé : `equipement <nom>` ou `annexe <clé>`.
        element: String,
    },
}

impl ErreurService {
    /// Nom stable de la variante, pour les journaux et les scénarios. Fonction écrite.
    ///
    /// ```
    /// use nos_services::erreurs::{ErreurService, LimiteTemplate};
    ///
    /// let e = ErreurService::LimiteDepassee { limite: LimiteTemplate::Operations };
    /// assert_eq!(e.code_erreur(), "LimiteDepassee");
    /// ```
    pub fn code_erreur(&self) -> &'static str {
        match self {
            ErreurService::Template(_) => "Template",
            ErreurService::PointServiceInconnu { .. } => "PointServiceInconnu",
            ErreurService::PointServiceDejaEnregistre { .. } => "PointServiceDejaEnregistre",
            ErreurService::InstanceInconnue { .. } => "InstanceInconnue",
            ErreurService::InstanceDejaExistante { .. } => "InstanceDejaExistante",
            ErreurService::ConflitOperations { .. } => "ConflitOperations",
            ErreurService::Donnees(_) => "Donnees",
            ErreurService::Transaction(_) => "Transaction",
            ErreurService::MemoireCorrompue { .. } => "MemoireCorrompue",
            ErreurService::SchemaEquipementAbsent { .. } => "SchemaEquipementAbsent",
            ErreurService::RappelEchoue { .. } => "RappelEchoue",
            ErreurService::FormatIndisponible { .. } => "FormatIndisponible",
            ErreurService::StockageMemoire { .. } => "StockageMemoire",
            ErreurService::LimiteDepassee { .. } => "LimiteDepassee",
            ErreurService::EquipementInvalide { .. } => "EquipementInvalide",
            ErreurService::ConflitService { .. } => "ConflitService",
        }
    }
}
