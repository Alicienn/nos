//! Templates XML au format NSO : types de l'arbre analysé (contrat de WP302).
//!
//! - [`analyse`] (WP313) : `Template::analyser`, lit le XML, développe les macros ;
//! - [`evaluation`] (WP314) : `Template::appliquer`, produit les effets par équipement.
//!
//! Les champs de [`Template`] sont privés à ce module (visibles de `analyse` et `evaluation`).
//! Syntaxe exacte de chaque instruction : proposition §3.2.

use crate::erreurs::{ErreurTemplate, PositionTemplate};

pub mod analyse;
pub mod evaluation;

/// Type de rappel d'un template (attribut `cbtype` de la racine). Seul `Create` est évalué en J3.
///
/// ```
/// use nos_services::template::TypeRappel;
///
/// assert_ne!(TypeRappel::Create, TypeRappel::PreModification);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TypeRappel {
    /// `create` (défaut).
    Create,
    /// `pre-modification` (hors J3).
    PreModification,
    /// `post-modification` (hors J3).
    PostModification,
}

/// Opération d'un élément (attribut `tags`) et d'un effet.
///
/// ```
/// use nos_services::template::OperationTemplate;
///
/// assert_ne!(OperationTemplate::Fusion, OperationTemplate::Suppression);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum OperationTemplate {
    /// `merge` (défaut).
    Fusion,
    /// `replace`.
    Remplacement,
    /// `create`.
    Creation,
    /// `nocreate`.
    SansCreation,
    /// `delete`.
    Suppression,
}

/// Morceau d'une valeur : texte statique ou expression `{...}`.
///
/// ```
/// use nos_services::template::SegmentValeur;
///
/// let s = SegmentValeur::Statique("tunnel-".to_owned());
/// assert!(matches!(s, SegmentValeur::Statique(_)));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SegmentValeur {
    /// Texte tel quel.
    Statique(String),
    /// Expression XPath (le texte entre accolades, sans espaces de bord) et la position de son `{`.
    Expression {
        /// Texte de l'expression.
        texte: String,
        /// Position de l'accolade ouvrante.
        position: PositionTemplate,
    },
}

/// Une expression XPath d'instruction (`foreach`, `copy-tree`, `set-root-node`, `set-context-node`,
/// condition de `for`).
///
/// ```
/// # fn exemple(e: &nos_services::template::ExpressionTemplate) {
/// assert!(!e.texte.is_empty());
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpressionTemplate {
    /// Texte de l'expression (sans les accolades ni les espaces de bord).
    pub texte: String,
    /// Position de l'accolade ouvrante.
    pub position: PositionTemplate,
}

/// Affectation `nom = valeur` de `set` ou d'une clause de `for`.
///
/// ```
/// # fn exemple(a: &nos_services::template::AffectationTemplate) {
/// assert!(!a.nom.is_empty());
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AffectationTemplate {
    /// Nom de la variable, sans `$`.
    pub nom: String,
    /// Valeur (texte et expressions).
    pub valeur: Vec<SegmentValeur>,
}

/// Position d'insertion demandée par l'attribut `insert`.
///
/// ```
/// use nos_services::template::InsertionTemplate;
///
/// assert!(matches!(InsertionTemplate::Premier, InsertionTemplate::Premier));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InsertionTemplate {
    /// `insert="first"`.
    Premier,
    /// `insert="last"`.
    Dernier,
    /// `insert="before"` avec `value`.
    Avant(Vec<SegmentValeur>),
    /// `insert="after"` avec `value`.
    Apres(Vec<SegmentValeur>),
}

/// Attributs de traitement d'un élément du template (les autres attributs sont refusés).
///
/// ```
/// use nos_services::template::AttributsTemplate;
///
/// let a = AttributsTemplate::default();
/// assert!(a.operation.is_none() && a.garde.is_none());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AttributsTemplate {
    /// `tags`.
    pub operation: Option<OperationTemplate>,
    /// `child-tags`.
    pub operation_enfants: Option<OperationTemplate>,
    /// `inherit`.
    pub heritage: Option<bool>,
    /// `insert` (avec `value`).
    pub insertion: Option<InsertionTemplate>,
    /// `guard` (littéral ou expression).
    pub garde: Option<Vec<SegmentValeur>>,
}

/// Genre d'argument d'un bloc `if-ned-id*`.
///
/// ```
/// use nos_services::template::GenreNedId;
///
/// assert_ne!(GenreNedId::Identifiants, GenreNedId::Motif);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenreNedId {
    /// `if-ned-id` / `elif-ned-id` : liste d'identifiants.
    Identifiants,
    /// `if-ned-id-match` / `elif-ned-id-match` : expression régulière.
    Motif,
}

/// Instruction de traitement analysée. `position` : celle du `<?` d'ouverture.
///
/// ```
/// use nos_services::template::InstructionTemplate;
///
/// # fn exemple(i: &InstructionTemplate) {
/// if let InstructionTemplate::SauverContexte { nom, .. } = i {
///     println!("{nom}");
/// }
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstructionTemplate {
    /// `<?set nom = valeur?>`.
    Set {
        /// Variable.
        nom: String,
        /// Valeur.
        valeur: Vec<SegmentValeur>,
        /// Position.
        position: PositionTemplate,
    },
    /// `if` / `elif` / `else` / `end`. Chaque branche : la condition (exactement un segment
    /// `Expression`) et son corps.
    Si {
        /// Branches `if` puis `elif`.
        branches: Vec<(Vec<SegmentValeur>, Vec<NoeudTemplate>)>,
        /// Corps du `else`.
        sinon: Option<Vec<NoeudTemplate>>,
        /// Position.
        position: PositionTemplate,
    },
    /// `<?foreach {expr}?> ... <?end?>`.
    PourChaque {
        /// Ensemble de nœuds parcouru.
        expression: ExpressionTemplate,
        /// Corps.
        corps: Vec<NoeudTemplate>,
        /// Position.
        position: PositionTemplate,
    },
    /// `<?for init; {condition}; pas?> ... <?end?>`.
    Pour {
        /// Clause d'initialisation (facultative).
        initialisation: Option<AffectationTemplate>,
        /// Condition de poursuite (obligatoire).
        condition: ExpressionTemplate,
        /// Clause de pas (facultative).
        pas: Option<AffectationTemplate>,
        /// Corps.
        corps: Vec<NoeudTemplate>,
        /// Position.
        position: PositionTemplate,
    },
    /// `<?copy-tree {expr}?>`.
    CopieArbre {
        /// Source (exactement un nœud).
        expression: ExpressionTemplate,
        /// Position.
        position: PositionTemplate,
    },
    /// `<?set-root-node {expr}?>`.
    ChangerRacine {
        /// Nouvelle racine (exactement un nœud).
        expression: ExpressionTemplate,
        /// Position.
        position: PositionTemplate,
    },
    /// `<?set-context-node {expr}?>`.
    ChangerContexte {
        /// Nouveau nœud de contexte (exactement un nœud).
        expression: ExpressionTemplate,
        /// Position.
        position: PositionTemplate,
    },
    /// `<?save-context nom?>`.
    SauverContexte {
        /// Nom.
        nom: String,
        /// Position.
        position: PositionTemplate,
    },
    /// `<?switch-context nom?>`.
    BasculerContexte {
        /// Nom.
        nom: String,
        /// Position.
        position: PositionTemplate,
    },
    /// Bloc `if-ned-id*` : reconnu à l'analyse, refusé à l'évaluation (`InstructionNonSupportee`, J6).
    SiNedId {
        /// Branches : genre, argument tel qu'écrit, corps.
        branches: Vec<(GenreNedId, String, Vec<NoeudTemplate>)>,
        /// Corps du `else`.
        sinon: Option<Vec<NoeudTemplate>>,
        /// Position.
        position: PositionTemplate,
    },
}

/// Nœud de l'arbre analysé. Il n'y a **pas** de nœud de macro : les macros sont développées.
///
/// ```
/// use nos_services::template::NoeudTemplate;
///
/// # fn exemple(n: &NoeudTemplate) {
/// if let NoeudTemplate::Element { nom, enfants, .. } = n {
///     println!("{nom} {}", enfants.len());
/// }
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoeudTemplate {
    /// Élément de config.
    Element {
        /// Nom local.
        nom: String,
        /// Espace de noms effectif (hérité du parent si l'élément n'en déclare pas).
        espace_de_noms: String,
        /// Attributs de traitement.
        attributs: AttributsTemplate,
        /// Enfants dans l'ordre du document.
        enfants: Vec<NoeudTemplate>,
        /// Position du `<`.
        position: PositionTemplate,
    },
    /// Texte d'une feuille (espaces de bord retirés), découpé en segments. Un texte fait seulement
    /// d'espaces, à côté d'éléments enfants, n'est pas gardé.
    Texte {
        /// Segments dans l'ordre.
        segments: Vec<SegmentValeur>,
        /// Position du premier caractère du texte.
        position: PositionTemplate,
    },
    /// Instruction de traitement.
    Instruction(InstructionTemplate),
}

/// Définition d'une macro : texte brut, développé à chaque `expand` (aucune validation avant).
///
/// ```
/// # fn exemple(d: &nos_services::template::DefinitionMacro) {
/// assert!(!d.nom.is_empty());
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefinitionMacro {
    /// Nom de la macro.
    pub nom: String,
    /// Paramètres dans l'ordre, avec leur valeur par défaut éventuelle.
    pub parametres: Vec<(String, Option<String>)>,
    /// Corps tel qu'écrit entre `macro` et `endmacro`.
    pub corps: String,
    /// Position du `<?macro`.
    pub position: PositionTemplate,
}

/// Template analysé (immuable, `Send + Sync`).
///
/// ```no_run
/// use nos_services::template::Template;
///
/// # fn exemple() -> Result<(), nos_services::erreurs::ErreurTemplate> {
/// let t = Template::analyser("vpn", "<config-template xmlns=\"http://tail-f.com/ns/config/1.0\"/>")?;
/// assert_eq!(t.nom(), "vpn");
/// # Ok(()) }
/// ```
#[derive(Debug, Clone)]
pub struct Template {
    nom: String,
    servicepoint: Option<String>,
    type_rappel: TypeRappel,
    macros: Vec<String>,
    racine: NoeudTemplate,
    dependances: Vec<String>,
    prefixes: Vec<(String, String)>,
    definitions_macros: Vec<DefinitionMacro>,
}

impl Template {
    /// Nom donné à l'analyse. Fonction écrite.
    pub fn nom(&self) -> &str {
        &self.nom
    }

    /// Attribut `servicepoint` de la racine. Fonction écrite.
    pub fn servicepoint(&self) -> Option<&str> {
        self.servicepoint.as_deref()
    }

    /// Attribut `cbtype` de la racine (`Create` par défaut). Fonction écrite.
    pub fn type_rappel(&self) -> TypeRappel {
        self.type_rappel
    }

    /// Noms des macros définies, dans l'ordre des définitions. Fonction écrite.
    pub fn macros(&self) -> Vec<String> {
        self.macros.clone()
    }

    /// Racine de l'arbre : un `NoeudTemplate::Element` nommé `config-template`. Fonction écrite.
    pub fn racine(&self) -> &NoeudTemplate {
        &self.racine
    }

    /// Textes de **toutes** les expressions XPath, dans l'ordre du document, sans doublon exact
    /// (la première occurrence reste). Si le template contient `set-root-node`, `set-context-node` ou
    /// `switch-context`, la liste contient aussi le texte `/` (dépendance « tout », décision B3). Sert au
    /// recalcul (WP318). Fonction écrite.
    pub fn dependances(&self) -> Vec<String> {
        self.dependances.clone()
    }

    /// Définitions de macros du template (texte brut), pour `Template::analyser_avec_macros`.
    /// Fonction écrite.
    pub fn definitions_macros(&self) -> Vec<DefinitionMacro> {
        self.definitions_macros.clone()
    }

    /// Déclarations `xmlns:préfixe="espace"` du document, valables pour tout le template (un même
    /// préfixe lié à deux espaces est refusé à l'analyse). Sert à résoudre les préfixes XPath.
    /// Fonction écrite.
    pub fn prefixes_declares(&self) -> Vec<(String, String)> {
        self.prefixes.clone()
    }
}

/// Garde de compilation : les types publics de ce module sont `Send + Sync`.
const fn verifier_send_sync<T: Send + Sync>() {}
const _: () = {
    verifier_send_sync::<Template>();
    verifier_send_sync::<NoeudTemplate>();
    verifier_send_sync::<ErreurTemplate>();
};
