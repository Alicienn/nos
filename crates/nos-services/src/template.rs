//! Templates XML au format NSO : types de l'arbre analysé (contrat de WP302).
//!
//! - [`analysis`] (WP313) : `Template::parse`, lit le XML, développe les macros ;
//! - [`evaluation`] (WP314) : `Template::apply`, produit les effets par équipement.
//!
//! Les champs de [`Template`] sont privés à ce module (visibles de `analysis` et `evaluation`).
//! Syntaxe exacte de chaque instruction : proposition §3.2.

use crate::errors::{TemplateError, PositionTemplate};

pub mod analysis;
pub mod evaluation;

/// Type de rappel d'un template (attribut `cbtype` de la racine). Seul `Create` est évalué en J3.
///
/// ```
/// use nos_services::template::CallbackType;
///
/// assert_ne!(CallbackType::Create, CallbackType::PreModification);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CallbackType {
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
/// assert_ne!(OperationTemplate::Merge, OperationTemplate::Deletion);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum OperationTemplate {
    /// `merge` (défaut).
    Merge,
    /// `replace`.
    Replacement,
    /// `create`.
    Creation,
    /// `nocreate`.
    WithoutCreation,
    /// `delete`.
    Deletion,
}

/// Morceau d'une valeur : texte statique ou expression `{...}`.
///
/// ```
/// use nos_services::template::ValueSegment;
///
/// let s = ValueSegment::Static("tunnel-".to_owned());
/// assert!(matches!(s, ValueSegment::Static(_)));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValueSegment {
    /// Texte tel quel.
    Static(String),
    /// Expression XPath (le texte entre accolades, sans espaces de bord) et la position de son `{`.
    Expression {
        /// Texte de l'expression.
        text: String,
        /// Position de l'accolade ouvrante.
        position: PositionTemplate,
    },
}

/// Une expression XPath d'instruction (`foreach`, `copy-tree`, `set-root-node`, `set-context-node`,
/// condition de `for`).
///
/// ```
/// # fn exemple(e: &nos_services::template::ExpressionTemplate) {
/// assert!(!e.text.is_empty());
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpressionTemplate {
    /// Texte de l'expression (sans les accolades ni les espaces de bord).
    pub text: String,
    /// Position de l'accolade ouvrante.
    pub position: PositionTemplate,
}

/// Affectation `name = value` de `set` ou d'une clause de `for`.
///
/// ```
/// # fn exemple(a: &nos_services::template::TemplateAssignment) {
/// assert!(!a.name.is_empty());
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplateAssignment {
    /// Nom de la variable, sans `$`.
    pub name: String,
    /// Valeur (texte et expressions).
    pub value: Vec<ValueSegment>,
}

/// Position d'insertion demandée par l'attribut `insert`.
///
/// ```
/// use nos_services::template::InsertionTemplate;
///
/// assert!(matches!(InsertionTemplate::First, InsertionTemplate::First));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InsertionTemplate {
    /// `insert="first"`.
    First,
    /// `insert="last"`.
    Last,
    /// `insert="before"` avec `value`.
    Before(Vec<ValueSegment>),
    /// `insert="after"` avec `value`.
    After(Vec<ValueSegment>),
}

/// Attributs de traitement d'un élément du template (les autres attributs sont refusés).
///
/// ```
/// use nos_services::template::TemplateAttributes;
///
/// let a = TemplateAttributes::default();
/// assert!(a.operation.is_none() && a.guard.is_none());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TemplateAttributes {
    /// `tags`.
    pub operation: Option<OperationTemplate>,
    /// `child-tags`.
    pub operation_children: Option<OperationTemplate>,
    /// `inherit`.
    pub inheritance: Option<bool>,
    /// `insert` (avec `value`).
    pub insertion: Option<InsertionTemplate>,
    /// `guard` (littéral ou expression).
    pub guard: Option<Vec<ValueSegment>>,
}

/// Genre d'argument d'un bloc `if-ned-id*`.
///
/// ```
/// use nos_services::template::NedIdKind;
///
/// assert_ne!(NedIdKind::Credentials, NedIdKind::Pattern);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NedIdKind {
    /// `if-ned-id` / `elif-ned-id` : liste d'identifiants.
    Credentials,
    /// `if-ned-id-match` / `elif-ned-id-match` : expression régulière.
    Pattern,
}

/// Instruction de traitement analysée. `position` : celle du `<?` d'ouverture.
///
/// ```
/// use nos_services::template::InstructionTemplate;
///
/// # fn exemple(i: &InstructionTemplate) {
/// if let InstructionTemplate::SaveContext { name, .. } = i {
///     println!("{nom}");
/// }
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstructionTemplate {
    /// `<?set name = value?>`.
    Set {
        /// Variable.
        name: String,
        /// Valeur.
        value: Vec<ValueSegment>,
        /// Position.
        position: PositionTemplate,
    },
    /// `if` / `elif` / `else` / `end`. Chaque branche : la condition (exactement un segment
    /// `Expression`) et son corps.
    If {
        /// Branches `if` puis `elif`.
        branches: Vec<(Vec<ValueSegment>, Vec<NodeTemplate>)>,
        /// Corps du `else`.
        otherwise: Option<Vec<NodeTemplate>>,
        /// Position.
        position: PositionTemplate,
    },
    /// `<?foreach {expr}?> ... <?end?>`.
    ForEach {
        /// Ensemble de nœuds parcouru.
        expression: ExpressionTemplate,
        /// Corps.
        body: Vec<NodeTemplate>,
        /// Position.
        position: PositionTemplate,
    },
    /// `<?for init; {condition}; step?> ... <?end?>`.
    For {
        /// Clause d'initialisation (facultative).
        initialization: Option<TemplateAssignment>,
        /// Condition de poursuite (obligatoire).
        condition: ExpressionTemplate,
        /// Clause de pas (facultative).
        step: Option<TemplateAssignment>,
        /// Corps.
        body: Vec<NodeTemplate>,
        /// Position.
        position: PositionTemplate,
    },
    /// `<?copy-tree {expr}?>`.
    TreeCopy {
        /// Source (exactement un nœud).
        expression: ExpressionTemplate,
        /// Position.
        position: PositionTemplate,
    },
    /// `<?set-root-node {expr}?>`.
    ChangeRoot {
        /// Nouvelle racine (exactement un nœud).
        expression: ExpressionTemplate,
        /// Position.
        position: PositionTemplate,
    },
    /// `<?set-context-node {expr}?>`.
    ChangeContext {
        /// Nouveau nœud de contexte (exactement un nœud).
        expression: ExpressionTemplate,
        /// Position.
        position: PositionTemplate,
    },
    /// `<?save-context name?>`.
    SaveContext {
        /// Nom.
        name: String,
        /// Position.
        position: PositionTemplate,
    },
    /// `<?switch-context name?>`.
    SwitchContext {
        /// Nom.
        name: String,
        /// Position.
        position: PositionTemplate,
    },
    /// Bloc `if-ned-id*` : reconnu à l'analyse, refusé à l'évaluation (`InstructionNotSupported`, J6).
    IfNedId {
        /// Branches : genre, argument tel qu'écrit, corps.
        branches: Vec<(NedIdKind, String, Vec<NodeTemplate>)>,
        /// Corps du `else`.
        otherwise: Option<Vec<NodeTemplate>>,
        /// Position.
        position: PositionTemplate,
    },
}

/// Nœud de l'arbre analysé. Il n'y a **pas** de nœud de macro : les macros sont développées.
///
/// ```
/// use nos_services::template::NodeTemplate;
///
/// # fn exemple(n: &NodeTemplate) {
/// if let NodeTemplate::Element { name, children, .. } = n {
///     println!("{nom} {}", children.len());
/// }
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeTemplate {
    /// Élément de config.
    Element {
        /// Nom local.
        name: String,
        /// Espace de noms effectif (hérité du parent si l'élément n'en déclare pas).
        namespace: String,
        /// Attributs de traitement.
        attributes: TemplateAttributes,
        /// Enfants dans l'ordre du document.
        children: Vec<NodeTemplate>,
        /// Position du `<`.
        position: PositionTemplate,
    },
    /// Texte d'une feuille (espaces de bord retirés), découpé en segments. Un texte fait seulement
    /// d'espaces, à côté d'éléments enfants, n'est pas gardé.
    Text {
        /// Segments dans l'ordre.
        segments: Vec<ValueSegment>,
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
/// assert!(!d.name.is_empty());
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefinitionMacro {
    /// Nom de la macro.
    pub name: String,
    /// Paramètres dans l'ordre, avec leur valeur par défaut éventuelle.
    pub parameters: Vec<(String, Option<String>)>,
    /// Corps tel qu'écrit entre `macro` et `endmacro`.
    pub body: String,
    /// Position du `<?macro`.
    pub position: PositionTemplate,
}

/// Template analysé (immuable, `Send + Sync`).
///
/// ```no_run
/// use nos_services::template::Template;
///
/// # fn exemple() -> Result<(), nos_services::errors::TemplateError> {
/// let t = Template::parse("vpn", "<config-template xmlns=\"http://tail-f.com/ns/config/1.0\"/>")?;
/// assert_eq!(t.name(), "vpn");
/// # Ok(()) }
/// ```
#[derive(Debug, Clone)]
pub struct Template {
    name: String,
    servicepoint: Option<String>,
    callback_type: CallbackType,
    macros: Vec<String>,
    root: NodeTemplate,
    dependencies: Vec<String>,
    prefixes: Vec<(String, String)>,
    definitions_macros: Vec<DefinitionMacro>,
}

impl Template {
    /// Nom donné à l'analyse. Fonction écrite.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Attribut `servicepoint` de la racine. Fonction écrite.
    pub fn servicepoint(&self) -> Option<&str> {
        self.servicepoint.as_deref()
    }

    /// Attribut `cbtype` de la racine (`Create` par défaut). Fonction écrite.
    pub fn callback_type(&self) -> CallbackType {
        self.callback_type
    }

    /// Noms des macros définies, dans l'ordre des définitions. Fonction écrite.
    pub fn macros(&self) -> Vec<String> {
        self.macros.clone()
    }

    /// Racine de l'arbre : un `NodeTemplate::Element` nommé `config-template`. Fonction écrite.
    pub fn root(&self) -> &NodeTemplate {
        &self.root
    }

    /// Textes de **toutes** les expressions XPath, dans l'ordre du document, sans doublon exact
    /// (la première occurrence reste). Si le template contient `set-root-node`, `set-context-node` ou
    /// `switch-context`, la liste contient aussi le texte `/` (dépendance « tout », décision B3). Sert au
    /// recalcul (WP318). Fonction écrite.
    pub fn dependencies(&self) -> Vec<String> {
        self.dependencies.clone()
    }

    /// Définitions de macros du template (texte brut), pour `Template::parse_with_macros`.
    /// Fonction écrite.
    pub fn definitions_macros(&self) -> Vec<DefinitionMacro> {
        self.definitions_macros.clone()
    }

    /// Déclarations `xmlns:préfixed="space"` du document, valables pour tout le template (un même
    /// préfixe lié à deux espaces est refusé à l'analyse). Sert à résoudre les préfixes XPath.
    /// Fonction écrite.
    pub fn prefixes_declares(&self) -> Vec<(String, String)> {
        self.prefixes.clone()
    }
}

/// Garde de compilation : les types publics de ce module sont `Send + Sync`.
const fn verify_send_sync<T: Send + Sync>() {}
const _: () = {
    verify_send_sync::<Template>();
    verify_send_sync::<NodeTemplate>();
    verify_send_sync::<TemplateError>();
};
