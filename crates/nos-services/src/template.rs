//! XML templates in NSO format: types of the parsed tree (contract of WP302).
//!
//! - [`analysis`] (WP313): `Template::parse`, reads the XML, expands the macros;
//! - [`evaluation`] (WP314): `Template::apply`, produces the effects per device.
//!
//! The fields of [`Template`] are private to this module (visible from `analysis`
//! and `evaluation`). The exact syntax of each instruction: proposal §3.2.

use crate::errors::{PositionTemplate, TemplateError};

pub mod analysis;
pub mod evaluation;

/// Callback type of a template (`cbtype` attribute of the root).
///
/// ```
/// use nos_services::template::CallbackType;
///
/// assert_ne!(CallbackType::Create, CallbackType::PreModification);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CallbackType {
    /// `create` (default).
    Create,
    /// `pre-modification`.
    PreModification,
    /// `post-modification`.
    PostModification,
}

/// Template loading mode (`template-loading-mode` attribute of the root).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum TemplateLoadingMode {
    /// `strict` (default): unknown namespaces fail before any effect.
    #[default]
    Strict,
    /// `relaxed`: unknown namespaces are ignored at evaluation.
    Relaxed,
}

/// Service operation exposed as `$OPERATION` in `pre-modification` / `post-modification` templates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TemplateOperation {
    /// `create`.
    Create,
    /// `update`.
    Update,
    /// `delete`.
    Delete,
}

impl TemplateOperation {
    /// Textual value exposed in `$OPERATION`.
    pub fn as_str(&self) -> &'static str {
        match self {
            TemplateOperation::Create => "create",
            TemplateOperation::Update => "update",
            TemplateOperation::Delete => "delete",
        }
    }
}

/// Operation of an element (`tags` attribute) and of an effect.
///
/// ```
/// use nos_services::template::OperationTemplate;
///
/// assert_ne!(OperationTemplate::Merge, OperationTemplate::Deletion);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum OperationTemplate {
    /// `merge` (default).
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

/// Piece of a value: static text or `{...}` expression.
///
/// ```
/// use nos_services::template::ValueSegment;
///
/// let s = ValueSegment::Static("tunnel-".to_owned());
/// assert!(matches!(s, ValueSegment::Static(_)));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValueSegment {
    /// Text as is.
    Static(String),
    /// XPath expression (the text between braces, without edge spaces) and the position of its `{`.
    Expression {
        /// Text of the expression.
        text: String,
        /// Position of the opening brace.
        position: PositionTemplate,
    },
}

/// An instruction XPath expression (`foreach`, `copy-tree`, `set-root-node`, `set-context-node`,
/// condition of `for`).
///
/// ```
/// # fn example(e: &nos_services::template::ExpressionTemplate) {
/// assert!(!e.text.is_empty());
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpressionTemplate {
    /// Text of the expression (without braces or edge spaces).
    pub text: String,
    /// Position of the opening brace.
    pub position: PositionTemplate,
}

/// Assignment `name = value` of `set` or of a clause of `for`.
///
/// ```
/// # fn example(a: &nos_services::template::TemplateAssignment) {
/// assert!(!a.name.is_empty());
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplateAssignment {
    /// Name of the variable, without `$`.
    pub name: String,
    /// Value (text and expressions).
    pub value: Vec<ValueSegment>,
}

/// Insertion position requested by the `insert` attribute.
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
    /// `insert="before"` with `value`.
    Before(Vec<ValueSegment>),
    /// `insert="after"` with `value`.
    After(Vec<ValueSegment>),
}

/// Processing attributes of a template element (the other attributes are refused).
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
    /// `insert` (with `value`).
    pub insertion: Option<InsertionTemplate>,
    /// `guard` (literal or expression).
    pub guard: Option<Vec<ValueSegment>>,
}

/// Kind of argument of a `if-ned-id*` block.
///
/// ```
/// use nos_services::template::NedIdKind;
///
/// assert_ne!(NedIdKind::Credentials, NedIdKind::Pattern);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NedIdKind {
    /// `if-ned-id` / `elif-ned-id`: list of identifiers.
    Credentials,
    /// `if-ned-id-match` / `elif-ned-id-match`: regular expression.
    Pattern,
}

/// Parsed processing instruction. `position`: that of the opening `<?`.
///
/// ```
/// use nos_services::template::InstructionTemplate;
///
/// # fn example(i: &InstructionTemplate) {
/// if let InstructionTemplate::SaveContext { name, .. } = i {
///     println!("{name}");
/// }
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstructionTemplate {
    /// `<?set name = value?>`.
    Set {
        /// Variable.
        name: String,
        /// Value.
        value: Vec<ValueSegment>,
        /// Position.
        position: PositionTemplate,
    },
    /// `if` / `elif` / `else` / `end`. Each branch: the condition (exactly one `Expression` segment)
    /// and its body.
    If {
        /// Branches `if` then `elif`.
        branches: Vec<(Vec<ValueSegment>, Vec<NodeTemplate>)>,
        /// Body of the `else`.
        otherwise: Option<Vec<NodeTemplate>>,
        /// Position.
        position: PositionTemplate,
    },
    /// `<?foreach {expr}?> ... <?end?>`.
    ForEach {
        /// Set of nodes traversed.
        expression: ExpressionTemplate,
        /// Body.
        body: Vec<NodeTemplate>,
        /// Position.
        position: PositionTemplate,
    },
    /// `<?for init; {condition}; step?> ... <?end?>`.
    For {
        /// Initialization clause (optional).
        initialization: Option<TemplateAssignment>,
        /// Continuation condition (required).
        condition: ExpressionTemplate,
        /// Step clause (optional).
        step: Option<TemplateAssignment>,
        /// Body.
        body: Vec<NodeTemplate>,
        /// Position.
        position: PositionTemplate,
    },
    /// `<?copy-tree {expr}?>`.
    TreeCopy {
        /// Source (exactly one node).
        expression: ExpressionTemplate,
        /// Position.
        position: PositionTemplate,
    },
    /// `<?set-root-node {expr}?>`.
    ChangeRoot {
        /// New root (exactly one node).
        expression: ExpressionTemplate,
        /// Position.
        position: PositionTemplate,
    },
    /// `<?set-context-node {expr}?>`.
    ChangeContext {
        /// New context node (exactly one node).
        expression: ExpressionTemplate,
        /// Position.
        position: PositionTemplate,
    },
    /// `<?save-context name?>`.
    SaveContext {
        /// Name.
        name: String,
        /// Position.
        position: PositionTemplate,
    },
    /// `<?switch-context name?>`.
    SwitchContext {
        /// Name.
        name: String,
        /// Position.
        position: PositionTemplate,
    },
    /// `if-ned-id*` block: recognized at parse time, rejected at evaluation (`InstructionNotSupported`, J6).
    IfNedId {
        /// Branches: kind, argument as written, body.
        branches: Vec<(NedIdKind, String, Vec<NodeTemplate>)>,
        /// Body of the `else`.
        otherwise: Option<Vec<NodeTemplate>>,
        /// Position.
        position: PositionTemplate,
    },
}

/// Node of the parsed tree. There are **no** macro nodes: macros are expanded.
///
/// ```
/// use nos_services::template::NodeTemplate;
///
/// # fn example(n: &NodeTemplate) {
/// if let NodeTemplate::Element { name, children, .. } = n {
///     println!("{name} {}", children.len());
/// }
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeTemplate {
    /// Config element.
    Element {
        /// Local name.
        name: String,
        /// Effective namespace (inherited from the parent if the element does not declare one).
        namespace: String,
        /// Processing attributes.
        attributes: TemplateAttributes,
        /// Children in document order.
        children: Vec<NodeTemplate>,
        /// Position of the `<`.
        position: PositionTemplate,
    },
    /// Text of a leaf (edge spaces removed), split into segments. Text made only
    /// of spaces, next to child elements, is not kept.
    Text {
        /// Segments in order.
        segments: Vec<ValueSegment>,
        /// Position of the first character of the text.
        position: PositionTemplate,
    },
    /// Processing instruction.
    Instruction(InstructionTemplate),
}

/// Macro definition: raw text, expanded at each `expand` (no validation before).
///
/// ```
/// # fn example(d: &nos_services::template::DefinitionMacro) {
/// assert!(!d.name.is_empty());
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefinitionMacro {
    /// Name of the macro.
    pub name: String,
    /// Parameters in order, with their default value if any.
    pub parameters: Vec<(String, Option<String>)>,
    /// Body as written between `macro` and `endmacro`.
    pub body: String,
    /// Position of the `<?macro`.
    pub position: PositionTemplate,
}

/// Parsed template (immutable, `Send + Sync`).
///
/// ```no_run
/// use nos_services::template::Template;
///
/// # fn example() -> Result<(), nos_services::errors::TemplateError> {
/// let t = Template::parse("vpn", "<config-template xmlns=\"http://tail-f.com/ns/config/1.0\"/>")?;
/// assert_eq!(t.name(), "vpn");
/// # Ok(()) }
/// ```
#[derive(Debug, Clone)]
pub struct Template {
    name: String,
    servicepoint: Option<String>,
    callback_type: CallbackType,
    componenttype: Option<String>,
    state: Option<String>,
    loading_mode: TemplateLoadingMode,
    macros: Vec<String>,
    root: NodeTemplate,
    dependencies: Vec<String>,
    prefixes: Vec<(String, String)>,
    definitions_macros: Vec<DefinitionMacro>,
}

impl Template {
    /// Name given to the parse. Function written.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// `servicepoint` attribute of the root. Function written.
    pub fn servicepoint(&self) -> Option<&str> {
        self.servicepoint.as_deref()
    }

    /// `cbtype` attribute of the root (`Create` by default). Function written.
    pub fn callback_type(&self) -> CallbackType {
        self.callback_type
    }

    /// `componenttype` attribute of the root (nano services).
    pub fn componenttype(&self) -> Option<&str> {
        self.componenttype.as_deref()
    }

    /// `state` attribute of the root (nano services).
    pub fn state(&self) -> Option<&str> {
        self.state.as_deref()
    }

    /// `template-loading-mode` attribute of the root (`Strict` by default).
    pub fn loading_mode(&self) -> TemplateLoadingMode {
        self.loading_mode
    }

    /// Names of the defined macros, in definition order. Function written.
    pub fn macros(&self) -> Vec<String> {
        self.macros.clone()
    }

    /// Root of the tree: a `NodeTemplate::Element` named `config-template`. Function written.
    pub fn root(&self) -> &NodeTemplate {
        &self.root
    }

    /// Texts of **all** XPath expressions, in document order, without exact duplicates
    /// (the first occurrence is kept). If the template contains `set-root-node`, `set-context-node` or
    /// `switch-context`, the list also contains the text `/` ("all" dependency, decision B3). Used for
    /// recomputation (WP318). Function written.
    pub fn dependencies(&self) -> Vec<String> {
        self.dependencies.clone()
    }

    /// Macro definitions of the template (raw text), for `Template::parse_with_macros`.
    /// Function written.
    pub fn definitions_macros(&self) -> Vec<DefinitionMacro> {
        self.definitions_macros.clone()
    }

    /// `xmlns:prefix="space"` declarations of the document, valid for the whole template (the same
    /// prefix bound to two namespaces is rejected at parse time). Used to resolve XPath prefixes.
    /// Function written.
    pub fn prefixes_declares(&self) -> Vec<(String, String)> {
        self.prefixes.clone()
    }
}

/// Compile guard: the public types of this module are `Send + Sync`.
const fn verify_send_sync<T: Send + Sync>() {}
const _: () = {
    verify_send_sync::<Template>();
    verify_send_sync::<NodeTemplate>();
    verify_send_sync::<TemplateError>();
};
