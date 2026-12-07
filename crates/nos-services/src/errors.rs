//! Typed errors of `nos-services` (contract of WP302, milestone J3).
//!
//! This file is **complete** (no `unimplemented!()`): no code package owns it after
//! WP302, so the types, the messages, [`PositionTemplate`] and [`ServiceError::error_code`] are
//! written here. The proposal `agentwork/proposals/contrats/WP302-contrat-j3-services.md` (§10)
//! gives the table "function → possible errors" and the **order** in which a function returns its
//! errors.
//!
//! - [`TemplateError`]: anything that can go wrong while reading or evaluating an XML template; each
//!   variant carries a [`PositionTemplate`] (`file:line:column`).
//! - [`ServiceError`]: the error of all the other functions of the module (memory, cycle, registry,
//!   preview, sandbox). It files the errors of `nos-data` and of `nos-txn` **without
//!   implicit conversion** (no `From`).
//!
//! `ServiceError` is neither `Clone` nor `PartialEq`: `TxnError` (J1, J2) is not, and this contract cannot
//! change `nos-txn`. The tests compare with `matches!`.

use std::fmt;

use nos_data::errors::{DataError, XPathError};
use nos_data::path::DataPath;
use nos_txn::errors::TxnError;
use thiserror::Error;

use crate::memory::IdInstance;
use crate::preview::PreviewFormat;

/// Position in a template file: line and column **starting from 1**, column counted in
/// **characters** (Unicode scalar values) and not in bytes. `Display`: `file:line:column`,
/// like NSO messages (`NSO-TEMPLATE-MACRO-07`).
///
/// Position rules (valid for all template errors): that of an **instruction** of
/// processing is that of its `<?`, that of an **expression** is that of its `{`, that of an
/// **element** is that of its `<`. A line break is `\n`, `\r\n` or a single `\r`; a byte
/// order mark (BOM) at the start of the file is not counted.
///
/// ```
/// use nos_services::errors::PositionTemplate;
///
/// let p = PositionTemplate::new_value("service.xml", 19, 8);
/// assert_eq!(p.to_string(), "service.xml:19:8");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PositionTemplate {
    /// Name of the file (or name of the template) as given to `Template::parse`.
    pub file: String,
    /// Line, starting from 1.
    pub line: u32,
    /// Column in characters, starting from 1.
    pub column: u32,
}

impl PositionTemplate {
    /// Builds a position (without checking).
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

/// Limit exceeded by a template or by a service request.
///
/// ```
/// use nos_services::errors::TemplateLimit;
///
/// assert_eq!(TemplateLimit::Iterations.to_string(), "number of iterations");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TemplateLimit {
    /// Size of the template file (more than 8 MiB).
    Size,
    /// Nesting depth (elements, instruction blocks, macros, `foreach` calls).
    Depth,
    /// Total number of `foreach` and `for` iterations.
    Iterations,
    /// Number of effects produced by a template application.
    Effects,
    /// Number of nodes produced by macro expansion.
    Expansion,
    /// Number of operations of a service request (more than 1,000,000).
    Operations,
    /// Size of the serialized service memory (more than 256 MiB).
    MemorySize,
}

impl fmt::Display for TemplateLimit {
    /// Name of the limit, in French.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            TemplateLimit::Size => "template size",
            TemplateLimit::Depth => "nesting depth",
            TemplateLimit::Iterations => "number of iterations",
            TemplateLimit::Effects => "number of effects",
            TemplateLimit::Expansion => "macro expansion",
            TemplateLimit::Operations => "number of operations",
            TemplateLimit::MemorySize => "service memory size",
        };
        f.write_str(text)
    }
}

/// Read error (`Template::parse`) or evaluation error (`Template::apply`) of a template.
///
/// The first 21 variants are those of the contract; the last three (`ReservedVariable`,
/// `MacroAlreadyDefined`, `UnknownDevice`) are added at the end. All carry a position (see
/// [`TemplateError::position`]). `Clone + PartialEq + Eq`: two parses of the same text give
/// equal errors.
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
    /// The text is not well-formed XML (see proposal §3.2 for the position).
    #[error("{position}: invalid XML: {reason}")]
    XmlInvalid {
        /// Where.
        position: PositionTemplate,
        /// What is invalid, without copying the template text.
        reason: String,
    },
    /// The root is not `config-template` in the Tail-f config namespace, or the document
    /// has no root (position `1:1`).
    #[error(
        "{position}: the root must be config-template in namespace http://tail-f.com/ns/config/1.0"
    )]
    InvalidRoot {
        /// Where.
        position: PositionTemplate,
    },
    /// Unknown processing instruction.
    #[error("{position}: unknown instruction '{name}'")]
    UnknownInstruction {
        /// Where (the `<?`).
        position: PositionTemplate,
        /// Instruction name.
        name: String,
    },
    /// Open instruction (`if`, `foreach`, `for`, `macro`, `if-ned-id*`) without `end` / `endmacro`.
    #[error("{position}: instruction '{instruction}' is not closed")]
    InstructionNotClosed {
        /// Where: the **opening**.
        position: PositionTemplate,
        /// Name of the open instruction.
        instruction: String,
    },
    /// `elif`, `else`, `end` or `endmacro` without a matching opening, or `macro` outside the head.
    #[error("{position}: unexpected instruction '{name}'")]
    UnexpectedInstruction {
        /// Where (the `<?`).
        position: PositionTemplate,
        /// Instruction name.
        name: String,
    },
    /// Instruction known but outside milestone J3: `if-ned-id*`, `cbtype` other than `create`.
    #[error("{position}: '{name}' is not supported in this version")]
    InstructionNotSupported {
        /// Where.
        position: PositionTemplate,
        /// Instruction or attribute name.
        name: String,
    },
    /// Instruction argument or `{...}` value malformed: unclosed brace, empty expression, `=`
    /// missing, `for` clause absent, extra argument.
    #[error("{position}: malformed expression '{expression}': {reason}")]
    MalformedExpression {
        /// Where (the opening brace, or the `<?` when the error is that of the instruction).
        position: PositionTemplate,
        /// The faulty text (never a secret value: a template contains none).
        expression: String,
        /// Explanation.
        reason: String,
    },
    /// Rejected attribute value (`tags`, `child-tags`, `inherit`, `insert`, `value`, `guard`,
    /// `servicepoint`, `cbtype`, `xmlns`) or unknown attribute.
    #[error("{position}: invalid attribute {name}='{value}'")]
    InvalidAttribute {
        /// Where (the element's `<`).
        position: PositionTemplate,
        /// Attribute name.
        name: String,
        /// Value given.
        value: String,
    },
    /// `expand` of a macro that does not exist (or not yet).
    #[error("{position}: unknown macro '{name}'")]
    MacroUnknown {
        /// Where (the `<?` of the `expand`).
        position: PositionTemplate,
        /// Macro name.
        name: String,
    },
    /// Macro definition inside another definition.
    #[error("{position}: a macro cannot be defined inside another macro")]
    MacroNested {
        /// Where (the inner `<?macro`).
        position: PositionTemplate,
    },
    /// `expand` without value for a parameter that has no default value.
    #[error("{position}: macro '{macro_name}' requires parameter '{parameter}'")]
    MacroMissingParameter {
        /// Where (the `<?` of the `expand`).
        position: PositionTemplate,
        /// Macro name.
        macro_name: String,
        /// Parameter without value.
        parameter: String,
    },
    /// Config element whose namespace is known to **no** device (strict mode;
    /// raised by `Template::apply` before any effect, `NSO-TEMPLATE-NAMESPACE-02`).
    #[error("{position}: namespace '{space}' unknown to all devices")]
    UnknownNamespace {
        /// Where (the element's `<`).
        position: PositionTemplate,
        /// The namespace.
        space: String,
    },
    /// Element absent from the device schema.
    #[error("{position}: node '{path}' unknown to the device schema")]
    NodeUnknown {
        /// Where (the element's `<`).
        position: PositionTemplate,
        /// Textual path of the faulty node, relative to the device config.
        path: String,
    },
    /// Value rejected for its YANG type. The reason **never** copies the rejected value
    /// (it may be a sensitive config value): it states the expected type and the rule violated.
    #[error("{position}: value rejected for {path}: {reason}")]
    InvalidValue {
        /// Where (the leaf element).
        position: PositionTemplate,
        /// Path of the leaf, relative to the device config.
        path: DataPath,
        /// Explanation (that of `nos-data`).
        reason: String,
    },
    /// XPath evaluator error, with the position of the expression.
    #[error("{position} : {error}")]
    ExpressionXPath {
        /// Where (the opening brace of the expression).
        position: PositionTemplate,
        /// The `nos-data` error (`Syntax`, `UnknownPrefix`, `Type`, `NodeUnknown`…).
        error: Box<XPathError>,
    },
    /// Variable used without having been defined (neither by the context, nor by `set` / `for`, nor predefined).
    #[error("{position}: missing variable '${name}'")]
    AbsentVariable {
        /// Where (the expression).
        position: PositionTemplate,
        /// Variable name, without the `$`.
        name: String,
    },
    /// `switch-context` of a name never saved by `save-context`.
    #[error("{position}: unknown context '{name}'")]
    UnknownContext {
        /// Where (the `<?`).
        position: PositionTemplate,
        /// Requested name.
        name: String,
    },
    /// `set-root-node`, `set-context-node` or `copy-tree` whose expression does not yield exactly
    /// one node.
    #[error("{position}: '{instruction}' requires exactly one node, {found_all} found")]
    NonUniqueSet {
        /// Where (the `<?`).
        position: PositionTemplate,
        /// Instruction name.
        instruction: String,
        /// Number of nodes obtained.
        found_all: usize,
    },
    /// `tags="create"` on a node that already exists.
    #[error("{position}: create on an existing node: {path}")]
    ExistingCreation {
        /// Where (the element).
        position: PositionTemplate,
        /// Node path, relative to the device config.
        path: DataPath,
    },
    /// A limit is exceeded (`TemplateLimits`, file size, macro expansion).
    #[error("{position}: limit exceeded: {limit}")]
    LimitExceeded {
        /// Where.
        position: PositionTemplate,
        /// The limit.
        limit: TemplateLimit,
    },
    /// Error in a macro's text: `call` is the position of the `expand`, `source` the error
    /// found in the body (position in the file that defines the macro).
    #[error("{call}: in the macro called here: {source}")]
    InMacro {
        /// Position of the `expand`.
        call: PositionTemplate,
        /// The error of the macro body.
        source: Box<TemplateError>,
    },
    /// `set` or `for` that affects a predefined variable (`DEVICE`, `TEMPLATE_NAME`).
    #[error("{position}: variable '{name}' is predefined and cannot be changed")]
    ReservedVariable {
        /// Where (the `<?`).
        position: PositionTemplate,
        /// Variable name.
        name: String,
    },
    /// Two definitions of the same macro in a template.
    #[error("{position}: macro '{name}' is already defined")]
    MacroAlreadyDefined {
        /// Where (the second `<?macro`).
        position: PositionTemplate,
        /// Macro name.
        name: String,
    },
    /// Device named by the template that is not provided by `SchemasProvider`
    /// (`Template::apply`; `CycleServices::compute` ranges it in `AbsentDeviceSchema`).
    #[error("{position}: unknown device '{device}'")]
    UnknownDevice {
        /// Where (the `device` element).
        position: PositionTemplate,
        /// Device name.
        device: String,
    },
}

impl TemplateError {
    /// Position of the error; for `InMacro`, that of the call. Written function.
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

/// Maximum number of known template names included in an [`ServiceError::UnknownTemplate`] message.
pub const UNKNOWN_TEMPLATE_KNOWN_MAX: usize = 10;

fn format_unknown_template(name: &str, known: &[String]) -> String {
    if known.is_empty() || known.len() > UNKNOWN_TEMPLATE_KNOWN_MAX {
        format!("unknown template '{name}'")
    } else {
        format!(
            "unknown template '{name}' (known templates: {})",
            known.join(", ")
        )
    }
}

/// Error of a function of `nos-services` outside template reading.
///
/// Errors of neighbouring modules are in a `Box` (lint `result_large_err`) and filed
/// **explicitly** (no `From`). `Debug` + `Error` only: see the module documentation.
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
    /// Error reading or evaluating a template.
    #[error("template : {0}")]
    Template(Box<TemplateError>),
    /// Template name absent from the template catalog (or ambiguous across packages).
    #[error("{}", format_unknown_template(.name, .known))]
    UnknownTemplate {
        /// Requested template name.
        name: String,
        /// Known template names available to the callback (populated when short).
        known: Vec<String>,
    },
    /// Service point absent from the registry (or empty name).
    #[error("unknown service point '{point}'")]
    UnknownServicePoint {
        /// The requested point (or, for an instance, the schema path without service point).
        point: String,
    },
    /// A second implementation for an already registered point, whatever its kind.
    #[error("service point '{point}' already registered")]
    ServicePointAlreadyRecorded {
        /// The point.
        point: String,
    },
    /// Instance absent from memory (or from data for `Create` and `Modify`).
    #[error("unknown service instance {instance}")]
    InstanceUnknown {
        /// The instance.
        instance: IdInstance,
    },
    /// Instance already in memory (`record`, `Create`).
    #[error("service instance {instance} already exists")]
    InstanceAlreadyExisting {
        /// The instance.
        instance: IdInstance,
    },
    /// Same instance named twice in one request (for example modified and deleted).
    #[error("instance {instance} appears several times in the request")]
    OperationsConflict {
        /// The instance.
        instance: IdInstance,
    },
    /// `nos-data` error (path, value, validation).
    #[error("data : {0}")]
    Data(Box<DataError>),
    /// `nos-txn` error (planning, application). Code according to `exit_code_transaction`.
    #[error("{0}")]
    Transaction(Box<TxnError>),
    /// Unreadable service memory bytes (truncation, unknown version, inconsistency).
    #[error("service memory corrupted: {reason}")]
    CorruptedMemory {
        /// Explanation (states the version when it is the cause).
        reason: String,
    },
    /// Device without schema in `SchemasProvider` (or in the sandbox).
    #[error("schema of device '{device}' missing")]
    AbsentDeviceSchema {
        /// Device name.
        device: String,
    },
    /// A Rust service point callback failed.
    #[error("the callback of service point '{point}' failed: {reason}")]
    CallbackFailed {
        /// The point.
        point: String,
        /// Pourquoi.
        reason: String,
    },
    /// Preview format impossible with the given elements (`Native` without `PlanTransaction`).
    #[error("preview format '{format}' unavailable")]
    UnavailableFormat {
        /// The requested format.
        format: PreviewFormat,
    },
    /// The service memory store refused to load or prepare the annex.
    #[error("service memory storage: {reason}")]
    MemoryStorage {
        /// Pourquoi.
        reason: String,
    },
    /// Limit exceeded (`Operations`, `MemorySize`).
    #[error("limit exceeded: {limit}")]
    LimitExceeded {
        /// The limit.
        limit: TemplateLimit,
    },
    /// Device refused (invalid name for the inventory, empty profile, duplicate, schema different from
    /// that of the config) by the sandbox or by the transaction construction.
    #[error("device '{device}' denied: {reason}")]
    InvalidDevice {
        /// Device name.
        device: String,
        /// Pourquoi.
        reason: String,
    },
    /// Freshness: under the locks, a device copy or a memory annex read by `compute`
    /// has changed since; nothing is written (code 5, as `TransactionConflict`).
    #[error("conflict: {element} changed since the plan was computed")]
    ServiceConflict {
        /// What changed: `device <name>` or `annex <key>`.
        element: String,
    },
    /// Transactional resource manager (`id-allocator` / `ipaddress-allocator`) failure.
    #[error("resource manager: {0}")]
    ResourceManager(Box<crate::resource_manager::ResourceManagerError>),
}

impl ServiceError {
    /// Stable name of the variant, for logs and scenarios. Written function.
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
            ServiceError::UnknownTemplate { .. } => "TemplateInconnu",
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
            ServiceError::ResourceManager(_) => "GestionnaireRessources",
        }
    }
}
