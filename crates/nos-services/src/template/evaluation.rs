//! Evaluation of templates: from the parsed tree and an instance's data to the effects per
//! device (contract of WP302, body of WP314).
//!
//! `Template::apply` is **pure and deterministic**: no I/O, no clock, no
//! structure with random order. Rules: proposal §3.3 to §3.6.

use std::collections::BTreeMap;
use std::sync::Arc;

use nos_data::path::{DataPath, Predicate, Step};
use nos_data::tree::{DataTree, NodeView};
use nos_data::value::DataValue;
use nos_data::xpath::{Expression, Prefixes, XPathContext, XPathFunction, XPathValue};
use nos_yang::context::YangContext;
use nos_yang::schema::NodeKind;

use super::{
    InstructionTemplate, NodeTemplate, OperationTemplate, Template, TemplateLoadingMode,
    TemplateOperation, ValueSegment,
};
use crate::errors::{PositionTemplate, TemplateError, TemplateLimit};
use crate::memory::DevicesState;

/// Schemas and profiles of devices (no connection). Implemented by `nos-server` (WP323) and by the
/// sandbox.
///
/// ```no_run
/// # fn example(f: &dyn nos_services::template::evaluation::SchemasProvider) {
/// for e in f.devices() {
///     println!("{e} {:?}", f.profile(&e));
/// }
/// # }
/// ```
pub trait SchemasProvider: Send + Sync {
    /// Schema of the device, or `None` if it is unknown.
    fn schema(&self, device: &str) -> Option<Arc<YangContext>>;
    /// Profile (M6) of the device, or `None` if it is unknown. No `ned-id` in J3.
    fn profile(&self, device: &str) -> Option<String>;
    /// Canonical `namespace:name` NED identity, if the device is associated with a loaded NED.
    fn ned_id(&self, _device: &str) -> Option<String> {
        None
    }
    /// All known devices, sorted.
    fn devices(&self) -> Vec<String>;
}

/// Bounds of a template application (starting values: 64, 100 000, 1 000 000).
///
/// ```
/// use nos_services::template::evaluation::TemplateLimits;
///
/// let l = TemplateLimits::default();
/// assert_eq!((l.depth, l.iterations, l.effects), (64, 100_000, 1_000_000));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TemplateLimits {
    /// Maximum nesting depth at evaluation.
    pub depth: usize,
    /// Total number of iterations of `foreach` and `for`.
    pub iterations: usize,
    /// Number of effects.
    pub effects: usize,
}

impl Default for TemplateLimits {
    /// 64, 100 000, 1 000 000.
    fn default() -> TemplateLimits {
        TemplateLimits {
            depth: 64,
            iterations: 100_000,
            effects: 1_000_000,
        }
    }
}

/// Position of an insertion in a `ordered-by user` list.
///
/// ```
/// use nos_services::template::evaluation::PositionInsertion;
///
/// assert_ne!(PositionInsertion::First, PositionInsertion::Last);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PositionInsertion {
    /// At the head.
    First,
    /// At the tail.
    Last,
    /// Just before the designated entry.
    Before(Step),
    /// Just after the designated entry.
    After(Step),
}

/// A change requested to a device's config.
///
/// `path` is relative to the device's config root and is resolved against its schema. An effect is
/// emitted for each presence container, list entry, leaf and leaf-list entry that the
/// template processes (never for a non-presence container, except `Replacement` and `Deletion`).
/// `value` exists only for leaves and leaf-list entries.
///
/// ```
/// use nos_services::template::evaluation::DeviceEffect;
/// use nos_services::template::OperationTemplate;
///
/// # fn example(path: nos_data::path::DataPath) {
/// let e = DeviceEffect {
///     device: "r1".to_owned(),
///     path,
///     operation: OperationTemplate::Merge,
///     value: None,
///     insertion: None,
/// };
/// assert_eq!(e.device, "r1");
/// # }
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceEffect {
    /// Device.
    pub device: String,
    /// Path in the device's config.
    pub path: DataPath,
    /// Operation.
    pub operation: OperationTemplate,
    /// Value of the leaf.
    pub value: Option<DataValue>,
    /// Requested position (`ordered-by user` lists); `None`: do not move.
    pub insertion: Option<PositionInsertion>,
}

/// One line of the trace (`debug template`, `NSO-TEMPLATE-DEBUG-01`).
///
/// ```
/// # fn example(l: &nos_services::template::evaluation::TraceLine) {
/// println!("{} {} -> {}", l.position, l.expression, l.outcome);
/// # }
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct TraceLine {
    /// Position of the expression.
    pub position: PositionTemplate,
    /// Text of the expression.
    pub expression: String,
    /// Result: the text value, or the node paths separated by `, `.
    pub outcome: String,
    /// Context node of the evaluation.
    pub context_node: DataPath,
    /// Operation of the enclosing item (`None` outside an item).
    pub operation: Option<OperationTemplate>,
}

impl std::fmt::Debug for TraceLine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LigneTrace")
            .field("position", &self.position)
            .field("expression", &self.expression)
            .field("result", &"<result>")
            .field("noeud_contexte", &self.context_node)
            .field("operation", &self.operation)
            .finish()
    }
}

/// Structured debug event emitted during template evaluation (`commit dry-run | debug template`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TemplateDebugEvent {
    /// An element produced a device effect.
    ElementApplied {
        /// Template position.
        position: PositionTemplate,
        /// Target device.
        device: String,
        /// Target data path.
        path: DataPath,
        /// Applied operation.
        operation: OperationTemplate,
    },
    /// An element was skipped (and why).
    ElementSkipped {
        /// Template position.
        position: PositionTemplate,
        /// Target device (if inside `<device>`).
        device: Option<String>,
        /// Element name or path.
        element: String,
        /// Reason the element was skipped.
        reason: String,
    },
    /// Entry into a `foreach` instruction or attribute.
    ForEach {
        /// Template position.
        position: PositionTemplate,
        /// XPath expression.
        expression: String,
        /// Number of matched nodes.
        count: usize,
    },
    /// One iteration of `foreach`.
    ForEachIteration {
        /// Template position.
        position: PositionTemplate,
        /// 1-based iteration index.
        index: usize,
        /// Context node path for this iteration.
        context_node: DataPath,
    },
    /// Evaluation of an `if` / `elif` / `else` branch.
    IfBranch {
        /// Template position.
        position: PositionTemplate,
        /// Branch kind (`if`, `elif`, `else`).
        branch: String,
        /// Condition text (`None` for `else`).
        condition: Option<String>,
        /// Whether this branch was taken.
        matched: bool,
    },
    /// One iteration check of a `for` loop.
    ForIteration {
        /// Template position.
        position: PositionTemplate,
        /// 1-based iteration index.
        iteration: usize,
        /// Condition text.
        condition: String,
        /// Whether the loop entered this iteration.
        matched: bool,
    },
    /// Evaluation of an `if-ned-id*` / `elif-ned-id*` / `else` branch.
    IfNedId {
        /// Template position.
        position: PositionTemplate,
        /// Device name.
        device: String,
        /// Device NED identifier, if any.
        ned_id: Option<String>,
        /// Branch description.
        branch: String,
        /// Whether this branch was taken.
        matched: bool,
    },
    /// Execution of `copy-tree`.
    CopyTree {
        /// Template position.
        position: PositionTemplate,
        /// Target device.
        device: String,
        /// Source node path.
        source: DataPath,
        /// Target parent path.
        target: DataPath,
    },
}

impl std::fmt::Display for TemplateDebugEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TemplateDebugEvent::ElementApplied {
                position,
                device,
                path,
                operation,
            } => write!(f, "{position}: apply [{operation:?}] {device}:{path}"),
            TemplateDebugEvent::ElementSkipped {
                position,
                device,
                element,
                reason,
            } => {
                if let Some(device) = device {
                    write!(f, "{position}: skip {device}:{element} ({reason})")
                } else {
                    write!(f, "{position}: skip {element} ({reason})")
                }
            }
            TemplateDebugEvent::ForEach {
                position,
                expression,
                count,
            } => write!(f, "{position}: foreach {{{expression}}} -> {count} node(s)"),
            TemplateDebugEvent::ForEachIteration {
                position,
                index,
                context_node,
            } => write!(f, "{position}: foreach iteration {index} at {context_node}"),
            TemplateDebugEvent::IfBranch {
                position,
                branch,
                condition,
                matched,
            } => {
                if let Some(cond) = condition {
                    write!(f, "{position}: {branch} {{{cond}}} -> {matched}")
                } else {
                    write!(f, "{position}: {branch} -> {matched}")
                }
            }
            TemplateDebugEvent::ForIteration {
                position,
                iteration,
                condition,
                matched,
            } => write!(
                f,
                "{position}: for iteration {iteration} {{{condition}}} -> {matched}"
            ),
            TemplateDebugEvent::IfNedId {
                position,
                device,
                ned_id,
                branch,
                matched,
            } => write!(
                f,
                "{position}: {branch} device={device} ned-id={} -> {matched}",
                ned_id.as_deref().unwrap_or("<none>")
            ),
            TemplateDebugEvent::CopyTree {
                position,
                device,
                source,
                target,
            } => write!(f, "{position}: copy-tree {source} -> {device}:{target}"),
        }
    }
}

/// Result of a template: the effects in emission order, and the trace if any.
///
/// ```
/// use nos_services::template::evaluation::Effects;
///
/// let e = Effects::new(Vec::new());
/// assert!(e.is_empty() && e.trace().is_empty());
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct Effects {
    effects: Vec<DeviceEffect>,
    effects_outside_memory: Vec<DeviceEffect>,
    effect_count_before_memory: usize,
    trace: Vec<TraceLine>,
    debug_trace: Vec<TemplateDebugEvent>,
    /// Opaque properties a callback wants kept with the instance (see `with_properties`).
    properties: Option<Vec<(String, String)>>,
    /// Updated server/service `DataTree` when an external callback mutated data outside device configs.
    modified_data: Option<DataTree>,
}

impl std::fmt::Debug for DeviceEffect {
    /// Device, path, operation; the value is only reported (`BRIEF-SIG-4`, `BRIEF-SEC-5`).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EffetEquipement")
            .field("device", &self.device)
            .field("path", &self.path.to_string())
            .field("operation", &self.operation)
            .field("value", &self.value.as_ref().map(|_| "<value>"))
            .field("insertion", &self.insertion.is_some())
            .finish()
    }
}

impl std::fmt::Debug for Effects {
    /// Sizes only (never a config value).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Effects")
            .field("effects", &self.effects.len())
            .field("trace", &self.trace.len())
            .finish()
    }
}

impl Effects {
    /// Built without check (used by the memory tests). Function written.
    pub fn new(effects: Vec<DeviceEffect>) -> Effects {
        Effects {
            effect_count_before_memory: 0,
            effects,
            effects_outside_memory: Vec::new(),
            trace: Vec::new(),
            debug_trace: Vec::new(),
            properties: None,
            modified_data: None,
        }
    }

    /// Attaches the modified server/service `DataTree` produced by an external callback.
    pub(crate) fn with_modified_data(mut self, data: DataTree) -> Effects {
        self.modified_data = Some(data);
        self
    }

    /// Modified server/service `DataTree` produced by an external callback, if any.
    pub(crate) fn modified_data(&self) -> Option<&DataTree> {
        self.modified_data.as_ref()
    }

    /// Properties to keep with the instance: the plan writes them in an annex, in the same commit
    /// as the instance. Function written.
    pub fn with_properties(mut self, properties: Vec<(String, String)>) -> Effects {
        self.properties = Some(properties);
        self
    }

    /// The properties set by the callback, if any.
    pub(crate) fn properties(&self) -> Option<&Vec<(String, String)>> {
        self.properties.as_ref()
    }

    /// Adds the out-of-memory writes of the plan, before and after the ordinary effects. The
    /// ordinary effects remain accessible through [`Effects::effects`]. Function written.
    pub fn with_out_of_memory_effects(
        mut self,
        prior: Vec<DeviceEffect>,
        after: Vec<DeviceEffect>,
    ) -> Effects {
        self.effect_count_before_memory = prior.len();
        self.effects_outside_memory = prior;
        self.effects_outside_memory.extend(after);
        self
    }

    /// The plan's writes in their emission order. Function written.
    pub(crate) fn effects_of_plan(&self) -> impl Iterator<Item = &DeviceEffect> {
        self.effects_outside_memory[..self.effect_count_before_memory]
            .iter()
            .chain(&self.effects)
            .chain(&self.effects_outside_memory[self.effect_count_before_memory..])
    }

    /// Out-of-memory writes emitted before the ordinary effects.
    pub(crate) fn effects_before_memory(&self) -> &[DeviceEffect] {
        &self.effects_outside_memory[..self.effect_count_before_memory]
    }

    /// Out-of-memory writes emitted after the ordinary effects.
    pub(crate) fn effects_after_memory(&self) -> &[DeviceEffect] {
        &self.effects_outside_memory[self.effect_count_before_memory..]
    }

    /// Adds the trace (WP314). Function written.
    pub fn with_trace(mut self, trace: Vec<TraceLine>) -> Effects {
        self.trace = trace;
        self
    }

    /// Adds structured debug trace events (`debug template`).
    pub fn with_debug_trace(mut self, debug_trace: Vec<TemplateDebugEvent>) -> Effects {
        self.debug_trace = debug_trace;
        self
    }

    /// The structured debug trace events (empty without `with_trace(true)`).
    pub fn debug_trace(&self) -> &[TemplateDebugEvent] {
        &self.debug_trace
    }

    /// Formats the structured debug trace (optionally filtered to a single template name).
    pub fn format_debug_trace(&self, template_filter: Option<&str>) -> String {
        let mut out = String::new();
        for event in &self.debug_trace {
            let file = match event {
                TemplateDebugEvent::ElementApplied { position, .. }
                | TemplateDebugEvent::ElementSkipped { position, .. }
                | TemplateDebugEvent::ForEach { position, .. }
                | TemplateDebugEvent::ForEachIteration { position, .. }
                | TemplateDebugEvent::IfBranch { position, .. }
                | TemplateDebugEvent::ForIteration { position, .. }
                | TemplateDebugEvent::IfNedId { position, .. }
                | TemplateDebugEvent::CopyTree { position, .. } => position.file.as_str(),
            };
            if template_filter.is_some_and(|wanted| wanted != file) {
                continue;
            }
            out.push_str(&event.to_string());
            out.push('\n');
        }
        out
    }

    /// The effects recorded in memory, in their emission order. Function written.
    pub fn effects(&self) -> &[DeviceEffect] {
        &self.effects
    }

    /// The effects grouped by device, **without reordering** within a group. Function
    /// written.
    pub fn by_device(&self) -> BTreeMap<String, Vec<DeviceEffect>> {
        let mut groups: BTreeMap<String, Vec<DeviceEffect>> = BTreeMap::new();
        for e in self.effects_of_plan() {
            groups.entry(e.device.clone()).or_default().push(e.clone());
        }
        groups
    }

    /// `true` if no effect. Function written.
    pub fn is_empty(&self) -> bool {
        self.effects.is_empty() && self.effects_outside_memory.is_empty()
    }

    /// The trace (empty without `with_trace(true)`). Function written.
    pub fn trace(&self) -> &[TraceLine] {
        &self.trace
    }
}

/// Everything the evaluation of a template needs.
///
/// Initially, the context node **and** the XPath root are the instance (`NSO-TEMPLATE-CONTEXT-01`).
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_services::template::evaluation::{TemplateContext, SchemasProvider};
///
/// # fn example(data: &nos_data::tree::DataTree, i: nos_data::path::DataPath, s: Arc<dyn SchemasProvider>) {
/// let _ctx = TemplateContext::new(data, i, s).with_variable("PE", "pe0").with_trace(true);
/// # }
/// ```
pub struct TemplateContext<'a> {
    data: &'a DataTree,
    instance: DataPath,
    schemas: Arc<dyn SchemasProvider>,
    variables: BTreeMap<String, String>,
    configs: Option<&'a DevicesState>,
    prefixes: Prefixes,
    limits: TemplateLimits,
    trace: bool,
    functions: Vec<(String, Arc<dyn XPathFunction>)>,
    operation: Option<TemplateOperation>,
    schema_opaque: Option<String>,
    device_ned_ids: BTreeMap<String, String>,
    resource_overlay:
        Option<Arc<std::sync::Mutex<crate::resource_manager::overlay::AllocationOverlay>>>,
}

impl<'a> TemplateContext<'a> {
    /// Context for instance `instance` of data view `data`. No variable,
    /// no device config (devices are seen **empty**), default
    /// limits, no trace. Function written.
    pub fn new(
        data: &'a DataTree,
        instance: DataPath,
        schemas: Arc<dyn SchemasProvider>,
    ) -> TemplateContext<'a> {
        TemplateContext {
            data,
            instance,
            schemas,
            variables: BTreeMap::new(),
            configs: None,
            prefixes: Prefixes::new(),
            limits: TemplateLimits::default(),
            trace: false,
            functions: Vec::new(),
            operation: None,
            schema_opaque: None,
            device_ned_ids: BTreeMap::new(),
            resource_overlay: None,
        }
    }

    /// Sets the service operation (`create`, `update`, `delete`) exposed as `$OPERATION` in
    /// `pre-modification` and `post-modification` templates.
    pub fn with_operation(mut self, operation: TemplateOperation) -> TemplateContext<'a> {
        self.operation = Some(operation);
        self
    }

    /// Sets the `$SCHEMA_OPAQUE` value explicitly (overrides automatic lookup from `tailf:opaque`).
    pub fn with_schema_opaque(mut self, opaque: &str) -> TemplateContext<'a> {
        self.schema_opaque = Some(opaque.to_owned());
        self
    }

    /// Associates a NED identifier with a device (used by `<?if-ned-id?>` / `<?if-ned-id-match?>`).
    pub fn with_device_ned_id(mut self, device: &str, ned_id: &str) -> TemplateContext<'a> {
        self.device_ned_ids
            .insert(device.to_owned(), ned_id.to_owned());
        self
    }

    /// Adds a variable (always a string; `""`: the instruction that reads it alone is ignored).
    /// A name already given is replaced. `DEVICE` and `TEMPLATE_NAME` are defined by the engine: the value given
    /// here is ignored for `TEMPLATE_NAME`, and for `DEVICE` it only has an effect outside an entry `devices/device`. Function
    /// written.
    pub fn with_variable(mut self, name: &str, value: &str) -> TemplateContext<'a> {
        self.variables.insert(name.to_owned(), value.to_owned());
        self
    }

    /// Gives the existing config of each device (needed for `create`, `nocreate`, `delete` and the lists `ordered-by user`).
    /// Without it, devices are seen empty. Function written.
    pub fn with_configs(mut self, configs: &'a DevicesState) -> TemplateContext<'a> {
        self.configs = Some(configs);
        self
    }

    /// Additional prefixes for expressions (after those the template declares through `xmlns`).
    /// Function written.
    pub fn with_prefixes(mut self, prefixes: Prefixes) -> TemplateContext<'a> {
        self.prefixes = prefixes;
        self
    }

    /// Replaces the limits. Function written.
    pub fn with_limits(mut self, limits: TemplateLimits) -> TemplateContext<'a> {
        self.limits = limits;
        self
    }

    /// Enables the trace of `Effects::trace`. Function written.
    pub fn with_trace(mut self, active: bool) -> TemplateContext<'a> {
        self.trace = active;
        self
    }

    /// Adds an XPath function (in addition to `nso_functions`). Function written.
    pub fn with_function(
        mut self,
        name: &str,
        function: Arc<dyn XPathFunction>,
    ) -> TemplateContext<'a> {
        self.functions.push((name.to_owned(), function));
        self
    }

    /// Attaches a transactional [`crate::resource_manager::overlay::AllocationOverlay`] to this
    /// evaluation context and registers the `rm-id`, `rm-ip`, `rm-read-id`, `rm-read-ip`, and
    /// `rm-ip-host` XPath functions.
    pub fn with_resource_overlay(
        mut self,
        overlay: Arc<std::sync::Mutex<crate::resource_manager::overlay::AllocationOverlay>>,
    ) -> TemplateContext<'a> {
        let fallback_owner = (!self.instance.is_root())
            .then(|| crate::memory::IdInstance::from_path(&self.instance));
        for (name, func) in
            crate::resource_manager::xpath::resource_xpath_functions(&overlay, fallback_owner)
        {
            self.functions.push((name.to_owned(), func));
        }
        self.resource_overlay = Some(overlay);
        self
    }

    /// Attached transactional [`crate::resource_manager::overlay::AllocationOverlay`], if any.
    pub fn resource_overlay(
        &self,
    ) -> Option<&Arc<std::sync::Mutex<crate::resource_manager::overlay::AllocationOverlay>>> {
        self.resource_overlay.as_ref()
    }

    /// Data view. Function written.
    pub fn data(&self) -> &'a DataTree {
        self.data
    }

    /// Instance path. Function written.
    pub fn instance(&self) -> &DataPath {
        &self.instance
    }

    /// Schema provider. Function written.
    pub fn schemas(&self) -> &Arc<dyn SchemasProvider> {
        &self.schemas
    }

    /// Value of a variable given by `with_variable`. Function written.
    pub fn variable(&self, name: &str) -> Option<&str> {
        self.variables.get(name).map(String::as_str)
    }

    /// Full variable map bound on this context.
    pub(crate) fn variables_map(&self) -> &BTreeMap<String, String> {
        &self.variables
    }

    /// Given device configs, if any. Function written.
    pub fn configs(&self) -> Option<&'a DevicesState> {
        self.configs
    }

    /// Additional prefixes. Function written.
    pub fn prefixes(&self) -> &Prefixes {
        &self.prefixes
    }

    /// Limits. Function written.
    pub fn limits(&self) -> TemplateLimits {
        self.limits
    }

    /// `true` if the trace is active. Function written.
    pub fn trace_active(&self) -> bool {
        self.trace
    }

    /// Added functions, in order. Function written.
    pub fn functions(&self) -> &[(String, Arc<dyn XPathFunction>)] {
        &self.functions
    }

    /// Service operation (`$OPERATION`), if set.
    pub fn operation(&self) -> Option<TemplateOperation> {
        self.operation
    }

    /// Explicit `$SCHEMA_OPAQUE`, if set.
    pub fn schema_opaque(&self) -> Option<&str> {
        self.schema_opaque.as_deref()
    }

    /// NED identifier explicitly attached to `device`, if any.
    pub fn device_ned_id(&self, device: &str) -> Option<&str> {
        self.device_ned_ids.get(device).map(String::as_str)
    }
}

impl Template {
    /// Applies the template to an instance: the effects per
    /// device, in document traversal order (then iteration
    /// order). **Pure**: same inputs, same `Effects` in the same order
    /// (invariant `T1`). First checks, before any effect, the
    /// namespaces (`UnknownNamespace` in strict mode), the `cbtype`, `if-ned-id*` placement and
    /// any element outside `devices/device/config` (`NodeUnknown`, proposal §3.6).
    ///
    /// # Errors
    ///
    /// In order: the static checks above (document order), then, at evaluation and in traversal
    /// order, the first one encountered: `LimitExceeded`, `AbsentVariable`,
    /// `ReservedVariable`, `ExpressionXPath`, `NonUniqueSet`, `UnknownContext`,
    /// `UnknownDevice`, `NodeUnknown`, `InvalidValue`, `ExistingCreation`. No partial effect
    /// is returned.
    ///
    /// ```no_run
    /// # use nos_services::template::{Template, evaluation::TemplateContext};
    /// # fn example(t: &Template, ctx: &TemplateContext<'_>) -> Result<(), nos_services::errors::TemplateError> {
    /// let effects = t.apply(ctx)?;
    /// println!("{}", effects.effects().len());
    /// # Ok(()) }
    /// ```
    pub fn apply(&self, context: &TemplateContext<'_>) -> Result<Effects, TemplateError> {
        let mut evaluation = Evaluation::new_value(self, context);
        if self.callback_type != super::CallbackType::Create && context.operation.is_none() {
            let position = match &self.root {
                NodeTemplate::Element { position, .. } => position.clone(),
                _ => PositionTemplate::new_value(self.name(), 1, 1),
            };
            return Err(TemplateError::InstructionNotSupported {
                position,
                name: "cbtype".into(),
            });
        }
        evaluation.static_checks(&self.root)?;
        if let NodeTemplate::Element { children, .. } = &self.root {
            evaluation.evaluate_sequence(children, Scope::Root, 0)?;
        }
        Ok(Effects::new(evaluation.effects)
            .with_trace(evaluation.trace)
            .with_debug_trace(evaluation.debug_trace))
    }
}

/// The XPath functions specific to NSO provided by the engine: `sort-by`, `compare`, `max`, `min`
/// (`NSO-TEMPLATE-FONCTION-03`, `-04`; rules in §3.5 of the proposal). Registered by
/// `Template::apply` together with the project extension set (`string-compare`, `avg`,
/// `band`, `bor`, `bxor`, `bnot`).
///
/// ```no_run
/// let functions = nos_services::template::evaluation::nso_functions();
/// assert_eq!(functions.len(), 4);
/// ```
pub fn nso_functions() -> Vec<(&'static str, Arc<dyn XPathFunction>)> {
    nos_data::xpath::nso_core_functions()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scope {
    Root,
    Config,
    Device,
    Other,
}

struct EvaluationList<'a> {
    attrs: &'a super::TemplateAttributes,
    children: &'a [NodeTemplate],
    pos: &'a PositionTemplate,
    depth: usize,
    device: String,
    op: OperationTemplate,
    target: nos_yang::schema::NodeSchema<'a>,
}

struct Evaluation<'a, 'b> {
    template: &'a Template,
    context: &'b TemplateContext<'b>,
    node: DataPath,
    root: DataPath,
    target: DataPath,
    variables: BTreeMap<String, String>,
    save: BTreeMap<String, (DataPath, DataPath)>,
    device: Option<String>,
    operation_mode: OperationTemplate,
    current_operation: Option<OperationTemplate>,
    effects: Vec<DeviceEffect>,
    trace: Vec<TraceLine>,
    debug_trace: Vec<TemplateDebugEvent>,
    iterations: usize,
    expressions: BTreeMap<String, Expression>,
    prefixes_compiled: Prefixes,
    compiled_functions: Vec<(String, Arc<dyn XPathFunction>)>,
    index_effects: BTreeMap<(String, DataPath), (usize, OperationTemplate)>,
    ordered_children: BTreeMap<(String, DataPath), Vec<Step>>,
    known_spaces: std::collections::BTreeSet<String>,
    schema_opaque: Option<String>,
    template_operation: Option<TemplateOperation>,
}

impl<'a, 'b> Evaluation<'a, 'b> {
    fn new_value(template: &'a Template, context: &'b TemplateContext<'b>) -> Self {
        let known_spaces = context
            .schemas
            .devices()
            .iter()
            .filter_map(|name| context.schemas.schema(name))
            .flat_map(|schema| {
                schema
                    .modules()
                    .iter()
                    .map(|module| module.namespace.clone())
                    .collect::<Vec<_>>()
            })
            .collect();
        let schema_opaque = context
            .schema_opaque
            .clone()
            .or_else(|| resolve_schema_opaque(context.data, &context.instance));
        let template_operation = if template.callback_type != super::CallbackType::Create {
            context.operation
        } else {
            None
        };
        Self {
            template,
            context,
            node: context.instance.clone(),
            root: context.instance.clone(),
            target: DataPath::root(),
            variables: BTreeMap::new(),
            save: BTreeMap::new(),
            device: None,
            operation_mode: OperationTemplate::Merge,
            current_operation: None,
            effects: Vec::new(),
            trace: Vec::new(),
            debug_trace: Vec::new(),
            iterations: 0,
            expressions: BTreeMap::new(),
            prefixes_compiled: prefixes_template(template, context),
            compiled_functions: nos_data::xpath::nso_extension_functions()
                .into_iter()
                .map(|(fn_name, f)| (fn_name.to_owned(), f))
                .chain(std::iter::once((
                    "rm-ip-host".to_owned(),
                    Arc::new(crate::resource_manager::xpath::RmIpHostFunction)
                        as Arc<dyn XPathFunction>,
                )))
                .chain(
                    context
                        .functions
                        .iter()
                        .map(|(fn_name, f)| (fn_name.clone(), Arc::clone(f))),
                )
                .collect(),
            index_effects: BTreeMap::new(),
            ordered_children: BTreeMap::new(),
            known_spaces,
            schema_opaque,
            template_operation,
        }
    }

    fn has_any_ned_id(&self) -> bool {
        if !self.context.device_ned_ids.is_empty() {
            return true;
        }
        for device in self.context.schemas.devices() {
            if self.context.schemas.ned_id(&device).is_some() {
                return true;
            }
            if self.device_ned_id_from_data(&device).is_some() {
                return true;
            }
        }
        false
    }

    fn device_ned_id_from_data(&self, device: &str) -> Option<String> {
        let devices_root = self
            .context
            .data
            .roots()
            .into_iter()
            .find(|r| r.name() == "devices")?;
        let dev_node = devices_root.children().into_iter().find(|c| {
            c.name() == "device"
                && c.children().iter().any(|leaf| {
                    leaf.name() == "name"
                        && leaf.value().is_some_and(|v| v.canonical_form() == device)
                })
        })?;
        let dev_type = dev_node
            .children()
            .into_iter()
            .find(|c| c.name() == "device-type")?;
        for proto in dev_type.children() {
            if let Some(ned_leaf) = proto.children().into_iter().find(|c| c.name() == "ned-id")
                && let Some(val) = ned_leaf.value()
            {
                return Some(val.canonical_form());
            }
        }
        None
    }

    fn resolve_device_ned_id(&self, device: &str) -> Option<String> {
        self.context
            .device_ned_ids
            .get(device)
            .cloned()
            .or_else(|| self.context.schemas.ned_id(device))
            .or_else(|| self.device_ned_id_from_data(device))
    }

    fn static_checks(&self, n: &NodeTemplate) -> Result<(), TemplateError> {
        self.static_checks_scope(n, Scope::Root)
    }

    fn static_checks_scope(&self, n: &NodeTemplate, scope: Scope) -> Result<(), TemplateError> {
        match n {
            NodeTemplate::Element {
                name,
                namespace,
                children,
                position,
                ..
            } => {
                if name == "config-template" {
                    for c in children {
                        self.static_checks_scope(c, Scope::Root)?;
                    }
                    return Ok(());
                }
                let child_scope = match scope {
                    Scope::Root if name == "devices" => Scope::Other,
                    Scope::Other if name == "device" => Scope::Device,
                    Scope::Device if name == "config" => Scope::Config,
                    Scope::Device if name == "name" => Scope::Other,
                    Scope::Config => Scope::Config,
                    _ => {
                        return Err(TemplateError::NodeUnknown {
                            position: position.clone(),
                            path: name.clone(),
                        });
                    }
                };
                if scope == Scope::Config
                    && self.template.loading_mode == TemplateLoadingMode::Strict
                    && !self.known_spaces.contains(namespace)
                {
                    return Err(TemplateError::UnknownNamespace {
                        position: position.clone(),
                        space: namespace.clone(),
                    });
                }
                for c in children {
                    self.static_checks_scope(c, child_scope)?;
                }
                Ok(())
            }
            NodeTemplate::Instruction(i) => match i {
                InstructionTemplate::IfNedId {
                    branches,
                    otherwise,
                    position,
                } => {
                    let instr_name = branches
                        .first()
                        .map(|(kind, _, _)| match kind {
                            super::NedIdKind::Credentials => "if-ned-id",
                            super::NedIdKind::Pattern => "if-ned-id-match",
                        })
                        .unwrap_or("if-ned-id");
                    if !self.has_any_ned_id() {
                        return Err(TemplateError::InstructionNotSupported {
                            position: position.clone(),
                            name: instr_name.into(),
                        });
                    }
                    if scope != Scope::Config {
                        return Err(TemplateError::UnexpectedInstruction {
                            position: position.clone(),
                            name: instr_name.into(),
                        });
                    }
                    for (_, _, body) in branches {
                        for child in body {
                            self.static_checks_scope(child, scope)?;
                        }
                    }
                    if let Some(body) = otherwise {
                        for child in body {
                            self.static_checks_scope(child, scope)?;
                        }
                    }
                    Ok(())
                }
                InstructionTemplate::If {
                    branches,
                    otherwise,
                    ..
                } => {
                    for (_, body) in branches {
                        for child in body {
                            self.static_checks_scope(child, scope)?;
                        }
                    }
                    if let Some(body) = otherwise {
                        for child in body {
                            self.static_checks_scope(child, scope)?;
                        }
                    }
                    Ok(())
                }
                InstructionTemplate::ForEach { body, .. }
                | InstructionTemplate::For { body, .. } => {
                    for child in body {
                        self.static_checks_scope(child, scope)?;
                    }
                    Ok(())
                }
                _ => Ok(()),
            },
            NodeTemplate::Text { .. } => Ok(()),
        }
    }

    fn with_leading_context_pis<'c, F>(
        &mut self,
        children: &'c [NodeTemplate],
        depth: usize,
        body: F,
    ) -> Result<(), TemplateError>
    where
        F: FnOnce(&mut Self, &'c [NodeTemplate]) -> Result<(), TemplateError>,
    {
        let leading_count = children
            .iter()
            .take_while(|n| is_leading_context_pi(n))
            .count();
        if leading_count == 0 {
            return body(self, children);
        }
        let old_node = self.node.clone();
        let old_root = self.root.clone();
        let old_vars = self.variables.clone();
        let result = (|| {
            for pi in &children[..leading_count] {
                self.evaluate_node(pi, Scope::Config, depth + 1)?;
            }
            body(self, &children[leading_count..])
        })();
        self.node = old_node;
        self.root = old_root;
        let mut restored_variables = old_vars.clone();
        for name in old_vars.keys() {
            if let Some(value) = self.variables.get(name) {
                restored_variables.insert(name.clone(), value.clone());
            }
        }
        self.variables = restored_variables;
        result
    }
    fn evaluate_sequence(
        &mut self,
        nodes: &[NodeTemplate],
        scope: Scope,
        depth: usize,
    ) -> Result<(), TemplateError> {
        if depth > self.context.limits.depth {
            let position = nodes
                .first()
                .map(position_of_node)
                .unwrap_or_else(|| PositionTemplate::new_value(self.template.name(), 1, 1));
            return Err(self.limit(TemplateLimit::Depth, &position));
        }
        let old_node = self.node.clone();
        let old_root = self.root.clone();
        let old_device = self.device.clone();
        let old_vars = self.variables.clone();
        for node in nodes {
            self.evaluate_node(node, scope, depth)?;
        }
        self.node = old_node;
        self.root = old_root;
        self.device = old_device;
        let mut restored_variables = old_vars.clone();
        for name in old_vars.keys() {
            if let Some(value) = self.variables.get(name) {
                restored_variables.insert(name.clone(), value.clone());
            }
        }
        self.variables = restored_variables;
        Ok(())
    }

    fn evaluate_node(
        &mut self,
        node: &NodeTemplate,
        scope: Scope,
        depth: usize,
    ) -> Result<(), TemplateError> {
        match node {
            NodeTemplate::Text { .. } => Ok(()),
            NodeTemplate::Instruction(i) => self.evaluate_instruction(i, scope, depth),
            NodeTemplate::Element {
                name,
                namespace,
                attributes,
                children,
                position,
            } => {
                if matches!(scope, Scope::Root) {
                    match name.as_str() {
                        "devices" => self.evaluate_sequence(children, Scope::Other, depth + 1),
                        _ => Err(TemplateError::NodeUnknown {
                            position: position.clone(),
                            path: name.clone(),
                        }),
                    }
                } else if matches!(scope, Scope::Other) {
                    match name.as_str() {
                        "device" => self.evaluate_device(attributes, children, position, depth + 1),
                        _ => Err(TemplateError::NodeUnknown {
                            position: position.clone(),
                            path: name.clone(),
                        }),
                    }
                } else if matches!(scope, Scope::Device) {
                    match name.as_str() {
                        "name" => Ok(()),
                        "config" => {
                            let old = std::mem::replace(&mut self.target, DataPath::root());
                            let old_mode = self.operation_mode;
                            let op = attributes.operation.unwrap_or(self.operation_mode);
                            self.operation_mode = child_operation_mode(attributes, op);
                            let result = self.evaluate_sequence(children, Scope::Config, depth + 1);
                            self.operation_mode = old_mode;
                            self.target = old;
                            result
                        }
                        _ => Err(TemplateError::NodeUnknown {
                            position: position.clone(),
                            path: name.clone(),
                        }),
                    }
                } else {
                    self.evaluate_config_item(
                        name, namespace, attributes, children, position, depth,
                    )
                }
            }
        }
    }

    fn evaluate_device(
        &mut self,
        attrs: &super::TemplateAttributes,
        children: &[NodeTemplate],
        pos: &PositionTemplate,
        depth: usize,
    ) -> Result<(), TemplateError> {
        self.with_leading_context_pis(children, depth, |this, rest| {
            let mut device_name = None;
            for child in rest {
                if let NodeTemplate::Element {
                    name,
                    children: name_children,
                    ..
                } = child
                    && name == "name"
                {
                    this.with_leading_context_pis(name_children, depth + 1, |inner, name_rest| {
                        for text in name_rest {
                            if let NodeTemplate::Text { segments, position } = text {
                                device_name = inner.evaluate_value(segments, position)?;
                                break;
                            }
                        }
                        Ok(())
                    })?;
                    break;
                }
            }
            let device_name = device_name.unwrap_or_default();
            if this.context.schemas.schema(&device_name).is_none() {
                if attrs.operation == Some(OperationTemplate::WithoutCreation) {
                    this.push_debug(TemplateDebugEvent::ElementSkipped {
                        position: pos.clone(),
                        device: Some(device_name),
                        element: "device".into(),
                        reason: "nocreate on unknown device".into(),
                    });
                    return Ok(());
                }
                return Err(TemplateError::UnknownDevice {
                    position: pos.clone(),
                    device: device_name,
                });
            }
            let old = this.device.replace(device_name);
            let old_mode = this.operation_mode;
            let op = attrs.operation.unwrap_or(this.operation_mode);
            this.operation_mode = child_operation_mode(attrs, op);
            let result = this.evaluate_sequence(rest, Scope::Device, depth + 1);
            this.operation_mode = old_mode;
            this.device = old;
            result
        })
    }

    fn evaluate_config_item(
        &mut self,
        name: &str,
        ns: &str,
        attrs: &super::TemplateAttributes,
        children: &[NodeTemplate],
        pos: &PositionTemplate,
        depth: usize,
    ) -> Result<(), TemplateError> {
        let Some(device) = self.device.clone() else {
            return Err(TemplateError::NodeUnknown {
                position: pos.clone(),
                path: name.into(),
            });
        };
        let Some(schema) = self.context.schemas.schema(&device) else {
            return Err(TemplateError::UnknownDevice {
                position: pos.clone(),
                device,
            });
        };
        let Some(module) = schema.module_by_namespace(ns) else {
            self.push_debug(TemplateDebugEvent::ElementSkipped {
                position: pos.clone(),
                device: Some(device),
                element: name.to_owned(),
                reason: format!("namespace '{ns}' absent from device schema"),
            });
            return Ok(());
        };
        let path_text = format!("{}/{}", self.target, name);
        let local_path = append_step(&self.target, Step::simple(Some(&module.name), name));
        let schema_path = if self.target.is_root() {
            format!("/{}:{}", module.name, name)
        } else {
            let parent_module = self.target.steps().last().and_then(|e| e.module.as_deref());
            if parent_module == Some(module.name.as_str()) {
                format!("{}/{}", self.target, name)
            } else {
                format!("{}/{}:{}", self.target, module.name, name)
            }
        };
        let schema_path = remove_predicates(&schema_path);
        let Ok(target) = schema.node(&schema_path) else {
            return Err(TemplateError::NodeUnknown {
                position: pos.clone(),
                path: path_text,
            });
        };
        let op = attrs.operation.unwrap_or(self.operation_mode);
        let output_path = DataPath::from_steps(local_path.steps().to_vec());
        let is_list = matches!(target.kind(), NodeKind::List | NodeKind::LeavesList);
        if op == OperationTemplate::Deletion && !is_list {
            self.push_effect(device, output_path, op, None, None, pos)?;
            return Ok(());
        }
        if op == OperationTemplate::Creation
            && !is_list
            && self.exists_config_for_create(&device, &output_path)
        {
            return Err(TemplateError::ExistingCreation {
                position: pos.clone(),
                path: output_path,
            });
        }
        if op == OperationTemplate::WithoutCreation
            && !is_list
            && !self.exists_config(&device, &output_path)
        {
            self.push_debug(TemplateDebugEvent::ElementSkipped {
                position: pos.clone(),
                device: Some(device),
                element: output_path.to_string(),
                reason: "nocreate on absent node".into(),
            });
            return Ok(());
        }
        let old_mode = self.operation_mode;
        let former_operation = self.current_operation;
        self.current_operation = Some(op);
        self.operation_mode = child_operation_mode(attrs, op);
        if matches!(target.kind(), NodeKind::List | NodeKind::LeavesList) {
            let result = self.with_leading_context_pis(children, depth, |this, rest| {
                this.evaluate_list(EvaluationList {
                    attrs,
                    children: rest,
                    pos,
                    depth,
                    device,
                    op,
                    target,
                })
            });
            self.operation_mode = old_mode;
            self.current_operation = former_operation;
            return result;
        }
        match target.kind() {
            NodeKind::Leaf => {
                let result = self.with_leading_context_pis(children, depth, |this, rest| {
                    let text = rest.iter().find_map(|n| {
                        if let NodeTemplate::Text { segments, .. } = n {
                            Some(segments.as_slice())
                        } else {
                            None
                        }
                    });
                    let is_empty_type = target
                        .leaf_type()
                        .is_some_and(|t| t.kind() == nos_yang::schema::TypeKind::Empty);
                    let value = if let Some(text) = text {
                        this.evaluate_value_for_leaf(text, pos, is_empty_type)?
                    } else {
                        Some(String::new())
                    };
                    let Some(value) = value else {
                        this.push_debug(TemplateDebugEvent::ElementSkipped {
                            position: pos.clone(),
                            device: Some(device),
                            element: output_path.to_string(),
                            reason: "empty expression or empty node-set".into(),
                        });
                        return Ok(());
                    };
                    let value = DataValue::from_lexical(target, &value).map_err(|_| {
                        TemplateError::InvalidValue {
                            position: pos.clone(),
                            path: output_path.clone(),
                            reason: "value incompatible with the YANG type".into(),
                        }
                    })?;
                    this.push_effect(device, output_path, op, Some(value), None, pos)
                });
                self.operation_mode = old_mode;
                self.current_operation = former_operation;
                result
            }
            NodeKind::Container { presence } => {
                if presence || matches!(op, OperationTemplate::Replacement) {
                    self.push_effect(device.clone(), output_path, op, None, None, pos)?;
                }
                let old = self.target.clone();
                self.target = local_path;
                let r = self.evaluate_sequence(children, Scope::Config, depth + 1);
                self.target = old;
                self.operation_mode = old_mode;
                self.current_operation = former_operation;
                r
            }
            _ => {
                let old = self.target.clone();
                self.target = local_path;
                let r = self.evaluate_sequence(children, Scope::Config, depth + 1);
                self.target = old;
                self.operation_mode = old_mode;
                self.current_operation = former_operation;
                r
            }
        }
    }

    fn evaluate_list(&mut self, list: EvaluationList<'_>) -> Result<(), TemplateError> {
        let EvaluationList {
            attrs,
            children,
            pos,
            depth,
            device,
            op,
            target,
        } = list;
        let name = target.name();
        let module = target.module();
        if target.kind() == NodeKind::LeavesList {
            let path = append_step(&self.target, Step::simple(Some(module), name));
            let text = children.iter().find_map(|n| match n {
                NodeTemplate::Text { segments, .. } => Some(segments.as_slice()),
                _ => None,
            });
            let values = if let Some([ValueSegment::Expression { text, position }]) = text {
                let explicit_string = is_explicit_string_call(text);
                match self.evaluate_expr(text, position)? {
                    XPathValue::Nodes(nodes) => {
                        let mut list = Vec::with_capacity(nodes.len());
                        for node in nodes {
                            let local = XPathContext::new(self.context.data, &self.node);
                            let val = XPathValue::Nodes(vec![node])
                                .as_chain(&local)
                                .map_err(|e| self.convert_xpath(e, position))?;
                            if !val.is_empty() || explicit_string {
                                list.push(val);
                            }
                        }
                        list
                    }
                    value => {
                        let val = self.xpath_string(&value, pos)?;
                        if val.is_empty() && !explicit_string {
                            Vec::new()
                        } else {
                            vec![val]
                        }
                    }
                }
            } else if let Some(segments) = text {
                match self.evaluate_value(segments, pos)? {
                    Some(v) => vec![v],
                    None => Vec::new(),
                }
            } else {
                vec![String::new()]
            };
            if values.is_empty() {
                self.push_debug(TemplateDebugEvent::ElementSkipped {
                    position: pos.clone(),
                    device: Some(device),
                    element: path.to_string(),
                    reason: "empty expression or empty node-set".into(),
                });
                return Ok(());
            }
            for value in values {
                let typed = DataValue::from_lexical(target, &value).map_err(|_| {
                    TemplateError::InvalidValue {
                        position: pos.clone(),
                        path: path.clone(),
                        reason: "value incompatible with the YANG type".into(),
                    }
                })?;
                let entry = append_step(
                    &self.target,
                    Step::new_value(
                        Some(module),
                        name,
                        Predicate::DataValue(typed.canonical_form()),
                    ),
                );
                let exists = self.exists_config(&device, &entry);
                if op == OperationTemplate::Creation && exists {
                    return Err(TemplateError::ExistingCreation {
                        position: pos.clone(),
                        path: entry,
                    });
                }
                if op == OperationTemplate::WithoutCreation && !exists {
                    self.push_debug(TemplateDebugEvent::ElementSkipped {
                        position: pos.clone(),
                        device: Some(device.clone()),
                        element: entry.to_string(),
                        reason: "nocreate on absent leaf-list entry".into(),
                    });
                    continue;
                }
                let insertion = self.insertion(attrs, target, &entry, pos)?;
                self.push_effect(device.clone(), entry, op, Some(typed), insertion, pos)?;
            }
            return Ok(());
        }
        let keys = target.keys();
        let mut values = vec![(Vec::<(String, String)>::new(), None::<DataPath>)];
        let mut multiple_key_seen = false;
        for key in keys {
            let Some(child) = children
                .iter()
                .find(|n| matches!(n, NodeTemplate::Element { name, .. } if name == key.name()))
            else {
                return Err(TemplateError::InvalidValue {
                    position: pos.clone(),
                    path: self.node.clone(),
                    reason: "list key missing".into(),
                });
            };
            let NodeTemplate::Element {
                children: kchildren,
                position: kpos,
                ..
            } = child
            else {
                continue;
            };
            let segments = kchildren.iter().find_map(|n| match n {
                NodeTemplate::Text { segments, .. } => Some(segments.as_slice()),
                _ => None,
            });
            let choices: Vec<(String, Option<DataPath>)> =
                if let Some([ValueSegment::Expression { text, position }]) = segments {
                    let explicit_string = is_explicit_string_call(text);
                    match self.evaluate_expr(text, position)? {
                        XPathValue::Nodes(nodes) => {
                            let mut out = Vec::with_capacity(nodes.len());
                            for node in nodes {
                                let value = self.xpath_string(
                                    &XPathValue::Nodes(vec![node.clone()]),
                                    position,
                                )?;
                                if !value.is_empty() || explicit_string {
                                    let parent = parent_path(&node);
                                    out.push((value, Some(parent)));
                                }
                            }
                            out
                        }
                        value => {
                            let val = self.xpath_string(&value, position)?;
                            if val.is_empty() && !explicit_string {
                                Vec::new()
                            } else {
                                vec![(val, None)]
                            }
                        }
                    }
                } else if let Some(segments) = segments {
                    match self.evaluate_value(segments, pos)? {
                        Some(value) => vec![(value, None)],
                        None => Vec::new(),
                    }
                } else {
                    vec![(String::new(), None)]
                };
            if choices.is_empty() {
                self.push_debug(TemplateDebugEvent::ElementSkipped {
                    position: pos.clone(),
                    device: Some(device),
                    element: format!("{}/{}", self.target, name),
                    reason: format!("empty key '{}'", key.name()),
                });
                return Ok(());
            }
            if choices.len() > 1 && multiple_key_seen {
                return Err(TemplateError::InvalidValue {
                    position: pos.clone(),
                    path: self.target.clone(),
                    reason: "several list keys each produce several nodes".into(),
                });
            }
            if choices.len() > 1 {
                multiple_key_seen = true;
            }
            let mut typed_choices = Vec::with_capacity(choices.len());
            for (raw_val, node_context) in choices {
                let typed = DataValue::from_lexical(key, &raw_val).map_err(|_| {
                    TemplateError::InvalidValue {
                        position: kpos.clone(),
                        path: append_step(
                            &append_step(&self.target, Step::simple(Some(module), name)),
                            Step::simple(Some(module), key.name()),
                        ),
                        reason: "value incompatible with the YANG type".into(),
                    }
                })?;
                typed_choices.push((typed.canonical_form(), node_context));
            }
            let mut expanded = Vec::new();
            for (old, context) in values {
                for (value, node_context) in &typed_choices {
                    let mut row = old.clone();
                    row.push((key.name().to_owned(), value.clone()));
                    let selected_context = if typed_choices.len() > 1 {
                        node_context.clone()
                    } else {
                        let effective_current = context.as_ref().unwrap_or(&self.node);
                        let is_strict_ancestor = node_context.as_ref().is_some_and(|parent| {
                            parent.depth() < effective_current.depth()
                                && effective_current.steps().starts_with(parent.steps())
                        });
                        if is_strict_ancestor {
                            context.clone()
                        } else {
                            context.clone().or_else(|| node_context.clone())
                        }
                    };
                    expanded.push((row, selected_context));
                }
            }
            values = expanded;
        }
        for (values, context) in values {
            let pred = Predicate::Keys(values.clone());
            let step = Step::new_value(Some(module), name, pred);
            let path = append_step(&self.target, step);
            if op == OperationTemplate::Creation && self.exists_config_for_create(&device, &path) {
                return Err(TemplateError::ExistingCreation {
                    position: pos.clone(),
                    path,
                });
            }
            if op == OperationTemplate::WithoutCreation && !self.exists_config(&device, &path) {
                self.push_debug(TemplateDebugEvent::ElementSkipped {
                    position: pos.clone(),
                    device: Some(device.clone()),
                    element: path.to_string(),
                    reason: "nocreate on absent list entry".into(),
                });
                continue;
            }
            let insertion = self.insertion(attrs, target, &path, pos)?;
            self.push_effect(device.clone(), path.clone(), op, None, insertion, pos)?;
            if op == OperationTemplate::Deletion {
                continue;
            }
            let old_target = self.target.clone();
            let old_context = self.node.clone();
            self.target = path;
            if let Some(context) = context {
                self.node = context;
            }
            let key_names: Vec<&str> = target.keys().iter().map(|key| key.name()).collect();
            let children_without_keys: Vec<NodeTemplate> = children
                .iter()
                .filter(|child| {
                    !matches!(child, NodeTemplate::Element { name, .. } if key_names.contains(&name.as_str()))
                })
                .cloned()
                .collect();
            self.evaluate_sequence(&children_without_keys, Scope::Config, depth + 1)?;
            self.target = old_target;
            self.node = old_context;
        }
        Ok(())
    }

    fn insertion(
        &mut self,
        attrs: &super::TemplateAttributes,
        target: nos_yang::schema::NodeSchema<'_>,
        candidate_path: &DataPath,
        pos: &PositionTemplate,
    ) -> Result<Option<PositionInsertion>, TemplateError> {
        let module = target.module();
        let device_name = target.name();
        let keys = candidate_path
            .steps()
            .last()
            .and_then(|step| match &step.predicate {
                Predicate::Keys(keys) => Some(keys.as_slice()),
                _ => None,
            })
            .unwrap_or_default();
        let Some(spec) = &attrs.insertion else {
            return Ok(None);
        };
        if !target.ordered_by_user() {
            return Err(TemplateError::InvalidAttribute {
                position: pos.clone(),
                name: "insert".into(),
                value: "unordered list".into(),
            });
        }
        let requested = match spec {
            super::InsertionTemplate::First => PositionInsertion::First,
            super::InsertionTemplate::Last => PositionInsertion::Last,
            super::InsertionTemplate::Before(segments)
            | super::InsertionTemplate::After(segments) => {
                let value = self.evaluate_value(segments, pos)?.unwrap_or_default();
                let step = step_from_key_text(module, device_name, target, keys, &value);
                if matches!(spec, super::InsertionTemplate::Before(_)) {
                    PositionInsertion::Before(step)
                } else {
                    PositionInsertion::After(step)
                }
            }
        };
        let Some(guard) = &attrs.guard else {
            return Ok(Some(requested));
        };
        let Some(guard_value) = self.evaluate_value(guard, pos)? else {
            // Empty guard (empty node-set or empty string): constraint not satisfied -> move.
            return Ok(Some(requested));
        };
        if guard_value.is_empty() {
            return Ok(Some(requested));
        }
        let guard_step = step_from_key_text(module, device_name, target, keys, &guard_value);
        let candidate_step = candidate_path.steps().last().cloned().unwrap_or_else(|| {
            Step::new_value(Some(module), device_name, Predicate::Keys(keys.to_vec()))
        });
        let device_str = self.device.as_deref().unwrap_or_default().to_owned();
        let cache_key = (device_str.clone(), self.target.clone());
        if !self.ordered_children.contains_key(&cache_key) {
            let mut initial: Vec<Step> = self
                .context
                .configs
                .and_then(|configs| configs.get(&device_str))
                .map(|tree| {
                    let nodes = if self.target.is_root() {
                        tree.roots()
                    } else {
                        tree.obtain(&self.target)
                            .map(|node| node.children())
                            .unwrap_or_default()
                    };
                    nodes.iter().map(|node| node.step().clone()).collect()
                })
                .unwrap_or_default();
            for effect in &self.effects {
                if effect.device == device_str
                    && parent_path(&effect.path) == self.target
                    && let Some(step) = effect.path.steps().last()
                {
                    apply_effect_to_ordered_children(
                        &mut initial,
                        step,
                        effect.operation,
                        effect.insertion.as_ref(),
                    );
                }
            }
            self.ordered_children.insert(cache_key.clone(), initial);
        }
        let children = &self.ordered_children[&cache_key];
        let indices = {
            let candidate = children.iter().position(|child| child == &candidate_step);
            let guard = children.iter().position(|child| child == &guard_step);
            let value_step = match &requested {
                PositionInsertion::Before(step) | PositionInsertion::After(step) => Some(step),
                _ => None,
            };
            let value =
                value_step.and_then(|wanted| children.iter().position(|child| child == wanted));
            (candidate, guard, value)
        };
        if let (Some(candidate), Some(guard_index), value) = indices {
            let place = match requested {
                PositionInsertion::First => candidate < guard_index,
                PositionInsertion::Last => candidate > guard_index,
                PositionInsertion::After(_) => value
                    .is_some_and(|value_index| candidate > value_index && candidate < guard_index),
                PositionInsertion::Before(_) => value
                    .is_some_and(|value_index| candidate > guard_index && candidate < value_index),
            };
            if place {
                return Ok(None);
            }
        }
        Ok(Some(requested))
    }

    fn evaluate_instruction(
        &mut self,
        i: &InstructionTemplate,
        scope: Scope,
        depth: usize,
    ) -> Result<(), TemplateError> {
        match i {
            InstructionTemplate::Set {
                name,
                value,
                position,
            } => {
                self.verify_variable(name, position)?;
                if let Some(v) = self.evaluate_assignment(value, position)? {
                    self.variables.insert(name.clone(), v);
                }
                Ok(())
            }
            InstructionTemplate::If {
                branches,
                otherwise,
                position,
            } => {
                for (index, (cond, body)) in branches.iter().enumerate() {
                    let v = self.evaluate_segments(cond)?;
                    let matched = v.as_boolean();
                    self.push_debug(TemplateDebugEvent::IfBranch {
                        position: position.clone(),
                        branch: if index == 0 {
                            "if".into()
                        } else {
                            "elif".into()
                        },
                        condition: Some(format_segments_text(cond)),
                        matched,
                    });
                    if matched {
                        return self.evaluate_sequence(body, scope, depth + 1);
                    }
                }
                if let Some(body) = otherwise {
                    self.push_debug(TemplateDebugEvent::IfBranch {
                        position: position.clone(),
                        branch: "else".into(),
                        condition: None,
                        matched: true,
                    });
                    self.evaluate_sequence(body, scope, depth + 1)?;
                }
                Ok(())
            }
            InstructionTemplate::ForEach {
                expression,
                body,
                position,
            } => {
                let v = self.evaluate_expr(&expression.text, &expression.position)?;
                let XPathValue::Nodes(nodes) = v else {
                    return Err(self.xpath_type(&expression.position));
                };
                self.push_debug(TemplateDebugEvent::ForEach {
                    position: position.clone(),
                    expression: expression.text.clone(),
                    count: nodes.len(),
                });
                for (idx, node) in nodes.into_iter().enumerate() {
                    self.increment(position)?;
                    self.push_debug(TemplateDebugEvent::ForEachIteration {
                        position: position.clone(),
                        index: idx + 1,
                        context_node: node.clone(),
                    });
                    let previous = self.node.clone();
                    self.node = node;
                    self.evaluate_sequence(body, scope, depth + 1)?;
                    self.node = previous;
                }
                Ok(())
            }
            InstructionTemplate::For {
                initialization,
                condition,
                step,
                body,
                position,
            } => {
                let saved_variables = self.variables.clone();
                if let Some(a) = initialization {
                    self.evaluate_set(a, position)?;
                }
                let result = (|| {
                    for iter_idx in 0..self.context.limits.iterations.saturating_add(1) {
                        let cond = self.evaluate_expr(&condition.text, &condition.position)?;
                        let matched = cond.as_boolean();
                        self.push_debug(TemplateDebugEvent::ForIteration {
                            position: position.clone(),
                            iteration: iter_idx + 1,
                            condition: condition.text.clone(),
                            matched,
                        });
                        if !matched {
                            return Ok(());
                        }
                        self.increment(position)?;
                        self.evaluate_sequence(body, scope, depth + 1)?;
                        if let Some(a) = step {
                            self.evaluate_set(a, position)?;
                        }
                    }
                    Err(self.limit(TemplateLimit::Iterations, position))
                })();
                let mut restored_variables = saved_variables.clone();
                for name in saved_variables.keys() {
                    if let Some(value) = self.variables.get(name) {
                        restored_variables.insert(name.clone(), value.clone());
                    }
                }
                self.variables = restored_variables;
                result
            }
            InstructionTemplate::ChangeContext {
                expression,
                position,
            }
            | InstructionTemplate::ChangeRoot {
                expression,
                position,
            } => {
                let root = matches!(i, InstructionTemplate::ChangeRoot { .. });
                let expression_node = self.node.clone();
                let expression_root = if root {
                    DataPath::root()
                } else {
                    self.root.clone()
                };
                let v = self.evaluate_expr_ctx(
                    &expression.text,
                    &expression.position,
                    &expression_node,
                    &expression_root,
                )?;
                let XPathValue::Nodes(nodes) = v else {
                    return Err(self.xpath_type(position));
                };
                if nodes.len() != 1 {
                    return Err(TemplateError::NonUniqueSet {
                        position: position.clone(),
                        instruction: if root {
                            "set-root-node"
                        } else {
                            "set-context-node"
                        }
                        .into(),
                        found_all: nodes.len(),
                    });
                }
                if root {
                    self.root = nodes[0].clone();
                } else {
                    self.node = nodes[0].clone();
                }
                Ok(())
            }
            InstructionTemplate::SaveContext { name, .. } => {
                self.save
                    .insert(name.clone(), (self.node.clone(), self.root.clone()));
                Ok(())
            }
            InstructionTemplate::SwitchContext { name, position } => {
                if let Some((n, r)) = self.save.get(name).cloned() {
                    self.node = n;
                    self.root = r;
                    Ok(())
                } else {
                    Err(TemplateError::UnknownContext {
                        position: position.clone(),
                        name: name.clone(),
                    })
                }
            }
            InstructionTemplate::TreeCopy {
                expression,
                position,
            } => {
                if !matches!(scope, Scope::Config) {
                    return Err(TemplateError::NodeUnknown {
                        position: position.clone(),
                        path: "copy-tree outside de config".into(),
                    });
                }
                let copy_context = self.node.clone();
                let copy_root = self.root.clone();
                let target_prefix = expression
                    .text
                    .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-' && c != ':')
                    .find_map(|part| {
                        part.split_once(':').and_then(|(prefix, _)| {
                            self.prefixes_compiled
                                .module(prefix)
                                .map(|_| prefix.to_owned())
                        })
                    });
                let expression_source = target_prefix.as_deref().map_or_else(
                    || expression.text.clone(),
                    |path_prefix| qualify_predicates_not_qualified(&expression.text, path_prefix),
                );
                let v = self.evaluate_expr_ctx_module(
                    &expression_source,
                    &expression.position,
                    &copy_context,
                    &copy_root,
                    None,
                )?;
                if self.context.trace
                    && let Some(trace) = self.trace.last_mut()
                {
                    trace.expression = expression.text.clone();
                }
                let XPathValue::Nodes(nodes) = v else {
                    return Err(self.xpath_type(position));
                };
                if nodes.len() != 1 {
                    return Err(TemplateError::NonUniqueSet {
                        position: position.clone(),
                        instruction: "copy-tree".into(),
                        found_all: nodes.len(),
                    });
                }
                let Some(source) = self.context.data.obtain(&nodes[0]) else {
                    return Err(TemplateError::NodeUnknown {
                        position: position.clone(),
                        path: nodes[0].to_string(),
                    });
                };
                let Some(device) = self.device.clone() else {
                    return Err(TemplateError::NodeUnknown {
                        position: position.clone(),
                        path: nodes[0].to_string(),
                    });
                };
                let Some(schema) = self.context.schemas.schema(&device) else {
                    return Err(TemplateError::UnknownDevice {
                        position: position.clone(),
                        device,
                    });
                };
                self.push_debug(TemplateDebugEvent::CopyTree {
                    position: position.clone(),
                    device: device.clone(),
                    source: nodes[0].clone(),
                    target: self.target.clone(),
                });
                self.copy_node(source, &self.target.clone(), &device, &schema, position)
            }
            InstructionTemplate::IfNedId {
                branches,
                otherwise,
                position,
            } => {
                if scope != Scope::Config {
                    return Err(TemplateError::UnexpectedInstruction {
                        position: position.clone(),
                        name: "if-ned-id".into(),
                    });
                }
                let Some(device) = self.device.clone() else {
                    return Err(TemplateError::UnexpectedInstruction {
                        position: position.clone(),
                        name: "if-ned-id".into(),
                    });
                };
                let device_ned_id = self.resolve_device_ned_id(&device);
                for (index, (kind, argument, body)) in branches.iter().enumerate() {
                    let branch_label = match (index == 0, kind) {
                        (true, super::NedIdKind::Credentials) => format!("if-ned-id {argument}"),
                        (false, super::NedIdKind::Credentials) => format!("elif-ned-id {argument}"),
                        (true, super::NedIdKind::Pattern) => format!("if-ned-id-match {argument}"),
                        (false, super::NedIdKind::Pattern) => {
                            format!("elif-ned-id-match {argument}")
                        }
                    };
                    let matched = match (kind, device_ned_id.as_deref()) {
                        (super::NedIdKind::Credentials, Some(actual)) => {
                            self.ned_id_matches_list(actual, argument)
                        }
                        (super::NedIdKind::Pattern, Some(actual)) => {
                            self.ned_id_matches_pattern(actual, argument, position)?
                        }
                        (_, None) => false,
                    };
                    self.push_debug(TemplateDebugEvent::IfNedId {
                        position: position.clone(),
                        device: device.clone(),
                        ned_id: device_ned_id.clone(),
                        branch: branch_label,
                        matched,
                    });
                    if matched {
                        return self.evaluate_sequence(body, scope, depth + 1);
                    }
                }
                if let Some(body) = otherwise {
                    self.push_debug(TemplateDebugEvent::IfNedId {
                        position: position.clone(),
                        device,
                        ned_id: device_ned_id,
                        branch: "else".into(),
                        matched: true,
                    });
                    self.evaluate_sequence(body, scope, depth + 1)?;
                }
                Ok(())
            }
        }
    }

    fn ned_id_matches_list(&self, actual: &str, list_text: &str) -> bool {
        let actual_forms = self.expand_ned_id_forms(actual);
        for candidate in list_text.split_whitespace() {
            let candidate_forms = self.expand_ned_id_forms(candidate);
            if actual_forms
                .iter()
                .any(|a| candidate_forms.iter().any(|c| a == c))
            {
                return true;
            }
        }
        false
    }

    fn expand_ned_id_forms(&self, raw: &str) -> Vec<String> {
        let mut forms = vec![raw.to_owned()];
        if let Some((prefix, local)) = raw.split_once(':') {
            // Prefix might be declared in template xmlns:prefix="namespace"
            if let Some((_, ns)) = self.template.prefixes.iter().find(|(p, _)| p == prefix) {
                forms.push(format!("{ns}:{local}"));
                if let Some(module) = self.context.data.schema().module_by_namespace(ns) {
                    forms.push(format!("{}:{local}", module.name));
                    forms.push(format!("{}:{local}", module.path_prefix));
                }
            }
            // Prefix might be a YANG module name or module prefix
            if let Some(module) = self.context.data.schema().module(prefix) {
                forms.push(format!("{}:{local}", module.namespace));
                forms.push(format!("{}:{local}", module.path_prefix));
            }
            for module in self.context.data.schema().modules() {
                if module.path_prefix == prefix {
                    forms.push(format!("{}:{local}", module.name));
                    forms.push(format!("{}:{local}", module.namespace));
                }
            }
        }
        forms
    }

    fn ned_id_matches_pattern(
        &self,
        actual: &str,
        pattern: &str,
        position: &PositionTemplate,
    ) -> Result<bool, TemplateError> {
        let xsd_pattern = regex_to_xsd_anchored(pattern);
        self.context
            .data
            .schema()
            .pattern_matches(&xsd_pattern, false, actual)
            .map_err(|_| TemplateError::MalformedExpression {
                position: position.clone(),
                expression: pattern.to_owned(),
                reason: "invalid regular expression in if-ned-id-match".into(),
            })
    }

    fn evaluate_set(
        &mut self,
        a: &super::TemplateAssignment,
        pos: &PositionTemplate,
    ) -> Result<(), TemplateError> {
        self.verify_variable(&a.name, pos)?;
        if let Some(v) = self.evaluate_assignment(&a.value, pos)? {
            self.variables.insert(a.name.clone(), v);
        }
        Ok(())
    }

    fn evaluate_assignment(
        &mut self,
        segments: &[ValueSegment],
        _pos: &PositionTemplate,
    ) -> Result<Option<String>, TemplateError> {
        let mut output = String::new();
        for segment in segments {
            match segment {
                ValueSegment::Static(t) => output.push_str(t),
                ValueSegment::Expression { text, position } => {
                    let value = self.evaluate_expr(text, position)?;
                    if let XPathValue::Nodes(nodes) = value {
                        for node in nodes {
                            let local = XPathContext::new(self.context.data, &self.node);
                            output.push_str(
                                &XPathValue::Nodes(vec![node])
                                    .as_chain(&local)
                                    .map_err(|e| self.convert_xpath(e, position))?,
                            );
                        }
                    } else {
                        output.push_str(&self.xpath_string(&value, position)?);
                    }
                }
            }
        }
        Ok(Some(output))
    }
    fn verify_variable(
        &self,
        name: &str,
        position: &PositionTemplate,
    ) -> Result<(), TemplateError> {
        let reserved = name == "DEVICE"
            || name == "TEMPLATE_NAME"
            || (name == "OPERATION" && self.template_operation.is_some())
            || (name == "SCHEMA_OPAQUE" && self.schema_opaque.is_some());
        if reserved {
            Err(TemplateError::ReservedVariable {
                position: position.clone(),
                name: name.into(),
            })
        } else {
            Ok(())
        }
    }
    fn evaluate_value(
        &mut self,
        segs: &[ValueSegment],
        pos: &PositionTemplate,
    ) -> Result<Option<String>, TemplateError> {
        self.evaluate_value_for_leaf(segs, pos, false)
    }
    fn evaluate_value_for_leaf(
        &mut self,
        segs: &[ValueSegment],
        pos: &PositionTemplate,
        is_empty_type: bool,
    ) -> Result<Option<String>, TemplateError> {
        if let [ValueSegment::Expression { text, position }] = segs {
            let value = self.evaluate_expr(text, position)?;
            if let XPathValue::Nodes(nodes) = &value {
                if nodes.is_empty() {
                    return Ok(None);
                }
                if is_empty_type {
                    return Ok(Some(String::new()));
                }
            }
            let rendered = self.xpath_string(&value, position)?;
            if rendered.is_empty() && !is_explicit_string_call(text) {
                return Ok(None);
            }
            return Ok(Some(rendered));
        }
        let mut out = String::new();
        for s in segs {
            match s {
                ValueSegment::Static(t) => out.push_str(t),
                ValueSegment::Expression { text, position } => {
                    let v = self.evaluate_expr(text, position)?;
                    out.push_str(&self.xpath_string(&v, position)?);
                }
            }
        }
        let _ = pos;
        Ok(Some(out))
    }
    fn evaluate_segments(&mut self, segs: &[ValueSegment]) -> Result<XPathValue, TemplateError> {
        if let [ValueSegment::Expression { text, position }] = segs {
            self.evaluate_expr(text, position)
        } else {
            let position = PositionTemplate::new_value(self.template.name(), 1, 1);
            Ok(XPathValue::Chain(
                self.evaluate_value(segs, &position)?.unwrap_or_default(),
            ))
        }
    }
    fn evaluate_expr(
        &mut self,
        text: &str,
        pos: &PositionTemplate,
    ) -> Result<XPathValue, TemplateError> {
        let node = self.node.clone();
        let root = self.root.clone();
        self.evaluate_expr_ctx(text, pos, &node, &root)
    }
    fn evaluate_expr_ctx(
        &mut self,
        text: &str,
        pos: &PositionTemplate,
        node: &DataPath,
        root: &DataPath,
    ) -> Result<XPathValue, TemplateError> {
        self.evaluate_expr_ctx_module(text, pos, node, root, None)
    }
    fn evaluate_expr_ctx_module(
        &mut self,
        text: &str,
        pos: &PositionTemplate,
        node: &DataPath,
        root: &DataPath,
        current_module: Option<&str>,
    ) -> Result<XPathValue, TemplateError> {
        let rewritten = rewrite_absolute_paths(text, root);
        if text.trim() != "/" && text.trim_end().ends_with('/') && !text.trim_end().ends_with("//")
        {
            return Err(self.convert_xpath(
                nos_data::errors::XPathError::Syntax {
                    position: text.len(),
                    reason: "XPath path ending with a separator".into(),
                },
                pos,
            ));
        }
        let cache_key = current_module.map_or_else(
            || rewritten.clone(),
            |module| format!("{rewritten}\0{module}"),
        );
        if !self.expressions.contains_key(&cache_key) {
            let prefixes = current_module.map_or_else(
                || self.prefixes_compiled.clone(),
                |module| self.prefixes_compiled.clone().with_current_module(module),
            );
            let expression =
                Expression::parse(&rewritten, &prefixes).map_err(|e| self.convert_xpath(e, pos))?;
            self.expressions.insert(cache_key.clone(), expression);
        }
        let Some(expr) = self.expressions.get(&cache_key) else {
            return Err(self.xpath_type(pos));
        };
        let mut ctx = XPathContext::new(self.context.data, node).with_string_comparison(true);
        if is_absent_non_presence_container(self.context.data, node) {
            ctx = ctx.with_absent_context();
        }
        for (var_name, value) in &self.context.variables {
            ctx = ctx.with_variable(var_name, XPathValue::Chain(value.clone()));
        }
        for (var_name, value) in &self.variables {
            ctx = ctx.with_variable(var_name, XPathValue::Chain(value.clone()));
        }
        ctx = ctx.with_variable(
            "TEMPLATE_NAME",
            XPathValue::Chain(self.template.name.clone()),
        );
        if let Some(device) = &self.device {
            ctx = ctx.with_variable("DEVICE", XPathValue::Chain(device.clone()));
        }
        if let Some(op) = self.template_operation {
            ctx = ctx.with_variable("OPERATION", XPathValue::Chain(op.as_str().to_owned()));
        }
        if let Some(opaque) = &self.schema_opaque {
            ctx = ctx.with_variable("SCHEMA_OPAQUE", XPathValue::Chain(opaque.clone()));
        }
        for (fn_name, f) in &self.compiled_functions {
            ctx = ctx.with_function(fn_name, Arc::clone(f));
        }
        let v = expr
            .evaluate(&ctx)
            .map_err(|e| self.convert_xpath(e, pos))?;
        if let XPathValue::Nodes(paths) = &v
            && !expression_uses_deref(text)
            && paths
                .iter()
                .any(|p| !is_descendant(p, root) && !is_descendant(p, node))
        {
            return Err(self.convert_xpath(
                nos_data::errors::XPathError::NodeUnknown {
                    path: paths
                        .iter()
                        .find(|p| !is_descendant(p, root) && !is_descendant(p, node))
                        .cloned()
                        .unwrap_or_default(),
                },
                pos,
            ));
        }
        if self.context.trace {
            let result = match &v {
                XPathValue::Nodes(p) => p
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", "),
                _ => v.as_chain(&ctx).unwrap_or_default(),
            };
            self.trace.push(TraceLine {
                position: pos.clone(),
                expression: text.into(),
                outcome: result,
                context_node: node.clone(),
                operation: self.current_operation,
            });
        }
        Ok(v)
    }
    fn convert_xpath(
        &self,
        e: nos_data::errors::XPathError,
        p: &PositionTemplate,
    ) -> TemplateError {
        if let nos_data::errors::XPathError::AbsentVariable { name, .. } = &e {
            return TemplateError::AbsentVariable {
                position: p.clone(),
                name: name.clone(),
            };
        }
        TemplateError::ExpressionXPath {
            position: p.clone(),
            error: Box::new(e),
        }
    }
    fn xpath_string(&self, v: &XPathValue, p: &PositionTemplate) -> Result<String, TemplateError> {
        let c = XPathContext::new(self.context.data, &self.node);
        v.as_chain(&c).map_err(|e| self.convert_xpath(e, p))
    }
    fn copy_node(
        &mut self,
        source: NodeView<'_>,
        parent: &DataPath,
        device: &str,
        schema: &YangContext,
        pos: &PositionTemplate,
    ) -> Result<(), TemplateError> {
        let path = append_step(parent, source.step());
        let schema_path = remove_predicates(&path.to_string());
        let target = schema
            .node(&schema_path)
            .map_err(|_| TemplateError::NodeUnknown {
                position: pos.clone(),
                path: path.to_string(),
            })?;
        let op = OperationTemplate::Merge;
        let value = if let Some(v) = source.value() {
            Some(
                DataValue::from_lexical(target, &v.canonical_form()).map_err(|_| {
                    TemplateError::InvalidValue {
                        position: pos.clone(),
                        path: path.clone(),
                        reason: "value incompatible with the YANG type".into(),
                    }
                })?,
            )
        } else {
            None
        };
        let emit = match target.kind() {
            NodeKind::Leaf | NodeKind::LeavesList | NodeKind::List => true,
            NodeKind::Container { presence } => presence,
            _ => false,
        };
        let insertion = if target.ordered_by_user() {
            Some(PositionInsertion::Last)
        } else {
            None
        };
        if emit {
            self.push_effect(device.to_owned(), path.clone(), op, value, insertion, pos)?;
        }
        for child in source.children() {
            self.copy_node(child, &path, device, schema, pos)?;
        }
        Ok(())
    }
    fn exists_config(&self, dev: &str, path: &DataPath) -> bool {
        self.exists_config_with(dev, path, false)
    }

    /// Existence check for `tags="create"`: a strict `replace` ancestor already emitted in
    /// this template wipes the previous children, so they no longer count as existing
    /// (`SVC-10`). `nocreate` keeps the original-config view (locked contract).
    fn exists_config_for_create(&self, dev: &str, path: &DataPath) -> bool {
        self.exists_config_with(dev, path, true)
    }

    fn exists_config_with(&self, dev: &str, path: &DataPath, replace_resets: bool) -> bool {
        let exact = self.index_effects.get(&(dev.to_owned(), path.clone()));
        let mut reset: Option<usize> = None;
        for depth in 0..path.steps().len() {
            let ancestor = DataPath::from_steps(path.steps()[..=depth].to_vec());
            if let Some((serial, operation)) = self.index_effects.get(&(dev.to_owned(), ancestor))
                && (*operation == OperationTemplate::Deletion
                    || (replace_resets
                        && depth + 1 < path.steps().len()
                        && *operation == OperationTemplate::Replacement))
            {
                reset = Some(reset.map_or(*serial, |previous| previous.max(*serial)));
            }
        }
        if let Some((serial, operation)) = exact
            && reset.is_none_or(|reset_serial| *serial > reset_serial)
        {
            return *operation != OperationTemplate::Deletion;
        }
        if reset.is_some() {
            return false;
        }
        self.context
            .configs
            .and_then(|c| c.get(dev))
            .and_then(|a| a.obtain(path))
            .is_some()
    }
    fn push_debug(&mut self, event: TemplateDebugEvent) {
        if self.context.trace {
            self.debug_trace.push(event);
        }
    }
    fn push_effect(
        &mut self,
        dev: String,
        path: DataPath,
        op: OperationTemplate,
        value: Option<DataValue>,
        insertion: Option<PositionInsertion>,
        pos: &PositionTemplate,
    ) -> Result<(), TemplateError> {
        if self.effects.len() >= self.context.limits.effects {
            return Err(self.limit(TemplateLimit::Effects, pos));
        }
        self.push_debug(TemplateDebugEvent::ElementApplied {
            position: pos.clone(),
            device: dev.clone(),
            path: path.clone(),
            operation: op,
        });
        let serial = self.effects.len();
        self.index_effects
            .insert((dev.clone(), path.clone()), (serial, op));
        if let Some(step) = path.steps().last()
            && let Some(children) = self
                .ordered_children
                .get_mut(&(dev.clone(), parent_path(&path)))
        {
            apply_effect_to_ordered_children(children, step, op, insertion.as_ref());
        }
        self.effects.push(DeviceEffect {
            device: dev,
            path,
            operation: op,
            value,
            insertion,
        });
        Ok(())
    }
    fn increment(&mut self, pos: &PositionTemplate) -> Result<(), TemplateError> {
        self.iterations = self.iterations.saturating_add(1);
        if self.iterations > self.context.limits.iterations {
            Err(self.limit(TemplateLimit::Iterations, pos))
        } else {
            Ok(())
        }
    }
    fn limit(&self, l: TemplateLimit, p: &PositionTemplate) -> TemplateError {
        TemplateError::LimitExceeded {
            position: p.clone(),
            limit: l,
        }
    }
    fn xpath_type(&self, p: &PositionTemplate) -> TemplateError {
        self.convert_xpath(
            nos_data::errors::XPathError::Type {
                reason: "type XPath incompatible".into(),
            },
            p,
        )
    }
}

/// Template XPath treats a schema-defined non-presence container as a context node even when
/// it has no stored data node. Its descendants still evaluate to empty node-sets.
fn is_absent_non_presence_container(tree: &DataTree, path: &DataPath) -> bool {
    if tree.obtain(path).is_some() || path.is_root() {
        return false;
    }
    let mut schema_path = String::new();
    for step in path.steps() {
        schema_path.push('/');
        schema_path.push_str(step.module.as_deref().unwrap_or(""));
        schema_path.push(':');
        schema_path.push_str(&step.name);
    }
    tree.schema()
        .node(&schema_path)
        .is_ok_and(|node| matches!(node.kind(), NodeKind::Container { presence: false }))
}

fn is_leading_context_pi(node: &NodeTemplate) -> bool {
    matches!(
        node,
        NodeTemplate::Instruction(
            InstructionTemplate::Set { .. }
                | InstructionTemplate::ChangeRoot { .. }
                | InstructionTemplate::ChangeContext { .. }
                | InstructionTemplate::SaveContext { .. }
                | InstructionTemplate::SwitchContext { .. }
        )
    )
}

fn apply_effect_to_ordered_children(
    children: &mut Vec<Step>,
    step: &Step,
    op: OperationTemplate,
    insertion: Option<&PositionInsertion>,
) {
    if op == OperationTemplate::Deletion {
        children.retain(|child| child != step);
        return;
    }
    match insertion {
        Some(PositionInsertion::First) => {
            children.retain(|child| child != step);
            children.insert(0, step.clone());
        }
        Some(PositionInsertion::Last) => {
            children.retain(|child| child != step);
            children.push(step.clone());
        }
        Some(PositionInsertion::Before(ref_step)) => {
            children.retain(|child| child != step);
            if let Some(idx) = children.iter().position(|c| c == ref_step) {
                children.insert(idx, step.clone());
            } else {
                children.push(step.clone());
            }
        }
        Some(PositionInsertion::After(ref_step)) => {
            children.retain(|child| child != step);
            if let Some(idx) = children.iter().position(|c| c == ref_step) {
                children.insert(idx + 1, step.clone());
            } else {
                children.push(step.clone());
            }
        }
        None => {
            if !children.iter().any(|child| child == step) {
                children.push(step.clone());
            }
        }
    }
}

fn append_step(path: &DataPath, step: Step) -> DataPath {
    let mut steps = path.steps().to_vec();
    steps.push(step);
    DataPath::from_steps(steps)
}

fn position_of_node(node: &NodeTemplate) -> PositionTemplate {
    match node {
        NodeTemplate::Element { position, .. } | NodeTemplate::Text { position, .. } => {
            position.clone()
        }
        NodeTemplate::Instruction(instruction) => match instruction {
            InstructionTemplate::Set { position, .. }
            | InstructionTemplate::If { position, .. }
            | InstructionTemplate::ForEach { position, .. }
            | InstructionTemplate::For { position, .. }
            | InstructionTemplate::TreeCopy { position, .. }
            | InstructionTemplate::ChangeRoot { position, .. }
            | InstructionTemplate::ChangeContext { position, .. }
            | InstructionTemplate::SaveContext { position, .. }
            | InstructionTemplate::SwitchContext { position, .. }
            | InstructionTemplate::IfNedId { position, .. } => position.clone(),
        },
    }
}

fn prefixes_template(template: &Template, context: &TemplateContext<'_>) -> Prefixes {
    let current = context
        .instance
        .steps()
        .first()
        .and_then(|e| e.module.as_deref())
        .unwrap_or("");
    let mut prefixes = context.prefixes.clone().with_current_module(current);
    for module in context.data.schema().modules() {
        prefixes = prefixes.with(&module.name, &module.name);
    }
    for (path_prefix, space) in &template.prefixes {
        if let Some(module) = context.data.schema().module_by_namespace(space) {
            prefixes = prefixes.with(path_prefix, &module.name);
        }
    }
    prefixes
}
fn parent_path(path: &DataPath) -> DataPath {
    DataPath::from_steps(
        path.steps()
            .get(..path.steps().len().saturating_sub(1))
            .unwrap_or_default()
            .to_vec(),
    )
}
fn child_operation_mode(
    attrs: &super::TemplateAttributes,
    op: OperationTemplate,
) -> OperationTemplate {
    attrs.operation_children.unwrap_or_else(|| {
        if attrs.inheritance == Some(false) {
            OperationTemplate::Merge
        } else if attrs.operation.is_none() {
            op
        } else {
            match op {
                OperationTemplate::Merge | OperationTemplate::WithoutCreation => op,
                OperationTemplate::Replacement | OperationTemplate::Creation
                    if attrs.inheritance == Some(true) =>
                {
                    op
                }
                _ => OperationTemplate::Merge,
            }
        }
    })
}

fn step_from_key_text(
    module: &str,
    name: &str,
    target: nos_yang::schema::NodeSchema<'_>,
    fallback_keys: &[(String, String)],
    raw: &str,
) -> Step {
    if target.kind() == NodeKind::LeavesList {
        Step::new_value(Some(module), name, Predicate::DataValue(raw.to_owned()))
    } else {
        let schema_keys = target.keys();
        let mut key_values = fallback_keys.to_vec();
        if schema_keys.len() > 1 {
            let parts: Vec<&str> = raw.split_whitespace().collect();
            if parts.len() == schema_keys.len() {
                for (schema_key, part) in schema_keys.iter().zip(parts) {
                    if let Some((_, v)) =
                        key_values.iter_mut().find(|(k, _)| k == schema_key.name())
                    {
                        *v = part.to_owned();
                    }
                }
                return Step::new_value(Some(module), name, Predicate::Keys(key_values));
            }
        }
        let key_name = schema_keys
            .first()
            .map(|k| k.name().to_owned())
            .unwrap_or_default();
        if let Some((_, v)) = key_values.iter_mut().find(|(k, _)| *k == key_name) {
            *v = raw.to_owned();
        }
        Step::new_value(Some(module), name, Predicate::Keys(key_values))
    }
}

fn format_segments_text(segments: &[ValueSegment]) -> String {
    let mut out = String::new();
    for seg in segments {
        match seg {
            ValueSegment::Static(t) => out.push_str(t),
            ValueSegment::Expression { text, .. } => out.push_str(text),
        }
    }
    out
}

fn is_explicit_string_call(text: &str) -> bool {
    let trimmed = text.trim();
    let Some(rest) = trimmed.strip_prefix("string(") else {
        return false;
    };
    if !rest.ends_with(')') {
        return false;
    }
    let mut depth = 1i32;
    let mut quote = None;
    for (i, c) in rest.char_indices() {
        if let Some(q) = quote {
            if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '\'' | '"' => quote = Some(c),
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return i + 1 == rest.len();
                }
            }
            _ => {}
        }
    }
    false
}

fn expression_uses_deref(text: &str) -> bool {
    let mut quote = None;
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'\'' || b == b'"' {
            quote = Some(b);
            i += 1;
            continue;
        }
        if text[i..].starts_with("deref") {
            let prev_ok = i == 0
                || !(bytes[i - 1].is_ascii_alphanumeric()
                    || bytes[i - 1] == b'_'
                    || bytes[i - 1] == b'-');
            if prev_ok {
                let after = text[i + 5..].trim_start();
                if after.starts_with('(') {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

fn regex_to_xsd_anchored(pattern: &str) -> String {
    let (anchored_start, body) = match pattern.strip_prefix('^') {
        Some(rest) => (true, rest),
        None => (false, pattern),
    };
    let (anchored_end, body) = if let Some(rest) = body.strip_suffix('$')
        && !rest.ends_with('\\')
    {
        (true, rest)
    } else {
        (false, body)
    };
    let mut out = String::with_capacity(body.len() + 4);
    if !anchored_start {
        out.push_str(".*");
    }
    out.push_str(body);
    if !anchored_end {
        out.push_str(".*");
    }
    out
}

fn resolve_schema_opaque(data: &DataTree, instance: &DataPath) -> Option<String> {
    if instance.is_root() {
        return None;
    }
    let mut schema_path = String::new();
    let mut prev_mod = "";
    for (idx, step) in instance.steps().iter().enumerate() {
        schema_path.push('/');
        if let Some(module) = step.module.as_deref()
            && (idx == 0 || module != prev_mod)
        {
            schema_path.push_str(module);
            schema_path.push(':');
            prev_mod = module;
        }
        schema_path.push_str(&step.name);
    }
    let node = data.schema().node(&schema_path).ok()?;
    for ext in node.extensions() {
        if ext.name() == "servicepoint" {
            for sub in ext.sub_instructions() {
                if sub.name() == "opaque"
                    && let Some(arg) = sub.argument()
                {
                    return Some(arg.to_owned());
                }
            }
        }
    }
    for ext in node.extensions() {
        if ext.name() == "opaque"
            && let Some(arg) = ext.argument()
        {
            return Some(arg.to_owned());
        }
    }
    None
}

fn rewrite_absolute_paths(text: &str, root: &DataPath) -> String {
    if root.is_root() && text.trim() == "/" {
        return "/".into();
    }
    let prefix = if root.is_root() {
        String::new()
    } else {
        root.to_string()
    };
    let mut output = String::with_capacity(text.len().saturating_add(prefix.len()));
    let mut quote = None;
    let mut previous = None;
    // Last run of name characters and whether whitespace followed it, to spot
    // the word operators `and` / `or` / `div` / `mod` before an absolute path.
    let mut word = String::new();
    let mut gap = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if let Some(q) = quote {
            output.push(c);
            if c == q {
                quote = None;
            }
            continue;
        }
        if c == '\'' || c == '"' {
            quote = Some(c);
            output.push(c);
            continue;
        }
        let after_word_operator = gap && matches!(word.as_str(), "and" | "or" | "div" | "mod");
        if c == '/'
            && (after_word_operator
                || matches!(
                    previous,
                    None | Some('(')
                        | Some('[')
                        | Some(',')
                        | Some('|')
                        | Some('=')
                        | Some('<')
                        | Some('>')
                        | Some('!')
                        | Some('+')
                        | Some('-')
                        | Some('*')
                ))
        {
            if root.is_root() {
                output.push('/');
            } else {
                output.push_str(&prefix);
                let next_non_ws = chars.clone().find(|x| !x.is_whitespace());
                let followed_by_step = next_non_ws
                    .is_some_and(|n| n.is_alphabetic() || matches!(n, '_' | '/' | '.' | '*' | '@'));
                if followed_by_step {
                    output.push('/');
                }
            }
        } else {
            output.push(c);
        }
        if c.is_whitespace() {
            gap = true;
        } else {
            previous = Some(c);
            if c.is_alphanumeric() || matches!(c, '_' | '-' | ':' | '.') {
                if gap {
                    word.clear();
                    gap = false;
                }
                word.push(c);
            } else {
                word.clear();
                gap = false;
            }
        }
    }
    output
}
fn is_descendant(path: &DataPath, root: &DataPath) -> bool {
    path.steps().starts_with(root.steps())
}

fn qualify_predicates_not_qualified(expression: &str, path_prefix: &str) -> String {
    let mut output = String::with_capacity(expression.len());
    let mut predicate_depth = 0usize;
    let mut quote = None;
    let mut chars = expression.char_indices().peekable();
    while let Some((_, cur_path)) = chars.next() {
        if let Some(delimiter) = quote {
            output.push(cur_path);
            if cur_path == delimiter {
                quote = None;
            }
            continue;
        }
        if cur_path == '\'' || cur_path == '"' {
            quote = Some(cur_path);
            output.push(cur_path);
            continue;
        }
        if cur_path == '[' {
            predicate_depth = predicate_depth.saturating_add(1);
            output.push(cur_path);
            continue;
        }
        if cur_path == ']' {
            predicate_depth = predicate_depth.saturating_sub(1);
            output.push(cur_path);
            continue;
        }
        if predicate_depth > 0 && (cur_path.is_ascii_alphabetic() || cur_path == '_') {
            let mut token = String::from(cur_path);
            while let Some((_, next)) = chars.peek().copied()
                && (next.is_ascii_alphanumeric() || next == '_' || next == '-' || next == ':')
            {
                token.push(next);
                chars.next();
            }
            let is_operator = matches!(token.as_str(), "and" | "or" | "mod" | "div");
            let is_qualified =
                token.contains(':') || chars.peek().is_some_and(|(_, next)| *next == '(');
            if !is_operator && !is_qualified {
                output.push_str(path_prefix);
                output.push(':');
            }
            output.push_str(&token);
        } else {
            output.push(cur_path);
        }
    }
    output
}

fn remove_predicates(path: &str) -> String {
    let mut output = String::with_capacity(path.len());
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for c in path.chars() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if q == '"' && c == '\\' {
                escaped = true;
            } else if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '[' => depth = depth.saturating_add(1),
            ']' => depth = depth.saturating_sub(1),
            '\'' | '"' if depth > 0 => quote = Some(c),
            _ if depth == 0 => output.push(c),
            _ => {}
        }
    }
    output
}

/// Compilation guard: `Send + Sync`.
const fn verify_send_sync<T: Send + Sync>() {}
const _: () = {
    verify_send_sync::<TemplateContext<'static>>();
    verify_send_sync::<Effects>();
    verify_send_sync::<DeviceEffect>();
};

#[cfg(test)]
mod tests {
    use super::*;
    use nos_yang::context::{ContextBuilder, FormatSource};

    #[test]
    fn absolute_paths_are_rewritten_after_operators() {
        let root = DataPath::parse("/svc:service[name='s1']").expect("root path");
        let prefix = root.to_string();
        for text in [
            "/a and /b",
            "/a or /b",
            "/a + /b",
            "/a div /b",
            "/a mod /b",
            "/a - /b",
        ] {
            let rewritten = rewrite_absolute_paths(text, &root);
            assert_eq!(
                rewritten.matches(&prefix).count(),
                2,
                "both paths must be rewritten: {rewritten}"
            );
        }
        // A relative step named like an operator is untouched.
        assert_eq!(rewrite_absolute_paths("a/b", &root), "a/b");
    }

    struct DeviceSchemas(Arc<YangContext>, Vec<String>);

    impl SchemasProvider for DeviceSchemas {
        fn schema(&self, _device: &str) -> Option<Arc<YangContext>> {
            Some(Arc::clone(&self.0))
        }

        fn profile(&self, _device: &str) -> Option<String> {
            None
        }

        fn devices(&self) -> Vec<String> {
            self.1.clone()
        }
    }

    struct Fixture {
        tree: DataTree,
        instance: DataPath,
        schemas: Arc<dyn SchemasProvider>,
    }

    fn fixture() -> Fixture {
        let schema = compile(&[
            r#"module svc { yang-version 1.1; namespace "urn:test:service"; prefix s;
                list service { key name; leaf name { type string; }
                    list ep { key id; leaf id { type string; } } } }"#,
            r#"module dev { yang-version 1.1; namespace "urn:test:device"; prefix d;
                list item { key name; leaf name { type string; } leaf value { type string; } }
                leaf-list label { type string; } leaf value { type string; } }"#,
        ]);
        let mut tree = DataTree::new(Arc::clone(&schema));
        let instance = DataPath::parse("/svc:service[name='s1']");
        assert!(instance.is_ok());
        let Ok(instance) = instance else {
            return Fixture {
                tree,
                instance: DataPath::root(),
                schemas: Arc::new(DeviceSchemas(schema, vec!["r1".into()])),
            };
        };
        assert!(
            tree.define_text(
                &DataPath::parse("/svc:service[name='s1']/name").unwrap_or_default(),
                "s1"
            )
            .is_ok()
        );
        Fixture {
            tree,
            instance,
            schemas: Arc::new(DeviceSchemas(schema, vec!["r1".into()])),
        }
    }

    fn template(body: &str) -> Template {
        let source = format!(
            r#"<config-template xmlns="http://tail-f.com/ns/config/1.0" xmlns:n="urn:test:ncs" xmlns:d="urn:test:device"><devices xmlns="urn:test:ncs"><device><name>r1</name><config>{body}</config></device></devices></config-template>"#
        );
        match Template::parse("test.xml", &source) {
            Ok(template) => template,
            Err(error) => panic!("template de test invalid: {error}"),
        }
    }

    fn template_device_name(value: &str) -> Template {
        let source = format!(
            r#"<config-template xmlns="http://tail-f.com/ns/config/1.0"><devices><device><name>{value}</name><config/></device></devices></config-template>"#
        );
        match Template::parse("test.xml", &source) {
            Ok(template) => template,
            Err(error) => panic!("template de test invalid: {error}"),
        }
    }

    fn apply(
        f: &Fixture,
        template: &Template,
        configs: Option<&DevicesState>,
    ) -> Result<Effects, TemplateError> {
        let mut context = TemplateContext::new(&f.tree, f.instance.clone(), Arc::clone(&f.schemas));
        if let Some(configs) = configs {
            context = context.with_configs(configs);
        }
        template.apply(&context)
    }

    fn compile(modules: &[&str]) -> Arc<YangContext> {
        let builder = modules
            .iter()
            .try_fold(ContextBuilder::new(), |builder, module| {
                builder.add_module_text(module, FormatSource::Yang)
            });
        match builder.and_then(ContextBuilder::compile) {
            Ok(schema) => Arc::new(schema),
            Err(error) => panic!("the test YANG schema must compile: {error}"),
        }
    }

    #[test]
    fn evaluation_for_five_hundred_devices() {
        let modules = [
            r#"module ex-ncs {
                yang-version 1.1;
                namespace "http://tail-f.com/ns/ncs";
                prefix n;
                container devices {
                    list device {
                        key name;
                        leaf name { type string; }
                    }
                }
            }"#,
            r#"module ex-dev {
                yang-version 1.1;
                namespace "urn:ex314:dev";
                prefix d;
                leaf hostname { type string; }
            }"#,
        ];
        let service = r#"module ex-svc {
            yang-version 1.1;
            namespace "urn:test:service";
            prefix s;
            list serv {
                key name;
                leaf name { type string; }
                list ep {
                    key id;
                    leaf id { type string; }
                    leaf equipement { type string; }
                }
            }
        }"#;
        let view_schema = compile(&[modules[0], modules[1], service]);
        let device_schema = Arc::clone(&view_schema);
        let mut data = DataTree::new(view_schema);
        let service_instance = DataPath::parse("/ex-svc:serv[name='s1']/name");
        assert!(service_instance.is_ok());
        if let Ok(path) = service_instance {
            assert!(data.define_text(&path, "s1").is_ok());
        }
        for index in 0..500 {
            let path = DataPath::parse(&format!("/ex-ncs:devices/device[name='r{index:03}']"));
            assert!(path.is_ok());
            if let Ok(path) = path {
                assert!(data.create(&path).is_ok());
            }
        }
        let mut source = String::from(
            r#"<config-template xmlns="http://tail-f.com/ns/config/1.0" xmlns:n="http://tail-f.com/ns/ncs" xmlns:d="urn:ex314:dev"><devices xmlns="http://tail-f.com/ns/ncs">"#,
        );
        for index in 0..500 {
            source.push_str(&format!(
                "<device><name>r{index:03}</name><config><hostname xmlns=\"urn:ex314:dev\">configured</hostname></config></device>"
            ));
        }
        source.push_str("</devices></config-template>");
        let template = Template::parse("test.xml", &source);
        assert!(template.is_ok(), "the test template must be readable");
        let instance = DataPath::parse("/ex-svc:serv[name='s1']");
        assert!(instance.is_ok(), "the instance path must be readable");
        if let (Ok(template), Ok(instance)) = (template, instance) {
            let names = (0..500).map(|index| format!("r{index:03}")).collect();
            let schemas: Arc<dyn SchemasProvider> = Arc::new(DeviceSchemas(device_schema, names));
            let context = TemplateContext::new(&data, instance, schemas);
            let effects = template.apply(&context);
            assert!(
                effects.is_ok(),
                "the evaluation of 500 devices must succeed: {effects:?}"
            );
            if let Ok(effects) = effects {
                assert_eq!(effects.effects().len(), 500);
                assert_eq!(effects.effects()[0].device, "r000");
                assert_eq!(effects.effects()[499].device, "r499");
            }
        }
    }

    #[test]
    fn list_key_produces_no_unit_effect() {
        let f = fixture();
        let t = template(r#"<item xmlns="urn:test:device"><name>x</name><value>v</value></item>"#);
        let result = apply(&f, &t, None);
        assert!(result.is_ok());
        let effects = result.map(|e| e.effects().to_vec()).unwrap_or_default();
        assert_eq!(effects.len(), 2);
        assert!(
            effects
                .iter()
                .all(|e| !e.path.to_string().ends_with("/name"))
        );
    }

    #[test]
    fn namespace_unknown_without_urn_prefix_is_refused() {
        let f = fixture();
        let t = template(r#"<unknown xmlns="http://other.example/schema"/>"#);
        let result = apply(&f, &t, None);
        assert!(matches!(
            result,
            Err(TemplateError::UnknownNamespace { .. })
        ));
    }

    #[test]
    fn leaf_list_nocreate_absent_not_emit_nothing_and_create_existing_fails() {
        let f = fixture();
        let nocreate = template(r#"<label xmlns="urn:test:device" tags="nocreate">x</label>"#);
        let result = apply(&f, &nocreate, None);
        assert!(result.is_ok());
        assert!(result.is_ok_and(|e| e.is_empty()));

        let mut config = DataTree::new(Arc::clone(&compile(&[
            r#"module dev { yang-version 1.1; namespace "urn:test:device"; prefix d; leaf-list label { type string; } }"#,
        ])));
        let path = DataPath::parse("/dev:label[.='x']");
        assert!(path.is_ok());
        if let Ok(path) = path {
            assert!(config.define_text(&path, "x").is_ok());
        }
        let configs = BTreeMap::from([("r1".to_owned(), config)]);
        let create = template(r#"<label xmlns="urn:test:device" tags="create">x</label>"#);
        let result = apply(&f, &create, Some(&configs));
        assert!(matches!(
            result,
            Err(TemplateError::ExistingCreation { .. })
        ));
    }

    #[test]
    fn copy_tree_after_set_root_keeps_instance_context() {
        let mut f = fixture();
        let path = DataPath::parse("/dev:value");
        assert!(path.is_ok());
        if let Ok(path) = path {
            assert!(f.tree.define_text(&path, "source").is_ok());
        }
        let t = template("<?set-root-node {/}?><?copy-tree {/d:value}?>");
        let result = apply(&f, &t, None);
        assert!(result.is_ok());
        assert_eq!(result.map(|e| e.effects().len()).unwrap_or_default(), 1);
    }

    #[test]
    fn variable_error_of_device_name_is_propagated() {
        let f = fixture();
        let t = template_device_name("{$absente}");
        let result = apply(&f, &t, None);
        assert!(
            matches!(result, Err(TemplateError::AbsentVariable { name, .. }) if name == "absente")
        );
    }

    #[test]
    fn replacement_resets_exists_config_and_remove_predicates_handles_quotes_and_leading_set() {
        // SVC-11: brackets inside quoted literals are not treated as predicate closers.
        assert_eq!(
            remove_predicates("/d:item[name='a]b']/d:value"),
            "/d:item/d:value"
        );
        assert_eq!(
            remove_predicates(r#"/d:item[name="x]y"]/d:value"#),
            "/d:item/d:value"
        );

        // SVC-10: child tags="create" under an ancestor tags="replace" succeeds even when pre-populated in config.
        let f = fixture();
        let dev_schema = compile(&[
            r#"module dev { yang-version 1.1; namespace "urn:test:device"; prefix d;
                list item { key name; leaf name { type string; } leaf value { type string; } }
                leaf-list label { type string; } leaf value { type string; } }"#,
        ]);
        let mut dev_tree = DataTree::new(dev_schema);
        if let Ok(existing_path) = DataPath::parse("/dev:item[name='k1']/value") {
            assert!(dev_tree.define_text(&existing_path, "old").is_ok());
        }
        let configs = BTreeMap::from([("r1".to_owned(), dev_tree)]);
        let tpl_replace = template(
            r#"<item xmlns="urn:test:device" tags="replace"><name>k1</name><value tags="create">new</value></item>"#,
        );
        let res = apply(&f, &tpl_replace, Some(&configs));
        assert!(res.is_ok(), "create under replace must succeed: {res:?}");

        // SVC-16: leading <?set?> inside <device> before <name> is visible to <name>.
        let src_set = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0">
            <devices><device><?set DEV=r1?><name>{$DEV}</name><config><value xmlns="urn:test:device">ok</value></config></device></devices>
        </config-template>"#;
        let parsed = Template::parse("set_dev.xml", src_set);
        assert!(parsed.is_ok());
        if let Ok(tpl) = parsed {
            let applied = apply(&f, &tpl, None);
            assert!(
                applied.is_ok(),
                "leading <?set?> before <name> failed: {applied:?}"
            );
            if let Ok(effects) = applied {
                assert_eq!(effects.effects().len(), 1);
                assert_eq!(effects.effects()[0].device, "r1");
            }
        }
    }

    #[test]
    fn foreach_list_key_referencing_strict_ancestor_preserves_loop_context() {
        let svc_yang = r#"module l3vpn {
            yang-version 1.1;
            namespace "urn:test:l3vpn";
            prefix l3;
            container vpn {
                list l3vpn {
                    key vpn-id;
                    leaf vpn-id { type string; }
                    leaf default-rd { type string; }
                    list site {
                        key site-id;
                        leaf site-id { type string; }
                        leaf device { type string; }
                        leaf ce-ipv4 { type string; }
                        list link {
                            key link-id;
                            leaf link-id { type string; }
                            leaf peer-as { type uint32; }
                        }
                    }
                    list profile {
                        key prof-id;
                        leaf prof-id { type string; }
                        leaf target-vrf { type string; }
                        leaf rd-override { type string; }
                    }
                }
            }
        }"#;
        let dev_yang = r#"module dev-bgp {
            yang-version 1.1;
            namespace "urn:test:dev-bgp";
            prefix db;
            list vrf {
                key name;
                leaf name { type string; }
                leaf rd { type string; }
                list neighbor {
                    key peer-ip;
                    leaf peer-ip { type string; }
                    leaf remote-as { type uint32; }
                }
            }
            list binding {
                key "vrf-name prof-id";
                leaf vrf-name { type string; }
                leaf prof-id { type string; }
                leaf rd { type string; }
            }
        }"#;
        let schema = compile(&[svc_yang, dev_yang]);
        let mut tree = DataTree::new(Arc::clone(&schema));
        for (path, val) in [
            ("/l3vpn:vpn/l3vpn[vpn-id='VPN-ALPHA']/vpn-id", "VPN-ALPHA"),
            (
                "/l3vpn:vpn/l3vpn[vpn-id='VPN-ALPHA']/default-rd",
                "65000:100",
            ),
            (
                "/l3vpn:vpn/l3vpn[vpn-id='VPN-ALPHA']/site[site-id='PARIS-HQ']/device",
                "pe1",
            ),
            (
                "/l3vpn:vpn/l3vpn[vpn-id='VPN-ALPHA']/site[site-id='PARIS-HQ']/ce-ipv4",
                "192.0.2.2",
            ),
            (
                "/l3vpn:vpn/l3vpn[vpn-id='VPN-ALPHA']/site[site-id='PARIS-HQ']/link[link-id='L1']/peer-as",
                "65101",
            ),
            (
                "/l3vpn:vpn/l3vpn[vpn-id='VPN-ALPHA']/site[site-id='LYON-BRANCH']/device",
                "pe2",
            ),
            (
                "/l3vpn:vpn/l3vpn[vpn-id='VPN-ALPHA']/site[site-id='LYON-BRANCH']/ce-ipv4",
                "192.0.2.6",
            ),
            (
                "/l3vpn:vpn/l3vpn[vpn-id='VPN-ALPHA']/profile[prof-id='P1']/target-vrf",
                "VRF-PROF",
            ),
            (
                "/l3vpn:vpn/l3vpn[vpn-id='VPN-ALPHA']/profile[prof-id='P1']/rd-override",
                "65000:999",
            ),
        ] {
            let parsed_path = DataPath::parse(path);
            assert!(parsed_path.is_ok());
            if let Ok(p) = parsed_path {
                assert!(tree.define_text(&p, val).is_ok());
            }
        }
        let instance = DataPath::parse("/l3vpn:vpn/l3vpn[vpn-id='VPN-ALPHA']").unwrap_or_default();
        let schemas: Arc<dyn SchemasProvider> =
            Arc::new(DeviceSchemas(schema, vec!["pe1".into(), "pe2".into()]));

        // 1. Absolute service-root key {/vpn-id} and parent-relative {../vpn-id} inside foreach="{site}"
        //    must NOT clobber self.node, so {ce-ipv4} still resolves on each site.
        for key_expr in ["{/vpn-id}", "{../vpn-id}"] {
            let xml = format!(
                r#"<config-template xmlns="http://tail-f.com/ns/config/1.0">
                    <devices xmlns="http://tail-f.com/ns/ncs">
                        <device foreach="{{site}}">
                            <name>{{device}}</name>
                            <config>
                                <vrf xmlns="urn:test:dev-bgp">
                                    <name>{key_expr}</name>
                                    <neighbor>
                                        <peer-ip>{{ce-ipv4}}</peer-ip>
                                    </neighbor>
                                </vrf>
                            </config>
                        </device>
                    </devices>
                </config-template>"#
            );
            let tpl = Template::parse("l3vpn.xml", &xml);
            assert!(tpl.is_ok(), "template parse failed: {tpl:?}");
            if let Ok(tpl) = tpl {
                let ctx = TemplateContext::new(&tree, instance.clone(), Arc::clone(&schemas));
                let res = tpl.apply(&ctx);
                assert!(res.is_ok(), "template apply failed for {key_expr}: {res:?}");
                if let Ok(effects) = res {
                    let summary: Vec<String> = effects
                        .effects()
                        .iter()
                        .map(|e| format!("{} {}", e.device, e.path))
                        .collect();
                    assert!(
                        summary.contains(
                            &"pe1 /dev-bgp:vrf[name='VPN-ALPHA']/neighbor[peer-ip='192.0.2.2']"
                                .to_owned()
                        )
                    );
                    assert!(
                        summary.contains(
                            &"pe2 /dev-bgp:vrf[name='VPN-ALPHA']/neighbor[peer-ip='192.0.2.6']"
                                .to_owned()
                        )
                    );
                }
            }
        }

        // 2. Non-ancestor cross-branch key with shallower depth (profile depth 3 vs site/link depth 4)
        //    still switches context to the referenced profile node.
        let cross_branch_xml = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0">
            <devices xmlns="http://tail-f.com/ns/ncs">
                <device foreach="{site[site-id='PARIS-HQ']/link}">
                    <name>pe1</name>
                    <config>
                        <vrf xmlns="urn:test:dev-bgp">
                            <name>{/profile[prof-id='P1']/target-vrf}</name>
                            <rd>{rd-override}</rd>
                        </vrf>
                    </config>
                </device>
            </devices>
        </config-template>"#;
        if let Ok(tpl) = Template::parse("cross.xml", cross_branch_xml) {
            let ctx = TemplateContext::new(&tree, instance.clone(), Arc::clone(&schemas));
            let res = tpl.apply(&ctx);
            assert!(res.is_ok(), "cross-branch apply failed: {res:?}");
            if let Ok(effects) = res {
                assert!(effects.effects().iter().any(|e| {
                    e.device == "pe1"
                        && e.path.to_string() == "/dev-bgp:vrf[name='VRF-PROF']/rd"
                        && e.value == Some(DataValue::Chain("65000:999".to_owned()))
                }));
            }
        }

        // 3. Multi-key list where first key is at self.node (equal depth, not strict ancestor)
        //    locks context on self.node rather than letting the second descendant key override it.
        let multi_key_xml = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0">
            <devices xmlns="http://tail-f.com/ns/ncs">
                <device>
                    <name>pe1</name>
                    <config>
                        <binding xmlns="urn:test:dev-bgp">
                            <vrf-name>{vpn-id}</vrf-name>
                            <prof-id>{profile[prof-id='P1']/prof-id}</prof-id>
                            <rd>{default-rd}</rd>
                        </binding>
                    </config>
                </device>
            </devices>
        </config-template>"#;
        if let Ok(tpl) = Template::parse("multikey.xml", multi_key_xml) {
            let ctx = TemplateContext::new(&tree, instance, schemas);
            let res = tpl.apply(&ctx);
            assert!(res.is_ok(), "multi-key apply failed: {res:?}");
            if let Ok(effects) = res {
                assert!(effects.effects().iter().any(|e| {
                    e.device == "pe1"
                        && e.path.to_string()
                            == "/dev-bgp:binding[vrf-name='VPN-ALPHA'][prof-id='P1']/rd"
                        && e.value == Some(DataValue::Chain("65000:100".to_owned()))
                }));
            }
        }
    }
}
