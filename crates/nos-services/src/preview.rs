//! Preview of a service plan (contract of WP302, body of WP317): `dry-run` identical to
//! the application (`BRIEF-SIG-1`).
//!
//! None of the functions here recompute a plan: they **format** a `PlanService` (and, for
//! `Native`, the `PlanTransaction` of `nos-txn`). Exact formats: proposal §6.
//!
//! Values are rendered as-is; masking of sensitive types is the responsibility of J6.

use std::fmt;
use std::str::FromStr;

use nos_data::codec_xml::{EncodingOptions, encoder_edition_xml};
use nos_data::diff::ChangeKind;
use nos_data::merge::{Deletion, Edition, Insertion, OperationKind};
use nos_data::path::Predicate;
use nos_data::tree::{NodeView, Position};
use nos_txn::transaction::{DevicePlan, PlanTransaction};

use crate::cycle::PlanService;
use crate::errors::ServiceError;
use crate::memory::ModificationInstance;
use crate::template::evaluation::SchemasProvider;

/// Format of a preview (`--format`). `FromStr`: `native`, `xml`, `diff` (lowercase
/// only; otherwise an error naming the value and the three choices).
///
/// ```no_run
/// use nos_services::preview::PreviewFormat;
///
/// assert_eq!("diff".parse::<PreviewFormat>().ok(), Some(PreviewFormat::Diff));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PreviewFormat {
    /// The exact bytes of `Plan::load` for each device
    /// (operations in the device's language, `NSO-TXN-DRYRUN-03`).
    Native,
    /// XML tree of the net edits per device, encoded with `Deletion::Delete` (and not the
    /// device's own settings).
    Xml,
    /// `-` / `+` lines per device, as `Plan::summary`.
    Diff,
}

impl fmt::Display for PreviewFormat {
    /// `native`, `xml` or `diff` (written function: `UnavailableFormat` uses it).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            PreviewFormat::Native => "natif",
            PreviewFormat::Xml => "xml",
            PreviewFormat::Diff => "diff",
        })
    }
}

impl FromStr for PreviewFormat {
    type Err = String;

    /// See the type.
    fn from_str(text: &str) -> Result<PreviewFormat, String> {
        match text {
            "natif" => Ok(PreviewFormat::Native),
            "xml" => Ok(PreviewFormat::Xml),
            "diff" => Ok(PreviewFormat::Diff),
            _ => Err(format!(
                "unknown format “{text}”; choices: natif, xml, diff"
            )),
        }
    }
}

/// Format of `get-modifications` (`--format`): `cli` (braces) or `xml` (one `edit-config` per
/// device). `FromStr`: `cli`, `xml`.
///
/// ```no_run
/// use nos_services::preview::FormatModifications;
///
/// assert_eq!("cli".parse::<FormatModifications>().ok(), Some(FormatModifications::Cli));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FormatModifications {
    /// Braces, in the manner of NSO's CLI.
    Cli,
    /// `edit-config` NETCONF.
    Xml,
}

impl fmt::Display for FormatModifications {
    /// `cli` or `xml` (written function).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            FormatModifications::Cli => "cli",
            FormatModifications::Xml => "xml",
        })
    }
}

impl FromStr for FormatModifications {
    type Err = String;

    /// See the type.
    fn from_str(text: &str) -> Result<FormatModifications, String> {
        match text {
            "cli" => Ok(FormatModifications::Cli),
            "xml" => Ok(FormatModifications::Xml),
            _ => Err(format!("unknown format “{text}”; choices: cli, xml")),
        }
    }
}

/// Preview options.
///
/// ```
/// use nos_services::preview::PreviewOptions;
///
/// assert!(!PreviewOptions::default().with_meta_data);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PreviewOptions {
    /// Adds counters and back pointers (`NSO-SERVICE-REFCOUNT-06`, `NSO-TXN-DRYRUN-07`) to the
    /// `Diff` format.
    pub with_meta_data: bool,
}

/// Formats a service plan. `plan_transaction`: the plan of `nos-txn` rendered by
/// `CycleServices::schedule` for **this** plan; it is mandatory for `Native` when the plan is not
/// empty.
///
/// # Errors
///
/// `UnavailableFormat { format: Native }` if `plan_transaction` is absent or if a native payload is not UTF-8. A difference
/// of devices between the plans returns `Data` with the cause of
/// inconsistency in its message; `Data` also reports an invalid XML edit.
/// The `Diff` format compares raw values, without normalization of default
/// values. The metadata of deleted instances is not available: `PlanService` only
/// exposes `memory_after`, where these instances have already been removed.
///
/// ```no_run
/// use nos_services::preview::*;
///
/// # fn example(plan: &nos_services::cycle::PlanService) -> Result<(), nos_services::errors::ServiceError> {
/// let text = make_preview(plan, None, PreviewFormat::Diff, &PreviewOptions::default())?;
/// print!("{text}");
/// # Ok(()) }
/// ```
pub fn make_preview(
    plan: &PlanService,
    plan_transaction: Option<&PlanTransaction>,
    format: PreviewFormat,
    options: &PreviewOptions,
) -> Result<String, ServiceError> {
    let devices = plan.touched_devices();
    let plans_transaction: std::collections::BTreeMap<String, &DevicePlan> = plan_transaction
        .into_iter()
        .flat_map(|transaction| transaction.devices.iter())
        .map(|device| (device.sequence.device.to_string(), device))
        .collect();
    if let Some(transaction) = plan_transaction {
        let transaction_devices = transaction
            .devices
            .iter()
            .map(|device| device.sequence.device.to_string())
            .collect::<std::collections::BTreeSet<_>>();
        if transaction_devices != devices {
            return Err(incoherence_plans(
                "the devices differ between PlanService and PlanTransaction",
            ));
        }
    }
    let metadata = if format == PreviewFormat::Diff && options.with_meta_data {
        Some(build_metadata(plan)?)
    } else {
        None
    };
    let mut output = String::new();
    if devices.is_empty() {
        output.push_str(match format {
            PreviewFormat::Xml => "<plan-service/>\n",
            PreviewFormat::Native | PreviewFormat::Diff => "no change\n",
        });
    } else {
        match format {
            PreviewFormat::Native => {
                if plan_transaction.is_none() {
                    return Err(ServiceError::UnavailableFormat { format });
                }
                let all_empty = plans_transaction.values().all(|e| e.plan.is_empty());
                if all_empty {
                    output.push_str("no change\n");
                }
                for name in &devices {
                    let Some(device) = plans_transaction.get(name).copied() else {
                        return Err(ServiceError::Data(Box::new(
                            nos_data::errors::DataError::IncompatibleKind {
                                path: nos_data::path::DataPath::root(),
                                reason: format!(
                                    "plan inconsistency : device {name} missing from PlanTransaction"
                                ),
                            },
                        )));
                    };
                    if device.plan.is_empty() {
                        continue;
                    }
                    let load = std::str::from_utf8(&device.plan.load)
                        .map_err(|_| ServiceError::UnavailableFormat { format })?;
                    output.push_str(&format!("device : {name}\n{load}\n"));
                }
            }
            PreviewFormat::Diff => {
                let mut sections = Vec::new();
                for name in &devices {
                    let mut section = format!("device : {name}\n");
                    if let Some(device) = plans_transaction.get(name).copied() {
                        section.push_str(&device.plan.summary());
                    } else if let Some(difference) = plan.differences().get(name) {
                        render_difference(difference, &mut section)?;
                    }
                    if let Some(lines) = metadata.as_ref().and_then(|table| table.get(name)) {
                        for line in lines.values() {
                            section.push_str(line);
                        }
                    }
                    sections.push(section);
                }
                output.push_str(&sections.join("\n"));
            }
            PreviewFormat::Xml => {
                output.push_str("<plan-service>\n");
                for name in devices {
                    let Some(difference) = plan.differences().get(&name) else {
                        continue;
                    };
                    let edition = difference.in_revision(Deletion::Delete);
                    let options = EncodingOptions {
                        indentation: Some(2),
                        envelope: None,
                        mark_defaults: false,
                    };
                    let xml = encoder_edition_xml(&edition, &options)
                        .map_err(|e| ServiceError::Data(Box::new(e)))?;
                    output.push_str(&format!(
                        "  <equipement nom=\"{}\">\n{}\n  </equipement>\n",
                        escape_attribute(&name),
                        xml
                    ));
                }
                output.push_str("</plan-service>\n");
            }
        }
    }
    for warning in plan.warnings() {
        match warning {
            crate::cycle::ServiceWarning::ConcurrentWrite {
                device,
                path,
                instances,
            } => {
                let pointers = instances
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                output.push_str(&format!(
                    "warning : concurrent write on {device} {path} : {pointers}\n"
                ));
            }
        }
    }
    Ok(output)
}

fn incoherence_plans(reason: &str) -> ServiceError {
    ServiceError::Data(Box::new(nos_data::errors::DataError::IncompatibleKind {
        path: nos_data::path::DataPath::root(),
        reason: format!("plan inconsistency : {reason}"),
    }))
}

fn escape_attribute(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('"', "&quot;")
        .replace('>', "&gt;")
        .replace('\n', "&#10;")
        .replace('\r', "&#13;")
        .replace('\t', "&#9;")
}

fn escape_comment(text: &str) -> String {
    text.replace("--", "- -").replace(['\n', '\r'], " ")
}

fn render_difference(
    difference: &nos_data::diff::Difference,
    output: &mut String,
) -> Result<(), ServiceError> {
    let mut changes = difference.changes().iter().collect::<Vec<_>>();
    changes.sort_by(|a, b| a.path.cmp(&b.path));
    for change in changes {
        match &change.kind {
            ChangeKind::ModifiedValue { prior, after } => {
                output.push_str(&format!(
                    "- {} = {}\n+ {} = {}\n",
                    change.path,
                    prior.canonical_form(),
                    change.path,
                    after.canonical_form()
                ));
            }
            ChangeKind::Created { content, .. } => render_subtree(content.view(), '+', output),
            ChangeKind::Deleted { old, .. } => render_subtree(old.view(), '-', output),
            ChangeKind::Moved { prior, after } => output.push_str(&format!(
                "> {} : {} -> {}\n",
                change.path,
                text_position(prior, &change.path)?,
                text_position(after, &change.path)?
            )),
        }
    }
    Ok(())
}

fn render_subtree(view: NodeView<'_>, signed: char, output: &mut String) {
    let mut stack = vec![view];
    let start = output.len();
    while let Some(node) = stack.pop() {
        let children = node.children();
        if let Some(value) = node.value() {
            output.push_str(&format!(
                "{signed} {} = {}\n",
                node.path(),
                value.canonical_form()
            ));
        } else if children.is_empty() {
            output.push_str(&format!("{signed} {}\n", node.path()));
        }
        stack.extend(children.into_iter().rev());
    }
    if output.len() == start {
        output.push_str(&format!("{signed} {}\n", view.path()));
    }
}

fn text_position(
    position: &Position,
    path: &nos_data::path::DataPath,
) -> Result<String, ServiceError> {
    match position {
        Position::First => Ok("premier".to_owned()),
        Position::Last => Ok("dernier".to_owned()),
        Position::Before(predicate) | Position::After(predicate) => {
            let error = || {
                ServiceError::Data(Box::new(nos_data::errors::DataError::IncompatibleKind {
                    path: path.clone(),
                    reason: "incomplete path to render an insertion position".to_owned(),
                }))
            };
            let parent = path.parent().ok_or_else(error)?;
            let latest = path.last_step().ok_or_else(error)?;
            let name = latest.name.as_str();
            let module = latest.module.as_deref();
            let step = nos_data::path::Step::new_value(module, name, predicate.clone());
            let neighbor = parent.join(step);
            Ok(format!(
                "{} {}",
                if matches!(position, Position::Before(_)) {
                    "avant"
                } else {
                    "apres"
                },
                neighbor
            ))
        }
    }
}

fn build_metadata(
    plan: &PlanService,
) -> Result<
    std::collections::BTreeMap<
        String,
        std::collections::BTreeMap<nos_data::path::DataPath, String>,
    >,
    ServiceError,
> {
    let instances = plan.modified_instances();
    let mut table = std::collections::BTreeMap::new();
    for (device, difference) in plan.differences() {
        let mut paths = std::collections::BTreeSet::new();
        for change in difference.changes() {
            let mut parent = Some(change.path.clone());
            while let Some(path) = parent {
                parent = path.parent();
                paths.insert(path);
            }
            if let Some(content) = match &change.kind {
                ChangeKind::Created { content, .. } => Some(content),
                ChangeKind::Deleted { old, .. } => Some(old),
                _ => None,
            } {
                let mut stack = vec![content.view()];
                while let Some(node) = stack.pop() {
                    paths.insert(node.path().clone());
                    stack.extend(node.children());
                }
            }
        }
        let mut index = std::collections::BTreeMap::new();
        for path in paths {
            let writers = plan.memory_after().writer_instances(device, &path);
            if writers.iter().any(|i| instances.contains(i)) {
                index.insert(path, writers);
            }
        }
        for (path, writers) in index {
            let ids = writers
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            if let Some(counter) = plan.memory_after().counter(device, &path) {
                table
                    .entry(device.clone())
                    .or_insert_with(std::collections::BTreeMap::new)
                    .insert(
                        path.clone(),
                        format!("# {path} counter {counter} pointers {ids}\n"),
                    );
            }
        }
    }
    Ok(table)
}

/// Formats the changes of an instance (`get-modifications`, direct or inverse view depending on the
/// list given, which comes from `ServiceMemory::modifications` or `inverse_modifications`).
/// `schemas` gives the namespaces (`Xml`).
///
/// # Errors
///
/// `AbsentDeviceSchema` (device without schema), `Data` (path outside schema).
///
/// ```no_run
/// use nos_services::preview::*;
///
/// # fn example(m: &[nos_services::memory::ModificationInstance], s: &dyn nos_services::template::evaluation::SchemasProvider) -> Result<(), nos_services::errors::ServiceError> {
/// let text = render_changes(m, FormatModifications::Cli, s)?;
/// print!("{text}");
/// # Ok(()) }
/// ```
pub fn render_changes(
    modifications: &[ModificationInstance],
    format: FormatModifications,
    schemas: &dyn SchemasProvider,
) -> Result<String, ServiceError> {
    let groups = modifications.iter().fold(
        std::collections::BTreeMap::<String, Vec<&ModificationInstance>>::new(),
        |mut groups, modification| {
            groups
                .entry(modification.device.clone())
                .or_default()
                .push(modification);
            groups
        },
    );
    match format {
        FormatModifications::Xml => {
            let mut output = String::new();
            for (device, modifications) in groups {
                let schema =
                    schemas
                        .schema(&device)
                        .ok_or_else(|| ServiceError::AbsentDeviceSchema {
                            device: device.clone(),
                        })?;
                let mut edition = Edition::new_value(schema);
                for modification in modifications {
                    let operation = match modification.operation {
                        crate::template::OperationTemplate::Merge
                        | crate::template::OperationTemplate::WithoutCreation => {
                            OperationKind::Merge
                        }
                        crate::template::OperationTemplate::Replacement => {
                            OperationKind::Replacement
                        }
                        crate::template::OperationTemplate::Creation => OperationKind::Creation,
                        crate::template::OperationTemplate::Deletion => OperationKind::Erasure,
                    };
                    let insertion = modification.position.as_ref().map(|p| Insertion {
                        position: match p {
                            crate::template::evaluation::PositionInsertion::First => {
                                Position::First
                            }
                            crate::template::evaluation::PositionInsertion::Last => Position::Last,
                            crate::template::evaluation::PositionInsertion::Before(e) => {
                                Position::Before(e.predicate.clone())
                            }
                            crate::template::evaluation::PositionInsertion::After(e) => {
                                Position::After(e.predicate.clone())
                            }
                        },
                    });
                    edition
                        .add(
                            &modification.path,
                            Some(operation),
                            modification.value.clone(),
                            insertion,
                        )
                        .map_err(|e| ServiceError::Data(Box::new(e)))?;
                }
                let load = encoder_edition_xml(&edition, &EncodingOptions::default())
                    .map_err(|e| ServiceError::Data(Box::new(e)))?;
                output.push_str(&format!("<!-- equipement {} -->\n<edit-config xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><target><running/></target><config>{}</config></edit-config>\n", escape_comment(&device), load));
            }
            Ok(output)
        }
        FormatModifications::Cli => render_changes_cli(&groups),
    }
}

fn render_changes_cli(
    groups: &std::collections::BTreeMap<String, Vec<&ModificationInstance>>,
) -> Result<String, ServiceError> {
    if groups.is_empty() {
        return Ok(String::new());
    }
    let mut output = String::from("devices {\n");
    for (device, modifications) in groups {
        output.push_str(&format!(
            "    device {} {{\n        config {{\n",
            value_cli(device)
        ));
        let mut opened: Vec<nos_data::path::Step> = Vec::new();
        for modification in modifications {
            let steps = modification.path.steps();
            let common = opened
                .iter()
                .zip(steps)
                .take_while(|(a, b)| *a == *b)
                .count();
            if common >= steps.len() && !steps.is_empty() {
                while opened.len() >= steps.len().saturating_sub(1) {
                    opened.pop();
                    output.push_str(&format!("{}}}\n", "    ".repeat(3 + opened.len())));
                }
                if let Some(step) = steps.last() {
                    render_leaf_cli(&mut output, modification, step, 3 + opened.len());
                }
                continue;
            }
            while opened.len() > common {
                opened.pop();
                output.push_str(&format!("{}}}\n", "    ".repeat(3 + opened.len())));
            }
            for (index, step) in steps.iter().enumerate().skip(common) {
                let node_name = match &step.module {
                    Some(module)
                        if index == 0
                            || steps.get(index - 1).and_then(|p| p.module.as_ref())
                                != Some(module) =>
                    {
                        format!("{module}:{}", step.name)
                    }
                    _ => step.name.clone(),
                };
                let name = match &step.predicate {
                    Predicate::NoneValue => node_name.clone(),
                    Predicate::Keys(keys) => format!(
                        "{} {}",
                        node_name,
                        keys.iter()
                            .map(|(_, v)| value_cli(v))
                            .collect::<Vec<_>>()
                            .join(" ")
                    ),
                    Predicate::DataValue(v) => format!("{} {}", node_name, value_cli(v)),
                };
                let indent = "    ".repeat(3 + opened.len());
                if index + 1 < steps.len() {
                    output.push_str(&format!("{indent}{name} {{\n"));
                    opened.push(step.clone());
                } else {
                    render_line_cli(&mut output, modification, &name, &indent);
                }
            }
        }
        while !opened.is_empty() {
            opened.pop();
            output.push_str(&format!("{}}}\n", "    ".repeat(3 + opened.len())));
        }
        output.push_str("        }\n    }\n");
    }
    output.push_str("}\n");
    Ok(output)
}

fn value_cli(value: &str) -> String {
    if value
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, '\\' | '"' | ';' | '{' | '}'))
    {
        let escaped = value
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace(';', "\\;")
            .replace('{', "\\{")
            .replace('}', "\\}")
            .replace('\n', "\\n")
            .replace('\r', "\\r")
            .replace('\t', "\\t");
        format!("\"{escaped}\"")
    } else {
        value.to_owned()
    }
}

fn render_line_cli(
    output: &mut String,
    modification: &ModificationInstance,
    name: &str,
    indent: &str,
) {
    let signed = if modification.operation == crate::template::OperationTemplate::Deletion {
        "- "
    } else {
        ""
    };
    let value = match modification.path.last_step().map(|e| &e.predicate) {
        // A leaf-list entry: the caller already printed the value as part of `name`.
        Some(Predicate::DataValue(_)) => None,
        _ => modification
            .value
            .as_ref()
            .map(|v| value_cli(&v.canonical_form())),
    };
    let pos = modification
        .position
        .as_ref()
        .map(text_insertion_position)
        .map(|p| format!(" /* position: {p} */"))
        .unwrap_or_default();
    output.push_str(&format!(
        "{indent}{signed}{name}{};{pos}\n",
        value.map(|v| format!(" {v}")).unwrap_or_default()
    ));
}

fn render_leaf_cli(
    output: &mut String,
    modification: &ModificationInstance,
    step: &nos_data::path::Step,
    depth: usize,
) {
    let name = match &step.module {
        Some(module) => format!("{module}:{}", step.name),
        None => step.name.clone(),
    };
    let name = match &step.predicate {
        Predicate::NoneValue => name,
        Predicate::Keys(keys) => format!(
            "{} {}",
            name,
            keys.iter()
                .map(|(_, v)| value_cli(v))
                .collect::<Vec<_>>()
                .join(" ")
        ),
        Predicate::DataValue(v) => format!("{} {}", name, value_cli(v)),
    };
    render_line_cli(output, modification, &name, &"    ".repeat(depth));
}

fn text_insertion_position(position: &crate::template::evaluation::PositionInsertion) -> String {
    match position {
        crate::template::evaluation::PositionInsertion::First => "premier".to_owned(),
        crate::template::evaluation::PositionInsertion::Last => "dernier".to_owned(),
        crate::template::evaluation::PositionInsertion::Before(e) => {
            format!("avant {}", nos_data::path::DataPath::root().join(e.clone()))
        }
        crate::template::evaluation::PositionInsertion::After(e) => {
            format!("apres {}", nos_data::path::DataPath::root().join(e.clone()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cycle::{PlanService, ServiceWarning};
    use crate::memory::{DevicesState, IdInstance, ModificationInstance, ServiceMemory};
    use crate::template::OperationTemplate;
    use crate::template::evaluation::SchemasProvider;
    use nos_data::codec_xml::{DecodingOptions, decoder_xml};
    use nos_data::diff::diff;
    use nos_data::path::DataPath;
    use nos_data::tree::DataTree;
    use nos_data::value::DataValue;
    use nos_yang::context::{ContextBuilder, FormatSource, YangContext};
    use std::collections::BTreeMap;
    use std::sync::Arc;

    struct OneSchema(Arc<YangContext>);
    impl SchemasProvider for OneSchema {
        fn schema(&self, device: &str) -> Option<Arc<YangContext>> {
            (device == "r1").then(|| Arc::clone(&self.0))
        }
        fn profile(&self, _device: &str) -> Option<String> {
            None
        }
        fn devices(&self) -> Vec<String> {
            vec!["r1".to_owned()]
        }
    }

    fn schema() -> Arc<YangContext> {
        Arc::new(ContextBuilder::new()
            .add_module_text("module ex { yang-version 1.1; namespace \"urn:ex\"; prefix ex; container conf { leaf mtu { type uint16; } } }", FormatSource::Yang)
            .and_then(ContextBuilder::compile)
            .unwrap_or_else(|e| panic!("invalid schema : {e}")))
    }

    fn schema_list() -> Arc<YangContext> {
        Arc::new(ContextBuilder::new()
            .add_module_text("module ex { yang-version 1.1; namespace \"urn:ex\"; prefix ex; container conf { list item { key name; ordered-by user; leaf name { type string; } leaf value { type string; } } } }", FormatSource::Yang)
            .and_then(ContextBuilder::compile)
            .unwrap_or_else(|e| panic!("invalid list schema : {e}")))
    }

    fn schema_nested_lists() -> Arc<YangContext> {
        Arc::new(ContextBuilder::new()
            .add_module_text("module ex { yang-version 1.1; namespace \"urn:ex\"; prefix ex; container conf { list group { key id; leaf id { type string; } list item { key name; leaf name { type string; } leaf value { type string; } } } } }", FormatSource::Yang)
            .and_then(ContextBuilder::compile)
            .unwrap_or_else(|e| panic!("invalid nested list schema : {e}")))
    }

    fn tree(schema: &Arc<YangContext>, mtu: &str) -> DataTree {
        decoder_xml(
            schema,
            format!("<conf xmlns=\"urn:ex\"><mtu>{mtu}</mtu></conf>").as_bytes(),
            &DecodingOptions::default(),
        )
        .unwrap_or_else(|e| panic!("config invalid : {e}"))
    }

    fn plan_empty(with_warning: bool) -> PlanService {
        let warnings = if with_warning {
            vec![ServiceWarning::ConcurrentWrite {
                device: "r1".to_owned(),
                path: DataPath::root(),
                instances: vec![IdInstance::from_path(&DataPath::root())],
            }]
        } else {
            Vec::new()
        };
        PlanService::from_parts(
            Vec::new(),
            BTreeMap::new(),
            DevicesState::new(),
            ServiceMemory::new_value(),
            false,
            warnings,
            BTreeMap::new(),
        )
    }

    #[test]
    fn formats_are_case_and_choice_sensitive() {
        assert_eq!("diff".parse::<PreviewFormat>(), Ok(PreviewFormat::Diff));
        assert!("DIFF".parse::<PreviewFormat>().is_err());
        assert_eq!(
            "cli".parse::<FormatModifications>(),
            Ok(FormatModifications::Cli)
        );
        assert!("json".parse::<FormatModifications>().is_err());
    }

    #[test]
    fn plan_empty_preserves_warnings_in_all_three_formats() {
        let plan = plan_empty(true);
        let options = PreviewOptions::default();
        let expected = "warning : concurrent write on r1 / : /\n";
        let expected_complete = format!("no change\n{expected}");
        assert_eq!(
            make_preview(&plan, None, PreviewFormat::Diff, &options)
                .ok()
                .as_deref(),
            Some(expected_complete.as_str())
        );
        assert!(make_preview(&plan, None, PreviewFormat::Native, &options).is_ok());
        assert!(make_preview(&plan, None, PreviewFormat::Xml, &options).is_ok());
        assert_eq!(
            make_preview(&plan_empty(false), None, PreviewFormat::Xml, &options)
                .ok()
                .as_deref(),
            Some("<plan-service/>\n")
        );
    }

    #[test]
    fn diff_and_xml_return_difference_without_transaction_plan() {
        let schema = schema();
        let prior = tree(&schema, "1500");
        let after = tree(&schema, "9000");
        let difference = diff(&prior, &after).unwrap_or_else(|e| panic!("diff invalid : {e}"));
        let mut differences = BTreeMap::new();
        differences.insert("r1".to_owned(), difference);
        let mut targets = DevicesState::new();
        targets.insert("r1".to_owned(), after);
        let plan = PlanService::from_parts(
            Vec::new(),
            differences,
            targets,
            ServiceMemory::new_value(),
            false,
            Vec::new(),
            BTreeMap::new(),
        );
        let options = PreviewOptions {
            with_meta_data: true,
        };
        let diff_text = make_preview(&plan, None, PreviewFormat::Diff, &options)
            .unwrap_or_else(|e| panic!("diff text: {e}"));
        assert!(diff_text.contains("- /ex:conf/mtu = 1500\n+ /ex:conf/mtu = 9000\n"));
        let xml = make_preview(&plan, None, PreviewFormat::Xml, &options)
            .unwrap_or_else(|e| panic!("xml : {e}"));
        assert!(xml.contains("<equipement nom=\"r1\">"));
        assert!(xml.contains("<mtu") && xml.contains("9000</"), "{xml}");
        assert!(matches!(
            make_preview(&plan, None, PreviewFormat::Native, &options),
            Err(ServiceError::UnavailableFormat { .. })
        ));
    }

    #[test]
    fn modifications_render_in_cli_and_xml() {
        let schema = schema();
        let provider = OneSchema(Arc::clone(&schema));
        let modification = ModificationInstance {
            device: "r1".to_owned(),
            path: DataPath::parse("/ex:conf/mtu").unwrap_or_else(|e| panic!("invalid path : {e}")),
            operation: OperationTemplate::Merge,
            value: Some(DataValue::Uint16(9000)),
            value_origin: Some(DataValue::Uint16(1500)),
            position: None,
        };
        let cli = render_changes(
            std::slice::from_ref(&modification),
            FormatModifications::Cli,
            &provider,
        )
        .unwrap_or_else(|e| panic!("cli : {e}"));
        assert_eq!(
            cli,
            "devices {\n    device r1 {\n        config {\n            ex:conf {\n                mtu 9000;\n            }\n        }\n    }\n}\n"
        );
        let xml = render_changes(&[modification], FormatModifications::Xml, &provider)
            .unwrap_or_else(|e| panic!("xml modifications : {e}"));
        assert!(xml.contains("<edit-config xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><target><running/></target><config><conf xmlns=\"urn:ex\" xmlns:nc=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><mtu nc:operation=\"merge\">9000</mtu></conf></config></edit-config>"), "{xml}");
        assert!(!xml.contains("<config><config>"), "{xml}");
    }

    #[test]
    fn cli_merges_prefixes_and_escapes_values() {
        let provider = OneSchema(schema());
        let path_a = DataPath::parse("/ex:conf/mtu").unwrap_or_else(|e| panic!("path: {e}"));
        let path_b = DataPath::parse("/ex:conf/mtu").unwrap_or_else(|e| panic!("path: {e}"));
        let mods = ["a\\\";{\n", "b\\\";{\n"]
            .into_iter()
            .enumerate()
            .map(|(i, value)| ModificationInstance {
                device: "r1".to_owned(),
                path: if i == 0 {
                    path_a.clone()
                } else {
                    path_b.clone()
                },
                operation: OperationTemplate::Merge,
                value: Some(DataValue::Chain(value.to_owned())),
                value_origin: None,
                position: None,
            })
            .collect::<Vec<_>>();
        let cli = render_changes(&mods, FormatModifications::Cli, &provider)
            .unwrap_or_else(|e| panic!("cli: {e}"));
        assert_eq!(cli.matches("ex:conf {").count(), 1, "{cli}");
        assert!(cli.contains("\\\\\\\"\\;\\{\\n"), "{cli}");
        let expected = "devices {\n    device r1 {\n        config {\n            ex:conf {\n                mtu \"a\\\\\\\"\\;\\{\\n\";\n                mtu \"b\\\\\\\"\\;\\{\\n\";\n            }\n        }\n    }\n}\n";
        assert_eq!(cli, expected);
    }

    #[test]
    fn cli_preserves_order_and_returns_two_nested_lists_exactly() {
        let provider = OneSchema(schema_nested_lists());
        let modifications = [("g2", "second", "two"), ("g1", "first", "one")]
            .into_iter()
            .map(|(group, name, value)| ModificationInstance {
                device: "r1".to_owned(),
                path: DataPath::parse(&format!(
                    "/ex:conf/group[id='{group}']/item[name='{name}']/value"
                ))
                .unwrap_or_else(|e| panic!("invalid nested path : {e}")),
                operation: OperationTemplate::Merge,
                value: Some(DataValue::Chain(value.to_owned())),
                value_origin: None,
                position: None,
            })
            .collect::<Vec<_>>();
        let cli = render_changes(&modifications, FormatModifications::Cli, &provider)
            .unwrap_or_else(|e| panic!("cli nested lists : {e}"));
        assert_eq!(
            cli,
            "devices {\n    device r1 {\n        config {\n            ex:conf {\n                group g2 {\n                    item second {\n                        value two;\n                    }\n                }\n                group g1 {\n                    item first {\n                        value one;\n                    }\n                }\n            }\n        }\n    }\n}\n"
        );
    }

    #[test]
    fn cli_prints_leaf_list_entry_value_once() {
        let provider = OneSchema(schema());
        let modifications = [("/ex:conf/dns[.='8.8.8.8']", OperationTemplate::Merge)]
            .into_iter()
            .map(|(path, operation)| ModificationInstance {
                device: "r1".to_owned(),
                path: DataPath::parse(path).unwrap_or_else(|e| panic!("invalid path : {e}")),
                operation,
                value: Some(DataValue::Chain("8.8.8.8".to_owned())),
                value_origin: None,
                position: None,
            })
            .collect::<Vec<_>>();
        let cli = render_changes(&modifications, FormatModifications::Cli, &provider)
            .unwrap_or_else(|e| panic!("cli leaf-list : {e}"));
        assert!(cli.contains("dns 8.8.8.8;\n"), "{cli}");
        assert!(!cli.contains("8.8.8.8 8.8.8.8"), "{cli}");
    }

    #[test]
    fn cli_path_equal_to_open_prefix_returns_change() {
        let provider = OneSchema(schema_nested_lists());
        let modifications = [
            ("/ex:conf/group[id='g1']/item[name='n1']/value", Some("x")),
            ("/ex:conf/group[id='g1']", None),
        ]
        .into_iter()
        .map(|(path, value)| ModificationInstance {
            device: "r1".to_owned(),
            path: DataPath::parse(path).unwrap_or_else(|e| panic!("invalid path : {e}")),
            operation: OperationTemplate::Deletion,
            value: value.map(|v| DataValue::Chain(v.to_owned())),
            value_origin: None,
            position: None,
        })
        .collect::<Vec<_>>();
        let cli = render_changes(&modifications, FormatModifications::Cli, &provider)
            .unwrap_or_else(|e| panic!("cli prefix : {e}"));
        assert_eq!(
            cli,
            "devices {\n    device r1 {\n        config {\n            ex:conf {\n                group g1 {\n                    item n1 {\n                        - value x;\n                    }\n                }\n            }\n            - ex:group g1;\n        }\n    }\n}\n"
        );
    }

    #[test]
    fn diff_returns_relocation_with_its_position() {
        let schema = schema_list();
        let prior = decoder_xml(&schema, b"<conf xmlns=\"urn:ex\"><item><name>a</name><value>1</value></item><item><name>b</name><value>2</value></item></conf>", &DecodingOptions::default()).unwrap_or_else(|e| panic!("before: {e}"));
        let after = decoder_xml(&schema, b"<conf xmlns=\"urn:ex\"><item><name>b</name><value>2</value></item><item><name>a</name><value>1</value></item></conf>", &DecodingOptions::default()).unwrap_or_else(|e| panic!("after: {e}"));
        let difference = diff(&prior, &after).unwrap_or_else(|e| panic!("diff: {e}"));
        let mut text = String::new();
        render_difference(&difference, &mut text).unwrap_or_else(|e| panic!("render: {e}"));
        assert!(
            text.contains("> /ex:conf/item[name='b'] : dernier -> avant /ex:conf/item[name='a']"),
            "{text}"
        );
    }

    #[test]
    fn xml_escaped_comment_and_hostile_attributes() {
        assert_eq!(escape_comment("a--b\nc\r"), "a- -b c ");
        assert_eq!(escape_attribute("a\nb\rc\td"), "a&#10;b&#13;c&#9;d");
    }

    #[test]
    fn xml_modifications_encode_four_insertion_positions() {
        use crate::template::evaluation::PositionInsertion;
        let schema = OneSchema(schema_list());
        let path =
            DataPath::parse("/ex:conf/item[name='n2']").unwrap_or_else(|e| panic!("path: {e}"));
        let prior =
            DataPath::parse("/ex:conf/item[name='n1']").unwrap_or_else(|e| panic!("path: {e}"));
        let after =
            DataPath::parse("/ex:conf/item[name='n3']").unwrap_or_else(|e| panic!("path: {e}"));
        let positions = [
            PositionInsertion::First,
            PositionInsertion::Last,
            PositionInsertion::Before(
                prior
                    .last_step()
                    .unwrap_or_else(|| panic!("step missing"))
                    .clone(),
            ),
            PositionInsertion::After(
                after
                    .last_step()
                    .unwrap_or_else(|| panic!("step missing"))
                    .clone(),
            ),
        ];
        let expected_all = [
            "<!-- equipement r1 -->\n<edit-config xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><target><running/></target><config><conf xmlns=\"urn:ex\" xmlns:nc=\"urn:ietf:params:xml:ns:netconf:base:1.0\" xmlns:yang=\"urn:ietf:params:xml:ns:yang:1\"><item nc:operation=\"create\" yang:insert=\"first\"><name>n2</name></item></conf></config></edit-config>\n",
            "<!-- equipement r1 -->\n<edit-config xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><target><running/></target><config><conf xmlns=\"urn:ex\" xmlns:nc=\"urn:ietf:params:xml:ns:netconf:base:1.0\" xmlns:yang=\"urn:ietf:params:xml:ns:yang:1\"><item nc:operation=\"create\" yang:insert=\"last\"><name>n2</name></item></conf></config></edit-config>\n",
            "<!-- equipement r1 -->\n<edit-config xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><target><running/></target><config><conf xmlns=\"urn:ex\" xmlns:nc=\"urn:ietf:params:xml:ns:netconf:base:1.0\" xmlns:yang=\"urn:ietf:params:xml:ns:yang:1\"><item nc:operation=\"create\" yang:insert=\"before\" yang:key=\"[name='n1']\"><name>n2</name></item></conf></config></edit-config>\n",
            "<!-- equipement r1 -->\n<edit-config xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><target><running/></target><config><conf xmlns=\"urn:ex\" xmlns:nc=\"urn:ietf:params:xml:ns:netconf:base:1.0\" xmlns:yang=\"urn:ietf:params:xml:ns:yang:1\"><item nc:operation=\"create\" yang:insert=\"after\" yang:key=\"[name='n3']\"><name>n2</name></item></conf></config></edit-config>\n",
        ];
        for (position, expected) in positions.into_iter().zip(expected_all) {
            let modification = ModificationInstance {
                device: "r1".to_owned(),
                path: path.clone(),
                operation: OperationTemplate::Creation,
                value: None,
                value_origin: None,
                position: Some(position),
            };
            let xml = render_changes(&[modification], FormatModifications::Xml, &schema)
                .unwrap_or_else(|e| panic!("encoding d'insertion: {e}"));
            assert_eq!(xml, expected);
        }
        assert_eq!(value_cli(""), "");
    }

    #[test]
    // exigence: NSO-SERVICE-GETMODS-01
    fn format_changes_supported_display_parse_and_empty_group() {
        assert_eq!(FormatModifications::Cli.to_string(), "cli");
        assert_eq!(FormatModifications::Xml.to_string(), "xml");
        assert_eq!(
            "xml".parse::<FormatModifications>(),
            Ok(FormatModifications::Xml)
        );
        assert_eq!(
            render_changes(&[], FormatModifications::Cli, &OneSchema(schema()))
                .ok()
                .as_deref(),
            Some("")
        );
    }

    #[test]
    // exigence: NSO-SERVICE-GETMODS-02
    fn modifications_xml_signaled_absent_schema() {
        let modification = ModificationInstance {
            device: "r2".to_owned(),
            path: DataPath::parse("/ex:conf/mtu").unwrap_or_else(|e| panic!("invalid path : {e}")),
            operation: OperationTemplate::Creation,
            value: Some(DataValue::Uint16(9000)),
            value_origin: None,
            position: None,
        };
        assert!(matches!(
            render_changes(
                &[modification],
                FormatModifications::Xml,
                &OneSchema(schema())
            ),
            Err(ServiceError::AbsentDeviceSchema { device }) if device == "r2"
        ));
    }
}
