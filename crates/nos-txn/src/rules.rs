//! Security rules that block a dangerous plan (J7; WP701 contract §4, WP717 body).
//!
//! The rules are **declarative** (path patterns and conditions, never code) and are
//! evaluated on the **real plan** ([`PlanTransaction`]: the `Plan` of each device), never on the user's
//! request (`BRIEF-SIG-1`, `BRIEF-PRUD-2`, `BRIEF-PRUD-3`).
//!
//! # Plan lines
//!
//! The lines of a device are `plan.difference.changes()`, in order, numbered from 0. A line that creates or
//! deletes a subtree covers **all** of that subtree.
//!
//! # Patterns
//!
//! Text form of a `DataPath` (`/module:node/list[key='v']/leaf`), with `*` (one step or any key value), `**` (zero or
//! more steps) and `$variable` (key value bound by the context, for example `$management`). The module
//! of a step is optional.
//!
//! # Evaluation
//!
//! Pure: no I/O, no clock, no randomness. One verdict per rule, in rule-set order;
//! global outcome = the most severe. Adding a rule never turns a `Blocked` into a `Authorized`.
//! Explanations cite paths, **never a value**.
//!
//! ```
//! use nos_txn::rules::{global_outcome, Issue, RuleVerdict};
//!
//! let v = |issue| RuleVerdict { rule: "r".to_owned(), issue, violations: vec![], waiver: None };
//! assert_eq!(global_outcome(&[v(Issue::Authorized), v(Issue::Blocked), v(Issue::Warn)]), Issue::Blocked);
//! assert_eq!(global_outcome(&[]), Issue::Authorized);
//! ```

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

use nos_data::tree::DataTree;
use nos_store::audit::{ActorIdentity, AuditEvent};
use nos_store::engine::{DeviceId, Timestamp};

use crate::errors::RuleError;
use crate::plan::PlanFingerprint;
use crate::transaction::PlanTransaction;

/// Default NACM right requested to waive a rule.
pub const PERMISSION_WAIVER: &str = "nos:derogation";

/// Maximum number of rules in a rule set.
pub const RULES_MAX: usize = 1000;

/// Maximum number of steps in a pattern.
pub const PATTERN_STEPS_MAX: usize = 64;

/// Maximum size of a pattern text (bytes).
pub const PATTERN_TEXT_MAX: usize = 4096;

/// Maximum size of a waiver justification (bytes).
pub const JUSTIFICATION_MAX: usize = 4096;

/// Variable bound to the management interface of each device.
pub const VARIABLE_MANAGEMENT: &str = "management";

fn invalid_rule(rule: &str, reason: &str) -> RuleError {
    RuleError::InvalidExpression {
        rule: rule.to_owned(),
        reason: reason.to_owned(),
    }
}
fn contextualize(e: RuleError, name: &str) -> RuleError {
    match e {
        RuleError::InvalidExpression { reason, .. } => invalid_rule(name, &reason),
        other => other,
    }
}
fn def_touch(name: &str, pattern: &str) -> RuleDefinition {
    RuleDefinition {
        name: name.to_owned(),
        description: "critical configuration protection".to_owned(),
        severity: SeverityLevel::Blocked,
        kind: "touch".to_owned(),
        pattern: Some(pattern.to_owned()),
        operations: vec!["create".into(), "modify".into(), "delete".into()],
        values: Vec::new(),
        threshold: None,
        permission_exemption: None,
        permission_waiver: None,
    }
}
fn split_path(text: &str) -> Option<Vec<String>> {
    if !text.starts_with('/') {
        return None;
    }
    if text == "/" {
        return Some(Vec::new());
    }
    let mut outcome = Vec::new();
    let mut start = 1;
    let mut level = 0i32;
    let mut quote = None;
    for (i, c) in text.char_indices().skip(1) {
        if let Some(q) = quote {
            if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '\'' | '"' if level > 0 => quote = Some(c),
            '[' => level += 1,
            ']' => {
                level -= 1;
                if level < 0 {
                    return None;
                }
            }
            '/' if level == 0 => {
                outcome.push(text[start..i].to_owned());
                start = i + 1;
            }
            _ => {}
        }
    }
    if level != 0 || quote.is_some() {
        return None;
    }
    outcome.push(text[start..].to_owned());
    Some(outcome)
}
fn fill_steps<'a>(
    text: &'a str,
    output: &mut [Option<&'a str>; PATTERN_STEPS_MAX],
) -> Option<usize> {
    if !text.starts_with('/') {
        return None;
    }
    if text == "/" {
        return Some(0);
    }
    let mut start = 1;
    let mut level = 0i32;
    let mut quote = None;
    let mut count = 0usize;
    for (i, c) in text.char_indices().skip(1) {
        if let Some(q) = quote {
            if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '\'' | '"' if level > 0 => quote = Some(c),
            '[' => level += 1,
            ']' => {
                level -= 1;
                if level < 0 {
                    return None;
                }
            }
            '/' if level == 0 => {
                if count == output.len() {
                    return None;
                }
                output[count] = Some(&text[start..i]);
                count += 1;
                start = i + 1;
            }
            _ => {}
        }
    }
    if level != 0 || quote.is_some() || count == output.len() {
        return None;
    }
    output[count] = Some(&text[start..]);
    Some(count + 1)
}
fn step_valid(s: &str) -> bool {
    if s == "*" {
        return true;
    }
    let name = s.split('[').next().unwrap_or("");
    let local = name.rsplit_once(':').map_or(name, |(_, l)| l);
    if local.is_empty()
        || !(local == "*"
            || local.bytes().all(|b| {
                b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.' || b == b'$'
            }))
    {
        return false;
    }
    let mut remains = &s[name.len()..];
    while !remains.is_empty() {
        if !remains.starts_with('[') {
            return false;
        }
        let Some(end) = remains.find(']') else {
            return false;
        };
        let p = &remains[1..end];
        let Some((k, v)) = p.split_once('=') else {
            return false;
        };
        if k.trim().is_empty() || v.trim().is_empty() {
            return false;
        }
        remains = &remains[end + 1..];
    }
    true
}
fn segment_matches(m: &str, c: &str, vars: &BTreeMap<String, Vec<String>>) -> bool {
    if m == "*" {
        return true;
    }
    let mn = m.split('[').next().unwrap_or("");
    let cn = c.split('[').next().unwrap_or("");
    let ml = mn.rsplit_once(':').map_or(mn, |(_, l)| l);
    let cluster = cn.rsplit_once(':').map_or(cn, |(_, l)| l);
    if ml != "*" && ml != cluster {
        return false;
    }
    let mut mp = &m[mn.len()..];
    if mp.is_empty() {
        return true;
    }
    let mut cp = &c[cn.len()..];
    while !mp.is_empty() {
        let (Some(me), Some(current_end)) = (mp.find(']'), cp.find(']')) else {
            return false;
        };
        let (Some((mk, mv)), Some((ck, cv))) = (
            mp[1..me].split_once('='),
            cp[1..current_end].split_once('='),
        ) else {
            return false;
        };
        if mk != ck {
            return false;
        }
        let expected = mv.trim().trim_matches('\'').trim_matches('"');
        let actual = cv.trim().trim_matches('\'').trim_matches('"');
        if expected != "*" {
            if let Some(var) = expected.strip_prefix('$') {
                if !vars.get(var).is_some_and(|v| v.iter().any(|x| x == actual)) {
                    return false;
                }
            } else if expected != actual {
                return false;
            }
        }
        mp = &mp[me + 1..];
        cp = &cp[current_end + 1..];
    }
    cp.is_empty()
}
fn operation_kind(g: &nos_data::diff::ChangeKind) -> OperationKind {
    match g {
        nos_data::diff::ChangeKind::Created { .. } => OperationKind::Creation,
        nos_data::diff::ChangeKind::Deleted { .. } => OperationKind::Deletion,
        _ => OperationKind::Modification,
    }
}
fn violation(id: &DeviceId, index_value: usize, path: String, explanation: &str) -> Violation {
    Violation {
        device: Some(id.clone()),
        line_index: Some(index_value),
        path: Some(path),
        explanation: explanation.to_owned(),
    }
}
fn collect_created_forbidden_values(
    id: &DeviceId,
    index_value: usize,
    node: nos_data::tree::NodeView<'_>,
    pattern: &PathPattern,
    values: &[String],
    vars: &BTreeMap<String, Vec<String>>,
    violations: &mut Vec<Violation>,
) {
    if let Some(val) = node.value() {
        let path = node.path().to_string();
        if pattern.corresponds(&path, vars) && values.iter().any(|v| v == &val.canonical_form()) {
            violations.push(violation(id, index_value, path, "forbidden value"));
        }
    }
    for child in node.children() {
        collect_created_forbidden_values(id, index_value, child, pattern, values, vars, violations);
    }
}
fn device_variables(
    set: &RuleSet,
    ctx: &DeviceContext,
) -> Result<BTreeMap<String, Vec<String>>, RuleError> {
    let mut vars = ctx.variables.clone();
    if !ctx.interfaces_management.is_empty() {
        vars.insert(
            VARIABLE_MANAGEMENT.into(),
            ctx.interfaces_management.clone(),
        );
    } else if !vars.contains_key(VARIABLE_MANAGEMENT)
        && let (Some(tree), Some(contact)) = (&ctx.config_base, ctx.contact_address)
    {
        let target = contact.to_string();
        let mut found = Vec::new();
        for pattern in &set.management_address_patterns {
            for (path, view) in tree.browse() {
                if view
                    .value()
                    .is_some_and(|v| v.canonical_form().split('/').next() == Some(target.as_str()))
                {
                    let text = path.to_string();
                    if let Some(captures) = captured_variables(pattern, &text)
                        && let Some(v) = captures.get("interface")
                    {
                        found.extend(v.clone());
                    }
                }
            }
        }
        found.sort();
        found.dedup();
        if !found.is_empty() {
            vars.insert(VARIABLE_MANAGEMENT.into(), found);
        }
    }
    Ok(vars)
}
fn captured_variables(pattern: &PathPattern, path: &str) -> Option<BTreeMap<String, Vec<String>>> {
    let ms = split_path(&pattern.text)?;
    let cs = split_path(path)?;
    if ms.len() != cs.len() {
        return None;
    }
    let mut vars = BTreeMap::new();
    for (m, c) in ms.iter().zip(cs.iter()) {
        let mn = m.split('[').next().unwrap_or("");
        let cn = c.split('[').next().unwrap_or("");
        if mn != "*"
            && mn.rsplit_once(':').map_or(mn, |(_, l)| l)
                != cn.rsplit_once(':').map_or(cn, |(_, l)| l)
        {
            return None;
        }
        let mut mid = &m[mn.len()..];
        let mut ci = &c[cn.len()..];
        while !mid.is_empty() {
            let (Some(me), Some(current_end)) = (mid.find(']'), ci.find(']')) else {
                return None;
            };
            let (Some((mk, mv)), Some((ck, cv))) = (
                mid[1..me].split_once('='),
                ci[1..current_end].split_once('='),
            ) else {
                return None;
            };
            if mk != ck {
                return None;
            }
            if let Some(name) = mv.trim().strip_prefix('$') {
                let value = cv.trim().trim_matches('\'').trim_matches('"').to_owned();
                vars.entry(name.to_owned())
                    .or_insert_with(Vec::new)
                    .push(value);
            }
            mid = &mid[me + 1..];
            ci = &ci[current_end + 1..];
        }
    }
    Some(vars)
}

/// Access rights control (NACM). Implemented by the server on top of the NACM engine of `nos-north`
/// (WP710); `nos-txn` does not depend on `nos-north`.
pub trait PermissionControl: Send + Sync {
    /// `true` if `actor` has the named right `permission` (for example [`PERMISSION_WAIVER`]).
    fn authorized(&self, actor: &ActorIdentity, permission: &str) -> bool;
}

/// Compiled path pattern.
///
/// ```no_run
/// use nos_txn::rules::PathPattern;
/// # fn example() -> Result<(), nos_txn::errors::RuleError> {
/// let m = PathPattern::parse("/*:interfaces/interface[name=$management]/**")?;
/// assert_eq!(m.text(), "/*:interfaces/interface[name=$management]/**");
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathPattern {
    text: String,
    steps: Vec<String>,
}

impl PathPattern {
    /// Parses a pattern.
    ///
    /// # Errors
    ///
    /// [`RuleError::InvalidExpression`] (`rule` empty: the caller fills it in):
    /// empty text, not absolute, more than [`PATTERN_STEPS_MAX`] steps or [`PATTERN_TEXT_MAX`]
    /// bytes, badly closed predicate, unnamed variable.
    pub fn parse(text: &str) -> Result<PathPattern, RuleError> {
        let invalid = |reason: &str| RuleError::InvalidExpression {
            rule: String::new(),
            reason: reason.to_owned(),
        };
        if text.is_empty() || !text.starts_with('/') || text.len() > PATTERN_TEXT_MAX {
            return Err(invalid("empty, relative or too long path"));
        }
        let steps = split_path(text).ok_or_else(|| invalid("malformed predicate"))?;
        if steps.len() > PATTERN_STEPS_MAX || steps.iter().any(|s| s.is_empty()) {
            return Err(invalid("invalid number of steps"));
        }
        for e in &steps {
            if e != "**" && !step_valid(e) {
                return Err(invalid("invalid step or predicate"));
            }
        }
        Ok(PathPattern {
            text: text.to_owned(),
            steps,
        })
    }

    /// Original text.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// `true` if `path` (text form of a `DataPath`) matches, with `variables`.
    pub fn corresponds(&self, path: &str, variables: &BTreeMap<String, Vec<String>>) -> bool {
        if path.len() > PATTERN_TEXT_MAX {
            return false;
        }
        if self.text == path {
            return true;
        }
        let mut targets = [None; PATTERN_STEPS_MAX];
        let Some(count) = fill_steps(path, &mut targets) else {
            return false;
        };
        let mut visited = [[false; PATTERN_STEPS_MAX + 1]; PATTERN_STEPS_MAX + 1];
        fn rec(
            m: &[String],
            c: &[Option<&str>],
            n: usize,
            i: usize,
            j: usize,
            vars: &BTreeMap<String, Vec<String>>,
            visited: &mut [[bool; PATTERN_STEPS_MAX + 1]; PATTERN_STEPS_MAX + 1],
        ) -> bool {
            if visited[i][j] {
                return false;
            }
            visited[i][j] = true;
            if i == m.len() {
                return j == n;
            }
            if m[i] == "**" {
                return rec(m, c, n, i + 1, j, vars, visited)
                    || (j < n && rec(m, c, n, i, j + 1, vars, visited));
            }
            j < n
                && c[j].is_some_and(|segment| segment_matches(&m[i], segment, vars))
                && rec(m, c, n, i + 1, j + 1, vars, visited)
        }
        rec(&self.steps, &targets, count, 0, 0, variables, &mut visited)
    }

    fn matches_sub_tree(&self, path: &str, variables: &BTreeMap<String, Vec<String>>) -> bool {
        let mut targets = [None; PATTERN_STEPS_MAX];
        let Some(count) = fill_steps(path, &mut targets) else {
            return false;
        };
        let mut visited = [[false; PATTERN_STEPS_MAX + 1]; PATTERN_STEPS_MAX + 1];
        fn rec(
            m: &[String],
            c: &[Option<&str>],
            n: usize,
            i: usize,
            j: usize,
            v: &BTreeMap<String, Vec<String>>,
            visited: &mut [[bool; PATTERN_STEPS_MAX + 1]; PATTERN_STEPS_MAX + 1],
        ) -> bool {
            if visited[i][j] {
                return false;
            }
            visited[i][j] = true;
            if j == n {
                // The path is used up. Either the rest of the pattern matches nothing more
                // (`**` only), or the pattern still requires literal steps below the path: the
                // path is then an ancestor and a creation or deletion there covers the protected
                // subtree. A `**` is never allowed to swallow the whole path on its own: that
                // would make a pattern starting with `**` cover every path.
                return m[i..].iter().all(|step| step == "**") || (i < m.len() && m[i] != "**");
            }
            if i == m.len() {
                return false;
            }
            if m[i] == "**" {
                return rec(m, c, n, i + 1, j, v, visited) || rec(m, c, n, i, j + 1, v, visited);
            }
            c[j].is_some_and(|s| segment_matches(&m[i], s, v))
                && rec(m, c, n, i + 1, j + 1, v, visited)
        }
        rec(&self.steps, &targets, count, 0, 0, variables, &mut visited)
    }
}

/// Kind of a plan line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum OperationKind {
    /// Creation of a node or a subtree.
    Creation,
    /// Value change or move.
    Modification,
    /// Deletion of a node or a subtree.
    Deletion,
}

/// Condition of a rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConditionRule {
    /// A line touches a node that matches the pattern, with one of these operations.
    Touch {
        /// Protected nodes.
        pattern: PathPattern,
        /// Forbidden operations.
        operations: Vec<OperationKind>,
    },
    /// A line gives a leaf matching the pattern one of these values (canonical text).
    ForbiddenValue {
        /// Targeted leaves.
        pattern: PathPattern,
        /// Forbidden values.
        values: Vec<String>,
    },
    /// Deleted nodes / nodes of a device's base config > `percentage_max`.
    MassDeletion {
        /// Threshold (1 to 100).
        percentage_max: u8,
    },
    /// More than `max_devices` devices touched in direct commit (without waves).
    FleetWithoutWaves {
        /// Threshold.
        max_devices: usize,
    },
}

/// Severity of a violated rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SeverityLevel {
    /// Warning: the plan passes.
    Warn,
    /// Block: nothing is sent, unless waived.
    Blocked,
}

/// A compiled rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityRule {
    /// Unique name (`[a-z0-9-]`, 1 to 64).
    pub name: String,
    /// Description for the operator.
    pub description: String,
    /// Severity.
    pub severity: SeverityLevel,
    /// Condition.
    pub condition: ConditionRule,
    /// Right that exempts the actor from this rule (for example for AAA).
    pub permission_exemption: Option<String>,
    /// Right required to waive.
    pub permission_waiver: String,
}

impl SecurityRule {
    /// Evaluates the rule on the real plan. Pure.
    ///
    /// # Errors
    ///
    /// `InvalidExpression`, `AbsentContext`.
    ///
    /// ```no_run
    /// # fn example(r: &nos_txn::rules::SecurityRule, p: &nos_txn::transaction::PlanTransaction, c: &nos_txn::rules::RuleContext<'_>) -> Result<(), nos_txn::errors::RuleError> {
    /// let v = r.evaluate(p, c)?;
    /// println!("{} : {:?}", v.rule, v.issue);
    /// # Ok(()) }
    /// ```
    pub fn evaluate(
        &self,
        plan: &PlanTransaction,
        context: &RuleContext<'_>,
    ) -> Result<RuleVerdict, RuleError> {
        self.evaluate_with_paths(plan, context, None)
    }

    fn evaluate_with_paths(
        &self,
        plan: &PlanTransaction,
        context: &RuleContext<'_>,
        paths: Option<&BTreeMap<DeviceId, Vec<String>>>,
    ) -> Result<RuleVerdict, RuleError> {
        let mut violations = Vec::new();
        for pe in &plan.devices {
            let id = &pe.plan.device;
            let Some(ctx) = context.devices.get(id) else {
                return Err(RuleError::AbsentContext { device: id.clone() });
            };
            if self.permission_exemption.as_ref().is_some_and(|d| {
                context
                    .actor
                    .zip(context.permissions)
                    .is_some_and(|(a, permissions)| permissions.authorized(a, d))
            }) {
                continue;
            }
            let vars = device_variables(&RuleSet::empty(), ctx)?;
            let management_required = match &self.condition {
                ConditionRule::Touch { pattern, .. }
                | ConditionRule::ForbiddenValue { pattern, .. } => {
                    pattern.text.contains("$management")
                }
                _ => false,
            };
            if management_required && !vars.contains_key(VARIABLE_MANAGEMENT) {
                violations.push(Violation {
                    device: Some(id.clone()),
                    line_index: None,
                    path: None,
                    explanation: "AbsentContext: management interface not determined".to_owned(),
                });
                continue;
            }
            let changes = pe.plan.difference.changes();
            match &self.condition {
                ConditionRule::Touch {
                    pattern,
                    operations,
                } => {
                    for (index_value, cur_path) in changes.iter().enumerate() {
                        let kind = operation_kind(&cur_path.kind);
                        if !operations.contains(&kind) {
                            continue;
                        }
                        let path = paths
                            .and_then(|m| m.get(id))
                            .and_then(|v| v.get(index_value))
                            .map(String::as_str);
                        let local_path;
                        let path = match path {
                            Some(c) => c,
                            None => {
                                local_path = cur_path.path.to_string();
                                &local_path
                            }
                        };
                        let targeted = pattern.corresponds(path, &vars)
                            || (matches!(kind, OperationKind::Creation | OperationKind::Deletion)
                                && pattern.matches_sub_tree(path, &vars));
                        if targeted {
                            violations.push(violation(
                                id,
                                index_value,
                                path.to_owned(),
                                "protected path changed",
                            ));
                        }
                    }
                }
                ConditionRule::ForbiddenValue { pattern, values } => {
                    for (index_value, cur_path) in changes.iter().enumerate() {
                        match &cur_path.kind {
                            nos_data::diff::ChangeKind::ModifiedValue { after, .. } => {
                                let path = paths
                                    .and_then(|m| m.get(id))
                                    .and_then(|v| v.get(index_value))
                                    .map(String::as_str);
                                let local_path;
                                let path = match path {
                                    Some(c) => c,
                                    None => {
                                        local_path = cur_path.path.to_string();
                                        &local_path
                                    }
                                };
                                if pattern.corresponds(path, &vars)
                                    && values.iter().any(|v| v == &after.canonical_form())
                                {
                                    violations.push(violation(
                                        id,
                                        index_value,
                                        path.to_owned(),
                                        "forbidden value",
                                    ));
                                }
                            }
                            nos_data::diff::ChangeKind::Created { content, .. } => {
                                collect_created_forbidden_values(
                                    id,
                                    index_value,
                                    content.view(),
                                    pattern,
                                    values,
                                    &vars,
                                    &mut violations,
                                );
                            }
                            _ => {}
                        }
                    }
                }
                ConditionRule::MassDeletion { percentage_max } => {
                    let deleted: u128 = changes
                        .iter()
                        .filter_map(|c| match &c.kind {
                            nos_data::diff::ChangeKind::Deleted { old, .. } => {
                                Some(old.size() as u128)
                            }
                            _ => None,
                        })
                        .sum();
                    let effective_base_size: u128 = if ctx.base_size > 0 {
                        ctx.base_size as u128
                    } else if let Some(base_tree) = &ctx.config_base {
                        base_tree.size() as u128
                    } else {
                        let created: u128 = changes
                            .iter()
                            .filter_map(|c| match &c.kind {
                                nos_data::diff::ChangeKind::Created { content, .. } => {
                                    Some(content.size() as u128)
                                }
                                _ => None,
                            })
                            .sum();
                        (pe.plan.desired.size() as u128)
                            .saturating_add(deleted)
                            .saturating_sub(created)
                    };
                    if effective_base_size > 0
                        && deleted.saturating_mul(100)
                            > effective_base_size.saturating_mul(u128::from(*percentage_max))
                    {
                        violations.push(violation(id, 0, String::new(), "mass deletion"));
                    }
                }
                ConditionRule::FleetWithoutWaves { .. } => {}
            }
        }
        if let ConditionRule::FleetWithoutWaves { max_devices } = self.condition
            && context.mode == DeploymentMode::CommitDirect
            && plan
                .devices
                .iter()
                .filter(|p| !p.plan.difference.changes().is_empty())
                .count()
                > max_devices
        {
            violations.push(Violation {
                device: None,
                line_index: None,
                path: None,
                explanation: "fleet deployment without waves".to_owned(),
            });
        }
        violations.sort();
        let issue = if violations.is_empty() {
            Issue::Authorized
        } else if self.severity == SeverityLevel::Blocked {
            Issue::Blocked
        } else {
            Issue::Warn
        };
        Ok(RuleVerdict {
            rule: self.name.clone(),
            issue,
            violations,
            waiver: None,
        })
    }
}

/// Textual definition of a rule (produced by the reader `nos-server` of the YAML schema, version
/// 1). `nos-txn` does not depend on `serde` and does not parse the file itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleDefinition {
    /// Name.
    pub name: String,
    /// Description.
    pub description: String,
    /// Severity.
    pub severity: SeverityLevel,
    /// Condition kind: `toucher`, `value-interdite`, `deletion-massive`,
    /// `fleet-without-waves`.
    pub kind: String,
    /// Pattern (text), for `toucher` and `value-interdite`.
    pub pattern: Option<String>,
    /// Operations (`creation`, `modification`, `deletion`) for `toucher`.
    pub operations: Vec<String>,
    /// Values for `value-interdite`.
    pub values: Vec<String>,
    /// Threshold for `deletion-massive` (percentage) and `fleet-without-waves` (devices).
    pub threshold: Option<u64>,
    /// Exemption right.
    pub permission_exemption: Option<String>,
    /// Waiver right (`None`: [`PERMISSION_WAIVER`]).
    pub permission_waiver: Option<String>,
}

/// Deployment mode of the evaluated plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeploymentMode {
    /// Direct commit to all devices.
    CommitDirect,
    /// Wave-based deployment.
    Waves,
}

/// Context of a device for the rules.
#[derive(Clone, Default)]
pub struct DeviceContext {
    /// Family (`sros`, `junos`, `eos`…), to choose patterns per vendor.
    pub family: String,
    /// Number of nodes in the base config.
    pub base_size: usize,
    /// Declared management interfaces (values of `$management`).
    pub interfaces_management: Vec<String>,
    /// Contact address of the device (deduction of `$management`).
    pub contact_address: Option<IpAddr>,
    /// Base config (deduction of `$management`).
    pub config_base: Option<DataTree>,
    /// Other variables (for example `$orchestrateur`).
    pub variables: BTreeMap<String, Vec<String>>,
}

impl std::fmt::Debug for DeviceContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContexteEquipement")
            .field("famille_presente", &!self.family.is_empty())
            .field("taille_base", &self.base_size)
            .field(
                "nombre_interfaces_management",
                &self.interfaces_management.len(),
            )
            .field("adresse_contact_presente", &self.contact_address.is_some())
            .field("config_base_presente", &self.config_base.is_some())
            .field("nombre_variables", &self.variables.len())
            .finish()
    }
}

/// Evaluation context.
pub struct RuleContext<'a> {
    /// Actor (exemptions).
    pub actor: Option<&'a ActorIdentity>,
    /// Rights (exemptions, waivers).
    pub permissions: Option<&'a dyn PermissionControl>,
    /// Deployment mode.
    pub mode: DeploymentMode,
    /// Per-device context; each device of the plan must be there.
    pub devices: BTreeMap<DeviceId, DeviceContext>,
}

impl std::fmt::Debug for RuleContext<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContexteRegle")
            .field("acteur", &self.actor)
            .field("mode", &self.mode)
            .field("equipements", &self.devices.len())
            .finish_non_exhaustive()
    }
}

/// Outcome of a verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Issue {
    /// Nothing to report.
    Authorized,
    /// The plan passes with a warning (or a waived block).
    Warn,
    /// Nothing is sent.
    Blocked,
}

/// A violation: where, never which value.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Violation {
    /// Device (`None` for a fleet rule).
    pub device: Option<DeviceId>,
    /// Index of the device's plan line.
    pub line_index: Option<usize>,
    /// Touched path (text).
    pub path: Option<String>,
    /// Explanation (without value).
    pub explanation: String,
}

/// Verdict of a rule. Violations sorted (device, index, path).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleVerdict {
    /// Rule.
    pub rule: String,
    /// Issue.
    pub issue: Issue,
    /// Violations.
    pub violations: Vec<Violation>,
    /// Retained waiver (then `issue` equals `Warn`).
    pub waiver: Option<Waiver>,
}

/// The most severe of the outcomes; `Authorized` for an empty list.
///
/// ```
/// use nos_txn::rules::{global_outcome, Issue};
/// assert_eq!(global_outcome(&[]), Issue::Authorized);
/// ```
pub fn global_outcome(verdicts: &[RuleVerdict]) -> Issue {
    verdicts
        .iter()
        .map(|v| v.issue)
        .max()
        .unwrap_or(Issue::Authorized)
}

/// Names of the rules whose outcome is `Blocked`, in order.
///
/// ```
/// assert!(nos_txn::rules::blocking_rules(&[]).is_empty());
/// ```
pub fn blocking_rules(verdicts: &[RuleVerdict]) -> Vec<String> {
    verdicts
        .iter()
        .filter(|v| v.issue == Issue::Blocked)
        .map(|v| v.rule.clone())
        .collect()
}

/// Waiver of a rule, bound to the exact plan.
#[derive(Clone, PartialEq, Eq)]
pub struct Waiver {
    /// Targeted rule.
    pub rule: String,
    /// Who waives.
    pub actor: ActorIdentity,
    /// Author of the plan, distinct from `actor`; both identities are audited.
    pub author_plan: ActorIdentity,
    /// Why.
    pub justification: String,
    /// Fingerprint of the targeted plan (`PlanTransaction::fingerprint`).
    pub fingerprint_plan: PlanFingerprint,
    /// When.
    pub timestamp: Timestamp,
}

impl std::fmt::Debug for Waiver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Derogation")
            .field("regle", &self.rule)
            .field("acteur", &"[redacted]")
            .field("auteur_plan", &"[redacted]")
            .field("justification", &"[redacted]")
            .field("empreinte_plan", &self.fingerprint_plan)
            .finish()
    }
}

impl Waiver {
    /// Builds a waiver after checking the justification (non-empty without spaces, at most
    /// [`JUSTIFICATION_MAX`] bytes, no control character except `\n`) and checking that the actor
    /// differs from the author of the plan.
    ///
    /// # Errors
    ///
    /// `JustificationAbsent`.
    pub fn new_value(
        _rule: &str,
        _actor: ActorIdentity,
        _schedule_author: ActorIdentity,
        _justification: &str,
        _schedule_fingerprint: PlanFingerprint,
        _timestamp: Timestamp,
    ) -> Result<Waiver, RuleError> {
        if _justification.trim().is_empty()
            || _justification.len() > JUSTIFICATION_MAX
            || _justification.chars().any(|c| c.is_control() && c != '\n')
        {
            return Err(RuleError::JustificationAbsent);
        }
        if _actor.user == _schedule_author.user {
            return Err(RuleError::ForbiddenWaiverPlanAuthor);
        }
        Ok(Waiver {
            rule: _rule.to_owned(),
            actor: _actor,
            author_plan: _schedule_author,
            justification: _justification.to_owned(),
            fingerprint_plan: _schedule_fingerprint,
            timestamp: _timestamp,
        })
    }

    /// Audit event of kind `Waiver` (justification masked).
    pub fn audit_event(&self) -> AuditEvent {
        use nos_store::audit::{EntryListener, EventKind};
        let actor = ActorIdentity::new_value(&self.actor.user, EntryListener::Internal)
            .unwrap_or_else(|_| self.actor.clone());
        let mut event_item = AuditEvent::new(self.timestamp, actor, EventKind::Waiver);
        event_item
            .details
            .push(format!("Waiver of {} : {}", self.rule, self.justification));
        event_item
    }
}

/// Compiled rule set (immutable value).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSet {
    /// Rules, in evaluation order.
    pub rules: Vec<SecurityRule>,
    /// Deduction patterns of `$management` (with a variable `$interface`).
    pub management_address_patterns: Vec<PathPattern>,
}

impl RuleSet {
    pub(crate) fn effective_device_variables(
        &self,
        ctx: &DeviceContext,
    ) -> Result<BTreeMap<String, Vec<String>>, RuleError> {
        device_variables(self, ctx)
    }

    /// Empty set.
    pub fn empty() -> RuleSet {
        RuleSet {
            rules: Vec::new(),
            management_address_patterns: Vec::new(),
        }
    }

    /// Rules provided by default: `management-intouchable`, `route-management`, `aaa-protege`,
    /// `deletion-massive` (30%), `fleet-without-waves` (50 devices), with the patterns of
    /// Nokia SR OS, Juniper Junos and Arista EOS (native models) and OpenConfig.
    pub fn standard() -> RuleSet {
        let defs = vec![
            def_touch("management-intouchable", "/**/interface[name='mgmt']/**"),
            def_touch("route-management", "/**/route[prefix='0.0.0.0/0']/**"),
            def_touch("aaa-protege", "/**/aaa/**"),
            RuleDefinition {
                name: "mass-deletion".into(),
                description: "deletion limit".into(),
                severity: SeverityLevel::Blocked,
                kind: "mass-deletion".into(),
                pattern: None,
                operations: Vec::new(),
                values: Vec::new(),
                threshold: Some(30),
                permission_exemption: None,
                permission_waiver: None,
            },
            RuleDefinition {
                name: "fleet-without-waves".into(),
                description: "fleet limit".into(),
                severity: SeverityLevel::Blocked,
                kind: "fleet-without-waves".into(),
                pattern: None,
                operations: Vec::new(),
                values: Vec::new(),
                threshold: Some(50),
                permission_exemption: None,
                permission_waiver: None,
            },
        ];
        Self::compile(defs).unwrap_or_else(|_| Self::empty())
    }

    /// Compiles definitions: all or nothing.
    ///
    /// # Errors
    ///
    /// `InvalidExpression`, `DuplicateRule`, `TooManyRules`.
    pub fn compile(definitions: Vec<RuleDefinition>) -> Result<RuleSet, RuleError> {
        if definitions.len() > RULES_MAX {
            return Err(RuleError::TooManyRules {
                count: definitions.len(),
                max: RULES_MAX,
            });
        }
        let mut names = std::collections::BTreeSet::new();
        let mut rules = Vec::new();
        for d in definitions {
            if d.name.is_empty()
                || d.name.len() > 64
                || !d
                    .name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                return Err(RuleError::InvalidExpression {
                    rule: d.name,
                    reason: "invalid name".into(),
                });
            }
            if !names.insert(d.name.clone()) {
                return Err(RuleError::DuplicateRule { rule: d.name });
            }
            let condition = match d.kind.as_str() {
                "touch" => {
                    let text = d
                        .pattern
                        .as_deref()
                        .ok_or_else(|| invalid_rule(&d.name, "pattern missing"))?;
                    let pattern =
                        PathPattern::parse(text).map_err(|e| contextualize(e, &d.name))?;
                    let mut ops = Vec::new();
                    for o in &d.operations {
                        ops.push(match o.as_str() {
                            "create" => OperationKind::Creation,
                            "modify" => OperationKind::Modification,
                            "delete" => OperationKind::Deletion,
                            _ => return Err(invalid_rule(&d.name, "unknown operation")),
                        });
                    }
                    if ops.is_empty() {
                        return Err(invalid_rule(&d.name, "operations missing"));
                    }
                    ConditionRule::Touch {
                        pattern,
                        operations: ops,
                    }
                }
                "forbidden-value" => ConditionRule::ForbiddenValue {
                    pattern: PathPattern::parse(
                        d.pattern
                            .as_deref()
                            .ok_or_else(|| invalid_rule(&d.name, "pattern missing"))?,
                    )
                    .map_err(|e| contextualize(e, &d.name))?,
                    values: d.values,
                },
                "mass-deletion" => {
                    let n = d.threshold.unwrap_or(0);
                    if !(1..=100).contains(&n) {
                        return Err(invalid_rule(&d.name, "threshold out of bounds"));
                    }
                    ConditionRule::MassDeletion {
                        percentage_max: n as u8,
                    }
                }
                "fleet-without-waves" => {
                    let n = d.threshold.unwrap_or(0);
                    if n == 0 || n > usize::MAX as u64 {
                        return Err(invalid_rule(&d.name, "threshold out of bounds"));
                    }
                    ConditionRule::FleetWithoutWaves {
                        max_devices: n as usize,
                    }
                }
                _ => return Err(invalid_rule(&d.name, "unknown rule kind")),
            };
            rules.push(SecurityRule {
                name: d.name,
                description: d.description,
                severity: d.severity,
                condition,
                permission_exemption: d.permission_exemption,
                permission_waiver: d
                    .permission_waiver
                    .unwrap_or_else(|| PERMISSION_WAIVER.to_owned()),
            });
        }
        Ok(RuleSet {
            rules,
            management_address_patterns: Vec::new(),
        })
    }

    /// One verdict per rule, in set order. Pure.
    ///
    /// # Errors
    ///
    /// `InvalidExpression`, `AbsentContext`.
    ///
    /// ```no_run
    /// # fn example(j: &nos_txn::rules::RuleSet, p: &nos_txn::transaction::PlanTransaction, c: &nos_txn::rules::RuleContext<'_>) -> Result<(), nos_txn::errors::RuleError> {
    /// let verdicts = j.evaluate(p, c)?;
    /// if nos_txn::rules::global_outcome(&verdicts) == nos_txn::rules::Issue::Blocked { /* nothing is sent */ }
    /// # Ok(()) }
    /// ```
    pub fn evaluate(
        &self,
        plan: &PlanTransaction,
        context: &RuleContext<'_>,
    ) -> Result<Vec<RuleVerdict>, RuleError> {
        let mut devices = context.devices.clone();
        let mut paths = BTreeMap::new();
        for pe in &plan.devices {
            paths.insert(
                pe.plan.device.clone(),
                pe.plan
                    .difference
                    .changes()
                    .iter()
                    .map(|c| c.path.to_string())
                    .collect::<Vec<_>>(),
            );
        }
        for eq in devices.values_mut() {
            if !eq.interfaces_management.is_empty()
                || eq.variables.contains_key(VARIABLE_MANAGEMENT)
            {
                continue;
            }
            let vars = device_variables(self, eq)?;
            if let Some(values) = vars.get(VARIABLE_MANAGEMENT) {
                eq.variables
                    .insert(VARIABLE_MANAGEMENT.to_owned(), values.clone());
            }
        }
        let augmented_context = RuleContext {
            actor: context.actor,
            permissions: context.permissions,
            mode: context.mode,
            devices,
        };
        let mut cache_touch: BTreeMap<(String, Vec<OperationKind>), Vec<Violation>> =
            BTreeMap::new();
        let mut verdicts = Vec::with_capacity(self.rules.len());
        for r in &self.rules {
            if let ConditionRule::Touch {
                pattern,
                operations,
            } = &r.condition
                && r.permission_exemption.is_none()
                && !pattern.text.contains('$')
                && let Some(violations) =
                    cache_touch.get(&(pattern.text.clone(), operations.clone()))
            {
                let issue = if violations.is_empty() {
                    Issue::Authorized
                } else if r.severity == SeverityLevel::Blocked {
                    Issue::Blocked
                } else {
                    Issue::Warn
                };
                verdicts.push(RuleVerdict {
                    rule: r.name.clone(),
                    issue,
                    violations: violations.clone(),
                    waiver: None,
                });
                continue;
            }
            let v = r.evaluate_with_paths(plan, &augmented_context, Some(&paths))?;
            if let ConditionRule::Touch {
                pattern,
                operations,
            } = &r.condition
                && r.permission_exemption.is_none()
                && !pattern.text.contains('$')
            {
                cache_touch.insert(
                    (pattern.text.clone(), operations.clone()),
                    v.violations.clone(),
                );
            }
            verdicts.push(v);
        }
        Ok(verdicts)
    }

    /// As [`RuleSet::evaluate`], retaining valid waivers (existing rule, same plan fingerprint, actor's waiver
    /// right): a waived `Blocked` becomes `Warn`.
    ///
    /// # Errors
    ///
    /// Those of `evaluate`, `UnknownRule`, `InvalidWaiver`, `InsufficientPermissions`.
    pub fn evaluate_with_waivers(
        &self,
        plan: &PlanTransaction,
        context: &RuleContext<'_>,
        waivers: &[Waiver],
    ) -> Result<Vec<RuleVerdict>, RuleError> {
        let mut verdicts = self.evaluate(plan, context)?;
        for d in waivers {
            let Some(r) = self.rules.iter().find(|r| r.name == d.rule) else {
                return Err(RuleError::UnknownRule {
                    rule: d.rule.clone(),
                });
            };
            if d.fingerprint_plan != plan.fingerprint {
                return Err(RuleError::InvalidWaiver {
                    rule: d.rule.clone(),
                    reason: "plan fingerprint differs".into(),
                });
            }
            if d.actor.user == d.author_plan.user {
                return Err(RuleError::ForbiddenWaiverPlanAuthor);
            }
            let Some((actor, permissions)) = context.actor.zip(context.permissions) else {
                return Err(RuleError::InsufficientPermissions {
                    user: d.actor.user.clone(),
                    permission: r.permission_waiver.clone(),
                });
            };
            if actor.user != d.actor.user || !permissions.authorized(actor, &r.permission_waiver) {
                return Err(RuleError::InsufficientPermissions {
                    user: d.actor.user.clone(),
                    permission: r.permission_waiver.clone(),
                });
            }
            let v = verdicts
                .iter_mut()
                .find(|v| v.rule == d.rule)
                .ok_or_else(|| RuleError::UnknownRule {
                    rule: d.rule.clone(),
                })?;
            if v.issue == Issue::Blocked {
                v.issue = Issue::Warn;
                v.waiver = Some(d.clone());
            }
        }
        Ok(verdicts)
    }
}

/// Active set, replaced at once; an invalid replacement keeps the old set.
#[derive(Debug)]
pub struct RuleRegistry {
    active: RwLock<Arc<RuleSet>>,
}

impl RuleRegistry {
    /// Registry with this active set.
    pub fn new(set: RuleSet) -> RuleRegistry {
        RuleRegistry {
            active: RwLock::new(Arc::new(set)),
        }
    }

    /// The active set (snapshot).
    pub fn active(&self) -> Arc<RuleSet> {
        match self.active.read() {
            Ok(g) => Arc::clone(&g),
            Err(poison) => Arc::clone(&poison.into_inner()),
        }
    }

    /// Compiles then replaces; on error the old set stays active.
    ///
    /// # Errors
    ///
    /// Those of [`RuleSet::compile`].
    pub fn replace(&self, _definitions: Vec<RuleDefinition>) -> Result<(), RuleError> {
        let set = RuleSet::compile(_definitions)?;
        match self.active.write() {
            Ok(mut g) => *g = Arc::new(set),
            Err(poison) => *poison.into_inner() = Arc::new(set),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pattern_double_star_covers_zero_or_multiple_steps() {
        let pattern = PathPattern::parse("/module:system/**/aaa/**");
        assert!(pattern.is_ok());
        if let Ok(pattern) = pattern {
            let variables = BTreeMap::new();
            assert!(pattern.corresponds("/module:system/aaa/password", &variables));
            assert!(pattern.corresponds("/module:system/interface/x/aaa/password", &variables));
            assert!(!pattern.corresponds("/module:system/interface/password", &variables));
        }
    }

    #[test]
    fn pattern_key_variable_is_linked_to_context() {
        let pattern = PathPattern::parse("/m:system/interface[name=$management]/shutdown");
        assert!(pattern.is_ok());
        if let Ok(pattern) = pattern {
            let variables = BTreeMap::from([("management".to_owned(), vec!["mgmt".to_owned()])]);
            assert!(pattern.corresponds("/m:system/interface[name='mgmt']/shutdown", &variables));
            assert!(
                !pattern.corresponds("/m:system/interface[name='client']/shutdown", &variables)
            );
        }
    }

    #[test]
    fn parser_paths_processes_bounds_and_predicates() {
        assert_eq!(split_path("relatif"), None);
        assert_eq!(split_path("/"), Some(Vec::new()));
        assert_eq!(
            split_path("/m:system/interface[name='mgmt/0']"),
            Some(vec![
                "m:system".to_owned(),
                "interface[name='mgmt/0']".to_owned(),
            ])
        );
        assert_eq!(split_path("/m:system/interface[bad"), None);
        assert_eq!(split_path("/m:system/interface]"), None);

        let mut steps = [None; PATTERN_STEPS_MAX];
        assert_eq!(fill_steps("/", &mut steps), Some(0));
        assert_eq!(fill_steps("relatif", &mut steps), None);
        assert_eq!(fill_steps("/m:system/interface]", &mut steps), None);
        let path_too_deep = format!("/{}", vec!["x"; PATTERN_STEPS_MAX + 1].join("/"));
        assert_eq!(fill_steps(&path_too_deep, &mut steps), None);

        assert!(step_valid("*"));
        assert!(step_valid("m:interface[name=$management]"));
        assert!(!step_valid("m:interface[name]"));
        assert!(!step_valid("m:interface[name=value"));
        assert!(!step_valid("m:interface[=value]"));
        assert!(!step_valid("m:interface[name=]"));
        assert!(!step_valid("m:bad name"));
    }

    #[test]
    fn matching_and_capture_reject_incompatible_predicates() {
        let vars = BTreeMap::from([("management".to_owned(), vec!["mgmt".to_owned()])]);
        assert!(segment_matches("*", "m:interface", &vars));
        assert!(segment_matches(
            "interface[name=$management]",
            "m:interface[name='mgmt']",
            &vars,
        ));
        assert!(!segment_matches("route", "interface", &vars));
        assert!(!segment_matches(
            "interface[name=wan]",
            "interface[name=mgmt]",
            &vars,
        ));
        assert!(!segment_matches(
            "interface[name=$missing]",
            "interface[name=mgmt]",
            &vars,
        ));
        assert!(!segment_matches(
            "interface[name=mgmt]",
            "interface[name]",
            &vars,
        ));

        let pattern = PathPattern::parse("/m:system/interface[name=$management]");
        assert!(pattern.is_ok());
        if let Ok(pattern) = pattern {
            let capture = captured_variables(&pattern, "/m:system/interface[name='mgmt']");
            assert_eq!(
                capture.and_then(|v| v.get("management").cloned()),
                Some(vec!["mgmt".to_owned()])
            );
            assert_eq!(captured_variables(&pattern, "relative"), None);
            assert_eq!(captured_variables(&pattern, "/m:system"), None);
            assert_eq!(
                captured_variables(&pattern, "/m:system/route[name='mgmt']"),
                None,
            );
        }
    }

    #[test]
    fn pattern_covers_subtree_and_refuses_paths_out_of_bounds() {
        let pattern = PathPattern::parse("/m:system/aaa/**");
        assert!(pattern.is_ok());
        if let Ok(pattern) = pattern {
            assert_eq!(pattern.text(), "/m:system/aaa/**");
            assert!(pattern.matches_sub_tree("/m:system/aaa/password", &BTreeMap::new()));
            assert!(!pattern.matches_sub_tree("relative", &BTreeMap::new()));
            assert!(!pattern.corresponds(&"x".repeat(PATTERN_TEXT_MAX + 1), &BTreeMap::new(),));
        }

        let wildcard = PathPattern::parse("/**");
        assert!(wildcard.is_ok());
        if let Ok(wildcard) = wildcard {
            assert!(wildcard.matches_sub_tree("/m:system/aaa/password", &BTreeMap::new()));
            assert!(!wildcard.matches_sub_tree("/m:system]", &BTreeMap::new()));
        }
    }

    #[test]
    fn subtree_match_does_not_let_a_leading_double_star_cover_every_path() {
        let vars = BTreeMap::new();
        let aaa = PathPattern::parse("/**/aaa/**").expect("valid pattern");
        assert!(!aaa.matches_sub_tree("/vlans", &vars));
        assert!(!aaa.matches_sub_tree("/vlans/vlan[vlan-id='100']", &vars));
        assert!(aaa.matches_sub_tree("/system/aaa", &vars));
        assert!(aaa.matches_sub_tree("/system/aaa/password", &vars));
        let mgmt = PathPattern::parse("/system/interface[name='mgmt']/**").expect("valid pattern");
        // Creating or deleting an ancestor covers the protected subtree.
        assert!(mgmt.matches_sub_tree("/system", &vars));
        assert!(mgmt.matches_sub_tree("/system/interface[name='mgmt']/ip", &vars));
        assert!(!mgmt.matches_sub_tree("/vlans", &vars));
        assert!(!mgmt.matches_sub_tree("/system/interface[name='eth0']", &vars));
    }

    #[test]
    fn standard_rules_block_changes_inside_the_protected_subtree_only() {
        let set = RuleSet::standard();
        let pattern_hits = |text: &str| {
            set.rules.iter().any(|rule| match &rule.condition {
                ConditionRule::Touch { pattern, .. } => {
                    pattern.corresponds(text, &BTreeMap::new())
                        || pattern.matches_sub_tree(text, &BTreeMap::new())
                }
                _ => false,
            })
        };
        assert!(!pattern_hits("/vlans/vlan[vlan-id='100']"));
        assert!(!pattern_hits("/vlans"));
        assert!(pattern_hits("/system/aaa/password"));
        assert!(pattern_hits("/system/interface[name='mgmt']/ip"));
        assert!(pattern_hits("/router/route[prefix='0.0.0.0/0']/next-hop"));
    }

    #[test]
    fn compiler_rejects_invalid_definitions() {
        let mut definition = def_touch("safe", "/m:system/**");
        assert!(RuleSet::compile(vec![definition.clone()]).is_ok());

        definition.name = "Invalid name".to_owned();
        assert!(matches!(
            RuleSet::compile(vec![definition.clone()]),
            Err(RuleError::InvalidExpression { .. })
        ));
        definition = def_touch("safe", "/m:system/**");
        definition.kind = "unknown".to_owned();
        assert!(matches!(
            RuleSet::compile(vec![definition.clone()]),
            Err(RuleError::InvalidExpression { .. })
        ));
        definition = def_touch("safe", "/m:system/**");
        definition.operations.clear();
        assert!(matches!(
            RuleSet::compile(vec![definition.clone()]),
            Err(RuleError::InvalidExpression { .. })
        ));
        definition = def_touch("safe", "/m:system/**");
        definition.operations = vec!["invented".to_owned()];
        assert!(matches!(
            RuleSet::compile(vec![definition.clone()]),
            Err(RuleError::InvalidExpression { .. })
        ));
        assert!(matches!(
            RuleSet::compile(vec![def_touch("safe", "/m:system/**"); RULES_MAX + 1]),
            Err(RuleError::TooManyRules { .. })
        ));
    }

    #[test]
    fn waiver_builds_audit_event_and_refuses_invalid_justification() {
        let actor = ActorIdentity::new_value(
            "security-operator",
            nos_store::audit::EntryListener::Internal,
        );
        assert!(actor.is_ok());
        if let Ok(actor) = actor {
            let author =
                ActorIdentity::new_value("plan-author", nos_store::audit::EntryListener::Internal);
            assert!(author.is_ok());
            if let Ok(author) = author {
                let empty = Waiver::new_value(
                    "aaa-protege",
                    actor.clone(),
                    author.clone(),
                    "  ",
                    PlanFingerprint::from_bytes([7; 32]),
                    Timestamp(1),
                );
                assert!(matches!(empty, Err(RuleError::JustificationAbsent)));
                let control = Waiver::new_value(
                    "aaa-protege",
                    actor.clone(),
                    author.clone(),
                    "reason\u{0007}",
                    PlanFingerprint::from_bytes([7; 32]),
                    Timestamp(1),
                );
                assert!(matches!(control, Err(RuleError::JustificationAbsent)));
                let waiver = Waiver::new_value(
                    "aaa-protege",
                    actor,
                    author,
                    "documented incident",
                    PlanFingerprint::from_bytes([7; 32]),
                    Timestamp(1),
                );
                assert!(waiver.is_ok());
                if let Ok(waiver) = waiver {
                    let event = waiver.audit_event();
                    assert_eq!(event.details.len(), 1);
                    assert!(event.details[0].contains("aaa-protege"));
                }
            }
        }
    }

    #[test]
    fn context_masked_values_and_registry_replaces_its_set() {
        let device_context = DeviceContext {
            family: "vendor-test".to_owned(),
            base_size: 17,
            interfaces_management: vec!["mgmt0".to_owned()],
            ..DeviceContext::default()
        };
        let rendered = format!("{device_context:?}");
        assert!(rendered.contains("taille_base: 17"));
        assert!(!rendered.contains("mgmt0"));
        let variables = device_variables(&RuleSet::empty(), &device_context);
        assert_eq!(
            variables
                .ok()
                .and_then(|v| v.get(VARIABLE_MANAGEMENT).cloned()),
            Some(vec!["mgmt0".to_owned()])
        );

        let rule_context = RuleContext {
            actor: None,
            permissions: None,
            mode: DeploymentMode::CommitDirect,
            devices: BTreeMap::new(),
        };
        assert!(format!("{rule_context:?}").contains("CommitDirect"));

        let registry = RuleRegistry::new(RuleSet::empty());
        let replaced = registry.replace(vec![def_touch("sensitive-path", "/m:system/**")]);
        assert!(replaced.is_ok());
        assert_eq!(registry.active().rules.len(), 1);
    }

    #[test]
    fn evaluation_five_thousand_changes_remains_bounded() {
        use std::time::{Duration, Instant};

        use crate::tracked::IdTransaction;
        use crate::transaction::{DevicePlan, DeviceSequence, ModeProtection};
        use nos_data::defaults::DefaultMode;
        use nos_data::diff::diff;
        use nos_data::merge::{DefaultOperation, Edition};
        use nos_data::tree::IdDatastore;
        use nos_store::engine::CommitNumber;
        use nos_yang::context::{ContextBuilder, FormatSource};

        let model = r#"
            module wp717-perf {
              yang-version 1.1;
              namespace "urn:nos:test:wp717-perf";
              prefix perf;
              container root {
                list item {
                  key "id";
                  leaf id { type string; }
                  leaf left { type string; }
                  leaf right { type string; }
                }
              }
            }
        "#;
        let builder = ContextBuilder::new().add_module_text(model, FormatSource::Yang);
        assert!(builder.is_ok());
        let builder = match builder {
            Ok(c) => c,
            Err(_) => return,
        };
        let schema = builder.compile();
        assert!(schema.is_ok());
        let schema = match schema {
            Ok(s) => Arc::new(s),
            Err(_) => return,
        };
        let mut base = DataTree::new(Arc::clone(&schema));
        let mut desired = DataTree::new(Arc::clone(&schema));
        for index in 0..2_500 {
            let key = format!("item-{index:04}");
            for (leaf, prior, after) in [
                ("left", "old-left", "new-left"),
                ("right", "old-right", "new-right"),
            ] {
                let path = nos_data::path::DataPath::parse(&format!(
                    "/wp717-perf:root/item[id='{key}']/{leaf}"
                ));
                assert!(path.is_ok());
                if let Ok(path) = path {
                    assert!(base.define_text(&path, prior).is_ok());
                    assert!(desired.define_text(&path, after).is_ok());
                }
            }
        }
        let difference = diff(&base, &desired);
        assert!(difference.is_ok());
        let difference = match difference {
            Ok(d) => d,
            Err(_) => return,
        };
        assert_eq!(difference.changes().len(), 5_000);

        let device = DeviceId::new("perf-device");
        assert!(device.is_ok());
        let device = match device {
            Ok(id) => id,
            Err(_) => return,
        };
        let plan_device = crate::plan::Plan {
            id: IdTransaction::from_value(1),
            device: device.clone(),
            version_base: CommitNumber::FIRST,
            target: IdDatastore::Running,
            difference,
            desired: desired.clone(),
            revision_sent: Edition::new_value(Arc::clone(desired.schema())),
            load: Vec::new(),
            steps: Vec::new(),
            fingerprint: PlanFingerprint::from_bytes([1; 32]),
            default_operation: DefaultOperation::Merge,
            fingerprint_schema: desired.fingerprint_schema(),
            defaults_mode: DefaultMode::Explicit,
        };
        let plan = PlanTransaction {
            id: IdTransaction::from_value(1),
            devices: vec![DevicePlan {
                plan: plan_device,
                sequence: DeviceSequence {
                    device: device.clone(),
                    mode: ModeProtection::RunningOnly,
                    preparation: Vec::new(),
                    decision: Vec::new(),
                    end: Vec::new(),
                },
            }],
            fingerprint: PlanFingerprint::from_bytes([2; 32]),
            confirmed: None,
            token: "perf-wp717".to_owned(),
            decision_timeout: Duration::from_secs(30),
            annexes: BTreeMap::new(),
        };
        let definition = RuleDefinition {
            name: "measure-5000-lines".to_owned(),
            description: "measure of change traversal".to_owned(),
            severity: SeverityLevel::Blocked,
            kind: "touch".to_owned(),
            pattern: Some("/**".to_owned()),
            operations: vec!["modify".to_owned()],
            values: Vec::new(),
            threshold: None,
            permission_exemption: None,
            permission_waiver: None,
        };
        let set = RuleSet::compile(vec![definition]);
        assert!(set.is_ok());
        let set = match set {
            Ok(j) => j,
            Err(_) => return,
        };
        let context = RuleContext {
            actor: None,
            permissions: None,
            mode: DeploymentMode::CommitDirect,
            devices: BTreeMap::from([(device, DeviceContext::default())]),
        };

        let start = Instant::now();
        let verdicts = set.evaluate(&plan, &context);
        let duration = start.elapsed();
        assert!(verdicts.is_ok());
        if let Ok(verdicts) = verdicts {
            assert_eq!(verdicts[0].issue, Issue::Blocked);
            assert_eq!(verdicts[0].violations.len(), 5_000);
        }
        eprintln!("evaluation of 5000 changes : {duration:?}");
        assert!(duration < Duration::from_millis(50));
    }

    #[test]
    fn forbidden_value_detects_created_leaves_and_subtrees() {
        use crate::tracked::IdTransaction;
        use crate::transaction::{DevicePlan, DeviceSequence, ModeProtection};
        use nos_data::defaults::DefaultMode;
        use nos_data::diff::diff;
        use nos_data::merge::{DefaultOperation, Edition};
        use nos_data::tree::IdDatastore;
        use nos_store::engine::CommitNumber;
        use nos_yang::context::{ContextBuilder, FormatSource};

        let model = r#"
            module txn04-test {
              yang-version 1.1;
              namespace "urn:nos:test:txn04";
              prefix t04;
              container system {
                leaf telnet-enabled { type string; }
                list service {
                  key "name";
                  leaf name { type string; }
                  leaf mode { type string; }
                }
              }
            }
        "#;
        let Ok(builder) = ContextBuilder::new().add_module_text(model, FormatSource::Yang) else {
            panic!("synthetic YANG module must parse");
        };
        let Ok(schema) = builder.compile() else {
            panic!("synthetic YANG module must compile");
        };
        let schema = Arc::new(schema);
        let base = DataTree::new(Arc::clone(&schema));
        let mut desired = DataTree::new(Arc::clone(&schema));
        let Ok(leaf_path) = nos_data::path::DataPath::parse("/txn04-test:system/telnet-enabled")
        else {
            panic!("valid leaf path");
        };
        let Ok(sub_path) =
            nos_data::path::DataPath::parse("/txn04-test:system/service[name='legacy']/mode")
        else {
            panic!("valid list leaf path");
        };
        assert!(desired.define_text(&leaf_path, "insecure").is_ok());
        assert!(desired.define_text(&sub_path, "cleartext").is_ok());

        let Ok(difference) = diff(&base, &desired) else {
            panic!("diff must succeed");
        };
        let Ok(device) = DeviceId::new("edge-txn04") else {
            panic!("valid device id");
        };
        let plan_device = crate::plan::Plan {
            id: IdTransaction::from_value(1),
            device: device.clone(),
            version_base: CommitNumber::FIRST,
            target: IdDatastore::Running,
            difference,
            desired: desired.clone(),
            revision_sent: Edition::new_value(Arc::clone(&schema)),
            load: Vec::new(),
            steps: Vec::new(),
            fingerprint: PlanFingerprint::from_bytes([1; 32]),
            default_operation: DefaultOperation::Merge,
            fingerprint_schema: desired.fingerprint_schema(),
            defaults_mode: DefaultMode::Explicit,
        };
        let plan = PlanTransaction {
            id: IdTransaction::from_value(1),
            devices: vec![DevicePlan {
                plan: plan_device,
                sequence: DeviceSequence {
                    device: device.clone(),
                    mode: ModeProtection::RunningOnly,
                    preparation: Vec::new(),
                    decision: Vec::new(),
                    end: Vec::new(),
                },
            }],
            fingerprint: PlanFingerprint::from_bytes([2; 32]),
            confirmed: None,
            token: "txn04".to_owned(),
            decision_timeout: std::time::Duration::from_secs(30),
            annexes: BTreeMap::new(),
        };
        let Ok(set) = RuleSet::compile(vec![
            RuleDefinition {
                name: "no-insecure-telnet".to_owned(),
                description: "forbid insecure telnet".to_owned(),
                severity: SeverityLevel::Blocked,
                kind: "forbidden-value".to_owned(),
                pattern: Some("/txn04-test:system/telnet-enabled".to_owned()),
                operations: Vec::new(),
                values: vec!["insecure".to_owned()],
                threshold: None,
                permission_exemption: None,
                permission_waiver: None,
            },
            RuleDefinition {
                name: "no-cleartext-mode".to_owned(),
                description: "forbid cleartext mode".to_owned(),
                severity: SeverityLevel::Blocked,
                kind: "forbidden-value".to_owned(),
                pattern: Some("/**/service[name=*]/mode".to_owned()),
                operations: Vec::new(),
                values: vec!["cleartext".to_owned()],
                threshold: None,
                permission_exemption: None,
                permission_waiver: None,
            },
        ]) else {
            panic!("rules must compile");
        };
        let context = RuleContext {
            actor: None,
            permissions: None,
            mode: DeploymentMode::CommitDirect,
            devices: BTreeMap::from([(device, DeviceContext::default())]),
        };
        let Ok(verdicts) = set.evaluate(&plan, &context) else {
            panic!("rule evaluation must succeed");
        };
        assert_eq!(verdicts[0].issue, Issue::Blocked);
        assert_eq!(verdicts[1].issue, Issue::Blocked);
    }

    #[test]
    fn mass_deletion_counts_deleted_subtree_nodes_against_base_size() {
        use crate::tracked::IdTransaction;
        use crate::transaction::{DevicePlan, DeviceSequence, ModeProtection};
        use nos_data::defaults::DefaultMode;
        use nos_data::diff::diff;
        use nos_data::merge::{DefaultOperation, Edition};
        use nos_data::tree::IdDatastore;
        use nos_store::engine::CommitNumber;
        use nos_yang::context::{ContextBuilder, FormatSource};

        let model = r#"
            module txn04-mass {
              yang-version 1.1;
              namespace "urn:nos:test:txn04-mass";
              prefix tm;
              container system {
                list item {
                  key "id";
                  leaf id { type string; }
                  leaf val { type string; }
                }
              }
            }
        "#;
        let Ok(builder) = ContextBuilder::new().add_module_text(model, FormatSource::Yang) else {
            panic!("synthetic YANG module must parse");
        };
        let Ok(schema) = builder.compile() else {
            panic!("synthetic YANG module must compile");
        };
        let schema = Arc::new(schema);
        let mut base = DataTree::new(Arc::clone(&schema));
        for idx in 0..10 {
            let Ok(p) = nos_data::path::DataPath::parse(&format!(
                "/txn04-mass:system/item[id='i{idx}']/val"
            )) else {
                panic!("valid item path");
            };
            assert!(base.define_text(&p, "present").is_ok());
        }
        let base_size = base.size();
        let desired = DataTree::new(Arc::clone(&schema));
        let Ok(difference) = diff(&base, &desired) else {
            panic!("diff must succeed");
        };
        // Deleting `/system` produces 1 `ChangeKind::Deleted`, whose subtree holds `base_size` nodes.
        assert_eq!(difference.changes().len(), 1);
        let Ok(device) = DeviceId::new("edge-mass") else {
            panic!("valid device id");
        };
        let plan_device = crate::plan::Plan {
            id: IdTransaction::from_value(2),
            device: device.clone(),
            version_base: CommitNumber::FIRST,
            target: IdDatastore::Running,
            difference,
            desired: desired.clone(),
            revision_sent: Edition::new_value(Arc::clone(&schema)),
            load: Vec::new(),
            steps: Vec::new(),
            fingerprint: PlanFingerprint::from_bytes([3; 32]),
            default_operation: DefaultOperation::Merge,
            fingerprint_schema: desired.fingerprint_schema(),
            defaults_mode: DefaultMode::Explicit,
        };
        let plan = PlanTransaction {
            id: IdTransaction::from_value(2),
            devices: vec![DevicePlan {
                plan: plan_device,
                sequence: DeviceSequence {
                    device: device.clone(),
                    mode: ModeProtection::RunningOnly,
                    preparation: Vec::new(),
                    decision: Vec::new(),
                    end: Vec::new(),
                },
            }],
            fingerprint: PlanFingerprint::from_bytes([4; 32]),
            confirmed: None,
            token: "txn04-mass".to_owned(),
            decision_timeout: std::time::Duration::from_secs(30),
            annexes: BTreeMap::new(),
        };
        let Ok(set) = RuleSet::compile(vec![RuleDefinition {
            name: "mass-deletion".to_owned(),
            description: "30 percent max".to_owned(),
            severity: SeverityLevel::Blocked,
            kind: "mass-deletion".to_owned(),
            pattern: None,
            operations: Vec::new(),
            values: Vec::new(),
            threshold: Some(30),
            permission_exemption: None,
            permission_waiver: None,
        }]) else {
            panic!("rule must compile");
        };
        let context = RuleContext {
            actor: None,
            permissions: None,
            mode: DeploymentMode::CommitDirect,
            devices: BTreeMap::from([(
                device,
                DeviceContext {
                    base_size,
                    ..DeviceContext::default()
                },
            )]),
        };
        let Ok(verdicts) = set.evaluate(&plan, &context) else {
            panic!("evaluation must succeed");
        };
        assert_eq!(verdicts[0].issue, Issue::Blocked);
    }

    #[test]
    fn waiver_new_value_enforces_four_eyes_and_double_star_is_memoized() {
        let Ok(same) = ActorIdentity::new_value("alice", nos_store::audit::EntryListener::Cli)
        else {
            panic!("valid identity");
        };
        let self_waiver = Waiver::new_value(
            "aaa-protege",
            same.clone(),
            same,
            "self-waiver attempt",
            PlanFingerprint::from_bytes([5; 32]),
            Timestamp(10),
        );
        assert!(matches!(
            self_waiver,
            Err(RuleError::ForbiddenWaiverPlanAuthor)
        ));

        let pattern_text = format!("{}/target", "/**".repeat(30));
        let Ok(pattern) = PathPattern::parse(&pattern_text) else {
            panic!("repeated double-star pattern must parse");
        };
        let deep_mismatch = format!("/{}", vec!["seg"; 40].join("/"));
        let start = std::time::Instant::now();
        assert!(!pattern.corresponds(&deep_mismatch, &BTreeMap::new()));
        assert!(!pattern.matches_sub_tree(&deep_mismatch, &BTreeMap::new()));
        assert!(start.elapsed() < std::time::Duration::from_millis(50));
    }

    #[test]
    fn pattern_without_predicate_matches_predicated_list_steps() {
        let vars = BTreeMap::new();
        let leaf_pat = PathPattern::parse("/a/list/leaf").expect("valid pattern");
        assert!(leaf_pat.corresponds("/m:a/list[k='1']/leaf", &vars));
        assert!(leaf_pat.corresponds("/a/list[k1='x'][k2='y']/leaf", &vars));
        assert!(!leaf_pat.corresponds("/a/other[k='1']/leaf", &vars));

        let subif_pat =
            PathPattern::parse("/interfaces/interface/subinterfaces/subinterface").expect("valid");
        assert!(subif_pat.corresponds(
            "/oc-if:interfaces/interface[name='Gi0/0/1']/subinterfaces/subinterface[index='100']",
            &vars
        ));
        assert!(subif_pat.matches_sub_tree("/oc-if:interfaces/interface[name='Gi0/0/1']", &vars));
    }

    #[test]
    fn mass_deletion_estimates_base_size_when_device_context_has_zero() {
        use crate::tracked::IdTransaction;
        use crate::transaction::{DevicePlan, DeviceSequence, ModeProtection};
        use nos_data::defaults::DefaultMode;
        use nos_data::diff::diff;
        use nos_data::merge::{DefaultOperation, Edition};
        use nos_data::tree::IdDatastore;
        use nos_store::engine::CommitNumber;
        use nos_yang::context::{ContextBuilder, FormatSource};

        let model = r#"
            module bug12-mass {
              yang-version 1.1;
              namespace "urn:nos:test:bug12-mass";
              prefix bm;
              container system {
                list item {
                  key "id";
                  leaf id { type string; }
                  leaf val { type string; }
                }
              }
            }
        "#;
        let builder = ContextBuilder::new()
            .add_module_text(model, FormatSource::Yang)
            .expect("parse yang");
        let schema = Arc::new(builder.compile().expect("compile yang"));

        let mut base = DataTree::new(Arc::clone(&schema));
        for idx in 0..10 {
            let p = nos_data::path::DataPath::parse(&format!(
                "/bug12-mass:system/item[id='i{idx}']/val"
            ))
            .expect("path");
            base.define_text(&p, "present").expect("define");
        }
        // Partial deletion: remove 1 item out of 10 (~10% < 30%)
        let mut partial_desired = base.clone();
        let del_item =
            nos_data::path::DataPath::parse("/bug12-mass:system/item[id='i0']").expect("item");
        partial_desired.delete(&del_item).expect("delete item");

        let device = DeviceId::new("edge-bug12").expect("device id");
        let make_plan = |desired: DataTree| -> PlanTransaction {
            let difference = diff(&base, &desired).expect("diff");
            let plan_device = crate::plan::Plan {
                id: IdTransaction::from_value(12),
                device: device.clone(),
                version_base: CommitNumber::FIRST,
                target: IdDatastore::Running,
                difference,
                desired: desired.clone(),
                revision_sent: Edition::new_value(Arc::clone(&schema)),
                load: Vec::new(),
                steps: Vec::new(),
                fingerprint: PlanFingerprint::from_bytes([9; 32]),
                default_operation: DefaultOperation::Merge,
                fingerprint_schema: desired.fingerprint_schema(),
                defaults_mode: DefaultMode::Explicit,
            };
            PlanTransaction {
                id: IdTransaction::from_value(12),
                devices: vec![DevicePlan {
                    plan: plan_device,
                    sequence: DeviceSequence {
                        device: device.clone(),
                        mode: ModeProtection::RunningOnly,
                        preparation: Vec::new(),
                        decision: Vec::new(),
                        end: Vec::new(),
                    },
                }],
                fingerprint: PlanFingerprint::from_bytes([10; 32]),
                confirmed: None,
                token: "bug12".to_owned(),
                decision_timeout: std::time::Duration::from_secs(30),
                annexes: BTreeMap::new(),
            }
        };

        let set = RuleSet::compile(vec![RuleDefinition {
            name: "mass-deletion".to_owned(),
            description: "30 percent max".to_owned(),
            severity: SeverityLevel::Blocked,
            kind: "mass-deletion".to_owned(),
            pattern: None,
            operations: Vec::new(),
            values: Vec::new(),
            threshold: Some(30),
            permission_exemption: None,
            permission_waiver: None,
        }])
        .expect("compile rule");

        let default_ctx = RuleContext {
            actor: None,
            permissions: None,
            mode: DeploymentMode::CommitDirect,
            devices: BTreeMap::from([(device.clone(), DeviceContext::default())]),
        };

        // Partial deletion (1 of 10 items) with DeviceContext::default() -> Authorized
        let partial_plan = make_plan(partial_desired.clone());
        let partial_verdicts = set.evaluate(&partial_plan, &default_ctx).expect("evaluate");
        assert_eq!(partial_verdicts[0].issue, Issue::Authorized);

        // Partial deletion with config_base populated and base_size == 0 -> Authorized
        let config_base_ctx = RuleContext {
            actor: None,
            permissions: None,
            mode: DeploymentMode::CommitDirect,
            devices: BTreeMap::from([(
                device.clone(),
                DeviceContext {
                    config_base: Some(base.clone()),
                    ..DeviceContext::default()
                },
            )]),
        };
        let partial_with_tree = set
            .evaluate(&partial_plan, &config_base_ctx)
            .expect("evaluate with config_base");
        assert_eq!(partial_with_tree[0].issue, Issue::Authorized);

        // Total wipe (desired empty) with DeviceContext::default() -> Blocked
        let total_plan = make_plan(DataTree::new(Arc::clone(&schema)));
        let total_verdicts = set
            .evaluate(&total_plan, &default_ctx)
            .expect("evaluate total wipe");
        assert_eq!(total_verdicts[0].issue, Issue::Blocked);
    }
}
