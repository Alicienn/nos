//! Partial recalculation: the prefix index finds the services that may read a modified datum.

use std::collections::{BTreeMap, BTreeSet};

use nos_data::diff::Difference;
use nos_data::path::{DataPath, Step};

use crate::cycle::{CycleEntry, CycleServices, OperationService, PlanService};
use crate::errors::ServiceError;
use crate::memory::{IdInstance, ServiceMemory};

/// Index of the dependencies declared by the templates and the callbacks.
///
/// ```
/// use nos_services::recalculation::RecalculationEngine;
/// let _moteur = RecalculationEngine::new();
/// ```
#[derive(Debug, Clone, Default)]
pub struct RecalculationEngine {
    dependencies: BTreeMap<IdInstance, BTreeSet<DataPath>>,
    dependency_paths: BTreeMap<DataPath, BTreeSet<IdInstance>>,
    instance_paths: BTreeMap<DataPath, BTreeSet<IdInstance>>,
    dependency_total: BTreeSet<IdInstance>,
}

impl RecalculationEngine {
    /// Creates an empty engine.
    pub fn new() -> RecalculationEngine {
        RecalculationEngine::default()
    }

    /// Registers or replaces the dependencies of an instance.
    ///
    /// An absolute dependency is indexed by its parent, because an expression may traverse the key
    /// of a list entry.
    ///
    /// ```no_run
    /// # fn example(m: &mut nos_services::recalculation::RecalculationEngine, i: &nos_services::memory::IdInstance) {
    /// m.index(i, &["/politiques/qos".to_owned()]);
    /// # }
    /// ```
    pub fn index(&mut self, instance: &IdInstance, dependencies: &[String]) {
        self.remove(instance);
        let Ok(chemin_instance) = instance.path() else {
            self.dependency_total.insert(instance.clone());
            return;
        };
        self.instance_paths
            .entry(chemin_instance.clone())
            .or_default()
            .insert(instance.clone());

        let mut paths = BTreeSet::new();
        let mut total = dependencies.is_empty();
        for text in dependencies {
            if !expression_authorized(text) {
                total = true;
            }
            let (extracts, chemin_absolu_mal_forme) = extract_absolute_paths(text);
            total |= chemin_absolu_mal_forme;
            if extracts.is_empty() {
                continue;
            }
            for path in extracts {
                let Some(parent) = path.parent() else {
                    total = true;
                    paths.insert(path);
                    continue;
                };
                if parent.is_root() {
                    total = true;
                    paths.insert(path);
                    continue;
                }
                paths.insert(parent.clone());
            }
        }
        if total {
            self.dependency_total.insert(instance.clone());
        }
        for path in &paths {
            self.dependency_paths
                .entry(path.clone())
                .or_default()
                .insert(instance.clone());
        }
        self.dependencies.insert(instance.clone(), paths);
    }

    /// Removes an instance from the index. An unknown instance produces no effect.
    ///
    /// ```no_run
    /// # fn example(m: &mut nos_services::recalculation::RecalculationEngine, i: &nos_services::memory::IdInstance) {
    /// m.remove(i);
    /// # }
    /// ```
    pub fn remove(&mut self, instance: &IdInstance) {
        self.dependency_total.remove(instance);
        if let Ok(path) = instance.path()
            && let Some(ids) = self.instance_paths.get_mut(&path)
        {
            ids.remove(instance);
            if ids.is_empty() {
                self.instance_paths.remove(&path);
            }
        }
        if let Some(paths) = self.dependencies.remove(instance) {
            for path in paths {
                if let Some(ids) = self.dependency_paths.get_mut(&path) {
                    ids.remove(instance);
                    if ids.is_empty() {
                        self.dependency_paths.remove(&path);
                    }
                }
            }
        }
    }

    /// Returns the instances in memory to re-evaluate for the modified paths.
    ///
    /// The index looks up prefix and descendant paths in ordered tables; it does not scan
    /// all memorized instances. The results are naturally sorted.
    ///
    /// ```no_run
    /// # fn example(m: &nos_services::recalculation::RecalculationEngine, d: &nos_data::diff::Difference, mem: &nos_services::memory::ServiceMemory) {
    /// let _ = m.touched_instances(d, mem);
    /// # }
    /// ```
    pub fn touched_instances(
        &self,
        difference: &Difference,
        memory: &ServiceMemory,
    ) -> BTreeSet<IdInstance> {
        let mut candidates = self.dependency_total.clone();
        for path in difference.touched_paths() {
            add_matches(&self.instance_paths, &path, &mut candidates);
            let local = local_path(&path);
            add_matches(&self.dependency_paths, &local, &mut candidates);
        }
        candidates.retain(|instance| memory.contains(instance));
        candidates
    }

    /// Adds the necessary recalculation operations, then delegates a single calculation to the cycle.
    ///
    /// Deletions are chosen when the instance no longer exists in the data. The cycle
    /// keeps the memories of the other instances and returns only the non-empty net differences.
    ///
    /// # Errors
    ///
    /// Returns the errors of `CycleServices::compute`, notably `UnknownServicePoint` if the schema of the
    /// instance does not provide a service point.
    ///
    /// ```no_run
    /// # fn example(m: &nos_services::recalculation::RecalculationEngine, c: &nos_services::cycle::CycleServices, e: &nos_services::cycle::CycleEntry<'_>, d: &nos_data::diff::Difference) -> Result<(), nos_services::errors::ServiceError> {
    /// let _plan = m.recalculate(c, e, d)?;
    /// # Ok(()) }
    /// ```
    pub fn recalculate(
        &self,
        cycle: &CycleServices,
        entry: &CycleEntry<'_>,
        difference: &Difference,
    ) -> Result<PlanService, ServiceError> {
        let touched = self.touched_instances(difference, entry.memory);
        let already_named: BTreeSet<IdInstance> = entry
            .operations
            .iter()
            .map(|operation| operation.instance().clone())
            .collect();
        let mut operations = entry.operations.to_vec();
        for instance in touched.difference(&already_named) {
            let path = instance.path()?;
            if entry.data.obtain(&path).is_none() {
                operations.push(OperationService::Delete {
                    instance: instance.clone(),
                });
                continue;
            }
            let mut schema_path = String::new();
            let mut point = None;
            for step in path.steps() {
                schema_path.push('/');
                if let Some(module) = &step.module {
                    schema_path.push_str(module);
                    schema_path.push(':');
                }
                schema_path.push_str(&step.name);
                point = entry
                    .data
                    .schema()
                    .node(&schema_path)
                    .ok()
                    .and_then(|node| node.service_point())
                    .filter(|point| !point.is_empty());
                if point.is_some() {
                    break;
                }
            }
            let point = point.ok_or_else(|| ServiceError::UnknownServicePoint {
                point: instance.text().to_owned(),
            })?;
            operations.push(OperationService::Modify {
                instance: instance.clone(),
                point,
            });
        }
        cycle.compute(&CycleEntry {
            data: entry.data,
            configs: entry.configs,
            memory: entry.memory,
            operations: &operations,
        })
    }
}

pub(crate) fn add_index_matches<T: Ord + Clone>(
    index: &BTreeMap<DataPath, BTreeSet<T>>,
    modified: &DataPath,
    outcome: &mut BTreeSet<T>,
) {
    for depth in 1..=modified.depth() {
        let path_prefix = DataPath::from_steps(modified.steps()[..depth].to_vec());
        if let Some(ids) = index.get(&path_prefix) {
            outcome.extend(ids.iter().cloned());
        }
    }
    for (path, ids) in index.range(modified.clone()..) {
        if !modified.is_prefix_of(path) {
            break;
        }
        outcome.extend(ids.iter().cloned());
    }
}

fn add_matches(
    index: &BTreeMap<DataPath, BTreeSet<IdInstance>>,
    modified: &DataPath,
    outcome: &mut BTreeSet<IdInstance>,
) {
    add_index_matches(index, modified, outcome);
}

pub(crate) fn normalize_local_path(path: &DataPath) -> DataPath {
    local_path(path)
}

pub(crate) fn extract_xpath_paths(expression: &str) -> (Vec<DataPath>, bool) {
    let authorized = expression_authorized(expression);
    let (paths, unread) = extract_absolute_paths(expression);
    (paths, !authorized || unread)
}

fn local_path(path: &DataPath) -> DataPath {
    DataPath::from_steps(
        path.steps()
            .iter()
            .map(|step| Step::simple(None, &step.name))
            .collect(),
    )
}

/// Extracts the simple absolute paths of an expression, removing prefixes and predicates.
fn extract_absolute_paths(expression: &str) -> (Vec<DataPath>, bool) {
    let bytes = expression.as_bytes();
    let mut results = BTreeSet::new();
    let mut absolute_unread = relative_climbs(expression);
    let mut position = 0;
    while position < bytes.len() {
        if bytes[position] != b'/' {
            position += 1;
            continue;
        }
        if position + 1 < bytes.len() && bytes[position + 1] == b'/' {
            absolute_unread = true;
            position += 2;
            continue;
        }
        let precedes = position == 0 || is_delimiter(bytes[position - 1]);
        if !precedes {
            position += 1;
            continue;
        }
        let start = position;
        position += 1;
        let mut steps = Vec::new();
        let mut valid = true;
        loop {
            while position < bytes.len() && bytes[position].is_ascii_whitespace() {
                position += 1;
            }
            let name_start = position;
            while position < bytes.len()
                && (bytes[position].is_ascii_alphanumeric()
                    || matches!(bytes[position], b'_' | b'-' | b'.' | b':'))
            {
                position += 1;
            }
            if name_start == position {
                valid = false;
                break;
            }
            let name = &expression[name_start..position];
            if name == "." || name == ".." || name.contains("::") {
                valid = false;
                break;
            }
            let local = name.rsplit(':').next().unwrap_or(name);
            steps.push(Step::simple(None, local));
            while position < bytes.len() && bytes[position] == b'[' {
                position += 1;
                let predicate_start = position;
                let mut depth = 1usize;
                let mut quote = None;
                while position < bytes.len() && depth > 0 {
                    let character = bytes[position];
                    if let Some(delimiter) = quote {
                        if character == delimiter {
                            quote = None;
                        }
                    } else if character == b'\'' || character == b'"' {
                        quote = Some(character);
                    } else if character == b'[' {
                        depth += 1;
                    } else if character == b']' {
                        depth -= 1;
                    }
                    position += 1;
                }
                if depth != 0 {
                    valid = false;
                    break;
                }
                // The predicate reads data too: its absolute paths (and any unread
                // construct such as `//` or `..`) are dependencies of the expression.
                let inner = &expression[predicate_start..position - 1];
                let (inner_paths, inner_unread) = extract_absolute_paths(inner);
                results.extend(inner_paths);
                absolute_unread |= inner_unread;
            }
            if !valid || position >= bytes.len() || bytes[position] != b'/' {
                break;
            }
            if position + 1 >= bytes.len()
                || !bytes[position + 1].is_ascii_alphanumeric()
                    && !matches!(bytes[position + 1], b'_' | b'-' | b'.' | b':')
            {
                break;
            }
            position += 1;
        }
        if valid && !steps.is_empty() {
            results.insert(DataPath::from_steps(steps));
        } else {
            absolute_unread = true;
            if !steps.is_empty() {
                results.insert(DataPath::from_steps(steps));
            }
            if position <= start + 1 {
                position = start + 1;
            }
        }
    }
    (results.into_iter().collect(), absolute_unread)
}

/// Granularity is only granted to the XPath subset whose accesses are understood.
/// Any unknown syntax is additionally indexed as a total dependency.
fn expression_authorized(expression: &str) -> bool {
    let bytes = expression.as_bytes();
    let mut position = 0;
    let mut quote = None;
    let mut absolute_path = false;
    let mut predicate = false;
    while position < bytes.len() {
        let byte = bytes[position];
        if let Some(delimiter) = quote {
            if byte == delimiter {
                quote = None;
            }
            position += 1;
            continue;
        }
        if byte == b'\'' || byte == b'"' {
            quote = Some(byte);
            position += 1;
            continue;
        }
        if byte == b'.' && bytes.get(position + 1) == Some(&b'.') {
            return false;
        }
        if byte == b':' && bytes.get(position + 1) == Some(&b':') {
            return false;
        }
        if byte == b'/' {
            if bytes.get(position + 1) == Some(&b'/') {
                return false;
            }
            absolute_path = true;
            let previous = position.checked_sub(1).map(|index| bytes[index]);
            let path_prefix = &expression[..position];
            let follows_boolean = ["and", "or"].iter().any(|word| {
                let path_prefix = path_prefix.trim_end();
                if !path_prefix.ends_with(word) {
                    return false;
                }
                let start = path_prefix.len().saturating_sub(word.len());
                path_prefix.as_bytes()[..start]
                    .last()
                    .is_none_or(|prior| !prior.is_ascii_alphanumeric() && *prior != b'_')
            });
            let location_valid = previous.is_none_or(|prior| {
                prior.is_ascii_whitespace()
                    || matches!(
                        prior,
                        b'(' | b'[' | b',' | b'|' | b'=' | b'<' | b'>' | b'+' | b'*' | b'/'
                    )
            }) || previous.is_some_and(|prior| {
                (prior.is_ascii_alphanumeric() || matches!(prior, b'_' | b'-' | b']' | b')'))
                    && !follows_boolean
            });
            if !location_valid || position + 1 == bytes.len() {
                return false;
            }
        }
        if matches!(byte, b'[' | b']') {
            predicate = true;
        }
        if byte.is_ascii_alphabetic() || byte == b'_' {
            let start = position;
            while position < bytes.len()
                && (bytes[position].is_ascii_alphanumeric()
                    || matches!(bytes[position], b'_' | b'-' | b':'))
            {
                position += 1;
            }
            let name = &expression[start..position];
            if name.contains("::") {
                return false;
            }
            let mut after = position;
            while after < bytes.len() && bytes[after].is_ascii_whitespace() {
                after += 1;
            }
            if after < bytes.len() && bytes[after] == b'(' && !function_without_navigation(name) {
                return false;
            }
            continue;
        }
        if !(byte.is_ascii_digit()
            || byte.is_ascii_whitespace()
            || matches!(
                byte,
                b'/' | b'.'
                    | b'['
                    | b']'
                    | b'('
                    | b')'
                    | b'='
                    | b'<'
                    | b'>'
                    | b'+'
                    | b'*'
                    | b'|'
                    | b','
                    | b'-'
                    | b':'
            ))
        {
            return false;
        }
        position += 1;
    }
    // Relative paths are fine-grained only in the form of simple names; predicates,
    // upward moves and relative axes may read elsewhere in the tree. Scalar expressions
    // (literals, numbers, comparisons, booleans and known functions) have no slash.
    quote.is_none() && (absolute_path || (!predicate && !expression.trim().is_empty()))
}

fn function_without_navigation(name: &str) -> bool {
    matches!(
        name,
        "boolean"
            | "ceiling"
            | "concat"
            | "contains"
            | "count"
            | "false"
            | "floor"
            | "lang"
            | "last"
            | "local-name"
            | "name"
            | "namespace-uri"
            | "normalize-space"
            | "not"
            | "number"
            | "position"
            | "starts-with"
            | "string"
            | "string-length"
            | "substring"
            | "substring-after"
            | "substring-before"
            | "sum"
            | "translate"
            | "true"
    )
}

fn relative_climbs(expression: &str) -> bool {
    let bytes = expression.as_bytes();
    let mut quote = None;
    let mut position = 0;
    while position + 1 < bytes.len() {
        let byte = bytes[position];
        if let Some(delimiter) = quote {
            if byte == delimiter {
                quote = None;
            }
        } else if byte == b'\'' || byte == b'"' {
            quote = Some(byte);
        } else if byte == b'.' && bytes[position + 1] == b'.' {
            let previous = position.checked_sub(1).map(|index| bytes[index]);
            let next = bytes.get(position + 2).copied();
            let segment_start = previous.is_none_or(|character| {
                matches!(character, b'/' | b'(') || character.is_ascii_whitespace()
            });
            let segment_end =
                next.is_none_or(|character| matches!(character, b'/' | b')' | b']' | b',' | b' '));
            if segment_start && segment_end {
                return true;
            }
        }
        position += 1;
    }
    false
}

fn is_delimiter(byte: u8) -> bool {
    matches!(
        byte,
        b'(' | b'[' | b',' | b'|' | b'=' | b'<' | b'>' | b'+' | b'-' | b'*'
    ) || byte.is_ascii_whitespace()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(text: &str) -> IdInstance {
        let path = DataPath::parse(text).unwrap_or_else(|error| panic!("{error}"));
        IdInstance::from_path(&path)
    }

    fn path(text: &str) -> DataPath {
        DataPath::parse(text).unwrap_or_else(|error| panic!("{error}"))
    }

    #[test]
    fn index_replaces_metadata_without_effect_on_other_instances() {
        let a = id("/m:vpn[name='a']");
        let b = id("/m:vpn[name='b']");
        let mut engine = RecalculationEngine::new();
        engine.index(&a, &["/m:global/as".to_owned()]);
        engine.index(&b, &["/m:ailleurs/autre".to_owned()]);
        engine.index(&a, &["/m:autre/second".to_owned()]);
        assert_eq!(engine.dependencies.len(), 2);
        let mut touched = BTreeSet::new();
        add_matches(
            &engine.dependency_paths,
            &local_path(&path("/m:global/as/x")),
            &mut touched,
        );
        assert!(touched.is_empty());
        add_matches(
            &engine.dependency_paths,
            &local_path(&path("/m:autre/second/x")),
            &mut touched,
        );
        assert_eq!(touched, BTreeSet::from([a]));
    }

    #[test]
    fn dependencies_empty_trigger_global_recalculation() {
        let instance = id("/m:vpn[name='a']");
        let mut engine = RecalculationEngine::new();
        engine.index(&instance, &[]);
        assert!(engine.dependency_total.contains(&instance));
        engine.remove(&instance);
        assert!(engine.dependency_total.is_empty());
    }

    #[test]
    fn instance_without_xpath_path_remains_indexed_on_its_node() {
        let instance = id("/m:vpn[name='a']");
        let mut engine = RecalculationEngine::new();
        engine.index(&instance, &["debit".to_owned()]);
        assert!(
            engine
                .instance_paths
                .values()
                .any(|instances| instances.contains(&instance))
        );
        assert!(engine.dependency_paths.is_empty());
        assert!(!engine.dependency_total.contains(&instance));
    }

    #[test]
    // exigence: BRIEF-TEST-1
    fn simple_relative_paths_and_scalar_expressions_remain_fine() {
        for expression in [
            "lien",
            "config/interface",
            "count(lien) > 0 and true()",
            "'a/b' = 'a/b'",
            "12 >= 2",
        ] {
            assert!(expression_authorized(expression), "{expression:?}");
        }
        for expression in ["item[cle]", "item//enfant", "item/../autre"] {
            assert!(!expression_authorized(expression), "{expression:?}");
            let instance = id("/m:vpn[name='a']");
            let mut engine = RecalculationEngine::new();
            engine.index(&instance, &[expression.to_owned()]);
            assert!(
                engine.dependency_total.contains(&instance),
                "{expression:?}"
            );
        }
    }

    #[test]
    fn extraction_xpath_ignores_prefixes_and_predicates() {
        let (paths, total) = extract_absolute_paths("count(/m:policy/list[name='x/y']/rate)");
        assert!(!total);
        assert_eq!(paths[0].to_string(), "/policy/list/rate");
    }

    #[test]
    // exigence: BRIEF-TEST-1
    fn malformed_path_forces_full_recalculation_even_with_readable_path() {
        let instance = id("/m:vpn[name='a']");
        let mut engine = RecalculationEngine::new();
        engine.index(&instance, &["count(/*) > 0 and /m:a/b = 1".to_owned()]);
        assert!(engine.dependency_total.contains(&instance));
        assert!(!engine.dependencies[&instance].is_empty());
    }

    #[test]
    // exigence: BRIEF-TEST-1
    fn step_or_invalid_axis_guards_prefix_and_forces_total_recalculation() {
        let instance = id("/m:vpn[name='a']");
        let mut engine = RecalculationEngine::new();
        engine.index(&instance, &["/m:vpn/../global/as".to_owned()]);
        assert!(engine.dependency_total.contains(&instance));
        assert!(
            engine.dependencies[&instance]
                .iter()
                .any(|path| path.to_string() == "/vpn")
        );

        engine.index(&instance, &["/m:a/b/ancestor::c".to_owned()]);
        assert!(engine.dependency_total.contains(&instance));
        assert!(
            engine.dependencies[&instance]
                .iter()
                .any(|path| path.to_string() == "/a")
        );
    }

    #[test]
    // exigence: BRIEF-TEST-1
    fn absolute_path_in_predicate_stays_indexable() {
        let instance = id("/m:vpn[name='a']");
        let mut engine = RecalculationEngine::new();
        engine.index(
            &instance,
            &["/m:devices/device[name=/svc/cible]/config".to_owned()],
        );
        assert!(!engine.dependency_total.contains(&instance));
        // The path read inside the predicate is a dependency too, not only the outer path.
        let paths = &engine.dependencies[&instance];
        // (the index keeps the parent of each extracted path)
        assert!(paths.iter().any(|p| p.to_string() == "/svc"), "{paths:?}");
        assert!(
            paths.iter().any(|p| p.to_string() == "/devices/device"),
            "{paths:?}"
        );
    }

    #[test]
    fn unreadable_construct_inside_predicate_forces_total_recalculation() {
        let instance = id("/m:vpn[name='a']");
        let mut engine = RecalculationEngine::new();
        engine.index(
            &instance,
            &["/m:devices/device[name=//x]/config".to_owned()],
        );
        assert!(engine.dependency_total.contains(&instance));
    }

    #[test]
    // exigence: BRIEF-TEST-1
    fn relative_path_going_up_forces_full_recalculation() {
        let instance = id("/m:vpn[name='a']");
        let mut engine = RecalculationEngine::new();
        engine.index(&instance, &["../x".to_owned()]);
        assert!(engine.dependency_total.contains(&instance));
        engine.index(&instance, &["current()/../x".to_owned()]);
        assert!(engine.dependency_total.contains(&instance));
    }

    #[test]
    // exigence: BRIEF-TEST-1
    fn all_step_parent_outside_literal_force_total_recalculation() {
        for expression in [
            "item[../x]",
            "name=../y",
            "concat(a,../b)",
            "..=1",
            "..|x",
            "item[\t../x]",
            "item[\n../x]",
        ] {
            assert!(!expression_authorized(expression), "{expression:?}");
            let instance = id("/m:vpn[name='a']");
            let mut engine = RecalculationEngine::new();
            engine.index(&instance, &[expression.to_owned()]);
            assert!(
                engine.dependency_total.contains(&instance),
                "{expression:?}"
            );
        }
    }

    #[test]
    // exigence: BRIEF-TEST-1
    fn all_xpath_axes_outside_literal_force_total_recalculation() {
        for axis in [
            "parent::node()",
            "ancestor::x",
            "preceding-sibling::x",
            "following-sibling::x",
            "preceding::x",
            "following::x",
            "namespace::x",
        ] {
            assert!(!expression_authorized(axis), "{axis}");
            let instance = id("/m:vpn[name='a']");
            let mut engine = RecalculationEngine::new();
            engine.index(&instance, &[axis.to_owned()]);
            assert!(engine.dependency_total.contains(&instance), "{axis}");
        }
    }

    #[test]
    // exigence: BRIEF-TEST-1
    fn navigation_functions_remaining_after_spaces_total() {
        for expression in ["deref   (/m:a)", "current\t( )/m:a"] {
            assert!(!expression_authorized(expression), "{expression:?}");
            let instance = id("/m:vpn[name='a']");
            let mut engine = RecalculationEngine::new();
            engine.index(&instance, &[expression.to_owned()]);
            assert!(
                engine.dependency_total.contains(&instance),
                "{expression:?}"
            );
        }
    }

    #[test]
    // exigence: BRIEF-TEST-1
    fn slash_after_character_or_unexpected_word_is_total() {
        for expression in ["{/a/b}", "!/a", ";/a", "and/a"] {
            assert!(!expression_authorized(expression), "{expression:?}");
            let instance = id("/m:vpn[name='a']");
            let mut engine = RecalculationEngine::new();
            engine.index(&instance, &[expression.to_owned()]);
            assert!(
                engine.dependency_total.contains(&instance),
                "{expression:?}"
            );
        }
    }
}
