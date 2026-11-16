//!
//! Implementation of WP018 (contract WP014, details of §14).
//!
//! Capture folder (fixed format):
//!
//! - `config/<device>.xml`: configuration read from the device;
//! - `plan/<device>.xml`: `<config>` content that will be or has been sent (for example
//!   taken from the NSO dry-run `native`);
//! - `exchanges/<device>.yaml`: log in the format of
//!   [`crate::sim_netconf::log_to_yaml`] (**device** view: `received` = received by
//!   the device).
//!
//! `config/` contains `<data>` items, `plan/` contains `<config>` items (see
//! `crate::sim_store`).
//!
//! # Difference paths and sibling matching (fixed convention)
//!
//! - The `path` of a [`Difference`] is the sequence of local names from the root,
//!   separated by `/`, **without naming the root** (`<data>` or `<config>`):
//!   `/interfaces/interface[name='e2']/mtu`. This is the syntax of
//!   [`crate::sim_store::Selector`], so a `ignore` rule is written by copying
//!   the path of a difference. A rule also covers the whole subtree of the node.
//! - When several siblings share the same name, they are **matched** between `a` and `b` by
//!   the value of their first leaf child (presumed identifier, like the key of a YANG
//!   list); the predicate is `[<name de ce first child>='<value>']`. Without a leaf child,
//!   they are matched by their rank after canonical sorting, and the predicate is `[n]` (rank
//!   starting at 1).
//! - For exchanges, the `path` starts with `#<rank du message>` (starting at 1, among the
//!   compared messages), for example `#3/get-config`.
//! - A device present on only one side gives a difference at path `/`.
//!
//! # Implementation choices
//!
//! - An attribute that differs has as its path that of its element followed by `/@name`.
//! - For exchanges, a `ignore` rule applies to the path **without** the segment
//!   `#<rank>` (so `/edit-config/...`).
//! - Under an ordered list, only the direct children of the designated node keep their order.
//! - An exchange message whose XML is unreadable is compared as raw text (no
//!   error, no `panic!`).

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

use serde::Deserialize;
use thiserror::Error;
use yaml_serde::{Mapping, Value};

use crate::sim_netconf::{LogMessage, Direction, log_from_yaml, log_to_yaml};
use crate::sim_store::{XmlError, SelectorStep, NodeXml, Selector};

/// Compared aspect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Aspect {
    /// Configuration read from the device.
    Config,
    /// NETCONF exchanges received by the device.
    Exchanges,
    /// Sent plan (content of `<config>`).
    Plan,
}

/// An « ignore » rule: any difference under this path is discarded, with its justification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IgnoreRule {
    /// Selector (`Selector`, `/a/b[c='v']/d` syntax).
    pub path: String,
    /// Why this path is ignored (mandatory).
    pub reason: String,
    /// Decision of the human who accepts the difference (mandatory).
    pub decision: String,
}

/// Comparison rules. The YAML keys are the field names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComparisonRules {
    /// Discarded differences, with reason and decision.
    pub ignore: Vec<IgnoreRule>,
    /// Selectors under which the order of children matters (`ordered-by user` lists).
    pub ordered_lists: Vec<String>,
    /// Local names of attributes removed before comparison.
    pub ignored_attributes: Vec<String>,
    /// Local names of operations removed from the compared exchanges.
    pub ignored_operations: Vec<String>,
}

impl Default for ComparisonRules {
    /// Default rules: `ignored_attributes` contains `message-id`, nothing else.
    ///
    /// ```no_run
    /// use nos_testkit::comparison::ComparisonRules;
    /// let rules = ComparisonRules::default();
    /// assert_eq!(rules.ignored_attributes, vec!["message-id".to_string()]);
    /// ```
    fn default() -> ComparisonRules {
        ComparisonRules {
            ignore: Vec::new(),
            ordered_lists: Vec::new(),
            ignored_attributes: vec!["message-id".to_string()],
            ignored_operations: Vec::new(),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRule {
    path: String,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    decision: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRules {
    #[serde(default)]
    ignore: Vec<RawRule>,
    #[serde(default)]
    ordered_lists: Vec<String>,
    ignored_attributes: Option<Vec<String>>,
    #[serde(default)]
    ignored_operations: Vec<String>,
}

impl ComparisonRules {
    /// Reads rules in YAML format.
    ///
    /// An absent key takes its default value (`ignored_attributes`: `message-id`).
    ///
    /// # Errors
    ///
    /// [`ComparisonError::Rules`] if the YAML is invalid, or if a `ignore` rule has
    /// neither `reason` nor `decision`.
    ///
    /// ```no_run
    /// use nos_testkit::comparison::ComparisonRules;
    /// let yaml = "ignore:\n  - path: /data/horodatage\n    reason: varie\n    decision: accepte\n";
    /// assert!(ComparisonRules::from_yaml(yaml).is_ok());
    /// ```
    pub fn from_yaml(text: &str) -> Result<ComparisonRules, ComparisonError> {
        let error = |message: String| ComparisonError::Rules { message };
        let raw_values: Option<RawRules> =
            yaml_serde::from_str(text).map_err(|e| error(e.to_string()))?;
        let Some(raw_values) = raw_values else {
            return Ok(ComparisonRules::default());
        };
        let mut ignore = Vec::with_capacity(raw_values.ignore.len());
        for rule in raw_values.ignore {
            if let Err(e) = Selector::parse(&rule.path) {
                return Err(error(format!(
                    "chemin « {} » invalide : {e}",
                    rule.path
                )));
            }
            if rule.reason.trim().is_empty() {
                return Err(error(format!(
                    "la règle « {} » n'a pas de raison",
                    rule.path
                )));
            }
            if rule.decision.trim().is_empty() {
                return Err(error(format!(
                    "la règle « {} » n'a pas de décision",
                    rule.path
                )));
            }
            ignore.push(IgnoreRule {
                path: rule.path,
                reason: rule.reason,
                decision: rule.decision,
            });
        }
        for path in &raw_values.ordered_lists {
            if let Err(e) = Selector::parse(path) {
                return Err(error(format!(
                    "liste ordonnée « {path} » invalide : {e}"
                )));
            }
        }
        Ok(ComparisonRules {
            ignore,
            ordered_lists: raw_values.ordered_lists,
            ignored_attributes: raw_values
                .ignored_attributes
                .unwrap_or_else(|| ComparisonRules::default().ignored_attributes),
            ignored_operations: raw_values.ignored_operations,
        })
    }
}

// ---------------------------------------------------------------------------------------
// Prepared rules and canonicalization
// ---------------------------------------------------------------------------------------

/// Rules parsed once and for all (invalid selectors are discarded).
struct Compiled {
    ignore: Vec<(Selector, String)>,
    ordered_values: Vec<Selector>,
    attributes: Vec<String>,
    operations: Vec<String>,
}

impl Compiled {
    fn since(rules: &ComparisonRules) -> Compiled {
        Compiled {
            ignore: rules
                .ignore
                .iter()
                .filter_map(|r| {
                    Selector::parse(&r.path)
                        .ok()
                        .map(|s| (s, r.reason.clone()))
                })
                .collect(),
            ordered_values: rules
                .ordered_lists
                .iter()
                .filter_map(|c| Selector::parse(c).ok())
                .collect(),
            attributes: rules.ignored_attributes.clone(),
            operations: rules.ignored_operations.clone(),
        }
    }

    /// Normalizes without sorting siblings (document order is kept). An already
    /// normal tree is borrowed, not copied.
    fn normalize<'n>(&self, node: &'n NodeXml) -> Cow<'n, NodeXml> {
        if self.is_normal(node) {
            return Cow::Borrowed(node);
        }
        let active_items: Vec<usize> = (0..self.ordered_values.len()).collect();
        Cow::Owned(canonize(node, self, &active_items, 0, false))
    }

    fn is_normal(&self, node: &NodeXml) -> bool {
        node.text.as_deref().is_none_or(|t| t.trim() == t)
            && node
                .attributes
                .iter()
                .all(|a| !self.attributes.contains(&a.name))
            && node.children.iter().all(|c| self.is_normal(c))
    }

    fn active_steps(
        &self,
        active_items: &[usize],
        depth: usize,
        children: &[&NodeXml],
    ) -> Vec<usize> {
        active_items
            .iter()
            .copied()
            .filter(|&i| {
                self.ordered_values
                    .get(i)
                    .and_then(|s| s.steps.get(depth))
                    .is_some_and(|step| children.iter().any(|c| corresponds(step, c)))
            })
            .collect()
    }

    fn is_ordered(&self, active_items: &[usize], depth: usize) -> bool {
        active_items.iter().any(|&i| {
            self.ordered_values
                .get(i)
                .is_some_and(|s| s.steps.len() == depth)
        })
    }
}

/// Does a selector step designate this node?
fn corresponds(step: &SelectorStep, node: &NodeXml) -> bool {
    node.name == step.name
        && step.predicate.as_ref().is_none_or(|(key, value)| {
            node.children.iter().any(|c| {
                c.name == *key && c.text.as_deref().map(str::trim) == Some(value.as_str())
            })
        })
}

fn canonize(
    node: &NodeXml,
    rules: &Compiled,
    active_items: &[usize],
    depth: usize,
    sort_items: bool,
) -> NodeXml {
    let ordered = rules.is_ordered(active_items, depth);
    let mut children: Vec<NodeXml> = node
        .children
        .iter()
        .map(|c| {
            let next_items = rules.active_steps(active_items, depth, &[c]);
            canonize(c, rules, &next_items, depth + 1, sort_items)
        })
        .collect();
    if sort_items && !ordered {
        children.sort_by(compare_nodes);
    }
    let mut attributes: Vec<_> = node
        .attributes
        .iter()
        .filter(|a| !rules.attributes.contains(&a.name))
        .cloned()
        .collect();
    attributes.sort_by(|x, y| {
        (&x.namespace_names, &x.name, &x.value).cmp(&(&y.namespace_names, &y.name, &y.value))
    });
    NodeXml {
        namespace_names: node.namespace_names.clone(),
        name: node.name.clone(),
        attributes,
        children,
        text: own_text(node),
    }
}

fn own_text(node: &NodeXml) -> Option<String> {
    node
        .text
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_string)
}

/// Total order on already canonical nodes.
fn compare_nodes(a: &NodeXml, b: &NodeXml) -> Ordering {
    a.namespace_names
        .cmp(&b.namespace_names)
        .then_with(|| a.name.cmp(&b.name))
        .then_with(|| {
            a.attributes
                .iter()
                .map(|x| (&x.namespace_names, &x.name, &x.value))
                .cmp(
                    b.attributes
                        .iter()
                        .map(|x| (&x.namespace_names, &x.name, &x.value)),
                )
        })
        .then_with(|| a.text.cmp(&b.text))
        .then_with(|| {
            for (x, y) in a.children.iter().zip(&b.children) {
                let order = compare_nodes(x, y);
                if order != Ordering::Equal {
                    return order;
                }
            }
            a.children.len().cmp(&b.children.len())
        })
}

/// Puts a tree into canonical form, to compare without false differences.
///
/// Namespaces by URI (not by prefix), attributes sorted, texts without surrounding spaces,
/// blank text nodes removed, siblings sorted except under a `ordered_lists` path,
/// `ignored_attributes` attributes removed.
///
/// ```no_run
/// use nos_testkit::comparison::{canonicalize, ComparisonRules};
/// use nos_testkit::sim_store::NodeXml;
/// let canonical_form = canonicalize(&NodeXml::element(None, "a"), &ComparisonRules::default());
/// assert_eq!(canonical_form.name, "a");
/// ```
pub fn canonicalize(node: &NodeXml, rules: &ComparisonRules) -> NodeXml {
    let compiled = Compiled::since(rules);
    let active_items: Vec<usize> = (0..compiled.ordered_values.len()).collect();
    canonize(node, &compiled, &active_items, 0, true)
}

// ---------------------------------------------------------------------------------------
// Differences
// ---------------------------------------------------------------------------------------

/// Side of a comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// The `a` capture.
    A,
    /// The `b` capture.
    B,
}

/// Nature of a difference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Nature {
    /// Present in `b` only.
    AbsentInA,
    /// Present in `a` only.
    AbsentInB,
    /// Text or attribute value different.
    DifferentValue {
        /// Value on the `a` side.
        a: String,
        /// Value on the `b` side.
        b: String,
    },
    /// Same elements in a different order (under an ordered list).
    DifferentOrder,
    /// Extra message in the exchanges of one side.
    MessageTooLarge {
        /// The side that has the extra message.
        side: Side,
        /// Position (starting at 0) of the first extra message.
        index: usize,
    },
}

/// A difference found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Difference {
    /// Aspect concerned.
    pub aspect: Aspect,
    /// Device name.
    pub device: String,
    /// Path of the difference (`/` for a device present on one side only).
    pub path: String,
    /// Nature of the difference.
    pub nature: Nature,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Predicate {
    Key(String, String),
    Rank(usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Segment {
    name: String,
    predicate: Option<Predicate>,
}

fn format_path(path_prefix: &str, segments: &[Segment]) -> String {
    if segments.is_empty() {
        return if path_prefix.is_empty() {
            "/".to_string()
        } else {
            path_prefix.to_string()
        };
    }
    let mut output = path_prefix.to_string();
    for segment in segments {
        output.push('/');
        output.push_str(&segment.name);
        match &segment.predicate {
            None => {}
            Some(Predicate::Key(key, value)) => {
                output.push_str(&format!("[{key}='{value}']"));
            }
            Some(Predicate::Rank(rank)) => output.push_str(&format!("[{rank}]")),
        }
    }
    output
}

/// Does a rule selector cover this path (itself or an ancestor)?
fn covers(selector: &Selector, segments: &[Segment]) -> bool {
    selector.steps.len() <= segments.len()
        && selector
            .steps
            .iter()
            .zip(segments)
            .all(|(step, segment)| {
                step.name == segment.name
                    && match (&step.predicate, &segment.predicate) {
                        (None, _) => true,
                        (Some((key, value)), Some(Predicate::Key(c, v))) => key == c && value == v,
                        (Some(_), _) => false,
                    }
            })
}

fn qualified_name(node: &NodeXml) -> String {
    match &node.namespace_names {
        Some(space) => format!("{{{space}}}{}", node.name),
        None => node.name.clone(),
    }
}

/// Comparison engine for two already normalized trees.
struct Engine<'a> {
    aspect: Aspect,
    device: &'a str,
    rules: &'a Compiled,
    path_prefix: String,
    path: Vec<Segment>,
    differences: Vec<Difference>,
    ignored_entries: Vec<(Difference, String)>,
}

type Entry<'x> = (usize, &'x NodeXml);
type Key<'x> = (&'x str, &'x str);

/// Entries matched by rank, grouped by key.
#[derive(Default)]
struct GroupRanks<'x> {
    index: HashMap<Option<Key<'x>>, usize>,
    groups: Vec<(Vec<Entry<'x>>, Vec<Entry<'x>>)>,
}

impl<'x> GroupRanks<'x> {
    fn add(&mut self, key: Option<Key<'x>>, entry: Entry<'x>, side_a: bool) {
        let i = match self.index.get(&key) {
            Some(&i) => i,
            None => {
                self.groups.push((Vec::new(), Vec::new()));
                self.index.insert(key, self.groups.len() - 1);
                self.groups.len() - 1
            }
        };
        if let Some((ga, gb)) = self.groups.get_mut(i) {
            if side_a {
                ga.push(entry);
            } else {
                gb.push(entry);
            }
        }
    }
}

struct Group<'x> {
    name: &'x str,
    a: Vec<Entry<'x>>,
    b: Vec<Entry<'x>>,
}

fn key_of(node: &NodeXml) -> Option<Key<'_>> {
    node
        .children
        .iter()
        .find(|c| c.children.is_empty())
        .map(|c| (c.name.as_str(), c.text.as_deref().unwrap_or("")))
}

impl<'a> Engine<'a> {
    fn new(aspect: Aspect, device: &'a str, rules: &'a Compiled) -> Engine<'a> {
        Engine {
            aspect,
            device,
            rules,
            path_prefix: String::new(),
            path: Vec::new(),
            differences: Vec::new(),
            ignored_entries: Vec::new(),
        }
    }

    fn emit(&mut self, nature: Nature) {
        let difference = Difference {
            aspect: self.aspect,
            device: self.device.to_string(),
            path: format_path(&self.path_prefix, &self.path),
            nature,
        };
        let reason = self
            .rules
            .ignore
            .iter()
            .find(|(selector, _)| covers(selector, &self.path))
            .map(|(_, reason)| reason.clone());
        match reason {
            Some(reason) => self.ignored_entries.push((difference, reason)),
            None => self.differences.push(difference),
        }
    }

    fn with_segment(&mut self, name: &str, predicate: Option<Predicate>, nature: Nature) {
        self.path.push(Segment {
            name: name.to_string(),
            predicate,
        });
        self.emit(nature);
        self.path.pop();
    }

    fn root(&mut self, a: &NodeXml, b: &NodeXml) {
        if a.name != b.name || a.namespace_names != b.namespace_names {
            self.emit(Nature::DifferentValue {
                a: qualified_name(a),
                b: qualified_name(b),
            });
            return;
        }
        let active_items: Vec<usize> = (0..self.rules.ordered_values.len()).collect();
        self.node(a, b, &active_items, 0);
    }

    fn node(&mut self, a: &NodeXml, b: &NodeXml, active_items: &[usize], depth: usize) {
        self.attributes(a, b);
        let (ta, tb) = (
            a.text.as_deref().unwrap_or(""),
            b.text.as_deref().unwrap_or(""),
        );
        if ta != tb {
            self.emit(Nature::DifferentValue {
                a: ta.to_string(),
                b: tb.to_string(),
            });
        }
        self.children(a, b, active_items, depth);
    }

    fn attributes(&mut self, a: &NodeXml, b: &NodeXml) {
        for x in &a.attributes {
            let other = b
                .attributes
                .iter()
                .find(|y| y.name == x.name && y.namespace_names == x.namespace_names);
            let name = format!("@{}", x.name);
            match other {
                Some(y) if y.value == x.value => {}
                Some(y) => self.with_segment(
                    &name,
                    None,
                    Nature::DifferentValue {
                        a: x.value.clone(),
                        b: y.value.clone(),
                    },
                ),
                None => self.with_segment(&name, None, Nature::AbsentInB),
            }
        }
        for y in &b.attributes {
            if !a
                .attributes
                .iter()
                .any(|x| x.name == y.name && x.namespace_names == y.namespace_names)
            {
                self.with_segment(&format!("@{}", y.name), None, Nature::AbsentInA);
            }
        }
    }

    fn children(&mut self, a: &NodeXml, b: &NodeXml, active_items: &[usize], depth: usize) {
        let mut index: HashMap<(Option<&str>, &str), usize> = HashMap::new();
        let mut groups: Vec<Group<'_>> = Vec::new();
        for (side_a, children) in [(true, &a.children), (false, &b.children)] {
            for (i, child) in children.iter().enumerate() {
                let key = (child.namespace_names.as_deref(), child.name.as_str());
                let rank = *index.entry(key).or_insert_with(|| {
                    groups.push(Group {
                        name: child.name.as_str(),
                        a: Vec::new(),
                        b: Vec::new(),
                    });
                    groups.len() - 1
                });
                if let Some(group) = groups.get_mut(rank) {
                    if side_a {
                        group.a.push((i, child));
                    } else {
                        group.b.push((i, child));
                    }
                }
            }
        }
        let mut pairs: Vec<(usize, usize)> = Vec::new();
        for group in &groups {
            self.group(group, active_items, depth, &mut pairs);
        }
        if self.rules.is_ordered(active_items, depth) && !order_preserved(&mut pairs) {
            self.emit(Nature::DifferentOrder);
        }
    }

    fn group(
        &mut self,
        group: &Group<'_>,
        active_items: &[usize],
        depth: usize,
        pairs: &mut Vec<(usize, usize)>,
    ) {
        let name = group.name;
        if group.a.len() < 2 && group.b.len() < 2 {
            self.process(
                name,
                None,
                group.a.first(),
                group.b.first(),
                active_items,
                depth,
                pairs,
            );
            return;
        }
        // Duplicate keys on one side or the other: matched by rank.
        let keys_a: Vec<Option<Key<'_>>> = group.a.iter().map(|e| key_of(e.1)).collect();
        let keys_b: Vec<Option<Key<'_>>> = group.b.iter().map(|e| key_of(e.1)).collect();
        let mut counts: HashMap<Key<'_>, (usize, usize)> = HashMap::new();
        for key in keys_a.iter().flatten() {
            counts.entry(*key).or_default().0 += 1;
        }
        for key in keys_b.iter().flatten() {
            counts.entry(*key).or_default().1 += 1;
        }
        let unique = |key: &Key<'_>| counts.get(key).is_some_and(|&(ca, cb)| ca <= 1 && cb <= 1);
        let mut b_by_key: HashMap<Key<'_>, Entry<'_>> = HashMap::new();
        for (entry, key) in group.b.iter().zip(&keys_b) {
            if let Some(key) = key.filter(|c| unique(c)) {
                b_by_key.insert(key, *entry);
            }
        }
        let mut used_list: HashSet<Key<'_>> = HashSet::new();
        let mut ranks = GroupRanks::default();
        for (entry, key) in group.a.iter().zip(&keys_a) {
            match *key {
                Some(key) if unique(&key) => {
                    let other = b_by_key.get(&key);
                    if other.is_some() {
                        used_list.insert(key);
                    }
                    if identical_items(Some(entry), other, pairs) {
                        continue;
                    }
                    let predicate = Some(Predicate::Key(key.0.to_string(), key.1.to_string()));
                    self.process(
                        name,
                        predicate,
                        Some(entry),
                        other,
                        active_items,
                        depth,
                        pairs,
                    );
                }
                key => ranks.add(key, *entry, true),
            }
        }
        for (entry, key) in group.b.iter().zip(&keys_b) {
            match *key {
                Some(key) if unique(&key) => {
                    if !used_list.contains(&key) {
                        let predicate = Some(Predicate::Key(key.0.to_string(), key.1.to_string()));
                        self.process(
                            name,
                            predicate,
                            None,
                            Some(entry),
                            active_items,
                            depth,
                            pairs,
                        );
                    }
                }
                key => ranks.add(key, *entry, false),
            }
        }
        for (mut ga, mut gb) in ranks.groups {
            sort_canonical(&mut ga);
            sort_canonical(&mut gb);
            for rank in 0..ga.len().max(gb.len()) {
                let predicate = Some(Predicate::Rank(rank + 1));
                self.process(
                    name,
                    predicate,
                    ga.get(rank),
                    gb.get(rank),
                    active_items,
                    depth,
                    pairs,
                );
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn process(
        &mut self,
        name: &str,
        predicate: Option<Predicate>,
        a: Option<&Entry<'_>>,
        b: Option<&Entry<'_>>,
        active_items: &[usize],
        depth: usize,
        pairs: &mut Vec<(usize, usize)>,
    ) {
        match (a, b) {
            (Some(&(ai, x)), Some(&(ib, y))) => {
                pairs.push((ai, ib));
                if x == y {
                    return;
                }
                self.path.push(Segment {
                    name: name.to_string(),
                    predicate,
                });
                let next_items = self.rules.active_steps(active_items, depth, &[x, y]);
                self.node(x, y, &next_items, depth + 1);
                self.path.pop();
            }
            (Some(_), None) => self.with_segment(name, predicate, Nature::AbsentInB),
            (None, Some(_)) => self.with_segment(name, predicate, Nature::AbsentInA),
            (None, None) => {}
        }
    }
}

/// Records the pair and says whether the two subtrees are strictly identical.
fn identical_items(
    a: Option<&Entry<'_>>,
    b: Option<&Entry<'_>>,
    pairs: &mut Vec<(usize, usize)>,
) -> bool {
    match (a, b) {
        (Some(&(ai, x)), Some(&(ib, y))) if x == y => {
            pairs.push((ai, ib));
            true
        }
        _ => false,
    }
}

/// Sorts entries by the canonical form of their subtree.
fn sort_canonical(entries: &mut Vec<Entry<'_>>) {
    if entries.len() < 2 {
        return;
    }
    let empty = Compiled {
        ignore: Vec::new(),
        ordered_values: Vec::new(),
        attributes: Vec::new(),
        operations: Vec::new(),
    };
    let mut with_form: Vec<(NodeXml, Entry<'_>)> = entries
        .iter()
        .map(|e| (canonize(e.1, &empty, &[], 0, true), *e))
        .collect();
    with_form.sort_by(|x, y| compare_nodes(&x.0, &y.0));
    *entries = with_form.into_iter().map(|(_, e)| e).collect();
}

/// Do the pairs keep the same order on both sides?
fn order_preserved(pairs: &mut [(usize, usize)]) -> bool {
    pairs.sort_unstable();
    pairs.windows(2).all(|w| match w {
        [x, y] => x.1 < y.1,
        _ => true,
    })
}

/// Compares two XML trees and lists the differences.
///
/// Both trees are canonicalized with `rules`; the differences covered by an
/// `ignore` rule do not appear here (see [`compare_captures`] to see them).
///
/// ```no_run
/// use nos_testkit::comparison::{compare_xml, Aspect, ComparisonRules};
/// use nos_testkit::sim_store::NodeXml;
/// let a = NodeXml::element(None, "a");
/// let b = NodeXml::element(None, "a");
/// let rules = ComparisonRules::default();
/// assert!(compare_xml(Aspect::Config, "sim-00001", &a, &b, &rules).is_empty());
/// ```
pub fn compare_xml(
    aspect: Aspect,
    device: &str,
    a: &NodeXml,
    b: &NodeXml,
    rules: &ComparisonRules,
) -> Vec<Difference> {
    let compiled = Compiled::since(rules);
    let mut engine = Engine::new(aspect, device, &compiled);
    let (na, count) = (compiled.normalize(a), compiled.normalize(b));
    engine.root(&na, &count);
    engine.differences
}

// ---------------------------------------------------------------------------------------
// Captures
// ---------------------------------------------------------------------------------------

/// Capture folder read in memory.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Capture {
    /// Configurations read, per device.
    pub config: BTreeMap<String, NodeXml>,
    /// Plans, per device.
    pub plan: BTreeMap<String, NodeXml>,
    /// Exchanges, per device.
    pub exchanges: BTreeMap<String, Vec<LogMessage>>,
}

fn reading(path: &Path, e: &std::io::Error) -> ComparisonError {
    ComparisonError::Read {
        path: path.to_path_buf(),
        reason: e.to_string(),
    }
}

fn writing(path: &Path, e: &std::io::Error) -> ComparisonError {
    ComparisonError::Write {
        path: path.to_path_buf(),
        reason: e.to_string(),
    }
}

/// `*.<extension>` files from an optional subfolder, sorted, with their device name.
fn files_of(
    folder: &Path,
    extension: &str,
) -> Result<Vec<(String, PathBuf)>, ComparisonError> {
    if !folder.exists() {
        return Ok(Vec::new());
    }
    let entries = std::fs::read_dir(folder).map_err(|e| reading(folder, &e))?;
    let mut found_all = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| reading(folder, &e))?;
        let path = entry.path();
        if path.extension().and_then(|x| x.to_str()) != Some(extension) || !path.is_file() {
            continue;
        }
        if let Some(name) = path.file_stem() {
            found_all.push((name.to_string_lossy().into_owned(), path));
        }
    }
    found_all.sort();
    Ok(found_all)
}

fn read_text(file: &Path) -> Result<String, ComparisonError> {
    std::fs::read_to_string(file).map_err(|e| reading(file, &e))
}

fn read_xml(file: &Path) -> Result<NodeXml, ComparisonError> {
    let text = read_text(file)?;
    NodeXml::parse(&text).map_err(|error| ComparisonError::Xml {
        path: file.to_path_buf(),
        error,
    })
}

fn create_folder(folder: &Path) -> Result<(), ComparisonError> {
    std::fs::create_dir_all(folder).map_err(|e| writing(folder, &e))
}

/// Path of a capture file; refuses a device name that would leave the folder.
fn file_of(
    folder: &Path,
    sub_folder: &str,
    device: &str,
    extension: &str,
) -> Result<PathBuf, ComparisonError> {
    let sub = folder.join(sub_folder);
    let on = !device.is_empty()
        && device != "."
        && device != ".."
        && !device.contains(['/', '\\', ':', '\0']);
    if !on {
        return Err(ComparisonError::Write {
            path: sub,
            reason: format!("nom d'équipement refusé : {device:?}"),
        });
    }
    create_folder(&sub)?;
    Ok(sub.join(format!("{device}.{extension}")))
}

fn write_text(file: &Path, text: &str) -> Result<(), ComparisonError> {
    std::fs::write(file, text).map_err(|e| writing(file, &e))
}

impl Capture {
    /// Reads a capture folder (optional subfolders `config`, `plan`, `exchanges`).
    ///
    /// # Errors
    ///
    /// [`ComparisonError::Read`], [`ComparisonError::Xml`] or
    /// [`ComparisonError::Log`].
    ///
    /// ```no_run
    /// use std::path::Path;
    /// use nos_testkit::comparison::Capture;
    /// let capture = Capture::do_load(Path::new("captures/nso"));
    /// assert!(capture.is_ok());
    /// ```
    pub fn do_load(folder: &Path) -> Result<Capture, ComparisonError> {
        if !folder.is_dir() {
            return Err(ComparisonError::Read {
                path: folder.to_path_buf(),
                reason: "dossier introuvable ou illisible".to_string(),
            });
        }
        let mut capture = Capture::default();
        for (name, file) in files_of(&folder.join("config"), "xml")? {
            capture.config.insert(name, read_xml(&file)?);
        }
        for (name, file) in files_of(&folder.join("plan"), "xml")? {
            capture.plan.insert(name, read_xml(&file)?);
        }
        for (name, file) in files_of(&folder.join("echanges"), "yaml")? {
            let text = read_text(&file)?;
            let log = log_from_yaml(&text).map_err(|e| ComparisonError::Log {
                path: file.clone(),
                message: e.to_string(),
            })?;
            capture.exchanges.insert(name, log);
        }
        Ok(capture)
    }

    /// Writes the capture into a folder (created if needed), in the format described at the top of the module.
    ///
    /// # Errors
    ///
    /// [`ComparisonError::Write`] if a folder or a file cannot be written.
    ///
    /// ```no_run
    /// use std::path::Path;
    /// use nos_testkit::comparison::Capture;
    /// let r = Capture::default().write(Path::new("captures/vide"));
    /// assert!(r.is_ok());
    /// ```
    pub fn write(&self, folder: &Path) -> Result<(), ComparisonError> {
        create_folder(folder)?;
        for (sub_folder, trees) in [("config", &self.config), ("plan", &self.plan)] {
            for (name, tree) in trees {
                let file = file_of(folder, sub_folder, name, "xml")?;
                write_text(&file, &tree.serialize_indented())?;
            }
        }
        for (name, log) in &self.exchanges {
            let file = file_of(folder, "echanges", name, "yaml")?;
            write_text(&file, &log_to_yaml(log))?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------
// Capture comparison
// ---------------------------------------------------------------------------------------

fn single_side(device: &str, aspect: Aspect, nature: Nature) -> Difference {
    Difference {
        aspect,
        device: device.to_string(),
        path: "/".to_string(),
        nature,
    }
}

fn compare_trees(
    report: &mut ComparisonReport,
    rules: &Compiled,
    aspect: Aspect,
    a: &BTreeMap<String, NodeXml>,
    b: &BTreeMap<String, NodeXml>,
) {
    let names: BTreeSet<&String> = a.keys().chain(b.keys()).collect();
    for name in names {
        match (a.get(name), b.get(name)) {
            (Some(x), Some(y)) => {
                let mut engine = Engine::new(aspect, name, rules);
                engine.root(&rules.normalize(x), &rules.normalize(y));
                report.differences.extend(engine.differences);
                report.ignored_entries.extend(engine.ignored_entries);
            }
            (Some(_), None) => {
                report
                    .differences
                    .push(single_side(name, aspect, Nature::AbsentInB))
            }
            (None, Some(_)) => {
                report
                    .differences
                    .push(single_side(name, aspect, Nature::AbsentInA))
            }
            (None, None) => {}
        }
    }
}

/// Messages received by the device, without `<hello>` and without ignored operations, normalized.
fn messages_comparables(log: &[LogMessage], rules: &Compiled) -> Vec<NodeXml> {
    let mut messages = Vec::new();
    for message in log.iter().filter(|m| m.direction == Direction::Received) {
        let node = match NodeXml::parse(&message.xml) {
            Ok(node) => node,
            Err(_) => NodeXml::element(None, "message-illisible").with_text(&message.xml),
        };
        if node.name == "hello" {
            continue;
        }
        let operation_ignored = node.name == "rpc"
            && node
                .children
                .first()
                .is_some_and(|o| rules.operations.contains(&o.name));
        if operation_ignored {
            continue;
        }
        messages.push(rules.normalize(&node).into_owned());
    }
    messages
}

fn compare_exchanges(
    report: &mut ComparisonReport,
    rules: &Compiled,
    a: &Capture,
    b: &Capture,
) {
    let aspect = Aspect::Exchanges;
    let names: BTreeSet<&String> = a.exchanges.keys().chain(b.exchanges.keys()).collect();
    for name in names {
        let (ja, jb) = match (a.exchanges.get(name), b.exchanges.get(name)) {
            (Some(x), Some(y)) => (x, y),
            (Some(_), None) => {
                report
                    .differences
                    .push(single_side(name, aspect, Nature::AbsentInB));
                continue;
            }
            (None, Some(_)) => {
                report
                    .differences
                    .push(single_side(name, aspect, Nature::AbsentInA));
                continue;
            }
            (None, None) => continue,
        };
        let (my, mb) = (
            messages_comparables(ja, rules),
            messages_comparables(jb, rules),
        );
        let mut engine = Engine::new(aspect, name, rules);
        for (i, (x, y)) in my.iter().zip(&mb).enumerate() {
            engine.path_prefix = format!("#{}", i + 1);
            engine.root(x, y);
        }
        let common = my.len().min(mb.len());
        if my.len() != mb.len() {
            let side = if my.len() > mb.len() {
                Side::A
            } else {
                Side::B
            };
            engine.path_prefix = format!("#{}", common + 1);
            engine.path.clear();
            engine.emit(Nature::MessageTooLarge {
                side,
                index: common,
            });
        }
        report.differences.extend(engine.differences);
        report.ignored_entries.extend(engine.ignored_entries);
    }
}

/// Compares two captures on the requested aspects.
///
/// The exchanges are the messages received by the device (`Direction::Received`), without the `<hello>`,
/// compared **in order**, after removing the operations of `ignored_operations`. Only
/// the `xml` field of each message is compared (after canonicalization): `bytes`,
/// `session_id` and `instant_ms` are **ignored** (1.0 and 1.1 frames differ). A
/// device present on only one side gives a difference at path `/`.
///
/// ```no_run
/// use nos_testkit::comparison::{compare_captures, Aspect, Capture, ComparisonRules};
/// let report = compare_captures(
///     &Capture::default(),
///     &Capture::default(),
///     &ComparisonRules::default(),
///     &[Aspect::Config, Aspect::Exchanges, Aspect::Plan],
/// );
/// assert!(report.is_identical());
/// ```
pub fn compare_captures(
    a: &Capture,
    b: &Capture,
    rules: &ComparisonRules,
    aspects: &[Aspect],
) -> ComparisonReport {
    let compiled = Compiled::since(rules);
    let mut requests: Vec<Aspect> = Vec::new();
    for aspect in aspects {
        if !requests.contains(aspect) {
            requests.push(*aspect);
        }
    }
    let mut report = ComparisonReport {
        aspects: requests.clone(),
        differences: Vec::new(),
        ignored_entries: Vec::new(),
    };
    for aspect in requests {
        match aspect {
            Aspect::Config => {
                compare_trees(&mut report, &compiled, aspect, &a.config, &b.config);
            }
            Aspect::Plan => compare_trees(&mut report, &compiled, aspect, &a.plan, &b.plan),
            Aspect::Exchanges => compare_exchanges(&mut report, &compiled, a, b),
        }
    }
    report
}

// ---------------------------------------------------------------------------------------
// Report
// ---------------------------------------------------------------------------------------

/// Result of a capture comparison.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComparisonReport {
    /// Compared aspects.
    pub aspects: Vec<Aspect>,
    /// Differences not covered by a rule.
    pub differences: Vec<Difference>,
    /// Discarded differences, with the reason of the rule that discards them.
    pub ignored_entries: Vec<(Difference, String)>,
}

fn aspect_name(aspect: Aspect) -> &'static str {
    match aspect {
        Aspect::Config => "config",
        Aspect::Exchanges => "echanges",
        Aspect::Plan => "plan",
    }
}

fn side_name(side: Side) -> &'static str {
    match side {
        Side::A => "a",
        Side::B => "b",
    }
}

fn line(difference: &Difference) -> String {
    let detail = match &difference.nature {
        Nature::AbsentInA => "présent dans b seulement".to_string(),
        Nature::AbsentInB => "présent dans a seulement".to_string(),
        Nature::DifferentValue { a, b } => {
            format!("valeur différente : a = « {a} », b = « {b} »")
        }
        Nature::DifferentOrder => "ordre différent".to_string(),
        Nature::MessageTooLarge { side, index } => {
            format!("message en trop côté {} (index {index})", side_name(*side))
        }
    };
    format!(
        "[{}] {} {} : {detail}",
        aspect_name(difference.aspect),
        difference.device,
        difference.path
    )
}

fn key(name: &str) -> Value {
    Value::String(name.to_string())
}

fn difference_yaml(difference: &Difference, reason: Option<&str>) -> Value {
    let mut table = Mapping::new();
    table.insert(key("aspect"), key(aspect_name(difference.aspect)));
    table.insert(
        key("equipement"),
        Value::String(difference.device.clone()),
    );
    table.insert(key("chemin"), Value::String(difference.path.clone()));
    match &difference.nature {
        Nature::AbsentInA => {
            table.insert(key("nature"), key("absent_dans_a"));
        }
        Nature::AbsentInB => {
            table.insert(key("nature"), key("absent_dans_b"));
        }
        Nature::DifferentValue { a, b } => {
            table.insert(key("nature"), key("valeur_differente"));
            table.insert(key("a"), Value::String(a.clone()));
            table.insert(key("b"), Value::String(b.clone()));
        }
        Nature::DifferentOrder => {
            table.insert(key("nature"), key("ordre_different"));
        }
        Nature::MessageTooLarge { side, index } => {
            table.insert(key("nature"), key("message_en_trop"));
            table.insert(key("cote"), key(side_name(*side)));
            table.insert(key("index"), Value::Number((*index).into()));
        }
    }
    if let Some(reason) = reason {
        table.insert(key("raison"), Value::String(reason.to_string()));
    }
    Value::Mapping(table)
}

impl ComparisonReport {
    /// `true` if there is no difference (ignored differences do not count).
    ///
    /// ```no_run
    /// # fn f(report: &nos_testkit::comparison::ComparisonReport) {
    /// if !report.is_identical() {
    ///     println!("{}", report.text());
    /// }
    /// # }
    /// ```
    pub fn is_identical(&self) -> bool {
        self.differences.is_empty()
    }

    /// Readable text: one line per difference, then the ignored differences with their reason.
    ///
    /// ```no_run
    /// # fn f(report: &nos_testkit::comparison::ComparisonReport) {
    /// let _text = report.text();
    /// # }
    /// ```
    pub fn text(&self) -> String {
        let aspects: Vec<&str> = self.aspects.iter().map(|a| aspect_name(*a)).collect();
        let mut output = format!("Aspects comparés : {}\n", aspects.join(", "));
        if self.differences.is_empty() {
            output.push_str("Aucune différence.\n");
        } else {
            output.push_str(&format!("Différences ({}) :\n", self.differences.len()));
            for difference in &self.differences {
                output.push_str(&format!("  {}\n", line(difference)));
            }
        }
        if !self.ignored_entries.is_empty() {
            output.push_str(&format!(
                "Différences ignorées ({}) :\n",
                self.ignored_entries.len()
            ));
            for (difference, reason) in &self.ignored_entries {
                output.push_str(&format!("  {} -- raison : {reason}\n", line(difference)));
            }
        }
        output
    }

    /// Report in YAML. Fixed keys:
    ///
    /// - `identical`: boolean (`is_identical()`);
    /// - `aspects`: list of `config` | `exchanges` | `plan`;
    /// - `differences`: list of `{aspect, device, path, nature, ...}`;
    /// - `ignored_entries`: same shape plus `reason`.
    ///
    /// `nature` is `absent_dans_a`, `absent_dans_b`, `valeur_differente` (with the keys
    /// `a` and `b`), `ordre_different` or `message_en_trop` (with `side`: `a` | `b`, and
    /// `index`).
    ///
    /// ```no_run
    /// # fn f(report: &nos_testkit::comparison::ComparisonReport) {
    /// let _yaml = report.to_yaml();
    /// # }
    /// ```
    pub fn to_yaml(&self) -> String {
        let mut root = Mapping::new();
        root.insert(key("identique"), Value::Bool(self.is_identical()));
        root.insert(
            key("aspects"),
            Value::Sequence(self.aspects.iter().map(|a| key(aspect_name(*a))).collect()),
        );
        root.insert(
            key("differences"),
            Value::Sequence(
                self.differences
                    .iter()
                    .map(|d| difference_yaml(d, None))
                    .collect(),
            ),
        );
        root.insert(
            key("ignorees"),
            Value::Sequence(
                self.ignored_entries
                    .iter()
                    .map(|(d, reason)| difference_yaml(d, Some(reason)))
                    .collect(),
            ),
        );
        yaml_serde::to_string(&Value::Mapping(root)).unwrap_or_default()
    }
}

/// Comparison error.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ComparisonError {
    /// A file or a folder could not be read.
    #[error("lecture de {path:?} impossible : {reason}")]
    Read {
        /// The path concerned.
        path: PathBuf,
        /// Cause.
        reason: String,
    },
    /// A file or a folder could not be written.
    #[error("écriture de {path:?} impossible : {reason}")]
    Write {
        /// The path concerned.
        path: PathBuf,
        /// Cause.
        reason: String,
    },
    /// An XML file is invalid.
    #[error("XML invalide dans {path:?} : {error}")]
    Xml {
        /// The file concerned.
        path: PathBuf,
        /// The parsing error.
        error: XmlError,
    },
    /// The rules are invalid.
    #[error("règles de comparaison invalides : {message}")]
    Rules {
        /// Description of the problem.
        message: String,
    },
    /// An exchange log is invalid.
    #[error("journal invalide dans {path:?} : {message}")]
    Log {
        /// The file concerned.
        path: PathBuf,
        /// Description of the problem.
        message: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    const DEVICE: &str = "sim-1";

    fn xml(text: &str) -> NodeXml {
        NodeXml::parse(text).unwrap()
    }

    fn compare(a: &str, b: &str) -> Vec<Difference> {
        compare_xml(
            Aspect::Config,
            DEVICE,
            &xml(a),
            &xml(b),
            &ComparisonRules::default(),
        )
    }

    fn paths(differences: &[Difference]) -> Vec<String> {
        differences.iter().map(|d| d.path.clone()).collect()
    }

    // exigence: BRIEF-BANC-3
    #[test]
    fn siblings_same_first_child_fallback_on_rank() {
        let a = "<d><l><e><n>x</n><v>1</v></e><e><n>x</n><v>2</v></e></l></d>";
        let b = "<d><l><e><n>x</n><v>1</v></e><e><n>x</n><v>3</v></e></l></d>";
        let differences = compare(a, b);
        assert_eq!(paths(&differences), vec!["/l/e[2]/v".to_string()]);
        assert_eq!(
            differences[0].nature,
            Nature::DifferentValue {
                a: "2".into(),
                b: "3".into()
            }
        );
        assert!(compare(a, a).is_empty());
        // Extra entry with the duplicated key.
        let c =
            "<d><l><e><n>x</n><v>1</v></e><e><n>x</n><v>2</v></e><e><n>x</n><v>9</v></e></l></d>";
        let differences = compare(a, c);
        assert_eq!(differences.len(), 1, "{differences:?}");
        assert_eq!(differences[0].path, "/l/e[3]");
        assert_eq!(differences[0].nature, Nature::AbsentInA);
    }

    // exigence: BRIEF-BANC-3
    #[test]
    fn empty_text_against_absent_text() {
        assert!(compare("<d><t></t></d>", "<d><t/></d>").is_empty());
        assert!(compare("<d><t>  </t></d>", "<d><t/></d>").is_empty());
        let differences = compare("<d><t>x</t></d>", "<d><t/></d>");
        assert_eq!(
            differences[0].nature,
            Nature::DifferentValue {
                a: "x".into(),
                b: String::new()
            }
        );
    }

    // exigence: BRIEF-BANC-3
    #[test]
    fn attributes_and_root() {
        let differences = compare(r#"<d><t k="1" j="2"/></d>"#, r#"<d><t k="2" z="3"/></d>"#);
        let mut seen_items = paths(&differences);
        seen_items.sort();
        assert_eq!(seen_items, vec!["/t/@j", "/t/@k", "/t/@z"]);
        let k = differences.iter().find(|d| d.path == "/t/@k").unwrap();
        assert_eq!(
            k.nature,
            Nature::DifferentValue {
                a: "1".into(),
                b: "2".into()
            }
        );
        let j = differences.iter().find(|d| d.path == "/t/@j").unwrap();
        assert_eq!(j.nature, Nature::AbsentInB);
        let z = differences.iter().find(|d| d.path == "/t/@z").unwrap();
        assert_eq!(z.nature, Nature::AbsentInA);

        let root = compare("<data xmlns=\"urn:a\"/>", "<config xmlns=\"urn:a\"/>");
        assert_eq!(root.len(), 1);
        assert_eq!(root[0].path, "/");
        assert_eq!(
            root[0].nature,
            Nature::DifferentValue {
                a: "{urn:a}data".into(),
                b: "{urn:a}config".into()
            }
        );
    }

    // exigence: BRIEF-TEST-5
    #[test]
    fn yaml_rule_limits() {
        assert_eq!(
            ComparisonRules::from_yaml(""),
            Ok(ComparisonRules::default())
        );
        let solely = ComparisonRules::from_yaml("ignored_operations: [get]\n").unwrap();
        assert_eq!(solely.ignored_attributes, vec!["message-id".to_string()]);
        for invalid in [
            "inconnue: 1\n",
            "ignore:\n  - {path: horloge, reason: r, decision: d}\n",
            "ordered_lists: [\"sans-barre\"]\n",
            "ignore:\n  - {path: /a, reason: \"  \", decision: d}\n",
            "ignore:\n  - {path: /a, reason: r, decision: \"\"}\n",
        ] {
            assert!(
                matches!(
                    ComparisonRules::from_yaml(invalid),
                    Err(ComparisonError::Rules { .. })
                ),
                "{invalid}"
            );
        }
    }

    // exigence: BRIEF-TEST-5
    #[test]
    fn rule_with_predicate() {
        let rules = ComparisonRules {
            ignore: vec![IgnoreRule {
                path: "/l/e[n='b']".into(),
                reason: "r".into(),
                decision: "d".into(),
            }],
            ..ComparisonRules::default()
        };
        let a = xml("<d><l><e><n>a</n><v>1</v></e><e><n>b</n><v>1</v></e></l></d>");
        let b = xml("<d><l><e><n>a</n><v>2</v></e><e><n>b</n><v>2</v></e></l></d>");
        let differences = compare_xml(Aspect::Plan, DEVICE, &a, &b, &rules);
        assert_eq!(paths(&differences), vec!["/l/e[n='a']/v".to_string()]);
        let mut ca = Capture::default();
        let mut cb = Capture::default();
        ca.plan.insert(DEVICE.into(), a);
        cb.plan.insert(DEVICE.into(), b);
        let report = compare_captures(&ca, &cb, &rules, &[Aspect::Plan, Aspect::Plan]);
        assert_eq!(report.aspects, vec![Aspect::Plan]);
        assert_eq!(report.ignored_entries.len(), 1);
        assert_eq!(report.ignored_entries[0].0.path, "/l/e[n='b']/v");
        assert_eq!(report.ignored_entries[0].1, "r");
    }

    // exigence: BRIEF-BANC-3
    #[test]
    fn ordered_lists_with_predicate_and_absent() {
        let rules = ComparisonRules {
            ordered_lists: vec!["/acl[nom='x']/regles".into()],
            ..ComparisonRules::default()
        };
        let model = |order: &[&str]| {
            let body: String = order.iter().map(|r| format!("<r><i>{r}</i></r>")).collect();
            xml(&format!(
                "<d><acl><nom>x</nom><regles>{body}</regles></acl></d>"
            ))
        };
        let reference = model(&["1", "2", "3"]);
        let seq = |o: &[&str]| compare_xml(Aspect::Config, DEVICE, &model(o), &reference, &rules);
        assert!(seq(&["1", "2", "3"]).is_empty());
        let d = seq(&["3", "1", "2"]);
        assert_eq!(d.len(), 1, "{d:?}");
        assert_eq!(d[0].nature, Nature::DifferentOrder);
        assert_eq!(d[0].path, "/acl/regles");
        // A missing item is not an order change.
        let d = seq(&["1", "3"]);
        assert_eq!(d.len(), 1, "{d:?}");
        assert_eq!(d[0].nature, Nature::AbsentInA);
    }

    // exigence: BRIEF-BANC-3
    #[test]
    fn ordered_list_only_at_requested_path() {
        let rules = ComparisonRules {
            ordered_lists: vec!["/acl/regles".into()],
            ..ComparisonRules::default()
        };
        let model = |order: &[&str]| {
            let body: String = order.iter().map(|r| format!("<r><i>{r}</i></r>")).collect();
            xml(&format!("<d><autre><regles>{body}</regles></autre></d>"))
        };
        let d = compare_xml(
            Aspect::Config,
            DEVICE,
            &model(&["1", "2"]),
            &model(&["2", "1"]),
            &rules,
        );
        assert!(d.is_empty(), "{d:?}");
    }

    // exigence: BRIEF-BANC-3
    #[test]
    fn matching_keys_and_ranks_limited() {
        let e = |n: &str, v: &str| format!("<e><n>{n}</n><v>{v}</v></e>");
        let doc = |entries: &[String]| format!("<d><l>{}</l></d>", entries.concat());
        // One sibling on one side, two on the other: nothing is lost.
        let d = compare(&doc(&[e("x", "1")]), &doc(&[e("x", "1"), e("y", "2")]));
        assert_eq!(paths(&d), vec!["/l/e[n='y']".to_string()], "{d:?}");
        assert_eq!(d[0].nature, Nature::AbsentInA);
        // Unique key on one side, duplicated on the other (in both directions).
        let one = doc(&[e("x", "1")]);
        let two = doc(&[e("x", "1"), e("x", "2")]);
        let d = compare(&one, &two);
        assert_eq!(paths(&d), vec!["/l/e[2]".to_string()], "{d:?}");
        assert_eq!(d[0].nature, Nature::AbsentInA);
        let d = compare(&two, &one);
        assert_eq!(paths(&d), vec!["/l/e[2]".to_string()], "{d:?}");
        assert_eq!(d[0].nature, Nature::AbsentInB);
        // The canonical sort makes rank matching independent of order.
        let without_key = |a: &str, b: &str| {
            format!("<d><l><e><s><x>{a}</x></s></e><e><s><x>{b}</x></s></e></l></d>")
        };
        assert!(compare(&without_key("2", "1"), &without_key("1", "2")).is_empty());
        let three = |a: &str, b: &str, c: &str| {
            format!(
                "<d><l><e><s><x>{a}</x></s></e><e><s><x>{b}</x></s></e><e><s><x>{c}</x></s></e></l></d>"
            )
        };
        assert!(compare(&three("3", "1", "2"), &three("1", "2", "3")).is_empty());
        let d = compare(&without_key("2", "1"), &without_key("1", "3"));
        assert_eq!(paths(&d), vec!["/l/e[2]/s/x".to_string()], "{d:?}");
    }

    // exigence: BRIEF-BANC-3
    #[test]
    fn ordered_list_chosen_by_predicate() {
        let rules = ComparisonRules {
            ordered_lists: vec!["/acl[nom='x']/regles".into()],
            ..ComparisonRules::default()
        };
        let acl = |name: &str, order: &[&str]| {
            let body: String = order.iter().map(|r| format!("<r><i>{r}</i></r>")).collect();
            format!("<acl><nom>{name}</nom><regles>{body}</regles></acl>")
        };
        let doc = |x: &[&str], y: &[&str]| xml(&format!("<d>{}{}</d>", acl("x", x), acl("y", y)));
        let d = compare_xml(
            Aspect::Config,
            DEVICE,
            &doc(&["1", "2"], &["1", "2"]),
            &doc(&["2", "1"], &["2", "1"]),
            &rules,
        );
        assert_eq!(d.len(), 1, "{d:?}");
        assert_eq!(d[0].nature, Nature::DifferentOrder);
        assert_eq!(d[0].path, "/acl[nom='x']/regles");
        // Another value of the key, or another child with the same text, is not enough.
        let other = xml(
            "<d><acl><nom>y</nom><regles><r><i>1</i></r><r><i>2</i></r></regles></acl><acl><autre>x</autre><regles><r><i>1</i></r><r><i>2</i></r></regles></acl></d>",
        );
        let inverse = xml(
            "<d><acl><nom>y</nom><regles><r><i>2</i></r><r><i>1</i></r></regles></acl><acl><autre>x</autre><regles><r><i>2</i></r><r><i>1</i></r></regles></acl></d>",
        );
        let d = compare_xml(Aspect::Config, DEVICE, &other, &inverse, &rules);
        assert!(d.is_empty(), "{d:?}");
    }

    // exigence: BRIEF-BANC-3
    #[test]
    fn load_ignores_folders_named_like_file() {
        let folder = std::env::temp_dir().join(format!("nos-wp018-dir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(folder.join("config").join("faux.xml")).unwrap();
        std::fs::write(folder.join("config").join("sim-1.xml"), "<data/>").unwrap();
        std::fs::write(folder.join("config").join("notes.txt"), "pas du xml").unwrap();
        let capture = Capture::do_load(&folder).unwrap();
        let _ = std::fs::remove_dir_all(&folder);
        assert_eq!(
            capture.config.keys().cloned().collect::<Vec<_>>(),
            vec!["sim-1".to_string()]
        );
    }

    fn msg(direction: Direction, xml: &str) -> LogMessage {
        LogMessage {
            session_id: 1,
            direction,
            instant_ms: 0,
            xml: xml.to_string(),
            bytes: Vec::new(),
        }
    }

    fn exchanges(messages: Vec<LogMessage>) -> Capture {
        let mut c = Capture::default();
        c.exchanges.insert(DEVICE.into(), messages);
        c
    }

    // exigence: BRIEF-BANC-3
    #[test]
    fn exchanges_unreadable_and_missing() {
        let rules = ComparisonRules::default();
        let aspects = [Aspect::Exchanges];
        let a = exchanges(vec![msg(Direction::Received, "<rpc><lock/></rpc>")]);
        let b = exchanges(vec![msg(Direction::Received, "pas du xml <")]);
        let r = compare_captures(&a, &b, &rules, &aspects);
        assert_eq!(r.differences.len(), 1, "{:?}", r.differences);
        assert_eq!(r.differences[0].path, "#1");
        // Empty logs: identical; a device on one side only.
        let empty = exchanges(Vec::new());
        assert!(compare_captures(&empty, &empty, &rules, &aspects).is_identical());
        let r = compare_captures(&a, &Capture::default(), &rules, &aspects);
        assert_eq!(r.differences.len(), 1);
        assert_eq!(r.differences[0].path, "/");
        assert_eq!(r.differences[0].nature, Nature::AbsentInB);
        let r = compare_captures(&Capture::default(), &a, &rules, &aspects);
        assert_eq!(r.differences[0].nature, Nature::AbsentInA);
        // An extra message on side a, against an empty log on the other side.
        let r = compare_captures(&a, &empty, &rules, &aspects);
        assert_eq!(
            r.differences[0].nature,
            Nature::MessageTooLarge {
                side: Side::A,
                index: 0
            }
        );
        assert_eq!(r.differences[0].path, "#1");
    }

    // exigence: BRIEF-TEST-5
    #[test]
    fn rule_ignore_on_exchanges() {
        let rules = ComparisonRules {
            ignore: vec![IgnoreRule {
                path: "/edit-config/note".into(),
                reason: "libre".into(),
                decision: "d".into(),
            }],
            ..ComparisonRules::default()
        };
        let rpc = |n: &str| format!("<rpc><edit-config><note>{n}</note></edit-config></rpc>");
        let a = exchanges(vec![msg(Direction::Received, &rpc("1"))]);
        let b = exchanges(vec![msg(Direction::Received, &rpc("2"))]);
        let r = compare_captures(&a, &b, &rules, &[Aspect::Exchanges]);
        assert!(r.is_identical());
        assert_eq!(r.ignored_entries.len(), 1);
        assert_eq!(r.ignored_entries[0].0.path, "#1/edit-config/note");
    }

    // exigence: BRIEF-BANC-3
    #[test]
    fn write_rejects_dangerous_names() {
        let folder = std::env::temp_dir().join(format!("nos-wp018-src-{}", std::process::id()));
        for name in ["", ".", "..", "a/b", "a\\b", "c:x"] {
            let mut c = Capture::default();
            c.config.insert(name.to_string(), xml("<data/>"));
            assert!(
                matches!(c.write(&folder), Err(ComparisonError::Write { .. })),
                "{name:?}"
            );
        }
        // A « folder » that is a file: error, no panic.
        let file = folder.join("fichier");
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(&file, "x").unwrap();
        assert!(matches!(
            Capture::default().write(&file),
            Err(ComparisonError::Write { .. })
        ));
        assert!(matches!(
            Capture::do_load(&file),
            Err(ComparisonError::Read { .. })
        ));
        let _ = std::fs::remove_dir_all(&folder);
    }

    // exigence: BRIEF-TEST-5
    #[test]
    fn report_text_deterministic_and_complete() {
        let report = ComparisonReport {
            aspects: vec![Aspect::Exchanges],
            differences: vec![
                Difference {
                    aspect: Aspect::Exchanges,
                    device: DEVICE.into(),
                    path: "#2".into(),
                    nature: Nature::MessageTooLarge {
                        side: Side::B,
                        index: 1,
                    },
                },
                Difference {
                    aspect: Aspect::Exchanges,
                    device: DEVICE.into(),
                    path: "/x".into(),
                    nature: Nature::DifferentOrder,
                },
            ],
            ignored_entries: Vec::new(),
        };
        assert_eq!(
            report.text(),
            "Aspects comparés : echanges\nDifférences (2) :\n  [echanges] sim-1 #2 : message en trop côté b (index 1)\n  [echanges] sim-1 /x : ordre différent\n"
        );
        let empty = ComparisonReport {
            aspects: Vec::new(),
            differences: Vec::new(),
            ignored_entries: Vec::new(),
        };
        assert_eq!(empty.text(), "Aspects comparés : \nAucune différence.\n");
        assert!(empty.to_yaml().contains("identique: true"));
    }

    // exigence: BRIEF-TEST-5
    #[test]
    fn path_and_coverage() {
        let segments = vec![
            Segment {
                name: "a".into(),
                predicate: Some(Predicate::Key("k".into(), "v".into())),
            },
            Segment {
                name: "b".into(),
                predicate: Some(Predicate::Rank(2)),
            },
        ];
        assert_eq!(format_path("", &segments), "/a[k='v']/b[2]");
        assert_eq!(format_path("#3", &segments), "#3/a[k='v']/b[2]");
        assert_eq!(format_path("", &[]), "/");
        assert_eq!(format_path("#3", &[]), "#3");
        let salt = |t: &str| Selector::parse(t).unwrap();
        assert!(covers(&salt("/a"), &segments));
        assert!(covers(&salt("/a[k='v']/b"), &segments));
        assert!(!covers(&salt("/a[k='w']"), &segments));
        assert!(!covers(&salt("/a/b[x='1']"), &segments));
        assert!(!covers(&salt("/a/b/c"), &segments));
        assert!(!covers(&salt("/b"), &segments));
    }

    fn big_config(n: usize, variant: bool) -> NodeXml {
        let mut body = String::new();
        for i in 0..n {
            let mtu = if variant && i % 1000 == 7 {
                9000
            } else {
                1500
            };
            body.push_str(&format!(
                "<interface><name>e{i}</name><mtu>{mtu}</mtu><description>lien {i}</description><actif>true</actif></interface>"
            ));
        }
        xml(&format!(
            "<data xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><interfaces xmlns=\"urn:t\">{body}</interfaces></data>"
        ))
    }

    // exigence: BRIEF-TEST-5
    #[test]
    fn perf_compare_50000_lines() {
        // 12 500 interfaces of 4 leaves: more than 50 000 lines.
        let a = big_config(12_500, false);
        let b = big_config(12_500, true);
        let lines = a.serialize_indented().lines().count();
        assert!(lines >= 50_000, "{lines}");
        let start = Instant::now();
        let differences = compare_xml(Aspect::Config, DEVICE, &a, &b, &ComparisonRules::default());
        let duration = start.elapsed();
        assert_eq!(differences.len(), 13);
        println!("perf_comparer_50000_lignes : {duration:?}");
        assert!(duration.as_secs_f64() < 2.0, "{duration:?}");
    }
}
