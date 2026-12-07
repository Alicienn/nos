//! Service memory (FASTMAP): what each instance wrote at the devices, so as to undo it
//! exactly (contract of WP302, body of WP315).
//!
//! The memory records, for each device config node touched by an instance: if it existed
//! before the first instance, its original value, its reference counter and its back
//! pointers. Full rules: proposal §4. Everything is deterministic (`BTreeMap` everywhere).

use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use nos_data::diff::Difference;
use nos_data::path::DataPath;
use nos_data::tree::{DataTree, NodeView, Position};
use nos_data::value::DataValue;
use nos_store::engine::CommitNumber;
use nos_txn::tracked::IdTransaction;

use crate::cycle::PlanService;
use crate::errors::ServiceError;
use crate::template::OperationTemplate;
use crate::template::evaluation::{Effects, PositionInsertion};

/// Config of each device concerned, by device name (alphabetical order).
pub type DevicesState = BTreeMap<String, DataTree>;

/// Identifier of a service instance: the canonical text of its path, for example
/// `/l3vpn:vpn[name='v1']`. `Ord` = byte order of the text (this is FASTMAP's evaluation order).
///
/// ```
/// use nos_services::memory::IdInstance;
/// use nos_data::path::DataPath;
///
/// # fn example() -> Result<(), nos_data::errors::DataError> {
/// let path = DataPath::parse("/l3vpn:vpn[name='v1']")?;
/// let id = IdInstance::from_path(&path);
/// assert_eq!(id.text(), "/l3vpn:vpn[name='v1']");
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IdInstance(String);

impl IdInstance {
    /// Identifier of the given path (its `Display`). Written function.
    pub fn from_path(path: &DataPath) -> IdInstance {
        IdInstance(path.to_string())
    }

    /// Composite FASTMAP memory key isolated per `(instance, component_type, component_name, state)`.
    pub fn for_nano_state(
        instance: &IdInstance,
        component_type: &str,
        component_name: &str,
        state: &str,
    ) -> IdInstance {
        IdInstance(format!(
            "{}#nano#{}#{}#{}",
            instance.text(),
            component_type,
            component_name,
            state
        ))
    }

    /// The canonical text. Written function.
    ///
    /// ```
    /// # fn example(id: &nos_services::memory::IdInstance) {
    /// assert!(id.text().starts_with('/'));
    /// # }
    /// ```
    pub fn text(&self) -> &str {
        &self.0
    }

    /// Reads the path back. Error: `Data` if the text
    /// is not a path (hand-made identifier).
    ///
    /// ```no_run
    /// # fn example(id: &nos_services::memory::IdInstance) -> Result<(), nos_services::errors::ServiceError> {
    /// let _path = id.path()?;
    /// # Ok(()) }
    /// ```
    pub fn path(&self) -> Result<DataPath, ServiceError> {
        DataPath::parse(&self.0).map_err(data)
    }
}

fn data(e: nos_data::errors::DataError) -> ServiceError {
    ServiceError::Data(Box::new(e))
}
fn corrupted_entry(reason: &str) -> ServiceError {
    ServiceError::CorruptedMemory {
        reason: reason.to_owned(),
    }
}

fn differences(
    prior: &DevicesState,
    after: &DevicesState,
) -> Result<NetModifications, ServiceError> {
    let mut outcome = BTreeMap::new();
    for (name, a) in prior {
        if let Some(b) = after.get(name) {
            let d = nos_data::diff::diff(a, b).map_err(data)?;
            if !d.is_empty() {
                outcome.insert(name.clone(), d);
            }
        }
    }
    Ok(NetModifications::new_value(outcome))
}

pub(crate) fn apply_effect(
    tree: &mut DataTree,
    effect: &crate::template::evaluation::DeviceEffect,
) -> Result<(), ServiceError> {
    let exists = tree.obtain(&effect.path).is_some();
    if effect.operation == OperationTemplate::WithoutCreation && !exists {
        return Ok(());
    }
    if matches!(
        effect.operation,
        OperationTemplate::Deletion | OperationTemplate::Replacement
    ) && exists
    {
        tree.delete(&effect.path).map_err(data)?;
    }
    if effect.operation == OperationTemplate::Deletion {
        return Ok(());
    }
    if let Some(value) = &effect.value {
        tree.define_leaf(&effect.path, value.clone())
            .map_err(data)?;
    } else if tree.obtain(&effect.path).is_none() {
        tree.create(&effect.path).map_err(data)?;
    }
    if let Some(position) = &effect.insertion {
        place(tree, &effect.path, position).map_err(data)?;
    }
    Ok(())
}

fn place(
    tree: &mut DataTree,
    path: &DataPath,
    p: &PositionInsertion,
) -> Result<(), nos_data::errors::DataError> {
    let position = match p {
        PositionInsertion::First => Position::First,
        PositionInsertion::Last => Position::Last,
        PositionInsertion::Before(e) => Position::Before(e.predicate.clone()),
        PositionInsertion::After(e) => Position::After(e.predicate.clone()),
    };
    tree.place(path, position)
}

fn reference_position_present(
    tree: &DataTree,
    path: &DataPath,
    position: &PositionInsertion,
) -> bool {
    let step = match position {
        PositionInsertion::Before(step) | PositionInsertion::After(step) => step,
        PositionInsertion::First | PositionInsertion::Last => return true,
    };
    let mut steps = path
        .parent()
        .map_or_else(Vec::new, |parent| parent.steps().to_vec());
    steps.push(step.clone());
    tree.obtain(&DataPath::from_steps(steps)).is_some()
}

fn position_of_node(tree: &DataTree, path: &DataPath) -> Option<PositionInsertion> {
    tree.obtain(path)?;
    if !path.resolve(tree.schema()).ok()?.1.ordered_by_user() {
        return None;
    }
    let parent = path.parent()?;
    let step = path.last_step()?;
    let siblings: Vec<_> = children_of_parent(tree, Some(&parent))
        .into_iter()
        .filter(|c| {
            c.last_step()
                .is_some_and(|e| e.module == step.module && e.name == step.name)
        })
        .map(|c| c.last_step().cloned())
        .collect();
    let i = siblings.iter().position(|e| e.as_ref() == Some(step))?;
    if i + 1 < siblings.len() {
        Some(PositionInsertion::Before(siblings[i + 1].clone()?))
    } else if i > 0 {
        Some(PositionInsertion::After(siblings[i - 1].clone()?))
    } else {
        Some(PositionInsertion::First)
    }
}

fn children_of_parent(tree: &DataTree, parent: Option<&DataPath>) -> Vec<DataPath> {
    match parent.filter(|path| path.depth() > 0) {
        Some(path) => tree
            .obtain(path)
            .map(|view| {
                view.children()
                    .into_iter()
                    .map(|child| child.path())
                    .collect()
            })
            .unwrap_or_default(),
        None => tree.roots().into_iter().map(|root| root.path()).collect(),
    }
}

fn position_in_order(order: &[DataPath], path: &DataPath) -> Option<PositionInsertion> {
    let index = order.iter().position(|c| c == path)?;
    if index == 0 {
        Some(PositionInsertion::First)
    } else {
        Some(PositionInsertion::After(
            order[index - 1].last_step()?.clone(),
        ))
    }
}

type NodeKey = (String, DataPath);
type ListKey = (String, Option<DataPath>, Option<String>, String);

const MEMORY_PARTITIONS_PER_PAGE: usize = 64;
const MEMORY_PAGE_COUNT: usize = 64;
const MEMORY_PARTITION_COUNT: usize = MEMORY_PARTITIONS_PER_PAGE * MEMORY_PAGE_COUNT;
type PageTable<K, V> = Vec<Arc<BTreeMap<K, V>>>;
type PagesTable<K, V> = Arc<Vec<Arc<PageTable<K, V>>>>;
type PageSet<K> = Vec<Arc<BTreeSet<K>>>;
type PagesSet<K> = Arc<Vec<Arc<PageSet<K>>>>;

/// Persistent partitioned table: a fork shares only the roots, a write copies
/// only a small fixed array of roots and the affected partition.
struct SharedTable<K, V>(PagesTable<K, V>, usize);

impl<K, V> Clone for SharedTable<K, V> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0), self.1)
    }
}

impl<K: Ord + Hash, V> SharedTable<K, V> {
    fn new_value() -> Self {
        let empty = Arc::new(BTreeMap::new());
        let empty_page = Arc::new(vec![empty; MEMORY_PARTITIONS_PER_PAGE]);
        Self(Arc::new(vec![empty_page; MEMORY_PAGE_COUNT]), 0)
    }

    fn partition(key: &K) -> usize {
        let mut hash = DefaultHasher::new();
        key.hash(&mut hash);
        hash.finish() as usize % MEMORY_PARTITION_COUNT
    }

    fn get(&self, key: &K) -> Option<&V> {
        let partition = Self::partition(key);
        self.0[partition / MEMORY_PARTITIONS_PER_PAGE][partition % MEMORY_PARTITIONS_PER_PAGE]
            .get(key)
    }

    fn contains_key(&self, key: &K) -> bool {
        self.get(key).is_some()
    }

    fn len(&self) -> usize {
        self.1
    }

    fn insert(&mut self, key: K, value: V) -> Option<V>
    where
        K: Clone,
        V: Clone,
    {
        let partition = Self::partition(&key);
        let page = partition / MEMORY_PARTITIONS_PER_PAGE;
        let slot = partition % MEMORY_PARTITIONS_PER_PAGE;
        let pages = Arc::make_mut(&mut self.0);
        let shards = Arc::make_mut(&mut pages[page]);
        let old = Arc::make_mut(&mut shards[slot]).insert(key, value);
        if old.is_none() {
            self.1 += 1;
        }
        old
    }

    fn get_mut_or_insert_with(&mut self, key: K, value: impl FnOnce() -> V) -> &mut V
    where
        K: Clone,
        V: Clone,
    {
        let partition = Self::partition(&key);
        let page = partition / MEMORY_PARTITIONS_PER_PAGE;
        let slot = partition % MEMORY_PARTITIONS_PER_PAGE;
        let pages = Arc::make_mut(&mut self.0);
        let shards = Arc::make_mut(&mut pages[page]);
        let existed = shards[slot].contains_key(&key);
        let entry = Arc::make_mut(&mut shards[slot])
            .entry(key)
            .or_insert_with(value);
        if !existed {
            self.1 += 1;
        }
        entry
    }

    fn get_mut(&mut self, key: &K) -> Option<&mut V>
    where
        K: Clone,
        V: Clone,
    {
        let partition = Self::partition(key);
        let pages = Arc::make_mut(&mut self.0);
        let shards = Arc::make_mut(&mut pages[partition / MEMORY_PARTITIONS_PER_PAGE]);
        Arc::make_mut(&mut shards[partition % MEMORY_PARTITIONS_PER_PAGE]).get_mut(key)
    }

    fn remove(&mut self, key: &K) -> Option<V>
    where
        K: Clone,
        V: Clone,
    {
        let partition = Self::partition(key);
        let pages = Arc::make_mut(&mut self.0);
        let shards = Arc::make_mut(&mut pages[partition / MEMORY_PARTITIONS_PER_PAGE]);
        let old = Arc::make_mut(&mut shards[partition % MEMORY_PARTITIONS_PER_PAGE]).remove(key);
        if old.is_some() {
            self.1 -= 1;
        }
        old
    }

    fn iter(&self) -> std::vec::IntoIter<(&K, &V)> {
        self.0
            .iter()
            .flat_map(|page| page.iter())
            .flat_map(|partition| partition.iter())
            .collect::<Vec<_>>()
            .into_iter()
    }

    fn iter_ordered(&self) -> std::vec::IntoIter<(&K, &V)> {
        let mut entries = self.iter().collect::<Vec<_>>();
        entries.sort_by(|a, b| a.0.cmp(b.0));
        entries.into_iter()
    }

    fn keys(&self) -> std::vec::IntoIter<&K> {
        self.iter_ordered()
            .map(|(key, _)| key)
            .collect::<Vec<_>>()
            .into_iter()
    }
}

impl<K: Ord + Hash, V: PartialEq> PartialEq for SharedTable<K, V> {
    fn eq(&self, other: &Self) -> bool {
        self.iter_ordered().eq(other.iter_ordered())
    }
}

impl<K: Ord + Hash, V: Eq> Eq for SharedTable<K, V> {}

/// Persistent set of the instances of an index, partitioned by identifier.
struct SharedSet<K>(PagesSet<K>, usize, Arc<BTreeSet<usize>>, Option<K>);

impl<K: Clone> Clone for SharedSet<K> {
    fn clone(&self) -> Self {
        Self(
            Arc::clone(&self.0),
            self.1,
            Arc::clone(&self.2),
            self.3.clone(),
        )
    }
}

impl<K: Ord + Hash> SharedSet<K> {
    fn new() -> Self {
        let empty = Arc::new(BTreeSet::new());
        let empty_page = Arc::new(vec![empty; MEMORY_PARTITIONS_PER_PAGE]);
        Self(
            Arc::new(vec![empty_page; MEMORY_PAGE_COUNT]),
            0,
            Arc::new(BTreeSet::new()),
            None,
        )
    }

    fn from_collection(elements: BTreeSet<K>) -> Self
    where
        K: Clone,
    {
        let mut outcome = Self::new();
        for element in elements {
            outcome.insert(element);
        }
        outcome
    }

    fn partition(key: &K) -> usize {
        let mut hash = DefaultHasher::new();
        key.hash(&mut hash);
        hash.finish() as usize % MEMORY_PARTITION_COUNT
    }

    fn insert(&mut self, key: K)
    where
        K: Clone,
    {
        let becomes_first = self.3.as_ref().is_none_or(|first_one| &key < first_one);
        let new_first = becomes_first.then(|| key.clone());
        let partition = Self::partition(&key);
        let page = partition / MEMORY_PARTITIONS_PER_PAGE;
        let slot = partition % MEMORY_PARTITIONS_PER_PAGE;
        let pages = Arc::make_mut(&mut self.0);
        let shards = Arc::make_mut(&mut pages[page]);
        let empty_partition = shards[slot].is_empty();
        if Arc::make_mut(&mut shards[slot]).insert(key) {
            self.1 += 1;
            if empty_partition {
                Arc::make_mut(&mut self.2).insert(partition);
            }
            if becomes_first {
                self.3 = new_first;
            }
        }
    }

    fn remove(&mut self, key: &K) -> bool
    where
        K: Clone,
    {
        let partition = Self::partition(key);
        let page = partition / MEMORY_PARTITIONS_PER_PAGE;
        let slot = partition % MEMORY_PARTITIONS_PER_PAGE;
        let removed = {
            let pages = Arc::make_mut(&mut self.0);
            let shards = Arc::make_mut(&mut pages[page]);
            Arc::make_mut(&mut shards[slot]).remove(key)
        };
        if removed {
            self.1 -= 1;
            if self.0[page][slot].is_empty() {
                Arc::make_mut(&mut self.2).remove(&partition);
            }
            if self.3.as_ref() == Some(key) {
                self.3 = self
                    .2
                    .iter()
                    .filter_map(|partition| {
                        let page = *partition / MEMORY_PARTITIONS_PER_PAGE;
                        let slot = *partition % MEMORY_PARTITIONS_PER_PAGE;
                        self.0[page][slot].first()
                    })
                    .min()
                    .cloned();
            }
        }
        removed
    }

    fn iter(&self) -> impl Iterator<Item = &K> {
        self.2.iter().flat_map(|partition| {
            let page = *partition / MEMORY_PARTITIONS_PER_PAGE;
            let slot = *partition % MEMORY_PARTITIONS_PER_PAGE;
            self.0[page][slot].iter()
        })
    }

    fn iter_ordered(&self) -> std::vec::IntoIter<&K> {
        let mut elements = self.iter().collect::<Vec<_>>();
        elements.sort();
        elements.into_iter()
    }

    fn first(&self) -> Option<&K> {
        self.3.as_ref()
    }

    fn is_empty(&self) -> bool {
        self.1 == 0
    }

    fn len(&self) -> usize {
        self.1
    }

    fn has_other(&self, key: &K) -> bool {
        self.1 > 1 || (self.1 == 1 && self.3.as_ref() != Some(key))
    }
}

fn list_key(device: &str, path: &DataPath) -> Option<ListKey> {
    let step = path.last_step()?;
    Some((
        device.to_owned(),
        path.parent(),
        step.module.clone(),
        step.name.clone(),
    ))
}

fn info_target_nodes(
    tree: &DataTree,
    path: &DataPath,
    include_descendants: bool,
) -> BTreeMap<DataPath, (Option<DataValue>, bool)> {
    fn add(
        view: NodeView<'_>,
        include_descendants: bool,
        outcome: &mut BTreeMap<DataPath, (Option<DataValue>, bool)>,
    ) {
        let path = view.path();
        let trackable = !matches!(
            view.schema().kind(),
            nos_yang::schema::NodeKind::Container { presence: false }
        ) && !view.schema().is_key();
        outcome.insert(path, (view.value().cloned(), trackable));
        if include_descendants {
            for child in view.children() {
                add(child, true, outcome);
            }
        }
    }

    let mut outcome = BTreeMap::new();
    for depth in 1..=path.depth() {
        let path_prefix = DataPath::from_steps(path.steps()[..depth].to_vec());
        if depth < path.depth()
            && let Some(view) = tree.obtain(&path_prefix)
        {
            let trackable = !matches!(
                view.schema().kind(),
                nos_yang::schema::NodeKind::Container { presence: false }
            ) && !view.schema().is_key();
            outcome.insert(path_prefix, (view.value().cloned(), trackable));
        }
    }
    if let Some(view) = tree.obtain(path) {
        add(view, include_descendants, &mut outcome);
    }
    outcome
}

fn restore_subtree(tree: &mut DataTree, nodes: &[NodeSaved]) -> Result<(), ServiceError> {
    for node in nodes {
        if tree.obtain(&node.path).is_some() {
            continue;
        }
        if let Some(value) = &node.value {
            tree.define_leaf(&node.path, value.clone()).map_err(data)?;
        } else {
            tree.create(&node.path).map_err(data)?;
        }
    }
    Ok(())
}

fn serialize(map: &BTreeMap<IdInstance, Vec<MemoryEntry>>, magic: &[u8; 4]) -> Vec<u8> {
    let mut w = Writer(Vec::new());
    w.0.extend_from_slice(magic);
    w.0.extend_from_slice(&1u16.to_be_bytes());
    w.u32(map.len() as u32);
    for (id, entries) in map {
        w.chain(id.text());
        w.u32(entries.len() as u32);
        for e in entries {
            w.chain(&e.device);
            w.chain(&e.path.to_string());
            w.u8(e.operation as u8);
            w.value(e.value.as_ref());
            w.value(e.origin.as_ref());
            w.u8(u8::from(e.preexisting)
                | (u8::from(e.written_value) << 1)
                | (u8::from(e.insertion_explicit) << 2));
            w.position(e.position.as_ref());
            w.position(e.origin_list.as_ref());
            w.u32(e.order_siblings_origin.len() as u32);
            for path in &e.order_siblings_origin {
                w.chain(&path.to_string());
            }
            if let Some(nodes) = &e.deleted {
                w.u8(1);
                w.u32(nodes.len() as u32);
                for node in nodes {
                    w.chain(&node.path.to_string());
                    w.value(node.value.as_ref());
                }
            } else {
                w.u8(0);
            }
        }
    }
    w.0
}

struct Writer(Vec<u8>);
impl Writer {
    fn u8(&mut self, v: u8) {
        self.0.push(v)
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_be_bytes())
    }
    fn chain(&mut self, s: &str) {
        self.u32(s.len() as u32);
        self.0.extend_from_slice(s.as_bytes())
    }
    fn position(&mut self, p: Option<&PositionInsertion>) {
        match p {
            None => self.u8(0),
            Some(PositionInsertion::First) => self.u8(1),
            Some(PositionInsertion::Last) => self.u8(2),
            Some(PositionInsertion::Before(e)) => {
                self.u8(3);
                self.chain(&DataPath::from_steps(vec![e.clone()]).to_string())
            }
            Some(PositionInsertion::After(e)) => {
                self.u8(4);
                self.chain(&DataPath::from_steps(vec![e.clone()]).to_string())
            }
        }
    }
    fn value(&mut self, v: Option<&DataValue>) {
        let Some(v) = v else {
            self.u8(0);
            return;
        };
        let (tag, s) = match v {
            DataValue::Int8(x) => (1, x.to_string()),
            DataValue::Int16(x) => (2, x.to_string()),
            DataValue::Int32(x) => (3, x.to_string()),
            DataValue::Int64(x) => (4, x.to_string()),
            DataValue::Uint8(x) => (5, x.to_string()),
            DataValue::Uint16(x) => (6, x.to_string()),
            DataValue::Uint32(x) => (7, x.to_string()),
            DataValue::Uint64(x) => (8, x.to_string()),
            DataValue::Decimal64 { mantissa, digits } => (9, format!("{mantissa}:{digits}")),
            DataValue::Chain(x) => (10, x.clone()),
            DataValue::Boolean(x) => (11, x.to_string()),
            DataValue::Enumeration(x) => (12, x.clone()),
            DataValue::Bits(x) => (13, x.join("\0")),
            DataValue::Binary(x) => (14, x.iter().map(|b| format!("{b:02x}")).collect()),
            DataValue::Identityref(x) => (15, x.to_string()),
            DataValue::Empty => (16, String::new()),
            DataValue::InstanceIdentifier(x) => (17, x.to_string()),
        };
        self.u8(tag);
        self.chain(&s)
    }
}

fn deserialize(
    bytes: &[u8],
    magic: &[u8; 4],
) -> Result<BTreeMap<IdInstance, Vec<MemoryEntry>>, ServiceError> {
    let mut r = Reader { b: bytes, p: 0 };
    if r.take(4)? != magic {
        return Err(corrupted_entry("header absent or incorrect"));
    }
    let version = u16::from_be_bytes(
        r.take(2)?
            .try_into()
            .map_err(|_| corrupted_entry("truncated version"))?,
    );
    if version != 1 {
        return Err(corrupted_entry(&format!("unknown version {version}")));
    }
    let n = r.counter_bound()?;
    let mut instances = BTreeMap::new();
    for _ in 0..n {
        let id = IdInstance(r.chain()?);
        let count = r.counter_bound()?;
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            let device = r.chain()?;
            let path = DataPath::parse(&r.chain()?).map_err(|_| corrupted_entry("invalid path"))?;
            let operation = match r.u8()? {
                0 => OperationTemplate::Merge,
                1 => OperationTemplate::Replacement,
                2 => OperationTemplate::Creation,
                3 => OperationTemplate::WithoutCreation,
                4 => OperationTemplate::Deletion,
                _ => return Err(corrupted_entry("invalid operation")),
            };
            let value = r.value()?;
            let origin = r.value()?;
            let flags = r.u8()?;
            if flags & !0b111 != 0 {
                return Err(corrupted_entry("invalid node flags"));
            }
            let preexisting = flags & 0b001 != 0;
            let written_value = flags & 0b010 != 0;
            let insertion_explicit = flags & 0b100 != 0;
            let position = r.position()?;
            let origin_list = r.position()?;
            let count_siblings = r.counter_bound()?;
            let mut order_siblings_origin = Vec::with_capacity(count_siblings);
            for _ in 0..count_siblings {
                let path = DataPath::parse(&r.chain()?)
                    .map_err(|_| corrupted_entry("invalid list path"))?;
                order_siblings_origin.push(path);
            }
            let deleted = if r.u8()? != 0 {
                let count = r.counter_bound()?;
                let mut nodes = Vec::with_capacity(count);
                for _ in 0..count {
                    let path = DataPath::parse(&r.chain()?)
                        .map_err(|_| corrupted_entry("invalid subtree path"))?;
                    nodes.push(NodeSaved {
                        path,
                        value: r.value()?,
                    });
                }
                Some(nodes)
            } else {
                None
            };
            entries.push(MemoryEntry {
                device,
                path,
                operation,
                value,
                origin,
                preexisting,
                written_value,
                insertion_explicit,
                position,
                origin_list,
                order_siblings_origin,
                deleted,
            });
        }
        if instances.insert(id, entries).is_some() {
            return Err(corrupted_entry("duplicate instance"));
        }
    }
    if r.p != bytes.len() {
        return Err(corrupted_entry("extra bytes"));
    }
    Ok(instances)
}

fn read<T: std::str::FromStr>(text: &str) -> Result<T, ServiceError> {
    text.parse().map_err(|_| corrupted_entry("invalid value"))
}
struct Reader<'a> {
    b: &'a [u8],
    p: usize,
}
impl<'a> Reader<'a> {
    fn counter_bound(&mut self) -> Result<usize, ServiceError> {
        let count = self.u32()? as usize;
        if count > self.b.len().saturating_sub(self.p) {
            return Err(corrupted_entry("counter greater than the remaining data"));
        }
        Ok(count)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], ServiceError> {
        let end = self
            .p
            .checked_add(n)
            .ok_or_else(|| corrupted_entry("invalid size"))?;
        let x = self
            .b
            .get(self.p..end)
            .ok_or_else(|| corrupted_entry("truncated data"))?;
        self.p = end;
        Ok(x)
    }
    fn u8(&mut self) -> Result<u8, ServiceError> {
        Ok(*self
            .take(1)?
            .first()
            .ok_or_else(|| corrupted_entry("missing byte"))?)
    }
    fn u32(&mut self) -> Result<u32, ServiceError> {
        Ok(u32::from_be_bytes(
            self.take(4)?
                .try_into()
                .map_err(|_| corrupted_entry("truncated integer"))?,
        ))
    }
    fn chain(&mut self) -> Result<String, ServiceError> {
        let n = self.u32()? as usize;
        String::from_utf8(self.take(n)?.to_vec()).map_err(|_| corrupted_entry("invalid UTF-8 text"))
    }
    fn position(&mut self) -> Result<Option<PositionInsertion>, ServiceError> {
        Ok(match self.u8()? {
            0 => None,
            1 => Some(PositionInsertion::First),
            2 => Some(PositionInsertion::Last),
            t @ 3..=4 => {
                let s = self.chain()?;
                let p = DataPath::parse(&s).map_err(|_| corrupted_entry("invalid position"))?;
                let e = p
                    .last_step()
                    .cloned()
                    .ok_or_else(|| corrupted_entry("empty position"))?;
                Some(if t == 3 {
                    PositionInsertion::Before(e)
                } else {
                    PositionInsertion::After(e)
                })
            }
            _ => return Err(corrupted_entry("invalid position")),
        })
    }
    fn value(&mut self) -> Result<Option<DataValue>, ServiceError> {
        let tag = self.u8()?;
        if tag == 0 {
            return Ok(None);
        }
        let s = self.chain()?;
        let v = match tag {
            1 => DataValue::Int8(read::<i8>(&s)?),
            2 => DataValue::Int16(read::<i16>(&s)?),
            3 => DataValue::Int32(read::<i32>(&s)?),
            4 => DataValue::Int64(read::<i64>(&s)?),
            5 => DataValue::Uint8(read::<u8>(&s)?),
            6 => DataValue::Uint16(read::<u16>(&s)?),
            7 => DataValue::Uint32(read::<u32>(&s)?),
            8 => DataValue::Uint64(read::<u64>(&s)?),
            9 => {
                let (a, b) = s
                    .split_once(':')
                    .ok_or_else(|| corrupted_entry("invalid decimal"))?;
                DataValue::Decimal64 {
                    mantissa: read::<i64>(a)?,
                    digits: read::<u8>(b)?,
                }
            }
            10 => DataValue::Chain(s),
            11 => DataValue::Boolean(read::<bool>(&s)?),
            12 => DataValue::Enumeration(s),
            // A bit name is never empty, so the empty text is the empty set (older data
            // wrote it the same way and used to read it back as `[""]`).
            13 if s.is_empty() => DataValue::Bits(Vec::new()),
            13 => DataValue::Bits(s.split('\0').map(str::to_owned).collect()),
            14 => {
                let mut v = Vec::new();
                for pair in s.as_bytes().chunks(2) {
                    let t =
                        std::str::from_utf8(pair).map_err(|_| corrupted_entry("invalid binary"))?;
                    v.push(
                        u8::from_str_radix(t, 16).map_err(|_| corrupted_entry("invalid binary"))?,
                    )
                }
                DataValue::Binary(v)
            }
            15 => {
                let (a, b) = s
                    .split_once(':')
                    .ok_or_else(|| corrupted_entry("invalid identity"))?;
                DataValue::Identityref(nos_yang::context::Identity::new_value(a, b))
            }
            16 => DataValue::Empty,
            17 => DataValue::InstanceIdentifier(
                DataPath::parse(&s).map_err(|_| corrupted_entry("invalid identifier"))?,
            ),
            _ => return Err(corrupted_entry("type de invalid value")),
        };
        Ok(Some(v))
    }
}

impl std::fmt::Display for IdInstance {
    /// The canonical text.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// A change to an instance (`get-modifications`). `Debug` is manual: device, path and
/// operation, never the values (`BRIEF-SEC-5`).
///
/// `operation` is `Creation` (node created by the instance), `Merge` (node or value modified,
/// pre-existing node), `Replacement` or `Deletion`. `value_origin`: value of the leaf before any
/// instance (`None` if the leaf did not exist or if the node has no value).
///
/// ```
/// use nos_services::memory::ModificationInstance;
/// use nos_services::template::OperationTemplate;
///
/// # fn example(path: nos_data::path::DataPath) {
/// let m = ModificationInstance {
///     device: "r1".to_owned(),
///     path,
///     operation: OperationTemplate::Creation,
///     value: None,
///     value_origin: None,
///     position: None,
/// };
/// assert_eq!(m.device, "r1");
/// # }
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct ModificationInstance {
    /// Device.
    pub device: String,
    /// Path relative to the device config.
    pub path: DataPath,
    /// Operation.
    pub operation: OperationTemplate,
    /// Written value (leaves and leaf-list entries).
    pub value: Option<DataValue>,
    /// Original value.
    pub value_origin: Option<DataValue>,
    /// `ordered-by user` list: position requested by the instance (direct view) or original
    /// position to restore (inverse view); `None` elsewhere.
    pub position: Option<PositionInsertion>,
}

impl std::fmt::Debug for ModificationInstance {
    /// Device, path, operation; values only flagged.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ModificationInstance")
            .field("equipement", &self.device)
            .field("path", &self.path.to_string())
            .field("operation", &self.operation)
            .field("valeur", &self.value.is_some())
            .field("valeur_origine", &self.value_origin.is_some())
            .finish()
    }
}

/// Net difference produced by `record` or `inverse`, per device.
///
/// ```
/// use nos_services::memory::NetModifications;
/// use std::collections::BTreeMap;
///
/// let m = NetModifications::new_value(BTreeMap::new());
/// assert!(m.differences().is_empty());
/// ```
#[derive(Debug, Clone)]
pub struct NetModifications {
    differences: BTreeMap<String, Difference>,
}

impl NetModifications {
    /// Built without checking. Written function.
    pub fn new_value(differences: BTreeMap<String, Difference>) -> NetModifications {
        NetModifications { differences }
    }

    /// Difference between `configs` before and after, for only the devices for which it is not empty.
    /// Written function.
    pub fn differences(&self) -> &BTreeMap<String, Difference> {
        &self.differences
    }
}

/// Memory of all service instances. `Clone` (the cycle works on a copy),
/// `PartialEq` (two equal memories have the same instances, counters, pointers and changes).
///
/// ```
/// use nos_services::memory::ServiceMemory;
///
/// let m = ServiceMemory::new_value();
/// let _copie = m.clone();
/// ```
pub struct ServiceMemory {
    instances: SharedTable<IdInstance, Arc<Vec<MemoryEntry>>>,
    /// Reverse index from nodes to their writers, maintained on mutations.
    index_nodes: SharedTable<NodeKey, Arc<SharedSet<IdInstance>>>,
    index_lists: SharedTable<ListKey, Arc<SharedSet<IdInstance>>>,
    index_origin_orders: SharedTable<ListKey, Arc<Vec<DataPath>>>,
    index_origin_deleted: SharedTable<NodeKey, Arc<Vec<NodeSaved>>>,
}

impl Clone for ServiceMemory {
    fn clone(&self) -> Self {
        Self {
            instances: self.instances.clone(),
            index_nodes: self.index_nodes.clone(),
            index_lists: self.index_lists.clone(),
            index_origin_orders: self.index_origin_orders.clone(),
            index_origin_deleted: self.index_origin_deleted.clone(),
        }
    }
}

impl PartialEq for ServiceMemory {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.instances.0, &other.instances.0) || self.instances == other.instances
    }
}

impl Eq for ServiceMemory {}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MemoryEntry {
    device: String,
    path: DataPath,
    operation: OperationTemplate,
    value: Option<DataValue>,
    origin: Option<DataValue>,
    preexisting: bool,
    written_value: bool,
    insertion_explicit: bool,
    position: Option<PositionInsertion>,
    origin_list: Option<PositionInsertion>,
    order_siblings_origin: Vec<DataPath>,
    deleted: Option<Vec<NodeSaved>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NodeSaved {
    path: DataPath,
    value: Option<DataValue>,
}

impl std::fmt::Debug for ServiceMemory {
    /// Instance count only.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoireService")
            .field("instances", &self.instances.len())
            .finish()
    }
}

impl ServiceMemory {
    /// Empty memory. Written function.
    pub fn new_value() -> ServiceMemory {
        ServiceMemory {
            instances: SharedTable::new_value(),
            index_nodes: SharedTable::new_value(),
            index_lists: SharedTable::new_value(),
            index_origin_orders: SharedTable::new_value(),
            index_origin_deleted: SharedTable::new_value(),
        }
    }

    fn rebuild_index(
        instances: &BTreeMap<IdInstance, Vec<MemoryEntry>>,
    ) -> BTreeMap<NodeKey, BTreeSet<IdInstance>> {
        let mut index = BTreeMap::<NodeKey, BTreeSet<IdInstance>>::new();
        for (id, entries) in instances {
            for entry in entries {
                index
                    .entry((entry.device.clone(), entry.path.clone()))
                    .or_default()
                    .insert(id.clone());
            }
        }
        index
    }

    fn rebuild_index_lists(
        instances: &BTreeMap<IdInstance, Vec<MemoryEntry>>,
    ) -> BTreeMap<ListKey, BTreeSet<IdInstance>> {
        let mut index = BTreeMap::<ListKey, BTreeSet<IdInstance>>::new();
        for (id, entries) in instances {
            for entry in entries {
                if let Some(key) = list_key(&entry.device, &entry.path) {
                    index.entry(key).or_default().insert(id.clone());
                }
            }
        }
        index
    }

    fn rebuild_index_orders(
        instances: &BTreeMap<IdInstance, Vec<MemoryEntry>>,
    ) -> BTreeMap<ListKey, Vec<DataPath>> {
        let mut index = BTreeMap::new();
        for entries in instances.values() {
            for entry in entries
                .iter()
                .filter(|entry| !entry.order_siblings_origin.is_empty())
            {
                if let Some(key) = list_key(&entry.device, &entry.path) {
                    index
                        .entry(key)
                        .or_insert_with(|| entry.order_siblings_origin.clone());
                }
            }
        }
        index
    }

    fn rebuild_index_deleted(
        instances: &BTreeMap<IdInstance, Vec<MemoryEntry>>,
    ) -> BTreeMap<NodeKey, Vec<NodeSaved>> {
        let mut index = BTreeMap::new();
        for entries in instances.values() {
            for entry in entries {
                if let Some(saved) = &entry.deleted {
                    index
                        .entry((entry.device.clone(), entry.path.clone()))
                        .or_insert_with(|| saved.clone());
                }
            }
        }
        index
    }

    fn node_preexisting_origin<'a>(
        &'a self,
        device: &str,
        path: &DataPath,
        entries: &'a [MemoryEntry],
        index_entries: &BTreeMap<NodeKey, usize>,
    ) -> Option<(bool, Option<&'a DataValue>)> {
        let key = (device.to_owned(), path.clone());
        if let Some(entry) = index_entries.get(&key).and_then(|idx| entries.get(*idx)) {
            return Some((entry.preexisting, entry.origin.as_ref()));
        }
        self.index_nodes.get(&key).and_then(|ids| {
            ids.first().into_iter().find_map(|id| {
                self.instances
                    .get(id)?
                    .iter()
                    .find(|e| e.device == device && &e.path == path)
                    .map(|e| (e.preexisting, e.origin.as_ref()))
            })
        })
    }

    fn inherited_deleted(&self, device: &str, path: &DataPath) -> Option<Vec<NodeSaved>> {
        self.index_origin_deleted
            .get(&(device.to_owned(), path.clone()))
            .map(|saved| saved.as_ref().clone())
    }

    fn save_preexisting_subtree(
        &self,
        tree: &DataTree,
        device: &str,
        path: &DataPath,
        entries: &[MemoryEntry],
        index_entries: &BTreeMap<NodeKey, usize>,
    ) -> Option<Vec<NodeSaved>> {
        let view = tree.obtain(path)?;
        let root_origin = self.node_preexisting_origin(device, path, entries, index_entries);
        if matches!(root_origin, Some((false, _))) {
            return None;
        }
        let root_val = match root_origin {
            Some((true, orig)) => orig.cloned(),
            _ => view.value().cloned(),
        };
        let mut outcome = vec![NodeSaved {
            path: path.clone(),
            value: root_val,
        }];
        fn add_children(
            mem: &ServiceMemory,
            device: &str,
            view: NodeView<'_>,
            entries: &[MemoryEntry],
            index_entries: &BTreeMap<NodeKey, usize>,
            outcome: &mut Vec<NodeSaved>,
        ) {
            for child in view.children() {
                let child_path = child.path();
                let child_origin =
                    mem.node_preexisting_origin(device, &child_path, entries, index_entries);
                if matches!(child_origin, Some((false, _))) {
                    continue;
                }
                let val = match child_origin {
                    Some((true, orig)) => orig.cloned(),
                    _ => child.value().cloned(),
                };
                outcome.push(NodeSaved {
                    path: child_path,
                    value: val,
                });
                add_children(mem, device, child, entries, index_entries, outcome);
            }
        }
        add_children(self, device, view, entries, index_entries, &mut outcome);
        Some(outcome)
    }

    /// Applies the effects of `instance` to `configs`, records what is needed to undo them, and returns
    /// the net difference. Errors in order: `InstanceAlreadyExisting`, `AbsentDeviceSchema` (device of the effect absent from `configs`:
    /// `record` is **strict**; it is `CycleServices::compute` that adds an empty config for a device that `SchemasProvider` knows),
    /// `Data` (path or value rejected). On error `self` and `configs` are **unchanged**.
    ///
    /// ```no_run
    /// # use nos_services::memory::*;
    /// # use nos_services::template::evaluation::Effects;
    /// # fn example(m: &mut ServiceMemory, i: &IdInstance, c: &mut DevicesState, e: &Effects) -> Result<(), nos_services::errors::ServiceError> {
    /// let net = m.record(i, c, e)?;
    /// println!("{}", net.differences().len());
    /// # Ok(()) }
    /// ```
    pub fn record(
        &mut self,
        instance: &IdInstance,
        configs: &mut DevicesState,
        effects: &Effects,
    ) -> Result<NetModifications, ServiceError> {
        if self.instances.contains_key(instance) {
            return Err(ServiceError::InstanceAlreadyExisting {
                instance: instance.clone(),
            });
        }
        let mut work = BTreeMap::<String, DataTree>::new();
        let mut prior = BTreeMap::<String, DataTree>::new();
        let mut entries = Vec::<MemoryEntry>::new();
        let mut index_entries = BTreeMap::<NodeKey, usize>::new();
        let mut orders_entries = BTreeMap::<ListKey, Vec<DataPath>>::new();
        for effect in effects.effects() {
            if !work.contains_key(&effect.device) {
                let Some(original) = configs.get(&effect.device) else {
                    return Err(ServiceError::AbsentDeviceSchema {
                        device: effect.device.clone(),
                    });
                };
                prior.insert(effect.device.clone(), original.clone());
                work.insert(effect.device.clone(), original.clone());
            }
            let Some(arbre_avant_ref) = work.get(&effect.device) else {
                return Err(ServiceError::AbsentDeviceSchema {
                    device: effect.device.clone(),
                });
            };
            let include_descendants = matches!(
                effect.operation,
                OperationTemplate::Deletion | OperationTemplate::Replacement
            );
            let info_before = info_target_nodes(arbre_avant_ref, &effect.path, include_descendants);
            let direct_position = (effect.insertion.is_some()
                || matches!(
                    effect.operation,
                    OperationTemplate::Deletion | OperationTemplate::Replacement
                ))
            .then(|| position_of_node(arbre_avant_ref, &effect.path))
            .flatten();
            let order_siblings_before = if effect.insertion.is_some() && direct_position.is_some() {
                let parent = effect.path.parent();
                let last = effect.path.last_step();
                let current = children_of_parent(arbre_avant_ref, parent.as_ref())
                    .into_iter()
                    .filter(|path| {
                        path.last_step()
                            .zip(last)
                            .is_some_and(|(a, b)| a.module == b.module && a.name == b.name)
                    })
                    .collect::<Vec<_>>();
                effect
                    .path
                    .last_step()
                    .and_then(|step| {
                        orders_entries
                            .get(&(
                                effect.device.clone(),
                                parent.clone(),
                                step.module.clone(),
                                step.name.clone(),
                            ))
                            .cloned()
                    })
                    .or_else(|| {
                        effect.path.last_step().and_then(|step| {
                            self.index_origin_orders
                                .get(&(
                                    effect.device.clone(),
                                    parent.clone(),
                                    step.module.clone(),
                                    step.name.clone(),
                                ))
                                .map(|order| order.as_ref().clone())
                        })
                    })
                    .unwrap_or(current)
            } else {
                Vec::new()
            };
            let deleted = if matches!(
                effect.operation,
                OperationTemplate::Deletion | OperationTemplate::Replacement
            ) {
                self.save_preexisting_subtree(
                    arbre_avant_ref,
                    &effect.device,
                    &effect.path,
                    &entries,
                    &index_entries,
                )
            } else {
                None
            };
            let local_origin_positions = if matches!(
                effect.operation,
                OperationTemplate::Deletion | OperationTemplate::Replacement
            ) {
                info_before
                    .keys()
                    .filter_map(|path| {
                        position_of_node(arbre_avant_ref, path)
                            .map(|position| (path.clone(), position))
                    })
                    .collect()
            } else {
                direct_position
                    .clone()
                    .map(|position| BTreeMap::from([(effect.path.clone(), position)]))
                    .unwrap_or_default()
            };
            apply_effect(
                work.get_mut(&effect.device)
                    .ok_or_else(|| ServiceError::AbsentDeviceSchema {
                        device: effect.device.clone(),
                    })?,
                effect,
            )?;
            let tree_after =
                work.get(&effect.device)
                    .ok_or_else(|| ServiceError::AbsentDeviceSchema {
                        device: effect.device.clone(),
                    })?;
            let info_after = info_target_nodes(tree_after, &effect.path, false);
            let position_changed = direct_position.is_some()
                && position_of_node(tree_after, &effect.path) != direct_position;
            let order_siblings_origin = if position_changed {
                order_siblings_before
            } else {
                Vec::new()
            };
            let paths = info_before
                .keys()
                .chain(info_after.keys())
                .cloned()
                .collect::<BTreeSet<_>>();
            for path in paths {
                let before_node = info_before.get(&path);
                let after_node = info_after.get(&path);
                if before_node.is_none() && after_node.is_none() {
                    continue;
                }
                let key = (effect.device.clone(), path.clone());
                let existing_self = index_entries
                    .get(&key)
                    .and_then(|index| entries.get(*index));
                let is_explicit_replace_or_delete = path == effect.path
                    && matches!(
                        effect.operation,
                        OperationTemplate::Deletion | OperationTemplate::Replacement
                    );
                if !is_explicit_replace_or_delete
                    && existing_self.is_none()
                    && !before_node
                        .or(after_node)
                        .is_some_and(|(_, trackable)| *trackable)
                {
                    continue;
                }
                let operation = if after_node.is_none() {
                    OperationTemplate::Deletion
                } else if path == effect.path {
                    effect.operation
                } else if existing_self
                    .is_some_and(|e| e.operation == OperationTemplate::Replacement)
                {
                    OperationTemplate::Replacement
                } else if before_node.is_none() {
                    OperationTemplate::Creation
                } else {
                    OperationTemplate::Merge
                };
                let inherited = existing_self.or_else(|| {
                    self.index_nodes
                        .get(&(effect.device.clone(), path.clone()))
                        .and_then(|ids| {
                            ids.first().into_iter().find_map(|id| {
                                self.instances
                                    .get(id)?
                                    .iter()
                                    .find(|e| e.device == effect.device && e.path == path)
                            })
                        })
                });
                let entry = MemoryEntry {
                    device: effect.device.clone(),
                    path: path.clone(),
                    operation,
                    value: if after_node.is_none() {
                        before_node.and_then(|(v, _)| v.clone())
                    } else if path == effect.path {
                        effect.value.clone()
                    } else {
                        after_node.and_then(|(v, _)| v.clone())
                    },
                    origin: inherited.map_or_else(
                        || before_node.and_then(|(v, _)| v.clone()),
                        |e| e.origin.clone(),
                    ),
                    preexisting: inherited.map_or(before_node.is_some(), |e| e.preexisting),
                    written_value: if path == effect.path {
                        effect.value.is_some()
                    } else {
                        index_entries
                            .get(&key)
                            .and_then(|index| entries.get(*index))
                            .is_some_and(|e| e.written_value)
                    },
                    insertion_explicit: if path == effect.path {
                        effect.insertion.is_some()
                    } else {
                        index_entries
                            .get(&key)
                            .and_then(|index| entries.get(*index))
                            .is_some_and(|e| e.insertion_explicit)
                    },
                    position: if path == effect.path {
                        effect.insertion.clone().or_else(|| {
                            (before_node.is_none() && after_node.is_some())
                                .then(|| position_of_node(tree_after, &path))
                                .flatten()
                        })
                    } else {
                        index_entries
                            .get(&key)
                            .and_then(|index| entries.get(*index))
                            .and_then(|e| e.position.clone())
                    },
                    origin_list: inherited
                        .and_then(|e| e.origin_list.clone())
                        .or_else(|| local_origin_positions.get(&path).cloned())
                        .or_else(|| {
                            (path == effect.path && direct_position.is_some())
                                .then(|| direct_position.clone())
                                .flatten()
                        }),
                    order_siblings_origin: inherited.map_or_else(
                        || {
                            if path == effect.path {
                                order_siblings_origin.clone()
                            } else {
                                Vec::new()
                            }
                        },
                        |e| {
                            if e.order_siblings_origin.is_empty() {
                                order_siblings_origin.clone()
                            } else {
                                e.order_siblings_origin.clone()
                            }
                        },
                    ),
                    deleted: existing_self
                        .and_then(|e| e.deleted.clone())
                        .or_else(|| self.inherited_deleted(&effect.device, &path))
                        .or_else(|| (path == effect.path).then(|| deleted.clone()).flatten()),
                };
                if !entry.order_siblings_origin.is_empty()
                    && let Some(step) = entry.path.last_step()
                {
                    orders_entries
                        .entry((
                            entry.device.clone(),
                            entry.path.parent(),
                            step.module.clone(),
                            step.name.clone(),
                        ))
                        .or_insert_with(|| entry.order_siblings_origin.clone());
                }
                if let Some(index) = index_entries.get(&key).copied() {
                    entries[index] = entry;
                } else {
                    index_entries.insert(key, entries.len());
                    entries.push(entry);
                }
            }
        }
        let net = differences(&prior, &work)?;
        for (device, tree) in work {
            configs.insert(device, tree);
        }
        for entry in entries.iter() {
            let node_key = (entry.device.clone(), entry.path.clone());
            Arc::make_mut(
                self.index_nodes
                    .get_mut_or_insert_with(node_key.clone(), || Arc::new(SharedSet::new())),
            )
            .insert(instance.clone());
            if let Some(saved) = &entry.deleted
                && !self.index_origin_deleted.contains_key(&node_key)
            {
                self.index_origin_deleted
                    .insert(node_key, Arc::new(saved.clone()));
            }
            if let Some(key) = list_key(&entry.device, &entry.path) {
                Arc::make_mut(
                    self.index_lists
                        .get_mut_or_insert_with(key.clone(), || Arc::new(SharedSet::new())),
                )
                .insert(instance.clone());
                if !entry.order_siblings_origin.is_empty()
                    && !self.index_origin_orders.contains_key(&key)
                {
                    self.index_origin_orders
                        .insert(key, Arc::new(entry.order_siblings_origin.clone()));
                }
            }
        }
        self.instances.insert(instance.clone(), Arc::new(entries));
        Ok(net)
    }

    /// Undoes the instance (rules of §4 of the proposal) and forgets it. Errors: `InstanceUnknown`,
    /// `Data`. On error, nothing is changed.
    ///
    /// ```no_run
    /// # use nos_services::memory::*;
    /// # fn example(m: &mut ServiceMemory, i: &IdInstance, c: &mut DevicesState) -> Result<(), nos_services::errors::ServiceError> {
    /// let _net = m.inverse(i, c)?;
    /// # Ok(()) }
    /// ```
    pub fn inverse(
        &mut self,
        instance: &IdInstance,
        configs: &mut DevicesState,
    ) -> Result<NetModifications, ServiceError> {
        self.inverse_with_collateral(instance, configs)
            .map(|(net, _)| net)
    }

    pub(crate) fn inverse_with_collateral(
        &mut self,
        instance: &IdInstance,
        configs: &mut DevicesState,
    ) -> Result<(NetModifications, BTreeSet<IdInstance>), ServiceError> {
        let entries = self
            .instances
            .get(instance)
            .ok_or_else(|| ServiceError::InstanceUnknown {
                instance: instance.clone(),
            })?
            .clone();
        let subtree_roots = entries
            .iter()
            .filter(|e| e.deleted.is_some())
            .map(|e| (e.device.clone(), e.path.clone()))
            .collect::<BTreeSet<_>>();
        let mut work = BTreeMap::<String, DataTree>::new();
        let mut prior = BTreeMap::<String, DataTree>::new();
        for entry in entries.iter().rev() {
            let restored_by_subtree = entry.operation == OperationTemplate::Deletion
                && (1..entry.path.depth()).any(|depth| {
                    let parent = DataPath::from_steps(entry.path.steps()[..depth].to_vec());
                    subtree_roots.contains(&(entry.device.clone(), parent))
                });
            if restored_by_subtree {
                continue;
            }
            let references = self
                .index_nodes
                .get(&(entry.device.clone(), entry.path.clone()))
                .is_some_and(|ids| ids.has_other(instance));
            if !work.contains_key(&entry.device) {
                let original =
                    configs
                        .get(&entry.device)
                        .ok_or_else(|| ServiceError::AbsentDeviceSchema {
                            device: entry.device.clone(),
                        })?;
                prior.insert(entry.device.clone(), original.clone());
                work.insert(entry.device.clone(), original.clone());
            }
            let tree =
                work.get_mut(&entry.device)
                    .ok_or_else(|| ServiceError::AbsentDeviceSchema {
                        device: entry.device.clone(),
                    })?;
            if references && entry.position.is_some() {
                let recent_position = self
                    .index_nodes
                    .get(&(entry.device.clone(), entry.path.clone()))
                    .and_then(|ids| {
                        ids.iter_ordered()
                            .rev()
                            .filter(|id| *id != instance)
                            .find_map(|id| {
                                self.instances
                                    .get(id)?
                                    .iter()
                                    .find(|e| e.device == entry.device && e.path == entry.path)?
                                    .position
                                    .as_ref()
                            })
                    });
                if let Some(position) = recent_position
                    && reference_position_present(tree, &entry.path, position)
                {
                    place(tree, &entry.path, position).map_err(data)?;
                }
            }
            if !references {
                if entry.preexisting {
                    if let Some(saved) = &entry.deleted
                        && entry.operation != OperationTemplate::Deletion
                    {
                        // The node was replaced (or deleted then written again): it still
                        // exists, so drop what replaced it and put back the saved origin.
                        if tree.obtain(&entry.path).is_some() {
                            tree.delete(&entry.path).map_err(data)?;
                        }
                        restore_subtree(tree, saved)?;
                    } else if let Some(value) = &entry.origin {
                        tree.define_leaf(&entry.path, value.clone()).map_err(data)?;
                    } else if entry.written_value && tree.obtain(&entry.path).is_some() {
                        tree.delete(&entry.path).map_err(data)?;
                    }
                    if let Some(position) = &entry.origin_list
                        && reference_position_present(tree, &entry.path, position)
                    {
                        place(tree, &entry.path, position).map_err(data)?;
                    }
                } else if let Some(view) = tree.obtain(&entry.path) {
                    let has_remaining_children =
                        matches!(
                            view.schema().kind(),
                            nos_yang::schema::NodeKind::Container { .. }
                                | nos_yang::schema::NodeKind::List
                        ) && view.children().iter().any(|child| !child.schema().is_key());
                    if !has_remaining_children {
                        tree.delete(&entry.path).map_err(data)?;
                    }
                }
            }
            if !references
                && tree.obtain(&entry.path).is_none()
                && let Some(s) = &entry.deleted
            {
                restore_subtree(tree, s)?;
            }
        }
        for entry in entries.iter() {
            if entry.order_siblings_origin.is_empty() {
                continue;
            }
            let list_still_referenced = list_key(&entry.device, &entry.path)
                .and_then(|key| self.index_lists.get(&key))
                .is_some_and(|ids| ids.has_other(instance));
            if list_still_referenced {
                continue;
            }
            let Some(tree) = work.get_mut(&entry.device) else {
                continue;
            };
            let present_entries: Vec<_> = entry
                .order_siblings_origin
                .iter()
                .filter(|path| tree.obtain(path).is_some())
                .cloned()
                .collect();
            for path in &present_entries {
                let still_referenced = self
                    .index_nodes
                    .get(&(entry.device.clone(), path.clone()))
                    .is_some_and(|ids| ids.has_other(instance));
                if still_referenced {
                    continue;
                }
                if let Some(position) = position_in_order(&present_entries, path) {
                    place(tree, path, &position).map_err(data)?;
                }
            }
        }
        let net = differences(&prior, &work)?;
        for (device, tree) in work {
            configs.insert(device, tree);
        }
        let mut collateral_instances = BTreeSet::new();
        let mut orders_to_transmit = BTreeMap::<ListKey, Vec<DataPath>>::new();
        for entry in entries.iter() {
            if !entry.order_siblings_origin.is_empty()
                && let Some(key) = list_key(&entry.device, &entry.path)
            {
                orders_to_transmit
                    .entry(key)
                    .or_insert_with(|| entry.order_siblings_origin.clone());
            }
        }
        for (key, order) in orders_to_transmit {
            let ids = self
                .index_lists
                .get(&key)
                .map(|ids| ids.as_ref().clone())
                .unwrap_or_else(SharedSet::new);
            let already_held = ids.iter().filter(|id| *id != instance).any(|id| {
                self.instances.get(id).is_some_and(|others| {
                    others.iter().any(|other| {
                        list_key(&other.device, &other.path).as_ref() == Some(&key)
                            && !other.order_siblings_origin.is_empty()
                    })
                })
            });
            if already_held {
                continue;
            }
            for id in ids.iter_ordered().filter(|id| *id != instance) {
                if let Some(others) = self.instances.get_mut(id)
                    && let Some(other) = Arc::make_mut(others)
                        .iter_mut()
                        .find(|other| list_key(&other.device, &other.path).as_ref() == Some(&key))
                {
                    if other.order_siblings_origin.is_empty() {
                        other.order_siblings_origin = order;
                        collateral_instances.insert(id.clone());
                    }
                    break;
                }
            }
        }
        for entry in entries.iter() {
            let Some(saved) = &entry.deleted else {
                continue;
            };
            let node_key = (entry.device.clone(), entry.path.clone());
            let ids = self
                .index_nodes
                .get(&node_key)
                .map(|ids| ids.as_ref().clone())
                .unwrap_or_else(SharedSet::new);
            let already_held = ids.iter().filter(|id| *id != instance).any(|id| {
                self.instances.get(id).is_some_and(|others| {
                    others.iter().any(|other| {
                        other.device == entry.device
                            && other.path == entry.path
                            && other.deleted.is_some()
                    })
                })
            });
            if already_held {
                continue;
            }
            for id in ids.iter_ordered().filter(|id| *id != instance) {
                if let Some(others) = self.instances.get_mut(id)
                    && let Some(other) = Arc::make_mut(others)
                        .iter_mut()
                        .find(|other| other.device == entry.device && other.path == entry.path)
                {
                    if other.deleted.is_none() {
                        other.deleted = Some(saved.clone());
                        collateral_instances.insert(id.clone());
                    }
                    break;
                }
            }
        }
        self.instances.remove(instance);
        let lists_with_order = entries
            .iter()
            .filter(|entry| !entry.order_siblings_origin.is_empty())
            .filter_map(|entry| list_key(&entry.device, &entry.path))
            .collect::<BTreeSet<_>>();
        for entry in entries.iter() {
            let key = (entry.device.clone(), entry.path.clone());
            if let Some(ids) = self.index_nodes.get_mut(&key) {
                let ids = Arc::make_mut(ids);
                ids.remove(instance);
                if ids.is_empty() {
                    self.index_nodes.remove(&key);
                    self.index_origin_deleted.remove(&key);
                }
            }
            if let Some(key) = list_key(&entry.device, &entry.path)
                && let Some(ids) = self.index_lists.get_mut(&key)
            {
                let ids = Arc::make_mut(ids);
                ids.remove(instance);
                if ids.is_empty() {
                    self.index_lists.remove(&key);
                    self.index_origin_orders.remove(&key);
                }
            }
        }
        for key in lists_with_order {
            let order = self.index_lists.get(&key).and_then(|ids| {
                ids.iter().find_map(|id| {
                    self.instances
                        .get(id)?
                        .iter()
                        .find(|entry| {
                            list_key(&entry.device, &entry.path).as_ref() == Some(&key)
                                && !entry.order_siblings_origin.is_empty()
                        })
                        .map(|entry| entry.order_siblings_origin.clone())
                })
            });
            if let Some(order) = order {
                self.index_origin_orders.insert(key, Arc::new(order));
            } else {
                self.index_origin_orders.remove(&key);
            }
        }
        Ok((net, collateral_instances))
    }

    /// Direct view of `get-modifications`: what the instance modified, "as if it were alone",
    /// sorted by (device, path). Error: `InstanceUnknown`.
    ///
    /// ```no_run
    /// # fn example(m: &nos_services::memory::ServiceMemory, i: &nos_services::memory::IdInstance) -> Result<(), nos_services::errors::ServiceError> {
    /// for modification in m.modifications(i)? {
    ///     println!("{} {}", modification.device, modification.path);
    /// }
    /// # Ok(()) }
    /// ```
    pub fn modifications(
        &self,
        instance: &IdInstance,
    ) -> Result<Vec<ModificationInstance>, ServiceError> {
        let entries =
            self.instances
                .get(instance)
                .ok_or_else(|| ServiceError::InstanceUnknown {
                    instance: instance.clone(),
                })?;
        let roots = entries
            .iter()
            .filter(|e| {
                e.deleted.is_some()
                    && matches!(
                        e.operation,
                        OperationTemplate::Deletion | OperationTemplate::Replacement
                    )
            })
            .map(|e| (e.device.as_str(), e.path.clone()))
            .collect::<BTreeSet<_>>();
        let mut result = entries
            .iter()
            .filter(|e| {
                let sub_tree_deleted = e.operation == OperationTemplate::Deletion
                    && (1..e.path.depth()).any(|depth| {
                        let parent = DataPath::from_steps(e.path.steps()[..depth].to_vec());
                        roots.contains(&(e.device.as_str(), parent))
                    });
                !sub_tree_deleted
                    && (e.position.is_some()
                        || !e.preexisting
                        || e.value != e.origin
                        || matches!(
                            e.operation,
                            OperationTemplate::Deletion | OperationTemplate::Replacement
                        ))
            })
            .map(|e| ModificationInstance {
                device: e.device.clone(),
                path: e.path.clone(),
                operation: if e.preexisting {
                    e.operation
                } else {
                    OperationTemplate::Creation
                },
                value: e.value.clone(),
                value_origin: e.origin.clone(),
                position: e.insertion_explicit.then(|| e.position.clone()).flatten(),
            })
            .collect::<Vec<_>>();
        result.sort_by(|a, b| (&a.device, &a.path).cmp(&(&b.device, &b.path)));
        Ok(result)
    }

    /// Inverse view of `get-modifications` (`--inverse`): what undoes the instance "as if it
    /// were the last" (each created node becomes a `Deletion`, each
    /// overwritten value returns to its original value, each deleted
    /// subtree is recreated node by node). Changes nothing. Error: `InstanceUnknown`.
    ///
    /// ```no_run
    /// # fn example(m: &nos_services::memory::ServiceMemory, i: &nos_services::memory::IdInstance) -> Result<(), nos_services::errors::ServiceError> {
    /// let _inverse = m.inverse_modifications(i)?;
    /// # Ok(()) }
    /// ```
    pub fn inverse_modifications(
        &self,
        instance: &IdInstance,
    ) -> Result<Vec<ModificationInstance>, ServiceError> {
        let mut result = self.modifications(instance)?;
        let entries_by_node = self.instances.get(instance).map(|entries| {
            entries
                .iter()
                .map(|entry| ((entry.device.as_str(), &entry.path), entry))
                .collect::<BTreeMap<_, _>>()
        });
        for m in &mut result {
            if let Some(e) = entries_by_node
                .as_ref()
                .and_then(|entries| entries.get(&(m.device.as_str(), &m.path)))
                .copied()
            {
                if e.operation == OperationTemplate::Deletion {
                    m.operation = OperationTemplate::Creation;
                    m.value = e.value.clone();
                } else if e.operation == OperationTemplate::Replacement {
                    if e.preexisting {
                        // Put back what was there before the replacement, not the new value.
                        m.operation = OperationTemplate::Creation;
                        m.value = e.origin.clone();
                    } else {
                        m.operation = OperationTemplate::Deletion;
                        m.value = None;
                    }
                } else {
                    m.operation = if e.preexisting {
                        OperationTemplate::Merge
                    } else {
                        OperationTemplate::Deletion
                    };
                    m.value = e.origin.clone();
                    m.position = e.origin_list.clone();
                }
            }
        }
        if let Some(entries) = self.instances.get(instance) {
            for entry in entries.iter() {
                if matches!(
                    entry.operation,
                    OperationTemplate::Deletion | OperationTemplate::Replacement
                ) && let Some(nodes) = &entry.deleted
                {
                    result.extend(nodes.iter().skip(1).map(|n| ModificationInstance {
                        device: entry.device.clone(),
                        path: n.path.clone(),
                        operation: OperationTemplate::Creation,
                        value: n.value.clone(),
                        value_origin: None,
                        position: None,
                    }));
                }
            }
        }
        result.sort_by(|a, b| (&a.device, &a.path).cmp(&(&b.device, &b.path)));
        Ok(result)
    }

    /// Instances that reference the node (empty if none or unknown node).
    ///
    /// ```no_run
    /// # fn example(m: &nos_services::memory::ServiceMemory, c: &nos_data::path::DataPath) {
    /// let _ids = m.back_pointers("r1", c);
    /// # }
    /// ```
    pub fn back_pointers(&self, device: &str, path: &DataPath) -> BTreeSet<IdInstance> {
        self.index_nodes
            .get(&(device.to_owned(), path.clone()))
            .map(|ids| ids.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Reference counter of the node: number of back pointers, plus 1 if the node existed before
    /// the first instance. `None` if the memory does not know the node.
    ///
    /// ```no_run
    /// # fn example(m: &nos_services::memory::ServiceMemory, c: &nos_data::path::DataPath) {
    /// assert!(m.counter("r1", c).is_none() || m.counter("r1", c) >= Some(1));
    /// # }
    /// ```
    pub fn counter(&self, device: &str, path: &DataPath) -> Option<u32> {
        let refs = self.index_nodes.get(&(device.to_owned(), path.clone()))?;
        let base = refs.first().into_iter().find_map(|id| {
            self.instances
                .get(id)?
                .iter()
                .find(|e| e.device == device && &e.path == path)
                .map(|e| e.preexisting)
        })?;
        u32::try_from(refs.len()).ok()?.checked_add(u32::from(base))
    }

    /// Devices on which the instance has at least one entry, even if the effects
    /// produced no net difference.
    ///
    /// ```no_run
    /// # fn example(m: &nos_services::memory::ServiceMemory, i: &nos_services::memory::IdInstance) -> Result<(), nos_services::errors::ServiceError> {
    /// let _devices = m.device_instances(i)?;
    /// # Ok(()) }
    /// ```
    pub fn device_instances(
        &self,
        instance: &IdInstance,
    ) -> Result<BTreeSet<String>, ServiceError> {
        let entries =
            self.instances
                .get(instance)
                .ok_or_else(|| ServiceError::InstanceUnknown {
                    instance: instance.clone(),
                })?;
        Ok(entries.iter().map(|e| e.device.clone()).collect())
    }

    /// Final value(s) imposed by the instance on this node. The answer keeps the write
    /// even when its value equals the origin and `modifications` does not render it.
    ///
    /// ```no_run
    /// # fn example(m: &nos_services::memory::ServiceMemory, i: &nos_services::memory::IdInstance, c: &nos_data::path::DataPath) -> Result<(), nos_services::errors::ServiceError> {
    /// let _journal = m.log_written_values(i, "r1", c)?;
    /// # Ok(()) }
    /// ```
    pub fn log_written_values(
        &self,
        instance: &IdInstance,
        device: &str,
        path: &DataPath,
    ) -> Result<Vec<Option<DataValue>>, ServiceError> {
        let entries =
            self.instances
                .get(instance)
                .ok_or_else(|| ServiceError::InstanceUnknown {
                    instance: instance.clone(),
                })?;
        Ok(entries
            .iter()
            .filter(|e| e.device == device && &e.path == path && e.written_value)
            .map(|e| e.value.clone())
            .collect())
    }

    /// Instances having written or referenced this node, in deterministic order.
    ///
    /// ```no_run
    /// # fn example(m: &nos_services::memory::ServiceMemory, c: &nos_data::path::DataPath) {
    /// let _ecrivains = m.writer_instances("r1", c);
    /// # }
    /// ```
    pub fn writer_instances(&self, device: &str, path: &DataPath) -> BTreeSet<IdInstance> {
        self.back_pointers(device, path)
    }

    /// The known instances, sorted.
    ///
    /// ```no_run
    /// # fn example(m: &nos_services::memory::ServiceMemory) {
    /// let _ids = m.instances();
    /// # }
    /// ```
    pub fn instances(&self) -> Vec<IdInstance> {
        self.instances.keys().cloned().collect()
    }

    /// `true` if the instance is known.
    ///
    /// ```no_run
    /// # fn example(m: &nos_services::memory::ServiceMemory, i: &nos_services::memory::IdInstance) {
    /// let _connue = m.contains(i);
    /// # }
    /// ```
    pub fn contains(&self, instance: &IdInstance) -> bool {
        self.instances.contains_key(instance)
    }

    /// Deterministic and versioned bytes: 6-byte header (`NOSM` then the format version in
    /// `u16` big-endian, 1 today), then a free payload. Same data, same bytes.
    ///
    /// ```no_run
    /// # fn example(m: &nos_services::memory::ServiceMemory) {
    /// let bytes = m.to_bytes();
    /// assert_eq!(&bytes[..4], b"NOSM");
    /// # }
    /// ```
    pub fn to_bytes(&self) -> Vec<u8> {
        let instances = self
            .instances
            .iter()
            .map(|(id, entries)| (id.clone(), entries.as_ref().clone()))
            .collect();
        serialize(&instances, b"NOSM")
    }

    /// Reads back bytes of [`ServiceMemory::to_bytes`]. Error: `CorruptedMemory` for bytes
    /// that are empty, truncated, without the `NOSM` header, of version 0 or higher than the known one (the reason cites
    /// the version read), or inconsistent. Never a panic.
    ///
    /// ```no_run
    /// # fn example(bytes: &[u8]) -> Result<(), nos_services::errors::ServiceError> {
    /// let _m = nos_services::memory::ServiceMemory::from_bytes(bytes)?;
    /// # Ok(()) }
    /// ```
    pub fn from_bytes(bytes: &[u8]) -> Result<ServiceMemory, ServiceError> {
        let instances = deserialize(bytes, b"NOSM")?;
        let index_nodes = Self::rebuild_index(&instances);
        let index_lists = Self::rebuild_index_lists(&instances);
        let index_origin_orders = Self::rebuild_index_orders(&instances);
        let index_origin_deleted = Self::rebuild_index_deleted(&instances);
        Ok(ServiceMemory::from_tables(
            instances,
            index_nodes,
            index_lists,
            index_origin_orders,
            index_origin_deleted,
        ))
    }

    fn from_tables(
        instances: BTreeMap<IdInstance, Vec<MemoryEntry>>,
        index_nodes: BTreeMap<NodeKey, BTreeSet<IdInstance>>,
        index_lists: BTreeMap<ListKey, BTreeSet<IdInstance>>,
        index_origin_orders: BTreeMap<ListKey, Vec<DataPath>>,
        index_origin_deleted: BTreeMap<NodeKey, Vec<NodeSaved>>,
    ) -> ServiceMemory {
        ServiceMemory {
            instances: instances.into_iter().fold(
                SharedTable::new_value(),
                |mut table, (id, entries)| {
                    table.insert(id, Arc::new(entries));
                    table
                },
            ),
            index_nodes: index_nodes.into_iter().fold(
                SharedTable::new_value(),
                |mut table, (key, ids)| {
                    table.insert(key, Arc::new(SharedSet::from_collection(ids)));
                    table
                },
            ),
            index_lists: index_lists.into_iter().fold(
                SharedTable::new_value(),
                |mut table, (key, ids)| {
                    table.insert(key, Arc::new(SharedSet::from_collection(ids)));
                    table
                },
            ),
            index_origin_orders: index_origin_orders.into_iter().fold(
                SharedTable::new_value(),
                |mut table, (key, order)| {
                    table.insert(key, Arc::new(order));
                    table
                },
            ),
            index_origin_deleted: index_origin_deleted.into_iter().fold(
                SharedTable::new_value(),
                |mut table, (key, saved)| {
                    table.insert(key, Arc::new(saved));
                    table
                },
            ),
        }
    }
}

impl ServiceMemory {
    /// Bytes of the annex of **one** instance: `NOSI` header + version `u16`
    /// big-endian (1), then a free payload containing the instance's log and,
    /// for each of its nodes, what is needed to rebuild the node (`preexisting`, original
    /// value and position, deleted subtree). Each annex is **self-contained**:
    /// no annex of another instance is read or rewritten when one instance
    /// changes. Deterministic. Errors: `InstanceUnknown`, `LimitExceeded { MemorySize }` (more than 16 MiB).
    ///
    /// ```no_run
    /// # fn example(m: &nos_services::memory::ServiceMemory, i: &nos_services::memory::IdInstance) -> Result<(), nos_services::errors::ServiceError> {
    /// let bytes = m.instance_bytes(i)?;
    /// assert_eq!(&bytes[..4], b"NOSI");
    /// # Ok(()) }
    /// ```
    pub fn instance_bytes(&self, instance: &IdInstance) -> Result<Vec<u8>, ServiceError> {
        let entries =
            self.instances
                .get(instance)
                .ok_or_else(|| ServiceError::InstanceUnknown {
                    instance: instance.clone(),
                })?;
        let mut map = BTreeMap::new();
        map.insert(instance.clone(), entries.as_ref().clone());
        let bytes = serialize(&map, b"NOSI");
        if bytes.len() > 16 * 1024 * 1024 {
            return Err(ServiceError::LimitExceeded {
                limit: crate::errors::TemplateLimit::MemorySize,
            });
        }
        Ok(bytes)
    }

    /// Rebuilds the memory from the annexes of **all** instances (at startup). The
    /// counters and back pointers are recalculated: back pointers of a node =
    /// instances whose annex cites it; `preexisting` and original value = those the annexes
    /// give (identical by construction). Error: `CorruptedMemory` (header, version, truncation,
    /// contradictory annexes, key that is not the annex's instance). Never a panic.
    ///
    /// ```no_run
    /// # fn example(annexes: &[(nos_services::memory::IdInstance, Vec<u8>)]) -> Result<(), nos_services::errors::ServiceError> {
    /// let _m = nos_services::memory::ServiceMemory::since_annexes(annexes)?;
    /// # Ok(()) }
    /// ```
    pub fn since_annexes(annexes: &[(IdInstance, Vec<u8>)]) -> Result<ServiceMemory, ServiceError> {
        let mut result = ServiceMemory::new_value();
        let mut origins = BTreeMap::<NodeKey, (bool, Option<DataValue>)>::new();
        for (id, bytes) in annexes {
            if bytes.len() > 16 * 1024 * 1024 {
                return Err(ServiceError::LimitExceeded {
                    limit: crate::errors::TemplateLimit::MemorySize,
                });
            }
            let part = deserialize(bytes, b"NOSI")?;
            if part.len() != 1 || !part.contains_key(id) || result.instances.contains_key(id) {
                return Err(corrupted_entry(
                    "contradictory annex or different identifier",
                ));
            }
            let entries = part
                .get(id)
                .cloned()
                .ok_or_else(|| corrupted_entry("empty annex"))?;
            for entry in &entries {
                let key = (entry.device.clone(), entry.path.clone());
                if let Some((preexisting, origin)) = origins.get(&key)
                    && (*preexisting != entry.preexisting || *origin != entry.origin)
                {
                    return Err(corrupted_entry("incompatible origins for a shared node"));
                }
                origins
                    .entry(key)
                    .or_insert_with(|| (entry.preexisting, entry.origin.clone()));
            }
            result.instances.insert(id.clone(), Arc::new(entries));
        }
        let instances = result
            .instances
            .iter()
            .map(|(id, entries)| (id.clone(), entries.as_ref().clone()))
            .collect();
        let index_nodes = Self::rebuild_index(&instances);
        let index_lists = Self::rebuild_index_lists(&instances);
        let index_origin_orders = Self::rebuild_index_orders(&instances);
        let index_origin_deleted = Self::rebuild_index_deleted(&instances);
        Ok(Self::from_tables(
            instances,
            index_nodes,
            index_lists,
            index_origin_orders,
            index_origin_deleted,
        ))
    }
}

impl Default for ServiceMemory {
    /// Empty memory.
    fn default() -> ServiceMemory {
        ServiceMemory::new_value()
    }
}

/// Prefix of the key of the **memory** annex of an instance: the key is this prefix followed by the text
/// of the `IdInstance`. The validity of the key is checked by the store (`validate_annex_key`, WP325).
pub const MEMORY_ANNEX_PREFIX: &str = "service_memoire/";

/// Prefix of the key of the **service data** annex of an instance (its XML data).
pub const DATA_ANNEX_PREFIX: &str = "service_donnees/";
/// Prefix of the annexes that keep the opaque properties of a callback with an instance
/// (`PROPERTIES_ANNEX_PREFIX` + instance), written in the same commit as the memory annex.
pub const PROPERTIES_ANNEX_PREFIX: &str = "service_proprietes/";

/// A transaction annex: a key and opaque bytes (WP325).
///
/// ```
/// use nos_services::memory::MemoryAnnex;
///
/// let a = MemoryAnnex { key: "service_memoire/x".to_owned(), bytes: vec![1, 2] };
/// assert_eq!(a.bytes.len(), 2);
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct MemoryAnnex {
    /// Annex key.
    pub key: String,
    /// Bytes.
    pub bytes: Vec<u8>,
}

impl std::fmt::Debug for MemoryAnnex {
    /// Key and size.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "AnnexeMemoire({}, {} octets)",
            self.key,
            self.bytes.len()
        )
    }
}

/// What `CycleServices::apply` makes write in the final commit: for **each instance touched by
/// the operation** (and only them), two annexes (memory, service data); for
/// each deleted instance, two removals. The cost of an operation therefore
/// depends neither on the number of instances nor on the number of devices.
///
/// ```
/// use nos_services::memory::AnnexesService;
///
/// assert!(AnnexesService::default().is_empty());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AnnexesService {
    /// Annexes to write, sorted by key.
    pub writes: Vec<MemoryAnnex>,
    /// Keys to remove, sorted.
    pub removals: Vec<String>,
}

impl AnnexesService {
    /// `true` if nothing to write or remove. Written function.
    pub fn is_empty(&self) -> bool {
        self.writes.is_empty() && self.removals.is_empty()
    }
}

/// Annexes of a plan: for each instance `Create` or `Modify` of `plan.operations()` the
/// memory annex (`MEMORY_ANNEX_PREFIX` + instance, `instance_bytes`) and the data annex
/// (`DATA_ANNEX_PREFIX` + instance, the XML of `plan.data_instances()`); for each `Delete`, the
/// two removals. The two annexes of an instance are written in the **same** atomic commit.
/// Errors: `LimitExceeded { MemorySize }`, `InstanceUnknown`.
///
/// ```no_run
/// # fn example(plan: &nos_services::cycle::PlanService) -> Result<(), nos_services::errors::ServiceError> {
/// let annexes = nos_services::memory::plan_annexes(plan)?;
/// println!("{}", annexes.writes.len());
/// # Ok(()) }
/// ```
pub fn plan_annexes(plan: &PlanService) -> Result<AnnexesService, ServiceError> {
    let mut writes = BTreeMap::<String, Vec<u8>>::new();
    let mut removals = BTreeSet::new();
    for operation in plan.operations() {
        let instance = operation.instance();
        let suffix = instance.text();
        match operation {
            crate::cycle::OperationService::Create { .. }
            | crate::cycle::OperationService::Modify { .. } => {
                let memory = plan.memory_after().instance_bytes(instance)?;
                let data = plan.data_instances().get(instance).ok_or_else(|| {
                    ServiceError::InstanceUnknown {
                        instance: instance.clone(),
                    }
                })?;
                if let Some(properties) = plan.properties().get(instance) {
                    writes.insert(
                        format!("{PROPERTIES_ANNEX_PREFIX}{suffix}"),
                        crate::servicepoint::encode_properties(properties),
                    );
                }
                writes.insert(format!("{MEMORY_ANNEX_PREFIX}{suffix}"), memory);
                writes.insert(
                    format!("{DATA_ANNEX_PREFIX}{suffix}"),
                    data.as_bytes().to_vec(),
                );
            }
            crate::cycle::OperationService::Delete { .. } => {
                removals.insert(format!("{MEMORY_ANNEX_PREFIX}{suffix}"));
                removals.insert(format!("{DATA_ANNEX_PREFIX}{suffix}"));
                removals.insert(format!("{PROPERTIES_ANNEX_PREFIX}{suffix}"));
            }
        }
    }
    let op_instances = plan.modified_instances();
    for collateral in plan.collateral_memory_instances() {
        if op_instances.contains(collateral) || !plan.memory_after().contains(collateral) {
            continue;
        }
        let memory = plan.memory_after().instance_bytes(collateral)?;
        writes.insert(
            format!("{MEMORY_ANNEX_PREFIX}{}", collateral.text()),
            memory,
        );
    }
    for res_write in &plan.resource_annexes().writes {
        removals.remove(&res_write.key);
        writes.insert(res_write.key.clone(), res_write.bytes.clone());
    }
    for res_removal in &plan.resource_annexes().removals {
        writes.remove(res_removal);
        removals.insert(res_removal.clone());
    }
    Ok(AnnexesService {
        writes: writes
            .into_iter()
            .map(|(key, bytes)| MemoryAnnex { key, bytes })
            .collect(),
        removals: removals.into_iter().collect(),
    })
}

/// Versions seen by `compute`: commit number of the store that wrote the
/// copy of each device read, and that of each memory annex read (`None`:
/// annex absent). `apply` has them checked under the locks (decision B2).
///
/// ```
/// use nos_services::memory::ServiceFreshness;
///
/// assert!(ServiceFreshness::default().copies.is_empty());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ServiceFreshness {
    /// Device -> commit number of its guarded copy.
    pub copies: BTreeMap<String, CommitNumber>,
    /// Memory annex key -> commit number that wrote it (`None`: absent).
    pub annexes: BTreeMap<String, Option<CommitNumber>>,
}

/// What `MemoryStorage::do_load` returns at startup.
///
/// ```
/// use nos_services::memory::ServiceLoading;
///
/// let c = ServiceLoading::default();
/// assert!(c.data.is_empty());
/// ```
#[derive(Debug, Clone, Default)]
pub struct ServiceLoading {
    /// Memory rebuilt by `ServiceMemory::since_annexes`.
    pub memory: ServiceMemory,
    /// XML of the data of each instance (data annexes), to rebuild the data view
    /// `data` after a restart (rule of §5.3).
    pub data: BTreeMap<IdInstance, String>,
    /// Versions of the annexes read.
    pub freshness: ServiceFreshness,
}

/// Where the memory and the service data live. Implemented by `nos-server` (WP323) on top of the store.
///
/// The future ones are `Send` (same rule as `Engine`).
///
/// ```no_run
/// use nos_services::memory::MemoryStorage;
///
/// # async fn example<S: MemoryStorage>(s: &S) -> Result<(), nos_services::errors::ServiceError> {
/// let loading = s.do_load().await?;
/// println!("{}", loading.memory.instances().len());
/// # Ok(()) }
/// ```
pub trait MemoryStorage: Send + Sync {
    /// Loads all attachments (`service_memoire/*`, `service_donnees/*`) at startup; empty if
    /// none. Errors: `MemoryStorage`, `CorruptedMemory`.
    fn do_load(&self) -> impl Future<Output = Result<ServiceLoading, ServiceError>> + Send;

    /// Prepares the attachments of transaction `transaction` for `plan` (in practice `plan_annexes`).
    /// **Writes nothing durable**: the write is that of the transaction's final commit. A denial
    /// (`MemoryStorage`) is returned **before** any connection, so nothing is touched.
    fn record(
        &self,
        plan: &PlanService,
        transaction: &IdTransaction,
    ) -> impl Future<Output = Result<AnnexesService, ServiceError>> + Send;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::template::OperationTemplate;
    use crate::template::evaluation::{DeviceEffect, Effects};
    use nos_data::path::DataPath;
    use nos_yang::context::{ContextBuilder, FormatSource};
    use std::sync::Arc;

    #[test]
    fn bits_values_round_trip_including_the_empty_set() {
        for bits in [
            Vec::<String>::new(),
            vec!["a".to_owned()],
            vec!["a".to_owned(), "b".to_owned()],
        ] {
            let value = DataValue::Bits(bits);
            let mut writer = Writer(Vec::new());
            writer.value(Some(&value));
            let mut reader = Reader { b: &writer.0, p: 0 };
            assert_eq!(reader.value().ok().flatten(), Some(value));
        }
    }

    fn schema_test() -> Arc<nos_yang::context::YangContext> {
        let yang = r#"module memoire-test { yang-version 1.1; namespace "urn:memoire:test"; prefix mt;
            list regle { key seq; ordered-by user; leaf seq { type uint32; } leaf action { type string; } }
        }"#;
        Arc::new(
            ContextBuilder::new()
                .add_module_text(yang, FormatSource::Yang)
                .and_then(ContextBuilder::compile)
                .unwrap_or_else(|e| panic!("invalid test schema : {e}")),
        )
    }

    fn test_path(text: &str) -> DataPath {
        DataPath::parse(text).unwrap_or_else(|e| panic!("invalid test path : {e}"))
    }

    fn effect_test(
        path: &str,
        value: Option<DataValue>,
    ) -> crate::template::evaluation::DeviceEffect {
        DeviceEffect {
            device: "r1".to_owned(),
            path: test_path(path),
            operation: OperationTemplate::Merge,
            value,
            insertion: None,
        }
    }

    #[cfg(not(debug_assertions))]
    fn measure_recording_after_population(
        instances: usize,
    ) -> (std::time::Duration, std::time::Duration) {
        let mut tree = DataTree::new(schema_test());
        for seq in 1..=5 {
            tree.create(&test_path(&format!("/memoire-test:regle[seq='{seq}']")))
                .expect("creation of the measurement-set entry");
        }
        let mut configs = BTreeMap::from([("r1".to_owned(), tree)]);
        let mut memory = ServiceMemory::new_value();
        let population_start = std::time::Instant::now();
        for n in 0..instances {
            let id = IdInstance::from_path(&test_path(&format!("/service:x[id='{n}']")));
            let effects = (1..=5)
                .map(|seq| {
                    effect_test(
                        &format!("/memoire-test:regle[seq='{seq}']/action"),
                        Some(DataValue::Chain(format!("valeur-{n}-{seq}"))),
                    )
                })
                .collect();
            memory
                .record(&id, &mut configs, &Effects::new(effects))
                .expect("recording of the measurement-set instance");
        }
        let population_duration = population_start.elapsed();
        let id = IdInstance::from_path(&test_path(&format!("/service:x[id='{instances}']")));
        let effects = (1..=5)
            .map(|seq| {
                effect_test(
                    &format!("/memoire-test:regle[seq='{seq}']/action"),
                    Some(DataValue::Chain(format!("derniere-{seq}"))),
                )
            })
            .collect();
        assert_eq!(memory.clone(), memory, "a copy must be equal to its source");
        let start = std::time::Instant::now();
        let mut copy = memory.clone();
        copy.record(&id, &mut configs, &Effects::new(effects))
            .expect("measurement recording");
        let duration = start.elapsed();
        assert!(copy.contains(&id), "the write must appear in the copy");
        assert!(!memory.contains(&id), "the source must stay unchanged");
        (duration, population_duration)
    }

    #[cfg(not(debug_assertions))]
    #[test]
    fn record_cost_does_not_grow_with_instance_count() {
        let (small_value, lot_petit) = measure_recording_after_population(1_000);
        let (large, lot_grand) = measure_recording_after_population(20_000);
        let ratio = large.as_secs_f64() / small_value.as_secs_f64().max(f64::MIN_POSITIVE);
        println!(
            "MEASURE WP315 clone+record: batch population 1000 = {lot_petit:?}; batch population 20000 = {lot_grand:?}; after 1000 = {small_value:?}; after 20000 = {large:?}; ratio = {ratio:.3}"
        );
        // Shared memory: 20 times more instances must not make clone + register
        // markedly slower (measured at 0.4-0.5 in release; wide bound for debug mode).
        assert!(
            ratio < 5.0,
            "clone + record grows with the number of instances : ratio {ratio:.3}"
        );
    }

    fn hostile_counter_bytes(counter_type: u8) -> Vec<u8> {
        let mut w = Writer(Vec::new());
        w.0.extend_from_slice(b"NOSM");
        w.0.extend_from_slice(&1u16.to_be_bytes());
        w.u32(if counter_type == 0 { 0xFFFF_FFFF } else { 1 });
        if counter_type == 0 {
            return w.0;
        }
        w.chain("/service:x[id='1']");
        w.u32(if counter_type == 1 { 0xFFFF_FFFF } else { 1 });
        if counter_type == 1 {
            return w.0;
        }
        w.chain("r1");
        w.chain("/memoire-test:regle[seq='1']");
        w.u8(0);
        w.value(None);
        w.value(None);
        w.u8(0);
        w.position(None);
        w.position(None);
        w.u32(if counter_type == 2 { 0xFFFF_FFFF } else { 0 });
        if counter_type == 2 {
            return w.0;
        }
        w.u8(1);
        w.u32(0xFFFF_FFFF);
        w.0
    }

    #[test]
    fn counter_instances_hostile_is_refused() {
        assert!(matches!(
            ServiceMemory::from_bytes(&hostile_counter_bytes(0)),
            Err(ServiceError::CorruptedMemory { .. })
        ));
    }

    #[test]
    fn counter_entries_hostile_is_refused() {
        assert!(matches!(
            ServiceMemory::from_bytes(&hostile_counter_bytes(1)),
            Err(ServiceError::CorruptedMemory { .. })
        ));
    }

    #[test]
    fn counter_siblings_hostile_is_refused() {
        assert!(matches!(
            ServiceMemory::from_bytes(&hostile_counter_bytes(2)),
            Err(ServiceError::CorruptedMemory { .. })
        ));
    }

    #[test]
    fn counter_nodes_deleted_hostile_is_refused() {
        assert!(matches!(
            ServiceMemory::from_bytes(&hostile_counter_bytes(3)),
            Err(ServiceError::CorruptedMemory { .. })
        ));
    }

    #[test]
    fn position_before_missing_reference_is_error() {
        let mut tree = DataTree::new(schema_test());
        let target = test_path("/memoire-test:regle[seq='2']");
        tree.create(&target).expect("create the target");
        let reference = test_path("/memoire-test:regle[seq='9']")
            .last_step()
            .cloned()
            .expect("reference step");
        let mut effect = effect_test("/memoire-test:regle[seq='2']", None);
        effect.insertion = Some(PositionInsertion::Before(reference));
        assert!(matches!(
            apply_effect(&mut tree, &effect),
            Err(ServiceError::Data(e))
                if matches!(*e, nos_data::errors::DataError::InstanceMissing { .. })
        ));
    }

    #[test]
    fn counter_hostile_is_also_refused_in_annex() {
        let id = IdInstance::from_path(&test_path("/service:x[id='1']"));
        let mut bytes = hostile_counter_bytes(0);
        bytes[..4].copy_from_slice(b"NOSI");
        assert!(matches!(
            ServiceMemory::since_annexes(&[(id, bytes)]),
            Err(ServiceError::CorruptedMemory { .. })
        ));
    }

    #[test]
    fn empty_memory_has_stable_round_trip() {
        let empty = ServiceMemory::new_value();
        let bytes = empty.to_bytes();
        assert_eq!(&bytes[..4], b"NOSM");
        assert!(ServiceMemory::from_bytes(&bytes).is_ok_and(|m| m.to_bytes() == bytes));
    }

    // exigence: BRIEF-TEST-1
    #[test]
    fn arbitrary_bytes_refused_without_panic() {
        let bytes: Vec<u8> = (0..=u8::MAX).collect();
        assert!(matches!(
            ServiceMemory::from_bytes(&bytes),
            Err(ServiceError::CorruptedMemory { .. })
        ));
        assert!(matches!(
            ServiceMemory::from_bytes(&[]),
            Err(ServiceError::CorruptedMemory { .. })
        ));
    }

    #[test]
    fn index_and_log_return_write_without_net_difference() {
        let mut tree = DataTree::new(schema_test());
        let list = test_path("/memoire-test:regle[seq='1']");
        tree.create(&list).expect("create the list");
        let action = test_path("/memoire-test:regle[seq='1']/action");
        tree.define_leaf(&action, DataValue::Chain("initial".to_owned()))
            .expect("set the original value");
        let mut configs = BTreeMap::from([("r1".to_owned(), tree)]);
        let mut memory = ServiceMemory::new_value();
        let id = IdInstance::from_path(&test_path("/service:x[id='journal']"));
        memory
            .record(
                &id,
                &mut configs,
                &Effects::new(vec![effect_test(
                    "/memoire-test:regle[seq='1']/action",
                    Some(DataValue::Chain("initial".to_owned())),
                )]),
            )
            .expect("record the write identical to the origin");

        assert!(memory.modifications(&id).expect("modifications").is_empty());
        assert_eq!(
            memory.device_instances(&id).expect("devices"),
            BTreeSet::from(["r1".to_owned()])
        );
        assert_eq!(
            memory
                .log_written_values(&id, "r1", &action)
                .expect("journal"),
            vec![Some(DataValue::Chain("initial".to_owned()))]
        );
        assert_eq!(
            memory.writer_instances("r1", &action),
            BTreeSet::from([id.clone()])
        );
        assert_eq!(memory.back_pointers("r1", &action), BTreeSet::from([id]));
    }

    #[test]
    fn order_shared_returned_after_inverses_decreasing_order() {
        let mut tree = DataTree::new(schema_test());
        for seq in [2, 4] {
            tree.create(&test_path(&format!("/memoire-test:regle[seq='{seq}']")))
                .expect("create the original list");
        }
        let initial = tree.clone();
        let mut configs = BTreeMap::from([("r1".to_owned(), tree)]);
        let mut memory = ServiceMemory::new_value();
        let ids =
            [0, 1, 2].map(|n| IdInstance::from_path(&test_path(&format!("/service:x[id='{n}']"))));
        let mut e0 = effect_test("/memoire-test:regle[seq='2']", None);
        e0.insertion = Some(PositionInsertion::Last);
        memory
            .record(&ids[0], &mut configs, &Effects::new(vec![e0]))
            .expect("move the original entry");
        memory
            .record(
                &ids[1],
                &mut configs,
                &Effects::new(vec![effect_test("/memoire-test:regle[seq='3']", None)]),
            )
            .expect("create an extra entry");
        let mut e2 = effect_test("/memoire-test:regle[seq='4']", None);
        e2.insertion = Some(PositionInsertion::First);
        memory
            .record(
                &ids[2],
                &mut configs,
                &Effects::new(vec![
                    e2,
                    effect_test(
                        "/memoire-test:regle[seq='4']/action",
                        Some(DataValue::Chain("x".to_owned())),
                    ),
                ]),
            )
            .expect("reapply a position and write a leaf");
        for id in [&ids[2], &ids[1], &ids[0]] {
            memory
                .inverse(id, &mut configs)
                .expect("inverse in decreasing order");
        }
        assert_eq!(configs.get("r1"), Some(&initial));
    }

    // exigence: BRIEF-TEST-2
    #[test]
    fn two_instances_on_ordered_entry_restore_leaf() {
        let mut tree = DataTree::new(schema_test());
        tree.create(&test_path("/memoire-test:regle[seq='2']"))
            .expect("initial creation");
        tree.create(&test_path("/memoire-test:regle[seq='3']"))
            .expect("initial creation");
        let initial = tree.clone();
        assert!(position_of_node(&tree, &test_path("/memoire-test:regle[seq='2']")).is_some());
        let mut configs = BTreeMap::from([("r1".to_owned(), tree)]);
        let mut memory = ServiceMemory::new_value();
        let i1 = IdInstance::from_path(&test_path("/service:x[id='1']"));
        let i2 = IdInstance::from_path(&test_path("/service:x[id='2']"));
        memory
            .record(
                &i1,
                &mut configs,
                &Effects::new(vec![effect_test("/memoire-test:regle[seq='3']", None)]),
            )
            .expect("record first instance");
        memory
            .record(
                &i2,
                &mut configs,
                &Effects::new(vec![effect_test(
                    "/memoire-test:regle[seq='3']/action",
                    Some(DataValue::Chain("x".to_owned())),
                )]),
            )
            .expect("record second instance");
        let action = memory
            .instances
            .get(&i2)
            .expect("second instance present")
            .iter()
            .find(|e| e.path == test_path("/memoire-test:regle[seq='3']/action"))
            .expect("action entry");
        assert!(!action.preexisting);
        memory
            .inverse(&i2, &mut configs)
            .expect("inverse second instance");
        assert!(
            configs["r1"]
                .obtain(&test_path("/memoire-test:regle[seq='3']/action"))
                .is_none()
        );
        memory
            .inverse(&i1, &mut configs)
            .expect("inverse first instance");
        assert_eq!(configs.get("r1"), Some(&initial));
    }

    #[test]
    fn relocation_of_entry_restores_initial_order() {
        let mut tree = DataTree::new(schema_test());
        tree.create(&test_path("/memoire-test:regle[seq='4']"))
            .expect("initial creation");
        tree.create(&test_path("/memoire-test:regle[seq='2']"))
            .expect("initial creation");
        let initial = tree.clone();
        let mut configs = BTreeMap::from([("r1".to_owned(), tree)]);
        let mut memory = ServiceMemory::new_value();
        let id = IdInstance::from_path(&test_path("/service:x[id='1']"));
        let mut effect = effect_test("/memoire-test:regle[seq='2']", None);
        effect.insertion = Some(PositionInsertion::First);
        let before_position = position_of_node(&initial, &effect.path);
        let mut after = initial.clone();
        apply_effect(&mut after, &effect).expect("apply the move");
        let after_position = position_of_node(&after, &effect.path);
        assert_ne!(
            before_position, after_position,
            "{before_position:?} / {after_position:?}"
        );
        memory
            .record(&id, &mut configs, &Effects::new(vec![effect]))
            .expect("record the move");
        let order = &memory.instances.get(&id).expect("instance present")[0].order_siblings_origin;
        assert_eq!(
            order,
            &vec![
                test_path("/memoire-test:regle[seq='4']"),
                test_path("/memoire-test:regle[seq='2']")
            ]
        );
        memory.inverse(&id, &mut configs).expect("inverse the move");
        assert_eq!(configs.get("r1"), Some(&initial));
    }

    #[test]
    fn two_moves_of_distinct_entries_keep_origin_order() {
        let mut tree = DataTree::new(schema_test());
        for seq in [1, 2] {
            tree.create(&test_path(&format!("/memoire-test:regle[seq='{seq}']")))
                .expect("initial creation");
        }
        let initial = tree.clone();
        let mut configs = BTreeMap::from([("r1".to_owned(), tree)]);
        let mut memory = ServiceMemory::new_value();
        let i1 = IdInstance::from_path(&test_path("/service:x[id='1']"));
        let i2 = IdInstance::from_path(&test_path("/service:x[id='2']"));
        let mut e1 = effect_test("/memoire-test:regle[seq='2']", None);
        e1.insertion = Some(PositionInsertion::First);
        memory
            .record(&i1, &mut configs, &Effects::new(vec![e1]))
            .expect("record first move");
        let mut e2 = effect_test("/memoire-test:regle[seq='1']", None);
        e2.insertion = Some(PositionInsertion::First);
        memory
            .record(&i2, &mut configs, &Effects::new(vec![e2]))
            .expect("record second move");
        assert_eq!(
            memory.instances.get(&i1).expect("instance I1 present")[0].order_siblings_origin,
            memory.instances.get(&i2).expect("instance I2 present")[0].order_siblings_origin
        );
        memory
            .inverse(&i1, &mut configs)
            .expect("inverse first instance");
        memory
            .inverse(&i2, &mut configs)
            .expect("inverse second instance");
        assert_eq!(configs.get("r1"), Some(&initial));
    }

    #[test]
    fn order_returned_after_removal_out_of_stack_shared_entry() {
        let mut tree = DataTree::new(schema_test());
        for seq in [2, 4] {
            tree.create(&test_path(&format!("/memoire-test:regle[seq='{seq}']")))
                .expect("initial creation");
        }
        let initial = tree.clone();
        let mut configs = BTreeMap::from([("r1".to_owned(), tree)]);
        let mut memory = ServiceMemory::new_value();
        let i0 = IdInstance::from_path(&test_path("/service:x[id='0']"));
        let i1 = IdInstance::from_path(&test_path("/service:x[id='1']"));
        let i2 = IdInstance::from_path(&test_path("/service:x[id='2']"));

        let mut first = effect_test("/memoire-test:regle[seq='2']", None);
        first.insertion = Some(PositionInsertion::Last);
        memory
            .record(
                &i0,
                &mut configs,
                &Effects::new(vec![
                    first,
                    effect_test(
                        "/memoire-test:regle[seq='2']/action",
                        Some(DataValue::Chain("a".to_owned())),
                    ),
                ]),
            )
            .expect("record first instance");
        memory
            .record(&i1, &mut configs, &Effects::new(Vec::new()))
            .expect("record empty instance");
        let mut third = effect_test("/memoire-test:regle[seq='2']", None);
        third.insertion = Some(PositionInsertion::First);
        memory
            .record(&i2, &mut configs, &Effects::new(vec![third]))
            .expect("record third instance");

        let entry = test_path("/memoire-test:regle[seq='2']");
        let action = test_path("/memoire-test:regle[seq='2']/action");
        assert_eq!(memory.counter("r1", &entry), Some(3));
        assert_eq!(memory.counter("r1", &action), Some(1));
        memory
            .inverse(&i0, &mut configs)
            .expect("inverse first instance");
        assert_eq!(memory.counter("r1", &entry), Some(2));
        assert_eq!(memory.counter("r1", &action), None);
        memory
            .inverse(&i1, &mut configs)
            .expect("inverse empty instance");
        assert_eq!(memory.counter("r1", &entry), Some(2));
        memory
            .inverse(&i2, &mut configs)
            .expect("inverse last instance");
        assert_eq!(memory.counter("r1", &entry), None);
        assert_eq!(configs.get("r1"), Some(&initial));
    }

    // exigence: NSO-TEMPLATE-ORDRE-02, BRIEF-SIG-1
    #[test]
    fn order_user_list_returned_after_inverse_proptest_case() {
        let mut tree = DataTree::new(schema_test());
        for seq in [2, 4] {
            tree.create(&test_path(&format!("/memoire-test:regle[seq='{seq}']")))
                .expect("initial creation");
        }
        let initial = tree.clone();
        let mut configs = BTreeMap::from([("r1".to_owned(), tree)]);
        let mut memory = ServiceMemory::new_value();
        let ids = (0..4)
            .map(|n| IdInstance::from_path(&test_path(&format!("/service:x[id='{n}']"))))
            .collect::<Vec<_>>();

        let mut seq2 = effect_test("/memoire-test:regle[seq='2']", None);
        seq2.insertion = Some(PositionInsertion::Last);
        memory
            .record(&ids[0], &mut configs, &Effects::new(vec![seq2]))
            .expect("instance 0 moves rule 2 to the tail");
        let seq3 = effect_test("/memoire-test:regle[seq='3']", None);
        memory
            .record(&ids[1], &mut configs, &Effects::new(vec![seq3]))
            .expect("instance 1 creates rule 3");
        memory
            .record(&ids[2], &mut configs, &Effects::new(Vec::new()))
            .expect("instance 2 without rule");
        let mut seq4 = effect_test("/memoire-test:regle[seq='4']", None);
        seq4.insertion = Some(PositionInsertion::First);
        memory
            .record(&ids[3], &mut configs, &Effects::new(vec![seq4]))
            .expect("instance 3 puts rule 4 back at the head");

        let keys: [u32; 5] = [
            749_115_782,
            2_116_876_601,
            2_165_707_115,
            1_689_677_792,
            3_550_014_260,
        ];
        let mut order = (0..ids.len()).collect::<Vec<_>>();
        order.sort_by_key(|index| (keys[*index], *index));
        assert_eq!(order, vec![0, 3, 1, 2]);
        for index in order {
            memory
                .inverse(&ids[index], &mut configs)
                .expect("inverse in the order of the reduced keys");
        }
        assert_eq!(configs.get("r1"), Some(&initial));
    }

    // exigence: NSO-TEMPLATE-ORDRE-02, BRIEF-SIG-1
    #[test]
    fn new_entry_inherits_order_to_return_from_list() {
        let mut tree = DataTree::new(schema_test());
        for seq in [3, 4, 1] {
            tree.create(&test_path(&format!("/memoire-test:regle[seq='{seq}']")))
                .expect("initial creation");
        }
        let initial = tree.clone();
        let mut configs = BTreeMap::from([("r1".to_owned(), tree)]);
        let mut memory = ServiceMemory::new_value();
        let ids = (0..5)
            .map(|n| IdInstance::from_path(&test_path(&format!("/service:x[id='{n}']"))))
            .collect::<Vec<_>>();

        let mut without_creation = effect_test("/memoire-test:regle[seq='1']", None);
        without_creation.operation = OperationTemplate::WithoutCreation;
        memory
            .record(&ids[0], &mut configs, &Effects::new(vec![without_creation]))
            .expect("record the effect without creation");
        memory
            .record(&ids[1], &mut configs, &Effects::new(Vec::new()))
            .expect("empty instance");
        let mut relocation = effect_test("/memoire-test:regle[seq='1']", None);
        relocation.insertion = Some(PositionInsertion::First);
        memory
            .record(&ids[2], &mut configs, &Effects::new(vec![relocation]))
            .expect("move the pre-existing entry to the head");
        memory
            .record(&ids[3], &mut configs, &Effects::new(Vec::new()))
            .expect("empty instance");
        memory
            .record(
                &ids[4],
                &mut configs,
                &Effects::new(vec![effect_test("/memoire-test:regle[seq='5']", None)]),
            )
            .expect("create an entry on the list whose order must be restored");

        for index in [2, 3, 1, 0, 4] {
            memory
                .inverse(&ids[index], &mut configs)
                .expect("inverse in the reduced order of the proptest case");
        }
        assert_eq!(configs.get("r1"), Some(&initial));
    }

    #[test]
    fn moved_entry_and_shared_child_leaf_restore_order_and_value() {
        let mut tree = DataTree::new(schema_test());
        for seq in [2, 4] {
            tree.create(&test_path(&format!("/memoire-test:regle[seq='{seq}']")))
                .expect("initial creation");
        }
        let initial = tree.clone();
        let mut configs = BTreeMap::from([("r1".to_owned(), tree)]);
        let mut memory = ServiceMemory::new_value();
        let mover = IdInstance::from_path(&test_path("/service:x[id='1']"));
        let writer = IdInstance::from_path(&test_path("/service:x[id='2']"));
        let entry = test_path("/memoire-test:regle[seq='2']");

        let mut relocation = effect_test("/memoire-test:regle[seq='2']", None);
        relocation.insertion = Some(PositionInsertion::Last);
        memory
            .record(&mover, &mut configs, &Effects::new(vec![relocation]))
            .expect("move the entry");
        let position_after_move = position_of_node(&configs["r1"], &entry);
        memory
            .record(
                &writer,
                &mut configs,
                &Effects::new(vec![effect_test(
                    "/memoire-test:regle[seq='2']/action",
                    Some(DataValue::Chain("x".to_owned())),
                )]),
            )
            .expect("write the child leaf");

        assert_eq!(memory.counter("r1", &entry), Some(3));
        memory
            .inverse(&mover, &mut configs)
            .expect("remove the moved instance off the stack");
        assert_eq!(memory.counter("r1", &entry), Some(2));
        assert_eq!(
            position_of_node(&configs["r1"], &entry),
            position_after_move
        );
        assert_eq!(
            configs["r1"]
                .obtain(&test_path("/memoire-test:regle[seq='2']/action"))
                .and_then(|view| view.value().cloned()),
            Some(DataValue::Chain("x".to_owned()))
        );
        memory
            .inverse(&writer, &mut configs)
            .expect("remove the instance that writes the leaf");
        assert_eq!(configs.get("r1"), Some(&initial));
    }

    #[test]
    fn order_returned_after_removal_moved_new_entry() {
        let mut tree = DataTree::new(schema_test());
        for seq in [2, 4] {
            tree.create(&test_path(&format!("/memoire-test:regle[seq='{seq}']")))
                .expect("initial creation");
        }
        let initial = tree.clone();
        let mut configs = BTreeMap::from([("r1".to_owned(), tree)]);
        let mut memory = ServiceMemory::new_value();
        let i0 = IdInstance::from_path(&test_path("/service:x[id='0']"));
        let i1 = IdInstance::from_path(&test_path("/service:x[id='1']"));

        let mut create = effect_test("/memoire-test:regle[seq='3']", None);
        create.insertion = Some(PositionInsertion::Last);
        memory
            .record(&i0, &mut configs, &Effects::new(vec![create]))
            .expect("create the new entry");
        let mut relocate = effect_test("/memoire-test:regle[seq='3']", None);
        relocate.insertion = Some(PositionInsertion::First);
        memory
            .record(
                &i1,
                &mut configs,
                &Effects::new(vec![
                    effect_test("/memoire-test:regle[seq='4']", None),
                    relocate,
                ]),
            )
            .expect("move the new entry");

        memory
            .inverse(&i1, &mut configs)
            .expect("remove the moved instance");
        memory
            .inverse(&i0, &mut configs)
            .expect("remove the creating instance");
        assert_eq!(configs.get("r1"), Some(&initial));
    }

    #[test]
    fn leaf_child_keeps_last_value_while_pointer_remains() {
        let mut tree = DataTree::new(schema_test());
        for seq in [2, 4] {
            tree.create(&test_path(&format!("/memoire-test:regle[seq='{seq}']")))
                .expect("initial creation");
        }
        let initial = tree.clone();
        let mut configs = BTreeMap::from([("r1".to_owned(), tree)]);
        let mut memory = ServiceMemory::new_value();
        let i1 = IdInstance::from_path(&test_path("/service:x[id='1']"));
        let i2 = IdInstance::from_path(&test_path("/service:x[id='2']"));
        let action = test_path("/memoire-test:regle[seq='2']/action");

        memory
            .record(
                &i1,
                &mut configs,
                &Effects::new(vec![effect_test(
                    "/memoire-test:regle[seq='2']/action",
                    Some(DataValue::Chain("1400".to_owned())),
                )]),
            )
            .expect("write the first value");
        memory
            .record(
                &i2,
                &mut configs,
                &Effects::new(vec![effect_test(
                    "/memoire-test:regle[seq='2']/action",
                    Some(DataValue::Chain("9000".to_owned())),
                )]),
            )
            .expect("write the value of the second instance");

        memory.inverse(&i2, &mut configs).expect("inverse I2");
        assert_eq!(
            configs["r1"]
                .obtain(&action)
                .and_then(|view| view.value().cloned()),
            Some(DataValue::Chain("9000".to_owned()))
        );
        memory.inverse(&i1, &mut configs).expect("inverse I1");
        assert_eq!(configs.get("r1"), Some(&initial));
    }

    #[test]
    fn replacement_ancestor_deleted_preserved_across_child_effect_and_shared_instances() {
        let mut tree = DataTree::new(schema_test());
        assert!(
            tree.define_text(
                &test_path("/memoire-test:regle[seq='2']/action"),
                "origin-action"
            )
            .is_ok()
        );
        let initial = tree.clone();
        let mut configs = BTreeMap::from([("r1".to_owned(), tree)]);
        let mut memory = ServiceMemory::new_value();
        let i1 = IdInstance::from_path(&test_path("/service:x[id='1']"));
        let i2 = IdInstance::from_path(&test_path("/service:x[id='2']"));

        // SVC-01: Replacement on list entry followed by a child leaf Merge in the same instance.
        let mut replace_entry = effect_test("/memoire-test:regle[seq='2']", None);
        replace_entry.operation = OperationTemplate::Replacement;
        let child_leaf = effect_test(
            "/memoire-test:regle[seq='2']/action",
            Some(DataValue::Chain("svc1".to_owned())),
        );
        assert!(
            memory
                .record(
                    &i1,
                    &mut configs,
                    &Effects::new(vec![replace_entry, child_leaf])
                )
                .is_ok()
        );

        // SVC-05: Second instance merges onto the same entry; inverting i1 first then i2 must restore initial.
        let merge_entry = effect_test(
            "/memoire-test:regle[seq='2']/action",
            Some(DataValue::Chain("svc2".to_owned())),
        );
        assert!(
            memory
                .record(&i2, &mut configs, &Effects::new(vec![merge_entry]))
                .is_ok()
        );
        assert!(memory.inverse(&i1, &mut configs).is_ok());
        assert!(memory.inverse(&i2, &mut configs).is_ok());
        assert_eq!(configs.get("r1"), Some(&initial));
    }

    #[test]
    fn collateral_order_transfer_and_preexisting_inverse_modifications() {
        let mut tree = DataTree::new(schema_test());
        for seq in [2, 4] {
            assert!(
                tree.create(&test_path(&format!("/memoire-test:regle[seq='{seq}']")))
                    .is_ok()
            );
        }
        let initial = tree.clone();
        let mut configs = BTreeMap::from([("r1".to_owned(), tree)]);
        let mut memory = ServiceMemory::new_value();
        let i1 = IdInstance::from_path(&test_path("/service:x[id='1']"));
        let i2 = IdInstance::from_path(&test_path("/service:x[id='2']"));

        let mut moved = effect_test("/memoire-test:regle[seq='4']", None);
        moved.insertion = Some(PositionInsertion::First);
        assert!(
            memory
                .record(&i1, &mut configs, &Effects::new(vec![moved]))
                .is_ok()
        );
        assert!(
            memory
                .record(
                    &i2,
                    &mut configs,
                    &Effects::new(vec![effect_test(
                        "/memoire-test:regle[seq='2']/action",
                        Some(DataValue::Chain("v2".to_owned()))
                    )])
                )
                .is_ok()
        );

        // SVC-14: inverse_modifications on a preexisting container/list entry without written value is Merge, not Deletion.
        let inv_mods = memory.inverse_modifications(&i1);
        assert!(inv_mods.is_ok());
        if let Ok(mods) = inv_mods {
            assert!(mods.iter().any(|m| {
                m.path == test_path("/memoire-test:regle[seq='4']")
                    && m.operation == OperationTemplate::Merge
            }));
        }

        // SVC-04: inverse_with_collateral reports i2 so plan_annexes persists the transferred sibling order.
        let inv_res = memory.inverse_with_collateral(&i1, &mut configs);
        assert!(inv_res.is_ok());
        if let Ok((_, collateral)) = inv_res {
            assert!(collateral.contains(&i2));
        }
        assert!(memory.inverse(&i2, &mut configs).is_ok());
        assert_eq!(configs.get("r1"), Some(&initial));
    }

    fn schema_interfaces_test() -> Arc<nos_yang::context::YangContext> {
        let yang = r#"module if-test {
            yang-version 1.1;
            namespace "urn:memoire:if-test";
            prefix ift;
            container interfaces {
                list interface {
                    key name;
                    leaf name { type string; }
                    leaf description { type string; }
                    container subinterfaces {
                        list subinterface {
                            key index;
                            leaf index { type uint32; }
                            leaf description { type string; }
                        }
                    }
                }
            }
            container pbox {
                presence "explicit presence container";
                leaf tag { type string; }
            }
        }"#;
        Arc::new(
            ContextBuilder::new()
                .add_module_text(yang, FormatSource::Yang)
                .and_then(ContextBuilder::compile)
                .unwrap_or_else(|e| panic!("invalid interface test schema: {e}")),
        )
    }

    #[test]
    fn shared_parent_merge_does_not_capture_sibling_children() {
        let tree = DataTree::new(schema_interfaces_test());
        let initial = tree.clone();
        let mut configs = BTreeMap::from([("r1".to_owned(), tree)]);
        let mut memory = ServiceMemory::new_value();
        let vpn_alpha = IdInstance::from_path(&test_path("/service:l3vpn[vpn-id='VPN-ALPHA']"));
        let vpn_beta = IdInstance::from_path(&test_path("/service:l3vpn[vpn-id='VPN-BETA']"));
        let vpn_gamma = IdInstance::from_path(&test_path("/service:l3vpn[vpn-id='VPN-GAMMA']"));

        let gi1 = "/if-test:interfaces/interface[name='GigabitEthernet0/0/1']";
        let sub101 = "/if-test:interfaces/interface[name='GigabitEthernet0/0/1']/subinterfaces/subinterface[index='101']";
        let sub101_desc = "/if-test:interfaces/interface[name='GigabitEthernet0/0/1']/subinterfaces/subinterface[index='101']/description";
        let sub202 = "/if-test:interfaces/interface[name='GigabitEthernet0/0/1']/subinterfaces/subinterface[index='202']";
        let sub202_desc = "/if-test:interfaces/interface[name='GigabitEthernet0/0/1']/subinterfaces/subinterface[index='202']/description";

        assert!(
            memory
                .record(
                    &vpn_alpha,
                    &mut configs,
                    &Effects::new(vec![
                        effect_test(gi1, None),
                        effect_test(sub101, None),
                        effect_test(sub101_desc, Some(DataValue::Chain("VPN-ALPHA".to_owned()))),
                    ]),
                )
                .is_ok()
        );
        assert!(
            memory
                .record(
                    &vpn_beta,
                    &mut configs,
                    &Effects::new(vec![
                        effect_test(gi1, None),
                        effect_test(sub202, None),
                        effect_test(sub202_desc, Some(DataValue::Chain("VPN-BETA".to_owned()))),
                    ]),
                )
                .is_ok()
        );

        let mut nocreate_gi1 = effect_test(gi1, None);
        nocreate_gi1.operation = OperationTemplate::WithoutCreation;
        assert!(
            memory
                .record(&vpn_gamma, &mut configs, &Effects::new(vec![nocreate_gi1]))
                .is_ok()
        );

        assert_eq!(memory.counter("r1", &test_path(gi1)), Some(3));
        assert_eq!(memory.counter("r1", &test_path(sub101)), Some(1));
        assert_eq!(memory.counter("r1", &test_path(sub101_desc)), Some(1));
        assert_eq!(memory.counter("r1", &test_path(sub202)), Some(1));
        assert_eq!(memory.counter("r1", &test_path(sub202_desc)), Some(1));

        assert!(memory.inverse(&vpn_gamma, &mut configs).is_ok());
        assert!(memory.inverse(&vpn_alpha, &mut configs).is_ok());
        assert!(configs["r1"].obtain(&test_path(sub101)).is_none());
        assert!(configs["r1"].obtain(&test_path(gi1)).is_some());
        assert!(configs["r1"].obtain(&test_path(sub202)).is_some());

        assert!(memory.inverse(&vpn_beta, &mut configs).is_ok());
        assert!(configs["r1"].obtain(&test_path(gi1)).is_none());
        assert_eq!(configs.get("r1"), Some(&initial));
    }

    #[test]
    fn inverse_preserves_out_of_band_children_under_service_created_list_and_container() {
        let tree = DataTree::new(schema_interfaces_test());
        let mut configs = BTreeMap::from([("r1".to_owned(), tree)]);
        let mut memory = ServiceMemory::new_value();
        let vpn_alpha = IdInstance::from_path(&test_path("/service:l3vpn[vpn-id='VPN-ALPHA']"));
        let vpn_beta = IdInstance::from_path(&test_path("/service:l3vpn[vpn-id='VPN-BETA']"));

        let gi1 = "/if-test:interfaces/interface[name='GigabitEthernet0/0/1']";
        let sub101 = "/if-test:interfaces/interface[name='GigabitEthernet0/0/1']/subinterfaces/subinterface[index='101']";
        let sub202 = "/if-test:interfaces/interface[name='GigabitEthernet0/0/1']/subinterfaces/subinterface[index='202']";
        let sub_manual = "/if-test:interfaces/interface[name='GigabitEthernet0/0/1']/subinterfaces/subinterface[index='1']/description";
        let pbox = "/if-test:pbox";
        let pbox_tag = "/if-test:pbox/tag";

        assert!(
            memory
                .record(
                    &vpn_alpha,
                    &mut configs,
                    &Effects::new(vec![
                        effect_test(gi1, None),
                        effect_test(sub101, None),
                        effect_test(pbox, None),
                    ]),
                )
                .is_ok()
        );
        assert!(
            memory
                .record(
                    &vpn_beta,
                    &mut configs,
                    &Effects::new(vec![effect_test(gi1, None), effect_test(sub202, None)]),
                )
                .is_ok()
        );

        // Out-of-band configuration added beneath both the shared list entry and the presence container.
        if let Some(r1) = configs.get_mut("r1") {
            assert!(r1.define_text(&test_path(sub_manual), "manual").is_ok());
            assert!(r1.define_text(&test_path(pbox_tag), "ops").is_ok());
        }

        // Inverting VPN-ALPHA removes sub101, keeps gi1 (referenced by VPN-BETA) and keeps pbox (has manual child).
        assert!(memory.inverse(&vpn_alpha, &mut configs).is_ok());
        assert!(configs["r1"].obtain(&test_path(sub101)).is_none());
        assert!(configs["r1"].obtain(&test_path(pbox_tag)).is_some());

        // Inverting VPN-BETA removes sub202, and preserves gi1 + sub_manual because subinterface[1] remains.
        assert!(memory.inverse(&vpn_beta, &mut configs).is_ok());
        assert!(configs["r1"].obtain(&test_path(sub202)).is_none());
        assert!(configs["r1"].obtain(&test_path(gi1)).is_some());
        assert_eq!(
            configs["r1"]
                .obtain(&test_path(sub_manual))
                .and_then(|v| v.value().cloned()),
            Some(DataValue::Chain("manual".to_owned()))
        );

        // When a presence container created by a service has no remaining children, inverse deletes it.
        let vpn_clean = IdInstance::from_path(&test_path("/service:l3vpn[vpn-id='VPN-CLEAN']"));
        if let Some(r1) = configs.get_mut("r1") {
            assert!(r1.delete(&test_path(pbox)).is_ok());
        }
        assert!(
            memory
                .record(
                    &vpn_clean,
                    &mut configs,
                    &Effects::new(vec![effect_test(pbox, None)])
                )
                .is_ok()
        );
        assert!(configs["r1"].obtain(&test_path(pbox)).is_some());
        assert!(memory.inverse(&vpn_clean, &mut configs).is_ok());
        assert!(configs["r1"].obtain(&test_path(pbox)).is_none());
    }
}
