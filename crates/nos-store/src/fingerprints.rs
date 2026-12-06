//! SHA-256 fingerprints per branch of a configuration (J2, WP202 contract, WP212 body).
//!
//! A **branch fingerprint** is a 32-byte digest of the content of a subtree: same content,
//! same fingerprint, on all machines and after reopening the file; a single byte of content
//! that changes, and the fingerprint changes. M4 uses it to tell **which branches** have changed
//! between two versions (end-of-transaction conflict), and rollback to accept a partial return
//! when a write happened elsewhere (see `returned`).
//!
//! Nothing is stored: a fingerprint is computed on demand, in time proportional to the size of
//! the branch (the J1 log does not change). An index of fingerprints will only be decided after
//! the measurements of WP218.
//!
//! # Hashed byte sequence (`nos-branch-v1` format)
//!
//! The fingerprint of a node `n` is the SHA-256 (`sha2`, never `DefaultHasher`) of the byte sequence:
//!
//! ```text
//! "nos-branche-v1"                      14 bytes ASCII, no terminator
//! label                              1 byte
//! length(name)  name                     u32 big-endian, then the qualified name "module:name" in UTF-8
//! length(val)  val                     u32 big-endian, then the canonical form of the value
//! number of children                       u32 big-endian
//! fingerprint of each child             32 bytes, in the I5 order of nos-data
//! ```
//!
//! - `label`: `0x00` root, `0x01` container, `0x02` list entry, `0x03` leaf,
//!   `0x04` leaf-list entry;
//! - the root has an empty name; `val` exists only for the `0x03` and `0x04` tags (canonical form of
//!   `DataValue::canonical_form`, empty for a leaf `empty`); for the others, `length(val)`
//!   is 0;
//! - children are in the order I5 of `nos-data` (keys first, then schema order; `ordered-by system`
//!   entries sorted by keys, `ordered-by user` entries in user order): write order does not matter,
//!   except for a `ordered-by user` list;
//! - `module` is the name of the YANG module that **defines** the node (not a prefix); the canonical
//!   form is that of `DataValue::canonical_form` of `nos-data`: it is part of the format (changing it requires a
//!   new name `nos-branch-v2`); the fingerprint only has meaning for the same schema
//!   fingerprint;
//! - the "default value" mark is not content (I6 of `nos-data`): it does not enter the
//!   sequence; the node's path does not enter it either (two identical branches in two places
//!   have the same fingerprint).
//!
//! Reference vectors (module `example-st` of the WP212T test model, `conf` containing
//! `interface[name='eth0']` with `mtu` to `1500`), computed with this definition:
//!
//! | Branch | Fingerprint |
//! |---|---|
//! | leaf `mtu` (`1500`) | `001964c53b6513553333ba22204bc101ab5f0b8a082545ba1f081f5aa208a796` |
//! | leaf `name` (`eth0`) | `a2ef2fa3fa2c680f794b0900c3dfbd8325cc33e584b7b11b2bbba2f529d892a2` |
//! | entry `interface[name='eth0']` | `023ee270084b53439f5b301c58ca2cc96d2d8124e67b6841f1a4d4d27d619d90` |
//! | container `conf` | `56994d2bfde283190603c87603514f8c73676c2e8fe559f819bb0e1afad30fdb` |
//! | leaf-list entry (`tag` = `hello`, tag `0x04`) | `8ce8beebaa8545e574ad38f02d6c2037770101cbe68ac58828c27aa01a130424` |
//! | leaf `empty` (`example-st:flag`, dummy, empty value, tag `0x03`) | `644b2454a32728d60fc15076260006df2c52e6c0674088da752582631b6749a1` |
//! | root of this tree | `22bf58a52cafde14c67f0d738e8b5ce23bcb014d427c9952ca42e890b928b44e` |
//! | root of an empty tree | `1fbdfb5cbede99bf072ecf30603967c295d7ece41f91726ac7406dd15efca09a` |
//!
//! ```no_run
//! use nos_store::fingerprints::{fingerprint_tree, BranchFingerprint};
//! # fn example(tree: &nos_data::tree::DataTree) -> Result<(), nos_store::errors::StorageError> {
//! use nos_data::path::DataPath;
//! let root = fingerprint_tree(tree, &DataPath::root());
//! if let Some(e) = root {
//!     let text: String = e.to_string();
//!     let reread: BranchFingerprint = text.parse()?;
//!     assert_eq!(reread, e);
//! }
//! # Ok(()) }
//! ```

use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

use nos_data::path::DataPath;
use nos_data::tree::DataTree;
use nos_yang::context::YangContext;
use nos_yang::schema::NodeKind;
use sha2::{Digest, Sha256};

use crate::engine::{CommitNumber, DeviceId, Snapshot, Store};
use crate::errors::StorageError;

/// Branch fingerprint: SHA-256 over 32 bytes (see the byte sequence, at the top of the module).
///
/// `Display` gives 64 **lowercase** hexadecimal digits; `FromStr` is strict: exactly 64
/// hexadecimal digits (uppercase and lowercase accepted), otherwise
/// [`StorageError::UnknownFingerprintFormat`]. The order (`Ord`) is that of the bytes, with no other meaning.
///
/// ```no_run
/// use nos_store::fingerprints::BranchFingerprint;
/// # fn example() -> Result<(), nos_store::errors::StorageError> {
/// let bytes = [0u8; 32];
/// let e = BranchFingerprint::from_bytes(bytes);
/// assert_eq!(e.bytes(), &bytes);
/// let text = e.to_string();
/// assert_eq!(text.len(), 64);
/// let reread_entry: BranchFingerprint = text.parse()?;
/// assert_eq!(reread_entry, e);
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BranchFingerprint([u8; 32]);

impl BranchFingerprint {
    /// Builds a fingerprint from its 32 bytes (no check: any sequence of 32 bytes
    /// is a possible fingerprint).
    ///
    /// ```
    /// use nos_store::fingerprints::BranchFingerprint;
    /// let e = BranchFingerprint::from_bytes([7u8; 32]);
    /// assert_eq!(e.bytes()[0], 7);
    /// ```
    pub fn from_bytes(bytes: [u8; 32]) -> BranchFingerprint {
        BranchFingerprint(bytes)
    }

    /// The 32 bytes of the fingerprint.
    ///
    /// ```
    /// use nos_store::fingerprints::BranchFingerprint;
    /// let e = BranchFingerprint::from_bytes([1u8; 32]);
    /// assert_eq!(e.bytes().len(), 32);
    /// ```
    pub fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for BranchFingerprint {
    /// 64 lowercase hexadecimal digits, no separator or prefix.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl FromStr for BranchFingerprint {
    type Err = StorageError;

    /// Exactly 64 hexadecimal digits (`0-9`, `a-f`, `A-F`); nothing else (no space, no
    /// `0x` prefix, no line break). 63 or 65 digits, a `g`, an empty text: [`StorageError::UnknownFingerprintFormat`]
    /// (`text` = the text received, `reason` in plain text).
    /// Exact round trip with `Display` (case is not kept: lowercase is read back).
    fn from_str(text: &str) -> Result<BranchFingerprint, StorageError> {
        let invalid = |reason: String| StorageError::UnknownFingerprintFormat {
            text: text.to_owned(),
            reason,
        };
        if text.len() != 64 {
            return Err(invalid(format!(
                "length {} instead of 64 characters",
                text.len()
            )));
        }
        let mut bytes = [0u8; 32];
        for (index, pair) in text.as_bytes().chunks(2).enumerate() {
            let digit = |b: u8| match b {
                b'0'..=b'9' => Some(b - b'0'),
                b'a'..=b'f' => Some(b - b'a' + 10),
                b'A'..=b'F' => Some(b - b'A' + 10),
                _ => None,
            };
            match (digit(pair[0]), digit(pair[1])) {
                (Some(g), Some(d)) => bytes[index] = (g << 4) | d,
                _ => {
                    return Err(invalid(format!(
                        "non-hexadecimal character at position {}",
                        index * 2
                    )));
                }
            }
        }
        Ok(BranchFingerprint(bytes))
    }
}

/// Fingerprint of the branch of `tree` designated by `path`, or `None` if it does not exist.
///
/// Pure function: no disk read, no clock, no state (same tree and same path, same result, `X1`).
/// Rules:
///
/// - the empty path (`DataPath::root()`) designates the root: the fingerprint always exists,
///   even for an empty tree;
/// - the path may be non-normalized (as `DataTree::obtain`);
/// - a path that designates no node in the tree returns `None`: absent node, path that
///   does not resolve in the schema, list without predicate (an entire list is not a node). There is no
///   error: the distinction between "absent" and "invalid" is made by [`Snapshot::fingerprint_branch`], which knows the
///   intended schema;
/// - the "default value" mark is ignored.
///
/// Cost: proportional to the number of nodes in the branch; memory: a stack of one 32-byte
/// fingerprint per tree level (never a copied tree).
///
/// ```no_run
/// use nos_data::path::DataPath;
/// use nos_store::fingerprints::fingerprint_tree;
/// # fn example(tree: &nos_data::tree::DataTree) -> Result<(), nos_data::errors::DataError> {
/// let path = DataPath::parse("/ex-st:conf/interface[name='eth0']/mtu")?;
/// let _fingerprint = fingerprint_tree(tree, &path);
/// # Ok(()) }
/// ```
pub fn fingerprint_tree(tree: &DataTree, path: &DataPath) -> Option<BranchFingerprint> {
    fn add_size(hasher: &mut Sha256, bytes: &[u8]) -> Option<()> {
        let size = u32::try_from(bytes.len()).ok()?;
        hasher.update(size.to_be_bytes());
        hasher.update(bytes);
        Some(())
    }

    fn is_union_or_leafref_union(schema: nos_yang::schema::NodeSchema<'_>) -> bool {
        use nos_yang::schema::TypeKind;
        schema.leaf_type().is_some_and(|t| {
            t.kind() == TypeKind::Union
                || (t.kind() == TypeKind::Leafref
                    && t.leafref_target().is_some_and(|target| {
                        target
                            .leaf_type()
                            .is_some_and(|lt| lt.kind() == TypeKind::Union)
                    }))
        })
    }

    fn data_value_variant_tag(value: &nos_data::value::DataValue) -> (u8, Option<u8>) {
        use nos_data::value::DataValue;
        match value {
            DataValue::Int8(_) => (1, None),
            DataValue::Int16(_) => (2, None),
            DataValue::Int32(_) => (3, None),
            DataValue::Int64(_) => (4, None),
            DataValue::Uint8(_) => (5, None),
            DataValue::Uint16(_) => (6, None),
            DataValue::Uint32(_) => (7, None),
            DataValue::Uint64(_) => (8, None),
            DataValue::Decimal64 { digits, .. } => (9, Some(*digits)),
            DataValue::Chain(_) => (10, None),
            DataValue::Boolean(_) => (11, None),
            DataValue::Enumeration(_) => (12, None),
            DataValue::Bits(_) => (13, None),
            DataValue::Binary(_) => (14, None),
            DataValue::Identityref(_) => (15, None),
            DataValue::Empty => (16, None),
            DataValue::InstanceIdentifier(_) => (17, None),
        }
    }

    fn fingerprint_node(node: nos_data::tree::NodeView<'_>) -> Option<BranchFingerprint> {
        let label = match node.schema().kind() {
            NodeKind::Container { .. } => 0x01,
            NodeKind::List => 0x02,
            NodeKind::Leaf => 0x03,
            NodeKind::LeavesList => 0x04,
            _ => return None,
        };
        let name = format!("{}:{}", node.module(), node.name());
        let (value, non_default_union_variant) = if matches!(label, 0x03 | 0x04) {
            match node.value() {
                Some(v) => {
                    let canonical = v.canonical_form();
                    let extra = is_union_or_leafref_union(node.schema())
                        && nos_data::value::DataValue::from_lexical(node.schema(), &canonical)
                            .ok()
                            .as_ref()
                            != Some(v);
                    (canonical, extra.then(|| data_value_variant_tag(v)))
                }
                None => (String::new(), None),
            }
        } else {
            (String::new(), None)
        };
        let children = node.children();
        let count = u32::try_from(children.len()).ok()?;
        let mut hasher = Sha256::new();
        hasher.update(b"nos-branche-v1");
        hasher.update([label]);
        add_size(&mut hasher, name.as_bytes())?;
        add_size(&mut hasher, value.as_bytes())?;
        if let Some((tag, extra_byte)) = non_default_union_variant {
            hasher.update([0xFF, tag]);
            if let Some(d) = extra_byte {
                hasher.update([d]);
            }
        }
        hasher.update(count.to_be_bytes());
        for child in children {
            hasher.update(fingerprint_node(child)?.0);
        }
        Some(BranchFingerprint(hasher.finalize().into()))
    }

    if path.is_root() {
        let roots = tree.roots();
        let count = u32::try_from(roots.len()).ok()?;
        let mut hasher = Sha256::new();
        hasher.update(b"nos-branche-v1");
        hasher.update([0x00]);
        hasher.update(0u32.to_be_bytes());
        hasher.update(0u32.to_be_bytes());
        hasher.update(count.to_be_bytes());
        for root in roots {
            hasher.update(fingerprint_node(root)?.0);
        }
        Some(BranchFingerprint(hasher.finalize().into()))
    } else {
        fingerprint_node(tree.obtain(path)?)
    }
}

/// Paths that differ between two trees `a` and `b` of the same schema, in branch `sub`.
///
/// Result: the paths of `nos_data::diff::diff(a, b)?.touched_paths()` (sorted in the order of `DataPath`, no duplicates) that
/// are `sub` or under `sub`. Two equal trees: empty list. `sub` = `DataPath::root()`: all paths. A
/// change **higher up** than `sub` (creation, deletion or move of an ancestor of
/// `sub`) is returned as `sub` itself, and only if the fingerprint of `sub`
/// differs between `a` and `b` (`None` on one side only, or different
/// contents); otherwise it is ignored (the branch `sub` has not changed).
///
/// Errors, in this order of checks:
///
/// 1. [`StorageError::Data`] with `DataError::SchemaDifferent` if the schema fingerprints
///    of `a` and `b` differ;
/// 2. [`StorageError::InvalidPath`] if `sub` does not resolve in the schema (except the root);
/// 3. [`StorageError::Data`] for any other error of `nos-data`.
///
/// ```no_run
/// use nos_data::path::DataPath;
/// use nos_store::fingerprints::branches_different;
/// # fn example(a: &nos_data::tree::DataTree, b: &nos_data::tree::DataTree) -> Result<(), nos_store::errors::StorageError> {
/// let changees = branches_different(a, b, &DataPath::root())?;
/// for path in changees {
///     println!("{path} has changed");
/// }
/// # Ok(()) }
/// ```
pub fn branches_different(
    a: &DataTree,
    b: &DataTree,
    sub: &DataPath,
) -> Result<Vec<DataPath>, StorageError> {
    if a.fingerprint_schema() != b.fingerprint_schema() {
        return Err(StorageError::Data(
            nos_data::errors::DataError::SchemaDifferent {
                expected: a.fingerprint_schema(),
                found: b.fingerprint_schema(),
            },
        ));
    }
    let sub_normalized = if sub.is_root() {
        DataPath::root()
    } else {
        sub.resolve(a.schema())
            .map(|(path, _)| path)
            .map_err(|e| StorageError::InvalidPath {
                path: sub.clone(),
                reason: format!("the path does not resolve in the tree schema: {e}"),
            })?
    };
    let changes = nos_data::diff::diff(a, b).map_err(StorageError::Data)?;
    let touched_paths = changes.touched_paths();
    let mut results: std::collections::BTreeSet<DataPath> = touched_paths
        .iter()
        .filter(|c| c.steps().starts_with(sub_normalized.steps()))
        .cloned()
        .collect();
    let parent_touched = touched_paths.iter().any(|c| {
        sub_normalized.steps().starts_with(c.steps()) && c.depth() < sub_normalized.depth()
    });
    if parent_touched
        && fingerprint_tree(a, &sub_normalized) != fingerprint_tree(b, &sub_normalized)
    {
        results.insert(sub_normalized);
    }
    Ok(results.into_iter().collect())
}

impl Snapshot<'_> {
    /// Fingerprint of branch `path` of the config of `device` **as it was at version**
    /// `version` (same meaning as `read_version`: right after this commit, even if it did not touch the device),
    /// on the frozen state of this snapshot. Returns `Ok(None)` if the device had no config at this
    /// version, or if the branch did not exist.
    ///
    /// # Errors, in this order of checks
    ///
    /// 1. [`StorageError::UnknownCommit`] if `version` does not exist (0 or greater than the
    ///    last commit), **even if the device is unknown**;
    /// 2. [`StorageError::InvalidPath`] if `path` does not resolve in `schema`
    ///    (the empty path is always valid);
    /// 3. `Ok(None)` if the device had no config at this version (no schema check);
    /// 4. [`StorageError::SchemaIncompatible`] if the config to re-read was written with a fingerprint other than that of
    ///    `schema`;
    /// 5. [`StorageError::Corrupted`], [`StorageError::Data`], [`StorageError::Engine`].
    ///
    /// Read-only; cost: that of `read_version`, plus the size of the branch.
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use nos_data::path::DataPath;
    /// # use nos_store::engine::{DeviceId, Snapshot, CommitNumber};
    /// # use nos_yang::context::YangContext;
    /// # fn example(view: &Snapshot<'_>, schema: Arc<YangContext>) -> Result<(), nos_store::errors::StorageError> {
    /// let eq = DeviceId::new("pe1")?;
    /// let prior = view.fingerprint_branch(&eq, CommitNumber(1), &DataPath::root(), &schema)?;
    /// # let _ = prior;
    /// # Ok(()) }
    /// ```
    pub fn fingerprint_branch(
        &self,
        device: &DeviceId,
        version: CommitNumber,
        path: &DataPath,
        schema: &Arc<YangContext>,
    ) -> Result<Option<BranchFingerprint>, StorageError> {
        let last = self.last_commit()?.ok_or(StorageError::UnknownCommit {
            number_value: version,
        })?;
        if version.0 == 0 || version.0 > last.0 {
            return Err(StorageError::UnknownCommit {
                number_value: version,
            });
        }
        validate_path(schema, path)?;
        Ok(self
            .read_version(device, version, schema)?
            .as_ref()
            .and_then(|a| fingerprint_tree(a, path)))
    }
}

impl Store {
    /// Like [`Snapshot::fingerprint_branch`], on a snapshot taken for this purpose (same
    /// errors, same check order; `Engine` if the snapshot does not open).
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use nos_data::path::DataPath;
    /// # use nos_store::engine::{DeviceId, Store, CommitNumber};
    /// # use nos_yang::context::YangContext;
    /// # fn example(store: &Store, schema: Arc<YangContext>) -> Result<(), nos_store::errors::StorageError> {
    /// let eq = DeviceId::new("pe1")?;
    /// let e = store.fingerprint_branch(&eq, CommitNumber(1), &DataPath::root(), &schema)?;
    /// # let _ = e;
    /// # Ok(()) }
    /// ```
    pub fn fingerprint_branch(
        &self,
        device: &DeviceId,
        version: CommitNumber,
        path: &DataPath,
        schema: &Arc<YangContext>,
    ) -> Result<Option<BranchFingerprint>, StorageError> {
        self.reading()?
            .fingerprint_branch(device, version, path, schema)
    }
}

// The public types of J2 are `Send + Sync` (compile-time check).
const _: fn() = || {
    fn sendable<T: Send + Sync>() {}
    sendable::<BranchFingerprint>();
};

fn validate_path(schema: &Arc<YangContext>, path: &DataPath) -> Result<(), StorageError> {
    if path.is_root() || path.resolve(schema).is_ok() {
        return Ok(());
    }
    Err(StorageError::InvalidPath {
        path: path.clone(),
        reason: "the path does not resolve in the provided schema".to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_text_round_trip() {
        let fingerprint = BranchFingerprint::from_bytes([0xab; 32]);
        let text = fingerprint.to_string();
        assert_eq!(text, "ab".repeat(32));
        assert_eq!(text.parse::<BranchFingerprint>().ok(), Some(fingerprint));
    }

    #[test]
    fn fingerprint_text_rejects_invalid_length() {
        assert!("abc".parse::<BranchFingerprint>().is_err());
    }

    #[test]
    fn carbon_core03_fingerprint_distinguishes_union_variants()
    -> Result<(), Box<dyn std::error::Error>> {
        use nos_data::value::DataValue;
        use nos_yang::context::{ContextBuilder, FormatSource};

        let yang = r#"
module fp-union-test {
  yang-version 1.1;
  namespace "urn:nos:test:fpunion";
  prefix fpu;
  container c {
    leaf u-num {
      type union {
        type uint8;
        type string;
      }
    }
    leaf u-emp {
      type union {
        type empty;
        type string;
      }
    }
  }
}
"#;
        let schema = Arc::new(
            ContextBuilder::new()
                .add_module_text(yang, FormatSource::Yang)?
                .compile()?,
        );
        let p_num = DataPath::parse("/fp-union-test:c/u-num")?;
        let p_emp = DataPath::parse("/fp-union-test:c/u-emp")?;

        let mut t_u8 = DataTree::new(Arc::clone(&schema));
        t_u8.define_leaf(&p_num, DataValue::Uint8(42))?;
        let mut t_str = DataTree::new(Arc::clone(&schema));
        t_str.define_leaf(&p_num, DataValue::Chain("42".to_owned()))?;
        assert_ne!(
            fingerprint_tree(&t_u8, &DataPath::root()),
            fingerprint_tree(&t_str, &DataPath::root())
        );

        let mut t_emp = DataTree::new(Arc::clone(&schema));
        t_emp.define_leaf(&p_emp, DataValue::Empty)?;
        let mut t_emp_str = DataTree::new(Arc::clone(&schema));
        t_emp_str.define_leaf(&p_emp, DataValue::Chain(String::new()))?;
        assert_ne!(
            fingerprint_tree(&t_emp, &DataPath::root()),
            fingerprint_tree(&t_emp_str, &DataPath::root())
        );
        Ok(())
    }
}
