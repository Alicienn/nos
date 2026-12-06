//! Rollback: **preparation** of a return to a past version (J2, contract WP202, body
//! of WP213).
//!
//! This module only **reads**. It computes, for each device, what would have to change
//! to recover the config of a past version, and checks later that nothing important has
//! moved in the meantime. There is **no function that writes a rollback to the store**: the
//! store only receives what the device accepted, so the rollback is an M4 transaction
//! (`ModificationTarget::Wanted(target)`), which writes a **new** commit (message
//! [`return_message`]). The history is never rewritten.
//!
//! **Never send `DeviceRollback::target` as is**: it is only valid if the device's config has
//! not changed since the preparation. If a write happened elsewhere,
//! sending it would erase that write. M4 sends the target rendered by
//! [`PrepareReturn::verify_freshness`] ([`ReturnTarget`]), computed on the config **found** at check time.
//!
//! A device that had no config at the target version, or that no longer has one today, is
//! **skipped and listed** (never erased). See proposal `WP202-contrat-j2-store.md`, §4.
//!
//! ```no_run
//! use nos_store::engine::{Store, CommitNumber};
//! use nos_store::returned::ReturnScope;
//! # fn example(store: &Store, schemas: &dyn nos_store::format::SchemasProvider) -> Result<(), nos_store::errors::StorageError> {
//! let preparation = store.prepare_return(CommitNumber(3), &ReturnScope::All, schemas)?;
//! for r in &preparation.devices {
//!     println!("{} : {} changes", r.device, r.difference.changes().len());
//! }
//! let targets = preparation.verify_freshness(store, schemas)?;
//! for c in &targets {
//!     println!("{} : base {}", c.device, c.base);
//! }
//! # Ok(()) }
//! ```

use nos_data::diff::{Difference, apply, diff};
use nos_data::path::{DataPath, Predicate, Step};
use nos_data::tree::DataTree;

use crate::engine::{CommitNumber, DeviceId, Snapshot, Store};
use crate::errors::StorageError;
use crate::fingerprints::{BranchFingerprint, fingerprint_tree};
use crate::format::SchemasProvider;
use crate::history_log::LogFilter;

/// The devices concerned by a rollback.
///
/// ```
/// use nos_store::engine::DeviceId;
/// use nos_store::returned::ReturnScope;
/// # fn example() -> Result<(), nos_store::errors::StorageError> {
/// let _tout = ReturnScope::All;
/// let _deux = ReturnScope::Devices(vec![DeviceId::new("r1")?, DeviceId::new("r2")?]);
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReturnScope {
    /// All the devices the store knows (with a record, or with
    /// a config at the target version). None is an error:
    /// those that cannot roll back are listed in `PrepareReturn::ignored_fields`.
    All,
    /// Only these devices (duplicates allowed, counted once). Empty
    /// list: empty preparation, without error. A device in the list
    /// that cannot roll back to the target version gives [`StorageError::RollbackImpossible`].
    Devices(Vec<DeviceId>),
}

/// Why a device is not rolled back to the target version.
///
/// ```
/// use nos_store::returned::IgnoreReason;
/// assert_ne!(IgnoreReason::WithoutTargetConfig, IgnoreReason::RemovedFrom);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IgnoreReason {
    /// The device had no config at the target version (added later, or never configured):
    /// its current config is **not** erased.
    WithoutTargetConfig,
    /// The device had a config at the target version but no longer has one today (record
    /// removed since, or put back in inventory without config): it is not resurrected.
    RemovedFrom,
}

/// A device set aside from the rollback, with the reason.
///
/// ```no_run
/// # use nos_store::returned::IgnoredDevice;
/// # fn example(i: &IgnoredDevice) { println!("{} ignored: {:?}", i.device, i.reason); }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IgnoredDevice {
    /// Device set aside.
    pub device: DeviceId,
    /// Pourquoi.
    pub reason: IgnoreReason,
}

/// What must be done for a device: from its current config to that of the target version.
///
/// ```no_run
/// # use nos_store::returned::DeviceRollback;
/// # fn example(r: &DeviceRollback) {
/// println!("{} (version {}) : {} changes", r.device, r.current_version, r.difference.changes().len());
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct DeviceRollback {
    /// Device concerned.
    pub device: DeviceId,
    /// Version of its config at preparation time (to give as `base` to the commit).
    pub current_version: CommitNumber,
    /// Full config at the target version. **Valid only if the
    /// version of the device's config has not changed since the
    /// preparation; never send it as is to M4.** The target to
    /// send (`ModificationTarget::Wanted`) is that of [`ReturnTarget`], rendered by [`PrepareReturn::verify_freshness`].
    pub target: DataTree,
    /// Difference **from the current to the target**: applying it to the current config gives `target`.
    /// Empty if the config has not changed since the target version.
    pub difference: Difference,
    /// Fingerprint of the current config root at
    /// preparation (for display and quick check).
    pub fingerprint_current: BranchFingerprint,
}

/// What M4 sends to a device for a rollback: the desired config
/// and the version on which it is computed. Rendered by [`PrepareReturn::verify_freshness`].
///
/// `base` is the **found** version of the device's config at check time (it is the
/// version expected by the transaction). `target` is the found config on which the rollback
/// difference was applied: writes made on other branches since the preparation are
/// **kept** there. If the version has not moved, `target` is that of the preparation.
///
/// ```no_run
/// # use nos_store::returned::ReturnTarget;
/// # fn example(c: &ReturnTarget) { println!("{} on the base {} ({} nodes)", c.device, c.base, c.target.size()); }
/// ```
#[derive(Debug, Clone)]
pub struct ReturnTarget {
    /// Device concerned.
    pub device: DeviceId,
    /// Version of the config on which `target` is computed.
    pub base: CommitNumber,
    /// Desired config: `apply(config found at base, difference of the returned)`.
    pub target: DataTree,
}

/// Result of [`Store::prepare_return`]: nothing was written.
///
/// ```no_run
/// # use nos_store::returned::PrepareReturn;
/// # fn example(p: &PrepareReturn) {
/// println!("return to {} : {} devices, {} ignored", p.commit_target, p.devices.len(), p.ignored_fields.len());
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct PrepareReturn {
    /// Target version.
    pub commit_target: CommitNumber,
    /// Devices rolled back, **sorted by identifier**.
    pub devices: Vec<DeviceRollback>,
    /// Devices set aside, **sorted by identifier**.
    pub ignored_fields: Vec<IgnoredDevice>,
}

impl PrepareReturn {
    /// `true` if nothing is to be applied: no device, or all differences empty
    /// (rollback to the current version). Skipped devices do not count.
    ///
    /// ```no_run
    /// # use nos_store::returned::PrepareReturn;
    /// # fn example(p: &PrepareReturn) { if p.is_empty() { println!("nothing to do"); } }
    /// ```
    pub fn is_empty(&self) -> bool {
        self.devices.iter().all(|e| e.difference.is_empty())
    }

    /// Checks that the rollback is still applicable, **without writing anything**,
    /// and returns, for each device of `devices` (same order), the target to send ([`ReturnTarget`]).
    ///
    /// M4 calls this function **under the device locks, just before the
    /// commit**: a check made earlier could be stale. `target` =
    /// `apply(config found, difference)`; if the current version did not move the step, it is `RetourEquipement::cible`.
    ///
    /// For each device of `devices` (sorted order), the first conflict stops the check.
    /// Rule: if the version of the config has not changed since `current_version`, it is fine.
    /// Otherwise, for each path of `difference.touched_paths()`, we compare the fingerprint of the branch at
    /// `current_version` and now: the rollback remains applicable **if and only if** all of them
    /// are equal (a write on another branch, or on another device, does not hinder
    /// it; the difference then applies with `base` = the found version).
    ///
    /// `schemas` provides the schema of each device (that of its current config).
    ///
    /// # Errors, in this check order (device by device)
    ///
    /// 1. [`StorageError::RollbackImpossible`] if the device no longer has a config (removed since
    ///    preparation);
    /// 2. [`StorageError::VersionConflict`] if a touched branch has changed (`branches`: those
    ///    that changed, sorted);
    /// 3. [`StorageError::SchemaAbsent`], [`StorageError::SchemaIncompatible`],
    ///    [`StorageError::Corrupted`], [`StorageError::Data`] (including applying the
    ///    difference to the found config), [`StorageError::Engine`].
    ///
    /// Limit: the check guarantees the content of the touched branches,
    /// not the position in a list `ordered-by user`; if those positions have
    /// changed, the application then fails with `Data(Conflict)` (no write).
    ///
    /// ```no_run
    /// # use nos_store::format::SchemasProvider;
    /// # use nos_store::engine::Store;
    /// # use nos_store::returned::PrepareReturn;
    /// # fn example(p: &PrepareReturn, store: &Store, schemas: &dyn SchemasProvider) -> Result<(), nos_store::errors::StorageError> {
    /// let targets = p.verify_freshness(store, schemas)?;
    /// # let _ = targets;
    /// # Ok(()) }
    /// ```
    pub fn verify_freshness(
        &self,
        store: &Store,
        schemas: &dyn SchemasProvider,
    ) -> Result<Vec<ReturnTarget>, StorageError> {
        let view = store.reading()?;
        let mut targets = Vec::with_capacity(self.devices.len());
        for returned in &self.devices {
            let fingerprint_schema = returned.target.fingerprint_schema();
            let schema = schemas
                .schema(fingerprint_schema)
                .ok_or(StorageError::SchemaAbsent {
                    fingerprint: fingerprint_schema,
                })?;
            let present = view.read_config(&returned.device, &schema)?;
            let Some(config) = present else {
                return Err(StorageError::RollbackImpossible {
                    device: returned.device.clone(),
                    reason: "the configuration was removed since preparation".to_owned(),
                });
            };

            let mut branches = Vec::new();
            if config.version != returned.current_version {
                let touched = returned.difference.touched_paths();
                // The fingerprint of an entry says nothing about where it sits in an
                // `ordered-by user` list: a concurrent reorder of the list would be silently
                // overwritten. Entries created, deleted or moved by the rollback also depend on
                // the order of their parent list, so it is compared as a whole.
                let mut lists = std::collections::BTreeSet::new();
                for path in &touched {
                    if let Some(list) = ordered_list_of_entry(&config.tree, path) {
                        lists.insert(list);
                    }
                }
                if !lists.is_empty() {
                    let prior_tree =
                        view.read_version(&returned.device, returned.current_version, &schema)?;
                    for list in lists {
                        let before = prior_tree
                            .as_ref()
                            .map(|tree| list_order(tree, &list))
                            .unwrap_or_default();
                        if before != list_order(&config.tree, &list) {
                            branches.push(list);
                        }
                    }
                }
                for path in touched {
                    let prior = view.fingerprint_branch(
                        &returned.device,
                        returned.current_version,
                        &path,
                        &schema,
                    )?;
                    let after = fingerprint_tree(&config.tree, &path);
                    if prior != after {
                        branches.push(path);
                    }
                }
            }
            if !branches.is_empty() {
                branches.sort();
                branches.dedup();
                return Err(StorageError::VersionConflict {
                    device: returned.device.clone(),
                    expected_value: returned.current_version,
                    found_entry: config.version,
                    branches,
                });
            }

            let target = if config.version == returned.current_version {
                returned.target.clone()
            } else {
                let mut target = config.tree;
                apply(&mut target, &returned.difference).map_err(StorageError::Data)?;
                target
            };
            targets.push(ReturnTarget {
                device: returned.device.clone(),
                base: config.version,
                target,
            });
        }
        Ok(targets)
    }
}

/// The list (path without predicate on its last step) the entry `path` belongs to, when that
/// list is `ordered-by user`.
fn ordered_list_of_entry(tree: &DataTree, path: &DataPath) -> Option<DataPath> {
    let last = path.last_step()?;
    if matches!(last.predicate, Predicate::NoneValue) {
        return None;
    }
    if !path.resolve(tree.schema()).ok()?.1.ordered_by_user() {
        return None;
    }
    let mut steps = path.steps().to_vec();
    steps.last_mut()?.predicate = Predicate::NoneValue;
    Some(DataPath::from_steps(steps))
}

/// Entries of the list `list` (path without predicate on the last step), in the order of the tree.
fn list_order(tree: &DataTree, list: &DataPath) -> Vec<Step> {
    let (Some(parent), Some(last)) = (list.parent(), list.last_step()) else {
        return Vec::new();
    };
    let children = if parent.is_root() {
        tree.roots()
            .into_iter()
            .map(|view| view.path())
            .collect::<Vec<_>>()
    } else {
        tree.obtain(&parent)
            .map(|view| {
                view.children()
                    .into_iter()
                    .map(|child| child.path())
                    .collect()
            })
            .unwrap_or_default()
    };
    children
        .into_iter()
        .filter_map(|child| child.last_step().cloned())
        .filter(|step| step.name == last.name && step.module == last.module)
        .collect()
}

/// Standard text of the commit message of a rollback: `returned to current version <n>`.
///
/// ```no_run
/// use nos_store::engine::CommitNumber;
/// use nos_store::returned::return_message;
/// assert_eq!(return_message(CommitNumber(1)), "return to version 1");
/// ```
pub fn return_message(target: CommitNumber) -> String {
    format!("return to version {target}")
}

impl Snapshot<'_> {
    /// Prepares the rollback of the devices of `scope` to the version `target`, on the frozen state.
    /// Read-only.
    ///
    /// For each device (sorted by identifier), depending on whether it
    /// has a config **at the target version** and **today**:
    ///
    /// | At target | Today | Scope `All` | Named device |
    /// |---|---|---|---|
    /// | yes | yes | `devices` (current difference to target) | same |
    /// | no | yes | `ignored_fields`: `WithoutTargetConfig` | `RollbackImpossible` |
    /// | yes | no | `ignored_fields`: `RemovedFrom` | `RollbackImpossible` |
    /// | no | no | absent from the result | `RollbackImpossible` |
    ///
    /// The schema of each device is that of its current config (`schemas.schema(fingerprint)`);
    /// the config at the target is read with that schema.
    ///
    /// # Errors, in this check order
    ///
    /// 1. [`StorageError::UnknownCommit`] if `target` is 0 or greater than the last commit
    ///    (even if the scope is empty);
    /// 2. [`StorageError::RollbackImpossible`] for the first named device (sorted
    ///    order) that cannot roll back (table above);
    /// 3. [`StorageError::SchemaAbsent`] if `schemas` does not know the schema of a current
    ///    config; [`StorageError::SchemaIncompatible`] if the config at the target was written
    ///    with a different schema than the current config;
    /// 4. [`StorageError::Corrupted`], [`StorageError::Data`], [`StorageError::Engine`].
    ///
    /// Any error cancels the entire preparation: never a partial result.
    ///
    /// ```no_run
    /// # use nos_store::format::SchemasProvider;
    /// # use nos_store::engine::{Snapshot, CommitNumber};
    /// # use nos_store::returned::ReturnScope;
    /// # fn example(view: &Snapshot<'_>, schemas: &dyn SchemasProvider) -> Result<(), nos_store::errors::StorageError> {
    /// let p = view.prepare_return(CommitNumber(1), &ReturnScope::All, schemas)?;
    /// # let _ = p;
    /// # Ok(()) }
    /// ```
    pub fn prepare_return(
        &self,
        target: CommitNumber,
        scope: &ReturnScope,
        schemas: &dyn SchemasProvider,
    ) -> Result<PrepareReturn, StorageError> {
        let last = self.last_commit()?.ok_or(StorageError::UnknownCommit {
            number_value: target,
        })?;
        if target.0 == 0 || target > last {
            return Err(StorageError::UnknownCommit {
                number_value: target,
            });
        }

        let named_entry = matches!(scope, ReturnScope::Devices(_));
        let mut known_entries = std::collections::BTreeSet::new();
        match scope {
            ReturnScope::All => {
                for summary in self.log(&LogFilter::default())? {
                    known_entries.extend(summary.devices);
                }
            }
            ReturnScope::Devices(devices) => known_entries.extend(devices.iter().cloned()),
        }

        // First pass: apply only the decision table to the index fingerprints. Thus,
        // a named impossible device is flagged before any schema/configuration error.
        let mut candidates = Vec::with_capacity(known_entries.len());
        let mut ignored_fields = Vec::new();
        for device in known_entries {
            let fingerprint_target = self.fingerprint_schema_version(&device, target)?;
            let fingerprint_current = self.fingerprint_schema_version(&device, last)?;
            let Some(fingerprint_target) = fingerprint_target else {
                if named_entry {
                    return Err(StorageError::RollbackImpossible {
                        device,
                        reason: format!("no configuration at version {target}"),
                    });
                }
                if fingerprint_current.is_some() {
                    ignored_fields.push(IgnoredDevice {
                        device,
                        reason: IgnoreReason::WithoutTargetConfig,
                    });
                }
                continue;
            };
            let Some(fingerprint_current) = fingerprint_current else {
                if named_entry {
                    return Err(StorageError::RollbackImpossible {
                        device,
                        reason: "the configuration was removed since the target version".to_owned(),
                    });
                }
                ignored_fields.push(IgnoredDevice {
                    device,
                    reason: IgnoreReason::RemovedFrom,
                });
                continue;
            };
            candidates.push((device, fingerprint_target, fingerprint_current));
        }

        // Second pass: only the devices actually rolled back need the schema and the
        // trees. The identifiers set aside in scope `All` trigger no config decoding.
        let mut results = Vec::with_capacity(candidates.len());
        for (device, fingerprint_target, fingerprint_current) in candidates {
            if fingerprint_target != fingerprint_current {
                return Err(StorageError::SchemaIncompatible {
                    device,
                    stored: fingerprint_current,
                    requested: fingerprint_target,
                });
            }
            let schema = schemas
                .schema(fingerprint_current)
                .ok_or(StorageError::SchemaAbsent {
                    fingerprint: fingerprint_current,
                })?;
            let Some(present) = self.read_config(&device, &schema)? else {
                if matches!(scope, ReturnScope::Devices(_)) {
                    return Err(StorageError::RollbackImpossible {
                        device,
                        reason: "the configuration was removed since the target version".to_owned(),
                    });
                }
                ignored_fields.push(IgnoredDevice {
                    device,
                    reason: IgnoreReason::RemovedFrom,
                });
                continue;
            };
            let tree_target = self
                .read_version(&device, target, &schema)?
                .ok_or_else(|| StorageError::Corrupted {
                    table: "versions".to_owned(),
                    key: format!("({}, {})", device, target),
                    reason: "schema fingerprint present but configuration absent".to_owned(),
                })?;
            let difference = diff(&present.tree, &tree_target).map_err(StorageError::Data)?;
            let fingerprint_current = fingerprint_tree(&present.tree, &DataPath::root())
                .ok_or_else(|| StorageError::Corrupted {
                    table: "configs".to_owned(),
                    key: device.to_string(),
                    reason: "the fingerprint of the configuration root is absent".to_owned(),
                })?;
            results.push(DeviceRollback {
                device,
                current_version: present.version,
                target: tree_target,
                difference,
                fingerprint_current,
            });
        }
        results.sort_by(|a, b| a.device.cmp(&b.device));
        ignored_fields.sort_by(|a, b| a.device.cmp(&b.device));
        Ok(PrepareReturn {
            commit_target: target,
            devices: results,
            ignored_fields,
        })
    }
}

/// An annex to put back by a rollback: what it holds now and what it held at the target version.
///
/// ```no_run
/// # use nos_store::returned::AnnexRollback;
/// # fn example(a: &AnnexRollback) { println!("{} back to {:?} bytes", a.key, a.target.as_ref().map(Vec::len)); }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnnexRollback {
    /// Annex key.
    pub key: String,
    /// Content now (`None`: the annex does not exist).
    pub current: Option<Vec<u8>>,
    /// Content at the target version (`None`: it did not exist, so the rollback removes it).
    pub target: Option<Vec<u8>>,
}

impl Snapshot<'_> {
    /// Annexes written by the commits **after** `target` whose key starts with one of `prefixes`,
    /// with the content each one had at `target`. Only the annexes whose content differs from
    /// the current one are returned, sorted by key. Read-only.
    ///
    /// A rollback writes the config of the devices back; an annex that a later commit wrote
    /// together with those configs (the memory of a service instance, for example) must go back
    /// in the same commit, or it would describe changes that no longer exist. Annexes that
    /// record what happened (audit trail, queues) are not part of a rollback: the caller chooses
    /// the key `prefixes`.
    ///
    /// The content at `target` is found by walking the log backwards from `target`, one entry at
    /// a time, until every key is resolved.
    ///
    /// # Errors
    ///
    /// [`StorageError::UnknownCommit`] (as for [`Snapshot::prepare_return`]),
    /// [`StorageError::SchemaAbsent`] and the decoding errors of the log entries.
    ///
    /// ```no_run
    /// # use nos_store::format::SchemasProvider;
    /// # use nos_store::engine::{Snapshot, CommitNumber};
    /// # fn example(view: &Snapshot<'_>, schemas: &dyn SchemasProvider) -> Result<(), nos_store::errors::StorageError> {
    /// let annexes = view.prepare_annex_return(CommitNumber(1), &["service_memoire/"], schemas)?;
    /// # let _ = annexes;
    /// # Ok(()) }
    /// ```
    pub fn prepare_annex_return(
        &self,
        target: CommitNumber,
        prefixes: &[&str],
        schemas: &dyn SchemasProvider,
    ) -> Result<Vec<AnnexRollback>, StorageError> {
        let last = self.last_commit()?.ok_or(StorageError::UnknownCommit {
            number_value: target,
        })?;
        if target.0 == 0 || target > last {
            return Err(StorageError::UnknownCommit {
                number_value: target,
            });
        }
        let wanted = |key: &str| prefixes.iter().any(|prefix| key.starts_with(prefix));
        let mut unresolved = std::collections::BTreeSet::new();
        for number in (target.0 + 1)..=last.0 {
            for annex in self
                .commit_annexes(CommitNumber(number), schemas)?
                .unwrap_or_default()
            {
                if wanted(&annex.key) {
                    unresolved.insert(annex.key);
                }
            }
        }
        let keys = unresolved.clone();
        let mut at_target = std::collections::BTreeMap::<String, Option<Vec<u8>>>::new();
        for number in (1..=target.0).rev() {
            if unresolved.is_empty() {
                break;
            }
            for annex in self
                .commit_annexes(CommitNumber(number), schemas)?
                .unwrap_or_default()
                .into_iter()
                .rev()
            {
                // The last write of the commit is the one that stands.
                if unresolved.remove(&annex.key) {
                    at_target.insert(annex.key, annex.bytes);
                }
            }
        }
        let mut result = Vec::new();
        for key in keys {
            let current = self.read_annex(&key)?;
            let target_bytes = at_target.remove(&key).unwrap_or(None);
            if current != target_bytes {
                result.push(AnnexRollback {
                    key,
                    current,
                    target: target_bytes,
                });
            }
        }
        Ok(result)
    }
}

impl Store {
    /// Like [`Snapshot::prepare_annex_return`], on a snapshot taken for the occasion.
    ///
    /// ```no_run
    /// # use nos_store::format::SchemasProvider;
    /// # use nos_store::engine::{Store, CommitNumber};
    /// # fn example(store: &Store, schemas: &dyn SchemasProvider) -> Result<(), nos_store::errors::StorageError> {
    /// let a = store.prepare_annex_return(CommitNumber(1), &["service_memoire/"], schemas)?;
    /// # let _ = a;
    /// # Ok(()) }
    /// ```
    pub fn prepare_annex_return(
        &self,
        target: CommitNumber,
        prefixes: &[&str],
        schemas: &dyn SchemasProvider,
    ) -> Result<Vec<AnnexRollback>, StorageError> {
        self.reading()?
            .prepare_annex_return(target, prefixes, schemas)
    }

    /// Like [`Snapshot::prepare_return`], on a snapshot taken for the
    /// occasion (same errors, same check order).
    ///
    /// ```no_run
    /// # use nos_store::format::SchemasProvider;
    /// # use nos_store::engine::{Store, CommitNumber};
    /// # use nos_store::returned::ReturnScope;
    /// # fn example(store: &Store, schemas: &dyn SchemasProvider) -> Result<(), nos_store::errors::StorageError> {
    /// let p = store.prepare_return(CommitNumber(1), &ReturnScope::All, schemas)?;
    /// # let _ = p;
    /// # Ok(()) }
    /// ```
    pub fn prepare_return(
        &self,
        target: CommitNumber,
        scope: &ReturnScope,
        schemas: &dyn SchemasProvider,
    ) -> Result<PrepareReturn, StorageError> {
        self.reading()?.prepare_return(target, scope, schemas)
    }
}

// The public types of J2 are `Send + Sync` (compile-time check).
const _: fn() = || {
    fn sendable<T: Send + Sync>() {}
    sendable::<ReturnScope>();
    sendable::<IgnoreReason>();
    sendable::<IgnoredDevice>();
    sendable::<DeviceRollback>();
    sendable::<ReturnTarget>();
    sendable::<PrepareReturn>();
};

#[cfg(test)]
mod tests {
    use super::{PrepareReturn, return_message};
    use std::sync::Arc;

    use nos_data::diff::diff;
    use nos_data::tree::DataTree;
    use nos_yang::context::{ContextBuilder, FormatSource, YangContext};

    use crate::engine::{CommitNumber, DeviceChange, DeviceId, NewCommit, Store, Timestamp};

    fn context(revision: &str) -> Arc<YangContext> {
        let text = format!(
            "module retour-test {{ yang-version 1.1; namespace \"urn:nos:test:retour\"; prefix rt; revision {revision}; container config {{ leaf valeur {{ type string; }} }} }}"
        );
        Arc::new(
            ContextBuilder::new()
                .add_module_text(&text, FormatSource::Yang)
                .expect("add the schema")
                .compile()
                .expect("compile the schema"),
        )
    }

    #[test]
    fn preparation_without_device_is_empty() {
        let preparation = PrepareReturn {
            commit_target: CommitNumber(1),
            devices: Vec::new(),
            ignored_fields: Vec::new(),
        };

        assert!(preparation.is_empty());
    }

    #[test]
    fn return_message_includes_target_number() {
        assert_eq!(return_message(CommitNumber(42)), "return to version 42");
    }

    #[test]
    fn return_impossible_precedes_schema_errors() {
        let old = context("2026-01-01");
        let current = context("2026-02-01");
        let store = Store::in_memory().expect("in-memory store");
        let r1 = DeviceId::new("r1").expect("identifier r1");
        let tree_old = DataTree::new(Arc::clone(&old));
        let difference_old = diff(&tree_old, &tree_old).expect("old difference");
        store
            .validate_commit(NewCommit {
                author: "test".to_owned(),
                message: "add r1 in old schema".to_owned(),
                timestamp: Timestamp(1),
                changes: vec![
                    DeviceChange::Record {
                        device: r1.clone(),
                        record: Some(Vec::new()),
                    },
                    DeviceChange::Config {
                        device: r1.clone(),
                        base: None,
                        difference: difference_old,
                    },
                ],
            })
            .expect("first commit");

        let tree_current = DataTree::new(Arc::clone(&current));
        let difference_current = diff(&tree_current, &tree_current).expect("current difference");
        store
            .validate_commit(NewCommit {
                author: "test".to_owned(),
                message: "rewrite of r1 in new schema".to_owned(),
                timestamp: Timestamp(2),
                changes: vec![
                    DeviceChange::Record {
                        device: r1.clone(),
                        record: None,
                    },
                    DeviceChange::Record {
                        device: r1.clone(),
                        record: Some(Vec::new()),
                    },
                    DeviceChange::Config {
                        device: r1,
                        base: None,
                        difference: difference_current,
                    },
                ],
            })
            .expect("second commit");

        let error = store
            .prepare_return(
                CommitNumber(1),
                &super::ReturnScope::Devices(vec![
                    DeviceId::new("r1").expect("identifier r1"),
                    DeviceId::new("r9").expect("identifier r9"),
                ]),
                &current,
            )
            .expect_err("r9 cannot be returned");
        assert!(matches!(
            error,
            crate::errors::StorageError::RollbackImpossible { device, .. }
                if device == DeviceId::new("r9").expect("identifier r9")
        ));
    }

    fn ordered_context() -> Arc<YangContext> {
        Arc::new(
            ContextBuilder::new()
                .add_module_text(
                    "module ordre-test { yang-version 1.1; namespace \"urn:nos:test:ordre\"; prefix o; list rule { key id; ordered-by user; leaf id { type string; } } }",
                    FormatSource::Yang,
                )
                .expect("add the schema")
                .compile()
                .expect("compile the schema"),
        )
    }

    fn rules(schema: &Arc<YangContext>, ids: &[&str]) -> DataTree {
        let mut tree = DataTree::new(Arc::clone(schema));
        for id in ids {
            let path = nos_data::path::DataPath::parse(&format!("/ordre-test:rule[id='{id}']"))
                .expect("rule path");
            tree.create(&path).expect("create the rule");
        }
        tree
    }

    /// A concurrent reorder of an `ordered-by user` list is a conflict, not a silent overwrite.
    #[test]
    fn concurrent_reorder_of_ordered_list_is_a_conflict() {
        let schema = ordered_context();
        let store = Store::in_memory().expect("in-memory store");
        let r1 = DeviceId::new("r1").expect("identifier r1");
        let versions = [
            (None, rules(&schema, &["a", "b"])),
            (Some(1), rules(&schema, &["a", "b", "c"])),
            (Some(2), rules(&schema, &["b", "a", "c"])),
        ];
        let mut previous = DataTree::new(Arc::clone(&schema));
        let mut prepared = None;
        for (index, (base, tree)) in versions.iter().enumerate() {
            let mut changes = Vec::new();
            if base.is_none() {
                changes.push(DeviceChange::Record {
                    device: r1.clone(),
                    record: Some(Vec::new()),
                });
            }
            changes.push(DeviceChange::Config {
                device: r1.clone(),
                base: base.map(CommitNumber),
                difference: diff(&previous, tree).expect("difference"),
            });
            if index == 2 {
                // The rollback to version 1 is prepared before the concurrent reorder.
                prepared = Some(
                    store
                        .prepare_return(CommitNumber(1), &super::ReturnScope::All, &schema)
                        .expect("preparation"),
                );
            }
            store
                .validate_commit(NewCommit {
                    author: "test".to_owned(),
                    message: format!("version {}", index + 1),
                    timestamp: Timestamp(index as u64 + 1),
                    changes,
                })
                .expect("commit");
            previous = tree.clone();
        }
        let prepared = prepared.expect("prepared rollback");
        // The rollback deletes `c`, whose own branch did not change: only the order differs.
        let error = prepared
            .verify_freshness(&store, &schema)
            .expect_err("the reorder must be detected");
        assert!(
            matches!(error, crate::errors::StorageError::VersionConflict { .. }),
            "{error:?}"
        );
    }

    fn annex_commit(store: &Store, number: u64, annexes: &[(&str, Option<&[u8]>)]) {
        let changes = annexes
            .iter()
            .map(|(key, bytes)| DeviceChange::Annex {
                key: (*key).to_owned(),
                bytes: bytes.map(<[u8]>::to_vec),
            })
            .collect();
        store
            .validate_commit(NewCommit {
                author: "test".to_owned(),
                message: format!("annexes {number}"),
                timestamp: Timestamp(number),
                changes,
            })
            .expect("annex commit");
    }

    /// The annexes a rollback must put back: those of the chosen prefixes written after the target.
    #[test]
    fn annex_return_lists_the_service_annexes_written_after_the_target() {
        let schema = context("2026-01-01");
        let store = Store::in_memory().expect("in-memory store");
        annex_commit(
            &store,
            1,
            &[("svc/a", Some(b"A1")), ("audit/1", Some(b"x"))],
        );
        annex_commit(&store, 2, &[("svc/a", Some(b"A2")), ("svc/b", Some(b"B2"))]);
        annex_commit(&store, 3, &[("svc/a", None), ("audit/2", Some(b"y"))]);
        let back = |target: u64| {
            store
                .prepare_annex_return(CommitNumber(target), &["svc/"], &schema)
                .expect("annex preparation")
        };
        // Back to 1: `a` returns to A1, `b` did not exist (removed); audit annexes are left alone.
        let list = back(1);
        assert_eq!(
            list.iter()
                .map(|a| (a.key.as_str(), a.current.clone(), a.target.clone()))
                .collect::<Vec<_>>(),
            vec![
                ("svc/a", None, Some(b"A1".to_vec())),
                ("svc/b", Some(b"B2".to_vec()), None)
            ]
        );
        // Back to 2: `a` returns to A2 and `b` is already as it was.
        let list = back(2);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].target, Some(b"A2".to_vec()));
        // Back to the current version: nothing to put back.
        assert!(back(3).is_empty());
        assert!(matches!(
            store.prepare_annex_return(CommitNumber(9), &["svc/"], &schema),
            Err(crate::errors::StorageError::UnknownCommit { .. })
        ));
    }

    #[test]
    fn core33b_verify_freshness_sorts_and_deduplicates_conflicting_branches()
    -> Result<(), Box<dyn std::error::Error>> {
        use nos_data::path::DataPath;

        let yang = r#"
module ret-sort {
  yang-version 1.1;
  namespace "urn:nos:test:retsort";
  prefix rs;
  container root {
    list item {
      key k;
      leaf k { type string; }
      leaf v { type string; }
    }
  }
}
"#;
        let schema = Arc::new(
            ContextBuilder::new()
                .add_module_text(yang, FormatSource::Yang)?
                .compile()?,
        );
        let store = Store::in_memory()?;
        let r1 = DeviceId::new("r1")?;
        let p_z = DataPath::parse("/ret-sort:root/item[k='z']")?;
        let p_a = DataPath::parse("/ret-sort:root/item[k='a']")?;

        let mut t1 = DataTree::new(Arc::clone(&schema));
        t1.create(&p_z)?;
        t1.create(&p_a)?;
        store.validate_commit(NewCommit {
            author: "alice".to_owned(),
            message: "v1".to_owned(),
            timestamp: Timestamp(1),
            changes: vec![
                DeviceChange::Record {
                    device: r1.clone(),
                    record: Some(b"rec".to_vec()),
                },
                DeviceChange::Config {
                    device: r1.clone(),
                    base: None,
                    difference: diff(&DataTree::new(Arc::clone(&schema)), &t1)?,
                },
            ],
        })?;

        let p_z_v = DataPath::parse("/ret-sort:root/item[k='z']/v")?;
        let p_a_v = DataPath::parse("/ret-sort:root/item[k='a']/v")?;
        let mut t2 = t1.clone();
        t2.define_text(&p_z_v, "1")?;
        t2.define_text(&p_a_v, "1")?;
        store.validate_commit(NewCommit {
            author: "alice".to_owned(),
            message: "v2".to_owned(),
            timestamp: Timestamp(2),
            changes: vec![DeviceChange::Config {
                device: r1.clone(),
                base: Some(CommitNumber(1)),
                difference: diff(&t1, &t2)?,
            }],
        })?;

        let prepared = store.prepare_return(CommitNumber(1), &super::ReturnScope::All, &schema)?;

        // Concurrent modification touches both items.
        let mut t3 = t2.clone();
        t3.define_text(&p_z_v, "2")?;
        t3.define_text(&p_a_v, "2")?;
        store.validate_commit(NewCommit {
            author: "bob".to_owned(),
            message: "v3".to_owned(),
            timestamp: Timestamp(3),
            changes: vec![DeviceChange::Config {
                device: r1,
                base: Some(CommitNumber(2)),
                difference: diff(&t2, &t3)?,
            }],
        })?;

        match prepared.verify_freshness(&store, &schema) {
            Err(crate::errors::StorageError::VersionConflict { branches, .. }) => {
                let mut sorted = branches.clone();
                sorted.sort();
                sorted.dedup();
                assert_eq!(branches, sorted);
                assert!(!branches.is_empty());
            }
            other => return Err(format!("expected VersionConflict, got {other:?}").into()),
        }
        Ok(())
    }
}
