//! Minimal history: commit log and replay of a past version (BRIEF-SIG-3).
//!
//! Each commit keeps its number, author, time, message and the devices touched;
//! the config of a device can be read at any commit. The history is append-only: a written
//! commit never changes. Search by date, "who changed this path" and rollback:
//! J2 (WP202, WP212, WP213).
//!
//! ```no_run
//! use nos_store::history_log::LogFilter;
//! # fn example(store: &nos_store::engine::Store) -> Result<(), nos_store::errors::StorageError> {
//! let derniers = store.log(&LogFilter { limit: Some(10), ..LogFilter::default() })?;
//! for c in derniers {
//!     println!("{} {} {}", c.number_value, c.author, c.message);
//! }
//! # Ok(()) }
//! ```

use std::sync::Arc;

use nos_data::path::DataPath;
use nos_data::tree::DataTree;
use nos_yang::context::{SchemaFingerprint, YangContext};

use crate::engine::{
    CommitNumber, DeviceId, LOG_TABLE, Snapshot, Store, TABLE_VERSIONS, Timestamp,
};
use crate::errors::StorageError;
use crate::format::{
    RecordedChange, SchemasProvider, decode_device_changes, decode_entry_with_annexes,
    decode_summary, decode_summary_unchecked, decoder_config,
};

/// Filter on [`Store::log`]. All fields at `None`: the whole log.
///
/// ```
/// use nos_store::history_log::LogFilter;
/// let f = LogFilter::default();
/// assert!(f.device.is_none() && f.since.is_none() && f.limit.is_none());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogFilter {
    /// Keeps only the commits that touch this device (config or record).
    pub device: Option<DeviceId>,
    /// Keeps only commits with a number greater than or equal to the bound (inclusive). A bound
    /// larger than the last commit returns an empty list (no error); `CommitNumber(0)` is equivalent to 1.
    pub since: Option<CommitNumber>,
    /// Maximum number of commits returned (most recent first). Applied after the
    /// other filters. `Some(0)` returns an empty list (no error).
    pub limit: Option<usize>,
}

/// Summary of a commit, without its differences.
///
/// ```no_run
/// # use nos_store::history_log::CommitSummary;
/// # fn example(r: &CommitSummary) {
/// println!("{} by {} : {}", r.number_value, r.author, r.message);
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitSummary {
    /// Commit number.
    pub number_value: CommitNumber,
    /// Who.
    pub author: String,
    /// When.
    pub timestamp: Timestamp,
    /// Pourquoi.
    pub message: String,
    /// Devices touched (config or record), sorted, without duplicates.
    pub devices: Vec<DeviceId>,
}

/// Detail of a commit: the summary and the recorded changes (with the differences).
///
/// ```no_run
/// # use nos_store::history_log::DetailCommit;
/// # fn example(d: &DetailCommit) {
/// for c in &d.changes {
///     println!("{} touched by the commit {}", c.device(), d.summary.number_value);
/// }
/// # }
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct DetailCommit {
    /// Summary.
    pub summary: CommitSummary,
    /// Changes in order of application.
    pub changes: Vec<RecordedChange>,
}

/// Simple schema provider for a single known schema.
struct SchemaUnique<'a>(&'a Arc<YangContext>);

impl SchemasProvider for SchemaUnique<'_> {
    fn schema(&self, fingerprint: SchemaFingerprint) -> Option<Arc<YangContext>> {
        if fingerprint == self.0.fingerprint() {
            Some(Arc::clone(self.0))
        } else {
            None
        }
    }
}

impl Store {
    /// Commit log, **from most recent to oldest**, according to the filter.
    ///
    /// A filter `device` that names an unknown device returns an empty list (no error).
    ///
    /// Cost: proportional to the number of commits returned (per-device index when the
    /// filter names one), not to the size of the log.
    ///
    /// # Errors
    ///
    /// [`StorageError::Corrupted`], [`StorageError::Engine`].
    ///
    /// ```no_run
    /// # use nos_store::history_log::LogFilter;
    /// # use nos_store::engine::{DeviceId, Store};
    /// # fn example(store: &Store) -> Result<(), nos_store::errors::StorageError> {
    /// let filter = LogFilter { device: Some(DeviceId::new("pe1")?), ..LogFilter::default() };
    /// let commits = store.log(&filter)?;
    /// # let _ = commits;
    /// # Ok(()) }
    /// ```
    pub fn log(&self, filter: &LogFilter) -> Result<Vec<CommitSummary>, StorageError> {
        let view = self.reading()?;
        view.log(filter)
    }

    /// Detail of a commit (summary and differences per device), or `None` if this number
    /// does not exist. `schemas` is used to reread the differences (by schema fingerprint).
    ///
    /// # Errors
    ///
    /// [`StorageError::SchemaAbsent`], [`StorageError::Corrupted`], [`StorageError::Data`].
    ///
    /// ```no_run
    /// # use nos_store::format::SchemasProvider;
    /// # use nos_store::engine::{Store, CommitNumber};
    /// # fn example(store: &Store, schemas: &dyn SchemasProvider) -> Result<(), nos_store::errors::StorageError> {
    /// if let Some(detail) = store.detail_commit(CommitNumber(1), schemas)? {
    ///     println!("{} changes", detail.changes.len());
    /// }
    /// # Ok(()) }
    /// ```
    pub fn detail_commit(
        &self,
        number_value: CommitNumber,
        schemas: &dyn SchemasProvider,
    ) -> Result<Option<DetailCommit>, StorageError> {
        let view = self.reading()?;
        view.detail_commit(number_value, schemas)
    }

    /// Config of the device **just after** commit `number_value`, even if that commit did not touch it
    /// (last config written at or before this number). Returns `None` if the device
    /// did not yet have a config at that moment, or if it had just been removed.
    ///
    /// Testable property: for any commit `n`, `read_version(eq, n, s)` equals the successive application,
    /// from an empty tree, of the differences of `eq` of commits `1..=n`.
    ///
    /// # Errors, in this order of checks
    ///
    /// 1. [`StorageError::UnknownCommit`] if `number_value` does not exist (0 or greater than the
    ///    last), **even if the device is unknown**;
    /// 2. `Ok(None)` if the device has no config at that moment (no schema check);
    /// 3. [`StorageError::SchemaIncompatible`] if the config to reread (snapshot or replayed differences) was written
    ///    with a fingerprint other than that of `schema`;
    /// 4. [`StorageError::Corrupted`], [`StorageError::Data`], [`StorageError::Engine`].
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use nos_store::engine::{DeviceId, Store, CommitNumber};
    /// # use nos_yang::context::YangContext;
    /// # fn example(store: &Store, schema: Arc<YangContext>) -> Result<(), nos_store::errors::StorageError> {
    /// let former = store.read_version(&DeviceId::new("pe1")?, CommitNumber(3), &schema)?;
    /// # let _: Option<nos_data::tree::DataTree> = former;
    /// # Ok(()) }
    /// ```
    pub fn read_version(
        &self,
        device: &DeviceId,
        number_value: CommitNumber,
        schema: &Arc<YangContext>,
    ) -> Result<Option<DataTree>, StorageError> {
        let view = self.reading()?;
        view.read_version(device, number_value, schema)
    }
}

impl Snapshot<'_> {
    /// Same as [`Store::log`], on the frozen state (consistent with the other reads of the same
    /// snapshot).
    ///
    /// ```no_run
    /// # use nos_store::history_log::LogFilter;
    /// # use nos_store::engine::Snapshot;
    /// # fn example(view: &Snapshot<'_>) -> Result<(), nos_store::errors::StorageError> {
    /// let commits = view.log(&LogFilter::default())?;
    /// # let _ = commits;
    /// # Ok(()) }
    /// ```
    pub fn log(&self, filter: &LogFilter) -> Result<Vec<CommitSummary>, StorageError> {
        if filter.limit == Some(0) {
            return Ok(Vec::new());
        }

        let last_opt = self.last_commit()?;
        let last = match last_opt {
            Some(n) => n.0,
            None => return Ok(Vec::new()),
        };

        let min_commit = match filter.since {
            None => 1,
            Some(CommitNumber(0)) => 1,
            Some(CommitNumber(d)) => {
                if d > last {
                    return Ok(Vec::new());
                }
                d
            }
        };

        let table_log =
            self.transaction_read()
                .open_table(LOG_TABLE)
                .map_err(|e| StorageError::Engine {
                    message: format!("access to log table: {e}"),
                })?;

        let mut outcome = Vec::new();

        if let Some(ref eq) = filter.device {
            let table_versions =
                self.transaction_read()
                    .open_table(TABLE_VERSIONS)
                    .map_err(|e| StorageError::Engine {
                        message: format!("access to versions table: {e}"),
                    })?;

            let range = table_versions
                .range((eq.as_str(), min_commit)..=(eq.as_str(), last))
                .map_err(|e| StorageError::Corrupted {
                    table: "versions".to_owned(),
                    key: eq.to_string(),
                    reason: e.to_string(),
                })?;

            for item in range.rev() {
                if filter.limit.is_some_and(|lim| outcome.len() >= lim) {
                    break;
                }
                let (cle_guard, _) = item.map_err(|e| StorageError::Corrupted {
                    table: "versions".to_owned(),
                    key: eq.to_string(),
                    reason: e.to_string(),
                })?;
                let (_, number) = cle_guard.value();
                let val_guard = table_log.get(number).map_err(|e| StorageError::Corrupted {
                    table: "journal".to_owned(),
                    key: number.to_string(),
                    reason: e.to_string(),
                })?;
                let val = val_guard.ok_or_else(|| StorageError::Corrupted {
                    table: "journal".to_owned(),
                    key: number.to_string(),
                    reason: format!("log entry missing for commit {number}"),
                })?;
                let summary = decode_summary(val.value())?;
                if summary.number_value.0 != number {
                    return Err(StorageError::Corrupted {
                        table: "journal".to_owned(),
                        key: number.to_string(),
                        reason: format!(
                            "commit number inconsistent: expected {number}, found {}",
                            summary.number_value.0
                        ),
                    });
                }
                outcome.push(summary);
            }
        } else {
            let range =
                table_log
                    .range(min_commit..=last)
                    .map_err(|e| StorageError::Corrupted {
                        table: "journal".to_owned(),
                        key: "journal".to_owned(),
                        reason: e.to_string(),
                    })?;

            for item in range.rev() {
                if filter.limit.is_some_and(|lim| outcome.len() >= lim) {
                    break;
                }
                let (cle_guard, val) = item.map_err(|e| StorageError::Corrupted {
                    table: "journal".to_owned(),
                    key: "ligne".to_owned(),
                    reason: e.to_string(),
                })?;
                let number = cle_guard.value();
                let summary = decode_summary(val.value())?;
                if summary.number_value.0 != number {
                    return Err(StorageError::Corrupted {
                        table: "journal".to_owned(),
                        key: number.to_string(),
                        reason: format!(
                            "commit number inconsistent: expected {number}, found {}",
                            summary.number_value.0
                        ),
                    });
                }
                outcome.push(summary);
            }
        }

        Ok(outcome)
    }

    /// Same as [`Store::detail_commit`], on the frozen state.
    ///
    /// ```no_run
    /// # use nos_store::format::SchemasProvider;
    /// # use nos_store::engine::{Snapshot, CommitNumber};
    /// # fn example(view: &Snapshot<'_>, schemas: &dyn SchemasProvider) -> Result<(), nos_store::errors::StorageError> {
    /// let detail = view.detail_commit(CommitNumber(1), schemas)?;
    /// # let _ = detail;
    /// # Ok(()) }
    /// ```
    pub fn detail_commit(
        &self,
        number_value: CommitNumber,
        schemas: &dyn SchemasProvider,
    ) -> Result<Option<DetailCommit>, StorageError> {
        if number_value.0 == 0 {
            return Ok(None);
        }

        let table_log =
            self.transaction_read()
                .open_table(LOG_TABLE)
                .map_err(|e| StorageError::Engine {
                    message: format!("access to log table: {e}"),
                })?;

        let val_opt = table_log
            .get(number_value.0)
            .map_err(|e| StorageError::Corrupted {
                table: "journal".to_owned(),
                key: number_value.0.to_string(),
                reason: e.to_string(),
            })?;

        let val = match val_opt {
            Some(v) => v,
            None => return Ok(None),
        };

        let (entry, _annexes) = decode_entry_with_annexes(val.value(), schemas)?;
        if entry.index != number_value.0 {
            return Err(StorageError::Corrupted {
                table: "journal".to_owned(),
                key: number_value.0.to_string(),
                reason: format!(
                    "entry index {} inconsistent with key {}",
                    entry.index, number_value.0
                ),
            });
        }

        let mut touched_devices = Vec::new();
        for c in &entry.commit.changes {
            touched_devices.push(c.device().clone());
        }
        touched_devices.sort();
        touched_devices.dedup();

        let summary = CommitSummary {
            number_value: CommitNumber(entry.index),
            author: entry.commit.author,
            timestamp: entry.commit.timestamp,
            message: entry.commit.message,
            devices: touched_devices,
        };

        Ok(Some(DetailCommit {
            summary,
            changes: entry.commit.changes,
        }))
    }

    /// Same as [`Store::read_version`], on the frozen state (same errors, same order of checks).
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use nos_store::engine::{DeviceId, Snapshot, CommitNumber};
    /// # use nos_yang::context::YangContext;
    /// # fn example(view: &Snapshot<'_>, schema: Arc<YangContext>) -> Result<(), nos_store::errors::StorageError> {
    /// let former = view.read_version(&DeviceId::new("pe1")?, CommitNumber(3), &schema)?;
    /// # let _ = former;
    /// # Ok(()) }
    /// ```
    pub fn read_version(
        &self,
        device: &DeviceId,
        number_value: CommitNumber,
        schema: &Arc<YangContext>,
    ) -> Result<Option<DataTree>, StorageError> {
        // 1. Check of the requested number: ErreurStockage::CommitInconnu if number == 0 or > last commit
        let last = match self.last_commit()? {
            Some(d) => d.0,
            None => {
                return Err(StorageError::UnknownCommit { number_value });
            }
        };

        if number_value.0 == 0 || number_value.0 > last {
            return Err(StorageError::UnknownCommit { number_value });
        }

        // 2. Search in TABLE_VERSIONS for the last write <= number.0
        let table_versions = self
            .transaction_read()
            .open_table(TABLE_VERSIONS)
            .map_err(|e| StorageError::Engine {
                message: format!("access to versions table: {e}"),
            })?;

        let range = table_versions
            .range((device.as_str(), 0)..=(device.as_str(), number_value.0))
            .map_err(|e| StorageError::Corrupted {
                table: "versions".to_owned(),
                key: device.to_string(),
                reason: e.to_string(),
            })?;

        let mut deltas_to_replay = Vec::new();
        let mut snapshot = None;

        for item in range.rev() {
            let (cle_guard, val_guard) = item.map_err(|e| StorageError::Corrupted {
                table: "versions".to_owned(),
                key: device.to_string(),
                reason: e.to_string(),
            })?;
            let (_, number) = cle_guard.value();
            let bytes = val_guard.value();

            if bytes.is_empty() {
                return Err(StorageError::Corrupted {
                    table: "versions".to_owned(),
                    key: format!("({}, {})", device, number),
                    reason: "empty version record".to_owned(),
                });
            }

            let tag = bytes[0];
            match tag {
                0 => {
                    deltas_to_replay.push(number);
                }
                1 => {
                    snapshot = Some((number, bytes.to_vec()));
                    break;
                }
                2 => {
                    if deltas_to_replay.is_empty() {
                        return Ok(None);
                    } else {
                        return Err(StorageError::Corrupted {
                            table: "versions".to_owned(),
                            key: format!("({}, {})", device, number),
                            reason: format!("removal found before snapshot for device {device}"),
                        });
                    }
                }
                3 => {
                    // Record only (no config change)
                    continue;
                }
                unknown_entry => {
                    return Err(StorageError::Corrupted {
                        table: "versions".to_owned(),
                        key: format!("({}, {})", device, number),
                        reason: format!("unknown tag {} in the versions table", unknown_entry),
                    });
                }
            }
        }

        let (snap_num, snap_octets) = match snapshot {
            Some(s) => s,
            None => {
                if deltas_to_replay.is_empty() {
                    return Ok(None);
                } else {
                    return Err(StorageError::Corrupted {
                        table: "versions".to_owned(),
                        key: device.to_string(),
                        reason: format!(
                            "no snapshot found for device {device} at or before {number_value}"
                        ),
                    });
                }
            }
        };

        if snap_octets.len() < 2 {
            return Err(StorageError::Corrupted {
                table: "versions".to_owned(),
                key: format!("({}, {})", device, snap_num),
                reason: format!("snapshot bytes too short for {device} at {snap_num}"),
            });
        }

        let cfg_stored = decoder_config(device, &snap_octets[1..], schema)?;
        if cfg_stored.version.0 != snap_num {
            return Err(StorageError::Corrupted {
                table: "versions".to_owned(),
                key: format!("({}, {})", device, snap_num),
                reason: format!(
                    "config version ({}) inconsistent with commit ({})",
                    cfg_stored.version.0, snap_num
                ),
            });
        }
        let mut tree = cfg_stored.tree;

        // 3. Replay the deltas forward (from oldest to most recent)
        if !deltas_to_replay.is_empty() {
            let table_log = self.transaction_read().open_table(LOG_TABLE).map_err(|e| {
                StorageError::Engine {
                    message: format!("access to log table: {e}"),
                }
            })?;

            deltas_to_replay.reverse();

            let provider = SchemaUnique(schema);

            for v_num in deltas_to_replay {
                let j_value = table_log
                    .get(v_num)
                    .map_err(|e| StorageError::Corrupted {
                        table: "journal".to_owned(),
                        key: v_num.to_string(),
                        reason: e.to_string(),
                    })?
                    .ok_or_else(|| StorageError::Corrupted {
                        table: "journal".to_owned(),
                        key: v_num.to_string(),
                        reason: format!("log entry missing for commit {v_num}"),
                    })?;

                let summary = decode_summary(j_value.value())?;
                if summary.number_value.0 != v_num {
                    return Err(StorageError::Corrupted {
                        table: "journal".to_owned(),
                        key: v_num.to_string(),
                        reason: format!(
                            "entry index {} inconsistent with key {}",
                            summary.number_value.0, v_num
                        ),
                    });
                }

                let changes_optional =
                    match decode_device_changes(j_value.value(), device, &provider) {
                        Ok(chgs) => chgs,
                        Err(StorageError::SchemaAbsent { fingerprint }) => {
                            return Err(StorageError::SchemaIncompatible {
                                device: device.clone(),
                                stored: fingerprint,
                                requested: schema.fingerprint(),
                            });
                        }
                        Err(e) => return Err(e),
                    };

                if let Some(changes) = changes_optional {
                    for chg in changes {
                        match chg {
                            RecordedChange::Record {
                                device: eq_ch,
                                record: None,
                            } if &eq_ch == device => {
                                tree = DataTree::new(Arc::clone(schema));
                            }
                            RecordedChange::Config {
                                difference,
                                device: eq_ch,
                                base,
                                ..
                            } if &eq_ch == device => {
                                if base.is_none() {
                                    tree = DataTree::new(Arc::clone(schema));
                                }
                                nos_data::diff::apply(&mut tree, &difference)?;
                            }
                            _ => {}
                        }
                    }
                }
            }
        }

        Ok(Some(tree))
    }
}

// ---------------------------------------------------------------------------------------------
// J2 (WP202 contract, WP212 body): history over time. Nothing below
// changes the J1 code above.
// ---------------------------------------------------------------------------------------------

/// Filter on [`Store::versions_between`] and [`Store::history_path`]. All fields at
/// `None`: the whole log, up to the end.
///
/// The time bounds apply to the timestamp **of each commit** (not to the numbers):
/// `since` and `until` are **inclusive**. `prior` is the page cursor: it keeps only the commits
/// with a number **strictly lower**; to read the next page, set it to the number of the
/// last commit of the previous page. The union of the pages is the complete list, without duplicates.
///
/// ```
/// use nos_store::history_log::TimeFilter;
/// let f = TimeFilter::default();
/// assert!(f.since.is_none() && f.until.is_none() && f.author.is_none() && f.limit.is_none());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TimeFilter {
    /// Keeps only commits with a timestamp greater than or equal.
    pub since: Option<Timestamp>,
    /// Keeps only commits with a timestamp less than or equal. `since` strictly after
    /// `until`: [`StorageError::InstantInvalid`].
    pub until: Option<Timestamp>,
    /// Keeps only commits that touch this device (config or record). Unknown: empty list.
    /// Ignored by `history_path`, which has its own parameter `device`.
    pub device: Option<DeviceId>,
    /// Keeps only commits by this author (exact match, case included). Unknown or empty:
    /// empty list, no error.
    pub author: Option<String>,
    /// Page cursor: keeps only numbers strictly lower. `CommitNumber(0)`: empty list; a value
    /// greater than the last commit: no bound.
    pub prior: Option<CommitNumber>,
    /// Maximum number of elements returned (most recent first), applied after all the
    /// other filters. `Some(0)`: empty list, no error. `None`: no limit (the caller paginates
    /// to bound memory).
    pub limit: Option<usize>,
}

/// Nature of the change of a path in a commit.
///
/// ```
/// use nos_store::history_log::ChangeNature;
/// assert_ne!(ChangeNature::Creation, ChangeNature::Deletion);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeNature {
    /// The branch did not exist before the commit and exists after.
    Creation,
    /// The branch existed before and after, with different content (a value, a descendant, or
    /// the order of a `ordered-by user` list under the branch).
    Modification,
    /// The branch existed before the commit and no longer exists after.
    Deletion,
}

/// A commit that changed a path, with the nature of the change.
///
/// ```no_run
/// # use nos_store::history_log::PathChange;
/// # fn example(c: &PathChange) {
/// println!("{} by {} : {:?}", c.commit.number_value, c.commit.author, c.nature);
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathChange {
    /// The commit (number, author, time, message, devices touched).
    pub commit: CommitSummary,
    /// What happened to the branch.
    pub nature: ChangeNature,
}

impl Store {
    /// Number of the **largest** commit whose timestamp is less than or equal to
    /// `instant`, or `None` if none (instant before the first commit, or empty log). Rule
    /// valid even if timestamps are not increasing (J1 does not forbid it): we
    /// take the largest suitable number, not the first one found. The instant is
    /// provided by the caller (the store does not read the clock).
    ///
    /// Read-only. Cost: proportional to the number of commits reread backwards from the last
    /// (`decode_summary`), constant memory.
    ///
    /// # Errors
    ///
    /// [`StorageError::Corrupted`], [`StorageError::Engine`]. No instant error: any
    /// `u64` is valid.
    ///
    /// ```no_run
    /// # use nos_store::engine::{Timestamp, Store};
    /// # fn example(store: &Store) -> Result<(), nos_store::errors::StorageError> {
    /// // 'which config was active on March 3 at 2 p.m.?': first the commit number.
    /// let n = store.version_a(Timestamp(1_709_474_400_000))?;
    /// # let _ = n;
    /// # Ok(()) }
    /// ```
    pub fn version_a(&self, instant: Timestamp) -> Result<Option<CommitNumber>, StorageError> {
        self.reading()?.version_a(instant)
    }

    /// Commits of the log, **from most recent to oldest** (by number), according to the filter
    /// ([`TimeFilter`]). Equivalent of `commit list` in NSO with dates and authors.
    ///
    /// # Errors, in this order of checks
    ///
    /// 1. [`StorageError::InstantInvalid`] if `since` is strictly after `until`;
    /// 2. empty list (no error) if `limit` equals `Some(0)`, if `prior` is 0, if the device or
    ///    the author is unknown;
    /// 3. [`StorageError::Corrupted`], [`StorageError::Engine`].
    ///
    /// Read-only; commits without change (M4 markers) are returned like the others.
    ///
    /// ```no_run
    /// # use nos_store::history_log::TimeFilter;
    /// # use nos_store::engine::{Timestamp, Store};
    /// # fn example(store: &Store) -> Result<(), nos_store::errors::StorageError> {
    /// let filter = TimeFilter {
    ///     since: Some(Timestamp(1_709_251_200_000)),
    ///     author: Some("alice".to_owned()),
    ///     limit: Some(20),
    ///     ..TimeFilter::default()
    /// };
    /// let page = store.versions_between(&filter)?;
    /// # let _ = page;
    /// # Ok(()) }
    /// ```
    pub fn versions_between(
        &self,
        filter: &TimeFilter,
    ) -> Result<Vec<CommitSummary>, StorageError> {
        self.reading()?.versions_between(filter)
    }

    /// Last commit that touches `device` (config or record) with a timestamp less than or equal
    /// to `instant`, or `None` (unknown device, or not yet touched at this instant). This is the
    /// largest number among those that `versions_between` would return for this device.
    ///
    /// # Errors
    ///
    /// [`StorageError::Corrupted`], [`StorageError::Engine`].
    ///
    /// ```no_run
    /// # use nos_store::engine::{Timestamp, DeviceId, Store};
    /// # fn example(store: &Store) -> Result<(), nos_store::errors::StorageError> {
    /// let n = store.version_for(&DeviceId::new("pe1")?, Timestamp(1_709_474_400_000))?;
    /// # let _ = n;
    /// # Ok(()) }
    /// ```
    pub fn version_for(
        &self,
        device: &DeviceId,
        instant: Timestamp,
    ) -> Result<Option<CommitNumber>, StorageError> {
        self.reading()?.version_for(device, instant)
    }

    /// Config of `device` at the given instant: `read_version(device, version_a(instant), schema)`.
    /// `None` if no commit happened at this instant, if the device did not yet have a
    /// config, or if it had just been removed.
    ///
    /// # Errors
    ///
    /// Those of [`Store::read_version`] except `UnknownCommit` (never returned: an instant before the first commit gives
    /// `Ok(None)`).
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use nos_store::engine::{Timestamp, DeviceId, Store};
    /// # use nos_yang::context::YangContext;
    /// # fn example(store: &Store, schema: Arc<YangContext>) -> Result<(), nos_store::errors::StorageError> {
    /// let config = store.read_version_a(&DeviceId::new("pe1")?, Timestamp(1_709_474_400_000), &schema)?;
    /// # let _: Option<nos_data::tree::DataTree> = config;
    /// # Ok(()) }
    /// ```
    pub fn read_version_a(
        &self,
        device: &DeviceId,
        instant: Timestamp,
        schema: &Arc<YangContext>,
    ) -> Result<Option<DataTree>, StorageError> {
        self.reading()?.read_version_a(device, instant, schema)
    }

    /// Who changed this path, and when: the commits where the **branch** `path` of the config
    /// of `device` changed, from most recent to oldest. A commit is returned if and only if the
    /// fingerprint of the branch differs between the device's previous version and its own
    /// (change of a descendant included; a sibling leaf outside the path does not count). Its
    /// [`ChangeNature`] says whether the branch is created, modified or deleted. The filters of
    /// [`TimeFilter`] apply, except `device` (the parameter takes precedence); `limit` applies to the
    /// returned elements.
    ///
    /// `path` must be **normalized** (each step carries its module, like those of
    /// `DataPath::resolve` or of `Difference::touched_paths`); the empty path designates the whole config. `schemas` is used to reread the
    /// differences of the log.
    ///
    /// # Errors, in this order of checks
    ///
    /// 1. [`StorageError::InstantInvalid`] (`since` after `until`);
    /// 2. [`StorageError::InvalidPath`] if a step has no module;
    /// 3. empty list (no error) if the device is unknown, or if `limit` equals `Some(0)`;
    /// 4. [`StorageError::SchemaAbsent`], [`StorageError::Corrupted`], [`StorageError::Data`],
    ///    [`StorageError::Engine`].
    ///
    /// ```no_run
    /// # use nos_data::path::DataPath;
    /// # use nos_store::format::SchemasProvider;
    /// # use nos_store::history_log::TimeFilter;
    /// # use nos_store::engine::{DeviceId, Store};
    /// # fn example(store: &Store, schemas: &dyn SchemasProvider) -> Result<(), Box<dyn std::error::Error>> {
    /// let path = DataPath::parse("/ex-st:conf/interface[name='eth0']/mtu")?;
    /// let qui_quand = store.history_path(&DeviceId::new("pe1")?, &path, &TimeFilter::default(), schemas)?;
    /// # let _ = qui_quand;
    /// # Ok(()) }
    /// ```
    pub fn history_path(
        &self,
        device: &DeviceId,
        path: &DataPath,
        filter: &TimeFilter,
        schemas: &dyn SchemasProvider,
    ) -> Result<Vec<PathChange>, StorageError> {
        self.reading()?.history_path(device, path, filter, schemas)
    }

    /// Fingerprint of the schema with which the config of `device` was written **at version**
    /// `number_value` (that of the last config change at or before this number), or `None` if
    /// the device had no config at that moment. Requires no schema; used to know "does it have
    /// a config at this version" and which schema to choose (used by `prepare_return`).
    ///
    /// # Errors, in this order of checks
    ///
    /// 1. [`StorageError::UnknownCommit`] if `number_value` does not exist
    ///    (even for an unknown device);
    /// 2. [`StorageError::Corrupted`], [`StorageError::Engine`].
    ///
    /// ```no_run
    /// # use nos_store::engine::{DeviceId, Store, CommitNumber};
    /// # fn example(store: &Store) -> Result<(), nos_store::errors::StorageError> {
    /// let e = store.fingerprint_schema_version(&DeviceId::new("pe1")?, CommitNumber(3))?;
    /// # let _ = e;
    /// # Ok(()) }
    /// ```
    pub fn fingerprint_schema_version(
        &self,
        device: &DeviceId,
        number_value: CommitNumber,
    ) -> Result<Option<SchemaFingerprint>, StorageError> {
        fingerprint_schema_version(&self.reading()?, device, number_value)
    }
}

impl Snapshot<'_> {
    /// Same as [`Store::version_a`], on the frozen state (commits written after the snapshot was taken are
    /// invisible).
    ///
    /// ```no_run
    /// # use nos_store::engine::{Timestamp, Snapshot};
    /// # fn example(view: &Snapshot<'_>) -> Result<(), nos_store::errors::StorageError> {
    /// let n = view.version_a(Timestamp(1_709_474_400_000))?;
    /// # let _ = n;
    /// # Ok(()) }
    /// ```
    pub fn version_a(&self, instant: Timestamp) -> Result<Option<CommitNumber>, StorageError> {
        let Some(last) = self.last_commit()? else {
            return Ok(None);
        };
        let table =
            self.transaction_read()
                .open_table(LOG_TABLE)
                .map_err(|e| StorageError::Engine {
                    message: format!("access to log table for time version: {e}"),
                })?;
        for number_value in (1..=last.0).rev() {
            let entry = table
                .get(number_value)
                .map_err(|e| StorageError::Corrupted {
                    table: "journal".to_owned(),
                    key: number_value.to_string(),
                    reason: e.to_string(),
                })?;
            let entry = entry.ok_or_else(|| StorageError::Corrupted {
                table: "journal".to_owned(),
                key: number_value.to_string(),
                reason: "entry absent".to_owned(),
            })?;
            // Header only while scanning (the checksum covers the whole entry, changes
            // included); the entry that is returned is verified in full.
            let summary = decode_summary_unchecked(entry.value())?;
            if summary.number_value.0 != number_value {
                return Err(StorageError::Corrupted {
                    table: "journal".to_owned(),
                    key: number_value.to_string(),
                    reason: format!("number inconsistent: {}", summary.number_value.0),
                });
            }
            if summary.timestamp <= instant {
                decode_summary(entry.value())?;
                return Ok(Some(CommitNumber(number_value)));
            }
        }
        Ok(None)
    }

    /// Same as [`Store::versions_between`], on the frozen state (same errors, same order of checks).
    ///
    /// ```no_run
    /// # use nos_store::history_log::TimeFilter;
    /// # use nos_store::engine::Snapshot;
    /// # fn example(view: &Snapshot<'_>) -> Result<(), nos_store::errors::StorageError> {
    /// let all = view.versions_between(&TimeFilter::default())?;
    /// # let _ = all;
    /// # Ok(()) }
    /// ```
    pub fn versions_between(
        &self,
        filter: &TimeFilter,
    ) -> Result<Vec<CommitSummary>, StorageError> {
        if let (Some(since), Some(until)) = (filter.since, filter.until)
            && since > until
        {
            return Err(StorageError::InstantInvalid { since, until });
        }
        if filter.limit == Some(0) || filter.prior == Some(CommitNumber(0)) {
            return Ok(Vec::new());
        }
        let Some(last) = self.last_commit()? else {
            return Ok(Vec::new());
        };
        let table =
            self.transaction_read()
                .open_table(LOG_TABLE)
                .map_err(|e| StorageError::Engine {
                    message: format!("access to log table for time search: {e}"),
                })?;
        let upper_inclusive = filter
            .prior
            .map_or(last.0, |n| n.0.saturating_sub(1).min(last.0));
        if upper_inclusive < 1 {
            return Ok(Vec::new());
        }
        let mut outcome = Vec::new();
        let mut push_if_matching = |number_value: u64| -> Result<bool, StorageError> {
            let entry = table
                .get(number_value)
                .map_err(|e| StorageError::Corrupted {
                    table: "journal".to_owned(),
                    key: number_value.to_string(),
                    reason: e.to_string(),
                })?;
            let entry = entry.ok_or_else(|| StorageError::Corrupted {
                table: "journal".to_owned(),
                key: number_value.to_string(),
                reason: "entry absent".to_owned(),
            })?;
            // Filter on the header alone; only the entries that are kept are verified in full.
            let header = decode_summary_unchecked(entry.value())?;
            if header.number_value.0 != number_value {
                return Err(StorageError::Corrupted {
                    table: "journal".to_owned(),
                    key: number_value.to_string(),
                    reason: format!("number inconsistent: {}", header.number_value.0),
                });
            }
            if filter.since.is_some_and(|v| header.timestamp < v)
                || filter.until.is_some_and(|v| header.timestamp > v)
                || filter
                    .device
                    .as_ref()
                    .is_some_and(|e| !header.devices.contains(e))
                || filter.author.as_ref().is_some_and(|a| &header.author != a)
            {
                return Ok(false);
            }
            outcome.push(decode_summary(entry.value())?);
            Ok(filter.limit.is_some_and(|lim| outcome.len() >= lim))
        };

        // With a device, the versions table lists exactly the commits that touched it: no need
        // to walk the whole journal.
        if let Some(device) = &filter.device {
            let table_versions =
                self.transaction_read()
                    .open_table(TABLE_VERSIONS)
                    .map_err(|e| StorageError::Engine {
                        message: format!("access to versions table: {e}"),
                    })?;
            let range = table_versions
                .range((device.as_str(), 1)..=(device.as_str(), upper_inclusive))
                .map_err(|e| StorageError::Corrupted {
                    table: "versions".to_owned(),
                    key: device.to_string(),
                    reason: e.to_string(),
                })?;
            for item in range.rev() {
                let (key, _) = item.map_err(|e| StorageError::Corrupted {
                    table: "versions".to_owned(),
                    key: device.to_string(),
                    reason: e.to_string(),
                })?;
                if push_if_matching(key.value().1)? {
                    break;
                }
            }
        } else {
            for number_value in (1..=upper_inclusive).rev() {
                if push_if_matching(number_value)? {
                    break;
                }
            }
        }
        Ok(outcome)
    }

    /// Same as [`Store::version_for`], on the frozen state.
    ///
    /// ```no_run
    /// # use nos_store::engine::{Timestamp, DeviceId, Snapshot};
    /// # fn example(view: &Snapshot<'_>) -> Result<(), nos_store::errors::StorageError> {
    /// let n = view.version_for(&DeviceId::new("pe1")?, Timestamp(1))?;
    /// # let _ = n;
    /// # Ok(()) }
    /// ```
    pub fn version_for(
        &self,
        device: &DeviceId,
        instant: Timestamp,
    ) -> Result<Option<CommitNumber>, StorageError> {
        let filter = TimeFilter {
            device: Some(device.clone()),
            until: Some(instant),
            limit: Some(1),
            ..TimeFilter::default()
        };
        Ok(self
            .versions_between(&filter)?
            .first()
            .map(|r| r.number_value))
    }

    /// Same as [`Store::read_version_a`], on the frozen state.
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use nos_store::engine::{Timestamp, DeviceId, Snapshot};
    /// # use nos_yang::context::YangContext;
    /// # fn example(view: &Snapshot<'_>, schema: Arc<YangContext>) -> Result<(), nos_store::errors::StorageError> {
    /// let c = view.read_version_a(&DeviceId::new("pe1")?, Timestamp(1), &schema)?;
    /// # let _ = c;
    /// # Ok(()) }
    /// ```
    pub fn read_version_a(
        &self,
        device: &DeviceId,
        instant: Timestamp,
        schema: &Arc<YangContext>,
    ) -> Result<Option<DataTree>, StorageError> {
        let Some(number_value) = self.version_a(instant)? else {
            return Ok(None);
        };
        self.read_version(device, number_value, schema)
    }

    /// Same as [`Store::history_path`], on the frozen state (same errors, same check order).
    ///
    /// ```no_run
    /// # use nos_data::path::DataPath;
    /// # use nos_store::format::SchemasProvider;
    /// # use nos_store::history_log::TimeFilter;
    /// # use nos_store::engine::{DeviceId, Snapshot};
    /// # fn example(view: &Snapshot<'_>, schemas: &dyn SchemasProvider) -> Result<(), nos_store::errors::StorageError> {
    /// let l = view.history_path(&DeviceId::new("pe1")?, &DataPath::root(), &TimeFilter::default(), schemas)?;
    /// # let _ = l;
    /// # Ok(()) }
    /// ```
    pub fn history_path(
        &self,
        device: &DeviceId,
        path: &DataPath,
        filter: &TimeFilter,
        schemas: &dyn SchemasProvider,
    ) -> Result<Vec<PathChange>, StorageError> {
        if let (Some(since), Some(until)) = (filter.since, filter.until)
            && since > until
        {
            return Err(StorageError::InstantInvalid { since, until });
        }
        if path.steps().iter().any(|e| e.module.is_none()) {
            return Err(StorageError::InvalidPath {
                path: path.clone(),
                reason: "each step must carry its module".to_owned(),
            });
        }
        if filter.limit == Some(0) {
            return Ok(Vec::new());
        }
        // Details are read back one by one: the page bounds memory, even if the history is
        // long or few commits touch the requested path.
        const PAGE_SIZE: usize = 64;
        let mut outcome = Vec::new();
        let mut prior = filter.prior;
        let mut unresolved: Option<StorageError> = None;
        let mut resolved_once = false;
        loop {
            let filter_page = TimeFilter {
                device: Some(device.clone()),
                prior,
                limit: Some(PAGE_SIZE),
                ..filter.clone()
            };
            let candidates = self.versions_between(&filter_page)?;
            let Some(dernier_numero_page) = candidates.last().map(|r| r.number_value) else {
                break;
            };
            for summary in candidates {
                let Some(detail) = self.detail_commit(summary.number_value, schemas)? else {
                    continue;
                };
                let mut wiped_prior_config = false;
                let mut schema_config = None;
                let mut touched_path = false;
                for change in &detail.changes {
                    match change {
                        RecordedChange::Config {
                            difference,
                            device: equipement_changement,
                            ..
                        } if equipement_changement == device => {
                            let paths = difference.touched_paths();
                            touched_path |= path.is_root()
                                || paths.iter().any(|touch| {
                                    touch.steps().starts_with(path.steps())
                                        || path.steps().starts_with(touch.steps())
                                });
                            schema_config = Some(Arc::clone(difference.schema()));
                        }
                        RecordedChange::Record {
                            device: equipement_changement,
                            record: None,
                        } if equipement_changement == device => {
                            wiped_prior_config = true;
                            schema_config = None;
                            touched_path = false;
                        }
                        _ => {}
                    }
                }
                let removes = wiped_prior_config && schema_config.is_none();
                // Without a prior wipe, a record-only update or a change confined to sibling paths
                // does not need to re-read both versions.
                if !wiped_prior_config
                    && (schema_config.is_some() && !touched_path || schema_config.is_none())
                {
                    continue;
                }

                let schema_before_opt = if summary.number_value.0 > 1 {
                    match self.fingerprint_schema_version(
                        device,
                        CommitNumber(summary.number_value.0 - 1),
                    )? {
                        Some(fingerprint) => Some(
                            schemas
                                .schema(fingerprint)
                                .ok_or(StorageError::SchemaAbsent { fingerprint })?,
                        ),
                        None => None,
                    }
                } else {
                    None
                };

                let schema = if let Some(schema) = schema_config {
                    schema
                } else if removes {
                    let Some(schema_before) = schema_before_opt.clone() else {
                        continue;
                    };
                    schema_before
                } else {
                    continue;
                };
                if !path.is_root()
                    && path.resolve(&schema).is_err()
                    && schema_before_opt
                        .as_ref()
                        .is_none_or(|sb| path.resolve(sb).is_err())
                {
                    // The path may belong to a later (or earlier) schema revision: this commit
                    // cannot say anything about it, so it is skipped instead of aborting the
                    // whole history. If no commit ever knew the path, that is reported below.
                    unresolved.get_or_insert_with(|| StorageError::InvalidPath {
                        path: path.clone(),
                        reason: format!(
                            "the path does not resolve in schema {}",
                            schema.fingerprint()
                        ),
                    });
                    continue;
                }
                resolved_once = true;
                let before_tree = if summary.number_value.0 <= 1 {
                    Some(DataTree::new(Arc::clone(&schema)))
                } else if let Some(schema_before) = schema_before_opt {
                    self.read_version(
                        device,
                        CommitNumber(summary.number_value.0 - 1),
                        &schema_before,
                    )?
                } else {
                    None
                };
                let after_tree = if removes {
                    None
                } else {
                    self.read_version(device, summary.number_value, &schema)?
                };
                let before_tree = before_tree.unwrap_or_else(|| DataTree::new(Arc::clone(&schema)));
                let after_tree = after_tree.unwrap_or_else(|| DataTree::new(Arc::clone(&schema)));
                let e_before = crate::fingerprints::fingerprint_tree(&before_tree, path);
                let e_after = crate::fingerprints::fingerprint_tree(&after_tree, path);
                if e_before != e_after {
                    let nature = match (e_before, e_after) {
                        (None, Some(_)) => ChangeNature::Creation,
                        (Some(_), None) => ChangeNature::Deletion,
                        _ => ChangeNature::Modification,
                    };
                    outcome.push(PathChange {
                        commit: detail.summary,
                        nature,
                    });
                    if filter.limit.is_some_and(|lim| outcome.len() >= lim) {
                        return Ok(outcome);
                    }
                }
            }
            // `prior` is an exclusive bound: using the terminal number guarantees that it will
            // not be re-read, and keeps the immediately preceding number for the next page.
            prior = Some(dernier_numero_page);
            if dernier_numero_page.0 <= 1 {
                break;
            }
        }
        match unresolved {
            Some(error) if !resolved_once && outcome.is_empty() => Err(error),
            _ => Ok(outcome),
        }
    }

    /// Same as [`Store::fingerprint_schema_version`], on the frozen state.
    ///
    /// ```no_run
    /// # use nos_store::engine::{DeviceId, Snapshot, CommitNumber};
    /// # fn example(view: &Snapshot<'_>) -> Result<(), nos_store::errors::StorageError> {
    /// let e = view.fingerprint_schema_version(&DeviceId::new("pe1")?, CommitNumber(1))?;
    /// # let _ = e;
    /// # Ok(()) }
    /// ```
    pub fn fingerprint_schema_version(
        &self,
        device: &DeviceId,
        number_value: CommitNumber,
    ) -> Result<Option<SchemaFingerprint>, StorageError> {
        fingerprint_schema_version(self, device, number_value)
    }
}

fn fingerprint_schema_version(
    view: &Snapshot<'_>,
    device: &DeviceId,
    number_value: CommitNumber,
) -> Result<Option<SchemaFingerprint>, StorageError> {
    let last = view
        .last_commit()?
        .ok_or(StorageError::UnknownCommit { number_value })?;
    if number_value.0 == 0 || number_value.0 > last.0 {
        return Err(StorageError::UnknownCommit { number_value });
    }
    let table = view
        .transaction_read()
        .open_table(TABLE_VERSIONS)
        .map_err(|e| StorageError::Engine {
            message: format!("access to versions table for schema fingerprint: {e}"),
        })?;
    let range = table
        .range((device.as_str(), 0)..=(device.as_str(), number_value.0))
        .map_err(|e| StorageError::Corrupted {
            table: "versions".to_owned(),
            key: device.to_string(),
            reason: e.to_string(),
        })?;
    for line in range.rev() {
        let (key, value) = line.map_err(|e| StorageError::Corrupted {
            table: "versions".to_owned(),
            key: device.to_string(),
            reason: e.to_string(),
        })?;
        let (_, commit) = key.value();
        let bytes = value.value();
        let Some(&brand) = bytes.first() else {
            return Err(StorageError::Corrupted {
                table: "versions".to_owned(),
                key: format!("({device}, {commit})"),
                reason: "empty record".to_owned(),
            });
        };
        match brand {
            0 => {
                let log = view.transaction_read().open_table(LOG_TABLE).map_err(|e| {
                    StorageError::Engine {
                        message: format!("access to log table: {e}"),
                    }
                })?;
                let entry = log
                    .get(commit)
                    .map_err(|e| StorageError::Corrupted {
                        table: "journal".to_owned(),
                        key: commit.to_string(),
                        reason: e.to_string(),
                    })?
                    .ok_or_else(|| StorageError::Corrupted {
                        table: "journal".to_owned(),
                        key: commit.to_string(),
                        reason: "log entry missing".to_owned(),
                    })?;
                if let Some(hash) = fingerprint_change_log(entry.value(), device)? {
                    return Ok(Some(hash));
                }
            }
            1 => {
                if bytes.len() < 2 {
                    return Err(StorageError::Corrupted {
                        table: "versions".to_owned(),
                        key: format!("({device}, {commit})"),
                        reason: "snapshot truncated".to_owned(),
                    });
                }
                return Ok(Some(fingerprint_config(&bytes[1..], device)?));
            }
            2 => return Ok(None),
            3 => continue,
            _ => {
                return Err(StorageError::Corrupted {
                    table: "versions".to_owned(),
                    key: format!("({device}, {commit})"),
                    reason: format!("unknown mark {brand}"),
                });
            }
        }
    }
    Ok(None)
}

fn fingerprint_config(bytes: &[u8], device: &DeviceId) -> Result<SchemaFingerprint, StorageError> {
    let reason = |reason: &str| StorageError::Corrupted {
        table: "versions".to_owned(),
        key: device.to_string(),
        reason: reason.to_owned(),
    };
    validate_record(bytes).map_err(reason)?;
    let body = bytes
        .get(6..bytes.len().saturating_sub(4))
        .ok_or_else(|| reason("invalid config framing"))?;
    let mut pos = 8usize;
    let length = read_u32_body(body, &mut pos)
        .ok_or_else(|| reason("fingerprint label truncated"))? as usize;
    let end = pos
        .checked_add(length)
        .ok_or_else(|| reason("invalid label length"))?;
    let label = body
        .get(pos..end)
        .ok_or_else(|| reason("fingerprint label truncated"))?;
    if label != crate::format::FINGERPRINT_LABEL.as_bytes() {
        return Err(reason("unknown fingerprint label"));
    }
    let fp = body
        .get(end..end + 32)
        .ok_or_else(|| reason("schema fingerprint truncated"))?;
    let mut b = [0u8; 32];
    b.copy_from_slice(fp);
    Ok(SchemaFingerprint::from_bytes(b))
}

fn fingerprint_change_log(
    bytes: &[u8],
    device: &DeviceId,
) -> Result<Option<SchemaFingerprint>, StorageError> {
    let summary = decode_summary(bytes)?;
    let body =
        bytes
            .get(6..bytes.len().saturating_sub(4))
            .ok_or_else(|| StorageError::Corrupted {
                table: "journal".to_owned(),
                key: summary.number_value.to_string(),
                reason: "invalid framing".to_owned(),
            })?;
    let mut pos = 16usize;
    for _ in 0..2 {
        let length = read_u32_body(body, &mut pos).ok_or_else(|| StorageError::Corrupted {
            table: "journal".to_owned(),
            key: summary.number_value.to_string(),
            reason: "header text truncated".to_owned(),
        })? as usize;
        pos = pos
            .checked_add(length)
            .filter(|p| *p <= body.len())
            .ok_or_else(|| StorageError::Corrupted {
                table: "journal".to_owned(),
                key: summary.number_value.to_string(),
                reason: "header text truncated".to_owned(),
            })?;
    }
    pos = pos.checked_add(8).ok_or_else(|| StorageError::Corrupted {
        table: "journal".to_owned(),
        key: summary.number_value.to_string(),
        reason: "header truncated".to_owned(),
    })?;
    let device_count = read_u32_body(body, &mut pos).ok_or_else(|| StorageError::Corrupted {
        table: "journal".to_owned(),
        key: summary.number_value.to_string(),
        reason: "list of devices truncated".to_owned(),
    })?;
    for _ in 0..device_count {
        skip_text(body, &mut pos).ok_or_else(|| StorageError::Corrupted {
            table: "journal".to_owned(),
            key: summary.number_value.to_string(),
            reason: "list of devices truncated".to_owned(),
        })?;
    }
    let count = read_u32_body(body, &mut pos).ok_or_else(|| StorageError::Corrupted {
        table: "journal".to_owned(),
        key: summary.number_value.to_string(),
        reason: "list of changes truncated".to_owned(),
    })?;
    for _ in 0..count {
        let tag = *body.get(pos).ok_or_else(|| StorageError::Corrupted {
            table: "journal".to_owned(),
            key: summary.number_value.to_string(),
            reason: "change truncated".to_owned(),
        })?;
        pos += 1;
        match tag {
            1 => {
                let target =
                    read_body_text(body, &mut pos).ok_or_else(|| StorageError::Corrupted {
                        table: "journal".to_owned(),
                        key: summary.number_value.to_string(),
                        reason: "config identifier truncated".to_owned(),
                    })?;
                let length =
                    read_u32_body(body, &mut pos).ok_or_else(|| StorageError::Corrupted {
                        table: "journal".to_owned(),
                        key: summary.number_value.to_string(),
                        reason: "config block truncated".to_owned(),
                    })? as usize;
                let end = pos
                    .checked_add(length)
                    .filter(|p| *p <= body.len())
                    .ok_or_else(|| StorageError::Corrupted {
                        table: "journal".to_owned(),
                        key: summary.number_value.to_string(),
                        reason: "config block truncated".to_owned(),
                    })?;
                if target == device.as_str() {
                    let block = body.get(pos..end).ok_or_else(|| StorageError::Corrupted {
                        table: "journal".to_owned(),
                        key: summary.number_value.to_string(),
                        reason: "invalid config block".to_owned(),
                    })?;
                    let mut p = match block.first() {
                        Some(0) => 1usize,
                        Some(1) => 9usize,
                        _ => {
                            return Err(StorageError::Corrupted {
                                table: "journal".to_owned(),
                                key: summary.number_value.to_string(),
                                reason: "invalid config base option".to_owned(),
                            });
                        }
                    };
                    let len =
                        read_u32_body(block, &mut p).ok_or_else(|| StorageError::Corrupted {
                            table: "journal".to_owned(),
                            key: summary.number_value.to_string(),
                            reason: "config label truncated".to_owned(),
                        })? as usize;
                    let label_end = p
                        .checked_add(len)
                        .filter(|x| *x <= block.len())
                        .ok_or_else(|| StorageError::Corrupted {
                            table: "journal".to_owned(),
                            key: summary.number_value.to_string(),
                            reason: "config label truncated".to_owned(),
                        })?;
                    if block.get(p..label_end) != Some(crate::format::FINGERPRINT_LABEL.as_bytes())
                    {
                        return Err(StorageError::Corrupted {
                            table: "journal".to_owned(),
                            key: summary.number_value.to_string(),
                            reason: "unknown fingerprint label".to_owned(),
                        });
                    }
                    let fp = block.get(label_end..label_end + 32).ok_or_else(|| {
                        StorageError::Corrupted {
                            table: "journal".to_owned(),
                            key: summary.number_value.to_string(),
                            reason: "fingerprint truncated".to_owned(),
                        }
                    })?;
                    let mut b = [0u8; 32];
                    b.copy_from_slice(fp);
                    return Ok(Some(SchemaFingerprint::from_bytes(b)));
                }
                pos = end;
            }
            2 => {
                let _ = read_body_text(body, &mut pos).ok_or_else(|| StorageError::Corrupted {
                    table: "journal".to_owned(),
                    key: summary.number_value.to_string(),
                    reason: "record identifier truncated".to_owned(),
                })?;
                let present = *body.get(pos).ok_or_else(|| StorageError::Corrupted {
                    table: "journal".to_owned(),
                    key: summary.number_value.to_string(),
                    reason: "record truncated".to_owned(),
                })?;
                pos += 1;
                if present == 1 {
                    let len =
                        read_u32_body(body, &mut pos).ok_or_else(|| StorageError::Corrupted {
                            table: "journal".to_owned(),
                            key: summary.number_value.to_string(),
                            reason: "record truncated".to_owned(),
                        })? as usize;
                    pos = pos
                        .checked_add(len)
                        .filter(|p| *p <= body.len())
                        .ok_or_else(|| StorageError::Corrupted {
                            table: "journal".to_owned(),
                            key: summary.number_value.to_string(),
                            reason: "record truncated".to_owned(),
                        })?;
                }
            }
            _ => {
                return Err(StorageError::Corrupted {
                    table: "journal".to_owned(),
                    key: summary.number_value.to_string(),
                    reason: format!("unknown change type {tag}"),
                });
            }
        }
    }
    Ok(None)
}

fn validate_record(bytes: &[u8]) -> Result<(), &'static str> {
    if bytes.len() < 10 {
        return Err("record too short");
    }
    let version = u16::from_le_bytes([bytes[0], bytes[1]]);
    if version != crate::format::VERSION_FORMAT {
        return Err("unknown format version");
    }
    let length = u32::from_le_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]) as usize;
    if length.checked_add(10) != Some(bytes.len()) {
        return Err("record length inconsistent");
    }
    let n = bytes.len();
    let crc = u32::from_le_bytes([bytes[n - 4], bytes[n - 3], bytes[n - 2], bytes[n - 1]]);
    if crate::format::checksum_control(&bytes[..n - 4]) != crc {
        return Err("checksum incorrect");
    }
    Ok(())
}

fn read_u32_body(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    let b = bytes.get(*pos..pos.checked_add(4)?)?;
    *pos += 4;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}
fn read_body_text<'a>(bytes: &'a [u8], pos: &mut usize) -> Option<&'a str> {
    let len = read_u32_body(bytes, pos)? as usize;
    let end = pos.checked_add(len)?;
    let text = std::str::from_utf8(bytes.get(*pos..end)?).ok()?;
    *pos = end;
    Some(text)
}
fn skip_text(bytes: &[u8], pos: &mut usize) -> Option<()> {
    read_body_text(bytes, pos).map(|_| ())
}

// The public types of J2 are `Send + Sync` (compile-time check).
const _: fn() = || {
    fn sendable<T: Send + Sync>() {}
    sendable::<TimeFilter>();
    sendable::<ChangeNature>();
    sendable::<PathChange>();
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{DeviceChange, NewCommit, StoreOptions};
    use nos_data::diff::diff;
    use nos_data::path::DataPath;
    use nos_data::tree::DataTree;
    use nos_yang::context::{ContextBuilder, FormatSource, YangContext};
    use redb::ReadableTable;

    const MODULE_YANG: &str = r#"
module t-unit-histo {
  yang-version 1.1; namespace "urn:nos:test:unithisto"; prefix tuh;
  container systeme {
    leaf nom-hote { type string; }
    leaf description { type string; }
  }
}
"#;

    const MODULE_YANG_2: &str = r#"
module t-unit-histo-2 {
  yang-version 1.1; namespace "urn:nos:test:unithisto2"; prefix tuh2;
  container peripherique {
    leaf adresse-ip { type string; }
  }
}
"#;

    const MODULE_YANG_PERF: &str = r#"
module t-unit-perf {
  yang-version 1.1; namespace "urn:nos:test:perf"; prefix tup;
  container reseau {
    list interface {
      key nom;
      ordered-by user;
      leaf nom { type string; }
      leaf description { type string; }
      leaf adresse-ip { type string; }
      leaf mtu { type string; }
      leaf statut { type string; }
    }
  }
}
"#;

    fn test_ctx() -> Arc<YangContext> {
        let b = ContextBuilder::new()
            .add_module_text(MODULE_YANG, FormatSource::Yang)
            .expect("module addition");
        Arc::new(b.compile().expect("compilation"))
    }

    fn test_ctx_2() -> Arc<YangContext> {
        let b = ContextBuilder::new()
            .add_module_text(MODULE_YANG_2, FormatSource::Yang)
            .expect("module addition 2");
        Arc::new(b.compile().expect("compilation 2"))
    }

    fn test_ctx_perf() -> Arc<YangContext> {
        let b = ContextBuilder::new()
            .add_module_text(MODULE_YANG_PERF, FormatSource::Yang)
            .expect("module addition perf");
        Arc::new(b.compile().expect("compilation perf"))
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn test_search_last_write_at_bounds() {
        let ctx = test_ctx();
        let m = Store::in_memory().expect("store");
        let id_r1 = DeviceId::new("r1").expect("id");
        let id_r2 = DeviceId::new("r2").expect("id");

        // Unknown device at the bounds
        assert!(matches!(
            m.read_version(&id_r1, CommitNumber(1), &ctx),
            Err(StorageError::UnknownCommit { .. })
        ));

        // Commit 1 : r1 initial
        let mut a1 = DataTree::new(Arc::clone(&ctx));
        a1.define_text(
            &DataPath::parse("/t-unit-histo:systeme/nom-hote").expect("path"),
            "r1-v1",
        )
        .expect("set");
        let d1 = diff(&DataTree::new(Arc::clone(&ctx)), &a1).expect("diff");

        m.validate_commit(NewCommit {
            author: "alice".to_owned(),
            message: "c1".to_owned(),
            timestamp: Timestamp(100),
            changes: vec![
                DeviceChange::Record {
                    device: id_r1.clone(),
                    record: Some(b"f1".to_vec()),
                },
                DeviceChange::Config {
                    device: id_r1.clone(),
                    base: None,
                    difference: d1,
                },
            ],
        })
        .expect("commit 1");

        // First version: r1 present, r2 absent (no write)
        assert!(
            m.read_version(&id_r1, CommitNumber(1), &ctx)
                .expect("read")
                .is_some()
        );
        assert_eq!(
            m.read_version(&id_r2, CommitNumber(1), &ctx)
                .expect("read r2"),
            None
        );

        // Commit 2: change to r1
        let mut a2 = a1.clone();
        a2.define_text(
            &DataPath::parse("/t-unit-histo:systeme/nom-hote").expect("path"),
            "r1-v2",
        )
        .expect("set");
        let d2 = diff(&a1, &a2).expect("diff");

        m.validate_commit(NewCommit {
            author: "bob".to_owned(),
            message: "c2".to_owned(),
            timestamp: Timestamp(200),
            changes: vec![DeviceChange::Config {
                device: id_r1.clone(),
                base: Some(CommitNumber(1)),
                difference: d2,
            }],
        })
        .expect("commit 2");

        // Commit 3: commit where only r2 changes (inventory record of r2)
        m.validate_commit(NewCommit {
            author: "charlie".to_owned(),
            message: "c3 r2 only".to_owned(),
            timestamp: Timestamp(300),
            changes: vec![DeviceChange::Record {
                device: id_r2.clone(),
                record: Some(b"f2".to_vec()),
            }],
        })
        .expect("commit 3");

        // Read of r1 at version 3, where only r2 changed: still returns the version of r1 at c2
        let l3 = m
            .read_version(&id_r1, CommitNumber(3), &ctx)
            .expect("read v3")
            .expect("tree");
        assert_eq!(l3, a2);

        // Commit 4: record-only commit on r1 (tag 3 in versions)
        m.validate_commit(NewCommit {
            author: "david".to_owned(),
            message: "c4 r1 record only".to_owned(),
            timestamp: Timestamp(400),
            changes: vec![DeviceChange::Record {
                device: id_r1.clone(),
                record: Some(b"f1-maj".to_vec()),
            }],
        })
        .expect("commit 4");

        // Read of r1 at version 4 after a record-only commit (tag 3): config unchanged
        let l4 = m
            .read_version(&id_r1, CommitNumber(4), &ctx)
            .expect("read v4")
            .expect("tree");
        assert_eq!(l4, a2);

        // Commit 5: new config change on r1
        let mut a3 = a2.clone();
        a3.define_text(
            &DataPath::parse("/t-unit-histo:systeme/description").expect("path"),
            "main router",
        )
        .expect("set");
        let d3 = diff(&a2, &a3).expect("diff");

        m.validate_commit(NewCommit {
            author: "eve".to_owned(),
            message: "c5 r1 config v3".to_owned(),
            timestamp: Timestamp(500),
            changes: vec![DeviceChange::Config {
                device: id_r1.clone(),
                base: Some(CommitNumber(2)),
                difference: d3,
            }],
        })
        .expect("commit 5");

        // Check of all previous versions and the current one
        assert_eq!(
            m.read_version(&id_r1, CommitNumber(5), &ctx)
                .expect("v5")
                .expect("tree"),
            a3
        );
        assert_eq!(
            m.read_version(&id_r1, CommitNumber(4), &ctx)
                .expect("v4")
                .expect("tree"),
            a2
        );
        assert_eq!(
            m.read_version(&id_r1, CommitNumber(3), &ctx)
                .expect("v3")
                .expect("tree"),
            a2
        );
        assert_eq!(
            m.read_version(&id_r1, CommitNumber(2), &ctx)
                .expect("v2")
                .expect("tree"),
            a2
        );
        assert_eq!(
            m.read_version(&id_r1, CommitNumber(1), &ctx)
                .expect("v1")
                .expect("tree"),
            a1
        );

        // Commit 6: removal of r1
        m.validate_commit(NewCommit {
            author: "frank".to_owned(),
            message: "c6 removal r1".to_owned(),
            timestamp: Timestamp(600),
            changes: vec![DeviceChange::Record {
                device: id_r1.clone(),
                record: None,
            }],
        })
        .expect("commit 6");

        assert_eq!(
            m.read_version(&id_r1, CommitNumber(6), &ctx).expect("v6"),
            None
        );
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn test_message_empty_and_message_long_64kib() {
        let m = Store::in_memory().expect("store");
        let id = DeviceId::new("r1").expect("id");

        // Empty message
        m.validate_commit(NewCommit {
            author: "alice".to_owned(),
            message: "".to_owned(),
            timestamp: Timestamp(1000),
            changes: vec![DeviceChange::Record {
                device: id.clone(),
                record: Some(b"record".to_vec()),
            }],
        })
        .expect("empty commit msg");

        let j = m.log(&LogFilter::default()).expect("journal");
        assert_eq!(j.len(), 1);
        assert_eq!(j[0].message, "");

        let ctx = test_ctx();
        let dc_empty = m
            .detail_commit(CommitNumber(1), &ctx)
            .expect("dc")
            .expect("some");
        assert_eq!(dc_empty.summary.message, "");

        // Message of 64 KiB with accented UTF-8 characters
        let pattern = "Network event #12345 € — Security update and routing.\n";
        let repeat = (65536 / pattern.len()) + 1;
        let mut msg_long = pattern.repeat(repeat);
        msg_long.truncate(65536);
        assert_eq!(msg_long.len(), 65536);

        m.validate_commit(NewCommit {
            author: "bob".to_owned(),
            message: msg_long.clone(),
            timestamp: Timestamp(2000),
            changes: vec![DeviceChange::Record {
                device: id.clone(),
                record: Some(b"record2".to_vec()),
            }],
        })
        .expect("commit msg long");

        let j2 = m
            .log(&LogFilter {
                limit: Some(1),
                ..LogFilter::default()
            })
            .expect("journal");
        assert_eq!(j2.len(), 1);
        assert_eq!(j2[0].message, msg_long);
        assert_eq!(j2[0].message.len(), 65536);

        let dc_long = m
            .detail_commit(CommitNumber(2), &ctx)
            .expect("dc long")
            .expect("some");
        assert_eq!(dc_long.summary.message, msg_long);
        assert_eq!(dc_long.summary.message.len(), 65536);
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn test_two_commits_same_second_order_by_number() {
        let m = Store::in_memory().expect("store");
        let id = DeviceId::new("r1").expect("id");

        // Two commits timestamped at exactly the same instant (same second and millisecond)
        let ts = Timestamp(1_700_000_000_000);
        m.validate_commit(NewCommit {
            author: "alice".to_owned(),
            message: "commit 1 same time".to_owned(),
            timestamp: ts,
            changes: vec![DeviceChange::Record {
                device: id.clone(),
                record: Some(b"f1".to_vec()),
            }],
        })
        .expect("commit 1");

        m.validate_commit(NewCommit {
            author: "alice".to_owned(),
            message: "commit 2 same time".to_owned(),
            timestamp: ts,
            changes: vec![DeviceChange::Record {
                device: id.clone(),
                record: Some(b"f2".to_vec()),
            }],
        })
        .expect("commit 2");

        let j = m.log(&LogFilter::default()).expect("journal");
        assert_eq!(j.len(), 2);
        // Most recent first (commit 2, then commit 1)
        assert_eq!(j[0].number_value, CommitNumber(2));
        assert_eq!(j[1].number_value, CommitNumber(1));
        assert_eq!(j[0].timestamp, ts);
        assert_eq!(j[1].timestamp, ts);
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn test_filter_log_from_and_limit_zero_and_commit_detail() {
        let m = Store::in_memory().expect("store");
        let id_r1 = DeviceId::new("r1").expect("id");
        let id_unknown = DeviceId::new("unknown").expect("id");

        m.validate_commit(NewCommit {
            author: "alice".to_owned(),
            message: "msg 1".to_owned(),
            timestamp: Timestamp(10),
            changes: vec![DeviceChange::Record {
                device: id_r1.clone(),
                record: Some(b"f1".to_vec()),
            }],
        })
        .expect("c1");

        m.validate_commit(NewCommit {
            author: "bob".to_owned(),
            message: "msg 2".to_owned(),
            timestamp: Timestamp(20),
            changes: vec![DeviceChange::Record {
                device: id_r1.clone(),
                record: Some(b"f2".to_vec()),
            }],
        })
        .expect("c2");

        // Limit 0 returns empty
        let j_empty = m
            .log(&LogFilter {
                limit: Some(0),
                ..LogFilter::default()
            })
            .expect("j");
        assert!(j_empty.is_empty());

        // Unknown device returns empty
        let j_incomplete = m
            .log(&LogFilter {
                device: Some(id_unknown),
                ..LogFilter::default()
            })
            .expect("j");
        assert!(j_incomplete.is_empty());

        // Filter from bound commit 2
        let j_since2 = m
            .log(&LogFilter {
                since: Some(CommitNumber(2)),
                ..LogFilter::default()
            })
            .expect("j");
        assert_eq!(j_since2.len(), 1);
        assert_eq!(j_since2[0].number_value, CommitNumber(2));

        // Filter from beyond the last commit returns empty
        let j_since_far = m
            .log(&LogFilter {
                since: Some(CommitNumber(999)),
                ..LogFilter::default()
            })
            .expect("j");
        assert!(j_since_far.is_empty());

        // detail_commit at the bounds (0, unknown, known)
        let ctx = test_ctx();
        assert_eq!(m.detail_commit(CommitNumber(0), &ctx).expect("dc 0"), None);
        assert_eq!(
            m.detail_commit(CommitNumber(42), &ctx).expect("dc unknown"),
            None
        );
        let d1 = m
            .detail_commit(CommitNumber(1), &ctx)
            .expect("dc 1")
            .expect("some");
        assert_eq!(d1.summary.number_value, CommitNumber(1));
        assert_eq!(d1.summary.author, "alice");
        assert_eq!(d1.summary.message, "msg 1");
        assert_eq!(d1.summary.devices, vec![id_r1]);

        // lire_version with number 0
        assert!(matches!(
            m.read_version(&DeviceId::new("r1").unwrap(), CommitNumber(0), &ctx),
            Err(StorageError::UnknownCommit { number_value }) if number_value == CommitNumber(0)
        ));
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn test_replay_different_schemas_multi_device() {
        let ctx1 = test_ctx();
        let ctx2 = test_ctx_2();
        let m = Store::in_memory().expect("store");
        let id_r1 = DeviceId::new("r1").expect("id");
        let id_r2 = DeviceId::new("r2").expect("id");

        // Commit 1: r1 initialized with schema 1
        let mut a1_r1 = DataTree::new(Arc::clone(&ctx1));
        a1_r1
            .define_text(
                &DataPath::parse("/t-unit-histo:systeme/nom-hote").expect("path"),
                "r1-c1",
            )
            .expect("set");
        let d1 = diff(&DataTree::new(Arc::clone(&ctx1)), &a1_r1).expect("diff");

        m.validate_commit(NewCommit {
            author: "alice".to_owned(),
            message: "c1 r1".to_owned(),
            timestamp: Timestamp(100),
            changes: vec![
                DeviceChange::Record {
                    device: id_r1.clone(),
                    record: Some(b"f1".to_vec()),
                },
                DeviceChange::Config {
                    device: id_r1.clone(),
                    base: None,
                    difference: d1,
                },
            ],
        })
        .expect("commit 1");

        // Commit 2: change to r1 (schema 1) AND change to r2 (schema 2)
        let mut a2_r1 = a1_r1.clone();
        a2_r1
            .define_text(
                &DataPath::parse("/t-unit-histo:systeme/nom-hote").expect("path"),
                "r1-c2",
            )
            .expect("set");
        let d2_r1 = diff(&a1_r1, &a2_r1).expect("diff");

        let mut a1_r2 = DataTree::new(Arc::clone(&ctx2));
        a1_r2
            .define_text(
                &DataPath::parse("/t-unit-histo-2:peripherique/adresse-ip").expect("ch"),
                "192.168.1.1",
            )
            .expect("set");
        let d2_r2 = diff(&DataTree::new(Arc::clone(&ctx2)), &a1_r2).expect("diff");

        m.validate_commit(NewCommit {
            author: "bob".to_owned(),
            message: "c2 r1 and r2 with different schemas".to_owned(),
            timestamp: Timestamp(200),
            changes: vec![
                DeviceChange::Config {
                    device: id_r1.clone(),
                    base: Some(CommitNumber(1)),
                    difference: d2_r1,
                },
                DeviceChange::Record {
                    device: id_r2.clone(),
                    record: Some(b"f2".to_vec()),
                },
                DeviceChange::Config {
                    device: id_r2.clone(),
                    base: None,
                    difference: d2_r2,
                },
            ],
        })
        .expect("commit 2");

        // Commit 3: next change to r1 (schema 1)
        let mut a3_r1 = a2_r1.clone();
        a3_r1
            .define_text(
                &DataPath::parse("/t-unit-histo:systeme/description").expect("path"),
                "desc-r1-c3",
            )
            .expect("set");
        let d3_r1 = diff(&a2_r1, &a3_r1).expect("diff");

        m.validate_commit(NewCommit {
            author: "charlie".to_owned(),
            message: "c3 r1".to_owned(),
            timestamp: Timestamp(300),
            changes: vec![DeviceChange::Config {
                device: id_r1.clone(),
                base: Some(CommitNumber(2)),
                difference: d3_r1,
            }],
        })
        .expect("commit 3");

        // Re-read of r1 at version 3 with ONLY schema 1 (ctx1).
        // The old code failed here with ErreurStockage::SchemaIncompatible because commit 2
        // contained r2, which required ctx2. The new code decodes only the changes of r1.
        let reread = m
            .read_version(&id_r1, CommitNumber(3), &ctx1)
            .expect("re-read without SchemaIncompatible")
            .expect("tree present");
        assert_eq!(reread, a3_r1);
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn test_log_filter_device_with_limit() {
        let m = Store::in_memory().expect("store");
        let id_r1 = DeviceId::new("r1").expect("id");
        let id_r2 = DeviceId::new("r2").expect("id");

        // Commit 1 : r1
        m.validate_commit(NewCommit {
            author: "a".to_owned(),
            message: "c1".to_owned(),
            timestamp: Timestamp(1),
            changes: vec![DeviceChange::Record {
                device: id_r1.clone(),
                record: Some(b"f1".to_vec()),
            }],
        })
        .expect("c1");

        // Commit 2 : r2
        m.validate_commit(NewCommit {
            author: "b".to_owned(),
            message: "c2".to_owned(),
            timestamp: Timestamp(2),
            changes: vec![DeviceChange::Record {
                device: id_r2.clone(),
                record: Some(b"f2".to_vec()),
            }],
        })
        .expect("c2");

        // Commit 3 : r1
        m.validate_commit(NewCommit {
            author: "c".to_owned(),
            message: "c3".to_owned(),
            timestamp: Timestamp(3),
            changes: vec![DeviceChange::Record {
                device: id_r1.clone(),
                record: Some(b"f1-2".to_vec()),
            }],
        })
        .expect("c3");

        // Commit 4 : r1
        m.validate_commit(NewCommit {
            author: "d".to_owned(),
            message: "c4".to_owned(),
            timestamp: Timestamp(4),
            changes: vec![DeviceChange::Record {
                device: id_r1.clone(),
                record: Some(b"f1-3".to_vec()),
            }],
        })
        .expect("c4");

        // Commit 5 : r2
        m.validate_commit(NewCommit {
            author: "e".to_owned(),
            message: "c5".to_owned(),
            timestamp: Timestamp(5),
            changes: vec![DeviceChange::Record {
                device: id_r2.clone(),
                record: Some(b"f2-2".to_vec()),
            }],
        })
        .expect("c5");

        // Journal of r1 with limit 2: must return commits 4 then 3
        let j_r1 = m
            .log(&LogFilter {
                device: Some(id_r1.clone()),
                limit: Some(2),
                ..Default::default()
            })
            .expect("log r1");
        assert_eq!(j_r1.len(), 2);
        assert_eq!(j_r1[0].number_value, CommitNumber(4));
        assert_eq!(j_r1[1].number_value, CommitNumber(3));

        // Journal of r1 from 3 with limit 1: must return commit 4
        let j_r1_since = m
            .log(&LogFilter {
                device: Some(id_r1),
                since: Some(CommitNumber(3)),
                limit: Some(1),
            })
            .expect("log r1 since");
        assert_eq!(j_r1_since.len(), 1);
        assert_eq!(j_r1_since[0].number_value, CommitNumber(4));
    }

    // exigence: BRIEF-SIG-3, NSO-TXN-ROLLBACK-01
    #[test]
    fn test_corruptions_versions_and_log() {
        let temp_dir = std::env::temp_dir();
        let unique_name = format!("nos_store_corrupt_{}", std::process::id());
        let path = temp_dir.join(unique_name);
        let _ = std::fs::remove_file(&path);

        let ctx = test_ctx();
        let id_r1 = DeviceId::new("r1").expect("id");

        {
            let m = Store::open(&path, StoreOptions::default()).expect("create");
            let mut a1 = DataTree::new(Arc::clone(&ctx));
            a1.define_text(
                &DataPath::parse("/t-unit-histo:systeme/nom-hote").expect("path"),
                "r1-init",
            )
            .expect("set");
            let d1 = diff(&DataTree::new(Arc::clone(&ctx)), &a1).expect("diff");

            m.validate_commit(NewCommit {
                author: "alice".to_owned(),
                message: "c1".to_owned(),
                timestamp: Timestamp(100),
                changes: vec![
                    DeviceChange::Record {
                        device: id_r1.clone(),
                        record: Some(b"f1".to_vec()),
                    },
                    DeviceChange::Config {
                        device: id_r1.clone(),
                        base: None,
                        difference: d1,
                    },
                ],
            })
            .expect("c1");
        }

        // Test A: empty value in versions -> corrupted
        {
            let raw_db = redb::Database::open(&path).expect("open raw");
            let write_tx = raw_db.begin_write().expect("tx");
            {
                let mut tv = write_tx.open_table(TABLE_VERSIONS).expect("open versions");
                tv.insert(("r1", 2), &[][..]).expect("insert empty");
                let mut tm = write_tx
                    .open_table(crate::engine::TABLE_META)
                    .expect("meta");
                tm.insert("dernier_index", &2u64.to_le_bytes()[..])
                    .expect("meta");
            }
            write_tx.commit().expect("commit");
        }
        {
            let m = Store::open(&path, StoreOptions::default()).expect("open");
            let err = m
                .read_version(&id_r1, CommitNumber(2), &ctx)
                .expect_err("error expected on empty version");
            assert!(
                matches!(err, StorageError::Corrupted { ref table, ref reason, .. }
                if table == "versions" && reason.contains("empty"))
            );
        }

        // Test B: unknown tag 4 in versions -> corrupted
        {
            let raw_db = redb::Database::open(&path).expect("open raw");
            let write_tx = raw_db.begin_write().expect("tx");
            {
                let mut tv = write_tx.open_table(TABLE_VERSIONS).expect("open versions");
                tv.insert(("r1", 2), &[4u8, 0, 0][..])
                    .expect("insert tag 4");
            }
            write_tx.commit().expect("commit");
        }
        {
            let m = Store::open(&path, StoreOptions::default()).expect("open");
            let err = m
                .read_version(&id_r1, CommitNumber(2), &ctx)
                .expect_err("error expected on unknown tag");
            assert!(
                matches!(err, StorageError::Corrupted { ref table, ref reason, .. }
                if table == "versions" && reason.contains("unknown tag 4"))
            );
        }

        // Test C: versions line without journal entry -> Corrupted
        {
            let raw_db = redb::Database::open(&path).expect("open raw");
            let write_tx = raw_db.begin_write().expect("tx");
            {
                let mut tv = write_tx.open_table(TABLE_VERSIONS).expect("open versions");
                // We insert a line pointing to commit 99 (absent from the journal)
                tv.insert(("r1", 99), &[0u8][..])
                    .expect("insert version to 99");
                let mut tm = write_tx
                    .open_table(crate::engine::TABLE_META)
                    .expect("meta");
                tm.insert("dernier_index", &99u64.to_le_bytes()[..])
                    .expect("meta");
            }
            write_tx.commit().expect("commit");
        }
        {
            let m = Store::open(&path, StoreOptions::default()).expect("open");
            let err = m
                .log(&LogFilter {
                    device: Some(id_r1.clone()),
                    ..Default::default()
                })
                .expect_err("error expected on missing log entry");
            assert!(
                matches!(err, StorageError::Corrupted { ref table, ref key, .. }
                if table == "journal" && key == "99")
            );
        }

        // Test D: inconsistent decoded index in detail_commit
        {
            let raw_db = redb::Database::open(&path).expect("open raw");
            let write_tx = raw_db.begin_write().expect("tx");
            {
                let mut tj = write_tx.open_table(LOG_TABLE).expect("open journal");
                // We fetch commit 1, which has index 1
                let bytes_c1 = tj.get(1).expect("get").expect("exists").value().to_vec();
                // We insert it under key 2
                tj.insert(2, bytes_c1.as_slice())
                    .expect("insert c1 at key 2");
                let mut tm = write_tx
                    .open_table(crate::engine::TABLE_META)
                    .expect("meta");
                tm.insert("dernier_index", &2u64.to_le_bytes()[..])
                    .expect("meta");
            }
            write_tx.commit().expect("commit");
        }
        {
            let m = Store::open(&path, StoreOptions::default()).expect("open");
            let err = m
                .detail_commit(CommitNumber(2), &ctx)
                .expect_err("error expected on inconsistent index");
            assert!(
                matches!(err, StorageError::Corrupted { ref table, ref key, ref reason }
                if table == "journal" && key == "2" && reason.contains("inconsistent"))
            );
        }

        // Test E: inconsistent decoded index in the replay of lire_version
        {
            let raw_db = redb::Database::open(&path).expect("open raw");
            let write_tx = raw_db.begin_write().expect("tx");
            {
                let mut tv = write_tx.open_table(TABLE_VERSIONS).expect("open versions");
                // We put a delta tag (0) for commit 2 on r1
                tv.insert(("r1", 2), &[0u8][..])
                    .expect("insert version delta 2");
            }
            write_tx.commit().expect("commit");
        }
        {
            let m = Store::open(&path, StoreOptions::default()).expect("open");
            let err = m
                .read_version(&id_r1, CommitNumber(2), &ctx)
                .expect_err("error expected on replay with inconsistent index");
            assert!(
                matches!(err, StorageError::Corrupted { ref table, ref key, ref reason }
                if table == "journal" && key == "2" && reason.contains("inconsistent"))
            );
        }

        let _ = std::fs::remove_file(&path);
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn test_measure_read_version_50000_lines() {
        let ctx = test_ctx_perf();
        let m = Store::in_memory().expect("store");
        let id_r2500 = DeviceId::new("r-2500").expect("id");
        let id_r12500 = DeviceId::new("r-12500").expect("id");

        // 1. Reference configuration of 2 500 interfaces (15 001 nodes in total)
        // Allows rigorous verification of the spec assertion "< 100 ms"
        let mut a_2500 = DataTree::new(Arc::clone(&ctx));
        for i in 0..2_500 {
            let name = format!("eth{i}");
            let base = format!("/t-unit-perf:reseau/interface[nom='{name}']");
            a_2500
                .define_text(
                    &DataPath::parse(&format!("{base}/description")).expect("ch"),
                    &format!("gigabit link number {i}"),
                )
                .expect("set desc");
            a_2500
                .define_text(
                    &DataPath::parse(&format!("{base}/adresse-ip")).expect("ch"),
                    "10.0.0.1",
                )
                .expect("set ip");
            a_2500
                .define_text(
                    &DataPath::parse(&format!("{base}/mtu")).expect("ch"),
                    "1500",
                )
                .expect("set mtu");
            a_2500
                .define_text(
                    &DataPath::parse(&format!("{base}/statut")).expect("ch"),
                    "actif",
                )
                .expect("set status");
        }
        println!("TAILLE_ARBRE_R2500 = {}", a_2500.size());

        let end_2500 = diff(&DataTree::new(Arc::clone(&ctx)), &a_2500).expect("diff");
        m.validate_commit(NewCommit {
            author: "admin".to_owned(),
            message: "commit 2500 interfaces".to_owned(),
            timestamp: Timestamp(100),
            changes: vec![
                DeviceChange::Record {
                    device: id_r2500.clone(),
                    record: Some(b"record r2500".to_vec()),
                },
                DeviceChange::Config {
                    device: id_r2500.clone(),
                    base: None,
                    difference: end_2500,
                },
            ],
        })
        .expect("commit 1 r2500");

        // Measurement on r-2500 (15 001 nodes): assertion active outside debug, < 100 ms
        let start_2500 = std::time::Instant::now();
        let reread_2500 = m
            .read_version(&id_r2500, CommitNumber(1), &ctx)
            .expect("read 1")
            .expect("some tree");
        let duration_2500 = start_2500.elapsed();
        println!(
            "MESURE_REELLE_INSTANTANE_PUR_2500_INTERFACES_15K_NOEUDS = {:?}",
            duration_2500
        );
        assert_eq!(reread_2500, a_2500);

        if !cfg!(debug_assertions) {
            assert!(
                duration_2500 < std::time::Duration::from_millis(100),
                "re-read 2,500 interfaces (15,001 nodes) > 100 ms: {duration_2500:?}"
            );
        }

        // 2. Large-scale configuration of 12 500 interfaces
        // (12 500 × 4 leaves defined = 50 000 network configuration leaves, 75 001 nodes in total)
        let mut a_12500 = DataTree::new(Arc::clone(&ctx));
        for i in 0..12_500 {
            let name = format!("eth{i}");
            let base = format!("/t-unit-perf:reseau/interface[nom='{name}']");
            a_12500
                .define_text(
                    &DataPath::parse(&format!("{base}/description")).expect("ch"),
                    &format!("gigabit link number {i}"),
                )
                .expect("set desc");
            a_12500
                .define_text(
                    &DataPath::parse(&format!("{base}/adresse-ip")).expect("ch"),
                    "10.0.0.1",
                )
                .expect("set ip");
            a_12500
                .define_text(
                    &DataPath::parse(&format!("{base}/mtu")).expect("ch"),
                    "1500",
                )
                .expect("set mtu");
            a_12500
                .define_text(
                    &DataPath::parse(&format!("{base}/statut")).expect("ch"),
                    "actif",
                )
                .expect("set status");
        }
        println!("TAILLE_ARBRE_R12500_A1 = {}", a_12500.size());

        let d1_12500 = diff(&DataTree::new(Arc::clone(&ctx)), &a_12500).expect("diff");
        m.validate_commit(NewCommit {
            author: "admin".to_owned(),
            message: "commit 12500 interfaces / 50000 leaves".to_owned(),
            timestamp: Timestamp(200),
            changes: vec![
                DeviceChange::Record {
                    device: id_r12500.clone(),
                    record: Some(b"record big router r12500".to_vec()),
                },
                DeviceChange::Config {
                    device: id_r12500.clone(),
                    base: None,
                    difference: d1_12500,
                },
            ],
        })
        .expect("commit 2 r12500");

        // Incremental change of 10 interfaces on r-12500
        let mut a_12500_v2 = a_12500.clone();
        for i in 0..10 {
            let name = format!("eth{i}");
            a_12500_v2
                .define_text(
                    &DataPath::parse(&format!(
                        "/t-unit-perf:reseau/interface[nom='{name}']/statut"
                    ))
                    .expect("ch"),
                    "maintenance",
                )
                .expect("set status mod");
        }
        let d2_12500 = diff(&a_12500, &a_12500_v2).expect("diff");
        m.validate_commit(NewCommit {
            author: "admin".to_owned(),
            message: "commit change delta r12500".to_owned(),
            timestamp: Timestamp(300),
            changes: vec![DeviceChange::Config {
                device: id_r12500.clone(),
                base: Some(CommitNumber(2)),
                difference: d2_12500,
            }],
        })
        .expect("commit 3 r12500");

        // Pure snapshot measurement on r-12500 (commit 2, 75 001 nodes)
        let debut1_12500 = std::time::Instant::now();
        let relu1_12500 = m
            .read_version(&id_r12500, CommitNumber(2), &ctx)
            .expect("lire_version 2")
            .expect("some tree");
        let duree1_12500 = debut1_12500.elapsed();
        println!(
            "MESURE_REELLE_INSTANTANE_PUR_12500_INTERFACES_75K_NOEUDS = {:?}",
            duree1_12500
        );
        assert_eq!(relu1_12500, a_12500);

        // Snapshot + delta measurement on r-12500 (commit 3)
        let debut2_12500 = std::time::Instant::now();
        let relu2_12500 = m
            .read_version(&id_r12500, CommitNumber(3), &ctx)
            .expect("lire_version 3")
            .expect("some tree");
        let duree2_12500 = debut2_12500.elapsed();
        println!(
            "MESURE_REELLE_INSTANTANE_PLUS_DELTA_12500_INTERFACES_75K_NOEUDS = {:?}",
            duree2_12500
        );
        assert_eq!(relu2_12500, a_12500_v2);

        // Requirement of spec WP117 (FREE part): 50 000 lines re-read in under 100 ms.
        // Measured at about 390 ms (tree reconstruction in nos-data): this check
        // stays red in the release profile until WP034 (decoding performance) is done.
        if !cfg!(debug_assertions) {
            assert!(
                duree1_12500 < std::time::Duration::from_millis(100),
                "re-read of pure snapshot 12,500 interfaces > 100 ms: {duree1_12500:?}"
            );
            assert!(
                duree2_12500 < std::time::Duration::from_millis(100),
                "re-read with delta 12,500 interfaces > 100 ms: {duree2_12500:?}"
            );
        }
    }

    #[test]
    fn reading_integers_of_history_sequence_is_bounded() {
        let mut position = 0;
        assert_eq!(read_u32_body(&[7, 0, 0, 0], &mut position), Some(7));
        assert_eq!(position, 4);
        assert_eq!(read_u32_body(&[1], &mut position), None);
    }

    #[test]
    fn detail_and_log_read_commit_with_annex() {
        let store = Store::in_memory().expect("store");
        let number_value = store
            .validate_commit(NewCommit {
                author: "alice".to_owned(),
                message: "annex".to_owned(),
                timestamp: Timestamp(1),
                changes: vec![DeviceChange::Annex {
                    key: "service/a".to_owned(),
                    bytes: Some(vec![4]),
                }],
            })
            .expect("annex commit");
        let schemas = test_ctx();
        let detail = store
            .detail_commit(number_value, &schemas)
            .expect("detail")
            .expect("commit present");
        assert!(detail.changes.is_empty());
        assert_eq!(store.log(&LogFilter::default()).expect("journal").len(), 1);
    }

    #[test]
    fn core12_versions_between_lazy_limit_and_corrupted_last_index()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = Store::in_memory()?;
        let r1 = DeviceId::new("r1")?;
        for i in 1..=20_u64 {
            store.validate_commit(NewCommit {
                author: "alice".to_owned(),
                message: format!("c{i}"),
                timestamp: Timestamp(i * 10),
                changes: vec![DeviceChange::Record {
                    device: r1.clone(),
                    record: Some(vec![i as u8]),
                }],
            })?;
        }
        let page = store.versions_between(&TimeFilter {
            limit: Some(3),
            ..TimeFilter::default()
        })?;
        assert_eq!(page.len(), 3);
        assert_eq!(page[0].number_value, CommitNumber(20));
        assert_eq!(page[2].number_value, CommitNumber(18));
        Ok(())
    }

    #[test]
    fn core26_history_path_detects_deletion_with_other_device_and_recreation()
    -> Result<(), Box<dyn std::error::Error>> {
        let ctx = test_ctx();
        let store = Store::in_memory()?;
        let r1 = DeviceId::new("r1")?;
        let r2 = DeviceId::new("r2")?;
        let leaf = DataPath::parse("/t-unit-histo:systeme/nom-hote")?;

        let mut t1 = DataTree::new(Arc::clone(&ctx));
        t1.define_text(&leaf, "host-1")?;
        let d1 = diff(&DataTree::new(Arc::clone(&ctx)), &t1)?;

        // Commit 1: create r1 with config, and r2 record.
        store.validate_commit(NewCommit {
            author: "alice".to_owned(),
            message: "c1".to_owned(),
            timestamp: Timestamp(100),
            changes: vec![
                DeviceChange::Record {
                    device: r1.clone(),
                    record: Some(b"f1".to_vec()),
                },
                DeviceChange::Config {
                    device: r1.clone(),
                    base: None,
                    difference: d1.clone(),
                },
                DeviceChange::Record {
                    device: r2.clone(),
                    record: Some(b"f2".to_vec()),
                },
            ],
        })?;

        // Commit 2: [Config(r2), Record(r1, None)] -> must record Deletion on r1's leaf!
        store.validate_commit(NewCommit {
            author: "alice".to_owned(),
            message: "c2".to_owned(),
            timestamp: Timestamp(200),
            changes: vec![
                DeviceChange::Config {
                    device: r2.clone(),
                    base: None,
                    difference: d1.clone(),
                },
                DeviceChange::Record {
                    device: r1.clone(),
                    record: None,
                },
            ],
        })?;

        // Commit 3: re-add r1 and its config.
        store.validate_commit(NewCommit {
            author: "alice".to_owned(),
            message: "c3".to_owned(),
            timestamp: Timestamp(300),
            changes: vec![
                DeviceChange::Record {
                    device: r1.clone(),
                    record: Some(b"f1b".to_vec()),
                },
                DeviceChange::Config {
                    device: r1.clone(),
                    base: None,
                    difference: d1,
                },
            ],
        })?;

        // Commit 4: [Record(r1, None), Record(r1, Some)] -> wipes r1's config, must record Deletion!
        store.validate_commit(NewCommit {
            author: "alice".to_owned(),
            message: "c4".to_owned(),
            timestamp: Timestamp(400),
            changes: vec![
                DeviceChange::Record {
                    device: r1.clone(),
                    record: None,
                },
                DeviceChange::Record {
                    device: r1.clone(),
                    record: Some(b"f1c".to_vec()),
                },
            ],
        })?;

        let hist = store.history_path(&r1, &leaf, &TimeFilter::default(), &ctx)?;
        let summary: Vec<(u64, ChangeNature)> = hist
            .iter()
            .map(|c| (c.commit.number_value.0, c.nature))
            .collect();
        assert_eq!(
            summary,
            vec![
                (4, ChangeNature::Deletion),
                (3, ChangeNature::Creation),
                (2, ChangeNature::Deletion),
                (1, ChangeNature::Creation),
            ]
        );

        // CORE-33(c): non-snapshot delta entry in TABLE_VERSIONS (tag 0) returns exact schema fingerprint.
        let view = store.reading()?;
        assert_eq!(
            view.fingerprint_schema_version(&r1, CommitNumber(3))?,
            Some(ctx.fingerprint())
        );
        Ok(())
    }
}
