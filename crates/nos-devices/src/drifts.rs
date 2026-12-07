//! Drift detection between the kept copy and the device (contract WP105, J1).
//!
//! Equivalent of `check-sync` (in sync or not, `NSO-DEVICE-CHECKSYNC-03`) and of `compare-config`
//! (the detail of each difference, `NSO-DEVICE-COMPARE-01`, `NSO-DEVICE-COMPARE-02`): both
//! use the **same function** ([`verify_drifts`]); the caller (the CLI) chooses the display.
//! J1 rereads the whole device config; incremental reading (fingerprints, change
//! counters) is reserved for J2 and J8.
//!
//! ## States
//!
//! | [`SyncState`] | Meaning | NSO equivalent |
//! |---|---|---|
//! | `InPhase` | the difference is empty | `in-sync` |
//! | `Drift` | the difference is not empty | `out-of-sync` |
//! | `NeverSynced` | no kept copy: the device is declared but no `sync-from` has succeeded (`NSO-DEVICE-CHECKSYNC-04`) | `unknown` |
//!
//! `error` of NSO is a [`DeviceError`] (device unreachable, unreadable reply…): we
//! **never** return `InPhase` when the device did not answer. `locked` and `unsupported` do not
//! exist in J1. `NeverSynced` is a **state** (`Ok`), not an error; the difference is then empty
//! (not a "full drift") and the device is not contacted.
//!
//! ## Default values (`NSO-DEVICE-DEFAUTS-02` to `NSO-DEVICE-DEFAUTS-04`)
//!
//! Before comparing, [`compare`] brings both sides to the same form according to the effective mode
//! (`EffectiveSettings::defaults_mode`, which comes from the profile or the device's `with-defaults`):
//!
//! | Mode | Normalization | Reason |
//! |---|---|---|
//! | `Reduce` (`trim`) | `reduced_form` on both sides | a leaf equal to its default counts as absent (`RFC6243-2.2-MUST-1`, `RFC6243-2.2.1-MUST-1`, `RFC6243-3.2-MUST-1`) |
//! | `ReportAll` (`report-all`) | `reduced_form` on both sides | the default shown by the device is accepted (`RFC6243-2.1.1-MUST-1`, `RFC6243-3.1-MUST-1`) |
//! | `ReportAllBrands` (`report-all-tagged`) | `reduced_form` on both sides | same |
//! | `Explicit` (`explicit`) | `explicit_form` on both sides | presence counts (`RFC6243-2.3-MUST-1`, `RFC6243-2.3.1-MUST-1`) |
//!
//! `reduced_form` or `explicit_form` is **always** called before `diff` (reminder of the contract
//! `nos-data`: `diff` counts nodes marked as ordinary nodes). Lists
//! `ordered-by system` are sorted by `nos-data` (their order does not count, `RFC7950-7.7.7.1-SHOULD-1`);
//! the order of a `ordered-by user` list counts and yields a `Moved` change
//! (`RFC7950-7.8.5-MUST-1`).
//!
//! ## Direction and order
//!
//! The difference goes from the **kept copy to the device**: `Created` = present on the device
//! only (line `+`), `Deleted` = present in the copy only (line `-`), `ModifiedValue`
//! (`-` old copy value then `+` device value), `Moved` (different order).
//! The direction is that of `compare-config`: a `+` line exists on the device and is missing in
//! the tool (`NSO-DEVICE-COMPARE-02`). One change per path (granularity of `nos-data`).
//!
//! ## Performance (`BRIEF-PERF-1`)
//!
//! `compare` is the function measured by `benches/drifts.rs` (WP122). For `n` nodes on the copy side and
//! `m` on the device side: two normalizations in `O(n + m)` (one copy of each tree) then `diff` in
//! `O(n log n)` (`ordered-by user` list: see `nos-data`). Peak memory: the two trees
//! normalized in addition to the two originals. **Shortcut allowed** (WP122, identical output): in
//! modes other than `Explicit`, if `kept == read_data` (semantic equality of `nos-data`, `O(n)` without
//! allocation; it ignores the marks and normalization does not depend on them), the difference is
//! empty without normalizing. It is **forbidden** in `Explicit` mode, where a mark changes the result.
//!
//! ```no_run
//! use nos_devices::drifts::{verify_drifts, SyncState};
//!
//! # async fn example<C: nos_connect::netconf_client::Connector>(
//! #     connector: &C, eq: nos_devices::inventory::Device,
//! #     schema: std::sync::Arc<nos_yang::context::YangContext>, store: nos_store::engine::Store,
//! # ) -> Result<(), nos_devices::errors::DeviceError> {
//! let report = verify_drifts(connector, &eq, None, &schema, &store).await?;
//! if report.state == SyncState::Drift {
//!     print!("{}", report.text());
//! }
//! # Ok(()) }
//! ```

use std::sync::Arc;

use nos_connect::netconf_client::{Connector, DeviceSession};
use nos_connect::profile::EffectiveSettings;
use nos_data::defaults::{DefaultMode, explicit_form, reduced_form};
use nos_data::diff::{Change, ChangeKind, Difference, diff};
use nos_data::errors::DataError;
use nos_data::path::{DataPath, Predicate};
use nos_data::tree::{DataTree, NodeView, Position, Subtree};
use nos_data::value::DataValue;
use nos_store::engine::{CommitNumber, ConfigStored, DeviceId, Store};
use nos_yang::context::YangContext;
use nos_yang::schema::NodeKind;

use crate::errors::DeviceError;
use crate::identifiers::MasterKey;
use crate::inventory::{Device, Inventory};
use crate::sync::read_device_config;

/// Sync state of a device (see the module table).
///
/// ```
/// use nos_devices::drifts::SyncState;
///
/// assert_eq!(SyncState::InPhase.nso_label(), "in-sync");
/// assert_eq!(SyncState::Drift.nso_label(), "out-of-sync");
/// assert_eq!(SyncState::NeverSynced.nso_label(), "unknown");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SyncState {
    /// The kept copy and the device are equal after normalization.
    InPhase,
    /// At least one difference.
    Drift,
    /// No kept copy.
    NeverSynced,
}

impl SyncState {
    /// Value of `check-sync` of NSO (`NSO-DEVICE-CHECKSYNC-03`): `in-sync`, `out-of-sync`,
    /// `unknown`.
    ///
    /// ```
    /// assert_eq!(nos_devices::drifts::SyncState::Drift.nso_label(), "out-of-sync");
    /// ```
    pub fn nso_label(&self) -> &'static str {
        match self {
            SyncState::InPhase => "in-sync",
            SyncState::Drift => "out-of-sync",
            SyncState::NeverSynced => "unknown",
        }
    }
}

/// Result of [`verify_drifts`].
///
/// Invariants: `state == InPhase` if and only if `difference.is_empty()` and a copy exists;
/// `NeverSynced` implies `difference` empty and `version_reference == None`.
///
/// ```no_run
/// # fn example(report: nos_devices::drifts::DriftReport) {
/// for c in report.sorted_changes() {
///     println!("{}", c.path);
/// }
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct DriftReport {
    /// In sync, drift, or never synchronized.
    pub state: SyncState,
    /// From the kept copy to the device, after normalization of defaults (order of `diff`).
    pub difference: Difference,
    /// Version of the kept copy used as reference (`ConfigStored::version`), read before the
    /// device read; `None` if never synchronized.
    pub version_reference: Option<CommitNumber>,
}

impl DriftReport {
    /// `true` if `state == InPhase`.
    ///
    /// ```no_run
    /// # fn example(report: nos_devices::drifts::DriftReport) {
    /// assert!(report.in_phase() == report.difference.is_empty());
    /// # }
    /// ```
    pub fn in_phase(&self) -> bool {
        self.state == SyncState::InPhase
    }

    /// The changes sorted by path (`DataPath::cmp`, stable order: two runs on the
    /// same inputs give the same list). Each path appears only once.
    ///
    /// ```no_run
    /// # fn example(report: &nos_devices::drifts::DriftReport) {
    /// let sorted_entries = report.sorted_changes();
    /// assert!(sorted_entries.windows(2).all(|w| w[0].path < w[1].path));
    /// # }
    /// ```
    pub fn sorted_changes(&self) -> Vec<&Change> {
        let mut list: Vec<&Change> = self.difference.changes().iter().collect();
        list.sort_by(|a, b| a.path.cmp(&b.path));
        list
    }

    /// Text in the style of `compare-config`: **empty** when there is no difference
    /// (`NSO-DEVICE-COMPARE-01`). Otherwise, for each change in the order of
    /// [`sorted_changes`](DriftReport::sorted_changes), lines ending with `\n`:
    ///
    /// - `ModifiedValue`: `- <path> = <former>` then `+ <path> = <new_value>` (values in
    ///   canonical form, `DataValue::canonical_form`);
    /// - `Created`: one `+ <path> = <value>` line per leaf and per leaf-list entry
    ///   of the created subtree, in tree order; a node without a leaf (container with
    ///   `presence`): `+ <path>`;
    /// - `Deleted`: same rule with `-`;
    /// - `Moved`: `> <path> : <prior> -> <after>` where the position is written `first`, `last`,
    ///   `prior <entry>` or `after <entry>` (`<entry>`: the predicate as in a path, for
    ///   example `[id='3']`).
    ///
    /// `+`: present on the device only; `-`: present in the kept copy only
    /// (`NSO-DEVICE-COMPARE-02`). A path is written as `DataPath::to_string`. No header,
    /// no color.
    ///
    /// ```no_run
    /// # fn example(report: &nos_devices::drifts::DriftReport) {
    /// // Example of output purpose item description modified:
    /// // - /example-conf:conf/description = former
    /// // + /example-conf:conf/description = new_value
    /// print!("{}", report.text());
    /// # }
    /// ```
    pub fn text(&self) -> String {
        if self.difference.is_empty() {
            return String::new();
        }
        let mut res = String::new();
        for c in self.sorted_changes() {
            match &c.kind {
                ChangeKind::ModifiedValue { prior, after } => {
                    let cur_path = c.path.to_string();
                    let v_before = prior.canonical_form();
                    let v_after = after.canonical_form();
                    res.push_str("- ");
                    res.push_str(&cur_path);
                    res.push_str(" = ");
                    res.push_str(&v_before);
                    res.push('\n');
                    res.push_str("+ ");
                    res.push_str(&cur_path);
                    res.push_str(" = ");
                    res.push_str(&v_after);
                    res.push('\n');
                }
                ChangeKind::Created { content, .. } => {
                    write_sub_tree(&mut res, "+", &c.path, content);
                }
                ChangeKind::Deleted { old, .. } => {
                    write_sub_tree(&mut res, "-", &c.path, old);
                }
                ChangeKind::Moved { prior, after } => {
                    let cur_path = c.path.to_string();
                    let pos_before = format_position(prior);
                    let pos_after = format_position(after);
                    res.push_str("> ");
                    res.push_str(&cur_path);
                    res.push_str(" : ");
                    res.push_str(&pos_before);
                    res.push_str(" -> ");
                    res.push_str(&pos_after);
                    res.push('\n');
                }
            }
        }
        res
    }
}

/// Writes the value of a predicate according to the RFC/YANG XPath syntax.
fn format_literal(output: &mut String, val: &str) {
    if val.contains('\'') {
        output.push('"');
        for c in val.chars() {
            if c == '\\' || c == '"' {
                output.push('\\');
            }
            output.push(c);
        }
        output.push('"');
    } else {
        output.push('\'');
        output.push_str(val);
        output.push('\'');
    }
}

/// Produces the predicate in text format as in a path (`[k='v']` or `[.='v']`).
fn format_predicate(pred: &Predicate) -> String {
    let mut s = String::new();
    match pred {
        Predicate::NoneValue => {}
        Predicate::DataValue(v) => {
            s.push_str("[.=");
            format_literal(&mut s, v);
            s.push(']');
        }
        Predicate::Keys(keys) => {
            for (name, val) in keys {
                s.push('[');
                s.push_str(name);
                s.push('=');
                format_literal(&mut s, val);
                s.push(']');
            }
        }
    }
    s
}

/// Formats a user-ordered list position for diff display.
fn format_position(pos: &Position) -> String {
    match pos {
        Position::First => "first".to_owned(),
        Position::Last => "last".to_owned(),
        Position::Before(pred) => format!("before {}", format_predicate(pred)),
        Position::After(pred) => format!("after {}", format_predicate(pred)),
    }
}

/// Recursively walks a subtree in tree order to extract all its leaves.
fn collect_leaves_sub_tree<'a>(view: NodeView<'a>, leaves: &mut Vec<(DataPath, &'a DataValue)>) {
    match view.schema().kind() {
        NodeKind::Leaf | NodeKind::LeavesList => {
            if let Some(val) = view.value() {
                leaves.push((view.path(), val));
            }
        }
        _ => {
            for child in view.children() {
                collect_leaves_sub_tree(child, leaves);
            }
        }
    }
}

/// Emits the text lines corresponding to a created or deleted subtree.
fn write_sub_tree(output: &mut String, signed: &str, root_path: &DataPath, sub_tree: &Subtree) {
    let mut leaves = Vec::new();
    collect_leaves_sub_tree(sub_tree.view(), &mut leaves);
    if leaves.is_empty() {
        output.push_str(signed);
        output.push(' ');
        output.push_str(&root_path.to_string());
        output.push('\n');
    } else {
        for (path, value) in leaves {
            let val = value.canonical_form();
            output.push_str(signed);
            output.push(' ');
            output.push_str(&path.to_string());
            output.push_str(" = ");
            output.push_str(&val);
            output.push('\n');
        }
    }
}

/// Compares the kept copy and the config read from the device: **pure function** (no
/// I/O, no state). Normalizes according to `mode` (module table) then computes
/// `diff(kept, read_data)`: from the copy to the device. Complexity and allowed shortcut: see
/// "Performance" in the module documentation.
///
/// # Errors
///
/// `DataError::SchemaDifferent { expected: fingerprint of kept, found: fingerprint of read_data }`
/// if the two trees do not have the same schema fingerprint (checked before any work). The function
/// does not know the device: it returns the error of `nos-data` as is; `verify_drifts`
/// files it under [`DeviceError::Data`].
///
/// ```no_run
/// # use nos_data::{tree::DataTree, defaults::DefaultMode};
/// # fn example(kept: &DataTree, read_data: &DataTree) -> Result<(), nos_data::errors::DataError> {
/// let d = nos_devices::drifts::compare(kept, read_data, DefaultMode::Reduce)?;
/// println!("{}", d.is_empty());
/// # Ok(()) }
/// ```
pub fn compare(
    kept: &DataTree,
    read_data: &DataTree,
    mode: DefaultMode,
) -> Result<Difference, DataError> {
    if kept.fingerprint_schema() != read_data.fingerprint_schema() {
        return Err(DataError::SchemaDifferent {
            expected: kept.fingerprint_schema(),
            found: read_data.fingerprint_schema(),
        });
    }

    if mode != DefaultMode::Explicit && kept == read_data {
        return Ok(Difference::empty(Arc::clone(kept.schema())));
    }

    let (norm_gardee, norm_lue) = match mode {
        DefaultMode::Explicit => (explicit_form(kept), explicit_form(read_data)),
        DefaultMode::Reduce | DefaultMode::ReportAll | DefaultMode::ReportAllBrands => {
            (reduced_form(kept), reduced_form(read_data))
        }
    };

    diff(&norm_gardee, &norm_lue)
}

/// Checks the drift on an already open session. **Modifies nothing**: neither the copy nor the history
/// (the store is only read through a snapshot). Sequence:
///
/// 1. record absent → [`DeviceError::UnknownDevice`] (no connection used);
/// 2. copy absent → `Ok(DriftReport { state: NeverSynced, difference: empty, version_reference: None })`,
///    without reading the device;
/// 3. settings: those of the session (`session.settings()`) take precedence; `settings` is used if the session
///    has none (`warn` without content if they differ); neither: [`DeviceError::IncompatibleProfile`];
/// 4. [`crate::sync::read_device_config`] (profile roots only:
///    a change outside these roots is not a drift);
/// 5. [`compare`] with `settings.defaults_mode`; `InPhase` if the difference is empty, otherwise `Drift`.
///
/// The copy is read (steps 1 and 2, a single snapshot) **before** reading the device; the
/// version read is `version_reference`. A concurrent synchronization between the two is not
/// detected in J1.
///
/// # Errors
///
/// Those of `read_device_config`; [`DeviceError::Storage`] (including `SchemaIncompatible`);
/// [`DeviceError::Data`] (`SchemaDifferent`). Never `InPhase` on error.
///
/// ```no_run
/// # use std::sync::Arc;
/// # use nos_connect::netconf_client::DeviceSession;
/// # use nos_devices::inventory::Device;
/// # use nos_store::engine::Store;
/// # use nos_yang::context::YangContext;
/// # async fn example<S: DeviceSession>(session: &mut S, eq: Device, schema: Arc<YangContext>, store: Store)
/// #     -> Result<(), nos_devices::errors::DeviceError> {
/// let report = nos_devices::drifts::verify_drifts_on_session(session, &eq, None, &schema, &store).await?;
/// println!("{}", report.state.nso_label());
/// # Ok(()) }
/// ```
/// Loads the device's reference copy in a single read snapshot of the store.
///
/// Returns `Ok(None)` if the device is in the inventory but has never been synchronized.
/// Returns `Err(DeviceError::UnknownDevice)` if the record is absent.
fn load_reference_copy(
    store: &Store,
    id: &DeviceId,
    schema: &Arc<YangContext>,
) -> Result<Option<ConfigStored>, DeviceError> {
    let view = store.reading().map_err(|e| DeviceError::Storage {
        device: id.clone(),
        source: e,
    })?;
    let record = view.read_record(id).map_err(|e| DeviceError::Storage {
        device: id.clone(),
        source: e,
    })?;
    if record.is_none() {
        return Err(DeviceError::UnknownDevice { id: id.clone() });
    }
    view.read_config(id, schema)
        .map_err(|e| DeviceError::Storage {
            device: id.clone(),
            source: e,
        })
}

/// Runs drift detection from a kept copy already read in the initial snapshot.
async fn verify_drifts_with_copy<S: DeviceSession>(
    session: &mut S,
    eq: &Device,
    settings: Option<&EffectiveSettings>,
    schema: &Arc<YangContext>,
    copy: ConfigStored,
) -> Result<DriftReport, DeviceError> {
    // 3. Determination of effective settings
    let session_settings = session.settings().cloned();
    let effectives = match (&session_settings, settings) {
        (Some(s), Some(arg)) => {
            if s != arg {
                tracing::warn!(
                    device = %eq.id,
                    "the effective settings of the session differ from the argument"
                );
            }
            s.clone()
        }
        (Some(s), None) => s.clone(),
        (None, Some(arg)) => (*arg).clone(),
        (None, None) => {
            return Err(DeviceError::IncompatibleProfile {
                device: eq.id.clone(),
                reason: "no settings available for this device".to_owned(),
            });
        }
    };

    // 4. Reading the device config
    let tree_read = read_device_config(&eq.id, session, &effectives, schema).await?;

    // 5. Comparison of configurations
    let difference = compare(&copy.tree, &tree_read, effectives.defaults_mode).map_err(|e| {
        DeviceError::Data {
            device: eq.id.clone(),
            source: e,
        }
    })?;

    let state = if difference.is_empty() {
        SyncState::InPhase
    } else {
        SyncState::Drift
    };

    Ok(DriftReport {
        state,
        difference,
        version_reference: Some(copy.version),
    })
}

/// Checks the drift on an already open session. **Modifies nothing**: neither the copy nor the history
/// (the store is only read through a snapshot). Sequence:
///
/// 1. record absent → [`DeviceError::UnknownDevice`] (no connection used);
/// 2. copy absent → `Ok(DriftReport { state: NeverSynced, difference: empty, version_reference: None })`,
///    without reading the device;
/// 3. settings: those of the session (`session.settings()`) take precedence; `settings` is used if the session
///    has none (`warn` without content if they differ); neither: [`DeviceError::IncompatibleProfile`];
/// 4. [`crate::sync::read_device_config`] (profile roots only:
///    a change outside these roots is not a drift);
/// 5. [`compare`] with `settings.defaults_mode`; `InPhase` if the difference is empty, otherwise `Drift`.
///
/// The copy is read (steps 1 and 2, a single snapshot) **before** reading the device; the
/// version read is `version_reference`. A concurrent synchronization between the two is not
/// detected in J1.
///
/// # Errors
///
/// Those of `read_device_config`; [`DeviceError::Storage`] (including `SchemaIncompatible`);
/// [`DeviceError::Data`] (`SchemaDifferent`). Never `InPhase` on error.
///
/// ```no_run
/// # use std::sync::Arc;
/// # use nos_connect::netconf_client::DeviceSession;
/// # use nos_devices::inventory::Device;
/// # use nos_store::engine::Store;
/// # use nos_yang::context::YangContext;
/// # async fn example<S: DeviceSession>(session: &mut S, eq: Device, schema: Arc<YangContext>, store: Store)
/// #     -> Result<(), nos_devices::errors::DeviceError> {
/// let report = nos_devices::drifts::verify_drifts_on_session(session, &eq, None, &schema, &store).await?;
/// println!("{}", report.state.nso_label());
/// # Ok(()) }
/// ```
pub async fn verify_drifts_on_session<S: DeviceSession>(
    session: &mut S,
    eq: &Device,
    settings: Option<&EffectiveSettings>,
    schema: &Arc<YangContext>,
    store: &Store,
) -> Result<DriftReport, DeviceError> {
    let copy = match load_reference_copy(store, &eq.id, schema)? {
        Some(c) => c,
        None => {
            return Ok(DriftReport {
                state: SyncState::NeverSynced,
                difference: Difference::empty(Arc::clone(schema)),
                version_reference: None,
            });
        }
    };

    verify_drifts_with_copy(session, eq, settings, schema, copy).await
}

/// Checks the drift of a device (`check-sync` and `compare-config`, `NSO-DEVICE-CHECKSYNC-06`:
/// the device is designated by its name). Same steps as
/// [`verify_drifts_on_session`], with the connection opened **after** steps 1 and 2
/// (no connection for `UnknownDevice` or `NeverSynced`), then closing the session
/// (a close error is logged at `warn`, never returned).
///
/// # Errors
///
/// Those of `verify_drifts_on_session`, plus [`DeviceError::AbsentCredentials`] and
/// [`DeviceError::Connection`] (device unreachable: typed error that names the device).
///
/// ```no_run
/// # use std::sync::Arc;
/// # use nos_connect::netconf_client::Connector;
/// # use nos_devices::inventory::Device;
/// # use nos_store::engine::Store;
/// # use nos_yang::context::YangContext;
/// # async fn example<C: Connector>(connector: &C, eq: Device, schema: Arc<YangContext>, store: Store)
/// #     -> Result<(), nos_devices::errors::DeviceError> {
/// let report = nos_devices::drifts::verify_drifts(connector, &eq, None, &schema, &store).await?;
/// println!("{}", report.in_phase());
/// # Ok(()) }
/// ```
pub async fn verify_drifts<C: Connector>(
    connector: &C,
    eq: &Device,
    settings: Option<&EffectiveSettings>,
    schema: &Arc<YangContext>,
    store: &Store,
) -> Result<DriftReport, DeviceError> {
    verify_drifts_with_key(connector, eq, settings, schema, store, None).await
}

/// Like [], with the master key needed to read **encrypted** credentials
/// (: environment credentials only).
///
/// # Errors
///
/// Those of []; encrypted credentials with  answer
/// [].
pub async fn verify_drifts_with_key<C: Connector>(
    connector: &C,
    eq: &Device,
    settings: Option<&EffectiveSettings>,
    schema: &Arc<YangContext>,
    store: &Store,
    key: Option<&MasterKey>,
) -> Result<DriftReport, DeviceError> {
    verify_drifts_with_key_and_user(connector, eq, settings, schema, store, key, None).await
}

/// Checks the drift of `eq` while resolving any `authgroup` `umap` override for
/// `northbound_user` (falling back to `default-map` when `northbound_user` has no override).
pub async fn verify_drifts_with_key_and_user<C: Connector>(
    connector: &C,
    eq: &Device,
    settings: Option<&EffectiveSettings>,
    schema: &Arc<YangContext>,
    store: &Store,
    key: Option<&MasterKey>,
    northbound_user: Option<&str>,
) -> Result<DriftReport, DeviceError> {
    // 1 and 2. Record and copy read in a single snapshot before the connection
    let copy = match load_reference_copy(store, &eq.id, schema)? {
        Some(c) => c,
        None => {
            return Ok(DriftReport {
                state: SyncState::NeverSynced,
                difference: Difference::empty(Arc::clone(schema)),
                version_reference: None,
            });
        }
    };

    let target = Inventory::on(store).resolve_ssh_target(eq, key, northbound_user)?;
    let mut session = connector
        .open(&target, None)
        .await
        .map_err(|e| DeviceError::from_connection(eq.id.clone(), e))?;

    let outcome = verify_drifts_with_copy(&mut session, eq, settings, schema, copy).await;

    if let Err(e) = session.close().await {
        tracing::warn!(
            device = %eq.id,
            error = %e,
            "failed to close the session after drift verification"
        );
    }

    outcome
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use nos_connect::errors::ConnectionError;
    use nos_connect::netconf_client::{
        Capabilities, Connector, DeviceSession, Filter, OptionsEdition,
    };
    use nos_connect::netconf_transport::SshTarget;
    use nos_connect::profile::EffectiveSettings;
    use nos_data::defaults::DefaultMode;
    use nos_data::diff::diff;
    use nos_data::merge::{DefaultOperation, Deletion};
    use nos_data::path::{DataPath, Predicate};
    use nos_data::tree::{DataTree, IdDatastore, Position};
    use nos_data::value::DataValue;
    use nos_store::engine::{CommitNumber, Store, Timestamp};
    use nos_yang::context::{ContextBuilder, FormatSource, YangContext};

    use super::*;
    use crate::errors::DeviceError;
    use crate::inventory::{CredentialsSource, Device, Inventory};

    const YANG_TEST: &str = r#"module test-ecarts {
  yang-version 1.1;
  namespace "urn:test:ecarts";
  prefix te;

  container params {
    leaf mtu { type uint16; default 1500; }
    leaf nom { type string; }
  }

  container conteneur-presence {
    presence "activated";
    leaf niveau { type uint8; }
  }

  list interface {
    key "nom";
    leaf nom { type string; }
    leaf debit { type uint32; default 1000; }
  }

  list regle {
    key "seq";
    ordered-by user;
    leaf seq { type uint32; }
    leaf action { type string; }
  }

  choice type-ip {
    default ipv4;
    case ipv4 {
      leaf adresse-v4 { type string; default "0.0.0.0"; }
    }
    case ipv6 {
      leaf adresse-v6 { type string; }
    }
  }
}
"#;

    fn context() -> Arc<YangContext> {
        let builder = ContextBuilder::new()
            .add_module_text(YANG_TEST, FormatSource::Yang)
            .expect("valid YANG syntax");
        Arc::new(builder.compile().expect("compilation"))
    }

    struct SessionMock {
        config_response: Vec<u8>,
        settings: Option<EffectiveSettings>,
        capabilities: Capabilities,
        closing_ok: bool,
    }

    impl SessionMock {
        fn new(config_response: Vec<u8>) -> Self {
            Self {
                config_response,
                settings: None,
                capabilities: Capabilities::default(),
                closing_ok: true,
            }
        }
    }

    impl DeviceSession for SessionMock {
        fn capabilities(&self) -> &Capabilities {
            &self.capabilities
        }

        fn is_usable(&self) -> bool {
            true
        }

        fn settings(&self) -> Option<&EffectiveSettings> {
            self.settings.as_ref()
        }

        async fn read_config(
            &mut self,
            _source: IdDatastore,
            _filter: Option<&Filter>,
        ) -> Result<Vec<u8>, ConnectionError> {
            Ok(self.config_response.clone())
        }

        async fn read_state(
            &mut self,
            _filter: Option<&Filter>,
        ) -> Result<Vec<u8>, ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }

        async fn obtain_schema(
            &mut self,
            _module: &str,
            _revision: Option<&str>,
            _format: &str,
        ) -> Result<String, ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }

        async fn edit(
            &mut self,
            _target: IdDatastore,
            _content: &[u8],
            _options: &OptionsEdition,
        ) -> Result<(), ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }

        async fn acquire_lock(&mut self, _datastore: IdDatastore) -> Result<(), ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }

        async fn unlock(&mut self, _datastore: IdDatastore) -> Result<(), ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }

        async fn validate(&mut self, _datastore: IdDatastore) -> Result<(), ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }

        async fn validate_candidate(&mut self) -> Result<(), ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }

        async fn abandon(&mut self) -> Result<(), ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }

        async fn close(self) -> Result<(), ConnectionError> {
            if self.closing_ok {
                Ok(())
            } else {
                Err(ConnectionError::ClosedSession)
            }
        }
    }

    struct MockConnector {
        session: std::sync::Mutex<Option<SessionMock>>,
        open_error: bool,
    }

    impl Connector for MockConnector {
        type Session = SessionMock;

        async fn open(
            &self,
            _target: &SshTarget,
            _cancellations: Option<Arc<dyn nos_connect::netconf_client::ExchangeObserver>>,
        ) -> Result<Self::Session, ConnectionError> {
            if self.open_error {
                return Err(ConnectionError::Network {
                    host: "127.0.0.1:830".to_owned(),
                    message: "refused".to_owned(),
                });
            }
            self.session
                .lock()
                .unwrap()
                .take()
                .ok_or_else(|| ConnectionError::Network {
                    host: "127.0.0.1:830".to_owned(),
                    message: "no session".to_owned(),
                })
        }
    }

    fn test_settings() -> EffectiveSettings {
        EffectiveSettings {
            target: IdDatastore::Running,
            acquire_lock: false,
            validate: false,
            deletion: Deletion::Delete,
            default_operation: DefaultOperation::Merge,
            defaults_mode: DefaultMode::Reduce,
            read_filters: vec!["<params xmlns=\"urn:test:ecarts\"/>".to_owned()],
            strict_read_schema: false,
        }
    }

    // exigence: NSO-DEVICE-DEFAUTS-03
    // exigence: RFC6243-2.2-MUST-1
    // exigence: RFC6243-2.3-MUST-1
    #[test]
    fn normalization_default_container_without_presence() {
        let ctx = context();
        let mut a = DataTree::new(Arc::clone(&ctx));
        let child_name = DataPath::parse("/test-ecarts:params/nom").expect("path");
        a.define_leaf(&child_name, DataValue::Chain("router".to_owned()))
            .expect("definition");
        let child_mtu = DataPath::parse("/test-ecarts:params/mtu").expect("path");
        a.define_leaf(&child_mtu, DataValue::Uint16(1500))
            .expect("definition");

        let mut b = DataTree::new(Arc::clone(&ctx));
        b.define_leaf(&child_name, DataValue::Chain("router".to_owned()))
            .expect("definition");

        // In Reduce mode: the leaf at its default value counts as absent
        let diff_reduce = compare(&a, &b, DefaultMode::Reduce).expect("compare");
        assert!(diff_reduce.is_empty());

        // In Explicit mode: presence counts
        let diff_explicit = compare(&a, &b, DefaultMode::Explicit).expect("compare");
        assert_eq!(diff_explicit.changes().len(), 1);
        assert_eq!(diff_explicit.changes()[0].path, child_mtu);
    }

    // exigence: NSO-DEVICE-DEFAUTS-03
    // exigence: RFC6243-2.2-MUST-1
    // exigence: RFC6243-2.3-MUST-1
    #[test]
    fn normalization_default_list_entry() {
        let ctx = context();
        let mut a = DataTree::new(Arc::clone(&ctx));
        let child_throughput =
            DataPath::parse("/test-ecarts:interface[nom='eth0']/debit").expect("path");
        a.define_leaf(&child_throughput, DataValue::Uint32(1000))
            .expect("definition");

        let mut b = DataTree::new(Arc::clone(&ctx));
        let child_name = DataPath::parse("/test-ecarts:interface[nom='eth0']/nom").expect("path");
        b.define_leaf(&child_name, DataValue::Chain("eth0".to_owned()))
            .expect("definition");

        // In Reduce mode: debit = 1000 is removed, only the key remains on both sides -> in sync
        let diff_reduce = compare(&a, &b, DefaultMode::Reduce).expect("compare");
        assert!(diff_reduce.is_empty());

        // In Explicit mode: debit = 1000 is present in a, absent from b -> drift
        let diff_explicit = compare(&a, &b, DefaultMode::Explicit).expect("compare");
        assert_eq!(diff_explicit.changes().len(), 1);
        assert_eq!(diff_explicit.changes()[0].path, child_throughput);
    }

    // exigence: NSO-DEVICE-DEFAUTS-03
    // exigence: RFC6243-2.2-MUST-1
    // exigence: RFC6243-2.3-MUST-1
    #[test]
    fn normalization_default_choice_default_case() {
        let ctx = context();
        let mut a = DataTree::new(Arc::clone(&ctx));
        let child_v4 = DataPath::parse("/test-ecarts:adresse-v4").expect("path");
        a.define_leaf(&child_v4, DataValue::Chain("0.0.0.0".to_owned()))
            .expect("definition");

        let b = DataTree::new(Arc::clone(&ctx));

        // In Reduce mode: the default-case leaf equal to its default is removed
        let diff_reduce = compare(&a, &b, DefaultMode::Reduce).expect("compare");
        assert!(diff_reduce.is_empty());

        // In Explicit mode: present in a, absent from b
        let diff_explicit = compare(&a, &b, DefaultMode::Explicit).expect("compare");
        assert_eq!(diff_explicit.changes().len(), 1);
        assert_eq!(diff_explicit.changes()[0].path, child_v4);
    }

    // exigence: NSO-DEVICE-COMPARE-02
    #[test]
    fn format_text_readable_paths_with_keys() {
        let ctx = context();
        let mut a = DataTree::new(Arc::clone(&ctx));
        let mut b = DataTree::new(Arc::clone(&ctx));

        let child_name = DataPath::parse("/test-ecarts:params/nom").expect("path");
        a.define_leaf(&child_name, DataValue::Chain("old".to_owned()))
            .expect("definition");
        b.define_leaf(&child_name, DataValue::Chain("new".to_owned()))
            .expect("definition");

        let d = diff(&a, &b).expect("diff");
        let report = DriftReport {
            state: SyncState::Drift,
            difference: d,
            version_reference: Some(CommitNumber(1)),
        };

        assert_eq!(
            report.text(),
            "- /test-ecarts:params/nom = old\n+ /test-ecarts:params/nom = new\n"
        );
    }

    // exigence: NSO-DEVICE-COMPARE-02
    #[test]
    fn format_text_subtree_created_and_deleted() {
        let ctx = context();
        let a = DataTree::new(Arc::clone(&ctx));
        let mut b = DataTree::new(Arc::clone(&ctx));

        let child_throughput =
            DataPath::parse("/test-ecarts:interface[nom='eth0']/debit").expect("path");
        b.define_leaf(&child_throughput, DataValue::Uint32(500))
            .expect("definition");

        let drift_created = diff(&a, &b).expect("diff");
        let report_created = DriftReport {
            state: SyncState::Drift,
            difference: drift_created,
            version_reference: None,
        };
        assert_eq!(
            report_created.text(),
            "+ /test-ecarts:interface[nom='eth0']/nom = eth0\n+ /test-ecarts:interface[nom='eth0']/debit = 500\n"
        );

        let drift_deleted = diff(&b, &a).expect("diff");
        let report_deleted = DriftReport {
            state: SyncState::Drift,
            difference: drift_deleted,
            version_reference: None,
        };
        assert_eq!(
            report_deleted.text(),
            "- /test-ecarts:interface[nom='eth0']/nom = eth0\n- /test-ecarts:interface[nom='eth0']/debit = 500\n"
        );
    }

    // exigence: NSO-DEVICE-COMPARE-02
    #[test]
    fn format_text_container_presence_empty() {
        let ctx = context();
        let a = DataTree::new(Arc::clone(&ctx));
        let mut b = DataTree::new(Arc::clone(&ctx));

        let child_content = DataPath::parse("/test-ecarts:conteneur-presence").expect("path");
        b.create(&child_content).expect("presence");

        let d = diff(&a, &b).expect("diff");
        let report = DriftReport {
            state: SyncState::Drift,
            difference: d,
            version_reference: None,
        };
        assert_eq!(report.text(), "+ /test-ecarts:conteneur-presence\n");
    }

    // exigence: NSO-DEVICE-COMPARE-02
    #[test]
    fn format_text_move_position() {
        let pos1 = Position::First;
        let pos2 = Position::Last;
        let pos3 = Position::Before(Predicate::Keys(vec![("id".to_owned(), "1".to_owned())]));
        let pos4 = Position::After(Predicate::DataValue("val".to_owned()));
        let pos5 = Position::Before(Predicate::Keys(vec![("k".to_owned(), "a'b".to_owned())]));

        assert_eq!(format_position(&pos1), "first");
        assert_eq!(format_position(&pos2), "last");
        assert_eq!(format_position(&pos3), "before [id='1']");
        assert_eq!(format_position(&pos4), "after [.='val']");
        assert_eq!(format_position(&pos5), "before [k=\"a'b\"]");
    }

    // Internal unit test: nos-data contract of comparison between identical schemas only.
    // exigence: BRIEF-TEST-1
    #[test]
    fn compare_schemas_different() {
        let ctx1 = context();
        let yang2 = r#"module test-autre { yang-version 1.1; namespace "urn:autre"; prefix ta; container c { leaf x { type string; } } }"#;
        let constructeur2 = ContextBuilder::new()
            .add_module_text(yang2, FormatSource::Yang)
            .expect("syntax");
        let ctx2 = Arc::new(constructeur2.compile().expect("compilation"));

        let a = DataTree::new(ctx1);
        let b = DataTree::new(ctx2);

        let res = compare(&a, &b, DefaultMode::Reduce);
        assert!(matches!(res, Err(DataError::SchemaDifferent { .. })));
    }

    // exigence: NSO-DEVICE-CHECKSYNC-06
    #[tokio::test]
    async fn verify_drifts_on_unknown_session() {
        let store = Store::in_memory().expect("store");
        let ctx = context();
        let mut session = SessionMock::new(Vec::new());
        let eq = Device::new(
            "r1",
            "127.0.0.1",
            "profil-test",
            CredentialsSource::Environment {
                user: "U".to_owned(),
                password: "P".to_owned(),
            },
            "SHA256:abc",
        )
        .expect("device");

        let res = verify_drifts_on_session(&mut session, &eq, None, &ctx, &store).await;
        assert!(matches!(res, Err(DeviceError::UnknownDevice { .. })));
    }

    // exigence: NSO-DEVICE-CHECKSYNC-04
    #[tokio::test]
    async fn verify_drifts_on_session_never_synced() {
        let store = Store::in_memory().expect("store");
        let ctx = context();
        let mut session = SessionMock::new(Vec::new());
        let eq = Device::new(
            "r1",
            "127.0.0.1",
            "profil-test",
            CredentialsSource::Environment {
                user: "U".to_owned(),
                password: "P".to_owned(),
            },
            "SHA256:abc",
        )
        .expect("device");

        Inventory::on(&store)
            .add(
                eq.clone(),
                &["profil-test".to_owned()],
                "alice",
                Timestamp(100),
            )
            .expect("add");

        let report = verify_drifts_on_session(&mut session, &eq, None, &ctx, &store)
            .await
            .expect("success");
        assert_eq!(report.state, SyncState::NeverSynced);
        assert!(report.difference.is_empty());
        assert!(report.version_reference.is_none());
    }

    // exigence: NSO-DEVICE-CHECKSYNC-03
    #[tokio::test]
    async fn verify_drifts_on_session_without_settings() {
        let store = Store::in_memory().expect("store");
        let ctx = context();
        let mut session = SessionMock::new(Vec::new());
        let eq = Device::new(
            "r1",
            "127.0.0.1",
            "profil-test",
            CredentialsSource::Environment {
                user: "U".to_owned(),
                password: "P".to_owned(),
            },
            "SHA256:abc",
        )
        .expect("device");

        Inventory::on(&store)
            .add(
                eq.clone(),
                &["profil-test".to_owned()],
                "alice",
                Timestamp(100),
            )
            .expect("add");

        let tree = DataTree::new(Arc::clone(&ctx));
        let diff_empty = diff(&tree, &tree).expect("diff");
        let mut tx = store.writing().expect("tx");
        tx.add(nos_store::engine::DeviceChange::Config {
            device: eq.id.clone(),
            base: None,
            difference: diff_empty,
        })
        .expect("config");
        tx.validate("alice".to_owned(), "sync".to_owned(), Timestamp(101))
            .expect("commit");

        // session.settings() is None and the settings argument is None -> IncompatibleProfile
        let res = verify_drifts_on_session(&mut session, &eq, None, &ctx, &store).await;
        assert!(matches!(res, Err(DeviceError::IncompatibleProfile { .. })));
    }

    // Internal unit test: session settings take precedence when arguments disagree.
    // exigence: BRIEF-TEST-1
    #[tokio::test]
    async fn verify_drifts_on_session_different_settings_session_priority() {
        let store = Store::in_memory().expect("store");
        let ctx = context();
        let reglages1 = test_settings();
        let mut reglages2 = test_settings();
        reglages2.validate = true;

        let mut session = SessionMock::new(b"<params xmlns=\"urn:test:ecarts\"/>".to_vec());
        session.settings = Some(reglages1.clone());

        let eq = Device::new(
            "r1",
            "127.0.0.1",
            "profil-test",
            CredentialsSource::Environment {
                user: "U".to_owned(),
                password: "P".to_owned(),
            },
            "SHA256:abc",
        )
        .expect("device");

        Inventory::on(&store)
            .add(
                eq.clone(),
                &["profil-test".to_owned()],
                "alice",
                Timestamp(100),
            )
            .expect("add");

        let tree = DataTree::new(Arc::clone(&ctx));
        let diff_empty = diff(&tree, &tree).expect("diff");
        let mut tx = store.writing().expect("tx");
        tx.add(nos_store::engine::DeviceChange::Config {
            device: eq.id.clone(),
            base: None,
            difference: diff_empty,
        })
        .expect("config");
        tx.validate("alice".to_owned(), "sync".to_owned(), Timestamp(101))
            .expect("commit");

        let report = verify_drifts_on_session(&mut session, &eq, Some(&reglages2), &ctx, &store)
            .await
            .expect("success");
        assert_eq!(report.state, SyncState::InPhase);
    }

    // Internal unit test: non-regression robustness on session close.
    // exigence: BRIEF-TEST-1
    #[tokio::test]
    async fn verify_drifts_connector_close_error_does_not_block() {
        let store = Store::in_memory().expect("store");
        let ctx = context();
        let settings = test_settings();

        let eq = Device::new(
            "r1",
            "127.0.0.1",
            "profil-test",
            CredentialsSource::Environment {
                user: "USER".to_owned(),
                password: "USER".to_owned(),
            },
            "SHA256:abc",
        )
        .expect("device");

        Inventory::on(&store)
            .add(
                eq.clone(),
                &["profil-test".to_owned()],
                "alice",
                Timestamp(100),
            )
            .expect("add");

        let tree = DataTree::new(Arc::clone(&ctx));
        let diff_empty = diff(&tree, &tree).expect("diff");
        let mut tx = store.writing().expect("tx");
        tx.add(nos_store::engine::DeviceChange::Config {
            device: eq.id.clone(),
            base: None,
            difference: diff_empty,
        })
        .expect("config");
        tx.validate("alice".to_owned(), "sync".to_owned(), Timestamp(101))
            .expect("commit");

        let session = SessionMock {
            config_response: b"<params xmlns=\"urn:test:ecarts\"/>".to_vec(),
            settings: Some(settings.clone()),
            capabilities: Capabilities::default(),
            closing_ok: false, // Close failure
        };
        let connector = MockConnector {
            session: std::sync::Mutex::new(Some(session)),
            open_error: false,
        };

        let report = verify_drifts(&connector, &eq, Some(&settings), &ctx, &store)
            .await
            .expect("success despite close failure");
        assert_eq!(report.state, SyncState::InPhase);
    }

    struct SessionWithHook {
        config_response: Vec<u8>,
        settings: Option<EffectiveSettings>,
        capabilities: Capabilities,
        action_read: Option<Box<dyn FnOnce() + Send>>,
    }

    impl DeviceSession for SessionWithHook {
        fn capabilities(&self) -> &Capabilities {
            &self.capabilities
        }

        fn is_usable(&self) -> bool {
            true
        }

        fn settings(&self) -> Option<&EffectiveSettings> {
            self.settings.as_ref()
        }

        async fn read_config(
            &mut self,
            _source: IdDatastore,
            _filter: Option<&Filter>,
        ) -> Result<Vec<u8>, ConnectionError> {
            if let Some(action) = self.action_read.take() {
                action();
            }
            Ok(self.config_response.clone())
        }

        async fn read_state(
            &mut self,
            _filter: Option<&Filter>,
        ) -> Result<Vec<u8>, ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }

        async fn obtain_schema(
            &mut self,
            _module: &str,
            _revision: Option<&str>,
            _format: &str,
        ) -> Result<String, ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }

        async fn edit(
            &mut self,
            _target: IdDatastore,
            _content: &[u8],
            _options: &OptionsEdition,
        ) -> Result<(), ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }

        async fn acquire_lock(&mut self, _datastore: IdDatastore) -> Result<(), ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }

        async fn unlock(&mut self, _datastore: IdDatastore) -> Result<(), ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }

        async fn validate(&mut self, _datastore: IdDatastore) -> Result<(), ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }

        async fn validate_candidate(&mut self) -> Result<(), ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }

        async fn abandon(&mut self) -> Result<(), ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }

        async fn close(self) -> Result<(), ConnectionError> {
            Ok(())
        }
    }

    // exigence: NSO-DEVICE-CHECKSYNC-03
    #[tokio::test]
    async fn verify_drifts_unique_snapshot_version_rendered_equal_compared() {
        let store = Arc::new(Store::in_memory().expect("store"));
        let ctx = context();
        let settings = test_settings();

        let eq = Device::new(
            "r1",
            "127.0.0.1",
            "profil-test",
            CredentialsSource::Environment {
                user: "USER".to_owned(),
                password: "USER".to_owned(),
            },
            "SHA256:abc",
        )
        .expect("device");

        Inventory::on(&store)
            .add(
                eq.clone(),
                &["profil-test".to_owned()],
                "alice",
                Timestamp(100),
            )
            .expect("add");

        // Commit 1 (version 1): initial configuration with name = "initial"
        let child_name = DataPath::parse("/test-ecarts:params/nom").expect("path");
        let mut tree_v1 = DataTree::new(Arc::clone(&ctx));
        tree_v1
            .define_leaf(&child_name, DataValue::Chain("initial".to_owned()))
            .expect("leaf");

        let diff_v1 = diff(&DataTree::new(Arc::clone(&ctx)), &tree_v1).expect("diff");
        let mut tx1 = store.writing().expect("tx1");
        tx1.add(nos_store::engine::DeviceChange::Config {
            device: eq.id.clone(),
            base: None,
            difference: diff_v1,
        })
        .expect("config");
        let commit1 = tx1
            .validate(
                "alice".to_owned(),
                "initial commit".to_owned(),
                Timestamp(101),
            )
            .expect("commit 1");

        // While the device is being read, a concurrent commit (commit 2) modifies the config in the store
        let store_clone = Arc::clone(&store);
        let dev_id_clone = eq.id.clone();
        let ctx_clone = Arc::clone(&ctx);
        let commit1_number = commit1;

        let mut session = SessionWithHook {
            config_response: b"<params xmlns=\"urn:test:ecarts\"><nom>initial</nom></params>"
                .to_vec(),
            settings: Some(settings.clone()),
            capabilities: Capabilities::default(),
            action_read: Some(Box::new(move || {
                let mut tree_v2 = DataTree::new(Arc::clone(&ctx_clone));
                let child_name_concurrent =
                    DataPath::parse("/test-ecarts:params/nom").expect("path");
                tree_v2
                    .define_leaf(
                        &child_name_concurrent,
                        DataValue::Chain("concurrent".to_owned()),
                    )
                    .expect("leaf");
                let mut tree_base = DataTree::new(Arc::clone(&ctx_clone));
                tree_base
                    .define_leaf(
                        &child_name_concurrent,
                        DataValue::Chain("initial".to_owned()),
                    )
                    .expect("leaf");
                let diff_v2 = diff(&tree_base, &tree_v2).expect("diff");

                let mut tx2 = store_clone.writing().expect("tx2");
                tx2.add(nos_store::engine::DeviceChange::Config {
                    device: dev_id_clone,
                    base: Some(commit1_number),
                    difference: diff_v2,
                })
                .expect("concurrent config");
                tx2.validate(
                    "bob".to_owned(),
                    "concurrent commit".to_owned(),
                    Timestamp(102),
                )
                .expect("commit 2");
            })),
        };

        // The device returns "initial" (equal to the commit 1 copy).
        // Thanks to the single snapshot loaded at the start:
        // - the compared copy is that of version 1 ("initial");
        // - the returned version_reference is version 1;
        // - the report is in sync (since the device also has "initial").
        // If the store had been reread afterwards, it would have compared with "concurrent" (version 2) and found a drift!
        let report = verify_drifts_on_session(&mut session, &eq, None, &ctx, &store)
            .await
            .expect("success");

        assert_eq!(report.version_reference, Some(commit1));
        assert_eq!(report.state, SyncState::InPhase);
        assert!(report.in_phase());
        assert!(report.difference.is_empty());
    }
}
