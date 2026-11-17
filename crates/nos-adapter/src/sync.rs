//! Synchronization (`sync-from`, `check-sync`, `compare-config`) and native dry-run for adapter devices.

use std::sync::Arc;

use nos_data::codec_json::{
    JsonDecodingContext, JsonDecodingOptions, JsonEncodingOptions, decoder_json,
    encode_json_target, encoder_json,
};
use nos_data::defaults::DefaultMode;
use nos_data::diff::{ChangeKind, Difference, diff};
use nos_data::errors::DataError;
use nos_data::path::DataPath;
use nos_data::tree::DataTree;
use nos_devices::drifts::{DriftReport, SyncState, compare};
use nos_store::engine::{CommitNumber, DeviceChange, DeviceId, Store, Timestamp};
use nos_store::errors::StorageError;
use nos_txn::participant::NativeStep;
use nos_yang::context::YangContext;

use crate::backend::{AdapterBackend, Change, ChangeOp, FingerprintKind, RollbackStrategy};
use crate::errors::{AdapterEffect, AdapterError};

/// Prefix of the store annex key storing each adapter device's last known fingerprint.
pub const FINGERPRINT_ANNEX_PREFIX: &str = "adapter/fingerprint/";

/// Six `check-sync` states defined by `NSO-DEVICE-CHECKSYNC-03`.
///
/// ```
/// use nos_adapter::sync::CheckSyncStatus;
///
/// assert_eq!(CheckSyncStatus::InSync.as_str(), "in-sync");
/// assert_eq!(CheckSyncStatus::Unsupported.as_str(), "unsupported");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CheckSyncStatus {
    /// Device fingerprint or configuration matches the store copy.
    InSync,
    /// Device fingerprint or configuration differs from the store copy.
    OutOfSync,
    /// Adapter has no cheap fingerprint and full comparison was not requested.
    Unsupported,
    /// Device has never been synchronized (`sync-from` not yet run).
    Unknown,
    /// Adapter or device was unreachable or returned an error.
    Error,
    /// Device is administratively locked (`config-locked`); adapter was not contacted.
    Locked,
}

impl CheckSyncStatus {
    /// Returns the canonical NSO-compatible `check-sync` string.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InSync => "in-sync",
            Self::OutOfSync => "out-of-sync",
            Self::Unsupported => "unsupported",
            Self::Unknown => "unknown",
            Self::Error => "error",
            Self::Locked => "locked",
        }
    }
}

/// Detailed result of [`check_sync`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckSyncReport {
    /// Resulting sync state.
    pub status: CheckSyncStatus,
    /// Fingerprint reported by the device, if available.
    pub received_signature: Option<String>,
    /// Stored fingerprint annex value, if available.
    pub expected_signature: Option<String>,
    /// Sanitized diagnostic reason for `OutOfSync`, `Unsupported`, or `Error`.
    pub reason: Option<String>,
    /// `true` when full configuration retrieval and comparison was performed.
    pub full_compare_used: bool,
}

/// Result of [`sync_from`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncFromReport {
    /// Store commit number created, or `None` for `dry_run` or unchanged configuration.
    pub version: Option<CommitNumber>,
    /// `true` if device configuration matched the stored copy.
    pub unchanged: bool,
    /// `true` if `dry_run` was requested (store left untouched).
    pub dry_run: bool,
    /// Summary of changes applied or previewed.
    pub changes_summary: String,
    /// Fingerprint persisted alongside the configuration copy, if supported.
    pub fingerprint: Option<String>,
}

/// Per-device native dry-run plan returned by [`dry_run_native`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeDryRunDevice {
    /// Target device identifier.
    pub device: DeviceId,
    /// Native forward steps in application order (sensitive steps masked on display).
    pub steps: Vec<NativeStep>,
    /// Native reverse steps when `reverse` is requested and supported by the adapter.
    pub reverse_steps: Option<Vec<NativeStep>>,
    /// Sanitized warnings emitted during `Prepare`.
    pub warnings: Vec<String>,
}

/// Aggregated native dry-run plan across one or more adapter devices.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NativeDryRunReport {
    /// Per-device native plans sorted by device name.
    pub devices: Vec<NativeDryRunDevice>,
}

impl NativeDryRunReport {
    /// Formats the native plan grouped by device in the `device { name ... data ... }` layout.
    ///
    /// Sensitive steps are shown as `***`; devices keep the order of [`NativeDryRunReport::devices`].
    pub fn format_nso_native(&self) -> String {
        let mut out = String::new();
        for device in &self.devices {
            out.push_str("device {\n");
            out.push_str(&format!("    name {}\n", device.device));
            out.push_str("    data\n");
            for step in &device.steps {
                push_step_lines(&mut out, step.display_text());
            }
            if let Some(reverse) = &device.reverse_steps {
                out.push_str("    reverse\n");
                for step in reverse {
                    push_step_lines(&mut out, step.display_text());
                }
            }
            out.push_str("}\n");
        }
        out
    }
}

/// Appends the lines of one step, indented below `data` / `reverse`.
fn push_step_lines(out: &mut String, text: &str) {
    for line in text.lines() {
        out.push_str("        ");
        out.push_str(line);
        out.push('\n');
    }
}

/// Builds and validates the store annex key `adapter/fingerprint/<device>`.
///
/// ```
/// use nos_store::engine::DeviceId;
/// use nos_adapter::sync::fingerprint_annex_key;
///
/// # fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let key = fingerprint_annex_key(&DeviceId::new("r1")?)?;
/// assert_eq!(key, "adapter/fingerprint/r1");
/// # Ok(()) }
/// ```
pub fn fingerprint_annex_key(device: &DeviceId) -> Result<String, AdapterError> {
    let key = format!("{FINGERPRINT_ANNEX_PREFIX}{device}");
    nos_store::engine::validate_annex_key(&key).map_err(|e| AdapterError::InvalidData {
        reason: e.to_string(),
    })?;
    Ok(key)
}

/// Maximum number of characters kept from an adapter message in a report reason.
const REASON_MAX_CHARS: usize = 256;

/// Removes control characters and bounds the length of a diagnostic text.
fn sanitize(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(REASON_MAX_CHARS)
        .collect()
}

fn store_error(error: StorageError) -> AdapterError {
    AdapterError::Internal {
        message: sanitize(&error.to_string()),
        effect: AdapterEffect::Unchanged,
    }
}

fn data_error(device: &DeviceId, error: &DataError) -> AdapterError {
    let location = error.path().map(|p| format!(" at {p}")).unwrap_or_default();
    AdapterError::InvalidData {
        reason: format!("device {device}: configuration refused by the schema{location}"),
    }
}

/// Reads the whole configuration of `device` from the adapter and decodes it strictly.
async fn read_device_tree(
    backend: &dyn AdapterBackend,
    device: &DeviceId,
    schema: &Arc<YangContext>,
) -> Result<DataTree, AdapterError> {
    let json = backend.get_config(device.as_str(), &[]).await?;
    let text = if json.trim().is_empty() {
        "{}"
    } else {
        json.as_str()
    };
    decoder_json(
        schema,
        text.as_bytes(),
        &JsonDecodingContext::Data,
        &JsonDecodingOptions::default(),
    )
    .map_err(|e| data_error(device, &e))
}

/// Reads the device fingerprint when the adapter declares one.
async fn live_fingerprint(
    backend: &dyn AdapterBackend,
    device: &DeviceId,
) -> Result<Option<String>, AdapterError> {
    let caps = backend.describe().await?;
    if caps.fingerprint == FingerprintKind::None {
        return Ok(None);
    }
    match backend.fingerprint(device.as_str()).await {
        Ok(value) => Ok(Some(value.value)),
        Err(AdapterError::NotSupported { .. }) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Synchronizes configuration from an adapter device into the store (`sync-from`).
///
/// Validates incoming RFC 7951 JSON against `schema` before writing the copy and
/// `adapter/fingerprint/<device>` annex in a single atomic store commit. When the
/// configuration is unchanged but the stored fingerprint differs, only the annex is written
/// (`unchanged` is `true` and `version` is that commit).
///
/// # Errors
///
/// Adapter errors are returned as they are; a configuration outside the schema gives
/// [`AdapterError::InvalidData`] and nothing is written; store failures give
/// [`AdapterError::Internal`].
pub async fn sync_from(
    backend: &dyn AdapterBackend,
    device: &DeviceId,
    schema: &Arc<YangContext>,
    store: &Store,
    author: &str,
    timestamp: Timestamp,
    dry_run: bool,
) -> Result<SyncFromReport, AdapterError> {
    // Fingerprint first: a change between the two reads makes the next check report out-of-sync.
    let fingerprint = live_fingerprint(backend, device).await?;
    let read = read_device_tree(backend, device, schema).await?;

    let stored = store.read_config(device, schema).map_err(store_error)?;
    let key = fingerprint_annex_key(device)?;
    let stored_annex = store.read_annex(&key).map_err(store_error)?;

    let (base, kept) = match stored {
        Some(config) => (Some(config.version), config.tree),
        None => (None, DataTree::new(Arc::clone(schema))),
    };
    let difference = diff(&kept, &read).map_err(|e| data_error(device, &e))?;
    let summary = difference.summary();
    let changes_summary = format!(
        "sync-from {device}: {} created, {} deleted, {} modified, {} moved",
        summary.created_items, summary.deleted_items, summary.modifies, summary.moved
    );
    let config_unchanged = base.is_some() && difference.is_empty();
    let annex_bytes = fingerprint.as_ref().map(|f| f.clone().into_bytes());
    let annex_changed = annex_bytes.is_some() && annex_bytes != stored_annex;

    if dry_run {
        return Ok(SyncFromReport {
            version: None,
            unchanged: config_unchanged,
            dry_run: true,
            changes_summary,
            fingerprint,
        });
    }
    if config_unchanged && !annex_changed {
        return Ok(SyncFromReport {
            version: None,
            unchanged: true,
            dry_run: false,
            changes_summary,
            fingerprint,
        });
    }

    let mut tx = store.writing().map_err(store_error)?;
    if !config_unchanged {
        tx.add(DeviceChange::Config {
            device: device.clone(),
            base,
            difference,
        })
        .map_err(store_error)?;
    }
    if annex_changed {
        tx.add(DeviceChange::Annex {
            key,
            bytes: annex_bytes,
        })
        .map_err(store_error)?;
    }
    let message = if config_unchanged {
        format!("sync-from {device}: fingerprint updated")
    } else {
        changes_summary.clone()
    };
    let version = tx
        .validate(author.to_owned(), message, timestamp)
        .map_err(store_error)?;
    Ok(SyncFromReport {
        version: Some(version),
        unchanged: config_unchanged,
        dry_run: false,
        changes_summary,
        fingerprint,
    })
}

fn check_report(status: CheckSyncStatus) -> CheckSyncReport {
    CheckSyncReport {
        status,
        received_signature: None,
        expected_signature: None,
        reason: None,
        full_compare_used: false,
    }
}

/// Checks whether an adapter device is in sync with its stored copy (`check-sync`).
///
/// Order of decisions: `Locked` (adapter not contacted), `Unknown` (no copy and no stored
/// fingerprint), then the comparison. An adapter failure gives `Ok` with the `Error` status.
///
/// # Errors
///
/// Only store failures are returned as errors.
pub async fn check_sync(
    backend: &dyn AdapterBackend,
    device: &DeviceId,
    schema: &Arc<YangContext>,
    store: &Store,
    full: bool,
    admin_locked: bool,
) -> Result<CheckSyncReport, AdapterError> {
    if admin_locked {
        return Ok(check_report(CheckSyncStatus::Locked));
    }
    let copy = store.read_config(device, schema).map_err(store_error)?;
    let key = fingerprint_annex_key(device)?;
    let annex = store.read_annex(&key).map_err(store_error)?;
    let expected = annex.and_then(|bytes| String::from_utf8(bytes).ok());
    if copy.is_none() && expected.is_none() {
        return Ok(check_report(CheckSyncStatus::Unknown));
    }
    let base = CheckSyncReport {
        expected_signature: expected,
        ..check_report(CheckSyncStatus::Unknown)
    };
    match compare_with_adapter(
        backend,
        device,
        schema,
        copy.map(|c| c.tree),
        full,
        base.clone(),
    )
    .await
    {
        Ok(report) => Ok(report),
        Err(error) => Ok(CheckSyncReport {
            status: CheckSyncStatus::Error,
            reason: Some(sanitize(&error.to_string())),
            ..base
        }),
    }
}

async fn compare_with_adapter(
    backend: &dyn AdapterBackend,
    device: &DeviceId,
    schema: &Arc<YangContext>,
    copy: Option<DataTree>,
    full: bool,
    base: CheckSyncReport,
) -> Result<CheckSyncReport, AdapterError> {
    let caps = backend.describe().await?;
    let cheap = caps.fingerprint != FingerprintKind::None && caps.fingerprint_cheap;
    if full {
        let Some(kept) = copy else {
            return Ok(base);
        };
        let read = read_device_tree(backend, device, schema).await?;
        let difference =
            compare(&kept, &read, DefaultMode::Reduce).map_err(|e| data_error(device, &e))?;
        let (status, reason) = if difference.is_empty() {
            (CheckSyncStatus::InSync, None)
        } else {
            (
                CheckSyncStatus::OutOfSync,
                Some("device configuration differs from the stored copy".to_owned()),
            )
        };
        return Ok(CheckSyncReport {
            status,
            reason,
            full_compare_used: true,
            ..base
        });
    }
    if !cheap {
        return Ok(CheckSyncReport {
            status: CheckSyncStatus::Unsupported,
            reason: Some(
                "the adapter has no cheap fingerprint; run check-sync with the full option"
                    .to_owned(),
            ),
            ..base
        });
    }
    let Some(expected) = base.expected_signature.clone() else {
        return Ok(CheckSyncReport {
            status: CheckSyncStatus::Unsupported,
            reason: Some("no fingerprint stored; run sync-from or use the full option".to_owned()),
            ..base
        });
    };
    let received = backend.fingerprint(device.as_str()).await?.value;
    let (status, reason) = if received == expected {
        (CheckSyncStatus::InSync, None)
    } else {
        (
            CheckSyncStatus::OutOfSync,
            Some("device fingerprint differs from the stored fingerprint".to_owned()),
        )
    };
    Ok(CheckSyncReport {
        status,
        received_signature: Some(received),
        reason,
        ..base
    })
}

/// Compares the stored copy with external target configuration (`compare-config`), reusing
/// `nos_devices::drifts::compare` so output matches NETCONF devices.
///
/// Without a stored copy the report is `NeverSynced` and the device is not contacted.
///
/// # Errors
///
/// Adapter errors, [`AdapterError::InvalidData`] for a configuration outside the schema, and
/// [`AdapterError::Internal`] for store failures.
pub async fn compare_config(
    backend: &dyn AdapterBackend,
    device: &DeviceId,
    schema: &Arc<YangContext>,
    store: &Store,
) -> Result<DriftReport, AdapterError> {
    let Some(stored) = store.read_config(device, schema).map_err(store_error)? else {
        return Ok(DriftReport {
            state: SyncState::NeverSynced,
            difference: Difference::empty(Arc::clone(schema)),
            version_reference: None,
        });
    };
    let read = read_device_tree(backend, device, schema).await?;
    let difference =
        compare(&stored.tree, &read, DefaultMode::Reduce).map_err(|e| data_error(device, &e))?;
    let state = if difference.is_empty() {
        SyncState::InPhase
    } else {
        SyncState::Drift
    };
    Ok(DriftReport {
        state,
        difference,
        version_reference: Some(stored.version),
    })
}

/// Encodes the RFC 7951 value of the node at `path` in `tree`.
fn node_json(tree: &DataTree, path: &DataPath) -> Result<String, AdapterError> {
    let failure = || AdapterError::InvalidData {
        reason: format!("cannot encode {path}"),
    };
    let wrapped =
        encode_json_target(tree, path, &JsonEncodingOptions::default()).map_err(|_| failure())?;
    let value: serde_json::Value = serde_json::from_str(&wrapped).map_err(|_| failure())?;
    match value {
        serde_json::Value::Object(map) if map.len() == 1 => map
            .into_iter()
            .next()
            .map(|(_, v)| v.to_string())
            .ok_or_else(failure),
        _ => Err(failure()),
    }
}

/// Converts a data difference into adapter changes; values are read from `values`, the tree
/// on the target side of the difference. `lenient` uses `Replace`/`Remove` instead of
/// `Create`/`Delete` (used for the reverse plan, computed against a state that does not hold yet).
fn changes_of(
    difference: &Difference,
    values: &DataTree,
    lenient: bool,
) -> Result<Vec<Change>, AdapterError> {
    let mut changes = Vec::new();
    for (index, change) in difference.changes().iter().enumerate() {
        let order = u32::try_from(index).map_err(|_| AdapterError::LimitExceeded {
            limit: "changes".to_owned(),
            value: index,
            maximum: u32::MAX as usize,
        })?;
        let (op, value_json) = match &change.kind {
            ChangeKind::Created { .. } => (
                if lenient {
                    ChangeOp::Replace
                } else {
                    ChangeOp::Create
                },
                node_json(values, &change.path)?,
            ),
            ChangeKind::ModifiedValue { .. } | ChangeKind::Moved { .. } => {
                (ChangeOp::Replace, node_json(values, &change.path)?)
            }
            ChangeKind::Deleted { .. } => (
                if lenient {
                    ChangeOp::Remove
                } else {
                    ChangeOp::Delete
                },
                String::new(),
            ),
        };
        changes.push(Change {
            path: change.path.to_string(),
            op,
            value_json,
            order,
        });
    }
    Ok(changes)
}

/// Runs `Prepare(dry_run = true)` on the adapter to obtain the exact native plan without side effects.
///
/// With `reverse`, the undo plan is computed the same way from the inverse difference when the
/// adapter has a rollback strategy; otherwise `reverse_steps` is `None` and a warning says why.
///
/// # Errors
///
/// Adapter errors and [`AdapterError::InvalidData`] when a value cannot be encoded.
pub async fn dry_run_native(
    backend: &dyn AdapterBackend,
    device: &DeviceId,
    transaction_id: &str,
    desired: &DataTree,
    diff: &Difference,
    reverse: bool,
) -> Result<NativeDryRunDevice, AdapterError> {
    let caps = backend.describe().await?;
    let changes = changes_of(diff, desired, false)?;
    let desired_json = if caps.needs_full_config {
        Some(encoder_json(desired, &JsonEncodingOptions::default()))
    } else {
        None
    };
    let forward = backend
        .prepare(
            device.as_str(),
            transaction_id,
            &changes,
            desired_json.as_deref(),
            true,
        )
        .await?;
    let mut warnings = forward.warnings;
    let mut reverse_steps = None;
    if reverse {
        if caps.rollback == RollbackStrategy::None {
            warnings
                .push("reverse steps unavailable: the adapter has no rollback strategy".to_owned());
        } else {
            let inverse = diff.inverse();
            let mut current = desired.clone();
            nos_data::diff::apply(&mut current, &inverse).map_err(|e| data_error(device, &e))?;
            let undo = changes_of(&inverse, &current, true)?;
            let current_json = if caps.needs_full_config {
                Some(encoder_json(&current, &JsonEncodingOptions::default()))
            } else {
                None
            };
            let plan = backend
                .prepare(
                    device.as_str(),
                    transaction_id,
                    &undo,
                    current_json.as_deref(),
                    true,
                )
                .await?;
            warnings.extend(plan.warnings);
            reverse_steps = Some(plan.plan);
        }
    }
    Ok(NativeDryRunDevice {
        device: device.clone(),
        steps: forward.plan,
        reverse_steps,
        warnings,
    })
}
