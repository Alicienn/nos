//! Synchronization (`sync-from`, `check-sync`, `compare-config`) and native dry-run for adapter devices.

use std::sync::Arc;

use nos_data::arbre::ArbreDonnees;
use nos_data::diff::Difference;
use nos_devices::ecarts::RapportEcarts;
use nos_store::moteur::{Horodatage, IdEquipement, Magasin, NumeroCommit};
use nos_txn::participant::NativeStep;
use nos_yang::contexte::ContexteYang;

use crate::backend::AdapterBackend;
use crate::errors::AdapterError;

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
    pub version: Option<NumeroCommit>,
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
    pub device: IdEquipement,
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
    pub fn format_nso_native(&self) -> String {
        String::new()
    }
}

/// Builds and validates the store annex key `adapter/fingerprint/<device>`.
///
/// ```
/// use nos_store::moteur::IdEquipement;
/// use nos_adapter::sync::fingerprint_annex_key;
///
/// # fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let key = fingerprint_annex_key(&IdEquipement::nouveau("r1")?)?;
/// assert_eq!(key, "adapter/fingerprint/r1");
/// # Ok(()) }
/// ```
pub fn fingerprint_annex_key(device: &IdEquipement) -> Result<String, AdapterError> {
    let key = format!("{FINGERPRINT_ANNEX_PREFIX}{device}");
    nos_store::moteur::valider_cle_annexe(&key).map_err(|e| AdapterError::InvalidData {
        reason: e.to_string(),
    })?;
    Ok(key)
}

/// Synchronizes configuration from an adapter device into the store (`sync-from`).
///
/// Validates incoming RFC 7951 JSON against `schema` before writing the copy and
/// `adapter/fingerprint/<device>` annex in a single atomic store commit.
pub async fn sync_from(
    _backend: &dyn AdapterBackend,
    _device: &IdEquipement,
    _schema: &Arc<ContexteYang>,
    _store: &Magasin,
    _author: &str,
    _timestamp: Horodatage,
    _dry_run: bool,
) -> Result<SyncFromReport, AdapterError> {
    Err(AdapterError::NotSupported {
        operation: "WP1109: sync_from".to_owned(),
    })
}

/// Checks whether an adapter device is in sync with its stored copy (`check-sync`).
pub async fn check_sync(
    _backend: &dyn AdapterBackend,
    _device: &IdEquipement,
    _schema: &Arc<ContexteYang>,
    _store: &Magasin,
    _full: bool,
    _admin_locked: bool,
) -> Result<CheckSyncReport, AdapterError> {
    Err(AdapterError::NotSupported {
        operation: "WP1109: check_sync".to_owned(),
    })
}

/// Compares the stored copy with external target configuration (`compare-config`), reusing
/// `nos_devices::ecarts::comparer` so output matches NETCONF devices.
pub async fn compare_config(
    _backend: &dyn AdapterBackend,
    _device: &IdEquipement,
    _schema: &Arc<ContexteYang>,
    _store: &Magasin,
) -> Result<RapportEcarts, AdapterError> {
    Err(AdapterError::NotSupported {
        operation: "WP1109: compare_config".to_owned(),
    })
}

/// Runs `Prepare(dry_run = true)` on the adapter to obtain the exact native plan without side effects.
pub async fn dry_run_native(
    _backend: &dyn AdapterBackend,
    _device: &IdEquipement,
    _transaction_id: &str,
    _desired: &ArbreDonnees,
    _diff: &Difference,
    _reverse: bool,
) -> Result<NativeDryRunDevice, AdapterError> {
    Err(AdapterError::NotSupported {
        operation: "WP1109: dry_run_native".to_owned(),
    })
}
