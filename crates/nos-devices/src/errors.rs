//! Typed errors of `nos-devices` (WP105 contract, J1).
//!
//! All the fallible functions of M5 return a [`DeviceError`]. Each variant says
//! **which device** is concerned (when there is one) and **why**. Errors
//! from the other modules (`nos-connect`, `nos-yang`, `nos-data`, `nos-store`) are wrapped with the
//! device name, never swallowed. No secret appears in an error: only the
//! **names** of the environment variables are cited ([`DeviceError::AbsentCredentials`]).
//!
//! The enumeration is deliberately not `#[non_exhaustive]`: any variant added later (WP215,
//! WP714) is a contract change reviewed by a human. The fleet scheduling
//! errors of J8 are in [`FleetError`] to preserve existing consumers. It only derives
//! `Debug`: `ConnectionError` (WP104) does not derive `Eq` everywhere and `StorageError` (WP103) only
//! derives `Debug`. Callers recognize the variants with `matches!`.
//!
//! ```
//! use nos_devices::errors::DeviceError;
//!
//! let e = DeviceError::UnknownProfile {
//!     profile: "nonexistent".to_owned(),
//!     known_items: vec!["nokia-sros".to_owned(), "other".to_owned()],
//! };
//! assert_eq!(
//!     e.to_string(),
//!     "unknown profile 'nonexistent' (known profiles: nokia-sros, other)"
//! );
//! ```

use nos_connect::errors::ConnectionError;
use nos_data::errors::DataError;
use nos_store::engine::DeviceId;
use nos_store::errors::StorageError;
use nos_yang::errors::YangError;
use thiserror::Error;

/// Error of module M5 (`nos-devices`).
///
/// | Variant | Returned when |
/// |---|---|
/// | `UnknownDevice` | the device is not in the inventory (removal, read, sync, check) |
/// | `Duplicate` | a device with the same name already exists |
/// | `InventoryInvalid` | a field of the device is refused (host, port, variable name…) |
/// | `AbsentCredentials` | a credentials environment variable is missing or empty |
/// | `Connection` | `nos-connect` fails (network, SSH, host key, timeout, broken frame, `<rpc-error>`, failure of `get-schema`) |
/// | `Models` | compilation of the YANG models fails (unresolved import…) |
/// | `Data` | decoding of the read config fails (XML invalid for the schema, element outside the schema) |
/// | `Storage` | `nos-store` fails for this device (commit, stale base, incompatible schema) |
/// | `InventoryStorage` | `nos-store` fails for an operation on the whole inventory (list) |
/// | `IncompatibleProfile` | the profile does not suit the device (capabilities, profile name) |
/// | `UnknownProfile` | the requested profile is not in the list of known profiles |
/// | `InvalidName` | the name does not respect the rules of `DeviceId` |
/// | `CorruptRecord` | the device record read from the store does not have the expected format |
/// | `UnknownCapabilities` | a calculation without connection requires the capabilities of the last `<hello>` and there are none |
///
/// ```
/// use nos_devices::errors::DeviceError;
///
/// let e = DeviceError::InvalidName {
///     name: "a b".to_owned(),
///     reason: "forbidden character".to_owned(),
/// };
/// assert_eq!(e.to_string(), "invalid device name 'a b': forbidden character");
/// ```
#[derive(Debug, Error)]
pub enum DeviceError {
    /// The device is not in the inventory.
    #[error("device {id}: not in the inventory")]
    UnknownDevice {
        /// Requested device.
        id: DeviceId,
    },

    /// A device with this name already exists (the name is unique, `NSO-DEVICE-ARBRE-02`).
    #[error("device {id}: already exists in the inventory")]
    Duplicate {
        /// Duplicate name.
        id: DeviceId,
    },

    /// A field of the device record is refused. `reason` starts with the device name, then says
    /// which field and why (example: "device r1: port 0 forbidden").
    #[error("invalid inventory: {reason}")]
    InventoryInvalid {
        /// Precise explanation, naming the device and the field.
        reason: String,
    },

    /// A credentials environment variable is missing or empty at connection time.
    /// Names the variable, **never** a value.
    #[error("device {device}: environment variable missing or empty: {variable}")]
    AbsentCredentials {
        /// Device concerned.
        device: DeviceId,
        /// Variable name (user or password).
        variable: String,
    },

    /// Error of `nos-connect` (connection, session, broken frame, read, failure of `get-schema`).
    /// A `ConnectionError::IncompatibleProfile` (if needed under the `Operation` wrapper) becomes
    /// [`DeviceError::IncompatibleProfile`], not this variant.
    #[error("device {device}: {source}")]
    Connection {
        /// Device concerned.
        device: DeviceId,
        /// Underlying error.
        source: ConnectionError,
    },

    /// Error of `nos-yang` while compiling the model context.
    #[error("device {device}: YANG models: {source}")]
    Models {
        /// Device concerned.
        device: DeviceId,
        /// Underlying error.
        source: YangError,
    },

    /// Error of `nos-data`: decoding of the read config (malformed XML, element outside the schema…),
    /// or different schemas between two compared trees. `DataError::path()` gives the path
    /// of the faulty element when it exists.
    #[error("device {device}: data: {source}")]
    Data {
        /// Device concerned.
        device: DeviceId,
        /// Underlying error.
        source: DataError,
    },

    /// Error of `nos-store` for this device (`BaseObsolete`, `SchemaIncompatible`, `Corrupted`…).
    #[error("device {device}: storage: {source}")]
    Storage {
        /// Device concerned.
        device: DeviceId,
        /// Underlying error.
        source: StorageError,
    },

    /// Error of `nos-store` for an operation that does not target a specific device
    /// (reading the whole inventory list).
    #[error("inventory: storage: {source}")]
    InventoryStorage {
        /// Underlying error.
        source: StorageError,
    },

    /// The profile does not suit the device: insufficient capabilities (target `candidate` without
    /// `:candidate`…), or a passed profile that is not the one of the device record.
    #[error("device {device}: incompatible profile: {reason}")]
    IncompatibleProfile {
        /// Device concerned.
        device: DeviceId,
        /// Precise explanation.
        reason: String,
    },

    /// The requested profile is not in the list `known_profiles` given to `Inventory::add`
    /// (`NSO-DEVICE-ARBRE-05`).
    #[error("unknown profile '{profile}' (known profiles: {})", .known_items.join(", "))]
    UnknownProfile {
        /// Requested profile.
        profile: String,
        /// Known profiles, in the order received.
        known_items: Vec<String>,
    },

    /// The device name does not respect the rules of `DeviceId` (1 to 64 characters among
    /// `[A-Za-z0-9._-]`).
    #[error("invalid device name '{name}': {reason}")]
    InvalidName {
        /// Refused name, as received.
        name: String,
        /// Rule not respected.
        reason: String,
    },

    /// The device record read from the store does not have the format of `decode_record` (magic,
    /// version, length, UTF-8, extra bytes, name different from the key).
    #[error("device {device}: inventory record corrupted: {reason}")]
    CorruptRecord {
        /// Device whose record is faulty (the store key).
        device: DeviceId,
        /// What is wrong.
        reason: String,
    },

    /// A calculation without connection (`Device::offline_settings`) requires the capabilities of the last
    /// `<hello>`, and the device has none yet (no successful connection remembered by
    /// `Inventory::memorize_capabilities`).
    #[error("device {device}: capabilities from the last <hello> unknown (no cached connection)")]
    UnknownCapabilities {
        /// Device concerned.
        device: DeviceId,
    },

    // ------------------------------------------------------------------------------------------
    // Variants added by the J2 contract (WP203, body of WP215): at the end, J1 intact.
    // ------------------------------------------------------------------------------------------
    /// J2: the master key for the encrypted credentials is missing (neither of the two
    /// environment variables). Names the device when the use targets one, and the variable; never a value.
    #[error(
        "master key missing: set {variable} (or NOS_CLE_MAITRESSE_FICHIER){}",
        device_option_text(.device)
    )]
    AbsentMasterKey {
        /// Device whose credentials were to be read, if any.
        device: Option<DeviceId>,
        /// Expected environment variable.
        variable: String,
    },

    /// J2: the master key is refused (invalid base 64, length other than 32 bytes, two sources,
    /// file unreadable or readable by everyone). `reason` never copies the value.
    #[error("invalid master key: {reason}")]
    InvalidMasterKey {
        /// Rule not respected.
        reason: String,
    },

    /// J2: the encrypted credentials of a device cannot be decrypted (wrong key, encrypted for
    /// another device, modified or truncated). Contains no secret, no key, and no byte of the ciphertext.
    #[error(
        "device {device}: encrypted credentials unreadable (wrong key, or ciphertext modified or copied from another device)"
    )]
    DecryptionImpossible {
        /// Device concerned.
        device: DeviceId,
    },

    /// J2: an inventory change is refused (`Inventory::modify`, `encrypt`). Names the device and the
    /// field; never copies a secret. Nothing is written.
    #[error("device {device}: change denied: field {field}: {reason}")]
    InvalidModification {
        /// Device concerned.
        device: DeviceId,
        /// Faulty field (`host`, `port`, `profile`, `fingerprint_host`, `identifiers`).
        field: String,
        /// Rule not respected.
        reason: String,
    },

    /// F2: the requested authgroup does not exist in `nos-store`.
    #[error("authgroup '{authgroup}' not found{}", device_option_text(.device))]
    UnknownAuthgroup {
        /// Name of the missing authgroup.
        authgroup: String,
        /// Referencing device, when resolved for a specific device.
        device: Option<DeviceId>,
    },

    /// F2: an authgroup definition, name, or entry is invalid (never repeats a secret).
    #[error("invalid authgroup '{authgroup}': {reason}")]
    InvalidAuthgroup {
        /// Name of the authgroup (or input string if name validation failed).
        authgroup: String,
        /// Validation failure reason, without secrets.
        reason: String,
    },

    /// F2: deleting an authgroup without `force` was refused because devices still reference it.
    #[error(
        "authgroup '{authgroup}' is in use by device(s): {}",
        format_device_list(.devices)
    )]
    AuthgroupInUse {
        /// Name of the referenced authgroup.
        authgroup: String,
        /// Sorted list of devices referencing this authgroup.
        devices: Vec<DeviceId>,
    },
}

/// Fleet scheduling errors specific to J8. They remain distinct from [`DeviceError`] to preserve the
/// exhaustive `match` matches of M5 consumers.
#[derive(Error)]
pub enum FleetError {
    /// Existing inventory or device error, kept under its M5 type.
    #[error("device: M5 error redacted")]
    Device(#[source] Box<DeviceError>),
    /// A device requests more memory than the total budget.
    #[error("device {device}: memory need {need} bytes, budget {budget} bytes")]
    BudgetExceeded {
        /// Device that cannot be processed.
        device: DeviceId,
        /// Estimated need before reading.
        need: u64,
        /// Configured maximum budget.
        budget: u64,
    },
    /// No resource budget allows admitting a task.
    #[error("fleet busy: no resource budget available")]
    FleetOccupied,
    /// The requested tracking matches no known task.
    #[error("fleet: unknown task")]
    UnknownTask,
    /// The selection is empty or contains a refused value.
    #[error("invalid device selection")]
    InvalidSelection {
        /// Precise cause of the refusal.
        reason: String,
    },
    /// The inventory exceeds the bound before allocation.
    #[error("inventory too large: {count} devices, maximum {maximum}")]
    InventoryTooBig {
        /// Observed or estimated count.
        count: usize,
        /// Maximum accepted count.
        maximum: usize,
    },
    /// A custom task operation did not finish within its configured timeout.
    #[error("device {device}: task timeout exceeded")]
    TaskTimeout {
        /// Device concerned.
        device: DeviceId,
        /// Maximum applied duration.
        timeout: std::time::Duration,
    },
    /// Budget, timeout or deadline computation invalid or not representable.
    #[error("invalid fleet settings")]
    InvalidSettings,
}

impl std::fmt::Debug for FleetError {
    /// Does not expose the connector causes nor the text provided by a custom task.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Device(_) => f.write_str("Device([redacted details])"),
            Self::BudgetExceeded {
                device,
                need,
                budget,
            } => f
                .debug_struct("BudgetDepasse")
                .field("equipement", device)
                .field("besoin", need)
                .field("budget", budget)
                .finish(),
            Self::FleetOccupied => f.write_str("FlotteOccupee"),
            Self::UnknownTask => f.write_str("TacheInconnue"),
            Self::InvalidSelection { .. } => f.write_str("InvalidSelection([redacted details])"),
            Self::InventoryTooBig { count, maximum } => f
                .debug_struct("InventaireTropGrand")
                .field("nombre", count)
                .field("maximum", maximum)
                .finish(),
            Self::TaskTimeout { device, timeout } => f
                .debug_struct("DelaiTache")
                .field("equipement", device)
                .field("delai", timeout)
                .finish(),
            Self::InvalidSettings => f.write_str("ReglagesInvalides"),
        }
    }
}

fn device_option_text(e: &Option<DeviceId>) -> String {
    match e {
        Some(id) => format!(" (device {id})"),
        None => String::new(),
    }
}

fn format_device_list(devices: &[DeviceId]) -> String {
    devices
        .iter()
        .map(DeviceId::as_str)
        .collect::<Vec<_>>()
        .join(", ")
}

impl DeviceError {
    /// Wraps an error of `nos-connect` for device `device`.
    ///
    /// Rule (the same everywhere in M5): if the cause
    /// (`ConnectionError::cause()`, under the optional `Operation` wrapper) is `IncompatibleProfile`,
    /// the result is [`DeviceError::IncompatibleProfile`] with the same `reason`; otherwise
    /// it is [`DeviceError::Connection`] with the entire error.
    ///
    /// ```no_run
    /// use nos_connect::errors::ConnectionError;
    /// use nos_devices::errors::DeviceError;
    /// use nos_store::engine::DeviceId;
    ///
    /// # fn example() -> Result<(), nos_store::errors::StorageError> {
    /// let e = DeviceError::from_connection(
    ///     DeviceId::new("r1")?,
    ///     ConnectionError::ClosedSession,
    /// );
    /// assert!(matches!(e, DeviceError::Connection { .. }));
    /// # Ok(()) }
    /// ```
    pub fn from_connection(device: DeviceId, source: ConnectionError) -> DeviceError {
        if let ConnectionError::IncompatibleProfile { reason, .. } = source.cause() {
            return DeviceError::IncompatibleProfile {
                device,
                reason: reason.clone(),
            };
        }
        DeviceError::Connection { device, source }
    }
}

// ------------------------------------------------------------------------------------------------
// Additions from J7 (WP702 contract): live drifts and alarms. `DeviceError` is unchanged.
// ------------------------------------------------------------------------------------------------

/// Error of the live drift detector (`direct_drifts`, WP702 contract § 5).
///
/// Only derives `Debug` (like [`DeviceError`]). No secret, no configuration value in the messages:
/// short paths and reasons only.
///
/// ```no_run
/// use nos_devices::errors::DriftError;
/// use nos_store::engine::DeviceId;
/// # fn example() -> Result<(), nos_store::errors::StorageError> {
/// let e = DriftError::UnknownDevice { device: DeviceId::new("r1")? };
/// assert!(e.to_string().contains("r1"));
/// # Ok(()) }
/// ```
#[derive(Debug, Error)]
pub enum DriftError {
    /// Duration setting zero, excessive, or whose deadline computation overflows.
    #[error("invalid detector settings: {reason}")]
    InvalidSettings {
        /// Short reason, no sensitive data.
        reason: String,
    },

    /// The device is not tracked by the detector (never started, or stopped).
    #[error("device {device}: not tracked by the drift detector")]
    UnknownDevice {
        /// Device.
        device: DeviceId,
    },

    /// The device is already tracked (`start` twice).
    #[error("device {device}: already tracked by the drift detector")]
    AlreadyTracked {
        /// Device.
        device: DeviceId,
    },

    /// The requested source is not offered by the device; the caller chooses another source or
    /// polling ([`crate::direct_drifts::choose_source`]).
    #[error("device {device}: change source unavailable: {capability}")]
    AbsentCapability {
        /// Device.
        device: DeviceId,
        /// Missing capability.
        capability: String,
    },

    /// Error of `nos-connect` while setting up the source.
    #[error("device {device}: {source}")]
    Connection {
        /// Device.
        device: DeviceId,
        /// Underlying error.
        source: ConnectionError,
    },

    /// Unusable change notification (device different from the announced one, path outside
    /// the schema, complete tree of another schema). Nothing is modified in the detector.
    #[error("device {device}: unusable change: {reason}")]
    InvalidData {
        /// Device.
        device: DeviceId,
        /// Short reason.
        reason: String,
    },

    /// The expected configuration (copy guarded by M3) could not be read.
    #[error("device {device}: unable to read expected config: {reason}")]
    ReadConfiguration {
        /// Device.
        device: DeviceId,
        /// Short reason.
        reason: String,
    },

    /// The resynchronization request could not be
    /// scheduled (queue full, scheduler stopped).
    #[error("device {device}: unable to schedule resync: {reason}")]
    Application {
        /// Device.
        device: DeviceId,
        /// Short reason.
        reason: String,
    },

    /// A detector bound is reached (tracked devices).
    #[error("drift detector: limit reached: {what} (at most {limit})")]
    LimitReached {
        /// What is counted.
        what: String,
        /// Bound.
        limit: usize,
    },
}

/// Error of the alarm table (`alarms`, WP702 contract § 6).
///
/// Only derives `Debug` (`StorageError` only derives `Debug`).
///
/// ```
/// use nos_devices::errors::AlarmError;
/// let e = AlarmError::InvalidKey { reason: "managed object empty".to_owned() };
/// assert!(e.to_string().contains("managed object"));
/// ```
#[derive(Debug, Error)]
pub enum AlarmError {
    /// Zero or inconsistent capacity limits, or above the J7 ceilings.
    #[error("invalid alarm table limits")]
    InvalidLimits,

    /// Key refused (managed object empty or too long, empty type, control character).
    #[error("invalid alarm key: {reason}")]
    InvalidKey {
        /// Rule not respected.
        reason: String,
    },

    /// No alarm for this key.
    #[error("alarm absent")]
    Absent,

    /// The actor is not allowed to handle alarms (decision taken upstream by NACM).
    #[error("insufficient permission to process alarms")]
    InsufficientPermission,

    /// Filter refused (invalid XPath or without schema, inconsistent bounds).
    #[error("invalid alarm filter: {reason}")]
    InvalidFilter {
        /// Short reason.
        reason: String,
    },

    /// Reading the table is impossible (poisoned lock, XPath evaluation failed).
    #[error("cannot read alarms: {reason}")]
    Read {
        /// Short reason.
        reason: String,
    },

    /// The table is full of **active** alarms: no cleared alarm to evict.
    #[error("alarm table full (at most {limit} alarms)")]
    FullTable {
        /// Bound.
        limit: usize,
    },

    /// An alarm re-read from the store does not have the expected format; it is ignored at load
    /// and reported.
    #[error("persisted alarm corrupted: {reason}")]
    Damaged {
        /// Reason.
        reason: String,
    },

    /// Error of `nos-store` (reading or writing the `alarms/` annexes).
    #[error("alarms: storage: {source}")]
    Storage {
        /// Underlying error.
        source: StorageError,
    },
}
