//! Typed errors for `nos-adapter` and their effect on the target device.

use std::path::PathBuf;
use std::time::Duration;
use thiserror::Error;

/// Effect of an adapter failure on the device's running configuration.
///
/// ```
/// use nos_adapter::errors::AdapterEffect;
///
/// assert_ne!(AdapterEffect::Unchanged, AdapterEffect::Uncertain);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AdapterEffect {
    /// Device configuration is guaranteed to be unchanged.
    Unchanged,
    /// Device configuration was modified.
    Modified,
    /// Device state may or may not have been modified (timeout, crash mid-commit, lost reply).
    Uncertain,
}

/// Typed error returned by adapter packages, client calls, supervision, and synchronization.
///
/// Never includes secret values in `Display` or `Debug`.
///
/// ```
/// use nos_adapter::errors::{AdapterEffect, AdapterError};
///
/// let err = AdapterError::NotConnected { device: "r1".to_owned() };
/// assert_eq!(err.effect(), AdapterEffect::Unchanged);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AdapterError {
    /// Protocol version mismatch during `Describe`.
    #[error("unsupported adapter protocol version {received} (expected {expected})")]
    ProtocolVersion {
        /// Expected protocol version (`1`).
        expected: u32,
        /// Version reported by the adapter.
        received: u32,
    },

    /// Missing or invalid per-launch gRPC token.
    #[error("adapter authentication rejected: {reason}")]
    AuthRejected {
        /// Sanitized reason without exposing any token value.
        reason: String,
    },

    /// Device authentication failed during `Connect`.
    #[error("device {device}: authentication failed: {reason}")]
    AuthFailed {
        /// Device inventory identifier.
        device: String,
        /// Sanitized reason without secret values.
        reason: String,
    },

    /// Device is unreachable.
    #[error("device {device}: unreachable: {reason}")]
    Unreachable {
        /// Device inventory identifier.
        device: String,
        /// Sanitized reason.
        reason: String,
    },

    /// RPC or operation deadline exceeded.
    #[error("adapter timeout during {operation} after {duration:?}")]
    Timeout {
        /// Operation or RPC name.
        operation: String,
        /// Configured deadline.
        duration: Duration,
        /// Effect on device configuration.
        effect: AdapterEffect,
    },

    /// Device rejected the operation (`REJECTED_BY_DEVICE`).
    #[error("device {device}: rejected by device: {message}")]
    RejectedByDevice {
        /// Device inventory identifier.
        device: String,
        /// Sanitized device error message.
        message: String,
        /// Effect on device configuration.
        effect: AdapterEffect,
    },

    /// Adapter or schema validation failed (`VALIDATION`).
    #[error("device {device}: validation failed: {message}")]
    Validation {
        /// Device inventory identifier.
        device: String,
        /// Sanitized validation error message.
        message: String,
    },

    /// Device configuration conflict (`CONFLICT`).
    #[error("device {device}: conflict: {message}")]
    Conflict {
        /// Device inventory identifier.
        device: String,
        /// Sanitized conflict description.
        message: String,
    },

    /// Operation or capability is not supported by this adapter.
    #[error("operation not supported by adapter: {operation}")]
    NotSupported {
        /// Operation or capability name.
        operation: String,
    },

    /// Device is not connected in the adapter (`NOT_CONNECTED`).
    #[error("device {device}: not connected in adapter")]
    NotConnected {
        /// Device inventory identifier.
        device: String,
    },

    /// Malformed response, invalid JSON, or gRPC protocol fault from the adapter.
    #[error("adapter protocol violation: {reason}")]
    ProtocolViolation {
        /// Sanitized reason.
        reason: String,
        /// Effect on device configuration.
        effect: AdapterEffect,
    },

    /// Adapter process or backend is unavailable (crashed, stopped, socket closed).
    #[error("adapter unavailable: {reason}")]
    Unavailable {
        /// Sanitized reason.
        reason: String,
        /// Effect on device configuration.
        effect: AdapterEffect,
    },

    /// Adapter process failed to start or pass initial `Describe`.
    #[error("adapter {adapter}: start failed: {reason}")]
    StartFailed {
        /// Adapter package name.
        adapter: String,
        /// Failure reason.
        reason: String,
    },

    /// Adapter package manifest or layout is invalid.
    #[error("adapter package {package}: invalid: {reason}")]
    PackageInvalid {
        /// Package name or directory label.
        package: String,
        /// Validation error reason.
        reason: String,
    },

    /// Requested adapter package does not exist in the catalog.
    #[error("unknown adapter package: {package}")]
    UnknownPackage {
        /// Requested package name.
        package: String,
    },

    /// Profile settings do not conform to the adapter's settings schema.
    #[error("adapter package {package}: invalid settings field {field}: {reason}")]
    InvalidSettings {
        /// Package name.
        package: String,
        /// Setting field name.
        field: String,
        /// Validation error reason (without echoing secret values).
        reason: String,
    },

    /// Required environment variable referenced by `credential_refs` is missing or empty.
    #[error("missing or empty credential environment variable: {variable}")]
    MissingCredentialVar {
        /// Name of the environment variable (never its value).
        variable: String,
    },

    /// Revert was requested on a `BestEffort` adapter without rollback support.
    #[error("device {device}: revert is not supported by this adapter")]
    RevertUnsupported {
        /// Device inventory identifier.
        device: String,
    },

    /// Revert attempt failed on the adapter.
    #[error("device {device}: revert failed: {reason}")]
    RevertFailed {
        /// Device inventory identifier.
        device: String,
        /// Sanitized failure reason.
        reason: String,
        /// Effect on device configuration.
        effect: AdapterEffect,
    },

    /// Configured protocol or safety limit was exceeded before sending.
    #[error("limit exceeded for {limit}: {value} (maximum {maximum})")]
    LimitExceeded {
        /// Limit name.
        limit: String,
        /// Observed value.
        value: usize,
        /// Allowed maximum.
        maximum: usize,
    },

    /// Data validation or YANG schema check failed on adapter payload.
    #[error("invalid adapter data: {reason}")]
    InvalidData {
        /// Failure description.
        reason: String,
    },

    /// Internal adapter or core error (`INTERNAL`).
    #[error("internal adapter error: {message}")]
    Internal {
        /// Sanitized error message.
        message: String,
        /// Effect on device configuration.
        effect: AdapterEffect,
    },

    /// Local filesystem error while handling package or socket directories.
    #[error("I/O error at {}: {message}", .path.display())]
    Io {
        /// Affected path.
        path: PathBuf,
        /// Error message.
        message: String,
    },
}

impl AdapterError {
    /// Returns the effect of this error on the device configuration.
    ///
    /// ```
    /// use std::time::Duration;
    /// use nos_adapter::errors::{AdapterEffect, AdapterError};
    ///
    /// let e = AdapterError::Timeout {
    ///     operation: "Commit".to_owned(),
    ///     duration: Duration::from_secs(10),
    ///     effect: AdapterEffect::Uncertain,
    /// };
    /// assert_eq!(e.effect(), AdapterEffect::Uncertain);
    /// ```
    pub fn effect(&self) -> AdapterEffect {
        match self {
            Self::Timeout { effect, .. }
            | Self::RejectedByDevice { effect, .. }
            | Self::ProtocolViolation { effect, .. }
            | Self::Unavailable { effect, .. }
            | Self::RevertFailed { effect, .. }
            | Self::Internal { effect, .. } => *effect,
            Self::ProtocolVersion { .. }
            | Self::AuthRejected { .. }
            | Self::AuthFailed { .. }
            | Self::Unreachable { .. }
            | Self::Validation { .. }
            | Self::Conflict { .. }
            | Self::NotSupported { .. }
            | Self::NotConnected { .. }
            | Self::StartFailed { .. }
            | Self::PackageInvalid { .. }
            | Self::UnknownPackage { .. }
            | Self::InvalidSettings { .. }
            | Self::MissingCredentialVar { .. }
            | Self::RevertUnsupported { .. }
            | Self::LimitExceeded { .. }
            | Self::InvalidData { .. }
            | Self::Io { .. } => AdapterEffect::Unchanged,
        }
    }
}
