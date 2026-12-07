//! Typed errors of nos-north: command errors of milestones J1 to J6.
//!
//! [`NorthError`] is the error of a command of the simple command-line interface. Each variant
//! covers, **without implicit conversion** (no `From`), the error of a module (M1 to M6)
//! or an error specific to the command, and knows how to report its exit code ([`NorthError::exit_code`]).
//!
//! This file is **complete**: the table "error → exit code" is a
//! contract decision, not a calculation to write later. The two
//! table functions [`exit_code_transaction`] and [`exit_code_device`] are `match` **exhaustive** (without
//! wildcard arm): if a module adds a variant, compilation breaks
//! here and the table must be decided explicitly.
//!
//! # Exit code table
//!
//! | Error | Code |
//! |---|---|
//! | `Usage`, `Io`, `ConfigServer` | 2 |
//! | `Storage` | 6 |
//! | `Data` | 7 |
//! | `Models` | 8 |
//! | `Device(..)` | [`exit_code_device`] |
//! | `Transaction(..)` | [`exit_code_transaction`] |
//! | **J3** `Service(..)` | [`exit_code_service`] |
//! | **J4** `Tls`, `Authentication`, `Protocol`, `Limit`, `InvalidUserName` | 2 |
//! | **J4** `UnknownUser`, `ExistingUser` | 9 |
//! | **J6** `Packages` | 11 (`ExitCode::Packages`, first free code) |
//!
//! **Shared exit code (J4).** The J4 variants add no `ExitCode`: the
//! values 0 to 10 are published and scripts test them. `Tls`, `Authentication`,
//! `Protocol`, `Limit` and `InvalidUserName` are refusals of the request (configuration,
//! credentials, protocol) and share code 2 with the usage errors;
//! `UnknownUser` and `ExistingUser` share code 9 of `Duplicate` / `UnknownDevice` ("the named object does
//! not exist / already exists"). The gates, for their part, do not
//! return an exit code: they use [`status_http`] or the `error-tag`.
//!
//! **J4 (WP402)**: the errors of the entry gates. [`ErrorLabel`] (the 19 `error-tag`
//! of RFC 6241 appendix A), [`ErrorType`] and [`SituationHttp`] carry the **single table**
//! `error-tag` → HTTP status of RFC 8040 §7, [`status_http`], shared by RESTCONF and
//! JSON-RPC (the NETCONF server returns the `error-tag` as is).
//!
//! `DeviceError` (14 variants of J1, WP105 §6, plus 4 of
//! J2): `UnknownDevice`, `Duplicate`, `UnknownProfile`, `UnknownCapabilities` → 3 (like `TxnError::Device`,
//! single code); `InventoryInvalid`, `InvalidName` → 2; `AbsentCredentials`, `Connection`, `IncompatibleProfile`,
//! `Data` → 3; `Models` → 8; `Storage`, `InventoryStorage`, `CorruptRecord` → 6.
//!
//! `TxnError` (17 variants of J1, WP106 §6, plus 14 of J2, WP203 §9): see [`exit_code_transaction`].
//!
//! # No secrets
//!
//! The texts (`Display`) never contain a password or token: the module
//! errors contain none (only the **names** of environment
//! variables), and `NorthError` only adds usage messages, file paths and
//! reasons. The only user names written are those the
//! administrator gives to `user ...` (`UnknownUser`, `ExistingUser`); a login refusal
//! (`Authentication`) never says whether the name or the password was wrong.
//!
//! # `Connection`: variant not written
//!
//! The WP107 brief foresees a `Connection(ConnectionError)` variant. `ConnectionError` comes from `nos-connect`, which
//! `Cargo.toml` of `nos-north` does not declare (file of WP004). In J1, every connection
//! error already arrives sorted by `nos-devices` ([`DeviceError::Connection`], code 3) or by `nos-txn` ([`TxnError::DeviceFailure`],
//! codes 3 or 10). The variant will be added with the dependency, if the
//! human decides so (see the WP107 proposal, open points).

use std::path::PathBuf;

use nos_data::errors::DataError;
use nos_devices::errors::DeviceError;
use nos_services::errors::ServiceError;
use nos_store::errors::StorageError;
use nos_txn::errors::CommitQueueError;
use nos_txn::errors::{EffectOnDevice, TxnError};
use nos_yang::errors::YangError;
use thiserror::Error;

use crate::commands::ExitCode;

/// Error of a `nos-north` command (J1 scope).
///
/// The module errors are in a `Box` (lint `result_large_err`: `parse_arguments`
/// returns a `Result<_, NorthError>`); they are built with `Box::new`.
///
/// No `From`: the choice of variant is always explicit, so that a wrapped error does
/// not change exit code through an absent-minded `?` (same principle as `TxnError`). The
/// variants `Device`, `Transaction` and `Storage` keep the module error as is; its text is taken
/// without prefix for `Device` and `Transaction` (they already name the device).
///
/// ```
/// use nos_north::commands::ExitCode;
/// use nos_north::errors::NorthError;
///
/// let e = NorthError::Usage { message: "unknown command 'bidule'".to_owned() };
/// assert_eq!(e.exit_code(), ExitCode::Usage);
/// assert!(e.to_string().contains("bidule"));
/// ```
#[derive(Debug, Error)]
pub enum NorthError {
    /// Usage error: unknown command or option, missing or malformed value, badly
    /// written path, `plan` or `apply` without modification, unknown commit. The message
    /// names what is at fault (the command, option or argument). Code 2.
    #[error("{message}")]
    Usage {
        /// What is at fault, in one sentence.
        message: String,
    },

    /// Error of `nos-devices` (inventory, reading, sync,
    /// drift). Code according to [`exit_code_device`].
    #[error("{0}")]
    Device(Box<DeviceError>),

    /// Error of `nos-txn` (plan, apply, close). Code according to [`exit_code_transaction`].
    #[error("{0}")]
    Transaction(Box<TxnError>),

    /// Error specific to the J8 commit queue.
    #[error("{0}")]
    CommitQueue(Box<CommitQueueError>),

    /// Error of the store outside a transaction (reading the log, of a version, of the copy). Code 6.
    #[error("storage: {0}")]
    Storage(Box<StorageError>),

    /// Error of `nos-data`: value refused for its type, path outside the model,
    /// edit not applicable or in conflict, invalid edit XML (construction
    /// of the changes of a `plan` or a `apply`). Nothing is sent. Code 7.
    #[error("data: {0}")]
    Data(Box<DataError>),

    /// Error of `nos-yang`: unreadable or inconsistent YANG models. Code 8.
    #[error("YANG models: {0}")]
    Models(Box<YangError>),

    /// Unreadable file (for example the edit file of `--file`). The message
    /// gives the path and the cause, never the content. Code 2.
    #[error("file '{}': {message}", .path.display())]
    Io {
        /// File path.
        path: PathBuf,
        /// Cause (text of the system error).
        message: String,
    },

    /// Invalid server configuration (global option or
    /// `--config` file: reading by WP127). Code 2.
    #[error("server configuration: {reason}")]
    ConfigServer {
        /// What is invalid, without secrets.
        reason: String,
    },

    /// **J3** (WP302): error of `nos-services` (template, service memory, cycle, registry). Code according to [`exit_code_service`]. Added at the end of the
    /// enumeration.
    #[error("{0}")]
    Service(Box<ServiceError>),

    /// **J4** (WP402): invalid TLS or SSH configuration (certificate, key, authority unreadable, refused algorithm). The message names
    /// the file or the setting, never its content. Code 2.
    #[error("TLS: {reason}")]
    Tls {
        /// What is invalid, without secrets.
        reason: String,
    },

    /// **J4**: unauthenticated connection or request (password, public key or
    /// certificate refused, or absent). `reason` never distinguishes an unknown
    /// name from a wrong password (`401` in HTTP, SSH refusal). Code 2.
    #[error("authentication refused: {reason}")]
    Authentication {
        /// General reason, without secret or hint about the account.
        reason: String,
    },

    /// **J4**: protocol error of a listener, with all the
    /// fields of an `rpc-error` (RFC 6241 §4.3): `error-type`, `error-tag`, `error-app-tag`, `error-path`,
    /// `error-message` and `error-info`. The severity is always `error`. Code 2.
    #[error("{message}")]
    Protocol {
        /// `error-type`.
        error_type: ErrorType,
        /// `error-tag`.
        label: ErrorLabel,
        /// `error-path` (XPath or JSON instance path), if known.
        path: Option<String>,
        /// `error-message`.
        message: String,
        /// `error-app-tag` (RFC 6241 §4.3, RFC 7950 §15), if known (for example `candidate-expired`).
        app_tag: Option<String>,
        /// `error-info`: pairs (element name, value), for example
        /// `("session-id", "4")` for a `lock-denied` or `("bad-element", "mtu")` for a `bad-element`. Never a secret.
        info: Vec<(String, String)>,
    },

    /// **J4**: a listener limit is exceeded (message size, number of sessions, number of requests per session). `too-big` / `413`, or session
    /// refusal; never a crash. Code 2.
    #[error("limit exceeded: {limit} (maximum {maximum})")]
    Limit {
        /// Name of the limit (`size-message`, `sessions`, `requests-by-session`).
        limit: String,
        /// Maximum configured value.
        maximum: u64,
    },

    /// **J4**: unknown user (`user delete` or `password`). Code 9.
    #[error("unknown user: {name}")]
    UnknownUser {
        /// Name given by the administrator.
        name: String,
    },

    /// **J4**: user already created (`user add`). Code 9.
    #[error("user already exists: {name}")]
    ExistingUser {
        /// Name given by the administrator.
        name: String,
    },

    /// **J4**: username rejected (1 to 64 characters from `[A-Za-z0-9._-]`, without `-` at the
    /// start) or password rejected (empty, or more than 1 024 bytes). Code 2.
    #[error("invalid user name or password: {reason}")]
    InvalidUserName {
        /// Why, without copying any password.
        reason: String,
    },

    /// **J6** (WP601): package or Python VM error: load, reload refused (schema
    /// changed, removal of a package that has instances without `--force`), VM failure, server not
    /// started. `reason` is the text of the error from `nos-compat`, **without** the type of `nos-compat`
    /// (`nos-north` does not depend on it) and without any token. Code 11 (`ExitCode::Packages`).
    #[error("packages: {reason}")]
    Packages {
        /// What is refused or failed, in one sentence, without secrets.
        reason: String,
    },

    /// Normalized error of a J7 operational command. Code determined by the J7 variant.
    #[error("{0}")]
    CommandJ7(CommandErrorJ7),
}

impl NorthError {
    /// Exit code of the error (module table). Pure function.
    ///
    /// ```
    /// use nos_north::commands::ExitCode;
    /// use nos_north::errors::NorthError;
    ///
    /// let e = NorthError::ConfigServer { reason: "data directory missing".to_owned() };
    /// assert_eq!(e.exit_code(), ExitCode::Usage);
    /// assert_eq!(e.exit_code().value(), 2);
    /// ```
    pub fn exit_code(&self) -> ExitCode {
        match self {
            NorthError::Usage { .. }
            | NorthError::Io { .. }
            | NorthError::ConfigServer { .. }
            | NorthError::Tls { .. }
            | NorthError::Authentication { .. }
            | NorthError::Protocol { .. }
            | NorthError::Limit { .. }
            | NorthError::InvalidUserName { .. } => ExitCode::Usage,
            NorthError::UnknownUser { .. } | NorthError::ExistingUser { .. } => {
                ExitCode::UnknownDevice
            }
            NorthError::Device(e) => exit_code_device(e),
            NorthError::Transaction(e) => exit_code_transaction(e),
            NorthError::Storage(e) => match e.as_ref() {
                StorageError::LeaderStep { .. } => ExitCode::LeaderStep,
                StorageError::QuorumLost
                | StorageError::ReadOnly
                | StorageError::JoinRefused { .. }
                | StorageError::UnknownCluster
                | StorageError::ExistingCluster
                | StorageError::NodeUnknown { .. }
                | StorageError::PairRefused { .. }
                | StorageError::ProtocolVersion { .. }
                | StorageError::MigrationIncompatible { .. }
                | StorageError::MigrationInProgress
                | StorageError::MigrationInterrupted
                | StorageError::MigrationUnknown => ExitCode::UnavailableCluster,
                _ => ExitCode::Storage,
            },
            NorthError::CommitQueue(e) => match e.as_ref() {
                CommitQueueError::UnknownItem { .. }
                | CommitQueueError::LockedItem { .. }
                | CommitQueueError::InProgressItem { .. }
                | CommitQueueError::QueueRollbackFailed { .. } => ExitCode::QueueItem,
                CommitQueueError::TimeoutExceeded { .. } => ExitCode::TimeoutExceeded,
                _ => ExitCode::Storage,
            },
            NorthError::Data(_) => ExitCode::ValidationDenied,
            NorthError::Models(_) => ExitCode::Models,
            NorthError::Service(e) => exit_code_service(e),
            NorthError::Packages { .. } => ExitCode::Packages,
            NorthError::CommandJ7(e) => exit_code_command_j7(e),
        }
    }
}

/// The `error-type` field of an `rpc-error` (RFC 6241 §4.3).
///
/// ```
/// use nos_north::errors::ErrorType;
///
/// assert_eq!(ErrorType::Application.text(), "application");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorType {
    /// `transport`: transport layer (SSH, TLS).
    Transport,
    /// `rpc`: message layer `rpc`.
    Rpc,
    /// `protocol`: operations layer.
    Protocol,
    /// `application`: data and content layer.
    Application,
}

impl ErrorType {
    /// Text of `error-type`. Written function (pure table).
    ///
    /// ```
    /// use nos_north::errors::ErrorType;
    ///
    /// assert_eq!(ErrorType::Transport.text(), "transport");
    /// ```
    pub fn text(self) -> &'static str {
        match self {
            ErrorType::Transport => "transport",
            ErrorType::Rpc => "rpc",
            ErrorType::Protocol => "protocol",
            ErrorType::Application => "application",
        }
    }
}

/// One `error-tag` of RFC 6241 Appendix A: the 19 values in force (`partial-operation`, obsolete
/// in the RFC, is not included).
///
/// ```
/// use nos_north::errors::ErrorLabel;
///
/// assert_eq!(ErrorLabel::ALL_ITEMS.len(), 19);
/// assert_eq!(ErrorLabel::LockDenied.text(), "lock-denied");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorLabel {
    /// `in-use`.
    InUse,
    /// `invalid-value`.
    InvalidValue,
    /// `too-big`.
    TooBig,
    /// `missing-attribute`.
    MissingAttribute,
    /// `bad-attribute`.
    BadAttribute,
    /// `unknown-attribute`.
    UnknownAttribute,
    /// `missing-element`.
    MissingElement,
    /// `bad-element`.
    BadElement,
    /// `unknown-element`.
    UnknownElement,
    /// `unknown-namespace`.
    UnknownNamespace,
    /// `access-denied`.
    AccessDenied,
    /// `lock-denied`.
    LockDenied,
    /// `resource-denied`.
    ResourceDenied,
    /// `rollback-failed`.
    RollbackFailed,
    /// `data-exists`.
    DataExists,
    /// `data-missing`.
    DataMissing,
    /// `operation-not-supported`.
    OperationNotSupported,
    /// `operation-failed`.
    OperationFailed,
    /// `malformed-message`.
    MalformedMessage,
}

impl ErrorLabel {
    /// The 19 values, in the order of RFC 6241 Appendix A.
    pub const ALL_ITEMS: [ErrorLabel; 19] = [
        ErrorLabel::InUse,
        ErrorLabel::InvalidValue,
        ErrorLabel::TooBig,
        ErrorLabel::MissingAttribute,
        ErrorLabel::BadAttribute,
        ErrorLabel::UnknownAttribute,
        ErrorLabel::MissingElement,
        ErrorLabel::BadElement,
        ErrorLabel::UnknownElement,
        ErrorLabel::UnknownNamespace,
        ErrorLabel::AccessDenied,
        ErrorLabel::LockDenied,
        ErrorLabel::ResourceDenied,
        ErrorLabel::RollbackFailed,
        ErrorLabel::DataExists,
        ErrorLabel::DataMissing,
        ErrorLabel::OperationNotSupported,
        ErrorLabel::OperationFailed,
        ErrorLabel::MalformedMessage,
    ];

    /// Exact text of `error-tag`. Written function (pure table).
    ///
    /// ```
    /// use nos_north::errors::ErrorLabel;
    ///
    /// assert_eq!(ErrorLabel::DataExists.text(), "data-exists");
    /// ```
    pub fn text(self) -> &'static str {
        match self {
            ErrorLabel::InUse => "in-use",
            ErrorLabel::InvalidValue => "invalid-value",
            ErrorLabel::TooBig => "too-big",
            ErrorLabel::MissingAttribute => "missing-attribute",
            ErrorLabel::BadAttribute => "bad-attribute",
            ErrorLabel::UnknownAttribute => "unknown-attribute",
            ErrorLabel::MissingElement => "missing-element",
            ErrorLabel::BadElement => "bad-element",
            ErrorLabel::UnknownElement => "unknown-element",
            ErrorLabel::UnknownNamespace => "unknown-namespace",
            ErrorLabel::AccessDenied => "access-denied",
            ErrorLabel::LockDenied => "lock-denied",
            ErrorLabel::ResourceDenied => "resource-denied",
            ErrorLabel::RollbackFailed => "rollback-failed",
            ErrorLabel::DataExists => "data-exists",
            ErrorLabel::DataMissing => "data-missing",
            ErrorLabel::OperationNotSupported => "operation-not-supported",
            ErrorLabel::OperationFailed => "operation-failed",
            ErrorLabel::MalformedMessage => "malformed-message",
        }
    }

    /// Reads an `error-tag` text (for example that of `DataError::netconf_label`). `None` if
    /// the text is not one of the 19 values. `partial-operation` (obsolete) falls back to
    /// `operation-failed`. Written function.
    ///
    /// ```
    /// use nos_north::errors::ErrorLabel;
    ///
    /// assert_eq!(ErrorLabel::from_text("too-big"), Some(ErrorLabel::TooBig));
    /// assert_eq!(
    ///     ErrorLabel::from_text("partial-operation"),
    ///     Some(ErrorLabel::OperationFailed)
    /// );
    /// assert_eq!(ErrorLabel::from_text("autre"), None);
    /// ```
    pub fn from_text(text: &str) -> Option<ErrorLabel> {
        if text == "partial-operation" {
            return Some(ErrorLabel::OperationFailed);
        }
        ErrorLabel::ALL_ITEMS
            .into_iter()
            .find(|label| label.text() == text)
    }
}

/// The HTTP case where an error occurs, when RFC 8040 §7 allows several statuses for
/// the same `error-tag`. Entry of [`status_http`].
///
/// ```
/// use nos_north::errors::SituationHttp;
///
/// assert_eq!(SituationHttp::General, SituationHttp::default());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum SituationHttp {
    /// General case (default status of the tag).
    #[default]
    General,
    /// `invalid-value`: the target resource does not exist (`404`).
    AbsentTargetResource,
    /// `invalid-value`: `Accept` that the server does not serve (`406`).
    RepresentationNotServed,
    /// `access-denied`: the client is not authenticated (`401`).
    NotAuthenticated,
    /// `operation-not-supported`: method refused on this resource (`405`).
    MethodDenied,
    /// `operation-failed`: precondition `If-Match` or `If-Unmodified-Since` false (`412`).
    FalsePrecondition,
    /// `too-big`: it is the **response** that is too large (`400`).
    ResponseTooBig,
    /// `invalid-value`: body content type not supported (`415`).
    UnsupportedMediaType,
}

/// **Single table** `error-tag` → HTTP status (RFC 8040 §7, `RFC8040-7.1-MUST-2`), shared by
/// RESTCONF and JSON-RPC. Written function, pure, `match` exhaustive over the 19 `error-tag`.
///
/// | `error-tag` | General case | Other cases |
/// |---|---|---|
/// | `in-use`, `lock-denied`, `resource-denied`, `data-exists`, `data-missing` | 409 | |
/// | `invalid-value` | 400 | 404 (target absent), 406 (`Accept`), 415 (content type) |
/// | `too-big` | 413 | 400 (response too large) |
/// | `missing-attribute`, `bad-attribute`, `unknown-attribute`, `missing-element`, `bad-element`, `unknown-element`, `unknown-namespace`, `malformed-message` | 400 | |
/// | `access-denied` | 403 | 401 (not authenticated) |
/// | `rollback-failed` | 500 | |
/// | `operation-not-supported` | 501 | 405 (method refused) |
/// | `operation-failed` | 500 | 412 (precondition false) |
///
/// ```
/// use nos_north::errors::{status_http, ErrorLabel, SituationHttp};
///
/// assert_eq!(status_http(ErrorLabel::DataExists, SituationHttp::General), 409);
/// assert_eq!(status_http(ErrorLabel::InvalidValue, SituationHttp::AbsentTargetResource), 404);
/// assert_eq!(status_http(ErrorLabel::AccessDenied, SituationHttp::NotAuthenticated), 401);
/// assert_eq!(status_http(ErrorLabel::InvalidValue, SituationHttp::UnsupportedMediaType), 415);
/// ```
pub fn status_http(label: ErrorLabel, situation: SituationHttp) -> u16 {
    match label {
        ErrorLabel::InUse
        | ErrorLabel::LockDenied
        | ErrorLabel::ResourceDenied
        | ErrorLabel::DataExists
        | ErrorLabel::DataMissing => 409,
        ErrorLabel::InvalidValue => match situation {
            SituationHttp::AbsentTargetResource => 404,
            SituationHttp::RepresentationNotServed => 406,
            SituationHttp::UnsupportedMediaType => 415,
            _ => 400,
        },
        ErrorLabel::TooBig => match situation {
            SituationHttp::ResponseTooBig => 400,
            _ => 413,
        },
        ErrorLabel::MissingAttribute
        | ErrorLabel::BadAttribute
        | ErrorLabel::UnknownAttribute
        | ErrorLabel::MissingElement
        | ErrorLabel::BadElement
        | ErrorLabel::UnknownElement
        | ErrorLabel::UnknownNamespace
        | ErrorLabel::MalformedMessage => 400,
        ErrorLabel::AccessDenied => match situation {
            SituationHttp::NotAuthenticated => 401,
            _ => 403,
        },
        ErrorLabel::RollbackFailed => 500,
        ErrorLabel::OperationNotSupported => match situation {
            SituationHttp::MethodDenied => 405,
            _ => 501,
        },
        ErrorLabel::OperationFailed => match situation {
            SituationHttp::FalsePrecondition => 412,
            _ => 500,
        },
    }
}

/// `error-type` and `error-tag` of a [`NorthError`] as the listeners present it. The body is
/// written by WP411; the table is in the WP402 proposal (§ 8): `Protocol` keeps its fields;
/// `Usage` gives `application` / `invalid-value`; `Data` takes up `DataError::netconf_label`;
/// `Transaction`, `Device`, `Storage`, `Service`, `Packages` (J6) give `application` / `operation-failed`
/// (`lock-denied` for a refused lock, `in-use` for a transaction conflict or a confirmation in
/// progress); `Limit` gives `protocol` / `too-big`; `Authentication` gives `protocol` /
/// `access-denied`; `Tls` gives `transport` / `operation-failed`.
///
/// ```no_run
/// use nos_north::errors::{label_of, NorthError};
///
/// let e = NorthError::Usage { message: "malformed path".to_owned() };
/// let (error_type, label) = label_of(&e);
/// println!("{} {}", error_type.text(), label.text());
/// ```
pub fn label_of(error: &NorthError) -> (ErrorType, ErrorLabel) {
    match error {
        NorthError::Usage { .. }
        | NorthError::InvalidUserName { .. }
        | NorthError::ExistingUser { .. } => (ErrorType::Application, ErrorLabel::InvalidValue),
        NorthError::UnknownUser { .. } => (ErrorType::Application, ErrorLabel::DataMissing),
        NorthError::Device(_)
        | NorthError::Transaction(_)
        | NorthError::CommitQueue(_)
        | NorthError::Storage(_)
        | NorthError::Service(_)
        | NorthError::Io { .. }
        | NorthError::ConfigServer { .. }
        | NorthError::Packages { .. }
        | NorthError::Tls { .. } => (ErrorType::Application, ErrorLabel::OperationFailed),
        NorthError::CommandJ7(CommandErrorJ7::AccessDenied) => {
            (ErrorType::Protocol, ErrorLabel::AccessDenied)
        }
        NorthError::CommandJ7(CommandErrorJ7::AbsentResource) => {
            (ErrorType::Application, ErrorLabel::DataMissing)
        }
        NorthError::CommandJ7(CommandErrorJ7::UnknownCommand)
        | NorthError::CommandJ7(CommandErrorJ7::InvalidArgument) => {
            (ErrorType::Application, ErrorLabel::InvalidValue)
        }
        NorthError::CommandJ7(CommandErrorJ7::PersistentFailure)
        | NorthError::CommandJ7(CommandErrorJ7::Execution) => {
            (ErrorType::Application, ErrorLabel::OperationFailed)
        }
        NorthError::Data(e) => (
            ErrorType::Application,
            ErrorLabel::from_text(e.netconf_label()).unwrap_or(ErrorLabel::OperationFailed),
        ),
        NorthError::Models(_) => (ErrorType::Application, ErrorLabel::OperationFailed),
        NorthError::Authentication { .. } => (ErrorType::Protocol, ErrorLabel::AccessDenied),
        NorthError::Protocol {
            error_type, label, ..
        } => (*error_type, *label),
        NorthError::Limit { .. } => (ErrorType::Protocol, ErrorLabel::TooBig),
    }
}

/// Exit code of J7 errors, without including the offending argument or the resource identifier.
pub fn exit_code_command_j7(error: &CommandErrorJ7) -> ExitCode {
    match error {
        CommandErrorJ7::UnknownCommand
        | CommandErrorJ7::AccessDenied
        | CommandErrorJ7::InvalidArgument => ExitCode::Usage,
        CommandErrorJ7::AbsentResource => ExitCode::UnknownDevice,
        CommandErrorJ7::PersistentFailure => ExitCode::Storage,
        CommandErrorJ7::Execution => ExitCode::Device,
    }
}

/// Converts a J7 error into a listener error without copying the offending value.
pub fn northbound_command_j7_error(error: CommandErrorJ7) -> NorthError {
    NorthError::CommandJ7(error)
}

/// Exit code of a [`TxnError`]: the full table of 30 variants (17 of J1, §6 of the
/// WP106 proposal, and 14 of J2, §9 of WP203). `match` exhaustive.
///
/// | Variant | Code | Meaning |
/// |---|---|---|
/// | `ValidationDenied`, `Data`, **J2** `DeviceValidationDenied` | 7 | validation refused, nothing sent |
/// | `DifferentFingerprint`, `ExpiredPlan`, `UnfinishedTransaction` | 5 | recompute the plan (after `sync-from` for the last one) |
/// | `VerificationFailed`, `UnverifiedApplication` | 4 | the device was modified |
/// | `OutOfSync` | 1 | drift detected, nothing sent |
/// | `DeviceFailure` with effect `Unchanged` | 3 | connection or device, `running` unchanged |
/// | `DeviceFailure` with effect `Uncertain` | 10 | effect unknown: run `check-sync` |
/// | `DeviceFailure` with effect `Modified` | 4 | the device was modified (`apply_plan` does not produce it) |
/// | `Device` | 3 | error in `nos-devices` before any contact (see below) |
/// | `Storage`, `UnrecordedCopy` | 6 | `UnrecordedCopy`: the device is modified |
/// | `UnknownDevice`, `DeviceNotSynchronized` | 9 | |
/// | `DifferentDevice`, `InvalidFingerprint`, `InvalidIdentifier` | 2 | usage error |
/// | **J2** `TransactionConflict`, `LockNotObtained`, `ConfirmationExpired` | 5 | recompute the plan, retry, or `transaction resume` |
/// | **J2** `IncompleteAbandon`, `ManualChangeDetected` | 10 | effect unknown on at least one device: `transaction resume` (with `--overwrite` for the second) |
/// | **J2** `UnknownConfirmation` | 9 | no confirmation for this identifier |
/// | **J2** `LockAlreadyHeld`, `UnsupportedConfirmation`, `AmbiguousConfirmation`, `InvalidToken`, `DeviceAlreadyModified`, `EmptyTransaction`, `InvalidSettings` | 2 | usage error |
///
/// `Device(e)` returns **3**, whatever `e`: this is the WP106 table (`Device` → 3).
/// It is the variant filed under `nos-txn` itself (missing identifiers, incompatible profile,
/// unknown capabilities, unreadable inventory); the inventory errors of the command
/// (`device <id> add`, `remove`) go through [`NorthError::Device`] and
/// [`exit_code_device`], which distinguishes the cases.
///
/// ```
/// use nos_north::commands::ExitCode;
/// use nos_north::errors::exit_code_transaction;
/// use nos_store::engine::DeviceId;
/// use nos_txn::errors::TxnError;
///
/// # fn example() -> Result<(), nos_store::errors::StorageError> {
/// let e = TxnError::UnknownDevice { device: DeviceId::new("r9")? };
/// assert_eq!(exit_code_transaction(&e), ExitCode::UnknownDevice);
/// # Ok(()) }
/// ```
pub fn exit_code_transaction(error: &TxnError) -> ExitCode {
    match error {
        TxnError::ValidationDenied(_)
        | TxnError::BlockedPlan { .. }
        | TxnError::Rules(_)
        | TxnError::DeviceValidationDenied { .. }
        | TxnError::Data(_) => ExitCode::ValidationDenied,
        TxnError::Audit(_) => ExitCode::Storage,
        TxnError::DifferentFingerprint { .. }
        | TxnError::ExpiredPlan { .. }
        | TxnError::UnfinishedTransaction { .. } => ExitCode::ExpiredPlan,
        TxnError::VerificationFailed { .. } | TxnError::UnverifiedApplication { .. } => {
            ExitCode::VerificationFailed
        }
        TxnError::OutOfSync { .. } => ExitCode::Drift,
        TxnError::DeviceFailure { effect, .. } => match effect {
            EffectOnDevice::Unchanged => ExitCode::Device,
            EffectOnDevice::Uncertain => ExitCode::UnknownEffect,
            EffectOnDevice::Modified => ExitCode::VerificationFailed,
        },
        TxnError::Device(_) => ExitCode::Device,
        TxnError::Storage(_) | TxnError::UnrecordedCopy { .. } => ExitCode::Storage,
        TxnError::UnknownDevice { .. } | TxnError::DeviceNotSynchronized { .. } => {
            ExitCode::UnknownDevice
        }
        TxnError::DifferentDevice { .. }
        | TxnError::InvalidFingerprint { .. }
        | TxnError::InvalidIdentifier { .. } => ExitCode::Usage,
        // J2 (WP203): see the § 9 table of the proposal.
        TxnError::TransactionConflict { .. }
        | TxnError::LockNotObtained { .. }
        | TxnError::ConfirmationExpired { .. } => ExitCode::ExpiredPlan,
        TxnError::IncompleteAbandon { .. } | TxnError::ManualChangeDetected { .. } => {
            ExitCode::UnknownEffect
        }
        TxnError::UnknownConfirmation { .. } => ExitCode::UnknownDevice,
        TxnError::LockAlreadyHeld { .. }
        | TxnError::UnsupportedConfirmation { .. }
        | TxnError::AmbiguousConfirmation { .. }
        | TxnError::InvalidToken { .. }
        | TxnError::DeviceAlreadyModified { .. }
        | TxnError::EmptyTransaction
        | TxnError::InvalidSettings { .. } => ExitCode::Usage,
    }
}

/// Exit code of a [`DeviceError`] (14 variants of J1, WP105 §6, plus 4 of J2). `match`
/// exhaustive.
///
/// | Variant | Code |
/// |---|---|
/// | `UnknownDevice`, `Duplicate`, `UnknownProfile` | 9 |
/// | `UnknownCapabilities` | 3 (same code for `TxnError::Device` and for `NorthError::Device`: single code) |
/// | `AbsentCredentials`, `Connection`, `IncompatibleProfile` | 3 |
/// | `Data` | 3 (reading the device) |
/// | `Models` | 8 |
/// | `Storage`, `InventoryStorage`, `CorruptRecord` | 6 |
/// | `InventoryInvalid`, `InvalidName` | 2 (field or name refused: usage error) |
/// | **J2** `AbsentMasterKey`, `DecryptionImpossible` | 3 (the credentials are not usable) |
/// | **J2** `InvalidMasterKey`, `InvalidModification` | 2 (setting or value refused) |
///
/// ```
/// use nos_devices::errors::DeviceError;
/// use nos_north::commands::ExitCode;
/// use nos_north::errors::exit_code_device;
///
/// let e = DeviceError::InvalidName { name: "a b".to_owned(), reason: "forbidden character".to_owned() };
/// assert_eq!(exit_code_device(&e), ExitCode::Usage);
/// ```
pub fn exit_code_device(error: &DeviceError) -> ExitCode {
    match error {
        DeviceError::UnknownDevice { .. }
        | DeviceError::Duplicate { .. }
        | DeviceError::UnknownProfile { .. } => ExitCode::UnknownDevice,
        DeviceError::UnknownCapabilities { .. }
        | DeviceError::AbsentCredentials { .. }
        | DeviceError::Connection { .. }
        | DeviceError::IncompatibleProfile { .. }
        | DeviceError::Data { .. } => ExitCode::Device,
        DeviceError::Models { .. } => ExitCode::Models,
        DeviceError::Storage { .. }
        | DeviceError::InventoryStorage { .. }
        | DeviceError::CorruptRecord { .. } => ExitCode::Storage,
        DeviceError::InventoryInvalid { .. } | DeviceError::InvalidName { .. } => ExitCode::Usage,
        // J2 (WP203).
        DeviceError::AbsentMasterKey { .. } | DeviceError::DecryptionImpossible { .. } => {
            ExitCode::Device
        }
        DeviceError::InvalidMasterKey { .. } | DeviceError::InvalidModification { .. } => {
            ExitCode::Usage
        }
        // F2 (Southbound Onboarding authgroups).
        DeviceError::UnknownAuthgroup { .. } => ExitCode::UnknownDevice,
        DeviceError::InvalidAuthgroup { .. } | DeviceError::AuthgroupInUse { .. } => {
            ExitCode::Usage
        }
    }
}

/// Exit code of a [`ServiceError`] (J3, WP302 §9). `match` exhaustive, without wildcard branch.
///
/// | Variant | Code |
/// |---|---|
/// | `UnknownServicePoint`, `InstanceUnknown`, `InstanceAlreadyExisting` | 9 |
/// | `OperationsConflict`, `ServicePointAlreadyRecorded`, `UnavailableFormat`, `InvalidDevice` | 2 |
/// | `MemoryStorage`, `CorruptedMemory` | 6 |
/// | `Template`, `UnknownTemplate`, `Data`, `CallbackFailed`, `LimitExceeded` | 7 |
/// | `AbsentDeviceSchema` | 8 |
/// | `ServiceConflict` | 5 (recompute the plan) |
/// | `Transaction(e)` | [`exit_code_transaction`] |
///
/// ```
/// use nos_north::commands::ExitCode;
/// use nos_north::errors::exit_code_service;
/// use nos_services::errors::ServiceError;
///
/// let e = ServiceError::UnknownServicePoint { point: "vpn".to_owned() };
/// assert_eq!(exit_code_service(&e), ExitCode::UnknownDevice);
/// ```
pub fn exit_code_service(error: &ServiceError) -> ExitCode {
    match error {
        ServiceError::UnknownServicePoint { .. }
        | ServiceError::InstanceUnknown { .. }
        | ServiceError::InstanceAlreadyExisting { .. } => ExitCode::UnknownDevice,
        ServiceError::OperationsConflict { .. }
        | ServiceError::ServicePointAlreadyRecorded { .. }
        | ServiceError::UnavailableFormat { .. }
        | ServiceError::InvalidDevice { .. } => ExitCode::Usage,
        ServiceError::MemoryStorage { .. } | ServiceError::CorruptedMemory { .. } => {
            ExitCode::Storage
        }
        ServiceError::Template(_)
        | ServiceError::UnknownTemplate { .. }
        | ServiceError::Data(_)
        | ServiceError::CallbackFailed { .. }
        | ServiceError::LimitExceeded { .. }
        | ServiceError::ResourceManager(_) => ExitCode::ValidationDenied,
        ServiceError::AbsentDeviceSchema { .. } => ExitCode::Models,
        ServiceError::ServiceConflict { .. } => ExitCode::ExpiredPlan,
        ServiceError::Transaction(e) => exit_code_transaction(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn j6_error_packages_uses_code_11_and_text_without_secret() {
        // exigence: NSO-PKG-CHARGEMENT-03
        let error = NorthError::Packages {
            reason: "reload refused".to_owned(),
        };
        assert_eq!(error.exit_code(), ExitCode::Packages);
        assert_eq!(error.exit_code().value(), 11);
        assert_eq!(error.to_string(), "packages: reload refused");
    }

    #[test]
    fn code_transaction_j2_remains_stable() {
        let error = TxnError::EmptyTransaction;
        assert_eq!(exit_code_transaction(&error), ExitCode::Usage);
    }

    #[test]
    fn instance_service_missing_keeps_unknown_device_code() {
        let path = nos_data::path::DataPath::root();
        let error = NorthError::Service(Box::new(ServiceError::InstanceUnknown {
            instance: nos_services::memory::IdInstance::from_path(&path),
        }));
        assert_eq!(error.exit_code(), ExitCode::UnknownDevice);
    }

    #[test]
    fn authentication_error_is_access_denied() {
        let error = NorthError::Authentication {
            reason: "refusal".to_owned(),
        };
        assert_eq!(
            label_of(&error),
            (ErrorType::Protocol, ErrorLabel::AccessDenied)
        );
    }
}

/// Normalized errors of the WP710 NACM engine.
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum NacmError {
    /// The client is not authorized to read or modify the target.
    #[error("accès refusé")]
    AccessDenied,
    /// The requested `ietf-netconf-acm` model is missing or incompatible.
    #[error("invalid NACM model")]
    InvalidModel,
    /// The configuration contains a contradictory or malformed rule.
    #[error("invalid NACM configuration")]
    InvalidConfiguration,
    /// The user is absent from the identity snapshot.
    #[error("unknown NACM user")]
    UnknownUser,
    /// A rule cannot be evaluated unambiguously.
    #[error("invalid NACM rule")]
    InvalidRule,
    /// The read was refused without revealing the target.
    #[error("accès refusé")]
    ReadDenied,
    /// The NACM configuration could not be loaded.
    #[error("NACM configuration unavailable")]
    Configuration,
}

/// Normalized errors of the WP716 notification manager.
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum NorthFlowError {
    /// Stream name absent from the published catalog.
    #[error("unknown event stream")]
    UnknownFlow,
    /// Replay purged; RFC 8639 refuses without watermark with `reason = replay-unsupported`.
    #[error("replay not available")]
    ReplayUnavailable,
    /// The targeted subscription no longer exists.
    #[error("unknown subscription")]
    UnknownSubscription,
    /// The subscriber's queue has reached its maximum capacity.
    #[error("event buffer full")]
    FullBuffer,
    /// Event serialization failure.
    #[error("event encoding impossible")]
    Encoding,
    /// Stream access permission denied.
    #[error("stream access refused")]
    AccessDenied,
    /// Capability absent or above the configured limit.
    #[error("invalid subscription capacity")]
    AbsentCapability,
    /// Invalid time window or subscription form.
    #[error("invalid subscription request")]
    InvalidRequest,
    /// Subscription manager not connected.
    #[error("subscription manager unavailable")]
    Unavailable,
}

/// Errors from the RESTCONF event endpoint.
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum RestconfEventError {
    /// Event service unavailable.
    #[error("event stream unavailable")]
    Unavailable,
    /// NACM permission absent.
    #[error("stream access refused")]
    Nacm,
    /// Payload cannot be encoded.
    #[error("event encoding impossible")]
    Encoding,
    /// Maximum payload size reached.
    #[error("event size exceeded (maximum {maximum} bytes)")]
    SizeExceeded {
        /// Maximum accepted size.
        maximum: usize,
    },
    /// Stream timeout exceeded.
    #[error("stream timeout exceeded")]
    TimeoutExceeded,
}

/// Normalized errors of J7 operational commands.
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum CommandErrorJ7 {
    /// Command name not recognized by the J7 parser.
    #[error("unknown J7 command")]
    UnknownCommand,
    /// NACM denial before any business call.
    #[error("accès refusé")]
    AccessDenied,
    /// Argument missing, malformed or out of bounds.
    #[error("invalid J7 argument")]
    InvalidArgument,
    /// Requested resource absent; the identifier is not included.
    #[error("missing resource")]
    AbsentResource,
    /// Persistent failure of the business service.
    #[error("business service unavailable")]
    PersistentFailure,
    /// Other business failure without sensitive detail.
    #[error("J7 command execution impossible")]
    Execution,
}

#[cfg(test)]
mod tests_commands_j7 {
    use super::{
        CommandErrorJ7, ErrorLabel, ErrorType, exit_code_command_j7, label_of,
        northbound_command_j7_error,
    };
    use crate::commands::ExitCode;

    #[test]
    fn conversion_j7_keeps_code_and_category_without_user_detail() {
        let error = northbound_command_j7_error(CommandErrorJ7::AccessDenied);
        assert_eq!(error.exit_code(), ExitCode::Usage);
        assert_eq!(
            label_of(&error),
            (ErrorType::Protocol, ErrorLabel::AccessDenied)
        );
        assert_eq!(error.to_string(), "accès refusé");
    }

    #[test]
    fn absent_resources_keep_expected_northbound_code() {
        let error = CommandErrorJ7::AbsentResource;
        assert_eq!(exit_code_command_j7(&error), ExitCode::UnknownDevice);
        assert_eq!(
            label_of(&northbound_command_j7_error(error)),
            (ErrorType::Application, ErrorLabel::DataMissing)
        );
    }
}

#[cfg(test)]
mod tests_j8 {
    use super::NorthError;
    use crate::commands::ExitCode;
    use nos_store::errors::StorageError;
    use nos_txn::commit_queue::IdElement;
    use nos_txn::errors::CommitQueueError;

    #[test]
    fn queue_j8_errors_keep_their_codes() {
        let element = NorthError::CommitQueue(Box::new(CommitQueueError::UnknownItem {
            id: IdElement(99),
        }));
        let timeout = NorthError::CommitQueue(Box::new(CommitQueueError::TimeoutExceeded {
            id: IdElement(12),
        }));
        assert_eq!(element.exit_code(), ExitCode::QueueItem);
        assert_eq!(timeout.exit_code(), ExitCode::TimeoutExceeded);
    }

    #[test]
    fn follower_denial_keeps_j8_code() {
        let error = NorthError::Storage(Box::new(StorageError::LeaderStep {
            known_leader: Some("a.example:4570".to_owned()),
        }));
        assert_eq!(error.exit_code(), ExitCode::LeaderStep);
    }
}
