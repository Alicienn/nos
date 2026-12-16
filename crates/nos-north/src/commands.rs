//! Commands of the simple command-line interface (J1): contract of WP107, body of WP125.
//!
//! Commands are subcommands of the `nos-server` binary. In J1 they run in-process
//! (no daemon): [`execute`] is the single entry point (parsing, execution by a [`Engine`],
//! formatting). The exact grammar, one output example per command and the
//! table of exit codes are in the proposal `agentwork/proposals/contrats/WP107-contrat-commands-j1.md`.
//!
//! # Grammar
//!
//! Global options **before** the command (`--config`, `--data`, `--schema-cache`, `--profiles`,
//! each once, value in the next argument):
//!
//! ```text
//! nos-server [globals] help | --help | -h
//! nos-server [globals] devices                  (alias: device list)
//! nos-server [globals] device <id> add --host <address> [--port <n>] [--profile <name>]
//!                       [--ned-id <identity>] --host-fingerprint <sha256>
//!                       --var-user <VARIABLE> --var-password <VARIABLE>
//! nos-server [globals] device <id> remove
//! nos-server [globals] device <id> load-models
//! nos-server [globals] device <id> sync-from
//! nos-server [globals] device <id> check-sync
//! nos-server [globals] device <id> acknowledge [--reason <text>] [--confirm] [--author <name>]
//! nos-server [globals] device <id> compare-config
//! nos-server [globals] device <id> show-config [<path>]
//! nos-server [globals] device <id> plan <modification>... [--format text|xml]
//! nos-server [globals] device <id> apply <modification>... [--fingerprint <hex>]
//!                       [--message <text>] [--author <name>]
//! nos-server [globals] history [--device <id>] [--limit <n>] [--markers]
//! nos-server [globals] history <number> [--device <id>]
//!
//! <change> := --set <path>=<value> | --delete <path> | --file <edition.xml>
//! ```
//!
//! # Common rules
//!
//! - An option's value is **always the next argument**, whatever it contains
//!   (`--opt=value` does not exist). An option given twice (except `--set`, `--delete`, `--file`) is a
//!   usage error. An option unknown for the command, a missing value, or an extra
//!   argument: usage error (exit code 2) naming the command and the option.
//! - **No option takes a secret** (`BRIEF-SEC-1`): `add` receives **names** of
//!   environment variables. Values are read only by `nos-devices`, at connection.
//! - Output: stable text, without colour, UTF-8. Results go to
//!   standard output, errors and warnings to standard error (`error : <text>`).
//! - The exit code is that of [`ExitCode`]; an error gives that
//!   of [`NorthError::exit_code`](crate::errors::NorthError::exit_code).
//!
//! # Example
//!
//! ```no_run
//! use nos_north::commands::{execute, Engine};
//!
//! # async fn example<M: Engine>(engine: &M) {
//! let args: Vec<String> = ["--data", "./nos-donnees", "devices"].map(String::from).to_vec();
//! let (mut stdout, mut stderr) = (std::io::stdout(), std::io::stderr());
//! let code = execute(&args, engine, &mut stdout, &mut stderr).await;
//! std::process::exit(i32::from(code.value()));
//! # }
//! ```

use std::future::Future;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const NED_ID_DEFAULT_PROFILE: &str = "nos-ned-id-default";

use nos_data::codec_xml::{DecodingOptions, EncodingOptions, decoder_edition_xml, encoder_xml};
use nos_data::errors::DataError;
use nos_data::merge::{Edition, OperationKind};
use nos_data::path::DataPath;
use nos_data::tree::DataTree;
use nos_devices::drifts::{DriftReport, SyncState};
use nos_devices::inventory::Device;
use nos_devices::sync::SyncReport;
use nos_store::engine::{CommitNumber, DeviceId, Timestamp};
use nos_store::errors::StorageError;
use nos_store::format::RecordedChange;
use nos_store::history_log::{CommitSummary, DetailCommit};
use nos_txn::application::{ApplicationReport, ApplicationResult};
use nos_txn::errors::{CommitQueueError, TxnError};
use nos_txn::plan::{ModificationTarget, Plan, PlanFingerprint};
use nos_txn::tracked::{BrandKind, TransactionState, UnfinishedTransaction};
use nos_yang::context::YangContext;

use crate::errors::NorthError;

#[cfg(any(target_os = "linux", target_os = "android"))]
const OPENING_NOT_BLOCKING: i32 = 0o4000;
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(any(
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "powerpc",
        target_arch = "powerpc64"
    ))
))]
const OPENING_WITHOUT_LINK: i32 = 0o400000;
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "powerpc",
        target_arch = "powerpc64"
    )
))]
const OPENING_WITHOUT_LINK: i32 = 0o100000;
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const OPENING_NOT_BLOCKING: i32 = 0x4;
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const OPENING_WITHOUT_LINK: i32 = 0x100;

/// Exit code of a command. The numeric values are **mandated** (`value`).
///
/// | Code | Variant | Meaning |
/// |---|---|---|
/// | 0 | `Success` | success, or in sync |
/// | 1 | `Drift` | drift detected (`check-sync`, `compare-config`), never synchronized, or `OutOfSync` |
/// | 2 | `Usage` | usage error |
/// | 3 | `Device` | connection or device error, `running` unchanged |
/// | 4 | `VerificationFailed` | verification failed after apply: the device has been modified |
/// | 5 | `ExpiredPlan` | stale plan, different fingerprint, or transaction to resolve |
/// | 6 | `Storage` | storage error |
/// | 7 | `ValidationDenied` | validation refused (data) |
/// | 8 | `Models` | YANG model error |
/// | 9 | `UnknownDevice` | unknown device, duplicate, unknown profile, missing copy, unknown confirmation |
/// | 10 | `UnknownEffect` | unknown effect on the device: run `check-sync` |
/// | 11 | `Packages` | **J6**: package or Python VM error (loading, reload refused, VM) |
///
/// ```
/// use nos_north::commands::ExitCode;
///
/// assert_eq!(ExitCode::Success.value(), 0);
/// assert_eq!(ExitCode::UnknownEffect.value(), 10);
/// assert_eq!(u8::from(ExitCode::Drift), 1);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ExitCode {
    /// 0: success, or in sync.
    Success = 0,
    /// 1: drift detected.
    Drift = 1,
    /// 2: usage error.
    Usage = 2,
    /// 3: connection or device error (`running` unchanged).
    Device = 3,
    /// 4: verification failed or not performed after apply (device modified).
    VerificationFailed = 4,
    /// 5: stale plan, different fingerprint, transaction to resolve.
    ExpiredPlan = 5,
    /// 6: storage error.
    Storage = 6,
    /// 7: validation refused.
    ValidationDenied = 7,
    /// 8: YANG model error.
    Models = 8,
    /// 9: unknown device, duplicate, unknown profile, device without copy, unknown confirmation.
    UnknownDevice = 9,
    /// 10: effect on the device unknown (`commit` without response): run `check-sync`.
    UnknownEffect = 10,
    /// 11: **J6** (WP601), first free code after J2 to J5: package or Python VM error.
    Packages = 11,
    /// 20: write refused on a follower.
    LeaderStep = 20,
    /// 21: cluster unavailable or action refused.
    UnavailableCluster = 21,
    /// 22: action error on a queue item.
    QueueItem = 22,
    /// 23: timeout of an item exceeded.
    TimeoutExceeded = 23,
}

impl ExitCode {
    /// The numeric value of the code, the one the process returns.
    ///
    /// ```
    /// assert_eq!(nos_north::commands::ExitCode::Storage.value(), 6);
    /// ```
    pub fn value(self) -> u8 {
        self as u8
    }
}

// Types and ports reserved for the J8 scale commands (WP820).
pub use nos_txn::commit_queue::{ItemState, QueueFilter};

/// Options passed by `apply` to the queue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliQueueOptions {
    /// Queue insertion mode.
    pub send: Option<nos_txn::commit_queue::Dispatch>,
    /// Requested atomic mode.
    pub mode: Option<nos_txn::commit_queue::Mode>,
    /// Policy applied on error.
    pub option_error: Option<nos_txn::commit_queue::ErrorOption>,
    /// Requests locking of the devices.
    pub lock: bool,
    /// Blocks the following items.
    pub block_the_others: bool,
}

/// Local summary of the state of a protocol update.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SummaryState {
    /// Update not yet started.
    Waiting,
    /// Update active on a member.
    NodeInProgress,
    /// The target protocol is active.
    ActiveProtocol,
    /// Update cancelled.
    WasCancelled,
    /// Update failed.
    Failure,
}

/// State of the update procedure exposed by the CLI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateSummary {
    /// Aggregated state.
    pub state: SummaryState,
    /// Node concerned, if a step is in progress.
    pub node: Option<u64>,
    /// Readable step, without sensitive data.
    pub step: Option<String>,
}

/// Commands for the queue, cluster and update of J8.
#[derive(Debug, Clone)]
pub enum CommandJ8 {
    /// Shows the filtered queue items.
    QueueList(QueueFilter),
    /// Shows the detail of an item.
    QueueDetail(IdElement),
    /// Shows the finished items.
    QueueTerminated(usize),
    /// Removes an item.
    QueueDelete(IdElement),
    /// Locks an item.
    QueueLock(IdElement),
    /// Unlocks an item.
    QueueUnlock(IdElement),
    /// Purges the items of the devices.
    QueuePurge(Vec<DeviceId>),
    /// Prunes selected devices from one queue item.
    QueuePrune(IdElement, Vec<DeviceId>),
    /// Empties the queue.
    QueueClear,
    /// Restarts an item.
    QueueRetry(IdElement),
    /// Changes the atomic mode.
    QueueAtomic(IdElement, Mode),
    /// Adds a lock item.
    QueueAddLock(Vec<DeviceId>, bool),
    /// Waits for an item or the queue.
    QueueWait(Option<IdElement>, Option<Duration>),
    /// Enqueues the rollback of an item.
    QueueRollback(IdElement),
    /// Shows the cluster status.
    ClusterStatus,
    /// Adds a member.
    ClusterAdd(u64, String),
    /// Removes a member.
    ClusterRemove(u64),
    /// Transfers or relinquishes leadership.
    ClusterTransfer(Option<u64>),
    /// Resets the local node.
    ClusterReset(bool),
    /// Changes the read-only state.
    ClusterReadOnly(bool),
    /// Starts the protocol upgrade.
    LaunchUpdate(u16),
    /// Shows the upgrade progress.
    UpdateStatus,
    /// Cancels the upgrade.
    CancelUpdate,
    /// Applies the changes using the queue options.
    Apply {
        /// Change arguments.
        arguments: Vec<String>,
        /// Submit options.
        options: CliQueueOptions,
    },
    /// Shows the general help.
    Help,
}

/// Port for the queue operations requested by the J8 commands.
pub trait CommitQueueEngine {
    /// Lists the items matching the requested filter.
    fn queue_list(&self, _filter: &QueueFilter) -> Result<Vec<ItemSummary>, NorthError> {
        Err(error_j8())
    }
    /// Reads an item from the queue.
    fn queue_detail(&self, _id: IdElement) -> Result<ElementDetail, NorthError> {
        Err(error_j8())
    }
    /// Lists the finished items.
    fn queue_terminated(&self, _limit: usize) -> Result<Vec<TerminatedItem>, NorthError> {
        Err(error_j8())
    }
    /// Deletes an item.
    fn queue_delete(&self, _id: IdElement) -> Result<(), NorthError> {
        Err(error_j8())
    }
    /// Locks an item.
    fn queue_lock(&self, _id: IdElement) -> Result<(), NorthError> {
        Err(error_j8())
    }
    /// Unlocks an item.
    fn queue_unlock(&self, _id: IdElement) -> Result<(), NorthError> {
        Err(error_j8())
    }
    /// Purges the items of the given devices.
    fn queue_purge(&self, _devices: &[DeviceId]) -> Result<usize, NorthError> {
        Err(error_j8())
    }
    /// Prunes selected devices from one item.
    fn queue_prune(&self, _id: IdElement, _devices: &[DeviceId]) -> Result<usize, NorthError> {
        Err(error_j8())
    }
    /// Empties the queue.
    fn queue_clear(&self) -> Result<usize, NorthError> {
        Err(error_j8())
    }
    /// Retries an item.
    fn queue_retry(&self, _id: IdElement) -> Result<(), NorthError> {
        Err(error_j8())
    }
    /// Sets the atomic mode of an item.
    fn queue_define_atomic(&self, _id: IdElement, _mode: Mode) -> Result<(), NorthError> {
        Err(error_j8())
    }
    /// Adds a lock item.
    fn queue_add_lock(
        &self,
        _devices: &[DeviceId],
        _blocking: bool,
    ) -> Result<IdElement, NorthError> {
        Err(error_j8())
    }
    /// Waits for an item or the queue, with an optional timeout.
    fn queue_wait(
        &self,
        _id: Option<IdElement>,
        _timeout: Option<Duration>,
    ) -> Result<WaitResult, NorthError> {
        Err(error_j8())
    }
    /// Enqueues a rollback in the queue.
    fn queue_rollback(&self, _id: IdElement) -> Result<IdElement, NorthError> {
        Err(error_j8())
    }
    /// Enqueues an apply in the queue (J8 extension of the transaction engine).
    fn apply_queue(
        &self,
        _arguments: &[String],
        _options: &CliQueueOptions,
    ) -> Result<Deposition, NorthError> {
        Err(error_j8())
    }
}

/// Non-sensitive detail of a queue item.
#[derive(Clone)]
pub struct ElementDetail {
    /// Non-sensitive summary of the item.
    pub summary: ItemSummary,
    /// Associated error policy.
    pub option_error: ErrorOption,
    /// Number of changes per device.
    pub changes: Vec<(DeviceId, usize)>,
    /// Transient errors observed.
    pub errors: Vec<TransientError>,
    /// Internal configuration kept for the business operations, never displayed.
    pub configuration_content: String,
    /// Optional internal location, never displayed.
    pub internal_path: Option<String>,
}

impl std::fmt::Debug for ElementDetail {
    /// Exposes neither configuration nor internal path.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ElementDetail")
            .field("resume", &self.summary)
            .field("option_erreur", &self.option_error)
            .field("changements", &self.changes)
            .field("erreurs", &self.errors.len())
            .field("contenu", &"[expurgé]")
            .field(
                "chemin_interne",
                &self.internal_path.as_ref().map(|_| "[expurgé]"),
            )
            .finish()
    }
}

/// Port for the J8 cluster and upgrade actions.
pub trait ClusterEngine {
    /// Reads the member state.
    fn cluster_status(&self) -> Result<ClusterStatus, NorthError> {
        Err(error_j8())
    }
    /// Adds a member.
    fn cluster_add(&self, _id: u64, _address: &str) -> Result<(), NorthError> {
        Err(error_j8())
    }
    /// Removes a member.
    fn cluster_remove(&self, _id: u64) -> Result<(), NorthError> {
        Err(error_j8())
    }
    /// Transfers leadership.
    fn cluster_transfer(&self, _to: Option<u64>) -> Result<(), NorthError> {
        Err(error_j8())
    }
    /// Resets a node.
    fn cluster_reset(&self, _force: bool) -> Result<(), NorthError> {
        Err(error_j8())
    }
    /// Enables or disables read-only mode.
    fn cluster_read_only(&self, _active: bool) -> Result<(), NorthError> {
        Err(error_j8())
    }
    /// Starts a protocol upgrade.
    fn launch_update(&self, _version: u16) -> Result<(), NorthError> {
        Err(error_j8())
    }
    /// Reads the upgrade progress.
    fn update_status(&self) -> Result<UpdateSummary, NorthError> {
        Err(error_j8())
    }
    /// Cancels the upgrade.
    fn cancel_update(&self) -> Result<(), NorthError> {
        Err(error_j8())
    }
}

/// Parses the arguments of the J8 scale commands.
pub fn parse_arguments_j8(args: &[String]) -> Result<CommandJ8, NorthError> {
    let usage = || NorthError::Usage {
        message: format!(
            "invalid arguments for {}",
            args.first().map_or("commande J8", String::as_str)
        ),
    };
    let parse_id = |s: &str| s.parse::<u64>().map(IdElement).map_err(|_| usage());
    let parse_node = |s: &str| s.parse::<u64>().ok().filter(|n| *n > 0).ok_or_else(usage);
    let parse_device = |s: &str| DeviceId::new(s).map_err(|_| usage());
    let Some(root) = args.first().map(String::as_str) else {
        return Err(usage());
    };
    match root {
        "show"
            if args == ["show", "devices", "commit-queue"] || args == ["show", "commit-queue"] =>
        {
            Ok(CommandJ8::QueueList(QueueFilter::default()))
        }
        "devices" if args.get(1).is_some_and(|arg| arg == "commit-queue") => {
            let rest = &args[2..];
            match rest {
                [] => Ok(CommandJ8::QueueList(QueueFilter::default())),
                [action] if action == "list" => Ok(CommandJ8::QueueList(QueueFilter::default())),
                [item_word, id, action] if item_word == "queue-item" => {
                    let id = parse_id(id)?;
                    match action.as_str() {
                        "lock" => Ok(CommandJ8::QueueLock(id)),
                        "unlock" => Ok(CommandJ8::QueueUnlock(id)),
                        "delete" => Ok(CommandJ8::QueueDelete(id)),
                        "wait-until-completed" => Ok(CommandJ8::QueueWait(Some(id), None)),
                        _ => Err(usage()),
                    }
                }
                [item_word, id, action, names @ ..]
                    if item_word == "queue-item" && action == "prune" && !names.is_empty() =>
                {
                    let devices = names
                        .iter()
                        .map(|name| parse_device(name))
                        .collect::<Result<Vec<_>, _>>()?;
                    Ok(CommandJ8::QueuePrune(parse_id(id)?, devices))
                }
                [action] if action == "clear" => Ok(CommandJ8::QueueClear),
                [action, names @ ..]
                    if matches!(action.as_str(), "purge" | "prune") && !names.is_empty() =>
                {
                    let devices = names
                        .iter()
                        .map(|name| parse_device(name))
                        .collect::<Result<Vec<_>, _>>()?;
                    Ok(CommandJ8::QueuePurge(devices))
                }
                _ => Err(usage()),
            }
        }
        "help" | "--help" | "-h" if args.len() == 1 => Ok(CommandJ8::Help),
        "queue" | "commit-queue" => {
            let Some(action) = args.get(1).map(String::as_str) else {
                return Err(usage());
            };
            let rest = &args[2..];
            match action {
                "list" => {
                    let mut filter = QueueFilter {
                        device: None,
                        state: None,
                        limit: None,
                    };
                    let mut i = 0;
                    while i < rest.len() {
                        let val = rest.get(i + 1).ok_or_else(usage)?;
                        match rest[i].as_str() {
                            "--device" if filter.device.is_none() => {
                                filter.device = Some(parse_device(val)?)
                            }
                            "--state" if filter.state.is_none() => {
                                filter.state = Some(match val.as_str() {
                                    "waiting" => ItemState::Waiting { wait: Vec::new() },
                                    "in-progress" => ItemState::InProgress,
                                    "locked" => ItemState::Locked {
                                        reason: String::new(),
                                    },
                                    _ => return Err(usage()),
                                })
                            }
                            _ => return Err(usage()),
                        }
                        i += 2;
                    }
                    Ok(CommandJ8::QueueList(filter))
                }
                "detail" if rest.len() == 1 => Ok(CommandJ8::QueueDetail(parse_id(&rest[0])?)),
                "completed" => {
                    let limit = if rest.is_empty() {
                        100
                    } else if rest.len() == 2 && rest[0] == "--limit" {
                        rest[1].parse().map_err(|_| usage())?
                    } else {
                        return Err(usage());
                    };
                    if limit > 1000 {
                        return Err(usage());
                    }
                    Ok(CommandJ8::QueueTerminated(limit))
                }
                "delete" | "lock" | "unlock" | "retry" | "rollback" if rest.len() == 1 => {
                    let id = parse_id(&rest[0])?;
                    Ok(match action {
                        "delete" => CommandJ8::QueueDelete(id),
                        "lock" => CommandJ8::QueueLock(id),
                        "unlock" => CommandJ8::QueueUnlock(id),
                        "retry" => CommandJ8::QueueRetry(id),
                        _ => CommandJ8::QueueRollback(id),
                    })
                }
                "clear" if rest.is_empty() => Ok(CommandJ8::QueueClear),
                "purge" if !rest.is_empty() => {
                    let mut ids = Vec::new();
                    for name in rest {
                        let id = parse_device(name)?;
                        if !ids.contains(&id) {
                            ids.push(id);
                        }
                    }
                    Ok(CommandJ8::QueuePurge(ids))
                }
                "atomic" if rest.len() == 2 => Ok(CommandJ8::QueueAtomic(
                    parse_id(&rest[0])?,
                    match rest[1].as_str() {
                        "yes" => Mode::Atomic,
                        "no" => Mode::NotAtomic,
                        _ => return Err(usage()),
                    },
                )),
                "add-lock" => {
                    let blocked = rest.last().is_some_and(|v| v == "--blocking");
                    let names = if blocked {
                        &rest[..rest.len() - 1]
                    } else {
                        rest
                    };
                    if names.is_empty() {
                        return Err(usage());
                    }
                    Ok(CommandJ8::QueueAddLock(
                        names
                            .iter()
                            .map(|n| parse_device(n))
                            .collect::<Result<Vec<_>, _>>()?,
                        blocked,
                    ))
                }
                "wait" => {
                    let mut id = None;
                    let mut timeout = None;
                    let mut i = 0;
                    while i < rest.len() {
                        if rest[i] == "--timeout" && timeout.is_none() {
                            let secs = rest
                                .get(i + 1)
                                .ok_or_else(usage)?
                                .parse::<u64>()
                                .map_err(|_| usage())?;
                            timeout = Some(Duration::from_secs(secs));
                            i += 2;
                        } else if id.is_none() && !rest[i].starts_with('-') {
                            id = Some(parse_id(&rest[i])?);
                            i += 1;
                        } else {
                            return Err(usage());
                        }
                    }
                    Ok(CommandJ8::QueueWait(id, timeout))
                }
                _ => Err(usage()),
            }
        }
        "cluster" => {
            let action = args.get(1).map(String::as_str).ok_or_else(usage)?;
            let r = &args[2..];
            match action {
                "status" if r.is_empty() => Ok(CommandJ8::ClusterStatus),
                "add" if r.len() == 2 => {
                    Ok(CommandJ8::ClusterAdd(parse_node(&r[0])?, r[1].clone()))
                }
                "remove" if r.len() == 1 => Ok(CommandJ8::ClusterRemove(parse_node(&r[0])?)),
                "transfer" if r.len() <= 1 => Ok(CommandJ8::ClusterTransfer(
                    r.first().map(|s| parse_node(s)).transpose()?,
                )),
                "reset" if r.is_empty() || r == ["--force"] => {
                    Ok(CommandJ8::ClusterReset(!r.is_empty()))
                }
                "read-only" if r.len() == 1 => {
                    Ok(CommandJ8::ClusterReadOnly(match r[0].as_str() {
                        "yes" => true,
                        "no" => false,
                        _ => return Err(usage()),
                    }))
                }
                _ => Err(usage()),
            }
        }
        "update" => match args.get(1).map(String::as_str) {
            Some("start") if args.len() == 4 && args[2] == "--version" => Ok(
                CommandJ8::LaunchUpdate(args[3].parse().ok().filter(|v| *v > 0).ok_or_else(usage)?),
            ),
            Some("status") if args.len() == 2 => Ok(CommandJ8::UpdateStatus),
            Some("cancel") if args.len() == 2 => Ok(CommandJ8::CancelUpdate),
            _ => Err(usage()),
        },
        "apply" => {
            let mut options = CliQueueOptions {
                send: None,
                mode: None,
                option_error: None,
                lock: false,
                block_the_others: false,
            };
            let mut arguments = Vec::new();
            let mut i = 1;
            while i < args.len() {
                let name = args[i].as_str();
                if name == "--lock" || name == "--block-the-others" {
                    let slot = if name == "--lock" {
                        &mut options.lock
                    } else {
                        &mut options.block_the_others
                    };
                    if *slot {
                        return Err(usage());
                    }
                    *slot = true;
                    i += 1;
                    continue;
                }
                if ["--queue", "--atomic", "--error-option"].contains(&name) {
                    let value = args.get(i + 1).ok_or_else(usage)?;
                    match name {
                        "--queue" if options.send.is_none() => {
                            options.send = Some(match value.as_str() {
                                "asynchronous" => nos_txn::commit_queue::Dispatch::Asynchronous,
                                "synchronous" => nos_txn::commit_queue::Dispatch::Synchronous,
                                _ => return Err(usage()),
                            })
                        }
                        "--atomic" if options.mode.is_none() => {
                            options.mode = Some(match value.as_str() {
                                "yes" => Mode::Atomic,
                                "no" => Mode::NotAtomic,
                                _ => return Err(usage()),
                            })
                        }
                        "--error-option" if options.option_error.is_none() => {
                            options.option_error = Some(match value.as_str() {
                                "continue" => ErrorOption::Continue,
                                "rollback" => ErrorOption::Rollback,
                                "stop" => ErrorOption::Stop,
                                _ => return Err(usage()),
                            })
                        }
                        _ => return Err(usage()),
                    }
                    i += 2;
                } else {
                    arguments.push(args[i].clone());
                    i += 1;
                }
            }
            if arguments.is_empty() {
                return Err(usage());
            }
            Ok(CommandJ8::Apply { arguments, options })
        }
        _ => Err(usage()),
    }
}

fn error_j8() -> NorthError {
    NorthError::Usage {
        message: "J8 command not available".to_owned(),
    }
}

/// Runs a J8 command and returns its exit code.
pub fn execute_j8(
    args: &[String],
    engine: &(impl CommitQueueEngine + ClusterEngine),
    output: &mut dyn Write,
    errors: &mut dyn Write,
) -> ExitCode {
    let command = match parse_arguments_j8(args) {
        Ok(c) => c,
        Err(e) => return write_error(errors, &e, args),
    };
    let result: Result<String, NorthError> = (|| {
        use std::fmt::Write as FmtWrite;
        let mut s = String::new();
        match command {
            CommandJ8::Help => s.push_str(&help_j8()),
            CommandJ8::QueueList(f) => {
                let rows = engine.queue_list(&f)?;
                if rows.is_empty() {
                    s.push_str("the queue is empty\n")
                } else {
                    s.push_str("number\tage\tstate\tdevices\twaits\tatomic\tuser\n");
                    for e in rows {
                        let device_ref = e
                            .devices
                            .iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join(",");
                        let wait = if e.wait.is_empty() {
                            "-".to_owned()
                        } else {
                            e.wait
                                .iter()
                                .map(ToString::to_string)
                                .collect::<Vec<_>>()
                                .join(",")
                        };
                        let _ = writeln!(
                            s,
                            "{}\t{}s\t{}\t{}\t{}\t{}\t{}",
                            e.id.0,
                            e.age.as_secs(),
                            text_state(&e.state),
                            device_ref,
                            wait,
                            yes_no(e.atomic),
                            e.user
                        );
                    }
                }
            }
            CommandJ8::QueueDetail(id) => {
                let d = engine.queue_detail(id)?;
                let r = &d.summary;
                let _ = writeln!(
                    s,
                    "item {}\nstate: {}\nsubmitted by: {} ({} s ago)\nmode: {}\nerror option: {}\nwaits: {}\ndevices:",
                    id.0,
                    text_state(&r.state),
                    r.user,
                    r.age.as_secs(),
                    if r.atomic { "atomique" } else { "non atomique" },
                    option_text(&d.option_error),
                    if r.wait.is_empty() {
                        "-".to_owned()
                    } else {
                        r.wait
                            .iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join(",")
                    }
                );
                for (eq, n) in d.changes {
                    let _ = writeln!(s, "  {eq}: {n} change(s)");
                }
                s.push_str("transient errors:\n");
                for e in d.errors {
                    let _ = writeln!(
                        s,
                        "  {}: {} (for {} s)",
                        e.device,
                        e.reason,
                        timestamp_age(e.since)
                    );
                }
            }
            CommandJ8::QueueTerminated(n) => {
                let v = engine.queue_terminated(n)?;
                if v.is_empty() {
                    s.push_str("no finished item\n")
                } else {
                    for e in v {
                        let ok = e
                            .succeeded_all
                            .iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join(",");
                        let nok = e
                            .failed_items
                            .iter()
                            .map(|(id, r)| format!("{id} ({r})"))
                            .collect::<Vec<_>>()
                            .join(",");
                        let _ = writeln!(
                            s,
                            "{}\t{}\t{}\t{}",
                            e.id.0,
                            format_timestamp(e.when),
                            ok,
                            nok
                        );
                    }
                }
            }
            CommandJ8::QueueDelete(id) => {
                engine.queue_delete(id)?;
                let _ = writeln!(s, "item {id} removed");
            }
            CommandJ8::QueueLock(id) => {
                engine.queue_lock(id)?;
                let _ = writeln!(s, "item {id} locked");
            }
            CommandJ8::QueueUnlock(id) => {
                engine.queue_unlock(id)?;
                let _ = writeln!(s, "item {id} unlocked");
            }
            CommandJ8::QueuePurge(ids) => {
                let n = engine.queue_purge(&ids)?;
                let _ = writeln!(s, "{n} item(s) modified");
            }
            CommandJ8::QueuePrune(id, devices) => {
                let n = engine.queue_prune(id, &devices)?;
                let _ = writeln!(s, "{n} device change(s) pruned from item {id}");
            }
            CommandJ8::QueueClear => {
                let n = engine.queue_clear()?;
                let _ = writeln!(s, "{n} item(s) removed");
            }
            CommandJ8::QueueRetry(id) => {
                engine.queue_retry(id)?;
                let _ = writeln!(s, "item {id} retried");
            }
            CommandJ8::QueueAtomic(id, m) => {
                engine.queue_define_atomic(id, m)?;
                let _ = writeln!(
                    s,
                    "item {id}: mode {}",
                    if m == Mode::Atomic {
                        "atomique"
                    } else {
                        "non atomique"
                    }
                );
            }
            CommandJ8::QueueAddLock(ids, b) => {
                let id = engine.queue_add_lock(&ids, b)?;
                let _ = writeln!(s, "lock queued: item {id}");
            }
            CommandJ8::QueueWait(id, d) => match engine.queue_wait(id, d)? {
                WaitResult::Timeout => {
                    return Err(NorthError::CommitQueue(Box::new(
                        CommitQueueError::TimeoutExceeded {
                            id: id.unwrap_or(IdElement(0)),
                        },
                    )));
                }
                WaitResult::Finished(e) => {
                    if id.is_none() && e.id.0 == 0 {
                        s.push_str("the queue is empty\n")
                    } else {
                        let _ = writeln!(s, "item {} done", e.id.0);
                    }
                }
            },
            CommandJ8::QueueRollback(id) => {
                let new = engine.queue_rollback(id)?;
                let _ = writeln!(s, "rollback queued: item {new}");
            }
            CommandJ8::ClusterStatus => {
                let st = engine.cluster_status()?;
                let role = role_text(st.role);
                let leader = st
                    .leader
                    .as_ref()
                    .map_or("-".to_owned(), |p| format!("{} ({})", p.id, p.address));
                let _ = writeln!(
                    s,
                    "local node: {}\nrole: {}\nleader: {}\nterm: {}\nprotocol: {}\nread only: {}\nmembers:\nnode\taddress\trole\tlog\tlag\treachable",
                    st.node_id,
                    role,
                    leader,
                    st.term,
                    st.active_protocol,
                    yes_no(st.read_only)
                );
                for n in st.members {
                    let delay = if n.reachable {
                        n.delay.to_string()
                    } else {
                        "-".to_owned()
                    };
                    let _ = writeln!(
                        s,
                        "{}\t{}\t{}\t{}\t{}\t{}",
                        n.id,
                        n.address,
                        role_text(n.role),
                        log_text(n.log_state),
                        delay,
                        yes_no(n.reachable)
                    );
                }
            }
            CommandJ8::ClusterAdd(id, a) => {
                engine.cluster_add(id, &a)?;
                let _ = writeln!(s, "node {id} added ({a})");
            }
            CommandJ8::ClusterRemove(id) => {
                engine.cluster_remove(id)?;
                let _ = writeln!(s, "nœud {id} retiré");
            }
            CommandJ8::ClusterTransfer(id) => {
                engine.cluster_transfer(id)?;
                s.push_str("transfert de meneur demandé\n");
            }
            CommandJ8::ClusterReset(f) => {
                engine.cluster_reset(f)?;
                s.push_str("nœud réinitialisé\n");
            }
            CommandJ8::ClusterReadOnly(v) => {
                engine.cluster_read_only(v)?;
                let _ = writeln!(s, "read only: {}", yes_no(v));
            }
            CommandJ8::LaunchUpdate(v) => {
                engine.launch_update(v)?;
                let _ = writeln!(s, "mise à jour lancée vers le protocole {v}");
            }
            CommandJ8::UpdateStatus => {
                let r = engine.update_status()?;
                let _ = writeln!(s, "state: {}", summary_text(&r));
            }
            CommandJ8::CancelUpdate => {
                engine.cancel_update()?;
                s.push_str("mise à jour annulée\n");
            }
            CommandJ8::Apply { arguments, options } => {
                match engine.apply_queue(&arguments, &options)? {
                    Deposition::Identifier(id) => {
                        let _ = writeln!(s, "queue item {id}");
                    }
                    Deposition::Finished(e) => {
                        let _ = writeln!(s, "queue item {} done", e.id.0);
                    }
                }
            }
        }
        Ok(s)
    })();
    match result {
        Ok(s) => {
            if output.write_all(s.as_bytes()).is_err() {
                return ExitCode::Storage;
            }
            ExitCode::Success
        }
        Err(e) => write_error(errors, &e, args),
    }
}

fn write_error(w: &mut dyn Write, e: &NorthError, args: &[String]) -> ExitCode {
    let text = match e {
        NorthError::Storage(source) => match source.as_ref() {
            StorageError::LeaderStep { known_leader } => match known_leader {
                Some(address) => {
                    format!("écriture refusée : ce nœud n'est pas le meneur (meneur : {address})")
                }
                None => "écriture refusée : ce nœud n'est pas le meneur".to_owned(),
            },
            StorageError::JoinRefused { reason } => reason.clone(),
            other => other.to_string(),
        },
        NorthError::CommitQueue(source) => match source.as_ref() {
            CommitQueueError::UnknownItem { id } => format!("item {id} unknown"),
            CommitQueueError::InProgressItem { id } => {
                format!("item {id} in progress: action impossible")
            }
            CommitQueueError::LockedItem { id, .. } => {
                format!("item {id} locked : action impossible")
            }
            CommitQueueError::TimeoutExceeded { id } => {
                let timeout = args
                    .windows(2)
                    .find(|pair| pair[0] == "--timeout")
                    .and_then(|pair| pair[1].parse::<u64>().ok())
                    .unwrap_or(0);
                format!("timeout ({timeout} s) waiting for item {id}")
            }
            other => other.to_string(),
        },
        _ => e.to_string(),
    };
    let _ = writeln!(w, "error: {text}");
    e.exit_code()
}
fn yes_no(v: bool) -> &'static str {
    if v { "yes" } else { "no" }
}
fn text_state(e: &ItemState) -> &'static str {
    match e {
        ItemState::Waiting { .. } => "waiting",
        ItemState::InProgress => "in-progress",
        ItemState::Locked { .. } => "locked",
    }
}
fn role_text(r: nos_store::replication::Role) -> &'static str {
    match r {
        nos_store::replication::Role::Leader => "leader",
        nos_store::replication::Role::Follower => "follower",
        nos_store::replication::Role::Candidate => "candidate",
        nos_store::replication::Role::Learner => "learner",
        nos_store::replication::Role::Deactivated => "deactivated",
    }
}
fn log_text(e: nos_store::replication::LogState) -> &'static str {
    match e {
        nos_store::replication::LogState::ToSynced => "up-to-date",
        nos_store::replication::LogState::Late => "late",
        nos_store::replication::LogState::Unreachable => "unreachable",
        nos_store::replication::LogState::SnapshotRequired => "snapshot-required",
    }
}
fn option_text(e: &ErrorOption) -> &'static str {
    match e {
        ErrorOption::Continue => "continuer",
        ErrorOption::Rollback => "retour arrière",
        ErrorOption::Stop => "stop",
    }
}
fn summary_text(e: &UpdateSummary) -> String {
    let base = match e.state {
        SummaryState::Waiting => "waiting",
        SummaryState::NodeInProgress => "nœud en cours",
        SummaryState::ActiveProtocol => "protocole actif",
        SummaryState::WasCancelled => "annulée",
        SummaryState::Failure => "échec",
    };
    match (e.node.as_ref(), e.step.as_ref()) {
        (Some(n), Some(and)) => format!("{base} (nœud {n}, {and})"),
        (Some(n), None) => format!("{base} (nœud {n})"),
        (None, _) => base.to_owned(),
    }
}
fn timestamp_age(h: Timestamp) -> u64 {
    1_700_000_000_000u64.saturating_sub(h.0) / 1000
}
/// J8 command grammar.
pub fn help_j8() -> String {
    "J8 commands:\n  queue list|detail|completed|delete|lock|unlock|purge|clear|retry|atomic|add-lock|wait|rollback\n  cluster status|add|remove|transfer|reset|read-only\n  update start|status|cancel\n  apply <changes> [--queue synchronous|asynchronous] [--atomic yes|no] [--error-option continue|rollback] [--lock] [--block-the-others]\n".to_owned()
}

use nos_store::replication::ClusterStatus;
use nos_txn::commit_queue::{
    Deposition, ErrorOption, IdElement, ItemSummary, Mode, TerminatedItem, TransientError,
    WaitResult,
};

impl From<ExitCode> for u8 {
    /// Same value as [`ExitCode::value`].
    fn from(code: ExitCode) -> u8 {
        code.value()
    }
}

/// Output format of `plan` (`NSO-TXN-DRYRUN-02`).
///
/// `Text`: the text of `Plan::display`. `Xml`: native only, the exact bytes of
/// `Plan::load`, with nothing added (not even a newline).
///
/// ```
/// use nos_north::commands::OutputFormat;
///
/// assert_ne!(OutputFormat::Text, OutputFormat::Xml);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    /// Human-readable text (default).
    Text,
    /// Native only, exact bytes.
    Xml,
}

/// One change requested for `plan` or `apply`, in command-line order.
///
/// - `--set <path>=<value>`: the path stops at the first `=` outside a predicate `[...]`
///   and outside a literal in single or double quotes; the rest is the
///   value (may be empty, may contain `=`). Without `=`: usage error.
///   The value is parsed with the type of the leaf (`DataTree::define_text`).
/// - `--delete <path>`: `delete` operation (the node must exist).
/// - `--file <edition.xml>`: XML edit in the `edit-config` format, read by `decoder_edition_xml`.
///
/// The path is parsed as soon as the arguments are parsed (`DataPath::parse`).
///
/// `Debug` is **manual**: it only writes the kind and the path (or the file name), never the
/// value of `--set` (it may be a configuration secret).
///
/// ```
/// use nos_data::path::DataPath;
/// use nos_north::commands::Modification;
///
/// # fn example() -> Result<(), nos_data::errors::DataError> {
/// let m = Modification::Define {
///     path: DataPath::parse("/ex-conf:conf/description")?,
///     value: "coeur".to_owned(),
/// };
/// assert!(matches!(m, Modification::Define { .. }));
/// # Ok(()) }
/// ```
#[derive(Clone, PartialEq, Eq)]
pub enum Modification {
    /// `--set <path>=<value>`.
    Define {
        /// Leaf path.
        path: DataPath,
        /// Value as text, to be parsed with the leaf's type.
        value: String,
    },
    /// `--delete <path>`.
    Delete {
        /// Path of the node to delete.
        path: DataPath,
    },
    /// `--file <edition.xml>`.
    File(PathBuf),
}

impl std::fmt::Debug for Modification {
    /// Kind and path only; never the value.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Modification::Define { path, .. } => f
                .debug_struct("Definir")
                .field("chemin", path)
                .field("valeur", &"***")
                .finish(),
            Modification::Delete { path } => {
                f.debug_struct("Supprimer").field("chemin", path).finish()
            }
            Modification::File(path) => f.debug_tuple("Fichier").field(path).finish(),
        }
    }
}

/// Global options, placed before the command. None is a secret.
///
/// Their **reading** (defaults, environment variables, file `--config`) is done by `nos-server`
/// (WP127, assembly); `nos-north` only recognizes them and skips them in [`parse_arguments`].
///
/// ```
/// use nos_north::commands::GlobalOptions;
///
/// assert!(GlobalOptions::default().data.is_none());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GlobalOptions {
    /// `--config <file>`.
    pub config: Option<PathBuf>,
    /// `--data <folder>`.
    pub data: Option<PathBuf>,
    /// `--schema-cache <folder>`.
    pub cache_schemas: Option<PathBuf>,
    /// `--profiles <folder>`.
    pub profiles: Option<PathBuf>,
}

/// A parsed command: one variant per grammar line.
///
/// `Debug` is **manual** (`BRIEF-SEC-1`): never the value of a `--set`, never
/// the text of `--reason`, `--message` or `--author` (only their presence), and `***`
/// in place of the environment variable names of `Add`.
///
/// ```
/// use nos_north::commands::Command;
///
/// assert_eq!(Command::Help, Command::Help);
/// ```
#[derive(Clone, PartialEq, Eq)]
pub enum Command {
    /// `help`, `--help`, `-h`.
    Help,
    /// `devices` (or `device list_entries`).
    Devices,
    /// `device <id> add ...`. No secret: only the variable names.
    Add {
        /// Unique device name.
        id: DeviceId,
        /// IP address or host name.
        host: String,
        /// Port ; `None` : 830.
        port: Option<u16>,
        /// Name of the `nos-connect` profile.
        profile: String,
        /// Expected SSH host key fingerprint (`SHA256:...`).
        fingerprint_host: String,
        /// Name of the environment variable holding the user.
        var_user: String,
        /// Name of the environment variable holding the password.
        var_password: String,
    },
    /// `device <id> add ... --ned-id <identity>`.
    AddWithNedId {
        /// Unique device name.
        id: DeviceId,
        /// IP address or host name.
        host: String,
        /// Port ; `None` : 830.
        port: Option<u16>,
        /// Name of the `nos-connect` profile.
        profile: String,
        /// Expected SSH host key fingerprint.
        fingerprint_host: String,
        /// Name of the environment variable holding the user.
        var_user: String,
        /// Name of the environment variable holding the password.
        var_password: String,
        /// NETCONF driver identity.
        ned_id: String,
    },
    /// `device <id> remove`.
    Remove {
        /// Device.
        id: DeviceId,
    },
    /// `device <id> do_load-models`.
    LoadModels {
        /// Device.
        id: DeviceId,
    },
    /// `device <id> sync-from`.
    SyncFrom {
        /// Device.
        id: DeviceId,
    },
    /// `device <id> check-sync`.
    CheckSync {
        /// Device.
        id: DeviceId,
    },
    /// `device <id> acknowledge [--reason <text>] [--confirm] [--author <name>]`.
    ///
    /// `--reason` is mandatory and non-empty **with** `--confirm`; without `--confirm`, the command
    /// only lists (preview) and `--reason` is optional.
    Acknowledge {
        /// Device.
        id: DeviceId,
        /// Acknowledgement reason (`None` if absent).
        reason: Option<String>,
        /// Explicit confirmation: without it, nothing is closed.
        confirm: bool,
        /// Author of the closing; `None`: `Engine::author_by_default`.
        author: Option<String>,
    },
    /// `device <id> compare-config`.
    CompareConfig {
        /// Device.
        id: DeviceId,
    },
    /// `device <id> show-config [<path>]`.
    ShowConfig {
        /// Device.
        id: DeviceId,
        /// Subtree to show; `None`: the whole copy.
        path: Option<DataPath>,
    },
    /// `device <id> plan <modification>... [--format text|xml]`.
    Plan {
        /// Device.
        id: DeviceId,
        /// At least one change, in line order.
        modifications: Vec<Modification>,
        /// Output format; `Text` by default.
        format: OutputFormat,
    },
    /// `device <id> apply <modification>... [--fingerprint <hex>] [--message <text>] [--author <name>]`.
    Apply {
        /// Device.
        id: DeviceId,
        /// At least one change, in line order.
        modifications: Vec<Modification>,
        /// Fingerprint as seen by the user (`BRIEF-SIG-1`).
        fingerprint: Option<PlanFingerprint>,
        /// Commit message; `None`: empty message.
        message: Option<String>,
        /// Commit author; `None`: `Engine::author_by_default`.
        author: Option<String>,
    },
    /// `history_log [--device <id>] [--limit <n>] [--markers]`.
    History {
        /// Keeps only the commits touching this device; then also shows the markers.
        device: Option<DeviceId>,
        /// Maximum number of lines (≥ 1), **after** the markers are hidden.
        limit: Option<usize>,
        /// Shows the transaction marker commits.
        markers: bool,
    },
    /// `history_log <number_value> [--device <id>]`.
    CommitHistory {
        /// Commit number (≥ 1).
        number_value: CommitNumber,
        /// Restricts the changes to this device and shows its config after this commit.
        device: Option<DeviceId>,
    },
}

impl std::fmt::Debug for Command {
    /// Without a value for `--set`, without free text (`--reason`, `--message`,
    /// `--author`: presence only), `***` for the `Add` variables.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Command::Help => f.write_str("Aide"),
            Command::Devices => f.write_str("Equipements"),
            Command::Add {
                id,
                host,
                port,
                profile,
                fingerprint_host,
                ..
            } => f
                .debug_struct("Ajouter")
                .field("id", id)
                .field("hote", host)
                .field("port", port)
                .field("profil", profile)
                .field("empreinte_hote", fingerprint_host)
                .field("var_utilisateur", &"***")
                .field("var_mot_de_passe", &"***")
                .finish(),
            Command::AddWithNedId {
                id,
                host,
                port,
                profile,
                fingerprint_host,
                ..
            } => f
                .debug_struct("AjouterAvecNedId")
                .field("id", id)
                .field("hote", host)
                .field("port", port)
                .field("profil", profile)
                .field("empreinte_hote", fingerprint_host)
                .field("ned_id", &"identity")
                .finish(),
            Command::Remove { id } => f.debug_struct("Retirer").field("id", id).finish(),
            Command::LoadModels { id } => f.debug_struct("ChargerModeles").field("id", id).finish(),
            Command::SyncFrom { id } => f.debug_struct("SyncFrom").field("id", id).finish(),
            Command::CheckSync { id } => f.debug_struct("CheckSync").field("id", id).finish(),
            Command::Acknowledge {
                id,
                reason,
                confirm,
                author,
            } => f
                .debug_struct("Acquitter")
                .field("id", id)
                .field("raison", &reason.is_some())
                .field("confirmer", confirm)
                .field("auteur", &author.is_some())
                .finish(),
            Command::CompareConfig { id } => {
                f.debug_struct("CompareConfig").field("id", id).finish()
            }
            Command::ShowConfig { id, path } => f
                .debug_struct("ShowConfig")
                .field("id", id)
                .field("chemin", path)
                .finish(),
            Command::Plan {
                id,
                modifications,
                format,
            } => f
                .debug_struct("Plan")
                .field("id", id)
                .field("modifications", modifications)
                .field("format", format)
                .finish(),
            Command::Apply {
                id,
                modifications,
                fingerprint,
                message,
                author,
            } => f
                .debug_struct("Appliquer")
                .field("id", id)
                .field("modifications", modifications)
                .field("empreinte", fingerprint)
                .field("message", &message.is_some())
                .field("auteur", &author.is_some())
                .finish(),
            Command::History {
                device,
                limit,
                markers,
            } => f
                .debug_struct("Historique")
                .field("equipement", device)
                .field("limite", limit)
                .field("marqueurs", markers)
                .finish(),
            Command::CommitHistory {
                number_value,
                device,
            } => f
                .debug_struct("HistoriqueCommit")
                .field("numero", number_value)
                .field("equipement", device)
                .finish(),
        }
    }
}

/// The engine called by [`execute`]: one method per operation, which returns the types of contracts M1
/// to M6 and **explicitly converts** their errors into [`NorthError`] (never an implicit `?`).
/// Implemented by `nos-server` (WP127, assembly); replaced by a test double in the WP125 tests.
///
/// Rules common to all methods:
///
/// - futures are `Send`; no method blocks the thread for longer than a short call to the store;
/// - the engine provides the clock (`Timestamp`); the author of the writes is passed in by the caller;
/// - no secret in the returned errors (variable names only);
/// - **no presentation logic**: formatting is in [`execute`].
///
/// ```no_run
/// use nos_north::commands::Engine;
///
/// # async fn example<M: Engine>(engine: &M) -> Result<(), nos_north::errors::NorthError> {
/// for e in engine.list_devices().await? {
///     println!("{}", e.id);
/// }
/// # Ok(()) }
/// ```
pub trait Engine {
    /// Default author of writes: the environment variable
    /// `USER` if it is set and non-empty, otherwise `unknown`.
    fn author_by_default(&self) -> String;

    /// The inventory devices, sorted by identifier (`Inventory::list_entries`).
    fn list_devices(&self) -> impl Future<Output = Result<Vec<Device>, NorthError>> + Send;

    /// Adds a device (`Inventory::add`, profiles known to the registry,
    /// engine clock); returns the commit number. Errors: `Device(Duplicate | UnknownProfile | InventoryInvalid)`.
    fn add_device(
        &self,
        device: Device,
        author: &str,
    ) -> impl Future<Output = Result<CommitNumber, NorthError>> + Send;

    /// Adds a device and its NETCONF driver identity as one inventory operation.
    fn add_device_with_ned_id(
        &self,
        _device: Device,
        _ned_id: &str,
        _author: &str,
    ) -> impl Future<Output = Result<CommitNumber, NorthError>> + Send {
        std::future::ready(Err(NorthError::Usage {
            message: "this engine does not support NETCONF NED identities".to_owned(),
        }))
    }

    /// Sets a NETCONF driver identity on an existing inventory record.
    fn set_device_ned_id(
        &self,
        _id: &DeviceId,
        _ned_id: &str,
        _author: &str,
    ) -> impl Future<Output = Result<Option<CommitNumber>, NorthError>> + Send {
        std::future::ready(Err(NorthError::Usage {
            message: "this engine does not support NETCONF NED identities".to_owned(),
        }))
    }

    /// Removes a device (`Inventory::remove`); returns the commit number.
    fn remove_device(
        &self,
        id: &DeviceId,
        author: &str,
    ) -> impl Future<Output = Result<CommitNumber, NorthError>> + Send;

    /// `do_load-models`: opens a session, loads and compiles the device models (`load_models`,
    /// the cache avoids the `get-schema`), stores the capabilities of the `<hello>`
    /// (`Inventory::memorize_capabilities`), closes the session. Returns the compiled context.
    fn load_models(
        &self,
        id: &DeviceId,
        author: &str,
    ) -> impl Future<Output = Result<Arc<YangContext>, NorthError>> + Send;

    /// Context of the models **already loaded** (cache),
    /// **without connection**: used to build the changes of
    /// `plan` and `apply`. If the models are not available: `Models` or
    /// `Device(IncompatibleProfile)` whose text says to run `sync-from` or `do_load-models`.
    fn models(
        &self,
        id: &DeviceId,
    ) -> impl Future<Output = Result<Arc<YangContext>, NorthError>> + Send;

    /// `sync_from` (one connection; loads the models on first contact). **Does not close**
    /// the transactions to resolve: it is `execute` that then calls
    /// [`Engine::close_transactions`].
    fn sync_from(
        &self,
        id: &DeviceId,
        author: &str,
    ) -> impl Future<Output = Result<SyncReport, NorthError>> + Send;

    /// `close_transactions_unfinished(store, id, author, timestamp of the engine, reason)`: returns
    /// the numbers of the closing commits written (empty: nothing to close). No connection.
    fn close_transactions(
        &self,
        id: &DeviceId,
        author: &str,
        reason: &str,
    ) -> impl Future<Output = Result<Vec<CommitNumber>, NorthError>> + Send;

    /// `unfinished_transactions(store, Some(id))`: from newest to oldest. No connection.
    fn transactions_to_resolve(
        &self,
        id: &DeviceId,
    ) -> impl Future<Output = Result<Vec<UnfinishedTransaction>, NorthError>> + Send;

    /// `verify_drifts`: one connection (none if the device has never been synchronized). Used for
    /// `check-sync` and `compare-config`. Changes nothing.
    fn verify_drifts(
        &self,
        id: &DeviceId,
    ) -> impl Future<Output = Result<DriftReport, NorthError>> + Send;

    /// Extra explanation printed by `check-sync` after a drift line (for an adapter device: the
    /// signature received and the one expected). Default: none.
    fn drift_detail(&self, _id: &DeviceId) -> impl Future<Output = Option<String>> + Send {
        std::future::ready(None)
    }

    /// The kept copy of the device (`version: None`) or its config just after
    /// commit `version` (`Store::read_version`). `Ok(None)`: no config (never synchronized, or not
    /// yet at this version). No connection.
    fn read_config(
        &self,
        id: &DeviceId,
        version: Option<CommitNumber>,
    ) -> impl Future<Output = Result<Option<DataTree>, NorthError>> + Send;

    /// `prepare_plan` with the offline settings. **No connection.** Errors of `nos-txn`
    /// stored in `NorthError::Transaction`.
    fn compute_plan(
        &self,
        id: &DeviceId,
        target: ModificationTarget,
    ) -> impl Future<Output = Result<Plan, NorthError>> + Send;

    /// `apply_plan`: options built by the engine (author, message, expected fingerprint,
    /// clock, models, settings). Errors are stored **without changing variant** in
    /// `NorthError::Transaction` (the `Uncertain` effect must remain visible).
    fn apply_plan(
        &self,
        plan: &Plan,
        fingerprint: Option<PlanFingerprint>,
        message: &str,
        author: &str,
    ) -> impl Future<Output = Result<ApplicationReport, NorthError>> + Send;

    /// `Store::log`: from newest to oldest, **without limit** (the limit is applied
    /// by `execute`, after the markers are hidden).
    fn log(
        &self,
        device: Option<&DeviceId>,
    ) -> impl Future<Output = Result<Vec<CommitSummary>, NorthError>> + Send;

    /// `Store::detail_commit`; `Ok(None)` if the number does not exist.
    fn detail_commit(
        &self,
        number_value: CommitNumber,
    ) -> impl Future<Output = Result<Option<DetailCommit>, NorthError>> + Send;
}

/// Splits the global options from the command: reads, at the start of `args`, `--config`, `--data`,
/// `--schema-cache`, `--profiles` (each at most once, with its value) and returns the rest (which starts with the
/// command). Pure function, usable by `nos-server` for its configuration.
///
/// # Errors
///
/// `NorthError::Usage`: missing value (« option --data expects
/// a value »), global option given twice.
///
/// ```no_run
/// use nos_north::commands::separate_globals;
///
/// # fn example() -> Result<(), nos_north::errors::NorthError> {
/// let args: Vec<String> = ["--data", "d", "devices"].map(String::from).to_vec();
/// let (globals, remains) = separate_globals(&args)?;
/// assert_eq!(globals.data.as_deref(), Some(std::path::Path::new("d")));
/// assert_eq!(remains, ["devices".to_owned()]);
/// # Ok(()) }
/// ```
pub fn separate_globals(args: &[String]) -> Result<(GlobalOptions, &[String]), NorthError> {
    let mut globals = GlobalOptions::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--config" => read_opt_path(args, &mut i, "--config", &mut globals.config)?,
            "--data" => read_opt_path(args, &mut i, "--data", &mut globals.data)?,
            "--schema-cache" => {
                read_opt_path(args, &mut i, "--schema-cache", &mut globals.cache_schemas)?
            }
            "--profiles" => read_opt_path(args, &mut i, "--profiles", &mut globals.profiles)?,
            _ => break,
        }
    }
    Ok((globals, &args[i..]))
}

fn read_opt_path(
    args: &[String],
    i: &mut usize,
    opt_name: &str,
    target: &mut Option<PathBuf>,
) -> Result<(), NorthError> {
    if target.is_some() {
        return Err(NorthError::Usage {
            message: format!("l'option {opt_name} est donnée deux fois"),
        });
    }
    if *i + 1 >= args.len() {
        return Err(NorthError::Usage {
            message: format!("l'option {opt_name} attend une valeur"),
        });
    }
    *target = Some(PathBuf::from(&args[*i + 1]));
    *i += 2;
    Ok(())
}

/// Extracts just the name of an option (cuts at the first
/// `=`), avoiding leaking a value entered in `--option=value` form.
fn option_name(opt: &str) -> &str {
    opt.split('=').next().unwrap_or(opt)
}

/// Splits an `--set path=value` argument at the first `=` outside brackets and quotes.
fn split_set(arg: &str) -> Result<(&str, &str), NorthError> {
    let mut in_brackets: usize = 0;
    let mut quote: Option<char> = None;

    for (idx, cur_path) in arg.char_indices() {
        if let Some(g) = quote {
            if cur_path == g {
                quote = None;
            }
        } else if cur_path == '\'' || cur_path == '"' {
            quote = Some(cur_path);
        } else if cur_path == '[' {
            in_brackets += 1;
        } else if cur_path == ']' && in_brackets > 0 {
            in_brackets -= 1;
        } else if cur_path == '=' && in_brackets == 0 {
            return Ok((&arg[..idx], &arg[idx + 1..]));
        }
    }

    Err(NorthError::Usage {
        message:
            "l'argument de --set ne contient pas de signe « = » séparant le chemin et la valeur"
                .to_owned(),
    })
}

/// Reads an option's value, checking that it is not already set and that a value is provided.
fn read_value_option(
    args: &[String],
    i: &mut usize,
    opt_name: &str,
    target: &mut Option<String>,
) -> Result<(), NorthError> {
    if target.is_some() {
        return Err(NorthError::Usage {
            message: format!("l'option {opt_name} est donnée deux fois"),
        });
    }
    if *i + 1 >= args.len() {
        return Err(NorthError::Usage {
            message: format!("l'option {opt_name} attend une valeur"),
        });
    }
    *target = Some(args[*i + 1].clone());
    *i += 2;
    Ok(())
}

/// Parses the changes (`--set`, `--delete`, `--file`), shared between `plan` and `apply`.
fn parse_modifications(
    args: &[String],
    i: &mut usize,
    modifications: &mut Vec<Modification>,
) -> Result<bool, NorthError> {
    match args[*i].as_str() {
        "--set" => {
            if *i + 1 >= args.len() {
                return Err(NorthError::Usage {
                    message: "l'option --set attend une valeur".to_owned(),
                });
            }
            let (chemin_str, val_str) = split_set(&args[*i + 1])?;
            let path = DataPath::parse(chemin_str).map_err(|e| NorthError::Usage {
                message: format!("chemin invalide « {chemin_str} » : {e}"),
            })?;
            modifications.push(Modification::Define {
                path,
                value: val_str.to_owned(),
            });
            *i += 2;
            Ok(true)
        }
        "--delete" => {
            if *i + 1 >= args.len() {
                return Err(NorthError::Usage {
                    message: "l'option --delete attend une valeur".to_owned(),
                });
            }
            let path = DataPath::parse(&args[*i + 1]).map_err(|e| NorthError::Usage {
                message: format!("chemin invalide « {} » : {e}", args[*i + 1]),
            })?;
            modifications.push(Modification::Delete { path });
            *i += 2;
            Ok(true)
        }
        "--file" => {
            if *i + 1 >= args.len() {
                return Err(NorthError::Usage {
                    message: "l'option --file attend une valeur".to_owned(),
                });
            }
            modifications.push(Modification::File(PathBuf::from(&args[*i + 1])));
            *i += 2;
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// Checks that no unexpected argument is given for a simple subcommand.
fn verify_no_argument(sub_args: &[String], command: &str) -> Result<(), NorthError> {
    if let Some(a) = sub_args.first() {
        if a.starts_with("--") {
            return Err(NorthError::Usage {
                message: format!(
                    "option inconnue « {} » pour la commande {command}",
                    option_name(a)
                ),
            });
        }
        return Err(NorthError::Usage {
            message: format!("argument inattendu pour la commande {command}"),
        });
    }
    Ok(())
}

fn parse_cmd_add(id: DeviceId, sub_args: &[String]) -> Result<Command, NorthError> {
    let mut host = None;
    let mut port = None;
    let mut profile = None;
    let mut fingerprint_host = None;
    let mut var_user = None;
    let mut var_password = None;
    let mut ned_id = None;
    let mut i = 0;
    while i < sub_args.len() {
        match sub_args[i].as_str() {
            "--host" => read_value_option(sub_args, &mut i, "--host", &mut host)?,
            "--port" => {
                if port.is_some() {
                    return Err(NorthError::Usage {
                        message: "l'option --port est donnée deux fois".to_owned(),
                    });
                }
                let mut val = None;
                read_value_option(sub_args, &mut i, "--port", &mut val)?;
                if let Some(v) = val {
                    let p: u16 = v.parse().map_err(|_| NorthError::Usage {
                        message: "l'option --port attend un entier de 1 à 65535".to_owned(),
                    })?;
                    if p == 0 {
                        return Err(NorthError::Usage {
                            message: "l'option --port attend un entier de 1 à 65535".to_owned(),
                        });
                    }
                    port = Some(p);
                }
            }
            "--profile" => read_value_option(sub_args, &mut i, "--profile", &mut profile)?,
            "--host-fingerprint" => read_value_option(
                sub_args,
                &mut i,
                "--host-fingerprint",
                &mut fingerprint_host,
            )?,
            "--var-user" => read_value_option(sub_args, &mut i, "--var-user", &mut var_user)?,
            "--var-password" => {
                read_value_option(sub_args, &mut i, "--var-password", &mut var_password)?
            }
            "--ned-id" => read_value_option(sub_args, &mut i, "--ned-id", &mut ned_id)?,
            opt if opt.starts_with("--") => {
                return Err(NorthError::Usage {
                    message: format!(
                        "option inconnue « {} » pour la commande ajouter",
                        option_name(opt)
                    ),
                });
            }
            _ => {
                return Err(NorthError::Usage {
                    message: "argument inattendu pour la commande ajouter".to_owned(),
                });
            }
        }
    }
    let host = host.ok_or_else(|| NorthError::Usage {
        message: "l'option obligatoire --host est manquante pour la commande ajouter".to_owned(),
    })?;
    let profile = profile
        .or_else(|| ned_id.as_ref().map(|_| NED_ID_DEFAULT_PROFILE.to_owned()))
        .ok_or_else(|| NorthError::Usage {
            message: "l'option obligatoire --profile est manquante pour la commande ajouter"
                .to_owned(),
        })?;
    let fingerprint_host = fingerprint_host.ok_or_else(|| NorthError::Usage {
        message: "l'option obligatoire --host-fingerprint est manquante pour la commande ajouter"
            .to_owned(),
    })?;
    let var_user = var_user.ok_or_else(|| NorthError::Usage {
        message: "l'option obligatoire --var-user est manquante pour la commande ajouter"
            .to_owned(),
    })?;
    let var_password = var_password.ok_or_else(|| NorthError::Usage {
        message: "l'option obligatoire --var-password est manquante pour la commande ajouter"
            .to_owned(),
    })?;
    Ok(match ned_id {
        Some(ned_id) => Command::AddWithNedId {
            id,
            host,
            port,
            profile,
            fingerprint_host,
            var_user,
            var_password,
            ned_id,
        },
        None => Command::Add {
            id,
            host,
            port,
            profile,
            fingerprint_host,
            var_user,
            var_password,
        },
    })
}

fn parse_cmd_acknowledge(id: DeviceId, sub_args: &[String]) -> Result<Command, NorthError> {
    let mut reason = None;
    let mut confirm = false;
    let mut author = None;
    let mut i = 0;
    while i < sub_args.len() {
        match sub_args[i].as_str() {
            "--reason" => read_value_option(sub_args, &mut i, "--reason", &mut reason)?,
            "--confirm" => {
                if confirm {
                    return Err(NorthError::Usage {
                        message: "l'option --confirm est donnée deux fois".to_owned(),
                    });
                }
                confirm = true;
                i += 1;
            }
            "--author" => read_value_option(sub_args, &mut i, "--author", &mut author)?,
            opt if opt.starts_with("--") => {
                return Err(NorthError::Usage {
                    message: format!(
                        "option inconnue « {} » pour la commande acknowledge",
                        option_name(opt)
                    ),
                });
            }
            _ => {
                return Err(NorthError::Usage {
                    message: "argument inattendu pour la commande acknowledge".to_owned(),
                });
            }
        }
    }
    if confirm {
        match &reason {
            Some(r) if !r.trim().is_empty() => {}
            _ => {
                return Err(NorthError::Usage {
                    message:
                        "l'option --reason (non vide) est obligatoire avec --confirm pour la commande acknowledge"
                            .to_owned(),
                });
            }
        }
    }
    Ok(Command::Acknowledge {
        id,
        reason,
        confirm,
        author,
    })
}

fn parse_cmd_show_config(id: DeviceId, sub_args: &[String]) -> Result<Command, NorthError> {
    let mut path = None;
    for a in sub_args {
        if a.starts_with("--") {
            return Err(NorthError::Usage {
                message: format!(
                    "option inconnue « {} » pour la commande show-config",
                    option_name(a)
                ),
            });
        }
        if path.is_some() {
            return Err(NorthError::Usage {
                message: "argument inattendu pour la commande show-config".to_owned(),
            });
        }
        let c = DataPath::parse(a).map_err(|e| NorthError::Usage {
            message: format!("chemin invalide « {a} » : {e}"),
        })?;
        path = Some(c);
    }
    Ok(Command::ShowConfig { id, path })
}

fn parse_cmd_plan(id: DeviceId, sub_args: &[String]) -> Result<Command, NorthError> {
    let mut modifications = Vec::new();
    let mut format = OutputFormat::Text;
    let mut format_defined = false;
    let mut i = 0;
    while i < sub_args.len() {
        if parse_modifications(sub_args, &mut i, &mut modifications)? {
            continue;
        }
        match sub_args[i].as_str() {
            "--format" => {
                if format_defined {
                    return Err(NorthError::Usage {
                        message: "l'option --format est donnée deux fois".to_owned(),
                    });
                }
                let mut val = None;
                read_value_option(sub_args, &mut i, "--format", &mut val)?;
                if let Some(v) = val {
                    match v.as_str() {
                        "text" => format = OutputFormat::Text,
                        "xml" => format = OutputFormat::Xml,
                        _ => {
                            return Err(NorthError::Usage {
                                message: "la valeur de l'option --format doit être texte ou xml"
                                    .to_owned(),
                            });
                        }
                    }
                    format_defined = true;
                }
            }
            opt if opt.starts_with("--") => {
                return Err(NorthError::Usage {
                    message: format!(
                        "option inconnue « {} » pour la commande plan",
                        option_name(opt)
                    ),
                });
            }
            _ => {
                return Err(NorthError::Usage {
                    message: "argument inattendu pour la commande plan".to_owned(),
                });
            }
        }
    }
    if modifications.is_empty() {
        return Err(NorthError::Usage {
            message: "plan: at least one change is required (--set, --delete or --file)".to_owned(),
        });
    }
    Ok(Command::Plan {
        id,
        modifications,
        format,
    })
}

fn parse_cmd_apply(id: DeviceId, sub_args: &[String]) -> Result<Command, NorthError> {
    let mut modifications = Vec::new();
    let mut fingerprint = None;
    let mut message = None;
    let mut author = None;
    let mut i = 0;
    while i < sub_args.len() {
        if parse_modifications(sub_args, &mut i, &mut modifications)? {
            continue;
        }
        match sub_args[i].as_str() {
            "--fingerprint" => {
                if fingerprint.is_some() {
                    return Err(NorthError::Usage {
                        message: "l'option --fingerprint est donnée deux fois".to_owned(),
                    });
                }
                let mut val = None;
                read_value_option(sub_args, &mut i, "--fingerprint", &mut val)?;
                if let Some(v) = val {
                    let fp = v
                        .parse::<PlanFingerprint>()
                        .map_err(|e| NorthError::Transaction(Box::new(e)))?;
                    fingerprint = Some(fp);
                }
            }
            "--message" => read_value_option(sub_args, &mut i, "--message", &mut message)?,
            "--author" => read_value_option(sub_args, &mut i, "--author", &mut author)?,
            opt if opt.starts_with("--") => {
                return Err(NorthError::Usage {
                    message: format!(
                        "option inconnue « {} » pour la commande apply",
                        option_name(opt)
                    ),
                });
            }
            _ => {
                return Err(NorthError::Usage {
                    message: "argument inattendu pour la commande apply".to_owned(),
                });
            }
        }
    }
    if modifications.is_empty() {
        return Err(NorthError::Usage {
            message: "apply: at least one change is required (--set, --delete or --file)"
                .to_owned(),
        });
    }
    Ok(Command::Apply {
        id,
        modifications,
        fingerprint,
        message,
        author,
    })
}

fn parse_cmd_history(sub_args: &[String]) -> Result<Command, NorthError> {
    let mut number_value = None;
    let mut device = None;
    let mut limit = None;
    let mut markers = false;
    let mut i = 0;
    while i < sub_args.len() {
        match sub_args[i].as_str() {
            "--device" => {
                if device.is_some() {
                    return Err(NorthError::Usage {
                        message: "l'option --device est donnée deux fois".to_owned(),
                    });
                }
                let mut val = None;
                read_value_option(sub_args, &mut i, "--device", &mut val)?;
                if let Some(v) = val {
                    let eq = DeviceId::new(&v).map_err(|e| NorthError::Usage {
                        message: format!("l'argument <id> est invalide : {e}"),
                    })?;
                    device = Some(eq);
                }
            }
            "--limit" => {
                if limit.is_some() {
                    return Err(NorthError::Usage {
                        message: "l'option --limit est donnée deux fois".to_owned(),
                    });
                }
                let mut val = None;
                read_value_option(sub_args, &mut i, "--limit", &mut val)?;
                if let Some(v) = val {
                    let n: usize = v.parse().map_err(|_| NorthError::Usage {
                        message: "l'option --limit attend un entier positif (≥ 1)".to_owned(),
                    })?;
                    if n == 0 {
                        return Err(NorthError::Usage {
                            message: "l'option --limit attend un entier positif (≥ 1)".to_owned(),
                        });
                    }
                    limit = Some(n);
                }
            }
            "--markers" => {
                if markers {
                    return Err(NorthError::Usage {
                        message: "l'option --markers est donnée deux fois".to_owned(),
                    });
                }
                markers = true;
                i += 1;
            }
            opt if opt.starts_with("--") => {
                return Err(NorthError::Usage {
                    message: format!(
                        "option inconnue « {} » pour la commande history",
                        option_name(opt)
                    ),
                });
            }
            arg => {
                if number_value.is_some() {
                    return Err(NorthError::Usage {
                        message: "argument inattendu pour la commande history".to_owned(),
                    });
                }
                let n: u64 = arg.parse().map_err(|_| NorthError::Usage {
                    message: "le numéro de commit doit être un entier positif (≥ 1)".to_owned(),
                })?;
                if n == 0 {
                    return Err(NorthError::Usage {
                        message: "le numéro de commit doit être un entier positif (≥ 1)".to_owned(),
                    });
                }
                number_value = Some(CommitNumber(n));
                i += 1;
            }
        }
    }
    if let Some(n) = number_value {
        if limit.is_some() || markers {
            return Err(NorthError::Usage {
                message:
                    "les options --limit et --markers ne sont pas autorisées avec un numéro de commit"
                        .to_owned(),
            });
        }
        Ok(Command::CommitHistory {
            number_value: n,
            device,
        })
    } else {
        Ok(Command::History {
            device,
            limit,
            markers,
        })
    }
}

/// Parses the arguments (without the program name): **pure** function, no I/O, no reading of the
/// environment. Ignores the global options ([`separate_globals`]).
///
/// Rules: see the module documentation and proposal WP107. Settled cases:
///
/// - no argument after the globals: `Usage` "missing command";
/// - `help`, `--help`, `-h`: `Help`; `device list_entries` (exactly): `Devices`; for any
///   other `device <id> ...`, `<id>` is a device name (even `list_entries`);
/// - unknown command: `Usage` whose message names the command (`command unknown_entry « bidule »`);
/// - missing or invalid identifier (`DeviceId::new`): `Usage` naming the argument `<id>`;
/// - unknown, repeated, or valueless option, or extra argument:
///   `Usage` naming the option and the command; missing mandatory
///   option (`add`: `--host`, `--profile`, `--host-fingerprint`, `--var-user`, `--var-password`): `Usage` naming it;
/// - `--port`: integer from 1 to 65535; `--limit`: integer ≥ 1; history number: integer ≥ 1;
///   `--format`: `text` or `xml`; otherwise `Usage`;
/// - `--set` without `=`, malformed path (`DataPath::parse`): `Usage` quoting the path;
/// - `plan` / `apply` without any change: `Usage`;
/// - malformed `--fingerprint`: `NorthError::Transaction(TxnError::InvalidFingerprint)` (code 2);
/// - `acknowledge --confirm` without a non-empty `--reason`: `Usage`;
/// - `history_log`: only one positional argument allowed, the number; with a number, `--limit` and
///   `--markers` are rejected.
///
/// An argument that looks like a password is never copied into an unknown-option error message:
/// only the option's **name** is quoted.
///
/// ```no_run
/// use nos_north::commands::{parse_arguments, Command};
///
/// # fn example() -> Result<(), nos_north::errors::NorthError> {
/// let args: Vec<String> = ["device", "r1", "sync-from"].map(String::from).to_vec();
/// assert!(matches!(parse_arguments(&args)?, Command::SyncFrom { .. }));
/// # Ok(()) }
/// ```
pub fn parse_arguments(args: &[String]) -> Result<Command, NorthError> {
    let (_, remains) = separate_globals(args)?;
    if remains.is_empty() {
        return Err(NorthError::Usage {
            message: "commande manquante".to_owned(),
        });
    }

    match remains[0].as_str() {
        "help" | "--help" | "-h" => {
            if remains.len() > 1 {
                return Err(NorthError::Usage {
                    message: "argument inattendu pour la commande help".to_owned(),
                });
            }
            Ok(Command::Help)
        }
        "devices" => {
            if remains.len() > 1 {
                return Err(NorthError::Usage {
                    message: "argument inattendu pour la commande devices".to_owned(),
                });
            }
            Ok(Command::Devices)
        }
        "device" => {
            if remains.len() == 1 {
                return Err(NorthError::Usage {
                    message: "l'argument <id> (nom de l'équipement) est manquant pour equipement"
                        .to_owned(),
                });
            }
            if remains.len() == 2 && remains[1] == "list" {
                return Ok(Command::Devices);
            }
            let id = DeviceId::new(&remains[1]).map_err(|e| NorthError::Usage {
                message: format!("l'argument <id> est invalide : {e}"),
            })?;
            if remains.len() == 2 {
                return Err(NorthError::Usage {
                    message: format!("sous-commande manquante pour l'équipement {id}"),
                });
            }
            let sub = &remains[2];
            let sub_args = &remains[3..];
            match sub.as_str() {
                "add" => parse_cmd_add(id, sub_args),
                "remove" => {
                    verify_no_argument(sub_args, "remove")?;
                    Ok(Command::Remove { id })
                }
                "load-models" => {
                    verify_no_argument(sub_args, "load-models")?;
                    Ok(Command::LoadModels { id })
                }
                "sync-from" => {
                    verify_no_argument(sub_args, "sync-from")?;
                    Ok(Command::SyncFrom { id })
                }
                "check-sync" => {
                    verify_no_argument(sub_args, "check-sync")?;
                    Ok(Command::CheckSync { id })
                }
                "acknowledge" => parse_cmd_acknowledge(id, sub_args),
                "compare-config" => {
                    verify_no_argument(sub_args, "compare-config")?;
                    Ok(Command::CompareConfig { id })
                }
                "show-config" => parse_cmd_show_config(id, sub_args),
                "plan" => parse_cmd_plan(id, sub_args),
                "apply" => parse_cmd_apply(id, sub_args),
                other => {
                    let name = if other.starts_with("--") {
                        option_name(other)
                    } else {
                        other
                    };
                    Err(NorthError::Usage {
                        message: format!("commande inconnue « {name} »"),
                    })
                }
            }
        }
        "history" => parse_cmd_history(&remains[1..]),
        other => {
            let name = if other.starts_with("--") {
                option_name(other)
            } else {
                other
            };
            Err(NorthError::Usage {
                message: format!("commande inconnue « {name} »"),
            })
        }
    }
}

/// Help text: the full grammar (all commands, global options), one
/// example per family. Contains the word `device`. Fixed text, described in
/// proposal WP107. Written by `execute` to standard output for `Command::Help` (code 0).
///
/// ```no_run
/// assert!(nos_north::commands::help().contains("device"));
/// ```
pub fn help() -> String {
    r#"nos-server : gestion de configuration d'équipements réseau

Usage: nos-server [global options] <command> [arguments]

Global options (before the command):
  --config <fichier>          Fichier de configuration du serveur
  --data <dossier>         Dossier des données (magasin)
  --schema-cache <dossier>   Dossier de cache des schémas YANG
  --profiles <dossier>         Dossier des profils d'équipements

Commandes :
  nos-server [globals] help | --help | -h
  nos-server [globals] devices
  nos-server [globals] device <id> add --host <address> [--port <n>] --profile <name> --host-fingerprint <sha256> --var-user <VARIABLE> --var-password <VARIABLE>
  nos-server [globals] device <id> remove
  nos-server [globals] device <id> load-models
  nos-server [globals] device <id> sync-from
  nos-server [globals] device <id> check-sync
  nos-server [globals] device <id> acknowledge [--reason <text>] [--confirm] [--author <name>]
  nos-server [globals] device <id> compare-config
  nos-server [globals] device <id> show-config [<path>]
  nos-server [globals] device <id> plan <modification>... [--format text|xml]
  nos-server [globals] device <id> apply <modification>... [--fingerprint <hex>] [--message <text>] [--author <name>]
  nos-server [globals] history [--device <id>] [--limit <n>] [--markers]
  nos-server [globals] history <number> [--device <id>]

<modification> := --set <path>=<value> | --delete <path> | --file <edition.xml>

Exemples :
  nos-server devices
  nos-server device r1 sync-from
  nos-server device r1 check-sync
  nos-server device r1 compare-config
  nos-server device r1 show-config
  nos-server device r1 plan --set "/ex-conf:conf/description=nouvelle"
  nos-server device r1 apply --set "/ex-conf:conf/description=nouvelle"
  nos-server device r1 acknowledge --confirm --reason "manual check"
  nos-server history --device r1
"#
    .to_owned()
}

fn build_edition(
    schema: &Arc<YangContext>,
    modifications: &[Modification],
) -> Result<Edition, NorthError> {
    let mut edition = Edition::new_value(Arc::clone(schema));
    let mut file_roots: Vec<DataPath> = Vec::new();

    for m in modifications {
        match m {
            Modification::Define { path, value } => {
                if let Some(r) = file_roots
                    .iter()
                    .find(|r| path.steps().starts_with(r.steps()))
                {
                    return Err(NorthError::Data(Box::new(DataError::DuplicatedItem {
                        path: r.clone(),
                    })));
                }

                let mut tree_tmp = DataTree::new(Arc::clone(schema));
                tree_tmp
                    .define_text(path, value)
                    .map_err(|e| NorthError::Data(Box::new(e)))?;
                let val = match tree_tmp.obtain(path).and_then(|v| v.value().cloned()) {
                    Some(v) => Some(v),
                    None => {
                        return Err(NorthError::Data(Box::new(DataError::IncompatibleKind {
                            path: path.clone(),
                            reason: "le nœud n'est pas une feuille portant une valeur".to_owned(),
                        })));
                    }
                };

                edition
                    .add(path, None, val, None)
                    .map_err(|e| NorthError::Data(Box::new(e)))?;
            }
            Modification::Delete { path } => {
                if let Some(r) = file_roots
                    .iter()
                    .find(|r| path.steps().starts_with(r.steps()))
                {
                    return Err(NorthError::Data(Box::new(DataError::DuplicatedItem {
                        path: r.clone(),
                    })));
                }
                edition
                    .add(path, Some(OperationKind::Erasure), None, None)
                    .map_err(|e| NorthError::Data(Box::new(e)))?;
            }
            Modification::File(file) => {
                let content = std::fs::read(file).map_err(|err| NorthError::Io {
                    path: file.clone(),
                    message: err.to_string(),
                })?;
                let ed_f = decoder_edition_xml(schema, &content[..], &DecodingOptions::default())
                    .map_err(|e| NorthError::Data(Box::new(e)))?;

                for root in ed_f.roots {
                    if edition.roots.iter().any(|r| r.path == root.path) {
                        return Err(NorthError::Data(Box::new(DataError::DuplicatedItem {
                            path: root.path,
                        })));
                    }
                    file_roots.push(root.path.clone());
                    edition.roots.push(root);
                }
            }
        }
    }

    Ok(edition)
}

fn format_commit_detail(
    detail: &DetailCommit,
    filtered_device: Option<&DeviceId>,
    config_post: Option<Option<&DataTree>>,
) -> String {
    let mut out = String::new();
    out.push_str(&format!("commit {}\n", detail.summary.number_value));
    out.push_str(&format!(
        "date : {}\n",
        format_timestamp(detail.summary.timestamp)
    ));
    out.push_str(&format!("auteur : {}\n", detail.summary.author));
    let dev_str = if detail.summary.devices.is_empty() {
        "-".to_owned()
    } else {
        detail
            .summary
            .devices
            .iter()
            .map(|e| e.to_string())
            .collect::<Vec<_>>()
            .join(",")
    };
    out.push_str(&format!("équipements : {dev_str}\n"));
    out.push_str("message :\n");
    for l in detail.summary.message.lines() {
        if l.is_empty() {
            out.push('\n');
        } else {
            out.push_str(&format!("  {l}\n"));
        }
    }
    out.push_str("changements :\n");
    for c in &detail.changes {
        if let Some(target) = filtered_device
            && c.device() != target
        {
            continue;
        }
        match c {
            RecordedChange::Config {
                device,
                base,
                difference,
                ..
            } => {
                let base_str = match base {
                    Some(b) => format!("base {b}"),
                    None => "no baseline".to_owned(),
                };
                let r = difference.summary();
                out.push_str(&format!(
                    "  {device} ({base_str}) : {} created, {} removed, {} modified, {} moved\n",
                    r.created_items, r.deleted_items, r.modifies, r.moved
                ));
                let rep = DriftReport {
                    state: nos_devices::drifts::SyncState::Drift,
                    difference: difference.clone(),
                    version_reference: None,
                };
                for l in rep.text().lines() {
                    if !l.is_empty() {
                        out.push_str(&format!("  {l}\n"));
                    }
                }
            }
            RecordedChange::Record { device, record } => {
                if record.is_some() {
                    out.push_str(&format!("  {device} : fiche enregistrée\n"));
                } else {
                    out.push_str(&format!("  {device} : fiche retirée\n"));
                }
            }
        }
    }
    if let Some(target) = filtered_device {
        out.push_str(&format!(
            "configuration de {target} après le commit {} :",
            detail.summary.number_value
        ));
        match config_post {
            Some(Some(tree)) if !tree.is_empty() => {
                out.push('\n');
                let xml = encoder_xml(
                    tree,
                    &EncodingOptions {
                        indentation: Some(2),
                        ..EncodingOptions::default()
                    },
                );
                out.push_str(&xml);
                out.push('\n');
            }
            _ => {
                out.push_str(" none\n");
            }
        }
    }
    out
}

/// Writes the error to the error stream with the standard prefix and returns the associated exit code.
fn failure<W: Write + ?Sized>(errors: &mut W, e: NorthError) -> ExitCode {
    let _ = writeln!(errors, "error: {}", error_text(&e, &[]));
    e.exit_code()
}

fn transaction_j2_failure<W: Write + ?Sized>(errors: &mut W, e: NorthError) -> ExitCode {
    if let NorthError::Transaction(ref boxed) = e {
        match boxed.as_ref() {
            TxnError::IncompleteAbandon { devices, .. } => {
                let _ = writeln!(errors, "error: {}", error_text(&e, &[]));
                for id in devices {
                    let _ = writeln!(
                        errors,
                        "{id}: to resolve (run device {id} sync-from or transaction resume)"
                    );
                }
                return e.exit_code();
            }
            TxnError::UnrecordedCopy { .. } => {
                let _ = writeln!(errors, "error: {}", error_text(&e, &[]));
                let _ = writeln!(errors, "remedy: transaction resume");
                return e.exit_code();
            }
            _ => {}
        }
    }
    failure(errors, e)
}

fn service_failure<W: Write + ?Sized>(errors: &mut W, e: NorthError) -> ExitCode {
    match e {
        NorthError::Service(service) => match *service {
            nos_services::errors::ServiceError::Transaction(transaction) => {
                transaction_j2_failure(errors, NorthError::Transaction(transaction))
            }
            other => failure(errors, NorthError::Service(Box::new(other))),
        },
        other => failure(errors, other),
    }
}

fn output_write_error(source: std::io::Error) -> NorthError {
    NorthError::Io {
        path: PathBuf::from("<sortie standard>"),
        message: source.to_string(),
    }
}

fn read_service_file(path: &std::path::Path) -> Result<String, NorthError> {
    const BYTES_LIMIT: u64 = 16 * 1024 * 1024;
    let io_error = |source: std::io::Error| NorthError::Io {
        path: path.to_path_buf(),
        message: source.to_string(),
    };
    let file = std::fs::File::open(path).map_err(io_error)?;
    let mut bytes = Vec::new();
    file.take(BYTES_LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(io_error)?;
    if bytes.len() as u64 > BYTES_LIMIT {
        return Err(NorthError::Io {
            path: path.to_path_buf(),
            message: "fichier supérieur à la limite de 16 Mio".to_owned(),
        });
    }
    String::from_utf8(bytes)
        .map_err(|source| io_error(std::io::Error::new(std::io::ErrorKind::InvalidData, source)))
}

fn escape_controls(text: &str) -> String {
    text.chars().flat_map(char::escape_default).collect()
}

/// Writes the error to the error stream after checking the list of transactions to resolve.
fn failure_with_resolve<W: Write + ?Sized>(
    errors: &mut W,
    e: NorthError,
    to_resolve: &[UnfinishedTransaction],
) -> ExitCode {
    let _ = writeln!(errors, "error: {}", error_text(&e, to_resolve));
    e.exit_code()
}

fn exec_help<S: Write + ?Sized>(output: &mut S) -> ExitCode {
    let _ = write!(output, "{}", help());
    ExitCode::Success
}

async fn exec_devices<M: Engine, S: Write + ?Sized, E: Write + ?Sized>(
    engine: &M,
    output: &mut S,
    errors: &mut E,
) -> ExitCode {
    match engine.list_devices().await {
        Ok(list) => {
            for eq in &list {
                let host = if eq.host.contains(':') {
                    format!("[{}]", eq.host)
                } else {
                    eq.host.clone()
                };
                let _ = writeln!(output, "{}  {}:{}  {}", eq.id, host, eq.port, eq.profile);
            }
            ExitCode::Success
        }
        Err(e) => failure(errors, e),
    }
}

async fn exec_add<M: Engine, S: Write + ?Sized, E: Write + ?Sized>(
    engine: &M,
    output: &mut S,
    errors: &mut E,
    cmd: Command,
) -> ExitCode {
    let (id, device, ned_id) = match cmd {
        Command::Add {
            id,
            host,
            port,
            profile,
            fingerprint_host,
            var_user,
            var_password,
        } => (
            id.clone(),
            Device {
                id,
                host,
                port: port.unwrap_or(830),
                profile,
                identifiers: nos_devices::inventory::CredentialsSource::Environment {
                    user: var_user,
                    password: var_password,
                },
                fingerprint_host,
                capabilities: Vec::new(),
            },
            None,
        ),
        Command::AddWithNedId {
            id,
            host,
            port,
            profile,
            fingerprint_host,
            var_user,
            var_password,
            ned_id,
        } => (
            id.clone(),
            Device {
                id,
                host,
                port: port.unwrap_or(830),
                profile,
                identifiers: nos_devices::inventory::CredentialsSource::Environment {
                    user: var_user,
                    password: var_password,
                },
                fingerprint_host,
                capabilities: Vec::new(),
            },
            Some(ned_id),
        ),
        _ => return ExitCode::Usage,
    };
    let author = engine.author_by_default();
    let outcome = if let Some(ned_id) = ned_id {
        engine
            .add_device_with_ned_id(device, &ned_id, &author)
            .await
    } else {
        engine.add_device(device, &author).await
    };
    match outcome {
        Ok(commit) => {
            let _ = writeln!(output, "{id}: added (commit {commit})");
            ExitCode::Success
        }
        Err(e) => failure(errors, e),
    }
}

async fn exec_remove<M: Engine, S: Write + ?Sized, E: Write + ?Sized>(
    engine: &M,
    output: &mut S,
    errors: &mut E,
    id: DeviceId,
) -> ExitCode {
    let author = engine.author_by_default();
    match engine.remove_device(&id, &author).await {
        Ok(commit) => {
            let _ = writeln!(output, "{id}: removed (commit {commit})");
            ExitCode::Success
        }
        Err(e) => failure(errors, e),
    }
}

async fn exec_load_models<M: Engine, S: Write + ?Sized, E: Write + ?Sized>(
    engine: &M,
    output: &mut S,
    errors: &mut E,
    id: DeviceId,
) -> ExitCode {
    let author = engine.author_by_default();
    match engine.load_models(&id, &author).await {
        Ok(ctx) => {
            let mut total_count = 0;
            let mut impl_count = 0;
            for m in ctx.modules() {
                total_count += 1;
                if m.implemented {
                    impl_count += 1;
                }
            }
            let _ = writeln!(
                output,
                "{id}: models loaded ({impl_count} of {total_count} module(s) implemented)"
            );
            ExitCode::Success
        }
        Err(e) => failure(errors, e),
    }
}

async fn exec_sync_from<M: Engine, S: Write + ?Sized, E: Write + ?Sized>(
    engine: &M,
    output: &mut S,
    errors: &mut E,
    id: DeviceId,
) -> ExitCode {
    let author = engine.author_by_default();
    let report = match engine.sync_from(&id, &author).await {
        Ok(r) => r,
        Err(e) => return failure(errors, e),
    };

    if !report.unchanged {
        let v = report.version.map(|v| v.to_string()).unwrap_or_default();
        let chg = &report.changes;
        let _ = writeln!(
            output,
            "{id}: synchronized (version {v} : {} created, {} removed, {} modified, {} moved ; {} node(s))",
            chg.created_items, chg.deleted_items, chg.modifies, chg.moved, report.size
        );
    } else if let Some(v) = report.version {
        let _ = writeln!(
            output,
            "{id}: unchanged ({} node(s) ; capabilities updated, version {v})",
            report.size
        );
    } else {
        let _ = writeln!(output, "{id}: unchanged ({} node(s))", report.size);
    }

    match engine
        .close_transactions(&id, &author, &format!("sync-from {id}"))
        .await
    {
        Ok(commits) => {
            if !commits.is_empty() {
                let commits_str = if commits.len() == 1 {
                    format!("commit {}", commits[0])
                } else {
                    format!(
                        "commits {}",
                        commits
                            .iter()
                            .map(|c| c.to_string())
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                };
                let _ = writeln!(
                    output,
                    "{id}: {} transaction(s) closed ({commits_str})",
                    commits.len()
                );
            }
            ExitCode::Success
        }
        Err(e) => {
            let _ = writeln!(errors, "error: {}", error_text(&e, &[]));
            let _ = writeln!(
                errors,
                "error: {id} : the transaction remains to be resolved (rerun sync-from)"
            );
            e.exit_code()
        }
    }
}

async fn exec_check_sync<M: Engine, S: Write + ?Sized, E: Write + ?Sized>(
    engine: &M,
    output: &mut S,
    errors: &mut E,
    id: DeviceId,
) -> ExitCode {
    let to_resolve = match engine.transactions_to_resolve(&id).await {
        Ok(t) => t,
        Err(e) => return failure(errors, e),
    };
    let mut to_signal = Vec::new();
    let mut first_effect = false;
    for t in &to_resolve {
        match t.state {
            TransactionState::Opened => {
                to_signal.push(t);
            }
            TransactionState::UncertainFailure | TransactionState::ModifiedFailure => {
                if !first_effect {
                    to_signal.push(t);
                    first_effect = true;
                }
            }
        }
    }
    for t in &to_signal {
        let _ = writeln!(
            errors,
            "{id}: transaction {} to resolve (commit {}): {}",
            t.id,
            t.commit,
            state_as_text(t.state)
        );
    }
    if !to_signal.is_empty() {
        let _ = writeln!(
            errors,
            "{id}: remedy: device {id} sync-from (or device {id} acknowledge --reason <text> --confirm)"
        );
    }

    let report = match engine.verify_drifts(&id).await {
        Ok(r) => r,
        Err(e) => return failure(errors, e),
    };

    match report.state {
        SyncState::InPhase => {
            let _ = writeln!(output, "{id}: in sync");
            if to_resolve.is_empty() {
                ExitCode::Success
            } else {
                ExitCode::Drift
            }
        }
        SyncState::Drift => {
            let r = report.difference.summary();
            let count = r.created_items + r.deleted_items + r.modifies + r.moved;
            let _ = writeln!(
                output,
                "{id}: differs from the stored copy ({count} change(s) ; see compare-config)"
            );
            if let Some(detail) = engine.drift_detail(&id).await {
                let _ = writeln!(output, "{id} : {detail}");
            }
            ExitCode::Drift
        }
        SyncState::NeverSynced => {
            let _ = writeln!(output, "{id} : never synchronized (run sync-from)");
            ExitCode::Drift
        }
    }
}

async fn exec_acknowledge<M: Engine, S: Write + ?Sized, E: Write + ?Sized>(
    engine: &M,
    output: &mut S,
    errors: &mut E,
    id: DeviceId,
    reason: Option<String>,
    confirm: bool,
    author: Option<String>,
) -> ExitCode {
    if !confirm {
        match engine.transactions_to_resolve(&id).await {
            Ok(to_resolve) => {
                if to_resolve.is_empty() {
                    let _ = writeln!(output, "{id}: no transaction to resolve");
                    ExitCode::Success
                } else {
                    let _ = writeln!(
                        output,
                        "{id}: {} transaction(s) to resolve:",
                        to_resolve.len()
                    );
                    for t in &to_resolve {
                        let _ = writeln!(output, "{}", line_transaction(t));
                    }
                    let _ = writeln!(
                        errors,
                        "error: nothing was closed: rerun with --reason <text> --confirm to close them"
                    );
                    ExitCode::Usage
                }
            }
            Err(e) => failure(errors, e),
        }
    } else {
        let default_value = engine.author_by_default();
        let aut = author.as_deref().unwrap_or(&default_value);
        let r = reason.as_deref().unwrap_or("");
        match engine
            .close_transactions(&id, aut, &format!("manual acknowledgement: {r}"))
            .await
        {
            Ok(commits) => {
                if commits.is_empty() {
                    let _ = writeln!(output, "{id}: no transaction to resolve");
                } else {
                    let commits_str = if commits.len() == 1 {
                        format!("commit {}", commits[0])
                    } else {
                        format!(
                            "commits {}",
                            commits
                                .iter()
                                .map(|c| c.to_string())
                                .collect::<Vec<_>>()
                                .join(", ")
                        )
                    };
                    let _ = writeln!(
                        output,
                        "{id}: {} transaction(s) closed ({commits_str})",
                        commits.len()
                    );
                }
                ExitCode::Success
            }
            Err(e) => failure(errors, e),
        }
    }
}

async fn exec_compare_config<M: Engine, S: Write + ?Sized, E: Write + ?Sized>(
    engine: &M,
    output: &mut S,
    errors: &mut E,
    id: DeviceId,
) -> ExitCode {
    match engine.verify_drifts(&id).await {
        Ok(report) => match report.state {
            SyncState::NeverSynced => {
                let _ = writeln!(
                    errors,
                    "error: équipement {id} : never synchronized, run sync-from"
                );
                ExitCode::Drift
            }
            SyncState::InPhase => {
                let mut secrets = std::collections::BTreeSet::new();
                crate::sensitive::difference_secrets(
                    &report.difference,
                    report.difference.schema(),
                    &mut secrets,
                );
                let text = crate::sensitive::mask_values(report.text(), secrets);
                let _ = write!(output, "{text}");
                ExitCode::Success
            }
            SyncState::Drift => {
                let mut secrets = std::collections::BTreeSet::new();
                crate::sensitive::difference_secrets(
                    &report.difference,
                    report.difference.schema(),
                    &mut secrets,
                );
                let text = crate::sensitive::mask_values(report.text(), secrets);
                let _ = write!(output, "{text}");
                ExitCode::Drift
            }
        },
        Err(e) => failure(errors, e),
    }
}

async fn exec_show_config<M: Engine, S: Write + ?Sized, E: Write + ?Sized>(
    engine: &M,
    output: &mut S,
    errors: &mut E,
    id: DeviceId,
    path: Option<DataPath>,
) -> ExitCode {
    match engine.read_config(&id, None).await {
        Ok(Some(tree)) => {
            let tree_to_display = if let Some(cur_path) = &path {
                if tree.obtain(cur_path).is_none() {
                    let err = NorthError::Usage {
                        message: format!("le chemin {cur_path} n'existe pas dans la copie de {id}"),
                    };
                    return failure(errors, err);
                }
                tree.extract(std::slice::from_ref(cur_path))
            } else {
                tree
            };
            let xml = encoder_xml(
                &tree_to_display,
                &EncodingOptions {
                    indentation: Some(2),
                    ..EncodingOptions::default()
                },
            );
            let _ = writeln!(output, "{xml}");
            ExitCode::Success
        }
        Ok(None) => {
            let err =
                NorthError::Transaction(Box::new(TxnError::DeviceNotSynchronized { device: id }));
            failure(errors, err)
        }
        Err(e) => failure(errors, e),
    }
}

async fn exec_plan<M: Engine, S: Write + ?Sized, E: Write + ?Sized>(
    engine: &M,
    output: &mut S,
    errors: &mut E,
    id: DeviceId,
    modifications: Vec<Modification>,
    format: OutputFormat,
) -> ExitCode {
    let schema = match engine.models(&id).await {
        Ok(s) => s,
        Err(e) => return failure(errors, e),
    };
    let edition = match build_edition(&schema, &modifications) {
        Ok(ed) => ed,
        Err(e) => return failure(errors, e),
    };
    match engine
        .compute_plan(&id, ModificationTarget::Edition(edition))
        .await
    {
        Ok(plan) => match format {
            OutputFormat::Text => {
                let _ = write!(output, "{}", crate::sensitive::display_plan(&plan));
                ExitCode::Success
            }
            OutputFormat::Xml => {
                if plan.is_empty() {
                    let _ = writeln!(errors, "no change");
                    ExitCode::Success
                } else {
                    let _ = output.write_all(crate::sensitive::native_text(&plan).as_bytes());
                    ExitCode::Success
                }
            }
        },
        Err(e) => {
            let to_resolve = engine
                .transactions_to_resolve(&id)
                .await
                .unwrap_or_default();
            failure_with_resolve(errors, e, &to_resolve)
        }
    }
}

async fn exec_apply<M: Engine, S: Write + ?Sized, E: Write + ?Sized>(
    engine: &M,
    output: &mut S,
    errors: &mut E,
    cmd: Command,
) -> ExitCode {
    let Command::Apply {
        id,
        modifications,
        fingerprint,
        message,
        author,
    } = cmd
    else {
        return ExitCode::Usage;
    };
    let schema = match engine.models(&id).await {
        Ok(s) => s,
        Err(e) => return failure(errors, e),
    };
    let edition = match build_edition(&schema, &modifications) {
        Ok(ed) => ed,
        Err(e) => return failure(errors, e),
    };
    let plan = match engine
        .compute_plan(&id, ModificationTarget::Edition(edition))
        .await
    {
        Ok(p) => p,
        Err(e) => {
            let to_resolve = engine
                .transactions_to_resolve(&id)
                .await
                .unwrap_or_default();
            return failure_with_resolve(errors, e, &to_resolve);
        }
    };

    let _ = write!(output, "{}", crate::sensitive::display_plan(&plan));

    let author_default = engine.author_by_default();
    let author_str = author.as_deref().unwrap_or(&author_default);
    let msg_str = message.as_deref().unwrap_or("");

    match engine
        .apply_plan(&plan, fingerprint, msg_str, author_str)
        .await
    {
        Ok(report) => {
            for warn in &report.warnings {
                let _ = writeln!(errors, "avertissement : {warn}");
            }
            match report.outcome {
                ApplicationResult::Applied(version) => {
                    let _ = writeln!(output);
                    let _ = writeln!(
                        output,
                        "appliqué : équipement {id}, version {version}, transaction {}",
                        report.id
                    );
                    ExitCode::Success
                }
                ApplicationResult::NothingToDo => {
                    let _ = writeln!(output);
                    let _ = writeln!(output, "no change: nothing was sent");
                    ExitCode::Success
                }
            }
        }
        Err(e) => {
            let to_resolve = engine
                .transactions_to_resolve(&id)
                .await
                .unwrap_or_default();
            failure_with_resolve(errors, e, &to_resolve)
        }
    }
}

async fn exec_history<M: Engine, S: Write + ?Sized, E: Write + ?Sized>(
    engine: &M,
    output: &mut S,
    errors: &mut E,
    device: Option<DeviceId>,
    limit: Option<usize>,
    markers: bool,
) -> ExitCode {
    match engine.log(None).await {
        Ok(mut commits) => {
            let mut tx_devices = std::collections::HashMap::new();

            for c in &commits {
                if let Some(brand) = nos_txn::tracked::parse_message(&c.message) {
                    match brand.kind {
                        BrandKind::Begin { ref device, .. } => {
                            if let Ok(eq_id) = DeviceId::new(device) {
                                tx_devices.entry(brand.id).or_insert(eq_id);
                            }
                        }
                        BrandKind::Closure { ref reason } => {
                            if let Some(sequence) = reason.strip_prefix("sync-from ") {
                                let name = sequence.trim();
                                if let Ok(eq_id) = DeviceId::new(name) {
                                    tx_devices.entry(brand.id).or_insert(eq_id);
                                }
                            }
                        }
                        _ => {
                            if let Some(eq) = c.devices.first() {
                                tx_devices.entry(brand.id).or_insert_with(|| eq.clone());
                            }
                        }
                    }
                }
            }

            for c in &mut commits {
                if c.devices.is_empty()
                    && let Some(brand) = nos_txn::tracked::parse_message(&c.message)
                    && let Some(eq) = tx_devices.get(&brand.id)
                {
                    c.devices = vec![eq.clone()];
                }
            }

            let filter = commits.into_iter().filter(|c| {
                if let Some(ref eq) = device {
                    c.devices.contains(eq)
                } else if markers {
                    true
                } else {
                    !is_commit_marker(&c.message)
                }
            });
            let lines: Vec<CommitSummary> = if let Some(n) = limit {
                filter.take(n).collect()
            } else {
                filter.collect()
            };
            for c in &lines {
                let _ = writeln!(output, "{}", line_history(c));
            }
            ExitCode::Success
        }
        Err(e) => failure(errors, e),
    }
}

async fn exec_history_commit<M: Engine, S: Write + ?Sized, E: Write + ?Sized>(
    engine: &M,
    output: &mut S,
    errors: &mut E,
    number_value: CommitNumber,
    device: Option<DeviceId>,
) -> ExitCode {
    let detail = match engine.detail_commit(number_value).await {
        Ok(Some(d)) => d,
        Ok(None) => {
            let err = NorthError::Usage {
                message: format!("commit {number_value} inconnu"),
            };
            return failure(errors, err);
        }
        Err(e) => return failure(errors, e),
    };

    let config_post = if let Some(ref eq) = device {
        match engine.read_config(eq, Some(number_value)).await {
            Ok(opt) => Some(opt),
            Err(e) => return failure(errors, e),
        }
    } else {
        None
    };

    let text = format_commit_detail(
        &detail,
        device.as_ref(),
        config_post.as_ref().map(|o| o.as_ref()),
    );
    let _ = write!(output, "{text}");
    ExitCode::Success
}

/// The single entry point: parses `args` (without the program name, globals included), runs the command
/// via `engine`, writes the results to `output` and the errors to `errors`, returns the
/// exit code.
///
/// Behavior fixed per command (exact texts in proposal WP107):
///
/// - **`sync-from`**: `engine.sync_from`, shows the result, **then**, after each successful
///   sync (including "unchanged"), `moteur.cloturer_transactions(id,
///   auteur, "sync-from <id>")`; if closings are written, one line
///   announces them. A failed closing after a successful sync: error
///   (error code), the sync result stays displayed.
/// - **`check-sync`**: first (without connection) the transactions to resolve on `errors` (all the
///   `Opened`, and the first of the `UncertainFailure` / `ModifiedFailure`), then the connection and the state
///   (`in sync`, `écart`, `never synchronized`) on `output`. Code 0 only if in phase **and**
///   with no transaction to resolve, otherwise 1; if the connection fails, the error and its code (the
///   transactions have already been reported).
/// - **`compare-config`**: `DriftReport::text` on standard output (empty if in phase), code 0;
///   drift: code 1; never synchronized: message on `errors`, code 1.
/// - **`plan`**: `engine.models`, building the target (a single `ModificationTarget::Edition`:
///   see the proposal), `engine.compute_plan`, display. **Never calls** `apply_plan`
///   nor any method that connects.
/// - **`apply`**: same computation, display of the plan, then `engine.apply_plan` with the given fingerprint
///   (checked before any connection by `nos-txn`).
/// - **`acknowledge`**: without `--confirm`, lists (standard output) and closes nothing,
///   code 2 (message on `errors`); with `--confirm`, `moteur.cloturer_transactions(id,
///   auteur, "manual acknowledgement: <reason>")`, no connection.
/// - **`history_log`**: without `--device`, hides the marker commits (`is_commit_marker`) unless
///   `--markers` is given; with `--device`, shows them; `--limit` after hiding.
///
/// Errors: text of [`error_text`] on `errors`, code of `NorthError::exit_code`. A write error
/// on `output` or `errors` is ignored (closed pipe). Never `panic!` on an
/// argument. No secret on either output (`BRIEF-SEC-1`).
///
/// ```no_run
/// use nos_north::commands::{execute, ExitCode, Engine};
///
/// # async fn example<M: Engine>(engine: &M) {
/// let args: Vec<String> = ["devices"].map(String::from).to_vec();
/// let (mut output, mut errors) = (std::io::stdout(), std::io::stderr());
/// let code = execute(&args, engine, &mut output, &mut errors).await;
/// assert_eq!(code, ExitCode::Success);
/// # }
/// ```
pub async fn execute<M: Engine, S: Write + ?Sized, E: Write + ?Sized>(
    args: &[String],
    engine: &M,
    output: &mut S,
    errors: &mut E,
) -> ExitCode {
    let command = match parse_arguments(args) {
        Ok(c) => c,
        Err(e) => return failure(errors, e),
    };

    match command {
        Command::Help => exec_help(output),
        Command::Devices => exec_devices(engine, output, errors).await,
        cmd @ (Command::Add { .. } | Command::AddWithNedId { .. }) => {
            exec_add(engine, output, errors, cmd).await
        }
        Command::Remove { id } => exec_remove(engine, output, errors, id).await,
        Command::LoadModels { id } => exec_load_models(engine, output, errors, id).await,
        Command::SyncFrom { id } => exec_sync_from(engine, output, errors, id).await,
        Command::CheckSync { id } => exec_check_sync(engine, output, errors, id).await,
        Command::Acknowledge {
            id,
            reason,
            confirm,
            author,
        } => exec_acknowledge(engine, output, errors, id, reason, confirm, author).await,
        Command::CompareConfig { id } => exec_compare_config(engine, output, errors, id).await,
        Command::ShowConfig { id, path } => {
            exec_show_config(engine, output, errors, id, path).await
        }
        Command::Plan {
            id,
            modifications,
            format,
        } => exec_plan(engine, output, errors, id, modifications, format).await,
        cmd @ Command::Apply { .. } => exec_apply(engine, output, errors, cmd).await,
        Command::History {
            device,
            limit,
            markers,
        } => exec_history(engine, output, errors, device, limit, markers).await,
        Command::CommitHistory {
            number_value,
            device,
        } => exec_history_commit(engine, output, errors, number_value, device).await,
    }
}

/// Text of an error for the error output (without the `error : ` prefix): the `Display` of
/// the error, completed for two cases that need more than their `Display`:
///
/// - `Transaction(OutOfSync)` and `Transaction(VerificationFailed)`: after the text, the lines of
///   difference (`DriftReport::text` on the difference: path, `-` / `+`);
/// - `Transaction(UnfinishedTransaction)`: the text names the device, the **state** of the transaction
///   (`arrêt brutal`, `effect uncertain`, `effect modifié`, taken from `to_resolve` at the error's identifier;
///   `état unknown` if it is no longer there), its identifier, its commit, that nothing was
///   sent, and the remedy: `check-sync`, then `sync-from`, or `device <id> acknowledge --reason
///   <texte> --confirm`.
///
/// An `DeviceFailure` with effect `Uncertain` or `Modified` already says to run `check-sync` (text of
/// `nos-txn`). For usage errors (other than unknown commit), a final line `voir : nos-server help`.
///
/// ```no_run
/// use nos_north::commands::error_text;
/// use nos_north::errors::NorthError;
///
/// let e = NorthError::Usage { message: "commande inconnue « bidule »".to_owned() };
/// assert!(error_text(&e, &[]).contains("bidule"));
/// ```
pub fn error_text(error: &NorthError, to_resolve: &[UnfinishedTransaction]) -> String {
    match error {
        NorthError::Transaction(boxed) => match boxed.as_ref() {
            TxnError::UnfinishedTransaction {
                device,
                transaction,
                commit,
            } => {
                let state_str = to_resolve
                    .iter()
                    .find(|t| t.id == *transaction)
                    .map(|t| state_as_text(t.state))
                    .unwrap_or("état inconnu");
                format!(
                    "équipement {device} : la transaction {transaction} (commit {commit}) n'est pas close : {state_str} ; rien n'a été envoyé ; lancer « device {device} check-sync », puis « device {device} sync-from », ou « device {device} acknowledge --reason <texte> --confirm »"
                )
            }
            TxnError::OutOfSync { difference, .. }
            | TxnError::VerificationFailed { difference, .. } => {
                let report = DriftReport {
                    state: nos_devices::drifts::SyncState::Drift,
                    difference: difference.clone(),
                    version_reference: None,
                };
                let diff_txt = report.text();
                let diff_trim = diff_txt.trim_end_matches('\n');
                if diff_trim.is_empty() {
                    error.to_string()
                } else {
                    format!("{error}\n{diff_trim}")
                }
            }
            _ => error.to_string(),
        },
        NorthError::Usage { message } => {
            if message.starts_with("commit ") && message.ends_with(" inconnu") {
                message.clone()
            } else {
                format!("{message}\nsee: nos-server help")
            }
        }
        _ => error.to_string(),
    }
}

/// Word for the state of a transaction to resolve: `arrêt brutal` (`Opened`), `effect uncertain`
/// (`UncertainFailure`), `effect modifié` (`ModifiedFailure`).
///
/// ```
/// use nos_north::commands::state_as_text;
/// use nos_txn::tracked::TransactionState;
///
/// assert_eq!(state_as_text(TransactionState::Opened), "crash");
/// assert_eq!(state_as_text(TransactionState::UncertainFailure), "uncertain effect");
/// assert_eq!(state_as_text(TransactionState::ModifiedFailure), "modified effect");
/// ```
pub fn state_as_text(state: TransactionState) -> &'static str {
    match state {
        TransactionState::Opened => "crash",
        TransactionState::UncertainFailure => "uncertain effect",
        TransactionState::ModifiedFailure => "modified effect",
    }
}

fn days_to_ymd(days: u64) -> (u32, u32, u32) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y as u32, m as u32, d as u32)
}

/// UTC timestamp in the `AAAA-MM-JJTHH:MM:SSZ` format (milliseconds are truncated).
///
/// ```no_run
/// use nos_north::commands::format_timestamp;
/// use nos_store::engine::Timestamp;
///
/// assert_eq!(format_timestamp(Timestamp(1_700_000_000_000)), "2023-11-14T22:13:20Z");
/// ```
pub fn format_timestamp(timestamp: Timestamp) -> String {
    let total_sec = timestamp.0 / 1000;
    let sec = total_sec % 60;
    let total_min = total_sec / 60;
    let min = total_min % 60;
    let total_hours = total_min / 60;
    let hour = total_hours % 24;
    let days = total_hours / 24;
    let (y, m, d) = days_to_ymd(days);
    format!("{y:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

/// `true` if the message is that of a transaction marker commit: start, failure or closing
/// (`parse_message` recognizes one of these three kinds). A success commit (`<message>\n\ntransaction <id>`), one `sync-from`
/// or a record are **not** markers.
///
/// ```no_run
/// use nos_north::commands::is_commit_marker;
///
/// assert!(is_commit_marker("transaction 0000000000000002 : échec (effet modifie)"));
/// assert!(!is_commit_marker("creer lo1\n\ntransaction 0000000000000003"));
/// ```
pub fn is_commit_marker(message: &str) -> bool {
    if let Some(brand) = nos_txn::tracked::parse_message(message) {
        matches!(
            brand.kind,
            BrandKind::Begin { .. } | BrandKind::Closure { .. } | BrandKind::Failure { .. }
        )
    } else {
        false
    }
}

/// One line of `history_log` (without a final newline):
/// `<numberéro>  <timestamp>  <author>  <équipements>  <message>`, separated by two spaces;
/// `<équipements>`: identifiers separated by `,`, or `-` if there are none; `<message>`: the **first line** of the
/// message; if the message has other lines: ` [transaction <id>]` when the last one is a recognized success commit (`parse_message`),
/// otherwise ` (+<n> line(s))`.
///
/// ```no_run
/// use nos_north::commands::line_history;
///
/// # fn example(r: &nos_store::history_log::CommitSummary) {
/// // 14  2023-11-14T22:13:20Z  alice  r1  create lo1 [transaction 0000000067a1c2d3]
/// println!("{}", line_history(r));
/// # }
/// ```
pub fn line_history(summary: &CommitSummary) -> String {
    let dev_str = if summary.devices.is_empty() {
        "-".to_owned()
    } else {
        summary
            .devices
            .iter()
            .map(|e| e.to_string())
            .collect::<Vec<_>>()
            .join(",")
    };

    let mut lines = summary.message.lines();
    let first_one = lines.next().unwrap_or("");
    let remaining_count = lines.count();

    let formatted_message = if remaining_count > 0 {
        if let Some(brand) = nos_txn::tracked::parse_message(&summary.message)
            && matches!(brand.kind, BrandKind::Success)
        {
            format!("{} [transaction {}]", first_one, brand.id)
        } else {
            format!("{} (+{} ligne(s))", first_one, remaining_count)
        }
    } else {
        first_one.to_owned()
    };

    format!(
        "{}  {}  {}  {}  {}",
        summary.number_value,
        format_timestamp(summary.timestamp),
        summary.author,
        dev_str,
        formatted_message
    )
}

/// Line for a transaction to resolve (without a final newline):
/// `<id>  commit <n>  <état>  <author>  <timestamp>` (separated by two spaces; state of
/// [`state_as_text`]; author and time of the start marker).
///
/// ```no_run
/// use nos_north::commands::line_transaction;
///
/// # fn example(t: &nos_txn::tracked::UnfinishedTransaction) {
/// // 0000000067a1c2d3  commit 12  effect uncertain  alice  2023-11-14T22:13:20Z
/// println!("{}", line_transaction(t));
/// # }
/// ```
pub fn line_transaction(transaction: &UnfinishedTransaction) -> String {
    format!(
        "{}  commit {}  {}  {}  {}",
        transaction.id,
        transaction.commit,
        state_as_text(transaction.state),
        transaction.author,
        format_timestamp(transaction.timestamp)
    )
}

// ================================================================================================
// J2 commands (contract WP203, body WP219): transactions across several devices,
// confirmed commit, editable inventory, history over time, rollback. J1 (`Command`,
// `Engine`, `execute`, `parse_arguments`, `help`, `separate_globals`) does not change.
// ================================================================================================
//
// J2 grammar (exact text of `help_j2`, see the proposal §7):
//
// ```text
// nos-server [globals] transaction plan <block>... [--format text|xml]
// nos-server [globals] transaction apply <block>... [--fingerprint <hex>] [--message <text>] [--author <name>] [--confirmed [<seconds>]] [--persist <token>]
// nos-server [globals] transaction confirm [<id>] [--persist-id <token>] [--message <text>] [--author <name>]
// nos-server [globals] transaction cancel [<id>] [--persist-id <token>] [--author <name>]
// nos-server [globals] transaction state [<id>]
// nos-server [globals] transaction resume [--author <name>] [--overwrite]
// nos-server [globals] device <id> modify [--host <address>] [--port <n>] [--profile <p>] [--host-fingerprint <e>] [--author <name>]
// nos-server [globals] device <id> credentials --var-user <VAR> --var-password <VAR> [--author <name>]
// nos-server [globals] device <id> show-config [<path>] [--to <instant>] [--version <n>]
// nos-server [globals] history [--device <id>] [--since <instant>] [--until <instant>] [--author <name>] [--path <path>] [--limit <n>] [--markers]
// nos-server [globals] rollback <number> [--device <id>]... [--plan] [--message <text>] [--author <name>]
// <bloc> := --device <id> <modification>...        <instant> := ISO 8601 with timezone (or Z)
// [globales J2] --prepare-timeout <s> --decision-timeout <s> --confirm-timeout <s> --parallelism <n> --lock-timeout <s> --metrics-file <path>
// ```

/// A `--device <id> <modification>...` block of a transaction: the changes to
/// **one** device, in line order. A new `--device` opens a
/// new block; a change before any `--device` is a usage
/// error; a block without changes too; the same
/// device in two blocks: `Transaction::modify` rejects it (`DeviceAlreadyModified`).
///
/// ```
/// use nos_north::commands::DeviceBlock;
///
/// # fn example(b: &DeviceBlock) {
/// assert!(!b.modifications.is_empty());
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceBlock {
    /// Targeted device.
    pub id: DeviceId,
    /// At least one change (`--set`, `--delete`, `--file`), in line order.
    pub modifications: Vec<Modification>,
}

/// Value of `--confirmed [<seconds>]`.
///
/// ```
/// use nos_north::commands::ConfirmedTimeout;
///
/// assert_ne!(ConfirmedTimeout::DefaultValue, ConfirmedTimeout::Seconds(90));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfirmedTimeout {
    /// `--confirmed` alone: `TransactionSettings::confirmation_timeout` (600 s).
    DefaultValue,
    /// `--confirmed <n>`: `n` seconds, integer ≥ 1 (0: usage error).
    Seconds(u64),
}

/// J2 global options: those of J1 plus the transaction settings. None is a
/// secret. Read by [`separate_globals_j2`], before the command, each at most once, value in the
/// following argument. `--otlp` and `--metrics` do not exist in J2 (OTLP export postponed
/// to J7; no process stays alive to expose metrics); `--metrics-file` remains.
///
/// ```
/// use nos_north::commands::GlobalOptionsJ2;
///
/// assert!(GlobalOptionsJ2::default().prepare_timeout.is_none());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GlobalOptionsJ2 {
    /// J1 options (`--config`, `--data`, `--schema-cache`, `--profiles`).
    pub base: GlobalOptions,
    /// `--timeout-preparation <s>` (integer ≥ 1, seconds).
    pub prepare_timeout: Option<std::time::Duration>,
    /// `--timeout-decision <s>`.
    pub decision_timeout: Option<std::time::Duration>,
    /// `--timeout-confirmation <s>`.
    pub confirmation_timeout: Option<std::time::Duration>,
    /// `--parallelism <n>` (1 to 1024).
    pub parallelism: Option<usize>,
    /// `--timeout-lock <s>` (`0`: single attempt, no wait).
    pub lock_timeout: Option<std::time::Duration>,
    /// `--metrics-file <path>`: file where the metrics are written at the end of the command.
    pub file_metrics: Option<PathBuf>,
}

/// Filter for `history_log` (J2). All fields are conjunctions; bounds are **inclusive**.
/// `path` requires `device` (otherwise `Usage`).
///
/// ```
/// use nos_north::commands::HistoryFilter;
///
/// assert!(HistoryFilter::default().since.is_none());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HistoryFilter {
    /// `--since <instant>`.
    pub since: Option<Timestamp>,
    /// `--until <instant>`.
    pub until: Option<Timestamp>,
    /// `--device <id>`.
    pub device: Option<DeviceId>,
    /// `--author <name>`.
    pub author: Option<String>,
    /// `--path <path>`: only the commits where this subtree changed.
    pub path: Option<DataPath>,
    /// `--limit <n>` (≥ 1), applied **after** marker masking.
    pub limit: Option<usize>,
    /// `--markers`: shows the transaction marker commits.
    pub markers: bool,
}

/// A parsed J2 command. `Debug` is **manual** (variant name only: never a
/// message, an author, a value of `--set` nor a variable name).
#[derive(Clone, PartialEq, Eq)]
pub enum CommandJ2 {
    /// A J1 command (J1 grammar only, without J2 options), executed as by `execute`.
    J1(Command),
    /// `transaction plan <block>... [--format text|xml]`: no connection.
    TransactionPlan {
        /// Blocks per device (at least one).
        blocks: Vec<DeviceBlock>,
        /// `Text` (default) or `Xml` (see §7.2: one XML block per device, separated by a newline).
        format: OutputFormat,
    },
    /// `transaction apply <block>... [options]`.
    TransactionApply {
        /// Blocks per device (at least one).
        blocks: Vec<DeviceBlock>,
        /// `--fingerprint`: fingerprint of the transaction plan as seen by the user.
        fingerprint: Option<PlanFingerprint>,
        /// `--message`.
        message: Option<String>,
        /// `--author`.
        author: Option<String>,
        /// `--confirmed [<seconds>]`.
        confirmed: Option<ConfirmedTimeout>,
        /// `--persist <token>`.
        persist: Option<String>,
    },
    /// `transaction confirm [<id>] [--persist-id <token>] [--message <text>] [--author <name>]`.
    TransactionConfirm {
        /// Identifier; `None`: the only one pending.
        id: Option<nos_txn::tracked::IdTransaction>,
        /// `--persist-id`.
        persist_id: Option<String>,
        /// `--message`.
        message: Option<String>,
        /// `--author`.
        author: Option<String>,
    },
    /// `transaction cancel [<id>] [--persist-id <token>] [--author <name>]`.
    TransactionCancel {
        /// Identifier; `None`: the only one pending.
        id: Option<nos_txn::tracked::IdTransaction>,
        /// `--persist-id`.
        persist_id: Option<String>,
        /// `--author`.
        author: Option<String>,
    },
    /// `transaction state [<id>]`: no connection.
    TransactionState {
        /// Filter on a transaction.
        id: Option<nos_txn::tracked::IdTransaction>,
    },
    /// `transaction resume [--author <name>] [--overwrite]`.
    TransactionResume {
        /// `--author`.
        author: Option<String>,
        /// `--overwrite`: revert to the copy even if a manual change is detected.
        overwrite: bool,
    },
    /// `device <id> modify [...]`: at least one option.
    ModifyDevice {
        /// Device.
        id: DeviceId,
        /// `--host`.
        host: Option<String>,
        /// `--port` (1 to 65535).
        port: Option<u16>,
        /// `--profile`.
        profile: Option<String>,
        /// `--host-fingerprint`.
        fingerprint_host: Option<String>,
        /// `--author`.
        author: Option<String>,
    },
    /// `device <id> modify [...] --ned-id <identity>`.
    ModifyDeviceWithNedId {
        /// Device.
        id: DeviceId,
        /// `--host`.
        host: Option<String>,
        /// `--port`.
        port: Option<u16>,
        /// `--profile`.
        profile: Option<String>,
        /// `--host-fingerprint`.
        fingerprint_host: Option<String>,
        /// NETCONF driver identity.
        ned_id: String,
        /// `--author`.
        author: Option<String>,
    },
    /// `device <id> identifiers --var-user <VAR> --var-password <VAR>`: reads the
    /// variables **at command time**, encrypts, saves. No secret as argument.
    DeviceCredentials {
        /// Device.
        id: DeviceId,
        /// Name of the variable holding the user.
        var_user: String,
        /// Name of the variable holding the password.
        var_password: String,
        /// `--author`.
        author: Option<String>,
    },
    /// `device <id> show-config [<path>] [--to <instant>] [--version <n>]` (at least `--to` or
    /// `--version`, not both): no connection.
    ShowConfigJ2 {
        /// Device.
        id: DeviceId,
        /// Subtree.
        path: Option<DataPath>,
        /// `--to <instant>`: version active at this instant.
        a: Option<Timestamp>,
        /// `--version <n>`.
        version: Option<CommitNumber>,
    },
    /// `history_log` with at least one J2 option (`--since`, `--until`, `--author`, `--path`).
    HistoryJ2 {
        /// Filter.
        filter: HistoryFilter,
    },
    /// `returned <number_value> [--device <id>]... [--plan] [--message <text>] [--author <name>]`.
    Back {
        /// Target version (≥ 1).
        number_value: CommitNumber,
        /// Target devices; empty: all those that had a config at this version.
        devices: Vec<DeviceId>,
        /// `--plan`: applies nothing.
        plan: bool,
        /// `--message`; default `returned to current version <n>`.
        message: Option<String>,
        /// `--author`.
        author: Option<String>,
    },
}

impl std::fmt::Debug for CommandJ2 {
    /// The variant name only.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = match self {
            CommandJ2::J1(_) => "J1",
            CommandJ2::TransactionPlan { .. } => "TransactionPlan",
            CommandJ2::TransactionApply { .. } => "TransactionAppliquer",
            CommandJ2::TransactionConfirm { .. } => "TransactionConfirmer",
            CommandJ2::TransactionCancel { .. } => "TransactionAnnuler",
            CommandJ2::TransactionState { .. } => "TransactionEtat",
            CommandJ2::TransactionResume { .. } => "TransactionReprendre",
            CommandJ2::ModifyDevice { .. } => "EquipementModifier",
            CommandJ2::ModifyDeviceWithNedId { .. } => "EquipementModifierAvecNedId",
            CommandJ2::DeviceCredentials { .. } => "EquipementIdentifiants",
            CommandJ2::ShowConfigJ2 { .. } => "ShowConfigJ2",
            CommandJ2::HistoryJ2 { .. } => "HistoriqueJ2",
            CommandJ2::Back { .. } => "Retour",
        };
        f.write_str(name)
    }
}

/// Nature of a change to a path in the history (`history_log --path`).
///
/// ```
/// use nos_north::commands::ChangeNature;
///
/// assert_ne!(ChangeNature::Creation, ChangeNature::Deletion);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeNature {
    /// The subtree did not exist before the commit.
    Creation,
    /// The subtree existed before and after, with different content.
    Modification,
    /// The subtree no longer exists after the commit.
    Deletion,
}

/// One line of `history_log --path`: a commit and what happened to the subtree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinePath {
    /// The commit.
    pub commit: CommitSummary,
    /// What happened to the subtree.
    pub nature: ChangeNature,
}

/// Rollback prepared by the engine (read-only, no connection): for each device that had
/// a config at the target version, that config; the others are **skipped and listed**, never erased.
#[derive(Debug, Clone)]
pub struct PreparedRollback {
    /// Target version.
    pub target: CommitNumber,
    /// Config at the target version and version seen, per device (sorted): feeds into
    /// `Transaction::modify_rollback`; `apply` checks freshness under the locks (WP202).
    pub blocks: Vec<nos_txn::transaction::ReturnTarget>,
    /// Devices skipped with the reason (`step de configuration à current version <n>`).
    pub ignored_fields: Vec<(DeviceId, String)>,
}

/// What `execute_j2` requires on top of [`Engine`]. **Supertrait**: every J1 engine remains a
/// J1 engine; only J2 engines implement these methods. Same rules as `Engine`:
/// futures `Send`, the engine owns the clock, errors explicitly filed in `NorthError`
/// (`Transaction`, `Device`, `Storage`), no secret in errors.
pub trait TransactionsEngine: Engine {
    /// `Transaction::schedule` for the blocks (built by `execute_j2` as `CibleModification::
    /// Edition` with les modèles de `modeles(id)`, or `Voulue` purpose `retour`). **No connection.**
    /// `confirmed` and `persist` are read by the scheduling.
    fn schedule_transaction(
        &self,
        targets: Vec<(DeviceId, ModificationTarget)>,
        confirmed: Option<std::time::Duration>,
        persist: Option<String>,
    ) -> impl Future<Output = Result<nos_txn::transaction::PlanTransaction, NorthError>> + Send;

    /// `Transaction::apply` with the given plan (the same as the one displayed). The errors of
    /// `nos-txn` are filed **without variant change** in `NorthError::Transaction`.
    fn apply_transaction(
        &self,
        plan: &nos_txn::transaction::PlanTransaction,
        fingerprint: Option<PlanFingerprint>,
        message: &str,
        author: &str,
    ) -> impl Future<Output = Result<nos_txn::transaction::TransactionReport, NorthError>> + Send;

    /// `confirmed::confirm`.
    fn confirm_transaction(
        &self,
        id: Option<nos_txn::tracked::IdTransaction>,
        persist_id: Option<&str>,
        message: Option<&str>,
        author: &str,
    ) -> impl Future<Output = Result<nos_txn::confirmed::ConfirmationReport, NorthError>> + Send;

    /// `confirmed::cancel`.
    fn cancel_transaction(
        &self,
        id: Option<nos_txn::tracked::IdTransaction>,
        persist_id: Option<&str>,
        author: &str,
    ) -> impl Future<Output = Result<nos_txn::confirmed::ConfirmationReport, NorthError>> + Send;

    /// `confirmed::confirmations_state` at the engine's time: **no connection**.
    fn transaction_states(
        &self,
    ) -> impl Future<Output = Result<Vec<nos_txn::confirmed::ConfirmationInProgress>, NorthError>> + Send;

    /// `resume_transactions` (`overwrite` : `--overwrite`).
    fn resume_transactions(
        &self,
        author: &str,
        overwrite: bool,
    ) -> impl Future<Output = Result<nos_txn::transaction::ResumptionReport, NorthError>> + Send;

    /// `Inventory::modify` (profiles known to the registry, engine clock); `Ok(None)`: nothing
    /// changed, no commit.
    fn modify_device(
        &self,
        id: &DeviceId,
        modification: nos_devices::inventory::DeviceModification,
        author: &str,
    ) -> impl Future<Output = Result<Option<CommitNumber>, NorthError>> + Send;

    /// Modifies inventory fields and assigns the NED identity after validating it.
    fn modify_device_with_ned_id(
        &self,
        id: &DeviceId,
        modification: nos_devices::inventory::DeviceModification,
        ned_id: &str,
        author: &str,
    ) -> impl Future<Output = Result<Option<CommitNumber>, NorthError>> + Send {
        let _ = (id, modification, ned_id, author);
        std::future::ready(Err(NorthError::Usage {
            message: "this engine does not support NETCONF NED identities".to_owned(),
        }))
    }

    /// Reads `var_user` and `var_password` from the environment **at call time**, reads the
    /// master key (`MasterKey::from_environment`), encrypts, saves via
    /// `Inventory::modify`. Returns the commit number. Nothing is written if a variable or the key
    /// is missing (`AbsentCredentials` names the variable; `AbsentMasterKey` names `NOS_CLE_MAITRESSE`).
    fn record_credentials(
        &self,
        id: &DeviceId,
        var_user: &str,
        var_password: &str,
        author: &str,
    ) -> impl Future<Output = Result<CommitNumber, NorthError>> + Send;

    /// Active version of a device at an instant (`version_for` then `read_version`): `Ok(None)`
    /// if the device had no config at that instant. No connection.
    fn read_config_a(
        &self,
        id: &DeviceId,
        instant: Timestamp,
    ) -> impl Future<Output = Result<Option<DataTree>, NorthError>> + Send;

    /// `versions_between`: commits filtered (instant, device, author), from newest to oldest,
    /// **without limit** or masking (applied by `execute_j2`).
    fn log_filter(
        &self,
        filter: &HistoryFilter,
    ) -> impl Future<Output = Result<Vec<CommitSummary>, NorthError>> + Send;

    /// `history_path`: the commits where the filter's subtree changed (requires `device` and
    /// `path`).
    fn history_of_path(
        &self,
        filter: &HistoryFilter,
    ) -> impl Future<Output = Result<Vec<LinePath>, NorthError>> + Send;

    /// `prepare_return`: read-only. Empty `devices`: all.
    fn prepare_return(
        &self,
        target: CommitNumber,
        devices: &[DeviceId],
    ) -> impl Future<Output = Result<PreparedRollback, NorthError>> + Send;
}

fn usage(message: impl Into<String>) -> NorthError {
    NorthError::Usage {
        message: message.into(),
    }
}

fn id_arg(value: &str) -> Result<DeviceId, NorthError> {
    DeviceId::new(value).map_err(|e| usage(format!("l'argument <id> est invalide : {e}")))
}

fn read_j2<'a>(args: &'a [String], i: &mut usize, opt: &str) -> Result<&'a str, NorthError> {
    let v = args
        .get(*i + 1)
        .ok_or_else(|| usage(format!("l'option {opt} attend une valeur")))?;
    if v.starts_with("--") {
        return Err(usage(format!("l'option {opt} attend une valeur")));
    }
    *i += 2;
    Ok(v)
}

fn singleton<'a>(slot: &mut Option<&'a str>, value: &'a str, opt: &str) -> Result<(), NorthError> {
    if slot.replace(value).is_some() {
        Err(usage(format!("l'option {opt} est donnée deux fois")))
    } else {
        Ok(())
    }
}

fn timeout_j2(value: &str, opt: &str) -> Result<u64, NorthError> {
    let n = value
        .parse::<u64>()
        .map_err(|_| usage(format!("l'option {opt} attend un entier ≥ 1")))?;
    if n == 0 {
        Err(usage(format!("l'option {opt} attend un entier ≥ 1")))
    } else {
        Ok(n)
    }
}

fn parse_blocks(
    args: &[String],
    i: &mut usize,
    option_format: bool,
) -> Result<(Vec<DeviceBlock>, OutputFormat), NorthError> {
    let mut blocks: Vec<DeviceBlock> = Vec::new();
    let mut format = OutputFormat::Text;
    while *i < args.len() {
        match args[*i].as_str() {
            "--device" => {
                let name = read_j2(args, i, "--device")?;
                blocks.push(DeviceBlock {
                    id: id_arg(name)?,
                    modifications: Vec::new(),
                });
            }
            "--set" | "--delete" | "--file" => {
                if blocks.is_empty() {
                    return Err(usage("a change must follow --device"));
                }
                let opt = args[*i].clone();
                let val = read_j2(args, i, &opt)?.to_owned();
                let modification = match opt.as_str() {
                    "--set" => {
                        let split = position_equal_outside_predicate(&val)
                            .ok_or_else(|| usage("--set attend <chemin>=<valeur>"))?;
                        let path = DataPath::parse(&val[..split])
                            .map_err(|e| usage(format!("invalid path for --set : {e}")))?;
                        Modification::Define {
                            path,
                            value: val[split + 1..].to_owned(),
                        }
                    }
                    "--delete" => Modification::Delete {
                        path: DataPath::parse(&val)
                            .map_err(|e| usage(format!("invalid path for --delete : {e}")))?,
                    },
                    _ => Modification::File(PathBuf::from(val)),
                };
                if let Some(b) = blocks.last_mut() {
                    b.modifications.push(modification);
                }
            }
            "--format" if option_format => {
                let val = read_j2(args, i, "--format")?;
                format = match val {
                    "text" => OutputFormat::Text,
                    "xml" => OutputFormat::Xml,
                    _ => return Err(usage("--format attend texte ou xml")),
                };
            }
            opt if opt.starts_with("--") => {
                return Err(usage(format!("option inconnue « {} »", option_name(opt))));
            }
            _ => return Err(usage("argument inattendu dans les blocs de transaction")),
        }
    }
    if blocks.is_empty() {
        return Err(usage("at least one --device block is required"));
    }
    if blocks.iter().any(|b| b.modifications.is_empty()) {
        return Err(usage("chaque bloc --device doit contenir une modification"));
    }
    Ok((blocks, format))
}

fn position_equal_outside_predicate(s: &str) -> Option<usize> {
    let (mut brackets, mut quote) = (0usize, None);
    for (i, c) in s.char_indices() {
        if let Some(q) = quote {
            if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '\'' | '"' if brackets > 0 => quote = Some(c),
            '[' => brackets += 1,
            ']' => brackets = brackets.saturating_sub(1),
            '=' if brackets == 0 => return Some(i),
            _ => {}
        }
    }
    None
}

fn parse_modify_j2(id: DeviceId, args: &[String]) -> Result<CommandJ2, NorthError> {
    let (mut host, mut port, mut profile, mut fingerprint, mut ned_id, mut author) =
        (None, None, None, None, None, None);
    let mut i = 0;
    while i < args.len() {
        let opt = args[i].as_str();
        let v = read_j2(args, &mut i, opt)?;
        match opt {
            "--host" => singleton(&mut host, v, opt)?,
            "--profile" => singleton(&mut profile, v, opt)?,
            "--host-fingerprint" => singleton(&mut fingerprint, v, opt)?,
            "--ned-id" => singleton(&mut ned_id, v, opt)?,
            "--author" => singleton(&mut author, v, opt)?,
            "--port" => {
                if port.is_some() {
                    return Err(usage("--port est donnée deux fois"));
                }
                let n = v
                    .parse::<u16>()
                    .map_err(|_| usage("--port attend un entier de 1 à 65535"))?;
                if n == 0 {
                    return Err(usage("--port attend un entier de 1 à 65535"));
                }
                port = Some(n);
            }
            _ => return Err(usage(format!("option inconnue « {} »", option_name(opt)))),
        }
    }
    if host.is_none()
        && port.is_none()
        && profile.is_none()
        && fingerprint.is_none()
        && ned_id.is_none()
    {
        return Err(usage("equipement modifier attend au moins une option"));
    }
    Ok(match ned_id {
        Some(ned_id) => CommandJ2::ModifyDeviceWithNedId {
            id,
            host: host.map(str::to_owned),
            port,
            profile: profile.map(str::to_owned),
            fingerprint_host: fingerprint.map(str::to_owned),
            ned_id: ned_id.to_owned(),
            author: author.map(str::to_owned),
        },
        None => CommandJ2::ModifyDevice {
            id,
            host: host.map(str::to_owned),
            port,
            profile: profile.map(str::to_owned),
            fingerprint_host: fingerprint.map(str::to_owned),
            author: author.map(str::to_owned),
        },
    })
}

fn parse_credentials_j2(id: DeviceId, args: &[String]) -> Result<CommandJ2, NorthError> {
    let (mut user, mut password, mut author) = (None, None, None);
    let mut i = 0;
    while i < args.len() {
        let opt = args[i].as_str();
        let v = read_j2(args, &mut i, opt)?;
        match opt {
            "--var-user" => singleton(&mut user, v, opt)?,
            "--var-password" => singleton(&mut password, v, opt)?,
            "--author" => singleton(&mut author, v, opt)?,
            _ => return Err(usage(format!("option inconnue « {} »", option_name(opt)))),
        }
    }
    let var_user = user
        .ok_or_else(|| usage("l'option --var-user est obligatoire"))?
        .to_owned();
    let var_password = password
        .ok_or_else(|| usage("l'option --var-password est obligatoire"))?
        .to_owned();
    Ok(CommandJ2::DeviceCredentials {
        id,
        var_user,
        var_password,
        author: author.map(str::to_owned),
    })
}

fn parse_show_j2(id: DeviceId, args: &[String]) -> Result<CommandJ2, NorthError> {
    let (mut path, mut a, mut version) = (None, None, None);
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--to" => {
                let v = read_j2(args, &mut i, "--to")?;
                if a.is_some() {
                    return Err(usage("--to est donnée deux fois"));
                }
                a = Some(parse_instant(v)?);
            }
            "--version" => {
                let v = read_j2(args, &mut i, "--version")?;
                if version.is_some() {
                    return Err(usage("--version est donnée deux fois"));
                }
                let n = v
                    .parse::<u64>()
                    .ok()
                    .filter(|n| *n > 0)
                    .ok_or_else(|| usage("--version attend un entier positif"))?;
                version = Some(CommitNumber(n));
            }
            v if v.starts_with("--") => {
                return Err(usage(format!("option inconnue « {} »", option_name(v))));
            }
            v => {
                if path.is_some() {
                    return Err(usage("show-config accepts a single path"));
                }
                path =
                    Some(DataPath::parse(v).map_err(|e| usage(format!("chemin invalide : {e}")))?);
                i += 1;
            }
        }
    }
    if a.is_some() && version.is_some() {
        return Err(usage(
            "--to et --version ne peuvent pas être utilisés ensemble",
        ));
    }
    Ok(CommandJ2::ShowConfigJ2 {
        id,
        path,
        a,
        version,
    })
}

fn parse_history_j2(args: &[String]) -> Result<CommandJ2, NorthError> {
    let (mut since, mut until, mut device, mut author, mut path, mut limit) =
        (None, None, None, None, None, None);
    let mut markers = false;
    let mut i = 0;
    while i < args.len() {
        let opt = args[i].as_str();
        if opt == "--markers" {
            if markers {
                return Err(usage("--markers given twice"));
            }
            markers = true;
            i += 1;
            continue;
        }
        let v = read_j2(args, &mut i, opt)?;
        match opt {
            "--since" => {
                if since.is_some() {
                    return Err(usage("--since given twice"));
                }
                since = Some(parse_instant(v)?);
            }
            "--until" => {
                if until.is_some() {
                    return Err(usage("--until given twice"));
                }
                until = Some(parse_instant(v)?);
            }
            "--device" => {
                if device.is_some() {
                    return Err(usage("--device given twice"));
                }
                device = Some(id_arg(v)?);
            }
            "--author" => singleton(&mut author, v, opt)?,
            "--path" => {
                if path.is_some() {
                    return Err(usage("--path given twice"));
                }
                path =
                    Some(DataPath::parse(v).map_err(|e| usage(format!("chemin invalide : {e}")))?);
            }
            "--limit" => {
                if limit.is_some() {
                    return Err(usage("--limit given twice"));
                }
                let n = v
                    .parse::<usize>()
                    .ok()
                    .filter(|n| *n > 0)
                    .ok_or_else(|| usage("--limit attend un entier ≥ 1"))?;
                limit = Some(n);
            }
            _ => return Err(usage(format!("option inconnue « {} »", option_name(opt)))),
        }
    }
    if path.is_some() && device.is_none() {
        return Err(usage("--path exige --device"));
    }
    Ok(CommandJ2::HistoryJ2 {
        filter: HistoryFilter {
            since,
            until,
            device,
            author: author.map(str::to_owned),
            path,
            limit,
            markers,
        },
    })
}

fn parse_return_j2(args: &[String]) -> Result<CommandJ2, NorthError> {
    let raw = args
        .first()
        .ok_or_else(|| usage("retour exige un numéro de version"))?;
    let n = raw
        .parse::<u64>()
        .ok()
        .filter(|n| *n > 0)
        .ok_or_else(|| usage("retour attend un numéro entier positif"))?;
    let (mut devices, mut plan, mut message, mut author) = (Vec::new(), false, None, None);
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--device" => {
                let v = read_j2(args, &mut i, "--device")?;
                devices.push(id_arg(v)?);
            }
            "--plan" => {
                if plan {
                    return Err(usage("--plan given twice"));
                }
                plan = true;
                i += 1;
            }
            "--message" => {
                let v = read_j2(args, &mut i, "--message")?;
                singleton(&mut message, v, "--message")?;
            }
            "--author" => {
                let v = read_j2(args, &mut i, "--author")?;
                singleton(&mut author, v, "--author")?;
            }
            x => return Err(usage(format!("option inconnue « {} »", option_name(x)))),
        }
    }
    Ok(CommandJ2::Back {
        number_value: CommitNumber(n),
        devices,
        plan,
        message: message.map(str::to_owned),
        author: author.map(str::to_owned),
    })
}

fn parse_transaction_j2(args: &[String]) -> Result<CommandJ2, NorthError> {
    let sub = args
        .first()
        .ok_or_else(|| usage("transaction attend une sous-commande"))?
        .as_str();
    let rest = &args[1..];
    match sub {
        "plan" => {
            let mut i = 0;
            let (blocks, format) = parse_blocks(rest, &mut i, true)?;
            Ok(CommandJ2::TransactionPlan { blocks, format })
        }
        "apply" => {
            let mut blocks = Vec::new();
            let mut fingerprint = None;
            let mut message = None;
            let mut author = None;
            let mut confirmed = None;
            let mut persist = None;
            let mut i = 0;
            while i < rest.len() {
                let option = rest[i].clone();
                match option.as_str() {
                    "--device" => {
                        let name = read_j2(rest, &mut i, "--device")?;
                        blocks.push(DeviceBlock {
                            id: id_arg(name)?,
                            modifications: Vec::new(),
                        });
                    }
                    "--set" | "--delete" | "--file" => {
                        if blocks.is_empty() {
                            return Err(usage("a change must follow --device"));
                        }
                        let opt = rest[i].clone();
                        let value = read_j2(rest, &mut i, &opt)?.to_owned();
                        let modification = match opt.as_str() {
                            "--set" => {
                                let p = position_equal_outside_predicate(&value)
                                    .ok_or_else(|| usage("--set attend <chemin>=<valeur>"))?;
                                let path = DataPath::parse(&value[..p])
                                    .map_err(|e| usage(format!("invalid path for --set : {e}")))?;
                                Modification::Define {
                                    path,
                                    value: value[p + 1..].to_owned(),
                                }
                            }
                            "--delete" => Modification::Delete {
                                path: DataPath::parse(&value).map_err(|e| {
                                    usage(format!("invalid path for --delete : {e}"))
                                })?,
                            },
                            _ => Modification::File(PathBuf::from(value)),
                        };
                        if let Some(block) = blocks.last_mut() {
                            block.modifications.push(modification);
                        }
                    }
                    "--fingerprint" => {
                        let v = read_j2(rest, &mut i, "--fingerprint")?;
                        if fingerprint.is_some() {
                            return Err(usage("--fingerprint est donnée deux fois"));
                        }
                        fingerprint = Some(
                            v.parse::<PlanFingerprint>()
                                .map_err(|e| NorthError::Transaction(Box::new(e)))?,
                        );
                    }
                    "--message" => {
                        let v = read_j2(rest, &mut i, "--message")?;
                        if message.replace(v.to_owned()).is_some() {
                            return Err(usage("--message est donnée deux fois"));
                        }
                    }
                    "--author" => {
                        let v = read_j2(rest, &mut i, "--author")?;
                        if author.replace(v.to_owned()).is_some() {
                            return Err(usage("--author est donnée deux fois"));
                        }
                    }
                    "--persist" => {
                        let v = read_j2(rest, &mut i, "--persist")?.to_owned();
                        if persist.is_some() {
                            return Err(usage("--persist est donnée deux fois"));
                        }
                        if v.len() > 64
                            || v.is_empty()
                            || !v
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                        {
                            return Err(usage(
                                "--persist attend 1 à 64 caractères alphanumériques, point, tiret ou souligné",
                            ));
                        }
                        persist = Some(v);
                    }
                    "--confirmed" => {
                        if confirmed.is_some() {
                            return Err(usage("--confirmed est donnée deux fois"));
                        }
                        i += 1;
                        if rest.get(i).is_some_and(|v| !v.starts_with("--")) {
                            confirmed = Some(ConfirmedTimeout::Seconds(timeout_j2(
                                &rest[i],
                                "--confirmed",
                            )?));
                            i += 1;
                        } else {
                            confirmed = Some(ConfirmedTimeout::DefaultValue);
                        }
                    }
                    _ => {
                        return Err(usage(format!(
                            "option inconnue « {} »",
                            option_name(&option)
                        )));
                    }
                }
            }
            if blocks.is_empty() {
                return Err(usage("at least one --device block is required"));
            }
            if blocks.iter().any(|b| b.modifications.is_empty()) {
                return Err(usage("chaque bloc --device doit contenir une modification"));
            }
            Ok(CommandJ2::TransactionApply {
                blocks,
                fingerprint,
                message,
                author,
                confirmed,
                persist,
            })
        }
        "confirm" | "cancel" => {
            let mut id = None;
            let (mut persist_id, mut message, mut author) = (None, None, None);
            let mut i = 0;
            while i < rest.len() {
                let arg = rest[i].as_str();
                if arg == "--persist-id" || arg == "--message" || arg == "--author" {
                    i += 1;
                    let v = rest
                        .get(i)
                        .ok_or_else(|| usage(format!("l'option {arg} attend une valeur")))?;
                    if v.starts_with("--") {
                        return Err(usage(format!("l'option {arg} attend une valeur")));
                    }
                    let slot = match arg {
                        "--persist-id" => &mut persist_id,
                        "--message" => &mut message,
                        _ => &mut author,
                    };
                    if slot.replace(v.clone()).is_some() {
                        return Err(usage(format!("l'option {arg} est donnée deux fois")));
                    }
                    i += 1;
                } else if arg.starts_with("--") {
                    return Err(usage(format!("option inconnue « {} »", option_name(arg))));
                } else if id.is_none() {
                    id = Some(
                        arg.parse()
                            .map_err(|_| usage("identifiant de transaction invalide"))?,
                    );
                    i += 1;
                } else {
                    return Err(usage("argument inattendu pour transaction"));
                }
            }
            if sub == "cancel" && message.is_some() {
                return Err(usage("--message is not allowed with cancel"));
            }
            if sub == "confirm" {
                Ok(CommandJ2::TransactionConfirm {
                    id,
                    persist_id,
                    message,
                    author,
                })
            } else {
                Ok(CommandJ2::TransactionCancel {
                    id,
                    persist_id,
                    author,
                })
            }
        }
        "state" => {
            if rest.len() > 1 {
                return Err(usage("transaction state accepte au plus un identifiant"));
            }
            Ok(CommandJ2::TransactionState {
                id: rest
                    .first()
                    .map(|s| {
                        s.parse()
                            .map_err(|_| usage("identifiant de transaction invalide"))
                    })
                    .transpose()?,
            })
        }
        "resume" => {
            let (mut author, mut overwrite) = (None, false);
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--author" => {
                        if author.is_some() {
                            return Err(usage("--author est donnée deux fois"));
                        }
                        author = Some(read_j2(rest, &mut i, "--author")?.to_owned());
                    }
                    "--overwrite" => {
                        if overwrite {
                            return Err(usage("--overwrite given twice"));
                        }
                        overwrite = true;
                        i += 1;
                    }
                    x => return Err(usage(format!("option inconnue « {} »", option_name(x)))),
                }
            }
            Ok(CommandJ2::TransactionResume { author, overwrite })
        }
        _ => Err(usage(format!(
            "sous-commande transaction inconnue « {} »",
            option_name(sub)
        ))),
    }
}

/// Reads the global J2 options at the start of `args` (J1 ones too) and returns the rest.
///
/// # Errors
///
/// `NorthError::Usage`: missing or malformed value (integer ≥ 1), option given twice,
/// `--parallelism` outside 1 to 1024. The message names the option, never the value.
///
/// ```no_run
/// use nos_north::commands::separate_globals_j2;
///
/// # fn example() -> Result<(), nos_north::errors::NorthError> {
/// let args: Vec<String> = ["--decision-timeout", "60", "transaction", "state"].map(String::from).to_vec();
/// let (globals, remains) = separate_globals_j2(&args)?;
/// assert_eq!(globals.decision_timeout.map(|d| d.as_secs()), Some(60));
/// assert_eq!(remains.len(), 2);
/// # Ok(()) }
/// ```
pub fn separate_globals_j2(args: &[String]) -> Result<(GlobalOptionsJ2, &[String]), NorthError> {
    let mut out = GlobalOptionsJ2::default();
    let mut i = 0;
    while i < args.len() {
        let opt = args[i].as_str();
        let slot = match opt {
            "--prepare-timeout" => Some(&mut out.prepare_timeout),
            "--decision-timeout" => Some(&mut out.decision_timeout),
            "--confirm-timeout" => Some(&mut out.confirmation_timeout),
            "--lock-timeout" => Some(&mut out.lock_timeout),
            _ => None,
        };
        if let Some(slot) = slot {
            if slot.is_some() {
                return Err(usage(format!("l'option {opt} est donnée deux fois")));
            }
            let value = args
                .get(i + 1)
                .ok_or_else(|| usage(format!("l'option {opt} attend une valeur")))?;
            let n = value
                .parse::<u64>()
                .map_err(|_| usage(format!("l'option {opt} attend un entier ≥ 1")))?;
            if n == 0 && opt != "--lock-timeout" {
                return Err(usage(format!("l'option {opt} attend un entier ≥ 1")));
            }
            *slot = Some(std::time::Duration::from_secs(n));
            i += 2;
            continue;
        }
        if opt == "--parallelism" {
            if out.parallelism.is_some() {
                return Err(usage("l'option --parallelism est donnée deux fois"));
            }
            let value = args
                .get(i + 1)
                .ok_or_else(|| usage("l'option --parallelism attend une valeur"))?;
            let n = value
                .parse::<usize>()
                .map_err(|_| usage("l'option --parallelism attend un entier de 1 à 1024"))?;
            if !(1..=1024).contains(&n) {
                return Err(usage("l'option --parallelism attend un entier de 1 à 1024"));
            }
            out.parallelism = Some(n);
            i += 2;
            continue;
        }
        if opt == "--metrics-file" {
            read_opt_path(args, &mut i, opt, &mut out.file_metrics)?;
            continue;
        }
        let (base, remains) = separate_globals(&args[i..])?;
        out.base = base;
        return Ok((out, &args[i + args[i..].len() - remains.len()..]));
    }
    Ok((out, &args[i..]))
}

/// Parses a line **without** the global options: the J2 grammar (above) first; a
/// J1 command without J2 option is parsed by [`parse_arguments`] and returned in
/// `CommandJ2::J1`. Pure function.
///
/// # Errors
///
/// `NorthError::Usage` for: block without modification, modification before any `--device`,
/// `--confirmed` followed by a value that is not an integer ≥ 1, unknown option (named by its name),
/// missing value, `returned` without number or with `0`, `history_log --path` without `--device`,
/// `transaction` alone, malformed instant (the message quotes the expected form), `--persist` outside
/// `[A-Za-z0-9._-]{1,64}`. No error copies the value of an option.
///
/// ```no_run
/// use nos_north::commands::{parse_arguments_j2, CommandJ2};
///
/// # fn example() -> Result<(), nos_north::errors::NorthError> {
/// let args: Vec<String> = ["transaction", "state"].map(String::from).to_vec();
/// assert!(matches!(parse_arguments_j2(&args)?, CommandJ2::TransactionState { id: None }));
/// # Ok(()) }
/// ```
pub fn parse_arguments_j2(args: &[String]) -> Result<CommandJ2, NorthError> {
    if args.is_empty() {
        return Err(usage("commande manquante"));
    }
    if args[0] == "transaction" {
        return parse_transaction_j2(&args[1..]);
    }
    if args[0] == "rollback" {
        return parse_return_j2(&args[1..]);
    }
    if args[0] == "device" && args.len() >= 3 {
        let id = id_arg(&args[1])?;
        match args[2].as_str() {
            "modify" | "set" => return parse_modify_j2(id, &args[3..]),
            "credentials" => return parse_credentials_j2(id, &args[3..]),
            "show-config" => return parse_show_j2(id, &args[3..]),
            _ => {}
        }
    }
    if args[0] == "history"
        && args[1..]
            .iter()
            .any(|s| matches!(s.as_str(), "--since" | "--until" | "--author" | "--path"))
    {
        return parse_history_j2(&args[1..]);
    }
    parse_arguments(args).map(CommandJ2::J1)
}

/// Reads an ISO 8601 instant **with time zone**: `2023-11-14T22:13:20Z`, `2023-11-14T23:13:20+01:00`,
/// `2023-11-14T22:13:20.250Z` (optional fractional second, at most 3 digits kept). Returns
/// Unix UTC milliseconds. Rejects: date only, form `14/11/2023`, month or day out of bounds,
/// empty string, missing time zone.
///
/// # Errors
///
/// `NorthError::Usage`: "invalid instant: expected YYYY-MM-DDThh:mm:ss[.fff]Z or ±hh:mm".
///
/// ```no_run
/// use nos_north::commands::parse_instant;
/// use nos_store::engine::Timestamp;
///
/// assert_eq!(parse_instant("2023-11-14T22:13:20Z").ok(), Some(Timestamp(1_700_000_000_000)));
/// ```
pub fn parse_instant(text: &str) -> Result<Timestamp, NorthError> {
    let invalid = || usage("instant invalide : attendu AAAA-MM-JJThh:mm:ss[.fff]Z ou ±hh:mm");
    let (date, heure_tz) = text.split_once('T').ok_or_else(invalid)?;
    if date.len() != 10 {
        return Err(invalid());
    }
    let y = date[0..4].parse::<i64>().map_err(|_| invalid())?;
    let m = date[5..7].parse::<u32>().map_err(|_| invalid())?;
    let d = date[8..10].parse::<u32>().map_err(|_| invalid())?;
    if date.as_bytes().get(4) != Some(&b'-')
        || date.as_bytes().get(7) != Some(&b'-')
        || !(1..=12).contains(&m)
    {
        return Err(invalid());
    }
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let days = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if d == 0 || d > days[(m - 1) as usize] {
        return Err(invalid());
    }
    let (time, zone) = if let Some(h) = heure_tz.strip_suffix('Z') {
        (h, "Z")
    } else {
        let pos = heure_tz
            .char_indices()
            .skip(1)
            .find(|(_, c)| *c == '+' || *c == '-')
            .map(|(i, _)| i)
            .ok_or_else(invalid)?;
        (&heure_tz[..pos], &heure_tz[pos..])
    };
    let (hms, ms) = if let Some((h, f)) = time.split_once('.') {
        if f.is_empty() || f.len() > 3 || !f.bytes().all(|b| b.is_ascii_digit()) {
            return Err(invalid());
        }
        let mut f = f.to_owned();
        while f.len() < 3 {
            f.push('0');
        }
        (h, f.parse::<i64>().map_err(|_| invalid())?)
    } else {
        (time, 0)
    };
    let mut it = hms.split(':');
    let hh = it
        .next()
        .ok_or_else(invalid)?
        .parse::<i64>()
        .map_err(|_| invalid())?;
    let mm = it
        .next()
        .ok_or_else(invalid)?
        .parse::<i64>()
        .map_err(|_| invalid())?;
    let ss = it
        .next()
        .ok_or_else(invalid)?
        .parse::<i64>()
        .map_err(|_| invalid())?;
    if it.next().is_some() || hh > 23 || mm > 59 || ss > 59 {
        return Err(invalid());
    }
    let offset = if zone == "Z" {
        0
    } else {
        if zone.len() != 6 || zone.as_bytes()[3] != b':' {
            return Err(invalid());
        }
        let zh = zone[1..3].parse::<i64>().map_err(|_| invalid())?;
        let zm = zone[4..6].parse::<i64>().map_err(|_| invalid())?;
        if zh > 23 || zm > 59 {
            return Err(invalid());
        }
        let sign = if zone.starts_with('+') {
            1
        } else if zone.starts_with('-') {
            -1
        } else {
            return Err(invalid());
        };
        sign * (zh * 3600 + zm * 60)
    };
    let days = days_since_1970(y, m, d);
    let seconds = days
        .checked_mul(86400)
        .and_then(|v| v.checked_add(hh * 3600 + mm * 60 + ss - offset))
        .ok_or_else(invalid)?;
    let value = seconds
        .checked_mul(1000)
        .and_then(|v| v.checked_add(ms))
        .ok_or_else(invalid)?;
    u64::try_from(value).map(Timestamp).map_err(|_| invalid())
}

fn days_since_1970(y: i64, m: u32, d: u32) -> i64 {
    let y = y - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = i64::from(m) + if m > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// J2 help text: that of [`help`] followed by the J2 grammar lines **as written**
/// in the proposal (§7.1) and one example per family.
///
/// ```no_run
/// assert!(nos_north::commands::help_j2().contains("transaction apply"));
/// ```
pub fn help_j2() -> String {
    let mut s = help();
    s.push_str("\nCommandes J2 :\n");
    s.push_str("nos-server [globals] transaction plan <block>... [--format text|xml]\nnos-server [globals] transaction apply <block>... [--fingerprint <hex>] [--message <text>] [--author <name>] [--confirmed [<seconds>]] [--persist <token>]\nnos-server [globals] transaction confirm [<id>] [--persist-id <token>] [--message <text>] [--author <name>]\nnos-server [globals] transaction cancel [<id>] [--persist-id <token>] [--author <name>]\nnos-server [globals] transaction state [<id>]\nnos-server [globals] transaction resume [--author <name>] [--overwrite]\nnos-server [globals] device <id> modify [--host <address>] [--port <n>] [--profile <p>] [--host-fingerprint <e>] [--author <name>]\nnos-server [globals] device <id> credentials --var-user <VAR> --var-password <VAR> [--author <name>]\nnos-server [globals] device <id> show-config [<path>] [--to <instant>] [--version <n>]\nnos-server [globals] history [--device <id>] [--since <instant>] [--until <instant>] [--author <name>] [--path <path>] [--limit <n>] [--markers]\nnos-server [globals] rollback <number> [--device <id>]... [--plan] [--message <text>] [--author <name>]\n<bloc> := --device <id> <modification>...        <instant> := ISO 8601 avec fuseau (ou Z)\n[globales de J2, lues avant la commande] --prepare-timeout <s> --decision-timeout <s> --confirm-timeout <s> --parallelism <n> --lock-timeout <s> --metrics-file <path>\n\nExemples :\n  nos-server transaction plan --device r1 --set /ex-conf:conf/description=nouvelle\n  nos-server transaction apply --device r1 --set /ex-conf:conf/description=nouvelle\n  nos-server rollback 12 --plan\n");
    s
}

/// Line of `transaction state`: `<id>  en waiting  jusqu'à <instant>  r1,r2` or
/// `<id>  expirée  jusqu'à <instant>  r1,r2` (two spaces between columns, instant per
/// [`format_timestamp`]).
///
/// ```no_run
/// # fn example(c: &nos_txn::confirmed::ConfirmationInProgress) {
/// println!("{}", nos_north::commands::line_confirmation(c));
/// # }
/// ```
pub fn line_confirmation(_confirmation: &nos_txn::confirmed::ConfirmationInProgress) -> String {
    let c = _confirmation;
    let state = match c.state {
        nos_txn::confirmed::ConfirmationState::Expired => "expirée",
        _ => "en attente",
    };
    let eq = c
        .brand
        .devices
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "{}  {}  jusqu'à {}  {}",
        c.brand.id,
        state,
        format_timestamp(c.brand.until),
        eq
    )
}

/// Entry point of J2: like [`execute`] (same output rules: results on `output`, errors
/// and warnings on `errors` prefixed `error : ` / `warning : `, exit code of
/// [`NorthError::exit_code`]), for the J2 grammar. J1 commands go through
/// `CommandJ2::J1` and give **exactly** the same outputs and codes as `execute`. Exact outputs
/// of each command: proposal §7.2 to §7.12.
///
/// ```no_run
/// use nos_north::commands::{execute_j2, TransactionsEngine};
///
/// # async fn example<M: TransactionsEngine>(engine: &M) {
/// let args: Vec<String> = ["transaction", "state"].map(String::from).to_vec();
/// let (mut output, mut errors) = (std::io::stdout(), std::io::stderr());
/// let code = execute_j2(&args, engine, &mut output, &mut errors).await;
/// std::process::exit(i32::from(code.value()));
/// # }
/// ```
pub async fn execute_j2<M: TransactionsEngine, S: Write + ?Sized, E: Write + ?Sized>(
    args: &[String],
    engine: &M,
    output: &mut S,
    errors: &mut E,
) -> ExitCode {
    let (globals, remains) = match separate_globals_j2(args) {
        Ok(v) => v,
        Err(e) => return failure(errors, e),
    };
    let command = match parse_arguments_j2(remains) {
        Ok(c) => c,
        Err(e) => return failure(errors, e),
    };
    if matches!(command, CommandJ2::J1(_)) {
        return execute(remains, engine, output, errors).await;
    }
    let author_default = engine.author_by_default();
    match command {
        CommandJ2::J1(_) => ExitCode::Usage,
        CommandJ2::TransactionPlan { blocks, format } => {
            let mut targets = Vec::new();
            for b in blocks {
                let schema = match engine.models(&b.id).await {
                    Ok(s) => s,
                    Err(e) => return failure(errors, e),
                };
                let edition = match build_edition(&schema, &b.modifications) {
                    Ok(v) => v,
                    Err(e) => return failure(errors, e),
                };
                targets.push((b.id, ModificationTarget::Edition(edition)));
            }
            match engine.schedule_transaction(targets, None, None).await {
                Err(e) => transaction_j2_failure(errors, e),
                Ok(plan) => {
                    if plan.is_empty() {
                        let _ = writeln!(errors, "no change");
                        return ExitCode::Success;
                    }
                    match format {
                        OutputFormat::Text => {
                            let _ =
                                write!(output, "{}", crate::sensitive::display_transaction(&plan));
                        }
                        OutputFormat::Xml => {
                            for eq in &plan.devices {
                                if !eq.plan.is_empty() {
                                    let _ = writeln!(
                                        output,
                                        "{}\t{}",
                                        eq.sequence.device,
                                        crate::sensitive::native_text(&eq.plan)
                                    );
                                }
                            }
                        }
                    }
                    ExitCode::Success
                }
            }
        }
        CommandJ2::TransactionApply {
            blocks,
            fingerprint,
            message,
            author,
            confirmed,
            persist,
        } => {
            let mut targets = Vec::new();
            for b in blocks {
                let schema = match engine.models(&b.id).await {
                    Ok(s) => s,
                    Err(e) => return failure(errors, e),
                };
                let ed = match build_edition(&schema, &b.modifications) {
                    Ok(v) => v,
                    Err(e) => return failure(errors, e),
                };
                targets.push((b.id, ModificationTarget::Edition(ed)));
            }
            let duration = confirmed.map(|d| match d {
                ConfirmedTimeout::DefaultValue => globals
                    .confirmation_timeout
                    .unwrap_or(std::time::Duration::from_secs(600)),
                ConfirmedTimeout::Seconds(n) => std::time::Duration::from_secs(n),
            });
            let plan = match engine
                .schedule_transaction(targets, duration, persist)
                .await
            {
                Ok(p) => p,
                Err(e) => return failure(errors, e),
            };
            if plan.is_empty() {
                let _ = writeln!(output, "no change: nothing was sent");
                return ExitCode::Success;
            }
            let _ = write!(output, "{}", crate::sensitive::display_transaction(&plan));
            match engine
                .apply_transaction(
                    &plan,
                    fingerprint,
                    message.as_deref().unwrap_or(""),
                    author.as_deref().unwrap_or(&author_default),
                )
                .await
            {
                Err(e) => transaction_j2_failure(errors, e),
                Ok(r) => display_transaction_report(output, r),
            }
        }
        CommandJ2::TransactionConfirm {
            id,
            persist_id,
            message,
            author,
        } => {
            match engine
                .confirm_transaction(
                    id,
                    persist_id.as_deref(),
                    message.as_deref(),
                    author.as_deref().unwrap_or(&author_default),
                )
                .await
            {
                Err(e) => failure(errors, e),
                Ok(r) => {
                    match r.outcome {
                        nos_txn::transaction::TransactionResult::WasApplied { version } => {
                            let _ = writeln!(
                                output,
                                "transaction {} : confirmée (version {})",
                                r.id, version
                            );
                        }
                        _ => {
                            let _ = writeln!(
                                output,
                                "transaction {} : aucune confirmation en attente",
                                r.id
                            );
                        }
                    }
                    ExitCode::Success
                }
            }
        }
        CommandJ2::TransactionCancel {
            id,
            persist_id,
            author,
        } => match engine
            .cancel_transaction(
                id,
                persist_id.as_deref(),
                author.as_deref().unwrap_or(&author_default),
            )
            .await
        {
            Err(e) => failure(errors, e),
            Ok(r) => {
                let _ = writeln!(output, "transaction {} : annulée", r.id);
                ExitCode::Success
            }
        },
        CommandJ2::TransactionState { id } => match engine.transaction_states().await {
            Err(e) => failure(errors, e),
            Ok(mut c) => {
                if let Some(id) = id {
                    c.retain(|v| v.brand.id == id);
                }
                if c.is_empty()
                    && let Some(id) = id
                {
                    return failure(
                        errors,
                        NorthError::Transaction(Box::new(TxnError::UnknownConfirmation {
                            transaction: Some(id),
                        })),
                    );
                }
                c.sort_by_key(|v| (v.brand.until, v.brand.id));
                if c.is_empty() {
                    let _ = writeln!(output, "aucune confirmation en attente");
                } else {
                    for v in &c {
                        let _ = writeln!(output, "{}", line_confirmation(v));
                    }
                }
                ExitCode::Success
            }
        },
        CommandJ2::TransactionResume { author, overwrite } => match engine
            .resume_transactions(author.as_deref().unwrap_or(&author_default), overwrite)
            .await
        {
            Err(e) => failure(errors, e),
            Ok(r) => {
                if let Some((_, device, difference)) = r.manual_changes.first() {
                    return failure(
                        errors,
                        NorthError::Transaction(Box::new(TxnError::ManualChangeDetected {
                            device: device.clone(),
                            difference: difference.clone(),
                        })),
                    );
                }
                if r.transactions.iter().any(|t| {
                    t.devices.iter().any(|(_, issue)| {
                        *issue == nos_txn::transaction::IssueResumption::ToResolve
                    })
                }) {
                    let _ = writeln!(
                        errors,
                        "warning: a transaction remains to be resolved; run transaction resume"
                    );
                    return ExitCode::UnknownEffect;
                }
                if r.transactions.is_empty() {
                    let _ = writeln!(output, "aucune transaction à reprendre");
                }
                for t in r.transactions {
                    let _ = writeln!(
                        output,
                        "transaction {} : reprise (retour à la copie : {})",
                        t.id,
                        t.devices
                            .iter()
                            .map(|x| x.0.to_string())
                            .collect::<Vec<_>>()
                            .join(", ")
                    );
                }
                ExitCode::Success
            }
        },
        CommandJ2::ModifyDevice {
            id,
            host,
            port,
            profile,
            fingerprint_host,
            author,
        } => {
            let modification = nos_devices::inventory::DeviceModification {
                host,
                port,
                profile,
                fingerprint_host,
                identifiers: None,
            };
            match engine
                .modify_device(
                    &id,
                    modification,
                    author.as_deref().unwrap_or(&author_default),
                )
                .await
            {
                Err(e) => failure(errors, e),
                Ok(Some(n)) => {
                    let _ = writeln!(output, "{id}: modified (commit {n})");
                    ExitCode::Success
                }
                Ok(None) => {
                    let _ = writeln!(output, "{id}: unchanged");
                    ExitCode::Success
                }
            }
        }
        CommandJ2::ModifyDeviceWithNedId {
            id,
            host,
            port,
            profile,
            fingerprint_host,
            ned_id,
            author,
        } => {
            let modification = nos_devices::inventory::DeviceModification {
                host,
                port,
                profile,
                fingerprint_host,
                identifiers: None,
            };
            match engine
                .modify_device_with_ned_id(
                    &id,
                    modification,
                    &ned_id,
                    author.as_deref().unwrap_or(&author_default),
                )
                .await
            {
                Err(e) => failure(errors, e),
                Ok(Some(n)) => {
                    let _ = writeln!(output, "{id}: modified (commit {n})");
                    ExitCode::Success
                }
                Ok(None) => {
                    let _ = writeln!(output, "{id}: unchanged");
                    ExitCode::Success
                }
            }
        }
        CommandJ2::DeviceCredentials {
            id,
            var_user,
            var_password,
            author,
        } => match engine
            .record_credentials(
                &id,
                &var_user,
                &var_password,
                author.as_deref().unwrap_or(&author_default),
            )
            .await
        {
            Err(e) => failure(errors, e),
            Ok(_) => {
                let _ = writeln!(output, "{id}: credentials stored (encrypted)");
                ExitCode::Success
            }
        },
        CommandJ2::ShowConfigJ2 {
            id,
            path,
            a,
            version,
        } => {
            let tree = if let Some(t) = a {
                match engine.read_config_a(&id, t).await {
                    Ok(Some(x)) => Some(x),
                    Ok(None) => {
                        let _ = writeln!(
                            errors,
                            "error: équipement {id} : aucune configuration à l'instant {}",
                            format_timestamp(t)
                        );
                        return ExitCode::UnknownDevice;
                    }
                    Err(e) => return failure(errors, e),
                }
            } else {
                match engine.read_config(&id, version).await {
                    Ok(x) => x,
                    Err(NorthError::Storage(boxed)) if version.is_some() => {
                        if let StorageError::UnknownCommit { number_value } = boxed.as_ref() {
                            return failure(
                                errors,
                                usage(format!("version {number_value} inconnue")),
                            );
                        }
                        return failure(errors, NorthError::Storage(boxed));
                    }
                    Err(e) => return failure(errors, e),
                }
            };
            match tree {
                None => failure(
                    errors,
                    usage(format!(
                        "version {} inconnue",
                        version.unwrap_or(CommitNumber(0))
                    )),
                ),
                Some(tree) => {
                    let tree = if let Some(cur_path) = path {
                        if tree.obtain(&cur_path).is_none() {
                            return failure(
                                errors,
                                usage(format!("path {cur_path} unknown for {id}")),
                            );
                        }
                        tree.extract(&[cur_path])
                    } else {
                        tree
                    };
                    let xml = encoder_xml(
                        &tree,
                        &EncodingOptions {
                            indentation: Some(2),
                            ..EncodingOptions::default()
                        },
                    );
                    let _ = writeln!(output, "{xml}");
                    ExitCode::Success
                }
            }
        }
        CommandJ2::HistoryJ2 { filter } => exec_history_j2(engine, output, errors, filter).await,
        CommandJ2::Back {
            number_value,
            devices,
            plan,
            message,
            author,
        } => {
            let prep = match engine.prepare_return(number_value, &devices).await {
                Ok(p) => p,
                Err(NorthError::Storage(e)) if !devices.is_empty() => {
                    if let StorageError::RollbackImpossible { device, .. } = e.as_ref() {
                        return failure(
                            errors,
                            usage(format!(
                                "équipement {device} ne peut pas être retourné à la version {number_value}"
                            )),
                        );
                    }
                    return failure(errors, NorthError::Storage(e));
                }
                Err(e) => return failure(errors, e),
            };
            if prep.blocks.is_empty() {
                return failure(
                    errors,
                    usage(format!("aucune configuration à la version {number_value}")),
                );
            }
            let targets = prep
                .blocks
                .iter()
                .map(|c| {
                    (
                        c.device.clone(),
                        ModificationTarget::Wanted(c.target.clone()),
                    )
                })
                .collect();
            let p = match engine.schedule_transaction(targets, None, None).await {
                Ok(p) => p,
                Err(e) => return failure(errors, e),
            };
            let _ = write!(output, "{}", crate::sensitive::display_transaction(&p));
            for (eq, reason) in &prep.ignored_fields {
                let _ = writeln!(output, "{eq} : ignoré ({reason})");
            }
            if plan {
                return ExitCode::Success;
            }
            match engine
                .apply_transaction(
                    &p,
                    None,
                    message
                        .as_deref()
                        .unwrap_or(&format!("retour vers la version {number_value}")),
                    author.as_deref().unwrap_or(&author_default),
                )
                .await
            {
                Err(e) => failure(errors, e),
                Ok(r) => display_transaction_report(output, r),
            }
        }
    }
}

fn display_transaction_report<W: Write + ?Sized>(
    output: &mut W,
    r: nos_txn::transaction::TransactionReport,
) -> ExitCode {
    use nos_txn::transaction::TransactionResult;
    match r.outcome {
        TransactionResult::NothingToDo => {
            let _ = writeln!(output, "no change: nothing was sent");
        }
        TransactionResult::WasApplied { version } => {
            let _ = writeln!(
                output,
                "transaction {} : appliquée (version {} ; {} équipement(s))",
                r.id,
                version,
                r.devices.len()
            );
            for e in r.devices {
                let _ = writeln!(output, "{e} : appliqué");
            }
        }
        TransactionResult::Waiting { until, persist_id } => {
            let _ = writeln!(
                output,
                "transaction {} : en attente de confirmation jusqu'à {} (jeton {} ; {} équipement(s))",
                r.id,
                format_timestamp(until),
                persist_id,
                r.devices.len()
            );
        }
    }
    ExitCode::Success
}

async fn exec_history_j2<M: TransactionsEngine, S: Write + ?Sized, E: Write + ?Sized>(
    engine: &M,
    output: &mut S,
    errors: &mut E,
    filter: HistoryFilter,
) -> ExitCode {
    if filter.path.is_some() {
        let lines = match engine.history_of_path(&filter).await {
            Ok(v) => v,
            Err(e) => return failure(errors, e),
        };
        for l in lines {
            let nature = match l.nature {
                ChangeNature::Creation => "création",
                ChangeNature::Modification => "modification",
                ChangeNature::Deletion => "suppression",
            };
            let _ = writeln!(
                output,
                "commit {}  {}  {}  {}",
                l.commit.number_value,
                nature,
                l.commit.author,
                format_timestamp(l.commit.timestamp)
            );
        }
        return ExitCode::Success;
    }
    let mut search = filter.clone();
    search.device = None;
    let mut commits = match engine.log_filter(&search).await {
        Ok(v) => v,
        Err(e) => return failure(errors, e),
    };
    if filter.device.is_none() && !filter.markers {
        commits.retain(|c| !is_commit_marker(&c.message));
    }
    if let Some(n) = filter.limit {
        commits.truncate(n);
    }
    for c in commits {
        let _ = writeln!(output, "{}", line_history(&c));
    }
    ExitCode::Success
}

// ---------------------------------------------------------------------------------------------
// J3 (WP302): service commands, implemented in this package.
// Exact outputs: WP302 proposal §9.
// ---------------------------------------------------------------------------------------------

/// What a service command that computes or applies requires. The engine (WP323) reads the XML of
/// instance data, finds the key, builds the `IdInstance` and the operation (`Create`, `Modify`,
/// `Delete`), the data view and the guarded configs, then calls `CycleServices`.
///
/// `Debug` is **manual**: never the XML content (it may contain config values).
///
/// ```
/// use nos_north::commands::ServiceRequest;
///
/// let d = ServiceRequest::Delete { point: "vpn-p1".to_owned(), key: "v1".to_owned() };
/// assert!(matches!(d, ServiceRequest::Delete { .. }));
/// ```
#[derive(Clone, PartialEq, Eq)]
pub enum ServiceRequest {
    /// `service create`: `data_xml` is the XML of **one** entry of the service point's list.
    Create {
        /// Service point.
        point: String,
        /// XML of the instance data (content of the file `--file`).
        data_xml: String,
    },
    /// `service modify`: `data_xml` **replaces** the instance data (its key must be `key`).
    Modify {
        /// Service point.
        point: String,
        /// Value of the instance key.
        key: String,
        /// XML of the new instance data.
        data_xml: String,
    },
    /// `service delete`.
    Delete {
        /// Service point.
        point: String,
        /// Value of the instance key.
        key: String,
    },
    /// `service re-deploy`.
    Redeploy {
        /// Service point.
        point: String,
        /// Value of the instance key.
        key: String,
    },
}

impl std::fmt::Debug for ServiceRequest {
    /// Kind, point and key only.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ServiceRequest::Create { point, data_xml } => {
                write!(f, "Creer({point}, {} octets)", data_xml.len())
            }
            ServiceRequest::Modify {
                point,
                key,
                data_xml,
            } => write!(f, "Modifier({point}, {key}, {} octets)", data_xml.len()),
            ServiceRequest::Delete { point, key } => write!(f, "Supprimer({point}, {key})"),
            ServiceRequest::Redeploy { point, key } => write!(f, "Redeployer({point}, {key})"),
        }
    }
}

/// A service point and its instances, for `service list_entries`.
///
/// ```
/// use nos_north::commands::ServicePointList;
///
/// let p = ServicePointList { point: "vpn-p1".to_owned(), instances: vec!["v1".to_owned()] };
/// assert_eq!(p.instances.len(), 1);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServicePointList {
    /// Name of the point.
    pub point: String,
    /// Instance key values (the command sorts them).
    pub instances: Vec<String>,
}

/// State of a package loaded at startup, for `service list_entries` (WP323).
///
/// ```
/// use nos_north::commands::PackageState;
///
/// let p = PackageState { name: "l3vpn".to_owned(), error: None };
/// assert!(p.error.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageState {
    /// Package name.
    pub name: String,
    /// `None`: loaded; `Some(reason)`: in error.
    pub error: Option<String>,
}

/// Response of `list_services`.
///
/// ```
/// use nos_north::commands::ServiceList;
///
/// assert!(ServiceList::default().points.is_empty());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ServiceList {
    /// Registered service points.
    pub points: Vec<ServicePointList>,
    /// Known packages.
    pub packages: Vec<PackageState>,
}

/// Result of a service computation (no application).
///
/// `text` is the preview already formatted by the engine (`make_preview`, in the requested
/// format); the command writes it **as is**. `fingerprint`: that of the `PlanTransaction`
/// (`None` when no device has a difference). `empty`: no device has a difference.
/// `memory_modified`: the service memory would change despite an empty plan.
///
/// ```
/// use nos_north::commands::ServiceProject;
///
/// let p = ServiceProject { text: "no change\n".to_owned(), fingerprint: None, empty: true, memory_modified: false };
/// assert!(p.empty);
/// ```
#[derive(Clone)]
pub struct ServiceProject {
    /// Preview text.
    pub text: String,
    /// Transaction plan fingerprint.
    pub fingerprint: Option<PlanFingerprint>,
    /// Plan with no device touched.
    pub empty: bool,
    /// The memory would change.
    pub memory_modified: bool,
}

impl std::fmt::Debug for ServiceProject {
    /// Sizes and flags only (the text may contain config).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProjetService")
            .field("texte", &self.text.len())
            .field("empreinte", &self.fingerprint.is_some())
            .field("vide", &self.empty)
            .field("memoire_modifiee", &self.memory_modified)
            .finish()
    }
}

/// Result of a service application.
///
/// `version`: number of the store's final commit (`None`: nothing was written).
///
/// ```
/// use nos_north::commands::ServiceReport;
///
/// let r = ServiceReport { version: None, devices: vec![] };
/// assert!(r.devices.is_empty());
/// ```
#[derive(Debug, Clone)]
pub struct ServiceReport {
    /// Commit final.
    pub version: Option<CommitNumber>,
    /// Devices touched, sorted.
    pub devices: Vec<DeviceId>,
}

/// A `service ...` command.
///
/// `plan` / `format` / `meta_data`: `plan` true = computation only; `format` defaults to `Native`
/// (also without `--plan`); `--format` without `--plan` is rejected at parsing.
///
/// ```
/// use nos_north::commands::ServiceCommand;
///
/// assert!(matches!(ServiceCommand::Enumerate, ServiceCommand::Enumerate));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceCommand {
    /// `service list_entries`.
    Enumerate,
    /// `service create <point> --file <f> ...`.
    Create {
        /// Service point.
        point: String,
        /// XML file of the instance data.
        file: PathBuf,
        /// Computation only.
        plan: bool,
        /// Preview format.
        format: nos_services::preview::PreviewFormat,
        /// Counters and rollback pointers.
        meta_data: bool,
        /// Fingerprint as seen by the user.
        fingerprint: Option<PlanFingerprint>,
        /// Commit message.
        message: Option<String>,
        /// Author; `None`: `Engine::author_by_default`.
        author: Option<String>,
    },
    /// `service modify <point> <key> --file <f> ...`.
    Modify {
        /// Service point.
        point: String,
        /// Instance key.
        key: String,
        /// XML file of the new data.
        file: PathBuf,
        /// Computation only.
        plan: bool,
        /// Preview format.
        format: nos_services::preview::PreviewFormat,
        /// Counters and rollback pointers.
        meta_data: bool,
        /// Fingerprint as seen by the user.
        fingerprint: Option<PlanFingerprint>,
        /// Commit message.
        message: Option<String>,
        /// Author.
        author: Option<String>,
    },
    /// `service delete <point> <key> ...`.
    Delete {
        /// Service point.
        point: String,
        /// Instance key.
        key: String,
        /// Computation only.
        plan: bool,
        /// Preview format.
        format: nos_services::preview::PreviewFormat,
        /// Counters and rollback pointers.
        meta_data: bool,
        /// Fingerprint as seen by the user.
        fingerprint: Option<PlanFingerprint>,
        /// Commit message.
        message: Option<String>,
        /// Author.
        author: Option<String>,
    },
    /// `service re-deploy <point> <key> ...` (no `--fingerprint`).
    Redeploy {
        /// Service point.
        point: String,
        /// Instance key.
        key: String,
        /// Computation only.
        plan: bool,
        /// Preview format.
        format: nos_services::preview::PreviewFormat,
        /// Counters and rollback pointers.
        meta_data: bool,
        /// Commit message.
        message: Option<String>,
        /// Author.
        author: Option<String>,
    },
    /// `service check-sync <point> <key>` (deep check: re-reads the devices).
    VerifySync {
        /// Service point.
        point: String,
        /// Instance key.
        key: String,
    },
    /// `service get-modifications <point> <key> [--inverse] [--format cli|xml]`.
    Modifications {
        /// Service point.
        point: String,
        /// Instance key.
        key: String,
        /// Reverse view.
        inverse: bool,
        /// `cli` (default) or `xml`.
        format: nos_services::preview::FormatModifications,
    },
}

struct OptionsExecutionService {
    plan: bool,
    format: nos_services::preview::PreviewFormat,
    meta_data: bool,
    fingerprint: Option<PlanFingerprint>,
    message: Option<String>,
    author: Option<String>,
    displayed_key: Option<String>,
}

/// What the `service ...` commands require on top of [`Engine`] (supertrait: every J1 engine
/// remains a J1 engine). Same rules as `Engine`: futures `Send`, the engine owns the clock,
/// no secret in errors, errors explicitly filed in `NorthError` (`Service`,
/// `Transaction`, `Io`…). Nothing else is added by WP322.
///
/// ```no_run
/// use nos_north::commands::ServicesEngine;
///
/// # async fn example<M: ServicesEngine>(m: &M) -> Result<(), nos_north::errors::NorthError> {
/// for p in m.list_services().await?.points {
///     println!("{}", p.point);
/// }
/// # Ok(()) }
/// ```
pub trait ServicesEngine: Engine {
    /// Service points, instances (key values) and packages.
    fn list_services(&self) -> impl Future<Output = Result<ServiceList, NorthError>> + Send;

    /// Computes the request (`CycleServices::compute`, `schedule`, `make_preview` in `format`).
    /// **No connection, no write.** The empty `Redeploy` plan is a success.
    fn compute_service(
        &self,
        request: &ServiceRequest,
        format: nos_services::preview::PreviewFormat,
        meta_data: bool,
    ) -> impl Future<Output = Result<ServiceProject, NorthError>> + Send;

    /// Recomputes the same request then applies it with `fingerprint` as expected fingerprint
    /// (`CycleServices::apply`); the service memory is replaced by that of the result.
    fn apply_service(
        &self,
        request: &ServiceRequest,
        fingerprint: Option<PlanFingerprint>,
        message: &str,
        author: &str,
    ) -> impl Future<Output = Result<ServiceReport, NorthError>> + Send;

    /// `verify_sync` with the **re-read** configs of the instance's devices (read-only).
    fn verify_service_sync(
        &self,
        point: &str,
        key: &str,
    ) -> impl Future<Output = Result<nos_services::redeployment::ServiceSyncState, NorthError>> + Send;

    /// `ServiceMemory::modifications` (or `inverse_modifications`) formatted by
    /// `render_changes`.
    fn modifications_service(
        &self,
        point: &str,
        key: &str,
        inverse: bool,
        format: nos_services::preview::FormatModifications,
    ) -> impl Future<Output = Result<String, NorthError>> + Send;
}

/// `true` if, after the global J2 options, the first command is `service`, **or** `help`,
/// `--help`, `-h` (the J3 help is a superset of the J2 one: `help_services`). Used for the
/// branching of `nos-server` (true → [`execute_services`], otherwise → `execute_j2`).
/// Written function.
///
/// ```
/// use nos_north::commands::is_service_command;
///
/// let args: Vec<String> = ["service", "list"].map(String::from).to_vec();
/// assert!(is_service_command(&args));
/// let help: Vec<String> = ["help"].map(String::from).to_vec();
/// assert!(is_service_command(&help));
/// ```
pub fn is_service_command(args: &[String]) -> bool {
    match separate_globals_j2(args) {
        Ok((_, remains)) => matches!(
            remains.first().map(String::as_str),
            Some("service" | "help" | "--help" | "-h")
        ),
        Err(_) => false,
    }
}

/// J3 help text: that of [`help_j2`] followed by the seven `service ...` grammar lines
/// **as written** in the proposal (§9.1).
///
/// ```no_run
/// assert!(nos_north::commands::help_services().contains("service re-deploy"));
/// ```
pub fn help_services() -> String {
    format!(
        "{}Commandes J3 :\n{}\n",
        help_j2(),
        [
            "nos-server [globals] service list",
            "nos-server [globals] service create <point> --file <data.xml> [--plan [--format native|xml|diff]] [--meta-data] [--fingerprint <hex>] [--message <text>] [--author <name>]",
            "nos-server [globals] service modify <point> <key> --file <data.xml> [--plan [--format native|xml|diff]] [--meta-data] [--fingerprint <hex>] [--message <text>] [--author <name>]",
            "nos-server [globals] service delete <point> <key> [--plan [--format native|xml|diff]] [--meta-data] [--fingerprint <hex>] [--message <text>] [--author <name>]",
            "nos-server [globals] service re-deploy <point> <key> [--plan [--format native|xml|diff]] [--meta-data] [--message <text>] [--author <name>]",
            "nos-server [globals] service check-sync <point> <key>",
            "nos-server [globals] service get-modifications <point> <key> [--inverse] [--format cli|xml]",
        ]
        .join("\n")
    )
}

/// Parses a `service ...` line **without** the global options. Pure function. Rules: proposal
/// §9.2 (those of J1: option value = next argument, unknown option named without its value,
/// repeated option, missing value, extra argument).
///
/// # Errors
///
/// `NorthError::Usage`; malformed `--fingerprint`: `NorthError::Transaction(InvalidFingerprint)` (as
/// J1). No error copies the value of an option.
///
/// ```no_run
/// use nos_north::commands::{parse_arguments_services, ServiceCommand};
///
/// # fn example() -> Result<(), nos_north::errors::NorthError> {
/// let args: Vec<String> = ["service", "list"].map(String::from).to_vec();
/// assert_eq!(parse_arguments_services(&args)?, ServiceCommand::Enumerate);
/// # Ok(()) }
/// ```
pub fn parse_arguments_services(args: &[String]) -> Result<ServiceCommand, NorthError> {
    use nos_services::preview::{FormatModifications, PreviewFormat};

    let remains = if args.first().is_some_and(|a| a == "service") {
        &args[1..]
    } else {
        args
    };
    let Some(sous_commande) = remains.first().map(String::as_str) else {
        return Err(usage("sous-commande manquante après service"));
    };
    let positional = match sous_commande {
        "list" => 0,
        "create" => 1,
        "modify" | "delete" | "re-deploy" | "check-sync" | "get-modifications" => 2,
        other => {
            return Err(usage(format!(
                "sous-commande inconnue « {} »",
                option_name(other)
            )));
        }
    };
    if remains.len() < 1 + positional {
        let name = match (sous_commande, remains.len().saturating_sub(1)) {
            ("create", _) => "<point>",
            (_, 0) => "<point>",
            _ => "<cle>",
        };
        return Err(usage(format!(
            "l'argument {name} est manquant pour service {sous_commande}"
        )));
    }
    for (offset, name) in (1..=positional).zip(["<point>", "<cle>"]) {
        if remains[offset].starts_with('-') {
            return Err(usage(format!(
                "l'argument {name} est manquant pour service {sous_commande}"
            )));
        }
    }
    let point = (positional > 0).then(|| remains[1].clone());
    let key = (positional > 1).then(|| remains[2].clone());
    let mut file: Option<PathBuf> = None;
    let mut plan = false;
    let mut format_preview = PreviewFormat::Native;
    let mut meta_data = false;
    let mut fingerprint = None;
    let mut message = None;
    let mut author = None;
    let mut inverse = false;
    let mut format_modifications = FormatModifications::Cli;
    let mut seen_items = std::collections::HashSet::new();
    let command_has_plan = matches!(sous_commande, "create" | "modify" | "delete" | "re-deploy");
    let mut i = 1 + positional;
    while i < remains.len() {
        let option = remains[i].as_str();
        if !option.starts_with('-') {
            return Err(usage(format!(
                "argument inattendu pour la commande service {sous_commande}"
            )));
        }
        let known_entry = match option {
            "--file" => matches!(sous_commande, "create" | "modify"),
            "--plan" | "--meta-data" => command_has_plan,
            "--format" => command_has_plan || sous_commande == "get-modifications",
            "--fingerprint" => matches!(sous_commande, "create" | "modify" | "delete"),
            "--message" | "--author" => command_has_plan,
            "--inverse" => sous_commande == "get-modifications",
            _ => false,
        };
        if !known_entry {
            return Err(usage(format!(
                "option inconnue « {} » pour la commande service {sous_commande}",
                option_name(option)
            )));
        }
        if option == "--meta-data" || option == "--plan" || option == "--inverse" {
            if !seen_items.insert(option.to_owned()) {
                return Err(usage(format!("l'option {option} est donnée deux fois")));
            }
            match option {
                "--meta-data" => meta_data = true,
                "--plan" => plan = true,
                "--inverse" => inverse = true,
                _ => {}
            }
            i += 1;
            continue;
        }
        if !seen_items.insert(option.to_owned()) {
            return Err(usage(format!("l'option {option} est donnée deux fois")));
        }
        let value = remains
            .get(i + 1)
            .ok_or_else(|| usage(format!("l'option {option} attend une valeur")))?;
        match option {
            "--file" => file = Some(PathBuf::from(value)),
            "--message" => message = Some(value.clone()),
            "--author" => author = Some(value.clone()),
            "--fingerprint" => {
                fingerprint = Some(value.parse::<PlanFingerprint>().map_err(|_| {
                    NorthError::Transaction(Box::new(TxnError::InvalidFingerprint {
                        text: "valeur masquée".to_owned(),
                        reason: "format hexadecimal invalide".to_owned(),
                    }))
                })?);
            }
            "--format" if sous_commande == "get-modifications" => {
                format_modifications = match value.as_str() {
                    "cli" => FormatModifications::Cli,
                    "xml" => FormatModifications::Xml,
                    _ => {
                        return Err(usage(
                            "format de get-modifications invalide ; choix : cli, xml",
                        ));
                    }
                };
            }
            "--format" => {
                format_preview = match value.as_str() {
                    "native" => PreviewFormat::Native,
                    "xml" => PreviewFormat::Xml,
                    "diff" => PreviewFormat::Diff,
                    _ => {
                        return Err(usage(
                            "format de prévisualisation invalide ; choix : native, xml, diff",
                        ));
                    }
                };
            }
            _ => {}
        }
        i += 2;
    }
    if matches!(sous_commande, "create" | "modify") && file.is_none() {
        return Err(usage(format!(
            "l'option --file est obligatoire pour service {sous_commande}"
        )));
    }
    if seen_items.contains("--format") && command_has_plan && !plan {
        return Err(usage("--format demande --plan"));
    }
    if plan && fingerprint.is_some() {
        return Err(usage("--fingerprint est incompatible avec --plan"));
    }
    let (point, key) = (point.unwrap_or_default(), key.unwrap_or_default());
    Ok(match sous_commande {
        "list" => ServiceCommand::Enumerate,
        "create" => ServiceCommand::Create {
            point,
            file: file.unwrap_or_default(),
            plan,
            format: format_preview,
            meta_data,
            fingerprint,
            message,
            author,
        },
        "modify" => ServiceCommand::Modify {
            point,
            key,
            file: file.unwrap_or_default(),
            plan,
            format: format_preview,
            meta_data,
            fingerprint,
            message,
            author,
        },
        "delete" => ServiceCommand::Delete {
            point,
            key,
            plan,
            format: format_preview,
            meta_data,
            fingerprint,
            message,
            author,
        },
        "re-deploy" => ServiceCommand::Redeploy {
            point,
            key,
            plan,
            format: format_preview,
            meta_data,
            message,
            author,
        },
        "check-sync" => ServiceCommand::VerifySync { point, key },
        "get-modifications" => ServiceCommand::Modifications {
            point,
            key,
            inverse,
            format: format_modifications,
        },
        _ => Err(usage(format!("sous-commande inconnue « {sous_commande} »")))?,
    })
}

/// Entry point of J3: like [`execute_j2`] for the `service ...` commands (results on `output`,
/// errors prefixed `error : ` on `errors`, exit code of `NorthError::exit_code`). Commands that are not
/// service commands are delegated to [`execute`] (J1), except `help` which returns
/// [`help_services`]. With `--plan`, **only** the computation; without `--plan`, computation,
/// display of the plan, then application with the fingerprint of the
/// displayed plan (or `--fingerprint`). Exact outputs: proposal §9.3.
///
/// ```no_run
/// use nos_north::commands::{execute_services, ServicesEngine};
///
/// # async fn example<M: ServicesEngine>(engine: &M) {
/// let args: Vec<String> = ["service", "list"].map(String::from).to_vec();
/// let (mut output, mut errors) = (std::io::stdout(), std::io::stderr());
/// let code = execute_services(&args, engine, &mut output, &mut errors).await;
/// std::process::exit(i32::from(code.value()));
/// # }
/// ```
pub async fn execute_services<M: ServicesEngine, S: Write + ?Sized, E: Write + ?Sized>(
    args: &[String],
    engine: &M,
    output: &mut S,
    errors: &mut E,
) -> ExitCode {
    let (globals, remains) = match separate_globals_j2(args) {
        Ok(outcome) => outcome,
        Err(error) => return failure(errors, error),
    };
    if matches!(
        remains.first().map(String::as_str),
        Some("help" | "--help" | "-h")
    ) {
        let _ = write!(output, "{}", help_services());
        return ExitCode::Success;
    }
    if remains.first().map(String::as_str) != Some("service") {
        return execute(remains, engine, output, errors).await;
    }
    if globals.prepare_timeout.is_some()
        || globals.decision_timeout.is_some()
        || globals.confirmation_timeout.is_some()
        || globals.lock_timeout.is_some()
        || globals.parallelism.is_some()
        || globals.file_metrics.is_some()
    {
        return failure(
            errors,
            usage(
                "les options globales J2 (--delai-*, --parallelism, --metrics-file) ne sont pas prises en charge par les commandes service",
            ),
        );
    }
    let command = match parse_arguments_services(remains) {
        Ok(command) => command,
        Err(error) => return failure(errors, error),
    };
    match command {
        ServiceCommand::Enumerate => match engine.list_services().await {
            Err(error) => service_failure(errors, error),
            Ok(mut list) => {
                list.points.sort_by(|a, b| a.point.cmp(&b.point));
                for mut point in list.points {
                    point.instances.sort();
                    let _ = writeln!(output, "point {}", point.point);
                    for key in point.instances {
                        let _ = writeln!(output, "  {key}");
                    }
                }
                list.packages.sort_by(|a, b| a.name.cmp(&b.name));
                for package in list.packages {
                    match package.error {
                        Some(reason) => {
                            let _ = writeln!(output, "paquet {} : error: {reason}", package.name);
                        }
                        None => {
                            let _ = writeln!(output, "paquet {} : ok", package.name);
                        }
                    }
                }
                ExitCode::Success
            }
        },
        ServiceCommand::VerifySync { point, key } => {
            match engine.verify_service_sync(&point, &key).await {
                Err(error) => service_failure(errors, error),
                Ok(nos_services::redeployment::ServiceSyncState::Synced) => {
                    let _ = writeln!(output, "synchronise");
                    ExitCode::Success
                }
                Ok(nos_services::redeployment::ServiceSyncState::NotSynced { mut drifts }) => {
                    drifts.sort_by(|a, b| {
                        a.device
                            .cmp(&b.device)
                            .then_with(|| a.path.to_string().cmp(&b.path.to_string()))
                    });
                    let _ = writeln!(output, "ecart");
                    for drift in drifts {
                        let expected =
                            escape_controls(drift.expected.as_deref().unwrap_or("absent"));
                        let found = escape_controls(drift.found.as_deref().unwrap_or("absent"));
                        let _ = writeln!(
                            output,
                            "{}  {}  attendu {}  trouvé {}",
                            drift.device, drift.path, expected, found
                        );
                    }
                    ExitCode::Drift
                }
            }
        }
        ServiceCommand::Modifications {
            point,
            key,
            inverse,
            format,
        } => match engine
            .modifications_service(&point, &key, inverse, format)
            .await
        {
            Ok(text) => {
                let _ = write!(output, "{text}");
                ExitCode::Success
            }
            Err(error) => service_failure(errors, error),
        },
        command => {
            let options = match &command {
                ServiceCommand::Create {
                    plan,
                    format,
                    meta_data,
                    fingerprint,
                    message,
                    author,
                    ..
                }
                | ServiceCommand::Modify {
                    plan,
                    format,
                    meta_data,
                    fingerprint,
                    message,
                    author,
                    ..
                }
                | ServiceCommand::Delete {
                    plan,
                    format,
                    meta_data,
                    fingerprint,
                    message,
                    author,
                    ..
                } => OptionsExecutionService {
                    plan: *plan,
                    format: *format,
                    meta_data: *meta_data,
                    fingerprint: *fingerprint,
                    message: message.clone(),
                    author: author.clone(),
                    displayed_key: match &command {
                        ServiceCommand::Modify { key, .. } | ServiceCommand::Delete { key, .. } => {
                            Some(key.clone())
                        }
                        _ => None,
                    },
                },
                ServiceCommand::Redeploy {
                    plan,
                    format,
                    meta_data,
                    message,
                    author,
                    key,
                    ..
                } => OptionsExecutionService {
                    plan: *plan,
                    format: *format,
                    meta_data: *meta_data,
                    fingerprint: None,
                    message: message.clone(),
                    author: author.clone(),
                    displayed_key: Some(key.clone()),
                },
                _ => return failure(errors, usage("commande service invalide")),
            };
            let request = match command {
                ServiceCommand::Create { point, file, .. } => {
                    let data_xml = match read_service_file(&file) {
                        Ok(content) => content,
                        Err(error) => return failure(errors, error),
                    };
                    ServiceRequest::Create { point, data_xml }
                }
                ServiceCommand::Modify {
                    point, key, file, ..
                } => {
                    let data_xml = match read_service_file(&file) {
                        Ok(content) => content,
                        Err(error) => return failure(errors, error),
                    };
                    ServiceRequest::Modify {
                        point,
                        key,
                        data_xml,
                    }
                }
                ServiceCommand::Delete { point, key, .. } => ServiceRequest::Delete { point, key },
                ServiceCommand::Redeploy { point, key, .. } => {
                    ServiceRequest::Redeploy { point, key }
                }
                _ => return failure(errors, usage("commande service invalide")),
            };
            let project = match engine
                .compute_service(&request, options.format, options.meta_data)
                .await
            {
                Ok(project) => project,
                Err(error) => return service_failure(errors, error),
            };
            if project.empty && !project.memory_modified {
                let _ = writeln!(output, "no change: nothing was sent");
                return ExitCode::Success;
            }
            if let Err(source) = output.write_all(project.text.as_bytes()) {
                return failure(errors, output_write_error(source));
            }
            if options.plan {
                return ExitCode::Success;
            }
            let author = options.author.unwrap_or_else(|| engine.author_by_default());
            let report = match engine
                .apply_service(
                    &request,
                    options.fingerprint.or(project.fingerprint),
                    options.message.as_deref().unwrap_or(""),
                    &author,
                )
                .await
            {
                Ok(report) => report,
                Err(error) => return service_failure(errors, error),
            };
            let point = match &request {
                ServiceRequest::Create { point, .. }
                | ServiceRequest::Modify { point, .. }
                | ServiceRequest::Delete { point, .. }
                | ServiceRequest::Redeploy { point, .. } => point,
            };
            let key = options.displayed_key.or_else(|| match &request {
                ServiceRequest::Modify { key, .. }
                | ServiceRequest::Delete { key, .. }
                | ServiceRequest::Redeploy { key, .. } => Some(key.clone()),
                ServiceRequest::Create { .. } => None,
            });
            let version = report
                .version
                .map(|v| format!("version {v}"))
                .unwrap_or_else(|| "no version".to_owned());
            let key_text = key.map(|c| format!(" {c}")).unwrap_or_default();
            let _ = writeln!(
                output,
                "appliqué : service {point}{key_text} ({version} ; {} équipement(s))",
                report.devices.len()
            );
            let mut devices = report.devices;
            devices.sort();
            for device in devices {
                let _ = writeln!(output, "{device} : appliqué");
            }
            ExitCode::Success
        }
    }
}

// ---------------------------------------------------------------------------------------------
// J4 (WP402): `user ...` commands. Same rules as J3: separate enum, supertrait of
// `ServicesEngine`, branching by `is_user_command`. The bodies are written by WP425.
// ---------------------------------------------------------------------------------------------

/// Where the password of a `user` command comes from. **Never as an argument**: an argument is
/// visible in the process list (`BRIEF-SEC-5`).
///
/// ```
/// use nos_north::commands::PasswordSource;
///
/// assert_eq!(PasswordSource::Stdin, PasswordSource::Stdin);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasswordSource {
    /// `--password-stdin`: first line of standard input (without the line ending).
    Stdin,
    /// `--password-file <f>`: first line of the file (`0600` rights required).
    File(PathBuf),
}

/// A `user ...` command. Contains no password: only its source.
///
/// ```
/// use nos_north::commands::UserCommand;
///
/// assert_eq!(UserCommand::Enumerate, UserCommand::Enumerate);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserCommand {
    /// `user list_entries`: one name per line, sorted.
    Enumerate,
    /// `user add <name> (--password-stdin | --password-file <f>)`.
    Add {
        /// Name of the new user.
        name: String,
        /// Password source.
        source: PasswordSource,
    },
    /// `user delete <name>`.
    Delete {
        /// Name to remove.
        name: String,
    },
    /// `user password <name> (--password-stdin | --password-file <f>)`.
    Password {
        /// User name.
        name: String,
        /// New password source.
        source: PasswordSource,
    },
    /// `user add-key <name> --file <f>`: the file contains one line
    /// `authorized_keys` (**public** key).
    AddKey {
        /// User name.
        name: String,
        /// Public key file.
        file: PathBuf,
    },
    /// `user delete-key <name> --fingerprint <SHA256:...>`.
    DeleteKey {
        /// User name.
        name: String,
        /// Fingerprint of the key to remove (as `ssh-keygen -l`).
        fingerprint: String,
    },
    /// `user list_entries-keys <name>`: one fingerprint per line, sorted.
    EnumerateKeys {
        /// User name.
        name: String,
    },
}

/// What the `user ...` commands require on top of [`ServicesEngine`] (supertrait: every
/// J3 engine remains a J3 engine). Same rules as `Engine`: futures `Send`, no secret in
/// errors, errors filed in `NorthError` (`UnknownUser`, `ExistingUser`,
/// `InvalidUserName`, `Io`). The engine invalidates the authenticator cache after each
/// change.
///
/// ```no_run
/// use nos_north::commands::UsersEngine;
///
/// # async fn example<M: UsersEngine>(m: &M) -> Result<(), nos_north::errors::NorthError> {
/// for name in m.list_users().await? {
///     println!("{name}");
/// }
/// # Ok(()) }
/// ```
pub trait UsersEngine: ServicesEngine {
    /// User names, sorted.
    fn list_users(&self) -> impl Future<Output = Result<Vec<String>, NorthError>> + Send;

    /// Creates a user (`UserBase::create`).
    fn add_user(
        &self,
        name: &str,
        password: &str,
    ) -> impl Future<Output = Result<(), NorthError>> + Send;

    /// Deletes a user (`UserBase::delete`).
    fn delete_user(&self, name: &str) -> impl Future<Output = Result<(), NorthError>> + Send;

    /// Changes the password (`UserBase::change_password`).
    fn change_user_password(
        &self,
        name: &str,
        password: &str,
    ) -> impl Future<Output = Result<(), NorthError>> + Send;

    /// Adds a public key (`UserBase::add_public_key`); `openssh_key` is the
    /// line read from the file.
    fn add_user_key(
        &self,
        name: &str,
        openssh_key: &str,
    ) -> impl Future<Output = Result<(), NorthError>> + Send;

    /// Removes a public key by its fingerprint (`UserBase::delete_public_key`).
    fn delete_user_key(
        &self,
        name: &str,
        fingerprint: &str,
    ) -> impl Future<Output = Result<(), NorthError>> + Send;

    /// Fingerprints of the user's public keys, sorted (`UserBase::public_keys`).
    fn list_user_keys(
        &self,
        name: &str,
    ) -> impl Future<Output = Result<Vec<String>, NorthError>> + Send;
}

/// `true` if, after the global J2 options, the first command is `user`, **or** `help`,
/// `--help`, `-h` (the J4 help is a superset of the J3 one: [`help_users`]). True →
/// [`execute_users`], otherwise → `execute_services`. Written function.
///
/// ```
/// use nos_north::commands::is_user_command;
///
/// let args: Vec<String> = ["user", "list"].map(String::from).to_vec();
/// assert!(is_user_command(&args));
/// ```
pub fn is_user_command(args: &[String]) -> bool {
    match separate_globals_j2(args) {
        Ok((_, remains)) => matches!(
            remains.first().map(String::as_str),
            Some("user" | "help" | "--help" | "-h")
        ),
        Err(_) => false,
    }
}

/// J4 help text: that of [`help_services`] followed by the grammar lines `user ...`.
/// Function written.
///
/// ```
/// assert!(nos_north::commands::help_users().contains("user add"));
/// ```
pub fn help_users() -> String {
    format!(
        "{}Commandes J4 :\n{}\n",
        help_services(),
        [
            "nos-server [globals] user list",
            "nos-server [globals] user add <name> (--password-stdin | --password-file <file>)",
            "nos-server [globals] user delete <name>",
            "nos-server [globals] user password <name> (--password-stdin | --password-file <file>)",
            "nos-server [globals] user add-key <name> --file <public-key>",
            "nos-server [globals] user delete-key <name> --fingerprint <SHA256:...>",
            "nos-server [globals] user list-keys <name>",
        ]
        .join("\n")
    )
}

/// Parses a line `user ...` **without** the global options. Pure function. Rules: those of
/// J1 (option value = next argument; unknown option named without its value; repeated option;
/// missing value; extra argument); exactly one password source for `add` and
/// `password`, none for `list_entries`, `delete` and the key commands; `--file` for
/// `add-key`, `--fingerprint` for `delete-key`. Name validity is checked at run time
/// (`validate_name`). Body: WP425.
///
/// # Errors
///
/// `NorthError::Usage`. No error copies the value of an option.
///
/// ```no_run
/// use nos_north::commands::{parse_arguments_users, UserCommand};
///
/// # fn example() -> Result<(), nos_north::errors::NorthError> {
/// let args: Vec<String> = ["user", "list"].map(String::from).to_vec();
/// assert_eq!(parse_arguments_users(&args)?, UserCommand::Enumerate);
/// # Ok(()) }
/// ```
pub fn parse_arguments_users(args: &[String]) -> Result<UserCommand, NorthError> {
    let Some(sub) = args.get(1).map(String::as_str) else {
        return Err(usage_user("user attend une sous-commande"));
    };
    let name = args.get(2).cloned();
    match sub {
        "list" if args.len() == 2 => Ok(UserCommand::Enumerate),
        "delete" if args.len() == 3 => Ok(UserCommand::Delete {
            name: name.unwrap_or_default(),
        }),
        "add" | "password" if args.len() >= 3 => {
            let name = name.unwrap_or_default();
            let mut source = None;
            let mut i = 3;
            while i < args.len() {
                match args[i].as_str() {
                    "--password-stdin" => {
                        if source.is_some() {
                            return Err(usage_user("une seule source de mot de passe est permise"));
                        }
                        source = Some(PasswordSource::Stdin);
                        i += 1;
                    }
                    "--password-file" => {
                        if source.is_some() {
                            return Err(usage_user("une seule source de mot de passe est permise"));
                        }
                        let Some(v) = args.get(i + 1) else {
                            return Err(usage_user("--password-file attend un fichier"));
                        };
                        if v.starts_with('-') {
                            return Err(usage_user("--password-file attend un fichier"));
                        }
                        source = Some(PasswordSource::File(PathBuf::from(v)));
                        i += 2;
                    }
                    opt => return Err(usage_option_user(opt)),
                }
            }
            let source =
                source.ok_or_else(|| usage_user("une source de mot de passe est requise"))?;
            if sub == "add" {
                Ok(UserCommand::Add { name, source })
            } else {
                Ok(UserCommand::Password { name, source })
            }
        }
        "add-key" if args.len() == 5 && args[3] == "--file" => Ok(UserCommand::AddKey {
            name: name.unwrap_or_default(),
            file: PathBuf::from(&args[4]),
        }),
        "add-key" if args.len() >= 4 => {
            if args.get(3).is_some_and(|v| v != "--file") {
                Err(usage_option_user(&args[3]))
            } else {
                Err(usage_user("--file attend un chemin"))
            }
        }
        "delete-key" if args.len() == 5 && args[3] == "--fingerprint" => {
            Ok(UserCommand::DeleteKey {
                name: name.unwrap_or_default(),
                fingerprint: args[4].clone(),
            })
        }
        "delete-key" if args.len() >= 4 => {
            if args.get(3).is_some_and(|v| v != "--fingerprint") {
                Err(usage_option_user(&args[3]))
            } else {
                Err(usage_user("--fingerprint attend une valeur"))
            }
        }
        "list-keys" if args.len() == 3 => Ok(UserCommand::EnumerateKeys {
            name: name.unwrap_or_default(),
        }),
        "list" | "delete" | "add" | "password" | "add-key" | "delete-key" | "list-keys" => {
            Err(usage_user("nombre d'arguments invalide"))
        }
        _ => Err(usage_user("sous-commande utilisateur inconnue")),
    }
}

fn usage_user(message: &str) -> NorthError {
    NorthError::Usage {
        message: message.to_owned(),
    }
}
fn usage_option_user(option: &str) -> NorthError {
    NorthError::Usage {
        message: format!("option inconnue : {}", option_name(option)),
    }
}

/// Runs the J4 account management commands without exposing their secrets.
pub async fn execute_users<
    M: UsersEngine,
    I: Read + ?Sized,
    S: Write + ?Sized,
    E: Write + ?Sized,
>(
    args: &[String],
    engine: &M,
    entry: &mut I,
    output: &mut S,
    errors: &mut E,
) -> ExitCode {
    let command_args = match separate_globals_j2(args) {
        Ok((_, r)) => r,
        Err(e) => {
            write_user_error(errors, &e);
            return e.exit_code();
        }
    };
    if matches!(
        command_args.first().map(String::as_str),
        Some("help" | "--help" | "-h")
    ) {
        let _ = output.write_all(help_users().as_bytes());
        return ExitCode::Success;
    }
    if command_args.first().is_none_or(|s| s != "user") {
        return execute_services(args, engine, output, errors).await;
    }
    let command = match parse_arguments_users(command_args) {
        Ok(c) => c,
        Err(e) => {
            write_user_error(errors, &e);
            return e.exit_code();
        }
    };
    let outcome: Result<String, NorthError> = async {
        match command {
            UserCommand::Enumerate => {
                let names = engine.list_users().await?;
                Ok(if names.is_empty() {
                    String::new()
                } else {
                    format!("{}\n", names.join("\n"))
                })
            }
            UserCommand::Add { name, source } => {
                let password = read_password(source, entry)?;
                engine.add_user(&name, &password).await?;
                Ok(format!("{name}: added\n"))
            }
            UserCommand::Delete { name } => {
                engine.delete_user(&name).await?;
                Ok(format!("{name} : supprimé\n"))
            }
            UserCommand::Password { name, source } => {
                let password = read_password(source, entry)?;
                engine.change_user_password(&name, &password).await?;
                Ok(format!("{name} : mot de passe changé\n"))
            }
            UserCommand::AddKey { name, file } => {
                let key = read_bounded_file(&file, 8192, false)?;
                let line = first_line(&key);
                engine.add_user_key(&name, line).await?;
                Ok(String::new())
            }
            UserCommand::DeleteKey { name, fingerprint } => {
                engine.delete_user_key(&name, &fingerprint).await?;
                Ok(String::new())
            }
            UserCommand::EnumerateKeys { name } => {
                let v = engine.list_user_keys(&name).await?;
                Ok(if v.is_empty() {
                    String::new()
                } else {
                    format!("{}\n", v.join("\n"))
                })
            }
        }
    }
    .await;
    match outcome {
        Ok(text) => {
            if output.write_all(text.as_bytes()).is_err() {
                return ExitCode::Usage;
            }
            ExitCode::Success
        }
        Err(e) => {
            write_user_error(errors, &e);
            e.exit_code()
        }
    }
}

fn write_user_error<E: Write + ?Sized>(output: &mut E, e: &NorthError) {
    let _ = writeln!(output, "error: {e}");
}
fn read_password<I: Read + ?Sized>(
    source: PasswordSource,
    entry: &mut I,
) -> Result<String, NorthError> {
    let mut bytes = match source {
        PasswordSource::Stdin => {
            let mut b = Vec::new();
            let mut byte = [0u8; 1];
            while b.len() <= crate::users::PASSWORD_MAX + 1 {
                match entry.read(&mut byte) {
                    Ok(0) => break,
                    Ok(_) => {
                        if byte[0] == b'\n' {
                            break;
                        }
                        b.push(byte[0]);
                    }
                    Err(e) => {
                        return Err(NorthError::Io {
                            path: PathBuf::from("standard input"),
                            message: e.to_string(),
                        });
                    }
                }
            }
            if b.len() > crate::users::PASSWORD_MAX {
                return Err(NorthError::InvalidUserName {
                    reason: "mot de passe de plus de 1 024 octets".to_owned(),
                });
            }
            b
        }
        PasswordSource::File(path) => {
            read_bounded_file(&path, crate::users::PASSWORD_MAX + 2, true)?
        }
    };
    let end = bytes
        .iter()
        .position(|b| *b == b'\n')
        .unwrap_or(bytes.len());
    bytes.truncate(end);
    if bytes.last() == Some(&b'\r') {
        bytes.pop();
    }
    let text = String::from_utf8(bytes).map_err(|_| NorthError::InvalidUserName {
        reason: "password not UTF-8".to_owned(),
    })?;
    crate::users::validate_password(&text)?;
    Ok(text)
}
fn read_bounded_file(
    path: &Path,
    max: usize,
    require_private: bool,
) -> Result<Vec<u8>, NorthError> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(OPENING_NOT_BLOCKING | OPENING_WITHOUT_LINK);
    }
    let f = options.open(path).map_err(|e| NorthError::Io {
        path: path.to_path_buf(),
        message: e.to_string(),
    })?;
    let meta = f.metadata().map_err(|e| NorthError::Io {
        path: path.to_path_buf(),
        message: e.to_string(),
    })?;
    if !meta.is_file() {
        return Err(NorthError::Io {
            path: path.to_path_buf(),
            message: "fichier régulier requis".to_owned(),
        });
    }
    #[cfg(unix)]
    if require_private {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(NorthError::Io {
                path: path.to_path_buf(),
                message: "droits du fichier trop ouverts (0600 requis)".to_owned(),
            });
        }
    }
    if meta.len() > max as u64 {
        return Err(NorthError::Io {
            path: path.to_path_buf(),
            message: "fichier supérieur à la limite autorisée".to_owned(),
        });
    }
    let mut b = Vec::new();
    f.take(max as u64 + 1)
        .read_to_end(&mut b)
        .map_err(|e| NorthError::Io {
            path: path.to_path_buf(),
            message: e.to_string(),
        })?;
    if b.len() > max {
        return Err(NorthError::Io {
            path: path.to_path_buf(),
            message: "fichier supérieur à la limite autorisée".to_owned(),
        });
    }
    Ok(b)
}
fn first_line(bytes: &[u8]) -> &str {
    let end = bytes
        .iter()
        .position(|b| *b == b'\n')
        .unwrap_or(bytes.len());
    let line = bytes.get(..end).unwrap_or_default();
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    std::str::from_utf8(line).unwrap_or("")
}

// ---------------------------------------------------------------------------------------------
// J6 (WP601): commands `packages ...` and `python state`. Same rules as J3 and J4: separate
// enum, supertrait of `UsersEngine`, dispatch by `is_packages_command`. `nos-north` does not depend on
// `nos-compat`: the engine only exchanges summaries in text and numbers,
// defined here; `nos-server` (WP618) does the adaptation.
//
// Exact outputs: WP601 proposal, § 4.
// ---------------------------------------------------------------------------------------------

/// One J6 command.
///
/// Exact grammar: `nos-server [globals] packages list_entries`, `packages reload [--force]`,
/// `python state [--components]`. Same option rules as J1 (the value of an option is the next argument; an unknown, repeated or extra option is a
/// usage error, code 2).
///
/// ```
/// use nos_north::commands::PackageCommand;
///
/// let c = PackageCommand::ReloadPackages { force: true };
/// assert!(matches!(c, PackageCommand::ReloadPackages { force: true }));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackageCommand {
    /// `packages list_entries`: one line per package, its components below (equivalent of
    /// `show packages`, `NSO-PKG-META-08`, `NSO-DEVICE-NEDID-02`).
    ListPackages,
    /// `packages reload [--force]` (equivalent of `packages reload`, `NSO-PKG-CHARGEMENT-03`,
    /// `-04`). `--force` overrides the refusal to remove a package that has instances
    /// (`NSO-PKG-CHARGEMENT-06`).
    ReloadPackages {
        /// `--force`.
        force: bool,
    },
    /// `python state [--components]` (equivalent of `show python-vm status`, `NSO-PYAPI-VM-08`).
    PythonState {
        /// `--components`: one line per component under each VM.
        components: bool,
    },
}

/// One component of a package, for `packages list_entries`. All text: `nos-north` does not know the types of
/// `nos-compat`.
///
/// ```
/// use nos_north::commands::ComponentSummary;
///
/// let c = ComponentSummary {
///     name: "main".to_owned(),
///     kind: "application-python".to_owned(),
///     class_name: Some("l3vpn.main.Main".to_owned()),
///     status: "actif".to_owned(),
/// };
/// assert_eq!(c.status, "actif");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComponentSummary {
    /// Component name.
    pub name: String,
    /// Kind: `application-python`, `ned-netconf`, `upgrade`, `non-supported`.
    pub kind: String,
    /// Python class, or name of the `ned-id` for a NETCONF NED; `None` is written `-`.
    pub class_name: Option<String>,
    /// Status: `active`, `error`, `non-supported`, `ned-without-profile`.
    pub status: String,
}

/// One package, for `packages list_entries`.
///
/// ```
/// use nos_north::commands::PackageSummary;
///
/// let p = PackageSummary {
///     name: "l3vpn".to_owned(),
///     version: "1.0".to_owned(),
///     active: true,
///     error: None,
///     warnings: Vec::new(),
///     components: Vec::new(),
/// };
/// assert!(p.active);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageSummary {
    /// Package name.
    pub name: String,
    /// Version (`package-version`); empty if unreadable.
    pub version: String,
    /// `true` : `active` ; `false` : `error`.
    pub active: bool,
    /// Error reason, when `active` is false (never a secret token or path).
    pub error: Option<String>,
    /// Warnings, one text each.
    pub warnings: Vec<String>,
    /// Components.
    pub components: Vec<ComponentSummary>,
}

/// Result of a package in `packages reload`: one `<name> : true|false` line.
///
/// ```
/// use nos_north::commands::PackageReloadResult;
///
/// let r = PackageReloadResult { name: "p".to_owned(), ok: false, error: Some("x".to_owned()) };
/// assert!(!r.ok);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageReloadResult {
    /// Package name.
    pub name: String,
    /// True: loaded.
    pub ok: bool,
    /// Reason, when `ok` is false.
    pub error: Option<String>,
}

/// Report of `reload_packages`.
///
/// ```
/// use nos_north::commands::PackagesReport;
///
/// assert_eq!(PackagesReport::default().added_items, 0);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PackagesReport {
    /// One result per package, sorted by name by the command.
    pub results: Vec<PackageReloadResult>,
    /// Number of packages added.
    pub added_items: u32,
    /// Number of packages removed.
    pub removed_entries: u32,
    /// Number of packages modified.
    pub modifies: u32,
    /// Warnings (forced removal...), one text each.
    pub warnings: Vec<String>,
}

/// One component of a Python VM, for `python state --components`.
///
/// ```
/// use nos_north::commands::VmComponentSummary;
///
/// let c = VmComponentSummary { package: "p".to_owned(), class_name: "p.Main".to_owned(), status: "actif".to_owned() };
/// assert_eq!(c.class_name, "p.Main");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmComponentSummary {
    /// Package.
    pub package: String,
    /// Python class.
    pub class_name: String,
    /// Status: `active`, `error`, `stopped`.
    pub status: String,
}

/// One Python VM, for `python state`. **Never** the token nor the socket address (`BRIEF-SEC-5`).
///
/// ```
/// use nos_north::commands::VmSummary;
///
/// let v = VmSummary {
///     name: "vm1".to_owned(),
///     status: "prete".to_owned(),
///     relaunches: 0,
///     packages: vec!["p".to_owned()],
///     last_error: None,
///     components: Vec::new(),
/// };
/// assert_eq!(v.relaunches, 0);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmSummary {
    /// VM name.
    pub name: String,
    /// Status: `startup`, `ready_flag`, `stopped`, `en-failure`.
    pub status: String,
    /// Number of restarts.
    pub relaunches: u32,
    /// Packages of the VM.
    pub packages: Vec<String>,
    /// `<class_name or type> (<detail>)`, already formatted, without trace.
    pub last_error: Option<String>,
    /// Components.
    pub components: Vec<VmComponentSummary>,
}

/// What the J6 commands require in addition to [`UsersEngine`] (supertrait:
/// any J4 engine remains a J4 engine). Same rules as `Engine`: future
/// `Send`, no secret in errors, errors **always** placed in `NorthError::Packages { reason }` (the
/// engine converts the errors of `nos-compat`; a refused reload is an
/// error, not a report). `nos-server` (WP618) implements it.
///
/// An engine without a daemon (isolated process)
/// answers `packages reload` and `python state` with `NorthError::Packages { reason: "server not started" }` (the "execution
/// mode" question of the WP601 proposal).
///
/// ```no_run
/// use nos_north::commands::PackagesEngine;
///
/// # async fn example<M: PackagesEngine>(m: &M) -> Result<(), nos_north::errors::NorthError> {
/// for p in m.list_packages().await? {
///     println!("{}", p.name);
/// }
/// # Ok(()) }
/// ```
pub trait PackagesEngine: UsersEngine {
    /// Packages and their components (`Loader::state`). Works offline (reads the disk).
    fn list_packages(&self)
    -> impl Future<Output = Result<Vec<PackageSummary>, NorthError>> + Send;

    /// NED metadata shown with a package row. Separate from `PackageSummary` to preserve its
    /// established public construction API.
    fn packages_ned_metadata(
        &self,
    ) -> impl Future<
        Output = Result<std::collections::BTreeMap<String, PackageNedMetadata>, NorthError>,
    > + Send {
        std::future::ready(Ok(std::collections::BTreeMap::new()))
    }

    /// Reloads packages (`Loader::reload`); `force` overrides the refusal to remove a
    /// package that has instances. A refused reload (schema changed,
    /// removal with instances without `force`) is an error `NorthError::Packages`.
    fn reload_packages(
        &self,
        force: bool,
    ) -> impl Future<Output = Result<PackagesReport, NorthError>> + Send;

    /// The state of the Python VMs (`PythonBridge::vms_state`).
    fn vms_state(&self) -> impl Future<Output = Result<Vec<VmSummary>, NorthError>> + Send;
}

/// NED metadata of one service package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageNedMetadata {
    /// `supported-ned-id` values and regexes.
    pub supported_ned_ids: Vec<String>,
    /// Effective `strict` or `relaxed` mode.
    pub template_loading_mode: String,
}

/// `true` if, after the global options of J2, the first command is `packages`
/// or `python`, **or** `help`, `--help`, `-h` (the J6 help is a superset of that of
/// J4: [`help_packages`]). True → [`execute_packages`], the rest → `execute_users`. Function written.
///
/// ```
/// use nos_north::commands::is_packages_command;
///
/// let args: Vec<String> = ["packages", "list"].map(String::from).to_vec();
/// assert!(is_packages_command(&args));
/// let other: Vec<String> = ["devices"].map(String::from).to_vec();
/// assert!(!is_packages_command(&other));
/// ```
pub fn is_packages_command(args: &[String]) -> bool {
    match separate_globals_j2(args) {
        Ok((_, remains)) => matches!(
            remains.first().map(String::as_str),
            Some("packages" | "python" | "help" | "--help" | "-h")
        ),
        Err(_) => false,
    }
}

/// J6 help text: that of `help_users` followed by the three grammar lines
/// `packages ...` and `python ...`, **as written** in the WP601 proposal (§ 4).
///
/// ```no_run
/// assert!(nos_north::commands::help_packages().contains("packages reload"));
/// ```
pub fn help_packages() -> String {
    format!(
        "{}Commandes J6 :\n{}\n",
        help_users(),
        [
            "nos-server [globals] packages list",
            "nos-server [globals] packages reload [--force]",
            "nos-server [globals] python state [--components]",
        ]
        .join("\n")
    )
}

/// Parses a line `packages ...` or `python ...` **without** the global options. Pure function.
/// Rules: WP601 proposal, § 4 (those of J1).
///
/// # Errors
///
/// `NorthError::Usage`: missing or unknown subcommand, unknown option (named without its value), repeated option, extra argument. No error
/// copies the value of an option.
///
/// ```no_run
/// use nos_north::commands::{parse_arguments_packages, PackageCommand};
///
/// # fn example() -> Result<(), nos_north::errors::NorthError> {
/// let args: Vec<String> = ["packages", "reload", "--force"].map(String::from).to_vec();
/// assert_eq!(
///     parse_arguments_packages(&args)?,
///     PackageCommand::ReloadPackages { force: true }
/// );
/// # Ok(()) }
/// ```
pub fn parse_arguments_packages(args: &[String]) -> Result<PackageCommand, NorthError> {
    let Some(command) = args.first().map(String::as_str) else {
        return Err(usage_packages("commande manquante (paquets ou python)"));
    };
    match (command, args.get(1).map(String::as_str)) {
        ("packages", Some("list")) if args.len() == 2 => Ok(PackageCommand::ListPackages),
        ("packages", Some("list")) => match args.get(2) {
            Some(option) if option.starts_with('-') => {
                Err(option_unknown_packages("packages list", option))
            }
            _ => Err(usage_packages(
                "argument inattendu pour la commande packages list",
            )),
        },
        ("packages", Some("reload")) => {
            let mut force = false;
            for option in args.iter().skip(2) {
                if option == "--force" {
                    if force {
                        return Err(usage_packages("l'option --force est donnée deux fois"));
                    }
                    force = true;
                } else {
                    return Err(option_unknown_packages("packages reload", option));
                }
            }
            Ok(PackageCommand::ReloadPackages { force })
        }
        ("python", Some("state")) => {
            let mut components = false;
            for option in args.iter().skip(2) {
                if option == "--components" {
                    if components {
                        return Err(usage_packages("l'option --components est donnée deux fois"));
                    }
                    components = true;
                } else {
                    return Err(option_unknown_packages("python etat", option));
                }
            }
            Ok(PackageCommand::PythonState { components })
        }
        ("packages", None) => Err(usage_packages("packages attend une sous-commande")),
        ("python", None) => Err(usage_packages("python attend une sous-commande")),
        ("packages", Some(sub)) => Err(usage_packages(&format!(
            "sous-commande inconnue « {sub} » pour packages"
        ))),
        ("python", Some(sub)) => Err(usage_packages(&format!(
            "sous-commande inconnue « {sub} » pour python"
        ))),
        (other, _) => Err(usage_packages(&format!("commande inconnue « {other} »"))),
    }
}

fn usage_packages(message: &str) -> NorthError {
    NorthError::Usage {
        message: message.to_owned(),
    }
}

fn option_unknown_packages(command: &str, option: &str) -> NorthError {
    NorthError::Usage {
        message: format!(
            "option inconnue « {} » pour la commande {command}",
            option_name(option)
        ),
    }
}

/// Maximum length (in characters) of a text coming from a package or a VM in a J6 output (name, class, error reason, warning,
/// last error detail): 200.
pub const OUTPUT_TEXT_LENGTH_MAX: usize = 200;

/// Runs the J6 commands; any other command is passed to `execute_users`. Exact outputs
/// and codes: WP601 proposal, § 4 and § 8. Results go to standard output;
/// errors and warnings go to the error output, prefixed `error : ` or `warning : `.
///
/// **Texts coming from a package or a VM**: each written text (name, version,
/// class, reason, warning, detail) is **sanitized at display**, whatever its
/// origin: any control character (including newline and escape) is replaced by
/// a space, and the text is truncated to [`OUTPUT_TEXT_LENGTH_MAX`] characters, `…` at the end if cut.
/// An output line thus remains a line: a package cannot fabricate a fake `component ...`
/// line, nor inject terminal control sequences. The **reasons** are also
/// bounded on the engine side (same rule): it is a double guard.
///
/// ```no_run
/// use nos_north::commands::{execute_packages, PackagesEngine};
///
/// # async fn example<M: PackagesEngine>(engine: &M) {
/// let args: Vec<String> = ["packages", "list"].map(String::from).to_vec();
/// let (mut entry, mut output, mut errors) = (std::io::stdin(), std::io::stdout(), std::io::stderr());
/// let code = execute_packages(&args, engine, &mut entry, &mut output, &mut errors).await;
/// std::process::exit(i32::from(code.value()));
/// # }
/// ```
pub async fn execute_packages<
    M: PackagesEngine,
    I: Read + ?Sized,
    S: Write + ?Sized,
    E: Write + ?Sized,
>(
    args: &[String],
    engine: &M,
    entry: &mut I,
    output: &mut S,
    errors: &mut E,
) -> ExitCode {
    let command_args = match separate_globals_j2(args) {
        Ok((_, remains)) => remains,
        Err(e) => {
            write_user_error(errors, &e);
            return e.exit_code();
        }
    };
    if matches!(
        command_args.first().map(String::as_str),
        Some("help" | "--help" | "-h")
    ) {
        let _ = output.write_all(help_packages().as_bytes());
        return ExitCode::Success;
    }
    if !matches!(
        command_args.first().map(String::as_str),
        Some("packages" | "python")
    ) {
        return execute_users(args, engine, entry, output, errors).await;
    }
    let command = match parse_arguments_packages(command_args) {
        Ok(command) => command,
        Err(e) => {
            write_user_error(errors, &e);
            return e.exit_code();
        }
    };
    let mut code_final = ExitCode::Success;
    let outcome: Result<String, NorthError> = async {
        match command {
            PackageCommand::ListPackages => {
                let mut packages = engine.list_packages().await?;
                packages.sort_by(|a, b| a.name.cmp(&b.name));
                let metadata = engine.packages_ned_metadata().await?;
                let mut text = format_package_list(&packages);
                for package in &packages {
                    if let Some(metadata) = metadata.get(&package.name) {
                        text.push_str(&format!(
                            "  NED metadata for {}: supported-ned-id={} template-loading-mode={}\n",
                            sanitize_text_j6(&package.name),
                            if metadata.supported_ned_ids.is_empty() {
                                "-".to_owned()
                            } else {
                                metadata
                                    .supported_ned_ids
                                    .iter()
                                    .map(|value| sanitize_text_j6(value))
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            },
                            sanitize_text_j6(&metadata.template_loading_mode)
                        ));
                    }
                }
                Ok(text)
            }
            PackageCommand::ReloadPackages { force } => {
                let report = engine.reload_packages(force).await?;
                if report.results.iter().any(|outcome| !outcome.ok) {
                    code_final = ExitCode::Packages;
                }
                Ok(format_reload_report(report, errors))
            }
            PackageCommand::PythonState { components } => {
                let mut vms = engine.vms_state().await?;
                vms.sort_by(|a, b| a.name.cmp(&b.name));
                Ok(format_vms_state(&vms, components))
            }
        }
    }
    .await;
    match outcome {
        Ok(text) => {
            if output.write_all(text.as_bytes()).is_err() {
                return ExitCode::Usage;
            }
            code_final
        }
        Err(e) => {
            write_user_error(errors, &e);
            e.exit_code()
        }
    }
}

fn sanitize_text_j6(text: &str) -> String {
    let mut cleaned = String::new();
    let mut cut = false;
    for (count, character) in text.chars().enumerate() {
        if count == OUTPUT_TEXT_LENGTH_MAX {
            cut = true;
            break;
        }
        cleaned.push(if character.is_control() {
            ' '
        } else {
            character
        });
    }
    if cut {
        cleaned.push('…');
    }
    cleaned
}

fn format_package_list(packages: &[PackageSummary]) -> String {
    let mut lines = Vec::new();
    for package in packages {
        let name = sanitize_text_j6(&package.name);
        let version = sanitize_text_j6(&package.version);
        lines.push(format!(
            "{name}  {version}  {}",
            if package.active { "actif" } else { "erreur" }
        ));
        for component in &package.components {
            let class_name = component
                .class_name
                .as_deref()
                .map(sanitize_text_j6)
                .unwrap_or_else(|| "-".to_owned());
            lines.push(format!(
                "  composant {}  {}  {}  {}",
                sanitize_text_j6(&component.name),
                sanitize_text_j6(&component.kind),
                class_name,
                sanitize_text_j6(&component.status)
            ));
        }
        if let Some(error) = &package.error {
            lines.push(format!("  error: {}", sanitize_text_j6(error)));
        }
        for warning in &package.warnings {
            lines.push(format!("  avertissement : {}", sanitize_text_j6(warning)));
        }
    }
    if lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", lines.join("\n"))
    }
}

fn format_reload_report<E: Write + ?Sized>(mut report: PackagesReport, errors: &mut E) -> String {
    report.results.sort_by(|a, b| a.name.cmp(&b.name));
    let mut lines = Vec::new();
    for outcome in report.results {
        lines.push(format!(
            "{} : {}",
            sanitize_text_j6(&outcome.name),
            outcome.ok
        ));
        if !outcome.ok
            && let Some(reason) = outcome.error
        {
            lines.push(format!("  error: {}", sanitize_text_j6(&reason)));
        }
    }
    lines.push(format!(
        "reload: {} added, {} removed, {} modified",
        report.added_items, report.removed_entries, report.modifies
    ));
    for warning in report.warnings {
        let _ = writeln!(errors, "avertissement : {}", sanitize_text_j6(&warning));
    }
    format!("{}\n", lines.join("\n"))
}

fn format_vms_state(vms: &[VmSummary], include_components: bool) -> String {
    let mut lines = Vec::new();
    for vm in vms {
        let packages = vm
            .packages
            .iter()
            .map(|package| sanitize_text_j6(package))
            .collect::<Vec<_>>()
            .join(",");
        lines.push(format!(
            "{}  {}  relances {}  paquets {}",
            sanitize_text_j6(&vm.name),
            sanitize_text_j6(&vm.status),
            vm.relaunches,
            packages
        ));
        if let Some(error) = &vm.last_error {
            lines.push(format!("  derniere error: {}", sanitize_text_j6(error)));
        }
        if include_components {
            for component in &vm.components {
                lines.push(format!(
                    "  composant {}/{}  {}",
                    sanitize_text_j6(&component.package),
                    sanitize_text_j6(&component.class_name),
                    sanitize_text_j6(&component.status)
                ));
            }
        }
    }
    if lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", lines.join("\n"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_data::diff::Difference;
    use nos_data::path::DataPath;
    use nos_store::engine::{CommitNumber, DeviceId, Timestamp};
    use nos_store::errors::StorageError;
    use nos_txn::errors::{EffectOnDevice, TxnError};
    use nos_txn::plan::PlanFingerprint;
    use nos_txn::tracked::{IdTransaction, TransactionState, UnfinishedTransaction};

    fn a(args: &[&str]) -> Vec<String> {
        args.iter().map(|s| (*s).to_owned()).collect()
    }

    fn assert_usage(res: Result<Command, NorthError>, expected: &str) {
        match res {
            Err(NorthError::Usage { message }) => {
                assert!(
                    message.contains(expected),
                    "attendu « {expected} » dans « {message} »"
                );
            }
            other => panic!("expected ErreurNord::Usage contenant « {expected} », got {other:?}"),
        }
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn test_format_timestamp() {
        assert_eq!(
            format_timestamp(Timestamp(1_700_000_000_000)),
            "2023-11-14T22:13:20Z"
        );
        assert_eq!(format_timestamp(Timestamp(0)), "1970-01-01T00:00:00Z");
        assert_eq!(
            format_timestamp(Timestamp(1_700_000_000_999)),
            "2023-11-14T22:13:20Z"
        );
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn test_is_commit_marker() {
        assert!(is_commit_marker(
            "transaction 0000000000000002 : échec (effet modifie)"
        ));
        assert!(is_commit_marker(
            "transaction 0000000000000002 : début (équipement r1, empreinte 0000000000000000000000000000000000000000000000000000000000000000)"
        ));
        assert!(is_commit_marker(
            "transaction 0000000000000002 : clôture (sync-from r1)"
        ));
        assert!(!is_commit_marker(
            "creer lo1\n\ntransaction 0000000000000003"
        ));
        assert!(!is_commit_marker("sync-from r1 : 14 created"));
        assert!(!is_commit_marker("autre message quelconque"));
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn test_history_line() {
        let id_r1 = DeviceId::new("r1").expect("valid id");
        let simple_summary = CommitSummary {
            number_value: CommitNumber(14),
            author: "alice".to_owned(),
            timestamp: Timestamp(1_700_000_000_000),
            message: "message court".to_owned(),
            devices: vec![id_r1.clone()],
        };
        assert_eq!(
            line_history(&simple_summary),
            "14  2023-11-14T22:13:20Z  alice  r1  message court"
        );

        let multiline_summary_without_success = CommitSummary {
            number_value: CommitNumber(15),
            author: "bob".to_owned(),
            timestamp: Timestamp(1_700_000_000_000),
            message: "ligne 1\nligne 2\nligne 3".to_owned(),
            devices: vec![],
        };
        assert_eq!(
            line_history(&multiline_summary_without_success),
            "15  2023-11-14T22:13:20Z  bob  -  ligne 1 (+2 ligne(s))"
        );

        let multiline_summary_success = CommitSummary {
            number_value: CommitNumber(16),
            author: "alice".to_owned(),
            timestamp: Timestamp(1_700_000_000_000),
            message: "creer lo1\n\ntransaction 0000000067a1c2d3".to_owned(),
            devices: vec![id_r1],
        };
        assert_eq!(
            line_history(&multiline_summary_success),
            "16  2023-11-14T22:13:20Z  alice  r1  creer lo1 [transaction 0000000067a1c2d3]"
        );
    }

    // exigence: NSO-DEVICE-CHECKSYNC-03
    #[test]
    fn test_transaction_line() {
        let t = UnfinishedTransaction {
            id: IdTransaction::from_value(0x67a1c2d3),
            device: DeviceId::new("r1").expect("valid id"),
            fingerprint: "0000000000000000000000000000000000000000000000000000000000000000"
                .parse()
                .expect("empreinte"),
            commit: CommitNumber(12),
            author: "alice".to_owned(),
            timestamp: Timestamp(1_700_000_000_000),
            state: TransactionState::UncertainFailure,
        };
        assert_eq!(
            line_transaction(&t),
            "0000000067a1c2d3  commit 12  uncertain effect  alice  2023-11-14T22:13:20Z"
        );
    }

    // exigence: NSO-DEVICE-COMPARE-02
    #[test]
    fn test_text_error_diff_and_device() {
        let id = DeviceId::new("r1").expect("valid id");
        let ctx = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .compile()
                .expect("ctx"),
        );

        // OutOfSync and VerificationFailed with diff
        let err_hs = NorthError::Transaction(Box::new(TxnError::OutOfSync {
            device: id.clone(),
            difference: Difference::empty(Arc::clone(&ctx)),
        }));
        let txt_hs = error_text(&err_hs, &[]);
        assert!(txt_hs.contains("out of sync"));
        assert!(txt_hs.contains("differs from the copy"));

        let err_verify = NorthError::Transaction(Box::new(TxnError::VerificationFailed {
            device: id.clone(),
            difference: Difference::empty(Arc::clone(&ctx)),
        }));
        let txt_verify = error_text(&err_verify, &[]);
        assert!(txt_verify.contains("verification failed"));
        assert!(txt_verify.contains("the re-read differs from the wanted config"));

        // DeviceFailure with step
        let conn_err = Box::new(nos_connect::errors::ConnectionError::Network {
            host: "127.0.0.1:830".to_owned(),
            message: "délai dépassé".to_owned(),
        });
        let err_dev = NorthError::Transaction(Box::new(TxnError::DeviceFailure {
            device: id,
            step: "commit".to_owned(),
            effect: EffectOnDevice::Uncertain,
            source: conn_err,
        }));
        let txt_device = error_text(&err_dev, &[]);
        assert!(txt_device.contains("commit"));
        assert!(txt_device.contains("check-sync"));
    }

    // exigence: NSO-DEVICE-CHECKSYNC-03
    #[test]
    fn test_text_error_unfinished_transaction() {
        let id = DeviceId::new("r1").expect("valid id");
        let id_tx = IdTransaction::from_value(0x67a1c2d3);
        let err = NorthError::Transaction(Box::new(TxnError::UnfinishedTransaction {
            device: id.clone(),
            transaction: id_tx,
            commit: CommitNumber(12),
        }));

        let t_open = UnfinishedTransaction {
            id: id_tx,
            device: id.clone(),
            fingerprint: "0000000000000000000000000000000000000000000000000000000000000000"
                .parse()
                .expect("emp"),
            commit: CommitNumber(12),
            author: "alice".to_owned(),
            timestamp: Timestamp(1_700_000_000_000),
            state: TransactionState::Opened,
        };
        let txt_open = error_text(&err, std::slice::from_ref(&t_open));
        assert!(txt_open.contains("crash"));
        assert!(txt_open.contains("sync-from"));
        assert!(txt_open.contains("acknowledge"));

        let mut t_uncertain = t_open.clone();
        t_uncertain.state = TransactionState::UncertainFailure;
        let txt_uncertain = error_text(&err, &[t_uncertain]);
        assert!(txt_uncertain.contains("uncertain effect"));

        let mut t_modified = t_open;
        t_modified.state = TransactionState::ModifiedFailure;
        let txt_modified = error_text(&err, &[t_modified]);
        assert!(txt_modified.contains("modified effect"));

        let txt_unknown = error_text(&err, &[]);
        assert!(txt_unknown.contains("état inconnu"));
    }

    #[test]
    fn add_with_ned_identity_uses_the_default_profile_when_omitted() {
        let args = [
            "device",
            "r1",
            "add",
            "--host",
            "router.example",
            "--host-fingerprint",
            "sha256-value",
            "--var-user",
            "USER",
            "--var-password",
            "PASSWORD",
            "--ned-id",
            "x-nc-1.0:x-nc-1.0",
        ]
        .map(str::to_owned)
        .to_vec();
        let parsed = parse_arguments(&args).expect("add with a NED identity parses");
        assert!(matches!(
            parsed,
            Command::AddWithNedId { profile, .. }
                if profile == NED_ID_DEFAULT_PROFILE
        ));
    }

    #[test]
    fn set_alias_accepts_a_ned_identity() {
        let args = ["device", "r1", "set", "--ned-id", "x-nc-1.0:x-nc-1.0"]
            .map(str::to_owned)
            .to_vec();
        assert!(matches!(
            parse_arguments_j2(&args).expect("set alias parses"),
            CommandJ2::ModifyDeviceWithNedId { ned_id, .. }
                if ned_id == "x-nc-1.0:x-nc-1.0"
        ));
    }

    // exigence: NSO-CLI-COMMANDE-14
    #[test]
    fn test_text_error_usage() {
        let e = NorthError::Usage {
            message: "commande inconnue « bidule »".to_owned(),
        };
        let txt = error_text(&e, &[]);
        assert!(txt.contains("bidule"));
        assert!(txt.ends_with("see: nos-server help"));
    }

    // exigence: NSO-CLI-CONFIG-03
    #[test]
    fn test_split_set() {
        assert_eq!(
            split_set("/ex-conf:conf/description=nouvelle").expect("valid"),
            ("/ex-conf:conf/description", "nouvelle")
        );
        assert_eq!(
            split_set("/ex-conf:conf/interface[nom='eth0=test']/mtu=1500").expect("valid"),
            ("/ex-conf:conf/interface[nom='eth0=test']/mtu", "1500")
        );
        assert_eq!(
            split_set(r#"/ex-conf:conf/interface[nom="a=b"]/description=val=1"#).expect("valid"),
            (r#"/ex-conf:conf/interface[nom="a=b"]/description"#, "val=1")
        );
        assert_eq!(
            split_set("/ex-conf:conf/description=").expect("valid"),
            ("/ex-conf:conf/description", "")
        );
        match split_set("/ex-conf:conf/description") {
            Err(NorthError::Usage { message }) => {
                assert!(message.contains("ne contient pas de signe « = »"));
            }
            other => panic!("expected ErreurNord::Usage, got {other:?}"),
        }
    }

    // exigence: NSO-CLI-COMMANDE-14
    #[test]
    fn test_parse_arguments_globals() {
        let a = |args: &[&str]| -> Vec<String> { args.iter().map(|s| (*s).to_owned()).collect() };
        let args = a(&["--data", "mon-dossier", "help"]);
        let (glob, remains) = separate_globals(&args).expect("valid globals");
        assert_eq!(
            glob.data.as_deref(),
            Some(std::path::Path::new("mon-dossier"))
        );
        assert_eq!(remains, ["help"]);

        let args_duplicate = a(&["--data", "d1", "--data", "d2", "help"]);
        match separate_globals(&args_duplicate) {
            Err(NorthError::Usage { message }) => assert!(message.contains("donnée deux fois")),
            other => panic!("expected duplicate error, got {other:?}"),
        }

        let args_missing = a(&["--data"]);
        match separate_globals(&args_missing) {
            Err(NorthError::Usage { message }) => assert!(message.contains("attend une valeur")),
            other => panic!("expected error value missing, got {other:?}"),
        }
    }

    // exigence: NSO-CLI-COMMANDE-14
    #[test]
    fn test_parse_command_arguments() {
        let a = |args: &[&str]| -> Vec<String> { args.iter().map(|s| (*s).to_owned()).collect() };

        assert_eq!(parse_arguments(&a(&["help"])).expect("aide"), Command::Help);
        assert_eq!(
            parse_arguments(&a(&["--help"])).expect("help"),
            Command::Help
        );
        assert_eq!(parse_arguments(&a(&["-h"])).expect("-h"), Command::Help);
        assert_eq!(
            parse_arguments(&a(&["devices"])).expect("equipements"),
            Command::Devices
        );
        assert_eq!(
            parse_arguments(&a(&["device", "list"])).expect("equipement lister"),
            Command::Devices
        );

        let c_sync = parse_arguments(&a(&["device", "r1", "sync-from"])).expect("sync-from");
        assert!(matches!(c_sync, Command::SyncFrom { .. }));

        let c_check = parse_arguments(&a(&["device", "r1", "check-sync"])).expect("check-sync");
        assert!(matches!(c_check, Command::CheckSync { .. }));

        let c_cmp =
            parse_arguments(&a(&["device", "r1", "compare-config"])).expect("compare-config");
        assert!(matches!(c_cmp, Command::CompareConfig { .. }));

        let c_show = parse_arguments(&a(&["device", "r1", "show-config"])).expect("show-config");
        assert!(matches!(c_show, Command::ShowConfig { path: None, .. }));

        let c_plan = parse_arguments(&a(&[
            "device",
            "r1",
            "plan",
            "--set",
            "/ex-conf:conf/description=nouvelle",
        ]))
        .expect("plan");
        assert!(matches!(c_plan, Command::Plan { .. }));

        assert_usage(
            parse_arguments(&a(&["device", "r1", "plan"])),
            "at least one change",
        );

        let c_acq = parse_arguments(&a(&["device", "r1", "acknowledge"])).expect("acknowledge");
        assert!(matches!(c_acq, Command::Acknowledge { confirm: false, .. }));

        assert_usage(
            parse_arguments(&a(&["device", "r1", "acknowledge", "--confirm"])),
            "--reason",
        );

        let c_history = parse_arguments(&a(&["history"])).expect("historique");
        assert!(matches!(c_history, Command::History { .. }));

        let c_h_number = parse_arguments(&a(&["history", "14"])).expect("historique 14");
        assert!(matches!(
            c_h_number,
            Command::CommitHistory {
                number_value: CommitNumber(14),
                ..
            }
        ));

        assert_usage(
            parse_arguments(&a(&["history", "14", "--limit", "5"])),
            "--limit",
        );
        assert_usage(
            parse_arguments(&a(&["bidule"])),
            "commande inconnue « bidule »",
        );
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn test_format_debug_commands_and_modifications() {
        let cur_path = DataPath::parse("/ex-conf:conf/description").expect("path");
        let m1 = Modification::Define {
            path: cur_path.clone(),
            value: "secret_value".to_owned(),
        };
        let m2 = Modification::Delete { path: cur_path };
        let m3 = Modification::File(PathBuf::from("edition.xml"));
        let dbg1 = format!("{m1:?}");
        assert!(!dbg1.contains("secret_value"));
        assert!(dbg1.contains("***"));
        assert!(format!("{m2:?}").contains("Supprimer"));
        assert!(format!("{m3:?}").contains("edition.xml"));

        let id = DeviceId::new("r1").expect("id");
        let cmds = vec![
            Command::Help,
            Command::Devices,
            Command::Add {
                id: id.clone(),
                host: "1.2.3.4".to_owned(),
                port: Some(830),
                profile: "p".to_owned(),
                fingerprint_host: "sha".to_owned(),
                var_user: "SECRET_U".to_owned(),
                var_password: "SECRET_P".to_owned(),
            },
            Command::Remove { id: id.clone() },
            Command::LoadModels { id: id.clone() },
            Command::SyncFrom { id: id.clone() },
            Command::CheckSync { id: id.clone() },
            Command::Acknowledge {
                id: id.clone(),
                reason: Some("raison_secrete".to_owned()),
                confirm: true,
                author: Some("auteur_secret".to_owned()),
            },
            Command::CompareConfig { id: id.clone() },
            Command::ShowConfig {
                id: id.clone(),
                path: None,
            },
            Command::Plan {
                id: id.clone(),
                modifications: vec![m1.clone()],
                format: OutputFormat::Text,
            },
            Command::Apply {
                id: id.clone(),
                modifications: vec![m1],
                fingerprint: None,
                message: Some("message_secret".to_owned()),
                author: Some("auteur_secret".to_owned()),
            },
            Command::History {
                device: Some(id.clone()),
                limit: Some(5),
                markers: true,
            },
            Command::CommitHistory {
                number_value: CommitNumber(1),
                device: Some(id),
            },
        ];
        for c in cmds {
            let s = format!("{c:?}");
            assert!(!s.contains("secret_value"), "secret in debug : {s}");
            assert!(!s.contains("SECRET_U"), "user variable name in debug : {s}");
            assert!(
                !s.contains("SECRET_P"),
                "password variable name in debug : {s}"
            );
            assert!(!s.contains("raison_secrete"), "reason in debug : {s}");
            assert!(!s.contains("message_secret"), "message in debug : {s}");
            assert!(!s.contains("auteur_secret"), "author in debug : {s}");
            if let Command::Plan { .. } | Command::Apply { .. } = c {
                assert!(s.contains("***"), "masquage attendu dans {s}");
            }
        }
    }

    // exigence: NSO-CLI-COMMANDE-14
    #[test]
    fn test_codes_and_formats() {
        assert_eq!(u8::from(ExitCode::Success), 0);
        assert_eq!(u8::from(ExitCode::Drift), 1);
        assert_eq!(u8::from(ExitCode::Usage), 2);
        assert_eq!(u8::from(ExitCode::Device), 3);
        assert_eq!(u8::from(ExitCode::VerificationFailed), 4);
        assert_eq!(u8::from(ExitCode::ExpiredPlan), 5);
        assert_eq!(u8::from(ExitCode::Storage), 6);
        assert_eq!(u8::from(ExitCode::ValidationDenied), 7);
        assert_eq!(u8::from(ExitCode::Models), 8);
        assert_eq!(u8::from(ExitCode::UnknownDevice), 9);
        assert_eq!(u8::from(ExitCode::UnknownEffect), 10);
        assert_ne!(OutputFormat::Text, OutputFormat::Xml);
        assert_eq!(
            GlobalOptions::default(),
            GlobalOptions {
                config: None,
                data: None,
                cache_schemas: None,
                profiles: None,
            }
        );
    }

    // exigence: NSO-CLI-COMMANDE-14
    #[test]
    fn test_help_and_separate_globals() {
        let text = help();
        assert!(text.contains("nos-server"));
        assert!(text.contains("device"));
        assert!(text.contains("--set"));

        let a = |args: &[&str]| -> Vec<String> { args.iter().map(|s| (*s).to_owned()).collect() };
        let binding = a(&[
            "--config",
            "cfg.yaml",
            "--schema-cache",
            "cache",
            "--profiles",
            "prof",
            "help",
        ]);
        let (glob, remains) = separate_globals(&binding).expect("globales");
        assert_eq!(
            glob.config.as_deref(),
            Some(std::path::Path::new("cfg.yaml"))
        );
        assert_eq!(
            glob.cache_schemas.as_deref(),
            Some(std::path::Path::new("cache"))
        );
        assert_eq!(glob.profiles.as_deref(), Some(std::path::Path::new("prof")));
        assert_eq!(remains, ["help"]);

        assert_usage(
            separate_globals(&a(&["--config"])).map(|_| Command::Help),
            "attend une valeur",
        );
        assert_usage(
            separate_globals(&a(&["--schema-cache"])).map(|_| Command::Help),
            "attend une valeur",
        );
        assert_usage(
            separate_globals(&a(&["--profiles"])).map(|_| Command::Help),
            "attend une valeur",
        );
        assert_usage(
            separate_globals(&a(&["--config", "c1", "--config", "c2", "help"]))
                .map(|_| Command::Help),
            "donnée deux fois",
        );
        assert_usage(
            separate_globals(&a(&[
                "--schema-cache",
                "c1",
                "--schema-cache",
                "c2",
                "help",
            ]))
            .map(|_| Command::Help),
            "donnée deux fois",
        );
        assert_usage(
            separate_globals(&a(&["--profiles", "p1", "--profiles", "p2", "help"]))
                .map(|_| Command::Help),
            "donnée deux fois",
        );
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn test_parse_arguments_errors_add() {
        let a = |args: &[&str]| -> Vec<String> { args.iter().map(|s| (*s).to_owned()).collect() };
        assert_usage(
            parse_arguments(&a(&[
                "device",
                "r1",
                "add",
                "--profile",
                "p",
                "--host-fingerprint",
                "s",
                "--var-user",
                "U",
                "--var-password",
                "P",
            ])),
            "obligatoire --host",
        );
        assert_usage(
            parse_arguments(&a(&[
                "device",
                "r1",
                "add",
                "--host",
                "h",
                "--host-fingerprint",
                "s",
                "--var-user",
                "U",
                "--var-password",
                "P",
            ])),
            "obligatoire --profile",
        );
        assert_usage(
            parse_arguments(&a(&[
                "device",
                "r1",
                "add",
                "--host",
                "h",
                "--profile",
                "p",
                "--var-user",
                "U",
                "--var-password",
                "P",
            ])),
            "obligatoire --host-fingerprint",
        );
        assert_usage(
            parse_arguments(&a(&[
                "device",
                "r1",
                "add",
                "--host",
                "h",
                "--profile",
                "p",
                "--host-fingerprint",
                "s",
                "--var-password",
                "P",
            ])),
            "obligatoire --var-user",
        );
        assert_usage(
            parse_arguments(&a(&[
                "device",
                "r1",
                "add",
                "--host",
                "h",
                "--profile",
                "p",
                "--host-fingerprint",
                "s",
                "--var-user",
                "U",
            ])),
            "obligatoire --var-password",
        );
        assert_usage(
            parse_arguments(&a(&[
                "device",
                "r1",
                "add",
                "--host",
                "h",
                "--port",
                "0",
                "--profile",
                "p",
                "--host-fingerprint",
                "s",
                "--var-user",
                "U",
                "--var-password",
                "P",
            ])),
            "attend un entier de 1 à 65535",
        );
        assert_usage(
            parse_arguments(&a(&[
                "device",
                "r1",
                "add",
                "--host",
                "h",
                "--port",
                "abc",
                "--profile",
                "p",
                "--host-fingerprint",
                "s",
                "--var-user",
                "U",
                "--var-password",
                "P",
            ])),
            "attend un entier de 1 à 65535",
        );
        assert_usage(
            parse_arguments(&a(&["device", "r1", "add", "--host", "h", "--port"])),
            "attend une valeur",
        );
        assert_usage(
            parse_arguments(&a(&["device", "r1", "add", "--unknown"])),
            "option inconnue « --unknown »",
        );
        assert_usage(
            parse_arguments(&a(&["device", "r1", "add", "inattendu"])),
            "argument inattendu",
        );
        assert_usage(
            parse_arguments(&a(&["device", "r1", "add", "--host"])),
            "attend une valeur",
        );
        assert_usage(
            parse_arguments(&a(&["device", "r1", "add", "--profile"])),
            "attend une valeur",
        );

        let base = &[
            "device",
            "r1",
            "add",
            "--host",
            "h",
            "--profile",
            "p",
            "--host-fingerprint",
            "s",
            "--var-user",
            "U",
            "--var-password",
            "P",
        ];
        let with = |extra: &[&str]| -> Vec<String> {
            let mut v = a(base);
            v.extend(a(extra));
            v
        };
        assert_usage(
            parse_arguments(&with(&["--host", "h2"])),
            "donnée deux fois",
        );
        assert_usage(
            parse_arguments(&with(&["--profile", "p2"])),
            "donnée deux fois",
        );
        assert_usage(
            parse_arguments(&with(&["--host-fingerprint", "s2"])),
            "donnée deux fois",
        );
        assert_usage(
            parse_arguments(&with(&["--var-user", "U2"])),
            "donnée deux fois",
        );
        assert_usage(
            parse_arguments(&with(&["--var-password", "P2"])),
            "donnée deux fois",
        );
        assert_usage(
            parse_arguments(&with(&["--port", "830", "--port", "831"])),
            "donnée deux fois",
        );
    }

    // exigence: NSO-CLI-COMMANDE-14
    #[test]
    fn test_parse_arguments_errors_other_commands() {
        let a = |args: &[&str]| -> Vec<String> { args.iter().map(|s| (*s).to_owned()).collect() };
        assert_usage(parse_arguments(&a(&["device"])), "argument <id>");
        assert_usage(
            parse_arguments(&a(&["device", "r1"])),
            "sous-commande manquante",
        );

        assert_usage(
            parse_arguments(&a(&["device", "r1", "remove", "--extra"])),
            "option inconnue « --extra »",
        );
        assert_usage(
            parse_arguments(&a(&["device", "r1", "remove", "extra"])),
            "argument inattendu",
        );
        assert_usage(
            parse_arguments(&a(&["device", "r1", "load-models", "--extra"])),
            "option inconnue « --extra »",
        );
        assert_usage(
            parse_arguments(&a(&["device", "r1", "load-models", "extra"])),
            "argument inattendu",
        );
        assert_usage(
            parse_arguments(&a(&["device", "r1", "sync-from", "--extra"])),
            "option inconnue « --extra »",
        );
        assert_usage(
            parse_arguments(&a(&["device", "r1", "sync-from", "extra"])),
            "argument inattendu",
        );
        assert_usage(
            parse_arguments(&a(&["device", "r1", "check-sync", "--extra"])),
            "option inconnue « --extra »",
        );
        assert_usage(
            parse_arguments(&a(&["device", "r1", "check-sync", "extra"])),
            "argument inattendu",
        );
        assert_usage(
            parse_arguments(&a(&["device", "r1", "compare-config", "--extra"])),
            "option inconnue « --extra »",
        );
        assert_usage(
            parse_arguments(&a(&["device", "r1", "compare-config", "extra"])),
            "argument inattendu",
        );

        assert_usage(
            parse_arguments(&a(&["device", "r1", "show-config", "--extra"])),
            "option inconnue « --extra »",
        );
        assert_usage(
            parse_arguments(&a(&["device", "r1", "show-config", "/mod:c1", "/mod:c2"])),
            "argument inattendu",
        );
        assert_usage(
            parse_arguments(&a(&["device", "r1", "show-config", "chemin invalide"])),
            "chemin invalide",
        );

        assert_usage(
            parse_arguments(&a(&["device", "r1", "acknowledge", "--reason"])),
            "attend une valeur",
        );
        assert_usage(
            parse_arguments(&a(&[
                "device",
                "r1",
                "acknowledge",
                "--reason",
                "r1",
                "--reason",
                "r2",
            ])),
            "donnée deux fois",
        );
        assert_usage(
            parse_arguments(&a(&[
                "device",
                "r1",
                "acknowledge",
                "--confirm",
                "--confirm",
            ])),
            "donnée deux fois",
        );
        assert_usage(
            parse_arguments(&a(&["device", "r1", "acknowledge", "--author"])),
            "attend une valeur",
        );
        assert_usage(
            parse_arguments(&a(&[
                "device",
                "r1",
                "acknowledge",
                "--author",
                "a1",
                "--author",
                "a2",
            ])),
            "donnée deux fois",
        );
        assert_usage(
            parse_arguments(&a(&["device", "r1", "acknowledge", "--unknown"])),
            "option inconnue « --unknown »",
        );
        assert_usage(
            parse_arguments(&a(&["device", "r1", "acknowledge", "inattendu"])),
            "argument inattendu",
        );

        assert_usage(
            parse_arguments(&a(&["device", "r1", "plan", "--format"])),
            "attend une valeur",
        );
        assert_usage(
            parse_arguments(&a(&["device", "r1", "plan", "--format", "invalide"])),
            "doit être texte ou xml",
        );
        assert_usage(
            parse_arguments(&a(&[
                "device", "r1", "plan", "--format", "text", "--format", "xml",
            ])),
            "donnée deux fois",
        );
        assert_usage(
            parse_arguments(&a(&["device", "r1", "plan", "--set"])),
            "attend une valeur",
        );
        assert_usage(
            parse_arguments(&a(&["device", "r1", "plan", "--delete"])),
            "attend une valeur",
        );
        assert_usage(
            parse_arguments(&a(&["device", "r1", "plan", "--file"])),
            "attend une valeur",
        );
        assert_usage(
            parse_arguments(&a(&["device", "r1", "plan", "--unknown"])),
            "option inconnue « --unknown »",
        );
        assert_usage(
            parse_arguments(&a(&["device", "r1", "plan", "inattendu"])),
            "argument inattendu",
        );

        assert_usage(
            parse_arguments(&a(&["device", "r1", "apply"])),
            "at least one change",
        );
        assert_usage(
            parse_arguments(&a(&[
                "device",
                "r1",
                "apply",
                "--set",
                "/mod:c=1",
                "--fingerprint",
            ])),
            "attend une valeur",
        );
        match parse_arguments(&a(&[
            "device",
            "r1",
            "apply",
            "--set",
            "/mod:c=1",
            "--fingerprint",
            "abc",
        ])) {
            Err(NorthError::Transaction(e)) => match *e {
                TxnError::InvalidFingerprint { .. } => {}
                other => panic!("expected EmpreinteInvalide, got {other:?}"),
            },
            other => panic!("expected ErreurNord::Transaction, got {other:?}"),
        }
        assert_usage(
            parse_arguments(&a(&[
                "device",
                "r1",
                "apply",
                "--set",
                "/mod:c=1",
                "--message",
            ])),
            "attend une valeur",
        );
        assert_usage(
            parse_arguments(&a(&[
                "device", "r1", "apply", "--set", "/mod:c=1", "--author",
            ])),
            "attend une valeur",
        );
        assert_usage(
            parse_arguments(&a(&[
                "device",
                "r1",
                "apply",
                "--set",
                "/mod:c=1",
                "--unknown",
            ])),
            "option inconnue « --unknown »",
        );
        assert_usage(
            parse_arguments(&a(&[
                "device",
                "r1",
                "apply",
                "--set",
                "/mod:c=1",
                "inattendu",
            ])),
            "argument inattendu",
        );

        assert_usage(
            parse_arguments(&a(&["history", "--device"])),
            "attend une valeur",
        );
        assert_usage(
            parse_arguments(&a(&["history", "--device", "r1", "--device", "r2"])),
            "donnée deux fois",
        );
        assert_usage(
            parse_arguments(&a(&["history", "--limit"])),
            "attend une valeur",
        );
        assert_usage(
            parse_arguments(&a(&["history", "--limit", "0"])),
            "positif (≥ 1)",
        );
        assert_usage(
            parse_arguments(&a(&["history", "--limit", "abc"])),
            "positif (≥ 1)",
        );
        assert_usage(
            parse_arguments(&a(&["history", "--limit", "5", "--limit", "6"])),
            "donnée deux fois",
        );
        assert_usage(
            parse_arguments(&a(&["history", "--markers", "--markers"])),
            "donnée deux fois",
        );
        assert_usage(
            parse_arguments(&a(&["history", "--unknown"])),
            "option inconnue « --unknown »",
        );
        assert_usage(parse_arguments(&a(&["history", "0"])), "positif (≥ 1)");
        assert_usage(parse_arguments(&a(&["history", "abc"])), "positif (≥ 1)");
        assert_usage(
            parse_arguments(&a(&["history", "1", "2"])),
            "argument inattendu",
        );

        assert_usage(
            parse_arguments(&a(&["help", "--data", "d"])),
            "argument inattendu",
        );
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn test_variant_error_exit_code_via_failure() {
        use nos_data::errors::{DataError, ValidationReport};
        use nos_devices::errors::DeviceError;

        let id = DeviceId::new("r1").expect("valid id");
        let id_tx = IdTransaction::from_value(1);
        let fp = "0000000000000000000000000000000000000000000000000000000000000000"
            .parse::<PlanFingerprint>()
            .expect("emp");
        let ctx = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .compile()
                .expect("ctx"),
        );

        let verify = |err_txn: TxnError, expected: ExitCode| {
            let mut buf = Vec::new();
            let code = failure(&mut buf, NorthError::Transaction(Box::new(err_txn)));
            assert_eq!(code, expected);
            assert!(!buf.is_empty());
        };

        // 1. ValidationRefusee -> 7
        verify(
            TxnError::ValidationDenied(ValidationReport { errors: Vec::new() }),
            ExitCode::ValidationDenied,
        );
        // 2. Data -> 7
        verify(
            TxnError::Data(DataError::ImmutableKey {
                path: DataPath::root(),
            }),
            ExitCode::ValidationDenied,
        );
        // 3. EmpreinteDifferente -> 5
        verify(
            TxnError::DifferentFingerprint {
                expected_value: fp,
                computed: fp,
            },
            ExitCode::ExpiredPlan,
        );
        // 4. PlanPerime -> 5
        verify(
            TxnError::ExpiredPlan {
                device: id.clone(),
                base: CommitNumber(1),
                present: Some(CommitNumber(2)),
            },
            ExitCode::ExpiredPlan,
        );
        // 5. TransactionInachevee -> 5
        verify(
            TxnError::UnfinishedTransaction {
                device: id.clone(),
                transaction: id_tx,
                commit: CommitNumber(10),
            },
            ExitCode::ExpiredPlan,
        );
        // 6. VerificationEchouee -> 4
        verify(
            TxnError::VerificationFailed {
                device: id.clone(),
                difference: Difference::empty(Arc::clone(&ctx)),
            },
            ExitCode::VerificationFailed,
        );
        // 7. ApplicationNonVerifiee -> 4
        verify(
            TxnError::UnverifiedApplication {
                device: id.clone(),
                source: Box::new(DeviceError::UnknownCapabilities { device: id.clone() }),
            },
            ExitCode::VerificationFailed,
        );
        // 8. HorsSynchro -> 1
        verify(
            TxnError::OutOfSync {
                device: id.clone(),
                difference: Difference::empty(Arc::clone(&ctx)),
            },
            ExitCode::Drift,
        );
        // 9. DeviceFailure Unchanged -> 3
        let conn_err = Box::new(nos_connect::errors::ConnectionError::Network {
            host: "127.0.0.1:830".to_owned(),
            message: "panne".to_owned(),
        });
        verify(
            TxnError::DeviceFailure {
                device: id.clone(),
                step: "commit".to_owned(),
                effect: EffectOnDevice::Unchanged,
                source: conn_err.clone(),
            },
            ExitCode::Device,
        );
        // 10. DeviceFailure Uncertain -> 10
        verify(
            TxnError::DeviceFailure {
                device: id.clone(),
                step: "commit".to_owned(),
                effect: EffectOnDevice::Uncertain,
                source: conn_err.clone(),
            },
            ExitCode::UnknownEffect,
        );
        // 11. DeviceFailure Modified -> 4
        verify(
            TxnError::DeviceFailure {
                device: id.clone(),
                step: "commit".to_owned(),
                effect: EffectOnDevice::Modified,
                source: conn_err,
            },
            ExitCode::VerificationFailed,
        );
        // 12. Device -> 3
        verify(
            TxnError::Device(Box::new(DeviceError::UnknownCapabilities {
                device: id.clone(),
            })),
            ExitCode::Device,
        );
        // 13. Storage -> 6
        verify(
            TxnError::Storage(StorageError::BaseObsolete {
                device: id.clone(),
                expected_value: Some(CommitNumber(1)),
                present: Some(CommitNumber(2)),
            }),
            ExitCode::Storage,
        );
        // 14. CopieNonEnregistree -> 6
        verify(
            TxnError::UnrecordedCopy {
                device: id.clone(),
                base: CommitNumber(1),
                source: Box::new(StorageError::BaseObsolete {
                    device: id.clone(),
                    expected_value: Some(CommitNumber(1)),
                    present: Some(CommitNumber(2)),
                }),
            },
            ExitCode::Storage,
        );
        // 15. EquipementInconnu -> 9
        verify(
            TxnError::UnknownDevice { device: id.clone() },
            ExitCode::UnknownDevice,
        );
        // 16. EquipementNonSynchronise -> 9
        verify(
            TxnError::DeviceNotSynchronized { device: id.clone() },
            ExitCode::UnknownDevice,
        );
        // 17. EquipementDifferent -> 2
        verify(
            TxnError::DifferentDevice {
                plan: id.clone(),
                provided: DeviceId::new("r2").expect("id"),
            },
            ExitCode::Usage,
        );
        // EmpreinteInvalide -> 2
        verify(
            TxnError::InvalidFingerprint {
                text: "abc".to_owned(),
                reason: "trop court".to_owned(),
            },
            ExitCode::Usage,
        );
        // IdentifiantInvalide -> 2
        verify(
            TxnError::InvalidIdentifier {
                text: "bad id".to_owned(),
                reason: "invalide".to_owned(),
            },
            ExitCode::Usage,
        );
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn test_security_arguments_option_two_positions() {
        let res1 = parse_arguments(&a(&["device", "r1", "--password=secret_interdit"]));
        match res1 {
            Err(NorthError::Usage { message }) => {
                assert!(
                    message.contains("commande inconnue « --password »"),
                    "{message}"
                );
                assert!(
                    !message.contains("secret_interdit"),
                    "secret leaked : {message}"
                );
            }
            other => panic!("expected ErreurNord::Usage, got {other:?}"),
        }

        let res2 = parse_arguments(&a(&["--password=secret_interdit", "devices"]));
        match res2 {
            Err(NorthError::Usage { message }) => {
                assert!(
                    message.contains("commande inconnue « --password »"),
                    "{message}"
                );
                assert!(
                    !message.contains("secret_interdit"),
                    "secret leaked : {message}"
                );
            }
            other => panic!("expected ErreurNord::Usage, got {other:?}"),
        }
    }

    // exigence: NSO-CLI-COMMANDE-14
    #[test]
    fn test_text_error_unknown_commit_without_help() {
        let e = NorthError::Usage {
            message: "commit 99999 inconnu".to_owned(),
        };
        let txt = error_text(&e, &[]);
        assert_eq!(txt, "commit 99999 inconnu");
        assert!(!txt.contains("see: nos-server help"));
    }

    // exigence: NSO-CLI-COMMANDE-14
    #[tokio::test]
    async fn test_execute_dyn_write() {
        let ctx = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .compile()
                .expect("ctx"),
        );
        let engine = TestEngine::new(ctx);
        let mut output: Box<dyn std::io::Write> = Box::new(Vec::new());
        let mut errors: Box<dyn std::io::Write> = Box::new(Vec::new());
        let code = execute(&a(&["help"]), &engine, output.as_mut(), errors.as_mut()).await;
        assert_eq!(code, ExitCode::Success);
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn test_format_commit_detail() {
        let id = DeviceId::new("r1").expect("id");
        let ctx = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .compile()
                .expect("ctx"),
        );
        let tree = DataTree::new(ctx);
        let detail = DetailCommit {
            summary: CommitSummary {
                number_value: CommitNumber(14),
                author: "alice".to_owned(),
                timestamp: Timestamp(1_700_000_000_000),
                message: "ligne1\n\nligne2".to_owned(),
                devices: vec![id.clone()],
            },
            changes: vec![
                RecordedChange::Record {
                    device: id.clone(),
                    record: Some(b"fiche".to_vec()),
                },
                RecordedChange::Record {
                    device: id.clone(),
                    record: None,
                },
            ],
        };
        let s1 = format_commit_detail(&detail, Some(&id), Some(Some(&tree)));
        assert!(s1.contains("fiche enregistrée"));
        assert!(s1.contains("fiche retirée"));
        assert!(s1.contains("configuration de r1"));

        let s2 = format_commit_detail(&detail, None, None);
        assert!(s2.contains("commit 14"));
    }

    // exigence: NSO-CLI-CONFIG-03
    #[test]
    fn test_build_edition_missing_value_refused() {
        let ctx = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .compile()
                .expect("ctx"),
        );
        let cur_path = DataPath::parse("/inconnu:feuille").expect("chemin");
        let mods = vec![Modification::Define {
            path: cur_path,
            value: "123".to_owned(),
        }];
        let res = build_edition(&ctx, &mods);
        assert!(matches!(res, Err(NorthError::Data(_))));
    }

    #[derive(Default)]
    struct TestStateEngine {
        transactions_to_resolve_res: Option<Result<Vec<UnfinishedTransaction>, NorthError>>,
        close_transactions_res: Option<Result<Vec<CommitNumber>, NorthError>>,
        close_transactions_calls: Vec<(DeviceId, String, String)>,
        sync_from_result: Option<Result<SyncReport, NorthError>>,
        compute_plan_result: Option<Result<Plan, NorthError>>,
        apply_plan_result: Option<Result<ApplicationReport, NorthError>>,
        apply_plan_calls: Vec<(Option<PlanFingerprint>, String, String)>,
    }

    struct TestEngine {
        ctx: Arc<YangContext>,
        state: std::sync::Mutex<TestStateEngine>,
    }

    impl TestEngine {
        fn new(ctx: Arc<YangContext>) -> Self {
            Self {
                ctx,
                state: std::sync::Mutex::new(TestStateEngine::default()),
            }
        }
    }

    impl Engine for TestEngine {
        fn author_by_default(&self) -> String {
            "testeur".to_owned()
        }
        async fn list_devices(&self) -> Result<Vec<Device>, NorthError> {
            let eq = Device::new(
                "r1",
                "127.0.0.1",
                "nokia-sros",
                nos_devices::inventory::CredentialsSource::Environment {
                    user: "U".to_owned(),
                    password: "P".to_owned(),
                },
                "sha",
            )
            .expect("eq");
            Ok(vec![eq])
        }
        async fn add_device(
            &self,
            _dev: Device,
            _author: &str,
        ) -> Result<CommitNumber, NorthError> {
            Ok(CommitNumber(1))
        }
        async fn remove_device(
            &self,
            _id: &DeviceId,
            _author: &str,
        ) -> Result<CommitNumber, NorthError> {
            Ok(CommitNumber(2))
        }
        async fn load_models(
            &self,
            _id: &DeviceId,
            _author: &str,
        ) -> Result<Arc<YangContext>, NorthError> {
            Ok(Arc::clone(&self.ctx))
        }
        async fn models(&self, _id: &DeviceId) -> Result<Arc<YangContext>, NorthError> {
            Ok(Arc::clone(&self.ctx))
        }
        async fn sync_from(&self, _id: &DeviceId, _author: &str) -> Result<SyncReport, NorthError> {
            let mut st = self.state.lock().expect("lock");
            if let Some(res) = st.sync_from_result.take() {
                res
            } else {
                Ok(SyncReport {
                    version: Some(CommitNumber(3)),
                    unchanged: true,
                    size: 10,
                    changes: nos_data::diff::DiffSummary::default(),
                    capabilities: Vec::new(),
                    duration: std::time::Duration::ZERO,
                })
            }
        }
        async fn close_transactions(
            &self,
            id: &DeviceId,
            author: &str,
            reason: &str,
        ) -> Result<Vec<CommitNumber>, NorthError> {
            let mut st = self.state.lock().expect("lock");
            st.close_transactions_calls
                .push((id.clone(), author.to_owned(), reason.to_owned()));
            if let Some(res) = st.close_transactions_res.take() {
                res
            } else {
                Ok(vec![CommitNumber(4)])
            }
        }
        async fn transactions_to_resolve(
            &self,
            _id: &DeviceId,
        ) -> Result<Vec<UnfinishedTransaction>, NorthError> {
            let mut st = self.state.lock().expect("lock");
            if let Some(res) = st.transactions_to_resolve_res.take() {
                res
            } else {
                Ok(Vec::new())
            }
        }
        async fn verify_drifts(&self, _id: &DeviceId) -> Result<DriftReport, NorthError> {
            Ok(DriftReport {
                state: SyncState::NeverSynced,
                difference: Difference::empty(Arc::clone(&self.ctx)),
                version_reference: None,
            })
        }
        async fn read_config(
            &self,
            _id: &DeviceId,
            _v: Option<CommitNumber>,
        ) -> Result<Option<DataTree>, NorthError> {
            Ok(Some(DataTree::new(Arc::clone(&self.ctx))))
        }
        async fn compute_plan(
            &self,
            _id: &DeviceId,
            _c: ModificationTarget,
        ) -> Result<Plan, NorthError> {
            let mut st = self.state.lock().expect("lock");
            if let Some(res) = st.compute_plan_result.take() {
                res
            } else {
                Err(NorthError::Usage {
                    message: "not supported in simple test".to_owned(),
                })
            }
        }
        async fn apply_plan(
            &self,
            _p: &Plan,
            fp: Option<PlanFingerprint>,
            msg: &str,
            aut: &str,
        ) -> Result<ApplicationReport, NorthError> {
            let mut st = self.state.lock().expect("lock");
            st.apply_plan_calls
                .push((fp, msg.to_owned(), aut.to_owned()));
            if let Some(res) = st.apply_plan_result.take() {
                res
            } else {
                Err(NorthError::Usage {
                    message: "not supported in simple test".to_owned(),
                })
            }
        }
        async fn log(&self, _dev: Option<&DeviceId>) -> Result<Vec<CommitSummary>, NorthError> {
            Ok(Vec::new())
        }
        async fn detail_commit(
            &self,
            _n: CommitNumber,
        ) -> Result<Option<DetailCommit>, NorthError> {
            Ok(None)
        }
    }

    // exigence: NSO-CLI-COMMANDE-14
    #[tokio::test]
    async fn test_execute_various_branches() {
        let ctx = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .compile()
                .expect("ctx"),
        );
        let engine = TestEngine::new(ctx);
        let a = |args: &[&str]| -> Vec<String> { args.iter().map(|s| (*s).to_owned()).collect() };

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            execute(&a(&["help"]), &engine, &mut out, &mut err).await,
            ExitCode::Success
        );
        assert_eq!(
            execute(&a(&["devices"]), &engine, &mut out, &mut err).await,
            ExitCode::Success
        );
        assert_eq!(
            execute(&a(&["device", "r1", "remove"]), &engine, &mut out, &mut err).await,
            ExitCode::Success
        );
        assert_eq!(
            execute(
                &a(&["device", "r1", "load-models"]),
                &engine,
                &mut out,
                &mut err
            )
            .await,
            ExitCode::Success
        );
        assert_eq!(
            execute(
                &a(&["device", "r1", "sync-from"]),
                &engine,
                &mut out,
                &mut err
            )
            .await,
            ExitCode::Success
        );
        assert_eq!(
            execute(
                &a(&["device", "r1", "compare-config"]),
                &engine,
                &mut out,
                &mut err
            )
            .await,
            ExitCode::Drift
        );
        assert_eq!(
            execute(
                &a(&["device", "r1", "show-config"]),
                &engine,
                &mut out,
                &mut err
            )
            .await,
            ExitCode::Success
        );
        assert_eq!(
            execute(&a(&["history", "99"]), &engine, &mut out, &mut err).await,
            ExitCode::Usage
        );
        assert_eq!(
            execute(
                &a(&["history", "--limit", "5"]),
                &engine,
                &mut out,
                &mut err
            )
            .await,
            ExitCode::Success
        );
    }

    // exigence: NSO-CLI-CONFIG-04
    // exigence: BRIEF-SIG-1
    #[tokio::test]
    async fn test_point_1_apply_empty_plan_with_false_fingerprint_refused() {
        let ctx = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .add_module_text(
                    r#"module ex-conf {
  yang-version 1.1;
  namespace "urn:example:conf";
  prefix ex;
  revision 2024-01-01;
  container conf {
    leaf description { type string; }
    list interface {
      key "nom";
      leaf nom { type string; }
      leaf description { type string; }
      leaf mtu { type uint16; }
    }
  }
}
"#,
                    nos_yang::context::FormatSource::Yang,
                )
                .expect("module")
                .compile()
                .expect("ctx"),
        );
        let engine = TestEngine::new(Arc::clone(&ctx));
        let id = DeviceId::new("r1").expect("id");
        let fp_fake: PlanFingerprint =
            "1111111111111111111111111111111111111111111111111111111111111111"
                .parse()
                .expect("emp");
        let fp_empty: PlanFingerprint =
            "0000000000000000000000000000000000000000000000000000000000000000"
                .parse()
                .expect("emp");

        let plan_empty = Plan {
            id: IdTransaction::new(),
            device: id.clone(),
            version_base: CommitNumber(1),
            target: nos_data::tree::IdDatastore::Running,
            difference: Difference::empty(Arc::clone(&ctx)),
            desired: DataTree::new(Arc::clone(&ctx)),
            revision_sent: Edition::new_value(Arc::clone(&ctx)),
            load: Vec::new(),
            steps: Vec::new(),
            fingerprint: fp_empty,
            default_operation: nos_data::merge::DefaultOperation::Merge,
            fingerprint_schema: ctx.fingerprint(),
            defaults_mode: nos_data::defaults::DefaultMode::Explicit,
        };

        {
            let mut st = engine.state.lock().expect("lock");
            st.compute_plan_result = Some(Ok(plan_empty));
            st.apply_plan_result = Some(Err(NorthError::Transaction(Box::new(
                TxnError::DifferentFingerprint {
                    expected_value: fp_fake,
                    computed: fp_empty,
                },
            ))));
        }

        let a = |args: &[&str]| -> Vec<String> { args.iter().map(|s| (*s).to_owned()).collect() };
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = execute(
            &a(&[
                "device",
                "r1",
                "apply",
                "--delete",
                "/ex-conf:conf/interface[nom='eth0']",
                "--fingerprint",
                "1111111111111111111111111111111111111111111111111111111111111111",
            ]),
            &engine,
            &mut out,
            &mut err,
        )
        .await;

        assert_eq!(code, ExitCode::ExpiredPlan);
        let err_str = String::from_utf8_lossy(&err);
        assert!(err_str.contains("fingerprint"));
        assert_eq!(engine.state.lock().expect("lock").apply_plan_calls.len(), 1);
    }

    // exigence: NSO-DEVICE-CHECKSYNC-03
    #[tokio::test]
    async fn test_point_2_check_sync_storage_error_signaled() {
        let ctx = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .compile()
                .expect("ctx"),
        );
        let engine = TestEngine::new(ctx);
        {
            let mut st = engine.state.lock().expect("lock");
            st.transactions_to_resolve_res = Some(Err(NorthError::Storage(Box::new(
                StorageError::BaseObsolete {
                    device: DeviceId::new("r1").expect("id"),
                    expected_value: Some(CommitNumber(1)),
                    present: Some(CommitNumber(2)),
                },
            ))));
        }

        let a = |args: &[&str]| -> Vec<String> { args.iter().map(|s| (*s).to_owned()).collect() };
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = execute(
            &a(&["device", "r1", "check-sync"]),
            &engine,
            &mut out,
            &mut err,
        )
        .await;

        assert_eq!(code, ExitCode::Storage);
        let err_str = String::from_utf8_lossy(&err);
        assert!(err_str.contains("error:"));
        assert!(err_str.contains("storage"));
    }

    // exigence: NSO-DEVICE-SYNCFROM-03
    // exigence: NSO-CLI-COMMANDE-14
    #[tokio::test]
    async fn test_point_3_sync_from_failure_closure_displayed_remedy() {
        let ctx = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .compile()
                .expect("ctx"),
        );
        let engine = TestEngine::new(ctx);
        {
            let mut st = engine.state.lock().expect("lock");
            st.close_transactions_res = Some(Err(NorthError::Storage(Box::new(
                StorageError::BaseObsolete {
                    device: DeviceId::new("r1").expect("id"),
                    expected_value: Some(CommitNumber(1)),
                    present: Some(CommitNumber(2)),
                },
            ))));
        }

        let a = |args: &[&str]| -> Vec<String> { args.iter().map(|s| (*s).to_owned()).collect() };
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = execute(
            &a(&["device", "r1", "sync-from"]),
            &engine,
            &mut out,
            &mut err,
        )
        .await;

        assert_eq!(code, ExitCode::Storage);
        let out_str = String::from_utf8_lossy(&out);
        assert!(
            out_str.contains("unchanged"),
            "sortie synchro attendue : {out_str}"
        );
        let err_str = String::from_utf8_lossy(&err);
        assert!(
            err_str.contains("the transaction remains to be resolved"),
            "error: {err_str}"
        );
        assert!(err_str.contains("rerun sync-from"), "error: {err_str}");
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn test_point_4_secrets_not_disclosed_in_errors() {
        let a = |args: &[&str]| -> Vec<String> { args.iter().map(|s| (*s).to_owned()).collect() };

        let res = parse_arguments(&a(&["device", "r1", "add", "--password=supersecret123"]));
        match res {
            Err(NorthError::Usage { message }) => {
                assert!(
                    message.contains("option inconnue « --password »"),
                    "{message}"
                );
                assert!(
                    !message.contains("supersecret123"),
                    "secret leaked : {message}"
                );
            }
            other => panic!("expected ErreurNord::Usage, got {other:?}"),
        }

        let res_set = split_set("mot-de-passe-ultra-secret");
        match res_set {
            Err(NorthError::Usage { message }) => {
                assert!(
                    !message.contains("mot-de-passe-ultra-secret"),
                    "secret leaked : {message}"
                );
            }
            other => panic!("expected ErreurNord::Usage, got {other:?}"),
        }
    }

    // exigence: NSO-TXN-HORSBANDE-01
    #[tokio::test]
    async fn test_acknowledge_behavior_and_closure() {
        let a = |args: &[&str]| -> Vec<String> { args.iter().map(|s| (*s).to_owned()).collect() };

        assert_usage(
            parse_arguments(&a(&["device", "r1", "acknowledge", "--confirm"])),
            "--reason",
        );
        assert_usage(
            parse_arguments(&a(&[
                "device",
                "r1",
                "acknowledge",
                "--confirm",
                "--reason",
                "   ",
            ])),
            "--reason",
        );

        let ctx = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .compile()
                .expect("ctx"),
        );
        let engine = TestEngine::new(ctx);
        let id = DeviceId::new("r1").expect("id");
        let t = UnfinishedTransaction {
            id: IdTransaction::from_value(0x67a1c2d3),
            device: id.clone(),
            fingerprint: "0000000000000000000000000000000000000000000000000000000000000000"
                .parse()
                .expect("emp"),
            commit: CommitNumber(12),
            author: "alice".to_owned(),
            timestamp: Timestamp(1_700_000_000_000),
            state: TransactionState::UncertainFailure,
        };
        {
            let mut st = engine.state.lock().expect("lock");
            st.transactions_to_resolve_res = Some(Ok(vec![t]));
        }

        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = execute(
            &a(&["device", "r1", "acknowledge"]),
            &engine,
            &mut out,
            &mut err,
        )
        .await;
        assert_eq!(code, ExitCode::Usage);
        assert!(String::from_utf8_lossy(&out).contains("1 transaction(s) to resolve"));
        assert!(String::from_utf8_lossy(&err).contains("nothing was closed"));
        assert!(
            engine
                .state
                .lock()
                .expect("lock")
                .close_transactions_calls
                .is_empty()
        );

        out.clear();
        err.clear();
        let code_ok = execute(
            &a(&[
                "device",
                "r1",
                "acknowledge",
                "--confirm",
                "--reason",
                "verification manuelle",
                "--author",
                "bob",
            ]),
            &engine,
            &mut out,
            &mut err,
        )
        .await;
        assert_eq!(code_ok, ExitCode::Success);
        assert!(String::from_utf8_lossy(&out).contains("1 transaction(s) closed"));
        let calls = engine
            .state
            .lock()
            .expect("lock")
            .close_transactions_calls
            .clone();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, id);
        assert_eq!(calls[0].1, "bob");
        assert_eq!(calls[0].2, "manual acknowledgement: verification manuelle");
    }

    #[test]
    fn j2_instant_with_offset_is_normalized_to_utc() {
        let utc = parse_instant("2023-11-14T22:13:20Z").expect("instant valid");
        let shifted = parse_instant("2023-11-14T23:13:20+01:00").expect("instant valid");
        assert_eq!(utc, shifted);
    }

    #[test]
    fn j3_parse_extra_argument_and_invalid_option() {
        // exigence: NSO-CLI-COMMANDE-10
        let arguments = a(&["service", "delete", "p1", "c1", "extra"]);
        let error = parse_arguments_services(&arguments);
        assert!(
            matches!(error, Err(NorthError::Usage { message }) if message.contains("argument inattendu"))
        );

        let arguments = a(&["service", "check-sync", "p1", "c1", "--plan"]);
        let error = parse_arguments_services(&arguments);
        assert!(matches!(error, Err(NorthError::Usage { message }) if message.contains("--plan")));
    }

    #[test]
    fn j3_refuses_values_in_unknown_names_optional_keys_and_fingerprint_with_plan() {
        let error = parse_arguments_services(&a(&["service", "list", "--message=mot-de-passe"]))
            .expect_err("unknown option expected");
        let text = error.to_string();
        assert!(text.contains("--message"));
        assert!(!text.contains("password"));

        let error = parse_arguments_services(&a(&["service", "--message=mot-de-passe"]))
            .expect_err("unknown subcommand expected");
        let text = error.to_string();
        assert!(text.contains("--message"));
        assert!(!text.contains("password"));

        let error = parse_arguments_services(&a(&["service", "delete", "vpn", "--plan"]))
            .expect_err("expected missing key");
        assert!(matches!(error, NorthError::Usage { message } if message.contains("<cle>")));

        let fingerprint = "0".repeat(64);
        let error = parse_arguments_services(&a(&[
            "service",
            "delete",
            "vpn",
            "instance",
            "--plan",
            "--fingerprint",
            &fingerprint,
        ]))
        .expect_err("plan/fingerprint combination refused");
        assert!(matches!(error, NorthError::Usage { message } if message.contains("incompatible")));
    }

    #[test]
    fn j3_error_transaction_service_keeps_j2_remedy() {
        let device = DeviceId::new("r1").expect("valid identifier");
        let error = NorthError::Service(Box::new(nos_services::errors::ServiceError::Transaction(
            Box::new(TxnError::UnrecordedCopy {
                device: device.clone(),
                base: CommitNumber(1),
                source: Box::new(StorageError::BaseObsolete {
                    device,
                    expected_value: Some(CommitNumber(1)),
                    present: Some(CommitNumber(2)),
                }),
            }),
        )));
        let mut output = Vec::new();
        let code = service_failure(&mut output, error);
        let text = String::from_utf8(output).expect("texte UTF-8");
        assert_eq!(code, ExitCode::Storage);
        assert!(text.contains("remedy: transaction resume"));
    }

    #[test]
    fn j3_check_sync_escapes_controls_in_values() {
        assert_eq!(escape_controls("ligne\n\u{1b}[31m"), "ligne\\n\\u{1b}[31m");
    }

    #[test]
    fn j3_read_service_file_bounded_to_16_mib() {
        const LIMIT: usize = 16 * 1024 * 1024;
        let path = PathBuf::from(format!(
            "target/wp322-fichier-limite-{}.xml",
            std::process::id()
        ));
        std::fs::create_dir_all("target").expect("build folder present");
        let mut file = std::fs::File::create(&path).expect("measurement file created");
        file.write_all(&vec![b'x'; LIMIT])
            .expect("16 MiB fixture written");
        drop(file);

        let start = std::time::Instant::now();
        let content = read_service_file(&path).expect("limit accepted");
        let duration = start.elapsed();
        eprintln!("WP322 read of 16 MiB in release : {duration:?}");
        assert_eq!(content.len(), LIMIT);

        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .expect("file reopened");
        file.write_all(b"x").expect("extra byte written");
        drop(file);
        let error = read_service_file(&path).expect_err("file beyond the limit refused");
        assert!(error.to_string().contains("16 Mio"));
        std::fs::remove_file(path).expect("test file removed");
    }

    #[test]
    fn parse_user_refused_secret_in_argument() {
        let outcome = parse_arguments_users(&a(&["user", "add", "alice", "--password", "secret"]));
        assert!(matches!(outcome, Err(NorthError::Usage { .. })));
    }

    #[test]
    fn j6_sanitize_and_bound_texts_on_display() {
        // exigence: NSO-PKG-META-08
        let text = format!("{}\nfin", "x".repeat(OUTPUT_TEXT_LENGTH_MAX));
        let outcome = sanitize_text_j6(&text);
        assert_eq!(outcome.chars().count(), OUTPUT_TEXT_LENGTH_MAX + 1);
        assert!(outcome.ends_with('…'));
        assert!(!outcome.chars().any(char::is_control));
    }

    #[test]
    fn j6_repeated_options_are_refused() {
        // exigence: BRIEF-TEST-7
        let force = parse_arguments_packages(&a(&["packages", "reload", "--force", "--force"]));
        let components =
            parse_arguments_packages(&a(&["python", "state", "--components", "--components"]));
        assert!(matches!(force, Err(NorthError::Usage { .. })));
        assert!(matches!(components, Err(NorthError::Usage { .. })));
    }

    #[test]
    fn j6_sort_packages_by_name() {
        // exigence: NSO-PKG-META-08
        let packages = vec![
            PackageSummary {
                name: "zeta".to_owned(),
                version: "1".to_owned(),
                active: true,
                error: None,
                warnings: Vec::new(),
                components: Vec::new(),
            },
            PackageSummary {
                name: "alpha".to_owned(),
                version: "1".to_owned(),
                active: true,
                error: None,
                warnings: Vec::new(),
                components: Vec::new(),
            },
        ];
        let text = format_package_list(&{
            let mut sorted_entries = packages;
            sorted_entries.sort_by(|a, b| a.name.cmp(&b.name));
            sorted_entries
        });
        assert!(text.starts_with("alpha  1  actif\nzeta  1  actif\n"));
    }

    #[test]
    fn j6_sort_vms_by_name_and_masks_unexposed_fields() {
        // exigence: NSO-PYAPI-VM-08
        let vms = vec![
            VmSummary {
                name: "vm-z".to_owned(),
                status: "prete".to_owned(),
                relaunches: 0,
                packages: vec!["p".to_owned()],
                last_error: None,
                components: Vec::new(),
            },
            VmSummary {
                name: "vm-a".to_owned(),
                status: "arretee".to_owned(),
                relaunches: 1,
                packages: vec!["q".to_owned()],
                last_error: None,
                components: Vec::new(),
            },
        ];
        let mut sorted_entries = vms;
        sorted_entries.sort_by(|a, b| a.name.cmp(&b.name));
        let text = format_vms_state(&sorted_entries, false);
        assert!(text.starts_with("vm-a  arretee  relances 1  paquets q\n"));
        assert!(!text.contains("jeton"));
        assert!(!text.contains("socket"));
    }
}

/// Operations commands available at milestone J7.
#[derive(Clone, PartialEq, Eq)]
pub enum CommandJ7 {
    /// Lists the alarms after NACM filtering.
    AlarmsList {
        /// Structured filters and pagination validated before delegation.
        filter: AlarmFilterJ7,
        /// Requests a stable JSON output.
        json: bool,
    },
    /// Acknowledges an alarm with a bounded justification.
    AlarmAcknowledge {
        /// Opaque key of the alarm.
        key: String,
        /// Justification, never copied into an unmasked log.
        reason: String,
    },
    /// Closes an alarm already handled.
    AlarmClose {
        /// Opaque key of the alarm.
        key: String,
    },
    /// Purges closed alarms prior to the given instant.
    AlarmPurge {
        /// RFC 3339 date parsed before execution.
        prior: String,
    },
    /// Compacts redundant alarms.
    AlarmsCompress,
    /// Lists a filtered page of the audit log.
    AuditList {
        /// Structured filters and pagination validated before delegation.
        filter: AuditFilterJ7,
    },
    /// Checks the integrity chain of the audit log.
    AuditVerify,
    /// Starts a wave-based deployment.
    WaveLaunch {
        /// Identifier of the approved proposal.
        proposal: String,
    },
    /// Shows the current state of a wave.
    WaveStatus {
        /// Deployment identifier.
        identifier: String,
    },
    /// Pauses a wave-based deployment.
    WavePause {
        /// Deployment identifier.
        identifier: String,
    },
    /// Resumes a wave-based deployment.
    WaveResume {
        /// Deployment identifier.
        identifier: String,
    },
    /// Cancels a deployment and delegates the rollback to `nos-txn`.
    WaveCancel {
        /// Deployment identifier.
        identifier: String,
    },
    /// Identifies the author of the last change to a path.
    HistoryWho {
        /// YANG path to search.
        path: String,
        /// Maximum RFC 3339 instant.
        a: String,
    },
    /// Creates a proposal draft.
    ProposalCreate {
        /// Modifications file validated by the parser.
        file: String,
    },
    /// Computes and shows the plan of a proposal.
    ProposalPlan {
        /// Proposal identifier.
        identifier: String,
    },
    /// Adds a comment to a proposal.
    ProposalComment {
        /// Proposal identifier.
        identifier: String,
        /// Line number, or absence for a general comment.
        line: Option<usize>,
        /// Bounded comment text.
        text: String,
    },
    /// Submits a proposal for review.
    ProposalSubmit {
        /// Proposal identifier.
        identifier: String,
    },
    /// Approves a proposal while respecting the four-eyes rule.
    ProposalApprove {
        /// Proposal identifier.
        identifier: String,
    },
    /// Rejects a proposal with a reason.
    ProposalReject {
        /// Proposal identifier.
        identifier: String,
        /// Bounded reason for the rejection.
        pattern: String,
    },
    /// Deploys an already approved proposal.
    ProposalDeploy {
        /// Proposal identifier.
        identifier: String,
    },
    /// Shows a proposal without its possible secrets.
    ProposalDisplay {
        /// Proposal identifier.
        identifier: String,
    },
    /// Lists the deployment security rules.
    ListRules,
    /// Evaluates a plan offline without deploying it.
    TestRules {
        /// Plan file validated and bounded before reading.
        file: String,
    },
}

impl std::fmt::Debug for CommandJ7 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CommandeJ7([arguments expurgés])")
    }
}

/// Stable result of a J7 command.
#[derive(Clone, PartialEq, Eq)]
pub struct CommandOutput {
    /// UTF-8 text intended for stdout.
    pub text: String,
    /// Optional JSON representation intended for scripts.
    pub json: Option<String>,
}

/// Pagination common to list commands; the limits are checked before accessing the engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PaginationJ7 {
    /// Unsigned offset into the filtered result.
    pub start: usize,
    /// Requested number of items, between 1 and 1 000.
    pub limit: usize,
}

/// Structured alarm filter for the J7 handlers.
#[derive(Clone, PartialEq, Eq)]
pub struct AlarmFilterJ7 {
    /// Include only active alarms if true.
    pub active_set: Option<bool>,
    /// Bounded textual severity.
    pub severity: Option<String>,
    /// Opaque device identifier.
    pub device: Option<String>,
    /// Alarm type.
    pub alarm_type: Option<String>,
    /// Page to render.
    pub page: PaginationJ7,
}

impl std::fmt::Debug for AlarmFilterJ7 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FiltreAlarmesJ7([valeurs expurgées])")
    }
}

/// Structured audit log filter for the J7 handlers.
#[derive(Clone, PartialEq, Eq)]
pub struct AuditFilterJ7 {
    /// RFC 3339 bounds.
    pub since: Option<String>,
    /// Upper RFC 3339 bound.
    pub up_to: Option<String>,
    /// Targeted user.
    pub user: Option<String>,
    /// Targeted device.
    pub device: Option<String>,
    /// Targeted northbound listener.
    pub listener: Option<String>,
    /// Requested page.
    pub page: PaginationJ7,
}

impl std::fmt::Debug for AuditFilterJ7 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FiltreAuditJ7([valeurs expurgées])")
    }
}

/// Distinct business delegation points for the J7 commands.
pub trait CommandsDelegateJ7 {
    /// Alarm handler.
    fn alarms(&self, command: &CommandJ7) -> Result<CommandOutput, crate::errors::CommandErrorJ7>;
    /// Audit log handler.
    fn audit(&self, command: &CommandJ7) -> Result<CommandOutput, crate::errors::CommandErrorJ7>;
    /// History handler.
    fn history_log(
        &self,
        command: &CommandJ7,
    ) -> Result<CommandOutput, crate::errors::CommandErrorJ7>;
    /// Deployment waves handler.
    fn waves(&self, command: &CommandJ7) -> Result<CommandOutput, crate::errors::CommandErrorJ7>;
    /// Proposal lifecycle handler.
    fn proposals(
        &self,
        command: &CommandJ7,
    ) -> Result<CommandOutput, crate::errors::CommandErrorJ7>;
    /// Security rules handler.
    fn rules(&self, command: &CommandJ7) -> Result<CommandOutput, crate::errors::CommandErrorJ7>;
}

impl std::fmt::Debug for CommandOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SortieCommande")
            .field("texte", &"[expurgé]")
            .field("json", &self.json.as_ref().map(|_| "[expurgé]"))
            .finish()
    }
}

/// Authenticated context for executing a J7 command.
pub struct CommandContext<'a> {
    /// Identity and NACM permissions frozen for the command.
    pub session: &'a crate::nacm::SessionNacm,
    /// Engine bound to the NACM snapshot taken at command start.
    pub nacm: &'a crate::nacm::NacmEngine,
}

/// Facade of the J7 operations commands.
pub struct CommandsJ7;

const ARGUMENT_J7_MAX: usize = 16 * 1024;
const ARGUMENTS_COUNT_DAY7_MAX: usize = 64;
/// Strict limit of items rendered per J7 page.
pub const PAGE_J7_MAX: usize = 1_000;
/// Maximum offset in a J7 list, checked before the request to the delegate.
pub const PAGE_J7_OFFSET_MAX: usize = 1_000_000;
/// Strict limit of the text or JSON output of a J7 command.
pub const OUTPUT_J7_MAX: usize = 1024 * 1024;

/// Normalizes CLI aliases to canonical form before the NACM check; no argument is logged.
pub fn normalize_alias_j7(
    arguments: &[String],
) -> Result<Vec<String>, crate::errors::CommandErrorJ7> {
    if arguments.len() > ARGUMENTS_COUNT_DAY7_MAX
        || arguments
            .iter()
            .try_fold(0usize, |total, argument| total.checked_add(argument.len()))
            .is_none_or(|total| total > ARGUMENT_J7_MAX)
    {
        return Err(crate::errors::CommandErrorJ7::InvalidArgument);
    }
    if arguments.len() == 3
        && arguments[0] == "show"
        && arguments[1] == "alarms"
        && arguments[2] == "alarm-list"
    {
        return Ok(vec!["alarmes".to_owned(), "list".to_owned()]);
    }
    Ok(arguments.to_vec())
}

impl CommandsJ7 {
    /// Authorizes the command by NACM and describes the accepted normalized request.
    pub fn execute(
        command: CommandJ7,
        context: &CommandContext<'_>,
    ) -> Result<CommandOutput, crate::errors::CommandErrorJ7> {
        authorize_command_j7(&command, context)?;
        let parameters = parameters_command_j7(&command);
        let category = category_command_j7(&command);
        let json_request = serde_json::json!({
            "statut": "acceptee",
            "categorie": category,
            "commande": command_name_j7(&command),
            "parametres": parameters,
        });
        let json_request = serde_json::to_string(&json_request)
            .map_err(|_| crate::errors::CommandErrorJ7::Execution)?;
        let text = format!(
            "Request accepted\nCategory: {category}\nCommand: {}\nParameters: {}",
            command_name_j7(&command),
            serde_json::to_string(&parameters)
                .map_err(|_| crate::errors::CommandErrorJ7::Execution)?
        );
        let json =
            matches!(command, CommandJ7::AlarmsList { json: true, .. }).then_some(json_request);
        let size = text.len().checked_add(json.as_ref().map_or(0, String::len));
        if size.is_none_or(|size| size > OUTPUT_J7_MAX) {
            return Err(crate::errors::CommandErrorJ7::InvalidArgument);
        }
        Ok(CommandOutput { text, json })
    }

    /// Authorizes then delegates a J7 command to the business engine provided by the assembler.
    pub fn execute_with_delegated(
        command: CommandJ7,
        context: &CommandContext<'_>,
        delegated: &dyn CommandsDelegateJ7,
    ) -> Result<CommandOutput, crate::errors::CommandErrorJ7> {
        authorize_command_j7(&command, context)?;
        let outcome = match &command {
            CommandJ7::AlarmsList { .. }
            | CommandJ7::AlarmAcknowledge { .. }
            | CommandJ7::AlarmClose { .. }
            | CommandJ7::AlarmPurge { .. }
            | CommandJ7::AlarmsCompress => delegated.alarms(&command),
            CommandJ7::AuditList { .. } | CommandJ7::AuditVerify => delegated.audit(&command),
            CommandJ7::HistoryWho { .. } => delegated.history_log(&command),
            CommandJ7::WaveLaunch { .. }
            | CommandJ7::WaveStatus { .. }
            | CommandJ7::WavePause { .. }
            | CommandJ7::WaveResume { .. }
            | CommandJ7::WaveCancel { .. } => delegated.waves(&command),
            CommandJ7::ProposalCreate { .. }
            | CommandJ7::ProposalPlan { .. }
            | CommandJ7::ProposalComment { .. }
            | CommandJ7::ProposalSubmit { .. }
            | CommandJ7::ProposalApprove { .. }
            | CommandJ7::ProposalReject { .. }
            | CommandJ7::ProposalDeploy { .. }
            | CommandJ7::ProposalDisplay { .. } => delegated.proposals(&command),
            CommandJ7::ListRules | CommandJ7::TestRules { .. } => delegated.rules(&command),
        }?;
        let size = outcome
            .text
            .len()
            .checked_add(outcome.json.as_ref().map_or(0, String::len));
        if size.is_none_or(|size| size > OUTPUT_J7_MAX) {
            return Err(crate::errors::CommandErrorJ7::Execution);
        }
        Ok(outcome)
    }
}

fn category_command_j7(command: &CommandJ7) -> &'static str {
    match command {
        CommandJ7::AlarmsList { .. }
        | CommandJ7::AlarmAcknowledge { .. }
        | CommandJ7::AlarmClose { .. }
        | CommandJ7::AlarmPurge { .. }
        | CommandJ7::AlarmsCompress => "alarmes",
        CommandJ7::AuditList { .. } | CommandJ7::AuditVerify => "audit",
        CommandJ7::HistoryWho { .. } => "history",
        CommandJ7::WaveLaunch { .. }
        | CommandJ7::WaveStatus { .. }
        | CommandJ7::WavePause { .. }
        | CommandJ7::WaveResume { .. }
        | CommandJ7::WaveCancel { .. } => "deploiement",
        CommandJ7::ProposalCreate { .. }
        | CommandJ7::ProposalPlan { .. }
        | CommandJ7::ProposalComment { .. }
        | CommandJ7::ProposalSubmit { .. }
        | CommandJ7::ProposalApprove { .. }
        | CommandJ7::ProposalReject { .. }
        | CommandJ7::ProposalDeploy { .. }
        | CommandJ7::ProposalDisplay { .. } => "proposition",
        CommandJ7::ListRules | CommandJ7::TestRules { .. } => "regles",
    }
}

fn parameters_command_j7(command: &CommandJ7) -> serde_json::Value {
    use serde_json::json;

    match command {
        CommandJ7::AlarmsList {
            filter,
            json: sortie_json,
        } => json!({
            "actives": filter.active_set,
            "gravite": filter.severity,
            "device": filter.device,
            "type_alarme": filter.alarm_type,
            "page": { "debut": filter.page.start, "limite": filter.page.limit },
            "json": sortie_json,
        }),
        CommandJ7::AlarmAcknowledge { key, reason } => json!({ "cle": key, "raison": reason }),
        CommandJ7::AlarmClose { key } => json!({ "cle": key }),
        CommandJ7::AlarmPurge { prior } => json!({ "avant": prior }),
        CommandJ7::AlarmsCompress | CommandJ7::AuditVerify | CommandJ7::ListRules => {
            json!({})
        }
        CommandJ7::AuditList { filter } => json!({
            "depuis": filter.since,
            "jusqua": filter.up_to,
            "user": filter.user,
            "device": filter.device,
            "porte": filter.listener,
            "page": { "debut": filter.page.start, "limite": filter.page.limit },
        }),
        CommandJ7::WaveLaunch { proposal } => json!({ "proposition": proposal }),
        CommandJ7::WaveStatus { identifier }
        | CommandJ7::WavePause { identifier }
        | CommandJ7::WaveResume { identifier }
        | CommandJ7::WaveCancel { identifier }
        | CommandJ7::ProposalPlan { identifier }
        | CommandJ7::ProposalSubmit { identifier }
        | CommandJ7::ProposalApprove { identifier }
        | CommandJ7::ProposalDeploy { identifier }
        | CommandJ7::ProposalDisplay { identifier } => json!({ "identifiant": identifier }),
        CommandJ7::HistoryWho { path, a } => json!({ "chemin": path, "a": a }),
        CommandJ7::ProposalCreate { file } | CommandJ7::TestRules { file } => {
            json!({ "fichier": file })
        }
        CommandJ7::ProposalComment {
            identifier,
            line,
            text,
        } => json!({ "identifiant": identifier, "ligne": line, "texte": text }),
        CommandJ7::ProposalReject {
            identifier,
            pattern,
        } => {
            json!({ "identifiant": identifier, "motif": pattern })
        }
    }
}

fn authorize_command_j7(
    command: &CommandJ7,
    context: &CommandContext<'_>,
) -> Result<(), crate::errors::CommandErrorJ7> {
    if !arguments_j7_valid(command) {
        return Err(crate::errors::CommandErrorJ7::InvalidArgument);
    }
    let request = crate::nacm::NacmRequest {
        module: "nos-north".to_owned(),
        path_or_operation: command_name_j7(command).to_owned(),
        access: crate::nacm::AccessType::Exec,
        default_deny_all: false,
        command_tokenized: None,
        rule_type: Some(crate::nacm::NacmRuleType::ProtocolOperation),
        default_deny_write: false,
        close_session: false,
        protected_operation: false,
        module_announcement: true,
    };
    match context.nacm.authorize_operation(context.session, &request) {
        Ok(crate::nacm::DecisionNacm::Permitted) => Ok(()),
        Ok(crate::nacm::DecisionNacm::Refused) | Err(_) => {
            Err(crate::errors::CommandErrorJ7::AccessDenied)
        }
    }
}

fn arguments_j7_valid(command: &CommandJ7) -> bool {
    let texts: &[&str] = match command {
        CommandJ7::AlarmsList { filter, .. } => {
            return filter.page.start <= PAGE_J7_OFFSET_MAX
                && (1..=PAGE_J7_MAX).contains(&filter.page.limit)
                && [
                    filter.severity.as_deref(),
                    filter.device.as_deref(),
                    filter.alarm_type.as_deref(),
                ]
                .into_iter()
                .flatten()
                .all(|value| value.len() <= ARGUMENT_J7_MAX);
        }
        CommandJ7::AlarmAcknowledge { key, reason } => &[key, reason],
        CommandJ7::AlarmClose { key } => &[key],
        CommandJ7::AlarmPurge { prior } => &[prior],
        CommandJ7::AlarmsCompress | CommandJ7::AuditVerify | CommandJ7::ListRules => &[],
        CommandJ7::AuditList { filter } => {
            let dates_valid = match (filter.since.as_deref(), filter.up_to.as_deref()) {
                (Some(since), Some(up_to)) => {
                    matches!(
                        (parse_instant(since), parse_instant(up_to)),
                        (Ok(start), Ok(end)) if end >= start
                    )
                }
                (Some(since), None) => parse_instant(since).is_ok(),
                (None, Some(up_to)) => parse_instant(up_to).is_ok(),
                (None, None) => true,
            };
            return dates_valid
                && filter.page.start <= PAGE_J7_OFFSET_MAX
                && (1..=PAGE_J7_MAX).contains(&filter.page.limit)
                && [
                    filter.since.as_deref(),
                    filter.up_to.as_deref(),
                    filter.user.as_deref(),
                    filter.device.as_deref(),
                    filter.listener.as_deref(),
                ]
                .into_iter()
                .flatten()
                .all(|value| value.len() <= ARGUMENT_J7_MAX);
        }
        CommandJ7::WaveLaunch { proposal } => &[proposal],
        CommandJ7::WaveStatus { identifier }
        | CommandJ7::WavePause { identifier }
        | CommandJ7::WaveResume { identifier }
        | CommandJ7::WaveCancel { identifier }
        | CommandJ7::ProposalPlan { identifier }
        | CommandJ7::ProposalSubmit { identifier }
        | CommandJ7::ProposalApprove { identifier }
        | CommandJ7::ProposalDeploy { identifier }
        | CommandJ7::ProposalDisplay { identifier } => &[identifier],
        CommandJ7::HistoryWho { path, a } => {
            if path.is_empty() || parse_instant(a).is_err() {
                return false;
            }
            &[path, a]
        }
        CommandJ7::ProposalCreate { file } | CommandJ7::TestRules { file } => &[file],
        CommandJ7::ProposalComment {
            identifier, text, ..
        } => &[identifier, text],
        CommandJ7::ProposalReject {
            identifier,
            pattern,
        } => &[identifier, pattern],
    };
    texts
        .iter()
        .all(|text| !text.is_empty() && text.len() <= ARGUMENT_J7_MAX)
}

fn command_name_j7(command: &CommandJ7) -> &'static str {
    match command {
        CommandJ7::AlarmsList { .. } => "alarmes lister",
        CommandJ7::AlarmAcknowledge { .. } => "alarmes acquitter",
        CommandJ7::AlarmClose { .. } => "alarmes fermer",
        CommandJ7::AlarmPurge { .. } => "alarmes purger",
        CommandJ7::AlarmsCompress => "alarmes compresser",
        CommandJ7::AuditList { .. } => "audit lister",
        CommandJ7::AuditVerify => "audit verify",
        CommandJ7::WaveLaunch { .. } => "deploiement lancer",
        CommandJ7::WaveStatus { .. } => "deploiement statut",
        CommandJ7::WavePause { .. } => "deploiement pause",
        CommandJ7::WaveResume { .. } => "deploiement reprendre",
        CommandJ7::WaveCancel { .. } => "deploiement annuler",
        CommandJ7::HistoryWho { .. } => "history who",
        CommandJ7::ProposalCreate { .. } => "proposition creer",
        CommandJ7::ProposalPlan { .. } => "proposition plan",
        CommandJ7::ProposalComment { .. } => "proposition commenter",
        CommandJ7::ProposalSubmit { .. } => "proposition soumettre",
        CommandJ7::ProposalApprove { .. } => "proposition approuver",
        CommandJ7::ProposalReject { .. } => "proposition rejeter",
        CommandJ7::ProposalDeploy { .. } => "proposition deployer",
        CommandJ7::ProposalDisplay { .. } => "proposition afficher",
        CommandJ7::ListRules => "regles lister",
        CommandJ7::TestRules { .. } => "regles tester",
    }
}

#[cfg(test)]
mod tests_j7 {
    use super::{
        AuditFilterJ7, CommandContext, CommandJ7, CommandOutput, CommandsDelegateJ7, CommandsJ7,
        PaginationJ7, command_name_j7, normalize_alias_j7,
    };
    use crate::errors::CommandErrorJ7;
    use crate::nacm::{DecisionNacm, NacmEngine, RulesInForce, SessionNacm};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct DelegateTest(AtomicUsize);

    impl CommandsDelegateJ7 for DelegateTest {
        fn alarms(&self, _: &CommandJ7) -> Result<CommandOutput, CommandErrorJ7> {
            self.response()
        }
        fn audit(&self, _: &CommandJ7) -> Result<CommandOutput, CommandErrorJ7> {
            self.response()
        }
        fn history_log(&self, _: &CommandJ7) -> Result<CommandOutput, CommandErrorJ7> {
            self.response()
        }
        fn waves(&self, _: &CommandJ7) -> Result<CommandOutput, CommandErrorJ7> {
            self.response()
        }
        fn proposals(&self, _: &CommandJ7) -> Result<CommandOutput, CommandErrorJ7> {
            self.response()
        }
        fn rules(&self, _: &CommandJ7) -> Result<CommandOutput, CommandErrorJ7> {
            self.response()
        }
    }

    impl DelegateTest {
        fn response(&self) -> Result<CommandOutput, CommandErrorJ7> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(CommandOutput {
                text: "delegated result".to_owned(),
                json: None,
            })
        }
    }

    fn context(exec_default: DecisionNacm) -> (SessionNacm, NacmEngine) {
        let session = SessionNacm::authenticated("operateur-test".to_owned(), Vec::new());
        let engine = NacmEngine::do_load(
            RulesInForce {
                generation: 1,
                active: true,
                operational_configuration: true,
                active_external_groups: false,
                exec_default,
                reading_default: DecisionNacm::Refused,
                default_write: DecisionNacm::Refused,
                lists: Vec::new(),
            },
            None,
        )
        .unwrap_or_else(|_| unreachable!("static test configuration"));
        (session, engine)
    }

    #[test]
    fn each_command_j7_has_stable_control_name() {
        assert_eq!(command_name_j7(&CommandJ7::AuditVerify), "audit verify");
    }

    #[test]
    fn authorization_precedes_delegation_and_returns_output() {
        let (session, engine) = context(DecisionNacm::Permitted);
        let context = CommandContext {
            session: &session,
            nacm: &engine,
        };
        let delegated = DelegateTest(AtomicUsize::new(0));
        let outcome =
            CommandsJ7::execute_with_delegated(CommandJ7::AuditVerify, &context, &delegated);
        assert_eq!(
            outcome.map(|output| output.text),
            Ok("delegated result".to_owned())
        );
        assert_eq!(delegated.0.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn nacm_denial_does_not_launch_delegate() {
        let (session, engine) = context(DecisionNacm::Refused);
        let context = CommandContext {
            session: &session,
            nacm: &engine,
        };
        let delegated = DelegateTest(AtomicUsize::new(0));
        let outcome =
            CommandsJ7::execute_with_delegated(CommandJ7::AuditVerify, &context, &delegated);
        assert_eq!(outcome, Err(CommandErrorJ7::AccessDenied));
        assert_eq!(delegated.0.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn alias_alarm_list_is_normalized_and_arguments_are_bounded() {
        let alias = vec![
            "show".to_owned(),
            "alarms".to_owned(),
            "alarm-list".to_owned(),
        ];
        assert_eq!(
            normalize_alias_j7(&alias),
            Ok(vec!["alarmes".to_owned(), "list".to_owned()])
        );

        let too_long = vec!["x".repeat(16 * 1024 + 1)];
        assert_eq!(
            normalize_alias_j7(&too_long),
            Err(CommandErrorJ7::InvalidArgument)
        );
    }

    #[test]
    fn filter_audit_refuses_invalid_dates_before_nacm() {
        let (session, engine) = context(DecisionNacm::Permitted);
        let context = CommandContext {
            session: &session,
            nacm: &engine,
        };
        let command = CommandJ7::AuditList {
            filter: AuditFilterJ7 {
                since: Some("date invalide".to_owned()),
                up_to: None,
                user: None,
                device: None,
                listener: None,
                page: PaginationJ7 {
                    start: 0,
                    limit: 10,
                },
            },
        };
        assert_eq!(
            CommandsJ7::execute(command, &context),
            Err(CommandErrorJ7::InvalidArgument)
        );
    }

    #[test]
    fn execution_authorized_returns_canonical_request_without_business_result() {
        let (session, engine) = context(DecisionNacm::Permitted);
        let context = CommandContext {
            session: &session,
            nacm: &engine,
        };
        let outcome = CommandsJ7::execute(
            CommandJ7::AlarmsList {
                filter: super::AlarmFilterJ7 {
                    active_set: Some(true),
                    severity: Some("majeure".to_owned()),
                    device: Some("routeur-7".to_owned()),
                    alarm_type: Some("lien".to_owned()),
                    page: PaginationJ7 {
                        start: 4,
                        limit: 25,
                    },
                },
                json: true,
            },
            &context,
        );
        let Ok(output) = outcome else {
            panic!("the authorized request must be accepted");
        };
        assert!(output.text.contains("Category: alarmes"));
        assert!(output.text.contains("alarmes lister"));
        assert!(output.text.contains("routeur-7"));
        assert!(!output.text.contains("fausse alarme"));
        let Some(json) = output.json else {
            panic!("--json must return the structured request");
        };
        let value: serde_json::Value = serde_json::from_str(&json)
            .unwrap_or_else(|_| panic!("the request JSON must be valid"));
        assert_eq!(value["statut"], "acceptee");
        assert_eq!(value["commande"], "alarmes lister");
        assert_eq!(value["parametres"]["page"]["debut"], 4);
        assert_eq!(value["parametres"]["device"], "routeur-7");
    }
}

#[cfg(test)]
mod tests_j8 {
    use super::ExitCode;

    #[test]
    fn codes_j8_occupy_reserved_range() {
        assert_eq!(ExitCode::LeaderStep.value(), 20);
        assert_eq!(ExitCode::TimeoutExceeded.value(), 23);
    }
}

// ================================================================================================
// F2 — Industrial Southbound Onboarding one-shot CLI (`authgroup`, `fetch-host-keys`, `device add`)
// ================================================================================================

/// Maximum size in bytes of an SSH private key read from `stdin`, environment, or a `0600` file.
const ONBOARDING_SSH_KEY_MAX_BYTES: usize = 64 * 1024;

/// Maximum size in bytes of a password or passphrase read for an authgroup entry.
const ONBOARDING_SECRET_MAX_BYTES: usize = 4 * 1024;

/// Source of a secret supplied to `nos-server authgroup set`.
///
/// Inline command-line values (`--password`, `--ssh-key`, `--passphrase`, ...) are strictly
/// forbidden so secrets never appear in `argv` / `/proc/<pid>/cmdline`.
#[derive(Clone, PartialEq, Eq)]
pub enum OnboardingSecretSource {
    /// Read from standard input (`--*-stdin`).
    Stdin,
    /// Read from the named environment variable (`--*-env <VAR>`).
    Env(String),
    /// Read from a regular file with `0600` permissions on Unix (`--*-file <PATH>`).
    File(PathBuf),
}

impl std::fmt::Debug for OnboardingSecretSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OnboardingSecretSource::Stdin => f.write_str("Stdin"),
            OnboardingSecretSource::Env(_) => f.write_str("Env(***)"),
            OnboardingSecretSource::File(path) => f.debug_tuple("File").field(path).finish(),
        }
    }
}

/// Credentials source selected when onboarding a device via `device <id> add`.
#[derive(Clone, PartialEq, Eq)]
pub enum OnboardingDeviceCredentials {
    /// Legacy environment variable pair (`--var-user <U> --var-password <P>`).
    Environment {
        /// Environment variable holding the username.
        var_user: String,
        /// Environment variable holding the password.
        var_password: String,
    },
    /// Encrypted southbound authgroup reference (`--authgroup <name>`).
    Authgroup(String),
}

impl std::fmt::Debug for OnboardingDeviceCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OnboardingDeviceCredentials::Environment { .. } => {
                f.write_str("Environment { var_user: \"***\", var_password: \"***\" }")
            }
            OnboardingDeviceCredentials::Authgroup(ag) => {
                f.debug_tuple("Authgroup").field(ag).finish()
            }
        }
    }
}

/// Host key verification source selected when onboarding a device via `device <id> add`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OnboardingHostKeySource {
    /// Explicit pinned OpenSSH SHA-256 fingerprint (`--host-fingerprint <SHA256:...>`).
    Fingerprint(String),
    /// Live pre-authentication SSH host-key probe (`--fetch-host-keys`, strict TOFU).
    FetchHostKeys,
}

/// Outcome of probing and reconciling a single device's SSH host key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OnboardingHostKeyOutcome {
    /// Fingerprint stored (initial TOFU when `rotated == false`, or explicit `--replace` rotation).
    Updated {
        /// Newly stored `SHA256:...` fingerprint.
        fingerprint: String,
        /// Replaced fingerprint when `rotated == true`.
        previous: Option<String>,
        /// Whether an existing pinned fingerprint was rotated.
        rotated: bool,
    },
    /// Probed fingerprint already matched the pinned inventory fingerprint.
    Unchanged {
        /// Pinned `SHA256:...` fingerprint.
        fingerprint: String,
    },
    /// Probed fingerprint differed from the pinned inventory fingerprint and `--replace` was not set.
    ChangedRefused {
        /// Pinned fingerprint in inventory.
        expected: String,
        /// Fingerprint presented by the remote SSH server.
        received: String,
    },
}

/// Per-device outcome of `nos-server devices fetch-host-keys`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnboardingBatchHostKeyItem {
    /// Device identifier.
    pub device: DeviceId,
    /// Reconciliation outcome, or a secret-free error description.
    pub outcome: Result<OnboardingHostKeyOutcome, String>,
}

/// Parsed F2 southbound onboarding CLI command.
#[derive(Clone, PartialEq, Eq)]
pub enum OnboardingCommand {
    /// `authgroup list`.
    AuthgroupList,
    /// `authgroup show <name>`.
    AuthgroupShow {
        /// Authgroup name.
        name: String,
    },
    /// `authgroup set <name> --remote-user <user> [...]`.
    AuthgroupSet {
        /// Authgroup name.
        name: String,
        /// Southbound SSH/NETCONF username.
        remote_user: String,
        /// Optional northbound operator name (`--umap <local-user>`).
        umap: Option<String>,
        /// Optional primary password source.
        password: Option<OnboardingSecretSource>,
        /// Optional secondary password source.
        secondary_password: Option<OnboardingSecretSource>,
        /// Optional SSH private key PEM source.
        ssh_key: Option<OnboardingSecretSource>,
        /// Optional SSH private key passphrase source.
        passphrase: Option<OnboardingSecretSource>,
        /// Optional commit author (`--author <name>`).
        author: Option<String>,
    },
    /// `authgroup remove <name> [--force] [--author <name>]`.
    AuthgroupRemove {
        /// Authgroup name.
        name: String,
        /// Force removal even if referenced by inventory devices.
        force: bool,
        /// Optional commit author.
        author: Option<String>,
    },
    /// `device <id> add ...` using `--authgroup` and/or `--fetch-host-keys`.
    DeviceAdd {
        /// Unique device identifier.
        id: DeviceId,
        /// Hostname or IP address.
        host: String,
        /// Optional SSH/NETCONF port (defaults to `830`).
        port: Option<u16>,
        /// Device profile name.
        profile: String,
        /// Optional NETCONF NED identity.
        ned_id: Option<String>,
        /// Credentials reference (`--authgroup` or `--var-user`/`--var-password`).
        credentials: OnboardingDeviceCredentials,
        /// Host key source (`--host-fingerprint` or `--fetch-host-keys`).
        host_key: OnboardingHostKeySource,
        /// Optional commit author.
        author: Option<String>,
    },
    /// `device <id> set-authgroup <ag> [--author <name>]`.
    DeviceSetAuthgroup {
        /// Device identifier.
        id: DeviceId,
        /// Authgroup name.
        authgroup: String,
        /// Optional commit author.
        author: Option<String>,
    },
    /// `device <id> fetch-host-keys [--replace] [--author <name>]`.
    DeviceFetchHostKeys {
        /// Device identifier.
        id: DeviceId,
        /// Allow rotating an already-pinned host key.
        replace: bool,
        /// Optional commit author.
        author: Option<String>,
    },
    /// `devices fetch-host-keys [--device <id>...] [--replace] [--max-parallel <n>] [--author <name>]`.
    DevicesFetchHostKeys {
        /// Target devices (empty = all SSH devices in inventory).
        devices: Vec<DeviceId>,
        /// Allow rotating already-pinned host keys.
        replace: bool,
        /// Optional concurrency bound (`1..=64`).
        max_parallel: Option<usize>,
        /// Optional commit author.
        author: Option<String>,
    },
}

impl std::fmt::Debug for OnboardingCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OnboardingCommand::AuthgroupList => f.write_str("AuthgroupList"),
            OnboardingCommand::AuthgroupShow { name } => {
                f.debug_struct("AuthgroupShow").field("name", name).finish()
            }
            OnboardingCommand::AuthgroupSet {
                name,
                remote_user,
                umap,
                password,
                secondary_password,
                ssh_key,
                passphrase,
                author,
            } => f
                .debug_struct("AuthgroupSet")
                .field("name", name)
                .field("remote_user", remote_user)
                .field("umap", umap)
                .field("password", password)
                .field("secondary_password", secondary_password)
                .field("ssh_key", ssh_key)
                .field("passphrase", passphrase)
                .field("author", &author.is_some())
                .finish(),
            OnboardingCommand::AuthgroupRemove {
                name,
                force,
                author,
            } => f
                .debug_struct("AuthgroupRemove")
                .field("name", name)
                .field("force", force)
                .field("author", &author.is_some())
                .finish(),
            OnboardingCommand::DeviceAdd {
                id,
                host,
                port,
                profile,
                ned_id,
                credentials,
                host_key,
                author,
            } => f
                .debug_struct("DeviceAdd")
                .field("id", id)
                .field("host", host)
                .field("port", port)
                .field("profile", profile)
                .field("ned_id", &ned_id.is_some())
                .field("credentials", credentials)
                .field("host_key", host_key)
                .field("author", &author.is_some())
                .finish(),
            OnboardingCommand::DeviceSetAuthgroup {
                id,
                authgroup,
                author,
            } => f
                .debug_struct("DeviceSetAuthgroup")
                .field("id", id)
                .field("authgroup", authgroup)
                .field("author", &author.is_some())
                .finish(),
            OnboardingCommand::DeviceFetchHostKeys {
                id,
                replace,
                author,
            } => f
                .debug_struct("DeviceFetchHostKeys")
                .field("id", id)
                .field("replace", replace)
                .field("author", &author.is_some())
                .finish(),
            OnboardingCommand::DevicesFetchHostKeys {
                devices,
                replace,
                max_parallel,
                author,
            } => f
                .debug_struct("DevicesFetchHostKeys")
                .field("devices", devices)
                .field("replace", replace)
                .field("max_parallel", max_parallel)
                .field("author", &author.is_some())
                .finish(),
        }
    }
}

/// Engine capabilities required by [`execute_onboarding`].
pub trait OnboardingEngine: Engine {
    /// Lists all configured authgroup summaries without reading or decrypting secrets.
    fn list_authgroups(
        &self,
    ) -> impl Future<Output = Result<Vec<nos_devices::authgroups::AuthgroupSummary>, NorthError>> + Send;

    /// Reads the non-secret summary of a single authgroup.
    fn get_authgroup(
        &self,
        name: &str,
    ) -> impl Future<Output = Result<Option<nos_devices::authgroups::AuthgroupSummary>, NorthError>> + Send;

    /// Inserts or updates `default-map` (`umap_user == None`) or `umap[user]` on `name`.
    fn upsert_authgroup_entry(
        &self,
        name: &str,
        umap_user: Option<&str>,
        entry: nos_devices::authgroups::AuthgroupEntryInput,
        author: &str,
    ) -> impl Future<
        Output = Result<(CommitNumber, nos_devices::authgroups::AuthgroupSummary), NorthError>,
    > + Send;

    /// Deletes an authgroup (`force == false` refuses if referenced by any device).
    fn delete_authgroup(
        &self,
        name: &str,
        force: bool,
        author: &str,
    ) -> impl Future<Output = Result<Option<CommitNumber>, NorthError>> + Send;

    /// Binds an existing inventory device to `authgroup`.
    fn set_device_authgroup(
        &self,
        id: &DeviceId,
        authgroup: &str,
        author: &str,
    ) -> impl Future<Output = Result<Option<CommitNumber>, NorthError>> + Send;

    /// Probes the remote SSH host key fingerprint (`SHA256:...`) without sending credentials.
    fn probe_device_host_key(
        &self,
        host: &str,
        port: u16,
        profile: &str,
    ) -> impl Future<Output = Result<String, NorthError>> + Send;

    /// Probes and reconciles the SSH host key of an existing device (`replace == false`: TOFU strict).
    fn fetch_device_host_key(
        &self,
        id: &DeviceId,
        replace: bool,
        author: &str,
    ) -> impl Future<Output = Result<OnboardingHostKeyOutcome, NorthError>> + Send;

    /// Probes and reconciles SSH host keys across multiple devices with bounded parallelism.
    fn fetch_devices_host_keys(
        &self,
        devices: &[DeviceId],
        replace: bool,
        max_parallel: usize,
        author: &str,
    ) -> impl Future<Output = Result<Vec<OnboardingBatchHostKeyItem>, NorthError>> + Send;
}

fn is_forbidden_inline_secret_flag(opt: &str) -> bool {
    matches!(
        option_name(opt),
        "--password"
            | "--remote-password"
            | "--secondary-password"
            | "--remote-secondary-password"
            | "--ssh-key"
            | "--private-key"
            | "--ssh-private-key"
            | "--passphrase"
            | "--ssh-passphrase"
    )
}

fn valid_env_var_name(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        && name.len() <= 64
}

/// Returns `true` when `args` (after global J1/J2 options) invokes an F2 southbound onboarding
/// command (`authgroup ...`, `devices fetch-host-keys ...`, `device <id> set-authgroup ...`,
/// `device <id> fetch-host-keys ...`, or `device <id> add ...` using `--authgroup` /
/// `--fetch-host-keys` / an inline secret flag).
pub fn is_onboarding_command(args: &[String]) -> bool {
    let Ok((_, remains)) = separate_globals_j2(args) else {
        return false;
    };
    match remains.first().map(String::as_str) {
        Some("authgroup") => true,
        Some("devices") => remains.get(1).map(String::as_str) == Some("fetch-host-keys"),
        Some("device") => match remains.get(2).map(String::as_str) {
            Some("set-authgroup" | "fetch-host-keys") => true,
            Some("add") => remains[3..].iter().any(|arg| {
                let flag = option_name(arg);
                matches!(flag, "--authgroup" | "--fetch-host-keys")
                    || is_forbidden_inline_secret_flag(arg)
            }),
            _ => false,
        },
        _ => false,
    }
}

/// Help section describing the F2 southbound onboarding commands.
pub fn help_onboarding() -> String {
    [
        "Southbound onboarding commands (F2):",
        "  nos-server [globals] authgroup list",
        "  nos-server [globals] authgroup show <name>",
        "  nos-server [globals] authgroup set <name> --remote-user <user> [--umap <local-user>] [--password-stdin | --password-env <VAR> | --password-file <PATH>] [--ssh-key-file <PATH> | --ssh-key-stdin] [--passphrase-env <VAR> | --passphrase-stdin] [--secondary-password-env <VAR> | --secondary-password-stdin] [--author <name>]",
        "  nos-server [globals] authgroup remove <name> [--force] [--author <name>]",
        "  nos-server [globals] device <id> add --host <h> --profile <p> [--port <n>] [--ned-id <id>] (--var-user <U> --var-password <P> | --authgroup <ag>) (--host-fingerprint <SHA256:...> | --fetch-host-keys) [--author <name>]",
        "  nos-server [globals] device <id> set-authgroup <ag> [--author <name>]",
        "  nos-server [globals] device <id> fetch-host-keys [--replace] [--author <name>]",
        "  nos-server [globals] devices fetch-host-keys [--device <id>...] [--replace] [--max-parallel <n>] [--author <name>]",
    ]
    .join("\n")
        + "\n"
}

/// Pure parser for F2 southbound onboarding commands (no I/O, no environment reads, never echoes
/// option values or potential secrets in errors).
pub fn parse_arguments_onboarding(args: &[String]) -> Result<OnboardingCommand, NorthError> {
    let (_, remains) = separate_globals_j2(args)?;
    let Some(head) = remains.first().map(String::as_str) else {
        return Err(usage("missing onboarding command"));
    };
    match head {
        "authgroup" => parse_authgroup_cmd(&remains[1..]),
        "devices" if remains.get(1).map(String::as_str) == Some("fetch-host-keys") => {
            parse_devices_fetch_host_keys(&remains[2..])
        }
        "device" => {
            let Some(raw_id) = remains.get(1) else {
                return Err(usage("missing <id> argument for device command"));
            };
            let id = DeviceId::new(raw_id).map_err(|e| NorthError::Usage {
                message: format!("invalid device <id>: {e}"),
            })?;
            let Some(sub) = remains.get(2).map(String::as_str) else {
                return Err(usage(format!("missing subcommand for device {id}")));
            };
            let sub_args = &remains[3..];
            match sub {
                "add" => parse_device_add_onboarding(id, sub_args),
                "set-authgroup" => parse_device_set_authgroup(id, sub_args),
                "fetch-host-keys" => parse_device_fetch_host_keys(id, sub_args),
                other => Err(usage(format!(
                    "unknown device onboarding subcommand '{}'",
                    option_name(other)
                ))),
            }
        }
        other => Err(usage(format!(
            "unknown onboarding command '{}'",
            option_name(other)
        ))),
    }
}

fn reject_if_inline_secret(opt: &str) -> Result<(), NorthError> {
    if is_forbidden_inline_secret_flag(opt) {
        return Err(NorthError::Usage {
            message: format!(
                "inline secret option '{}' is forbidden on the command line; supply secrets via --*-stdin, --*-env, or --*-file",
                option_name(opt)
            ),
        });
    }
    Ok(())
}

fn read_onboarding_value(
    args: &[String],
    idx: &mut usize,
    opt_name: &str,
    slot: &mut Option<String>,
) -> Result<(), NorthError> {
    if slot.is_some() {
        return Err(usage(format!("option {opt_name} is given twice")));
    }
    let Some(val) = args.get(*idx + 1) else {
        return Err(usage(format!("option {opt_name} expects a value")));
    };
    if val.starts_with("--") {
        return Err(usage(format!("option {opt_name} expects a value")));
    }
    *slot = Some(val.clone());
    *idx += 2;
    Ok(())
}

fn read_secret_source_env(
    args: &[String],
    idx: &mut usize,
    opt_name: &str,
    field_label: &str,
    slot: &mut Option<OnboardingSecretSource>,
) -> Result<(), NorthError> {
    if slot.is_some() {
        return Err(usage(format!(
            "only one source is allowed for {field_label}"
        )));
    }
    let Some(var_name) = args.get(*idx + 1) else {
        return Err(usage(format!(
            "option {opt_name} expects an environment variable name"
        )));
    };
    if !valid_env_var_name(var_name) {
        return Err(usage(format!(
            "option {opt_name} expects a valid environment variable name ([A-Za-z_][A-Za-z0-9_]*), never the secret itself"
        )));
    }
    *slot = Some(OnboardingSecretSource::Env(var_name.clone()));
    *idx += 2;
    Ok(())
}

fn read_secret_source_file(
    args: &[String],
    idx: &mut usize,
    opt_name: &str,
    field_label: &str,
    slot: &mut Option<OnboardingSecretSource>,
) -> Result<(), NorthError> {
    if slot.is_some() {
        return Err(usage(format!(
            "only one source is allowed for {field_label}"
        )));
    }
    let Some(path) = args.get(*idx + 1) else {
        return Err(usage(format!("option {opt_name} expects a file path")));
    };
    if path.starts_with("--") || path.is_empty() {
        return Err(usage(format!("option {opt_name} expects a file path")));
    }
    *slot = Some(OnboardingSecretSource::File(PathBuf::from(path)));
    *idx += 2;
    Ok(())
}

fn set_secret_source_stdin(
    idx: &mut usize,
    field_label: &str,
    slot: &mut Option<OnboardingSecretSource>,
) -> Result<(), NorthError> {
    if slot.is_some() {
        return Err(usage(format!(
            "only one source is allowed for {field_label}"
        )));
    }
    *slot = Some(OnboardingSecretSource::Stdin);
    *idx += 1;
    Ok(())
}

fn validate_authgroup_cli_name(raw: &str) -> Result<String, NorthError> {
    nos_devices::authgroups::AuthgroupName::new(raw)
        .map(|n| n.as_str().to_owned())
        .map_err(|_| {
            usage(
                "invalid authgroup name: expected 1..=64 ASCII characters in [A-Za-z0-9._-], starting with an alphanumeric character",
            )
        })
}

fn parse_authgroup_cmd(args: &[String]) -> Result<OnboardingCommand, NorthError> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(usage(
            "authgroup expects a subcommand (list, show, set, or remove)",
        ));
    };
    match sub {
        "list" => {
            if let Some(extra) = args.get(1) {
                reject_if_inline_secret(extra)?;
                if extra.starts_with('-') {
                    return Err(usage(format!(
                        "unknown option '{}' for authgroup list",
                        option_name(extra)
                    )));
                }
                return Err(usage("unexpected argument for authgroup list"));
            }
            Ok(OnboardingCommand::AuthgroupList)
        }
        "show" => {
            let Some(raw_name) = args.get(1) else {
                return Err(usage("authgroup show expects <name>"));
            };
            reject_if_inline_secret(raw_name)?;
            if raw_name.starts_with('-') {
                return Err(usage(format!(
                    "unknown option '{}' for authgroup show",
                    option_name(raw_name)
                )));
            }
            if let Some(extra) = args.get(2) {
                reject_if_inline_secret(extra)?;
                if extra.starts_with('-') {
                    return Err(usage(format!(
                        "unknown option '{}' for authgroup show",
                        option_name(extra)
                    )));
                }
                return Err(usage("unexpected argument for authgroup show"));
            }
            let name = validate_authgroup_cli_name(raw_name)?;
            Ok(OnboardingCommand::AuthgroupShow { name })
        }
        "remove" | "delete" => {
            let Some(raw_name) = args.get(1) else {
                return Err(usage("authgroup remove expects <name>"));
            };
            reject_if_inline_secret(raw_name)?;
            if raw_name.starts_with('-') {
                return Err(usage(format!(
                    "unknown option '{}' for authgroup remove",
                    option_name(raw_name)
                )));
            }
            let name = validate_authgroup_cli_name(raw_name)?;
            let mut force = false;
            let mut author = None;
            let rest = &args[2..];
            let mut idx = 0usize;
            while let Some(arg) = rest.get(idx) {
                reject_if_inline_secret(arg)?;
                match arg.as_str() {
                    "--force" => {
                        if force {
                            return Err(usage("option --force is given twice"));
                        }
                        force = true;
                        idx += 1;
                    }
                    "--author" => read_onboarding_value(rest, &mut idx, "--author", &mut author)?,
                    opt if opt.starts_with('-') => {
                        return Err(usage(format!(
                            "unknown option '{}' for authgroup remove",
                            option_name(opt)
                        )));
                    }
                    _ => return Err(usage("unexpected positional argument for authgroup remove")),
                }
            }
            Ok(OnboardingCommand::AuthgroupRemove {
                name,
                force,
                author,
            })
        }
        "set" => {
            let Some(raw_name) = args.get(1) else {
                return Err(usage("authgroup set expects <name>"));
            };
            reject_if_inline_secret(raw_name)?;
            if raw_name.starts_with('-') {
                return Err(usage(format!(
                    "authgroup set expects <name> before option '{}'",
                    option_name(raw_name)
                )));
            }
            let name = validate_authgroup_cli_name(raw_name)?;
            let mut remote_user = None;
            let mut umap = None;
            let mut password = None;
            let mut secondary_password = None;
            let mut ssh_key = None;
            let mut passphrase = None;
            let mut author = None;
            let rest = &args[2..];
            let mut idx = 0usize;
            while let Some(arg) = rest.get(idx) {
                reject_if_inline_secret(arg)?;
                match arg.as_str() {
                    "--remote-user" => {
                        read_onboarding_value(rest, &mut idx, "--remote-user", &mut remote_user)?
                    }
                    "--umap" => read_onboarding_value(rest, &mut idx, "--umap", &mut umap)?,
                    "--password-stdin" => {
                        set_secret_source_stdin(&mut idx, "password", &mut password)?
                    }
                    "--password-env" => read_secret_source_env(
                        rest,
                        &mut idx,
                        "--password-env",
                        "password",
                        &mut password,
                    )?,
                    "--password-file" => read_secret_source_file(
                        rest,
                        &mut idx,
                        "--password-file",
                        "password",
                        &mut password,
                    )?,
                    "--secondary-password-stdin" => set_secret_source_stdin(
                        &mut idx,
                        "secondary-password",
                        &mut secondary_password,
                    )?,
                    "--secondary-password-env" => read_secret_source_env(
                        rest,
                        &mut idx,
                        "--secondary-password-env",
                        "secondary-password",
                        &mut secondary_password,
                    )?,
                    "--ssh-key-stdin" => {
                        set_secret_source_stdin(&mut idx, "ssh-key", &mut ssh_key)?
                    }
                    "--ssh-key-file" => read_secret_source_file(
                        rest,
                        &mut idx,
                        "--ssh-key-file",
                        "ssh-key",
                        &mut ssh_key,
                    )?,
                    "--passphrase-stdin" => {
                        set_secret_source_stdin(&mut idx, "passphrase", &mut passphrase)?
                    }
                    "--passphrase-env" => read_secret_source_env(
                        rest,
                        &mut idx,
                        "--passphrase-env",
                        "passphrase",
                        &mut passphrase,
                    )?,
                    "--author" => read_onboarding_value(rest, &mut idx, "--author", &mut author)?,
                    opt if opt.starts_with('-') => {
                        return Err(usage(format!(
                            "unknown option '{}' for authgroup set",
                            option_name(opt)
                        )));
                    }
                    _ => {
                        return Err(usage(
                            "unexpected positional argument for authgroup set (secrets must never be passed as positional arguments)",
                        ));
                    }
                }
            }
            let remote_user = remote_user.ok_or_else(|| {
                usage("mandatory option --remote-user is missing for authgroup set")
            })?;
            if remote_user.trim().is_empty() || remote_user.chars().any(char::is_control) {
                return Err(usage("--remote-user must be a non-empty username"));
            }
            if let Some(ref u) = umap
                && (u.trim().is_empty() || u.chars().any(char::is_control))
            {
                return Err(usage("--umap must be a non-empty local username"));
            }
            if password.is_none() && ssh_key.is_none() {
                return Err(usage(
                    "authgroup set requires at least one credential source (--password-stdin|--password-env|--password-file or --ssh-key-file|--ssh-key-stdin)",
                ));
            }
            if passphrase.is_some() && ssh_key.is_none() {
                return Err(usage(
                    "--passphrase-env / --passphrase-stdin requires an SSH private key (--ssh-key-file or --ssh-key-stdin)",
                ));
            }
            let stdin_count = [&password, &secondary_password, &ssh_key, &passphrase]
                .into_iter()
                .filter(|src| matches!(src, Some(OnboardingSecretSource::Stdin)))
                .count();
            if stdin_count > 1 {
                return Err(usage(
                    "at most one --*-stdin secret source may be used per authgroup set command; combine stdin with --*-env or --*-file for additional fields",
                ));
            }
            Ok(OnboardingCommand::AuthgroupSet {
                name,
                remote_user,
                umap,
                password,
                secondary_password,
                ssh_key,
                passphrase,
                author,
            })
        }
        other => Err(usage(format!(
            "unknown authgroup subcommand '{}'",
            option_name(other)
        ))),
    }
}

fn parse_device_add_onboarding(
    id: DeviceId,
    sub_args: &[String],
) -> Result<OnboardingCommand, NorthError> {
    let mut host = None;
    let mut port = None;
    let mut profile = None;
    let mut ned_id = None;
    let mut var_user = None;
    let mut var_password = None;
    let mut authgroup = None;
    let mut host_fingerprint = None;
    let mut fetch_host_keys = false;
    let mut author = None;

    let mut idx = 0usize;
    while let Some(arg) = sub_args.get(idx) {
        reject_if_inline_secret(arg)?;
        match arg.as_str() {
            "--host" => read_onboarding_value(sub_args, &mut idx, "--host", &mut host)?,
            "--port" => {
                if port.is_some() {
                    return Err(usage("option --port is given twice"));
                }
                let mut raw = None;
                read_onboarding_value(sub_args, &mut idx, "--port", &mut raw)?;
                if let Some(v) = raw {
                    let p: u16 =
                        v.parse().ok().filter(|p| *p != 0).ok_or_else(|| {
                            usage("option --port expects an integer from 1 to 65535")
                        })?;
                    port = Some(p);
                }
            }
            "--profile" => read_onboarding_value(sub_args, &mut idx, "--profile", &mut profile)?,
            "--ned-id" => read_onboarding_value(sub_args, &mut idx, "--ned-id", &mut ned_id)?,
            "--var-user" => read_onboarding_value(sub_args, &mut idx, "--var-user", &mut var_user)?,
            "--var-password" => {
                read_onboarding_value(sub_args, &mut idx, "--var-password", &mut var_password)?
            }
            "--authgroup" => {
                read_onboarding_value(sub_args, &mut idx, "--authgroup", &mut authgroup)?
            }
            "--host-fingerprint" => read_onboarding_value(
                sub_args,
                &mut idx,
                "--host-fingerprint",
                &mut host_fingerprint,
            )?,
            "--fetch-host-keys" => {
                if fetch_host_keys {
                    return Err(usage("option --fetch-host-keys is given twice"));
                }
                fetch_host_keys = true;
                idx += 1;
            }
            "--author" => read_onboarding_value(sub_args, &mut idx, "--author", &mut author)?,
            opt if opt.starts_with('-') => {
                return Err(usage(format!(
                    "unknown option '{}' for device add",
                    option_name(opt)
                )));
            }
            _ => return Err(usage("unexpected argument for device add")),
        }
    }

    let host = host.ok_or_else(|| usage("mandatory option --host is missing for device add"))?;
    let profile = profile
        .or_else(|| ned_id.as_ref().map(|_| NED_ID_DEFAULT_PROFILE.to_owned()))
        .ok_or_else(|| usage("mandatory option --profile is missing for device add"))?;

    let credentials = match (authgroup, var_user, var_password) {
        (Some(ag), None, None) => {
            OnboardingDeviceCredentials::Authgroup(validate_authgroup_cli_name(&ag)?)
        }
        (Some(_), _, _) => {
            return Err(usage(
                "--authgroup cannot be combined with --var-user or --var-password",
            ));
        }
        (None, Some(u), Some(p)) => {
            if !valid_env_var_name(&u) || !valid_env_var_name(&p) {
                return Err(usage(
                    "--var-user and --var-password expect environment variable names ([A-Za-z_][A-Za-z0-9_]*)",
                ));
            }
            OnboardingDeviceCredentials::Environment {
                var_user: u,
                var_password: p,
            }
        }
        (None, _, _) => {
            return Err(usage(
                "device add requires either --authgroup <name> or both --var-user <VAR> and --var-password <VAR>",
            ));
        }
    };

    let host_key = match (host_fingerprint, fetch_host_keys) {
        (Some(_), true) => {
            return Err(usage(
                "--host-fingerprint and --fetch-host-keys are mutually exclusive",
            ));
        }
        (Some(fp), false) => OnboardingHostKeySource::Fingerprint(fp),
        (None, true) => OnboardingHostKeySource::FetchHostKeys,
        (None, false) => {
            return Err(usage(
                "device add requires either --host-fingerprint <SHA256:...> or --fetch-host-keys",
            ));
        }
    };

    Ok(OnboardingCommand::DeviceAdd {
        id,
        host,
        port,
        profile,
        ned_id,
        credentials,
        host_key,
        author,
    })
}

fn parse_device_set_authgroup(
    id: DeviceId,
    sub_args: &[String],
) -> Result<OnboardingCommand, NorthError> {
    let Some(raw_ag) = sub_args.first() else {
        return Err(usage("device <id> set-authgroup expects <authgroup>"));
    };
    reject_if_inline_secret(raw_ag)?;
    if raw_ag.starts_with('-') {
        return Err(usage(format!(
            "device <id> set-authgroup expects <authgroup>, found option '{}'",
            option_name(raw_ag)
        )));
    }
    let authgroup = validate_authgroup_cli_name(raw_ag)?;
    let mut author = None;
    let rest = &sub_args[1..];
    let mut idx = 0usize;
    while let Some(arg) = rest.get(idx) {
        reject_if_inline_secret(arg)?;
        match arg.as_str() {
            "--author" => read_onboarding_value(rest, &mut idx, "--author", &mut author)?,
            opt if opt.starts_with('-') => {
                return Err(usage(format!(
                    "unknown option '{}' for device set-authgroup",
                    option_name(opt)
                )));
            }
            _ => return Err(usage("unexpected argument for device set-authgroup")),
        }
    }
    Ok(OnboardingCommand::DeviceSetAuthgroup {
        id,
        authgroup,
        author,
    })
}

fn parse_device_fetch_host_keys(
    id: DeviceId,
    sub_args: &[String],
) -> Result<OnboardingCommand, NorthError> {
    let mut replace = false;
    let mut author = None;
    let mut idx = 0usize;
    while let Some(arg) = sub_args.get(idx) {
        reject_if_inline_secret(arg)?;
        match arg.as_str() {
            "--replace" => {
                if replace {
                    return Err(usage("option --replace is given twice"));
                }
                replace = true;
                idx += 1;
            }
            "--author" => read_onboarding_value(sub_args, &mut idx, "--author", &mut author)?,
            opt if opt.starts_with('-') => {
                return Err(usage(format!(
                    "unknown option '{}' for device fetch-host-keys",
                    option_name(opt)
                )));
            }
            _ => return Err(usage("unexpected argument for device fetch-host-keys")),
        }
    }
    Ok(OnboardingCommand::DeviceFetchHostKeys {
        id,
        replace,
        author,
    })
}

fn parse_devices_fetch_host_keys(sub_args: &[String]) -> Result<OnboardingCommand, NorthError> {
    let mut devices = Vec::new();
    let mut replace = false;
    let mut max_parallel = None;
    let mut author = None;
    let mut idx = 0usize;
    while let Some(arg) = sub_args.get(idx) {
        reject_if_inline_secret(arg)?;
        match arg.as_str() {
            "--device" => {
                let Some(raw) = sub_args.get(idx + 1) else {
                    return Err(usage("option --device expects a device <id>"));
                };
                if raw.starts_with("--") {
                    return Err(usage("option --device expects a device <id>"));
                }
                let id = DeviceId::new(raw).map_err(|e| NorthError::Usage {
                    message: format!("invalid device <id>: {e}"),
                })?;
                devices.push(id);
                idx += 2;
            }
            "--replace" => {
                if replace {
                    return Err(usage("option --replace is given twice"));
                }
                replace = true;
                idx += 1;
            }
            "--max-parallel" => {
                if max_parallel.is_some() {
                    return Err(usage("option --max-parallel is given twice"));
                }
                let mut raw = None;
                read_onboarding_value(sub_args, &mut idx, "--max-parallel", &mut raw)?;
                if let Some(v) = raw {
                    let n: usize =
                        v.parse()
                            .ok()
                            .filter(|n| (1..=64).contains(n))
                            .ok_or_else(|| {
                                usage("option --max-parallel expects an integer from 1 to 64")
                            })?;
                    max_parallel = Some(n);
                }
            }
            "--author" => read_onboarding_value(sub_args, &mut idx, "--author", &mut author)?,
            opt if opt.starts_with('-') => {
                return Err(usage(format!(
                    "unknown option '{}' for devices fetch-host-keys",
                    option_name(opt)
                )));
            }
            _ => return Err(usage("unexpected argument for devices fetch-host-keys")),
        }
    }
    Ok(OnboardingCommand::DevicesFetchHostKeys {
        devices,
        replace,
        max_parallel,
        author,
    })
}

fn read_single_line_secret<I: Read + ?Sized>(
    source: &OnboardingSecretSource,
    field_label: &str,
    entry: &mut I,
    env_lookup: &dyn Fn(&str) -> Option<String>,
) -> Result<nos_devices::authgroups::SecretBuffer, NorthError> {
    let mut raw = match source {
        OnboardingSecretSource::Stdin => {
            let mut buf = Vec::new();
            let mut byte = [0u8; 1];
            while buf.len() <= ONBOARDING_SECRET_MAX_BYTES + 1 {
                match entry.read(&mut byte) {
                    Ok(0) => break,
                    Ok(_) => {
                        if byte[0] == b'\n' {
                            break;
                        }
                        buf.push(byte[0]);
                    }
                    Err(e) => {
                        return Err(NorthError::Io {
                            path: PathBuf::from("standard input"),
                            message: e.to_string(),
                        });
                    }
                }
            }
            if buf.len() > ONBOARDING_SECRET_MAX_BYTES {
                buf.fill(0);
                std::hint::black_box(buf.as_slice());
                return Err(usage(format!(
                    "{field_label} read from standard input exceeds {ONBOARDING_SECRET_MAX_BYTES} bytes"
                )));
            }
            let s = String::from_utf8(buf).map_err(|_| {
                usage(format!(
                    "{field_label} read from standard input is not UTF-8"
                ))
            })?;
            s.trim_end_matches('\r').to_owned()
        }
        OnboardingSecretSource::Env(var_name) => env_lookup(var_name)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                usage(format!(
                    "environment variable '{var_name}' for {field_label} is unset or empty"
                ))
            })?,
        OnboardingSecretSource::File(path) => {
            let mut bytes = read_bounded_file(path, ONBOARDING_SECRET_MAX_BYTES + 2, true)?;
            let end = bytes
                .iter()
                .position(|b| *b == b'\n')
                .unwrap_or(bytes.len());
            bytes.truncate(end);
            if bytes.last() == Some(&b'\r') {
                bytes.pop();
            }
            String::from_utf8(bytes).map_err(|_| NorthError::Io {
                path: path.clone(),
                message: format!("{field_label} file is not valid UTF-8"),
            })?
        }
    };
    if raw.is_empty() {
        return Err(usage(format!("{field_label} must not be empty")));
    }
    if raw.len() > ONBOARDING_SECRET_MAX_BYTES {
        let mut bytes = std::mem::take(&mut raw).into_bytes();
        bytes.fill(0);
        std::hint::black_box(&bytes);
        return Err(usage(format!(
            "{field_label} exceeds {ONBOARDING_SECRET_MAX_BYTES} bytes"
        )));
    }
    Ok(nos_devices::authgroups::SecretBuffer::new(raw))
}

fn read_multiline_key_secret<I: Read + ?Sized>(
    source: &OnboardingSecretSource,
    entry: &mut I,
) -> Result<nos_devices::authgroups::SecretBuffer, NorthError> {
    let bytes = match source {
        OnboardingSecretSource::Stdin => {
            let mut buf = Vec::new();
            entry
                .take((ONBOARDING_SSH_KEY_MAX_BYTES + 1) as u64)
                .read_to_end(&mut buf)
                .map_err(|e| NorthError::Io {
                    path: PathBuf::from("standard input"),
                    message: e.to_string(),
                })?;
            if buf.len() > ONBOARDING_SSH_KEY_MAX_BYTES {
                let mut z = buf;
                z.fill(0);
                std::hint::black_box(&z);
                return Err(usage(format!(
                    "SSH private key read from standard input exceeds {ONBOARDING_SSH_KEY_MAX_BYTES} bytes"
                )));
            }
            buf
        }
        OnboardingSecretSource::File(path) => {
            read_bounded_file(path, ONBOARDING_SSH_KEY_MAX_BYTES, true)?
        }
        OnboardingSecretSource::Env(_) => {
            return Err(usage(
                "SSH private key does not accept an environment source",
            ));
        }
    };
    let text = String::from_utf8(bytes).map_err(|_| usage("SSH private key is not valid UTF-8"))?;
    if text.trim().is_empty() {
        return Err(usage("SSH private key must not be empty"));
    }
    Ok(nos_devices::authgroups::SecretBuffer::new(text))
}

/// Resolves any client-side secret inputs (`stdin`, `env`, `0600` files) for an onboarding command
/// into an ephemeral map suitable for transmission over a local `0600` Unix control socket.
pub fn pre_resolve_onboarding_secrets<I: Read + ?Sized>(
    args: &[String],
    entry: &mut I,
) -> Result<std::collections::BTreeMap<String, String>, NorthError> {
    pre_resolve_onboarding_secrets_with_env(args, entry, &|k| std::env::var(k).ok())
}

/// Like [`pre_resolve_onboarding_secrets`], with an injected environment lookup closure.
pub fn pre_resolve_onboarding_secrets_with_env<I: Read + ?Sized>(
    args: &[String],
    entry: &mut I,
    env_lookup: &dyn Fn(&str) -> Option<String>,
) -> Result<std::collections::BTreeMap<String, String>, NorthError> {
    let cmd = parse_arguments_onboarding(args)?;
    let mut map = std::collections::BTreeMap::new();
    if let OnboardingCommand::AuthgroupSet {
        password,
        secondary_password,
        ssh_key,
        passphrase,
        ..
    } = cmd
    {
        if let Some(src) = password {
            let sec = read_single_line_secret(&src, "password", entry, env_lookup)?;
            map.insert("password".to_owned(), sec.expose().to_owned());
        }
        if let Some(src) = secondary_password {
            let sec = read_single_line_secret(&src, "secondary-password", entry, env_lookup)?;
            map.insert("secondary_password".to_owned(), sec.expose().to_owned());
        }
        if let Some(src) = ssh_key {
            let sec = read_multiline_key_secret(&src, entry)?;
            map.insert("ssh_key".to_owned(), sec.expose().to_owned());
        }
        if let Some(src) = passphrase {
            let sec = read_single_line_secret(&src, "passphrase", entry, env_lookup)?;
            map.insert("passphrase".to_owned(), sec.expose().to_owned());
        }
    }
    Ok(map)
}

fn format_authgroup_entry_line(
    label: &str,
    summary: &nos_devices::authgroups::AuthgroupEntrySummary,
) -> String {
    let algo = summary.ssh_key_algorithm.as_deref().unwrap_or("-");
    let fp = summary.ssh_public_key_fingerprint.as_deref().unwrap_or("-");
    format!(
        "  {label}: remote-user={} password={} secondary-password={} ssh-key={} algorithm={algo} fingerprint={fp}\n",
        summary.remote_name,
        yes_no(summary.has_password),
        yes_no(summary.has_secondary_password),
        yes_no(summary.has_ssh_key),
    )
}

fn format_authgroup_detail(summary: &nos_devices::authgroups::AuthgroupSummary) -> String {
    let mut out = format!("authgroup {}\n", summary.name);
    if let Some(def) = &summary.default_map {
        out.push_str(&format_authgroup_entry_line("default-map", def));
    } else {
        out.push_str("  default-map: none\n");
    }
    for (local_user, u_sum) in &summary.umap {
        out.push_str(&format_authgroup_entry_line(
            &format!("umap[{local_user}]"),
            u_sum,
        ));
    }
    out
}

/// Executes an F2 southbound onboarding command, resolving secrets from `entry` and the process
/// environment.
pub async fn execute_onboarding<
    M: OnboardingEngine,
    I: Read + ?Sized,
    S: Write + ?Sized,
    E: Write + ?Sized,
>(
    args: &[String],
    engine: &M,
    entry: &mut I,
    output: &mut S,
    errors: &mut E,
) -> ExitCode {
    let resolved = match pre_resolve_onboarding_secrets(args, entry) {
        Ok(map) => map,
        Err(e) => return failure(errors, e),
    };
    execute_onboarding_resolved(args, engine, &resolved, output, errors).await
}

/// Executes an F2 southbound onboarding command with a custom environment lookup function.
pub async fn execute_onboarding_with_env<
    M: OnboardingEngine,
    I: Read + ?Sized,
    S: Write + ?Sized,
    E: Write + ?Sized,
>(
    args: &[String],
    engine: &M,
    entry: &mut I,
    env_lookup: &(dyn Fn(&str) -> Option<String> + Sync),
    output: &mut S,
    errors: &mut E,
) -> ExitCode {
    let resolved = { pre_resolve_onboarding_secrets_with_env(args, entry, env_lookup) };
    let resolved = match resolved {
        Ok(map) => map,
        Err(e) => return failure(errors, e),
    };
    execute_onboarding_resolved(args, engine, &resolved, output, errors).await
}

/// Executes an F2 southbound onboarding command using pre-resolved client secrets (used both
/// directly and by the `control_socket` daemon handler).
pub async fn execute_onboarding_resolved<
    M: OnboardingEngine,
    S: Write + ?Sized,
    E: Write + ?Sized,
>(
    args: &[String],
    engine: &M,
    resolved_secrets: &std::collections::BTreeMap<String, String>,
    output: &mut S,
    errors: &mut E,
) -> ExitCode {
    let cmd = match parse_arguments_onboarding(args) {
        Ok(c) => c,
        Err(e) => return failure(errors, e),
    };
    let default_author = engine.author_by_default();

    match cmd {
        OnboardingCommand::AuthgroupList => match engine.list_authgroups().await {
            Ok(mut list) => {
                list.sort_by(|a, b| a.name.cmp(&b.name));
                for item in &list {
                    let def_user = item
                        .default_map
                        .as_ref()
                        .map_or("-", |d| d.remote_name.as_str());
                    let has_pw = item.default_map.as_ref().is_some_and(|d| d.has_password);
                    let has_key = item.default_map.as_ref().is_some_and(|d| d.has_ssh_key);
                    let fp = item
                        .default_map
                        .as_ref()
                        .and_then(|d| d.ssh_public_key_fingerprint.as_deref())
                        .unwrap_or("-");
                    let umaps = if item.umap.is_empty() {
                        "-".to_owned()
                    } else {
                        item.umap.keys().cloned().collect::<Vec<_>>().join(",")
                    };
                    let _ = writeln!(
                        output,
                        "{}  default-user={}  password={}  ssh-key={}  fingerprint={}  umap={}",
                        item.name,
                        def_user,
                        yes_no(has_pw),
                        yes_no(has_key),
                        fp,
                        umaps
                    );
                }
                ExitCode::Success
            }
            Err(e) => failure(errors, e),
        },
        OnboardingCommand::AuthgroupShow { name } => match engine.get_authgroup(&name).await {
            Ok(Some(summary)) => {
                let _ = write!(output, "{}", format_authgroup_detail(&summary));
                ExitCode::Success
            }
            Ok(None) => failure(
                errors,
                NorthError::Device(Box::new(
                    nos_devices::errors::DeviceError::UnknownAuthgroup {
                        authgroup: name,
                        device: None,
                    },
                )),
            ),
            Err(e) => failure(errors, e),
        },
        OnboardingCommand::AuthgroupSet {
            name,
            remote_user,
            umap,
            password,
            secondary_password,
            ssh_key,
            passphrase,
            author,
        } => {
            let get_secret = |key: &str, expected: bool| {
                if !expected {
                    return Ok(None);
                }
                resolved_secrets
                    .get(key)
                    .map(|s| Some(nos_devices::authgroups::SecretBuffer::new(s.clone())))
                    .ok_or_else(|| usage(format!("missing pre-resolved secret for {key}")))
            };
            let entry_input = nos_devices::authgroups::AuthgroupEntryInput {
                remote_name: remote_user,
                remote_password: match get_secret("password", password.is_some()) {
                    Ok(v) => v,
                    Err(e) => return failure(errors, e),
                },
                remote_secondary_password: match get_secret(
                    "secondary_password",
                    secondary_password.is_some(),
                ) {
                    Ok(v) => v,
                    Err(e) => return failure(errors, e),
                },
                ssh_private_key_pem: match get_secret("ssh_key", ssh_key.is_some()) {
                    Ok(v) => v,
                    Err(e) => return failure(errors, e),
                },
                ssh_passphrase: match get_secret("passphrase", passphrase.is_some()) {
                    Ok(v) => v,
                    Err(e) => return failure(errors, e),
                },
            };
            let aut = author.as_deref().unwrap_or(&default_author);
            match engine
                .upsert_authgroup_entry(&name, umap.as_deref(), entry_input, aut)
                .await
            {
                Ok((commit, summary)) => {
                    let entry_sum = match umap.as_deref() {
                        Some(u) => summary.umap.get(u),
                        None => summary.default_map.as_ref(),
                    };
                    let fp_note = entry_sum
                        .and_then(|s| s.ssh_public_key_fingerprint.as_deref())
                        .map(|fp| format!(", ssh-key {fp}"))
                        .unwrap_or_default();
                    let target_note = match umap.as_deref() {
                        Some(u) => format!("umap[{u}]"),
                        None => "default-map".to_owned(),
                    };
                    let _ = writeln!(
                        output,
                        "authgroup {}: {} stored (encrypted, commit {commit}{fp_note})",
                        summary.name, target_note
                    );
                    ExitCode::Success
                }
                Err(e) => failure(errors, e),
            }
        }
        OnboardingCommand::AuthgroupRemove {
            name,
            force,
            author,
        } => {
            let aut = author.as_deref().unwrap_or(&default_author);
            match engine.delete_authgroup(&name, force, aut).await {
                Ok(Some(commit)) => {
                    let _ = writeln!(output, "authgroup {name}: removed (commit {commit})");
                    ExitCode::Success
                }
                Ok(None) => failure(
                    errors,
                    NorthError::Device(Box::new(
                        nos_devices::errors::DeviceError::UnknownAuthgroup {
                            authgroup: name,
                            device: None,
                        },
                    )),
                ),
                Err(e) => failure(errors, e),
            }
        }
        OnboardingCommand::DeviceAdd {
            id,
            host,
            port,
            profile,
            ned_id,
            credentials,
            host_key,
            author,
        } => {
            let effective_port = port.unwrap_or(830);
            let identifiers = match credentials {
                OnboardingDeviceCredentials::Environment {
                    var_user,
                    var_password,
                } => nos_devices::inventory::CredentialsSource::Environment {
                    user: var_user,
                    password: var_password,
                },
                OnboardingDeviceCredentials::Authgroup(ag) => {
                    match engine.get_authgroup(&ag).await {
                        Ok(Some(_)) => nos_devices::inventory::CredentialsSource::Authgroup(ag),
                        Ok(None) => {
                            return failure(
                                errors,
                                NorthError::Device(Box::new(
                                    nos_devices::errors::DeviceError::UnknownAuthgroup {
                                        authgroup: ag,
                                        device: Some(id),
                                    },
                                )),
                            );
                        }
                        Err(e) => return failure(errors, e),
                    }
                }
            };
            let fingerprint_host = match host_key {
                OnboardingHostKeySource::Fingerprint(fp) => fp,
                OnboardingHostKeySource::FetchHostKeys => {
                    match engine
                        .probe_device_host_key(&host, effective_port, &profile)
                        .await
                    {
                        Ok(fp) => fp,
                        Err(e) => return failure(errors, e),
                    }
                }
            };
            let device = Device {
                id: id.clone(),
                host,
                port: effective_port,
                profile,
                identifiers,
                fingerprint_host: fingerprint_host.clone(),
                capabilities: Vec::new(),
            };
            let aut = author.as_deref().unwrap_or(&default_author);
            let res = match ned_id {
                Some(ned) => engine.add_device_with_ned_id(device, &ned, aut).await,
                None => engine.add_device(device, aut).await,
            };
            match res {
                Ok(commit) => {
                    let _ = writeln!(
                        output,
                        "{id}: added (commit {commit}, host-key {fingerprint_host})"
                    );
                    ExitCode::Success
                }
                Err(e) => failure(errors, e),
            }
        }
        OnboardingCommand::DeviceSetAuthgroup {
            id,
            authgroup,
            author,
        } => {
            let aut = author.as_deref().unwrap_or(&default_author);
            match engine.set_device_authgroup(&id, &authgroup, aut).await {
                Ok(Some(commit)) => {
                    let _ = writeln!(
                        output,
                        "{id}: authgroup set to {authgroup} (commit {commit})"
                    );
                    ExitCode::Success
                }
                Ok(None) => {
                    let _ = writeln!(output, "{id}: authgroup unchanged ({authgroup})");
                    ExitCode::Success
                }
                Err(e) => failure(errors, e),
            }
        }
        OnboardingCommand::DeviceFetchHostKeys {
            id,
            replace,
            author,
        } => {
            let aut = author.as_deref().unwrap_or(&default_author);
            match engine.fetch_device_host_key(&id, replace, aut).await {
                Ok(OnboardingHostKeyOutcome::Updated {
                    fingerprint,
                    previous: Some(prev),
                    rotated: true,
                }) => {
                    let _ = writeln!(
                        output,
                        "{id}: SSH host key rotated ({prev} -> {fingerprint})"
                    );
                    ExitCode::Success
                }
                Ok(OnboardingHostKeyOutcome::Updated { fingerprint, .. }) => {
                    let _ = writeln!(output, "{id}: SSH host key recorded ({fingerprint})");
                    ExitCode::Success
                }
                Ok(OnboardingHostKeyOutcome::Unchanged { fingerprint }) => {
                    let _ = writeln!(output, "{id}: SSH host key unchanged ({fingerprint})");
                    ExitCode::Success
                }
                Ok(OnboardingHostKeyOutcome::ChangedRefused { expected, received }) => {
                    let _ = writeln!(
                        errors,
                        "error: {id}: SSH host key changed (expected {expected}, received {received}); refused by strict TOFU policy (re-run with --replace to rotate)"
                    );
                    ExitCode::Device
                }
                Err(e) => failure(errors, e),
            }
        }
        OnboardingCommand::DevicesFetchHostKeys {
            devices,
            replace,
            max_parallel,
            author,
        } => {
            let aut = author.as_deref().unwrap_or(&default_author);
            let par = max_parallel.unwrap_or(16);
            match engine
                .fetch_devices_host_keys(&devices, replace, par, aut)
                .await
            {
                Ok(items) => {
                    let mut any_failed = false;
                    for item in items {
                        let id = &item.device;
                        match item.outcome {
                            Ok(OnboardingHostKeyOutcome::Updated {
                                fingerprint,
                                previous: Some(prev),
                                rotated: true,
                            }) => {
                                let _ = writeln!(output, "{id}: rotated ({prev} -> {fingerprint})");
                            }
                            Ok(OnboardingHostKeyOutcome::Updated { fingerprint, .. }) => {
                                let _ = writeln!(output, "{id}: updated ({fingerprint})");
                            }
                            Ok(OnboardingHostKeyOutcome::Unchanged { fingerprint }) => {
                                let _ = writeln!(output, "{id}: unchanged ({fingerprint})");
                            }
                            Ok(OnboardingHostKeyOutcome::ChangedRefused { expected, received }) => {
                                any_failed = true;
                                let _ = writeln!(
                                    errors,
                                    "error: {id}: changed-refused (expected {expected}, received {received}; pass --replace to rotate)"
                                );
                            }
                            Err(reason) => {
                                any_failed = true;
                                let _ = writeln!(errors, "error: {id}: {reason}");
                            }
                        }
                    }
                    if any_failed {
                        ExitCode::Device
                    } else {
                        ExitCode::Success
                    }
                }
                Err(e) => failure(errors, e),
            }
        }
    }
}

#[cfg(test)]
mod j8_alias_tests {
    use super::{CommandJ8, parse_arguments_j8};
    use nos_txn::commit_queue::IdElement;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn parse_arguments_j8_accepts_commit_queue_and_show_commit_queue_aliases() {
        assert!(matches!(
            parse_arguments_j8(&args(&["show", "commit-queue"])),
            Ok(CommandJ8::QueueList(_))
        ));
        assert!(matches!(
            parse_arguments_j8(&args(&["show", "devices", "commit-queue"])),
            Ok(CommandJ8::QueueList(_))
        ));
        assert!(parse_arguments_j8(&args(&["show", "running-config"])).is_err());
        assert!(matches!(
            parse_arguments_j8(&args(&["commit-queue", "list"])),
            Ok(CommandJ8::QueueList(_))
        ));
        assert!(matches!(
            parse_arguments_j8(&args(&["commit-queue", "unlock", "7"])),
            Ok(CommandJ8::QueueUnlock(IdElement(7)))
        ));
        assert!(matches!(
            parse_arguments_j8(&args(&["help"])),
            Ok(CommandJ8::Help)
        ));
        assert!(parse_arguments_j8(&args(&["help", "extra"])).is_err());
    }
}
