//! Confirmed commit requested by the user, and automatic
//! return (contract J2 of WP203, body of WP217).
//!
//! `transaction apply --confirmed <s>` sends each device a confirmed commit with a token
//! `persist`; the **automatic return is the devices'** (`RFC6241-8.4.1-MUST-1`,
//! `-MUST-5`): the CLI runs a command then exits, no timer stays alive on the server side.
//! The store receives the config commit only at confirmation; before that, it has only markers.
//! The following commands (`confirm`, `cancel`, `state`, `resume`) check and close.
//!
//! # Wait marker
//!
//! Commit **without change**, written after re-reading the
//! provisional config. Message (the last line is the marker; what
//! precedes it is the user's message, possibly on several lines):
//!
//! ```text
//! <user message>
//!
//! transaction <id> : attente (jusqu'à <ms>, jeton <jeton>, équipements <r1,r2>)
//! ```
//!
//! `<ms>`: Unix UTC milliseconds. `<token>`: `[A-Za-z0-9._-]{1,64}`. Devices sorted, separated by
//! a comma without space. Empty message: the marker alone. [`crate::tracked::parse_message`]
//! of J1 **does not recognize** this line (J1 unchanged): the start of each device thus stays
//! "open" for J1 (so `apply_plan` refuses). The author is that of the commit.
//!
//! ```
//! use nos_store::engine::Timestamp;
//! use nos_txn::confirmed::{parse_wait_message, wait_message, MarkWait};
//! use nos_txn::tracked::IdTransaction;
//!
//! # fn example() -> Result<(), nos_store::errors::StorageError> {
//! let mark = MarkWait {
//!     id: IdTransaction::from_value(7),
//!     until: Timestamp(1_700_000_090_000),
//!     token: "nos-0000000000000007".to_owned(),
//!     devices: vec![nos_store::engine::DeviceId::new("r1")?],
//!     message: "deploy 7".to_owned(),
//! };
//! let text = wait_message(&mark);
//! assert_eq!(parse_wait_message(&text), Some(mark));
//! # Ok(()) }
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use nos_connect::netconf_client::{Connector, DeviceSession};
use nos_data::diff::diff;
use nos_store::audit::{
    ActorIdentity, AuditEvent, EntryListener, EventKind, OperationPath, TouchPath,
};
use nos_store::engine::{CommitNumber, DeviceChange, DeviceId, NewCommit, Store, Timestamp};
use nos_store::history_log::LogFilter;

use crate::errors::TxnError;
use crate::tracked::IdTransaction;
use crate::tracked::{BrandKind, commit_message, parse_message};
use crate::transaction::{TransactionContext, TransactionResult};

fn commit_confirmed_event(
    author: &str,
    timestamp: Timestamp,
    id: IdTransaction,
    changes: &[DeviceChange],
) -> Result<AuditEvent, nos_store::errors::AuditError> {
    use nos_data::diff::ChangeKind;
    let actor = ActorIdentity::new_value(author, EntryListener::Internal)?;
    let mut event_item = AuditEvent::new(timestamp, actor, EventKind::Commit);
    event_item.transaction = Some(id.to_string());
    for change in changes {
        if let DeviceChange::Config {
            device, difference, ..
        } = change
        {
            for line in difference.changes() {
                if event_item.paths.len() >= 10_000 {
                    return Err(nos_store::errors::AuditError::LimitExceeded {
                        field: "chemins".to_owned(),
                        maximum: 10_000,
                    });
                }
                let operation = match line.kind {
                    ChangeKind::Created { .. } => OperationPath::Create,
                    ChangeKind::Deleted { .. } => OperationPath::Delete,
                    _ => OperationPath::Modify,
                };
                event_item.paths.push(TouchPath {
                    device: Some(device.clone()),
                    path: line.path.to_string(),
                    operation,
                    value: None,
                });
            }
        }
    }
    Ok(event_item)
}

/// Content of a wait marker.
///
/// ```
/// # fn example(m: &nos_txn::confirmed::MarkWait) {
/// assert!(!m.token.is_empty());
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MarkWait {
    /// Pending transaction.
    pub id: IdTransaction,
    /// Deadline, Unix UTC milliseconds.
    pub until: Timestamp,
    /// Token `persist` (`persist-id` of the confirmations).
    pub token: String,
    /// Devices pending, sorted.
    pub devices: Vec<DeviceId>,
    /// User's message (empty possible; several lines possible).
    pub message: String,
}

/// Text of the commit message of a wait marker (module format). `message` first (if
/// it is not empty), an empty line, then the line `transaction <id> : waiting (...)`.
///
/// ```no_run
/// # fn example(m: &nos_txn::confirmed::MarkWait) {
/// let text = nos_txn::confirmed::wait_message(m);
/// assert!(text.lines().last().is_some_and(|l| l.contains(" : attente (")));
/// # }
/// ```
pub fn wait_message(brand: &MarkWait) -> String {
    let path_prefix = if brand.message.is_empty() {
        String::new()
    } else {
        format!("{}\n\n", brand.message)
    };
    let devices = brand
        .devices
        .iter()
        .map(DeviceId::as_str)
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "{path_prefix}transaction {} : attente (jusqu'à {}, jeton {}, équipements {})",
        brand.id, brand.until.0, brand.token, devices
    )
}

/// Reads a wait marker: exactly the inverse of [`wait_message`]. `None` for any other
/// text (the four J1 formats included), without ever panicking.
///
/// ```no_run
/// assert!(nos_txn::confirmed::parse_wait_message("transaction 0000000000000001").is_none());
/// ```
pub fn parse_wait_message(message: &str) -> Option<MarkWait> {
    let line = message.trim_end_matches(['\n', '\r']).rsplit('\n').next()?;
    let remains = line.strip_prefix("transaction ")?;
    let (id, body) = remains.split_once(" : attente (jusqu'à ")?;
    let id = id.parse::<IdTransaction>().ok()?;
    let (deadline, remains) = body.split_once(", jeton ")?;
    let until = Timestamp(deadline.parse().ok()?);
    let (token, devices) = remains.split_once(", équipements ")?;
    let devices = devices.strip_suffix(')')?;
    if !valid_token(token) || devices.is_empty() {
        return None;
    }
    let mut ids = Vec::new();
    for text in devices.split(',') {
        ids.push(DeviceId::new(text).ok()?);
    }
    if ids.windows(2).any(|pair| pair[0] >= pair[1]) {
        return None;
    }
    let prior = message
        .trim_end_matches(['\n', '\r'])
        .rsplit_once('\n')
        .map_or("", |(path_prefix, _)| path_prefix);
    let origin = prior.strip_suffix('\n').unwrap_or(prior).to_owned();
    Some(MarkWait {
        id,
        until,
        token: token.to_owned(),
        devices: ids,
        message: origin,
    })
}

/// Status of a confirmation.
///
/// ```
/// use nos_txn::confirmed::ConfirmationState;
///
/// assert_ne!(ConfirmationState::Waiting, ConfirmationState::Expired);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfirmationState {
    /// The deadline has not passed: `confirm` and `cancel` are possible.
    Waiting,
    /// The deadline has passed, the closing is not written: `resume` checks and closes.
    Expired,
    /// The "confirmation in progress" marker is written: `confirm` started confirming the devices
    /// and has not finished (abrupt stop). This is **no longer** a wait: `resume` treats it as an
    /// interrupted transaction (return to the copy), and `confirm` can be **replayed**.
    InConfirmation,
}

/// "Confirmation in progress" marker, written (commit without change) **before** the first confirmation
/// of a device by `confirm`:
///
/// ```text
/// transaction <id> : confirmation en cours (jeton <jeton>)
/// ```
///
/// `parse_message` of J1 does not recognize it. Replaying `confirm` is allowed: a device already
/// confirmed (no pending commit) is accepted **if** its re-read has the hash `target` of the
/// start marker.
///
/// ```no_run
/// # fn example(id: nos_txn::tracked::IdTransaction) {
/// let m = nos_txn::confirmed::confirmation_in_progress_message(id, "nos-0000000000000001");
/// assert!(nos_txn::confirmed::parse_confirmation_message_in_progress(&m).is_some());
/// # }
/// ```
pub fn confirmation_in_progress_message(id: IdTransaction, token: &str) -> String {
    format!("transaction {id} : confirmation en cours (jeton {token})")
}

/// Re-reads the "confirmation in progress" marker: returns the identifier and the token; `None` for any other
/// text.
///
/// ```no_run
/// assert!(nos_txn::confirmed::parse_confirmation_message_in_progress("rien").is_none());
/// ```
pub fn parse_confirmation_message_in_progress(_message: &str) -> Option<(IdTransaction, String)> {
    let line = _message
        .trim_end_matches(['\n', '\r'])
        .rsplit('\n')
        .next()?;
    let remains = line.strip_prefix("transaction ")?;
    let (id, token) = remains.split_once(" : confirmation en cours (jeton ")?;
    let token = token.strip_suffix(')').filter(|token| valid_token(token))?;
    Some((id.parse().ok()?, token.to_owned()))
}

/// A confirmation that is not finished.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmationInProgress {
    /// Content of the wait marker (the most recent per
    /// transaction: an extension writes a new marker).
    pub brand: MarkWait,
    /// Author of the launch (of the wait marker).
    pub author: String,
    /// Commit of the wait marker.
    pub commit: CommitNumber,
    /// State at the requested instant.
    pub state: ConfirmationState,
}

/// Unfinished confirmations, **sorted from nearest to farthest
/// deadline** (tie: increasing identifier). Read-only on the journal,
/// **no connection**. `now` decides between `Waiting` and `Expired` (`until <= now`: expired). A
/// confirmation is finished by the final commit (success) or by the
/// closing of **all** its devices (cancelled, expired, resumed).
///
/// # Errors
///
/// [`TxnError::Storage`].
///
/// ```no_run
/// # fn example(m: &nos_store::engine::Store) -> Result<(), nos_txn::errors::TxnError> {
/// for c in nos_txn::confirmed::confirmations_state(m, nos_store::engine::Timestamp(1_700_000_000_000))? {
///     println!("{} : {:?}", c.brand.id, c.state);
/// }
/// # Ok(()) }
/// ```
pub fn confirmations_state(
    store: &Store,
    now: Timestamp,
) -> Result<Vec<ConfirmationInProgress>, TxnError> {
    let mut log = store
        .log(&LogFilter::default())
        .map_err(TxnError::Storage)?;
    log.sort_by_key(|c| c.number_value);
    let mut active_items: BTreeMap<IdTransaction, ConfirmationInProgress> = BTreeMap::new();
    let mut closures: BTreeMap<IdTransaction, BTreeSet<DeviceId>> = BTreeMap::new();
    for entry in log {
        if let Some(brand) = parse_wait_message(&entry.message) {
            let preserve_in_confirmation = active_items
                .get(&brand.id)
                .is_some_and(|existing| existing.state == ConfirmationState::InConfirmation);
            active_items.insert(
                brand.id,
                ConfirmationInProgress {
                    brand,
                    author: entry.author,
                    commit: entry.number_value,
                    state: if preserve_in_confirmation {
                        ConfirmationState::InConfirmation
                    } else {
                        ConfirmationState::Waiting
                    },
                },
            );
            continue;
        }
        if let Some((id, token)) = parse_confirmation_message_in_progress(&entry.message) {
            if let Some(active) = active_items.get_mut(&id)
                && active.brand.token == token
            {
                active.state = ConfirmationState::InConfirmation;
            }
            continue;
        }
        if let Some(m) = parse_message(&entry.message) {
            match m.kind {
                BrandKind::Success => {
                    active_items.remove(&m.id);
                }
                BrandKind::Closure { .. } => {
                    // Global closing of the J1 format. The per-device J2 closings are
                    // handled by the dedicated marker parsed below.
                    active_items.remove(&m.id);
                    closures.remove(&m.id);
                }
                _ => {}
            }
        }
        if let Some(m) = crate::transaction::parse_device_message(&entry.message)
            && match &m.kind {
                crate::transaction::DeviceBrandKind::Closure { .. } => true,
                crate::transaction::DeviceBrandKind::Failure { effect } => effect == "inchange",
            }
        {
            closures.entry(m.id).or_default().insert(m.device);
            if active_items.get(&m.id).is_some_and(|a| {
                closures
                    .get(&m.id)
                    .is_some_and(|e| a.brand.devices.iter().all(|d| e.contains(d)))
            }) {
                active_items.remove(&m.id);
            }
        }
    }
    let mut outcome: Vec<_> = active_items
        .into_values()
        .map(|mut c| {
            if c.state != ConfirmationState::InConfirmation {
                c.state = if c.brand.until <= now {
                    ConfirmationState::Expired
                } else {
                    ConfirmationState::Waiting
                };
            }
            c
        })
        .collect();
    outcome.sort_by(|a, b| {
        a.brand
            .until
            .cmp(&b.brand.until)
            .then(a.brand.id.cmp(&b.brand.id))
    });
    Ok(outcome)
}

/// Parameters of [`confirm`], [`cancel`] and [`extend`].
///
/// ```
/// use nos_txn::confirmed::OptionsConfirmation;
///
/// let o = OptionsConfirmation::new_items("alice");
/// assert!(o.message.is_none() && o.persist_id.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionsConfirmation {
    /// Author of the write (final commit or closings); non-empty.
    pub author: String,
    /// Message of the final commit; `None`: that of the launch. Ignored by `cancel` and `extend`.
    pub message: Option<String>,
    /// Token given by the user (`--persist-id`); `None`: that of the marker.
    /// Different from the marker's: `InvalidToken`, nothing is sent.
    pub persist_id: Option<String>,
    /// `cancel` only: overwrite a detected manual change (`--overwrite`, see `resume_transactions`).
    pub overwrite: bool,
}

impl OptionsConfirmation {
    /// Options with author only.
    ///
    /// ```
    /// assert_eq!(nos_txn::confirmed::OptionsConfirmation::new_items("a").author, "a");
    /// ```
    pub fn new_items(author: &str) -> OptionsConfirmation {
        OptionsConfirmation {
            author: author.to_owned(),
            message: None,
            persist_id: None,
            overwrite: false,
        }
    }
}

/// Report of a confirmation or a cancellation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmationReport {
    /// Transaction.
    pub id: IdTransaction,
    /// `WasApplied { version }` for `confirm`; `Waiting` for `extend`; `NothingToDo` for
    /// `cancel`.
    pub outcome: TransactionResult,
    /// Devices affected, sorted.
    pub devices: Vec<DeviceId>,
    /// Closing commits written by `cancel` (empty for `confirm`: the final commit closes everything).
    pub closures: Vec<CommitNumber>,
}

/// Confirms a pending transaction: checks without connection, fine locks, **"confirmation in
/// progress" marker** (written before the first confirmation), then per device: connection,
/// `lock`, confirmation (`commit` with `persist-id`), re-read, **verification of what is confirmed** (the
/// hash of the re-read, `empreinte_configuration`, must equal the hash `target` of the start marker; otherwise return
/// to the copy of **all** devices and `VerificationFailed`), unlocking; then **one** final commit of the
/// store (launch message or `options.message`, author of the **confirmation**). Same abort rules as `Transaction::apply`
/// (return to the copy, `IncompleteAbandon`). **Replayable** after a stop: a device already confirmed is
/// accepted if its re-read has the right hash.
///
/// `id` absent: the only pending confirmation (`AmbiguousConfirmation` if there are several,
/// `UnknownConfirmation` if there are none).
///
/// # Errors
///
/// `UnknownConfirmation`, `AmbiguousConfirmation`, `ConfirmationExpired` (nothing is sent),
/// `InvalidToken` (nothing is sent, the wait remains valid), `LockNotObtained`,
/// `DeviceFailure`, `VerificationFailed`, `UnrecordedCopy`, `IncompleteAbandon`.
///
/// ```no_run
/// # async fn example<C: nos_connect::netconf_client::Connector>(ctx: &nos_txn::transaction::TransactionContext<'_, C>) -> Result<(), nos_txn::errors::TxnError> {
/// use nos_txn::confirmed::{confirm, OptionsConfirmation};
/// let report = confirm(ctx, None, &OptionsConfirmation::new_items("alice")).await?;
/// println!("{:?}", report.outcome);
/// # Ok(()) }
/// ```
pub async fn confirm<C: Connector>(
    ctx: &TransactionContext<'_, C>,
    id: Option<IdTransaction>,
    options: &OptionsConfirmation,
) -> Result<ConfirmationReport, TxnError> {
    if options.author.is_empty() {
        return Err(author_empty());
    }
    let mut waiting = select(ctx.store, ctx.clock.now(), id)?;
    if waiting.state == ConfirmationState::Expired {
        return Err(TxnError::ConfirmationExpired {
            transaction: waiting.brand.id,
            until: waiting.brand.until,
        });
    }
    verify_token(
        waiting.brand.id,
        options
            .persist_id
            .as_deref()
            .unwrap_or(&waiting.brand.token),
        &waiting.brand.token,
    )?;
    let guard = ctx
        .locks
        .acquire(
            &waiting.brand.devices.iter().cloned().collect(),
            waiting.brand.id,
            ctx.settings.lock_timeout,
        )
        .await?;
    // The lock may have waited for a concurrent operation; re-read the terminal state after it.
    waiting = select(ctx.store, ctx.clock.now(), Some(waiting.brand.id))?;
    if waiting.state == ConfirmationState::Expired {
        return Err(TxnError::ConfirmationExpired {
            transaction: waiting.brand.id,
            until: waiting.brand.until,
        });
    }
    let token = options
        .persist_id
        .as_deref()
        .unwrap_or(&waiting.brand.token);
    verify_token(waiting.brand.id, token, &waiting.brand.token)?;
    let in_progress = NewCommit {
        author: options.author.clone(),
        message: confirmation_in_progress_message(waiting.brand.id, token),
        timestamp: ctx.clock.now(),
        changes: Vec::new(),
    };
    ctx.store
        .validate_commit(in_progress)
        .map_err(TxnError::Storage)?;
    let log = ctx
        .store
        .log(&LogFilter::default())
        .map_err(TxnError::Storage)?;
    let mut changes = Vec::new();
    let mut touched = Vec::new();
    for id_device in &waiting.brand.devices {
        let setup_res = (|| {
            let device = ctx
                .inventory
                .obtain(id_device)
                .map_err(|e| TxnError::Device(Box::new(e)))?
                .ok_or_else(|| TxnError::UnknownDevice {
                    device: id_device.clone(),
                })?;
            let schema = ctx.provider.schema(&device)?;
            let settings = ctx.provider.settings(&device)?;
            let copy = ctx
                .store
                .read_config(id_device, &schema)
                .map_err(TxnError::Storage)?
                .ok_or_else(|| TxnError::DeviceNotSynchronized {
                    device: id_device.clone(),
                })?;
            let target = ctx.ssh_target(&device)?;
            Ok::<_, TxnError>((device, schema, settings, copy, target))
        })();
        let (device, schema, settings, copy, target) = match setup_res {
            Ok(tuple) => tuple,
            Err(err) => {
                let failed_items =
                    rollback_confirmation(ctx, &waiting, token, &log, &options.author).await;
                if !failed_items.is_empty() {
                    return Err(TxnError::IncompleteAbandon {
                        transaction: waiting.brand.id,
                        devices: failed_items,
                        cause: Box::new(err),
                    });
                }
                return Err(err);
            }
        };
        let h_target = hash_target_start(&log, waiting.brand.id, id_device);
        let params = crate::application::ResumptionParameters {
            device: &device,
            target: &target,
            copy: &copy,
            schema: &schema,
            settings: &settings,
            token,
            mode: crate::transaction::mode_protection(&device, &settings),
            hash_target: h_target,
            overwrite: false,
            timeout: ctx.settings.prepare_timeout,
        };
        // The confirmed commit applied `running`, but `candidate` may still carry
        // the prepared edit; empty it before resuming its locks.
        let _ = clear_candidate(ctx, &device).await;
        match crate::application::confirm_by_token(ctx.connector, &params).await {
            Ok(reread_entry) => {
                let h = crate::application::fingerprint_local_configuration(
                    &reread_entry,
                    settings.defaults_mode,
                );
                if !h_target.is_some_and(|cible_attendue| h == cible_attendue) {
                    let err = match diff(&copy.tree, &reread_entry) {
                        Ok(difference) => TxnError::VerificationFailed {
                            device: id_device.clone(),
                            difference,
                        },
                        Err(data_err) => TxnError::Data(data_err),
                    };
                    let failed_items =
                        rollback_confirmation(ctx, &waiting, token, &log, &options.author).await;
                    if !failed_items.is_empty() {
                        return Err(TxnError::IncompleteAbandon {
                            transaction: waiting.brand.id,
                            devices: failed_items,
                            cause: Box::new(err),
                        });
                    }
                    return Err(err);
                }
                if let Err(err) = add_change_confirmation(
                    &mut changes,
                    id_device,
                    copy.version,
                    &copy.tree,
                    &reread_entry,
                ) {
                    let failed_items =
                        rollback_confirmation(ctx, &waiting, token, &log, &options.author).await;
                    if !failed_items.is_empty() {
                        return Err(TxnError::IncompleteAbandon {
                            transaction: waiting.brand.id,
                            devices: failed_items,
                            cause: Box::new(err),
                        });
                    }
                    return Err(err);
                }
                touched.push(id_device.clone());
            }
            Err(e) => {
                let cancellation_succeeded =
                    cancel_pending_commit(ctx.connector, &target, token).await;
                let reread_entry = if cancellation_succeeded {
                    None
                } else {
                    reread_after_confirmation::<C>(ctx, &device, &settings, &schema).await
                };
                let hash_matches = reread_entry.as_ref().is_some_and(|reread_entry| {
                    h_target.is_some_and(|expected_value| {
                        crate::application::fingerprint_local_configuration(
                            reread_entry,
                            settings.defaults_mode,
                        ) == expected_value
                    })
                });
                if confirmation_applied_after_error(cancellation_succeeded, hash_matches)
                    && let Some(reread_entry) = reread_entry
                {
                    if let Err(err) = add_change_confirmation(
                        &mut changes,
                        id_device,
                        copy.version,
                        &copy.tree,
                        &reread_entry,
                    ) {
                        let failed_items =
                            rollback_confirmation(ctx, &waiting, token, &log, &options.author)
                                .await;
                        if !failed_items.is_empty() {
                            return Err(TxnError::IncompleteAbandon {
                                transaction: waiting.brand.id,
                                devices: failed_items,
                                cause: Box::new(err),
                            });
                        }
                        return Err(err);
                    }
                    touched.push(id_device.clone());
                    continue;
                }
                let failed_items =
                    rollback_confirmation(ctx, &waiting, token, &log, &options.author).await;
                if !failed_items.is_empty() {
                    return Err(TxnError::IncompleteAbandon {
                        transaction: waiting.brand.id,
                        devices: failed_items,
                        cause: Box::new(e),
                    });
                }
                let exact_error = match e {
                    TxnError::DeviceFailure {
                        device,
                        step,
                        source,
                        ..
                    } => TxnError::DeviceFailure {
                        device,
                        step,
                        source,
                        effect: crate::errors::EffectOnDevice::Unchanged,
                    },
                    other => other,
                };
                return Err(exact_error);
            }
        }
    }
    let message = commit_message(
        options.message.as_deref().unwrap_or(&waiting.brand.message),
        waiting.brand.id,
    );
    let base_change = changes.iter().find_map(|change| match change {
        DeviceChange::Config {
            device,
            base: Some(base),
            ..
        } => Some((device.clone(), *base)),
        _ => None,
    });
    let timestamp = ctx.clock.now();
    let new_commit = NewCommit {
        author: options.author.clone(),
        message,
        timestamp,
        changes,
    };
    let commit: Result<CommitNumber, TxnError> = if let Some(audit) = ctx.audit {
        match commit_confirmed_event(
            &options.author,
            timestamp,
            waiting.brand.id,
            &new_commit.changes,
        ) {
            Ok(event) => audit
                .validate_commit_audited(new_commit, &[event])
                .map(|(number_value, _)| number_value)
                .map_err(|e| TxnError::Audit(Box::new(e))),
            Err(e) => Err(TxnError::Audit(Box::new(e))),
        }
    } else {
        ctx.store
            .validate_commit(new_commit)
            .map_err(TxnError::Storage)
    };
    let version = match commit {
        Ok(version) => version,
        Err(commit_err) => {
            let cause = match commit_err {
                TxnError::Storage(source) => {
                    if matches!(
                        &source,
                        nos_store::errors::StorageError::BaseObsolete { .. }
                            | nos_store::errors::StorageError::Data(_)
                            | nos_store::errors::StorageError::SchemaIncompatible { .. }
                    ) {
                        TxnError::Storage(source)
                    } else if let Some((device, base)) = base_change {
                        TxnError::UnrecordedCopy {
                            device,
                            base,
                            source: Box::new(source),
                        }
                    } else {
                        TxnError::Storage(source)
                    }
                }
                other => other,
            };
            if cause.copy_certainly_unchanged() {
                let failed_items =
                    rollback_confirmation(ctx, &waiting, token, &log, &options.author).await;
                if !failed_items.is_empty() {
                    return Err(TxnError::IncompleteAbandon {
                        transaction: waiting.brand.id,
                        devices: failed_items,
                        cause: Box::new(cause),
                    });
                }
            }
            return Err(cause);
        }
    };
    drop(guard);
    Ok(ConfirmationReport {
        id: waiting.brand.id,
        outcome: TransactionResult::WasApplied { version },
        devices: touched,
        closures: Vec::new(),
    })
}

fn add_change_confirmation(
    changes: &mut Vec<DeviceChange>,
    device: &DeviceId,
    version: CommitNumber,
    copy: &nos_data::tree::DataTree,
    reread_entry: &nos_data::tree::DataTree,
) -> Result<(), TxnError> {
    let difference = diff(copy, reread_entry).map_err(TxnError::Data)?;
    if !difference.is_empty() {
        changes.push(DeviceChange::Config {
            device: device.clone(),
            base: Some(version),
            difference,
        });
    }
    Ok(())
}

async fn reread_after_confirmation<C: Connector>(
    ctx: &TransactionContext<'_, C>,
    device: &nos_devices::inventory::Device,
    settings: &nos_connect::profile::EffectiveSettings,
    schema: &std::sync::Arc<nos_yang::context::YangContext>,
) -> Option<nos_data::tree::DataTree> {
    let target = ctx.ssh_target(device).ok()?;
    let mut session = ctx.connector.open(&target, None).await.ok()?;
    let tree = nos_devices::sync::read_device_config(&device.id, &mut session, settings, schema)
        .await
        .ok();
    let _ = session.close().await;
    tree
}

/// `true` if `cancel-commit` confirmed that a wait bearing this token still exists.
fn confirmation_applied_after_error(cancellation_succeeded: bool, hash_matches: bool) -> bool {
    !cancellation_succeeded && hash_matches
}

async fn cancel_pending_commit<C: Connector>(
    connector: &C,
    target: &nos_connect::netconf_transport::SshTarget,
    token: &str,
) -> bool {
    let Ok(mut session) = connector.open(target, None).await else {
        return false;
    };
    let outcome = session.cancel_commit(Some(token)).await.is_ok();
    let _ = session.close().await;
    outcome
}

/// Cancels a pending transaction: for each device `cancel-commit` with `persist-id`,
/// re-read (the copy is retrieved, otherwise restoration), closing `closing (annulée)` per device.
/// No config commit. Same errors as [`confirm`]; an unreachable device gives
/// `IncompleteAbandon` (its marker stays open).
///
/// ```no_run
/// # async fn example<C: nos_connect::netconf_client::Connector>(ctx: &nos_txn::transaction::TransactionContext<'_, C>) -> Result<(), nos_txn::errors::TxnError> {
/// use nos_txn::confirmed::{cancel, OptionsConfirmation};
/// let report = cancel(ctx, None, &OptionsConfirmation::new_items("alice")).await?;
/// println!("{} device(s) returned", report.devices.len());
/// # Ok(()) }
/// ```
pub async fn cancel<C: Connector>(
    ctx: &TransactionContext<'_, C>,
    id: Option<IdTransaction>,
    options: &OptionsConfirmation,
) -> Result<ConfirmationReport, TxnError> {
    if options.author.is_empty() {
        return Err(author_empty());
    }
    let mut waiting = select(ctx.store, ctx.clock.now(), id)?;
    if waiting.state == ConfirmationState::InConfirmation {
        return Err(TxnError::UnknownConfirmation {
            transaction: Some(waiting.brand.id),
        });
    }
    if waiting.state == ConfirmationState::Expired {
        return Err(TxnError::ConfirmationExpired {
            transaction: waiting.brand.id,
            until: waiting.brand.until,
        });
    }
    verify_token(
        waiting.brand.id,
        options
            .persist_id
            .as_deref()
            .unwrap_or(&waiting.brand.token),
        &waiting.brand.token,
    )?;
    let guard = ctx
        .locks
        .acquire(
            &waiting.brand.devices.iter().cloned().collect(),
            waiting.brand.id,
            ctx.settings.lock_timeout,
        )
        .await?;
    waiting = select(ctx.store, ctx.clock.now(), Some(waiting.brand.id))?;
    if waiting.state == ConfirmationState::InConfirmation {
        return Err(TxnError::UnknownConfirmation {
            transaction: Some(waiting.brand.id),
        });
    }
    if waiting.state == ConfirmationState::Expired {
        return Err(TxnError::ConfirmationExpired {
            transaction: waiting.brand.id,
            until: waiting.brand.until,
        });
    }
    let token = options
        .persist_id
        .as_deref()
        .unwrap_or(&waiting.brand.token);
    verify_token(waiting.brand.id, token, &waiting.brand.token)?;
    let log = ctx
        .store
        .log(&LogFilter::default())
        .map_err(TxnError::Storage)?;
    let mut closures = Vec::new();
    let mut resolved_items = Vec::new();
    let mut problems = Vec::new();
    for id_device in &waiting.brand.devices {
        let outcome = async {
            let device = ctx
                .inventory
                .obtain(id_device)
                .map_err(|e| TxnError::Device(Box::new(e)))?
                .ok_or_else(|| TxnError::UnknownDevice {
                    device: id_device.clone(),
                })?;
            let schema = ctx.provider.schema(&device)?;
            let settings = ctx.provider.settings(&device)?;
            let copy = ctx
                .store
                .read_config(id_device, &schema)
                .map_err(TxnError::Storage)?
                .ok_or_else(|| TxnError::DeviceNotSynchronized {
                    device: id_device.clone(),
                })?;
            let target = ctx.ssh_target(&device)?;
            let params = crate::application::ResumptionParameters {
                device: &device,
                target: &target,
                copy: &copy,
                schema: &schema,
                settings: &settings,
                token,
                mode: crate::transaction::mode_protection(&device, &settings),
                hash_target: hash_target_start(&log, waiting.brand.id, id_device),
                overwrite: options.overwrite,
                timeout: ctx.settings.prepare_timeout,
            };
            crate::application::return_to_copy(ctx.connector, &params).await
        }
        .await;
        match outcome {
            Ok(_) => {
                let no = ctx
                    .store
                    .validate_commit(NewCommit {
                        author: options.author.clone(),
                        message: crate::transaction::closure_device_message(
                            waiting.brand.id,
                            id_device,
                            "annulée",
                        ),
                        timestamp: ctx.clock.now(),
                        changes: Vec::new(),
                    })
                    .map_err(TxnError::Storage)?;
                closures.push(no);
                resolved_items.push(id_device.clone());
            }
            Err(e) => problems.push((id_device.clone(), e)),
        }
    }
    drop(guard);
    if !problems.is_empty() {
        let mut problems = problems.into_iter();
        if let Some((first, cause)) = problems.next() {
            return Err(TxnError::IncompleteAbandon {
                transaction: waiting.brand.id,
                devices: std::iter::once(first)
                    .chain(problems.map(|(e, _)| e))
                    .collect(),
                cause: Box::new(cause),
            });
        }
    }
    Ok(ConfirmationReport {
        id: waiting.brand.id,
        outcome: TransactionResult::NothingToDo,
        devices: resolved_items,
        closures,
    })
}

/// Extends a wait: a **new confirmed commit** with `persist-id` and `persist` (same token,
/// unchanged) and the delay `timeout` is sent to each device (request to M6: `commit_confirmed_extended`),
/// then a new wait marker (same token) is written. "Now" is read **once, before
/// the first new confirmed commit**; the new deadline is this `now + timeout` (lower bound
/// of the actual deadline of each device, as at launch). If a device fails: `DeviceFailure`,
/// **no** new marker is written; the marker stays the one with the old deadline
/// (safe lower bound: devices already extended come back later than planned,
/// never earlier); `cancel` or `resume` bring everything back to the copy.
///
/// # Errors
///
/// Those of [`confirm`] (except `VerificationFailed`, `UnrecordedCopy`).
///
/// ```no_run
/// # async fn example<C: nos_connect::netconf_client::Connector>(ctx: &nos_txn::transaction::TransactionContext<'_, C>) -> Result<(), nos_txn::errors::TxnError> {
/// use std::time::Duration;
/// use nos_txn::confirmed::{extend, OptionsConfirmation};
/// let _ = extend(ctx, None, Duration::from_secs(120), &OptionsConfirmation::new_items("alice")).await?;
/// # Ok(()) }
/// ```
pub async fn extend<C: Connector>(
    ctx: &TransactionContext<'_, C>,
    id: Option<IdTransaction>,
    timeout: Duration,
    options: &OptionsConfirmation,
) -> Result<ConfirmationReport, TxnError> {
    if options.author.is_empty() {
        return Err(author_empty());
    }
    if timeout < Duration::from_secs(1) || timeout > Duration::from_secs(24 * 60 * 60) {
        return Err(TxnError::InvalidToken {
            transaction: id,
            reason: "extension delay out of bounds".into(),
        });
    }
    let mut waiting = select(ctx.store, ctx.clock.now(), id)?;
    if waiting.state == ConfirmationState::InConfirmation {
        return Err(TxnError::UnknownConfirmation {
            transaction: Some(waiting.brand.id),
        });
    }
    if waiting.state == ConfirmationState::Expired {
        return Err(TxnError::ConfirmationExpired {
            transaction: waiting.brand.id,
            until: waiting.brand.until,
        });
    }
    verify_token(
        waiting.brand.id,
        options
            .persist_id
            .as_deref()
            .unwrap_or(&waiting.brand.token),
        &waiting.brand.token,
    )?;
    let guard = ctx
        .locks
        .acquire(
            &waiting.brand.devices.iter().cloned().collect(),
            waiting.brand.id,
            ctx.settings.lock_timeout,
        )
        .await?;
    waiting = select(ctx.store, ctx.clock.now(), Some(waiting.brand.id))?;
    if waiting.state == ConfirmationState::InConfirmation {
        return Err(TxnError::UnknownConfirmation {
            transaction: Some(waiting.brand.id),
        });
    }
    if waiting.state == ConfirmationState::Expired {
        return Err(TxnError::ConfirmationExpired {
            transaction: waiting.brand.id,
            until: waiting.brand.until,
        });
    }
    let token = options
        .persist_id
        .as_deref()
        .unwrap_or(&waiting.brand.token);
    verify_token(waiting.brand.id, token, &waiting.brand.token)?;
    let now = ctx.clock.now();
    let until = Timestamp(
        now.0
            .saturating_add(timeout.as_millis().min(u64::MAX as u128) as u64),
    );
    for id_device in &waiting.brand.devices {
        let device = ctx
            .inventory
            .obtain(id_device)
            .map_err(|e| TxnError::Device(Box::new(e)))?
            .ok_or_else(|| TxnError::UnknownDevice {
                device: id_device.clone(),
            })?;
        let target = ctx.ssh_target(&device)?;
        let mut session =
            ctx.connector
                .open(&target, None)
                .await
                .map_err(|e| TxnError::DeviceFailure {
                    device: id_device.clone(),
                    step: "connexion".into(),
                    effect: crate::errors::EffectOnDevice::Unchanged,
                    source: Box::new(e),
                })?;
        session
            .commit_confirmed_extended(timeout, token, Some(token))
            .await
            .map_err(|e| TxnError::DeviceFailure {
                device: id_device.clone(),
                step: "commit".into(),
                effect: crate::errors::EffectOnDevice::Uncertain,
                source: Box::new(e),
            })?;
        let _ = session.close().await;
    }
    let brand = MarkWait {
        id: waiting.brand.id,
        until,
        token: token.to_owned(),
        devices: waiting.brand.devices.clone(),
        message: waiting.brand.message.clone(),
    };
    ctx.store
        .validate_commit(NewCommit {
            author: options.author.clone(),
            message: wait_message(&brand),
            timestamp: now,
            changes: Vec::new(),
        })
        .map_err(TxnError::Storage)?;
    drop(guard);
    Ok(ConfirmationReport {
        id: brand.id,
        outcome: TransactionResult::Waiting {
            until,
            persist_id: token.to_owned(),
        },
        devices: brand.devices,
        closures: Vec::new(),
    })
}

fn valid_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 64
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn author_empty() -> TxnError {
    TxnError::Storage(nos_store::errors::StorageError::InvalidIdentifier {
        value: String::new(),
        reason: "the author must not be empty".to_owned(),
    })
}

fn verify_token(id: IdTransaction, token: &str, expected: &str) -> Result<(), TxnError> {
    if !valid_token(token) || token != expected {
        return Err(TxnError::InvalidToken {
            transaction: Some(id),
            reason: "the token is invalid or does not match the wait".into(),
        });
    }
    Ok(())
}

fn select(
    store: &Store,
    now: Timestamp,
    id: Option<IdTransaction>,
) -> Result<ConfirmationInProgress, TxnError> {
    let states = confirmations_state(store, now)?;
    if let Some(id) = id {
        return states.into_iter().find(|c| c.brand.id == id).ok_or(
            TxnError::UnknownConfirmation {
                transaction: Some(id),
            },
        );
    }
    match states.len() {
        0 => Err(TxnError::UnknownConfirmation { transaction: None }),
        1 => states
            .into_iter()
            .next()
            .ok_or(TxnError::UnknownConfirmation { transaction: None }),
        _ => Err(TxnError::AmbiguousConfirmation {
            waiting: states.into_iter().map(|c| c.brand.id).collect(),
        }),
    }
}

fn hash_target_start(
    log: &[nos_store::history_log::CommitSummary],
    id: IdTransaction,
    device: &DeviceId,
) -> Option<crate::plan::PlanFingerprint> {
    log.iter().find(|c| parse_message(&c.message).is_some_and(|m| m.id == id && matches!(m.kind, BrandKind::Begin { device: ref eq, .. } if eq == device.as_str()))).and_then(|c| crate::transaction::message_target(&c.message))
}

async fn rollback_confirmation<C: Connector>(
    ctx: &TransactionContext<'_, C>,
    waiting: &ConfirmationInProgress,
    token: &str,
    log: &[nos_store::history_log::CommitSummary],
    author: &str,
) -> Vec<DeviceId> {
    let mut failed_items = Vec::new();
    for id_device in &waiting.brand.devices {
        let Ok(Some(device)) = ctx.inventory.obtain(id_device) else {
            failed_items.push(id_device.clone());
            continue;
        };
        let (Ok(schema), Ok(settings)) =
            (ctx.provider.schema(&device), ctx.provider.settings(&device))
        else {
            failed_items.push(id_device.clone());
            continue;
        };
        let Ok(Some(copy)) = ctx.store.read_config(id_device, &schema) else {
            failed_items.push(id_device.clone());
            continue;
        };
        let Ok(target) = ctx.ssh_target(&device) else {
            failed_items.push(id_device.clone());
            continue;
        };
        let params = crate::application::ResumptionParameters {
            device: &device,
            target: &target,
            copy: &copy,
            schema: &schema,
            settings: &settings,
            token,
            mode: crate::transaction::mode_protection(&device, &settings),
            hash_target: hash_target_start(log, waiting.brand.id, id_device),
            overwrite: true,
            timeout: ctx.settings.prepare_timeout,
        };
        if !matches!(params.mode, crate::transaction::ModeProtection::RunningOnly)
            && !clear_candidate(ctx, &device).await
        {
            failed_items.push(id_device.clone());
            continue;
        }
        if crate::application::return_to_copy(ctx.connector, &params)
            .await
            .is_err()
        {
            failed_items.push(id_device.clone());
            continue;
        }
        if ctx
            .store
            .validate_commit(NewCommit {
                author: author.to_owned(),
                message: crate::transaction::closure_device_message(
                    waiting.brand.id,
                    id_device,
                    "confirmation failed: return to the copy",
                ),
                timestamp: ctx.clock.now(),
                changes: Vec::new(),
            })
            .is_err()
        {
            failed_items.push(id_device.clone());
        }
    }
    failed_items
}

pub(crate) async fn clear_candidate<C: Connector>(
    ctx: &TransactionContext<'_, C>,
    device: &nos_devices::inventory::Device,
) -> bool {
    let Ok(target) = ctx.ssh_target(device) else {
        return false;
    };
    let Ok(mut session) = ctx.connector.open(&target, None).await else {
        return false;
    };
    let outcome = session.abandon().await.is_ok();
    let _ = session.close().await;
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_connect::netconf_client::{Connector, DeviceSession};
    use nos_connect::netconf_transport::{Authentication, HostVerification, Secret, SshTarget};
    use nos_testkit::sim_netconf::{Authentication as AuthSim, ConfigSimulator, Simulator};
    use std::sync::Arc;

    struct UnusedProvider;

    impl crate::transaction::DeviceProvider for UnusedProvider {
        fn schema(
            &self,
            _device: &nos_devices::inventory::Device,
        ) -> Result<Arc<nos_yang::context::YangContext>, TxnError> {
            Err(TxnError::InvalidSettings {
                field: "schema-test".to_owned(),
                reason: "unused".to_owned(),
            })
        }

        fn settings(
            &self,
            _device: &nos_devices::inventory::Device,
        ) -> Result<nos_connect::profile::EffectiveSettings, TxnError> {
            Err(TxnError::InvalidSettings {
                field: "settings-test".to_owned(),
                reason: "unused".to_owned(),
            })
        }
    }

    // exigence: NSO-TXN-CONFIRME-05
    #[tokio::test]
    async fn extend_accepts_minimal_timeout_of_one_second() {
        let store = Store::in_memory().expect("in-memory store");
        let connector = nos_connect::netconf_client::NetconfConnector::new();
        let locks = crate::locks::LockManager::new();
        let provider = UnusedProvider;
        let clock = crate::transaction::SystemClock;
        let context = TransactionContext::new(&store, &connector, &locks, &provider, &clock);

        assert!(matches!(
            extend(
                &context,
                None,
                Duration::from_secs(1),
                &OptionsConfirmation::new_items("alice")
            )
            .await,
            Err(TxnError::UnknownConfirmation { transaction: None })
        ));
    }

    // exigence: RFC6241-8.4.1-MUST-3
    #[test]
    fn reread_target_not_enough_if_cancel_commit_succeeds() {
        // A target still in running is not confirmed while the token is cancellable.
        assert!(!confirmation_applied_after_error(true, true));
        assert!(confirmation_applied_after_error(false, true));
        assert!(!confirmation_applied_after_error(false, false));
    }

    // exigence: BRIEF-TRACE-1
    #[test]
    fn confirmation_state_closes_after_device_closure() {
        let store = Store::in_memory().expect("in-memory store");
        let id = IdTransaction::from_value(217);
        let device = DeviceId::new("r1").expect("valid id");
        let brand = MarkWait {
            id,
            until: Timestamp(1_700_000_090_000),
            token: "persist-217".to_owned(),
            devices: vec![device.clone()],
            message: String::new(),
        };
        store
            .validate_commit(NewCommit {
                author: "alice".to_owned(),
                message: wait_message(&brand),
                timestamp: Timestamp(1_700_000_000_000),
                changes: Vec::new(),
            })
            .expect("wait marker written");
        assert_eq!(
            confirmations_state(&store, Timestamp(1_700_000_000_001))
                .expect("state")
                .len(),
            1
        );

        store
            .validate_commit(NewCommit {
                author: "alice".to_owned(),
                message: crate::transaction::closure_device_message(id, &device, "annulée"),
                timestamp: Timestamp(1_700_000_000_002),
                changes: Vec::new(),
            })
            .expect("closure written");
        assert!(
            confirmations_state(&store, Timestamp(1_700_000_000_003))
                .expect("state")
                .is_empty()
        );
    }

    // exigence: BRIEF-TEST-6
    #[test]
    fn selection_after_lock_observed_confirmation_already_terminated() {
        let store = Store::in_memory().expect("in-memory store");
        let id = IdTransaction::from_value(218);
        let brand = MarkWait {
            id,
            until: Timestamp(1_700_000_090_000),
            token: "persist-218".to_owned(),
            devices: vec![DeviceId::new("r1").expect("valid id")],
            message: String::new(),
        };
        store
            .validate_commit(NewCommit {
                author: "alice".to_owned(),
                message: wait_message(&brand),
                timestamp: Timestamp(1_700_000_000_000),
                changes: Vec::new(),
            })
            .expect("wait written");
        assert!(select(&store, Timestamp(1_700_000_000_001), Some(id)).is_ok());
        store
            .validate_commit(NewCommit {
                author: "alice".to_owned(),
                message: commit_message("confirmée", id),
                timestamp: Timestamp(1_700_000_000_002),
                changes: Vec::new(),
            })
            .expect("concurrent confirmation written");
        assert!(matches!(
            select(&store, Timestamp(1_700_000_000_003), Some(id)),
            Err(TxnError::UnknownConfirmation { .. })
        ));
    }

    // exigence: BRIEF-TEST-2
    #[test]
    fn denial_of_obsolete_base_is_certain_store_failure() {
        let error = TxnError::Storage(nos_store::errors::StorageError::BaseObsolete {
            device: DeviceId::new("r1").expect("valid id"),
            expected_value: Some(CommitNumber(1)),
            present: Some(CommitNumber(2)),
        });
        assert!(error.copy_certainly_unchanged());
    }

    // exigence: RFC6241-8.4.1-MUST-3
    #[tokio::test]
    async fn simulator_cancelable_wait_prevents_replayed_confirmation() {
        let user = "wp217-r1";
        let password = "mot-de-passe-test";
        let config = ConfigSimulator::new_j2(
            "sim-wp217-r1",
            AuthSim::Password {
                user: user.to_owned(),
                password: password.to_owned(),
            },
        );
        let sim = Simulator::start(config).await.expect("simulator started");
        let mut target = SshTarget::new_value(
            "127.0.0.1",
            user,
            Authentication::Password(Secret::new(password.to_owned())),
            HostVerification::Fingerprint(sim.fingerprint_host_key()),
        );
        target.port = sim.address().port();
        let connector = nos_connect::netconf_client::NetconfConnector::new();
        let mut session = connector.open(&target, None).await.expect("session opened");
        session
            .confirmed_commit(Duration::from_secs(30), Some("persist-r1"))
            .await
            .expect("confirmed commit pending");
        session.close().await.expect("session closed");

        assert!(cancel_pending_commit(&connector, &target, "persist-r1").await);

        let mut session = connector
            .open(&target, None)
            .await
            .expect("session reopened");
        session
            .confirmed_commit(Duration::from_secs(30), Some("persist-r1-confirmed"))
            .await
            .expect("second wait confirmed");
        session.close().await.expect("session closed");
        let mut session = connector
            .open(&target, None)
            .await
            .expect("session reopened");
        session
            .confirm_commit(Some("persist-r1-confirmed"))
            .await
            .expect("commit confirmation");
        session.close().await.expect("session closed");
        assert!(!cancel_pending_commit(&connector, &target, "persist-r1-confirmed").await);
        let mut absent_target = SshTarget::new_value(
            "127.0.0.1",
            user,
            Authentication::Password(Secret::new(password.to_owned())),
            HostVerification::Fingerprint(sim.fingerprint_host_key()),
        );
        absent_target.port = 1;
        assert!(!cancel_pending_commit(&connector, &absent_target, "persist-r1").await);
    }

    // exigence: BRIEF-TRACE-1
    #[test]
    fn marker_wait_keeps_multiline_message() {
        let brand = MarkWait {
            id: IdTransaction::from_value(0x2a),
            until: Timestamp(1_700_000_090_000),
            token: "jeton-42_a".to_owned(),
            devices: vec![
                DeviceId::new("r1").expect("valid id"),
                DeviceId::new("r2").expect("valid id"),
            ],
            message: "line 1\nline 2".to_owned(),
        };
        let text = wait_message(&brand);
        assert_eq!(parse_wait_message(&text), Some(brand));
        assert!(parse_message(&text).is_none());
    }

    // exigence: BRIEF-TRACE-1
    #[test]
    fn marker_wait_refuses_ambiguous_fields() {
        assert!(
            parse_wait_message(
                "transaction 0000000000000001 : attente (jusqu'à 3, jeton x,y, équipements r1)"
            )
            .is_none()
        );
        assert!(
            parse_wait_message(
                "transaction 0000000000000001 : attente (jusqu'à 3, jeton x, équipements r1,r1)"
            )
            .is_none()
        );
    }

    // exigence: BRIEF-TRACE-1
    #[test]
    fn marker_confirmation_in_progress_is_separated_from_j1() {
        let text =
            confirmation_in_progress_message(IdTransaction::from_value(7), "nos-0000000000000007");
        assert_eq!(
            parse_confirmation_message_in_progress(&text),
            Some((
                IdTransaction::from_value(7),
                "nos-0000000000000007".to_owned()
            ))
        );
        assert!(parse_message(&text).is_none());
    }

    // exigence: BRIEF-TRACE-1
    #[test]
    fn parsers_markers_reject_invalid_formats() {
        for text in [
            "",
            "without prefix",
            "transaction 0000000000000001 sans marqueur",
            "transaction id-invalide : attente (jusqu'à 3, jeton t, équipements r1)",
            "transaction 0000000000000001 : attente (jusqu'à x, jeton t, équipements r1)",
            "transaction 0000000000000001 : attente (jusqu'à 3, jeton t)",
            "transaction 0000000000000001 : attente (jusqu'à 3, jeton t, équipements)",
            "transaction 0000000000000001 : attente (jusqu'à 3, jeton t, équipements r1",
            "transaction 0000000000000001 : attente (jusqu'à 3, jeton , équipements r1)",
            "transaction 0000000000000001 : attente (jusqu'à 3, jeton t, équipements )",
            "transaction 0000000000000001 : attente (jusqu'à 3, jeton t, équipements mauvais id)",
            "transaction 0000000000000001 : attente (jusqu'à 3, jeton t, équipements r2,r1)",
        ] {
            assert!(parse_wait_message(text).is_none(), "accepted: {text}");
        }

        for text in [
            "",
            "without prefix",
            "transaction 0000000000000001 sans marqueur",
            "transaction id-invalide : confirmation en cours (jeton t)",
            "transaction 0000000000000001 : confirmation en cours (jeton t",
            "transaction 0000000000000001 : confirmation en cours (jeton )",
            "transaction 0000000000000001 : confirmation en cours (jeton t!)",
        ] {
            assert!(
                parse_confirmation_message_in_progress(text).is_none(),
                "accepted: {text}"
            );
        }
    }

    // exigence: BRIEF-TRACE-1
    #[test]
    fn confirmation_state_recognizes_in_progress_marker_and_global_closure() {
        let store = Store::in_memory().expect("in-memory store");
        let id = IdTransaction::from_value(219);
        let brand = MarkWait {
            id,
            until: Timestamp(1_700_000_090_000),
            token: "persist-219".to_owned(),
            devices: vec![DeviceId::new("r1").expect("valid id")],
            message: String::new(),
        };
        let timestamp = Timestamp(1_700_000_000_000);
        store
            .validate_commit(NewCommit {
                author: "alice".to_owned(),
                message: wait_message(&brand),
                timestamp,
                changes: Vec::new(),
            })
            .expect("wait written");
        store
            .validate_commit(NewCommit {
                author: "alice".to_owned(),
                message: confirmation_in_progress_message(id, "mauvais-jeton"),
                timestamp,
                changes: Vec::new(),
            })
            .expect("foreign marker written");
        assert_eq!(
            confirmations_state(&store, timestamp).expect("state")[0].state,
            ConfirmationState::Waiting
        );
        store
            .validate_commit(NewCommit {
                author: "alice".to_owned(),
                message: confirmation_in_progress_message(id, "persist-219"),
                timestamp,
                changes: Vec::new(),
            })
            .expect("in-progress confirmation written");
        assert_eq!(
            confirmations_state(&store, timestamp).expect("state")[0].state,
            ConfirmationState::InConfirmation
        );
        store
            .validate_commit(NewCommit {
                author: "alice".to_owned(),
                message: crate::tracked::closure_message(id, "annulée"),
                timestamp,
                changes: Vec::new(),
            })
            .expect("global closure written");
        assert!(
            confirmations_state(&store, timestamp)
                .expect("state")
                .is_empty()
        );
    }

    // exigence: BRIEF-PRUD-1
    #[test]
    fn author_empty_converted_to_typed_storage_error() {
        assert!(matches!(
            author_empty(),
            TxnError::Storage(nos_store::errors::StorageError::InvalidIdentifier {
                value,
                ..
            }) if value.is_empty()
        ));
    }

    #[test]
    fn confirmations_state_closes_on_unchanged_failure_and_protects_in_confirmation() {
        let Ok(store) = Store::in_memory() else {
            panic!("in-memory store");
        };
        let id1 = IdTransaction::from_value(901);
        let id2 = IdTransaction::from_value(902);
        let Ok(r1) = DeviceId::new("r1") else {
            panic!("valid id");
        };
        let Ok(r2) = DeviceId::new("r2") else {
            panic!("valid id");
        };
        let ts = Timestamp(1_700_000_000_000);

        // TXN-02: MarkWait followed by clean rollback (`échec (effet inchange)`) on all devices
        // must clear the wait from `confirmations_state` so no phantom confirmation remains.
        let brand1 = MarkWait {
            id: id1,
            until: Timestamp(ts.0 + 60_000),
            token: "tok-901".to_owned(),
            devices: vec![r1.clone(), r2.clone()],
            message: String::new(),
        };
        assert!(
            store
                .validate_commit(NewCommit {
                    author: "alice".to_owned(),
                    message: wait_message(&brand1),
                    timestamp: ts,
                    changes: Vec::new(),
                })
                .is_ok()
        );
        for dev in [&r1, &r2] {
            assert!(
                store
                    .validate_commit(NewCommit {
                        author: "alice".to_owned(),
                        message: crate::transaction::device_failure_message(
                            id1,
                            dev,
                            crate::errors::EffectOnDevice::Unchanged,
                        ),
                        timestamp: ts,
                        changes: Vec::new(),
                    })
                    .is_ok()
            );
        }
        let Ok(states1) = confirmations_state(&store, ts) else {
            panic!("state query");
        };
        assert!(
            states1.is_empty(),
            "cleanly aborted confirmed apply must not leave phantom Waiting confirmation"
        );

        // TXN-08: Once `InConfirmation`, a subsequent `MarkWait` must not downgrade state to `Waiting`.
        let brand2 = MarkWait {
            id: id2,
            until: Timestamp(ts.0 + 60_000),
            token: "tok-902".to_owned(),
            devices: vec![r1],
            message: String::new(),
        };
        assert!(
            store
                .validate_commit(NewCommit {
                    author: "alice".to_owned(),
                    message: wait_message(&brand2),
                    timestamp: ts,
                    changes: Vec::new(),
                })
                .is_ok()
        );
        assert!(
            store
                .validate_commit(NewCommit {
                    author: "bob".to_owned(),
                    message: confirmation_in_progress_message(id2, "tok-902"),
                    timestamp: ts,
                    changes: Vec::new(),
                })
                .is_ok()
        );
        let mut brand2_extended = brand2;
        brand2_extended.until = Timestamp(ts.0 + 120_000);
        assert!(
            store
                .validate_commit(NewCommit {
                    author: "carol".to_owned(),
                    message: wait_message(&brand2_extended),
                    timestamp: ts,
                    changes: Vec::new(),
                })
                .is_ok()
        );
        let Ok(states2) = confirmations_state(&store, ts) else {
            panic!("state query 2");
        };
        assert_eq!(states2.len(), 1);
        assert_eq!(states2[0].state, ConfirmationState::InConfirmation);
        assert_eq!(states2[0].author, "carol");
    }
}
