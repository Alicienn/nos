//! Application of a plan to a device (contract of WP106, implementation WP124).
//!
//! [`apply_plan`] controls the device, sends **exactly** the bytes of the plan, verifies by
//! re-reading, then records the new config. The config copy is written only **after**
//! the device's confirmation: the store never holds a state the device has not
//! accepted (`NSO-TXN-ATOMIQUE-02`). An intent marker written before the connection makes it possible to
//! find an interrupted transaction.
//!
//! # Exact order
//!
//! Without connection (scope `controle_plan`), in this order:
//!
//! 1. `plan.device == eq.id`, otherwise [`TxnError::DifferentDevice`];
//! 2. `options.author` non-empty (otherwise `Storage(InvalidIdentifier)`, the same error the store would give at the end,
//!    but before any sending); `options.schema.fingerprint()` equal to
//!    `plan.fingerprint_schema` (otherwise `Data(SchemaDifferent)`);
//! 3. `fingerprint_expected` (if data) equal to `plan.fingerprint`, otherwise `DifferentFingerprint`;
//! 4. `store.read_config(&plan.device, &options.schema)`: copy absent or version
//!    different from `plan.version_base` → `ExpiredPlan`; store error → `Storage`; the copy read
//!    (A) is kept for the sync check and the final commit;
//! 5. empty plan → `ApplicationReport { outcome: NothingToDo, .. }`; no connection, no commit;
//! 6. `unfinished_transactions(store, Some(&eq.id))` non-empty (start without end, or failure
//!    `uncertain` / `modified` not closed) → `UnfinishedTransaction`;
//! 7. `Inventory::ssh_target(eq)` (credentials variable absent → `Device`): local, without its own
//!    scope, within `controle_plan`;
//! 8. **start marker**: commit of the store **without change**, message
//!    [`crate::tracked::start_message`], author and timestamp from the options. Failure →
//!    `Storage` (effect `Unchanged`, nothing was sent);
//!
//! then, with connection:
//!
//! 9. `connector.open(&target, Some(observer))`, **a single** span `connection` per application;
//!    failure → `EchecEquipement { etape:
//!    "connexion", effet: Inchange }`;
//! 10. the `steps` of the plan, one by one, in order:
//!     - `CheckSync`: `lire_config_equipement(&plan.equipement, &mut session,
//!       &options.reglages, &options.schema)` (same decoding as M5, roots of the profile), then
//!       `compare(&copy A, &read_data, plan.defaults_mode)` (WP105). Non-empty difference → `OutOfSync`.
//!       Read error: `Connection { source }` → `EchecEquipement { etape: "controle_synchro",
//!       effet: Inchange }` ; `Donnees { source }` → `EchecEquipement` with
//!       `ConnectionError::Data(source)`; other → `Device`; always `Unchanged`;
//!     - `Edit` sends `plan.load` as is with `OptionsEdition { operation_defaut:
//!       Some(plan.operation_defaut), test: None, erreur: None }`;
//! 11. **re-read** right after the step of the effect point ([`crate::plan::effect_point_index`]) and **before** any
//!     `Unlock` of the plan: `read_device_config` (same arguments), then
//!     `compare(&plan.desired, &read_data, plan.defaults_mode)`. The remaining steps (`Unlock`)
//!     follow. An error of the re-read, **including `DataError`**, becomes
//!     `UnverifiedApplication { source: DeviceError }` (a `DataError` is stored in
//!     `DeviceError::Data`); never a "before contact" variant;
//! 12. closing of the session (`close-session`, once only, on all
//!     paths; a closing error is a `WARN` without effect);
//! 13. non-empty difference of the comparison →
//!     `VerificationFailed { difference }` (from the desired config to the re-read);
//! 14. empty difference → commit of the store: `NouveauCommit { auteur, message:
//!     message_de_commit(&options.message, plan.id), horodatage, changements: [Config { equipement,
//!     base: Some(plan.version_base), difference: diff(A, lue) }] }`. Copy and version are written
//!     together by the store (M1). Success → `Applied(number_value)`; this commit also closes the marker.
//!     Failure → `UnrecordedCopy`.
//!
//! On **each** failure after step 8, a closing failure commit ([`crate::tracked::failure_message`],
//! without change) is written **on a best-effort basis** (a write error is a `WARN`; it does not replace
//! the original error). A failure returned to the caller is thus always recorded with its effect;
//! a transaction whose start has no end is unfinished (abrupt stop or abandoned future). An
//! unfinished transaction, or one ended by a failure `uncertain` / `modified`, remains to be resolved until
//! an **explicit** closing (`close_transactions_unfinished`, called by `sync-from` and by
//! `device <id> acknowledge`).
//!
//! The final commit is made with `diff(A, read_data)` and **not** `plan.difference`: the latter is
//! computed between normalized forms (without default values) and does not always apply,
//! strictly, to a copy that contains default values; `diff(A, read_data)` applies by
//! construction. Consequence (invariant P7): after `Applied`, the copy is **equal to the re-read**,
//! that is to what `sync_from` would have written, and `check-sync` answers `InPhase`.
//!
//! # Sequences by datastore type
//!
//! Target `candidate` (always with lock), with `validate` (messages of `nos-connect` §2.3):
//!
//! ```text
//! (hello)  lock(candidate)  get-config(running)  edit-config(candidate, charge)  validate(candidate)
//!          commit  get-config(running)  unlock(candidate)  close-session
//! ```
//!
//! Target `running` without lock: `(hello) get-config edit-config(running, charge) get-config
//! close-session`. With lock: `lock(running)` before the first `get-config`, `unlock(running)`
//! after the re-read.
//!
//! # Effect point and cleanup
//!
//! The **effect point** is the sending of `commit` (target `candidate`) or of `edit-config` (target
//! `running`): [`crate::plan::effect_point_index`]. Before it, a failure leaves `running` intact; after it,
//! nothing is rolled back anymore.
//!
//! - failure **before** the effect point: [`cleanup_after_failure`] (`discard-changes` if `candidate`
//!   was touched, then `unlock`), only if `session.is_usable()`; otherwise closing the session releases
//!   the lock and, `candidate` always being locked, the uncommitted changes are abandoned
//!   (RFC 6241 §8.3.5.2);
//! - failure **of** the effect point: see [`crate::errors::EffectOnDevice::on_failure`]: `<rpc-error>` on
//!   `commit` → `running` unchanged (`RFC6241-8.3.4.1-MUST-1`), cleanup; otherwise `Uncertain`,
//!   no cleanup possible (session unusable), session closed;
//! - failure of a `unlock` of the plan **after** the re-read, or of a `unlock` / `discard-changes` of
//!   cleanup: warning (`WARN`, [`ApplicationReport::warnings`] on success); the
//!   closing of the session releases the lock;
//! - never an automatic new attempt of a step that modifies the device.
//!
//! In all failure cases the config copy is **unchanged** and the error returned says whether
//! the device is ([`TxnError::effect_on_device`]).
//!
//! # Failures
//!
//! | Failure | Device | Copy | Outcome | Remedy |
//! |---|---|---|---|---|
//! | start marker refused by the store | unchanged (nothing sent) | unchanged | `Storage` | reopen the store |
//! | connection impossible, host key, authentication | unchanged | unchanged | `DeviceFailure(connection)`, `Unchanged` | correct, retry |
//! | timeout or refusal on `lock` | unchanged | unchanged | `DeviceFailure(lock)`, `Unchanged`; session closed (timeout) or `<rpc-error>` without lock cleanup | retry |
//! | control read different from the copy | unchanged | unchanged | `OutOfSync`; `unlock` | `sync-from`, new plan |
//! | control read unreadable (cut, XML, out of schema) | unchanged | unchanged | `DeviceFailure(sync_control)`, `Unchanged` | retry |
//! | `<rpc-error>` to `edit-config` or `validate` | unchanged | unchanged | `DeviceFailure`, `Unchanged`; `discard-changes` then `unlock` | correct |
//! | cut or timeout at `edit-config` or `validate` | unchanged (lock released on closing, `candidate` abandoned) | unchanged | `DeviceFailure`, `Unchanged` | retry |
//! | `discard-changes` of cleanup fails | unchanged | unchanged | the original error; `WARN`; `unlock` attempted then closing (the released lock abandons `candidate`) | retry |
//! | `unlock` of cleanup fails | unchanged | unchanged | the original error; `WARN`; closing | retry |
//! | `commit` refused (`<rpc-error>`) | unchanged | unchanged | `DeviceFailure(commit)`, `Unchanged` | correct |
//! | `commit` without usable response (timeout, cut) | **possibly modified** | unchanged | `DeviceFailure(commit)`, `Uncertain`; closing "effect uncertain" | `check-sync`, then `sync-from` if drift |
//! | `commit` confirmed, re-read impossible | modified | unchanged | `UnverifiedApplication` | `sync-from` |
//! | `commit` confirmed, re-read decodable but `DataError` | modified | unchanged | `UnverifiedApplication` (`DeviceError::Data`) | `sync-from` |
//! | re-read different from the desired config | modified | unchanged | `VerificationFailed` | `compare-config`, `sync-from` |
//! | `unlock` of the plan fails after the re-read | modified and verified | written | success with warning | none |
//! | store: `BaseObsolete`, `Data`, `SchemaIncompatible` | modified, verified | **certainly** unchanged | `UnrecordedCopy` | `sync-from` |
//! | store: disk full, `Engine` "to reopen", `Io` | modified, verified | **to be re-read** after reopening (old or new, never intermediate) | `UnrecordedCopy` | reopen, `check-sync` |
//! | abrupt stop between confirmation and final commit | modified | unchanged | nothing sent to the caller; start marker without end | `unfinished_transactions`, `check-sync`, `sync-from` (which closes it); `apply_plan` refuses (`UnfinishedTransaction`) |
//! | two simultaneous `apply_plan` on the same device | the second: `lock` refused (`LockDenied`) | unchanged by the second | `DeviceFailure(lock)`; or, in the window before the marker, `UnfinishedTransaction` for the second; or `UnrecordedCopy(BaseObsolete)` if the lock did not apply (target `running` without lock) | retry |
//!
//! `NSO-TXN-ATOMIQUE-03` ("error response and absence of response handled the same way") is
//! held only **partially**: the config copy is never written in both cases, and the error is
//! typed; the **device** rollback on silence does not exist in J1 (it requires the confirmed
//! commit, J2, WP217): the error states it (`Uncertain`) instead of hiding it.
//!
//! # Cancellation of the future
//!
//! As soon as the effect point is reached, `apply_plan` arms a **guard `Drop`**: if the future is
//! abandoned before the end of the re-read, the guard emits a `ERROR` event (`effect = uncertain`, `step` = current
//! step, `device`) and does **not** write a closing (the start marker remains without closing:
//! the transaction is unfinished, visible through `unfinished_transactions`). The session is destroyed (the
//! transport closes, the lock is released). The store commit is a blocking call with no wait point:
//! a cancellation cannot cut it in two. No detached task is launched.
//!
//! # Reuse and timeouts
//!
//! One connection per application (J1). No global timeout: each operation has the timeout `response` of the
//! profile (`TimeoutExceeded`).
//!
//! ```no_run
//! use nos_connect::netconf_client::Connector;
//! use nos_devices::inventory::Device;
//! use nos_store::engine::Store;
//! use nos_txn::application::{apply_plan, ApplicationResult, OptionsApplication};
//! use nos_txn::plan::Plan;
//!
//! # async fn example<C: Connector>(plan: Plan, c: &C, eq: Device, store: Store, options: OptionsApplication)
//! #     -> Result<(), nos_txn::errors::TxnError> {
//! let report = apply_plan(&plan, c, &eq, &store, &options).await?;
//! match report.outcome {
//!     ApplicationResult::Applied(version) => println!("version {version}"),
//!     ApplicationResult::NothingToDo => println!("nothing to do"),
//! }
//! # Ok(()) }
//! ```

use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use nos_connect::errors::ConnectionError;
use nos_connect::netconf_client::{Connector, DeviceSession, ExchangeObserver, OptionsEdition};
use nos_connect::profile::EffectiveSettings;
use nos_data::diff::diff;
use nos_data::errors::DataError;
use nos_data::tree::{DataTree, IdDatastore};
use nos_devices::drifts::compare;
use nos_devices::errors::DeviceError;
use nos_devices::inventory::{Device, Inventory};
use nos_devices::sync::read_device_config;
use nos_store::engine::{CommitNumber, DeviceChange, DeviceId, NewCommit, Store, Timestamp};
use nos_store::errors::StorageError;
use nos_yang::context::YangContext;
use tracing::Instrument;

use crate::errors::{EffectOnDevice, TxnError};
use crate::plan::{Plan, PlanFingerprint, PlanStep, effect_point_index};
use crate::tracked::{
    COMMIT_SCOPE, CONNECTION_SCOPE, Chronology, FIELD_RESULT, IdTransaction, LOCK_SCOPE,
    PLAN_CONTROL_SCOPE, RECORDING_SCOPE, REREAD_SCOPE, RESULT_APPLIED, RESULT_FAILURE,
    RESULT_NOTHING_TO_DO, SCOPE_ABANDON, SEND_SCOPE, SYNC_CONTROL_SCOPE, TrackedEvent,
    UNLOCK_SCOPE, VALIDATION_SCOPE, commit_message, failure_message, start_message,
    unfinished_transactions,
};

/// Parameters of an application.
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_connect::profile::EffectiveSettings;
/// use nos_store::engine::Timestamp;
/// use nos_txn::application::OptionsApplication;
/// use nos_yang::context::YangContext;
///
/// # fn example(schema: Arc<YangContext>, settings: EffectiveSettings) {
/// let options = OptionsApplication::new_items(
///     "alice",
///     "ajoute lo1",
///     Timestamp(1_700_000_000_000),
///     schema,
///     settings,
/// );
/// assert!(options.fingerprint_expected.is_none());
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct OptionsApplication {
    /// Fingerprint that the user has seen; if it is given and differs from that of the plan,
    /// `DifferentFingerprint` without connection ("I apply what I have seen").
    pub fingerprint_expected: Option<PlanFingerprint>,
    /// Time of the store commit (provided by the caller, never read from the clock here).
    pub timestamp: Timestamp,
    /// Author of the commit; non-empty.
    pub author: String,
    /// Commit message; the transaction identifier is appended to it (`commit_message`).
    pub message: String,
    /// Device models: reading of the copy, decoding of the re-read.
    pub schema: Arc<YangContext>,
    /// Effective settings: `read_filters` and `defaults_mode` of the re-read and of the comparison.
    /// The sending, for its part, depends only on the plan.
    pub settings: EffectiveSettings,
    /// Master key for encrypted credentials (`None`: environment credentials only).
    pub master_key: Option<Arc<nos_devices::identifiers::MasterKey>>,
}

impl OptionsApplication {
    /// Options without expected fingerprint.
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use nos_connect::profile::EffectiveSettings;
    /// # use nos_store::engine::Timestamp;
    /// # use nos_txn::application::OptionsApplication;
    /// # use nos_yang::context::YangContext;
    /// # fn example(schema: Arc<YangContext>, settings: EffectiveSettings) {
    /// let o = OptionsApplication::new_items("bob", "", Timestamp(1), schema, settings);
    /// assert_eq!(o.author, "bob");
    /// # }
    /// ```
    pub fn new_items(
        author: &str,
        message: &str,
        timestamp: Timestamp,
        schema: Arc<YangContext>,
        settings: EffectiveSettings,
    ) -> OptionsApplication {
        OptionsApplication {
            fingerprint_expected: None,
            timestamp,
            author: author.to_owned(),
            message: message.to_owned(),
            schema,
            settings,
            master_key: None,
        }
    }

    /// Provides the master key used to read encrypted credentials.
    #[must_use]
    pub fn with_master_key(mut self, key: Arc<nos_devices::identifiers::MasterKey>) -> Self {
        self.master_key = Some(key);
        self
    }
}

/// Outcome of a successful application.
///
/// ```
/// use nos_store::engine::CommitNumber;
/// use nos_txn::application::ApplicationResult;
///
/// assert_ne!(ApplicationResult::Applied(CommitNumber(4)), ApplicationResult::NothingToDo);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplicationResult {
    /// Applied, verified and recorded: number of the store commit.
    Applied(CommitNumber),
    /// Empty plan: nothing sent, nothing recorded.
    NothingToDo,
}

/// A message sent to the device, as passed to the client (before splitting), captured by a
/// `ExchangeObserver`.
///
/// ```
/// use nos_txn::application::SentMessage;
///
/// let m = SentMessage { step: None, bytes: b"<hello/>".to_vec() };
/// assert!(m.step.is_none());
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct SentMessage {
    /// Step of the plan that produced this message (`CheckSync` included); `None` for the `<hello>`,
    /// the final re-read and `close-session`.
    pub step: Option<PlanStep>,
    /// Complete message (`<rpc>` envelope included). Contains the configuration sent: never
    /// log it.
    pub bytes: Vec<u8>,
}

impl std::fmt::Debug for SentMessage {
    /// The step and the **size** only: the bytes contain the configuration and are never
    /// displayed.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MessageEnvoye")
            .field("etape", &self.step)
            .field("octets", &self.bytes.len())
            .finish()
    }
}

/// Report of a successful or not-applicable application. A failure is a [`TxnError`], without report (its
/// chronology is read in the spans `tracing`).
///
/// On `Applied`, `sent` is, in order: the `<hello>` (`None`), one message per step of the plan
/// (`Some(step)`), with the re-read (`None`) inserted right after the effect-point step and before
/// the `Unlock`, then `close-session` (`None`). On `NothingToDo`: empty.
///
/// ```no_run
/// # fn example(report: nos_txn::application::ApplicationReport) {
/// println!("transaction {} : {} message(s)", report.id, report.sent.len());
/// for e in &report.chronology.0 {
///     println!("{} {:?}", e.step, e.duration);
/// }
/// # }
/// ```
#[derive(Clone)]
pub struct ApplicationReport {
    /// Identifier of the transaction (that of the plan).
    pub id: IdTransaction,
    /// Issue.
    pub outcome: ApplicationResult,
    /// Messages sent (see above).
    pub sent: Vec<SentMessage>,
    /// Steps executed, with durations.
    pub chronology: Chronology,
    /// Warnings with no consequence on the result (for example a `unlock` refused after a
    /// `commit` succeeded). Texts without configuration content. Added by the WP106 contract.
    pub warnings: Vec<String>,
}

impl std::fmt::Debug for ApplicationReport {
    /// Identifier, result and **sizes** (number and total of bytes of the messages, number
    /// of events and of warnings): never the content of the messages.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RapportApplication")
            .field("id", &self.id)
            .field("resultat", &self.outcome)
            .field("messages", &self.sent.len())
            .field(
                "octets_envoyes",
                &self.sent.iter().map(|m| m.bytes.len()).sum::<usize>(),
            )
            .field("etapes_suivies", &self.chronology.0.len())
            .field("avertissements", &self.warnings.len())
            .finish()
    }
}

/// A cleanup operation after a failure.
///
/// ```
/// use nos_data::tree::IdDatastore;
/// use nos_txn::application::Cleanup;
///
/// assert_ne!(Cleanup::Abandon, Cleanup::Unlock(IdDatastore::Candidate));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cleanup {
    /// `discard-changes` (scope `abandon`).
    Abandon,
    /// `unlock` of the datastore (scope `deverrouillage`).
    Unlock(IdDatastore),
}

/// Cleanup to attempt when the step at index `failure` of `steps` failed **before** the effect
/// point (pure function; the application executes it only if the session is still usable):
///
/// - `[Abandon]` first if a step `Edit(Candidate)` is at index `failure` or before
///   (the `edit-config` in failure may have left `candidate` half-modified);
/// - then `Unlock(d)` for each `LockAction(d)` of index **strictly lower** than `failure`
///   (the lock whose `lock` failed was not taken), in reverse order of the locks;
/// - nothing if `failure` is outside `steps`.
///
/// ```no_run
/// use nos_data::tree::IdDatastore::Candidate;
/// use nos_txn::application::{cleanup_after_failure, Cleanup};
/// use nos_txn::plan::PlanStep::*;
///
/// let steps = [LockAction(Candidate), Edit(Candidate), Validate(Candidate), ValidateCandidate, Unlock(Candidate)];
/// assert_eq!(
///     cleanup_after_failure(&steps, 2),
///     vec![Cleanup::Abandon, Cleanup::Unlock(Candidate)]
/// );
/// assert!(cleanup_after_failure(&steps, 0).is_empty());
/// ```
pub fn cleanup_after_failure(steps: &[PlanStep], failure: usize) -> Vec<Cleanup> {
    if failure >= steps.len() {
        return Vec::new();
    }
    let mut cleanups = Vec::new();
    let edit_candidate = steps[..=failure]
        .iter()
        .any(|e| matches!(e, PlanStep::Edit(IdDatastore::Candidate)));
    if edit_candidate {
        cleanups.push(Cleanup::Abandon);
    }
    for step in steps[..failure].iter().rev() {
        if let PlanStep::LockAction(ds) = step {
            cleanups.push(Cleanup::Unlock(*ds));
        }
    }
    cleanups
}

/// Extracts the underlying error if the error is wrapped in `ConnectionError::Operation`.
fn extract_connection_cause(e: ConnectionError) -> ConnectionError {
    match e {
        ConnectionError::Operation { source, .. } => extract_connection_cause(*source),
        other => other,
    }
}

/// Creates a step span child of the root span `transaction`.
fn create_step_span(parent: &tracing::Span, name: &'static str) -> tracing::Span {
    match name {
        PLAN_CONTROL_SCOPE => tracing::info_span!(parent: parent, "controle_plan"),
        RECORDING_SCOPE => tracing::info_span!(parent: parent, "enregistrement"),
        CONNECTION_SCOPE => tracing::info_span!(parent: parent, "connexion"),
        LOCK_SCOPE => tracing::info_span!(parent: parent, "verrou"),
        SYNC_CONTROL_SCOPE => tracing::info_span!(parent: parent, "controle_synchro"),
        SEND_SCOPE => tracing::info_span!(parent: parent, "envoi"),
        VALIDATION_SCOPE => tracing::info_span!(parent: parent, "validation"),
        COMMIT_SCOPE => tracing::info_span!(parent: parent, "commit"),
        REREAD_SCOPE => tracing::info_span!(parent: parent, "relecture"),
        UNLOCK_SCOPE => tracing::info_span!(parent: parent, "deverrouillage"),
        SCOPE_ABANDON => tracing::info_span!(parent: parent, "abandon"),
        _ => tracing::info_span!(parent: parent, "autre"),
    }
}

/// Emits a `ERROR` tracing event at the step level.
fn emit_error_tracked(
    device: &DeviceId,
    step: &'static str,
    effect: EffectOnDevice,
    tag: Option<&str>,
) {
    if let Some(t) = tag {
        tracing::error!(
            device = %device,
            step = %step,
            effect = %effect.label(),
            error_tag = %t,
            "step {step} failed"
        );
    } else {
        tracing::error!(
            device = %device,
            step = %step,
            effect = %effect.label(),
            "step {step} failed"
        );
    }
}

/// Writes a failure closing commit to the store on a best-effort basis.
fn write_closure_failure(
    store: &Store,
    id: IdTransaction,
    effect: EffectOnDevice,
    options: &OptionsApplication,
) {
    let commit = NewCommit {
        author: options.author.clone(),
        message: failure_message(id, effect),
        timestamp: options.timestamp,
        changes: Vec::new(),
    };
    if let Err(e) = store.validate_commit(commit) {
        tracing::warn!("could not record the failure marker: {e}");
    }
}

/// Session observer capturing the messages exchanged.
struct TxnObserver {
    current_step: std::sync::Mutex<Option<PlanStep>>,
    messages: std::sync::Mutex<Vec<SentMessage>>,
}

impl TxnObserver {
    fn new() -> Self {
        Self {
            current_step: std::sync::Mutex::new(None),
            messages: std::sync::Mutex::new(Vec::new()),
        }
    }

    fn define_step(&self, step: Option<PlanStep>) {
        if let Ok(mut g) = self.current_step.lock() {
            *g = step;
        }
    }

    fn recover_messages(&self) -> Vec<SentMessage> {
        self.messages.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl ExchangeObserver for TxnObserver {
    fn sent(&self, message: &[u8]) {
        let step = self.current_step.lock().ok().and_then(|g| *g);
        if let Ok(mut g) = self.messages.lock() {
            g.push(SentMessage {
                step,
                bytes: message.to_vec(),
            });
        }
    }

    fn received(&self, _message: &[u8]) {}
}

/// Guard `Drop` armed as soon as the effect point is reached.
struct DropGuard {
    armed: bool,
    device: String,
    step: &'static str,
}

impl DropGuard {
    fn new_value(device: String) -> Self {
        Self {
            armed: false,
            device,
            step: COMMIT_SCOPE,
        }
    }

    fn arm(&mut self, step: &'static str) {
        self.armed = true;
        self.step = step;
    }

    fn deactivate(&mut self) {
        self.armed = false;
    }
}

impl Drop for DropGuard {
    fn drop(&mut self) {
        if self.armed {
            tracing::error!(
                device = %self.device,
                step = %self.step,
                effect = "incertain",
                "future abandoned after the effect point"
            );
        }
    }
}

/// Executes the prescribed cleanups if the session is usable.
async fn execute_cleanup<S: DeviceSession>(
    session: &mut S,
    observer: &TxnObserver,
    span_parent: &tracing::Span,
    cleanups: &[Cleanup],
    t_start: Instant,
    chronology: &mut Vec<TrackedEvent>,
) {
    if !session.is_usable() {
        return;
    }
    observer.define_step(None);
    for op in cleanups {
        let step_name = match op {
            Cleanup::Abandon => SCOPE_ABANDON,
            Cleanup::Unlock(_) => UNLOCK_SCOPE,
        };
        let span = create_step_span(span_parent, step_name);
        let t0 = Instant::now();
        let start = t0.duration_since(t_start);

        let res = async {
            match op {
                Cleanup::Abandon => session.abandon().await,
                Cleanup::Unlock(ds) => session.unlock(*ds).await,
            }
        }
        .instrument(span.clone())
        .await;

        let duration = t0.elapsed();
        let tracked_result = match res {
            Ok(()) => Ok(()),
            Err(e) => {
                span.in_scope(|| {
                    tracing::warn!("cleanup step {step_name} failed: {e}");
                });
                Err(e.to_string())
            }
        };

        chronology.push(TrackedEvent {
            step: step_name,
            start,
            duration,
            outcome: tracked_result,
        });

        if !session.is_usable() {
            break;
        }
    }
}

/// Applies `plan` to the device `eq`: the exact order, the cleanups, the failures and the guarantees
/// are described in the module documentation. Summary:
///
/// - checks without connection (device, options, fingerprint, base version, empty plan);
/// - start marker, then opening of the session with a `ExchangeObserver`; execution of the
///   `steps` (sync check before sending); re-read before the `unlock`; closing; comparison;
///   store commit **last**;
/// - the config copy changes only if the result is `Applied`; the marker commits
///   (start, closing) carry no config change.
///
/// # Errors
///
/// All the variants of the [`TxnError`] application; each says which device, which step and
/// why, and [`TxnError::effect_on_device`] says what the device has become.
///
/// # Tracing
///
/// Root span `transaction` (`transaction_id`, `device`, `fingerprint_plan`) and one span per
/// step executed (module `tracked`); `ERROR` event on failure; no secret nor config content.
///
/// ```no_run
/// use nos_connect::netconf_client::Connector;
/// use nos_devices::inventory::Device;
/// use nos_store::engine::Store;
/// use nos_txn::application::{apply_plan, OptionsApplication};
/// use nos_txn::errors::TxnError;
/// use nos_txn::plan::Plan;
///
/// # async fn example<C: Connector>(plan: Plan, c: &C, eq: Device, store: Store, options: OptionsApplication) {
/// match apply_plan(&plan, c, &eq, &store, &options).await {
///     Ok(report) => println!("{:?}", report.outcome),
///     Err(e @ TxnError::VerificationFailed { .. }) => eprintln!("{e} (effect: {:?})", e.effect_on_device()),
///     Err(e) => eprintln!("{e}"),
/// }
/// # }
/// ```
pub async fn apply_plan<C: Connector>(
    plan: &Plan,
    connector: &C,
    eq: &Device,
    store: &Store,
    options: &OptionsApplication,
) -> Result<ApplicationReport, TxnError> {
    let span_root = tracing::info_span!(
        "transaction",
        transaction_id = %plan.id,
        device = %plan.device,
        empreinte_plan = %plan.fingerprint,
        result = tracing::field::Empty
    );
    apply_plan_internal(plan, connector, eq, store, options, None, span_root.clone())
        .instrument(span_root)
        .await
}

/// Applies and verifies a plan by atomically linking the copy commit to its audit entry.
pub async fn apply_plan_audited<C: Connector>(
    plan: &Plan,
    connector: &C,
    eq: &Device,
    store: &Store,
    options: &OptionsApplication,
    audit: &nos_store::audit::AuditLog,
) -> Result<ApplicationReport, TxnError> {
    let span = tracing::info_span!("transaction",transaction_id=%plan.id,device=%plan.device,empreinte_plan=%plan.fingerprint,result=tracing::field::Empty);
    apply_plan_internal(
        plan,
        connector,
        eq,
        store,
        options,
        Some(audit),
        span.clone(),
    )
    .instrument(span)
    .await
}

async fn apply_plan_internal<C: Connector>(
    plan: &Plan,
    connector: &C,
    eq: &Device,
    store: &Store,
    options: &OptionsApplication,
    audit: Option<&nos_store::audit::AuditLog>,
    span_root: tracing::Span,
) -> Result<ApplicationReport, TxnError> {
    let t_start = Instant::now();
    let mut chronology = Vec::new();
    let mut warnings = Vec::new();

    // 1 to 7: controle_plan
    let (target, copy_to) = {
        let span_ctrl = create_step_span(&span_root, PLAN_CONTROL_SCOPE);
        let _enter_ctrl = span_ctrl.enter();
        let t0_ctrl = Instant::now();
        let start_ctrl = t0_ctrl.duration_since(t_start);

        // 1. plan.equipement == eq.id
        if plan.device != eq.id {
            let err = TxnError::DifferentDevice {
                plan: plan.device.clone(),
                provided: eq.id.clone(),
            };
            emit_error_tracked(
                &plan.device,
                PLAN_CONTROL_SCOPE,
                EffectOnDevice::Unchanged,
                None,
            );
            drop(_enter_ctrl);
            drop(span_ctrl);
            span_root.record(FIELD_RESULT, RESULT_FAILURE);
            return Err(err);
        }

        // 2a. options.auteur non-empty
        if options.author.is_empty() {
            let err = TxnError::Storage(StorageError::InvalidIdentifier {
                value: String::new(),
                reason: "the author must not be empty".to_owned(),
            });
            emit_error_tracked(
                &plan.device,
                PLAN_CONTROL_SCOPE,
                EffectOnDevice::Unchanged,
                None,
            );
            drop(_enter_ctrl);
            drop(span_ctrl);
            span_root.record(FIELD_RESULT, RESULT_FAILURE);
            return Err(err);
        }

        // 2b. options.schema.empreinte() == plan.empreinte_schema
        let fingerprint_schema = options.schema.fingerprint();
        if fingerprint_schema != plan.fingerprint_schema {
            let err = TxnError::Data(DataError::SchemaDifferent {
                expected: plan.fingerprint_schema,
                found: fingerprint_schema,
            });
            emit_error_tracked(
                &plan.device,
                PLAN_CONTROL_SCOPE,
                EffectOnDevice::Unchanged,
                None,
            );
            drop(_enter_ctrl);
            drop(span_ctrl);
            span_root.record(FIELD_RESULT, RESULT_FAILURE);
            return Err(err);
        }

        // 3. empreinte_attendue (if given) == plan.empreinte
        if let Some(expected_value) = options.fingerprint_expected
            && expected_value != plan.fingerprint
        {
            let err = TxnError::DifferentFingerprint {
                expected_value,
                computed: plan.fingerprint,
            };
            emit_error_tracked(
                &plan.device,
                PLAN_CONTROL_SCOPE,
                EffectOnDevice::Unchanged,
                None,
            );
            drop(_enter_ctrl);
            drop(span_ctrl);
            span_root.record(FIELD_RESULT, RESULT_FAILURE);
            return Err(err);
        }

        // 4. magasin.lire_config
        let copy_opt = store
            .read_config(&plan.device, &options.schema)
            .map_err(TxnError::Storage);
        let copy = match copy_opt {
            Ok(Some(c)) => c,
            Ok(None) => {
                let err = TxnError::ExpiredPlan {
                    device: plan.device.clone(),
                    base: plan.version_base,
                    present: None,
                };
                emit_error_tracked(
                    &plan.device,
                    PLAN_CONTROL_SCOPE,
                    EffectOnDevice::Unchanged,
                    None,
                );
                drop(_enter_ctrl);
                drop(span_ctrl);
                span_root.record(FIELD_RESULT, RESULT_FAILURE);
                return Err(err);
            }
            Err(e) => {
                emit_error_tracked(
                    &plan.device,
                    PLAN_CONTROL_SCOPE,
                    EffectOnDevice::Unchanged,
                    None,
                );
                drop(_enter_ctrl);
                drop(span_ctrl);
                span_root.record(FIELD_RESULT, RESULT_FAILURE);
                return Err(e);
            }
        };

        if copy.version != plan.version_base {
            let err = TxnError::ExpiredPlan {
                device: plan.device.clone(),
                base: plan.version_base,
                present: Some(copy.version),
            };
            emit_error_tracked(
                &plan.device,
                PLAN_CONTROL_SCOPE,
                EffectOnDevice::Unchanged,
                None,
            );
            drop(_enter_ctrl);
            drop(span_ctrl);
            span_root.record(FIELD_RESULT, RESULT_FAILURE);
            return Err(err);
        }

        // 5. empty plan
        if plan.is_empty() {
            let duration_ctrl = t0_ctrl.elapsed();
            drop(_enter_ctrl);
            drop(span_ctrl);
            chronology.push(TrackedEvent {
                step: PLAN_CONTROL_SCOPE,
                start: start_ctrl,
                duration: duration_ctrl,
                outcome: Ok(()),
            });
            span_root.record(FIELD_RESULT, RESULT_NOTHING_TO_DO);
            return Ok(ApplicationReport {
                id: plan.id,
                outcome: ApplicationResult::NothingToDo,
                sent: Vec::new(),
                chronology: Chronology(chronology),
                warnings,
            });
        }

        // 6. unfinished transactions
        let unfinished = match unfinished_transactions(store, Some(&plan.device)) {
            Ok(unfinished) => unfinished,
            Err(e) => {
                emit_error_tracked(
                    &plan.device,
                    PLAN_CONTROL_SCOPE,
                    EffectOnDevice::Unchanged,
                    None,
                );
                drop(_enter_ctrl);
                drop(span_ctrl);
                span_root.record(FIELD_RESULT, RESULT_FAILURE);
                return Err(e);
            }
        };
        if let Some(t) = unfinished.first() {
            let err = TxnError::UnfinishedTransaction {
                device: plan.device.clone(),
                transaction: t.id,
                commit: t.commit,
            };
            emit_error_tracked(
                &plan.device,
                PLAN_CONTROL_SCOPE,
                EffectOnDevice::Unchanged,
                None,
            );
            drop(_enter_ctrl);
            drop(span_ctrl);
            span_root.record(FIELD_RESULT, RESULT_FAILURE);
            return Err(err);
        }

        // 7. Inventaire::cible_ssh(eq)
        let target = match Inventory::on(store).resolve_ssh_target(
            eq,
            options.master_key.as_deref(),
            (!options.author.is_empty()).then_some(options.author.as_str()),
        ) {
            Ok(c) => c,
            Err(e) => {
                let err = TxnError::Device(Box::new(e));
                emit_error_tracked(
                    &plan.device,
                    PLAN_CONTROL_SCOPE,
                    EffectOnDevice::Unchanged,
                    None,
                );
                drop(_enter_ctrl);
                drop(span_ctrl);
                span_root.record(FIELD_RESULT, RESULT_FAILURE);
                return Err(err);
            }
        };

        let duration_ctrl = t0_ctrl.elapsed();
        drop(_enter_ctrl);
        drop(span_ctrl);
        chronology.push(TrackedEvent {
            step: PLAN_CONTROL_SCOPE,
            start: start_ctrl,
            duration: duration_ctrl,
            outcome: Ok(()),
        });

        (target, copy)
    };

    // 8. Start marker
    {
        let span_recording = create_step_span(&span_root, RECORDING_SCOPE);
        let _whole_recording = span_recording.enter();
        let t0_recording = Instant::now();
        let recording_start = t0_recording.duration_since(t_start);

        let msg_begin = start_message(plan.id, &plan.device, &plan.fingerprint);
        let commit_start = NewCommit {
            author: options.author.clone(),
            message: msg_begin,
            timestamp: options.timestamp,
            changes: Vec::new(),
        };

        match store.validate_commit(commit_start) {
            Ok(_) => {
                let duration_recording = t0_recording.elapsed();
                drop(_whole_recording);
                drop(span_recording);
                chronology.push(TrackedEvent {
                    step: RECORDING_SCOPE,
                    start: recording_start,
                    duration: duration_recording,
                    outcome: Ok(()),
                });
            }
            Err(e) => {
                emit_error_tracked(
                    &plan.device,
                    RECORDING_SCOPE,
                    EffectOnDevice::Unchanged,
                    None,
                );
                let duration_recording = t0_recording.elapsed();
                drop(_whole_recording);
                drop(span_recording);
                chronology.push(TrackedEvent {
                    step: RECORDING_SCOPE,
                    start: recording_start,
                    duration: duration_recording,
                    outcome: Err(e.to_string()),
                });
                span_root.record(FIELD_RESULT, RESULT_FAILURE);
                return Err(TxnError::Storage(e));
            }
        }
    }

    // 9. Connection
    let observer = Arc::new(TxnObserver::new());
    let mut session = {
        let span_conn = create_step_span(&span_root, CONNECTION_SCOPE);
        let t0_conn = Instant::now();
        let start_conn = t0_conn.duration_since(t_start);

        let observation_trait: Arc<dyn ExchangeObserver> =
            Arc::clone(&observer) as Arc<dyn ExchangeObserver>;
        let res_conn = async { connector.open(&target, Some(observation_trait)).await }
            .instrument(span_conn.clone())
            .await;

        match res_conn {
            Ok(s) => {
                let duration_conn = t0_conn.elapsed();
                drop(span_conn);
                chronology.push(TrackedEvent {
                    step: CONNECTION_SCOPE,
                    start: start_conn,
                    duration: duration_conn,
                    outcome: Ok(()),
                });
                s
            }
            Err(e) => {
                let cause = extract_connection_cause(e);
                let err_txn = TxnError::DeviceFailure {
                    device: plan.device.clone(),
                    step: CONNECTION_SCOPE.to_string(),
                    source: Box::new(cause),
                    effect: EffectOnDevice::Unchanged,
                };
                span_conn.in_scope(|| {
                    emit_error_tracked(
                        &plan.device,
                        CONNECTION_SCOPE,
                        EffectOnDevice::Unchanged,
                        err_txn.rpc_label(),
                    );
                });
                let duration_conn = t0_conn.elapsed();
                chronology.push(TrackedEvent {
                    step: CONNECTION_SCOPE,
                    start: start_conn,
                    duration: duration_conn,
                    outcome: Err(err_txn.to_string()),
                });
                write_closure_failure(store, plan.id, EffectOnDevice::Unchanged, options);
                span_root.record(FIELD_RESULT, RESULT_FAILURE);
                return Err(err_txn);
            }
        }
    };

    // 10 & 11: Steps and re-read
    let point_effect = effect_point_index(&plan.steps);
    let mut guard = DropGuard::new_value(plan.device.to_string());
    let mut rereading_read: Option<DataTree> = None;

    for (i, step) in plan.steps.iter().enumerate() {
        if let Some(point) = point_effect
            && i > point
        {
            // Step after the effect point and the re-read (Deverrouiller)
            observer.define_step(Some(*step));
            let step_name = step.scope();
            let span = create_step_span(&span_root, step_name);
            let t0 = Instant::now();
            let start = t0.duration_since(t_start);

            let res = async {
                match step {
                    PlanStep::Unlock(ds) => session.unlock(*ds).await,
                    _ => Ok(()),
                }
            }
            .instrument(span.clone())
            .await;
            let duration = t0.elapsed();

            match res {
                Ok(()) => {
                    chronology.push(TrackedEvent {
                        step: step_name,
                        start,
                        duration,
                        outcome: Ok(()),
                    });
                }
                Err(e) => {
                    span.in_scope(|| {
                        tracing::warn!("unlock failed after re-read: {e}");
                    });
                    warnings.push(format!("unlock impossible: {e}"));
                    chronology.push(TrackedEvent {
                        step: step_name,
                        start,
                        duration,
                        outcome: Err(e.to_string()),
                    });
                }
            }
            drop(span);
            continue;
        }

        // Steps before or at the effect point
        observer.define_step(Some(*step));
        let is_effect_point = point_effect == Some(i);
        if is_effect_point {
            guard.arm(step.scope());
        }

        let step_name = step.scope();
        let span = create_step_span(&span_root, step_name);
        let t0 = Instant::now();
        let start = t0.duration_since(t_start);

        let step_result: Result<(), TxnError> = async {
            match step {
                PlanStep::LockAction(ds) => session.acquire_lock(*ds).await.map_err(|e| {
                    let effect = EffectOnDevice::on_failure(&plan.steps, i, &e);
                    let cause = extract_connection_cause(e);
                    TxnError::DeviceFailure {
                        device: plan.device.clone(),
                        step: step_name.to_string(),
                        source: Box::new(cause),
                        effect,
                    }
                }),
                PlanStep::CheckSync => {
                    match read_device_config(
                        &plan.device,
                        &mut session,
                        &options.settings,
                        &options.schema,
                    )
                    .await
                    {
                        Ok(read_data) => {
                            match compare(&copy_to.tree, &read_data, plan.defaults_mode) {
                                Ok(diff) => {
                                    if diff.is_empty() {
                                        Ok(())
                                    } else {
                                        Err(TxnError::OutOfSync {
                                            device: plan.device.clone(),
                                            difference: diff,
                                        })
                                    }
                                }
                                Err(e) => Err(TxnError::DeviceFailure {
                                    device: plan.device.clone(),
                                    step: step_name.to_string(),
                                    source: Box::new(ConnectionError::Data(e)),
                                    effect: EffectOnDevice::Unchanged,
                                }),
                            }
                        }
                        Err(DeviceError::Connection { source, .. }) => {
                            let cause = extract_connection_cause(source);
                            Err(TxnError::DeviceFailure {
                                device: plan.device.clone(),
                                step: step_name.to_string(),
                                source: Box::new(cause),
                                effect: EffectOnDevice::Unchanged,
                            })
                        }
                        Err(DeviceError::Data { source, .. }) => Err(TxnError::DeviceFailure {
                            device: plan.device.clone(),
                            step: step_name.to_string(),
                            source: Box::new(ConnectionError::Data(source)),
                            effect: EffectOnDevice::Unchanged,
                        }),
                        Err(other) => Err(TxnError::Device(Box::new(other))),
                    }
                }
                PlanStep::Edit(ds) => session
                    .edit(
                        *ds,
                        &plan.load,
                        &OptionsEdition {
                            default_operation: Some(plan.default_operation),
                            test: None,
                            error: None,
                        },
                    )
                    .await
                    .map_err(|e| {
                        let effect = EffectOnDevice::on_failure(&plan.steps, i, &e);
                        let cause = extract_connection_cause(e);
                        TxnError::DeviceFailure {
                            device: plan.device.clone(),
                            step: step_name.to_string(),
                            source: Box::new(cause),
                            effect,
                        }
                    }),
                PlanStep::Validate(ds) => session.validate(*ds).await.map_err(|e| {
                    let effect = EffectOnDevice::on_failure(&plan.steps, i, &e);
                    let cause = extract_connection_cause(e);
                    TxnError::DeviceFailure {
                        device: plan.device.clone(),
                        step: step_name.to_string(),
                        source: Box::new(cause),
                        effect,
                    }
                }),
                PlanStep::ValidateCandidate => session.validate_candidate().await.map_err(|e| {
                    let effect = EffectOnDevice::on_failure(&plan.steps, i, &e);
                    let cause = extract_connection_cause(e);
                    TxnError::DeviceFailure {
                        device: plan.device.clone(),
                        step: step_name.to_string(),
                        source: Box::new(cause),
                        effect,
                    }
                }),
                PlanStep::Unlock(ds) => session.unlock(*ds).await.map_err(|e| {
                    let effect = EffectOnDevice::on_failure(&plan.steps, i, &e);
                    let cause = extract_connection_cause(e);
                    TxnError::DeviceFailure {
                        device: plan.device.clone(),
                        step: step_name.to_string(),
                        source: Box::new(cause),
                        effect,
                    }
                }),
            }
        }
        .instrument(span.clone())
        .await;

        let duration = t0.elapsed();

        if let Err(err_txn) = step_result {
            let effect = err_txn.effect_on_device();
            span.in_scope(|| {
                emit_error_tracked(&plan.device, step_name, effect, err_txn.rpc_label());
            });
            chronology.push(TrackedEvent {
                step: step_name,
                start,
                duration,
                outcome: Err(err_txn.to_string()),
            });

            // Possible cleanup
            let cleanups = cleanup_after_failure(&plan.steps, i);
            execute_cleanup(
                &mut session,
                &observer,
                &span_root,
                &cleanups,
                t_start,
                &mut chronology,
            )
            .await;

            let _ = session.close().await;
            guard.deactivate();
            write_closure_failure(store, plan.id, effect, options);
            span_root.record(FIELD_RESULT, RESULT_FAILURE);
            return Err(err_txn);
        }

        // Successful step
        drop(span);
        chronology.push(TrackedEvent {
            step: step_name,
            start,
            duration,
            outcome: Ok(()),
        });

        // Immediate re-read if effect point
        if is_effect_point {
            guard.arm(REREAD_SCOPE);
            observer.define_step(None);
            let span_rel = create_step_span(&span_root, REREAD_SCOPE);
            let t0_rel = Instant::now();
            let start_rel = t0_rel.duration_since(t_start);

            let reread_result = async {
                read_device_config(
                    &plan.device,
                    &mut session,
                    &options.settings,
                    &options.schema,
                )
                .await
            }
            .instrument(span_rel.clone())
            .await;

            let relative_duration = t0_rel.elapsed();

            match reread_result {
                Ok(read_data) => {
                    drop(span_rel);
                    chronology.push(TrackedEvent {
                        step: REREAD_SCOPE,
                        start: start_rel,
                        duration: relative_duration,
                        outcome: Ok(()),
                    });
                    guard.deactivate();
                    rereading_read = Some(read_data);
                }
                Err(err_dev) => {
                    let err_txn = TxnError::UnverifiedApplication {
                        device: plan.device.clone(),
                        source: Box::new(err_dev),
                    };
                    span_rel.in_scope(|| {
                        emit_error_tracked(
                            &plan.device,
                            REREAD_SCOPE,
                            EffectOnDevice::Modified,
                            err_txn.rpc_label(),
                        );
                    });
                    chronology.push(TrackedEvent {
                        step: REREAD_SCOPE,
                        start: start_rel,
                        duration: relative_duration,
                        outcome: Err(err_txn.to_string()),
                    });
                    guard.deactivate();
                    let _ = session.close().await;
                    write_closure_failure(store, plan.id, EffectOnDevice::Modified, options);
                    span_root.record(FIELD_RESULT, RESULT_FAILURE);
                    return Err(err_txn);
                }
            }
        }
    }

    // 12. Session closing
    observer.define_step(None);
    if let Err(e) = session.close().await {
        tracing::warn!("could not close the NETCONF session: {e}");
    }

    // 13. Comparison with the desired config
    let read_data = match rereading_read {
        Some(l) => l,
        None => {
            let err_txn = TxnError::UnverifiedApplication {
                device: plan.device.clone(),
                source: Box::new(DeviceError::InventoryInvalid {
                    reason: format!(
                        "device {}: re-read missing after the effect point",
                        plan.device
                    ),
                }),
            };
            write_closure_failure(store, plan.id, EffectOnDevice::Modified, options);
            span_root.record(FIELD_RESULT, RESULT_FAILURE);
            return Err(err_txn);
        }
    };

    let diff_verify = match compare(&plan.desired, &read_data, plan.defaults_mode) {
        Ok(d) => d,
        Err(e) => {
            let err_txn = TxnError::UnverifiedApplication {
                device: plan.device.clone(),
                source: Box::new(DeviceError::Data {
                    device: plan.device.clone(),
                    source: e,
                }),
            };
            emit_error_tracked(
                &plan.device,
                REREAD_SCOPE,
                EffectOnDevice::Modified,
                err_txn.rpc_label(),
            );
            write_closure_failure(store, plan.id, EffectOnDevice::Modified, options);
            span_root.record(FIELD_RESULT, RESULT_FAILURE);
            return Err(err_txn);
        }
    };

    if !diff_verify.is_empty() {
        let err_txn = TxnError::VerificationFailed {
            device: plan.device.clone(),
            difference: diff_verify,
        };
        emit_error_tracked(
            &plan.device,
            REREAD_SCOPE,
            EffectOnDevice::Modified,
            err_txn.rpc_label(),
        );
        write_closure_failure(store, plan.id, EffectOnDevice::Modified, options);
        span_root.record(FIELD_RESULT, RESULT_FAILURE);
        return Err(err_txn);
    }

    // 14. Final commit in the store
    let span_recording = create_step_span(&span_root, RECORDING_SCOPE);
    let t0_recording = Instant::now();
    let recording_start = t0_recording.duration_since(t_start);

    let diff_read_a = match diff(&copy_to.tree, &read_data) {
        Ok(d) => d,
        Err(e) => {
            let duration_recording = t0_recording.elapsed();
            let err_txn = TxnError::UnrecordedCopy {
                device: plan.device.clone(),
                base: plan.version_base,
                source: Box::new(StorageError::Data(e)),
            };
            span_recording.in_scope(|| {
                emit_error_tracked(
                    &plan.device,
                    RECORDING_SCOPE,
                    EffectOnDevice::Modified,
                    err_txn.rpc_label(),
                );
            });
            write_closure_failure(store, plan.id, EffectOnDevice::Modified, options);
            chronology.push(TrackedEvent {
                step: RECORDING_SCOPE,
                start: recording_start,
                duration: duration_recording,
                outcome: Err(err_txn.to_string()),
            });
            span_root.record(FIELD_RESULT, RESULT_FAILURE);
            return Err(err_txn);
        }
    };

    let new_commit = NewCommit {
        author: options.author.clone(),
        message: commit_message(&options.message, plan.id),
        timestamp: options.timestamp,
        changes: vec![DeviceChange::Config {
            device: plan.device.clone(),
            base: Some(plan.version_base),
            difference: diff_read_a,
        }],
    };

    let res_commit = if let Some(audit) = audit {
        use nos_store::audit::{
            ActorIdentity, AuditEvent, EntryListener, EventKind, OperationPath, TouchPath,
        };
        (|| -> Result<CommitNumber, TxnError> {
            let actor = ActorIdentity::new_value(&options.author, EntryListener::Internal)
                .map_err(|e| TxnError::Audit(Box::new(e)))?;
            let mut event = AuditEvent::new(options.timestamp, actor, EventKind::Commit);
            event.transaction = Some(plan.id.to_string());
            for change in plan.difference.changes() {
                if event.paths.len() >= 10_000 {
                    return Err(TxnError::Audit(Box::new(
                        nos_store::errors::AuditError::LimitExceeded {
                            field: "chemins".to_owned(),
                            maximum: 10_000,
                        },
                    )));
                }
                let operation = match change.kind {
                    nos_data::diff::ChangeKind::Created { .. } => OperationPath::Create,
                    nos_data::diff::ChangeKind::Deleted { .. } => OperationPath::Delete,
                    _ => OperationPath::Modify,
                };
                event.paths.push(TouchPath {
                    device: Some(plan.device.clone()),
                    path: change.path.to_string(),
                    operation,
                    value: None,
                });
            }
            audit
                .validate_commit_audited(new_commit, &[event])
                .map(|(number_value, _)| number_value)
                .map_err(|e| TxnError::Audit(Box::new(e)))
        })()
    } else {
        store.validate_commit(new_commit).map_err(TxnError::Storage)
    };
    let duration_recording = t0_recording.elapsed();

    match res_commit {
        Ok(number) => {
            chronology.push(TrackedEvent {
                step: RECORDING_SCOPE,
                start: recording_start,
                duration: duration_recording,
                outcome: Ok(()),
            });
            span_root.record(FIELD_RESULT, RESULT_APPLIED);
            Ok(ApplicationReport {
                id: plan.id,
                outcome: ApplicationResult::Applied(number),
                sent: observer.recover_messages(),
                chronology: Chronology(chronology),
                warnings,
            })
        }
        Err(TxnError::Storage(e)) => {
            let err_txn = TxnError::UnrecordedCopy {
                device: plan.device.clone(),
                base: plan.version_base,
                source: Box::new(e),
            };
            span_recording.in_scope(|| {
                emit_error_tracked(
                    &plan.device,
                    RECORDING_SCOPE,
                    EffectOnDevice::Modified,
                    err_txn.rpc_label(),
                );
            });
            chronology.push(TrackedEvent {
                step: RECORDING_SCOPE,
                start: recording_start,
                duration: duration_recording,
                outcome: Err(err_txn.to_string()),
            });
            write_closure_failure(store, plan.id, EffectOnDevice::Modified, options);
            span_root.record(FIELD_RESULT, RESULT_FAILURE);
            Err(err_txn)
        }
        Err(e) => {
            let duration_recording = t0_recording.elapsed();
            span_recording.in_scope(|| {
                emit_error_tracked(
                    &plan.device,
                    RECORDING_SCOPE,
                    EffectOnDevice::Modified,
                    e.rpc_label(),
                )
            });
            chronology.push(TrackedEvent {
                step: RECORDING_SCOPE,
                start: recording_start,
                duration: duration_recording,
                outcome: Err(e.to_string()),
            });
            write_closure_failure(store, plan.id, EffectOnDevice::Modified, options);
            span_root.record(FIELD_RESULT, RESULT_FAILURE);
            Err(e)
        }
    }
}

// ================================================================================================
// J2 extensions (WP203 contract, body of WP216 and WP217): one operation per device, called
// by `transaction.rs` and `confirmed.rs`. `apply_plan` of J1 does not change.
// ================================================================================================

/// How far a device went in the transaction: decides what must be undone.
///
/// ```
/// use nos_txn::application::DeviceState;
///
/// assert_ne!(DeviceState::Intact, DeviceState::ProvisionalCommit);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DeviceState {
    /// Nothing sent that modifies anything (connection, lock, control read).
    Intact,
    /// `candidate` modified (`edit-config` sent), `running` intact: `discard-changes` is enough.
    EditedCandidate,
    /// Provisional confirmed commit done: `running` has the new config, rollback by `cancel-commit`
    /// (or by the device's timer).
    ProvisionalCommit,
    /// `commit` simple or `edit-config` on `running` done: rollback by `restore_copy` only.
    Applied,
    /// Confirmed: rollback by `restore_copy` only.
    Confirmed,
}

/// What a device operation needs. All the references live for the duration of the
/// transaction.
pub struct DeviceParameters<'a> {
    /// Device record.
    pub device: &'a nos_devices::inventory::Device,
    /// SSH target already built (`ssh_target` or `ssh_target_with`, before any marker).
    pub target: &'a nos_connect::netconf_transport::SshTarget,
    /// J1 plan of this device (payload, desired, defaults mode).
    pub plan: &'a Plan,
    /// J2 sequence of this device.
    pub sequence: &'a crate::transaction::DeviceSequence,
    /// Copy A read under lock (version = `plan.version_base`). For the **restoration** after a refusal
    /// `BaseObsolete` of the final commit, the caller provides the **current** copy of the store (re-read: it contains the
    /// concurrent write), not copy A.
    pub copy: &'a nos_store::engine::ConfigStored,
    /// Device models.
    pub schema: &'a Arc<YangContext>,
    /// Effective settings (read filters, `rollback-on-error`…).
    pub settings: &'a EffectiveSettings,
    /// Token `persist` / `persist-id`.
    pub token: &'a str,
    /// Maximum timeout of the preparation of this device (connection until "ready").
    pub prepare_timeout: std::time::Duration,
    /// Synchronizes the end of the sync checks between the devices of the transaction.
    pub sync_control: Option<Arc<TransactionSyncControl>>,
}

/// Barrier that prevents any edit until each device has passed its sync check.
pub struct TransactionSyncControl {
    expected_all: usize,
    semaphore: Arc<tokio::sync::Semaphore>,
    arrived: std::sync::atomic::AtomicUsize,
    cancelled: std::sync::atomic::AtomicBool,
    is_open: std::sync::atomic::AtomicBool,
    notification: tokio::sync::Notify,
}

impl TransactionSyncControl {
    /// Creates a barrier for the count of prepared devices.
    pub fn new_value(expected_all: usize) -> Self {
        Self::with_parallelism(expected_all, expected_all.max(1))
    }

    pub(crate) fn with_parallelism(expected_all: usize, parallelism: usize) -> Self {
        Self {
            expected_all,
            semaphore: Arc::new(tokio::sync::Semaphore::new(parallelism)),
            arrived: std::sync::atomic::AtomicUsize::new(0),
            cancelled: std::sync::atomic::AtomicBool::new(false),
            is_open: std::sync::atomic::AtomicBool::new(false),
            notification: tokio::sync::Notify::new(),
        }
    }

    /// Wakes up all devices if a preliminary check fails.
    pub fn fail(&self) {
        self.cancelled
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.notification.notify_waiters();
    }

    async fn wait(&self) -> bool {
        let arrived = self
            .arrived
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            + 1;
        if arrived >= self.expected_all {
            self.is_open
                .store(true, std::sync::atomic::Ordering::SeqCst);
            self.notification.notify_waiters();
        }
        loop {
            // Register interest BEFORE reading the flags: `notify_waiters` only wakes futures that
            // are already registered, so a wake-up between the read and the `await` would
            // otherwise be lost and the device would hang with its locks held.
            let notified = self.notification.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.cancelled.load(std::sync::atomic::Ordering::SeqCst) {
                return false;
            }
            if self.is_open.load(std::sync::atomic::Ordering::SeqCst) {
                return true;
            }
            notified.await;
        }
    }
}

/// A prepared device: the session stays **open** until the decision (NETCONF lock held).
pub struct DeviceReady<S> {
    /// Device.
    pub device: DeviceId,
    /// Open session (usable as long as `is_usable()`).
    pub session: S,
    /// Where the device stands.
    pub state: DeviceState,
    /// Config re-read (when the sequence has already re-read it), for the store's final commit.
    pub reread_entry: Option<DataTree>,
    /// Messages sent (`<hello>` included).
    pub sent: Vec<SentMessage>,
    /// Steps executed.
    pub chronology: Vec<TrackedEvent>,
}

/// Failure of a device operation, with the session if it still exists (for abort).
pub struct DeviceOperationFailure<S> {
    /// Error (typed, with its effect).
    pub error: TxnError,
    /// Where the device was.
    pub state: DeviceState,
    /// The session, if it is still usable (otherwise `None`: the abort reconnects).
    pub session: Option<S>,
    /// Messages sent before the failure.
    pub sent: Vec<SentMessage>,
    /// True if the device was stopped at the barrier after another device's check.
    pub cancelled_by_control: bool,
}

/// **Preparation** of a device (step 5 of the sequence): opens the session (a single span `connection`),
/// executes `sequence.preparation` in order (NETCONF lock, sync check → `OutOfSync`,
/// `edit-config` with **exactly** `plan.load`, `validate`, provisional confirmed commit, re-read),
/// all under `prepare_timeout`. No marker is written here (that is `transaction.rs`).
///
/// # Errors
///
/// `DeviceFailure` (step and effect), `OutOfSync`, `VerificationFailed` (re-read ≠ wanted),
/// `UnverifiedApplication`. The failure returns the session so that the caller can abort.
///
/// ```no_run
/// # async fn example<C: nos_connect::netconf_client::Connector>(c: &C, p: &nos_txn::application::DeviceParameters<'_>) {
/// match nos_txn::application::prepare_device(c, p).await {
///     Ok(ready) => println!("{} ready ({:?})", ready.device, ready.state),
///     Err(failure) => eprintln!("{}", failure.error),
/// }
/// # }
/// ```
pub async fn prepare_device<C: Connector>(
    connector: &C,
    parameters: &DeviceParameters<'_>,
) -> Result<DeviceReady<C::Session>, Box<DeviceOperationFailure<C::Session>>> {
    use crate::transaction::{ModeProtection, TransactionStep as TS};
    use nos_connect::netconf_client::{ErrorOption, ExchangeObserver, OptionTest, OptionsEdition};
    use nos_devices::sync::read_device_config;
    let observer = Arc::new(TxnObserver::new());
    let observation: Arc<dyn ExchangeObserver> = observer.clone();
    let mut permitted = if let Some(barrier) = &parameters.sync_control {
        match barrier.semaphore.acquire().await {
            Ok(permitted) => Some(permitted),
            Err(_) => {
                return Err(Box::new(DeviceOperationFailure {
                    error: TxnError::InvalidSettings {
                        field: "parallelisme".into(),
                        reason: "preparation semaphore closed".into(),
                    },
                    state: DeviceState::Intact,
                    session: None,
                    sent: Vec::new(),
                    cancelled_by_control: false,
                }));
            }
        }
    } else {
        None
    };
    let mut session = match tokio::time::timeout(
        parameters.prepare_timeout,
        connector.open(parameters.target, Some(observation)),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            if let Some(barrier) = &parameters.sync_control {
                barrier.fail();
            }
            return Err(Box::new(DeviceOperationFailure {
                error: TxnError::DeviceFailure {
                    device: parameters.plan.device.clone(),
                    step: "connexion".into(),
                    source: Box::new(extract_connection_cause(e)),
                    effect: EffectOnDevice::Unchanged,
                },
                state: DeviceState::Intact,
                session: None,
                sent: observer.recover_messages(),
                cancelled_by_control: false,
            }));
        }
        Err(_) => {
            if let Some(barrier) = &parameters.sync_control {
                barrier.fail();
            }
            return Err(Box::new(DeviceOperationFailure {
                error: TxnError::DeviceFailure {
                    device: parameters.plan.device.clone(),
                    step: "connexion".into(),
                    effect: EffectOnDevice::Unchanged,
                    source: Box::new(ConnectionError::TimeoutExceeded {
                        operation: "connexion".into(),
                        duration: parameters.prepare_timeout,
                    }),
                },
                state: DeviceState::Intact,
                session: None,
                sent: Vec::new(),
                cancelled_by_control: false,
            }));
        }
    };
    let mut state = DeviceState::Intact;
    let mut reread_entry = None;
    let steps = &parameters.sequence.preparation;
    for step in steps {
        let operation = match *step {
            TS::LockAction(_) => "verrou",
            TS::Abandon => "abandon",
            TS::CheckSync => "get-config",
            TS::Edit(_) => "edit-config",
            TS::Validate(_) => "validate",
            TS::CommitConfirmed { .. } => "commit",
            TS::Reread => "get-config",
            _ => "préparation",
        };
        let action = match tokio::time::timeout(parameters.prepare_timeout, async {
            match *step {
                TS::LockAction(ds) => {
                    session
                        .acquire_lock(ds)
                        .await
                        .map_err(|e| TxnError::DeviceFailure {
                            device: parameters.plan.device.clone(),
                            step: "verrou".into(),
                            effect: EffectOnDevice::Unchanged,
                            source: Box::new(e),
                        })
                }
                TS::Abandon => session
                    .abandon()
                    .await
                    .map_err(|e| TxnError::DeviceFailure {
                        device: parameters.plan.device.clone(),
                        step: "abandon".into(),
                        effect: EffectOnDevice::Unchanged,
                        source: Box::new(e),
                    }),
                TS::CheckSync => match read_device_config(
                    &parameters.plan.device,
                    &mut session,
                    parameters.settings,
                    parameters.schema,
                )
                .await
                {
                    Ok(a) => match nos_devices::drifts::compare(
                        &parameters.copy.tree,
                        &a,
                        parameters.plan.defaults_mode,
                    ) {
                        Ok(d) if d.is_empty() => Ok(()),
                        Ok(d) => Err(TxnError::OutOfSync {
                            device: parameters.plan.device.clone(),
                            difference: d,
                        }),
                        Err(e) => Err(TxnError::Data(e)),
                    },
                    Err(e) => Err(TxnError::Device(Box::new(e))),
                },
                TS::Edit(ds) => {
                    if ds == nos_data::tree::IdDatastore::Candidate {
                        state = DeviceState::EditedCandidate;
                    } else {
                        state = DeviceState::Applied;
                    }
                    let options = OptionsEdition {
                        default_operation: Some(parameters.plan.default_operation),
                        test: if session.capabilities().validate {
                            Some(OptionTest::TestThenSet)
                        } else {
                            None
                        },
                        error: if session.capabilities().rollback_on_error {
                            Some(ErrorOption::RollbackOnError)
                        } else {
                            None
                        },
                    };
                    match session.edit(ds, &parameters.plan.load, &options).await {
                        Ok(()) => Ok(()),
                        Err(e) => Err(TxnError::DeviceFailure {
                            device: parameters.plan.device.clone(),
                            step: "envoi".into(),
                            effect: if ds == nos_data::tree::IdDatastore::Running {
                                TS::Edit(ds).effect_after_failure(
                                    &e,
                                    session.capabilities().rollback_on_error,
                                )
                            } else {
                                EffectOnDevice::Unchanged
                            },
                            source: Box::new(e),
                        }),
                    }
                }
                TS::Validate(ds) => {
                    session
                        .validate(ds)
                        .await
                        .map_err(|e| TxnError::DeviceFailure {
                            device: parameters.plan.device.clone(),
                            step: "validation".into(),
                            effect: EffectOnDevice::Unchanged,
                            source: Box::new(e),
                        })
                }
                TS::CommitConfirmed {
                    timeout,
                    with_persist,
                } => {
                    let token = if with_persist {
                        Some(parameters.token)
                    } else {
                        None
                    };
                    match session
                        .confirmed_commit(timeout.max(Duration::from_secs(1)), token)
                        .await
                    {
                        Ok(()) => {
                            state = DeviceState::ProvisionalCommit;
                            Ok(())
                        }
                        Err(e) => {
                            let effect = TS::CommitConfirmed {
                                timeout,
                                with_persist,
                            }
                            .effect_after_failure(&e, false);
                            if effect != EffectOnDevice::Unchanged {
                                state = DeviceState::ProvisionalCommit;
                            }
                            Err(TxnError::DeviceFailure {
                                device: parameters.plan.device.clone(),
                                step: "commit".into(),
                                effect,
                                source: Box::new(e),
                            })
                        }
                    }
                }
                TS::Reread => match reread_device(&mut session, parameters).await {
                    Ok(a) => match nos_devices::drifts::compare(
                        &parameters.plan.desired,
                        &a,
                        parameters.plan.defaults_mode,
                    ) {
                        Ok(d) if d.is_empty() => {
                            reread_entry = Some(a);
                            Ok(())
                        }
                        Ok(d) => Err(TxnError::VerificationFailed {
                            device: parameters.plan.device.clone(),
                            difference: d,
                        }),
                        Err(e) => Err(TxnError::Data(e)),
                    },
                    Err(e) => Err(e),
                },
                _ => Ok(()),
            }
        })
        .await
        {
            Ok(action) => action,
            Err(_) => {
                let timeout_cause = ConnectionError::TimeoutExceeded {
                    operation: operation.into(),
                    duration: parameters.prepare_timeout,
                };
                let effect = match *step {
                    TS::Edit(ds) => TS::Edit(ds).effect_after_failure(
                        &timeout_cause,
                        session.capabilities().rollback_on_error,
                    ),
                    TS::CommitConfirmed {
                        timeout,
                        with_persist,
                    } => {
                        let eff = TS::CommitConfirmed {
                            timeout,
                            with_persist,
                        }
                        .effect_after_failure(&timeout_cause, false);
                        if eff != EffectOnDevice::Unchanged {
                            state = DeviceState::ProvisionalCommit;
                        }
                        eff
                    }
                    // A re-read that times out once the edit or the provisional commit was sent
                    // says nothing about what the device holds now: the effect is uncertain (P8).
                    TS::Reread
                        if !matches!(state, DeviceState::Intact | DeviceState::EditedCandidate) =>
                    {
                        EffectOnDevice::Uncertain
                    }
                    _ => EffectOnDevice::Unchanged,
                };
                Err(TxnError::DeviceFailure {
                    device: parameters.plan.device.clone(),
                    step: match *step {
                        TS::LockAction(_) => "verrou",
                        TS::Edit(_) => "envoi",
                        TS::Validate(_) => "validation",
                        TS::CommitConfirmed { .. } => "commit",
                        TS::Reread | TS::CheckSync => "controle_synchro",
                        _ => "abandon",
                    }
                    .into(),
                    effect,
                    source: Box::new(timeout_cause),
                })
            }
        };
        if let Err(error) = action {
            if let Some(barrier) = &parameters.sync_control {
                barrier.fail();
            }
            return Err(Box::new(DeviceOperationFailure {
                error,
                state,
                session: Some(session),
                sent: observer.recover_messages(),
                cancelled_by_control: false,
            }));
        }
        if *step == TS::CheckSync
            && let Some(barrier) = &parameters.sync_control
        {
            drop(permitted.take());
            // The barrier is a safety net, bounded by twice the preparation timeout: every step
            // of a device already has its own `prepare_timeout`, whose failure releases the
            // barrier (`fail`) and is reported as the cause; this bound only covers a device that
            // is stuck outside any step, so that it cannot hold the others' locks forever.
            let barrier_bound = parameters.prepare_timeout.saturating_mul(2);
            let released = match tokio::time::timeout(barrier_bound, barrier.wait()).await {
                Ok(released) => released,
                Err(_) => {
                    barrier.fail();
                    return Err(Box::new(DeviceOperationFailure {
                        error: TxnError::DeviceFailure {
                            device: parameters.plan.device.clone(),
                            step: "controle_synchro".into(),
                            effect: EffectOnDevice::Unchanged,
                            source: Box::new(ConnectionError::TimeoutExceeded {
                                operation: "controle_synchro".into(),
                                duration: barrier_bound,
                            }),
                        },
                        state,
                        session: Some(session),
                        sent: observer.recover_messages(),
                        cancelled_by_control: false,
                    }));
                }
            };
            if !released {
                return Err(Box::new(DeviceOperationFailure {
                    error: TxnError::DeviceFailure {
                        device: parameters.plan.device.clone(),
                        step: "controle_synchro".into(),
                        effect: EffectOnDevice::Unchanged,
                        source: Box::new(ConnectionError::ClosedSession),
                    },
                    state,
                    session: Some(session),
                    sent: observer.recover_messages(),
                    cancelled_by_control: true,
                }));
            }
            permitted = match barrier.semaphore.acquire().await {
                Ok(permitted) => Some(permitted),
                Err(_) => {
                    return Err(Box::new(DeviceOperationFailure {
                        error: TxnError::InvalidSettings {
                            field: "parallelisme".into(),
                            reason: "preparation semaphore closed".into(),
                        },
                        state,
                        session: Some(session),
                        sent: observer.recover_messages(),
                        cancelled_by_control: false,
                    }));
                }
            };
        }
    }
    if matches!(parameters.sequence.mode, ModeProtection::RunningOnly) {
        state = DeviceState::Applied;
    }
    Ok(DeviceReady {
        device: parameters.plan.device.clone(),
        session,
        state,
        reread_entry,
        sent: observer.recover_messages(),
        chronology: Vec::new(),
    })
}

/// **Decision** for a ready device (step 7): executes `sequence.decision` (`CommitSimple` then
/// re-read, or confirmation with `persist-id`), sets `state` to `Applied` or `Confirmed`, fills in
/// `reread_entry`. No unlocking (that is `sequence.end`, executed by `transaction.rs` after the final
/// commit).
///
/// # Errors
///
/// `DeviceFailure` (with effect), `VerificationFailed`, `UnverifiedApplication`.
///
/// ```no_run
/// # async fn example<S: nos_connect::netconf_client::DeviceSession>(ready: &mut nos_txn::application::DeviceReady<S>, p: &nos_txn::application::DeviceParameters<'_>) -> Result<(), nos_txn::errors::TxnError> {
/// nos_txn::application::confirm_device(ready, p).await?;
/// # Ok(()) }
/// ```
pub async fn confirm_device<S: DeviceSession>(
    ready: &mut DeviceReady<S>,
    parameters: &DeviceParameters<'_>,
) -> Result<(), TxnError> {
    // The decision as a whole is bounded (`prepare_timeout` carries the decision step timeout of the
    // transaction here): a device that stops answering between `commit` and the re-read must not
    // hang the transaction. A commit may already have been applied, so the effect is `Uncertain`.
    match tokio::time::timeout(
        parameters.prepare_timeout,
        confirm_device_steps(ready, parameters),
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(_) => Err(TxnError::DeviceFailure {
            device: ready.device.clone(),
            step: "commit".to_owned(),
            effect: EffectOnDevice::Uncertain,
            source: Box::new(ConnectionError::TimeoutExceeded {
                operation: "decision".into(),
                duration: parameters.prepare_timeout,
            }),
        }),
    }
}

async fn confirm_device_steps<S: DeviceSession>(
    ready: &mut DeviceReady<S>,
    parameters: &DeviceParameters<'_>,
) -> Result<(), TxnError> {
    use crate::transaction::TransactionStep as TS;
    for step in &parameters.sequence.decision {
        match *step {
            TS::CommitSimple => {
                ready
                    .session
                    .validate_candidate()
                    .await
                    .map_err(|e| TxnError::DeviceFailure {
                        device: ready.device.clone(),
                        step: "commit".to_owned(),
                        effect: TS::CommitSimple.effect_after_failure(&e, false),
                        source: Box::new(e),
                    })?;
                ready.state = DeviceState::Applied;
            }
            TS::Confirm { with_persist } => {
                ready
                    .session
                    .confirm_commit(if with_persist {
                        Some(parameters.token)
                    } else {
                        None
                    })
                    .await
                    .map_err(|e| TxnError::DeviceFailure {
                        device: ready.device.clone(),
                        step: "commit".to_owned(),
                        effect: TS::Confirm { with_persist }.effect_after_failure(&e, false),
                        source: Box::new(e),
                    })?;
                ready.state = DeviceState::Confirmed;
            }
            TS::Reread => {
                let a = reread_device(&mut ready.session, parameters).await?;
                let d = nos_devices::drifts::compare(
                    &parameters.plan.desired,
                    &a,
                    parameters.plan.defaults_mode,
                )
                .map_err(TxnError::Data)?;
                if !d.is_empty() {
                    return Err(TxnError::VerificationFailed {
                        device: ready.device.clone(),
                        difference: d,
                    });
                }
                ready.reread_entry = Some(a);
            }
            _ => {}
        }
    }
    Ok(())
}

/// **Cancellation** of a device according to `state` (table-driven function, proposal §2.6): `Intact`: nothing;
/// `EditedCandidate`: `discard-changes`; `ProvisionalCommit`: **1.1**: `cancel-commit` with `persist-id`,
/// then verification re-read; **1.0 (fallback)**: **closing the session** (immediate return of
/// the device, `RFC6241-8.4.1-MUST-4`), reopening, re-read, [`restore_copy`] if `running` ≠ copy
/// (**never** `cancel-commit` to a device without `1.1`: M6 refuses it with `AbsentCapability`);
/// `Applied` or `Confirmed`: re-read then [`restore_copy`]. Ends with `unlock` (`running` then
/// `candidate`) if the locks are held. Sets `state` to `Intact` if the return is verified.
///
/// # Errors
///
/// `DeviceFailure` (the device could not be brought back: the caller declares it `IncompleteAbandon`).
///
/// ```no_run
/// # async fn example<S: nos_connect::netconf_client::DeviceSession>(ready: &mut nos_txn::application::DeviceReady<S>, p: &nos_txn::application::DeviceParameters<'_>) -> Result<(), nos_txn::errors::TxnError> {
/// nos_txn::application::cancel_device(ready, p).await?;
/// # Ok(()) }
/// ```
pub async fn cancel_device<S: DeviceSession>(
    ready: &mut DeviceReady<S>,
    parameters: &DeviceParameters<'_>,
) -> Result<(), TxnError> {
    use crate::transaction::TransactionStep as TS;
    match ready.state {
        DeviceState::Intact => {}
        DeviceState::EditedCandidate => {
            ready
                .session
                .abandon()
                .await
                .map_err(|e| TxnError::DeviceFailure {
                    device: ready.device.clone(),
                    step: "abandon".into(),
                    effect: EffectOnDevice::Unchanged,
                    source: Box::new(e),
                })?;
        }
        DeviceState::ProvisionalCommit
            if matches!(
                parameters.sequence.mode,
                crate::transaction::ModeProtection::ConfirmedCandidate { with_persist: true }
            ) =>
        {
            ready
                .session
                .cancel_commit(Some(parameters.token))
                .await
                .map_err(|e| TxnError::DeviceFailure {
                    device: ready.device.clone(),
                    step: "abandon".into(),
                    effect: EffectOnDevice::Uncertain,
                    source: Box::new(e),
                })?;
            let read_data = reread_device(&mut ready.session, parameters).await?;
            let difference = nos_devices::drifts::compare(
                &parameters.copy.tree,
                &read_data,
                parameters.plan.defaults_mode,
            )
            .map_err(TxnError::Data)?;
            if !difference.is_empty() {
                return Err(TxnError::VerificationFailed {
                    device: ready.device.clone(),
                    difference,
                });
            }
        }
        _ => {
            restore_copy(&mut ready.session, parameters).await?;
        }
    }
    for step in &parameters.sequence.end {
        if let TS::Unlock(ds) = step {
            let _ = ready.session.unlock(*ds).await;
        }
    }
    ready.state = DeviceState::Intact;
    Ok(())
}

/// **Restoration of the copy** (`NSO-TXN-CONFIRME-04`): reads `running` (`reread_device`), computes
/// `diff(reread_entry, copy)` (the copy A of `parameters`), sends it via `edit-config` (profile target,
/// with commit if `candidate`), then re-reads and compares to the copy. Returns `Ok(())` only if, afterwards,
/// `compare(copy, reread_entry, plan.defaults_mode)` is empty. No difference at the start: no sending.
///
/// # Errors
///
/// `DeviceFailure`, `VerificationFailed` (the restoration was not enough), `UnverifiedApplication`.
///
/// ```no_run
/// # async fn example<S: nos_connect::netconf_client::DeviceSession>(s: &mut S, p: &nos_txn::application::DeviceParameters<'_>) -> Result<(), nos_txn::errors::TxnError> {
/// nos_txn::application::restore_copy(s, p).await?;
/// # Ok(()) }
/// ```
pub async fn restore_copy<S: DeviceSession>(
    session: &mut S,
    parameters: &DeviceParameters<'_>,
) -> Result<(), TxnError> {
    let current_entry = reread_device(session, parameters).await?;
    let d = nos_devices::drifts::compare(
        &parameters.copy.tree,
        &current_entry,
        parameters.plan.defaults_mode,
    )
    .map_err(TxnError::Data)?;
    if d.is_empty() {
        return Ok(());
    }
    let inverse =
        nos_data::diff::diff(&current_entry, &parameters.copy.tree).map_err(TxnError::Data)?;
    let edition = inverse.in_revision(nos_data::merge::Deletion::Delete);
    let xml = nos_data::codec_xml::encoder_edition_xml(
        &edition,
        &nos_data::codec_xml::EncodingOptions::default(),
    )
    .map_err(TxnError::Data)?;
    session
        .edit(
            parameters.plan.target,
            xml.as_bytes(),
            &nos_connect::netconf_client::OptionsEdition {
                default_operation: Some(parameters.plan.default_operation),
                ..Default::default()
            },
        )
        .await
        .map_err(|e| TxnError::DeviceFailure {
            device: parameters.plan.device.clone(),
            step: "abandon".into(),
            effect: EffectOnDevice::Uncertain,
            source: Box::new(e),
        })?;
    if parameters.plan.target == nos_data::tree::IdDatastore::Candidate {
        session
            .validate_candidate()
            .await
            .map_err(|e| TxnError::DeviceFailure {
                device: parameters.plan.device.clone(),
                step: "commit".into(),
                effect: EffectOnDevice::Uncertain,
                source: Box::new(e),
            })?;
    }
    let check = reread_device(session, parameters).await?;
    let d =
        nos_devices::drifts::compare(&parameters.copy.tree, &check, parameters.plan.defaults_mode)
            .map_err(TxnError::Data)?;
    if !d.is_empty() {
        return Err(TxnError::VerificationFailed {
            device: parameters.plan.device.clone(),
            difference: d,
        });
    }
    Ok(())
}

/// **Re-read**: `read_device_config` (profile roots) decoded with `schema`. An error,
/// `DataError` included, becomes `UnverifiedApplication` (effect `Modified`: never a
/// "before contact" variant).
///
/// ```no_run
/// # async fn example<S: nos_connect::netconf_client::DeviceSession>(s: &mut S, p: &nos_txn::application::DeviceParameters<'_>) -> Result<(), nos_txn::errors::TxnError> {
/// let _relue = nos_txn::application::reread_device(s, p).await?;
/// # Ok(()) }
/// ```
pub async fn reread_device<S: DeviceSession>(
    session: &mut S,
    parameters: &DeviceParameters<'_>,
) -> Result<DataTree, TxnError> {
    nos_devices::sync::read_device_config(
        &parameters.plan.device,
        session,
        parameters.settings,
        parameters.schema,
    )
    .await
    .map_err(|e| TxnError::UnverifiedApplication {
        device: parameters.plan.device.clone(),
        source: Box::new(e),
    })
}

/// What the "out-of-transaction" operations (resume, confirmation, cancellation, extension
/// in a new process) need: no plan, the copy is enough.
pub struct ResumptionParameters<'a> {
    /// Device record.
    pub device: &'a nos_devices::inventory::Device,
    /// SSH target.
    pub target: &'a nos_connect::netconf_transport::SshTarget,
    /// **Current** guarded copy (copy A of the transaction: it has not changed).
    pub copy: &'a nos_store::engine::ConfigStored,
    /// Models.
    pub schema: &'a Arc<YangContext>,
    /// Effective settings.
    pub settings: &'a EffectiveSettings,
    /// Token `persist-id` of the transaction (`nos-<id>` or the user's).
    pub token: &'a str,
    /// Device protection mode (`transaction::mode_protection`): decides whether `cancel-commit` is
    /// allowed (**only** with `with_persist`, never towards a device without `1.1`).
    pub mode: crate::transaction::ModeProtection,
    /// Hash `target` of the start marker (`transaction::message_target`); `None` for a J1 start:
    /// no manual change detection is possible, only the comparison to the copy counts.
    pub hash_target: Option<PlanFingerprint>,
    /// `--overwrite`: revert to the copy even if the re-read config differs from the copy **and** from the target.
    pub overwrite: bool,
    /// Maximum delay of the whole operation (connection included).
    pub timeout: std::time::Duration,
}

/// Result of an out-of-transaction operation on a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssueDevice {
    /// `running` was already equal to the copy.
    AlreadyCopied,
    /// `cancel-commit` with `persist-id` brought the device back to the copy.
    WasCancelled,
    /// Inverse plan sent and verified.
    Restored,
    /// Confirmation sent (`commit` with `persist-id`) and verified by re-read.
    Committed,
    /// New confirmed commit sent (extension).
    Extended,
}

/// **Return to the copy** by a new process: connection, `lock candidate` then `lock running` (failure:
/// `DeviceFailure`), `cancel-commit` with `persist-id` (the "no pending operation" error ignored)
/// **only if `mode.guard_after_session()`** (device `1.0` or without confirmed commit: nothing to
/// cancel, a closed session has already done it), `discard-changes` if `candidate`, re-read, then:
/// equal to the copy → `AlreadyCopied` or `WasCancelled`; equal to the target (hash `target`) →
/// [`restore_copy`]; **neither** (manual change) → `ManualChangeDetected` with the
/// difference, **except** `overwrite` (then restoration); then `unlock`, closing. Idempotent. Used for
/// `cancel`, for `resume` and for the abort after reconnection.
///
/// # Errors
///
/// `DeviceFailure`, `UnverifiedApplication`, `VerificationFailed`, `ManualChangeDetected`.
///
///
/// ```no_run
/// # async fn example<C: nos_connect::netconf_client::Connector>(c: &C, p: &nos_txn::application::ResumptionParameters<'_>) -> Result<(), nos_txn::errors::TxnError> {
/// let issue = nos_txn::application::return_to_copy(c, p).await?;
/// println!("{issue:?}");
/// # Ok(()) }
/// ```
pub async fn return_to_copy<C: Connector>(
    connector: &C,
    parameters: &ResumptionParameters<'_>,
) -> Result<IssueDevice, TxnError> {
    // The caller resolved the target (with its master key) when it built the parameters.
    return_to_copy_with_target(connector, parameters, parameters.target).await
}

async fn call_with_timeout<T>(
    timeout: std::time::Duration,
    operation: &str,
    future: impl std::future::Future<Output = Result<T, ConnectionError>>,
) -> Result<T, ConnectionError> {
    match tokio::time::timeout(timeout, future).await {
        Ok(outcome) => outcome,
        Err(_) => Err(ConnectionError::TimeoutExceeded {
            operation: operation.to_owned(),
            duration: timeout,
        }),
    }
}

async fn open_and_lock_resumption<C: Connector>(
    connector: &C,
    parameters: &ResumptionParameters<'_>,
    target: &nos_connect::netconf_transport::SshTarget,
) -> Result<(C::Session, Vec<nos_data::tree::IdDatastore>), TxnError> {
    use crate::transaction::ModeProtection;
    let mut session = match call_with_timeout(
        parameters.timeout,
        "connexion",
        connector.open(target, None),
    )
    .await
    {
        Ok(session) => session,
        Err(source) => {
            return Err(TxnError::DeviceFailure {
                device: parameters.device.id.clone(),
                step: "connexion".into(),
                effect: EffectOnDevice::Unchanged,
                source: Box::new(extract_connection_cause(source)),
            });
        }
    };
    let datastores = if matches!(parameters.mode, ModeProtection::RunningOnly) {
        vec![nos_data::tree::IdDatastore::Running]
    } else {
        vec![
            nos_data::tree::IdDatastore::Candidate,
            nos_data::tree::IdDatastore::Running,
        ]
    };
    let mut locked_items = Vec::new();
    for datastore in &datastores {
        if let Err(source) =
            call_with_timeout(parameters.timeout, "lock", session.acquire_lock(*datastore)).await
        {
            for locked in locked_items.iter().rev() {
                let _ =
                    call_with_timeout(parameters.timeout, "unlock", session.unlock(*locked)).await;
            }
            let _ = call_with_timeout(parameters.timeout, "close-session", session.close()).await;
            return Err(TxnError::DeviceFailure {
                device: parameters.device.id.clone(),
                step: "verrou".into(),
                effect: EffectOnDevice::Unchanged,
                source: Box::new(source),
            });
        }
        locked_items.push(*datastore);
    }
    Ok((session, locked_items))
}

async fn unlock_and_close_resumption<S: DeviceSession>(
    mut session: S,
    locked_items: &[nos_data::tree::IdDatastore],
    timeout: std::time::Duration,
) {
    for datastore in locked_items.iter().rev() {
        let _ = call_with_timeout(timeout, "unlock", session.unlock(*datastore)).await;
    }
    let _ = tokio::time::timeout(timeout, session.close()).await;
}

fn plan_and_resume_sequence(
    parameters: &ResumptionParameters<'_>,
) -> (Plan, crate::transaction::DeviceSequence) {
    let plan = Plan {
        id: IdTransaction::new(),
        device: parameters.device.id.clone(),
        version_base: parameters.copy.version,
        target: parameters.settings.target,
        difference: nos_data::diff::Difference::empty(Arc::clone(parameters.schema)),
        desired: parameters.copy.tree.clone(),
        revision_sent: nos_data::merge::Edition::new_value(Arc::clone(parameters.schema)),
        load: Vec::new(),
        steps: Vec::new(),
        fingerprint: PlanFingerprint::from_bytes([0; 32]),
        default_operation: parameters.settings.default_operation,
        fingerprint_schema: parameters.copy.fingerprint_schema,
        defaults_mode: parameters.settings.defaults_mode,
    };
    let sequence = crate::transaction::DeviceSequence {
        device: parameters.device.id.clone(),
        mode: parameters.mode,
        preparation: Vec::new(),
        decision: Vec::new(),
        end: Vec::new(),
    };
    (plan, sequence)
}

async fn return_to_copy_with_target<C: Connector>(
    connector: &C,
    parameters: &ResumptionParameters<'_>,
    target: &nos_connect::netconf_transport::SshTarget,
) -> Result<IssueDevice, TxnError> {
    use crate::transaction::ModeProtection;
    let (mut session, locked_items) =
        open_and_lock_resumption(connector, parameters, target).await?;
    let cancelled = if parameters.mode.guard_after_session() {
        call_with_timeout(
            parameters.timeout,
            "cancel-commit",
            session.cancel_commit(Some(parameters.token)),
        )
        .await
        .is_ok()
    } else {
        false
    };
    if !matches!(parameters.mode, ModeProtection::RunningOnly) {
        let _ = call_with_timeout(parameters.timeout, "discard-changes", session.abandon()).await;
    }
    let (plan, sequence) = plan_and_resume_sequence(parameters);
    let copy = parameters.copy;
    let params = DeviceParameters {
        device: parameters.device,
        target,
        plan: &plan,
        sequence: &sequence,
        copy,
        schema: parameters.schema,
        settings: parameters.settings,
        token: parameters.token,
        prepare_timeout: parameters.timeout,
        sync_control: None,
    };
    let reread_entry = match tokio::time::timeout(
        parameters.timeout,
        reread_device(&mut session, &params),
    )
    .await
    {
        Ok(Ok(tree)) => tree,
        Ok(Err(e)) => {
            unlock_and_close_resumption(session, &locked_items, parameters.timeout).await;
            return Err(e);
        }
        Err(_) => {
            unlock_and_close_resumption(session, &locked_items, parameters.timeout).await;
            return Err(TxnError::DeviceFailure {
                device: parameters.device.id.clone(),
                step: "relecture".into(),
                effect: EffectOnDevice::Uncertain,
                source: Box::new(ConnectionError::TimeoutExceeded {
                    operation: "get-config".into(),
                    duration: parameters.timeout,
                }),
            });
        }
    };
    let diff = match nos_devices::drifts::compare(
        &parameters.copy.tree,
        &reread_entry,
        parameters.settings.defaults_mode,
    ) {
        Ok(diff) => diff,
        Err(e) => {
            unlock_and_close_resumption(session, &locked_items, parameters.timeout).await;
            return Err(TxnError::Data(e));
        }
    };
    let issue = if diff.is_empty() {
        if cancelled {
            IssueDevice::WasCancelled
        } else {
            IssueDevice::AlreadyCopied
        }
    } else {
        let is_target = parameters.hash_target.is_some_and(|h| {
            fingerprint_local_configuration(&reread_entry, parameters.settings.defaults_mode) == h
        });
        if !is_target && !parameters.overwrite {
            unlock_and_close_resumption(session, &locked_items, parameters.timeout).await;
            return Err(TxnError::ManualChangeDetected {
                device: parameters.device.id.clone(),
                difference: diff,
            });
        }
        match tokio::time::timeout(parameters.timeout, restore_copy(&mut session, &params)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                unlock_and_close_resumption(session, &locked_items, parameters.timeout).await;
                return Err(e);
            }
            Err(_) => {
                unlock_and_close_resumption(session, &locked_items, parameters.timeout).await;
                return Err(TxnError::DeviceFailure {
                    device: parameters.device.id.clone(),
                    step: "restauration".into(),
                    effect: EffectOnDevice::Uncertain,
                    source: Box::new(ConnectionError::TimeoutExceeded {
                        operation: "restauration".into(),
                        duration: parameters.timeout,
                    }),
                });
            }
        }
        IssueDevice::Restored
    };
    unlock_and_close_resumption(session, &locked_items, parameters.timeout).await;
    Ok(issue)
}

/// **Confirmation** by a new process: connection, `lock candidate` then `lock running`, `commit`
/// with `persist-id` (device already confirmed: "no pending operation"
/// accepted **if** the re-read has hash `target`), re-read (returned for
/// the final commit, which checks the hash), `unlock`, closing. Device
/// that forgot the commit (restarted, expired): the error `<rpc-error>` of
/// the `commit` or the re-read ≠ wanted (`VerificationFailed`) say so.
///
/// # Errors
///
/// `DeviceFailure`, `UnverifiedApplication`.
///
/// ```no_run
/// # async fn example<C: nos_connect::netconf_client::Connector>(c: &C, p: &nos_txn::application::ResumptionParameters<'_>) -> Result<(), nos_txn::errors::TxnError> {
/// let _relue = nos_txn::application::confirm_by_token(c, p).await?;
/// # Ok(()) }
/// ```
pub async fn confirm_by_token<C: Connector>(
    connector: &C,
    parameters: &ResumptionParameters<'_>,
) -> Result<DataTree, TxnError> {
    // The caller resolved the target (with its master key) when it built the parameters.
    confirm_by_token_with_target(connector, parameters, parameters.target).await
}

async fn confirm_by_token_with_target<C: Connector>(
    connector: &C,
    parameters: &ResumptionParameters<'_>,
    target: &nos_connect::netconf_transport::SshTarget,
) -> Result<DataTree, TxnError> {
    let (mut session, locked_items) =
        open_and_lock_resumption(connector, parameters, target).await?;
    let (plan, sequence) = plan_and_resume_sequence(parameters);
    let params = DeviceParameters {
        device: parameters.device,
        target,
        plan: &plan,
        sequence: &sequence,
        copy: parameters.copy,
        schema: parameters.schema,
        settings: parameters.settings,
        token: parameters.token,
        prepare_timeout: parameters.timeout,
        sync_control: None,
    };
    let confirmation = call_with_timeout(
        parameters.timeout,
        "commit",
        session.confirm_commit(Some(parameters.token)),
    )
    .await;
    let catch_up_permitted = matches!(
        parameters.mode,
        crate::transaction::ModeProtection::ConfirmedCandidate { with_persist: true }
    );
    let nothing_pending = catch_up_permitted
        && confirmation
            .as_ref()
            .is_err_and(rpc_no_operation_pending_on_apply);
    let tree = if confirmation.is_ok() || nothing_pending {
        match tokio::time::timeout(parameters.timeout, reread_device(&mut session, &params)).await {
            Ok(Ok(tree)) => {
                if nothing_pending
                    && !parameters.hash_target.is_some_and(|fingerprint| {
                        fingerprint_local_configuration(&tree, parameters.settings.defaults_mode)
                            == fingerprint
                    })
                {
                    Err(TxnError::UnverifiedApplication {
                        device: parameters.device.id.clone(),
                        source: Box::new(DeviceError::InventoryInvalid {
                            reason:
                                "confirmation already done but the re-read target does not match"
                                    .into(),
                        }),
                    })
                } else {
                    Ok(tree)
                }
            }
            Ok(Err(e)) => Err(e),
            Err(_) => Err(TxnError::DeviceFailure {
                device: parameters.device.id.clone(),
                step: "relecture".into(),
                effect: EffectOnDevice::Modified,
                source: Box::new(ConnectionError::TimeoutExceeded {
                    operation: "get-config".into(),
                    duration: parameters.timeout,
                }),
            }),
        }
    } else {
        let source = match confirmation {
            Err(error) => error,
            Ok(()) => ConnectionError::ClosedSession,
        };
        Err(TxnError::DeviceFailure {
            device: parameters.device.id.clone(),
            step: "commit".into(),
            effect: EffectOnDevice::Uncertain,
            source: Box::new(source),
        })
    };
    unlock_and_close_resumption(session, &locked_items, parameters.timeout).await;
    tree
}

/// **Extension** by a new process: connection, `lock`, new confirmed commit with
/// `persist-id` and the delay (request to M6), `unlock`, closing.
///
/// # Errors
///
/// `DeviceFailure`.
///
/// ```no_run
/// # async fn example<C: nos_connect::netconf_client::Connector>(c: &C, p: &nos_txn::application::ResumptionParameters<'_>) -> Result<(), nos_txn::errors::TxnError> {
/// nos_txn::application::extend_by_token(c, p, std::time::Duration::from_secs(120)).await?;
/// # Ok(()) }
/// ```
pub async fn extend_by_token<C: Connector>(
    connector: &C,
    parameters: &ResumptionParameters<'_>,
    timeout: std::time::Duration,
) -> Result<(), TxnError> {
    extend_by_token_with_target(connector, parameters, timeout, parameters.target).await
}

async fn extend_by_token_with_target<C: Connector>(
    connector: &C,
    parameters: &ResumptionParameters<'_>,
    timeout: std::time::Duration,
    target: &nos_connect::netconf_transport::SshTarget,
) -> Result<(), TxnError> {
    let (mut session, locked_items) =
        open_and_lock_resumption(connector, parameters, target).await?;
    let outcome = call_with_timeout(
        parameters.timeout,
        "commit",
        session.commit_confirmed_extended(timeout, parameters.token, None),
    )
    .await
    .map_err(|e| TxnError::DeviceFailure {
        device: parameters.device.id.clone(),
        step: "commit".into(),
        effect: EffectOnDevice::Uncertain,
        source: Box::new(e),
    });
    unlock_and_close_resumption(session, &locked_items, parameters.timeout).await;
    outcome
}

fn rpc_no_operation_pending_on_apply(error: &ConnectionError) -> bool {
    let ConnectionError::Rpc { errors, .. } = error.cause() else {
        return false;
    };
    errors.iter().any(|rpc| {
        rpc.message.as_deref().is_some_and(|message| {
            let message = message.to_ascii_lowercase();
            message.contains("aucune opération en attente")
                || message.contains("aucun commit confirmé n'est en attente")
                || message.contains("persist-id fourni sans confirmation en attente")
                || message.contains("persist-id given without a pending confirmation")
                || message.contains("no confirmed commit is pending")
                || message.contains("no confirmed commit pending")
                || message.contains("no confirmed commit in progress")
        })
    })
}

pub(crate) fn fingerprint_local_configuration(
    tree: &DataTree,
    mode: nos_data::defaults::DefaultMode,
) -> PlanFingerprint {
    use sha2::Digest;
    let normalized = if mode == nos_data::defaults::DefaultMode::Explicit {
        nos_data::defaults::explicit_form(tree)
    } else {
        nos_data::defaults::reduced_form(tree)
    };
    let xml = nos_data::codec_xml::encoder_xml(
        &normalized,
        &nos_data::codec_xml::EncodingOptions::default(),
    );
    let mut h = sha2::Sha256::new();
    h.update(b"nos-txn-cible-v1");
    h.update(xml.as_bytes());
    PlanFingerprint::from_bytes(h.finalize().into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::PlanStep::*;
    use crate::tracked::close_transactions_unfinished;
    use nos_data::tree::IdDatastore::{Candidate, Running};
    use nos_devices::inventory::CredentialsSource;
    use nos_yang::context::{ContextBuilder, FormatSource};

    // exigence: NSO-TXN-ATOMIQUE-01
    #[test]
    fn fingerprint_target_is_common_and_stable() {
        let schema = Arc::new(ContextBuilder::new().compile().unwrap());
        let tree = DataTree::new(Arc::clone(&schema));
        let fingerprint =
            fingerprint_local_configuration(&tree, nos_data::defaults::DefaultMode::Explicit);
        let id = IdTransaction::from_value(218);
        let device = DeviceId::new("r1").unwrap();
        let plan = PlanFingerprint::from_bytes([4; 32]);
        let marker = crate::transaction::start_target_message(id, &device, &plan, &fingerprint);
        assert_eq!(
            crate::transaction::message_target(&marker),
            Some(fingerprint)
        );
    }

    use nos_connect::netconf_client::NetconfConnector;
    use nos_connect::profile::DeviceProfile;

    #[derive(Clone, Default)]
    struct SessionStub {
        capabilities: nos_connect::netconf_client::Capabilities,
        config: Vec<u8>,
        config_after_edition: Option<Vec<u8>>,
        fail_on: Option<&'static str>,
        operations: Vec<&'static str>,
        /// Operation that never answers (a silent device).
        hang_on: Option<&'static str>,
    }

    impl SessionStub {
        fn record(&mut self, operation: &'static str) -> Result<(), ConnectionError> {
            self.operations.push(operation);
            if self.fail_on == Some(operation) {
                Err(ConnectionError::ClosedSession)
            } else {
                Ok(())
            }
        }
    }

    struct StubConnector {
        session: SessionStub,
    }

    impl StubConnector {
        fn with_session(session: SessionStub) -> Self {
            Self { session }
        }
    }

    impl Connector for StubConnector {
        type Session = SessionStub;

        async fn open(
            &self,
            _target: &nos_connect::netconf_transport::SshTarget,
            _observer: Option<Arc<dyn ExchangeObserver>>,
        ) -> Result<Self::Session, ConnectionError> {
            Ok(self.session.clone())
        }
    }

    impl DeviceSession for SessionStub {
        fn capabilities(&self) -> &nos_connect::netconf_client::Capabilities {
            &self.capabilities
        }

        fn is_usable(&self) -> bool {
            true
        }

        fn settings(&self) -> Option<&EffectiveSettings> {
            None
        }

        async fn read_config(
            &mut self,
            _source: IdDatastore,
            _filter: Option<&nos_connect::netconf_client::Filter>,
        ) -> Result<Vec<u8>, ConnectionError> {
            self.record("lire_config")?;
            if self.hang_on == Some("lire_config") {
                std::future::pending::<()>().await;
            }
            Ok(self.config.clone())
        }

        async fn read_state(
            &mut self,
            _filter: Option<&nos_connect::netconf_client::Filter>,
        ) -> Result<Vec<u8>, ConnectionError> {
            self.record("lire_etat")?;
            Ok(Vec::new())
        }

        async fn obtain_schema(
            &mut self,
            _identifier: &str,
            _version: Option<&str>,
            _format: &str,
        ) -> Result<String, ConnectionError> {
            self.record("obtenir_schema")?;
            Ok(String::new())
        }

        async fn edit(
            &mut self,
            _target: IdDatastore,
            _config: &[u8],
            _options: &OptionsEdition,
        ) -> Result<(), ConnectionError> {
            self.record("editer")?;
            if let Some(config) = self.config_after_edition.take() {
                self.config = config;
            }
            Ok(())
        }

        async fn acquire_lock(&mut self, _target: IdDatastore) -> Result<(), ConnectionError> {
            self.record("verrouiller")
        }

        async fn unlock(&mut self, _target: IdDatastore) -> Result<(), ConnectionError> {
            self.record("deverrouiller")
        }

        async fn validate(&mut self, _source: IdDatastore) -> Result<(), ConnectionError> {
            self.record("valider")
        }

        async fn validate_candidate(&mut self) -> Result<(), ConnectionError> {
            self.record("valider_candidat")?;
            if self.hang_on == Some("valider_candidat") {
                std::future::pending::<()>().await;
            }
            Ok(())
        }

        async fn confirmed_commit(
            &mut self,
            _timeout: Duration,
            _persist: Option<&str>,
        ) -> Result<(), ConnectionError> {
            self.record("commit_confirme")
        }

        async fn confirm_commit(
            &mut self,
            _persist_id: Option<&str>,
        ) -> Result<(), ConnectionError> {
            self.record("confirmer_commit")
        }

        async fn cancel_commit(
            &mut self,
            _persist_id: Option<&str>,
        ) -> Result<(), ConnectionError> {
            self.record("annuler_commit")
        }

        async fn commit_confirmed_extended(
            &mut self,
            _timeout: Duration,
            _persist_id: &str,
            _new_token: Option<&str>,
        ) -> Result<(), ConnectionError> {
            self.record("commit_confirme_prolonge")
        }

        async fn abandon(&mut self) -> Result<(), ConnectionError> {
            self.record("abandonner")
        }

        async fn close(self) -> Result<(), ConnectionError> {
            Ok(())
        }
    }

    fn test_connector() -> NetconfConnector {
        let yaml = "name: test\nbrand: test\nmodel: test\nfamily: test\nsupport_level: simulateur\n\
                    recognition:\n  - \"urn:ietf:params:netconf:base:1.0\"\n\
                    modules:\n  source: get-schema\n  departure: [\"m\"]\n\
                    target_datastore: running\nacquire_lock: false\nvalidate_before_commit: false\n\
                    read_filters:\n  - '<conf xmlns=\"urn:test\"/>'\ntimeouts:\n  connection_s: 1\n  response_s: 1\n";
        let profile = DeviceProfile::from_yaml(yaml).unwrap();
        NetconfConnector::per_profile(profile)
    }

    fn test_settings() -> EffectiveSettings {
        EffectiveSettings {
            target: IdDatastore::Running,
            acquire_lock: false,
            validate: false,
            deletion: nos_data::merge::Deletion::Delete,
            default_operation: nos_data::merge::DefaultOperation::Merge,
            defaults_mode: nos_data::defaults::DefaultMode::Explicit,
            read_filters: vec![],
            strict_read_schema: false,
        }
    }

    fn plan_template(schema: Arc<YangContext>) -> Plan {
        let r1 = DeviceId::new("r1").unwrap();
        let diff = nos_data::diff::Difference::from_changes(schema.clone(), vec![]).unwrap();
        let edition = diff.in_revision(nos_data::merge::Deletion::Delete);
        Plan {
            id: IdTransaction::new(),
            device: r1,
            version_base: CommitNumber(1),
            target: IdDatastore::Running,
            difference: diff,
            desired: DataTree::new(schema.clone()),
            revision_sent: edition,
            load: vec![1, 2, 3],
            steps: vec![PlanStep::Edit(IdDatastore::Running)],
            fingerprint: PlanFingerprint::from_bytes([1u8; 32]),
            default_operation: nos_data::merge::DefaultOperation::Merge,
            fingerprint_schema: schema.fingerprint(),
            defaults_mode: nos_data::defaults::DefaultMode::Explicit,
        }
    }

    fn device_template() -> Device {
        Device::new(
            "r1",
            "127.0.0.1",
            "profil",
            CredentialsSource::Environment {
                user: "U".into(),
                password: "P".into(),
            },
            "SHA256:abc",
        )
        .unwrap()
    }

    fn parameters_device_test<'a>(
        device: &'a Device,
        plan: &'a Plan,
        sequence: &'a crate::transaction::DeviceSequence,
        copy: &'a nos_store::engine::ConfigStored,
        schema: &'a Arc<YangContext>,
        settings: &'a EffectiveSettings,
        target: &'a nos_connect::netconf_transport::SshTarget,
    ) -> DeviceParameters<'a> {
        DeviceParameters {
            device,
            target,
            plan,
            sequence,
            copy,
            schema,
            settings,
            token: "nos-test",
            prepare_timeout: Duration::from_secs(1),
            sync_control: None,
        }
    }

    fn stub_target() -> nos_connect::netconf_transport::SshTarget {
        use nos_connect::netconf_transport::{Authentication, HostVerification, Secret, SshTarget};
        SshTarget::new_value(
            "127.0.0.1",
            "test",
            Authentication::Password(Secret::new("test-only".into())),
            HostVerification::Fingerprint("SHA256:test".into()),
        )
    }

    fn empty_copy(schema: &Arc<YangContext>) -> nos_store::engine::ConfigStored {
        nos_store::engine::ConfigStored {
            tree: DataTree::new(schema.clone()),
            version: CommitNumber(1),
            fingerprint_schema: schema.fingerprint(),
        }
    }

    // exigence: NSO-TXN-ATOMIQUE-05
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn barrier_never_loses_a_wakeup() {
        // `notify_waiters` only wakes futures that are already registered: the waiters must
        // register before reading the flags or a wake-up can be lost between the two.
        for _ in 0..300 {
            let barrier = Arc::new(TransactionSyncControl::new_value(3));
            let mut handles = Vec::new();
            for _ in 0..3 {
                let barrier = Arc::clone(&barrier);
                handles.push(tokio::spawn(async move { barrier.wait().await }));
            }
            for handle in handles {
                let released = tokio::time::timeout(Duration::from_secs(5), handle)
                    .await
                    .expect("no lost wake-up: the barrier opens")
                    .unwrap();
                assert!(released);
            }
        }
    }

    // exigence: NSO-TXN-ATOMIQUE-05
    #[tokio::test]
    async fn confirm_device_has_an_overall_timeout_and_the_effect_is_uncertain() {
        use crate::transaction::{DeviceSequence, ModeProtection, TransactionStep as TS};
        let schema = Arc::new(ContextBuilder::new().compile().unwrap());
        let mut plan = plan_template(schema.clone());
        plan.target = Candidate;
        let device = device_template();
        let copy = empty_copy(&schema);
        let sequence = DeviceSequence {
            device: plan.device.clone(),
            mode: ModeProtection::CandidateSimple,
            preparation: vec![],
            decision: vec![TS::CommitSimple],
            end: vec![],
        };
        let target = stub_target();
        let settings = test_settings();
        let mut params = parameters_device_test(
            &device, &plan, &sequence, &copy, &schema, &settings, &target,
        );
        params.prepare_timeout = Duration::from_millis(50);
        let mut ready = DeviceReady {
            device: plan.device.clone(),
            session: SessionStub {
                hang_on: Some("valider_candidat"),
                ..Default::default()
            },
            state: DeviceState::EditedCandidate,
            reread_entry: None,
            sent: Vec::new(),
            chronology: Vec::new(),
        };
        let started = Instant::now();
        let error = confirm_device(&mut ready, &params)
            .await
            .expect_err("a silent device must not hang the decision");
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(
            matches!(
                error,
                TxnError::DeviceFailure {
                    effect: EffectOnDevice::Uncertain,
                    ..
                }
            ),
            "{error:?}"
        );
    }

    // exigence: NSO-TXN-ATOMIQUE-05
    #[tokio::test]
    async fn reread_timeout_after_the_edit_is_uncertain_not_unchanged() {
        use crate::transaction::{DeviceSequence, ModeProtection, TransactionStep as TS};
        let schema = Arc::new(ContextBuilder::new().compile().unwrap());
        let plan = plan_template(schema.clone());
        let device = device_template();
        let copy = empty_copy(&schema);
        let sequence = DeviceSequence {
            device: plan.device.clone(),
            mode: ModeProtection::RunningOnly,
            preparation: vec![TS::Edit(Running), TS::Reread],
            decision: vec![],
            end: vec![],
        };
        let target = stub_target();
        let mut settings = test_settings();
        settings.read_filters = vec!["<conf xmlns=\"urn:test\"/>".into()];
        let mut params = parameters_device_test(
            &device, &plan, &sequence, &copy, &schema, &settings, &target,
        );
        params.prepare_timeout = Duration::from_millis(50);
        let connector = StubConnector::with_session(SessionStub {
            hang_on: Some("lire_config"),
            ..Default::default()
        });
        let failure = match prepare_device(&connector, &params).await {
            Err(failure) => failure,
            Ok(_) => panic!("the re-read of a silent device must time out"),
        };
        assert!(
            matches!(
                failure.error,
                TxnError::DeviceFailure {
                    effect: EffectOnDevice::Uncertain,
                    ..
                }
            ),
            "{:?}",
            failure.error
        );
    }

    // exigence: NSO-TXN-CONFIRME-02, NSO-TXN-VERROU-05
    #[tokio::test]
    async fn resumption_locks_datastores_by_mode() {
        use crate::transaction::ModeProtection;
        let schema = Arc::new(ContextBuilder::new().compile().unwrap());
        let device = device_template();
        let target = stub_target();
        let copy = empty_copy(&schema);
        let settings = test_settings();
        let connector = StubConnector::with_session(SessionStub::default());
        let params = ResumptionParameters {
            device: &device,
            target: &target,
            copy: &copy,
            schema: &schema,
            settings: &settings,
            token: "nos-test",
            mode: ModeProtection::ConfirmedCandidate { with_persist: true },
            hash_target: None,
            overwrite: false,
            timeout: Duration::from_secs(1),
        };
        let (session, locked_items) = open_and_lock_resumption(&connector, &params, &target)
            .await
            .unwrap();
        assert_eq!(locked_items, vec![Candidate, Running]);
        unlock_and_close_resumption(session, &locked_items, Duration::from_secs(1)).await;

        let running_only = ResumptionParameters {
            mode: ModeProtection::RunningOnly,
            ..params
        };
        let (session, locked_items) = open_and_lock_resumption(&connector, &running_only, &target)
            .await
            .unwrap();
        assert_eq!(locked_items, vec![Running]);
        unlock_and_close_resumption(session, &locked_items, Duration::from_secs(1)).await;
    }

    // exigence: NSO-TXN-CONFIRME-02, NSO-TXN-ATOMIQUE-05
    #[tokio::test]
    async fn application_multi_prepare_confirmation_and_cancel_confirmed() {
        use crate::transaction::{DeviceSequence, ModeProtection, TransactionStep as TS};

        let schema = Arc::new(ContextBuilder::new().compile().unwrap());
        let mut plan = plan_template(schema.clone());
        plan.target = Candidate;
        plan.desired = DataTree::new(schema.clone());
        let device = device_template();
        let copy = empty_copy(&schema);
        let sequence = DeviceSequence {
            device: plan.device.clone(),
            mode: ModeProtection::ConfirmedCandidate { with_persist: true },
            preparation: vec![
                TS::LockAction(Candidate),
                TS::CheckSync,
                TS::Edit(Candidate),
                TS::Validate(Candidate),
                TS::CommitConfirmed {
                    timeout: Duration::ZERO,
                    with_persist: true,
                },
                TS::Reread,
            ],
            decision: vec![TS::Confirm { with_persist: true }],
            end: vec![TS::Unlock(Candidate)],
        };
        let target = stub_target();
        let mut settings = test_settings();
        settings.read_filters = vec!["<conf xmlns=\"urn:test\"/>".into()];
        let params = parameters_device_test(
            &device, &plan, &sequence, &copy, &schema, &settings, &target,
        );
        let connector = StubConnector::with_session(SessionStub {
            capabilities: nos_connect::netconf_client::Capabilities {
                candidate: true,
                validate: true,
                confirmed_commit: true,
                ..Default::default()
            },
            ..Default::default()
        });
        let mut ready = prepare_device(&connector, &params)
            .await
            .unwrap_or_else(|e| panic!("the candidate preparation must succeed: {}", e.error));
        assert_eq!(ready.state, DeviceState::ProvisionalCommit);
        confirm_device(&mut ready, &params).await.unwrap();
        assert_eq!(ready.state, DeviceState::Confirmed);
        cancel_device(&mut ready, &params).await.unwrap();
        assert_eq!(ready.state, DeviceState::Intact);
        let mut ready_provisional = DeviceReady {
            device: plan.device.clone(),
            session: SessionStub {
                capabilities: nos_connect::netconf_client::Capabilities {
                    candidate: true,
                    ..Default::default()
                },
                ..Default::default()
            },
            state: DeviceState::ProvisionalCommit,
            reread_entry: None,
            sent: Vec::new(),
            chronology: Vec::new(),
        };
        cancel_device(&mut ready_provisional, &params)
            .await
            .unwrap();
        assert!(
            ready_provisional
                .session
                .operations
                .contains(&"annuler_commit")
        );
        assert!(ready.session.operations.contains(&"confirmer_commit"));
        let mut ready_candidate = DeviceReady {
            device: plan.device.clone(),
            session: SessionStub::default(),
            state: DeviceState::EditedCandidate,
            reread_entry: None,
            sent: Vec::new(),
            chronology: Vec::new(),
        };
        cancel_device(&mut ready_candidate, &params).await.unwrap();
        assert!(ready_candidate.session.operations.contains(&"abandonner"));
    }

    // exigence: NSO-TXN-CONFIRME-04, RFC6241-7.5-MUST-1
    #[tokio::test]
    async fn application_restore_copy_sends_inverse_diff_and_verified_commit_candidate() {
        use crate::transaction::{DeviceSequence, ModeProtection, TransactionStep as TS};

        let schema = Arc::new(
            ContextBuilder::new()
                .add_module_text(
                    "module test-restore { yang-version 1.1; namespace \"urn:test\"; prefix t; container conf { leaf nom { type string; } } }",
                    FormatSource::Yang,
                )
                .unwrap()
                .compile()
                .unwrap(),
        );
        let device = device_template();
        let mut plan = plan_template(schema.clone());
        plan.target = Candidate;
        let sequence = DeviceSequence {
            device: plan.device.clone(),
            mode: ModeProtection::CandidateSimple,
            preparation: Vec::new(),
            decision: vec![TS::CommitSimple, TS::Reread],
            end: vec![TS::Unlock(Candidate)],
        };
        let copy = empty_copy(&schema);
        let target = stub_target();
        let mut settings = test_settings();
        settings.read_filters = vec!["<conf xmlns=\"urn:test\"/>".into()];
        let params = parameters_device_test(
            &device, &plan, &sequence, &copy, &schema, &settings, &target,
        );
        let mut session = SessionStub {
            config: b"<conf xmlns=\"urn:test\"><nom>routeur</nom></conf>".to_vec(),
            config_after_edition: Some(Vec::new()),
            ..Default::default()
        };

        restore_copy(&mut session, &params).await.unwrap();
        assert!(session.operations.contains(&"editer"));
        assert!(session.operations.contains(&"valider_candidat"));
        assert!(session.config.is_empty());

        let mut ready = DeviceReady {
            device: plan.device.clone(),
            session: SessionStub::default(),
            state: DeviceState::EditedCandidate,
            reread_entry: None,
            sent: Vec::new(),
            chronology: Vec::new(),
        };
        confirm_device(&mut ready, &params).await.unwrap();
        assert_eq!(ready.state, DeviceState::Applied);
        assert!(ready.reread_entry.is_some());
        cancel_device(&mut ready, &params).await.unwrap();
        assert_eq!(ready.state, DeviceState::Intact);
        assert!(ready.session.operations.contains(&"valider_candidat"));
        assert!(ready.session.operations.contains(&"deverrouiller"));

        let mut revision_denied = SessionStub {
            config: b"<conf xmlns=\"urn:test\"><nom>routeur</nom></conf>".to_vec(),
            fail_on: Some("editer"),
            ..Default::default()
        };
        assert!(matches!(
            restore_copy(&mut revision_denied, &params).await,
            Err(TxnError::DeviceFailure { step, .. }) if step == "abandon"
        ));

        let mut commit_refused = SessionStub {
            config: b"<conf xmlns=\"urn:test\"><nom>routeur</nom></conf>".to_vec(),
            fail_on: Some("valider_candidat"),
            ..Default::default()
        };
        assert!(matches!(
            restore_copy(&mut commit_refused, &params).await,
            Err(TxnError::DeviceFailure { step, .. }) if step == "commit"
        ));

        let mut unverifiable_restoration = SessionStub {
            config: b"<conf xmlns=\"urn:test\"><nom>routeur</nom></conf>".to_vec(),
            config_after_edition: Some(
                b"<conf xmlns=\"urn:test\"><nom>routeur</nom></conf>".to_vec(),
            ),
            ..Default::default()
        };
        assert!(matches!(
            restore_copy(&mut unverifiable_restoration, &params).await,
            Err(TxnError::VerificationFailed { .. })
        ));
    }

    // exigence: NSO-TXN-ATOMIQUE-06, RFC6241-7.5-MUST-1
    #[tokio::test]
    async fn application_device_operation_errors_typed() {
        use crate::transaction::{DeviceSequence, ModeProtection, TransactionStep as TS};

        let schema = Arc::new(ContextBuilder::new().compile().unwrap());
        let device = device_template();
        let plan = plan_template(schema.clone());
        let copy = empty_copy(&schema);
        let target = stub_target();
        let mut settings = test_settings();
        settings.read_filters = vec!["<conf xmlns=\"urn:test\"/>".into()];
        let sequence = DeviceSequence {
            device: plan.device.clone(),
            mode: ModeProtection::ConfirmedCandidate { with_persist: true },
            preparation: Vec::new(),
            decision: vec![TS::CommitSimple],
            end: vec![TS::Unlock(Candidate)],
        };
        let params = parameters_device_test(
            &device, &plan, &sequence, &copy, &schema, &settings, &target,
        );
        let sequence_without_persist = DeviceSequence {
            device: plan.device.clone(),
            mode: ModeProtection::ConfirmedCandidate {
                with_persist: false,
            },
            preparation: Vec::new(),
            decision: vec![
                TS::Confirm {
                    with_persist: false,
                },
                TS::Reread,
            ],
            end: Vec::new(),
        };
        let params_without_persist = parameters_device_test(
            &device,
            &plan,
            &sequence_without_persist,
            &copy,
            &schema,
            &settings,
            &target,
        );
        let mut ready_confirmed = DeviceReady {
            device: plan.device.clone(),
            session: SessionStub::default(),
            state: DeviceState::ProvisionalCommit,
            reread_entry: None,
            sent: Vec::new(),
            chronology: Vec::new(),
        };
        confirm_device(&mut ready_confirmed, &params_without_persist)
            .await
            .unwrap();
        assert_eq!(ready_confirmed.state, DeviceState::Confirmed);
        assert!(ready_confirmed.reread_entry.is_some());

        let mut ready = DeviceReady {
            device: plan.device.clone(),
            session: SessionStub {
                fail_on: Some("valider_candidat"),
                ..Default::default()
            },
            state: DeviceState::EditedCandidate,
            reread_entry: None,
            sent: Vec::new(),
            chronology: Vec::new(),
        };
        assert!(matches!(
            confirm_device(&mut ready, &params).await,
            Err(TxnError::DeviceFailure { step, .. }) if step == "commit"
        ));
        assert_eq!(ready.state, DeviceState::EditedCandidate);

        let mut ready = DeviceReady {
            device: plan.device.clone(),
            session: SessionStub {
                fail_on: Some("abandonner"),
                ..Default::default()
            },
            state: DeviceState::EditedCandidate,
            reread_entry: None,
            sent: Vec::new(),
            chronology: Vec::new(),
        };
        assert!(matches!(
            cancel_device(&mut ready, &params).await,
            Err(TxnError::DeviceFailure { step, .. }) if step == "abandon"
        ));

        let mut ready = DeviceReady {
            device: plan.device.clone(),
            session: SessionStub {
                fail_on: Some("annuler_commit"),
                ..Default::default()
            },
            state: DeviceState::ProvisionalCommit,
            reread_entry: None,
            sent: Vec::new(),
            chronology: Vec::new(),
        };
        assert!(matches!(
            cancel_device(&mut ready, &params).await,
            Err(TxnError::DeviceFailure { step, .. }) if step == "abandon"
        ));

        let mut session = SessionStub {
            fail_on: Some("lire_config"),
            ..Default::default()
        };
        assert!(matches!(
            restore_copy(&mut session, &params).await,
            Err(TxnError::UnverifiedApplication { .. })
        ));
        assert!(session.is_usable());
        assert!(session.settings().is_none());
        assert!(session.read_state(None).await.unwrap().is_empty());
        assert!(
            session
                .obtain_schema("m", None, "yang")
                .await
                .unwrap()
                .is_empty()
        );
    }

    // exigence: NSO-TXN-CONFIRME-02, NSO-TXN-CONFIRME-04
    #[tokio::test]
    async fn application_operations_out_of_transaction_with_token() {
        use crate::transaction::ModeProtection;

        let schema = Arc::new(ContextBuilder::new().compile().unwrap());
        let device = device_template();
        let copy = empty_copy(&schema);
        let mut settings = test_settings();
        settings.read_filters = vec!["<conf xmlns=\"urn:test\"/>".into()];
        let target = stub_target();
        let params = ResumptionParameters {
            device: &device,
            target: &target,
            copy: &copy,
            schema: &schema,
            settings: &settings,
            token: "nos-test",
            mode: ModeProtection::RunningOnly,
            hash_target: None,
            overwrite: false,
            timeout: Duration::from_secs(1),
        };
        let connector = StubConnector::with_session(SessionStub::default());

        assert_eq!(
            return_to_copy_with_target(&connector, &params, &target)
                .await
                .unwrap(),
            IssueDevice::AlreadyCopied
        );
        let reread_entry = confirm_by_token_with_target(&connector, &params, &target)
            .await
            .unwrap();
        assert_eq!(reread_entry.size(), 0);
        extend_by_token_with_target(&connector, &params, Duration::from_secs(30), &target)
            .await
            .unwrap();
    }

    // exigence: NSO-TXN-ATOMIQUE-01, RFC6241-7.6-MUST-1
    #[tokio::test]
    async fn application_plan_malformed_returns_error_reread_unverified() {
        const NAME: &str =
            "application::tests::application_plan_malforme_rend_une_erreur_de_relecture_nverifiee";
        const USER: &str = "NOS_WP216_APP_TEST_USER";
        const PASSWORD: &str = "NOS_WP216_APP_TEST_PASSWORD";
        if std::env::var("NOS_WP216_APP_TEST_CHILD").as_deref() != Ok(NAME) {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([NAME, "--exact", "--nocapture", "--test-threads=1"])
                .env("NOS_WP216_APP_TEST_CHILD", NAME)
                .env(USER, "test-user")
                .env(PASSWORD, "test-password")
                .output()
                .unwrap();
            let text = format!(
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(
                output.status.success(),
                "the child scenario failed : {text}"
            );
            return;
        }

        let schema = Arc::new(ContextBuilder::new().compile().unwrap());
        let other_schema = Arc::new(
            ContextBuilder::new()
                .add_module_text(
                    "module autre { yang-version 1.1; namespace \"urn:autre\"; prefix a; leaf x { type string; } }",
                    FormatSource::Yang,
                )
                .unwrap()
                .compile()
                .unwrap(),
        );
        let mut device = device_template();
        device.identifiers = CredentialsSource::Environment {
            user: USER.into(),
            password: PASSWORD.into(),
        };
        let store = Store::in_memory().unwrap();
        initialize_device_store(&store, &device.id, schema.clone());
        let mut settings = test_settings();
        settings.read_filters = vec!["<conf xmlns=\"urn:test\"/>".into()];
        let options =
            OptionsApplication::new_items("alice", "test", Timestamp(2), schema.clone(), settings);
        let connector = StubConnector::with_session(SessionStub::default());

        let mut without_point_effect = plan_template(schema.clone());
        without_point_effect.id = IdTransaction::from_value(10);
        without_point_effect.steps = vec![PlanStep::CheckSync];
        let error = apply_plan(&without_point_effect, &connector, &device, &store, &options)
            .await
            .unwrap_err();
        assert!(
            matches!(&error, TxnError::UnverifiedApplication { .. }),
            "unexpected error for the plan without re-read: {error}"
        );

        let mut schema_incoherent = plan_template(schema.clone());
        schema_incoherent.id = IdTransaction::from_value(11);
        schema_incoherent.desired = DataTree::new(other_schema.clone());
        let store_inconsistent = Store::in_memory().unwrap();
        initialize_device_store(&store_inconsistent, &device.id, schema.clone());
        let error = apply_plan(
            &schema_incoherent,
            &connector,
            &device,
            &store_inconsistent,
            &options,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&error, TxnError::UnverifiedApplication { .. }),
            "unexpected error for the inconsistent schema: {error}"
        );

        let store_old_schema = Store::in_memory().unwrap();
        initialize_device_store(&store_old_schema, &device.id, schema.clone());
        let plan_schema_incompatible = plan_template(other_schema.clone());
        let options_schema_incompatible = OptionsApplication::new_items(
            "alice",
            "schema incompatible",
            Timestamp(2),
            other_schema,
            test_settings(),
        );
        assert!(matches!(
            apply_plan(
                &plan_schema_incompatible,
                &connector,
                &device,
                &store_old_schema,
                &options_schema_incompatible,
            )
            .await,
            Err(TxnError::Storage(_))
        ));

        let copy = empty_copy(&schema);
        let target = stub_target();
        let params_resumption = ResumptionParameters {
            device: &device,
            target: &target,
            copy: &copy,
            schema: &schema,
            settings: &options.settings,
            token: "nos-test",
            mode: crate::transaction::ModeProtection::RunningOnly,
            hash_target: None,
            overwrite: false,
            timeout: Duration::from_secs(1),
        };
        assert_eq!(
            return_to_copy(&connector, &params_resumption)
                .await
                .unwrap(),
            IssueDevice::AlreadyCopied
        );
        assert_eq!(
            confirm_by_token(&connector, &params_resumption)
                .await
                .unwrap()
                .size(),
            0
        );
        extend_by_token(&connector, &params_resumption, Duration::from_secs(30))
            .await
            .unwrap();
    }

    // exigence: RFC6241-7.5-MUST-1, RFC6241-7.6-MUST-1
    #[test]
    fn cleanup_after_failure_combinations_table() {
        use Cleanup::{Abandon, Unlock as ReleaseLock};

        // 1. Candidate with lock and validate
        let candidate_steps = [
            LockAction(Candidate),
            CheckSync,
            Edit(Candidate),
            Validate(Candidate),
            ValidateCandidate,
            Unlock(Candidate),
        ];
        assert_eq!(cleanup_after_failure(&candidate_steps, 0), vec![]);
        assert_eq!(
            cleanup_after_failure(&candidate_steps, 1),
            vec![ReleaseLock(Candidate)]
        );
        assert_eq!(
            cleanup_after_failure(&candidate_steps, 2),
            vec![Abandon, ReleaseLock(Candidate)]
        );
        assert_eq!(
            cleanup_after_failure(&candidate_steps, 3),
            vec![Abandon, ReleaseLock(Candidate)]
        );
        assert_eq!(
            cleanup_after_failure(&candidate_steps, 4),
            vec![Abandon, ReleaseLock(Candidate)]
        );
        assert_eq!(cleanup_after_failure(&candidate_steps, 6), vec![]);

        // 2. Candidate with lock without validate
        let steps_without_value = [
            LockAction(Candidate),
            CheckSync,
            Edit(Candidate),
            ValidateCandidate,
            Unlock(Candidate),
        ];
        assert_eq!(
            cleanup_after_failure(&steps_without_value, 1),
            vec![ReleaseLock(Candidate)]
        );
        assert_eq!(
            cleanup_after_failure(&steps_without_value, 2),
            vec![Abandon, ReleaseLock(Candidate)]
        );
        assert_eq!(
            cleanup_after_failure(&steps_without_value, 3),
            vec![Abandon, ReleaseLock(Candidate)]
        );

        // 3. Running with lock
        let running_steps_lock = [
            LockAction(Running),
            CheckSync,
            Edit(Running),
            Unlock(Running),
        ];
        assert_eq!(cleanup_after_failure(&running_steps_lock, 0), vec![]);
        assert_eq!(
            cleanup_after_failure(&running_steps_lock, 1),
            vec![ReleaseLock(Running)]
        );
        assert_eq!(
            cleanup_after_failure(&running_steps_lock, 2),
            vec![ReleaseLock(Running)]
        );
        assert_eq!(cleanup_after_failure(&running_steps_lock, 4), vec![]);

        // 4. Running without lock
        let running_steps_without_lock = [CheckSync, Edit(Running)];
        for i in 0..3 {
            assert_eq!(
                cleanup_after_failure(&running_steps_without_lock, i),
                vec![]
            );
        }
    }

    // exigence: NSO-TXN-ATOMIQUE-02, NSO-TXN-PROGRESSION-03
    #[test]
    fn close_transactions_unfinished_behavior() {
        let store = Store::in_memory().unwrap();
        let r1 = DeviceId::new("r1").unwrap();

        // Call on empty store: no commit
        let closed =
            close_transactions_unfinished(&store, &r1, "alice", Timestamp(1), "test").unwrap();
        assert!(closed.is_empty());

        // Recording of an unfinished transaction (start marker without end)
        let id = IdTransaction::new();
        let fp = PlanFingerprint::from_bytes([0x42; 32]);
        store
            .validate_commit(NewCommit {
                author: "alice".to_owned(),
                message: start_message(id, &r1, &fp),
                timestamp: Timestamp(2),
                changes: Vec::new(),
            })
            .unwrap();

        // Explicit closing: 1 commit created
        let closed =
            close_transactions_unfinished(&store, &r1, "alice", Timestamp(3), "nettoyage").unwrap();
        assert_eq!(closed.len(), 1);

        // Next call: idempotent, 0 commit
        let clos2 =
            close_transactions_unfinished(&store, &r1, "alice", Timestamp(4), "re-nettoyage")
                .unwrap();
        assert!(clos2.is_empty());
    }

    // exigence: BRIEF-SIG-1
    #[test]
    fn plan_bytes_verbatim_spaces_and_line_breaks() {
        let load = b"  <conf xmlns=\"urn:test\">\n    <nom>foo</nom>\r\n  </conf>\n";
        let observation = TxnObserver::new();
        let step_edit = PlanStep::Edit(nos_data::tree::IdDatastore::Candidate);
        observation.define_step(Some(step_edit));

        // NETCONF envelope as built during an edit-config
        let mut msg_vec = Vec::new();
        msg_vec.extend_from_slice(b"<rpc message-id=\"101\" xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><edit-config><target><candidate/></target><config>");
        msg_vec.extend_from_slice(load);
        msg_vec.extend_from_slice(b"</config></edit-config></rpc>");

        // The production observer captures the sent message
        observation.sent(&msg_vec);

        let captures = observation.recover_messages();
        assert_eq!(captures.len(), 1);
        let m = &captures[0];
        assert_eq!(m.step, Some(step_edit));

        // Extraction and verification of the verbatim payload with exact spaces and line breaks
        let tag_start = b"<config>";
        let tag_end = b"</config>";
        let pos_start = m
            .bytes
            .windows(tag_start.len())
            .position(|w| w == tag_start)
            .unwrap()
            + tag_start.len();
        let pos_end = m
            .bytes
            .windows(tag_end.len())
            .position(|w| w == tag_end)
            .unwrap();
        assert_eq!(&m.bytes[pos_start..pos_end], load);
        assert_eq!(&m.bytes[pos_start..pos_start + 2], b"  ");
        assert!(m.bytes[pos_start..pos_end].contains(&b'\r'));
        assert!(m.bytes[pos_start..pos_end].contains(&b'\n'));
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn formatters_debug() {
        let secret = "SECRET_PASSWORD_12345";
        let msg = SentMessage {
            step: Some(PlanStep::Edit(nos_data::tree::IdDatastore::Candidate)),
            bytes: format!("<rpc><config>{secret}</config></rpc>").into_bytes(),
        };
        let debug_msg = format!("{msg:?}");
        assert!(debug_msg.contains("MessageEnvoye"));
        assert!(debug_msg.contains("Candidate"));
        assert!(
            !debug_msg.contains(secret),
            "the config content must not be shown in Debug"
        );

        let rep = ApplicationReport {
            id: IdTransaction::from_value(1),
            outcome: ApplicationResult::NothingToDo,
            sent: vec![msg],
            chronology: Chronology(vec![]),
            warnings: vec!["attention".to_owned()],
        };
        let debug_report = format!("{rep:?}");
        assert!(debug_report.contains("RapportApplication"));
        assert!(debug_report.contains("NothingToDo"));
        assert!(
            !debug_report.contains(secret),
            "the config content must not be shown in the report's Debug output"
        );
    }

    // exigence: BRIEF-SIG-3
    // Verification done at compile time (not a `#[test]`: nothing to assert at runtime):
    // the future rendering by `apply_plan` is `Send` for every connector. If it ceases to be so,
    // the test module no longer compiles. (Name in `_`: never called, without warning.)
    fn _application_future_is_send<C: Connector>(
        plan: &Plan,
        connector: &C,
        eq: &Device,
        store: &Store,
        options: &OptionsApplication,
    ) {
        fn requires_send<T: Send>(_: &T) {}
        let fut = apply_plan(plan, connector, eq, store, options);
        requires_send(&fut);
    }

    // exigence: BRIEF-SIG-1, NSO-TXN-ATOMIQUE-02
    #[tokio::test]
    async fn application_error_empty_author() {
        let schema = Arc::new(ContextBuilder::new().compile().unwrap());
        let plan = plan_template(schema.clone());
        let eq = device_template();
        let store = Store::in_memory().unwrap();
        let options = OptionsApplication::new_items(
            "", // empty author
            "msg",
            Timestamp(1),
            schema,
            test_settings(),
        );
        let res = apply_plan(&plan, &test_connector(), &eq, &store, &options).await;
        assert!(matches!(
            res,
            Err(TxnError::Storage(StorageError::InvalidIdentifier { .. }))
        ));
    }

    // exigence: BRIEF-SIG-1, NSO-TXN-ATOMIQUE-02
    #[tokio::test]
    async fn application_error_schema_different() {
        let schema = Arc::new(ContextBuilder::new().compile().unwrap());
        let mut plan = plan_template(schema.clone());
        plan.fingerprint_schema = nos_yang::context::SchemaFingerprint::from_bytes([9u8; 32]);
        let eq = device_template();
        let store = Store::in_memory().unwrap();
        let options =
            OptionsApplication::new_items("alice", "msg", Timestamp(1), schema, test_settings());
        let res = apply_plan(&plan, &test_connector(), &eq, &store, &options).await;
        assert!(matches!(
            res,
            Err(TxnError::Data(DataError::SchemaDifferent { .. }))
        ));
    }

    // exigence: BRIEF-SIG-1, NSO-TXN-ATOMIQUE-02
    #[tokio::test]
    async fn application_error_fingerprint_expected_different() {
        let schema = Arc::new(ContextBuilder::new().compile().unwrap());
        let plan = plan_template(schema.clone());
        let eq = device_template();
        let store = Store::in_memory().unwrap();
        let mut options =
            OptionsApplication::new_items("alice", "msg", Timestamp(1), schema, test_settings());
        options.fingerprint_expected = Some(PlanFingerprint::from_bytes([99u8; 32]));
        let res = apply_plan(&plan, &test_connector(), &eq, &store, &options).await;
        assert!(matches!(res, Err(TxnError::DifferentFingerprint { .. })));
    }

    // exigence: BRIEF-SIG-1, NSO-TXN-ATOMIQUE-02
    #[tokio::test]
    async fn application_error_device_different() {
        let schema = Arc::new(ContextBuilder::new().compile().unwrap());
        let plan = plan_template(schema.clone());
        let mut eq = device_template();
        eq.id = DeviceId::new("r2").unwrap();
        let store = Store::in_memory().unwrap();
        let options =
            OptionsApplication::new_items("alice", "msg", Timestamp(1), schema, test_settings());
        let res = apply_plan(&plan, &test_connector(), &eq, &store, &options).await;
        assert!(matches!(res, Err(TxnError::DifferentDevice { .. })));
    }

    // exigence: BRIEF-SIG-1, NSO-TXN-ATOMIQUE-02
    #[tokio::test]
    async fn application_error_plan_expired_base_absent() {
        let schema = Arc::new(ContextBuilder::new().compile().unwrap());
        let plan = plan_template(schema.clone());
        let eq = device_template();
        let store = Store::in_memory().unwrap();
        let options =
            OptionsApplication::new_items("alice", "msg", Timestamp(1), schema, test_settings());
        let res = apply_plan(&plan, &test_connector(), &eq, &store, &options).await;
        assert!(matches!(
            res,
            Err(TxnError::ExpiredPlan { present: None, .. })
        ));
    }

    // exigence: NSO-TXN-ATOMIQUE-02
    #[test]
    fn application_guard_drop_test() {
        let mut guard = DropGuard::new_value("r1".to_string());
        assert!(!guard.armed);
        guard.arm("relecture");
        assert!(guard.armed);
        assert_eq!(guard.step, "relecture");
        guard.deactivate();
        assert!(!guard.armed);

        let mut garde2 = DropGuard::new_value("r2".to_string());
        garde2.arm("commit");
        drop(garde2);
    }

    // exigence: NSO-TXN-ATOMIQUE-02, BRIEF-SIG-3
    #[test]
    fn application_error_diff_product_copy_not_recorded() {
        let schema1 = Arc::new(ContextBuilder::new().compile().unwrap());
        let a = DataTree::new(schema1);

        let yang_source = "module test-mod { yang-version 1.1; namespace \"urn:test\"; prefix t; leaf l { type string; } }";
        let schema2 = Arc::new(
            ContextBuilder::new()
                .add_module_text(yang_source, FormatSource::Yang)
                .unwrap()
                .compile()
                .unwrap(),
        );
        let b = DataTree::new(schema2);

        let err_diff = diff(&a, &b).unwrap_err();
        let r1 = DeviceId::new("r1").unwrap();
        let err_storage = StorageError::Data(err_diff);
        let err_txn = TxnError::UnrecordedCopy {
            device: r1.clone(),
            base: CommitNumber(1),
            source: Box::new(err_storage),
        };

        assert_eq!(err_txn.effect_on_device(), EffectOnDevice::Modified);
        assert!(err_txn.copy_certainly_unchanged());
        assert_eq!(err_txn.rpc_label(), None);
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn debug_sent_multiple_messages() {
        let m1 = SentMessage {
            step: None,
            bytes: vec![1, 2, 3],
        };
        let m2 = SentMessage {
            step: Some(PlanStep::CheckSync),
            bytes: vec![4, 5],
        };
        let rep = ApplicationReport {
            id: IdTransaction::from_value(100),
            outcome: ApplicationResult::Applied(CommitNumber(42)),
            sent: vec![m1, m2],
            chronology: Chronology(vec![]),
            warnings: vec![],
        };
        let d = format!("{rep:?}");
        assert!(d.contains("messages: 2"));
        assert!(d.contains("octets_envoyes: 5"));
    }

    fn initialize_device_store(store: &Store, eq: &DeviceId, schema: Arc<YangContext>) {
        store
            .validate_commit(NewCommit {
                author: "init".into(),
                message: "device creation".into(),
                timestamp: Timestamp(1),
                changes: vec![
                    DeviceChange::Record {
                        device: eq.clone(),
                        record: Some(b"fiche".to_vec()),
                    },
                    DeviceChange::Config {
                        device: eq.clone(),
                        base: None,
                        difference: nos_data::diff::Difference::from_changes(schema, vec![])
                            .unwrap(),
                    },
                ],
            })
            .unwrap();
    }

    // exigence: NSO-TXN-DRYRUN-01
    #[tokio::test]
    async fn application_plan_empty_direct() {
        let schema = Arc::new(ContextBuilder::new().compile().unwrap());
        let mut plan = plan_template(schema.clone());
        plan.load = Vec::new();
        plan.steps = Vec::new();
        let eq = device_template();
        let store = Store::in_memory().unwrap();
        initialize_device_store(&store, &plan.device, schema.clone());
        let options =
            OptionsApplication::new_items("alice", "msg", Timestamp(2), schema, test_settings());
        let res = apply_plan(&plan, &test_connector(), &eq, &store, &options)
            .await
            .unwrap();
        assert_eq!(res.outcome, ApplicationResult::NothingToDo);
    }

    // exigence: NSO-TXN-ATOMIQUE-02
    #[tokio::test]
    async fn application_error_transaction_unfinished_already_present() {
        let schema = Arc::new(ContextBuilder::new().compile().unwrap());
        let plan = plan_template(schema.clone());
        let eq = device_template();
        let store = Store::in_memory().unwrap();
        initialize_device_store(&store, &plan.device, schema.clone());
        let id_unfinished = IdTransaction::new();
        store
            .validate_commit(NewCommit {
                author: "bob".into(),
                message: start_message(id_unfinished, &plan.device, &plan.fingerprint),
                timestamp: Timestamp(2),
                changes: vec![],
            })
            .unwrap();

        let options =
            OptionsApplication::new_items("alice", "msg", Timestamp(3), schema, test_settings());
        let res = apply_plan(&plan, &test_connector(), &eq, &store, &options).await;
        assert!(matches!(res, Err(TxnError::UnfinishedTransaction { .. })));
    }

    // exigence: BRIEF-SIG-1
    #[tokio::test]
    async fn application_error_ssh_target_without_env_variables() {
        let schema = Arc::new(ContextBuilder::new().compile().unwrap());
        let plan = plan_template(schema.clone());
        let mut eq = device_template();
        eq.identifiers = CredentialsSource::Environment {
            user: "VAR_INEXISTANTE_UTILISATEUR_12345".into(),
            password: "VAR_INEXISTANTE_MDP_12345".into(),
        };
        let store = Store::in_memory().unwrap();
        initialize_device_store(&store, &plan.device, schema.clone());

        let options =
            OptionsApplication::new_items("alice", "msg", Timestamp(2), schema, test_settings());
        let res = apply_plan(&plan, &test_connector(), &eq, &store, &options).await;
        assert!(matches!(res, Err(TxnError::Device(_))));
    }

    // exigence: RFC6241-7.6-MUST-1
    #[test]
    fn cause_wrapped_connection_is_extracted_and_unknown_span_is_named_other() {
        let cause = ConnectionError::TimeoutExceeded {
            operation: "get-config".into(),
            duration: std::time::Duration::from_secs(2),
        };
        let wrapped = ConnectionError::Operation {
            device: "r1".into(),
            operation: "get-config".into(),
            source: Box::new(cause.clone()),
        };
        assert_eq!(extract_connection_cause(wrapped), cause);

        let span = create_step_span(&tracing::Span::none(), "etape-inconnue");
        assert!(
            span.is_disabled(),
            "without a subscriber, a created span stays disabled"
        );
    }

    // exigence: NSO-TXN-ATOMIQUE-05
    #[tokio::test]
    async fn sync_control_opens_after_all_arrivals_and_wakes_on_failure() {
        let barrier = Arc::new(TransactionSyncControl::new_value(2));
        let first_one = {
            let barrier = Arc::clone(&barrier);
            tokio::spawn(async move { barrier.wait().await })
        };
        tokio::task::yield_now().await;
        assert!(
            !first_one.is_finished(),
            "the first arrival waits for the second"
        );
        assert!(barrier.wait().await);
        assert!(first_one.await.unwrap());

        let failed = TransactionSyncControl::new_value(2);
        failed.fail();
        assert!(
            !failed.wait().await,
            "a failure releases the barrier without opening it"
        );
    }
}
