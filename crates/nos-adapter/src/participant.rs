//! Implementation of `nos_txn::participant::ExternalParticipant` backed by [`AdapterBackend`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard};

use nos_data::codec_json::{
    JsonDecodingContext, JsonDecodingOptions, JsonEncodingOptions, decoder_json,
    encode_json_target, encoder_json,
};
use nos_data::defaults::DefaultMode;
use nos_data::diff::{ChangeKind, Difference};
use nos_data::path::DataPath;
use nos_data::tree::DataTree;
use nos_devices::drifts::compare;
use nos_store::engine::DeviceId;
use nos_txn::errors::{EffectOnDevice, ExternalTxnError};
use nos_txn::participant::{
    CommitExternal, ExternalParticipant, Guarantee, ParticipantFuture, PreparedExternal,
};
use nos_txn::tracked::IdTransaction;
use nos_yang::context::YangContext;

use crate::backend::{
    AdapterBackend, Capabilities, Change, ChangeOp, ConnectionTarget, FingerprintKind,
    RollbackStrategy,
};
use crate::credentials::CredentialRefs;
use crate::errors::{AdapterEffect, AdapterError};

/// Derives the transactional [`Guarantee`] from an adapter's declared [`Capabilities`].
///
/// An adapter without a rollback strategy (`RollbackStrategy::None`) is always
/// classified as [`Guarantee::BestEffort`], even when `atomic_commit` is `true`,
/// because a coordinator cannot undo its committed changes if a later participant fails.
///
/// ```
/// use nos_adapter::backend::{Capabilities, FingerprintKind, Guarantee, RollbackStrategy};
/// use nos_adapter::participant::guarantee_of;
///
/// let caps = Capabilities {
///     protocol_version: 1,
///     adapter_name: "ex".to_owned(),
///     adapter_version: "1.0.0".to_owned(),
///     atomic_commit: true,
///     rollback: RollbackStrategy::None,
///     fingerprint: FingerprintKind::None,
///     fingerprint_cheap: false,
///     notifications: false,
///     state_data: false,
///     actions: false,
///     needs_full_config: false,
///     max_changes_per_prepare: 100,
///     native_plan_language: "cli".to_owned(),
///     settings_schema_json: "{}".to_owned(),
/// };
/// assert_eq!(guarantee_of(&caps), Guarantee::BestEffort);
/// ```
pub fn guarantee_of(caps: &Capabilities) -> Guarantee {
    if caps.rollback == RollbackStrategy::None {
        Guarantee::BestEffort
    } else if caps.atomic_commit {
        Guarantee::TwoPhase
    } else {
        Guarantee::Revertible(caps.rollback)
    }
}

/// Closure type resolving credential environment variables at `Connect` time.
pub type EnvLookup = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

/// Maximum number of characters kept from an adapter message in an error reason.
const REASON_MAX_CHARS: usize = 256;

/// Removes control characters and bounds the length of a diagnostic text.
fn clean(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(REASON_MAX_CHARS)
        .collect()
}

fn effect_of(effect: AdapterEffect) -> EffectOnDevice {
    match effect {
        AdapterEffect::Unchanged => EffectOnDevice::Unchanged,
        AdapterEffect::Modified => EffectOnDevice::Modified,
        AdapterEffect::Uncertain => EffectOnDevice::Uncertain,
    }
}

/// What the participant remembers about the device after its last successful `commit`.
#[derive(Clone)]
enum Reference {
    /// Fingerprint returned by the adapter.
    Fingerprint(String),
    /// Configuration read back after the commit (adapter without fingerprint).
    Config(DataTree),
}

/// Life cycle of one prepared plan, by token.
#[derive(Clone)]
enum TokenState {
    Prepared,
    Aborted,
    Committed(CommitExternal),
    CommitFailed(EffectOnDevice),
}

#[derive(Default)]
struct State {
    tokens: BTreeMap<String, TokenState>,
    reference: Option<Reference>,
    /// Reference held before each commit, restored when that commit is reverted.
    before_commit: BTreeMap<String, Option<Reference>>,
    reverted: BTreeSet<String>,
    out_of_sync: bool,
}

/// Transaction participant wrapping an [`AdapterBackend`] for one device.
pub struct AdapterParticipant {
    backend: Arc<dyn AdapterBackend>,
    device: DeviceId,
    target: ConnectionTarget,
    capabilities: Capabilities,
    schema: Arc<YangContext>,
    credential_refs: CredentialRefs,
    env: EnvLookup,
    connected: tokio::sync::Mutex<bool>,
    state: Mutex<State>,
}

impl std::fmt::Debug for AdapterParticipant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdapterParticipant")
            .field("device", &self.device)
            .field("adapter", &self.capabilities.adapter_name)
            .finish()
    }
}

impl AdapterParticipant {
    /// Creates a new [`AdapterParticipant`] for `device`.
    pub fn new(
        backend: Arc<dyn AdapterBackend>,
        device: DeviceId,
        target: ConnectionTarget,
        capabilities: Capabilities,
        schema: Arc<YangContext>,
        credential_refs: CredentialRefs,
        env: EnvLookup,
    ) -> Self {
        Self {
            backend,
            device,
            target,
            capabilities,
            schema,
            credential_refs,
            env,
            connected: tokio::sync::Mutex::new(false),
            state: Mutex::new(State::default()),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn reason(&self, error: &AdapterError) -> String {
        clean(&error.to_string())
    }

    fn prepare_failed(&self, reason: String) -> ExternalTxnError {
        ExternalTxnError::ExternalPrepareFailed {
            device: self.device.clone(),
            reason,
        }
    }

    fn commit_failed(&self, reason: String, effect: EffectOnDevice) -> ExternalTxnError {
        ExternalTxnError::ExternalCommitFailed {
            device: self.device.clone(),
            reason,
            effect,
        }
    }

    fn out_of_sync_error(&self, reason: String) -> ExternalTxnError {
        ExternalTxnError::ExternalOutOfSync {
            device: self.device.clone(),
            reason,
        }
    }

    /// Connects the device once; the credentials are read from the environment only here
    /// (or re-resolved by a reconnecting backend on `NOT_CONNECTED`).
    async fn ensure_connected(&self) -> Result<(), AdapterError> {
        let mut connected = self.connected.lock().await;
        if *connected {
            return Ok(());
        }
        self.backend
            .connect_with_refs(&self.target, &self.credential_refs, Arc::clone(&self.env))
            .await?;
        *connected = true;
        Ok(())
    }

    fn decode(&self, schema: &Arc<YangContext>, json: &str) -> Result<DataTree, AdapterError> {
        let text = if json.trim().is_empty() { "{}" } else { json };
        decoder_json(
            schema,
            text.as_bytes(),
            &JsonDecodingContext::Data,
            &JsonDecodingOptions::default(),
        )
        .map_err(|_| AdapterError::InvalidData {
            reason: format!(
                "device {}: configuration refused by the schema",
                self.device
            ),
        })
    }

    async fn read_tree(&self, schema: &Arc<YangContext>) -> Result<DataTree, AdapterError> {
        self.ensure_connected().await?;
        let json = self.backend.get_config(self.device.as_str(), &[]).await?;
        self.decode(schema, &json)
    }

    fn has_fingerprint(&self) -> bool {
        self.capabilities.fingerprint != FingerprintKind::None
    }

    async fn read_live_fingerprint(&self) -> Result<String, AdapterError> {
        self.ensure_connected().await?;
        Ok(self.backend.fingerprint(self.device.as_str()).await?.value)
    }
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

/// Converts a difference into adapter changes: `Create`, `Replace` or `Delete`, in order.
fn changes_of(difference: &Difference, values: &DataTree) -> Result<Vec<Change>, AdapterError> {
    let mut changes = Vec::new();
    for (index, change) in difference.changes().iter().enumerate() {
        let order = u32::try_from(index).map_err(|_| AdapterError::LimitExceeded {
            limit: "changes".to_owned(),
            value: index,
            maximum: u32::MAX as usize,
        })?;
        let (op, value_json) = match &change.kind {
            ChangeKind::Created { .. } => (ChangeOp::Create, node_json(values, &change.path)?),
            ChangeKind::ModifiedValue { .. } | ChangeKind::Moved { .. } => {
                (ChangeOp::Replace, node_json(values, &change.path)?)
            }
            ChangeKind::Deleted { .. } => (ChangeOp::Delete, String::new()),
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

impl ExternalParticipant for AdapterParticipant {
    fn device(&self) -> &DeviceId {
        &self.device
    }

    fn guarantee(&self) -> Guarantee {
        guarantee_of(&self.capabilities)
    }

    fn check_in_sync(&self) -> ParticipantFuture<'_, Result<bool, ExternalTxnError>> {
        Box::pin(async move {
            let (flag, reference) = {
                let state = self.state();
                (state.out_of_sync, state.reference.clone())
            };
            if flag {
                return Ok(false);
            }
            match reference {
                None => Err(self.out_of_sync_error(
                    "no reference memorized: run sync-from for this device".to_owned(),
                )),
                Some(Reference::Fingerprint(expected)) => {
                    let live = self
                        .read_live_fingerprint()
                        .await
                        .map_err(|e| self.out_of_sync_error(self.reason(&e)))?;
                    Ok(live == expected)
                }
                Some(Reference::Config(expected)) => {
                    let live = self
                        .read_tree(&self.schema)
                        .await
                        .map_err(|e| self.out_of_sync_error(self.reason(&e)))?;
                    let difference =
                        compare(&expected, &live, DefaultMode::Reduce).map_err(|_| {
                            self.out_of_sync_error("configurations are not comparable".to_owned())
                        })?;
                    Ok(difference.is_empty())
                }
            }
        })
    }

    fn prepare<'a>(
        &'a self,
        tx_id: IdTransaction,
        desired: &'a DataTree,
        diff: &'a Difference,
        dry_run: bool,
    ) -> ParticipantFuture<'a, Result<PreparedExternal, ExternalTxnError>> {
        Box::pin(async move {
            let changes =
                changes_of(diff, desired).map_err(|e| self.prepare_failed(self.reason(&e)))?;
            let declared = self.capabilities.max_changes_per_prepare;
            let maximum = if declared == 0 {
                crate::protocol::MAX_CHANGES_LIMIT
            } else {
                usize::try_from(declared)
                    .unwrap_or(crate::protocol::MAX_CHANGES_LIMIT)
                    .min(crate::protocol::MAX_CHANGES_LIMIT)
            };
            if changes.len() > maximum {
                return Err(self.prepare_failed(format!(
                    "{} changes exceed the adapter limit of {maximum} per prepare",
                    changes.len()
                )));
            }
            let desired_json = self
                .capabilities
                .needs_full_config
                .then(|| encoder_json(desired, &JsonEncodingOptions::default()));
            self.ensure_connected()
                .await
                .map_err(|e| self.prepare_failed(self.reason(&e)))?;
            let plan = self
                .backend
                .prepare(
                    self.device.as_str(),
                    &tx_id.to_string(),
                    &changes,
                    desired_json.as_deref(),
                    dry_run,
                )
                .await
                .map_err(|e| self.prepare_failed(self.reason(&e)))?;
            if !dry_run {
                self.state()
                    .tokens
                    .insert(plan.token.clone(), TokenState::Prepared);
            }
            Ok(PreparedExternal {
                device: self.device.clone(),
                token: plan.token,
                native_plan: plan.plan,
                nothing_to_do: plan.nothing_to_do,
                warnings: plan.warnings,
            })
        })
    }

    fn commit<'a>(
        &'a self,
        tx_id: IdTransaction,
        prepared: &'a PreparedExternal,
    ) -> ParticipantFuture<'a, Result<CommitExternal, ExternalTxnError>> {
        Box::pin(async move {
            let known = self.state().tokens.get(&prepared.token).cloned();
            match known {
                Some(TokenState::Aborted) => {
                    return Err(self.commit_failed(
                        "the prepared plan was aborted".to_owned(),
                        EffectOnDevice::Unchanged,
                    ));
                }
                Some(TokenState::Committed(done)) => return Ok(done),
                Some(TokenState::CommitFailed(effect)) => {
                    return Err(self.commit_failed(
                        "a commit was already attempted for this plan and is never replayed"
                            .to_owned(),
                        effect,
                    ));
                }
                Some(TokenState::Prepared) | None => {}
            }
            self.ensure_connected()
                .await
                .map_err(|e| self.commit_failed(self.reason(&e), EffectOnDevice::Unchanged))?;
            // A dead adapter is detected before the commit is sent: nothing reached it, so the
            // device is certainly unchanged (a failure during the commit itself stays uncertain).
            self.backend
                .ping()
                .await
                .map_err(|e| self.commit_failed(self.reason(&e), EffectOnDevice::Unchanged))?;
            let id = tx_id.to_string();
            let before = self.state().reference.clone();
            let outcome = match self
                .backend
                .commit(self.device.as_str(), &id, &prepared.token)
                .await
            {
                Ok(outcome) => outcome,
                Err(error) => {
                    let effect = effect_of(error.effect());
                    {
                        let mut state = self.state();
                        state
                            .tokens
                            .insert(prepared.token.clone(), TokenState::CommitFailed(effect));
                        if effect != EffectOnDevice::Unchanged {
                            state.out_of_sync = true;
                        }
                    }
                    let mut message = self.reason(&error);
                    if effect == EffectOnDevice::Uncertain
                        && self.capabilities.rollback != RollbackStrategy::None
                    {
                        // One attempt to undo a commit that may have been applied; never a replay.
                        // Pass an empty `revert_token` (never `prepared.token`!) so the backend
                        // resolves any transaction-scoped revert handle via `transaction_id`.
                        match self.backend.revert(self.device.as_str(), &id, "").await {
                            Ok(()) => {
                                tracing::info!(
                                    target: "nos_adapter::participant",
                                    device = %self.device,
                                    transaction_id = %id,
                                    "compensating revert after uncertain commit completed; device stays out-of-sync until checked"
                                );
                            }
                            Err(revert_error) => {
                                let rev_reason = self.reason(&revert_error);
                                tracing::warn!(
                                    target: "nos_adapter::participant",
                                    device = %self.device,
                                    transaction_id = %id,
                                    reason = %rev_reason,
                                    "compensating revert after uncertain commit failed"
                                );
                                message = clean(&format!("{message}; revert failed: {rev_reason}"));
                            }
                        }
                    }
                    return Err(self.commit_failed(message, effect));
                }
            };
            let fingerprint = if self.has_fingerprint() {
                self.read_live_fingerprint().await.ok()
            } else {
                None
            };
            let reference = if self.has_fingerprint() {
                fingerprint.clone().map(Reference::Fingerprint)
            } else {
                self.read_tree(&self.schema)
                    .await
                    .ok()
                    .map(Reference::Config)
            };
            let done = CommitExternal {
                device: self.device.clone(),
                revert_token: outcome.revert_token,
                steps_applied: outcome.steps_applied,
                fingerprint,
            };
            let mut state = self.state();
            state
                .tokens
                .insert(prepared.token.clone(), TokenState::Committed(done.clone()));
            state
                .before_commit
                .insert(done.revert_token.clone(), before);
            state.reference = reference;
            state.out_of_sync = false;
            Ok(done)
        })
    }

    fn abort<'a>(
        &'a self,
        tx_id: IdTransaction,
        prepared: &'a PreparedExternal,
    ) -> ParticipantFuture<'a, Result<(), ExternalTxnError>> {
        Box::pin(async move {
            let known = self.state().tokens.get(&prepared.token).cloned();
            if matches!(
                known,
                Some(TokenState::Aborted) | Some(TokenState::Committed(_))
            ) {
                return Ok(());
            }
            self.ensure_connected()
                .await
                .map_err(|e| self.prepare_failed(self.reason(&e)))?;
            self.backend
                .abort(self.device.as_str(), &tx_id.to_string(), &prepared.token)
                .await
                .map_err(|e| self.prepare_failed(self.reason(&e)))?;
            self.state()
                .tokens
                .insert(prepared.token.clone(), TokenState::Aborted);
            Ok(())
        })
    }

    fn revert<'a>(
        &'a self,
        tx_id: IdTransaction,
        committed: &'a CommitExternal,
    ) -> ParticipantFuture<'a, Result<(), ExternalTxnError>> {
        Box::pin(async move {
            if self.capabilities.rollback == RollbackStrategy::None {
                return Err(ExternalTxnError::RevertUnsupported {
                    device: self.device.clone(),
                });
            }
            if self.state().reverted.contains(&committed.revert_token) {
                return Ok(());
            }
            let failed =
                |reason: String, effect: AdapterEffect| ExternalTxnError::ExternalRevertFailed {
                    device: self.device.clone(),
                    reason,
                    effect: effect_of(effect),
                };
            self.ensure_connected()
                .await
                .map_err(|e| failed(self.reason(&e), AdapterEffect::Unchanged))?;
            match self
                .backend
                .revert(
                    self.device.as_str(),
                    &tx_id.to_string(),
                    &committed.revert_token,
                )
                .await
            {
                Ok(()) => {}
                Err(AdapterError::RevertUnsupported { .. }) => {
                    return Err(ExternalTxnError::RevertUnsupported {
                        device: self.device.clone(),
                    });
                }
                Err(error) => return Err(failed(self.reason(&error), error.effect())),
            }
            let mut state = self.state();
            state.reverted.insert(committed.revert_token.clone());
            if let Some(previous) = state.before_commit.remove(&committed.revert_token) {
                state.reference = previous;
            }
            Ok(())
        })
    }

    fn read_config<'a>(
        &'a self,
        schema: &'a Arc<YangContext>,
    ) -> ParticipantFuture<'a, Result<Option<DataTree>, ExternalTxnError>> {
        Box::pin(async move {
            let tree = self
                .read_tree(schema)
                .await
                .map_err(|e| self.out_of_sync_error(self.reason(&e)))?;
            Ok(Some(tree))
        })
    }

    fn read_fingerprint(&self) -> ParticipantFuture<'_, Result<Option<String>, ExternalTxnError>> {
        Box::pin(async move {
            if !self.has_fingerprint() {
                return Ok(None);
            }
            self.read_live_fingerprint()
                .await
                .map(Some)
                .map_err(|e| self.out_of_sync_error(self.reason(&e)))
        })
    }
}

#[cfg(test)]
mod south_audit_tests {
    use super::*;
    use crate::backend::{
        BackendFuture, CommitOutcome, FingerprintValue, NotificationStream, PingOutcome,
        PreparedPlan,
    };
    use crate::credentials::Credentials;
    use nos_data::diff::diff;
    use nos_yang::context::{ContextBuilder, FormatSource};

    struct StubBackend {
        revert_calls: Arc<Mutex<Vec<(String, String, String)>>>,
        fail_revert: bool,
    }

    impl AdapterBackend for StubBackend {
        fn describe(&self) -> BackendFuture<'_, Result<Capabilities, AdapterError>> {
            Box::pin(async {
                Err(AdapterError::NotSupported {
                    operation: "describe".into(),
                })
            })
        }
        fn connect<'a>(
            &'a self,
            _target: &'a ConnectionTarget,
            _credentials: &'a Credentials,
        ) -> BackendFuture<'a, Result<(), AdapterError>> {
            Box::pin(async { Ok(()) })
        }
        fn disconnect<'a>(
            &'a self,
            _device: &'a str,
        ) -> BackendFuture<'a, Result<(), AdapterError>> {
            Box::pin(async { Ok(()) })
        }
        fn get_config<'a>(
            &'a self,
            _device: &'a str,
            _filter: &'a [String],
        ) -> BackendFuture<'a, Result<String, AdapterError>> {
            Box::pin(async { Ok("{}".into()) })
        }
        fn get_state<'a>(
            &'a self,
            _device: &'a str,
            _paths: &'a [String],
        ) -> BackendFuture<'a, Result<String, AdapterError>> {
            Box::pin(async { Ok("{}".into()) })
        }
        fn prepare<'a>(
            &'a self,
            _device: &'a str,
            _transaction_id: &'a str,
            _changes: &'a [Change],
            _desired_config_json: Option<&'a str>,
            _dry_run: bool,
        ) -> BackendFuture<'a, Result<PreparedPlan, AdapterError>> {
            Box::pin(async {
                Ok(PreparedPlan {
                    token: "prep-tok-123".into(),
                    plan: Vec::new(),
                    nothing_to_do: false,
                    warnings: Vec::new(),
                })
            })
        }
        fn commit<'a>(
            &'a self,
            _device: &'a str,
            _transaction_id: &'a str,
            _token: &'a str,
        ) -> BackendFuture<'a, Result<CommitOutcome, AdapterError>> {
            Box::pin(async {
                Err(AdapterError::Timeout {
                    operation: "commit".into(),
                    duration: std::time::Duration::from_secs(1),
                    effect: AdapterEffect::Uncertain,
                })
            })
        }
        fn abort<'a>(
            &'a self,
            _device: &'a str,
            _transaction_id: &'a str,
            _token: &'a str,
        ) -> BackendFuture<'a, Result<(), AdapterError>> {
            Box::pin(async { Ok(()) })
        }
        fn revert<'a>(
            &'a self,
            device: &'a str,
            transaction_id: &'a str,
            revert_token: &'a str,
        ) -> BackendFuture<'a, Result<(), AdapterError>> {
            let calls = Arc::clone(&self.revert_calls);
            let fail = self.fail_revert;
            let d = device.to_owned();
            let t = transaction_id.to_owned();
            let r = revert_token.to_owned();
            Box::pin(async move {
                if let Ok(mut g) = calls.lock() {
                    g.push((d.clone(), t, r));
                }
                if fail {
                    Err(AdapterError::RevertFailed {
                        device: d,
                        reason: "rollback channel lost".into(),
                        effect: AdapterEffect::Uncertain,
                    })
                } else {
                    Ok(())
                }
            })
        }
        fn fingerprint<'a>(
            &'a self,
            _device: &'a str,
        ) -> BackendFuture<'a, Result<FingerprintValue, AdapterError>> {
            Box::pin(async {
                Ok(FingerprintValue {
                    kind: FingerprintKind::HashOfConfig,
                    value: "fp".into(),
                    taken_at_ms: 1,
                })
            })
        }
        fn action<'a>(
            &'a self,
            _device: &'a str,
            _path: &'a str,
            _input_json: &'a str,
        ) -> BackendFuture<'a, Result<String, AdapterError>> {
            Box::pin(async { Ok("{}".into()) })
        }
        fn notifications<'a>(
            &'a self,
            _devices: &'a [String],
        ) -> BackendFuture<'a, Result<NotificationStream, AdapterError>> {
            Box::pin(async {
                Err(AdapterError::NotSupported {
                    operation: "notifications".into(),
                })
            })
        }
        fn ping(&self) -> BackendFuture<'_, Result<PingOutcome, AdapterError>> {
            Box::pin(async {
                Ok(PingOutcome {
                    adapter_time_ms: 1,
                    devices_connected: 1,
                })
            })
        }
    }

    #[tokio::test]
    async fn south01_and_south02_participant_zero_max_changes_and_uncertain_revert_token() {
        let yang = r#"module m { yang-version 1.1; namespace "urn:m"; prefix m; container top { leaf a { type string; } } }"#;
        let b_res = ContextBuilder::new().add_module_text(yang, FormatSource::Yang);
        assert!(b_res.is_ok());
        let Ok(builder) = b_res else {
            return;
        };
        let c_res = builder.compile();
        assert!(c_res.is_ok());
        let Ok(compiled) = c_res else {
            return;
        };
        let schema = Arc::new(compiled);
        let before = DataTree::new(Arc::clone(&schema));
        let mut desired = DataTree::new(Arc::clone(&schema));
        let p_res = DataPath::parse("/m:top/a");
        assert!(p_res.is_ok());
        let Ok(p) = p_res else {
            return;
        };
        assert!(desired.define_text(&p, "v1").is_ok());
        let d_res = diff(&before, &desired);
        assert!(d_res.is_ok());
        let Ok(difference) = d_res else {
            return;
        };

        let revert_calls = Arc::new(Mutex::new(Vec::new()));
        let backend: Arc<dyn AdapterBackend> = Arc::new(StubBackend {
            revert_calls: Arc::clone(&revert_calls),
            fail_revert: true,
        });
        let dev_res = DeviceId::new("r1");
        assert!(dev_res.is_ok());
        let Ok(device) = dev_res else {
            return;
        };
        let caps = Capabilities {
            protocol_version: 1,
            adapter_name: "stub".into(),
            adapter_version: "1.0.0".into(),
            atomic_commit: false,
            rollback: RollbackStrategy::InverseCommands,
            fingerprint: FingerprintKind::HashOfConfig,
            fingerprint_cheap: true,
            notifications: false,
            state_data: false,
            actions: false,
            needs_full_config: false,
            // SOUTH-02: `0` means default protocol cap (100_000), NOT 0 changes!
            max_changes_per_prepare: 0,
            native_plan_language: "cli".into(),
            settings_schema_json: "{}".into(),
        };
        let target = ConnectionTarget {
            device: "r1".into(),
            address: "127.0.0.1".into(),
            port: 22,
            settings_json: "{}".into(),
            host_fingerprint: None,
        };
        let participant = AdapterParticipant::new(
            backend,
            device,
            target,
            caps,
            Arc::clone(&schema),
            CredentialRefs::default(),
            Arc::new(|_| Some("val".into())),
        );
        let tx_id = IdTransaction::from_value(42);
        // SOUTH-02: prepare with 1 change succeeds when max_changes_per_prepare == 0.
        let prep_res = participant
            .prepare(tx_id, &desired, &difference, false)
            .await;
        assert!(prep_res.is_ok());
        let Ok(prepared) = prep_res else {
            return;
        };
        assert_eq!(prepared.token, "prep-tok-123");

        // SOUTH-01: uncertain commit calls revert with `""` (NOT `"prep-tok-123"`!) and surfaces revert failure.
        let commit_res = participant.commit(tx_id, &prepared).await;
        assert!(matches!(
            commit_res,
            Err(ExternalTxnError::ExternalCommitFailed { ref reason, effect: EffectOnDevice::Uncertain, .. })
                if reason.contains("revert failed") && reason.contains("rollback channel lost")
        ));
        let calls = revert_calls.lock().map(|g| g.clone()).unwrap_or_default();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0].2, "",
            "prepare token must never be passed as revert_token"
        );
    }
}
