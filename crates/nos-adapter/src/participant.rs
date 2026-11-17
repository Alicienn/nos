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
/// let _g: Guarantee = guarantee_of(&caps);
/// ```
pub fn guarantee_of(caps: &Capabilities) -> Guarantee {
    if caps.atomic_commit {
        Guarantee::TwoPhase
    } else if caps.rollback == RollbackStrategy::None {
        Guarantee::BestEffort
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

    /// Connects the device once; the credentials are read from the environment only here.
    async fn ensure_connected(&self) -> Result<(), AdapterError> {
        let mut connected = self.connected.lock().await;
        if *connected {
            return Ok(());
        }
        let credentials = self.credential_refs.resolve(&*self.env)?;
        self.backend.connect(&self.target, &credentials).await?;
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
            let maximum =
                usize::try_from(self.capabilities.max_changes_per_prepare).unwrap_or(usize::MAX);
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
                    if effect == EffectOnDevice::Uncertain
                        && self.capabilities.rollback != RollbackStrategy::None
                    {
                        // One attempt to undo a commit that may have been applied; never a replay.
                        let _ = self
                            .backend
                            .revert(self.device.as_str(), &id, &prepared.token)
                            .await;
                    }
                    return Err(self.commit_failed(self.reason(&error), effect));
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
