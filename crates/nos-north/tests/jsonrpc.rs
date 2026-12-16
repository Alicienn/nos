//! Locked acceptance tests (WP417T): JSON-RPC API of `nos-north` compatible with NSO (J4).
//!
//! Written against the contract WP402 (`jsonrpc.rs`, `tls.rs`, proposal § 5) and the public
//! documentation of the JSON-RPC API (pages `jsonrpc-overview(7)`, `jsonrpc_session(7)`, `jsonrpc_tx(7)`,
//! `jsonrpc_data(7)`, `jsonrpc_tx-changes-commit(7)`, `jsonrpc_schema(7)`, `jsonrpc_general(7)`). The
//! example messages and the YANG model `example` are written by the project.
//!
//! # Testbed
//!
//! Direct calls to `jsonrpc::process` with a test `ListenersContext`:
//!
//! - `FakeCore` implements `Core` **in memory**. It keeps a `running` tree (model `example`),
//!   computes real plans (`prepare_plan` applies the changes then validates with
//!   `nos_data::validation::validate`, so a violated `must` gives a real validation report),
//!   applies or "shows" (`without_effect`) a plan, holds the locks per datastore, a confirmed
//!   commit with automatic rollback (evaluated on each call), the history (author and
//!   message) and a log of what was "sent to the simulated device" (an applied plan whose
//!   `steps` is not empty). It uses **no** function of `codec_json` (WP410).
//! - `AuthTest` is an in-memory authenticator (passwords generated during the test): the real one
//!   (WP425) comes after this package.
//! - The `Secure` cookie (S-01) is checked on the `Set-Cookie` header returned by `process`: the
//!   HTTPS server of WP427 does not exist yet (see the report).
//!
//! # Interpretation choices (detailed in `agentwork/reports/wp417t.md`)
//!
//! - parameter names that the docs do not give (`comment`, `label`, `confirm_commit {}`) follow
//!   the usage of the API; results that the contract does not fix (`get_schema`, `show_config`, output
//!   of `dry-run`, result of `run_action`) are tested only by their content, not their shape;
//! - `no-networking`: the contract has no field for this flag (`NorthCommitOptions`); the test
//!   requires the applied plan to have no step (nothing is sent) while changing `running`.

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::io::Write;
    use std::net::IpAddr;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex, MutexGuard};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use nos_data::codec_json::{NodeOperation, OperationDirection, OperationTree};
    use nos_data::defaults::DefaultMode;
    use nos_data::diff::diff;
    use nos_data::merge::{DefaultOperation, Edition, apply_edition};
    use nos_data::path::DataPath;
    use nos_data::tree::{DataTree, IdDatastore};
    use nos_data::validation::{OptionsValidationComplete, validate_complete};
    use nos_data::value::DataValue;
    use nos_north::errors::{ErrorLabel, ErrorType, NorthError};
    use nos_north::jsonrpc::{
        HttpRequest, HttpResponse, JsonRpcState, RpcMethod, parse_requests, process,
    };
    use nos_north::tls::{
        AccessAction, Authenticator, ConfirmedNorthbound, Core, Datastore, FutureCore, Identity,
        Listener, ListenerLimits, ListenersContext, Method, NorthCommitOptions,
        NorthConfirmationState, NorthPlan, NorthboundCommitResult, NorthboundLock,
        NorthboundModification, NorthboundTarget, ReadVersion,
    };
    use nos_store::engine::{CommitNumber, DeviceId, Timestamp};
    use nos_store::history_log::CommitSummary;
    use nos_txn::errors::TxnError;
    use nos_txn::plan::{ModificationTarget, Plan, PlanFingerprint, PlanStep};
    use nos_txn::tracked::IdTransaction;
    use nos_yang::context::{ContextBuilder, FormatSource, YangContext};
    use proptest::prelude::{Just, ProptestConfig, Strategy, any, prop, prop_assert, proptest};
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};

    // ------------------------------------------------------------------ test YANG model

    const MODEL_EXAMPLE: &str = r#"
module ex {
  yang-version 1.1;
  namespace "urn:nos:test:ex-jsonrpc";
  prefix ex;
  container top {
    leaf name { type string; }
    leaf floor { type uint16; }
    leaf limit {
      type uint16 { range "1..65535"; }
      must ". >= ../floor" { error-message "limit under floor"; }
    }
    leaf-list tag { type string; ordered-by user; }
    list item {
      key id;
      ordered-by user;
      leaf id { type string; }
      leaf mtu { type uint16 { range "68..9216"; } }
      action ping {
        input { leaf count { type uint8; } }
        output { leaf reply { type string; } }
      }
    }
    container opt { presence "option"; leaf x { type string; } }
  }
}
"#;

    fn schema_example() -> Arc<YangContext> {
        let builder = ContextBuilder::new()
            .add_module_text(MODEL_EXAMPLE, FormatSource::Yang)
            .expect("module ex can be read");
        Arc::new(builder.compile().expect("module ex compiles"))
    }

    fn path(text: &str) -> DataPath {
        DataPath::parse(text).expect("valid test path")
    }

    /// Starting config of `running`: `name`, `floor` and five entries in an order that is not
    /// alphabetical order (b, a, e, c, d).
    fn tree_initial(schema: &Arc<YangContext>) -> DataTree {
        let mut a = DataTree::new(schema.clone());
        a.define_text(&path("/ex:top/name"), "alpha").expect("name");
        a.define_text(&path("/ex:top/floor"), "10").expect("floor");
        for (id, mtu) in [
            ("b", Some("9000")),
            ("a", Some("1500")),
            ("e", Some("600")),
            ("c", Some("1000")),
            ("d", None),
        ] {
            let entry = format!("/ex:top/item[id='{id}']");
            a.create(&path(&entry)).expect("entry");
            if let Some(m) = mtu {
                a.define_text(&path(&format!("{entry}/mtu")), m)
                    .expect("mtu");
            }
        }
        a
    }

    fn text_of(tree: &DataTree, text_path: &str) -> Option<String> {
        tree.obtain(&path(text_path))?
            .value()
            .map(DataValue::canonical_form)
    }

    fn leaf_list_values(tree: &DataTree, name: &str) -> Vec<String> {
        match tree.obtain(&path("/ex:top")) {
            Some(top) => top
                .children()
                .iter()
                .filter(|e| e.name() == name)
                .filter_map(|e| e.value().map(DataValue::canonical_form))
                .collect(),
            None => Vec::new(),
        }
    }

    fn fingerprint_tree(tree: &DataTree) -> PlanFingerprint {
        let mut text = String::new();
        for (c, v) in tree.browse() {
            text.push_str(&format!(
                "{c}={:?};",
                v.value().map(DataValue::canonical_form)
            ));
        }
        let condense = Sha256::digest(text.as_bytes());
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&condense);
        PlanFingerprint::from_bytes(bytes)
    }

    // ------------------------------------------------------------------ in-memory fake core

    struct Confirmation {
        prior: DataTree,
        deadline: Instant,
        persist: Option<String>,
        user: String,
        session: Option<u32>,
    }

    struct FakeState {
        running: DataTree,
        version: u64,
        locks: HashMap<Datastore, NorthboundLock>,
        confirmation: Option<Confirmation>,
        history_log: Vec<CommitSummary>,
        /// Plans applied with at least one step: "sent to the simulated device".
        sends: Vec<PlanFingerprint>,
        /// All plans applied for real (not `without_effect`).
        applied_list: Vec<PlanFingerprint>,
        options_received: Vec<NorthCommitOptions>,
        session_ends: Vec<u32>,
        operations: Vec<OperationTree>,
        calls: Vec<&'static str>,
    }

    impl FakeState {
        /// Automatic rollback of a confirmed commit whose timeout has passed.
        fn expire(&mut self) {
            let due = self
                .confirmation
                .as_ref()
                .is_some_and(|c| c.deadline <= Instant::now());
            if due {
                self.return_back("rollback automatique");
            }
        }

        fn return_back(&mut self, message: &str) {
            if let Some(c) = self.confirmation.take() {
                self.running = c.prior;
                self.version += 1;
                self.history_log.push(CommitSummary {
                    number_value: CommitNumber(self.version),
                    author: c.user,
                    timestamp: Timestamp(self.version),
                    message: message.to_owned(),
                    devices: Vec::new(),
                });
            }
        }
    }

    struct FakeCore {
        schema: Arc<YangContext>,
        state: Mutex<FakeState>,
    }

    fn protocol_error(label: ErrorLabel, message: &str, info: Vec<(String, String)>) -> NorthError {
        NorthError::Protocol {
            error_type: ErrorType::Application,
            label,
            path: None,
            message: message.to_owned(),
            app_tag: None,
            info,
        }
    }

    impl FakeCore {
        fn new() -> FakeCore {
            let schema = schema_example();
            let running = tree_initial(&schema);
            FakeCore {
                schema,
                state: Mutex::new(FakeState {
                    running,
                    version: 1,
                    locks: HashMap::new(),
                    confirmation: None,
                    history_log: Vec::new(),
                    sends: Vec::new(),
                    applied_list: Vec::new(),
                    options_received: Vec::new(),
                    session_ends: Vec::new(),
                    operations: Vec::new(),
                    calls: Vec::new(),
                }),
            }
        }

        fn state(&self) -> MutexGuard<'_, FakeState> {
            self.state.lock().expect("fake core lock")
        }

        /// Text of the leaf of `running` (after any automatic rollback).
        fn running_text(&self, text_path: &str) -> Option<String> {
            let mut e = self.state();
            e.expire();
            text_of(&e.running, text_path)
        }

        /// A confirmed commit started through another listener (NETCONF).
        fn force_confirmation(&self, user: &str, session: u32) {
            let mut e = self.state();
            let prior = e.running.clone();
            e.confirmation = Some(Confirmation {
                prior,
                deadline: Instant::now() + Duration::from_secs(600),
                persist: None,
                user: user.to_owned(),
                session: Some(session),
            });
        }

        fn build_plan(
            &self,
            base: &DataTree,
            desired: DataTree,
            version: u64,
        ) -> Result<NorthPlan, NorthError> {
            let difference = diff(base, &desired).map_err(|e| NorthError::Data(Box::new(e)))?;
            let empty = *base == desired;
            let fingerprint = fingerprint_tree(&desired);
            let steps = if empty {
                Vec::new()
            } else {
                vec![PlanStep::Edit(IdDatastore::Running)]
            };
            let device = DeviceId::new("sim-r1").map_err(|e| NorthError::Storage(Box::new(e)))?;
            let text = format!("DRY-RUN {fingerprint}");
            let plan = Plan {
                id: IdTransaction::new(),
                device: device.clone(),
                version_base: CommitNumber(version),
                target: IdDatastore::Running,
                difference,
                desired,
                revision_sent: Edition {
                    schema: self.schema.clone(),
                    roots: Vec::new(),
                },
                load: text.into_bytes(),
                steps,
                fingerprint,
                default_operation: DefaultOperation::Merge,
                fingerprint_schema: self.schema.fingerprint(),
                defaults_mode: DefaultMode::Explicit,
            };
            Ok(NorthPlan {
                plan,
                fingerprint,
                devices: if empty { Vec::new() } else { vec![device] },
                empty,
            })
        }
    }

    impl Core for FakeCore {
        fn schema_server(&self) -> Arc<YangContext> {
            self.schema.clone()
        }

        fn schema_device(&self, _id: &DeviceId) -> FutureCore<'_, Arc<YangContext>> {
            Box::pin(std::future::ready(Ok(self.schema.clone())))
        }

        fn list_devices(&self) -> FutureCore<'_, Vec<DeviceId>> {
            Box::pin(std::future::ready(Ok(Vec::new())))
        }

        fn read_config(
            &self,
            _identity: &Identity,
            _datastore: Datastore,
            target: &NorthboundTarget,
            _version: ReadVersion,
        ) -> FutureCore<'_, Option<DataTree>> {
            let mut e = self.state();
            e.expire();
            e.calls.push("lire_config");
            let outcome = match target {
                NorthboundTarget::Device { .. } => None,
                NorthboundTarget::Server(c) if c.is_root() => Some(e.running.clone()),
                NorthboundTarget::Server(c) => e
                    .running
                    .obtain(c)
                    .map(|_| e.running.extract(std::slice::from_ref(c))),
            };
            Box::pin(std::future::ready(Ok(outcome)))
        }

        fn read_state(
            &self,
            _identity: &Identity,
            _target: &NorthboundTarget,
        ) -> FutureCore<'_, Option<DataTree>> {
            Box::pin(std::future::ready(Ok(None)))
        }

        fn prepare_plan(
            &self,
            _identity: &Identity,
            modifications: Vec<NorthboundModification>,
        ) -> FutureCore<'_, NorthPlan> {
            let mut e = self.state();
            e.expire();
            e.calls.push("prepare_plan");
            let base = e.running.clone();
            let version = e.version;
            drop(e);
            let mut desired = base.clone();
            for m in modifications {
                match m.target {
                    ModificationTarget::Wanted(b) => desired = b,
                    ModificationTarget::Edition(ed) => {
                        if let Err(err) = apply_edition(&mut desired, &ed, DefaultOperation::Merge)
                        {
                            return Box::pin(std::future::ready(Err(NorthError::Data(Box::new(
                                err,
                            )))));
                        }
                    }
                }
            }
            let outcome = validate_complete(&desired, &OptionsValidationComplete::default())
                .map_err(|r| NorthError::Transaction(Box::new(TxnError::ValidationDenied(r))))
                .and_then(|()| self.build_plan(&base, desired, version));
            Box::pin(std::future::ready(outcome))
        }

        fn prepare_candidate_plan(&self, _identity: &Identity) -> FutureCore<'_, NorthPlan> {
            let e = self.state();
            let base = e.running.clone();
            let version = e.version;
            drop(e);
            Box::pin(std::future::ready(self.build_plan(
                &base,
                base.clone(),
                version,
            )))
        }

        fn apply_plan(
            &self,
            identity: &Identity,
            plan: &NorthPlan,
            options: &NorthCommitOptions,
        ) -> FutureCore<'_, NorthboundCommitResult> {
            let mut e = self.state();
            e.expire();
            e.calls.push("apply_plan");
            e.options_received.push(options.clone());
            let id = plan.plan.id;
            if options.without_effect {
                let text = format!("DRY-RUN {}", plan.fingerprint);
                return Box::pin(std::future::ready(Ok(NorthboundCommitResult {
                    transaction: id,
                    version: None,
                    plan_text: Some(text),
                    queue_id: None,
                })));
            }
            let prior = e.running.clone();
            e.running = plan.plan.desired.clone();
            e.version += 1;
            let number_value = e.version;
            let mut message = options.message.clone();
            if let Some(c) = &options.comment {
                message.push_str(&format!(" comment: {c}"));
            }
            if let Some(l) = &options.label {
                message.push_str(&format!(" label: {l}"));
            }
            message.push_str(&format!(" [transaction {id}]"));
            e.history_log.push(CommitSummary {
                number_value: CommitNumber(number_value),
                author: identity.name.clone(),
                timestamp: Timestamp(number_value),
                message,
                devices: plan.devices.clone(),
            });
            e.applied_list.push(plan.fingerprint);
            if !plan.plan.steps.is_empty() {
                e.sends.push(plan.fingerprint);
            }
            if let Some(ConfirmedNorthbound { timeout, persist }) = options.confirmed.clone() {
                e.confirmation = Some(Confirmation {
                    prior,
                    deadline: Instant::now() + timeout,
                    persist,
                    user: identity.name.clone(),
                    session: identity.session,
                });
            }
            Box::pin(std::future::ready(Ok(NorthboundCommitResult {
                transaction: id,
                version: Some(CommitNumber(number_value)),
                plan_text: None,
                queue_id: None,
            })))
        }

        fn modify_candidate(
            &self,
            _identity: &Identity,
            _modifications: Vec<NorthboundModification>,
        ) -> FutureCore<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }

        fn validate(&self, _identity: &Identity, _datastore: Datastore) -> FutureCore<'_, ()> {
            self.state().calls.push("valider");
            Box::pin(std::future::ready(Ok(())))
        }

        fn cancel_candidate(&self, _identity: &Identity) -> FutureCore<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }

        fn set_lock(&self, identity: &Identity, datastore: Datastore) -> FutureCore<'_, ()> {
            let mut e = self.state();
            e.calls.push("poser_verrou");
            let Some(session) = identity.session else {
                return Box::pin(std::future::ready(Err(protocol_error(
                    ErrorLabel::OperationFailed,
                    "session required",
                    Vec::new(),
                ))));
            };
            if let Some(v) = e.locks.get(&datastore)
                && v.session != session
            {
                let info = vec![("session-id".to_owned(), v.session.to_string())];
                return Box::pin(std::future::ready(Err(protocol_error(
                    ErrorLabel::LockDenied,
                    "lock held by another session",
                    info,
                ))));
            }
            e.locks.insert(
                datastore,
                NorthboundLock {
                    datastore,
                    session,
                    user: identity.name.clone(),
                },
            );
            Box::pin(std::future::ready(Ok(())))
        }

        fn release_lock(&self, identity: &Identity, datastore: Datastore) -> FutureCore<'_, ()> {
            let mut e = self.state();
            e.calls.push("liberer_verrou");
            let held_by_me = e
                .locks
                .get(&datastore)
                .is_some_and(|v| Some(v.session) == identity.session);
            let outcome = if held_by_me {
                e.locks.remove(&datastore);
                Ok(())
            } else {
                Err(protocol_error(
                    ErrorLabel::OperationFailed,
                    "lock not held by this session",
                    Vec::new(),
                ))
            };
            Box::pin(std::future::ready(outcome))
        }

        fn session_terminated(&self, session: u32) -> FutureCore<'_, ()> {
            let mut e = self.state();
            e.calls.push("session_terminee");
            e.session_ends.push(session);
            e.locks.retain(|_, v| v.session != session);
            let to_cancel = e
                .confirmation
                .as_ref()
                .is_some_and(|c| c.session == Some(session) && c.persist.is_none());
            if to_cancel {
                e.return_back("rollback: session ended");
            }
            Box::pin(std::future::ready(Ok(())))
        }

        fn holding_lock(&self, datastore: Datastore) -> FutureCore<'_, Option<NorthboundLock>> {
            let e = self.state();
            Box::pin(std::future::ready(Ok(e.locks.get(&datastore).cloned())))
        }

        fn confirmation_state(&self) -> FutureCore<'_, Option<NorthConfirmationState>> {
            let mut e = self.state();
            e.expire();
            let state = e.confirmation.as_ref().map(|c| NorthConfirmationState {
                persist: c.persist.clone(),
                seconds_remaining: c
                    .deadline
                    .saturating_duration_since(Instant::now())
                    .as_secs(),
                user: c.user.clone(),
            });
            Box::pin(std::future::ready(Ok(state)))
        }

        fn confirm(&self, _identity: &Identity, _persist_id: Option<&str>) -> FutureCore<'_, ()> {
            let mut e = self.state();
            e.expire();
            e.calls.push("confirmer");
            let outcome = if e.confirmation.take().is_some() {
                Ok(())
            } else {
                Err(protocol_error(
                    ErrorLabel::OperationFailed,
                    "no confirmed commit",
                    Vec::new(),
                ))
            };
            Box::pin(std::future::ready(outcome))
        }

        fn cancel_confirmation(
            &self,
            _identity: &Identity,
            _persist_id: Option<&str>,
        ) -> FutureCore<'_, ()> {
            let mut e = self.state();
            e.expire();
            e.calls.push("annuler_confirmation");
            let outcome = if e.confirmation.is_some() {
                e.return_back("rollback : abort_commit");
                Ok(())
            } else {
                Err(protocol_error(
                    ErrorLabel::OperationFailed,
                    "no confirmed commit",
                    Vec::new(),
                ))
            };
            Box::pin(std::future::ready(outcome))
        }

        fn execute_operation(
            &self,
            _identity: &Identity,
            _device: Option<&DeviceId>,
            entry: OperationTree,
        ) -> FutureCore<'_, Option<OperationTree>> {
            let outcome = self
                .schema
                .node("/ex:top/item/ping/output/reply")
                .map(|n| OperationTree {
                    schema: self.schema.clone(),
                    operation: entry.operation.clone(),
                    direction: OperationDirection::Output,
                    nodes: vec![NodeOperation::Leaf {
                        node: n.id(),
                        value: DataValue::Chain("pong".to_owned()),
                    }],
                })
                .map(Some)
                .map_err(|e| NorthError::Models(Box::new(e)));
            let mut e = self.state();
            e.calls.push("executer_operation");
            e.operations.push(entry);
            Box::pin(std::future::ready(outcome))
        }

        fn source_module(&self, name: &str, _revision: Option<&str>) -> FutureCore<'_, String> {
            let outcome = if name == "ex" {
                Ok(MODEL_EXAMPLE.to_owned())
            } else {
                Err(protocol_error(
                    ErrorLabel::InvalidValue,
                    "unknown module",
                    Vec::new(),
                ))
            };
            Box::pin(std::future::ready(outcome))
        }

        fn history_log(
            &self,
            _identity: &Identity,
            limit: usize,
        ) -> FutureCore<'_, Vec<CommitSummary>> {
            let e = self.state();
            let list = e.history_log.iter().rev().take(limit).cloned().collect();
            Box::pin(std::future::ready(Ok(list)))
        }

        fn authorize(
            &self,
            _identity: &Identity,
            _action: AccessAction,
            _target: &NorthboundTarget,
        ) -> Result<(), NorthError> {
            Ok(())
        }
    }

    // ------------------------------------------------------------------ test authenticator

    struct AuthTest {
        counts: HashMap<String, String>,
    }

    impl Authenticator for AuthTest {
        fn verify_password(
            &self,
            name: &str,
            password: &str,
            address: IpAddr,
            listener: Listener,
        ) -> Result<Identity, NorthError> {
            match self.counts.get(name) {
                Some(expected) if expected == password => Ok(Identity::new_value(
                    name,
                    Method::Password,
                    address,
                    listener,
                )),
                _ => Err(NorthError::Authentication {
                    reason: "refused".to_owned(),
                }),
            }
        }

        fn verify_public_key(
            &self,
            _name: &str,
            _openssh_key: &str,
            _address: IpAddr,
            _listener: Listener,
        ) -> Result<Identity, NorthError> {
            Err(NorthError::Authentication {
                reason: "keys not handled by the bench".to_owned(),
            })
        }

        fn identity_from_certificate(
            &self,
            _der: &[u8],
            _address: IpAddr,
            _listener: Listener,
        ) -> Result<Identity, NorthError> {
            Err(NorthError::Authentication {
                reason: "certificates not handled by the bench".to_owned(),
            })
        }
    }

    fn unique_password(path_prefix: &str) -> String {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        format!(
            "{path_prefix}-{nanos:x}-{:x}",
            COUNTER.fetch_add(1, Ordering::Relaxed)
        )
    }

    // ------------------------------------------------------------------ testbed

    struct Bench {
        ctx: ListenersContext,
        core: Arc<FakeCore>,
        state: JsonRpcState,
        password: HashMap<String, String>,
    }

    const ADDRESS: [u8; 4] = [192, 0, 2, 7];

    impl Bench {
        fn new() -> Bench {
            Bench::with_limits(ListenerLimits::default())
        }

        fn with_limits(limits: ListenerLimits) -> Bench {
            let core = Arc::new(FakeCore::new());
            let mut password = HashMap::new();
            for name in ["alice", "bob", "carol"] {
                password.insert(name.to_owned(), unique_password("pw"));
            }
            let auth: Arc<dyn Authenticator> = Arc::new(AuthTest {
                counts: password.clone(),
            });
            let dynamic: Arc<dyn Core> = core.clone();
            Bench {
                ctx: ListenersContext::new(dynamic, auth, limits),
                core,
                state: JsonRpcState::new(),
                password,
            }
        }

        fn request(
            &self,
            method: &str,
            path: &str,
            in_headers: Vec<(String, String)>,
            body: Vec<u8>,
        ) -> HttpRequest {
            HttpRequest {
                method: method.to_owned(),
                path: path.to_owned(),
                in_headers,
                body,
                address: IpAddr::from(ADDRESS),
            }
        }

        fn in_headers(cookie: Option<&str>) -> Vec<(String, String)> {
            let mut v = vec![("Content-Type".to_owned(), "application/json".to_owned())];
            if let Some(c) = cookie {
                v.push(("Cookie".to_owned(), format!("sessionid={c}")));
            }
            v
        }

        async fn send(&self, request: &HttpRequest) -> HttpResponse {
            process(&self.ctx, &self.state, request).await
        }

        /// A `POST /jsonrpc` with this JSON body; returns the HTTP response and its parsed body.
        async fn post_json(
            &self,
            cookie: Option<&str>,
            extra: Vec<(String, String)>,
            body: &Value,
        ) -> (HttpResponse, Value) {
            let mut in_headers = Bench::in_headers(cookie);
            in_headers.extend(extra);
            let r = self.request(
                "POST",
                "/jsonrpc",
                in_headers,
                body.to_string().into_bytes(),
            );
            let response = self.send(&r).await;
            let json = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
            (response, json)
        }

        async fn rpc_http(
            &self,
            cookie: Option<&str>,
            method: &str,
            params: Value,
        ) -> (HttpResponse, Value) {
            let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
            self.post_json(cookie, Vec::new(), &body).await
        }

        /// One call: the full JSON-RPC response.
        async fn rpc(&self, cookie: &str, method: &str, params: Value) -> Value {
            self.rpc_http(Some(cookie), method, params).await.1
        }

        async fn login_http(&self, name: &str, password: &str) -> (HttpResponse, Value) {
            self.rpc_http(None, "login", json!({"user": name, "passwd": password}))
                .await
        }

        /// Opens a `name` session and returns the cookie value.
        async fn connect(&self, name: &str) -> String {
            let password = self.password.get(name).cloned().unwrap_or_default();
            let (http, json) = self.login_http(name, &password).await;
            assert!(json.get("result").is_some(), "login refused: {json}");
            value_cookie(&http).expect("login without sessionid cookie")
        }

        async fn new_trans(&self, cookie: &str, params: Value) -> u64 {
            let v = self.rpc(cookie, "new_trans", params).await;
            th_of(&v)
        }

        async fn trans_write(&self, cookie: &str) -> u64 {
            self.new_trans(cookie, json!({"db": "running", "mode": "read_write"}))
                .await
        }

        async fn trans_read(&self, cookie: &str) -> u64 {
            self.new_trans(cookie, json!({"db": "running", "mode": "read"}))
                .await
        }

        async fn set_value(&self, cookie: &str, th: u64, path: &str, value: Value) -> Value {
            self.rpc(
                cookie,
                "set_value",
                json!({"th": th, "path": path, "value": value}),
            )
            .await
        }

        /// `new_trans` in write mode, a `set_value`, `validate_commit`: returns the `th`.
        async fn prepare(&self, cookie: &str, path: &str, value: Value) -> u64 {
            let th = self.trans_write(cookie).await;
            ok(&self.set_value(cookie, th, path, value).await);
            ok(&self.rpc(cookie, "validate_commit", json!({"th": th})).await);
            th
        }
    }

    fn ok(v: &Value) -> &Value {
        match v.get("result") {
            Some(r) => r,
            None => panic!("result expected, received: {v}"),
        }
    }

    fn error(v: &Value) -> &Value {
        match v.get("error") {
            Some(e) => e,
            None => panic!("error expected, received: {v}"),
        }
    }

    fn error_type(v: &Value) -> &str {
        error(v)["type"].as_str().unwrap_or("")
    }

    fn th_of(v: &Value) -> u64 {
        let r = ok(v);
        match r["th"].as_u64().or_else(|| r.as_u64()) {
            Some(th) => th,
            None => panic!("th expected, received: {v}"),
        }
    }

    fn named_in_headers<'a>(r: &'a HttpResponse, name: &str) -> Vec<&'a str> {
        r.in_headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }

    /// Value of the `sessionid` cookie set by the response.
    fn value_cookie(r: &HttpResponse) -> Option<String> {
        named_in_headers(r, "set-cookie")
            .into_iter()
            .find_map(|l| l.strip_prefix("sessionid="))
            .map(|remains| remains.split(';').next().unwrap_or("").to_owned())
    }

    fn changes(v: &Value) -> Vec<Value> {
        let r = ok(v);
        r["changes"]
            .as_array()
            .or_else(|| r.as_array())
            .cloned()
            .unwrap_or_default()
    }

    fn contains_result(v: &Value, text: &str) -> bool {
        ok(v).to_string().contains(text)
    }

    /// The 64 consecutive hexadecimal digits of a text (plan fingerprints).
    fn fingerprints_in(text: &str) -> Vec<String> {
        let mut found_items = Vec::new();
        let mut current = String::new();
        for c in text.chars() {
            if c.is_ascii_hexdigit() {
                current.push(c);
            } else {
                if current.len() == 64 {
                    found_items.push(current.clone());
                }
                current.clear();
            }
        }
        if current.len() == 64 {
            found_items.push(current);
        }
        found_items
    }

    // ================================================================== Protocol

    #[tokio::test]
    async fn protocol_response_jsonrpc_2_with_id() {
        // exigence: NSO-NB-JSONRPC-01
        let b = Bench::new();
        let password = b.password["alice"].clone();
        let body = json!({"jsonrpc": "2.0", "id": 7, "method": "login",
                           "params": {"user": "alice", "passwd": password}});
        let (_, response) = b.post_json(None, Vec::new(), &body).await;
        assert_eq!(response["jsonrpc"], "2.0");
        assert_eq!(response["id"], 7);
        assert!(response.get("result").is_some(), "{response}");
        let body = json!({"jsonrpc": "2.0", "id": "abc", "method": "login",
                           "params": {"user": "alice", "passwd": "wrong"}});
        let (_, response) = b.post_json(None, Vec::new(), &body).await;
        assert_eq!(response["id"], "abc");
        assert_eq!(response["jsonrpc"], "2.0");
    }

    #[tokio::test]
    async fn protocol_free_suffix_ignored() {
        // exigence: NSO-NB-JSONRPC-01
        let b = Bench::new();
        let password = b.password["alice"].clone();
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": "login",
                           "params": {"user": "alice", "passwd": password}});
        for path in ["/jsonrpc/get_value", "/jsonrpc/n-importe-quoi", "/jsonrpc/"] {
            let r = b.request(
                "POST",
                path,
                Bench::in_headers(None),
                body.to_string().into_bytes(),
            );
            let response = b.send(&r).await;
            let json: Value = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
            assert_eq!(json["result"], json!({}), "path {path}: {json}");
        }
    }

    #[tokio::test]
    async fn protocol_batch_matched_by_id() {
        // exigence: NSO-NB-JSONRPC-01
        let b = Bench::new();
        let c = b.connect("alice").await;
        let batch = json!([
            {"jsonrpc": "2.0", "id": 5, "method": "get_trans"},
            {"jsonrpc": "2.0", "id": 6, "method": "get_system_setting", "params": {"operation": "user"}}
        ]);
        let (_, response) = b.post_json(Some(&c), Vec::new(), &batch).await;
        let list = response.as_array().expect("a batch gives an array");
        assert_eq!(list.len(), 2, "{response}");
        let by_id = |id: u64| list.iter().find(|r| r["id"] == id).expect("reply by id");
        let r5 = by_id(5);
        let r6 = by_id(6);
        assert!(r5["result"].get("trans").is_some(), "{r5}");
        assert!(r6["result"].to_string().contains("alice"), "{r6}");
        assert!(!r5["result"].to_string().contains("alice"), "{r5}");
    }

    #[tokio::test]
    async fn json_invalid_32700_error() {
        // exigence: NSO-NB-JSONRPC-02
        let b = Bench::new();
        let c = b.connect("alice").await;
        let r = b.request(
            "POST",
            "/jsonrpc",
            Bench::in_headers(Some(&c)),
            br#"{"jsonrpc": "2.0", "id": 1, "meth"#.to_vec(),
        );
        let response = b.send(&r).await;
        assert_eq!(response.status, 200);
        let json: Value = serde_json::from_slice(&response.body).expect("JSON body");
        assert_eq!(error(&json)["code"], -32700);
        assert_eq!(error_type(&json), "rpc.request.parse_error");
    }

    #[tokio::test]
    async fn invalid_request_32600_error() {
        // exigence: NSO-NB-JSONRPC-02
        let b = Bench::new();
        let c = b.connect("alice").await;
        let without_method = json!({"jsonrpc": "2.0", "id": 1});
        let (_, r1) = b.post_json(Some(&c), Vec::new(), &without_method).await;
        assert_eq!(error(&r1)["code"], -32600, "{r1}");
        assert_eq!(error_type(&r1), "rpc.request.invalid");
        let bad_version = json!({"jsonrpc": "1.0", "id": 2, "method": "get_trans"});
        let (_, r2) = b.post_json(Some(&c), Vec::new(), &bad_version).await;
        assert_eq!(error(&r2)["code"], -32600, "{r2}");
        assert_eq!(error_type(&r2), "rpc.request.invalid");
    }

    #[tokio::test]
    async fn unknown_method_32601_error() {
        // exigence: NSO-NB-JSONRPC-02
        let b = Bench::new();
        let c = b.connect("alice").await;
        let v = b.rpc(&c, "methode_qui_n_existe_pas", json!({})).await;
        assert_eq!(error(&v)["code"], -32601, "{v}");
        assert_eq!(error_type(&v), "rpc.method.not_found");
        assert_eq!(v["id"], 1);
    }

    #[tokio::test]
    async fn too_many_params_32602_error() {
        // exigence: NSO-NB-JSONRPC-02
        let b = Bench::new();
        let password = b.password["alice"].clone();
        let (_, v) = b
            .rpc_http(
                None,
                "login",
                json!({"user": "alice", "passwd": password, "foo": 1}),
            )
            .await;
        assert_eq!(error(&v)["code"], -32602, "{v}");
        assert_eq!(error_type(&v), "rpc.method.unexpected_params");
        assert_eq!(error(&v)["data"]["param"], "foo");
    }

    #[tokio::test]
    async fn missing_param_error() {
        // exigence: NSO-NB-JSONRPC-02
        let b = Bench::new();
        let c = b.connect("alice").await;
        let v = b
            .rpc(&c, "get_value", json!({"path": "/ex:top/name"}))
            .await;
        assert_eq!(error(&v)["code"], -32602, "{v}");
        assert_eq!(error_type(&v), "rpc.method.missing_params");
        assert_eq!(error(&v)["data"]["param"], "th");
    }

    #[tokio::test]
    async fn parameter_type_error() {
        // exigence: NSO-NB-JSONRPC-02
        let b = Bench::new();
        let c = b.connect("alice").await;
        let v = b
            .rpc(
                &c,
                "get_value",
                json!({"th": "not-a-number", "path": "/ex:top/name"}),
            )
            .await;
        assert_eq!(error(&v)["code"], -32602, "{v}");
        assert_eq!(error_type(&v), "rpc.method.invalid_params_type");
        assert_eq!(error(&v)["data"]["param"], "th");
    }

    #[tokio::test]
    async fn body_too_large_error() {
        // exigence: NSO-NB-JSONRPC-02
        let limits = ListenerLimits {
            message_max_size: 1024,
            ..ListenerLimits::default()
        };
        let b = Bench::with_limits(limits);
        let c = b.connect("alice").await;
        let bulk = json!({"jsonrpc": "2.0", "id": 1, "method": "login",
                          "params": {"user": "a".repeat(4096), "passwd": "x"}});
        let r = b.request(
            "POST",
            "/jsonrpc",
            Bench::in_headers(Some(&c)),
            bulk.to_string().into_bytes(),
        );
        let response = b.send(&r).await;
        assert!(
            response.status == 200 || response.status == 413,
            "status {}",
            response.status
        );
        let json: Value = serde_json::from_slice(&response.body).expect("JSON body");
        assert_eq!(error_type(&json), "rpc.request.too_big");
        // the pure reader also refuses beyond 16 MiB
        let huge = vec![b' '; 16 * 1024 * 1024 + 1];
        let read_items = parse_requests(&huge);
        match read_items {
            Err(e) => assert_eq!(e.type_, "rpc.request.too_big"),
            Ok(_) => panic!("a body over 16 MiB must be refused"),
        }
    }

    #[tokio::test]
    async fn protocol_get_http_refused_405() {
        // exigence: NSO-NB-JSONRPC-01
        let b = Bench::new();
        for method in ["GET", "PUT", "DELETE"] {
            let r = b.request(method, "/jsonrpc", Vec::new(), Vec::new());
            let response = b.send(&r).await;
            assert_eq!(response.status, 405, "method {method}");
        }
    }

    // ================================================================== Session and security

    #[tokio::test]
    async fn login_ok_cookie_httponly_secure() {
        // exigence: NSO-NB-JSONRPC-03, NSO-NB-JSONRPC-23, BRIEF-SEC-1
        let b = Bench::new();
        let password = b.password["alice"].clone();
        let (http, v) = b.login_http("alice", &password).await;
        assert_eq!(ok(&v), &json!({}));
        let lines = named_in_headers(&http, "set-cookie");
        let line = lines
            .iter()
            .find(|l| l.starts_with("sessionid="))
            .expect("Set-Cookie sessionid");
        let attributes: Vec<String> = line
            .split(';')
            .skip(1)
            .map(|a| a.trim().to_ascii_lowercase())
            .collect();
        assert!(attributes.contains(&"httponly".to_owned()), "{line}");
        assert!(attributes.contains(&"secure".to_owned()), "{line}");
        assert!(attributes.contains(&"samesite=strict".to_owned()), "{line}");
        assert!(attributes.contains(&"path=/".to_owned()), "{line}");
        assert!(!line.contains(&password), "the password never leaves");
        assert_eq!(b.ctx.sessions.count(), 1);
    }

    #[tokio::test]
    async fn login_refused() {
        // exigence: NSO-NB-JSONRPC-04
        let b = Bench::new();
        let bogus = unique_password("wrong");
        let (http, v) = b.login_http("alice", &bogus).await;
        assert_eq!(error(&v)["code"], -32000);
        assert_eq!(error_type(&v), "rpc.method.failed");
        assert!(named_in_headers(&http, "set-cookie").is_empty());
        assert!(
            !http
                .body
                .windows(bogus.len())
                .any(|f| f == bogus.as_bytes())
        );
        let (http, v) = b.login_http("inconnu", &bogus).await;
        assert_eq!(error_type(&v), "rpc.method.failed");
        assert!(named_in_headers(&http, "set-cookie").is_empty());
        assert_eq!(b.ctx.sessions.count(), 0);
    }

    #[tokio::test]
    async fn call_without_cookie() {
        // exigence: NSO-NB-JSONRPC-23
        let b = Bench::new();
        let (_, v) = b.rpc_http(None, "get_trans", Value::Null).await;
        assert_eq!(error(&v)["code"], -32000, "{v}");
        assert_eq!(error_type(&v), "session.missing_sessionid");
    }

    #[tokio::test]
    async fn cookie_unknown_or_expired() {
        // exigence: NSO-NB-JSONRPC-05, NSO-NB-JSONRPC-23
        let b = Bench::new();
        let unknown = "0123456789abcdef".repeat(4);
        let v = b.rpc(&unknown, "get_trans", Value::Null).await;
        assert_eq!(error(&v)["code"], -32000, "{v}");
        assert_eq!(error_type(&v), "session.invalid_sessionid");
        let c = b.connect("alice").await;
        let v = b.rpc(&c, "get_trans", Value::Null).await;
        assert!(v.get("result").is_some(), "{v}");
        let other = b
            .rpc(&unknown, "login", json!({"user": "alice", "passwd": "x"}))
            .await;
        assert!(other.get("error").is_some(), "{other}");
    }

    #[tokio::test]
    async fn logout_invalidates_cookie() {
        // exigence: NSO-NB-JSONRPC-05
        let b = Bench::new();
        let c = b.connect("alice").await;
        let (http, v) = b.rpc_http(Some(&c), "logout", Value::Null).await;
        assert_eq!(ok(&v), &json!({}));
        let lines = named_in_headers(&http, "set-cookie");
        let erase = lines.iter().any(|l| {
            let m = l.to_ascii_lowercase();
            m.starts_with("sessionid=")
                && (m.contains("max-age=0")
                    || m.contains("expires=")
                    || m.starts_with("sessionid=;"))
        });
        assert!(erase, "the reply must ask to erase the cookie: {lines:?}");
        let after = b.rpc(&c, "get_trans", Value::Null).await;
        assert_eq!(error_type(&after), "session.invalid_sessionid");
        let still = b.rpc(&c, "logout", Value::Null).await;
        assert_eq!(error_type(&still), "session.invalid_sessionid");
        assert_eq!(b.ctx.sessions.count(), 0);
        assert!(!b.core.state().session_ends.is_empty());
    }

    #[tokio::test]
    async fn inactivity_destroys_session() {
        // exigence: NSO-NB-JSONRPC-23
        let limits = ListenerLimits {
            inactivity_jsonrpc: Duration::from_millis(400),
            ..ListenerLimits::default()
        };
        let b = Bench::with_limits(limits);
        let c = b.connect("alice").await;
        // regular activity: the session stays alive beyond the total timeout
        for _ in 0..5 {
            tokio::time::sleep(Duration::from_millis(150)).await;
            let v = b.rpc(&c, "get_trans", Value::Null).await;
            assert!(v.get("result").is_some(), "live session: {v}");
        }
        // inactivity: destroyed
        tokio::time::sleep(Duration::from_millis(900)).await;
        let v = b.rpc(&c, "get_trans", Value::Null).await;
        assert_eq!(error_type(&v), "session.invalid_sessionid", "{v}");
        assert_eq!(b.ctx.sessions.count(), 0);
        assert!(!b.core.state().session_ends.is_empty());
    }

    #[tokio::test]
    async fn no_cors_by_default() {
        // exigence: BRIEF-SEC-1
        let b = Bench::new();
        let c = b.connect("alice").await;
        let origin = vec![("Origin".to_owned(), "https://autre.example".to_owned())];
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": "get_trans"});
        let (http, v) = b.post_json(Some(&c), origin.clone(), &body).await;
        assert!(v.get("result").is_some(), "{v}");
        assert!(
            http.in_headers
                .iter()
                .all(|(n, _)| !n.to_ascii_lowercase().starts_with("access-control-")),
            "{:?}",
            http.in_headers.iter().map(|(n, _)| n).collect::<Vec<_>>()
        );
        let r = b.request("OPTIONS", "/jsonrpc", origin, Vec::new());
        let pre = b.send(&r).await;
        assert!(
            pre.in_headers
                .iter()
                .all(|(n, _)| !n.to_ascii_lowercase().starts_with("access-control-"))
        );
    }

    #[tokio::test]
    async fn random_cookie_128_bits() {
        // exigence: BRIEF-SEC-5
        let b = Bench::new();
        let mut tokens = Vec::new();
        for name in ["alice", "bob", "carol", "alice"] {
            tokens.push(b.connect(name).await);
        }
        for (i, j) in tokens.iter().enumerate() {
            assert!(
                j.len() >= 32,
                "at least 128 bits in hexadecimal: {} characters",
                j.len()
            );
            assert!(
                j.chars().all(|c| c.is_ascii_alphanumeric()),
                "alphabet: {j}"
            );
            let mut distinct_items: Vec<char> = j.chars().collect();
            distinct_items.sort_unstable();
            distinct_items.dedup();
            assert!(distinct_items.len() >= 8, "weakly random token: {j}");
            for other in &tokens[i + 1..] {
                assert_ne!(j, other);
            }
        }
    }

    #[tokio::test]
    async fn session_overload() {
        // exigence: NSO-NB-JSONRPC-23
        let limits = ListenerLimits {
            max_requests_per_session: 5,
            ..ListenerLimits::default()
        };
        let b = Bench::with_limits(limits);
        let c = b.connect("alice").await;
        let mut succeeded_items = 0;
        let mut overload = false;
        for _ in 0..20 {
            let v = b.rpc(&c, "get_trans", Value::Null).await;
            if v.get("result").is_some() {
                assert!(!overload, "once overloaded, the session stays refused");
                succeeded_items += 1;
            } else {
                assert_eq!(error_type(&v), "session.overload", "{v}");
                assert_eq!(error(&v)["code"], -32000);
                overload = true;
            }
        }
        assert!(overload, "the limit must be applied");
        assert!(
            (3..=5).contains(&succeeded_items),
            "{succeeded_items} successful calls"
        );
    }

    // ================================================================== Transactions

    #[tokio::test]
    async fn new_trans_and_get_trans() {
        // exigence: NSO-NB-JSONRPC-06, NSO-NB-JSONRPC-09
        let b = Bench::new();
        let c = b.connect("alice").await;
        let v = b
            .rpc(
                &c,
                "new_trans",
                json!({"db": "running", "mode": "read_write", "tag": "etiq"}),
            )
            .await;
        let th = th_of(&v);
        let v2 = b.rpc(&c, "new_trans", json!({})).await;
        let th2 = th_of(&v2);
        assert_ne!(th, th2);
        let list = b.rpc(&c, "get_trans", Value::Null).await;
        let trans = ok(&list)["trans"]
            .as_array()
            .expect("transaction table")
            .clone();
        let t1 = trans
            .iter()
            .find(|t| t["th"] == th)
            .expect("first transaction");
        assert_eq!(t1["db"], "running");
        assert_eq!(t1["mode"], "read_write");
        assert_eq!(t1["conf_mode"], "private");
        assert_eq!(t1["tag"], "etiq");
        let t2 = trans
            .iter()
            .find(|t| t["th"] == th2)
            .expect("second transaction");
        assert_eq!(t2["db"], "running");
        assert_eq!(t2["mode"], "read");
        assert_eq!(t2["conf_mode"], "private");
        // the transactions of one session are not those of another
        let other = b.connect("bob").await;
        let bob = b.rpc(&other, "get_trans", Value::Null).await;
        assert_eq!(ok(&bob)["trans"], json!([]));
    }

    #[tokio::test]
    async fn new_trans_commit_confirmed_in_progress() {
        // exigence: NSO-NB-JSONRPC-08
        let b = Bench::new();
        let c = b.connect("alice").await;
        b.core.force_confirmation("netconf-user", 9001);
        let v = b
            .rpc(
                &c,
                "new_trans",
                json!({"db": "running", "mode": "read_write"}),
            )
            .await;
        assert_eq!(error(&v)["code"], -32000, "{v}");
        assert_eq!(error_type(&v), "trans.confirmed_commit_in_progress");
        let list = b.rpc(&c, "get_trans", Value::Null).await;
        assert_eq!(ok(&list)["trans"], json!([]), "no transaction created");
    }

    #[tokio::test]
    async fn new_trans_exclusive_lock_netconf() {
        // exigence: NSO-NB-JSONRPC-07, NSO-NB-JSONRPC-08
        let b = Bench::new();
        let c = b.connect("alice").await;
        let netconf = Identity::new_value(
            "netconf-user",
            Method::Password,
            IpAddr::from([198, 51, 100, 9]),
            Listener::Netconf,
        )
        .with_session(9001);
        b.ctx
            .core
            .set_lock(&netconf, Datastore::Candidate)
            .await
            .expect("NETCONF lock");
        let params = json!({"db": "running", "mode": "read_write", "conf_mode": "exclusive"});
        let v = b.rpc(&c, "new_trans", params.clone()).await;
        assert_eq!(error(&v)["code"], -32000, "{v}");
        assert_eq!(error_type(&v), "db.locked");
        let sessions = error(&v)["data"]["sessions"]
            .as_array()
            .expect("data.sessions");
        assert!(!sessions.is_empty(), "{v}");
        // lock released: the exclusive transaction succeeds
        b.ctx
            .core
            .release_lock(&netconf, Datastore::Candidate)
            .await
            .expect("release");
        let v = b.rpc(&c, "new_trans", params).await;
        assert!(v.get("result").is_some(), "{v}");
    }

    #[tokio::test]
    async fn new_trans_db_startup_refused() {
        // exigence: NSO-NB-JSONRPC-06
        let b = Bench::new();
        let c = b.connect("alice").await;
        let v = b
            .rpc(
                &c,
                "new_trans",
                json!({"db": "startup", "mode": "read_write"}),
            )
            .await;
        assert_eq!(error_type(&v), "rpc.method.invalid_params", "{v}");
        assert_eq!(error(&v)["code"], -32602);
        let list = b.rpc(&c, "get_trans", Value::Null).await;
        assert_eq!(ok(&list)["trans"], json!([]));
    }

    #[tokio::test]
    async fn new_trans_conf_modes() {
        // exigence: NSO-NB-JSONRPC-07
        let b = Bench::new();
        let c = b.connect("alice").await;
        // private (default): copy without lock, two private transactions coexist
        let p1 = b.trans_write(&c).await;
        let p2 = b
            .new_trans(&c, json!({"mode": "read_write", "conf_mode": "private"}))
            .await;
        assert_ne!(p1, p2);
        assert!(b.core.state().locks.is_empty(), "private locks nothing");
        // shared: edits candidate without locking it
        let s = b
            .new_trans(&c, json!({"mode": "read_write", "conf_mode": "shared"}))
            .await;
        assert!(
            !b.core.state().locks.contains_key(&Datastore::Candidate),
            "shared does not lock candidate"
        );
        // exclusive: locks candidate
        let x = b
            .new_trans(&c, json!({"mode": "read_write", "conf_mode": "exclusive"}))
            .await;
        let lock = b.core.state().locks.get(&Datastore::Candidate).cloned();
        let lock = lock.expect("exclusive lock on candidate");
        assert_eq!(lock.user, "alice");
        let list = b.rpc(&c, "get_trans", Value::Null).await;
        let trans = ok(&list)["trans"].as_array().expect("trans").clone();
        let mode_of = |th: u64| {
            trans
                .iter()
                .find(|t| t["th"] == th)
                .map(|t| t["conf_mode"].clone())
                .unwrap_or(Value::Null)
        };
        assert_eq!(mode_of(p1), "private");
        assert_eq!(mode_of(s), "shared");
        assert_eq!(mode_of(x), "exclusive");
        // end of session releases the lock taken by the exclusive transaction
        ok(&b.rpc(&c, "logout", Value::Null).await);
        assert!(b.core.state().locks.is_empty());
    }

    #[tokio::test]
    async fn set_trans_comment_and_label_in_history() {
        // exigence: NSO-NB-JSONRPC-09
        let b = Bench::new();
        let c = b.connect("alice").await;
        let th = b.trans_write(&c).await;
        ok(&b.set_value(&c, th, "/ex:top/name", json!("commente")).await);
        let v = b
            .rpc(
                &c,
                "set_trans_comment",
                json!({"th": th, "comment": "commentaire-unique-42"}),
            )
            .await;
        assert_eq!(ok(&v), &json!({}));
        let v = b
            .rpc(
                &c,
                "set_trans_label",
                json!({"th": th, "label": "etiquette-unique-43"}),
            )
            .await;
        assert_eq!(ok(&v), &json!({}));
        ok(&b.rpc(&c, "validate_commit", json!({"th": th})).await);
        ok(&b.rpc(&c, "commit", json!({"th": th})).await);
        let e = b.core.state();
        let last = e.history_log.last().expect("a recorded commit");
        assert!(
            last.message.contains("commentaire-unique-42"),
            "{}",
            last.message
        );
        assert!(
            last.message.contains("etiquette-unique-43"),
            "{}",
            last.message
        );
    }

    #[tokio::test]
    async fn delete_trans() {
        // exigence: NSO-NB-JSONRPC-09
        let b = Bench::new();
        let c = b.connect("alice").await;
        let th = b.trans_write(&c).await;
        let guard = b.trans_read(&c).await;
        let list = b.rpc(&c, "get_trans", Value::Null).await;
        assert!(
            ok(&list)["trans"]
                .as_array()
                .expect("trans")
                .iter()
                .any(|t| t["th"] == th)
        );
        let v = b.rpc(&c, "delete_trans", json!({"th": th})).await;
        assert_eq!(ok(&v), &json!({}));
        let list = b.rpc(&c, "get_trans", Value::Null).await;
        let trans = ok(&list)["trans"].as_array().expect("trans").clone();
        assert!(!trans.iter().any(|t| t["th"] == th));
        assert!(
            trans.iter().any(|t| t["th"] == guard),
            "the other transaction remains"
        );
        let still = b.rpc(&c, "delete_trans", json!({"th": th})).await;
        assert_eq!(error_type(&still), "rpc.method.invalid_params", "{still}");
        let read = b
            .rpc(&c, "get_value", json!({"th": th, "path": "/ex:top/name"}))
            .await;
        assert!(read.get("error").is_some(), "th deleted: {read}");
    }

    #[tokio::test]
    async fn kick_user() {
        // exigence: NSO-NB-JSONRPC-05
        let b = Bench::new();
        let a = b.connect("alice").await;
        let bob = b.connect("bob").await;
        let carol = b.connect("carol").await;
        // by name
        let v = b.rpc(&bob, "kick_user", json!({"user": "alice"})).await;
        assert_eq!(ok(&v), &json!({}));
        let after = b.rpc(&a, "get_trans", Value::Null).await;
        assert_eq!(error_type(&after), "session.invalid_sessionid", "{after}");
        // by session number
        let number_value = b
            .ctx
            .sessions
            .list_entries()
            .into_iter()
            .find(|i| i.identity.name == "carol")
            .map(|i| i.id)
            .expect("session of carol");
        let v = b
            .rpc(&bob, "kick_user", json!({"user": number_value}))
            .await;
        assert_eq!(ok(&v), &json!({}));
        let after = b.rpc(&carol, "get_trans", Value::Null).await;
        assert_eq!(error_type(&after), "session.invalid_sessionid", "{after}");
        // bob, for his part, stayed connected
        let v = b.rpc(&bob, "get_trans", Value::Null).await;
        assert!(v.get("result").is_some(), "{v}");
        assert_eq!(b.ctx.sessions.count(), 1);
        assert!(b.core.state().session_ends.len() >= 2);
    }

    // ================================================================== Data

    #[tokio::test]
    async fn get_value_leaf() {
        // exigence: NSO-NB-JSONRPC-06
        let b = Bench::new();
        let c = b.connect("alice").await;
        let th = b.trans_read(&c).await;
        let v = b
            .rpc(&c, "get_value", json!({"th": th, "path": "/ex:top/name"}))
            .await;
        assert_eq!(ok(&v), &json!({"value": "alpha"}));
        let v = b
            .rpc(&c, "get_value", json!({"th": th, "path": "/ex:top/floor"}))
            .await;
        assert_eq!(ok(&v), &json!({"value": "10"}), "the values are strings");
    }

    #[tokio::test]
    async fn path_keys_and_prefix() {
        // exigence: NSO-NB-JSONRPC-14
        let b = Bench::new();
        let c = b.connect("alice").await;
        let th = b.trans_read(&c).await;
        let a = b
            .rpc(
                &c,
                "get_value",
                json!({"th": th, "path": "/ex:top/item{a}/mtu"}),
            )
            .await;
        assert_eq!(ok(&a), &json!({"value": "1500"}));
        let bb = b
            .rpc(
                &c,
                "get_value",
                json!({"th": th, "path": "/ex:top/item{b}/mtu"}),
            )
            .await;
        assert_eq!(ok(&bb), &json!({"value": "9000"}));
        let without_prefix = b
            .rpc(&c, "get_value", json!({"th": th, "path": "/top/name"}))
            .await;
        assert!(
            without_prefix.get("error").is_some(),
            "the prefix is mandatory: {without_prefix}"
        );
    }

    #[tokio::test]
    async fn get_values_requested_order() {
        // exigence: NSO-NB-JSONRPC-14
        let b = Bench::new();
        let c = b.connect("alice").await;
        let th = b.trans_read(&c).await;
        let v = b
            .rpc(
                &c,
                "get_values",
                json!({"th": th, "path": "/ex:top", "leafs": ["name", "floor"]}),
            )
            .await;
        let values = ok(&v)["values"].as_array().expect("values").clone();
        assert_eq!(values.len(), 2);
        assert_eq!(values[0]["value"], "alpha");
        assert_eq!(values[1]["value"], "10");
        let v = b
            .rpc(
                &c,
                "get_values",
                json!({"th": th, "path": "/ex:top", "leafs": ["floor", "limit", "name"]}),
            )
            .await;
        let values = ok(&v)["values"].as_array().expect("values").clone();
        assert_eq!(values.len(), 3);
        assert_eq!(values[0]["value"], "10");
        assert!(
            values[1].is_object(),
            "the missing leaf gives an object: {v}"
        );
        assert_eq!(values[2]["value"], "alpha");
    }

    #[tokio::test]
    async fn set_value_transaction_read_only() {
        // exigence: NSO-NB-JSONRPC-14
        let b = Bench::new();
        let c = b.connect("alice").await;
        let th = b.trans_read(&c).await;
        let v = b
            .set_value(&c, th, "/ex:top/name", json!("forbidden"))
            .await;
        assert_eq!(error(&v)["code"], -32000, "{v}");
        assert_eq!(error_type(&v), "rpc.method.failed");
        let lu = b
            .rpc(&c, "get_value", json!({"th": th, "path": "/ex:top/name"}))
            .await;
        assert_eq!(ok(&lu), &json!({"value": "alpha"}));
    }

    #[tokio::test]
    async fn set_value_null_and_array() {
        // exigence: NSO-NB-JSONRPC-14
        let b = Bench::new();
        let c = b.connect("alice").await;
        let th = b.trans_write(&c).await;
        // null: same as delete
        let v = b.set_value(&c, th, "/ex:top/name", Value::Null).await;
        assert_eq!(ok(&v), &json!({}));
        let exists = b
            .rpc(&c, "exists", json!({"th": th, "path": "/ex:top/name"}))
            .await;
        assert_eq!(ok(&exists), &json!({"exists": false}));
        // array on a leaf-list: all values
        let v = b
            .set_value(&c, th, "/ex:top/tag", json!(["x", "y", "z"]))
            .await;
        assert_eq!(ok(&v), &json!({}));
        ok(&b.rpc(&c, "validate_commit", json!({"th": th})).await);
        ok(&b.rpc(&c, "commit", json!({"th": th})).await);
        let e = b.core.state();
        assert_eq!(text_of(&e.running, "/ex:top/name"), None);
        assert_eq!(leaf_list_values(&e.running, "tag"), vec!["x", "y", "z"]);
    }

    #[tokio::test]
    async fn set_value_dryrun() {
        // exigence: NSO-NB-JSONRPC-14
        let b = Bench::new();
        let c = b.connect("alice").await;
        let th = b.trans_write(&c).await;
        let v = b
            .rpc(
                &c,
                "set_value",
                json!({"th": th, "path": "/ex:top/item{a}/mtu", "value": "1600", "dryrun": true}),
            )
            .await;
        assert_eq!(ok(&v), &json!({}));
        let lu = b
            .rpc(
                &c,
                "get_value",
                json!({"th": th, "path": "/ex:top/item{a}/mtu"}),
            )
            .await;
        assert_eq!(ok(&lu), &json!({"value": "1500"}), "dryrun changes nothing");
        assert!(changes(&b.rpc(&c, "get_trans_changes", json!({"th": th})).await).is_empty());
        for invalid in [json!("99999"), json!("not-a-number")] {
            let v = b
                .rpc(&c, "set_value", json!({"th": th, "path": "/ex:top/item{a}/mtu", "value": invalid, "dryrun": true}))
                .await;
            assert!(v.get("error").is_some(), "invalid value: {v}");
        }
        assert!(changes(&b.rpc(&c, "get_trans_changes", json!({"th": th})).await).is_empty());
    }

    #[tokio::test]
    async fn create_exists_delete() {
        // exigence: NSO-NB-JSONRPC-14
        let b = Bench::new();
        let c = b.connect("alice").await;
        let th = b.trans_write(&c).await;
        let path_z = "/ex:top/item{z}";
        let prior = b.rpc(&c, "exists", json!({"th": th, "path": path_z})).await;
        assert_eq!(ok(&prior), &json!({"exists": false}));
        let v = b.rpc(&c, "create", json!({"th": th, "path": path_z})).await;
        assert_eq!(ok(&v), &json!({}));
        let after = b.rpc(&c, "exists", json!({"th": th, "path": path_z})).await;
        assert_eq!(ok(&after), &json!({"exists": true}));
        let v = b.rpc(&c, "delete", json!({"th": th, "path": path_z})).await;
        assert_eq!(ok(&v), &json!({}));
        let end = b.rpc(&c, "exists", json!({"th": th, "path": path_z})).await;
        assert_eq!(ok(&end), &json!({"exists": false}));
    }

    #[tokio::test]
    async fn create_existing_and_delete_absent() {
        // exigence: NSO-NB-JSONRPC-14
        let b = Bench::new();
        let c = b.connect("alice").await;
        let th = b.trans_write(&c).await;
        let v = b
            .rpc(&c, "create", json!({"th": th, "path": "/ex:top/item{a}"}))
            .await;
        assert_eq!(error(&v)["code"], -32000, "{v}");
        assert_eq!(error_type(&v), "data.already_exists");
        let v = b
            .rpc(&c, "delete", json!({"th": th, "path": "/ex:top/item{zz}"}))
            .await;
        assert_eq!(error(&v)["code"], -32000, "{v}");
        assert_eq!(error_type(&v), "data.not_found");
    }

    #[tokio::test]
    async fn get_list_keys_and_count() {
        // exigence: NSO-NB-JSONRPC-14
        let b = Bench::new();
        let c = b.connect("alice").await;
        let th = b.trans_read(&c).await;
        let v = b
            .rpc(
                &c,
                "get_list_keys",
                json!({"th": th, "path": "/ex:top/item"}),
            )
            .await;
        let r = ok(&v);
        assert_eq!(r["keys"], json!([["b"], ["a"], ["e"], ["c"], ["d"]]), "{v}");
        assert_eq!(r["total_count"], 5);
        let v = b
            .rpc(
                &c,
                "count_list_keys",
                json!({"th": th, "path": "/ex:top/item"}),
            )
            .await;
        assert_eq!(ok(&v)["count"], 5);
    }

    #[tokio::test]
    async fn show_config_chain_compact() {
        // exigence: NSO-NB-JSONRPC-14
        let b = Bench::new();
        let c = b.connect("alice").await;
        let th = b.trans_read(&c).await;
        let v = b
            .rpc(
                &c,
                "show_config",
                json!({"th": th, "path": "/ex:top/item{a}"}),
            )
            .await;
        let text = ok(&v)["config"]
            .as_str()
            .expect("config as string")
            .to_owned();
        assert!(text.contains("mtu"), "{text}");
        assert!(text.contains("1500"), "{text}");
        assert!(!text.contains("9000"), "only the requested entry: {text}");
        assert!(!text.trim().is_empty());
    }

    // ================================================================== Validation and commit

    #[tokio::test]
    async fn get_trans_changes() {
        // exigence: NSO-NB-JSONRPC-10
        let b = Bench::new();
        let c = b.connect("alice").await;
        let th = b.trans_write(&c).await;
        ok(&b.set_value(&c, th, "/ex:top/name", json!("n2")).await);
        ok(&b
            .set_value(&c, th, "/ex:top/item{a}/mtu", json!("1600"))
            .await);
        let v = b.rpc(&c, "get_trans_changes", json!({"th": th})).await;
        let list = changes(&v);
        assert_eq!(list.len(), 2, "{v}");
        assert!(list.iter().all(|e| e["op"] == "value_set"), "{v}");
        let path_of = |e: &Value| {
            e["keypath"]
                .as_str()
                .or_else(|| e["path"].as_str())
                .unwrap_or("")
                .to_owned()
        };
        let name = list
            .iter()
            .find(|e| path_of(e).ends_with("/name"))
            .expect("change of name");
        assert_eq!(name["value"], "n2");
        let mtu = list
            .iter()
            .find(|e| path_of(e).ends_with("/mtu"))
            .expect("change of mtu");
        assert_eq!(mtu["value"], "1600");
        assert!(path_of(mtu).contains("item"), "{mtu}");
    }

    #[tokio::test]
    async fn validate_commit_violation_must() {
        // exigence: NSO-NB-JSONRPC-10, RFC7950-8.1-MUST-11
        let b = Bench::new();
        let c = b.connect("alice").await;
        let th = b.trans_write(&c).await;
        // floor is 10: limit set to 5 violates `must ". >= ../floor"`
        ok(&b.set_value(&c, th, "/ex:top/limit", json!("5")).await);
        let v = b.rpc(&c, "validate_commit", json!({"th": th})).await;
        assert_eq!(error(&v)["code"], -32000, "{v}");
        assert_eq!(error_type(&v), "trans.validation_failed");
        let errors = error(&v)["data"]["errors"]
            .as_array()
            .expect("data.errors")
            .clone();
        assert!(!errors.is_empty(), "{v}");
        let paths: Vec<String> = errors
            .iter()
            .flat_map(|e| e["paths"].as_array().cloned().unwrap_or_default())
            .filter_map(|p| p.as_str().map(str::to_owned))
            .collect();
        assert!(paths.iter().any(|p| p.ends_with("/limit")), "{paths:?}");
        // nothing is applied, and the commit is not possible
        let commit = b.rpc(&c, "commit", json!({"th": th})).await;
        assert!(commit.get("error").is_some(), "{commit}");
        assert!(b.core.state().applied_list.is_empty());
        // corrected: validation passes
        ok(&b.set_value(&c, th, "/ex:top/limit", json!("50")).await);
        ok(&b.rpc(&c, "validate_commit", json!({"th": th})).await);
    }

    #[tokio::test]
    async fn commit_without_validate_refused() {
        // exigence: NSO-NB-JSONRPC-11
        let b = Bench::new();
        let c = b.connect("alice").await;
        let th = b.trans_write(&c).await;
        ok(&b
            .set_value(&c, th, "/ex:top/name", json!("without-validation"))
            .await);
        let v = b.rpc(&c, "commit", json!({"th": th})).await;
        assert!(
            v.get("error").is_some(),
            "commit without validate_commit: {v}"
        );
        let e = b.core.state();
        assert!(e.applied_list.is_empty(), "nothing is applied");
        assert_eq!(
            text_of(&e.running, "/ex:top/name").as_deref(),
            Some("alpha")
        );
    }

    #[tokio::test]
    async fn validate_commit_then_commit() {
        // exigence: NSO-NB-JSONRPC-10, NSO-NB-JSONRPC-11, BRIEF-SIG-3
        let b = Bench::new();
        let c = b.connect("alice").await;
        let th = b.prepare(&c, "/ex:top/name", json!("new")).await;
        let v = b.rpc(&c, "commit", json!({"th": th})).await;
        let outcome = ok(&v);
        assert!(
            outcome.get("transaction_id").is_some(),
            "the result carries transaction_id: {v}"
        );
        {
            let e = b.core.state();
            assert_eq!(text_of(&e.running, "/ex:top/name").as_deref(), Some("new"));
            assert_eq!(e.applied_list.len(), 1);
            assert_eq!(e.sends.len(), 1, "the simulated device receives the plan");
            let last = e.history_log.last().expect("a commit in the history");
            assert_eq!(last.author, "alice");
            assert!(
                last.message.starts_with("jsonrpc commit"),
                "{}",
                last.message
            );
            assert!(last.message.contains("[transaction "), "{}", last.message);
        }
        // the th is released
        let still = b
            .rpc(&c, "get_value", json!({"th": th, "path": "/ex:top/name"}))
            .await;
        assert!(still.get("error").is_some(), "th released: {still}");
        let list = b.rpc(&c, "get_trans", Value::Null).await;
        assert!(
            !ok(&list)["trans"]
                .as_array()
                .expect("trans")
                .iter()
                .any(|t| t["th"] == th)
        );
        // a new transaction sees the applied config
        let reading = b.trans_read(&c).await;
        let lu = b
            .rpc(
                &c,
                "get_value",
                json!({"th": reading, "path": "/ex:top/name"}),
            )
            .await;
        assert_eq!(ok(&lu), &json!({"value": "new"}));
    }

    #[tokio::test]
    async fn commit_dry_run_equal_to_plan() {
        // exigence: NSO-NB-JSONRPC-12, BRIEF-SIG-1
        let b = Bench::new();
        let c = b.connect("alice").await;
        let flags = json!(["dry-run=xml"]);
        let th = b.trans_write(&c).await;
        ok(&b
            .set_value(&c, th, "/ex:top/name", json!("simulated"))
            .await);
        ok(&b
            .rpc(&c, "validate_commit", json!({"th": th, "flags": flags}))
            .await);
        let v = b.rpc(&c, "commit", json!({"th": th, "flags": flags})).await;
        let shows = ok(&v).to_string();
        {
            let e = b.core.state();
            assert!(e.applied_list.is_empty(), "dry-run: nothing is applied");
            assert!(e.sends.is_empty(), "dry-run: nothing is sent");
            assert!(e.history_log.is_empty(), "dry-run: no commit");
            assert_eq!(
                text_of(&e.running, "/ex:top/name").as_deref(),
                Some("alpha")
            );
        }
        let fingerprints_shown = fingerprints_in(&shows);
        assert!(
            !fingerprints_shown.is_empty(),
            "the result shows the plan: {shows}"
        );
        // the same transaction, for real: the applied plan is the one that was shown
        let th2 = b.prepare(&c, "/ex:top/name", json!("simulated")).await;
        ok(&b.rpc(&c, "commit", json!({"th": th2})).await);
        let e = b.core.state();
        let applied = e.applied_list.last().expect("applied plan").to_string();
        assert!(
            fingerprints_shown.contains(&applied),
            "shown plan {fingerprints_shown:?}, applied plan {applied}"
        );
    }

    #[tokio::test]
    async fn commit_confirmed_timeout() {
        // exigence: NSO-NB-JSONRPC-11, NSO-NB-JSONRPC-13
        let b = Bench::new();
        let c = b.connect("alice").await;
        // without confirm_commit: automatic rollback after 2 s
        let th = b.prepare(&c, "/ex:top/name", json!("conf1")).await;
        ok(&b.rpc(&c, "commit", json!({"th": th, "timeout": 2})).await);
        {
            let e = b.core.state();
            let options = e.options_received.last().expect("commit options");
            let confirmed = options.confirmed.as_ref().expect("confirmed commit");
            assert_eq!(confirmed.timeout, Duration::from_secs(2));
            assert_eq!(
                text_of(&e.running, "/ex:top/name").as_deref(),
                Some("conf1")
            );
            assert!(e.confirmation.is_some());
        }
        tokio::time::sleep(Duration::from_millis(2600)).await;
        let reading = b.trans_read(&c).await;
        let lu = b
            .rpc(
                &c,
                "get_value",
                json!({"th": reading, "path": "/ex:top/name"}),
            )
            .await;
        assert_eq!(ok(&lu), &json!({"value": "alpha"}), "automatic rollback");
        // with confirm_commit before the timeout: the config stays
        let th = b.prepare(&c, "/ex:top/name", json!("conf2")).await;
        ok(&b.rpc(&c, "commit", json!({"th": th, "timeout": 2})).await);
        let v = b.rpc(&c, "confirm_commit", json!({})).await;
        assert_eq!(ok(&v), &json!({}));
        tokio::time::sleep(Duration::from_millis(2600)).await;
        assert_eq!(
            b.core.running_text("/ex:top/name").as_deref(),
            Some("conf2")
        );
        assert!(b.core.state().confirmation.is_none());
    }

    #[tokio::test]
    async fn abort_commit() {
        // exigence: NSO-NB-JSONRPC-13
        let b = Bench::new();
        let c = b.connect("alice").await;
        let th = b.prepare(&c, "/ex:top/name", json!("a-annuler")).await;
        ok(&b.rpc(&c, "commit", json!({"th": th, "timeout": 60})).await);
        assert_eq!(
            b.core.running_text("/ex:top/name").as_deref(),
            Some("a-annuler")
        );
        let v = b.rpc(&c, "abort_commit", json!({})).await;
        assert_eq!(ok(&v), &json!({}));
        assert_eq!(
            b.core.running_text("/ex:top/name").as_deref(),
            Some("alpha"),
            "immediate rollback"
        );
        assert!(b.core.state().confirmation.is_none());
        // nothing left to cancel
        let still = b.rpc(&c, "abort_commit", json!({})).await;
        assert!(still.get("error").is_some(), "{still}");
    }

    #[tokio::test]
    async fn commit_no_networking() {
        // exigence: NSO-NB-JSONRPC-12
        let b = Bench::new();
        let c = b.connect("alice").await;
        let flags = json!(["no-networking"]);
        let th = b.trans_write(&c).await;
        ok(&b
            .set_value(&c, th, "/ex:top/name", json!("without-network"))
            .await);
        ok(&b
            .rpc(&c, "validate_commit", json!({"th": th, "flags": flags}))
            .await);
        ok(&b.rpc(&c, "commit", json!({"th": th, "flags": flags})).await);
        let e = b.core.state();
        assert_eq!(
            text_of(&e.running, "/ex:top/name").as_deref(),
            Some("without-network"),
            "the server config changes"
        );
        assert!(e.sends.is_empty(), "nothing sent to the device");
        assert_eq!(e.applied_list.len(), 1);
    }

    #[tokio::test]
    async fn validate_commit_guards_lock() {
        // exigence: NSO-NB-JSONRPC-10
        let b = Bench::new();
        let a = b.connect("alice").await;
        let bob = b.connect("bob").await;
        let th_a = b.prepare(&a, "/ex:top/name", json!("from-alice")).await;
        // alice holds the validation lock: bob cannot validate
        let th_b = b.trans_write(&bob).await;
        ok(&b.set_value(&bob, th_b, "/ex:top/floor", json!("11")).await);
        let v = b.rpc(&bob, "validate_commit", json!({"th": th_b})).await;
        assert_eq!(error_type(&v), "db.locked", "{v}");
        assert_eq!(error(&v)["code"], -32000);
        // clear_validate_lock releases
        let v = b.rpc(&a, "clear_validate_lock", json!({"th": th_a})).await;
        assert_eq!(ok(&v), &json!({}));
        let v = b.rpc(&bob, "validate_commit", json!({"th": th_b})).await;
        assert!(v.get("result").is_some(), "{v}");
        // and alice can no longer commit without validating again
        let v = b.rpc(&a, "commit", json!({"th": th_a})).await;
        assert!(v.get("error").is_some(), "{v}");
    }

    #[tokio::test]
    async fn commit_flags_outside_j4() {
        // exigence: NSO-NB-JSONRPC-12
        let b = Bench::new();
        let c = b.connect("alice").await;
        for flag in ["async-commit-queue", "sync-commit-queue"] {
            let th = b.prepare(&c, "/ex:top/name", json!("file")).await;
            let v = b
                .rpc(&c, "commit", json!({"th": th, "flags": [flag]}))
                .await;
            assert_eq!(error_type(&v), "rpc.method.invalid_params", "{flag} : {v}");
            let e = b.core.state();
            assert!(e.applied_list.is_empty(), "{flag} : nothing is applied");
            assert_eq!(
                text_of(&e.running, "/ex:top/name").as_deref(),
                Some("alpha")
            );
        }
    }

    // ================================================================== Schema, actions, queries

    #[tokio::test]
    async fn get_schema() {
        // exigence: NSO-NB-JSONRPC-18
        let b = Bench::new();
        let c = b.connect("alice").await;
        let th = b.trans_read(&c).await;
        let v = b
            .rpc(
                &c,
                "get_schema",
                json!({"th": th, "path": "/ex:top/item", "levels": -1}),
            )
            .await;
        let r = ok(&v);
        assert!(r["meta"].is_object(), "{v}");
        let data = r["data"].as_array().expect("data is an array");
        assert!(!data.is_empty(), "{v}");
        let text = r.to_string();
        assert!(text.contains("mtu"), "the children of the node: {text}");
        assert!(text.contains("id"), "the key of the node: {text}");
        let v = b
            .rpc(
                &c,
                "get_schema",
                json!({"th": th, "namespace": "urn:nos:test:ex-jsonrpc"}),
            )
            .await;
        assert!(ok(&v).to_string().contains("top"), "{v}");
        let v = b.rpc(&c, "get_schema", json!({"th": th})).await;
        assert!(
            v.get("error").is_some(),
            "namespace or path is required: {v}"
        );
    }

    #[tokio::test]
    async fn run_action() {
        // exigence: NSO-NB-JSONRPC-18
        let b = Bench::new();
        let c = b.connect("alice").await;
        let th = b.trans_write(&c).await;
        let v = b
            .rpc(
                &c,
                "run_action",
                json!({"th": th, "path": "/ex:top/item{a}/ping", "params": {"count": 3}}),
            )
            .await;
        assert!(contains_result(&v, "pong"), "the output of the action: {v}");
        let e = b.core.state();
        assert_eq!(e.operations.len(), 1);
        let entry = &e.operations[0];
        assert_eq!(entry.direction, OperationDirection::Entry);
        assert!(
            entry.operation.to_string().contains("ping"),
            "{}",
            entry.operation
        );
        assert!(
            format!("{:?}", entry.nodes).contains('3'),
            "{:?}",
            entry.nodes
        );
    }

    #[tokio::test]
    async fn get_system_setting() {
        // exigence: NSO-NB-JSONRPC-17
        let b = Bench::new();
        let c = b.connect("alice").await;
        let v = b
            .rpc(
                &c,
                "get_system_setting",
                json!({"operation": "capabilities"}),
            )
            .await;
        let capabilities = &ok(&v)["capabilities"];
        let capabilities = if capabilities.is_object() {
            capabilities
        } else {
            ok(&v)
        };
        assert_eq!(capabilities["confirmed_commit"], true, "{v}");
        assert_eq!(capabilities["exclusive"], true, "{v}");
        assert!(capabilities["rollback"].is_boolean(), "{v}");
        let v = b
            .rpc(&c, "get_system_setting", json!({"operation": "models"}))
            .await;
        assert!(ok(&v).to_string().contains("\"ex\""), "{v}");
        let v = b
            .rpc(&c, "get_system_setting", json!({"operation": "user"}))
            .await;
        assert!(ok(&v).to_string().contains("alice"), "{v}");
        let v = b
            .rpc(&c, "get_system_setting", json!({"operation": "version"}))
            .await;
        assert!(ok(&v).to_string().len() > 4, "{v}");
        let everything = b
            .rpc(&c, "get_system_setting", json!({"operation": "all"}))
            .await;
        let r = ok(&everything);
        for key in ["user", "models", "version", "capabilities"] {
            assert!(r.get(key).is_some(), "key {key} of `all`: {everything}");
        }
        let default_value = b.rpc(&c, "get_system_setting", json!({})).await;
        assert!(
            ok(&default_value).get("capabilities").is_some(),
            "`all` by default: {default_value}"
        );
        let unknown = b
            .rpc(
                &c,
                "get_system_setting",
                json!({"operation": "n-importe-quoi"}),
            )
            .await;
        assert!(unknown.get("error").is_some(), "{unknown}");
    }

    /// The strings of a query result, flattened (one string per result or an array).
    fn chains_of_results(r: &Value) -> Vec<String> {
        let mut output = Vec::new();
        if let Some(list) = r["results"].as_array() {
            for e in list {
                match e {
                    Value::String(s) => output.push(s.clone()),
                    Value::Array(items) => {
                        output.extend(items.iter().filter_map(|i| i.as_str().map(str::to_owned)));
                    }
                    other => output.push(other.to_string()),
                }
            }
        }
        output
    }

    fn qh_of(v: &Value) -> u64 {
        let r = ok(v);
        match r["qh"].as_u64().or_else(|| r.as_u64()) {
            Some(q) => q,
            None => panic!("qh expected: {v}"),
        }
    }

    #[tokio::test]
    async fn query_shortcut_xpath() {
        // exigence: NSO-NB-JSONRPC-15
        let b = Bench::new();
        let c = b.connect("alice").await;
        let th = b.trans_read(&c).await;
        let v = b
            .rpc(
                &c,
                "query",
                json!({"th": th, "xpath_expr": "/ex:top/ex:item", "selection": ["id"]}),
            )
            .await;
        assert_eq!(
            chains_of_results(ok(&v)),
            vec!["b", "a", "e", "c", "d"],
            "{v}"
        );
        let v = b
            .rpc(
                &c,
                "query",
                json!({"th": th, "xpath_expr": "/ex:top/ex:item[mtu > 1000]", "selection": ["id"]}),
            )
            .await;
        assert_eq!(chains_of_results(ok(&v)), vec!["b", "a"], "{v}");
        let v = b
            .rpc(&c, "query", json!({"th": th, "xpath_expr": "/ex:top/ex:item[mtu > 100000]", "selection": ["id"]}))
            .await;
        assert!(chains_of_results(ok(&v)).is_empty(), "{v}");
        let v = b.rpc(&c, "query", json!({"th": th})).await;
        assert!(
            v.get("error").is_some(),
            "xpath_expr or path is required: {v}"
        );
    }

    #[tokio::test]
    async fn start_run_reset_stop_query() {
        // exigence: NSO-NB-JSONRPC-15
        let b = Bench::new();
        let c = b.connect("alice").await;
        let th = b.trans_read(&c).await;
        let v = b
            .rpc(&c, "start_query", json!({"th": th, "xpath_expr": "/ex:top/ex:item", "selection": ["id"], "chunk_size": 2}))
            .await;
        let qh = qh_of(&v);
        let mut consumed_all: Vec<Vec<String>> = Vec::new();
        for _ in 0..3 {
            let v = b.rpc(&c, "run_query", json!({"qh": qh})).await;
            consumed_all.push(chains_of_results(ok(&v)));
        }
        assert_eq!(
            consumed_all,
            vec![vec!["b", "a"], vec!["e", "c"], vec!["d"]]
        );
        let end = b.rpc(&c, "run_query", json!({"qh": qh})).await;
        assert!(
            chains_of_results(ok(&end)).is_empty(),
            "end of results: {end}"
        );
        // reset_query: the read starts again from the beginning
        let v = b.rpc(&c, "reset_query", json!({"qh": qh})).await;
        assert!(v.get("result").is_some(), "{v}");
        let v = b.rpc(&c, "run_query", json!({"qh": qh})).await;
        assert_eq!(chains_of_results(ok(&v)), vec!["b", "a"]);
        // stop_query: the query no longer exists
        let v = b.rpc(&c, "stop_query", json!({"qh": qh})).await;
        assert!(v.get("result").is_some(), "{v}");
        let v = b.rpc(&c, "run_query", json!({"qh": qh})).await;
        assert!(v.get("error").is_some(), "request closed: {v}");
    }

    #[tokio::test]
    async fn request_deleted_with_transaction() {
        // exigence: NSO-NB-JSONRPC-15
        let b = Bench::new();
        let c = b.connect("alice").await;
        let th = b.trans_read(&c).await;
        let v = b
            .rpc(&c, "start_query", json!({"th": th, "xpath_expr": "/ex:top/ex:item", "selection": ["id"], "chunk_size": 2}))
            .await;
        let qh = qh_of(&v);
        let v = b.rpc(&c, "run_query", json!({"qh": qh})).await;
        assert_eq!(chains_of_results(ok(&v)), vec!["b", "a"]);
        ok(&b.rpc(&c, "delete_trans", json!({"th": th})).await);
        let v = b.rpc(&c, "run_query", json!({"qh": qh})).await;
        assert!(
            v.get("error").is_some(),
            "the request disappeared with its transaction: {v}"
        );
    }

    // ------------------------------------------------------------------ trace

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);

    impl Write for Capture {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            if let Ok(mut v) = self.0.lock() {
                v.extend_from_slice(buffer);
            }
            Ok(buffer.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
        type Writer = Capture;

        fn make_writer(&'a self) -> Capture {
            self.clone()
        }
    }

    #[tokio::test]
    async fn trace_context_resumed() {
        // exigence: NSO-NB-JSONRPC-20, BRIEF-SIG-4
        let capture = Capture::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(capture.clone())
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_span_events(tracing_subscriber::fmt::format::FmtSpan::FULL)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        let trace_a = "4bf92f3577b34da6a3ce929d0e0e4736";
        let parent_a = format!("00-{trace_a}-00f067aa0ba902b7-01");
        let trace_b = "0af7651916cd43dd8448eb211c80319c";
        let parent_b = format!("00-{trace_b}-b7ad6b7169203331-01");
        let b = Bench::new();
        let c = b.connect("alice").await;
        // a valid traceparent on validate_commit is carried into the transaction trace
        let th = b.trans_write(&c).await;
        ok(&b.set_value(&c, th, "/ex:top/name", json!("trace")).await);
        let body =
            json!({"jsonrpc": "2.0", "id": 1, "method": "validate_commit", "params": {"th": th}});
        let in_header = vec![("traceparent".to_owned(), parent_a.clone())];
        let (_, v) = b.post_json(Some(&c), in_header, &body).await;
        assert!(v.get("result").is_some(), "{v}");
        ok(&b.rpc(&c, "commit", json!({"th": th})).await);
        let log = String::from_utf8_lossy(&capture.0.lock().map(|v| v.clone()).unwrap_or_default())
            .into_owned();
        assert!(
            log.contains(trace_a),
            "the trace-id of the header is reused: {log}"
        );
        // a traceparent in addition to the trace-id inherited from validate_commit: the request fails
        let th2 = b.trans_write(&c).await;
        ok(&b.set_value(&c, th2, "/ex:top/name", json!("trace2")).await);
        let body =
            json!({"jsonrpc": "2.0", "id": 2, "method": "validate_commit", "params": {"th": th2}});
        let (_, v) = b
            .post_json(Some(&c), vec![("traceparent".to_owned(), parent_a)], &body)
            .await;
        assert!(v.get("result").is_some(), "{v}");
        let body = json!({"jsonrpc": "2.0", "id": 3, "method": "get_trans_changes", "params": {"th": th2}});
        let (_, v) = b
            .post_json(Some(&c), vec![("traceparent".to_owned(), parent_b)], &body)
            .await;
        assert!(
            v.get("error").is_some(),
            "inherited trace-id and traceparent together: {v}"
        );
    }

    #[tokio::test]
    async fn methods_outside_j4_not_found() {
        // exigence: NSO-NB-JSONRPC-02
        let b = Bench::new();
        let c = b.connect("alice").await;
        let th = b.trans_write(&c).await;
        let calls = [
            ("comet", json!({"comet_id": "principal"})),
            (
                "subscribe_changes",
                json!({"comet_id": "principal", "path": "/ex:top"}),
            ),
            (
                "subscribe_cdboper",
                json!({"comet_id": "principal", "path": "/ex:top"}),
            ),
            (
                "get_case",
                json!({"th": th, "path": "/ex:top", "choice": "x"}),
            ),
            (
                "rename_list_entry",
                json!({"th": th, "from_path": "/ex:top/item{a}", "to_keys": ["q"]}),
            ),
        ];
        for (method, params) in calls {
            let v = b.rpc(&c, method, params).await;
            assert_eq!(error(&v)["code"], -32601, "{method} : {v}");
            assert_eq!(error_type(&v), "rpc.method.not_found", "{method}");
        }
        // a J4 method remains served
        assert!(RpcMethod::from_name("login").is_some());
    }

    // ================================================================== Robustness

    fn json_arbitrary() -> impl Strategy<Value = Value> {
        let leaf = proptest::prop_oneof![
            Just(Value::Null),
            any::<bool>().prop_map(Value::Bool),
            any::<i64>().prop_map(|n| json!(n)),
            any::<f64>().prop_map(|n| json!(n)),
            "[ -~]{0,12}".prop_map(Value::String),
        ];
        leaf.prop_recursive(5, 48, 5, |internal| {
            proptest::prop_oneof![
                prop::collection::vec(internal.clone(), 0..5).prop_map(Value::Array),
                prop::collection::hash_map("[a-z_]{1,8}", internal, 0..5)
                    .prop_map(|m| Value::Object(m.into_iter().collect())),
            ]
        })
    }

    fn crossed_request() -> impl Strategy<Value = Value> {
        let names: Vec<String> = RpcMethod::ALL_ITEMS
            .iter()
            .map(|m| m.name().to_owned())
            .collect();
        let method = proptest::prop_oneof![
            prop::sample::select(names).prop_map(Value::String),
            json_arbitrary(),
        ];
        let version = proptest::prop_oneof![Just(json!("2.0")), json_arbitrary()];
        (version, json_arbitrary(), method, json_arbitrary())
            .prop_map(|(v, id, m, p)| json!({"jsonrpc": v, "id": id, "method": m, "params": p}))
    }

    fn random_body() -> impl Strategy<Value = Vec<u8>> {
        proptest::prop_oneof![
            json_arbitrary().prop_map(|v| v.to_string().into_bytes()),
            crossed_request().prop_map(|v| v.to_string().into_bytes()),
            prop::collection::vec(crossed_request(), 0..4)
                .prop_map(|v| Value::Array(v).to_string().into_bytes()),
            prop::collection::vec(any::<u8>(), 0..96),
            (1usize..4000).prop_map(|n| format!("{}{}", "[".repeat(n), "]".repeat(n)).into_bytes()),
        ]
    }

    /// A well-formed JSON-RPC response: an object with `jsonrpc`, and `result` or `error` (only one).
    fn response_well_formed(v: &Value) -> bool {
        match v {
            Value::Object(o) => {
                o.get("jsonrpc") == Some(&json!("2.0"))
                    && (o.contains_key("result") != o.contains_key("error"))
            }
            Value::Array(list) => list.iter().all(response_well_formed),
            _ => false,
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 32, failure_persistence: None, ..ProptestConfig::default() })]

        #[test]
        fn corps_aleatoires_sans_panique(body in random_body()) {
            // exigence: BRIEF-TEST-7
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("test runtime");
            let (status, rendered) = runtime.block_on(async {
                let b = Bench::new();
                let c = b.connect("alice").await;
                let r = b.request("POST", "/jsonrpc", Bench::in_headers(Some(&c)), body.clone());
                let response = b.send(&r).await;
                (response.status, response.body)
            });
            prop_assert!(status < 500, "status {}", status);
            let json: Result<Value, _> = serde_json::from_slice(&rendered);
            prop_assert!(json.is_ok(), "the reply is not JSON");
            let json = json.unwrap_or(Value::Null);
            prop_assert!(response_well_formed(&json), "malformed reply: {}", json);
        }
    }

    #[tokio::test]
    async fn batch_100000_requests_bounded() {
        // exigence: BRIEF-TEST-7
        let b = Bench::new();
        let c = b.connect("alice").await;
        let item = r#"{"jsonrpc":"2.0","id":1,"method":"get_trans"}"#;
        let mut body = String::with_capacity(100_000 * (item.len() + 1) + 2);
        body.push('[');
        for i in 0..100_000 {
            if i > 0 {
                body.push(',');
            }
            body.push_str(item);
        }
        body.push(']');
        let r = b.request(
            "POST",
            "/jsonrpc",
            Bench::in_headers(Some(&c)),
            body.into_bytes(),
        );
        let response = b.send(&r).await;
        assert!(response.status < 500, "status {}", response.status);
        assert!(
            response.body.len() < 64 * 1024,
            "the reply stays bounded: {} bytes",
            response.body.len()
        );
        let json: Value = serde_json::from_slice(&response.body).expect("JSON reply");
        assert!(json.is_object(), "a refusal, not 100,000 replies");
        let type_ = error_type(&json);
        assert!(
            type_ == "rpc.request.too_big" || type_ == "rpc.request.invalid",
            "type {type_}"
        );
        // the session is not consumed by 100,000 requests
        let v = b.rpc(&c, "get_trans", Value::Null).await;
        assert!(v.get("result").is_some(), "{v}");
    }

    struct BearerTestAuth {
        expected_jwt: String,
        username: String,
        groups: Vec<String>,
    }

    impl Authenticator for BearerTestAuth {
        fn verify_password(
            &self,
            _name: &str,
            _password: &str,
            _address: IpAddr,
            _listener: Listener,
        ) -> Result<Identity, NorthError> {
            Err(NorthError::Authentication {
                reason: "password disabled".to_owned(),
            })
        }

        fn verify_public_key(
            &self,
            _name: &str,
            _openssh_key: &str,
            _address: IpAddr,
            _listener: Listener,
        ) -> Result<Identity, NorthError> {
            Err(NorthError::Authentication {
                reason: "pubkey disabled".to_owned(),
            })
        }

        fn identity_from_certificate(
            &self,
            _der: &[u8],
            _address: IpAddr,
            _listener: Listener,
        ) -> Result<Identity, NorthError> {
            Err(NorthError::Authentication {
                reason: "cert disabled".to_owned(),
            })
        }

        fn verify_bearer(
            &self,
            token: &str,
            address: IpAddr,
            listener: Listener,
        ) -> Result<Identity, NorthError> {
            if token == self.expected_jwt {
                Ok(
                    Identity::new_value(&self.username, Method::Bearer, address, listener)
                        .with_external_groups(self.groups.clone()),
                )
            } else {
                Err(NorthError::Authentication {
                    reason: "invalid bearer token".to_owned(),
                })
            }
        }

        fn supports_bearer(&self) -> bool {
            true
        }
    }

    fn make_synthetic_jwt(exp_unix: u64) -> String {
        let hdr = nos_north::aaa::base64url_encode(br#"{"alg":"EdDSA","typ":"JWT"}"#);
        let pay = nos_north::aaa::base64url_encode(
            serde_json::to_vec(&json!({"sub":"sso_ops","exp":exp_unix}))
                .expect("json")
                .as_slice(),
        );
        format!("{hdr}.{pay}.c2lnbmF0dXJl")
    }

    #[tokio::test]
    async fn jsonrpc_supports_bearer_on_login_and_cookieless_transactions_bounded_by_jwt_exp() {
        let now_sec = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("now")
            .as_secs();
        let valid_jwt = make_synthetic_jwt(now_sec + 120);

        let core = Arc::new(FakeCore::new());
        let auth: Arc<dyn Authenticator> = Arc::new(BearerTestAuth {
            expected_jwt: valid_jwt.clone(),
            username: "sso_ops".to_owned(),
            groups: vec!["ing-reseau".to_owned()],
        });
        let ctx = ListenersContext::new(
            Arc::clone(&core) as Arc<dyn Core>,
            auth,
            ListenerLimits::default(),
        );
        let state = JsonRpcState::new();

        let send_bearer = |jwt: &str, body: Value| {
            let req = HttpRequest {
                method: "POST".to_owned(),
                path: "/jsonrpc".to_owned(),
                in_headers: vec![
                    ("Content-Type".to_owned(), "application/json".to_owned()),
                    ("Authorization".to_owned(), format!("Bearer {jwt}")),
                ],
                body: serde_json::to_vec(&body).expect("json"),
                address: IpAddr::from(ADDRESS),
            };
            let ctx_ref = &ctx;
            let state_ref = &state;
            async move {
                let resp = process(ctx_ref, state_ref, &req).await;
                let parsed: Value = serde_json::from_slice(&resp.body).expect("json body");
                (resp, parsed)
            }
        };

        // 1. Cookie-less `new_trans` -> `set_value` -> `validate_commit` -> `commit` bound to `SHA-256(salt || jwt)`
        let (r_open, v_open) = send_bearer(
            &valid_jwt,
            json!({"jsonrpc":"2.0","id":1,"method":"new_trans","params":{"db":"running","mode":"read_write"}}),
        )
        .await;
        assert!(
            !r_open
                .in_headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("set-cookie")),
            "cookie-less Bearer call must not emit Set-Cookie"
        );
        let th = v_open["result"]["th"].as_u64().expect("th");

        let (_, v_set) = send_bearer(
            &valid_jwt,
            json!({"jsonrpc":"2.0","id":2,"method":"set_value","params":{"th":th,"path":"/ex:top/name","value":"bearer-committed"}}),
        )
        .await;
        assert!(v_set.get("result").is_some(), "{v_set}");

        let (_, v_val) = send_bearer(
            &valid_jwt,
            json!({"jsonrpc":"2.0","id":3,"method":"validate_commit","params":{"th":th}}),
        )
        .await;
        assert_eq!(v_val["result"]["valid"], json!(true), "{v_val}");

        let (_, v_commit) = send_bearer(
            &valid_jwt,
            json!({"jsonrpc":"2.0","id":4,"method":"commit","params":{"th":th}}),
        )
        .await;
        assert!(v_commit.get("result").is_some(), "{v_commit}");
        assert_eq!(
            core.running_text("/ex:top/name").as_deref(),
            Some("bearer-committed")
        );

        // Spoofing an internal `bearer:...` key via `Cookie` header must be rejected!
        let spoof_req = HttpRequest {
            method: "POST".to_owned(),
            path: "/jsonrpc".to_owned(),
            in_headers: vec![
                ("Content-Type".to_owned(), "application/json".to_owned()),
                (
                    "Cookie".to_owned(),
                    "sessionid=bearer:0123456789abcdef".to_owned(),
                ),
            ],
            body: serde_json::to_vec(&json!({"jsonrpc":"2.0","id":9,"method":"get_trans"}))
                .expect("json"),
            address: IpAddr::from(ADDRESS),
        };
        let spoof_resp = process(&ctx, &state, &spoof_req).await;
        let spoof_json: Value = serde_json::from_slice(&spoof_resp.body).expect("json");
        assert_eq!(error_type(&spoof_json), "session.invalid_sessionid");

        // `logout` over Bearer closes the derived session cleanly without Set-Cookie.
        let (r_out, v_out) = send_bearer(
            &valid_jwt,
            json!({"jsonrpc":"2.0","id":5,"method":"logout"}),
        )
        .await;
        assert!(v_out.get("result").is_some(), "{v_out}");
        assert!(
            !r_out
                .in_headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
        );

        // 2. `login` with `Authorization: Bearer <jwt>` issues a `sessionid` cookie capped at `jwt.exp`!
        let short_now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock")
            .as_secs();
        let short_jwt = make_synthetic_jwt(short_now + 2);
        let short_ctx = ListenersContext::new(
            Arc::clone(&core) as Arc<dyn Core>,
            Arc::new(BearerTestAuth {
                expected_jwt: short_jwt.clone(),
                username: "sso_short".to_owned(),
                groups: vec!["noc-n1".to_owned()],
            }),
            ListenerLimits::default(),
        );
        let short_state = JsonRpcState::new();
        let login_req = HttpRequest {
            method: "POST".to_owned(),
            path: "/jsonrpc".to_owned(),
            in_headers: vec![
                ("Content-Type".to_owned(), "application/json".to_owned()),
                ("Authorization".to_owned(), format!("Bearer {short_jwt}")),
            ],
            body: serde_json::to_vec(
                &json!({"jsonrpc":"2.0","id":10,"method":"login","params":{}}),
            )
            .expect("json"),
            address: IpAddr::from(ADDRESS),
        };
        let login_resp = process(&short_ctx, &short_state, &login_req).await;
        let set_cookie = login_resp
            .in_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
            .map(|(_, v)| v.clone())
            .expect("Bearer login must return Set-Cookie");
        let cookie_val = set_cookie
            .split(';')
            .next()
            .and_then(|kv| kv.strip_prefix("sessionid="))
            .expect("sessionid")
            .to_owned();

        // Wait past `jwt.exp` (short_now + 2) -> cookie session must expire automatically!
        tokio::time::sleep(Duration::from_millis(2200)).await;
        let after_exp_req = HttpRequest {
            method: "POST".to_owned(),
            path: "/jsonrpc".to_owned(),
            in_headers: Bench::in_headers(Some(&cookie_val)),
            body: serde_json::to_vec(&json!({"jsonrpc":"2.0","id":11,"method":"get_trans"}))
                .expect("json"),
            address: IpAddr::from(ADDRESS),
        };
        let after_exp_resp = process(&short_ctx, &short_state, &after_exp_req).await;
        let after_exp_json: Value = serde_json::from_slice(&after_exp_resp.body).expect("json");
        assert_eq!(
            error_type(&after_exp_json),
            "session.invalid_sessionid",
            "Bearer-issued JSON-RPC cookie must expire at jwt.exp"
        );
    }
}
