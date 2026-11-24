//! Locked acceptance tests (WP416T): NETCONF server of `nos-north`, J4: operations, filters,
//! datastores, locks, `candidate`, confirmed commit, `with-defaults`, monitoring (RFC 6022).
//!
//! Written against the WP402 CONTRACT (§2 facade `Core`, §4 NETCONF server) and the WP416T spec, without reading
//! any implementation. Most cases call `OperationsNetconf::process_rpc` with an XML `<rpc>` and
//! read the XML response; the cases that depend on the closing of a session (locks, `kill-session`,
//! confirmed commit) go through the SSH server (`start_ssh_server`) and the `nos-testkit` client.
//!
//! # Testbed
//!
//! - The test core (`TestCore`) implements `Core` in memory: `running` and `candidate` (the server
//!   tree and a copy of two devices `sim1` and `sim2`), state data, locks, confirmed commit with
//!   a **simulated clock** (`advance`), refusal of a device (`refuse_device`). The validation is
//!   that of `nos-data` (`must`, ranges) and the plan is that of `nos_txn::plan::compute_plan`.
//! - The devices are in-memory copies inside the test core: the NETCONF listener never talks to
//!   a device (it is the core that does), so the simulator of `nos-testkit` would add nothing here;
//!   the test core records what `apply_plan` receives (message, payload, fingerprint).
//! - A `Edition` is applied by the core with the default operation `merge` (contract of
//!   `ModificationTarget::Edition`): `default-operation` `none` or `replace` is therefore the responsibility of the
//!   listener (per `ModificationTarget::Wanted`).
//!
//! # Interpretation choices (detail in `agentwork/reports/wp416t.md`)
//!
//! - W-08: the WP402 contract refuses `stop-on-error` and `continue-on-error` (`operation-not-supported`),
//!   the WP416T spec says "always all or nothing": the test accepts both answers, and requires in all
//!   cases an error and no change when one of the two devices refuses.
//! - L-02 and P-05: the test core refuses with `in-use` (spec); the test accepts `in-use` or `lock-denied`
//!   (the contract writes `lock-denied`).
//! - V-01: the contract's list of capabilities (12 entries) does not have the module URI of
//!   `ietf-netconf-with-defaults`: the module is checked by `get` of `/netconf-state/schemas` and by
//!   `get-schema`.
//! - Y-05: the rollback "at startup" is a matter for the core; the test checks the stop of the SSH
//!   server (sessions closed, commit without `persist` cancelled) and that the commit with `persist` survives the stop.
//! - G-07: a YANG data node has no XML attribute: a filter that requires an attribute selects nothing.

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::future::ready;
    use std::net::IpAddr;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
    use std::time::Duration;

    use nos_connect::profile::EffectiveSettings;
    use nos_data::defaults::DefaultMode;
    use nos_data::errors::{DataError, ValidationError, ValidationKind, ValidationReport};
    use nos_data::merge::{DefaultOperation, Deletion, apply_edition};
    use nos_data::path::{DataPath, Predicate};
    use nos_data::tree::{DataTree, IdDatastore};
    use nos_data::validation::{OptionsValidationComplete, Scope, validate_complete};
    use nos_north::errors::{ErrorLabel, ErrorType, NorthError};
    use nos_north::netconf_server::operations::{
        OperationsNetconf, capabilities_announced, error_response, parse_rpc,
    };
    use nos_north::netconf_server::session::{
        ConfigSsh, HostKey, InfoSession, RpcProcessing, SshAlgorithms, SshServer, Subsystem,
        start_ssh_server,
    };
    use nos_north::tls::{
        AccessAction, Authenticator, ConfirmedNorthbound, Core, Datastore, FutureCore, Identity,
        Listener, ListenerLimits, ListenersContext, Method, NorthCommitOptions,
        NorthConfirmationState, NorthPlan, NorthboundCommitResult, NorthboundLock,
        NorthboundModification, NorthboundTarget, ReadVersion,
    };
    use nos_store::engine::{CommitNumber, ConfigStored, DeviceId, Timestamp};
    use nos_store::history_log::CommitSummary;
    use nos_testkit::client_netconf::{
        ClientError, ClientNetconf, ConnectionParameters, HostKeyPolicy, Secret, SessionNetconf,
    };
    use nos_testkit::sim_netconf::VersionBase;
    use nos_txn::errors::TxnError;
    use nos_txn::plan::{ModificationTarget, Plan, PlanFingerprint, compute_plan};
    use nos_txn::tracked::IdTransaction;
    use nos_yang::context::{ContextBuilder, FormatSource, YangContext};
    use proptest::collection::vec as vec_de;
    use proptest::prelude::{ProptestConfig, Strategy, prop_assert, prop_assert_eq, proptest};
    use proptest::sample::select;
    use russh::keys::PrivateKey;
    use russh::keys::ssh_key::LineEnding;
    use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};

    // ------------------------------------------------------------------ constantes

    const NS_BASE: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";
    const NS_YANG: &str = "urn:ietf:params:xml:ns:yang:1";
    const NS_WD: &str = "urn:ietf:params:xml:ns:netconf:default:1.0";
    const NS_WD_MODULE: &str = "urn:ietf:params:xml:ns:yang:ietf-netconf-with-defaults";
    const NS_MONITORING: &str = "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring";
    const NS_EXAMPLE: &str = "urn:nos:ex416";
    const NS_NCS: &str = "urn:nos:ncs416";
    const NS_DEVICE: &str = "urn:nos:eq416";

    const PASSWORD: &str = "mdp-test-wp416t";
    const URI_WITH_DEFAULTS: &str = "urn:ietf:params:netconf:capability:with-defaults:1.0?basic-mode=explicit&also-supported=report-all,trim,report-all-tagged";

    // ------------------------------------------------------------------ example YANG models (written by the project)

    /// "Server" module: container, leaf with `default` and with a range, leaf-list `ordered-by user`, list,
    /// `must` with `error-app-tag`, `config false` nodes.
    const EXAMPLE_YANG: &str = r#"module ex {
  yang-version 1.1;
  namespace "urn:nos:ex416";
  prefix ex;
  revision 2025-01-10;
  container top {
    leaf nom { type string; }
    leaf niveau {
      type uint8 { range "1..10"; }
      default 5;
    }
    leaf-list tags {
      type string;
      ordered-by user;
    }
    leaf a { type uint8; }
    leaf b {
      type uint8;
      must "not(../a) or . >= ../a" {
        error-message "b must be greater than or equal to a";
        error-app-tag "b-trop-petit";
      }
    }
    list item {
      key "name";
      leaf name { type string; }
      leaf mtu { type uint16; }
      leaf desc { type string; }
    }
    container groupe {
      list membre {
        key "id";
        leaf id { type string; }
        leaf val { type string; }
      }
    }
    container etat {
      config false;
      leaf compteur { type uint32; }
      leaf mode {
        type string;
        default "auto";
      }
    }
  }
}
"#;

    /// Mini `ncs` model: the devices are mounted under `devices/device/config`.
    const NCS_YANG: &str = r#"module ncs {
  yang-version 1.1;
  namespace "urn:nos:ncs416";
  prefix ncs;
  revision 2025-01-10;
  container devices {
    list device {
      key "name";
      leaf name { type string; }
      container config;
    }
  }
}
"#;

    /// Schema of a device.
    const DEVICE_YANG: &str = r#"module eq {
  yang-version 1.1;
  namespace "urn:nos:eq416";
  prefix eq;
  revision 2025-01-10;
  container interfaces {
    list interface {
      key "name";
      leaf name { type string; }
      leaf mtu {
        type uint16 { range "68..9000"; }
      }
      leaf description { type string; }
    }
  }
}
"#;

    struct Schemas {
        server: Arc<YangContext>,
        device: Arc<YangContext>,
    }

    fn schemas() -> &'static Schemas {
        static SCHEMAS: OnceLock<Schemas> = OnceLock::new();
        SCHEMAS.get_or_init(|| {
            let server = ContextBuilder::new()
                .add_module_text(EXAMPLE_YANG, FormatSource::Yang)
                .and_then(|c| c.add_module_text(NCS_YANG, FormatSource::Yang))
                .and_then(ContextBuilder::compile)
                .unwrap_or_else(|e| panic!("server schema : {e:?}"));
            let device = ContextBuilder::new()
                .add_module_text(DEVICE_YANG, FormatSource::Yang)
                .and_then(ContextBuilder::compile)
                .unwrap_or_else(|e| panic!("device schema : {e:?}"));
            Schemas {
                server: Arc::new(server),
                device: Arc::new(device),
            }
        })
    }

    // ------------------------------------------------------------------ helpers: data trees

    fn cur_path(text: &str) -> DataPath {
        DataPath::parse(text).unwrap_or_else(|e| panic!("path '{text}' : {e:?}"))
    }

    fn set(tree: &mut DataTree, path: &str, value: &str) {
        tree.define_text(&cur_path(path), value)
            .unwrap_or_else(|e| panic!("set {path} = {value} : {e:?}"));
    }

    fn create_node(tree: &mut DataTree, path: &str) {
        tree.create(&cur_path(path))
            .unwrap_or_else(|e| panic!("create {path} : {e:?}"));
    }

    fn text_of(tree: &DataTree, path: &str) -> Option<String> {
        tree.obtain(&cur_path(path))
            .and_then(|v| v.value().map(|x| x.canonical_form()))
    }

    /// Values of the children named `name` under `parent` (list of leaves), in tree order.
    fn child_values(tree: &DataTree, parent: &str, name: &str) -> Vec<String> {
        tree.obtain(&cur_path(parent)).map_or_else(Vec::new, |p| {
            p.children()
                .into_iter()
                .filter(|e| e.name() == name)
                .filter_map(|e| e.value().map(|v| v.canonical_form()))
                .collect()
        })
    }

    /// Values of the key leaf `key` of the entries `list` under `parent`, in order.
    fn entry_keys(tree: &DataTree, parent: &str, list: &str, key: &str) -> Vec<String> {
        tree.obtain(&cur_path(parent)).map_or_else(Vec::new, |p| {
            p.children()
                .into_iter()
                .filter(|e| e.name() == list)
                .filter_map(|e| {
                    e.children()
                        .into_iter()
                        .find(|c| c.name() == key)
                        .and_then(|c| c.value().map(|v| v.canonical_form()))
                })
                .collect()
        })
    }

    /// Initial content of the `running` of the server.
    fn populate_server(a: &mut DataTree) {
        set(a, "/ex:top/nom", "coeur");
        create_node(a, "/ex:top/tags[.='rouge']");
        create_node(a, "/ex:top/tags[.='vert']");
        set(a, "/ex:top/a", "1");
        set(a, "/ex:top/b", "2");
        set(a, "/ex:top/item[name='eth0']/mtu", "1500");
        set(a, "/ex:top/item[name='eth0']/desc", "uplink");
        set(a, "/ex:top/item[name='eth1']/mtu", "9000");
        set(a, "/ex:top/item[name='eth1']/desc", "peer");
        set(a, "/ex:top/item[name='eth2']/mtu", "1500");
        set(a, "/ex:top/item[name='eth2']/desc", "autre");
        set(a, "/ex:top/groupe/membre[id='m1']/val", "v1");
        set(a, "/ex:top/groupe/membre[id='m2']/val", "v2");
        create_node(a, "/ncs:devices/device[name='sim1']");
        create_node(a, "/ncs:devices/device[name='sim2']");
    }

    fn populate_state(a: &mut DataTree) {
        set(a, "/ex:top/etat/compteur", "42");
        set(a, "/ex:top/etat/mode", "auto");
    }

    fn populate_device(a: &mut DataTree) {
        set(a, "/eq:interfaces/interface[name='eth0']/mtu", "1500");
    }

    // ------------------------------------------------------------------ the test core

    type Res<T> = Result<T, NorthError>;

    fn usage<T>(message: &str) -> Res<T> {
        Err(NorthError::Usage {
            message: message.to_owned(),
        })
    }

    fn device_id(name: &str) -> DeviceId {
        DeviceId::new(name).unwrap_or_else(|e| panic!("device {name} : {e:?}"))
    }

    fn test_settings() -> EffectiveSettings {
        EffectiveSettings {
            target: IdDatastore::Running,
            acquire_lock: false,
            validate: false,
            deletion: Deletion::Delete,
            default_operation: DefaultOperation::Merge,
            defaults_mode: DefaultMode::Explicit,
            read_filters: Vec::new(),
            strict_read_schema: false,
        }
    }

    fn protocol(
        error_type: ErrorType,
        label: ErrorLabel,
        message: &str,
        app_tag: Option<&str>,
        info: Vec<(String, String)>,
    ) -> NorthError {
        NorthError::Protocol {
            error_type,
            label,
            path: None,
            message: message.to_owned(),
            app_tag: app_tag.map(str::to_owned),
            info,
        }
    }

    fn in_progress_by(session: u32) -> Vec<(String, String)> {
        vec![("session-id".to_owned(), session.to_string())]
    }

    /// The configuration of a datastore: server tree and copy of each device.
    #[derive(Clone)]
    struct Set {
        server: DataTree,
        devices: BTreeMap<DeviceId, DataTree>,
    }

    /// A pending confirmed commit.
    struct Confirmation {
        persist: Option<String>,
        deadline: u64,
        session: Option<u32>,
        user: String,
        prior: Set,
    }

    /// A plan prepared by the listener (what `apply_plan` must find again).
    struct Prepare {
        fingerprint: PlanFingerprint,
        desired: Set,
        from_candidate: bool,
    }

    /// An applied commit (what `apply_plan` received).
    #[derive(Clone)]
    struct Applied {
        message: String,
        devices: Vec<DeviceId>,
        load: Vec<u8>,
        confirmed: Option<ConfirmedNorthbound>,
        fingerprint: PlanFingerprint,
        transaction: IdTransaction,
    }

    struct CoreState {
        running: Set,
        candidate: Set,
        version_running: u64,
        base_candidate: u64,
        /// Session that modified `candidate` since the last sync.
        candidate_modified_by: Option<u32>,
        state: DataTree,
        locks: BTreeMap<&'static str, NorthboundLock>,
        confirmation: Option<Confirmation>,
        now: u64,
        refused_items: BTreeSet<DeviceId>,
        transaction_in_progress: bool,
        last: Option<Prepare>,
        calls: Vec<String>,
        applied_list: Vec<Applied>,
        returns: usize,
    }

    struct TestCore {
        schema_server: Arc<YangContext>,
        state: Mutex<CoreState>,
    }

    /// Extract of the `path` of `tree` (ancestors included). `None`: the node does not exist.
    fn extract_path(tree: &DataTree, path: &DataPath) -> Option<DataTree> {
        if path.is_root() {
            return Some(tree.clone());
        }
        let direct = tree.extract(std::slice::from_ref(path));
        if !direct.is_empty() {
            return Some(direct);
        }
        let last = path.last_step()?;
        if last.predicate != Predicate::NoneValue {
            return None;
        }
        let parent = path.parent()?;
        let extracted = if parent.is_root() {
            tree.clone()
        } else {
            tree.extract(std::slice::from_ref(&parent))
        };
        let has_entries = if parent.is_root() {
            extracted.roots().iter().any(|v| v.name() == last.name)
        } else {
            extracted
                .obtain(&parent)
                .is_some_and(|v| v.children().iter().any(|e| e.name() == last.name))
        };
        has_entries.then_some(extracted)
    }

    /// Full validation (`must`, ranges); `All` because `full_form` adds the defaults
    /// `config false` of the tree.
    fn options_validation() -> OptionsValidationComplete {
        OptionsValidationComplete {
            scope: Scope::All,
            ..OptionsValidationComplete::default()
        }
    }

    fn validate_tree(tree: &DataTree) -> Res<()> {
        validate_complete(tree, &options_validation())
            .map_err(|r| NorthError::Data(Box::new(DataError::Validation(r))))
    }

    fn validate_set(set: &Set) -> Res<()> {
        validate_tree(&set.server)?;
        for tree in set.devices.values() {
            validate_tree(tree)?;
        }
        Ok(())
    }

    /// Applies changes to a set (without validating).
    fn apply_modifications(set: &mut Set, modifications: Vec<NorthboundModification>) -> Res<()> {
        for m in modifications {
            let tree = match &m.device {
                None => &mut set.server,
                Some(id) => match set.devices.get_mut(id) {
                    Some(a) => a,
                    None => {
                        return Err(NorthError::Transaction(Box::new(TxnError::UnknownDevice {
                            device: id.clone(),
                        })));
                    }
                },
            };
            match m.target {
                ModificationTarget::Wanted(desired) => *tree = desired,
                ModificationTarget::Edition(edition) => {
                    apply_edition(tree, &edition, DefaultOperation::Merge)
                        .map_err(|e| NorthError::Data(Box::new(e)))?;
                }
            }
        }
        Ok(())
    }

    fn compute(id: &DeviceId, base: &DataTree, desired: &DataTree, version: u64) -> Res<Plan> {
        let stored = ConfigStored {
            fingerprint_schema: base.fingerprint_schema(),
            tree: base.clone(),
            version: CommitNumber(version),
        };
        compute_plan(id, &stored, desired, &test_settings())
            .map_err(|e| NorthError::Transaction(Box::new(e)))
    }

    /// Writes are refused if an **other** session holds the lock of `running` (and of
    /// `candidate` if `candidate_also`).
    fn verify_write(state: &CoreState, identity: &Identity, candidate_also: bool) -> Res<()> {
        let mut names = vec!["running"];
        if candidate_also {
            names.push("candidate");
        }
        for name in names {
            if let Some(v) = state.locks.get(name)
                && identity.session != Some(v.session)
            {
                return Err(protocol(
                    ErrorType::Protocol,
                    ErrorLabel::InUse,
                    "the datastore is locked by another session",
                    None,
                    in_progress_by(v.session),
                ));
            }
        }
        Ok(())
    }

    fn rollback(state: &mut CoreState) {
        if let Some(c) = state.confirmation.take() {
            state.running = c.prior;
            state.version_running += 1;
            state.returns += 1;
            if state.candidate_modified_by.is_none() {
                state.candidate = state.running.clone();
                state.base_candidate = state.version_running;
            }
        }
    }

    impl TestCore {
        fn new() -> TestCore {
            let s = schemas();
            let mut server = DataTree::new(Arc::clone(&s.server));
            populate_server(&mut server);
            let mut devices = BTreeMap::new();
            for name in ["sim1", "sim2"] {
                let mut copy = DataTree::new(Arc::clone(&s.device));
                populate_device(&mut copy);
                devices.insert(device_id(name), copy);
            }
            let set = Set { server, devices };
            let mut data_state = DataTree::new(Arc::clone(&s.server));
            populate_state(&mut data_state);
            TestCore {
                schema_server: Arc::clone(&s.server),
                state: Mutex::new(CoreState {
                    running: set.clone(),
                    candidate: set,
                    version_running: 1,
                    base_candidate: 1,
                    candidate_modified_by: None,
                    state: data_state,
                    locks: BTreeMap::new(),
                    confirmation: None,
                    now: 0,
                    refused_items: BTreeSet::new(),
                    transaction_in_progress: false,
                    last: None,
                    calls: Vec::new(),
                    applied_list: Vec::new(),
                    returns: 0,
                }),
            }
        }

        fn acquire_lock(&self) -> MutexGuard<'_, CoreState> {
            self.state.lock().unwrap_or_else(|e| e.into_inner())
        }

        // ---- what the tests inspect or provoke, outside the trait

        fn running_server(&self) -> DataTree {
            self.acquire_lock().running.server.clone()
        }

        fn candidate_server(&self) -> DataTree {
            self.acquire_lock().candidate.server.clone()
        }

        fn value_running(&self, path: &str) -> Option<String> {
            text_of(&self.acquire_lock().running.server, path)
        }

        fn value_candidate(&self, path: &str) -> Option<String> {
            text_of(&self.acquire_lock().candidate.server, path)
        }

        fn mtu_device(&self, name: &str) -> Option<String> {
            let state = self.acquire_lock();
            state
                .running
                .devices
                .get(&device_id(name))
                .and_then(|a| text_of(a, "/eq:interfaces/interface[name='eth0']/mtu"))
        }

        fn call_count(&self, name: &str) -> usize {
            self.acquire_lock()
                .calls
                .iter()
                .filter(|a| a.as_str() == name)
                .count()
        }

        fn applied_list(&self) -> Vec<Applied> {
            self.acquire_lock().applied_list.clone()
        }

        fn returns(&self) -> usize {
            self.acquire_lock().returns
        }

        fn lock(&self, datastore: Datastore) -> Option<NorthboundLock> {
            self.acquire_lock().locks.get(datastore.name()).cloned()
        }

        fn confirmation_pending(&self) -> bool {
            self.acquire_lock().confirmation.is_some()
        }

        /// A client wrote `value` in `running` (outside NETCONF): one more commit.
        fn set_running(&self, path: &str, value: &str) {
            let mut state = self.acquire_lock();
            set(&mut state.running.server, path, value);
            state.version_running += 1;
            if state.candidate_modified_by.is_none() {
                state.candidate = state.running.clone();
                state.base_candidate = state.version_running;
            }
        }

        /// Time passes by `seconds`: an expired confirmed commit is cancelled.
        fn advance(&self, seconds: u64) {
            let mut state = self.acquire_lock();
            state.now += seconds;
            let now = state.now;
            if state
                .confirmation
                .as_ref()
                .is_some_and(|c| c.deadline <= now)
            {
                rollback(&mut state);
            }
        }

        /// Restart of the server (the core resumes its storage): an unconfirmed confirmed commit is
        /// cancelled at startup (RFC 6241 §8.4.1).
        fn restart_server(&self) {
            let mut state = self.acquire_lock();
            state.locks.clear();
            rollback(&mut state);
        }

        fn refuse_device(&self, name: &str) {
            self.acquire_lock().refused_items.insert(device_id(name));
        }

        fn simulate_transaction_in_progress(&self, in_progress: bool) {
            self.acquire_lock().transaction_in_progress = in_progress;
        }

        // ---- write

        fn prepare_set(
            state: &mut CoreState,
            desired: Set,
            from_candidate: bool,
        ) -> Res<NorthPlan> {
            validate_set(&desired)?;
            let version = state.version_running;
            let mut plans: Vec<(Option<DeviceId>, Plan)> = Vec::new();
            plans.push((
                None,
                compute(
                    &device_id("serveur"),
                    &state.running.server,
                    &desired.server,
                    version,
                )?,
            ));
            for (id, tree) in &desired.devices {
                let Some(base) = state.running.devices.get(id) else {
                    return Err(NorthError::Transaction(Box::new(TxnError::UnknownDevice {
                        device: id.clone(),
                    })));
                };
                plans.push((Some(id.clone()), compute(id, base, tree, version)?));
            }
            let empty = plans.iter().all(|(_, p)| p.is_empty());
            let devices: Vec<DeviceId> = plans
                .iter()
                .filter(|(id, p)| id.is_some() && !p.is_empty())
                .filter_map(|(id, _)| id.clone())
                .collect();
            let chosen = plans.iter().position(|(_, p)| !p.is_empty()).unwrap_or(0);
            let (_, plan) = plans.swap_remove(chosen);
            let fingerprint = plan.fingerprint;
            state.last = Some(Prepare {
                fingerprint,
                desired,
                from_candidate,
            });
            Ok(NorthPlan {
                plan,
                fingerprint,
                devices,
                empty,
            })
        }

        fn prepare(
            &self,
            identity: &Identity,
            modifications: Vec<NorthboundModification>,
        ) -> Res<NorthPlan> {
            let mut state = self.acquire_lock();
            state.calls.push("prepare_plan".to_owned());
            verify_write(&state, identity, false)?;
            let mut desired = state.running.clone();
            apply_modifications(&mut desired, modifications)?;
            Self::prepare_set(&mut state, desired, false)
        }

        fn prepare_candidate_state(&self, identity: &Identity) -> Res<NorthPlan> {
            let mut state = self.acquire_lock();
            state.calls.push("preparer_plan_candidate".to_owned());
            verify_write(&state, identity, true)?;
            if state.base_candidate != state.version_running {
                return Err(protocol(
                    ErrorType::Application,
                    ErrorLabel::OperationFailed,
                    "running changed since the candidate sync",
                    Some("candidate-perime"),
                    Vec::new(),
                ));
            }
            let desired = state.candidate.clone();
            Self::prepare_set(&mut state, desired, true)
        }

        fn apply(
            &self,
            identity: &Identity,
            plan: &NorthPlan,
            options: &NorthCommitOptions,
        ) -> Res<NorthboundCommitResult> {
            let mut state = self.acquire_lock();
            state.calls.push("apply_plan".to_owned());
            let Some(prepare) = state.last.take() else {
                return usage("apply_plan without prepare_plan");
            };
            verify_write(&state, identity, prepare.from_candidate)?;
            if prepare.fingerprint != plan.fingerprint {
                return usage("the applied plan is not the one that was prepared");
            }
            if options.without_effect {
                return Ok(NorthboundCommitResult {
                    transaction: plan.plan.id,
                    version: None,
                    plan_text: Some(plan.plan.display()),
                    queue_id: None,
                });
            }
            if plan.empty {
                return Ok(NorthboundCommitResult {
                    transaction: plan.plan.id,
                    version: None,
                    plan_text: None,
                    queue_id: None,
                });
            }
            if let Some(refused) = plan
                .devices
                .iter()
                .find(|id| state.refused_items.contains(*id))
            {
                return Err(protocol(
                    ErrorType::Application,
                    ErrorLabel::OperationFailed,
                    &format!("device {refused} refused the change"),
                    None,
                    Vec::new(),
                ));
            }
            let prior = state
                .confirmation
                .as_ref()
                .map_or_else(|| state.running.clone(), |c| c.prior.clone());
            state.running = prepare.desired;
            state.version_running += 1;
            if prepare.from_candidate {
                state.candidate = state.running.clone();
                state.base_candidate = state.version_running;
                state.candidate_modified_by = None;
            } else if state.candidate_modified_by.is_none() {
                state.candidate = state.running.clone();
                state.base_candidate = state.version_running;
            }
            if let Some(confirmed) = &options.confirmed {
                state.confirmation = Some(Confirmation {
                    persist: confirmed.persist.clone(),
                    deadline: state.now + confirmed.timeout.as_secs(),
                    session: identity.session,
                    user: identity.name.clone(),
                    prior,
                });
            }
            state.applied_list.push(Applied {
                message: options.message.clone(),
                devices: plan.devices.clone(),
                load: plan.plan.load.clone(),
                confirmed: options.confirmed.clone(),
                fingerprint: plan.fingerprint,
                transaction: plan.plan.id,
            });
            let number_value = CommitNumber(state.version_running);
            Ok(NorthboundCommitResult {
                transaction: plan.plan.id,
                version: Some(number_value),
                plan_text: None,
                queue_id: None,
            })
        }

        fn confirm_or_cancel(
            &self,
            identity: &Identity,
            persist_id: Option<&str>,
            cancel: bool,
        ) -> Res<()> {
            let mut state = self.acquire_lock();
            let Some(confirmation) = state.confirmation.as_ref() else {
                return Err(protocol(
                    ErrorType::Application,
                    ErrorLabel::OperationFailed,
                    "no confirmed commit pending",
                    None,
                    Vec::new(),
                ));
            };
            match (&confirmation.persist, persist_id) {
                (Some(expected), Some(received)) if expected == received => {}
                (Some(_), _) => {
                    return Err(protocol(
                        ErrorType::Protocol,
                        ErrorLabel::InvalidValue,
                        "incorrect persist-id",
                        None,
                        Vec::new(),
                    ));
                }
                (None, Some(_)) => {
                    return Err(protocol(
                        ErrorType::Protocol,
                        ErrorLabel::InvalidValue,
                        "the confirmed commit has no persist",
                        None,
                        Vec::new(),
                    ));
                }
                (None, None) => {
                    if confirmation.session != identity.session {
                        return Err(protocol(
                            ErrorType::Application,
                            ErrorLabel::OperationFailed,
                            "only the session of the confirmed commit can confirm it",
                            None,
                            Vec::new(),
                        ));
                    }
                }
            }
            if cancel {
                rollback(&mut state);
            } else {
                state.confirmation = None;
            }
            Ok(())
        }
    }

    // ------------------------------------------------------------------ the core trait

    impl Core for TestCore {
        fn schema_server(&self) -> Arc<YangContext> {
            Arc::clone(&self.schema_server)
        }

        fn schema_device(&self, id: &DeviceId) -> FutureCore<'_, Arc<YangContext>> {
            let outcome = if self.acquire_lock().running.devices.contains_key(id) {
                Ok(Arc::clone(&schemas().device))
            } else {
                Err(NorthError::Transaction(Box::new(TxnError::UnknownDevice {
                    device: id.clone(),
                })))
            };
            Box::pin(ready(outcome))
        }

        fn list_devices(&self) -> FutureCore<'_, Vec<DeviceId>> {
            let ids = self
                .acquire_lock()
                .running
                .devices
                .keys()
                .cloned()
                .collect();
            Box::pin(ready(Ok(ids)))
        }

        fn read_config(
            &self,
            _identity: &Identity,
            datastore: Datastore,
            target: &NorthboundTarget,
            _version: ReadVersion,
        ) -> FutureCore<'_, Option<DataTree>> {
            let state = self.acquire_lock();
            let set = match datastore {
                Datastore::Running => &state.running,
                Datastore::Candidate => &state.candidate,
            };
            let outcome = match target {
                NorthboundTarget::Server(path) => Ok(extract_path(&set.server, path)),
                NorthboundTarget::Device { id, path } => match set.devices.get(id) {
                    Some(a) => Ok(extract_path(a, path)),
                    None => Err(NorthError::Transaction(Box::new(TxnError::UnknownDevice {
                        device: id.clone(),
                    }))),
                },
            };
            Box::pin(ready(outcome))
        }

        fn read_state(
            &self,
            _identity: &Identity,
            target: &NorthboundTarget,
        ) -> FutureCore<'_, Option<DataTree>> {
            let outcome = match target {
                NorthboundTarget::Server(path) => {
                    Ok(extract_path(&self.acquire_lock().state, path))
                }
                NorthboundTarget::Device { .. } => Ok(None),
            };
            Box::pin(ready(outcome))
        }

        fn prepare_plan(
            &self,
            identity: &Identity,
            modifications: Vec<NorthboundModification>,
        ) -> FutureCore<'_, NorthPlan> {
            Box::pin(ready(self.prepare(identity, modifications)))
        }

        fn prepare_candidate_plan(&self, identity: &Identity) -> FutureCore<'_, NorthPlan> {
            Box::pin(ready(self.prepare_candidate_state(identity)))
        }

        fn apply_plan(
            &self,
            identity: &Identity,
            plan: &NorthPlan,
            options: &NorthCommitOptions,
        ) -> FutureCore<'_, NorthboundCommitResult> {
            Box::pin(ready(self.apply(identity, plan, options)))
        }

        fn modify_candidate(
            &self,
            identity: &Identity,
            modifications: Vec<NorthboundModification>,
        ) -> FutureCore<'_, ()> {
            let mut state = self.acquire_lock();
            state.calls.push("modifier_candidate".to_owned());
            if let Some(v) = state.locks.get("candidate")
                && identity.session != Some(v.session)
            {
                return Box::pin(ready(Err(protocol(
                    ErrorType::Protocol,
                    ErrorLabel::InUse,
                    "candidate is locked by another session",
                    None,
                    in_progress_by(v.session),
                ))));
            }
            let mut copy = state.candidate.clone();
            let outcome = apply_modifications(&mut copy, modifications);
            if outcome.is_ok() {
                state.candidate = copy;
                state.candidate_modified_by = Some(identity.session.unwrap_or(0));
            }
            Box::pin(ready(outcome))
        }

        fn validate(&self, _identity: &Identity, datastore: Datastore) -> FutureCore<'_, ()> {
            let mut state = self.acquire_lock();
            state.calls.push(format!("validate {}", datastore.name()));
            let outcome = match datastore {
                Datastore::Running => validate_set(&state.running),
                Datastore::Candidate => validate_set(&state.candidate),
            };
            Box::pin(ready(outcome))
        }

        fn cancel_candidate(&self, identity: &Identity) -> FutureCore<'_, ()> {
            let mut state = self.acquire_lock();
            state.calls.push("annuler_candidate".to_owned());
            if let Some(v) = state.locks.get("candidate")
                && identity.session != Some(v.session)
            {
                return Box::pin(ready(Err(protocol(
                    ErrorType::Protocol,
                    ErrorLabel::InUse,
                    "candidate is locked by another session",
                    None,
                    in_progress_by(v.session),
                ))));
            }
            state.candidate = state.running.clone();
            state.base_candidate = state.version_running;
            state.candidate_modified_by = None;
            Box::pin(ready(Ok(())))
        }

        fn set_lock(&self, identity: &Identity, datastore: Datastore) -> FutureCore<'_, ()> {
            let Some(session) = identity.session else {
                return Box::pin(ready(usage("session required")));
            };
            let mut state = self.acquire_lock();
            state
                .calls
                .push(format!("poser_verrou {}", datastore.name()));
            if state.transaction_in_progress {
                return Box::pin(ready(Err(protocol(
                    ErrorType::Protocol,
                    ErrorLabel::LockDenied,
                    "a transaction is in progress",
                    None,
                    in_progress_by(0),
                ))));
            }
            if let Some(v) = state.locks.get(datastore.name()) {
                return Box::pin(ready(Err(protocol(
                    ErrorType::Protocol,
                    ErrorLabel::LockDenied,
                    "lock already held",
                    None,
                    in_progress_by(v.session),
                ))));
            }
            if datastore == Datastore::Candidate
                && state.candidate_modified_by.is_some_and(|s| s != session)
            {
                return Box::pin(ready(Err(protocol(
                    ErrorType::Protocol,
                    ErrorLabel::LockDenied,
                    "candidate holds changes from another session",
                    None,
                    in_progress_by(0),
                ))));
            }
            state.locks.insert(
                datastore.name(),
                NorthboundLock {
                    datastore,
                    session,
                    user: identity.name.clone(),
                },
            );
            Box::pin(ready(Ok(())))
        }

        fn release_lock(&self, identity: &Identity, datastore: Datastore) -> FutureCore<'_, ()> {
            let mut state = self.acquire_lock();
            state
                .calls
                .push(format!("liberer_verrou {}", datastore.name()));
            let is_held = state
                .locks
                .get(datastore.name())
                .is_some_and(|v| Some(v.session) == identity.session);
            if is_held {
                state.locks.remove(datastore.name());
                return Box::pin(ready(Ok(())));
            }
            Box::pin(ready(Err(protocol(
                ErrorType::Protocol,
                ErrorLabel::OperationFailed,
                "lock not held by this session",
                None,
                Vec::new(),
            ))))
        }

        fn session_terminated(&self, session: u32) -> FutureCore<'_, ()> {
            let mut state = self.acquire_lock();
            state.calls.push("session_terminee".to_owned());
            state.locks.retain(|_, v| v.session != session);
            if state
                .confirmation
                .as_ref()
                .is_some_and(|c| c.session == Some(session) && c.persist.is_none())
            {
                rollback(&mut state);
            }
            Box::pin(ready(Ok(())))
        }

        fn holding_lock(&self, datastore: Datastore) -> FutureCore<'_, Option<NorthboundLock>> {
            Box::pin(ready(Ok(self.lock(datastore))))
        }

        fn confirmation_state(&self) -> FutureCore<'_, Option<NorthConfirmationState>> {
            let state = self.acquire_lock();
            let c = state.confirmation.as_ref().map(|c| NorthConfirmationState {
                persist: c.persist.clone(),
                seconds_remaining: c.deadline.saturating_sub(state.now),
                user: c.user.clone(),
            });
            Box::pin(ready(Ok(c)))
        }

        fn confirm(&self, identity: &Identity, persist_id: Option<&str>) -> FutureCore<'_, ()> {
            Box::pin(ready(self.confirm_or_cancel(identity, persist_id, false)))
        }

        fn cancel_confirmation(
            &self,
            identity: &Identity,
            persist_id: Option<&str>,
        ) -> FutureCore<'_, ()> {
            Box::pin(ready(self.confirm_or_cancel(identity, persist_id, true)))
        }

        fn execute_operation(
            &self,
            _identity: &Identity,
            _device: Option<&DeviceId>,
            _entry: nos_data::codec_json::OperationTree,
        ) -> FutureCore<'_, Option<nos_data::codec_json::OperationTree>> {
            Box::pin(ready(usage("out of scope")))
        }

        fn source_module(&self, name: &str, revision: Option<&str>) -> FutureCore<'_, String> {
            let unknown = || {
                protocol(
                    ErrorType::Application,
                    ErrorLabel::InvalidValue,
                    "module not served",
                    None,
                    Vec::new(),
                )
            };
            let outcome = if name == "ex" {
                if revision.is_none_or(|r| r == "2025-01-10") {
                    Ok(EXAMPLE_YANG.to_owned())
                } else {
                    Err(unknown())
                }
            } else if name.starts_with("ietf-") {
                Ok(format!("module {name} {{ }}\n"))
            } else {
                Err(unknown())
            };
            Box::pin(ready(outcome))
        }

        fn history_log(
            &self,
            _identity: &Identity,
            _limit: usize,
        ) -> FutureCore<'_, Vec<CommitSummary>> {
            Box::pin(ready(Ok(Vec::new())))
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

    /// Test authenticator: a single password for all names.
    struct TestAuthenticator;

    impl Authenticator for TestAuthenticator {
        fn verify_password(
            &self,
            name: &str,
            password: &str,
            address: IpAddr,
            listener: Listener,
        ) -> Result<Identity, NorthError> {
            if password == PASSWORD {
                Ok(Identity::new_value(
                    name,
                    Method::Password,
                    address,
                    listener,
                ))
            } else {
                Err(NorthError::Authentication {
                    reason: "refused".to_owned(),
                })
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
                reason: "refused".to_owned(),
            })
        }

        fn identity_from_certificate(
            &self,
            _der: &[u8],
            _address: IpAddr,
            _listener: Listener,
        ) -> Result<Identity, NorthError> {
            Err(NorthError::Authentication {
                reason: "refused".to_owned(),
            })
        }
    }

    // ------------------------------------------------------------------ reading the XML of responses

    /// An XML element read: local name, resolved namespace, attributes (namespace, local name, value), direct text
    /// and children.
    #[derive(Debug, Clone, Default)]
    struct Node {
        name: String,
        space: String,
        attributes: Vec<(String, String, String)>,
        text: String,
        children: Vec<Node>,
    }

    impl Node {
        fn child(&self, name: &str) -> Option<&Node> {
            self.children.iter().find(|e| e.name == name)
        }

        fn named_children(&self, name: &str) -> Vec<&Node> {
            self.children.iter().filter(|e| e.name == name).collect()
        }

        fn net_text(&self) -> String {
            self.text.trim().to_owned()
        }

        /// Text of the child `name`.
        fn text_of(&self, name: &str) -> Option<String> {
            self.child(name).map(Node::net_text)
        }

        /// All descendants (depth first) with local name `name`.
        fn descendants(&self, name: &str) -> Vec<&Node> {
            let mut found_all = Vec::new();
            for e in &self.children {
                if e.name == name {
                    found_all.push(e);
                }
                found_all.extend(e.descendants(name));
            }
            found_all
        }

        fn attribute(&self, space: &str, name: &str) -> Option<&str> {
            self.attributes
                .iter()
                .find(|(e, n, _)| e == space && n == name)
                .map(|(_, _, v)| v.as_str())
        }

        /// Local names of the children, in order.
        fn children_names(&self) -> Vec<String> {
            self.children.iter().map(|e| e.name.clone()).collect()
        }
    }

    fn decode_entities(s: &str) -> String {
        let mut output = String::new();
        let mut remains = s;
        while let Some(p) = remains.find('&') {
            output.push_str(&remains[..p]);
            let after = &remains[p + 1..];
            let replacement = after.find(';').and_then(|q| {
                let ent = &after[..q];
                let c = match ent {
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "amp" => Some('&'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    _ => ent
                        .strip_prefix("#x")
                        .and_then(|h| u32::from_str_radix(h, 16).ok())
                        .or_else(|| ent.strip_prefix('#').and_then(|d| d.parse().ok()))
                        .and_then(char::from_u32),
                };
                c.map(|c| (c, q))
            });
            match replacement {
                Some((c, q)) => {
                    output.push(c);
                    remains = &after[q + 1..];
                }
                None => {
                    output.push('&');
                    remains = after;
                }
            }
        }
        output.push_str(remains);
        output
    }

    fn split_name(qualified: &str) -> (&str, &str) {
        match qualified.split_once(':') {
            Some((p, l)) => (p, l),
            None => ("", qualified),
        }
    }

    fn resolve(scopes: &[Vec<(String, String)>], path_prefix: &str) -> String {
        for scope in scopes.iter().rev() {
            if let Some((_, uri)) = scope.iter().find(|(p, _)| p == path_prefix) {
                return uri.clone();
            }
        }
        String::new()
    }

    /// End (`>`) of the tag that starts at `remains[0]`, outside quotes.
    fn end_of_tag(remains: &str) -> Option<usize> {
        let mut quote: Option<char> = None;
        for (i, c) in remains.char_indices() {
            match quote {
                Some(g) if c == g => quote = None,
                Some(_) => {}
                None if c == '"' || c == '\'' => quote = Some(c),
                None if c == '>' => return Some(i),
                None => {}
            }
        }
        None
    }

    /// Reads the attributes of a tag: `(qualified name, value)`.
    fn read_attributes(mut s: &str) -> Result<Vec<(String, String)>, String> {
        let mut attrs = Vec::new();
        loop {
            s = s.trim_start();
            if s.is_empty() {
                return Ok(attrs);
            }
            let equal = s
                .find('=')
                .ok_or_else(|| format!("attribute without '=' : {s}"))?;
            let name = s[..equal].trim().to_owned();
            let after = s[equal + 1..].trim_start();
            let quote = after
                .chars()
                .next()
                .filter(|c| *c == '"' || *c == '\'')
                .ok_or_else(|| format!("attribute value without quotes : {s}"))?;
            let body = &after[1..];
            let end = body
                .find(quote)
                .ok_or_else(|| format!("unclosed attribute value : {s}"))?;
            attrs.push((name, decode_entities(&body[..end])));
            s = &body[end + 1..];
        }
    }

    /// A minimal XML reader (the server responses are well-formed XML).
    fn parse_xml(text: &str) -> Result<Node, String> {
        let mut stack: Vec<Node> = Vec::new();
        let mut scopes: Vec<Vec<(String, String)>> = Vec::new();
        let mut qualified_list: Vec<String> = Vec::new();
        let mut root: Option<Node> = None;
        let mut i = 0usize;
        while i < text.len() {
            let remains = &text[i..];
            if remains.starts_with("<?") {
                let end = remains.find("?>").ok_or("unclosed instruction")?;
                i += end + 2;
            } else if remains.starts_with("<!--") {
                let end = remains.find("-->").ok_or("unclosed comment")?;
                i += end + 3;
            } else if remains.starts_with("<![CDATA[") {
                let end = remains.find("]]>").ok_or("unclosed CDATA")?;
                if let Some(n) = stack.last_mut() {
                    n.text.push_str(&remains[9..end]);
                }
                i += end + 3;
            } else if remains.starts_with("</") {
                let end = remains.find('>').ok_or("closing tag not terminated")?;
                let name = remains[2..end].trim();
                let expected = qualified_list.pop().ok_or("orphan closing tag")?;
                if expected != name {
                    return Err(format!("closing tag {name} for {expected}"));
                }
                scopes.pop();
                let node = stack.pop().ok_or("orphan closing tag")?;
                match stack.last_mut() {
                    Some(parent) => parent.children.push(node),
                    None => root = Some(node),
                }
                i += end + 1;
            } else if remains.starts_with('<') {
                let end = end_of_tag(remains).ok_or("tag not terminated")?;
                let mut content = &remains[1..end];
                let auto = content.ends_with('/');
                if auto {
                    content = &content[..content.len() - 1];
                }
                let (qualified, attrs_texte) = match content.find(|c: char| c.is_whitespace()) {
                    Some(p) => (&content[..p], &content[p..]),
                    None => (content, ""),
                };
                let attrs = read_attributes(attrs_texte)?;
                let mut scope = Vec::new();
                let mut raw_list = Vec::new();
                for (n, v) in attrs {
                    if n == "xmlns" {
                        scope.push((String::new(), v));
                    } else if let Some(p) = n.strip_prefix("xmlns:") {
                        scope.push((p.to_owned(), v));
                    } else {
                        raw_list.push((n, v));
                    }
                }
                scopes.push(scope);
                let (path_prefix, local) = split_name(qualified);
                let mut node = Node {
                    name: local.to_owned(),
                    space: resolve(&scopes, path_prefix),
                    ..Node::default()
                };
                for (n, v) in raw_list {
                    let (p, l) = split_name(&n);
                    let space = if p.is_empty() {
                        String::new()
                    } else {
                        resolve(&scopes, p)
                    };
                    node.attributes.push((space, l.to_owned(), v));
                }
                if auto {
                    scopes.pop();
                    match stack.last_mut() {
                        Some(parent) => parent.children.push(node),
                        None => root = Some(node),
                    }
                } else {
                    qualified_list.push(qualified.to_owned());
                    stack.push(node);
                }
                i += end + 1;
            } else {
                let end = remains.find('<').map_or(text.len(), |p| i + p);
                if let Some(n) = stack.last_mut() {
                    n.text.push_str(&decode_entities(&text[i..end]));
                }
                i = end;
            }
        }
        if !stack.is_empty() {
            return Err("unclosed element".to_owned());
        }
        root.ok_or_else(|| "no element".to_owned())
    }

    /// A server response read.
    struct Rep {
        raw: String,
        root: Node,
    }

    impl Rep {
        fn from_text(raw: &str) -> Rep {
            let root =
                parse_xml(raw).unwrap_or_else(|e| panic!("unreadable XML response ({e}) : {raw}"));
            Rep {
                raw: raw.to_owned(),
                root,
            }
        }

        fn errors(&self) -> Vec<&Node> {
            self.root.named_children("rpc-error")
        }

        fn is_ok(&self) -> bool {
            self.root.name == "rpc-reply"
                && self.root.child("ok").is_some()
                && self.errors().is_empty()
        }

        fn data(&self) -> Option<&Node> {
            self.root.child("data")
        }

        fn tag(&self) -> Option<String> {
            self.errors().first().and_then(|e| e.text_of("error-tag"))
        }

        fn app_tag(&self) -> Option<String> {
            self.errors()
                .first()
                .and_then(|e| e.text_of("error-app-tag"))
        }
    }

    fn wait_ok(r: &Rep) {
        assert!(r.is_ok(), "<ok/> response expected : {}", r.raw);
    }

    fn wait_error(r: &Rep, tags: &[&str]) {
        let tag = r.tag();
        assert!(
            tag.as_deref().is_some_and(|t| tags.contains(&t)),
            "rpc-error {tags:?} expected : {}",
            r.raw
        );
        assert!(r.data().is_none(), "no data with an error : {}", r.raw);
    }

    fn wait_one_error(r: &Rep) {
        assert!(!r.errors().is_empty(), "rpc-error expected : {}", r.raw);
        assert!(!r.is_ok(), "no <ok/> with an error : {}", r.raw);
    }

    /// The `<data>` of the response, or test failure.
    fn data_of(r: &Rep) -> &Node {
        r.data()
            .unwrap_or_else(|| panic!("<data> expected : {}", r.raw))
    }

    /// The `top` element of the server in `<data>`.
    fn top_of(r: &Rep) -> &Node {
        data_of(r)
            .child("top")
            .unwrap_or_else(|| panic!("<top> expected : {}", r.raw))
    }

    // ------------------------------------------------------------------ the testbed

    struct Bench {
        core: Arc<TestCore>,
        context: Arc<ListenersContext>,
        ops: Arc<OperationsNetconf>,
    }

    static MESSAGES: AtomicU64 = AtomicU64::new(1);

    fn test_address() -> IpAddr {
        IpAddr::from([192, 0, 2, 7])
    }

    impl Bench {
        fn new() -> Bench {
            let core = Arc::new(TestCore::new());
            let context = Arc::new(ListenersContext::new(
                Arc::clone(&core) as Arc<dyn Core>,
                Arc::new(TestAuthenticator),
                ListenerLimits::default(),
            ));
            let ops = Arc::new(OperationsNetconf::new_items(Arc::clone(&context)));
            Bench { core, context, ops }
        }

        /// A fabricated session (outside the registry): number `id`.
        fn session(&self, id: u32, name: &str) -> InfoSession {
            InfoSession {
                id,
                identity: Identity::new_value(
                    name,
                    Method::Password,
                    test_address(),
                    Listener::Netconf,
                )
                .with_session(id),
                opened_at: Timestamp(1_800_000_000_000),
                rpc_received: 0,
                rpc_in_error: 0,
            }
        }

        /// A session opened in the context registry.
        fn session_registry(&self, name: &str) -> InfoSession {
            let identity =
                Identity::new_value(name, Method::Password, test_address(), Listener::Netconf);
            self.context
                .sessions
                .open(&identity, Timestamp(1_800_000_000_000))
                .unwrap_or_else(|e| panic!("session opening : {e:?}"))
                .info
        }

        /// Sends `<rpc>` with `content` and reads the response.
        async fn rpc(&self, session: &InfoSession, content: &str) -> Rep {
            let id = MESSAGES.fetch_add(1, Ordering::SeqCst);
            let message = format!("<rpc xmlns=\"{NS_BASE}\" message-id=\"{id}\">{content}</rpc>");
            let r = self.ops.process_rpc(message.as_bytes(), session).await;
            let text = String::from_utf8_lossy(&r.xml).into_owned();
            let rep = Rep::from_text(&text);
            assert_eq!(
                rep.root.attribute("", "message-id"),
                Some(id.to_string().as_str()),
                "the rpc-reply echoes the message-id : {text}"
            );
            rep
        }
    }

    // ------------------------------------------------------------------ the SSH testbed

    struct SshBench {
        bench: Bench,
        server: SshServer,
        folder: PathBuf,
    }

    static FOLDERS: AtomicU64 = AtomicU64::new(0);

    fn write_host_key() -> (PathBuf, PathBuf) {
        let folder = std::env::temp_dir().join(format!(
            "nos-wp416t-{}-{}",
            std::process::id(),
            FOLDERS.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&folder).unwrap_or_else(|e| panic!("key folder : {e}"));
        let pair = Ed25519Keypair::from_seed(&[7_u8; 32]);
        let key = PrivateKey::new(KeypairData::Ed25519(pair), "wp416t")
            .unwrap_or_else(|e| panic!("host key : {e}"));
        let text = key
            .to_openssh(LineEnding::LF)
            .unwrap_or_else(|e| panic!("host key in OpenSSH format : {e}"));
        let path = folder.join("hote_ed25519");
        std::fs::write(&path, text.as_bytes()).unwrap_or_else(|e| panic!("write : {e}"));
        (folder, path)
    }

    impl SshBench {
        async fn start() -> SshBench {
            let bench = Bench::new();
            let (folder, path) = write_host_key();
            let mut config = ConfigSsh::new_value(
                ([127, 0, 0, 1], 0).into(),
                vec![HostKey {
                    algorithm: "ssh-ed25519".to_owned(),
                    path,
                }],
            );
            config.algorithms = SshAlgorithms::by_default()
                .restrict(None, None, Some(&["ssh-ed25519".to_owned()]), None)
                .unwrap_or_else(|e| panic!("algorithms : {e:?}"));
            let processing: Arc<dyn RpcProcessing> =
                Arc::clone(&bench.ops) as Arc<dyn RpcProcessing>;
            let server = start_ssh_server(
                &config,
                Arc::new(TestAuthenticator),
                Subsystem::Netconf(processing),
                Arc::clone(&bench.context.sessions),
                &bench.context.limits,
            )
            .await
            .unwrap_or_else(|e| panic!("SSH server start : {e:?}"));
            SshBench {
                bench,
                server,
                folder,
            }
        }

        fn port(&self) -> u16 {
            self.server.local_address().port()
        }

        async fn connect(&self, user: &str) -> SessionNetconf {
            ClientNetconf::connect(ConnectionParameters {
                host: "127.0.0.1".to_owned(),
                port: self.port(),
                user: user.to_owned(),
                secret: Secret::Password(PASSWORD.to_owned()),
                host_key: HostKeyPolicy::AcceptEverything,
                timeout: Duration::from_secs(10),
                versions: vec![VersionBase::V1_0, VersionBase::V1_1],
            })
            .await
            .unwrap_or_else(|e| panic!("NETCONF connection of {user} : {e:?}"))
        }

        async fn stop(self) {
            self.server.stop().await;
            let _ = std::fs::remove_dir_all(&self.folder);
        }
    }

    async fn rpc_ssh(s: &mut SessionNetconf, content: &str) -> Rep {
        let r = s
            .rpc(content)
            .await
            .unwrap_or_else(|e| panic!("NETCONF exchange : {e:?}"));
        Rep::from_text(&r.raw)
    }

    async fn rpc_ssh_result(s: &mut SessionNetconf, content: &str) -> Result<Rep, ClientError> {
        s.rpc(content).await.map(|r| Rep::from_text(&r.raw))
    }

    /// Waits (at most `max`) until `condition` is true.
    async fn wait(max: Duration, condition: impl Fn() -> bool) -> bool {
        let start = std::time::Instant::now();
        while start.elapsed() < max {
            if condition() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        condition()
    }

    // ------------------------------------------------------------------ request builders

    fn get_config(source: &str, filter: &str) -> String {
        format!("<get-config><source><{source}/></source>{filter}</get-config>")
    }

    fn filter_top(inner: &str) -> String {
        format!("<filter type=\"subtree\"><top xmlns=\"{NS_EXAMPLE}\">{inner}</top></filter>")
    }

    fn edit_config(target: &str, options: &str, content: &str) -> String {
        format!(
            "<edit-config><target><{target}/></target>{options}<config xmlns:nc=\"{NS_BASE}\" xmlns:yang=\"{NS_YANG}\" xmlns:wd=\"{NS_WD}\">{content}</config></edit-config>"
        )
    }

    fn edit_top(target: &str, options: &str, inner: &str) -> String {
        edit_config(
            target,
            options,
            &format!("<top xmlns=\"{NS_EXAMPLE}\">{inner}</top>"),
        )
    }

    fn edit_device(target: &str, options: &str, devices: &[(&str, u32)]) -> String {
        let mut body = format!("<devices xmlns=\"{NS_NCS}\">");
        for (name, mtu) in devices {
            body.push_str(&format!(
                "<device><name>{name}</name><config><interfaces xmlns=\"{NS_DEVICE}\"><interface><name>eth0</name><mtu>{mtu}</mtu></interface></interfaces></config></device>"
            ));
        }
        body.push_str("</devices>");
        edit_config(target, options, &body)
    }

    fn lock(ds: &str) -> String {
        format!("<lock><target><{ds}/></target></lock>")
    }

    fn unlock(ds: &str) -> String {
        format!("<unlock><target><{ds}/></target></unlock>")
    }

    fn with_defaults(mode: &str) -> String {
        format!("<with-defaults xmlns=\"{NS_WD_MODULE}\">{mode}</with-defaults>")
    }

    fn get_monitoring(sub_tree: &str) -> String {
        format!(
            "<get><filter type=\"subtree\"><netconf-state xmlns=\"{NS_MONITORING}\">{sub_tree}</netconf-state></filter></get>"
        )
    }

    // ================================================================== E: errors (§4.3)

    // exigence: RFC6241-4.3-MUST-1
    #[tokio::test]
    async fn rpc_error_complete() {
        // Part 1: the pure function writes all the fields and copies all the attributes of the <rpc>.
        let attributes = vec![
            ("message-id".to_owned(), "7".to_owned()),
            ("xmlns".to_owned(), NS_BASE.to_owned()),
            ("xmlns:x".to_owned(), "urn:autre".to_owned()),
            ("x:attr".to_owned(), "v".to_owned()),
        ];
        let e = NorthError::Protocol {
            error_type: ErrorType::Application,
            label: ErrorLabel::DataMissing,
            path: Some("/ex:top/item[name='x']".to_owned()),
            message: "missing".to_owned(),
            app_tag: Some("mon-tag".to_owned()),
            info: vec![("bad-element".to_owned(), "item".to_owned())],
        };
        let xml = error_response(&attributes, &e);
        let rep = Rep::from_text(&xml);
        assert_eq!(rep.root.name, "rpc-reply", "{xml}");
        assert_eq!(rep.root.space, NS_BASE, "{xml}");
        assert_eq!(rep.root.attribute("", "message-id"), Some("7"), "{xml}");
        assert_eq!(rep.root.attribute("urn:autre", "attr"), Some("v"), "{xml}");
        let errors = rep.errors();
        assert_eq!(errors.len(), 1, "{xml}");
        let err = errors[0];
        assert_eq!(err.text_of("error-type").as_deref(), Some("application"));
        assert_eq!(err.text_of("error-tag").as_deref(), Some("data-missing"));
        assert_eq!(err.text_of("error-severity").as_deref(), Some("error"));
        assert_eq!(err.text_of("error-app-tag").as_deref(), Some("mon-tag"));
        assert_eq!(
            err.text_of("error-path").as_deref(),
            Some("/ex:top/item[name='x']")
        );
        assert_eq!(err.text_of("error-message").as_deref(), Some("missing"));
        let info = err.child("error-info");
        assert_eq!(
            info.and_then(|i| i.text_of("bad-element")).as_deref(),
            Some("item"),
            "{xml}"
        );
        assert!(rep.root.child("ok").is_none(), "{xml}");

        // Part 2: an unreadable message gives an rpc-error, not a silence nor a panic.
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let r = bench
            .ops
            .process_rpc(b"<rpc message-id=\"3\"><get-config", &a)
            .await;
        let rep = Rep::from_text(&String::from_utf8_lossy(&r.xml));
        let err = rep.errors();
        assert_eq!(err.len(), 1, "{}", rep.raw);
        assert_eq!(
            rep.tag().as_deref(),
            Some("malformed-message"),
            "{}",
            rep.raw
        );
        assert_eq!(
            err[0].text_of("error-severity").as_deref(),
            Some("error"),
            "{}",
            rep.raw
        );
        assert!(
            err[0].text_of("error-type").is_some_and(|t| [
                "transport",
                "rpc",
                "protocol",
                "application"
            ]
            .contains(&t.as_str())),
            "{}",
            rep.raw
        );

        // An <rpc> without message-id: missing-attribute (contract of `parse_rpc`).
        let r = bench
            .ops
            .process_rpc(
                format!("<rpc xmlns=\"{NS_BASE}\"><get/></rpc>").as_bytes(),
                &a,
            )
            .await;
        let rep = Rep::from_text(&String::from_utf8_lossy(&r.xml));
        assert_eq!(
            rep.tag().as_deref(),
            Some("missing-attribute"),
            "{}",
            rep.raw
        );
        // The pure function returns the same error.
        let direct = parse_rpc(format!("<rpc xmlns=\"{NS_BASE}\"><get/></rpc>").as_bytes());
        assert!(
            matches!(
                direct,
                Err(NorthError::Protocol {
                    label: ErrorLabel::MissingAttribute,
                    ..
                })
            ),
            "{direct:?}"
        );
    }

    // exigence: RFC6241-4.3-MUST-3
    #[tokio::test]
    async fn error_app_tag_model_has_priority() {
        // Part 1: a validation report whose `must` carries an error-app-tag of the model.
        let report = ValidationReport {
            errors: vec![ValidationError {
                path: cur_path("/ex:top/b"),
                kind: ValidationKind::MustViolation {
                    expression: "not(../a) or . >= ../a".to_owned(),
                    model_message: Some("b must be greater than or equal to a".to_owned()),
                    app_model_label: Some("b-trop-petit".to_owned()),
                },
                message: "must violated".to_owned(),
            }],
        };
        let e = NorthError::Data(Box::new(DataError::Validation(report)));
        let attributes = vec![("message-id".to_owned(), "9".to_owned())];
        let xml = error_response(&attributes, &e);
        let rep = Rep::from_text(&xml);
        assert_eq!(rep.tag().as_deref(), Some("operation-failed"), "{xml}");
        assert_eq!(rep.app_tag().as_deref(), Some("b-trop-petit"), "{xml}");
        assert!(
            !xml.contains("must-violation"),
            "the model tag takes precedence : {xml}"
        );

        // Part 2: end to end, an edit-config that violates this `must`.
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let r = bench.rpc(&a, &edit_top("running", "", "<b>0</b>")).await;
        assert_eq!(r.app_tag().as_deref(), Some("b-trop-petit"), "{}", r.raw);
        assert_eq!(bench.core.value_running("/ex:top/b").as_deref(), Some("2"));
    }

    // ================================================================== G: reading and filtering

    // exigence: BRIEF-TEST-1
    #[tokio::test]
    async fn get_config_running_without_state() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let r = bench.rpc(&a, &get_config("running", "")).await;
        assert!(r.errors().is_empty(), "{}", r.raw);
        let top = top_of(&r);
        assert_eq!(top.space, NS_EXAMPLE, "{}", r.raw);
        assert_eq!(top.text_of("nom").as_deref(), Some("coeur"));
        let items = top.named_children("item");
        assert_eq!(items.len(), 3, "{}", r.raw);
        let tags: Vec<String> = top
            .named_children("tags")
            .iter()
            .map(|t| t.net_text())
            .collect();
        assert_eq!(
            tags,
            vec!["rouge", "vert"],
            "order of the leaf-list : {}",
            r.raw
        );
        assert!(top.child("etat").is_none(), "no config false : {}", r.raw);
        assert!(data_of(&r).descendants("compteur").is_empty(), "{}", r.raw);
        assert!(!r.raw.contains("<ok"), "{}", r.raw);
    }

    // exigence: BRIEF-TEST-1
    #[tokio::test]
    async fn get_config_and_state() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let r = bench.rpc(&a, "<get/>").await;
        assert!(r.errors().is_empty(), "{}", r.raw);
        let top = top_of(&r);
        assert_eq!(top.text_of("nom").as_deref(), Some("coeur"), "{}", r.raw);
        let state = top
            .child("etat")
            .unwrap_or_else(|| panic!("the state must be returned by get : {}", r.raw));
        assert_eq!(
            state.text_of("compteur").as_deref(),
            Some("42"),
            "{}",
            r.raw
        );
    }

    // exigence: BRIEF-TEST-1
    #[tokio::test]
    async fn get_config_source_not_announced() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let r = bench.rpc(&a, &get_config("startup", "")).await;
        wait_error(&r, &["invalid-value"]);
        // `candidate` is announced: the read succeeds.
        let r = bench
            .rpc(&a, &get_config("candidate", &filter_top("<nom/>")))
            .await;
        assert!(r.errors().is_empty(), "{}", r.raw);
        assert_eq!(top_of(&r).text_of("nom").as_deref(), Some("coeur"));
    }

    // exigence: BRIEF-TEST-1
    #[tokio::test]
    async fn filter_subtree_selection() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let r = bench
            .rpc(&a, &get_config("running", &filter_top("<nom/>")))
            .await;
        assert!(r.errors().is_empty(), "{}", r.raw);
        let top = top_of(&r);
        assert_eq!(
            top.children_names(),
            vec!["nom"],
            "only the chosen node : {}",
            r.raw
        );
        assert_eq!(top.text_of("nom").as_deref(), Some("coeur"));
    }

    // exigence: RFC6241-6.2.1-MUST-1
    #[tokio::test]
    async fn filter_empty_no_data() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let r = bench
            .rpc(&a, &get_config("running", "<filter type=\"subtree\"/>"))
            .await;
        assert!(r.errors().is_empty(), "{}", r.raw);
        let data = data_of(&r);
        assert!(
            data.children.is_empty(),
            "empty filter : no data : {}",
            r.raw
        );
    }

    // exigence: RFC6241-6.2.1-MUST-2
    #[tokio::test]
    async fn filter_without_namespace() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let filter = "<filter type=\"subtree\"><top xmlns=\"\"><nom/></top></filter>";
        let r = bench.rpc(&a, &get_config("running", filter)).await;
        assert!(r.errors().is_empty(), "{}", r.raw);
        let top = top_of(&r);
        assert_eq!(
            top.space, NS_EXAMPLE,
            "the module that defines top : {}",
            r.raw
        );
        assert_eq!(top.text_of("nom").as_deref(), Some("coeur"));
    }

    // exigence: RFC6241-6.2.2-MUST-1
    #[tokio::test]
    async fn filter_attribute_matching() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        // A YANG data node has no XML attribute: a filter that requires one selects no entry.
        let r = bench
            .rpc(
                &a,
                &get_config("running", &filter_top("<item foo=\"bar\"/>")),
            )
            .await;
        assert!(
            r.root.descendants("item").is_empty(),
            "no entry carries the attribute : {}",
            r.raw
        );
        // Without the attribute, all three entries are returned (the witness that the filter is read).
        let r = bench
            .rpc(&a, &get_config("running", &filter_top("<item/>")))
            .await;
        assert_eq!(r.root.descendants("item").len(), 3, "{}", r.raw);
    }

    // exigence: BRIEF-TEST-1
    #[tokio::test]
    async fn filter_content_matching() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        // Content = key: only the entry eth0, with the requested sibling (mtu) and not desc.
        let r = bench
            .rpc(
                &a,
                &get_config(
                    "running",
                    &filter_top("<item><name>eth0</name><mtu/></item>"),
                ),
            )
            .await;
        assert!(r.errors().is_empty(), "{}", r.raw);
        let items = top_of(&r).named_children("item");
        assert_eq!(items.len(), 1, "{}", r.raw);
        assert_eq!(items[0].text_of("name").as_deref(), Some("eth0"));
        assert_eq!(items[0].text_of("mtu").as_deref(), Some("1500"));
        assert!(items[0].child("desc").is_none(), "{}", r.raw);

        // Content on a leaf that is not the key: the entries eth0 and eth2.
        let r = bench
            .rpc(
                &a,
                &get_config(
                    "running",
                    &filter_top("<item><mtu>1500</mtu><desc/></item>"),
                ),
            )
            .await;
        assert!(r.errors().is_empty(), "{}", r.raw);
        let descs: Vec<String> = top_of(&r)
            .named_children("item")
            .iter()
            .filter_map(|i| i.text_of("desc"))
            .collect();
        assert_eq!(descs, vec!["uplink", "autre"], "{}", r.raw);
    }

    // exigence: RFC6241-6.2.5-MUST-1
    #[tokio::test]
    async fn filter_content_with_children() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        // `item` carries text AND a child element: this is not a match node but a
        // container node: the three entries are returned with their mtu.
        let r = bench
            .rpc(
                &a,
                &get_config("running", &filter_top("<item>eth0<mtu/></item>")),
            )
            .await;
        assert!(r.errors().is_empty(), "{}", r.raw);
        let mtus: Vec<String> = top_of(&r)
            .named_children("item")
            .iter()
            .filter_map(|i| i.text_of("mtu"))
            .collect();
        assert_eq!(mtus, vec!["1500", "9000", "1500"], "{}", r.raw);
    }

    // exigence: RFC6241-6.2.5-MUST-2
    #[tokio::test]
    async fn filter_content_spaces_only() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        // "name" contains only spaces: selection node, not a content match.
        let r = bench
            .rpc(&a, &get_config("running", &filter_top("<nom>   </nom>")))
            .await;
        assert!(r.errors().is_empty(), "{}", r.raw);
        assert_eq!(
            top_of(&r).text_of("nom").as_deref(),
            Some("coeur"),
            "{}",
            r.raw
        );
    }

    // exigence: RFC6241-8.9.5.1-MUST-1
    #[tokio::test]
    async fn xpath_without_select() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let r = bench
            .rpc(&a, &get_config("running", "<filter type=\"xpath\"/>"))
            .await;
        wait_error(&r, &["missing-attribute"]);
        assert!(!r.is_ok(), "no <ok/> with an error : {}", r.raw);
        assert!(!r.errors().is_empty());
    }

    // exigence: RFC6241-8.9.5.1-MUST-2
    #[tokio::test]
    async fn xpath_non_empty_filter() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let filter = format!(
            "<filter type=\"xpath\" select=\"/ex:top/ex:nom\" xmlns:ex=\"{NS_EXAMPLE}\"><top xmlns=\"{NS_EXAMPLE}\"/></filter>"
        );
        let r = bench.rpc(&a, &get_config("running", &filter)).await;
        wait_error(&r, &["invalid-value", "bad-element"]);
        assert!(!r.is_ok(), "no <ok/> with an error : {}", r.raw);
        assert!(!r.errors().is_empty());
    }

    // exigence: RFC6241-8.9.1-MUST-1, RFC6241-8.9.5.1-MUST-3
    #[tokio::test]
    async fn xpath_result_not_set() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        for expression in ["count(/ex:top/ex:item)", "string(/ex:top/ex:nom)", "1 + 1"] {
            let filter = format!(
                "<filter type=\"xpath\" select=\"{expression}\" xmlns:ex=\"{NS_EXAMPLE}\"/>"
            );
            let r = bench.rpc(&a, &get_config("running", &filter)).await;
            wait_error(&r, &["invalid-value"]);
        }
        // A set of nodes is accepted (the witness).
        let filter =
            format!("<filter type=\"xpath\" select=\"/ex:top/ex:nom\" xmlns:ex=\"{NS_EXAMPLE}\"/>");
        let r = bench.rpc(&a, &get_config("running", &filter)).await;
        assert!(r.errors().is_empty(), "{}", r.raw);
    }

    // exigence: RFC6241-8.9.5.1-MUST-4, RFC6241-8.9.5.1-MUST-5, RFC6241-8.9.5.1-MUST-6
    #[tokio::test]
    async fn xpath_ancestors_and_keys() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let filter = format!(
            "<filter type=\"xpath\" select=\"/ex:top/ex:item[ex:name='eth1']/ex:mtu\" xmlns:ex=\"{NS_EXAMPLE}\"/>"
        );
        let r = bench.rpc(&a, &get_config("running", &filter)).await;
        assert!(r.errors().is_empty(), "{}", r.raw);
        // The ancestors are encoded first: <data><top><item>...
        let top = top_of(&r);
        assert_eq!(
            top.children_names(),
            vec!["item"],
            "a single subtree : {}",
            r.raw
        );
        let items = top.named_children("item");
        assert_eq!(items.len(), 1, "{}", r.raw);
        // The key that identifies the entry is encoded too, although not selected.
        assert_eq!(
            items[0].text_of("name").as_deref(),
            Some("eth1"),
            "{}",
            r.raw
        );
        assert_eq!(
            items[0].text_of("mtu").as_deref(),
            Some("9000"),
            "{}",
            r.raw
        );
        assert!(items[0].child("desc").is_none(), "{}", r.raw);
    }

    // ------------------------------------------------------------------ random filters

    fn filter_names() -> impl Strategy<Value = &'static str> {
        select(vec![
            "top", "nom", "item", "name", "mtu", "desc", "tags", "groupe", "inconnu", "niveau",
        ])
    }

    fn filter_texts() -> impl Strategy<Value = &'static str> {
        select(vec!["", "eth0", "   ", "x", "1500", "coeur"])
    }

    fn space_filter() -> impl Strategy<Value = &'static str> {
        select(vec![
            "",
            " xmlns=\"urn:nos:ex416\"",
            " xmlns=\"\"",
            " xmlns=\"urn:autre\"",
            " attr=\"v\"",
        ])
    }

    fn node_filter() -> impl Strategy<Value = String> {
        let leaf = (filter_names(), filter_texts(), space_filter()).prop_map(|(n, t, e)| {
            if t.is_empty() {
                format!("<{n}{e}/>")
            } else {
                format!("<{n}{e}>{t}</{n}>")
            }
        });
        leaf.prop_recursive(3, 12, 3, |internal| {
            (filter_names(), vec_de(internal, 0..3), space_filter())
                .prop_map(|(n, children, e)| format!("<{n}{e}>{}</{n}>", children.concat()))
        })
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 16, failure_persistence: None, ..ProptestConfig::default() })]

        // exigence: BRIEF-TEST-7
        #[test]
        fn filtre_aleatoires_sans_panique(node in node_filter(), avec_get in proptest::bool::ANY) {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap_or_else(|e| panic!("runtime : {e}"));
            let response = runtime.block_on(async {
                let bench = Bench::new();
                let a = bench.session(101, "alice");
                let filter = format!("<filter type=\"subtree\">{node}</filter>");
                let content = if avec_get {
                    format!("<get>{filter}</get>")
                } else {
                    get_config("running", &filter)
                };
                let id = MESSAGES.fetch_add(1, Ordering::SeqCst);
                let message = format!("<rpc xmlns=\"{NS_BASE}\" message-id=\"{id}\">{content}</rpc>");
                let r = bench.ops.process_rpc(message.as_bytes(), &a).await;
                String::from_utf8_lossy(&r.xml).into_owned()
            });
            let read_data = parse_xml(&response);
            prop_assert!(read_data.is_ok(), "unreadable response : {}", response);
            let root = read_data.unwrap_or_default();
            prop_assert_eq!(root.name.as_str(), "rpc-reply");
            let a_data = root.child("data").is_some();
            let a_erreur = root.child("rpc-error").is_some();
            prop_assert!(a_data || a_erreur, "neither data nor error : {}", response);
        }
    }

    // ================================================================== W: editing (§7.2, §8.2, §8.5)

    // exigence: RFC6241-7.2-MUST-2, BRIEF-SIG-1
    #[tokio::test]
    async fn edit_config_merge_reached_device() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        // Device: the value changes in the copy, a single transaction, the applied plan is the one
        // that was prepared (the test core refuses another plan).
        let r = bench
            .rpc(&a, &edit_device("running", "", &[("sim1", 9000)]))
            .await;
        wait_ok(&r);
        assert_eq!(bench.core.mtu_device("sim1").as_deref(), Some("9000"));
        assert_eq!(bench.core.mtu_device("sim2").as_deref(), Some("1500"));
        let applied_list = bench.core.applied_list();
        assert_eq!(applied_list.len(), 1, "one M4 transaction");
        assert_eq!(applied_list[0].devices, vec![device_id("sim1")]);
        assert!(
            !applied_list[0].load.is_empty(),
            "the load received by the device"
        );
        assert!(
            applied_list[0].message.starts_with("netconf edit-config"),
            "commit message : {}",
            applied_list[0].message
        );
        let _ = (applied_list[0].fingerprint, applied_list[0].transaction);
        // Server: the merge changes the value of running, without touching candidate.
        let r = bench
            .rpc(&a, &edit_top("running", "", "<nom>neuf</nom>"))
            .await;
        wait_ok(&r);
        assert_eq!(
            bench.core.value_running("/ex:top/nom").as_deref(),
            Some("neuf")
        );
        assert_eq!(
            bench.core.value_candidate("/ex:top/nom").as_deref(),
            Some("neuf"),
            "clean candidate follows running in the test core"
        );
        assert_eq!(bench.core.call_count("modifier_candidate"), 0);
        assert_eq!(bench.core.call_count("apply_plan"), 2);
    }

    // exigence: RFC6241-7.2-MUST-2
    #[tokio::test]
    async fn edit_config_create_on_existing() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let r = bench
            .rpc(
                &a,
                &edit_top("running", "", "<nom nc:operation=\"create\">z</nom>"),
            )
            .await;
        wait_error(&r, &["data-exists"]);
        assert_eq!(
            bench.core.value_running("/ex:top/nom").as_deref(),
            Some("coeur")
        );
        // On an absent node, `create` succeeds (the witness).
        let r = bench
            .rpc(
                &a,
                &edit_top(
                    "running",
                    "",
                    "<item nc:operation=\"create\"><name>eth9</name><mtu>1280</mtu></item>",
                ),
            )
            .await;
        wait_ok(&r);
        assert_eq!(
            bench
                .core
                .value_running("/ex:top/item[name='eth9']/mtu")
                .as_deref(),
            Some("1280")
        );
    }

    // exigence: RFC6241-7.2-MUST-2
    #[tokio::test]
    async fn edit_config_delete_and_remove_absent() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let r = bench
            .rpc(
                &a,
                &edit_top(
                    "running",
                    "",
                    "<item nc:operation=\"delete\"><name>eth9</name></item>",
                ),
            )
            .await;
        wait_error(&r, &["data-missing"]);
        let r = bench
            .rpc(
                &a,
                &edit_top(
                    "running",
                    "",
                    "<item nc:operation=\"remove\"><name>eth9</name></item>",
                ),
            )
            .await;
        wait_ok(&r);
        // `delete` of a present entry succeeds: eth2 disappears.
        let r = bench
            .rpc(
                &a,
                &edit_top(
                    "running",
                    "",
                    "<item nc:operation=\"delete\"><name>eth2</name></item>",
                ),
            )
            .await;
        wait_ok(&r);
        let tree = bench.core.running_server();
        assert_eq!(
            entry_keys(&tree, "/ex:top", "item", "name"),
            vec!["eth0", "eth1"]
        );
    }

    // exigence: RFC6241-7.2-MUST-2
    #[tokio::test]
    async fn edit_config_replace_list() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let r = bench
            .rpc(
                &a,
                &edit_top(
                    "running",
                    "",
                    "<groupe nc:operation=\"replace\"><membre><id>m3</id><val>v3</val></membre></groupe>",
                ),
            )
            .await;
        wait_ok(&r);
        let tree = bench.core.running_server();
        assert_eq!(
            entry_keys(&tree, "/ex:top/groupe", "membre", "id"),
            vec!["m3"],
            "the entries not sent disappear"
        );
        // The rest of `top` is not touched.
        assert_eq!(text_of(&tree, "/ex:top/nom").as_deref(), Some("coeur"));
        assert_eq!(entry_keys(&tree, "/ex:top", "item", "name").len(), 3);
    }

    // exigence: RFC6241-7.2-MUST-1, RFC6241-7.2-MUST-2
    #[tokio::test]
    async fn edit_config_unknown_namespace_and_invalid_value() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let r = bench
            .rpc(
                &a,
                &edit_config(
                    "running",
                    "",
                    "<top xmlns=\"urn:nos:inconnu\"><nom>x</nom></top>",
                ),
            )
            .await;
        wait_error(&r, &["unknown-namespace"]);
        let r = bench
            .rpc(&a, &edit_top("running", "", "<niveau>99</niveau>"))
            .await;
        wait_error(&r, &["invalid-value"]);
        assert_eq!(
            bench.core.value_running("/ex:top/nom").as_deref(),
            Some("coeur")
        );
        assert!(bench.core.value_running("/ex:top/niveau").is_none());
        assert_eq!(bench.core.call_count("apply_plan"), 0);
    }

    // exigence: RFC6241-7.2-MUST-2
    #[tokio::test]
    async fn edit_config_default_operation_none() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let none = "<default-operation>none</default-operation>";
        // Absent node, without an operation attribute: nothing is created, data-missing.
        let r = bench
            .rpc(&a, &edit_top("running", none, "<niveau>7</niveau>"))
            .await;
        wait_error(&r, &["data-missing"]);
        assert!(bench.core.value_running("/ex:top/niveau").is_none());
        // With an explicit operation, the edit passes (the witness).
        let r = bench
            .rpc(
                &a,
                &edit_top("running", none, "<nom nc:operation=\"merge\">neuf</nom>"),
            )
            .await;
        wait_ok(&r);
        assert_eq!(
            bench.core.value_running("/ex:top/nom").as_deref(),
            Some("neuf")
        );
    }

    // exigence: NSO-NB-NCCAPA-05
    #[tokio::test]
    async fn edit_config_test_only() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let test = "<test-option>test-only</test-option>";
        let r = bench
            .rpc(&a, &edit_top("running", test, "<nom>temporaire</nom>"))
            .await;
        wait_ok(&r);
        assert_eq!(
            bench.core.value_running("/ex:top/nom").as_deref(),
            Some("coeur"),
            "test-only writes nothing"
        );
        assert_eq!(bench.core.call_count("apply_plan"), 0);
        // An invalid edit is refused by the test.
        let r = bench.rpc(&a, &edit_top("running", test, "<b>0</b>")).await;
        wait_one_error(&r);
        assert_eq!(bench.core.value_running("/ex:top/b").as_deref(), Some("2"));
        // Without test-only the same valid edit is written (the witness).
        let r = bench
            .rpc(&a, &edit_top("running", "", "<nom>temporaire</nom>"))
            .await;
        wait_ok(&r);
        assert_eq!(
            bench.core.value_running("/ex:top/nom").as_deref(),
            Some("temporaire")
        );
    }

    // exigence: NSO-NB-NCCAPA-03
    #[tokio::test]
    async fn edit_config_error_option_all_or_nothing() {
        // Two devices touched, `sim2` refuses: none changes, whatever the error option
        // (the WP402 contract refuses `stop-on-error` and `continue-on-error`; the WP416T spec wants all
        // or nothing: in both cases, an error and no change).
        for option in [
            "",
            "<error-option>rollback-on-error</error-option>",
            "<error-option>stop-on-error</error-option>",
            "<error-option>continue-on-error</error-option>",
        ] {
            let bench = Bench::new();
            bench.core.refuse_device("sim2");
            let a = bench.session(101, "alice");
            let r = bench
                .rpc(
                    &a,
                    &edit_device("running", option, &[("sim1", 9000), ("sim2", 9000)]),
                )
                .await;
            wait_one_error(&r);
            assert_eq!(
                bench.core.mtu_device("sim1").as_deref(),
                Some("1500"),
                "sim1 unchanged (option '{option}') : {}",
                r.raw
            );
            assert_eq!(bench.core.mtu_device("sim2").as_deref(), Some("1500"));
            assert!(bench.core.applied_list().is_empty(), "option '{option}'");
        }
        // Without refusal, the two devices change together in a single transaction (rollback-on-error
        // is accepted by the contract).
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let r = bench
            .rpc(
                &a,
                &edit_device(
                    "running",
                    "<error-option>rollback-on-error</error-option>",
                    &[("sim1", 9000), ("sim2", 8000)],
                ),
            )
            .await;
        wait_ok(&r);
        assert_eq!(bench.core.mtu_device("sim1").as_deref(), Some("9000"));
        assert_eq!(bench.core.mtu_device("sim2").as_deref(), Some("8000"));
        assert_eq!(
            bench.core.applied_list().len(),
            1,
            "one transaction for both"
        );
    }

    // exigence: RFC7950-7.7.9-MUST-1
    #[tokio::test]
    async fn edit_config_insert_first_leaf_list() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let r = bench
            .rpc(
                &a,
                &edit_top("running", "", "<tags yang:insert=\"first\">bleu</tags>"),
            )
            .await;
        wait_ok(&r);
        let tree = bench.core.running_server();
        assert_eq!(
            child_values(&tree, "/ex:top", "tags"),
            vec!["bleu", "rouge", "vert"],
            "insert=first puts the entry at the head"
        );
        // `last` places it at the end.
        let r = bench
            .rpc(
                &a,
                &edit_top("running", "", "<tags yang:insert=\"last\">noir</tags>"),
            )
            .await;
        wait_ok(&r);
        let tree = bench.core.running_server();
        assert_eq!(
            child_values(&tree, "/ex:top", "tags"),
            vec!["bleu", "rouge", "vert", "noir"]
        );
    }

    // exigence: RFC8342-5.1.3-MUST-1, RFC7950-8.1-MUST-11
    #[tokio::test]
    async fn edit_config_violation_must_refused() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        // b must be >= a (1): b = 0 violates the `must`.
        let r = bench.rpc(&a, &edit_top("running", "", "<b>0</b>")).await;
        wait_error(&r, &["operation-failed", "invalid-value"]);
        // running remains valid and unchanged.
        assert_eq!(bench.core.value_running("/ex:top/b").as_deref(), Some("2"));
        assert!(validate_complete(&bench.core.running_server(), &options_validation()).is_ok());
        assert!(bench.core.applied_list().is_empty());
    }

    // ================================================================== K: copy and deletion

    // exigence: BRIEF-TEST-1
    #[tokio::test]
    async fn copy_config_candidate_to_running() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let r = bench
            .rpc(&a, &edit_top("candidate", "", "<nom>cand</nom>"))
            .await;
        wait_ok(&r);
        assert_eq!(
            bench.core.value_running("/ex:top/nom").as_deref(),
            Some("coeur")
        );
        let r = bench
            .rpc(
                &a,
                "<copy-config><target><running/></target><source><candidate/></source></copy-config>",
            )
            .await;
        wait_ok(&r);
        assert_eq!(
            bench.core.value_running("/ex:top/nom").as_deref(),
            Some("cand")
        );
        // running equals candidate for the rest of the configuration.
        assert_eq!(
            entry_keys(&bench.core.running_server(), "/ex:top", "item", "name"),
            entry_keys(&bench.core.candidate_server(), "/ex:top", "item", "name")
        );
        let r = bench
            .rpc(&a, &get_config("running", &filter_top("<nom/>")))
            .await;
        assert_eq!(
            top_of(&r).text_of("nom").as_deref(),
            Some("cand"),
            "{}",
            r.raw
        );
    }

    // exigence: RFC6241-7.3-MUST-1
    #[tokio::test]
    async fn copy_config_same_source_and_target() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        for ds in ["running", "candidate"] {
            let r = bench
                .rpc(
                    &a,
                    &format!(
                        "<copy-config><target><{ds}/></target><source><{ds}/></source></copy-config>"
                    ),
                )
                .await;
            wait_error(&r, &["invalid-value"]);
        }
        assert_eq!(bench.core.call_count("apply_plan"), 0);
    }

    // exigence: NSO-NB-NCEXT-01
    #[tokio::test]
    async fn delete_config_refused() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        for ds in ["running", "candidate"] {
            let r = bench
                .rpc(
                    &a,
                    &format!("<delete-config><target><{ds}/></target></delete-config>"),
                )
                .await;
            wait_error(&r, &["operation-not-supported"]);
        }
        // Nothing is deleted.
        assert_eq!(
            bench.core.value_running("/ex:top/nom").as_deref(),
            Some("coeur")
        );
        assert_eq!(
            bench.core.value_candidate("/ex:top/nom").as_deref(),
            Some("coeur")
        );
        assert_eq!(bench.core.call_count("apply_plan"), 0);
    }

    // ================================================================== L: locks

    // exigence: RFC6241-7.5-MUST-1, RFC6241-7.5-MUST-5
    #[tokio::test]
    async fn lock_refused_if_already_held() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let b = bench.session(102, "bob");
        let r = bench.rpc(&a, &lock("running")).await;
        wait_ok(&r);
        let r = bench.rpc(&b, &lock("running")).await;
        wait_error(&r, &["lock-denied"]);
        let info = r.errors()[0]
            .child("error-info")
            .unwrap_or_else(|| panic!("error-info expected : {}", r.raw));
        assert_eq!(
            info.text_of("session-id").as_deref(),
            Some("101"),
            "{}",
            r.raw
        );
        assert!(!r.raw.contains("<ok"), "{}", r.raw);
    }

    // exigence: RFC6241-7.5-MUST-2, RFC6241-7.5-MUST-3
    #[tokio::test]
    async fn lock_blocks_other_writes() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let b = bench.session(102, "bob");
        wait_ok(&bench.rpc(&a, &lock("running")).await);
        // Another NETCONF session cannot write.
        let r = bench
            .rpc(&b, &edit_top("running", "", "<nom>pirate</nom>"))
            .await;
        wait_error(&r, &["in-use", "lock-denied"]);
        assert_eq!(
            bench.core.value_running("/ex:top/nom").as_deref(),
            Some("coeur")
        );
        // The lock is the core's, shared with the other listeners: a write by the CLI or
        // RESTCONF (identity without the session of A) is refused too.
        let lock = bench.core.lock(Datastore::Running);
        assert_eq!(lock.map(|v| v.session), Some(101));
        let restconf = Identity::new_value(
            "carole",
            Method::Password,
            test_address(),
            Listener::Restconf,
        );
        let denial = bench.core.prepare_plan(&restconf, Vec::new()).await;
        assert!(
            matches!(
                denial,
                Err(NorthError::Protocol {
                    label: ErrorLabel::InUse | ErrorLabel::LockDenied,
                    ..
                })
            ),
            "{denial:?}"
        );
        // Session A, which holds the lock, writes normally.
        wait_ok(
            &bench
                .rpc(&a, &edit_top("running", "", "<nom>alice</nom>"))
                .await,
        );
        assert_eq!(
            bench.core.value_running("/ex:top/nom").as_deref(),
            Some("alice")
        );
    }

    // exigence: RFC6241-7.5-MUST-4
    #[tokio::test]
    async fn lock_candidate_modified_refused() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let b = bench.session(102, "bob");
        // candidate is clean: the lock passes (the witness), then is released.
        wait_ok(&bench.rpc(&b, &lock("candidate")).await);
        wait_ok(&bench.rpc(&b, &unlock("candidate")).await);
        // A modifies candidate: B's lock is refused.
        wait_ok(
            &bench
                .rpc(&a, &edit_top("candidate", "", "<nom>cand</nom>"))
                .await,
        );
        let r = bench.rpc(&b, &lock("candidate")).await;
        wait_error(&r, &["lock-denied"]);
        assert!(bench.core.lock(Datastore::Candidate).is_none());
    }

    // exigence: RFC6241-7.6-MUST-1
    #[tokio::test]
    async fn unlock_ok_and_not_held() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let b = bench.session(102, "bob");
        wait_ok(&bench.rpc(&a, &lock("running")).await);
        // Another cannot release A's lock.
        let r = bench.rpc(&b, &unlock("running")).await;
        wait_one_error(&r);
        assert_eq!(
            bench.core.lock(Datastore::Running).map(|v| v.session),
            Some(101)
        );
        wait_ok(&bench.rpc(&a, &unlock("running")).await);
        assert!(bench.core.lock(Datastore::Running).is_none());
        // Lock not held: operation-failed.
        let r = bench.rpc(&a, &unlock("running")).await;
        wait_error(&r, &["operation-failed"]);
    }

    // exigence: RFC6241-2.1-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn lock_released_at_end_of_session() {
        let ssh = SshBench::start().await;
        // Clean close: close-session.
        let mut a = ssh.connect("alice").await;
        let id_a = a.id_session();
        wait_ok(&rpc_ssh(&mut a, &lock("running")).await);
        assert_eq!(
            ssh.bench.core.lock(Datastore::Running).map(|v| v.session),
            Some(id_a)
        );
        let r = a.close_session().await;
        assert!(r.is_ok(), "{r:?}");
        let core = Arc::clone(&ssh.bench.core);
        assert!(
            wait(Duration::from_secs(5), || core
                .lock(Datastore::Running)
                .is_none())
            .await,
            "the lock is released when the session closes"
        );
        // Drop: the connection falls without close-session.
        let mut b = ssh.connect("bob").await;
        wait_ok(&rpc_ssh(&mut b, &lock("candidate")).await);
        assert!(ssh.bench.core.lock(Datastore::Candidate).is_some());
        drop(b);
        let core = Arc::clone(&ssh.bench.core);
        assert!(
            wait(Duration::from_secs(10), || core
                .lock(Datastore::Candidate)
                .is_none())
            .await,
            "the lock is released on disconnect"
        );
        assert!(
            wait(Duration::from_secs(5), || ssh
                .bench
                .context
                .sessions
                .count()
                == 0)
            .await,
            "closed sessions leave the registry"
        );
        ssh.stop().await;
    }

    // exigence: RFC6241-7.5-MUST-1
    #[tokio::test]
    async fn lock_during_transaction_in_progress() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        // A write from another listener is in progress: the lock is refused, never taken in the middle.
        bench.core.simulate_transaction_in_progress(true);
        let r = bench.rpc(&a, &lock("running")).await;
        wait_error(&r, &["lock-denied"]);
        assert!(bench.core.lock(Datastore::Running).is_none());
        // Transaction finished, the lock passes.
        bench.core.simulate_transaction_in_progress(false);
        wait_ok(&bench.rpc(&a, &lock("running")).await);
        assert!(bench.core.lock(Datastore::Running).is_some());
    }

    // ================================================================== X : sessions

    // exigence: BRIEF-TEST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn kill_session_ok() {
        let ssh = SshBench::start().await;
        let mut a = ssh.connect("alice").await;
        let mut b = ssh.connect("bob").await;
        let id_b = b.id_session();
        assert_ne!(a.id_session(), id_b);
        wait_ok(&rpc_ssh(&mut b, &lock("running")).await);
        let r = rpc_ssh(
            &mut a,
            &format!("<kill-session><session-id>{id_b}</session-id></kill-session>"),
        )
        .await;
        wait_ok(&r);
        // Session B is closed: an exchange fails. The transport closes the channel just after the reply
        // to kill-session, so on a slow machine one more exchange may still pass: allow 5 s, as for the locks.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut closed = false;
        while std::time::Instant::now() < deadline {
            if rpc_ssh_result(&mut b, "<get/>").await.is_err() {
                closed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(closed, "the killed session is closed");
        // Its locks are released and it leaves the registry.
        let core = Arc::clone(&ssh.bench.core);
        assert!(
            wait(Duration::from_secs(5), || core
                .lock(Datastore::Running)
                .is_none())
            .await,
            "locks of the killed session released"
        );
        assert!(
            wait(Duration::from_secs(5), || {
                ssh.bench
                    .context
                    .sessions
                    .list_entries()
                    .iter()
                    .all(|s| s.id != id_b)
            })
            .await
        );
        // A remains usable.
        wait_ok(&rpc_ssh(&mut a, &lock("running")).await);
        ssh.stop().await;
    }

    // exigence: BRIEF-TEST-1
    #[tokio::test]
    async fn kill_session_self() {
        let bench = Bench::new();
        let a = bench.session_registry("alice");
        let r = bench
            .rpc(
                &a,
                &format!(
                    "<kill-session><session-id>{}</session-id></kill-session>",
                    a.id
                ),
            )
            .await;
        wait_error(&r, &["invalid-value"]);
        // An unknown session: invalid-value too.
        let r = bench
            .rpc(
                &a,
                "<kill-session><session-id>424242</session-id></kill-session>",
            )
            .await;
        wait_error(&r, &["invalid-value"]);
        // Nothing is killed.
        assert!(
            bench
                .context
                .sessions
                .list_entries()
                .iter()
                .any(|s| s.id == a.id)
        );
    }

    // exigence: RFC6241-7.9-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn kill_session_during_confirmed_commit() {
        let ssh = SshBench::start().await;
        let mut a = ssh.connect("alice").await;
        let mut b = ssh.connect("bob").await;
        let id_b = b.id_session();
        wait_ok(&rpc_ssh(&mut b, &edit_top("candidate", "", "<nom>essai</nom>")).await);
        let r = rpc_ssh(
            &mut b,
            "<commit><confirmed/><confirm-timeout>600</confirm-timeout></commit>",
        )
        .await;
        wait_ok(&r);
        assert_eq!(
            ssh.bench.core.value_running("/ex:top/nom").as_deref(),
            Some("essai")
        );
        wait_ok(
            &rpc_ssh(
                &mut a,
                &format!("<kill-session><session-id>{id_b}</session-id></kill-session>"),
            )
            .await,
        );
        let core = Arc::clone(&ssh.bench.core);
        assert!(
            wait(Duration::from_secs(5), || {
                core.value_running("/ex:top/nom").as_deref() == Some("coeur")
            })
            .await,
            "the earlier config is restored"
        );
        assert!(!ssh.bench.core.confirmation_pending());
        ssh.stop().await;
    }

    // ================================================================== P: candidate and commit

    // exigence: BRIEF-TEST-1
    #[tokio::test]
    async fn candidate_edit_then_read() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        wait_ok(
            &bench
                .rpc(&a, &edit_top("candidate", "", "<nom>cand</nom>"))
                .await,
        );
        let r = bench
            .rpc(&a, &get_config("candidate", &filter_top("<nom/>")))
            .await;
        assert_eq!(
            top_of(&r).text_of("nom").as_deref(),
            Some("cand"),
            "{}",
            r.raw
        );
        let r = bench
            .rpc(&a, &get_config("running", &filter_top("<nom/>")))
            .await;
        assert_eq!(
            top_of(&r).text_of("nom").as_deref(),
            Some("coeur"),
            "{}",
            r.raw
        );
        assert_eq!(
            bench.core.value_running("/ex:top/nom").as_deref(),
            Some("coeur")
        );
        assert_eq!(bench.core.call_count("apply_plan"), 0);
    }

    // exigence: RFC6241-8.3.1-MUST-1
    #[tokio::test]
    async fn candidate_shared_between_sessions() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let b = bench.session(102, "bob");
        wait_ok(
            &bench
                .rpc(&a, &edit_top("candidate", "", "<nom>de-a</nom>"))
                .await,
        );
        wait_ok(
            &bench
                .rpc(&b, &edit_top("candidate", "", "<niveau>8</niveau>"))
                .await,
        );
        for s in [&a, &b] {
            let r = bench
                .rpc(s, &get_config("candidate", &filter_top("<nom/><niveau/>")))
                .await;
            let top = top_of(&r);
            assert_eq!(top.text_of("nom").as_deref(), Some("de-a"), "{}", r.raw);
            assert_eq!(top.text_of("niveau").as_deref(), Some("8"), "{}", r.raw);
        }
    }

    // exigence: RFC6241-8.3.4.1-MUST-2
    #[tokio::test]
    async fn commit_succeeded() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        wait_ok(
            &bench
                .rpc(&a, &edit_top("candidate", "", "<nom>cand</nom>"))
                .await,
        );
        wait_ok(
            &bench
                .rpc(&a, &edit_device("candidate", "", &[("sim1", 9000)]))
                .await,
        );
        assert_eq!(
            bench.core.value_running("/ex:top/nom").as_deref(),
            Some("coeur")
        );
        wait_ok(&bench.rpc(&a, "<commit/>").await);
        assert_eq!(
            bench.core.value_running("/ex:top/nom").as_deref(),
            Some("cand")
        );
        assert_eq!(bench.core.mtu_device("sim1").as_deref(), Some("9000"));
        let applied_list = bench.core.applied_list();
        assert_eq!(applied_list.len(), 1, "one commit, one transaction");
        assert!(
            applied_list[0].message.starts_with("netconf commit"),
            "{}",
            applied_list[0].message
        );
        let r = bench
            .rpc(&a, &get_config("running", &filter_top("<nom/>")))
            .await;
        assert_eq!(
            top_of(&r).text_of("nom").as_deref(),
            Some("cand"),
            "{}",
            r.raw
        );
    }

    // exigence: RFC6241-8.3.4.1-MUST-1
    #[tokio::test]
    async fn commit_failure_device() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        bench.core.refuse_device("sim2");
        wait_ok(
            &bench
                .rpc(&a, &edit_top("candidate", "", "<nom>cand</nom>"))
                .await,
        );
        wait_ok(
            &bench
                .rpc(
                    &a,
                    &edit_device("candidate", "", &[("sim1", 9000), ("sim2", 9000)]),
                )
                .await,
        );
        let r = bench.rpc(&a, "<commit/>").await;
        wait_one_error(&r);
        // running and the devices are unchanged.
        assert_eq!(
            bench.core.value_running("/ex:top/nom").as_deref(),
            Some("coeur")
        );
        assert_eq!(bench.core.mtu_device("sim1").as_deref(), Some("1500"));
        assert_eq!(bench.core.mtu_device("sim2").as_deref(), Some("1500"));
        assert!(bench.core.applied_list().is_empty());
    }

    // exigence: RFC6241-8.3.4.1-MUST-3
    #[tokio::test]
    async fn commit_lock_other_session() {
        for ds in ["running", "candidate"] {
            let bench = Bench::new();
            let a = bench.session(101, "alice");
            let b = bench.session(102, "bob");
            wait_ok(
                &bench
                    .rpc(&a, &edit_top("candidate", "", "<nom>cand</nom>"))
                    .await,
            );
            // B cannot lock a modified candidate: we lock running, or have
            // candidate locked by B before A's modification.
            if ds == "candidate" {
                wait_ok(&bench.rpc(&a, "<discard-changes/>").await);
                wait_ok(&bench.rpc(&b, &lock("candidate")).await);
                // A writes into the test core: candidate locked by B, the modification is refused,
                // so the state is prepared by the modification of the core before the lock.
                bench.core.set_running("/ex:top/niveau", "6");
            } else {
                wait_ok(&bench.rpc(&b, &lock("running")).await);
            }
            let r = bench.rpc(&a, "<commit/>").await;
            wait_error(&r, &["in-use", "lock-denied"]);
            assert_eq!(bench.core.call_count("apply_plan"), 0, "lock on {ds}");
        }
    }

    // exigence: BRIEF-TEST-1
    #[tokio::test]
    async fn discard_changes() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        wait_ok(
            &bench
                .rpc(&a, &edit_top("candidate", "", "<nom>cand</nom>"))
                .await,
        );
        assert_eq!(
            bench.core.value_candidate("/ex:top/nom").as_deref(),
            Some("cand")
        );
        wait_ok(&bench.rpc(&a, "<discard-changes/>").await);
        assert_eq!(
            bench.core.value_candidate("/ex:top/nom").as_deref(),
            Some("coeur")
        );
        let r = bench
            .rpc(&a, &get_config("candidate", &filter_top("<nom/>")))
            .await;
        assert_eq!(
            top_of(&r).text_of("nom").as_deref(),
            Some("coeur"),
            "{}",
            r.raw
        );
        assert_eq!(
            bench.core.value_running("/ex:top/nom").as_deref(),
            Some("coeur")
        );
    }

    // exigence: NSO-NB-NCCAPA-05
    #[tokio::test]
    async fn validate_candidate() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        // valid candidate: <ok/>.
        wait_ok(
            &bench
                .rpc(&a, "<validate><source><candidate/></source></validate>")
                .await,
        );
        // candidate that violates the `must`: rpc-error.
        wait_ok(&bench.rpc(&a, &edit_top("candidate", "", "<b>0</b>")).await);
        let r = bench
            .rpc(&a, "<validate><source><candidate/></source></validate>")
            .await;
        wait_one_error(&r);
        assert_eq!(r.app_tag().as_deref(), Some("b-trop-petit"), "{}", r.raw);
        // Corrected, it becomes valid again.
        wait_ok(&bench.rpc(&a, &edit_top("candidate", "", "<b>3</b>")).await);
        wait_ok(
            &bench
                .rpc(&a, "<validate><source><candidate/></source></validate>")
                .await,
        );
        // Nothing was written to running.
        assert_eq!(bench.core.value_running("/ex:top/b").as_deref(), Some("2"));
        assert!(bench.core.applied_list().is_empty());
    }

    // ================================================================== Y: confirmed commit

    // exigence: RFC6241-8.4.1-MUST-1
    #[tokio::test]
    async fn commit_confirmed_return_after_timeout() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        wait_ok(
            &bench
                .rpc(&a, &edit_top("candidate", "", "<nom>essai</nom>"))
                .await,
        );
        wait_ok(
            &bench
                .rpc(&a, &edit_device("candidate", "", &[("sim1", 9000)]))
                .await,
        );
        let r = bench
            .rpc(
                &a,
                "<commit><confirmed/><confirm-timeout>2</confirm-timeout></commit>",
            )
            .await;
        wait_ok(&r);
        assert_eq!(
            bench.core.value_running("/ex:top/nom").as_deref(),
            Some("essai")
        );
        assert_eq!(bench.core.mtu_device("sim1").as_deref(), Some("9000"));
        let applied_list = bench.core.applied_list();
        assert_eq!(
            applied_list[0].confirmed.as_ref().map(|c| c.timeout),
            Some(Duration::from_secs(2))
        );
        // One second later: not too early (deadline at 2 s).
        bench.core.advance(1);
        assert_eq!(
            bench.core.value_running("/ex:top/nom").as_deref(),
            Some("essai")
        );
        assert!(bench.core.confirmation_pending());
        // Three seconds in total: the deadline has passed, everything returns to the earlier state.
        bench.core.advance(2);
        assert_eq!(
            bench.core.value_running("/ex:top/nom").as_deref(),
            Some("coeur")
        );
        assert_eq!(bench.core.mtu_device("sim1").as_deref(), Some("1500"));
        assert!(!bench.core.confirmation_pending());
        assert_eq!(bench.core.returns(), 1);
    }

    // exigence: RFC6241-8.4.1-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn commit_confirmed_without_persist_same_session() {
        let ssh = SshBench::start().await;
        let mut a = ssh.connect("alice").await;
        let mut b = ssh.connect("bob").await;
        wait_ok(&rpc_ssh(&mut a, &edit_top("candidate", "", "<nom>essai</nom>")).await);
        wait_ok(
            &rpc_ssh(
                &mut a,
                "<commit><confirmed/><confirm-timeout>60</confirm-timeout></commit>",
            )
            .await,
        );
        // Another session does not confirm.
        let r = rpc_ssh(&mut b, "<commit/>").await;
        wait_one_error(&r);
        assert!(ssh.bench.core.confirmation_pending());
        // The same session confirms.
        wait_ok(&rpc_ssh(&mut a, "<commit/>").await);
        assert!(!ssh.bench.core.confirmation_pending());
        // The timeout passes: nothing is cancelled.
        ssh.bench.core.advance(1000);
        assert_eq!(
            ssh.bench.core.value_running("/ex:top/nom").as_deref(),
            Some("essai")
        );
        assert_eq!(ssh.bench.core.returns(), 0);
        ssh.stop().await;
    }

    // exigence: RFC6241-8.4.1-MUST-3
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn commit_confirmed_persist_id() {
        let ssh = SshBench::start().await;
        let mut a = ssh.connect("alice").await;
        let mut b = ssh.connect("bob").await;
        wait_ok(&rpc_ssh(&mut a, &edit_top("candidate", "", "<nom>essai</nom>")).await);
        wait_ok(
            &rpc_ssh(
                &mut a,
                "<commit><confirmed/><confirm-timeout>60</confirm-timeout><persist>abc</persist></commit>",
            )
            .await,
        );
        // A wrong persist-id is refused and the commit remains pending.
        let r = rpc_ssh(&mut b, "<commit><persist-id>zzz</persist-id></commit>").await;
        wait_error(&r, &["invalid-value"]);
        assert!(ssh.bench.core.confirmation_pending());
        // Without persist-id: refused too (the commit has a persist).
        let r = rpc_ssh(&mut b, "<commit/>").await;
        wait_one_error(&r);
        assert!(ssh.bench.core.confirmation_pending());
        // The right persist-id, from another session: confirmed.
        wait_ok(&rpc_ssh(&mut b, "<commit><persist-id>abc</persist-id></commit>").await);
        assert!(!ssh.bench.core.confirmation_pending());
        ssh.bench.core.advance(1000);
        assert_eq!(
            ssh.bench.core.value_running("/ex:top/nom").as_deref(),
            Some("essai")
        );
        ssh.stop().await;
    }

    // exigence: RFC6241-8.4.1-MUST-4
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn commit_confirmed_session_closed() {
        let ssh = SshBench::start().await;
        // Without persist: closing the session restores the config.
        let mut a = ssh.connect("alice").await;
        wait_ok(&rpc_ssh(&mut a, &edit_top("candidate", "", "<nom>essai</nom>")).await);
        wait_ok(
            &rpc_ssh(
                &mut a,
                "<commit><confirmed/><confirm-timeout>600</confirm-timeout></commit>",
            )
            .await,
        );
        assert_eq!(
            ssh.bench.core.value_running("/ex:top/nom").as_deref(),
            Some("essai")
        );
        let r = a.close_session().await;
        assert!(r.is_ok(), "{r:?}");
        let core = Arc::clone(&ssh.bench.core);
        assert!(
            wait(Duration::from_secs(5), || {
                core.value_running("/ex:top/nom").as_deref() == Some("coeur")
            })
            .await,
            "config restored when the session closes"
        );
        // With persist: nothing is restored while the timeout runs.
        let mut c = ssh.connect("carole").await;
        wait_ok(&rpc_ssh(&mut c, &edit_top("candidate", "", "<nom>durable</nom>")).await);
        wait_ok(
            &rpc_ssh(
                &mut c,
                "<commit><confirmed/><confirm-timeout>600</confirm-timeout><persist>p1</persist></commit>",
            )
            .await,
        );
        let r = c.close_session().await;
        assert!(r.is_ok(), "{r:?}");
        let core = Arc::clone(&ssh.bench.core);
        assert!(
            wait(Duration::from_secs(5), || core
                .call_count("session_terminee")
                >= 2)
            .await,
            "the end of session is reported to the core"
        );
        assert_eq!(
            ssh.bench.core.value_running("/ex:top/nom").as_deref(),
            Some("durable")
        );
        assert!(ssh.bench.core.confirmation_pending());
        // The timeout expired, the rollback takes place.
        ssh.bench.core.advance(601);
        assert_eq!(
            ssh.bench.core.value_running("/ex:top/nom").as_deref(),
            Some("coeur")
        );
        ssh.stop().await;
    }

    // exigence: RFC6241-8.4.1-MUST-5
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn commit_confirmed_restart() {
        // Without persist: stopping the server closes the sessions, the unconfirmed commit is cancelled.
        let ssh = SshBench::start().await;
        let mut a = ssh.connect("alice").await;
        wait_ok(&rpc_ssh(&mut a, &edit_top("candidate", "", "<nom>essai</nom>")).await);
        wait_ok(
            &rpc_ssh(
                &mut a,
                "<commit><confirmed/><confirm-timeout>600</confirm-timeout></commit>",
            )
            .await,
        );
        assert_eq!(
            ssh.bench.core.value_running("/ex:top/nom").as_deref(),
            Some("essai")
        );
        let core = Arc::clone(&ssh.bench.core);
        let folder = ssh.folder.clone();
        ssh.server.stop().await;
        assert!(
            wait(Duration::from_secs(5), || {
                core.value_running("/ex:top/nom").as_deref() == Some("coeur")
            })
            .await,
            "server stop : config restored"
        );
        let _ = std::fs::remove_dir_all(&folder);

        // With persist: the commit survives the server stop and the restart (resumption of the storage
        // by the core) restores it.
        let ssh = SshBench::start().await;
        let mut c = ssh.connect("carole").await;
        wait_ok(&rpc_ssh(&mut c, &edit_top("candidate", "", "<nom>durable</nom>")).await);
        wait_ok(
            &rpc_ssh(
                &mut c,
                "<commit><confirmed/><confirm-timeout>600</confirm-timeout><persist>r1</persist></commit>",
            )
            .await,
        );
        let core = Arc::clone(&ssh.bench.core);
        let folder = ssh.folder.clone();
        ssh.server.stop().await;
        assert!(core.confirmation_pending(), "persist survives the stop");
        assert_eq!(
            core.value_running("/ex:top/nom").as_deref(),
            Some("durable")
        );
        core.restart_server();
        assert_eq!(core.value_running("/ex:top/nom").as_deref(), Some("coeur"));
        let _ = std::fs::remove_dir_all(&folder);
    }

    // exigence: RFC6241-8.4.4.1-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancel_commit_without_persist_id() {
        let ssh = SshBench::start().await;
        let mut a = ssh.connect("alice").await;
        let mut b = ssh.connect("bob").await;
        wait_ok(&rpc_ssh(&mut a, &edit_top("candidate", "", "<nom>essai</nom>")).await);
        wait_ok(
            &rpc_ssh(
                &mut a,
                "<commit><confirmed/><confirm-timeout>600</confirm-timeout></commit>",
            )
            .await,
        );
        // Another session cannot cancel.
        let r = rpc_ssh(&mut b, "<cancel-commit/>").await;
        wait_one_error(&r);
        assert_eq!(
            ssh.bench.core.value_running("/ex:top/nom").as_deref(),
            Some("essai")
        );
        // The same session cancels: restoration.
        wait_ok(&rpc_ssh(&mut a, "<cancel-commit/>").await);
        assert_eq!(
            ssh.bench.core.value_running("/ex:top/nom").as_deref(),
            Some("coeur")
        );
        assert!(!ssh.bench.core.confirmation_pending());
        ssh.stop().await;
    }

    // exigence: RFC6241-8.4.4.1-MUST-2
    #[tokio::test]
    async fn cancel_commit_persist_id_wrong() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let b = bench.session(102, "bob");
        wait_ok(
            &bench
                .rpc(&a, &edit_top("candidate", "", "<nom>essai</nom>"))
                .await,
        );
        wait_ok(
            &bench
                .rpc(
                    &a,
                    "<commit><confirmed/><confirm-timeout>600</confirm-timeout><persist>abc</persist></commit>",
                )
                .await,
        );
        let r = bench
            .rpc(
                &b,
                "<cancel-commit><persist-id>zzz</persist-id></cancel-commit>",
            )
            .await;
        wait_error(&r, &["invalid-value"]);
        assert!(bench.core.confirmation_pending());
        assert_eq!(
            bench.core.value_running("/ex:top/nom").as_deref(),
            Some("essai")
        );
        // The right persist-id, from another session: cancelled.
        wait_ok(
            &bench
                .rpc(
                    &b,
                    "<cancel-commit><persist-id>abc</persist-id></cancel-commit>",
                )
                .await,
        );
        assert_eq!(
            bench.core.value_running("/ex:top/nom").as_deref(),
            Some("coeur")
        );
    }

    // exigence: RFC6241-8.4.1-MUST-1
    #[tokio::test]
    async fn commit_confirmed_default_timeout_600_s() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        wait_ok(
            &bench
                .rpc(&a, &edit_top("candidate", "", "<nom>essai</nom>"))
                .await,
        );
        wait_ok(&bench.rpc(&a, "<commit><confirmed/></commit>").await);
        // The value read from the state of the pending commit, without waiting.
        let state = bench
            .core
            .confirmation_state()
            .await
            .unwrap_or_else(|e| panic!("confirmation state : {e:?}"))
            .unwrap_or_else(|| panic!("a confirmed commit is pending"));
        assert_eq!(state.seconds_remaining, 600);
        assert_eq!(state.persist, None);
        assert_eq!(state.user, "alice");
        let applied_list = bench.core.applied_list();
        assert_eq!(
            applied_list[0].confirmed,
            Some(ConfirmedNorthbound {
                timeout: Duration::from_secs(600),
                persist: None
            })
        );
        // An explicit confirm-timeout is passed through as is.
        bench.core.advance(1000);
        wait_ok(
            &bench
                .rpc(&a, &edit_top("candidate", "", "<nom>autre</nom>"))
                .await,
        );
        wait_ok(
            &bench
                .rpc(
                    &a,
                    "<commit><confirmed/><confirm-timeout>45</confirm-timeout></commit>",
                )
                .await,
        );
        let state = bench
            .core
            .confirmation_state()
            .await
            .unwrap_or_else(|e| panic!("confirmation state : {e:?}"))
            .unwrap_or_else(|| panic!("a confirmed commit is pending"));
        assert_eq!(state.seconds_remaining, 45);
    }

    // ================================================================== V : with-defaults (RFC 6243)

    // exigence: RFC6243-4.1-MUST-1, RFC6243-4.1-MUST-2, RFC6243-4.3-MUST-1, RFC6243-4.3-MUST-2, RFC6243-5-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn defaults_capability_in_hello() {
        let ssh = SshBench::start().await;
        let mut a = ssh.connect("alice").await;
        // The server hello: the exact capability URI, with the parameter `basic-mode`.
        let capabilities = a.capabilities_server().to_vec();
        assert!(
            capabilities.iter().any(|c| c == URI_WITH_DEFAULTS),
            "with-defaults capability in hello : {capabilities:?}"
        );
        assert!(
            URI_WITH_DEFAULTS.contains("basic-mode=explicit"),
            "a single base mode announced"
        );
        // All the contract's capabilities are announced, in the hello too.
        for expected_value in capabilities_announced("x")
            .iter()
            .filter(|c| !c.contains("content-id="))
        {
            assert!(
                capabilities.iter().any(|c| c == expected_value),
                "{expected_value} missing from hello"
            );
        }
        // The module `ietf-netconf-with-defaults` is announced (schema list) and implemented (served).
        let r = rpc_ssh(&mut a, &get_monitoring("<schemas/>")).await;
        let schemas = schemas_announced(&r);
        assert!(
            schemas
                .iter()
                .any(|(id, _)| id == "ietf-netconf-with-defaults"),
            "with-defaults module in schemas : {schemas:?}"
        );
        let r = rpc_ssh(
            &mut a,
            &format!(
                "<get-schema xmlns=\"{NS_MONITORING}\"><identifier>ietf-netconf-with-defaults</identifier><format>yang</format></get-schema>"
            ),
        )
        .await;
        assert!(r.errors().is_empty(), "{}", r.raw);
        assert!(
            data_of(&r).text.contains("ietf-netconf-with-defaults"),
            "{}",
            r.raw
        );
        ssh.stop().await;
    }

    /// The pairs (identifier, version) of the `get` of `/netconf-state/schemas`.
    fn schemas_announced(r: &Rep) -> Vec<(String, String)> {
        data_of(r)
            .descendants("schema")
            .iter()
            .filter_map(|s| {
                Some((
                    s.text_of("identifier")?,
                    s.text_of("version").unwrap_or_default(),
                ))
            })
            .collect()
    }

    // exigence: RFC6243-2-MUST-1, RFC6243-4.5.1-MUST-3
    #[tokio::test]
    async fn defaults_without_parameter_base_mode() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let filter = filter_top("<nom/><niveau/>");
        // Explicit base mode: `level` never written is not reported.
        let r = bench.rpc(&a, &get_config("running", &filter)).await;
        assert!(top_of(&r).child("niveau").is_none(), "{}", r.raw);
        // Same response with `explicit` requested: this is the base mode.
        let explicit = format!(
            "<get-config><source><running/></source>{filter}{}</get-config>",
            with_defaults("explicit")
        );
        let r2 = bench.rpc(&a, &explicit).await;
        assert!(r2.errors().is_empty(), "{}", r2.raw);
        assert!(top_of(&r2).child("niveau").is_none(), "{}", r2.raw);
        assert_eq!(top_of(&r2).text_of("nom").as_deref(), Some("coeur"));
        // Written by the client at its default, it is reported without parameter.
        bench.core.set_running("/ex:top/niveau", "5");
        let r = bench.rpc(&a, &get_config("running", &filter)).await;
        assert_eq!(
            top_of(&r).text_of("niveau").as_deref(),
            Some("5"),
            "{}",
            r.raw
        );
    }

    fn get_config_defaults(mode: &str, filter: &str) -> String {
        format!(
            "<get-config><source><running/></source>{filter}{}</get-config>",
            with_defaults(mode)
        )
    }

    // exigence: RFC6243-3-MUST-1, RFC6243-3.1-MUST-1, RFC6243-4.5.1-MUST-1
    #[tokio::test]
    async fn defaults_report_all() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let r = bench
            .rpc(
                &a,
                &get_config_defaults("report-all", &filter_top("<nom/><niveau/>")),
            )
            .await;
        assert!(r.errors().is_empty(), "{}", r.raw);
        let top = top_of(&r);
        assert_eq!(
            top.text_of("niveau").as_deref(),
            Some("5"),
            "all nodes : {}",
            r.raw
        );
        assert_eq!(top.text_of("nom").as_deref(), Some("coeur"));
        assert!(
            data_of(&r)
                .descendants("niveau")
                .iter()
                .all(|n| n.attribute(NS_WD, "default").is_none()),
            "no mark in report-all : {}",
            r.raw
        );
        // The parameter is accepted for each supported mode.
        for mode in ["report-all", "trim", "explicit", "report-all-tagged"] {
            let r = bench
                .rpc(&a, &get_config_defaults(mode, &filter_top("<nom/>")))
                .await;
            assert!(r.errors().is_empty(), "mode {mode} : {}", r.raw);
        }
    }

    // exigence: RFC6243-3.2-MUST-1, RFC6243-3.2-MUST-2
    #[tokio::test]
    async fn defaults_trim() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        // A node written by the client at its default is not reported in trim.
        bench.core.set_running("/ex:top/niveau", "5");
        let r = bench
            .rpc(
                &a,
                &get_config_defaults("trim", &filter_top("<nom/><niveau/>")),
            )
            .await;
        assert!(r.errors().is_empty(), "{}", r.raw);
        let top = top_of(&r);
        assert!(
            top.child("niveau").is_none(),
            "no node equal to its default : {}",
            r.raw
        );
        assert_eq!(top.text_of("nom").as_deref(), Some("coeur"));
        // A value different from the default is reported.
        bench.core.set_running("/ex:top/niveau", "8");
        let r = bench
            .rpc(&a, &get_config_defaults("trim", &filter_top("<niveau/>")))
            .await;
        assert_eq!(
            top_of(&r).text_of("niveau").as_deref(),
            Some("8"),
            "{}",
            r.raw
        );
        // State data equal to its default: absent in trim, present in explicit.
        let r = bench
            .rpc(
                &a,
                &format!(
                    "<get>{}{}</get>",
                    filter_top("<etat/>"),
                    with_defaults("trim")
                ),
            )
            .await;
        assert!(r.errors().is_empty(), "{}", r.raw);
        let state = top_of(&r).child("etat");
        assert!(
            state.is_some_and(|e| e.child("mode").is_none()),
            "state at default removed : {}",
            r.raw
        );
        assert_eq!(
            state.and_then(|e| e.text_of("compteur")).as_deref(),
            Some("42"),
            "{}",
            r.raw
        );
    }

    // exigence: RFC6243-2.3-MUST-1, RFC6243-2.3.1-MUST-1, RFC6243-2.3.1-MUST-2, RFC6243-2.3.2-MUST-1, RFC6243-3.3-MUST-1, RFC6243-3.3-MUST-2, RFC6243-3.3-MUST-3
    #[tokio::test]
    async fn defaults_explicit() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let filter = filter_top("<niveau/>");
        // Set by the server (never written): not reported.
        let r = bench
            .rpc(&a, &get_config_defaults("explicit", &filter))
            .await;
        assert!(top_of(&r).child("niveau").is_none(), "{}", r.raw);
        // Written by the client at its default: reported.
        bench.core.set_running("/ex:top/niveau", "5");
        let r = bench
            .rpc(&a, &get_config_defaults("explicit", &filter))
            .await;
        assert_eq!(
            top_of(&r).text_of("niveau").as_deref(),
            Some("5"),
            "{}",
            r.raw
        );
        // State data at its default: reported.
        let r = bench
            .rpc(
                &a,
                &format!(
                    "<get>{}{}</get>",
                    filter_top("<etat/>"),
                    with_defaults("explicit")
                ),
            )
            .await;
        let state = top_of(&r)
            .child("etat")
            .unwrap_or_else(|| panic!("state expected : {}", r.raw));
        assert_eq!(state.text_of("mode").as_deref(), Some("auto"), "{}", r.raw);
    }

    // exigence: RFC6243-3.4-MUST-1, RFC6243-3.4-MUST-2, RFC6243-4.1-MUST-3
    #[tokio::test]
    async fn defaults_report_all_tagged() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let filter = filter_top("<niveau/>");
        // Set by the server at its default: carries default="true" in the namespace of the module.
        let r = bench
            .rpc(&a, &get_config_defaults("report-all-tagged", &filter))
            .await;
        assert!(r.errors().is_empty(), "{}", r.raw);
        let level = top_of(&r)
            .child("niveau")
            .unwrap_or_else(|| panic!("level expected : {}", r.raw));
        assert_eq!(level.net_text(), "5", "{}", r.raw);
        let brand = level.attribute(NS_WD, "default");
        assert!(
            matches!(brand, Some("true" | "1")),
            "default=\"true\" expected ({brand:?}) : {}",
            r.raw
        );
        // Written by the client: no mark.
        bench.core.set_running("/ex:top/niveau", "5");
        let r = bench
            .rpc(&a, &get_config_defaults("report-all-tagged", &filter))
            .await;
        let level = top_of(&r)
            .child("niveau")
            .unwrap_or_else(|| panic!("level expected : {}", r.raw));
        assert_eq!(level.attribute(NS_WD, "default"), None, "{}", r.raw);
        // The attribute is accepted as input.
        let r = bench
            .rpc(
                &a,
                &edit_top("running", "", "<niveau wd:default=\"true\">5</niveau>"),
            )
            .await;
        assert!(r.errors().is_empty(), "{}", r.raw);
    }

    // exigence: RFC6243-4.5.1-MUST-2
    #[tokio::test]
    async fn defaults_value_not_supported() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        for value in ["bogus", "Trim", "report_all", ""] {
            let r = bench
                .rpc(&a, &get_config_defaults(value, &filter_top("<nom/>")))
                .await;
            wait_error(&r, &["invalid-value"]);
            let r = bench
                .rpc(
                    &a,
                    &format!(
                        "<get>{}{}</get>",
                        filter_top("<nom/>"),
                        with_defaults(value)
                    ),
                )
                .await;
            wait_error(&r, &["invalid-value"]);
        }
        let r = bench
            .rpc(&a, &get_config_defaults("bogus", &filter_top("<nom/>")))
            .await;
        assert!(!r.is_ok(), "no <ok/> with an error : {}", r.raw);
        assert!(!r.errors().is_empty());
    }

    // exigence: RFC6243-2.3.3-MUST-1
    #[tokio::test]
    async fn defaults_explicit_create_written_by_client() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        bench.core.set_running("/ex:top/niveau", "5");
        let r = bench
            .rpc(
                &a,
                &edit_top("running", "", "<niveau nc:operation=\"create\">5</niveau>"),
            )
            .await;
        wait_error(&r, &["data-exists"]);
        assert!(!r.is_ok(), "no <ok/> with an error : {}", r.raw);
        assert!(!r.errors().is_empty());
    }

    // exigence: RFC6243-2.3.3-MUST-2
    #[tokio::test]
    async fn defaults_explicit_create_set_by_server() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        // `level` was never written: it exists only through the server default.
        let r = bench
            .rpc(
                &a,
                &edit_top("running", "", "<niveau nc:operation=\"create\">5</niveau>"),
            )
            .await;
        wait_ok(&r);
        assert_eq!(
            bench.core.value_running("/ex:top/niveau").as_deref(),
            Some("5")
        );
    }

    // exigence: RFC6243-2.3.3-MUST-3
    #[tokio::test]
    async fn defaults_explicit_delete_written_by_client() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        bench.core.set_running("/ex:top/niveau", "5");
        let r = bench
            .rpc(
                &a,
                &edit_top("running", "", "<niveau nc:operation=\"delete\"/>"),
            )
            .await;
        wait_ok(&r);
        assert!(bench.core.value_running("/ex:top/niveau").is_none());
    }

    // exigence: RFC6243-2.3.3-MUST-4
    #[tokio::test]
    async fn defaults_explicit_delete_set_by_server() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let r = bench
            .rpc(
                &a,
                &edit_top("running", "", "<niveau nc:operation=\"delete\"/>"),
            )
            .await;
        wait_error(&r, &["data-missing"]);
        assert!(!r.is_ok(), "no <ok/> with an error : {}", r.raw);
        assert!(!r.errors().is_empty());
    }

    // exigence: RFC6243-2.3.3-MUST-5, RFC6243-4.5.1-MUST-6, RFC6243-4.5.2-MUST-4
    #[tokio::test]
    async fn defaults_attribute_default_true() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        bench.core.set_running("/ex:top/niveau", "8");
        // `report-all-tagged` is announced: the attribute is accepted; the node returns to its default.
        let r = bench
            .rpc(
                &a,
                &edit_top("running", "", "<niveau wd:default=\"true\">5</niveau>"),
            )
            .await;
        wait_ok(&r);
        let r = bench
            .rpc(
                &a,
                &get_config_defaults("report-all", &filter_top("<niveau/>")),
            )
            .await;
        assert_eq!(
            top_of(&r).text_of("niveau").as_deref(),
            Some("5"),
            "{}",
            r.raw
        );
        assert_ne!(
            bench.core.value_running("/ex:top/niveau").as_deref(),
            Some("8")
        );
    }

    // exigence: RFC6243-2.3.3-MUST-6, RFC6243-2.3.3-MUST-7, RFC6243-2.3.3-MUST-8, RFC6243-4.5.1-MUST-7, RFC6243-4.5.1-MUST-8, RFC6243-4.5.1-MUST-9, RFC6243-4.5.2-MUST-5, RFC6243-4.5.2-MUST-6, RFC6243-4.5.2-MUST-7
    #[tokio::test]
    async fn defaults_attribute_default_value_equal_or_not() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        // Value equal to the default: accepted.
        let r = bench
            .rpc(
                &a,
                &edit_top("running", "", "<niveau wd:default=\"true\">5</niveau>"),
            )
            .await;
        wait_ok(&r);
        // Value different from the default (7 instead of 5): invalid-value.
        let r = bench
            .rpc(
                &a,
                &edit_top("running", "", "<niveau wd:default=\"true\">7</niveau>"),
            )
            .await;
        wait_error(&r, &["invalid-value"]);
        // `default` with delete: invalid-value.
        let r = bench
            .rpc(
                &a,
                &edit_top(
                    "running",
                    "",
                    "<niveau nc:operation=\"delete\" wd:default=\"true\">5</niveau>",
                ),
            )
            .await;
        wait_error(&r, &["invalid-value"]);
        assert!(!r.is_ok(), "no <ok/> with an error : {}", r.raw);
        assert!(!r.errors().is_empty());
    }

    // exigence: RFC6243-4.5.2-MUST-8, RFC6243-4.5.2-MUST-9, RFC6243-4.5.2-MUST-10
    #[tokio::test]
    async fn defaults_attribute_default_operation_effective() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        // The effective operation must be create, merge or replace: `remove` and `none` are refused.
        let r = bench
            .rpc(
                &a,
                &edit_top(
                    "running",
                    "",
                    "<niveau nc:operation=\"remove\" wd:default=\"true\">5</niveau>",
                ),
            )
            .await;
        wait_error(&r, &["invalid-value"]);
        let r = bench
            .rpc(
                &a,
                &edit_top(
                    "running",
                    "<default-operation>none</default-operation>",
                    "<niveau wd:default=\"true\">5</niveau>",
                ),
            )
            .await;
        wait_error(&r, &["invalid-value"]);
        // The three permitted operations pass.
        for operation in ["merge", "replace", "create"] {
            let bench = Bench::new();
            let a = bench.session(101, "alice");
            let r = bench
                .rpc(
                    &a,
                    &edit_top(
                        "running",
                        "",
                        &format!(
                            "<niveau nc:operation=\"{operation}\" wd:default=\"true\">5</niveau>"
                        ),
                    ),
                )
                .await;
            wait_ok(&r);
        }
        // A `create` with `default` remains a `create`: the node already present is an error.
        bench.core.set_running("/ex:top/niveau", "5");
        let r = bench
            .rpc(
                &a,
                &edit_top(
                    "running",
                    "",
                    "<niveau nc:operation=\"create\" wd:default=\"true\">5</niveau>",
                ),
            )
            .await;
        wait_error(&r, &["data-exists"]);
        assert!(!r.is_ok(), "no <ok/> with an error : {}", r.raw);
        assert!(!r.errors().is_empty());
    }

    // exigence: RFC6243-4.5.2-MUST-1, RFC6243-4.5.2-MUST-2, RFC6243-4.5.2-MUST-3
    #[tokio::test]
    async fn defaults_create_existing_and_write_default() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        // `create` of an existing node: error.
        let r = bench
            .rpc(
                &a,
                &edit_top("running", "", "<nom nc:operation=\"create\">x</nom>"),
            )
            .await;
        wait_error(&r, &["data-exists"]);
        // Writing the default value of a node is accepted; in explicit base mode it is kept.
        let r = bench
            .rpc(&a, &edit_top("running", "", "<niveau>5</niveau>"))
            .await;
        wait_ok(&r);
        assert_eq!(
            bench.core.value_running("/ex:top/niveau").as_deref(),
            Some("5")
        );
        let r = bench
            .rpc(
                &a,
                &get_config_defaults("explicit", &filter_top("<niveau/>")),
            )
            .await;
        assert_eq!(
            top_of(&r).text_of("niveau").as_deref(),
            Some("5"),
            "{}",
            r.raw
        );
    }

    // exigence: RFC6243-6-MUST-1
    #[tokio::test]
    async fn defaults_attribute_true_and_one() {
        for lexical in ["true", "1"] {
            let bench = Bench::new();
            let a = bench.session(101, "alice");
            bench.core.set_running("/ex:top/niveau", "8");
            let r = bench
                .rpc(
                    &a,
                    &edit_top(
                        "running",
                        "",
                        &format!("<niveau wd:default=\"{lexical}\">5</niveau>"),
                    ),
                )
                .await;
            wait_ok(&r);
            assert_ne!(
                bench.core.value_running("/ex:top/niveau").as_deref(),
                Some("8"),
                "default=\"{lexical}\" restores the default"
            );
        }
        // A value that is not an XML boolean is refused.
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let r = bench
            .rpc(
                &a,
                &edit_top("running", "", "<niveau wd:default=\"peut-etre\">5</niveau>"),
            )
            .await;
        wait_one_error(&r);
    }

    // exigence: RFC6243-4.5.1-MUST-4, RFC6243-4.5.1-MUST-5
    #[tokio::test]
    async fn defaults_copy_config_ignores_parameter() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        // candidate carries a node written by the client at its default.
        wait_ok(
            &bench
                .rpc(&a, &edit_top("candidate", "", "<niveau>5</niveau>"))
                .await,
        );
        let r = bench
            .rpc(
                &a,
                &format!(
                    "<copy-config><target><running/></target><source><candidate/></source>{}</copy-config>",
                    with_defaults("trim")
                ),
            )
            .await;
        wait_ok(&r);
        // The parameter is ignored: the base mode (explicit) keeps the node written at its default.
        assert_eq!(
            bench.core.value_running("/ex:top/niveau").as_deref(),
            Some("5"),
            "trim is not applied to a copy"
        );
        // An unsupported value is ignored likewise (the parameter is not read).
        wait_ok(
            &bench
                .rpc(&a, &edit_top("candidate", "", "<niveau>6</niveau>"))
                .await,
        );
        let r = bench
            .rpc(
                &a,
                &format!(
                    "<copy-config><target><running/></target><source><candidate/></source>{}</copy-config>",
                    with_defaults("report-all")
                ),
            )
            .await;
        wait_ok(&r);
        assert_eq!(
            bench.core.value_running("/ex:top/niveau").as_deref(),
            Some("6")
        );
    }

    // ================================================================== N: monitoring (RFC 6022)

    // exigence: RFC6022-2-MUST-1, NSO-NB-NCEXT-17
    #[tokio::test]
    async fn monitoring_get_schema() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let get_schema = |identifier: &str, version: Option<&str>, format: Option<&str>| {
            let mut body = format!("<identifier>{identifier}</identifier>");
            if let Some(v) = version {
                body.push_str(&format!("<version>{v}</version>"));
            }
            if let Some(f) = format {
                body.push_str(&format!("<format>{f}</format>"));
            }
            format!("<get-schema xmlns=\"{NS_MONITORING}\">{body}</get-schema>")
        };
        // A served module: the text of the module.
        let r = bench
            .rpc(&a, &get_schema("ex", Some("2025-01-10"), Some("yang")))
            .await;
        assert!(r.errors().is_empty(), "{}", r.raw);
        let data = data_of(&r);
        assert_eq!(data.space, NS_MONITORING, "{}", r.raw);
        assert_eq!(data.text, EXAMPLE_YANG, "the module text : {}", r.raw);
        // Without version or format: the current revision, yang format.
        let r = bench.rpc(&a, &get_schema("ex", None, None)).await;
        assert_eq!(data_of(&r).text, EXAMPLE_YANG, "{}", r.raw);
        // A served IETF module.
        let r = bench
            .rpc(
                &a,
                &get_schema("ietf-netconf-monitoring", None, Some("yang")),
            )
            .await;
        assert!(r.errors().is_empty(), "{}", r.raw);
        assert!(
            data_of(&r).text.contains("ietf-netconf-monitoring"),
            "{}",
            r.raw
        );
        // Unknown module, unknown version, non-yang format: invalid-value.
        for request in [
            get_schema("module-inconnu", None, Some("yang")),
            get_schema("ex", Some("1999-01-01"), Some("yang")),
            get_schema("ex", None, Some("xsd")),
        ] {
            let r = bench.rpc(&a, &request).await;
            wait_error(&r, &["invalid-value"]);
        }
        // A device module (license not validated): refused as unknown, its text is never served.
        let r = bench
            .rpc(&a, &get_schema("eq", Some("2025-01-10"), Some("yang")))
            .await;
        wait_error(&r, &["invalid-value"]);
        assert!(!r.raw.contains("container interfaces"), "{}", r.raw);
    }

    // exigence: RFC6022-2.1.1-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn monitoring_capabilities() {
        let ssh = SshBench::start().await;
        let mut a = ssh.connect("alice").await;
        let hello = a.capabilities_server().to_vec();
        let r = rpc_ssh(&mut a, &get_monitoring("<capabilities/>")).await;
        assert!(r.errors().is_empty(), "{}", r.raw);
        let list: Vec<String> = data_of(&r)
            .descendants("capability")
            .iter()
            .map(|c| c.net_text())
            .collect();
        assert!(!list.is_empty(), "{}", r.raw);
        // All the capabilities exchanged at opening appear in the list.
        for c in &hello {
            assert!(
                list.iter().any(|l| l == c),
                "{c} missing from the list : {list:?}"
            );
        }
        assert!(
            list.iter()
                .any(|l| l == "urn:ietf:params:netconf:capability:candidate:1.0"),
            "{list:?}"
        );
        ssh.stop().await;
    }

    // exigence: RFC6022-2.1.3-MUST-1
    #[tokio::test]
    async fn monitoring_schemas_by_version() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let r = bench.rpc(&a, &get_monitoring("<schemas/>")).await;
        assert!(r.errors().is_empty(), "{}", r.raw);
        let schemas = schemas_announced(&r);
        // Each module of the server schema is reported with its revision.
        for m in bench.core.schema_server().modules() {
            let version = m.revision.clone().unwrap_or_default();
            assert!(
                schemas.contains(&(m.name.clone(), version.clone())),
                "{} {version} missing from the schemas : {schemas:?}",
                m.name
            );
        }
        // The IETF modules served by the server itself, with their revision.
        assert!(
            schemas.contains(&(
                "ietf-netconf-monitoring".to_owned(),
                "2010-10-04".to_owned()
            )),
            "{schemas:?}"
        );
        assert!(
            schemas.contains(&(
                "ietf-netconf-with-defaults".to_owned(),
                "2011-06-01".to_owned()
            )),
            "{schemas:?}"
        );
        // No version is reported twice.
        let unique_constraints: BTreeSet<&(String, String)> = schemas.iter().collect();
        assert_eq!(unique_constraints.len(), schemas.len(), "{schemas:?}");
        // Each entry states its format and its namespace.
        for s in data_of(&r).descendants("schema") {
            assert_eq!(s.text_of("format").as_deref(), Some("yang"), "{}", r.raw);
            assert!(s.child("namespace").is_some(), "{}", r.raw);
        }
    }

    // exigence: RFC6022-2.1.4-MUST-1
    #[tokio::test]
    async fn active_monitoring_sessions() {
        let bench = Bench::new();
        let a = bench.session_registry("alice");
        let b = bench.session_registry("bob");
        assert_ne!(a.id, b.id);
        let r = bench.rpc(&a, &get_monitoring("<sessions/>")).await;
        assert!(r.errors().is_empty(), "{}", r.raw);
        let sessions = data_of(&r).descendants("session");
        let ids: BTreeSet<String> = sessions
            .iter()
            .filter_map(|s| s.text_of("session-id"))
            .collect();
        let expected_all: BTreeSet<String> = [a.id, b.id].iter().map(u32::to_string).collect();
        assert_eq!(ids, expected_all, "all active sessions : {}", r.raw);
        // The current session is in the list, with its user.
        let current_entry = sessions
            .iter()
            .find(|s| s.text_of("session-id").as_deref() == Some(a.id.to_string().as_str()))
            .unwrap_or_else(|| panic!("current session missing : {}", r.raw));
        assert_eq!(current_entry.text_of("username").as_deref(), Some("alice"));
        // A closed session leaves the list.
        bench.context.sessions.close(b.id);
        let r = bench.rpc(&a, &get_monitoring("<sessions/>")).await;
        let ids: BTreeSet<String> = data_of(&r)
            .descendants("session")
            .iter()
            .filter_map(|s| s.text_of("session-id"))
            .collect();
        assert_eq!(ids, [a.id.to_string()].into_iter().collect(), "{}", r.raw);
    }
}
