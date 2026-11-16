//! Locked conformance tests (WP422T): RFC 7951 (JSON encoding of YANG data), through RESTCONF.
//!
//! In-memory testbench: a test `Core` behind `data::process` (the WP427 router does not exist
//! yet: the dispatch is done by the testbench). JSON bodies are sent (`PUT`) and received
//! (`GET`); the state of the test core is inspected directly. Example YANG models written by the
//! project (`identityref`, `union`, `anyxml`, user-ordered lists).
//!
//! Interpretation: `anyxml` cannot be represented in the J4 data tree (the JSON codec
//! rejects it with `400`, WP410T): `rfc7951_5_6_must_1` requires rejection of content that is not I-JSON and
//! accepts, for valid content, either a write followed by an identical read, or a `400`.

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::future::ready;
    use std::net::IpAddr;

    use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

    use nos_connect::profile::EffectiveSettings;
    use nos_data::tree::{DataTree, IdDatastore};
    use nos_data::path::{DataPath, Predicate};
    use nos_data::codec_json::{
        OperationTree, JsonDecodingContext, JsonDecodingOptions, decoder_operation_json,
    };
    use nos_data::defaults::DefaultMode;
    use nos_data::errors::DataError;
    use nos_data::merge::{DefaultOperation, Deletion, apply_edition};
    use nos_data::validation::{OptionsValidationComplete, Scope, validate_complete};
    use nos_north::errors::{NorthError, ErrorLabel, ErrorType};
    use nos_north::netconf_server::operations::OperationsNetconf;

    use nos_north::restconf::data::{RestconfResponse, RestconfRequest};
    use nos_north::restconf::request::HttpMethod;
    use nos_north::restconf::{discovery, data, operations};
    use nos_north::tls::{
        AccessAction, Authenticator, NorthboundTarget, Core, ConfirmedNorthbound, ListenersContext, Datastore,
        NorthConfirmationState, FutureCore, Identity, ListenerLimits, Method, NorthboundModification,
        NorthCommitOptions, NorthPlan, Listener, NorthboundCommitResult, NorthboundLock, ReadVersion,
    };
    use nos_store::history_log::CommitSummary;
    use nos_store::engine::{ConfigStored, Timestamp, DeviceId, CommitNumber};

    use nos_txn::errors::TxnError;
    use nos_txn::plan::{ModificationTarget, PlanFingerprint, Plan, compute_plan};
    use nos_txn::tracked::IdTransaction;
    use nos_yang::context::{ContextBuilder, YangContext, FormatSource};

    use serde_json::Value;

    // ------------------------------------------------------------------ constantes

    const PASSWORD: &str = "mdp-test-wp422t";

    const JSON: &str = "application/yang-data+json";

    // ------------------------------------------------------------------ example YANG models (written by the project)

    /// Module of the "server": container, leaf with `default` and with range, leaf-list and list `ordered-by user`,
    /// composite key, `identityref`, `union`, `anyxml`, `must` with `error-app-tag`, nodes `config false`,
    /// RPCs with and without input or output.
    const EXAMPLE_YANG: &str = r#"module ex {
  yang-version 1.1;
  namespace "urn:nos:ex422";
  prefix ex;
  revision 2025-01-10;
  identity base-mode;
  identity mode-a { base base-mode; }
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
        error-message "b doit etre superieur ou egal a a";
        error-app-tag "b-trop-petit";
      }
    }
    leaf regime { type identityref { base base-mode; } }
    leaf u {
      type union {
        type uint8;
        type string;
      }
    }
    anyxml blob;
    list item {
      key "name";
      leaf name { type string; }
      leaf mtu { type uint16; }
      leaf desc { type string; }
    }
    list simple {
      key "id";
      leaf id { type string; }
      leaf valeur { type string; }
      leaf note { type string; }
    }
    choice mode {
      case a { leaf mode-a { type string; } }
      case b { leaf mode-b { type string; } }
    }
    list paire {
      key "k1 k2";
      leaf k1 { type string; }
      leaf k2 { type string; }
      leaf val { type string; }
    }
    list ordre {
      key "id";
      ordered-by user;
      leaf id { type string; }
      leaf val { type string; }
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
  container autre {
    leaf x { type string; }
  }
  rpc redemarrer;
  rpc calculer {
    input { leaf valeur { type uint8; mandatory true; } }
    output { leaf resultat { type uint16; mandatory true; } }
  }
  rpc ping {
    output { leaf pong { type string; } }
  }
  rpc echouer;
}
"#;

    /// Second module: `augment` (module prefix on module change) and identity from another
    /// module (RFC 7951 §6.8).
    const EXAMPLE_AUG_YANG: &str = r#"module ex-aug {
  yang-version 1.1;
  namespace "urn:nos:ex422-aug";
  prefix exa;
  import ex { prefix ex; }
  revision 2025-01-10;
  identity mode-b { base ex:base-mode; }
  augment "/ex:top" {
    leaf bonus { type string; }
  }
}
"#;

    /// Deviation module (RFC 8525 §4, RFC 7895 §2.2): it does not designate the deviated module itself.
    const EXAMPLE_DEV_YANG: &str = r#"module ex-dev {
  yang-version 1.1;
  namespace "urn:nos:ex422-dev";
  prefix exd;
  import ex { prefix ex; }
  revision 2025-02-01;
  deviation "/ex:top/ex:a" {
    deviate add { units "ms"; }
  }
}
"#;

    /// Mini-model `ncs`: devices are mounted under `devices/device/config`.
    const NCS_YANG: &str = r#"module ncs {
  yang-version 1.1;
  namespace "urn:nos:ncs422";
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
  namespace "urn:nos:eq422";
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

    fn compile_server(supplement: Option<&str>) -> Arc<YangContext> {
        let mut c = ContextBuilder::new()
            .add_module_text(EXAMPLE_YANG, FormatSource::Yang)
            .and_then(|c| c.add_module_text(EXAMPLE_AUG_YANG, FormatSource::Yang))
            .and_then(|c| c.add_module_text(EXAMPLE_DEV_YANG, FormatSource::Yang))
            .and_then(|c| c.add_module_text(NCS_YANG, FormatSource::Yang))
            .unwrap_or_else(|e| panic!("schéma du serveur : {e:?}"));
        if let Some(text) = supplement {
            c = c
                .add_module_text(text, FormatSource::Yang)
                .unwrap_or_else(|e| panic!("module supplémentaire : {e:?}"));
            if text.contains("feature extra-fn") {
                c = c.activate_features("ex-extra", &["extra-fn"]);
            }
        }
        Arc::new(
            c.compile()
                .unwrap_or_else(|e| panic!("schéma du serveur : {e:?}")),
        )
    }

    fn schemas() -> &'static Schemas {
        static SCHEMAS: OnceLock<Schemas> = OnceLock::new();
        SCHEMAS.get_or_init(|| {
            let device = ContextBuilder::new()
                .add_module_text(DEVICE_YANG, FormatSource::Yang)
                .and_then(ContextBuilder::compile)
                .unwrap_or_else(|e| panic!("schéma de l'équipement : {e:?}"));
            Schemas {
                server: compile_server(None),
                device: Arc::new(device),
            }
        })
    }

    // ------------------------------------------------------------------ helpers: data trees

    fn cur_path(text: &str) -> DataPath {
        DataPath::parse(text).unwrap_or_else(|e| panic!("chemin « {text} » : {e:?}"))
    }

    fn set(tree: &mut DataTree, path: &str, value: &str) {
        tree
            .define_text(&cur_path(path), value)
            .unwrap_or_else(|e| panic!("poser {path} = {value} : {e:?}"));
    }

    fn create_node(tree: &mut DataTree, path: &str) {
        tree
            .create(&cur_path(path))
            .unwrap_or_else(|e| panic!("créer {path} : {e:?}"));
    }

    fn text_of(tree: &DataTree, path: &str) -> Option<String> {
        tree
            .obtain(&cur_path(path))
            .and_then(|v| v.value().map(|x| x.canonical_form()))
    }

    /// Initial content of `running` on the server.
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
        set(a, "/ex:top/paire[k1='a'][k2='b']/val", "ab");
        set(a, "/ex:top/paire[k1='b'][k2='a']/val", "ba");
        set(a, "/ex:top/ordre[id='x']/val", "vx");
        set(a, "/ex:top/ordre[id='y']/val", "vy");
        set(a, "/ex:top/simple[id='a']/valeur", "va");
        set(a, "/ex:top/simple[id='a']/note", "na");
        set(a, "/ex:top/simple[id='b']/valeur", "vb");
        set(a, "/ex:top/simple[id='a,b']/valeur", "virgule");
        set(a, "/ex:top/simple[id='a/b']/valeur", "barre");
        set(a, "/ex:top/simple[id='x%41']/valeur", "pct");
        set(a, "/ex:top/ex-aug:bonus", "valeur-bonus");
        create_node(a, "/ex:top/tags[.='a/b']");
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
        DeviceId::new(name).unwrap_or_else(|e| panic!("équipement {name} : {e:?}"))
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
        }
    }

    fn protocole(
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

    /// The configuration of a datastore: the server tree and a copy for each device.
    #[derive(Clone)]
    struct Set {
        server: DataTree,
        devices: BTreeMap<DeviceId, DataTree>,
    }

    /// A confirmed commit pending.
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

    impl std::fmt::Debug for Applied {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("Applique")
                .field("message", &self.message)
                .field("equipements", &self.devices)
                .field("charge", &self.load.len())
                .field("confirme", &self.confirmed)
                .field("empreinte", &self.fingerprint)
                .field("transaction", &self.transaction)
                .finish()
        }
    }

    struct CoreState {
        running: Set,
        candidate: Set,
        version_running: u64,
        base_candidate: u64,
        /// Session that changed `candidate` since the last sync.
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
        history_log: Vec<CommitSummary>,
    }

    /// One more commit in the history (number = version of `running`).
    fn note_commit(state: &mut CoreState, author: &str, message: &str) {
        let number_value = state.version_running;
        state.history_log.push(CommitSummary {
            number_value: CommitNumber(number_value),
            author: author.to_owned(),
            timestamp: Timestamp(1_800_000_000_000 + number_value * 3_600_000),
            message: message.to_owned(),
            devices: Vec::new(),
        });
    }

    struct TestCore {
        schema_server: Mutex<Arc<YangContext>>,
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
                        return Err(NorthError::Transaction(Box::new(
                            TxnError::UnknownDevice {
                                device: id.clone(),
                            },
                        )));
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

    fn compute(
        id: &DeviceId,
        base: &DataTree,
        desired: &DataTree,
        version: u64,
    ) -> Res<Plan> {
        let stored = ConfigStored {
            fingerprint_schema: base.fingerprint_schema(),
            tree: base.clone(),
            version: CommitNumber(version),
        };
        compute_plan(id, &stored, desired, &test_settings())
            .map_err(|e| NorthError::Transaction(Box::new(e)))
    }

    /// Writes are refused if an **other** session holds the lock on `running` (and of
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
                return Err(protocole(
                    ErrorType::Protocol,
                    ErrorLabel::InUse,
                    "le datastore est verrouillé par une autre session",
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
            note_commit(state, "systeme", "retour arrière");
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
            let set = Set {
                server,
                devices,
            };
            let mut data_state = DataTree::new(Arc::clone(&s.server));
            populate_state(&mut data_state);
            let core = TestCore {
                schema_server: Mutex::new(Arc::clone(&s.server)),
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
                    history_log: Vec::new(),
                }),
            };
            note_commit(
                &mut core.acquire_lock(),
                "systeme",
                "configuration initiale",
            );
            core
        }

        fn acquire_lock(&self) -> MutexGuard<'_, CoreState> {
            self.state.lock().unwrap_or_else(|e| e.into_inner())
        }

        // ---- what the tests inspect or trigger, outside the trait

        fn value_running(&self, path: &str) -> Option<String> {
            text_of(&self.acquire_lock().running.server, path)
        }

        fn lock(&self, datastore: Datastore) -> Option<NorthboundLock> {
            self.acquire_lock().locks.get(datastore.name()).cloned()
        }

        fn commit_count(&self) -> usize {
            self.acquire_lock().history_log.len()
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
                    return Err(NorthError::Transaction(Box::new(
                        TxnError::UnknownDevice {
                            device: id.clone(),
                        },
                    )));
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
                return Err(protocole(
                    ErrorType::Application,
                    ErrorLabel::OperationFailed,
                    "running a changé depuis la synchronisation de candidate",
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
                return usage("appliquer_plan sans preparer_plan");
            };
            verify_write(&state, identity, prepare.from_candidate)?;
            if prepare.fingerprint != plan.fingerprint {
                return usage("le plan appliqué n'est pas celui qui a été préparé");
            }
            if options.without_effect {
                return Ok(NorthboundCommitResult {
                    transaction: plan.plan.id,
                    version: None,
                    plan_text: Some(plan.plan.display()),
                });
            }
            if plan.empty {
                return Ok(NorthboundCommitResult {
                    transaction: plan.plan.id,
                    version: None,
                    plan_text: None,
                });
            }
            if let Some(refused) = plan
                .devices
                .iter()
                .find(|id| state.refused_items.contains(*id))
            {
                return Err(protocole(
                    ErrorType::Application,
                    ErrorLabel::OperationFailed,
                    &format!("l'équipement {refused} a refusé la modification"),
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
            note_commit(&mut state, &identity.name, &options.message);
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
                return Err(protocole(
                    ErrorType::Application,
                    ErrorLabel::OperationFailed,
                    "aucun commit confirmé en attente",
                    None,
                    Vec::new(),
                ));
            };
            match (&confirmation.persist, persist_id) {
                (Some(expected), Some(received)) if expected == received => {}
                (Some(_), _) => {
                    return Err(protocole(
                        ErrorType::Protocol,
                        ErrorLabel::InvalidValue,
                        "persist-id incorrect",
                        None,
                        Vec::new(),
                    ));
                }
                (None, Some(_)) => {
                    return Err(protocole(
                        ErrorType::Protocol,
                        ErrorLabel::InvalidValue,
                        "le commit confirmé n'a pas de persist",
                        None,
                        Vec::new(),
                    ));
                }
                (None, None) => {
                    if confirmation.session != identity.session {
                        return Err(protocole(
                            ErrorType::Application,
                            ErrorLabel::OperationFailed,
                            "seule la session du commit confirmé peut le confirmer",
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

    // ------------------------------------------------------------------ the Coeur trait

    impl Core for TestCore {
        fn schema_server(&self) -> Arc<YangContext> {
            Arc::clone(
                &self
                    .schema_server
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()),
            )
        }

        fn schema_device(&self, id: &DeviceId) -> FutureCore<'_, Arc<YangContext>> {
            let outcome = if self.acquire_lock().running.devices.contains_key(id) {
                Ok(Arc::clone(&schemas().device))
            } else {
                Err(NorthError::Transaction(Box::new(
                    TxnError::UnknownDevice {
                        device: id.clone(),
                    },
                )))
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
                    None => Err(NorthError::Transaction(Box::new(
                        TxnError::UnknownDevice {
                            device: id.clone(),
                        },
                    ))),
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
                NorthboundTarget::Server(path) => Ok(extract_path(&self.acquire_lock().state, path)),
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
                return Box::pin(ready(Err(protocole(
                    ErrorType::Protocol,
                    ErrorLabel::InUse,
                    "candidate est verrouillé par une autre session",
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
            state.calls.push(format!("valider {}", datastore.name()));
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
                return Box::pin(ready(Err(protocole(
                    ErrorType::Protocol,
                    ErrorLabel::InUse,
                    "candidate est verrouillé par une autre session",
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
                return Box::pin(ready(usage("session exigée")));
            };
            let mut state = self.acquire_lock();
            state.calls
                .push(format!("poser_verrou {}", datastore.name()));
            if state.transaction_in_progress {
                return Box::pin(ready(Err(protocole(
                    ErrorType::Protocol,
                    ErrorLabel::LockDenied,
                    "une transaction est en cours",
                    None,
                    in_progress_by(0),
                ))));
            }
            if let Some(v) = state.locks.get(datastore.name()) {
                return Box::pin(ready(Err(protocole(
                    ErrorType::Protocol,
                    ErrorLabel::LockDenied,
                    "verrou déjà tenu",
                    None,
                    in_progress_by(v.session),
                ))));
            }
            if datastore == Datastore::Candidate
                && state.candidate_modified_by.is_some_and(|s| s != session)
            {
                return Box::pin(ready(Err(protocole(
                    ErrorType::Protocol,
                    ErrorLabel::LockDenied,
                    "candidate contient des changements d'une autre session",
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
            state.calls
                .push(format!("liberer_verrou {}", datastore.name()));
            let is_held = state
                .locks
                .get(datastore.name())
                .is_some_and(|v| Some(v.session) == identity.session);
            if is_held {
                state.locks.remove(datastore.name());
                return Box::pin(ready(Ok(())));
            }
            Box::pin(ready(Err(protocole(
                ErrorType::Protocol,
                ErrorLabel::OperationFailed,
                "verrou non tenu par cette session",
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
            Box::pin(ready(
                self.confirm_or_cancel(identity, persist_id, false),
            ))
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
            entry: OperationTree,
        ) -> FutureCore<'_, Option<OperationTree>> {
            let operation = entry.operation.to_string();
            self.acquire_lock()
                .calls
                .push(format!("operation {operation}"));
            let output = |json: &str| {
                decoder_operation_json(
                    &entry.schema,
                    json.as_bytes(),
                    &JsonDecodingContext::OperationOutput(entry.operation.clone()),
                    &JsonDecodingOptions::default(),
                )
                .map(Some)
                .map_err(|e| NorthError::Data(Box::new(e)))
            };
            let r = match operation.as_str() {
                "/ex:redemarrer" => Ok(None),
                "/ex:calculer" => output(r#"{"ex:output":{"resultat":42}}"#),
                "/ex:ping" => output(r#"{"ex:output":{"pong":"pong"}}"#),
                "/ex:echouer" => Err(protocole(
                    ErrorType::Application,
                    ErrorLabel::OperationFailed,
                    "panne simulée",
                    Some("panne-test"),
                    Vec::new(),
                )),
                _ => Err(protocole(
                    ErrorType::Application,
                    ErrorLabel::OperationNotSupported,
                    "opération inconnue",
                    None,
                    Vec::new(),
                )),
            };
            Box::pin(ready(r))
        }

        fn source_module(&self, name: &str, revision: Option<&str>) -> FutureCore<'_, String> {
            let unknown = || {
                protocole(
                    ErrorType::Application,
                    ErrorLabel::InvalidValue,
                    "module non servi",
                    None,
                    Vec::new(),
                )
            };
            let text = match name {
                "ex" => Some((EXAMPLE_YANG, "2025-01-10")),
                "ex-aug" => Some((EXAMPLE_AUG_YANG, "2025-01-10")),
                "ex-dev" => Some((EXAMPLE_DEV_YANG, "2025-02-01")),
                "ncs" => Some((NCS_YANG, "2025-01-10")),
                _ => None,
            };
            let outcome = match text {
                Some((t, rev)) if revision.is_none_or(|r| r == rev) => Ok(t.to_owned()),
                Some(_) => Err(unknown()),
                None if name.starts_with("ietf-") => Ok(format!(
                    "module {name} {{ }}
"
                )),
                None => Err(unknown()),
            };
            Box::pin(ready(outcome))
        }

        fn history_log(
            &self,
            _identity: &Identity,
            limit: usize,
        ) -> FutureCore<'_, Vec<CommitSummary>> {
            let h = self
                .acquire_lock()
                .history_log
                .iter()
                .rev()
                .take(limit)
                .cloned()
                .collect();
            Box::pin(ready(Ok(h)))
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
                Ok(Identity::new_value(name, Method::Password, address, listener))
            } else {
                Err(NorthError::Authentication {
                    reason: "refusé".to_owned(),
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
                reason: "refusé".to_owned(),
            })
        }

        fn identity_from_certificate(
            &self,
            _der: &[u8],
            _address: IpAddr,
            _listener: Listener,
        ) -> Result<Identity, NorthError> {
            Err(NorthError::Authentication {
                reason: "refusé".to_owned(),
            })
        }
    }

    // ------------------------------------------------------------------ reading the XML of responses

    // ------------------------------------------------------------------ the testbench

    struct Bench {
        core: Arc<TestCore>,
        context: Arc<ListenersContext>,
        ops: Arc<OperationsNetconf>,
    }

    impl std::fmt::Debug for Bench {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("Banc")
                .field("contexte", &self.context)
                .field("ops", &self.ops)
                .finish_non_exhaustive()
        }
    }

    impl Bench {
        fn new() -> Bench {
            Bench::with_limits(ListenerLimits::default())
        }

        fn with_limits(limits: ListenerLimits) -> Bench {
            let core = Arc::new(TestCore::new());
            let context = Arc::new(ListenersContext::new(
                Arc::clone(&core) as Arc<dyn Core>,
                Arc::new(TestAuthenticator),
                limits,
            ));
            let ops = Arc::new(OperationsNetconf::new_items(Arc::clone(&context)));
            Bench {
                core,
                context,
                ops,
            }
        }
    }

    // ------------------------------------------------------------------ request builders

    // ------------------------------------------------------------------ RESTCONF: requests and responses

    fn identity() -> Identity {
        Identity::new_value(
            "alice",
            Method::Password,
            IpAddr::from([192, 0, 2, 7]),
            Listener::Restconf,
        )
    }

    fn request(method: HttpMethod, uri: &str) -> RestconfRequest {
        RestconfRequest {
            method,
            uri: uri.to_owned(),
            in_headers: vec![("Accept".to_owned(), JSON.to_owned())],
            body: Vec::new(),
            identity: identity(),
        }
    }

    fn get(uri: &str) -> RestconfRequest {
        request(HttpMethod::Get, uri)
    }

    fn put(uri: &str, body: &str) -> RestconfRequest {
        request(HttpMethod::Put, uri).with_json(body)
    }

    trait WithJson {
        fn with_json(self, body: &str) -> Self;
    }

    trait WithBody {
        fn with_body(self, content_type: &str, body: &[u8]) -> Self;
    }

    impl WithJson for RestconfRequest {
        fn with_json(self, body: &str) -> Self {
            self.with_body(JSON, body.as_bytes())
        }
    }

    impl WithBody for RestconfRequest {
        fn with_body(mut self, content_type: &str, body: &[u8]) -> Self {
            self.in_headers
                .push(("Content-Type".to_owned(), content_type.to_owned()));
            self.body = body.to_vec();
            self
        }
    }

    /// Dispatches the request as the WP427 router does: operations, discovery (YANG library and
    /// monitoring), otherwise data.
    async fn send_via(context: &ListenersContext, request: RestconfRequest) -> RestconfResponse {
        let path = request.uri.split('?').next().unwrap_or_default().to_owned();
        if path.starts_with("/restconf/operations") {
            operations::process(context, &request).await
        } else if path == "/restconf/data"
            || (path.starts_with("/restconf/data/")
                && !path.contains("ietf-yang-library:")
                && !path.contains("ietf-restconf-monitoring:"))
        {
            data::process(context, &request).await
        } else {
            discovery::process(context, &request).await
        }
    }

    impl Bench {
        async fn send(&self, request: RestconfRequest) -> RestconfResponse {
            send_via(&self.context, request).await
        }
    }

    fn text(r: &RestconfResponse) -> String {
        String::from_utf8_lossy(&r.body).into_owned()
    }

    fn value_json(r: &RestconfResponse) -> Value {
        serde_json::from_slice(&r.body)
            .unwrap_or_else(|e| panic!("corps JSON invalide ({e}) : {}", text(r)))
    }

    /// The member of `v` named `name`, with or without module prefix.
    fn member<'a>(v: &'a Value, name: &str) -> Option<&'a Value> {
        v.as_object()?
            .iter()
            .find(|(k, _)| k.as_str() == name || k.rsplit(':').next() == Some(name))
            .map(|(_, v)| v)
    }

    fn chains(v: &Value, output: &mut Vec<String>) {
        match v {
            Value::String(s) => output.push(s.clone()),
            Value::Array(a) => a.iter().for_each(|x| chains(x, output)),
            Value::Object(o) => o.values().for_each(|x| chains(x, output)),
            _ => {}
        }
    }

    /// All JSON strings of the response body.
    fn contains_chain(r: &RestconfResponse, desired: &str) -> bool {
        let mut all_of_them = Vec::new();
        chains(&value_json(r), &mut all_of_them);
        all_of_them.iter().any(|s| s == desired)
    }

    fn json_error(r: &RestconfResponse) -> Value {
        let v = value_json(r);
        member(&v, "errors")
            .and_then(|e| member(e, "error"))
            .and_then(|e| e.as_array())
            .and_then(|a| a.first())
            .cloned()
            .unwrap_or_else(|| panic!("pas de corps d'erreur : {}", text(r)))
    }

    fn label(r: &RestconfResponse) -> String {
        json_error(r)
            .get("error-tag")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    }

    fn require_status(r: &RestconfResponse, status: u16) {
        assert_eq!(r.status, status, "corps : {}", text(r));
    }

    // ------------------------------------------------------------------ requirements inventory

    /// `MUST` identifiers from the RFC requirements file.
    fn must_rfc(number_value: &str) -> Vec<String> {
        let path = format!(
            "{}/../../connaissances/exigences/rfc/RFC{number_value}.md",
            env!("CARGO_MANIFEST_DIR")
        );
        let content = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path} : {e}"));
        let path_prefix = format!("RFC{number_value}-");
        let mut ids: Vec<String> = content
            .lines()
            .filter_map(|l| l.strip_prefix("| "))
            .filter_map(|l| l.split(" |").next())
            .map(str::trim)
            .filter(|id| id.starts_with(&path_prefix) && id.contains("-MUST-"))
            .map(str::to_owned)
            .collect();
        ids.sort();
        ids.dedup();
        ids
    }

    /// Identifiers cited in the test file by citation comments.
    fn file_quotes(name: &str) -> BTreeSet<String> {
        let path = format!("{}/tests/{name}", env!("CARGO_MANIFEST_DIR"));
        let content = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path} : {e}"));
        let mut cites = BTreeSet::new();
        for line in content.lines() {
            let Some(remains) = line.trim_start().strip_prefix("//") else {
                continue;
            };
            let remains = remains.trim_start();
            let Some(list) = remains
                .strip_prefix("exigence-na:")
                .or_else(|| remains.strip_prefix("exigence:"))
            else {
                continue;
            };
            for word in list.split([',', ';', ' ', '\t']) {
                if !word.is_empty() {
                    cites.insert(word.to_owned());
                }
            }
        }
        cites
    }

    /// Each `MUST` of the RFC is cited by a test or classified `exigence-na`.
    fn require_inventory(number_value: &str) {
        let cites = file_quotes(&format!("conformite_rfc{number_value}.rs"));
        let missing_list: Vec<String> = must_rfc(number_value)
            .into_iter()
            .filter(|id| !cites.contains(id))
            .collect();
        assert!(missing_list.is_empty(), "MUST non cités : {missing_list:?}");
    }

    // ================================================================== RFC 7951

    /// The member `example:top` of a `GET /restconf/data/example:top`.
    async fn read_top(bench: &Bench) -> Value {
        let r = bench.send(get("/restconf/data/ex:top")).await;
        require_status(&r, 200);
        member(&value_json(&r), "top")
            .cloned()
            .unwrap_or_else(|| panic!("membre top : {}", text(&r)))
    }

    /// `PUT /restconf/data/example:top` of a JSON body; returns the response.
    async fn replace_top(bench: &Bench, body: &str) -> RestconfResponse {
        bench.send(put("/restconf/data/ex:top", body)).await
    }

    // exigence: RFC7951-4-MUST-1
    #[tokio::test]
    async fn rfc7951_4_must_1() {
        let bench = Bench::new();
        let prior = bench.core.commit_count();
        // A member name does not have the form `[module:]identifier`: refused, nothing is written.
        for body in [
            r#"{"ex:top":{"ex:aug:nom":"x"}}"#,
            r#"{"ex:top":{":nom":"x"}}"#,
            r#"{"ex:top":{"1nom":"x"}}"#,
            r#"{"ex:top":{"no m":"x"}}"#,
        ] {
            let r = replace_top(&bench, body).await;
            assert_eq!(r.status, 400, "{body} : {}", text(&r));
            assert_eq!(bench.core.commit_count(), prior, "{body}");
        }
        assert_eq!(
            bench.core.value_running("/ex:top/nom").as_deref(),
            Some("coeur")
        );
        // A well-formed name is accepted.
        let r = replace_top(&bench, r#"{"ex:top":{"nom":"x"}}"#).await;
        require_status(&r, 204);
    }

    // exigence: RFC7951-4-MUST-2
    #[tokio::test]
    async fn rfc7951_4_must_2() {
        let bench = Bench::new();
        // Response: qualified name at the first level, and where the module changes.
        let r = bench.send(get("/restconf/data/ex:top")).await;
        require_status(&r, 200);
        let body = value_json(&r);
        assert!(
            body.get("ex:top").is_some(),
            "premier niveau qualifié : {body}"
        );
        assert!(
            body["ex:top"].get("ex-aug:bonus").is_some(),
            "changement de module qualifié : {body}"
        );
        // Input: an unqualified name at the first level, or at module change, is refused.
        let r = replace_top(&bench, r#"{"top":{"nom":"x"}}"#).await;
        assert_eq!(r.status, 400, "{}", text(&r));
        let r = replace_top(&bench, r#"{"ex:top":{"bonus":"x"}}"#).await;
        assert_eq!(r.status, 400, "{}", text(&r));
        let r = replace_top(&bench, r#"{"ex:top":{"ex-aug:bonus":"x"}}"#).await;
        require_status(&r, 204);
        assert_eq!(
            bench.core.value_running("/ex:top/ex-aug:bonus").as_deref(),
            Some("x")
        );
    }

    // exigence: RFC7951-4-MUST-3
    #[tokio::test]
    async fn rfc7951_4_must_3() {
        let bench = Bench::new();
        let top = read_top(&bench).await;
        let object_value = top.as_object().expect("objet top");
        // Same module as the parent: simple name, without prefix.
        assert!(object_value.contains_key("nom"), "{top}");
        assert!(object_value.contains_key("item"), "{top}");
        assert!(!object_value.contains_key("ex:nom"), "{top}");
        assert!(
            object_value
                .keys()
                .filter(|k| k.contains(':'))
                .all(|k| k == "ex-aug:bonus"),
            "seuls les membres d'un autre module sont qualifiés : {top}"
        );
        // In list entries too.
        let item = top["item"][0].as_object().expect("entrée de liste");
        assert!(item.keys().all(|k| !k.contains(':')), "{item:?}");
        // Input: the simple name is accepted.
        let r = replace_top(&bench, r#"{"ex:top":{"nom":"simple"}}"#).await;
        require_status(&r, 204);
    }

    // exigence: RFC7951-5-MUST-1
    #[tokio::test]
    async fn rfc7951_5_must_1() {
        let bench = Bench::new();
        let prior = bench.core.commit_count();
        // Bytes that are not UTF-8: refused, nothing is written.
        let body = b"{\"ex:top\":{\"nom\":\"\xff\xfe\"}}";
        let r = bench
            .send(request(HttpMethod::Put, "/restconf/data/ex:top").with_body(JSON, body))
            .await;
        assert_eq!(r.status, 400, "{}", text(&r));
        assert_eq!(bench.core.commit_count(), prior);
        // Valid multi-byte UTF-8 is accepted and returned unchanged.
        let r = replace_top(
            &bench,
            "{\"ex:top\":{\"nom\":\"caf\u{e9} \u{4e16}\u{754c}\"}}",
        )
        .await;
        require_status(&r, 204);
        assert_eq!(
            read_top(&bench).await["nom"].as_str(),
            Some("caf\u{e9} \u{4e16}\u{754c}")
        );
        // The response declares UTF-8 (or has no other character set).
        let r = bench.send(get("/restconf/data/ex:top")).await;
        assert!(
            std::str::from_utf8(&r.body).is_ok(),
            "réponse en UTF-8 valide"
        );
    }

    // exigence: RFC7951-5.3-MUST-1
    #[tokio::test]
    async fn rfc7951_5_3_must_1() {
        let bench = Bench::new();
        let r = replace_top(&bench, r#"{"ex:top":{"tags":["c","a","b","a2"]}}"#).await;
        require_status(&r, 204);
        let top = read_top(&bench).await;
        assert_eq!(
            top["tags"],
            serde_json::json!(["c", "a", "b", "a2"]),
            "{top}"
        );
        // A second, different order is kept as is.
        let r = replace_top(&bench, r#"{"ex:top":{"tags":["b","c","a"]}}"#).await;
        require_status(&r, 204);
        assert_eq!(
            read_top(&bench).await["tags"],
            serde_json::json!(["b", "c", "a"])
        );
    }

    // exigence: RFC7951-5.4-MUST-1
    #[tokio::test]
    async fn rfc7951_5_4_must_1() {
        let bench = Bench::new();
        let body = r#"{"ex:top":{"ordre":[{"id":"y","val":"1"},{"id":"z","val":"2"},{"id":"x","val":"3"}]}}"#;
        let r = replace_top(&bench, body).await;
        require_status(&r, 204);
        let top = read_top(&bench).await;
        let ids: Vec<&str> = top["ordre"]
            .as_array()
            .expect("liste ordre")
            .iter()
            .filter_map(|e| e["id"].as_str())
            .collect();
        assert_eq!(ids, vec!["y", "z", "x"], "ordre conservé : {top}");
        // A system-ordered list does not have this guarantee: the list `item` remains readable.
        let r = bench.send(get("/restconf/data/ex:top/ordre")).await;
        require_status(&r, 200);
        assert!(contains_chain(&r, "z"), "{}", text(&r));
    }

    // exigence: RFC7951-5.6-MUST-1
    #[tokio::test]
    async fn rfc7951_5_6_must_1() {
        let bench = Bench::new();
        let prior = bench.core.commit_count();
        // Content that is not I-JSON (duplicate member) is refused.
        let r = replace_top(&bench, r#"{"ex:top":{"blob":{"a":1,"a":2}}}"#).await;
        assert_eq!(r.status, 400, "{}", text(&r));
        assert_eq!(bench.core.commit_count(), prior);
        // Valid I-JSON content: accepted and returned as valid JSON, or cleanly refused (anyxml
        // is not representable in J4); never an error response from the server.
        let r = replace_top(&bench, r#"{"ex:top":{"blob":{"a":1}}}"#).await;
        if (200..300).contains(&r.status) {
            let top = read_top(&bench).await;
            assert_eq!(top["blob"], serde_json::json!({"a": 1}), "{top}");
        } else {
            assert_eq!(r.status, 400, "{}", text(&r));
            assert!(
                [
                    "bad-element",
                    "invalid-value",
                    "unknown-element",
                    "operation-not-supported"
                ]
                .contains(&label(&r).as_str()),
                "{}",
                text(&r)
            );
        }
    }

    // exigence: RFC7951-6.8-MUST-1
    #[tokio::test]
    async fn rfc7951_6_8_must_1() {
        let bench = Bench::new();
        // An identity from another module: qualified by its module.
        let r = replace_top(&bench, r#"{"ex:top":{"regime":"ex-aug:mode-b"}}"#).await;
        require_status(&r, 204);
        assert_eq!(
            read_top(&bench).await["regime"].as_str(),
            Some("ex-aug:mode-b")
        );
        // An identity from the leaf's module: always qualified in the response.
        let r = replace_top(&bench, r#"{"ex:top":{"regime":"ex:mode-a"}}"#).await;
        require_status(&r, 204);
        assert_eq!(read_top(&bench).await["regime"].as_str(), Some("ex:mode-a"));
        // An identity that does not exist, or from an unknown module: refused.
        let r = replace_top(&bench, r#"{"ex:top":{"regime":"ex-aug:inconnue"}}"#).await;
        assert_eq!(r.status, 400, "{}", text(&r));
    }

    // exigence: RFC7951-6.10-MUST-1
    #[tokio::test]
    async fn rfc7951_6_10_must_1() {
        let bench = Bench::new();
        // union `uint8 | string`: the received JSON type decides the member.
        let r = replace_top(&bench, r#"{"ex:top":{"u":42}}"#).await;
        require_status(&r, 204);
        let top = read_top(&bench).await;
        assert_eq!(top["u"], serde_json::json!(42), "nombre : {top}");
        let r = replace_top(&bench, r#"{"ex:top":{"u":"42"}}"#).await;
        require_status(&r, 204);
        let top = read_top(&bench).await;
        assert_eq!(top["u"], serde_json::json!("42"), "chaîne : {top}");
        let r = replace_top(&bench, r#"{"ex:top":{"u":"texte"}}"#).await;
        require_status(&r, 204);
        assert_eq!(read_top(&bench).await["u"], serde_json::json!("texte"));
        // A boolean fits no member.
        let r = replace_top(&bench, r#"{"ex:top":{"u":true}}"#).await;
        assert_eq!(r.status, 400, "{}", text(&r));
    }

    // exigence: RFC7951-4-MUST-1
    #[tokio::test]
    async fn inventory_rfc7951() {
        let bench = Bench::new();
        let top = read_top(&bench).await;
        assert!(top.get("nom").is_some());
        require_inventory("7951");
    }
}
