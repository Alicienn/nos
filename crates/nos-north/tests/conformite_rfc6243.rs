//! Tests de conformité verrouillés (WP422T) : RFC 6243 (`with-defaults`), par la porte NETCONF
//! (`OperationsNetconf`, serveur SSH pour le `hello`) ; le paramètre `with-defaults` de RESTCONF est
//! traité avec RFC 8040 §4.8.9 dans `conformite_rfc8040.rs`.
//!
//! Banc en mémoire : `Core` de test avec `running`, `candidate` et un `level` à valeur par défaut
//! (`default 5`) que le serveur met de lui-même ou que le client écrit. Le mode de base annoncé est
//! `explicit` : les comportements des modes de base `report-all` et `trim` sont `exigence-na`.
//! Chaque test de ce fichier prouve son ou ses MUST par un scénario en mémoire commun à plusieurs
//! exigences d'une même phrase (la fonction `verif_*` du scénario est appelée par le test de chaque
//! identifiant).

// exigence-na: RFC6243-2.1.1-MUST-1 Comportements du mode de base report-all (autre mode de base)
// exigence-na: RFC6243-2.1.2-MUST-1 Comportements du mode de base report-all (autre mode de base)
// exigence-na: RFC6243-2.1.3-MUST-1 Comportements du mode de base report-all (autre mode de base)
// exigence-na: RFC6243-2.1.3-MUST-2 Comportements du mode de base report-all (autre mode de base)
// exigence-na: RFC6243-2.1.3-MUST-3 Comportements du mode de base report-all (autre mode de base)
// exigence-na: RFC6243-2.1.3-MUST-4 Comportements du mode de base report-all (autre mode de base)
// exigence-na: RFC6243-2.2-MUST-1 Comportements du mode de base trim (autre mode de base)
// exigence-na: RFC6243-2.2.1-MUST-1 Comportements du mode de base trim (autre mode de base)
// exigence-na: RFC6243-2.2.1-MUST-2 Comportements du mode de base trim (autre mode de base)
// exigence-na: RFC6243-2.2.2-MUST-1 Comportements du mode de base trim (autre mode de base)
// exigence-na: RFC6243-2.2.3-MUST-1 Comportements du mode de base trim (autre mode de base)
// exigence-na: RFC6243-2.2.3-MUST-2 Comportements du mode de base trim (autre mode de base)
// exigence-na: RFC6243-2.2.3-MUST-3 Comportements du mode de base trim (autre mode de base)
// exigence-na: RFC6243-2.2.3-MUST-4 Comportements du mode de base trim (autre mode de base)
// exigence-na: RFC6243-2.2.3-MUST-5 Comportements du mode de base trim (autre mode de base)
// exigence-na: RFC6243-2.2.3-MUST-6 Comportements du mode de base trim (autre mode de base)
// exigence-na: RFC6243-2.2.3-MUST-7 Comportements du mode de base trim (autre mode de base)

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
    use nos_north::netconf_server::operations::{OperationsNetconf, capabilities_announced};
    use nos_north::netconf_server::session::{
        SshAlgorithms, HostKey, ConfigSsh, InfoSession, SshServer, Subsystem, RpcProcessing,
        start_ssh_server,
    };

    use nos_north::tls::{
        AccessAction, Authenticator, NorthboundTarget, Core, ConfirmedNorthbound, ListenersContext, Datastore,
        NorthConfirmationState, FutureCore, Identity, ListenerLimits, Method, NorthboundModification,
        NorthCommitOptions, NorthPlan, Listener, NorthboundCommitResult, NorthboundLock, ReadVersion,
    };
    use nos_store::history_log::CommitSummary;
    use nos_store::engine::{ConfigStored, Timestamp, DeviceId, CommitNumber};
    use nos_testkit::client_netconf::{
        ClientNetconf, ConnectionParameters, HostKeyPolicy, Secret, SessionNetconf,
    };
    use nos_testkit::sim_netconf::VersionBase;
    use nos_txn::errors::TxnError;
    use nos_txn::plan::{ModificationTarget, PlanFingerprint, Plan, compute_plan};
    use nos_txn::tracked::IdTransaction;
    use nos_yang::context::{ContextBuilder, YangContext, FormatSource};
    use russh::keys::PrivateKey;
    use russh::keys::ssh_key::LineEnding;
    use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};

    // ------------------------------------------------------------------ constantes

    const NS_BASE: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";
    const NS_YANG: &str = "urn:ietf:params:xml:ns:yang:1";
    const NS_WD: &str = "urn:ietf:params:xml:ns:netconf:default:1.0";
    const NS_WD_MODULE: &str = "urn:ietf:params:xml:ns:yang:ietf-netconf-with-defaults";
    const NS_MONITORING: &str = "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring";
    const NS_EXAMPLE: &str = "urn:nos:ex422";

    const PASSWORD: &str = "mdp-test-wp422t";
    const URI_WITH_DEFAULTS: &str = "urn:ietf:params:netconf:capability:with-defaults:1.0?basic-mode=explicit&also-supported=report-all,trim,report-all-tagged";

    // ------------------------------------------------------------------ modèles YANG d'exemple (écrits par le projet)

    /// Module du « serveur » : container, leaf à `default` et à plage, leaf-list et list `ordered-by user`,
    /// clé composée, `identityref`, `union`, `anyxml`, `must` avec `error-app-tag`, nœuds `config false`,
    /// RPC avec et sans entrée ou sortie.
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

    /// Deuxième module : `augment` (préfixe de module au changement de module) et identité d'un autre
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

    /// Module de déviation (RFC 8525 §4, RFC 7895 §2.2) : il ne désigne pas le module dévié lui-même.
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

    /// Mini-modèle `ncs` : les équipements sont montés sous `devices/device/config`.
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

    /// Schéma d'un équipement.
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

    // ------------------------------------------------------------------ aides : arbres de données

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

    /// Contenu initial de `running` du serveur.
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

    // ------------------------------------------------------------------ le cœur de test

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

    /// La configuration d'un datastore : arbre du serveur et copie de chaque équipement.
    #[derive(Clone)]
    struct Set {
        server: DataTree,
        devices: BTreeMap<DeviceId, DataTree>,
    }

    /// Un commit confirmé en attente.
    struct Confirmation {
        persist: Option<String>,
        deadline: u64,
        session: Option<u32>,
        user: String,
        prior: Set,
    }

    /// Un plan préparé par la porte (ce que `apply_plan` doit retrouver).
    struct Prepare {
        fingerprint: PlanFingerprint,
        desired: Set,
        from_candidate: bool,
    }

    /// Un commit appliqué (ce que `apply_plan` a reçu).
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
        /// Session qui a modifié `candidate` depuis la dernière synchronisation.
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

    /// Un commit de plus dans l'historique (numéro = version de `running`).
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

    /// Extrait du `path` de `tree` (ancêtres compris). `None` : le nœud n'existe pas.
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

    /// Validation complète (`must`, plages) ; `All` parce que `full_form` ajoute les défauts
    /// `config false` de l'arbre.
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

    /// Applique des modifications à un jeu (sans valider).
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

    /// Les écritures sont refusées si une **autre** session tient le verrou de `running` (et de
    /// `candidate` si `candidate_also`).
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

        // ---- ce que les tests inspectent ou provoquent, hors du trait

        fn value_running(&self, path: &str) -> Option<String> {
            text_of(&self.acquire_lock().running.server, path)
        }

        fn lock(&self, datastore: Datastore) -> Option<NorthboundLock> {
            self.acquire_lock().locks.get(datastore.name()).cloned()
        }

        /// Un client a écrit `value` dans `running` (hors NETCONF) : un commit de plus.
        fn set_running(&self, path: &str, value: &str) {
            let mut state = self.acquire_lock();
            set(&mut state.running.server, path, value);
            state.version_running += 1;
            note_commit(&mut state, "autre", "écriture directe");
            if state.candidate_modified_by.is_none() {
                state.candidate = state.running.clone();
                state.base_candidate = state.version_running;
            }
        }

        // ---- écriture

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

    // ------------------------------------------------------------------ le trait Coeur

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

    /// Authentificateur de test : un seul mot de passe pour tous les noms.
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

    // ------------------------------------------------------------------ lecture du XML des réponses

    /// Un élément XML lu : nom local, espace de noms résolu, attributs (espace, nom local, valeur), texte
    /// direct et enfants.
    #[derive(Clone, Default)]
    struct Node {
        name: String,
        space: String,
        attributes: Vec<(String, String, String)>,
        text: String,
        children: Vec<Node>,
    }

    impl std::fmt::Debug for Node {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("Noeud")
                .field("nom", &self.name)
                .field("espace", &self.space)
                .field("attributs", &self.attributes)
                .field("texte", &self.text)
                .field("enfants", &self.children)
                .finish()
        }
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

        /// Texte de l'enfant `name`.
        fn text_of(&self, name: &str) -> Option<String> {
            self.child(name).map(Node::net_text)
        }

        /// Tous les descendants (profondeur d'abord) de nom local `name`.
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

    /// Fin (`>`) de la balise qui commence à `remains[0]`, hors guillemets.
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

    /// Lit les attributs d'une balise : `(name qualifié, value)`.
    fn read_attributes(mut s: &str) -> Result<Vec<(String, String)>, String> {
        let mut attrs = Vec::new();
        loop {
            s = s.trim_start();
            if s.is_empty() {
                return Ok(attrs);
            }
            let equal = s
                .find('=')
                .ok_or_else(|| format!("attribut sans « = » : {s}"))?;
            let name = s[..equal].trim().to_owned();
            let after = s[equal + 1..].trim_start();
            let quote = after
                .chars()
                .next()
                .filter(|c| *c == '"' || *c == '\'')
                .ok_or_else(|| format!("valeur d'attribut sans guillemet : {s}"))?;
            let body = &after[1..];
            let end = body
                .find(quote)
                .ok_or_else(|| format!("valeur d'attribut non fermée : {s}"))?;
            attrs.push((name, decode_entities(&body[..end])));
            s = &body[end + 1..];
        }
    }

    /// Un lecteur XML minimal (les réponses du serveur sont du XML bien formé).
    fn parse_xml(text: &str) -> Result<Node, String> {
        let mut stack: Vec<Node> = Vec::new();
        let mut scopes: Vec<Vec<(String, String)>> = Vec::new();
        let mut qualified_list: Vec<String> = Vec::new();
        let mut root: Option<Node> = None;
        let mut i = 0usize;
        while i < text.len() {
            let remains = &text[i..];
            if remains.starts_with("<?") {
                let end = remains.find("?>").ok_or("instruction non fermée")?;
                i += end + 2;
            } else if remains.starts_with("<!--") {
                let end = remains.find("-->").ok_or("commentaire non fermé")?;
                i += end + 3;
            } else if remains.starts_with("<![CDATA[") {
                let end = remains.find("]]>").ok_or("CDATA non fermé")?;
                if let Some(n) = stack.last_mut() {
                    n.text.push_str(&remains[9..end]);
                }
                i += end + 3;
            } else if remains.starts_with("</") {
                let end = remains.find('>').ok_or("balise fermante non terminée")?;
                let name = remains[2..end].trim();
                let expected = qualified_list.pop().ok_or("fermeture orpheline")?;
                if expected != name {
                    return Err(format!("balise fermante {name} pour {expected}"));
                }
                scopes.pop();
                let node = stack.pop().ok_or("fermeture orpheline")?;
                match stack.last_mut() {
                    Some(parent) => parent.children.push(node),
                    None => root = Some(node),
                }
                i += end + 1;
            } else if remains.starts_with('<') {
                let end = end_of_tag(remains).ok_or("balise non terminée")?;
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
            return Err("élément non fermé".to_owned());
        }
        root.ok_or_else(|| "aucun élément".to_owned())
    }

    /// Une réponse du serveur lue.
    struct Rep {
        raw: String,
        root: Node,
    }

    impl Rep {
        fn from_text(raw: &str) -> Rep {
            let root = parse_xml(raw)
                .unwrap_or_else(|e| panic!("réponse XML illisible ({e}) : {raw}"));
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
    }

    fn wait_ok(r: &Rep) {
        assert!(r.is_ok(), "réponse <ok/> attendue : {}", r.raw);
    }

    fn wait_error(r: &Rep, tags: &[&str]) {
        let tag = r.tag();
        assert!(
            tag.as_deref().is_some_and(|t| tags.contains(&t)),
            "rpc-error {tags:?} attendue : {}",
            r.raw
        );
        assert!(
            r.data().is_none(),
            "aucune donnée avec une erreur : {}",
            r.raw
        );
    }

    fn wait_one_error(r: &Rep) {
        assert!(!r.errors().is_empty(), "rpc-error attendue : {}", r.raw);
        assert!(!r.is_ok(), "pas de <ok/> avec une erreur : {}", r.raw);
    }

    /// Le `<data>` de la réponse, ou échec du test.
    fn data_of(r: &Rep) -> &Node {
        r.data()
            .unwrap_or_else(|| panic!("<data> attendu : {}", r.raw))
    }

    /// L'élément `top` du serveur dans `<data>`.
    fn top_of(r: &Rep) -> &Node {
        data_of(r)
            .child("top")
            .unwrap_or_else(|| panic!("<top> attendu : {}", r.raw))
    }
    // ------------------------------------------------------------------ le banc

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

    static MESSAGES: AtomicU64 = AtomicU64::new(1);

    fn test_address() -> IpAddr {
        IpAddr::from([192, 0, 2, 7])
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

        /// Une session fabriquée (hors registre) : numéro `id`.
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

        /// Envoie `<rpc>` avec `content` et lit la réponse.
        async fn rpc(&self, session: &InfoSession, content: &str) -> Rep {
            let id = MESSAGES.fetch_add(1, Ordering::SeqCst);
            let message = format!("<rpc xmlns=\"{NS_BASE}\" message-id=\"{id}\">{content}</rpc>");
            let r = self.ops.process_rpc(message.as_bytes(), session).await;
            let text = String::from_utf8_lossy(&r.xml).into_owned();
            let rep = Rep::from_text(&text);
            assert_eq!(
                rep.root.attribute("", "message-id"),
                Some(id.to_string().as_str()),
                "le rpc-reply recopie le message-id : {text}"
            );
            rep
        }
    }

    // ------------------------------------------------------------------ constructeurs de requêtes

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

    fn with_defaults(mode: &str) -> String {
        format!("<with-defaults xmlns=\"{NS_WD_MODULE}\">{mode}</with-defaults>")
    }

    fn get_monitoring(sub_tree: &str) -> String {
        format!(
            "<get><filter type=\"subtree\"><netconf-state xmlns=\"{NS_MONITORING}\">{sub_tree}</netconf-state></filter></get>"
        )
    }

    // ------------------------------------------------------------------ le banc SSH

    struct SshBench {
        bench: Bench,
        server: SshServer,
        folder: PathBuf,
    }

    impl std::fmt::Debug for SshBench {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("BancSsh")
                .field("banc", &self.bench)
                .field("serveur", &self.server)
                .field("dossier", &self.folder)
                .finish()
        }
    }

    static FOLDERS: AtomicU64 = AtomicU64::new(0);

    fn write_host_key() -> (PathBuf, PathBuf) {
        let folder = std::env::temp_dir().join(format!(
            "nos-wp422t-{}-{}",
            std::process::id(),
            FOLDERS.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&folder).unwrap_or_else(|e| panic!("dossier de clé : {e}"));
        let pair = Ed25519Keypair::from_seed(&[7_u8; 32]);
        let key = PrivateKey::new(KeypairData::Ed25519(pair), "wp422t")
            .unwrap_or_else(|e| panic!("clé d'hôte : {e}"));
        let text = key
            .to_openssh(LineEnding::LF)
            .unwrap_or_else(|e| panic!("clé d'hôte au format OpenSSH : {e}"));
        let path = folder.join("hote_ed25519");
        std::fs::write(&path, text.as_bytes()).unwrap_or_else(|e| panic!("écriture : {e}"));
        (folder, path)
    }

    impl SshBench {
        async fn start() -> SshBench {
            SshBench::start_with(ListenerLimits::default()).await
        }

        async fn start_with(limits: ListenerLimits) -> SshBench {
            let bench = Bench::with_limits(limits);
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
                .unwrap_or_else(|e| panic!("algorithmes : {e:?}"));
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
            .unwrap_or_else(|e| panic!("démarrage du serveur SSH : {e:?}"));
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
            .unwrap_or_else(|e| panic!("connexion NETCONF de {user} : {e:?}"))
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
            .unwrap_or_else(|e| panic!("échange NETCONF : {e:?}"));
        Rep::from_text(&r.raw)
    }

    // ------------------------------------------------------------------ inventaire des exigences

    /// Identifiants `MUST` du fichier d'exigences de la RFC.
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

    /// Identifiants cités dans le fichier de test par les commentaires de citation.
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

    /// Chaque `MUST` de la RFC est cité par un test ou classé `exigence-na`.
    fn require_inventory(number_value: &str) {
        let cites = file_quotes(&format!("conformite_rfc{number_value}.rs"));
        let missing_list: Vec<String> = must_rfc(number_value)
            .into_iter()
            .filter(|id| !cites.contains(id))
            .collect();
        assert!(missing_list.is_empty(), "MUST non cités : {missing_list:?}");
    }

    // ================================================================== RFC 6243

    /// Les paires (identifiant, version) du `get` de `/netconf-state/schemas`.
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

    fn get_config_defaults(mode: &str, filter: &str) -> String {
        format!(
            "<get-config><source><running/></source>{filter}{}</get-config>",
            with_defaults(mode)
        )
    }

    async fn verify_defaults_attribute_default_operation_effective() -> Rep {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        // L'opération effective doit être create, merge ou replace : `remove` et `none` sont refusés.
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
        // Les trois opérations permises passent.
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
        // Un `create` avec `default` reste un `create` : le nœud déjà présent est une erreur.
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
        r
    }

    async fn verify_defaults_attribute_default_true() -> Rep {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        bench.core.set_running("/ex:top/niveau", "8");
        // `report-all-tagged` est annoncé : l'attribut est accepté ; le nœud revient à son défaut.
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
        r
    }

    async fn verify_defaults_attribute_default_value_equal_or_not() -> Rep {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        // Valeur égale au défaut : accepté.
        let r = bench
            .rpc(
                &a,
                &edit_top("running", "", "<niveau wd:default=\"true\">5</niveau>"),
            )
            .await;
        wait_ok(&r);
        // Valeur différente du défaut (7 au lieu de 5) : invalid-value.
        let r = bench
            .rpc(
                &a,
                &edit_top("running", "", "<niveau wd:default=\"true\">7</niveau>"),
            )
            .await;
        wait_error(&r, &["invalid-value"]);
        // `default` avec delete : invalid-value.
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
        r
    }

    async fn verify_defaults_attribute_true_and_one() -> Rep {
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
                "default=\"{lexical}\" remet le défaut"
            );
        }
        // Une valeur qui n'est pas un booléen XML est refusée.
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let r = bench
            .rpc(
                &a,
                &edit_top("running", "", "<niveau wd:default=\"peut-etre\">5</niveau>"),
            )
            .await;
        wait_one_error(&r);
        r
    }

    async fn verify_defaults_capability_in_hello() -> Rep {
        let ssh = SshBench::start().await;
        let mut a = ssh.connect("alice").await;
        // Le hello du serveur : l'URI de capacité exacte, avec le paramètre `basic-mode`.
        let capabilities = a.capabilities_server().to_vec();
        assert!(
            capabilities.iter().any(|c| c == URI_WITH_DEFAULTS),
            "capacité with-defaults dans le hello : {capabilities:?}"
        );
        assert!(
            URI_WITH_DEFAULTS.contains("basic-mode=explicit"),
            "un seul mode de base annoncé"
        );
        // Les capacités du contrat sont toutes annoncées, dans le hello aussi.
        for expected_value in capabilities_announced("x")
            .iter()
            .filter(|c| !c.contains("content-id="))
        {
            assert!(
                capabilities.iter().any(|c| c == expected_value),
                "{expected_value} absente du hello"
            );
        }
        // Le module `ietf-netconf-with-defaults` est annoncé (liste des schémas) et implémenté (servi).
        let r = rpc_ssh(&mut a, &get_monitoring("<schemas/>")).await;
        let schemas = schemas_announced(&r);
        assert!(
            schemas
                .iter()
                .any(|(id, _)| id == "ietf-netconf-with-defaults"),
            "module with-defaults dans les schémas : {schemas:?}"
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
        r
    }

    async fn verify_defaults_copy_config_ignore_parameter() -> Rep {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        // candidate porte un nœud écrit par le client à son défaut.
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
        // Le paramètre est ignoré : le mode de base (explicit) garde le nœud écrit à son défaut.
        assert_eq!(
            bench.core.value_running("/ex:top/niveau").as_deref(),
            Some("5"),
            "trim n'est pas appliqué à une copie"
        );
        // Une valeur non prise en charge est ignorée de même (le paramètre n'est pas lu).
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
        r
    }

    async fn verify_defaults_create_existing_and_default_write() -> Rep {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        // `create` d'un nœud existant : erreur.
        let r = bench
            .rpc(
                &a,
                &edit_top("running", "", "<nom nc:operation=\"create\">x</nom>"),
            )
            .await;
        wait_error(&r, &["data-exists"]);
        // Écrire la valeur par défaut d'un nœud est accepté ; en mode de base explicit elle est gardée.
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
        r
    }

    async fn verify_defaults_explicit() -> Rep {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let filter = filter_top("<niveau/>");
        // Mis par le serveur (jamais écrit) : pas rapporté.
        let r = bench.rpc(&a, &get_config_defaults("explicit", &filter)).await;
        assert!(top_of(&r).child("niveau").is_none(), "{}", r.raw);
        // Écrit par le client à son défaut : rapporté.
        bench.core.set_running("/ex:top/niveau", "5");
        let r = bench.rpc(&a, &get_config_defaults("explicit", &filter)).await;
        assert_eq!(
            top_of(&r).text_of("niveau").as_deref(),
            Some("5"),
            "{}",
            r.raw
        );
        // Donnée d'état à son défaut : rapportée.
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
            .unwrap_or_else(|| panic!("état attendu : {}", r.raw));
        assert_eq!(state.text_of("mode").as_deref(), Some("auto"), "{}", r.raw);
        r
    }

    async fn verify_defaults_explicit_create_written_by_client() -> Rep {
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
        r
    }

    async fn verify_defaults_explicit_create_set_by_server() -> Rep {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        // `level` n'a jamais été écrit : il n'existe que par le défaut du serveur.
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
        r
    }

    async fn verify_defaults_explicit_delete_written_by_client() -> Rep {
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
        r
    }

    async fn verify_defaults_explicit_delete_set_by_server() -> Rep {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let r = bench
            .rpc(
                &a,
                &edit_top("running", "", "<niveau nc:operation=\"delete\"/>"),
            )
            .await;
        wait_error(&r, &["data-missing"]);
        r
    }

    async fn verify_defaults_report_all() -> Rep {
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
            "tous les nœuds : {}",
            r.raw
        );
        assert_eq!(top.text_of("nom").as_deref(), Some("coeur"));
        assert!(
            data_of(&r)
                .descendants("niveau")
                .iter()
                .all(|n| n.attribute(NS_WD, "default").is_none()),
            "pas de marque en report-all : {}",
            r.raw
        );
        // Le paramètre est accepté pour chaque mode pris en charge.
        for mode in ["report-all", "trim", "explicit", "report-all-tagged"] {
            let r = bench
                .rpc(&a, &get_config_defaults(mode, &filter_top("<nom/>")))
                .await;
            assert!(r.errors().is_empty(), "mode {mode} : {}", r.raw);
        }
        r
    }

    async fn verify_defaults_report_all_tagged() -> Rep {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let filter = filter_top("<niveau/>");
        // Mis par le serveur à son défaut : porte default="true" dans l'espace de noms du module.
        let r = bench
            .rpc(&a, &get_config_defaults("report-all-tagged", &filter))
            .await;
        assert!(r.errors().is_empty(), "{}", r.raw);
        let level = top_of(&r)
            .child("niveau")
            .unwrap_or_else(|| panic!("niveau attendu : {}", r.raw));
        assert_eq!(level.net_text(), "5", "{}", r.raw);
        let brand = level.attribute(NS_WD, "default");
        assert!(
            matches!(brand, Some("true" | "1")),
            "default=\"true\" attendu ({brand:?}) : {}",
            r.raw
        );
        // Écrit par le client : pas de marque.
        bench.core.set_running("/ex:top/niveau", "5");
        let r = bench
            .rpc(&a, &get_config_defaults("report-all-tagged", &filter))
            .await;
        let level = top_of(&r)
            .child("niveau")
            .unwrap_or_else(|| panic!("niveau attendu : {}", r.raw));
        assert_eq!(level.attribute(NS_WD, "default"), None, "{}", r.raw);
        // L'attribut est accepté en entrée.
        let r = bench
            .rpc(
                &a,
                &edit_top("running", "", "<niveau wd:default=\"true\">5</niveau>"),
            )
            .await;
        assert!(r.errors().is_empty(), "{}", r.raw);
        r
    }

    async fn verify_defaults_without_parameter_basic_mode() -> Rep {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let filter = filter_top("<nom/><niveau/>");
        // Mode de base explicit : `level` jamais écrit n'est pas rapporté.
        let r = bench.rpc(&a, &get_config("running", &filter)).await;
        assert!(top_of(&r).child("niveau").is_none(), "{}", r.raw);
        // Même réponse avec `explicit` demandé : c'est le mode de base.
        let explicit = format!(
            "<get-config><source><running/></source>{filter}{}</get-config>",
            with_defaults("explicit")
        );
        let r2 = bench.rpc(&a, &explicit).await;
        assert!(r2.errors().is_empty(), "{}", r2.raw);
        assert!(top_of(&r2).child("niveau").is_none(), "{}", r2.raw);
        assert_eq!(top_of(&r2).text_of("nom").as_deref(), Some("coeur"));
        // Écrit par le client à son défaut, il est rapporté sans paramètre.
        bench.core.set_running("/ex:top/niveau", "5");
        let r = bench.rpc(&a, &get_config("running", &filter)).await;
        assert_eq!(
            top_of(&r).text_of("niveau").as_deref(),
            Some("5"),
            "{}",
            r.raw
        );
        r
    }

    async fn verify_defaults_trim() -> Rep {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        // Un nœud écrit par le client à son défaut n'est pas rapporté en trim.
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
            "aucun nœud égal à son défaut : {}",
            r.raw
        );
        assert_eq!(top.text_of("nom").as_deref(), Some("coeur"));
        // Une valeur différente du défaut est rapportée.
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
        // Donnée d'état égale à son défaut : absente en trim, présente en explicit.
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
            "état au défaut retiré : {}",
            r.raw
        );
        assert_eq!(
            state.and_then(|e| e.text_of("compteur")).as_deref(),
            Some("42"),
            "{}",
            r.raw
        );
        r
    }

    async fn verify_defaults_value_not_supported() -> Rep {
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
        bench.rpc(&a, &get_config_defaults("bogus", &filter_top("<nom/>")))
            .await
    }

    // exigence: RFC6243-2-MUST-1
    #[tokio::test]
    async fn inventory_rfc6243() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let r = bench.rpc(&a, &get_config("running", "")).await;
        assert!(r.errors().is_empty(), "{}", r.raw);
        require_inventory("6243");
    }
    // exigence: RFC6243-2-MUST-1
    #[tokio::test]
    async fn rfc6243_2_must_1() {
        let r = verify_defaults_without_parameter_basic_mode().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6243-2.3-MUST-1
    #[tokio::test]
    async fn rfc6243_2_3_must_1() {
        let r = verify_defaults_explicit().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6243-2.3.1-MUST-1
    #[tokio::test]
    async fn rfc6243_2_3_1_must_1() {
        let r = verify_defaults_explicit().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6243-2.3.1-MUST-2
    #[tokio::test]
    async fn rfc6243_2_3_1_must_2() {
        let r = verify_defaults_explicit().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6243-2.3.2-MUST-1
    #[tokio::test]
    async fn rfc6243_2_3_2_must_1() {
        let r = verify_defaults_explicit().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6243-2.3.3-MUST-1
    #[tokio::test]
    async fn rfc6243_2_3_3_must_1() {
        let r = verify_defaults_explicit_create_written_by_client().await;
        assert!(!r.is_ok());
        assert!(!r.errors().is_empty());
    }

    // exigence: RFC6243-2.3.3-MUST-2
    #[tokio::test]
    async fn rfc6243_2_3_3_must_2() {
        let r = verify_defaults_explicit_create_set_by_server().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6243-2.3.3-MUST-3
    #[tokio::test]
    async fn rfc6243_2_3_3_must_3() {
        let r = verify_defaults_explicit_delete_written_by_client().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6243-2.3.3-MUST-4
    #[tokio::test]
    async fn rfc6243_2_3_3_must_4() {
        let r = verify_defaults_explicit_delete_set_by_server().await;
        assert!(!r.is_ok());
        assert!(!r.errors().is_empty());
    }

    // exigence: RFC6243-2.3.3-MUST-5
    #[tokio::test]
    async fn rfc6243_2_3_3_must_5() {
        let r = verify_defaults_attribute_default_true().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6243-2.3.3-MUST-6, RFC6243-2.3.3-MUST-7
    #[tokio::test]
    async fn rfc6243_2_3_3_must_6() {
        let r = verify_defaults_attribute_default_value_equal_or_not().await;
        assert!(!r.is_ok());
        assert!(!r.errors().is_empty());
    }

    // exigence: RFC6243-2.3.3-MUST-8
    #[tokio::test]
    async fn rfc6243_2_3_3_must_8() {
        let r = verify_defaults_attribute_default_value_equal_or_not().await;
        assert!(!r.is_ok());
        assert!(!r.errors().is_empty());
    }

    // exigence: RFC6243-3-MUST-1
    #[tokio::test]
    async fn rfc6243_3_must_1() {
        let r = verify_defaults_report_all().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6243-3.1-MUST-1
    #[tokio::test]
    async fn rfc6243_3_1_must_1() {
        let r = verify_defaults_report_all().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6243-3.2-MUST-1, RFC6243-3.2-MUST-2
    #[tokio::test]
    async fn rfc6243_3_2_must_1() {
        let r = verify_defaults_trim().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6243-3.3-MUST-1, RFC6243-3.3-MUST-2, RFC6243-3.3-MUST-3
    #[tokio::test]
    async fn rfc6243_3_3_must_1() {
        let r = verify_defaults_explicit().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6243-3.4-MUST-1
    #[tokio::test]
    async fn rfc6243_3_4_must_1() {
        let r = verify_defaults_report_all_tagged().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6243-3.4-MUST-2
    #[tokio::test]
    async fn rfc6243_3_4_must_2() {
        let r = verify_defaults_report_all_tagged().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6243-4.1-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6243_4_1_must_1() {
        let r = verify_defaults_capability_in_hello().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6243-4.1-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6243_4_1_must_2() {
        let r = verify_defaults_capability_in_hello().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6243-4.1-MUST-3
    #[tokio::test]
    async fn rfc6243_4_1_must_3() {
        let r = verify_defaults_report_all_tagged().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6243-4.3-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6243_4_3_must_1() {
        let r = verify_defaults_capability_in_hello().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6243-4.3-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6243_4_3_must_2() {
        let r = verify_defaults_capability_in_hello().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6243-4.5.1-MUST-1
    #[tokio::test]
    async fn rfc6243_4_5_1_must_1() {
        let r = verify_defaults_report_all().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6243-4.5.1-MUST-2
    #[tokio::test]
    async fn rfc6243_4_5_1_must_2() {
        let r = verify_defaults_value_not_supported().await;
        assert!(!r.is_ok());
        assert!(!r.errors().is_empty());
    }

    // exigence: RFC6243-4.5.1-MUST-3
    #[tokio::test]
    async fn rfc6243_4_5_1_must_3() {
        let r = verify_defaults_without_parameter_basic_mode().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6243-4.5.1-MUST-4, RFC6243-4.5.1-MUST-5
    #[tokio::test]
    async fn rfc6243_4_5_1_must_4() {
        let r = verify_defaults_copy_config_ignore_parameter().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6243-4.5.1-MUST-6
    #[tokio::test]
    async fn rfc6243_4_5_1_must_6() {
        let r = verify_defaults_attribute_default_true().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6243-4.5.1-MUST-7, RFC6243-4.5.1-MUST-8
    #[tokio::test]
    async fn rfc6243_4_5_1_must_7() {
        let r = verify_defaults_attribute_default_value_equal_or_not().await;
        assert!(!r.is_ok());
        assert!(!r.errors().is_empty());
    }

    // exigence: RFC6243-4.5.1-MUST-9
    #[tokio::test]
    async fn rfc6243_4_5_1_must_9() {
        let r = verify_defaults_attribute_default_value_equal_or_not().await;
        assert!(!r.is_ok());
        assert!(!r.errors().is_empty());
    }

    // exigence: RFC6243-4.5.2-MUST-1
    #[tokio::test]
    async fn rfc6243_4_5_2_must_1() {
        let r = verify_defaults_create_existing_and_default_write().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6243-4.5.2-MUST-2, RFC6243-4.5.2-MUST-3
    #[tokio::test]
    async fn rfc6243_4_5_2_must_2() {
        let r = verify_defaults_create_existing_and_default_write().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6243-4.5.2-MUST-4, RFC6243-4.5.2-MUST-5, RFC6243-4.5.2-MUST-6, RFC6243-4.5.2-MUST-7
    #[tokio::test]
    async fn rfc6243_4_5_2_must_4() {
        let r = verify_defaults_attribute_default_true().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6243-4.5.2-MUST-8, RFC6243-4.5.2-MUST-9
    #[tokio::test]
    async fn rfc6243_4_5_2_must_8() {
        let r = verify_defaults_attribute_default_operation_effective().await;
        assert!(!r.is_ok());
        assert!(!r.errors().is_empty());
    }

    // exigence: RFC6243-4.5.2-MUST-10
    #[tokio::test]
    async fn rfc6243_4_5_2_must_10() {
        let r = verify_defaults_attribute_default_operation_effective().await;
        assert!(!r.is_ok());
        assert!(!r.errors().is_empty());
    }

    // exigence: RFC6243-5-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6243_5_must_1() {
        let r = verify_defaults_capability_in_hello().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6243-6-MUST-1
    #[tokio::test]
    async fn rfc6243_6_must_1() {
        let r = verify_defaults_attribute_true_and_one().await;
        assert!(!r.is_ok());
        assert!(!r.errors().is_empty());
    }
}
