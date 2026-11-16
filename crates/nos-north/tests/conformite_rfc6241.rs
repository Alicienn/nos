//! Tests de conformité verrouillés (WP422T) : RFC 6241 (NETCONF), par la porte NETCONF :
//! `OperationsNetconf` (opérations, filtres, verrous, `candidate`, commit confirmé) et le serveur SSH réel
//! (`start_ssh_server` : `hello`, versions, session, identité).
//!
//! Banc en mémoire : `Core` de test (`running`, `candidate`, deux équipements, verrous, commit confirmé
//! avec horloge simulée, historique) et client SSH brut ou client de `nos-testkit`. Les scénarios
//! d'opérations (`verif_*`) sont partagés par les tests de plusieurs identifiants d'une même phrase.
//! Les MUST de NACM (J7) et ceux du client sont classés `exigence-na` ; `:startup` et `:url` ne sont pas
//! annoncés en J4.
//!
//! Test de panne (BRIEF-TEST-6) : `rfc6241_7_5_must_2` est répété avec une coupure brutale
//! (`lock_abrupt_outage_never_mixed_state`) et avec deux écritures simultanées
//! (`lock_concurrent_writes_never_mixed_state`).

// exigence-na: RFC6241-4.1-MUST-1 L'émetteur normalise message-id (règle de l'émetteur de rpc (client))
// exigence-na: RFC6241-4.3-MUST-2 reporté à WP710T (J7) : Pas d'information d'erreur sans droits
// exigence-na: RFC6241-8.1-MUST-7 Règles du client sur session-id (règle client)
// exigence-na: RFC6241-8.1-MUST-9 Règles du client sur session-id (règle client)
// exigence-na: RFC6241-8.3.1-MUST-1 Le client suppose candidate partagé (règle client ; vérifié : candidate est bien partagé)
// exigence-na: RFC6241-8.7.5.1-MUST-1 Valeurs startup en plus (:startup non annoncé)
// exigence-na: RFC6241-8.8.3-MUST-1 Argument scheme de :url (:url non annoncé)
// exigence-na: RFC6241-9-MUST-2 reporté à WP710T (J7) : Opérations globales limitées aux droits
// exigence-na: RFC6241-9-MUST-3 reporté à WP710T (J7) : Opérations globales limitées aux droits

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
    use nos_data::errors::{DataError, ValidationError, ValidationKind, ValidationReport};
    use nos_data::merge::{DefaultOperation, Deletion, apply_edition};
    use nos_data::validation::{OptionsValidationComplete, Scope, validate_complete};
    use nos_north::errors::{NorthError, ErrorLabel, ErrorType};
    use nos_north::netconf_server::operations::{OperationsNetconf, parse_rpc, error_response};
    use nos_north::netconf_server::session::{
        SshAlgorithms, HostKey, ConfigSsh, InfoSession, SshServer, Subsystem, RpcProcessing,
        start_ssh_server,
    };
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
    use serde_json::Value;

    // ------------------------------------------------------------------ constantes

    const NS_BASE: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";
    const NS_YANG: &str = "urn:ietf:params:xml:ns:yang:1";
    const NS_WD: &str = "urn:ietf:params:xml:ns:netconf:default:1.0";
    const NS_MONITORING: &str = "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring";
    const NS_EXAMPLE: &str = "urn:nos:ex422";
    const NS_NCS: &str = "urn:nos:ncs422";
    const NS_DEVICE: &str = "urn:nos:eq422";

    const PASSWORD: &str = "mdp-test-wp422t";

    const JSON: &str = "application/yang-data+json";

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

        fn mtu_device(&self, name: &str) -> Option<String> {
            let state = self.acquire_lock();
            state.running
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

        /// Le temps passe de `seconds` : un commit confirmé échu est annulé.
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

        /// Redémarrage du serveur (le cœur reprend son stockage) : un commit confirmé non confirmé est
        /// annulé au démarrage (RFC 6241 §8.4.1).
        fn restart_server(&self) {
            let mut state = self.acquire_lock();
            state.locks.clear();
            rollback(&mut state);
        }

        fn refuse_device(&self, name: &str) {
            self.acquire_lock().refused_items.insert(device_id(name));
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

        /// Noms locaux des enfants, dans l'ordre.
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

        fn app_tag(&self) -> Option<String> {
            self.errors()
                .first()
                .and_then(|e| e.text_of("error-app-tag"))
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

    /// Attend (au plus `max`) que `condition` soit vraie.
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

    // ------------------------------------------------------------------ client SSH brut

    struct Handle;

    impl russh::client::Handler for Handle {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            _key: &russh::keys::PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }
    }

    const END_10: &[u8] = b"]]>]]>";

    /// Connexion SSH authentifiée par mot de passe ; `Err` si elle échoue.
    async fn open_ssh(
        port: u16,
        name: &str,
        password: &str,
    ) -> Result<russh::client::Handle<Handle>, String> {
        open_ssh_with(port, name, password, russh::Preferred::default()).await
    }

    /// Comme `open_ssh`, avec les algorithmes que le client propose.
    async fn open_ssh_with(
        port: u16,
        name: &str,
        password: &str,
        preferred: russh::Preferred,
    ) -> Result<russh::client::Handle<Handle>, String> {
        let config = Arc::new(russh::client::Config {
            preferred,
            ..Default::default()
        });
        let mut handle = tokio::time::timeout(
            Duration::from_secs(15),
            russh::client::connect(config, ("127.0.0.1", port), Handle),
        )
        .await
        .map_err(|_| "délai de connexion".to_owned())?
        .map_err(|e| format!("connexion : {e}"))?;
        match tokio::time::timeout(
            Duration::from_secs(15),
            handle.authenticate_password(name, password),
        )
        .await
        {
            Err(_) => Err("délai d'authentification".to_owned()),
            Ok(Err(e)) => Err(format!("authentification : {e}")),
            Ok(Ok(r)) if r.success() => Ok(handle),
            Ok(Ok(_)) => Err("authentification refusée".to_owned()),
        }
    }

    /// Un canal SSH sur le sous-système `netconf` et tout ce qui y est reçu.
    struct Raw {
        _handle: russh::client::Handle<Handle>,
        channel: russh::Channel<russh::client::Msg>,
        everything: Vec<u8>,
        end: bool,
    }

    impl Raw {
        async fn netconf(port: u16, name: &str, password: &str) -> Result<Raw, String> {
            let handle = open_ssh(port, name, password).await?;
            let channel = handle
                .channel_open_session()
                .await
                .map_err(|e| format!("canal : {e}"))?;
            channel
                .request_subsystem(true, "netconf")
                .await
                .map_err(|e| format!("sous-système : {e}"))?;
            Ok(Raw {
                _handle: handle,
                channel,
                everything: Vec::new(),
                end: false,
            })
        }

        /// Attend un message du canal (au plus `timeout`) ; `false` après un délai sans rien.
        async fn pump(&mut self, timeout: Duration) -> bool {
            match tokio::time::timeout(timeout, self.channel.wait()).await {
                Err(_) => false,
                Ok(None) => {
                    self.end = true;
                    true
                }
                Ok(Some(message)) => {
                    match message {
                        russh::ChannelMsg::Data { data }
                        | russh::ChannelMsg::ExtendedData { data, .. } => {
                            self.everything.extend_from_slice(&data);
                        }
                        russh::ChannelMsg::Eof | russh::ChannelMsg::Close => self.end = true,
                        _ => {}
                    }
                    true
                }
            }
        }

        async fn send(&self, bytes: &[u8]) -> bool {
            self.channel.data(bytes).await.is_ok()
        }

        /// Attend que le flux reçu contienne `brand` ou que le canal finisse.
        async fn wait_marker(&mut self, brand: &[u8], timeout: Duration) -> bool {
            let limit = std::time::Instant::now() + timeout;
            while !self.everything.windows(brand.len()).any(|f| f == brand) && !self.end {
                let remains = limit.saturating_duration_since(std::time::Instant::now());
                if remains.is_zero() {
                    return false;
                }
                self.pump(remains).await;
            }
            self.everything.windows(brand.len()).any(|f| f == brand)
        }

        /// Attend la fin du canal ; vrai si elle arrive avant `timeout`.
        async fn wait_end(&mut self, timeout: Duration) -> bool {
            let limit = std::time::Instant::now() + timeout;
            while !self.end {
                let remains = limit.saturating_duration_since(std::time::Instant::now());
                if remains.is_zero() {
                    return false;
                }
                self.pump(remains).await;
            }
            true
        }

        fn received(&self) -> String {
            String::from_utf8_lossy(&self.everything).into_owned()
        }
    }

    fn hello_client(capabilities: &[&str]) -> String {
        let mut h = format!("<hello xmlns=\"{NS_BASE}\"><capabilities>");
        for c in capabilities {
            h.push_str(&format!("<capability>{c}</capability>"));
        }
        h.push_str("</capabilities></hello>");
        h
    }

    fn rpc_raw(id: &str, content: &str) -> String {
        format!("<rpc xmlns=\"{NS_BASE}\" message-id=\"{id}\">{content}</rpc>")
    }

    /// Message encadré par morceaux (RFC 6242 §4.2).
    fn apply_frame_11(message: &str) -> Vec<u8> {
        let mut output = format!("\n#{}\n", message.len()).into_bytes();
        output.extend_from_slice(message.as_bytes());
        output.extend_from_slice(b"\n##\n");
        output
    }

    async fn wait_marks(raw: &mut Raw, n: usize, timeout: Duration) -> bool {
        let limit = std::time::Instant::now() + timeout;
        loop {
            if raw.received().matches("]]>]]>").count() >= n {
                return true;
            }
            let remains = limit.saturating_duration_since(std::time::Instant::now());
            if raw.end || remains.is_zero() {
                return false;
            }
            raw.pump(remains).await;
        }
    }

    /// Envoie un `<rpc>` en mode 1.0 et rend le texte de la réponse correspondante.
    async fn exchange_10(raw: &mut Raw, id: &str, content: &str) -> String {
        let prior = raw.received().matches("]]>]]>").count();
        let mut message = rpc_raw(id, content).into_bytes();
        message.extend_from_slice(END_10);
        assert!(raw.send(&message).await);
        assert!(
            wait_marks(raw, prior + 1, Duration::from_secs(10)).await,
            "réponse à {id} : {}",
            raw.received()
        );
        let received = raw.received();
        received.split("]]>]]>")
            .nth(prior)
            .unwrap_or_default()
            .to_owned()
    }

    const BASE_10: &str = "urn:ietf:params:netconf:base:1.0";
    const BASE_11: &str = "urn:ietf:params:netconf:base:1.1";

    impl SshBench {
        /// Canal brut sur le sous-système, hello du serveur lu, `hello` du client envoyé.
        async fn dialog(&self, name: &str, capabilities: &[&str]) -> Raw {
            let mut raw = Raw::netconf(self.port(), name, PASSWORD)
                .await
                .unwrap_or_else(|e| panic!("connexion brute : {e}"));
            assert!(
                raw.wait_marker(END_10, Duration::from_secs(10)).await,
                "hello du serveur : {}",
                raw.received()
            );
            let mut hello = hello_client(capabilities).into_bytes();
            hello.extend_from_slice(END_10);
            assert!(raw.send(&hello).await);
            raw
        }
    }

    // ------------------------------------------------------------------ RESTCONF : requêtes et réponses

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

    /// Répartit la requête comme le routeur de WP427 : opérations, découverte (YANG library et
    /// monitoring), sinon données.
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

    /// Le membre de `v` nommé `name`, avec ou sans préfixe de module.
    fn member<'a>(v: &'a Value, name: &str) -> Option<&'a Value> {
        v.as_object()?
            .iter()
            .find(|(k, _)| k.as_str() == name || k.rsplit(':').next() == Some(name))
            .map(|(_, v)| v)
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

    // ================================================================== RFC 6241 : scénarios communs

    async fn verify_cancel_commit_persist_id_false() -> Rep {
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
        // Le bon persist-id, depuis une autre session : annulé.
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
        r
    }

    async fn verify_cancel_commit_without_persist_id() -> Rep {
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
        // Une autre session ne peut pas annuler.
        let r = rpc_ssh(&mut b, "<cancel-commit/>").await;
        wait_one_error(&r);
        assert_eq!(
            ssh.bench.core.value_running("/ex:top/nom").as_deref(),
            Some("essai")
        );
        // La même session annule : restauration.
        wait_ok(&rpc_ssh(&mut a, "<cancel-commit/>").await);
        assert_eq!(
            ssh.bench.core.value_running("/ex:top/nom").as_deref(),
            Some("coeur")
        );
        assert!(!ssh.bench.core.confirmation_pending());
        ssh.stop().await;
        r
    }

    async fn verify_confirmed_commit_persist_id() -> Rep {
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
        // Un mauvais persist-id est refusé et le commit reste en attente.
        let r = rpc_ssh(&mut b, "<commit><persist-id>zzz</persist-id></commit>").await;
        wait_error(&r, &["invalid-value"]);
        assert!(ssh.bench.core.confirmation_pending());
        // Sans persist-id : refusé aussi (le commit a un persist).
        let r = rpc_ssh(&mut b, "<commit/>").await;
        wait_one_error(&r);
        assert!(ssh.bench.core.confirmation_pending());
        // Le bon persist-id, depuis une autre session : confirmé.
        wait_ok(&rpc_ssh(&mut b, "<commit><persist-id>abc</persist-id></commit>").await);
        assert!(!ssh.bench.core.confirmation_pending());
        ssh.bench.core.advance(1000);
        assert_eq!(
            ssh.bench.core.value_running("/ex:top/nom").as_deref(),
            Some("essai")
        );
        ssh.stop().await;
        r
    }

    async fn verify_confirmed_commit_restart() -> bool {
        // Sans persist : l'arrêt du serveur ferme les sessions, le commit non confirmé est annulé.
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
            "arrêt du serveur : config restaurée"
        );
        let _ = std::fs::remove_dir_all(&folder);

        // Avec persist : le commit survit à l'arrêt du serveur et le redémarrage (reprise du stockage
        // par le cœur) le restaure.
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
        assert!(
            core.confirmation_pending(),
            "le persist survit à l'arrêt"
        );
        assert_eq!(
            core.value_running("/ex:top/nom").as_deref(),
            Some("durable")
        );
        core.restart_server();
        assert_eq!(
            core.value_running("/ex:top/nom").as_deref(),
            Some("coeur")
        );
        let _ = std::fs::remove_dir_all(&folder);
        core.value_running("/ex:top/nom").as_deref() == Some("coeur")
    }

    async fn verify_confirmed_commit_return_after_timeout() -> Rep {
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
        // Une seconde après : pas trop tôt (échéance à 2 s).
        bench.core.advance(1);
        assert_eq!(
            bench.core.value_running("/ex:top/nom").as_deref(),
            Some("essai")
        );
        assert!(bench.core.confirmation_pending());
        // Trois secondes en tout : l'échéance est passée, tout revient à l'état d'avant.
        bench.core.advance(2);
        assert_eq!(
            bench.core.value_running("/ex:top/nom").as_deref(),
            Some("coeur")
        );
        assert_eq!(bench.core.mtu_device("sim1").as_deref(), Some("1500"));
        assert!(!bench.core.confirmation_pending());
        assert_eq!(bench.core.returns(), 1);
        r
    }

    async fn verify_confirmed_commit_without_persist_same_session() -> Rep {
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
        // Une autre session ne confirme pas.
        let r = rpc_ssh(&mut b, "<commit/>").await;
        wait_one_error(&r);
        assert!(ssh.bench.core.confirmation_pending());
        // La même session confirme.
        wait_ok(&rpc_ssh(&mut a, "<commit/>").await);
        assert!(!ssh.bench.core.confirmation_pending());
        // Le délai passe : rien n'est annulé.
        ssh.bench.core.advance(1000);
        assert_eq!(
            ssh.bench.core.value_running("/ex:top/nom").as_deref(),
            Some("essai")
        );
        assert_eq!(ssh.bench.core.returns(), 0);
        ssh.stop().await;
        r
    }

    async fn verify_confirmed_commit_closed_session() -> bool {
        let ssh = SshBench::start().await;
        // Sans persist : la fermeture de la session restaure la config.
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
            "config restaurée à la fermeture de la session"
        );
        // Avec persist : rien n'est restauré tant que le délai court.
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
            "la fin de session est signalée au cœur"
        );
        assert_eq!(
            ssh.bench.core.value_running("/ex:top/nom").as_deref(),
            Some("durable")
        );
        assert!(ssh.bench.core.confirmation_pending());
        // Le délai échu, le retour arrière a lieu.
        ssh.bench.core.advance(601);
        assert_eq!(
            ssh.bench.core.value_running("/ex:top/nom").as_deref(),
            Some("coeur")
        );
        let outcome = ssh.bench.core.value_running("/ex:top/nom").as_deref() == Some("coeur");
        ssh.stop().await;
        outcome
    }

    async fn verify_commit_device_failure() -> Rep {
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
        // running et les équipements sont inchangés.
        assert_eq!(
            bench.core.value_running("/ex:top/nom").as_deref(),
            Some("coeur")
        );
        assert_eq!(bench.core.mtu_device("sim1").as_deref(), Some("1500"));
        assert_eq!(bench.core.mtu_device("sim2").as_deref(), Some("1500"));
        assert!(bench.core.applied_list().is_empty());
        r
    }

    async fn verify_commit_succeeded() -> Rep {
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
        assert_eq!(applied_list.len(), 1, "un commit, une transaction");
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
        r
    }

    async fn verify_commit_lock_other_session() -> Rep {
        for ds in ["running", "candidate"] {
            let bench = Bench::new();
            let a = bench.session(101, "alice");
            let b = bench.session(102, "bob");
            wait_ok(
                &bench
                    .rpc(&a, &edit_top("candidate", "", "<nom>cand</nom>"))
                    .await,
            );
            // B ne peut pas verrouiller un candidate modifié : on verrouille running ou on fait
            // verrouiller candidate par B avant la modification d'A.
            if ds == "candidate" {
                wait_ok(&bench.rpc(&a, "<discard-changes/>").await);
                wait_ok(&bench.rpc(&b, &lock("candidate")).await);
                // A écrit dans le cœur de test : candidate verrouillé par B, la modification est refusée,
                // donc on prépare l'état par la modification du cœur avant le verrou.
                bench.core.set_running("/ex:top/niveau", "6");
            } else {
                wait_ok(&bench.rpc(&b, &lock("running")).await);
            }
            let r = bench.rpc(&a, "<commit/>").await;
            wait_error(&r, &["in-use", "lock-denied"]);
            assert_eq!(
                bench.core.call_count("apply_plan"),
                0,
                "verrou sur {ds}"
            );
        }
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let b = bench.session(102, "bob");
        wait_ok(
            &bench
                .rpc(&a, &edit_top("candidate", "", "<nom>cand</nom>"))
                .await,
        );
        wait_ok(&bench.rpc(&b, &lock("running")).await);
        bench.rpc(&a, "<commit/>").await
    }

    async fn verify_copy_config_same_source_and_target() -> bool {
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
        bench.core.call_count("apply_plan") == 0
    }

    async fn verify_edit_config_unknown_namespace_and_invalid_value() -> Rep {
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
        r
    }

    async fn verify_model_app_tag_error_priority() -> Rep {
        // Partie 1 : un rapport de validation dont le `must` porte un error-app-tag du modèle.
        let report = ValidationReport {
            errors: vec![ValidationError {
                path: cur_path("/ex:top/b"),
                kind: ValidationKind::MustViolation {
                    expression: "not(../a) or . >= ../a".to_owned(),
                    model_message: Some("b doit etre superieur ou egal a a".to_owned()),
                    app_model_label: Some("b-trop-petit".to_owned()),
                },
                message: "must violé".to_owned(),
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
            "le tag du modèle prime : {xml}"
        );

        // Partie 2 : de bout en bout, un edit-config qui viole ce `must`.
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let r = bench.rpc(&a, &edit_top("running", "", "<b>0</b>")).await;
        assert_eq!(r.app_tag().as_deref(), Some("b-trop-petit"), "{}", r.raw);
        assert_eq!(bench.core.value_running("/ex:top/b").as_deref(), Some("2"));
        r
    }

    async fn verify_complete_rpc_error() -> bool {
        // Partie 1 : la fonction pure écrit tous les champs et recopie tous les attributs du <rpc>.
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
            message: "absent".to_owned(),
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
        assert_eq!(err.text_of("error-message").as_deref(), Some("absent"));
        let info = err.child("error-info");
        assert_eq!(
            info.and_then(|i| i.text_of("bad-element")).as_deref(),
            Some("item"),
            "{xml}"
        );
        assert!(rep.root.child("ok").is_none(), "{xml}");

        // Partie 2 : un message illisible donne un rpc-error, pas un silence ni une panique.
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

        // Un <rpc> sans message-id : missing-attribute (contrat de `parse_rpc`).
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
        // La fonction pure rend la même erreur.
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
        matches!(
            direct,
            Err(NorthError::Protocol {
                label: ErrorLabel::MissingAttribute,
                ..
            })
        )
    }

    async fn verify_filter_content_with_children() -> Rep {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        // `item` porte du texte ET un élément enfant : ce n'est pas un nœud de correspondance mais un
        // nœud conteneur : les trois entrées sont rendues avec leur mtu.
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
        r
    }

    async fn verify_filter_content_only_spaces() -> Rep {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        // « nom » ne contient que des espaces : nœud de sélection, pas une correspondance de contenu.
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
        r
    }

    async fn verify_filter_attribute_matching() -> Rep {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        // Une donnée YANG n'a aucun attribut XML : un filtre qui en exige un ne retient aucune entrée.
        let r = bench
            .rpc(
                &a,
                &get_config("running", &filter_top("<item foo=\"bar\"/>")),
            )
            .await;
        assert!(
            r.root.descendants("item").is_empty(),
            "aucune entrée ne porte l'attribut : {}",
            r.raw
        );
        // Sans l'attribut, les trois entrées sont rendues (le témoin que le filtre est bien lu).
        let r = bench
            .rpc(&a, &get_config("running", &filter_top("<item/>")))
            .await;
        assert_eq!(r.root.descendants("item").len(), 3, "{}", r.raw);
        r
    }

    async fn verify_filter_without_namespace() -> Rep {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let filter = "<filter type=\"subtree\"><top xmlns=\"\"><nom/></top></filter>";
        let r = bench.rpc(&a, &get_config("running", filter)).await;
        assert!(r.errors().is_empty(), "{}", r.raw);
        let top = top_of(&r);
        assert_eq!(top.space, NS_EXAMPLE, "le module qui définit top : {}", r.raw);
        assert_eq!(top.text_of("nom").as_deref(), Some("coeur"));
        r
    }

    async fn verify_filter_empty_no_data() -> Rep {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let r = bench
            .rpc(&a, &get_config("running", "<filter type=\"subtree\"/>"))
            .await;
        assert!(r.errors().is_empty(), "{}", r.raw);
        let data = data_of(&r);
        assert!(
            data.children.is_empty(),
            "filtre vide : aucune donnée : {}",
            r.raw
        );
        r
    }

    async fn verify_kill_session_during_confirmed_commit() -> Rep {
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
            "la config d'avant est restaurée"
        );
        assert!(!ssh.bench.core.confirmation_pending());
        ssh.stop().await;
        r
    }

    async fn verify_lock_blocks_other_writes() -> Rep {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let b = bench.session(102, "bob");
        wait_ok(&bench.rpc(&a, &lock("running")).await);
        // Une autre session NETCONF ne peut pas écrire.
        let r = bench
            .rpc(&b, &edit_top("running", "", "<nom>pirate</nom>"))
            .await;
        wait_error(&r, &["in-use", "lock-denied"]);
        assert_eq!(
            bench.core.value_running("/ex:top/nom").as_deref(),
            Some("coeur")
        );
        // Le verrou est celui du cœur, partagé avec les autres portes : une écriture par la CLI ou
        // RESTCONF (identité sans la session de A) est refusée aussi.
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
        // La session A qui tient le verrou écrit normalement.
        wait_ok(
            &bench
                .rpc(&a, &edit_top("running", "", "<nom>alice</nom>"))
                .await,
        );
        assert_eq!(
            bench.core.value_running("/ex:top/nom").as_deref(),
            Some("alice")
        );
        r
    }

    async fn verify_lock_candidate_modified_denied() -> Rep {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let b = bench.session(102, "bob");
        // candidate est propre : le verrou passe (le témoin), puis est rendu.
        wait_ok(&bench.rpc(&b, &lock("candidate")).await);
        wait_ok(&bench.rpc(&b, &unlock("candidate")).await);
        // A modifie candidate : le verrou de B est refusé.
        wait_ok(
            &bench
                .rpc(&a, &edit_top("candidate", "", "<nom>cand</nom>"))
                .await,
        );
        let r = bench.rpc(&b, &lock("candidate")).await;
        wait_error(&r, &["lock-denied"]);
        assert!(bench.core.lock(Datastore::Candidate).is_none());
        r
    }

    async fn verify_lock_released_at_session_end() -> bool {
        let ssh = SshBench::start().await;
        // Fermeture propre : close-session.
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
            "le verrou est libéré à la fermeture de la session"
        );
        // Coupure : la connexion tombe sans close-session.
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
            "le verrou est libéré à la coupure"
        );
        assert!(
            wait(Duration::from_secs(5), || ssh
                .bench
                .context
                .sessions
                .count()
                == 0)
            .await,
            "les sessions fermées quittent le registre"
        );
        let outcome = ssh.bench.context.sessions.count() == 0;
        ssh.stop().await;
        outcome
    }

    async fn verify_lock_denied_if_already_held() -> Rep {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let b = bench.session(102, "bob");
        let r = bench.rpc(&a, &lock("running")).await;
        wait_ok(&r);
        let r = bench.rpc(&b, &lock("running")).await;
        wait_error(&r, &["lock-denied"]);
        let info = r.errors()[0]
            .child("error-info")
            .unwrap_or_else(|| panic!("error-info attendu : {}", r.raw));
        assert_eq!(
            info.text_of("session-id").as_deref(),
            Some("101"),
            "{}",
            r.raw
        );
        assert!(!r.raw.contains("<ok"), "{}", r.raw);
        r
    }

    async fn verify_unlock_ok_and_not_held() -> Rep {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let b = bench.session(102, "bob");
        wait_ok(&bench.rpc(&a, &lock("running")).await);
        // Un autre ne peut pas rendre le verrou de A.
        let r = bench.rpc(&b, &unlock("running")).await;
        wait_one_error(&r);
        assert_eq!(
            bench.core.lock(Datastore::Running).map(|v| v.session),
            Some(101)
        );
        wait_ok(&bench.rpc(&a, &unlock("running")).await);
        assert!(bench.core.lock(Datastore::Running).is_none());
        // Verrou non tenu : operation-failed.
        let r = bench.rpc(&a, &unlock("running")).await;
        wait_error(&r, &["operation-failed"]);
        r
    }

    async fn verify_xpath_ancestors_and_keys() -> Rep {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let filter = format!(
            "<filter type=\"xpath\" select=\"/ex:top/ex:item[ex:name='eth1']/ex:mtu\" xmlns:ex=\"{NS_EXAMPLE}\"/>"
        );
        let r = bench.rpc(&a, &get_config("running", &filter)).await;
        assert!(r.errors().is_empty(), "{}", r.raw);
        // Les ancêtres sont encodés d'abord : <data><top><item>...
        let top = top_of(&r);
        assert_eq!(
            top.children_names(),
            vec!["item"],
            "un seul sous-arbre : {}",
            r.raw
        );
        let items = top.named_children("item");
        assert_eq!(items.len(), 1, "{}", r.raw);
        // La clé qui identifie l'entrée est encodée aussi, bien que non sélectionnée.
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
        r
    }

    async fn verify_xpath_filter_not_empty() -> Rep {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let filter = format!(
            "<filter type=\"xpath\" select=\"/ex:top/ex:nom\" xmlns:ex=\"{NS_EXAMPLE}\"><top xmlns=\"{NS_EXAMPLE}\"/></filter>"
        );
        let r = bench.rpc(&a, &get_config("running", &filter)).await;
        wait_error(&r, &["invalid-value", "bad-element"]);
        r
    }

    async fn verify_xpath_result_not_set() -> Rep {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        for expression in ["count(/ex:top/ex:item)", "string(/ex:top/ex:nom)", "1 + 1"] {
            let filter =
                format!("<filter type=\"xpath\" select=\"{expression}\" xmlns:ex=\"{NS_EXAMPLE}\"/>");
            let r = bench.rpc(&a, &get_config("running", &filter)).await;
            wait_error(&r, &["invalid-value"]);
        }
        // Un ensemble de nœuds est accepté (le témoin).
        let filter =
            format!("<filter type=\"xpath\" select=\"/ex:top/ex:nom\" xmlns:ex=\"{NS_EXAMPLE}\"/>");
        let r = bench.rpc(&a, &get_config("running", &filter)).await;
        assert!(r.errors().is_empty(), "{}", r.raw);
        r
    }

    async fn verify_xpath_without_select() -> Rep {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let r = bench
            .rpc(&a, &get_config("running", "<filter type=\"xpath\"/>"))
            .await;
        wait_error(&r, &["missing-attribute"]);
        r
    }
    // exigence: RFC6241-2.1-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_2_1_must_2() {
        let r = verify_lock_released_at_session_end().await;
        assert!(r);
    }

    // exigence: RFC6241-4.3-MUST-1
    #[tokio::test]
    async fn rfc6241_4_3_must_1() {
        let r = verify_complete_rpc_error().await;
        assert!(r);
    }

    // exigence: RFC6241-4.3-MUST-3
    #[tokio::test]
    async fn rfc6241_4_3_must_3() {
        let r = verify_model_app_tag_error_priority().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6241-6.2.1-MUST-1
    #[tokio::test]
    async fn rfc6241_6_2_1_must_1() {
        let r = verify_filter_empty_no_data().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6241-6.2.1-MUST-2
    #[tokio::test]
    async fn rfc6241_6_2_1_must_2() {
        let r = verify_filter_without_namespace().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6241-6.2.2-MUST-1
    #[tokio::test]
    async fn rfc6241_6_2_2_must_1() {
        let r = verify_filter_attribute_matching().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6241-6.2.5-MUST-1
    #[tokio::test]
    async fn rfc6241_6_2_5_must_1() {
        let r = verify_filter_content_with_children().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6241-6.2.5-MUST-2
    #[tokio::test]
    async fn rfc6241_6_2_5_must_2() {
        let r = verify_filter_content_only_spaces().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6241-7.2-MUST-1, RFC6241-7.2-MUST-2
    #[tokio::test]
    async fn rfc6241_7_2_must_1() {
        let r = verify_edit_config_unknown_namespace_and_invalid_value().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6241-7.3-MUST-1
    #[tokio::test]
    async fn rfc6241_7_3_must_1() {
        let r = verify_copy_config_same_source_and_target().await;
        assert!(r);
    }

    // exigence: RFC6241-7.5-MUST-1
    #[tokio::test]
    async fn rfc6241_7_5_must_1() {
        let r = verify_lock_denied_if_already_held().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6241-7.5-MUST-2
    #[tokio::test]
    async fn rfc6241_7_5_must_2() {
        let r = verify_lock_blocks_other_writes().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6241-7.5-MUST-4
    #[tokio::test]
    async fn rfc6241_7_5_must_4() {
        let r = verify_lock_candidate_modified_denied().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6241-7.5-MUST-5
    #[tokio::test]
    async fn rfc6241_7_5_must_5() {
        let r = verify_lock_denied_if_already_held().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6241-7.6-MUST-1
    #[tokio::test]
    async fn rfc6241_7_6_must_1() {
        let r = verify_unlock_ok_and_not_held().await;
        assert!(!r.is_ok());
        assert!(!r.errors().is_empty());
    }

    // exigence: RFC6241-7.9-MUST-1
    #[tokio::test]
    async fn rfc6241_7_9_must_1() {
        let r = verify_kill_session_during_confirmed_commit().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6241-8.3.4.1-MUST-1
    #[tokio::test]
    async fn rfc6241_8_3_4_1_must_1() {
        let r = verify_commit_device_failure().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6241-8.3.4.1-MUST-2
    #[tokio::test]
    async fn rfc6241_8_3_4_1_must_2() {
        let r = verify_commit_succeeded().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6241-8.3.4.1-MUST-3
    #[tokio::test]
    async fn rfc6241_8_3_4_1_must_3() {
        let r = verify_commit_lock_other_session().await;
        assert!(!r.is_ok());
        assert!(!r.errors().is_empty());
    }

    // exigence: RFC6241-8.4.1-MUST-1
    #[tokio::test]
    async fn rfc6241_8_4_1_must_1() {
        let r = verify_confirmed_commit_return_after_timeout().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6241-8.4.1-MUST-2
    #[tokio::test]
    async fn rfc6241_8_4_1_must_2() {
        let r = verify_confirmed_commit_without_persist_same_session().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6241-8.4.1-MUST-3
    #[tokio::test]
    async fn rfc6241_8_4_1_must_3() {
        let r = verify_confirmed_commit_persist_id().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6241-8.4.1-MUST-4
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_8_4_1_must_4() {
        let r = verify_confirmed_commit_closed_session().await;
        assert!(r);
    }

    // exigence: RFC6241-8.4.1-MUST-5
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_8_4_1_must_5() {
        let r = verify_confirmed_commit_restart().await;
        assert!(r);
    }

    // exigence: RFC6241-8.4.4.1-MUST-1
    #[tokio::test]
    async fn rfc6241_8_4_4_1_must_1() {
        let r = verify_cancel_commit_without_persist_id().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6241-8.4.4.1-MUST-2
    #[tokio::test]
    async fn rfc6241_8_4_4_1_must_2() {
        let r = verify_cancel_commit_persist_id_false().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6241-8.9.1-MUST-1
    #[tokio::test]
    async fn rfc6241_8_9_1_must_1() {
        let r = verify_xpath_result_not_set().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6241-8.9.5.1-MUST-1
    #[tokio::test]
    async fn rfc6241_8_9_5_1_must_1() {
        let r = verify_xpath_without_select().await;
        assert!(!r.is_ok());
        assert!(!r.errors().is_empty());
    }

    // exigence: RFC6241-8.9.5.1-MUST-2
    #[tokio::test]
    async fn rfc6241_8_9_5_1_must_2() {
        let r = verify_xpath_filter_not_empty().await;
        assert!(!r.is_ok());
        assert!(!r.errors().is_empty());
    }

    // exigence: RFC6241-8.9.5.1-MUST-3, RFC6241-8.9.5.1-MUST-4
    #[tokio::test]
    async fn rfc6241_8_9_5_1_must_3() {
        let r = verify_xpath_ancestors_and_keys().await;
        assert_eq!(r.root.name, "rpc-reply");
    }

    // exigence: RFC6241-8.9.5.1-MUST-5, RFC6241-8.9.5.1-MUST-6
    #[tokio::test]
    async fn rfc6241_8_9_5_1_must_5() {
        let r = verify_xpath_ancestors_and_keys().await;
        assert_eq!(r.root.name, "rpc-reply");
    }
    // ================================================================== RFC 6241 : session, hello, messages

    const UNKNOWN_VALUE: &str = "urn:example:params:netconf:capability:inconnue:1.0";

    /// Les capacités du `hello` du serveur vues par un client SSH ordinaire.
    async fn capabilities_of_hello() -> Vec<String> {
        let ssh = SshBench::start().await;
        let a = ssh.connect("alice").await;
        let capabilities = a.capabilities_server().to_vec();
        ssh.stop().await;
        capabilities
    }

    fn has_capability(capabilities: &[String], path_prefix: &str) -> bool {
        capabilities.iter().any(|c| c.starts_with(path_prefix))
    }

    // exigence: RFC6241-1.2-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_1_2_must_1() {
        let ssh = SshBench::start().await;
        let mut a = ssh.connect("alice").await;
        let r = rpc_ssh(&mut a, "<get/>").await;
        assert!(r.errors().is_empty(), "{}", r.raw);
        assert_eq!(
            ssh.bench.context.sessions.count(),
            1,
            "une session ouverte"
        );
        ssh.stop().await;
    }

    // exigence: RFC6241-1.3-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_1_3_must_1() {
        let capabilities = capabilities_of_hello().await;
        let base = "urn:ietf:params:netconf:capability:";
        // `:confirmed-commit` dépend de `:candidate`, `:validate` de rien : tout ce dont dépend une
        // capacité annoncée est annoncé.
        assert!(has_capability(&capabilities, &format!("{base}confirmed-commit")));
        assert!(
            has_capability(&capabilities, &format!("{base}candidate")),
            "{capabilities:?}"
        );
        assert!(has_capability(&capabilities, &format!("{base}validate")));
        // `:startup` et `:url` ne sont pas annoncées (donc leurs dépendances non plus).
        assert!(!has_capability(&capabilities, &format!("{base}startup")));
        assert!(!has_capability(&capabilities, &format!("{base}url")));
    }

    // exigence: RFC6241-1.3-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_1_3_must_2() {
        let capabilities = capabilities_of_hello().await;
        assert!(!capabilities.is_empty());
        // Aucun nom de capacité en double, aucune capacité propre au projet hors de son espace de noms :
        // en J4 toutes sont celles de l'IETF.
        let uniques: BTreeSet<&String> = capabilities.iter().collect();
        assert_eq!(uniques.len(), capabilities.len(), "{capabilities:?}");
        for c in &capabilities {
            assert!(
                c.starts_with("urn:ietf:params:netconf:")
                    || c.starts_with("urn:ietf:params:xml:ns:yang:"),
                "{c} : capacité hors des espaces de l'IETF et du projet"
            );
        }
    }

    // exigence: RFC6241-2-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_2_must_1() {
        let ssh = SshBench::start().await;
        // Le transport sait que le serveur est le serveur : il envoie un `hello` de serveur (avec
        // `session-id`) avant tout message du client.
        let mut raw = Raw::netconf(ssh.port(), "alice", PASSWORD)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(raw.wait_marker(END_10, Duration::from_secs(10)).await);
        let received = raw.received();
        assert!(received.contains("<hello"), "{received}");
        assert!(received.contains("<session-id>"), "hello de serveur : {received}");
        ssh.stop().await;
    }

    /// Trois `<rpc>` dans la même écriture : effets et réponses dans l'ordre.
    async fn verify_three_rpcs_in_order() -> bool {
        let ssh = SshBench::start().await;
        let mut raw = ssh.dialog("alice", &[BASE_10]).await;
        let mut batch = Vec::new();
        for (id, name) in [("1", "a"), ("2", "b"), ("3", "c")] {
            batch.extend_from_slice(
                rpc_raw(id, &edit_top("running", "", &format!("<nom>{name}</nom>"))).as_bytes(),
            );
            batch.extend_from_slice(END_10);
        }
        assert!(raw.send(&batch).await);
        assert!(wait_marks(&mut raw, 4, Duration::from_secs(10)).await);
        let received = raw.received();
        let positions: Vec<usize> = ["1", "2", "3"]
            .iter()
            .map(|id| {
                received.find(&format!("message-id=\"{id}\""))
                    .unwrap_or_else(|| panic!("réponse {id} : {received}"))
            })
            .collect();
        assert!(
            positions[0] < positions[1] && positions[1] < positions[2],
            "{received}"
        );
        assert_eq!(received.matches("<ok/>").count(), 3, "{received}");
        // Traitées en série : la dernière écriture l'emporte.
        assert_eq!(
            ssh.bench.core.value_running("/ex:top/nom").as_deref(),
            Some("c")
        );
        let outcome = ssh.bench.core.value_running("/ex:top/nom").as_deref() == Some("c");
        ssh.stop().await;
        outcome
    }

    // exigence: RFC6241-2.1-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_2_1_must_1() {
        let r = verify_three_rpcs_in_order().await;
        assert!(r);
    }

    // exigence: RFC6241-4.5-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_4_5_must_1() {
        let r = verify_three_rpcs_in_order().await;
        assert!(r);
    }

    // exigence: RFC6241-4.5-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_4_5_must_2() {
        let r = verify_three_rpcs_in_order().await;
        assert!(r);
    }

    // exigence: RFC6241-2.2-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_2_2_must_1() {
        let bench = SshBench::start().await;
        let exchange_weak = russh::Preferred {
            kex: std::borrow::Cow::Owned(vec![
                russh::kex::DH_G1_SHA1,
                russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
            ]),
            ..russh::Preferred::default()
        };
        let cbc_encryption = russh::Preferred {
            cipher: std::borrow::Cow::Owned(vec![russh::cipher::AES_128_CBC]),
            ..russh::Preferred::default()
        };
        let ctr_encryption = russh::Preferred {
            cipher: std::borrow::Cow::Owned(vec![russh::cipher::AES_256_CTR]),
            ..russh::Preferred::default()
        };
        for (name, prefs) in [
            ("diffie-hellman-group1-sha1", exchange_weak),
            ("aes128-cbc", cbc_encryption),
            ("aes256-ctr", ctr_encryption),
        ] {
            let outcome = open_ssh_with(bench.port(), "alice", PASSWORD, prefs).await;
            assert!(outcome.is_err(), "{name} doit être refusé");
        }
        // Témoin : les algorithmes par défaut (chiffrés, authentifiés) passent.
        assert!(open_ssh(bench.port(), "alice", PASSWORD).await.is_ok());
        // La liste du serveur ne contient que des chiffrements authentifiés (AEAD).
        for c in SshAlgorithms::by_default().encryption() {
            assert!(
                c.contains("gcm") || c.contains("poly1305"),
                "{c} n'est pas authentifié"
            );
        }
        bench.stop().await;
    }

    // exigence: RFC6241-2.2-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_2_2_must_2() {
        let bench = SshBench::start().await;
        for bogus in ["faux-1", "faux-2", ""] {
            let outcome = open_ssh(bench.port(), "alice", bogus).await;
            assert!(outcome.is_err(), "connexion non authentifiée refusée");
        }
        assert_eq!(bench.bench.context.sessions.count(), 0);
        assert!(open_ssh(bench.port(), "alice", PASSWORD).await.is_ok());
        bench.stop().await;
    }

    // exigence: RFC6241-2.2-MUST-3
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_2_2_must_3() {
        let ssh = SshBench::start().await;
        let mut a = ssh.connect("alice").await;
        let mut b = ssh.connect("bob").await;
        // L'identité de chaque session est celle de la connexion SSH.
        let r = rpc_ssh(&mut a, &get_monitoring("<sessions/>")).await;
        let names: BTreeSet<String> = data_of(&r)
            .descendants("session")
            .iter()
            .filter_map(|s| s.text_of("username"))
            .collect();
        assert_eq!(
            names,
            ["alice".to_owned(), "bob".to_owned()].into_iter().collect(),
            "{}",
            r.raw
        );
        let _ = rpc_ssh(&mut b, "<get/>").await;
        ssh.stop().await;
    }

    /// Une écriture faite dans une session SSH est signée du nom SSH de la session.
    async fn authors_commits(ssh: &SshBench) -> Vec<String> {
        let identity = Identity::new_value(
            "controle",
            Method::Password,
            test_address(),
            Listener::Netconf,
        );
        ssh.bench
            .core
            .history_log(&identity, 10)
            .await
            .unwrap_or_else(|e| panic!("historique : {e:?}"))
            .into_iter()
            .rev()
            .map(|c| c.author)
            .collect()
    }

    // exigence: RFC6241-2.2-MUST-4
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_2_2_must_4() {
        let ssh = SshBench::start().await;
        let mut a = ssh.connect("alice").await;
        let r = rpc_ssh(&mut a, &edit_top("running", "", "<nom>par-alice</nom>")).await;
        assert!(r.is_ok(), "{}", r.raw);
        // Le nom d'utilisateur SSH est celui que reçoivent les couches NETCONF et le cœur.
        // Le premier commit est celui de la configuration initiale du banc (`system`).
        assert_eq!(
            authors_commits(&ssh).await,
            vec!["systeme".to_owned(), "alice".to_owned()]
        );
        ssh.stop().await;
    }

    // exigence: RFC6241-2.2-MUST-5
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_2_2_must_5() {
        let ssh = SshBench::start().await;
        let mut a = ssh.connect("alice").await;
        let mut b = ssh.connect("bob").await;
        // Dans chaque session l'identité reste celle de l'ouverture, entre des écritures qui se mêlent.
        for (n, (session, name)) in [(0, "a1"), (1, "b1"), (0, "a2"), (1, "b2")]
            .into_iter()
            .enumerate()
        {
            let content = edit_top("running", "", &format!("<nom>{name}</nom>"));
            let r = if session == 0 {
                rpc_ssh(&mut a, &content).await
            } else {
                rpc_ssh(&mut b, &content).await
            };
            assert!(r.is_ok(), "écriture {n} : {}", r.raw);
        }
        assert_eq!(
            authors_commits(&ssh).await,
            // Le premier commit est celui de la configuration initiale du banc (`system`).
            vec!["systeme", "alice", "bob", "alice", "bob"]
        );
        ssh.stop().await;
    }

    // exigence: RFC6241-2.3-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_2_3_must_1() {
        let ssh = SshBench::start().await;
        let mut raw = ssh.dialog("alice", &[BASE_10, BASE_11]).await;
        let response = exchange_11_after_hello(&mut raw, "1", "<get/>").await;
        assert!(response.contains("<data"), "{response}");
        ssh.stop().await;
    }

    /// Décode le premier message en morceaux (RFC 6242 §4.2) du flux reçu après `since`.
    fn read_message_11(bytes: &[u8]) -> Option<String> {
        let text = String::from_utf8_lossy(bytes).into_owned();
        let mut remains = text.as_str();
        let mut message = String::new();
        loop {
            remains = remains.strip_prefix("\n#")?;
            if let Some(end) = remains.strip_prefix("#\n") {
                let _ = end;
                return Some(message);
            }
            let (size, sequence) = remains.split_once('\n')?;
            let size: usize = size.parse().ok()?;
            if sequence.len() < size {
                return None;
            }
            message.push_str(&sequence[..size]);
            remains = &sequence[size..];
        }
    }

    /// Envoie un `<rpc>` en morceaux (les deux côtés annoncent 1.1) et rend le texte de la réponse.
    async fn exchange_11_after_hello(raw: &mut Raw, id: &str, content: &str) -> String {
        let brand = raw.everything.len();
        assert!(raw.send(&apply_frame_11(&rpc_raw(id, content))).await);
        let limit = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(m) = read_message_11(&raw.everything[brand..]) {
                return m;
            }
            let remains = limit.saturating_duration_since(std::time::Instant::now());
            assert!(
                !raw.end && !remains.is_zero(),
                "réponse en morceaux attendue : {}",
                String::from_utf8_lossy(&raw.everything[brand..])
            );
            raw.pump(remains).await;
        }
    }

    /// Message traité directement par `process_rpc` (hors du transport).
    async fn process_raw(bench: &Bench, bytes: &[u8]) -> (String, bool) {
        let session = bench.session(101, "alice");
        let r = bench.ops.process_rpc(bytes, &session).await;
        (
            String::from_utf8_lossy(&r.xml).into_owned(),
            r.close_session,
        )
    }

    // exigence: RFC6241-3-MUST-1
    #[tokio::test]
    async fn rfc6241_3_must_1() {
        let bench = Bench::new();
        let malformed_forms: [&[u8]; 3] = [
            b"<rpc xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"1\"><get></rpc>",
            b"<rpc xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"2\"><get/>\xff\xfe</rpc>",
            b"pas du xml du tout",
        ];
        for bytes in malformed_forms {
            let (xml, closed) = process_raw(&bench, bytes).await;
            // Un message mal formé ou non UTF-8 : `malformed-message`, ou rien si aucune réponse n'est
            // possible, et alors la session est fermée.
            assert!(
                xml.contains("malformed-message") || (xml.is_empty() && closed),
                "{} : {xml}",
                String::from_utf8_lossy(bytes)
            );
            assert!(!xml.contains("<ok/>"), "{xml}");
        }
        // Un message bien formé, lui, est traité.
        let a = bench.session(101, "alice");
        let r = bench.rpc(&a, "<get/>").await;
        assert!(r.errors().is_empty(), "{}", r.raw);
    }

    // exigence: RFC6241-3-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_3_must_2() {
        let ssh = SshBench::start().await;
        let mut raw = ssh.dialog("alice", &[BASE_10]).await;
        // Aucun `message-id` ne peut être lu : aucune réponse n'est possible, la session se ferme.
        let mut message = b"<<< pas du xml".to_vec();
        message.extend_from_slice(END_10);
        assert!(raw.send(&message).await);
        let closed = raw.wait_end(Duration::from_secs(8)).await;
        let received = raw.received();
        assert!(
            closed || received.contains("rpc-error"),
            "session fermée ou erreur renvoyée : {received}"
        );
        assert!(!received.contains("<ok/>"), "{received}");
        ssh.stop().await;
    }

    // exigence: RFC6241-3.1-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_3_1_must_1() {
        let capabilities = capabilities_of_hello().await;
        assert!(!capabilities.is_empty());
        for c in &capabilities {
            assert!(
                c.starts_with("urn:") && !c.contains(char::is_whitespace),
                "{c:?} n'est pas un URI"
            );
        }
    }

    // exigence: RFC6241-3.2-MUST-1
    #[tokio::test]
    async fn rfc6241_3_2_must_1() {
        let bench = Bench::new();
        let message = format!(
            "<!DOCTYPE rpc [<!ENTITY x \"pirate\">]><rpc xmlns=\"{NS_BASE}\" message-id=\"1\">{}</rpc>",
            edit_top("running", "", "<nom>&x;</nom>")
        );
        let (xml, closed) = process_raw(&bench, message.as_bytes()).await;
        assert!(
            xml.contains("rpc-error") || (xml.is_empty() && closed),
            "DOCTYPE refusé : {xml}"
        );
        assert!(!xml.contains("<ok/>"), "{xml}");
        assert_eq!(
            bench.core.value_running("/ex:top/nom").as_deref(),
            Some("coeur")
        );
        assert!(bench.core.applied_list().is_empty());
    }

    async fn verify_rendered_attributes() -> Rep {
        let bench = Bench::new();
        let session = bench.session(101, "alice");
        let message = format!(
            "<rpc xmlns=\"{NS_BASE}\" message-id=\"7\" xmlns:x=\"urn:autre\" x:attr=\"v\"><get/></rpc>"
        );
        let r = bench.ops.process_rpc(message.as_bytes(), &session).await;
        let xml = String::from_utf8_lossy(&r.xml).into_owned();
        let rep = Rep::from_text(&xml);
        assert_eq!(rep.root.name, "rpc-reply", "{xml}");
        assert_eq!(rep.root.attribute("", "message-id"), Some("7"), "{xml}");
        assert_eq!(rep.root.attribute("urn:autre", "attr"), Some("v"), "{xml}");
        // Même chose pour une réponse d'erreur.
        let message = format!(
            "<rpc xmlns=\"{NS_BASE}\" message-id=\"8\" xmlns:x=\"urn:autre\" x:attr=\"w\"><operation-inconnue/></rpc>"
        );
        let r = bench.ops.process_rpc(message.as_bytes(), &session).await;
        let xml = String::from_utf8_lossy(&r.xml).into_owned();
        let rep = Rep::from_text(&xml);
        assert_eq!(rep.root.attribute("", "message-id"), Some("8"), "{xml}");
        assert_eq!(rep.root.attribute("urn:autre", "attr"), Some("w"), "{xml}");
        assert!(!rep.errors().is_empty(), "{xml}");
        rep
    }

    // exigence: RFC6241-4.1-MUST-2
    #[tokio::test]
    async fn rfc6241_4_1_must_2() {
        let r = verify_rendered_attributes().await;
        assert_eq!(r.root.attribute("", "message-id"), Some("8"));
        assert!(!r.errors().is_empty());
    }

    // exigence: RFC6241-4.2-MUST-1
    #[tokio::test]
    async fn rfc6241_4_2_must_1() {
        let r = verify_rendered_attributes().await;
        assert_eq!(r.root.attribute("", "message-id"), Some("8"));
        assert!(!r.errors().is_empty());
    }

    // exigence: RFC6241-7.5-MUST-3
    #[tokio::test]
    async fn rfc6241_7_5_must_3() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        wait_ok(&bench.rpc(&a, &lock("running")).await);
        // RESTCONF (autre porte, sans la session de A) : écriture refusée, `409`.
        let r = bench
            .send(put("/restconf/data/ex:top/nom", r#"{"ex:nom":"pirate"}"#))
            .await;
        assert_eq!(r.status, 409, "{}", text(&r));
        assert!(
            ["in-use", "lock-denied"].contains(&label(&r).as_str()),
            "{}",
            text(&r)
        );
        assert_eq!(
            bench.core.value_running("/ex:top/nom").as_deref(),
            Some("coeur")
        );
        // Une écriture par une autre session du cœur (CLI) est refusée de même.
        let cli = Identity::new_value("carole", Method::Password, test_address(), Listener::Cli)
            .with_session(77);
        let denial = bench.core.prepare_plan(&cli, Vec::new()).await;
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
        // Le détenteur écrit normalement.
        wait_ok(
            &bench
                .rpc(&a, &edit_top("running", "", "<nom>alice</nom>"))
                .await,
        );
    }

    // Test de panne (BRIEF-TEST-6) : une session qui coupe brutalement ne laisse ni verrou ni état mélangé.
    // exigence: RFC6241-7.5-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn lock_abrupt_outage_never_mixed_state() {
        let ssh = SshBench::start().await;
        let mut a = ssh.connect("alice").await;
        wait_ok(&rpc_ssh(&mut a, &lock("running")).await);
        let mut b = ssh.connect("bob").await;
        let r = rpc_ssh(&mut b, &edit_top("running", "", "<nom>bob</nom>")).await;
        wait_error(&r, &["in-use", "lock-denied"]);
        // A coupe sans `close-session`.
        drop(a);
        assert!(
            wait(Duration::from_secs(10), || ssh
                .bench
                .core
                .lock(Datastore::Running)
                .is_none())
            .await,
            "verrou libéré à la coupure"
        );
        // Rien n'a été écrit entre-temps ; B peut écrire maintenant, et son écriture est entière.
        assert_eq!(
            ssh.bench.core.value_running("/ex:top/nom").as_deref(),
            Some("coeur")
        );
        wait_ok(&rpc_ssh(&mut b, &edit_top("running", "", "<nom>bob</nom>")).await);
        assert_eq!(
            ssh.bench.core.value_running("/ex:top/nom").as_deref(),
            Some("bob")
        );
        ssh.stop().await;
    }

    // Test de panne (BRIEF-TEST-6) : deux sessions écrivent en même temps pendant un verrou.
    // exigence: RFC6241-7.5-MUST-2
    #[tokio::test]
    async fn lock_concurrent_writes_never_mixed_state() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let b = bench.session(102, "bob");
        let c = bench.session(103, "carole");
        wait_ok(&bench.rpc(&a, &lock("running")).await);
        let writing_b = edit_top("running", "", "<nom>bob</nom><niveau>7</niveau>");
        let writing_c = edit_top("running", "", "<nom>carole</nom><niveau>9</niveau>");
        let (rb, rc) = tokio::join!(bench.rpc(&b, &writing_b), bench.rpc(&c, &writing_c));
        wait_error(&rb, &["in-use", "lock-denied"]);
        wait_error(&rc, &["in-use", "lock-denied"]);
        assert_eq!(
            bench.core.value_running("/ex:top/nom").as_deref(),
            Some("coeur")
        );
        assert_eq!(bench.core.value_running("/ex:top/niveau"), None);
        assert!(bench.core.applied_list().is_empty());
        // A, qui tient le verrou, écrit : état entier, jamais un mélange.
        wait_ok(
            &bench
                .rpc(
                    &a,
                    &edit_top("running", "", "<nom>alice</nom><niveau>3</niveau>"),
                )
                .await,
        );
        assert_eq!(
            bench.core.value_running("/ex:top/nom").as_deref(),
            Some("alice")
        );
        assert_eq!(
            bench.core.value_running("/ex:top/niveau").as_deref(),
            Some("3")
        );
    }

    // exigence: RFC6241-8-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_8_must_1() {
        let ssh = SshBench::start().await;
        // Une capacité inconnue dans le `hello` du client est ignorée : la session est normale.
        let mut raw = ssh.dialog("alice", &[BASE_10, UNKNOWN_VALUE]).await;
        let response = exchange_10(&mut raw, "1", "<get/>").await;
        assert!(response.contains("<data"), "{response}");
        assert!(!response.contains("rpc-error"), "{response}");
        ssh.stop().await;
    }

    // exigence: RFC6241-8-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_8_must_2() {
        let capabilities = capabilities_of_hello().await;
        // Aucune forme courte (`candidate`, `:candidate`) : des URI complets seulement.
        for c in &capabilities {
            assert!(c.starts_with("urn:ietf:params:"), "forme courte : {c}");
        }
        assert!(
            capabilities
                .iter()
                .any(|c| c.ends_with("capability:candidate:1.0"))
        );
    }

    // exigence: RFC6241-8.1-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_8_1_must_1() {
        let ssh = SshBench::start().await;
        // Le serveur envoie son hello ; un `rpc` avant le hello du client n'est pas traité.
        let mut raw = Raw::netconf(ssh.port(), "alice", PASSWORD)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(raw.wait_marker(END_10, Duration::from_secs(10)).await);
        assert!(raw.received().contains("<hello"));
        let mut rpc = rpc_raw("1", "<get/>").into_bytes();
        rpc.extend_from_slice(END_10);
        raw.send(&rpc).await;
        assert!(
            raw.wait_end(Duration::from_secs(8)).await,
            "session terminée"
        );
        assert!(!raw.received().contains("<data"), "{}", raw.received());
        ssh.stop().await;
    }

    // exigence: RFC6241-8.1-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_8_1_must_2() {
        let capabilities = capabilities_of_hello().await;
        assert!(capabilities.iter().any(|c| c == BASE_11), "{capabilities:?}");
        assert!(capabilities.iter().any(|c| c == BASE_10), "{capabilities:?}");
    }

    // exigence: RFC6241-8.1-MUST-3, RFC6241-8.1-MUST-4
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_8_1_must_3() {
        let ssh = SshBench::start().await;
        // Aucune version de base commune : la session est terminée, aucune requête n'est traitée.
        for capabilities in [
            vec!["urn:ietf:params:netconf:base:1.2"],
            vec!["urn:ietf:params:netconf:capability:candidate:1.0"],
        ] {
            let mut raw = ssh.dialog("alice", &capabilities).await;
            let mut rpc = rpc_raw("1", "<get/>").into_bytes();
            rpc.extend_from_slice(END_10);
            raw.send(&rpc).await;
            assert!(
                raw.wait_end(Duration::from_secs(8)).await,
                "{capabilities:?} : session terminée"
            );
            assert!(!raw.received().contains("<data"), "{}", raw.received());
        }
        // Témoin : une version commune suffit.
        let mut raw = ssh.dialog("alice", &[BASE_10]).await;
        let response = exchange_10(&mut raw, "1", "<get/>").await;
        assert!(response.contains("<data"), "{response}");
        ssh.stop().await;
    }

    // exigence: RFC6241-8.1-MUST-5
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_8_1_must_5() {
        let ssh = SshBench::start().await;
        // Les deux côtés annoncent 1.0 et 1.1 : la version la plus haute (morceaux) est utilisée.
        let mut raw = ssh.dialog("alice", &[BASE_10, BASE_11]).await;
        let brand = raw.everything.len();
        assert!(raw.send(&apply_frame_11(&rpc_raw("1", "<get/>"))).await);
        let limit = std::time::Instant::now() + Duration::from_secs(10);
        while raw.everything.len() == brand && !raw.end && std::time::Instant::now() < limit {
            raw.pump(Duration::from_secs(1)).await;
        }
        let response = &raw.everything[brand..];
        assert!(
            response.starts_with(b"\n#"),
            "{}",
            String::from_utf8_lossy(response)
        );
        assert!(!response.ends_with(END_10));
        // Avec 1.0 seulement : mode 1.0.
        let mut old = ssh.dialog("bob", &[BASE_10]).await;
        let response = exchange_10(&mut old, "1", "<get/>").await;
        assert!(response.contains("<data"), "{response}");
        ssh.stop().await;
    }

    // exigence: RFC6241-8.1-MUST-6
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_8_1_must_6() {
        let ssh = SshBench::start().await;
        let mut ids = Vec::new();
        for name in ["alice", "bob"] {
            let raw = ssh.dialog(name, &[BASE_10]).await;
            let received = raw.received();
            let id: u32 = received
                .split("<session-id>")
                .nth(1)
                .and_then(|s| s.split("</session-id>").next())
                .and_then(|s| s.trim().parse().ok())
                .unwrap_or_else(|| panic!("session-id dans le hello : {received}"));
            assert!(id > 0);
            ids.push(id);
        }
        assert_ne!(ids[0], ids[1], "un identifiant par session");
        ssh.stop().await;
    }

    // exigence: RFC6241-8.1-MUST-8
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_8_1_must_8() {
        let ssh = SshBench::start().await;
        let mut raw = Raw::netconf(ssh.port(), "alice", PASSWORD)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(raw.wait_marker(END_10, Duration::from_secs(10)).await);
        // Un `hello` de client qui porte un `session-id` : la session est terminée.
        let mut hello = format!(
            "<hello xmlns=\"{NS_BASE}\"><capabilities><capability>{BASE_10}</capability></capabilities><session-id>4</session-id></hello>"
        )
        .into_bytes();
        hello.extend_from_slice(END_10);
        raw.send(&hello).await;
        assert!(
            raw.wait_end(Duration::from_secs(8)).await,
            "session terminée"
        );
        ssh.stop().await;
    }

    // exigence: RFC6241-8.1-MUST-10
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_8_1_must_10() {
        let ssh = SshBench::start().await;
        // Le serveur n'attend pas le `hello` du client pour envoyer le sien.
        let start = std::time::Instant::now();
        let mut raw = Raw::netconf(ssh.port(), "alice", PASSWORD)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(raw.wait_marker(END_10, Duration::from_secs(5)).await);
        assert!(start.elapsed() < Duration::from_secs(5));
        assert!(raw.received().contains("<hello"));
        ssh.stop().await;
    }

    // exigence: RFC6241-9-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_9_must_1() {
        let ssh = SshBench::start().await;
        // Authentification disponible : pas de session sans elle...
        assert!(open_ssh(ssh.port(), "alice", "faux").await.is_err());
        // ... et confidentialité : SSH, avec des chiffrements authentifiés seulement.
        for c in SshAlgorithms::by_default().encryption() {
            assert!(c.contains("gcm") || c.contains("poly1305"), "{c}");
        }
        let raw = ssh.dialog("alice", &[BASE_10, BASE_11]).await;
        assert!(raw.received().contains("<hello"));
        ssh.stop().await;
    }

    // exigence: RFC6241-A-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_a_must_1() {
        let ssh = SshBench::start().await;
        // Un client `base:1.0` qui envoie un XML faux ne reçoit jamais `malformed-message`.
        let mut raw = ssh.dialog("alice", &[BASE_10]).await;
        let mut message =
            format!("<rpc xmlns=\"{NS_BASE}\" message-id=\"9\"><get></rpc>").into_bytes();
        message.extend_from_slice(END_10);
        raw.send(&message).await;
        let _ = raw.wait_end(Duration::from_secs(4)).await;
        let received = raw.received();
        assert!(!received.contains("malformed-message"), "{received}");
        assert!(!received.contains("<ok/>"), "{received}");
        // Le serveur a répondu autrement ou fermé la session : pas de silence sur une session ouverte.
        assert!(raw.end || received.contains("rpc-error"), "{received}");
        ssh.stop().await;
    }

    // exigence: RFC6241-1.2-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn inventory_rfc6241() {
        let ssh = SshBench::start().await;
        let mut a = ssh.connect("alice").await;
        let r = rpc_ssh(&mut a, "<get/>").await;
        assert!(r.errors().is_empty(), "{}", r.raw);
        ssh.stop().await;
        require_inventory("6241");
    }
}
