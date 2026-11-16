//! Tests d'acceptation verrouillés (WP416T) : serveur NETCONF de `nos-north`, J4 : opérations, filtres,
//! datastores, verrous, `candidate`, commit confirmé, `with-defaults`, surveillance (RFC 6022).
//!
//! Écrits contre le CONTRAT WP402 (§2 façade `Core`, §4 serveur NETCONF) et la spec WP416T, sans lire
//! d'implémentation. La plupart des cas appellent `OperationsNetconf::process_rpc` avec une `<rpc>` XML et
//! lisent la réponse XML ; les cas qui dépendent de la fermeture d'une session (verrous, `kill-session`,
//! commit confirmé) passent par le serveur SSH (`start_ssh_server`) et le client de `nos-testkit`.
//!
//! # Banc
//!
//! - Le cœur des tests (`TestCore`) implémente `Core` en mémoire : `running` et `candidate` (arbre du
//!   serveur et copie de deux équipements `sim1` et `sim2`), données d'état, verrous, commit confirmé avec
//!   une **horloge simulée** (`advance`), refus d'un équipement (`refuse_device`). La validation est
//!   celle de `nos-data` (`must`, plages) et le plan celui de `nos_txn::plan::compute_plan`.
//! - Les équipements sont des copies en mémoire dans le cœur de test : la porte NETCONF ne parle jamais à
//!   un équipement (c'est le cœur qui le fait), donc le simulateur de `nos-testkit` n'apporterait rien ici ;
//!   le cœur de test enregistre ce que `apply_plan` reçoit (message, charge, empreinte).
//! - Un `Edition` est appliqué par le cœur avec l'opération par défaut `merge` (contrat de
//!   `ModificationTarget::Edition`) : `default-operation` `none` ou `replace` est donc à la charge de la
//!   porte (par `ModificationTarget::Wanted`).
//!
//! # Choix d'interprétation (détail dans `agentwork/reports/wp416t.md`)
//!
//! - W-08 : le contrat WP402 refuse `stop-on-error` et `continue-on-error` (`operation-not-supported`),
//!   la spec WP416T dit « toujours tout ou rien » : le test accepte les deux réponses, et exige dans tous
//!   les cas une erreur et aucun changement quand un des deux équipements refuse.
//! - L-02 et P-05 : le cœur de test refuse avec `in-use` (spec) ; le test accepte `in-use` ou `lock-denied`
//!   (le contrat écrit `lock-denied`).
//! - V-01 : la liste des capacités du contrat (12 entrées) n'a pas l'URI de module de
//!   `ietf-netconf-with-defaults` : le module est vérifié par `get` de `/netconf-state/schemas` et par
//!   `get-schema`.
//! - Y-05 : le retour arrière « au démarrage » est une affaire du cœur ; le test vérifie l'arrêt du serveur
//!   SSH (sessions fermées, commit sans `persist` annulé) et que le commit avec `persist` survit à l'arrêt.
//! - G-07 : une donnée YANG n'a pas d'attribut XML : un filtre qui exige un attribut ne retient rien.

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
    use nos_data::defaults::DefaultMode;
    use nos_data::errors::{DataError, ValidationError, ValidationKind, ValidationReport};
    use nos_data::merge::{DefaultOperation, Deletion, apply_edition};
    use nos_data::validation::{OptionsValidationComplete, Scope, validate_complete};
    use nos_north::errors::{NorthError, ErrorLabel, ErrorType};
    use nos_north::netconf_server::operations::{
        OperationsNetconf, parse_rpc, capabilities_announced, error_response,
    };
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
        ClientNetconf, ClientError, ConnectionParameters, HostKeyPolicy, Secret, SessionNetconf,
    };
    use nos_testkit::sim_netconf::VersionBase;
    use nos_txn::errors::TxnError;
    use nos_txn::plan::{ModificationTarget, PlanFingerprint, Plan, compute_plan};
    use nos_txn::tracked::IdTransaction;
    use nos_yang::context::{ContextBuilder, YangContext, FormatSource};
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

    // ------------------------------------------------------------------ modèles YANG d'exemple (écrits par le projet)

    /// Module du « serveur » : container, leaf à `default` et à plage, leaf-list `ordered-by user`, list,
    /// `must` avec `error-app-tag`, nœuds `config false`.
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
        error-message "b doit etre superieur ou egal a a";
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

    /// Mini-modèle `ncs` : les équipements sont montés sous `devices/device/config`.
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

    /// Schéma d'un équipement.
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
                .unwrap_or_else(|e| panic!("schéma du serveur : {e:?}"));
            let device = ContextBuilder::new()
                .add_module_text(DEVICE_YANG, FormatSource::Yang)
                .and_then(ContextBuilder::compile)
                .unwrap_or_else(|e| panic!("schéma de l'équipement : {e:?}"));
            Schemas {
                server: Arc::new(server),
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

    /// Valeurs des enfants nommés `name` sous `parent` (liste de feuilles), dans l'ordre de l'arbre.
    fn child_values(tree: &DataTree, parent: &str, name: &str) -> Vec<String> {
        tree.obtain(&cur_path(parent)).map_or_else(Vec::new, |p| {
            p.children()
                .into_iter()
                .filter(|e| e.name() == name)
                .filter_map(|e| e.value().map(|v| v.canonical_form()))
                .collect()
        })
    }

    /// Valeurs de la feuille clé `key` des entrées `list` sous `parent`, dans l'ordre.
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
    }

    struct TestCore {
        schema_server: Arc<YangContext>,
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

        // ---- ce que les tests inspectent ou provoquent, hors du trait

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

        fn simulate_transaction_in_progress(&self, in_progress: bool) {
            self.acquire_lock().transaction_in_progress = in_progress;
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
            Arc::clone(&self.schema_server)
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
            _entry: nos_data::codec_json::OperationTree,
        ) -> FutureCore<'_, Option<nos_data::codec_json::OperationTree>> {
            Box::pin(ready(usage("hors périmètre")))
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

        /// Une session ouverte dans le registre du contexte.
        fn session_registry(&self, name: &str) -> InfoSession {
            let identity =
                Identity::new_value(name, Method::Password, test_address(), Listener::Netconf);
            self.context
                .sessions
                .open(&identity, Timestamp(1_800_000_000_000))
                .unwrap_or_else(|e| panic!("ouverture de session : {e:?}"))
                .info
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

    // ------------------------------------------------------------------ le banc SSH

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
        std::fs::create_dir_all(&folder).unwrap_or_else(|e| panic!("dossier de clé : {e}"));
        let pair = Ed25519Keypair::from_seed(&[7_u8; 32]);
        let key = PrivateKey::new(KeypairData::Ed25519(pair), "wp416t")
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

    async fn rpc_ssh_result(s: &mut SessionNetconf, content: &str) -> Result<Rep, ClientError> {
        s.rpc(content).await.map(|r| Rep::from_text(&r.raw))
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

    fn with_defaults(mode: &str) -> String {
        format!("<with-defaults xmlns=\"{NS_WD_MODULE}\">{mode}</with-defaults>")
    }

    fn get_monitoring(sub_tree: &str) -> String {
        format!(
            "<get><filter type=\"subtree\"><netconf-state xmlns=\"{NS_MONITORING}\">{sub_tree}</netconf-state></filter></get>"
        )
    }

    // ================================================================== E : erreurs (§4.3)

    // exigence: RFC6241-4.3-MUST-1
    #[tokio::test]
    async fn rpc_error_complete() {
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
    }

    // exigence: RFC6241-4.3-MUST-3
    #[tokio::test]
    async fn error_app_tag_model_has_priority() {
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
    }

    // ================================================================== G : lecture et filtrage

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
            "ordre de la leaf-list : {}",
            r.raw
        );
        assert!(
            top.child("etat").is_none(),
            "pas de config false : {}",
            r.raw
        );
        assert!(
            data_of(&r).descendants("compteur").is_empty(),
            "{}",
            r.raw
        );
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
            .unwrap_or_else(|| panic!("l'état doit être rendu par get : {}", r.raw));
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
        // `candidate` est annoncé : la lecture réussit.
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
            "seul le nœud choisi : {}",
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
            "filtre vide : aucune donnée : {}",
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
        assert_eq!(top.space, NS_EXAMPLE, "le module qui définit top : {}", r.raw);
        assert_eq!(top.text_of("nom").as_deref(), Some("coeur"));
    }

    // exigence: RFC6241-6.2.2-MUST-1
    #[tokio::test]
    async fn filter_attribute_matching() {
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
    }

    // exigence: BRIEF-TEST-1
    #[tokio::test]
    async fn filter_content_matching() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        // Contenu = clé : seule l'entrée eth0, avec le frère demandé (mtu) et pas desc.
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

        // Contenu sur une feuille qui n'est pas la clé : les entrées eth0 et eth2.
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
    }

    // exigence: RFC6241-6.2.5-MUST-2
    #[tokio::test]
    async fn filter_content_spaces_only() {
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
        assert!(!r.is_ok(), "pas de <ok/> avec une erreur : {}", r.raw);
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
        assert!(!r.is_ok(), "pas de <ok/> avec une erreur : {}", r.raw);
        assert!(!r.errors().is_empty());
    }

    // exigence: RFC6241-8.9.1-MUST-1, RFC6241-8.9.5.1-MUST-3
    #[tokio::test]
    async fn xpath_result_not_set() {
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
    }

    // ------------------------------------------------------------------ filtres aléatoires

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
            prop_assert!(read_data.is_ok(), "réponse illisible : {}", response);
            let root = read_data.unwrap_or_default();
            prop_assert_eq!(root.name.as_str(), "rpc-reply");
            let a_data = root.child("data").is_some();
            let a_erreur = root.child("rpc-error").is_some();
            prop_assert!(a_data || a_erreur, "ni données ni erreur : {}", response);
        }
    }

    // ================================================================== W : édition (§7.2, §8.2, §8.5)

    // exigence: RFC6241-7.2-MUST-2, BRIEF-SIG-1
    #[tokio::test]
    async fn edit_config_merge_reached_device() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        // Équipement : la valeur change dans la copie, une seule transaction, le plan appliqué est celui
        // qui a été préparé (le cœur de test refuse un autre plan).
        let r = bench
            .rpc(&a, &edit_device("running", "", &[("sim1", 9000)]))
            .await;
        wait_ok(&r);
        assert_eq!(bench.core.mtu_device("sim1").as_deref(), Some("9000"));
        assert_eq!(bench.core.mtu_device("sim2").as_deref(), Some("1500"));
        let applied_list = bench.core.applied_list();
        assert_eq!(applied_list.len(), 1, "une transaction M4");
        assert_eq!(applied_list[0].devices, vec![device_id("sim1")]);
        assert!(
            !applied_list[0].load.is_empty(),
            "la charge reçue par l'équipement"
        );
        assert!(
            applied_list[0].message.starts_with("netconf edit-config"),
            "message du commit : {}",
            applied_list[0].message
        );
        let _ = (applied_list[0].fingerprint, applied_list[0].transaction);
        // Serveur : le merge change la valeur de running, sans toucher candidate.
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
            "candidate propre suit running dans le cœur de test"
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
        // Sur un nœud absent, `create` réussit (le témoin).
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
            bench.core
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
        // `delete` d'une entrée présente réussit : eth2 disparaît.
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
            "les entrées non envoyées disparaissent"
        );
        // Le reste de `top` n'est pas touché.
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
        // Nœud absent, sans attribut operation : rien n'est créé, data-missing.
        let r = bench
            .rpc(&a, &edit_top("running", none, "<niveau>7</niveau>"))
            .await;
        wait_error(&r, &["data-missing"]);
        assert!(bench.core.value_running("/ex:top/niveau").is_none());
        // Avec une opération explicite, l'édition passe (le témoin).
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
            "test-only n'écrit rien"
        );
        assert_eq!(bench.core.call_count("apply_plan"), 0);
        // Une édition invalide est refusée par le test.
        let r = bench.rpc(&a, &edit_top("running", test, "<b>0</b>")).await;
        wait_one_error(&r);
        assert_eq!(bench.core.value_running("/ex:top/b").as_deref(), Some("2"));
        // Sans test-only la même édition valide est écrite (le témoin).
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
        // Deux équipements touchés, `sim2` refuse : aucun ne change, quelle que soit l'option d'erreur
        // (le contrat WP402 refuse `stop-on-error` et `continue-on-error` ; la spec WP416T veut du tout
        // ou rien : dans les deux cas, une erreur et aucun changement).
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
                "sim1 inchangé (option « {option} ») : {}",
                r.raw
            );
            assert_eq!(bench.core.mtu_device("sim2").as_deref(), Some("1500"));
            assert!(bench.core.applied_list().is_empty(), "option « {option} »");
        }
        // Sans refus, les deux équipements changent ensemble dans une seule transaction (rollback-on-error
        // est accepté par le contrat).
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
            "une transaction pour les deux"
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
            "insert=first place l'entrée en tête"
        );
        // `last` la place en queue.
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
        // b doit être >= a (1) : b = 0 viole le `must`.
        let r = bench.rpc(&a, &edit_top("running", "", "<b>0</b>")).await;
        wait_error(&r, &["operation-failed", "invalid-value"]);
        // running reste valide et inchangé.
        assert_eq!(bench.core.value_running("/ex:top/b").as_deref(), Some("2"));
        assert!(validate_complete(&bench.core.running_server(), &options_validation()).is_ok());
        assert!(bench.core.applied_list().is_empty());
    }

    // ================================================================== K : copie et suppression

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
        // running est égal à candidate pour le reste de la configuration.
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
        // Rien n'est supprimé.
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

    // ================================================================== L : verrous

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
            .unwrap_or_else(|| panic!("error-info attendu : {}", r.raw));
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
    }

    // exigence: RFC6241-7.5-MUST-4
    #[tokio::test]
    async fn lock_candidate_modified_refused() {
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
    }

    // exigence: RFC6241-7.6-MUST-1
    #[tokio::test]
    async fn unlock_ok_and_not_held() {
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
    }

    // exigence: RFC6241-2.1-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn lock_released_at_end_of_session() {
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
        ssh.stop().await;
    }

    // exigence: RFC6241-7.5-MUST-1
    #[tokio::test]
    async fn lock_during_transaction_in_progress() {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        // Une écriture d'une autre porte est en cours : le lock est refusé, jamais posé au milieu.
        bench.core.simulate_transaction_in_progress(true);
        let r = bench.rpc(&a, &lock("running")).await;
        wait_error(&r, &["lock-denied"]);
        assert!(bench.core.lock(Datastore::Running).is_none());
        // La transaction finie, le lock passe.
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
        // La session B est fermée : son prochain échange échoue.
        let sequence = rpc_ssh_result(&mut b, "<get/>").await;
        assert!(sequence.is_err(), "la session tuée est fermée");
        // Ses verrous sont libérés et elle quitte le registre.
        let core = Arc::clone(&ssh.bench.core);
        assert!(
            wait(Duration::from_secs(5), || core
                .lock(Datastore::Running)
                .is_none())
            .await,
            "verrous de la session tuée libérés"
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
        // A reste utilisable.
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
        // Une session inconnue : invalid-value aussi.
        let r = bench
            .rpc(
                &a,
                "<kill-session><session-id>424242</session-id></kill-session>",
            )
            .await;
        wait_error(&r, &["invalid-value"]);
        // Rien n'est tué.
        assert!(bench.context.sessions.list_entries().iter().any(|s| s.id == a.id));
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
            "la config d'avant est restaurée"
        );
        assert!(!ssh.bench.core.confirmation_pending());
        ssh.stop().await;
    }

    // ================================================================== P : candidate et commit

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
        // running et les équipements sont inchangés.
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
        // candidate valide : <ok/>.
        wait_ok(
            &bench
                .rpc(&a, "<validate><source><candidate/></source></validate>")
                .await,
        );
        // candidate qui viole le `must` : rpc-error.
        wait_ok(&bench.rpc(&a, &edit_top("candidate", "", "<b>0</b>")).await);
        let r = bench
            .rpc(&a, "<validate><source><candidate/></source></validate>")
            .await;
        wait_one_error(&r);
        assert_eq!(r.app_tag().as_deref(), Some("b-trop-petit"), "{}", r.raw);
        // Corrigé, il redevient valide.
        wait_ok(&bench.rpc(&a, &edit_top("candidate", "", "<b>3</b>")).await);
        wait_ok(
            &bench
                .rpc(&a, "<validate><source><candidate/></source></validate>")
                .await,
        );
        // Rien n'a été écrit dans running.
        assert_eq!(bench.core.value_running("/ex:top/b").as_deref(), Some("2"));
        assert!(bench.core.applied_list().is_empty());
    }

    // ================================================================== Y : commit confirmé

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
    }

    // exigence: RFC6241-8.4.1-MUST-4
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn commit_confirmed_session_closed() {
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
        ssh.stop().await;
    }

    // exigence: RFC6241-8.4.1-MUST-5
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn commit_confirmed_restart() {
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
        // La valeur lue dans l'état du commit en attente, sans attendre.
        let state = bench
            .core
            .confirmation_state()
            .await
            .unwrap_or_else(|e| panic!("état de confirmation : {e:?}"))
            .unwrap_or_else(|| panic!("un commit confirmé est en attente"));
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
        // Un confirm-timeout explicite est transmis tel quel.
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
            .unwrap_or_else(|e| panic!("état de confirmation : {e:?}"))
            .unwrap_or_else(|| panic!("un commit confirmé est en attente"));
        assert_eq!(state.seconds_remaining, 45);
    }

    // ================================================================== V : with-defaults (RFC 6243)

    // exigence: RFC6243-4.1-MUST-1, RFC6243-4.1-MUST-2, RFC6243-4.3-MUST-1, RFC6243-4.3-MUST-2, RFC6243-5-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn defaults_capability_in_hello() {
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
    }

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

    // exigence: RFC6243-2-MUST-1, RFC6243-4.5.1-MUST-3
    #[tokio::test]
    async fn defaults_without_parameter_base_mode() {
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
    }

    // exigence: RFC6243-3.2-MUST-1, RFC6243-3.2-MUST-2
    #[tokio::test]
    async fn defaults_trim() {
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
    }

    // exigence: RFC6243-2.3-MUST-1, RFC6243-2.3.1-MUST-1, RFC6243-2.3.1-MUST-2, RFC6243-2.3.2-MUST-1, RFC6243-3.3-MUST-1, RFC6243-3.3-MUST-2, RFC6243-3.3-MUST-3
    #[tokio::test]
    async fn defaults_explicit() {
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
    }

    // exigence: RFC6243-3.4-MUST-1, RFC6243-3.4-MUST-2, RFC6243-4.1-MUST-3
    #[tokio::test]
    async fn defaults_report_all_tagged() {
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
        assert!(!r.is_ok(), "pas de <ok/> avec une erreur : {}", r.raw);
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
        assert!(!r.is_ok(), "pas de <ok/> avec une erreur : {}", r.raw);
        assert!(!r.errors().is_empty());
    }

    // exigence: RFC6243-2.3.3-MUST-2
    #[tokio::test]
    async fn defaults_explicit_create_set_by_server() {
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
        assert!(!r.is_ok(), "pas de <ok/> avec une erreur : {}", r.raw);
        assert!(!r.errors().is_empty());
    }

    // exigence: RFC6243-2.3.3-MUST-5, RFC6243-4.5.1-MUST-6, RFC6243-4.5.2-MUST-4
    #[tokio::test]
    async fn defaults_attribute_default_true() {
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
    }

    // exigence: RFC6243-2.3.3-MUST-6, RFC6243-2.3.3-MUST-7, RFC6243-2.3.3-MUST-8, RFC6243-4.5.1-MUST-7, RFC6243-4.5.1-MUST-8, RFC6243-4.5.1-MUST-9, RFC6243-4.5.2-MUST-5, RFC6243-4.5.2-MUST-6, RFC6243-4.5.2-MUST-7
    #[tokio::test]
    async fn defaults_attribute_default_value_equal_or_not() {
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
        assert!(!r.is_ok(), "pas de <ok/> avec une erreur : {}", r.raw);
        assert!(!r.errors().is_empty());
    }

    // exigence: RFC6243-4.5.2-MUST-8, RFC6243-4.5.2-MUST-9, RFC6243-4.5.2-MUST-10
    #[tokio::test]
    async fn defaults_attribute_default_operation_effective() {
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
        assert!(!r.is_ok(), "pas de <ok/> avec une erreur : {}", r.raw);
        assert!(!r.errors().is_empty());
    }

    // exigence: RFC6243-4.5.2-MUST-1, RFC6243-4.5.2-MUST-2, RFC6243-4.5.2-MUST-3
    #[tokio::test]
    async fn defaults_create_existing_and_write_default() {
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
    }

    // exigence: RFC6243-4.5.1-MUST-4, RFC6243-4.5.1-MUST-5
    #[tokio::test]
    async fn defaults_copy_config_ignores_parameter() {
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
    }

    // ================================================================== N : surveillance (RFC 6022)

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
        // Un module servi : le texte du module.
        let r = bench
            .rpc(&a, &get_schema("ex", Some("2025-01-10"), Some("yang")))
            .await;
        assert!(r.errors().is_empty(), "{}", r.raw);
        let data = data_of(&r);
        assert_eq!(data.space, NS_MONITORING, "{}", r.raw);
        assert_eq!(data.text, EXAMPLE_YANG, "le texte du module : {}", r.raw);
        // Sans version ni format : la révision courante, format yang.
        let r = bench.rpc(&a, &get_schema("ex", None, None)).await;
        assert_eq!(data_of(&r).text, EXAMPLE_YANG, "{}", r.raw);
        // Un module IETF servi.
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
        // Module inconnu, version inconnue, format non yang : invalid-value.
        for request in [
            get_schema("module-inconnu", None, Some("yang")),
            get_schema("ex", Some("1999-01-01"), Some("yang")),
            get_schema("ex", None, Some("xsd")),
        ] {
            let r = bench.rpc(&a, &request).await;
            wait_error(&r, &["invalid-value"]);
        }
        // Un module d'équipement (licence non validée) : refusé comme inconnu, son texte n'est jamais servi.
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
        // Toutes les capacités échangées à l'ouverture figurent dans la liste.
        for c in &hello {
            assert!(
                list.iter().any(|l| l == c),
                "{c} absente de la liste : {list:?}"
            );
        }
        assert!(
            list
                .iter()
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
        // Chaque module du schéma du serveur est rapporté avec sa révision.
        for m in bench.core.schema_server().modules() {
            let version = m.revision.clone().unwrap_or_default();
            assert!(
                schemas.contains(&(m.name.clone(), version.clone())),
                "{} {version} absent des schémas : {schemas:?}",
                m.name
            );
        }
        // Les modules IETF servis par le serveur lui-même, avec leur révision.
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
        // Aucune version n'est rapportée deux fois.
        let uniques: BTreeSet<&(String, String)> = schemas.iter().collect();
        assert_eq!(uniques.len(), schemas.len(), "{schemas:?}");
        // Chaque entrée dit son format et son espace de noms.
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
        assert_eq!(ids, expected_all, "toutes les sessions actives : {}", r.raw);
        // La session courante est dans la liste, avec son utilisateur.
        let current_entry = sessions
            .iter()
            .find(|s| s.text_of("session-id").as_deref() == Some(a.id.to_string().as_str()))
            .unwrap_or_else(|| panic!("session courante absente : {}", r.raw));
        assert_eq!(current_entry.text_of("username").as_deref(), Some("alice"));
        // Une session fermée quitte la liste.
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
