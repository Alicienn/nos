//! Tests d'acceptation verrouillés (WP412T) : RESTCONF, ressources de données (`GET`, `HEAD`,
//! `OPTIONS`, `POST`, `PUT`, `PATCH`, `DELETE`) de `nos-north`, J4.
//!
//! Écrits contre le CONTRAT WP402 (§3 RESTCONF, §8 erreurs, §10 choix) et la spec WP412T, sans lire
//! d'implémentation. Les requêtes vont **directement** à `data::process` (et à
//! `data::error_response`), sans routeur ni TLS : l'identité est fournie dans la requête.
//!
//! # Banc
//!
//! - Le cœur des tests (`TestCore`) implémente `Core` en mémoire : arbre `running` et arbre d'état
//!   (`config false`) du serveur, instantanés par commit (pour `read_config` à une version), historique,
//!   verrous, commit confirmé, deux équipements (`sim1` synchronisé, `sim2` jamais synchronisé).
//!   Le plan est celui de `nos_txn::plan::compute_plan` (le même calcul que M4) ; `apply_plan`
//!   écrit dans `running` (ou dans la copie de l'équipement) et enregistre un commit
//!   `<message> [transaction <id>]` dont l'auteur est l'identité. Pour `sim1`, `apply_plan` envoie
//!   en plus la charge du plan au simulateur de `nos-testkit` (D-104, `BRIEF-SIG-1`).
//! - `candidate` n'est jamais touché par une écriture RESTCONF : le cœur de test compte les appels
//!   (`calls`) et le test D-100 vérifie qu'aucun appel `candidate` n'a lieu.
//! - Le cœur de test ne se sert d'aucun codec JSON : seul l'implémenté sous test (WP412, WP414) lit et
//!   écrit les corps. Les tests lisent les réponses avec `serde_json` et inspectent les arbres du cœur
//!   par `DataTree::obtain`.
//!
//! # Choix d'interprétation (détail dans `agentwork/reports/wp412t.md`)
//!
//! - Le modèle `ncs` des tests est écrit par le projet (module `ncs`, `devices/device/config`) : les
//!   vrais modèles viennent d'un dossier extérieur et ne sont pas dans le dépôt.
//! - D-32 (deux instances dans un `POST`) exige `malformed-message`, comme la spec WP412T ; le codec
//!   JSON, lui, range ce cas sous `bad-element` : la porte doit convertir.
//! - D-105 (équipement jamais synchronisé) exige `409` avec `operation-failed`, comme la spec.
//! - D-101 et D-102 posent le verrou et le commit confirmé **directement dans le cœur de test**
//!   (contrat M4), pas par un serveur NETCONF qui n'existe pas encore.
//! - Les cas D-95 (horodatage d'une ressource) ne comparent à la date du datastore que quand la
//!   spec l'impose (descendant modifié, rien de changé) : un horodatage propre à la ressource ou celui
//!   du datastore sont tous deux permis pour une ressource intacte.

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::future::ready;
    use std::net::IpAddr;
    use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
    use std::time::Duration;

    use nos_connect::profile::EffectiveSettings;
    use nos_data::tree::{DataTree, IdDatastore};
    use nos_data::path::{DataPath, Predicate};
    use nos_data::defaults::DefaultMode;
    use nos_data::merge::{DefaultOperation, Deletion, apply_edition};
    use nos_north::errors::{NorthError, ErrorLabel, SituationHttp, ErrorType};
    use nos_north::restconf::data::{BodyFormat, RestconfResponse, RestconfRequest};
    use nos_north::restconf::data::{error_response, process};
    use nos_north::restconf::request::HttpMethod;
    use nos_north::tls::{
        AccessAction, Authenticator, NorthboundTarget, Core, ConfirmedNorthbound, ListenersContext, Datastore,
        NorthConfirmationState, FutureCore, Identity, ListenerLimits, Method, NorthboundModification,
        NorthCommitOptions, NorthPlan, Listener, NorthboundCommitResult, NorthboundLock, ReadVersion,
    };
    use nos_store::history_log::CommitSummary;
    use nos_store::engine::{ConfigStored, Timestamp, DeviceId, CommitNumber};
    use nos_testkit::client_netconf::{
        ClientNetconf, OptionsEdition, ConnectionParameters, HostKeyPolicy, Secret,
    };
    use nos_testkit::sim_netconf::{
        Authentication as AuthentificationSim, ConfigSimulator, LogMessage,
        SimulatorHandle, Direction, Simulator, VersionBase,
    };
    use nos_testkit::sim_store::{Datastore as DatastoreSim, LightSchema};
    use nos_txn::errors::TxnError;
    use nos_txn::plan::{PlanFingerprint, Plan, compute_plan};
    use nos_txn::tracked::IdTransaction;
    use nos_yang::context::{ContextBuilder, YangContext, FormatSource};
    use proptest::prelude::{Just, ProptestConfig, Strategy, prop_assert, prop_oneof, proptest};
    use serde_json::Value;

    // ------------------------------------------------------------------ modèles YANG d'exemple

    /// Module `example` : container, list à clé composée, list à clé simple, leaf-list `ordered-by user`,
    /// leaf à `default` et à plage, nœud `config false`, choix, RPC. Écrit par le projet.
    const EXAMPLE_YANG: &str = r#"module ex {
  yang-version 1.1;
  namespace "urn:nos:ex412";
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
    list item {
      key "k1 k2";
      leaf k1 { type string; }
      leaf k2 { type string; }
      leaf val { type string; }
    }
    list simple {
      key "id";
      leaf id { type string; }
      leaf valeur { type string; }
      leaf note { type string; }
    }
    container etat {
      config false;
      leaf compteur { type uint32; }
    }
    choice mode {
      case a { leaf mode-a { type string; } }
      case b { leaf mode-b { type string; } }
    }
  }
  container autre {
    leaf x { type string; }
  }
  rpc reset {
    input { leaf delai { type uint8; } }
    output { leaf etat { type string; } }
  }
}
"#;

    /// Module qui enrichit `example:top` par `augment` (feuille d'un autre module).
    const EXAMPLE_AUG_YANG: &str = r#"module ex-aug {
  yang-version 1.1;
  namespace "urn:nos:ex412-aug";
  prefix exa;
  import ex { prefix ex; }
  revision 2025-01-10;
  augment "/ex:top" {
    leaf bonus { type string; }
  }
}
"#;

    /// Mini-modèle `ncs` : équipements montés sous `devices/device/config` (point n° 1 de WP402).
    const NCS_YANG: &str = r#"module ncs {
  yang-version 1.1;
  namespace "urn:nos:ncs412";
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

    const LIGHT_SCHEMA_SIM: &str = "lists:\n  - path: /{urn:nos:ex412}top/{urn:nos:ex412}item\n    keys: [k1, k2]\n  - path: /{urn:nos:ex412}top/{urn:nos:ex412}simple\n    keys: [id]\n";

    const JSON: &str = "application/yang-data+json";
    const XML: &str = "application/yang-data+xml";

    const USER_SIM: &str = "admin";
    const PASSWORD_SIM: &str = "mdp-test-wp412t";

    /// Instant du premier commit : 2027-01-15 08:00:00 UTC (millisecondes) ; un commit par heure.
    const BASE_MS: u64 = 1_800_000_000_000;
    const STEP_MS: u64 = 3_600_000;

    struct Schemas {
        server: Arc<YangContext>,
        device: Arc<YangContext>,
    }

    fn schemas() -> &'static Schemas {
        static SCHEMAS: OnceLock<Schemas> = OnceLock::new();
        SCHEMAS.get_or_init(|| {
            let server = ContextBuilder::new()
                .add_module_text(EXAMPLE_YANG, FormatSource::Yang)
                .and_then(|c| c.add_module_text(EXAMPLE_AUG_YANG, FormatSource::Yang))
                .and_then(|c| c.add_module_text(NCS_YANG, FormatSource::Yang))
                .and_then(ContextBuilder::compile)
                .unwrap_or_else(|e| panic!("schéma du serveur : {e:?}"));
            let device_text = EXAMPLE_YANG.replace(
                "leaf nom { type string; }",
                "leaf nom { type string; }\n    leaf materiel { type string; }",
            );
            let device = ContextBuilder::new()
                .add_module_text(&device_text, FormatSource::Yang)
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

    fn exists(tree: &DataTree, path: &str) -> bool {
        tree.obtain(&cur_path(path)).is_some()
    }

    /// Contenu initial de `running` du serveur : cinq entrées `simple`, deux `item`, deux `tags`.
    fn populate_server(a: &mut DataTree) {
        set(a, "/ex:top/nom", "coeur");
        set(a, "/ex:top/item[k1='a'][k2='b']/val", "ab");
        set(a, "/ex:top/item[k1='b'][k2='a']/val", "ba");
        set(a, "/ex:top/simple[id='a']/valeur", "va");
        set(a, "/ex:top/simple[id='a']/note", "na");
        set(a, "/ex:top/simple[id='b']/valeur", "vb");
        set(a, "/ex:top/simple[id='a,b']/valeur", "virgule");
        set(a, "/ex:top/simple[id='a/b']/valeur", "barre");
        set(a, "/ex:top/simple[id='x%41']/valeur", "pct");
        create_node(a, "/ex:top/tags[.='rouge']");
        create_node(a, "/ex:top/tags[.='a/b']");
        set(a, "/ex:top/ex-aug:bonus", "valeur-bonus");
    }

    /// Nombre d'entrées `simple` de `populate_server`.
    const SIMPLE_ENTRIES: usize = 5;

    fn populate_state(a: &mut DataTree) {
        set(a, "/ex:top/etat/compteur", "1");
    }

    fn populate_device(a: &mut DataTree) {
        set(a, "/ex:top/nom", "sim1");
        set(a, "/ex:top/materiel", "routeur");
        set(a, "/ex:top/simple[id='a']/valeur", "copie-sim1");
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

    struct Snapshot {
        timestamp: u64,
        tree: DataTree,
    }

    struct TestDevice {
        schema: Arc<YangContext>,
        copy: Option<DataTree>,
        version: u64,
        port_sim: Option<u16>,
    }

    struct PlanPrepare {
        fingerprint: PlanFingerprint,
        target: Option<DeviceId>,
        desired: DataTree,
    }

    /// Un commit appliqué par la porte (ce que `apply_plan` a reçu).
    #[derive(Clone)]
    struct Applied {
        identity: Identity,
        message: String,
        transaction: IdTransaction,
        devices: Vec<DeviceId>,
        load: Vec<u8>,
        fingerprint: PlanFingerprint,
    }

    struct CoreState {
        running: DataTree,
        state: DataTree,
        /// Instantané après chaque commit ; l'indice `n - 1` est le commit `n`.
        snapshots: Vec<Snapshot>,
        history_log: Vec<CommitSummary>,
        locks: BTreeMap<&'static str, NorthboundLock>,
        confirmation: Option<NorthConfirmationState>,
        devices: BTreeMap<DeviceId, TestDevice>,
        last_plan: Option<PlanPrepare>,
        calls: Vec<String>,
        applied_list: Vec<Applied>,
    }

    struct TestCore {
        schema_server: Arc<YangContext>,
        state: Mutex<CoreState>,
    }

    fn record_commit(
        state: &mut CoreState,
        author: &str,
        message: String,
        devices: Vec<DeviceId>,
    ) -> CommitNumber {
        let number_value = state.history_log.len() as u64 + 1;
        let timestamp = BASE_MS + number_value * STEP_MS;
        state.snapshots.push(Snapshot {
            timestamp,
            tree: state.running.clone(),
        });
        state.history_log.push(CommitSummary {
            number_value: CommitNumber(number_value),
            author: author.to_owned(),
            timestamp: Timestamp(timestamp),
            message,
            devices,
        });
        CommitNumber(number_value)
    }

    /// Extrait du `path` de `tree` (ancêtres compris). Une liste ou liste de feuilles désignée sans
    /// clé rend l'extrait du parent si elle a au moins une entrée. `None` : le nœud n'existe pas.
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

    fn protocole(
        error_type: ErrorType,
        label: ErrorLabel,
        message: &str,
        info: Vec<(String, String)>,
    ) -> NorthError {
        NorthError::Protocol {
            error_type,
            label,
            path: None,
            message: message.to_owned(),
            app_tag: None,
            info,
        }
    }

    fn refuse_if_busy(state: &CoreState, identity: &Identity) -> Res<()> {
        if let Some(lock) = state.locks.get("running")
            && identity.session != Some(lock.session)
        {
            return Err(protocole(
                ErrorType::Protocol,
                ErrorLabel::LockDenied,
                "le datastore est verrouillé par une autre session",
                vec![("session-id".to_owned(), lock.session.to_string())],
            ));
        }
        if state.confirmation.is_some() {
            return Err(protocole(
                ErrorType::Application,
                ErrorLabel::InUse,
                "un commit confirmé est en attente de confirmation",
                Vec::new(),
            ));
        }
        Ok(())
    }

    async fn send_to_simulator(port: u16, load: &str) -> Res<()> {
        let parameters = ConnectionParameters {
            host: "127.0.0.1".to_owned(),
            port,
            user: USER_SIM.to_owned(),
            secret: Secret::Password(PASSWORD_SIM.to_owned()),
            host_key: HostKeyPolicy::AcceptEverything,
            timeout: Duration::from_secs(10),
            versions: vec![VersionBase::V1_0, VersionBase::V1_1],
        };
        let mut session = match ClientNetconf::connect(parameters).await {
            Ok(s) => s,
            Err(e) => return usage(&format!("connexion au simulateur : {e:?}")),
        };
        let response = session
            .edit_config(DatastoreSim::Running, load, OptionsEdition::default())
            .await;
        match response {
            Ok(r) if r.ok => {}
            Ok(r) => {
                return usage(&format!(
                    "edit-config refusé par le simulateur : {}",
                    r.raw
                ));
            }
            Err(e) => return usage(&format!("edit-config : {e:?}")),
        }
        let _ = session.close_session().await;
        Ok(())
    }

    impl TestCore {
        fn new() -> TestCore {
            let s = schemas();
            let mut running = DataTree::new(Arc::clone(&s.server));
            populate_server(&mut running);
            let mut data_state = DataTree::new(Arc::clone(&s.server));
            populate_state(&mut data_state);
            let mut copy = DataTree::new(Arc::clone(&s.device));
            populate_device(&mut copy);
            let mut devices = BTreeMap::new();
            devices.insert(
                device_id("sim1"),
                TestDevice {
                    schema: Arc::clone(&s.device),
                    copy: Some(copy),
                    version: 1,
                    port_sim: None,
                },
            );
            devices.insert(
                device_id("sim2"),
                TestDevice {
                    schema: Arc::clone(&s.device),
                    copy: None,
                    version: 0,
                    port_sim: None,
                },
            );
            let mut state = CoreState {
                running,
                state: data_state,
                snapshots: Vec::new(),
                history_log: Vec::new(),
                locks: BTreeMap::new(),
                confirmation: None,
                devices,
                last_plan: None,
                calls: Vec::new(),
                applied_list: Vec::new(),
            };
            record_commit(
                &mut state,
                "systeme",
                "configuration initiale".to_owned(),
                Vec::new(),
            );
            TestCore {
                schema_server: Arc::clone(&s.server),
                state: Mutex::new(state),
            }
        }

        fn acquire_lock(&self) -> MutexGuard<'_, CoreState> {
            self.state.lock().unwrap_or_else(|e| e.into_inner())
        }

        // ---- ce que les tests inspectent ou provoquent, hors du trait

        fn running(&self) -> DataTree {
            self.acquire_lock().running.clone()
        }

        fn copy_device(&self, name: &str) -> DataTree {
            let state = self.acquire_lock();
            state.devices
                .get(&device_id(name))
                .and_then(|e| e.copy.clone())
                .unwrap_or_else(|| panic!("équipement {name} sans copie"))
        }

        fn device_version(&self, name: &str) -> u64 {
            self.acquire_lock()
                .devices
                .get(&device_id(name))
                .map_or(0, |e| e.version)
        }

        fn commit_count(&self) -> usize {
            self.acquire_lock().history_log.len()
        }

        fn calls(&self) -> Vec<String> {
            self.acquire_lock().calls.clone()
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

        fn history_recent(&self, n: usize) -> Vec<CommitSummary> {
            let state = self.acquire_lock();
            state.history_log.iter().rev().take(n).cloned().collect()
        }

        /// Un autre client modifie la configuration : un commit de plus (auteur `other`).
        fn write_direct(&self, modify: impl FnOnce(&mut DataTree)) {
            let mut state = self.acquire_lock();
            modify(&mut state.running);
            record_commit(
                &mut state,
                "autre",
                "écriture directe".to_owned(),
                Vec::new(),
            );
        }

        /// Les données d'état changent : aucun commit, aucune configuration modifiée.
        fn modify_state(&self, modify: impl FnOnce(&mut DataTree)) {
            let mut state = self.acquire_lock();
            modify(&mut state.state);
        }

        fn set_lock_direct(&self, session: u32) {
            self.acquire_lock().locks.insert(
                "running",
                NorthboundLock {
                    datastore: Datastore::Running,
                    session,
                    user: "netconf".to_owned(),
                },
            );
        }

        fn fix_confirmation(&self, confirmation: Option<NorthConfirmationState>) {
            self.acquire_lock().confirmation = confirmation;
        }

        fn attach_simulator(&self, name: &str, port: u16) {
            if let Some(e) = self.acquire_lock().devices.get_mut(&device_id(name)) {
                e.port_sim = Some(port);
            }
        }

        // ---- lecture

        fn read(&self, target: &NorthboundTarget, version: ReadVersion) -> Res<Option<DataTree>> {
            let state = self.acquire_lock();
            match target {
                NorthboundTarget::Server(path) => {
                    let tree = match version {
                        ReadVersion::Current => &state.running,
                        ReadVersion::Commit(n) => {
                            let Some(i) = state.snapshots.get((n.0 as usize).wrapping_sub(1))
                            else {
                                return Ok(None);
                            };
                            &i.tree
                        }
                        ReadVersion::Instant(t) => {
                            let Some(i) =
                                state.snapshots.iter().rev().find(|i| i.timestamp <= t.0)
                            else {
                                return Ok(None);
                            };
                            &i.tree
                        }
                    };
                    Ok(extract_path(tree, path))
                }
                NorthboundTarget::Device { id, path } => {
                    let Some(device) = state.devices.get(id) else {
                        return Err(NorthError::Transaction(Box::new(
                            TxnError::UnknownDevice {
                                device: id.clone(),
                            },
                        )));
                    };
                    let Some(copy) = device.copy.as_ref() else {
                        return Err(NorthError::Transaction(Box::new(
                            TxnError::DeviceNotSynchronized {
                                device: id.clone(),
                            },
                        )));
                    };
                    Ok(extract_path(copy, path))
                }
            }
        }

        // ---- écriture

        fn prepare(
            &self,
            identity: &Identity,
            modifications: Vec<NorthboundModification>,
        ) -> Res<NorthPlan> {
            let mut state = self.acquire_lock();
            state.calls.push("prepare_plan".to_owned());
            refuse_if_busy(&state, identity)?;
            let Some(first_one) = modifications.first() else {
                return usage("aucune modification");
            };
            let target = first_one.device.clone();
            if modifications.iter().any(|m| m.device != target) {
                return usage("modifications de plusieurs cibles dans un seul plan");
            }
            let (base, version) = match &target {
                None => {
                    let version = state.history_log.len() as u64;
                    (state.running.clone(), version)
                }
                Some(id) => {
                    let Some(device) = state.devices.get(id) else {
                        return Err(NorthError::Transaction(Box::new(
                            TxnError::UnknownDevice {
                                device: id.clone(),
                            },
                        )));
                    };
                    let Some(copy) = device.copy.clone() else {
                        return Err(NorthError::Transaction(Box::new(
                            TxnError::DeviceNotSynchronized {
                                device: id.clone(),
                            },
                        )));
                    };
                    (copy, device.version)
                }
            };
            let mut desired = base.clone();
            for m in modifications {
                match m.target {
                    nos_txn::plan::ModificationTarget::Wanted(tree) => desired = tree,
                    nos_txn::plan::ModificationTarget::Edition(edition) => {
                        apply_edition(&mut desired, &edition, DefaultOperation::Merge)
                            .map_err(|e| NorthError::Data(Box::new(e)))?;
                    }
                }
            }
            let stored = ConfigStored {
                fingerprint_schema: base.fingerprint_schema(),
                tree: base,
                version: CommitNumber(version),
            };
            let id_plan = target.clone().unwrap_or_else(|| device_id("serveur"));
            let plan = compute_plan(&id_plan, &stored, &desired, &test_settings())
                .map_err(|e| NorthError::Transaction(Box::new(e)))?;
            let fingerprint = plan.fingerprint;
            let empty = plan.is_empty();
            state.last_plan = Some(PlanPrepare {
                fingerprint,
                target: target.clone(),
                desired,
            });
            Ok(NorthPlan {
                plan,
                fingerprint,
                devices: target.into_iter().collect(),
                empty,
            })
        }
    }

    // ------------------------------------------------------------------ le trait Coeur

    impl Core for TestCore {
        fn schema_server(&self) -> Arc<YangContext> {
            Arc::clone(&self.schema_server)
        }

        fn schema_device(&self, id: &DeviceId) -> FutureCore<'_, Arc<YangContext>> {
            let outcome = match self.acquire_lock().devices.get(id) {
                Some(e) => Ok(Arc::clone(&e.schema)),
                None => Err(NorthError::Transaction(Box::new(
                    TxnError::UnknownDevice {
                        device: id.clone(),
                    },
                ))),
            };
            Box::pin(ready(outcome))
        }

        fn list_devices(&self) -> FutureCore<'_, Vec<DeviceId>> {
            let ids = self.acquire_lock().devices.keys().cloned().collect();
            Box::pin(ready(Ok(ids)))
        }

        fn read_config(
            &self,
            _identity: &Identity,
            _datastore: Datastore,
            target: &NorthboundTarget,
            version: ReadVersion,
        ) -> FutureCore<'_, Option<DataTree>> {
            Box::pin(ready(self.read(target, version)))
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

        fn prepare_candidate_plan(&self, _identity: &Identity) -> FutureCore<'_, NorthPlan> {
            self.acquire_lock()
                .calls
                .push("preparer_plan_candidate".to_owned());
            Box::pin(ready(usage("candidate ne doit pas être touché")))
        }

        fn apply_plan(
            &self,
            identity: &Identity,
            plan: &NorthPlan,
            options: &NorthCommitOptions,
        ) -> FutureCore<'_, NorthboundCommitResult> {
            let identity = identity.clone();
            let plan = plan.clone();
            let options = options.clone();
            Box::pin(async move {
                let (target, port) = {
                    let mut state = self.acquire_lock();
                    state.calls.push("apply_plan".to_owned());
                    refuse_if_busy(&state, &identity)?;
                    let Some(prepare) = state.last_plan.as_ref() else {
                        return usage("appliquer_plan sans preparer_plan");
                    };
                    if prepare.fingerprint != plan.fingerprint {
                        return usage("le plan appliqué n'est pas celui qui a été préparé");
                    }
                    let target = prepare.target.clone();
                    let port = target
                        .as_ref()
                        .and_then(|id| state.devices.get(id))
                        .and_then(|e| e.port_sim);
                    (target, port)
                };
                if let Some(port) = port
                    && !plan.plan.load.is_empty()
                {
                    let load = String::from_utf8_lossy(&plan.plan.load).into_owned();
                    send_to_simulator(port, &load).await?;
                }
                let mut state = self.acquire_lock();
                let Some(prepare) = state.last_plan.take() else {
                    return usage("plan perdu");
                };
                if plan.empty {
                    return Ok(NorthboundCommitResult {
                        transaction: plan.plan.id,
                        version: None,
                        plan_text: None,
                    });
                }
                match &target {
                    None => state.running = prepare.desired,
                    Some(id) => {
                        if let Some(e) = state.devices.get_mut(id) {
                            e.copy = Some(prepare.desired);
                            e.version += 1;
                        }
                    }
                }
                let message = format!("{} [transaction {}]", options.message, plan.plan.id);
                let number_value =
                    record_commit(&mut state, &identity.name, message, plan.devices.clone());
                state.applied_list.push(Applied {
                    identity,
                    message: options.message.clone(),
                    transaction: plan.plan.id,
                    devices: plan.devices.clone(),
                    load: plan.plan.load.clone(),
                    fingerprint: plan.fingerprint,
                });
                Ok(NorthboundCommitResult {
                    transaction: plan.plan.id,
                    version: Some(number_value),
                    plan_text: None,
                })
            })
        }

        fn modify_candidate(
            &self,
            _identity: &Identity,
            _modifications: Vec<NorthboundModification>,
        ) -> FutureCore<'_, ()> {
            self.acquire_lock()
                .calls
                .push("modifier_candidate".to_owned());
            Box::pin(ready(usage("candidate ne doit pas être touché")))
        }

        fn validate(&self, _identity: &Identity, datastore: Datastore) -> FutureCore<'_, ()> {
            self.acquire_lock()
                .calls
                .push(format!("valider {}", datastore.name()));
            Box::pin(ready(Ok(())))
        }

        fn cancel_candidate(&self, _identity: &Identity) -> FutureCore<'_, ()> {
            self.acquire_lock()
                .calls
                .push("annuler_candidate".to_owned());
            Box::pin(ready(usage("candidate ne doit pas être touché")))
        }

        fn set_lock(&self, identity: &Identity, datastore: Datastore) -> FutureCore<'_, ()> {
            let Some(session) = identity.session else {
                return Box::pin(ready(usage("session exigée")));
            };
            let mut state = self.acquire_lock();
            if let Some(v) = state.locks.get(datastore.name())
                && v.session != session
            {
                return Box::pin(ready(Err(protocole(
                    ErrorType::Protocol,
                    ErrorLabel::LockDenied,
                    "verrou tenu",
                    vec![("session-id".to_owned(), v.session.to_string())],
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
            if state
                .locks
                .get(datastore.name())
                .is_some_and(|v| Some(v.session) == identity.session)
            {
                state.locks.remove(datastore.name());
            }
            Box::pin(ready(Ok(())))
        }

        fn session_terminated(&self, session: u32) -> FutureCore<'_, ()> {
            self.acquire_lock()
                .locks
                .retain(|_, v| v.session != session);
            Box::pin(ready(Ok(())))
        }

        fn holding_lock(&self, datastore: Datastore) -> FutureCore<'_, Option<NorthboundLock>> {
            let v = self.acquire_lock().locks.get(datastore.name()).cloned();
            Box::pin(ready(Ok(v)))
        }

        fn confirmation_state(&self) -> FutureCore<'_, Option<NorthConfirmationState>> {
            let c = self.acquire_lock().confirmation.clone();
            Box::pin(ready(Ok(c)))
        }

        fn confirm(&self, _identity: &Identity, _persist_id: Option<&str>) -> FutureCore<'_, ()> {
            Box::pin(ready(usage("hors périmètre")))
        }

        fn cancel_confirmation(
            &self,
            _identity: &Identity,
            _persist_id: Option<&str>,
        ) -> FutureCore<'_, ()> {
            Box::pin(ready(usage("hors périmètre")))
        }

        fn execute_operation(
            &self,
            _identity: &Identity,
            _device: Option<&DeviceId>,
            _entry: nos_data::codec_json::OperationTree,
        ) -> FutureCore<'_, Option<nos_data::codec_json::OperationTree>> {
            Box::pin(ready(usage("hors périmètre")))
        }

        fn source_module(&self, _name: &str, _revision: Option<&str>) -> FutureCore<'_, String> {
            Box::pin(ready(usage("hors périmètre")))
        }

        fn history_log(
            &self,
            _identity: &Identity,
            limit: usize,
        ) -> FutureCore<'_, Vec<CommitSummary>> {
            Box::pin(ready(Ok(self.history_recent(limit))))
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

    /// Authentificateur de test : aucune authentification n'a lieu ici (l'identité est dans la requête).
    struct TestAuthenticator;

    impl Authenticator for TestAuthenticator {
        fn verify_password(
            &self,
            _name: &str,
            _password: &str,
            _address: IpAddr,
            _listener: Listener,
        ) -> Result<Identity, NorthError> {
            Err(NorthError::Authentication {
                reason: "refusé".to_owned(),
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

    // ------------------------------------------------------------------ le banc

    struct Bench {
        core: Arc<TestCore>,
        context: ListenersContext,
        sim: Option<SimulatorHandle>,
    }

    impl Bench {
        fn new() -> Bench {
            let core = Arc::new(TestCore::new());
            let context = ListenersContext::new(
                Arc::clone(&core) as Arc<dyn Core>,
                Arc::new(TestAuthenticator),
                ListenerLimits::default(),
            );
            Bench {
                core,
                context,
                sim: None,
            }
        }

        /// Banc avec un simulateur NETCONF de `nos-testkit` derrière `sim1`.
        async fn with_simulator() -> Bench {
            let mut bench = Bench::new();
            let mut config = ConfigSimulator::new_value(
                "sim1",
                AuthentificationSim::Password {
                    user: USER_SIM.to_owned(),
                    password: PASSWORD_SIM.to_owned(),
                },
            );
            config.schema = LightSchema::from_yaml(LIGHT_SCHEMA_SIM)
                .unwrap_or_else(|e| panic!("schéma léger du simulateur : {e:?}"));
            let sim = Simulator::start(config)
                .await
                .unwrap_or_else(|e| panic!("démarrage du simulateur : {e:?}"));
            bench.core.attach_simulator("sim1", sim.address().port());
            bench.sim = Some(sim);
            bench
        }

        async fn send(&self, request: RestconfRequest) -> RestconfResponse {
            process(&self.context, &request).await
        }

        async fn stop(self) {
            if let Some(sim) = self.sim {
                sim.stop().await;
            }
        }
    }

    // ------------------------------------------------------------------ requêtes et réponses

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

    trait RequestTools {
        fn header(self, name: &str, value: &str) -> Self;
        fn without_header(self, name: &str) -> Self;
        fn with_json(self, body: &str) -> Self;
        fn with_body(self, content_type: &str, body: &[u8]) -> Self;
    }

    impl RequestTools for RestconfRequest {
        fn header(mut self, name: &str, value: &str) -> Self {
            self.in_headers.push((name.to_owned(), value.to_owned()));
            self
        }

        fn without_header(mut self, name: &str) -> Self {
            self.in_headers.retain(|(n, _)| !n.eq_ignore_ascii_case(name));
            self
        }

        fn with_json(self, body: &str) -> Self {
            self.with_body(JSON, body.as_bytes())
        }

        fn with_body(mut self, content_type: &str, body: &[u8]) -> Self {
            self.in_headers
                .push(("Content-Type".to_owned(), content_type.to_owned()));
            self.body = body.to_vec();
            self
        }
    }

    fn text(r: &RestconfResponse) -> String {
        String::from_utf8_lossy(&r.body).into_owned()
    }

    fn header<'a>(r: &'a RestconfResponse, name: &str) -> Option<&'a str> {
        r.in_headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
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

    fn chains(v: &Value, output: &mut Vec<String>) {
        match v {
            Value::String(s) => output.push(s.clone()),
            Value::Array(a) => a.iter().for_each(|x| chains(x, output)),
            Value::Object(o) => o.values().for_each(|x| chains(x, output)),
            _ => {}
        }
    }

    /// Toutes les chaînes JSON du corps de la réponse.
    fn all_strings(r: &RestconfResponse) -> Vec<String> {
        let mut output = Vec::new();
        chains(&value_json(r), &mut output);
        output
    }

    fn contains_chain(r: &RestconfResponse, desired: &str) -> bool {
        all_strings(r).iter().any(|s| s == desired)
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

    fn require_error(r: &RestconfResponse, status: u16, tag: &str) {
        require_status(r, status);
        assert_eq!(
            header(r, "Content-Type"),
            Some(JSON),
            "type de contenu de l'erreur"
        );
        assert_eq!(label(r), tag, "error-tag ; corps : {}", text(r));
    }

    fn permitted_methods(r: &RestconfResponse) -> Vec<String> {
        header(r, "Allow")
            .unwrap_or_default()
            .split(',')
            .map(|m| m.trim().to_ascii_uppercase())
            .filter(|m| !m.is_empty())
            .collect()
    }

    fn id_header(r: &RestconfResponse) -> String {
        let id = header(r, "Nos-Transaction-Id")
            .unwrap_or_else(|| panic!("Nos-Transaction-Id absent (statut {})", r.status));
        assert_eq!(id.len(), 16, "16 chiffres hexadécimaux : {id}");
        assert!(
            id.bytes().all(|b| b.is_ascii_hexdigit()),
            "hexadécimal : {id}"
        );
        id.to_owned()
    }

    const BASE: &str = "/restconf/data";

    // ================================================================== URI (§3.5.3)

    // exigence: RFC8040-3.5.3-MUST-5, RFC8040-3.5.3-MUST-6, RFC8040-3.5.3-MUST-9
    #[tokio::test]
    async fn data_uri_composite_key() {
        let bench = Bench::new();
        let r = bench.send(get("/restconf/data/ex:top/item=a,b")).await;
        require_status(&r, 200);
        assert!(contains_chain(&r, "ab"), "entrée (a,b) : {}", text(&r));
        assert!(
            !contains_chain(&r, "ba"),
            "pas l'entrée (b,a) : {}",
            text(&r)
        );
        // L'ordre des clés est celui de `key` : (b,a) est une autre entrée.
        let r = bench.send(get("/restconf/data/ex:top/item=b,a")).await;
        require_status(&r, 200);
        assert!(contains_chain(&r, "ba"), "entrée (b,a) : {}", text(&r));
        assert!(
            !contains_chain(&r, "ab"),
            "pas l'entrée (a,b) : {}",
            text(&r)
        );
        // Une entrée qui n'existe pas.
        let r = bench.send(get("/restconf/data/ex:top/item=a,a")).await;
        require_error(&r, 404, "invalid-value");
    }

    // exigence: RFC8040-3.5.3-MUST-8
    #[tokio::test]
    async fn data_uri_comma_encoded() {
        let bench = Bench::new();
        // `a%2Cb` est UNE clé « a,b ».
        let r = bench
            .send(get("/restconf/data/ex:top/simple=a%2Cb"))
            .await;
        require_status(&r, 200);
        assert!(
            contains_chain(&r, "virgule"),
            "entrée « a,b » : {}",
            text(&r)
        );
        assert!(contains_chain(&r, "a,b"), "clé décodée : {}", text(&r));
        // `a,b` non encodée dans une liste à clé simple : deux valeurs de clé pour une clé.
        let r = bench.send(get("/restconf/data/ex:top/simple=a,b")).await;
        require_error(&r, 400, "invalid-value");
    }

    // exigence: RFC8040-3.5.3-MUST-7, NSO-NB-RCRESSOURCE-07
    #[tokio::test]
    async fn data_uri_slash_encoded() {
        let bench = Bench::new();
        let r = bench
            .send(get("/restconf/data/ex:top/simple=a%2Fb"))
            .await;
        require_status(&r, 200);
        assert!(
            contains_chain(&r, "barre"),
            "entrée « a/b » : {}",
            text(&r)
        );
        // Décodage unique : `x%2541` est la clé littérale « x%41 » ...
        let r = bench
            .send(get("/restconf/data/ex:top/simple=x%2541"))
            .await;
        require_status(&r, 200);
        assert!(contains_chain(&r, "pct"), "clé « x%41 » : {}", text(&r));
        // ... et `x%41` est la clé « xA », qui n'existe pas.
        let r = bench.send(get("/restconf/data/ex:top/simple=x%41")).await;
        require_error(&r, 404, "invalid-value");
    }

    // exigence: RFC8040-3.5.3-MUST-9
    #[tokio::test]
    async fn data_uri_key_count_incorrect() {
        let bench = Bench::new();
        let r = bench.send(get("/restconf/data/ex:top/item=a")).await;
        require_error(&r, 400, "invalid-value");
        let r = bench.send(get("/restconf/data/ex:top/item=a,b,c")).await;
        require_error(&r, 400, "invalid-value");
        assert_eq!(r.status, 400);
    }

    // exigence: RFC8040-3.5.3-MUST-1, NSO-NB-RCRESSOURCE-06
    #[tokio::test]
    async fn data_uri_module_without_prefix() {
        let bench = Bench::new();
        // `bonus` vient du module `example-aug` : le préfixe est obligatoire au changement de module.
        let r = bench.send(get("/restconf/data/ex:top/bonus")).await;
        require_error(&r, 400, "unknown-element");
        let r = bench
            .send(get("/restconf/data/ex:top/ex-aug:bonus"))
            .await;
        require_status(&r, 200);
        assert!(contains_chain(&r, "valeur-bonus"), "{}", text(&r));
    }

    // exigence: RFC8040-3.5.3-MUST-1, NSO-NB-RCRESSOURCE-06
    #[tokio::test]
    async fn data_uri_first_node_without_prefix() {
        let bench = Bench::new();
        let r = bench.send(get("/restconf/data/top")).await;
        require_error(&r, 400, "unknown-element");
        let r = bench.send(get("/restconf/data/top/simple=a")).await;
        require_error(&r, 400, "unknown-element");
        let r = bench.send(get("/restconf/data/devices")).await;
        require_error(&r, 400, "unknown-element");
        assert_eq!(r.status, 400);
    }

    // exigence: RFC8040-3.5.3-MUST-2, RFC8040-3.5.3-MUST-3, RFC8040-3.5.3-MUST-4
    #[tokio::test]
    async fn data_uri_leaf_list() {
        let bench = Bench::new();
        let r = bench.send(get("/restconf/data/ex:top/tags=rouge")).await;
        require_status(&r, 200);
        assert!(contains_chain(&r, "rouge"), "{}", text(&r));
        // Caractère réservé codé en %xx.
        let r = bench.send(get("/restconf/data/ex:top/tags=a%2Fb")).await;
        require_status(&r, 200);
        assert!(contains_chain(&r, "a/b"), "{}", text(&r));
        // Une entrée absente.
        let r = bench.send(get("/restconf/data/ex:top/tags=vert")).await;
        require_error(&r, 404, "invalid-value");
    }

    // exigence: RFC8040-3.5.3.1-MUST-1
    #[tokio::test]
    async fn data_uri_invalid_identifier() {
        let bench = Bench::new();
        for uri in [
            "/restconf/data/ex:top/1abc",
            "/restconf/data/ex:top/-x",
            "/restconf/data/ex:top/a%20b",
            "/restconf/data/ex:top/%zz",
            "/restconf/data/:top",
            "/restconf/data/ex:",
        ] {
            let r = bench.send(get(uri)).await;
            require_status(&r, 400);
        }
        let r = bench.send(get("/restconf/data/ex:top/1abc")).await;
        assert_eq!(r.status, 400);
    }

    // exigence: RFC8040-3.5.3-MUST-1
    #[tokio::test]
    async fn data_uri_unknown_module() {
        let bench = Bench::new();
        let r = bench.send(get("/restconf/data/inconnu:top")).await;
        require_error(&r, 400, "unknown-element");
        let r = bench
            .send(get("/restconf/data/inconnu:top/simple=a"))
            .await;
        require_error(&r, 400, "unknown-element");
        assert_eq!(r.status, 400);
    }

    // ================================================================== GET et HEAD (§4.3, §4.2)

    // exigence: RFC8040-4.3-MUST-1, RFC8040-4.3-MUST-4
    #[tokio::test]
    async fn get_datastore_json() {
        let bench = Bench::new();
        let r = bench.send(get(BASE)).await;
        require_status(&r, 200);
        assert_eq!(header(&r, "Content-Type"), Some(JSON));
        let v = value_json(&r);
        let object_value = v
            .as_object()
            .unwrap_or_else(|| panic!("objet : {}", text(&r)));
        assert_eq!(object_value.len(), 1, "un seul membre : {}", text(&r));
        let data = object_value
            .get("ietf-restconf:data")
            .unwrap_or_else(|| panic!("ietf-restconf:data : {}", text(&r)));
        let top = member(data, "top").unwrap_or_else(|| panic!("ex:top : {}", text(&r)));
        assert_eq!(member(top, "nom").and_then(Value::as_str), Some("coeur"));
        let simples = member(top, "simple").and_then(Value::as_array);
        assert_eq!(simples.map(Vec::len), Some(SIMPLE_ENTRIES), "{}", text(&r));
        // Le contenu par défaut est `all` : les données d'état sont servies avec la configuration.
        let counter = member(top, "etat").and_then(|e| member(e, "compteur"));
        assert_eq!(counter.and_then(Value::as_u64), Some(1), "{}", text(&r));
    }

    // exigence: RFC8040-4.3-MUST-9
    #[tokio::test]
    async fn get_instance_absent_404() {
        let bench = Bench::new();
        let r = bench.send(get("/restconf/data/ex:top/simple=zzz")).await;
        require_error(&r, 404, "invalid-value");
        let r = bench.send(get("/restconf/data/ex:autre")).await;
        require_error(&r, 404, "invalid-value");
        let r = bench
            .send(get("/restconf/data/ex:top/simple=zzz/valeur"))
            .await;
        require_error(&r, 404, "invalid-value");
        assert_eq!(r.status, 404);
    }

    // exigence: RFC8040-4.3-MUST-5, RFC8040-4.3-MUST-8
    #[tokio::test]
    async fn get_list_multiple_entries_xml_400() {
        let bench = Bench::new();
        let r = bench
            .send(
                get("/restconf/data/ex:top/simple")
                    .without_header("Accept")
                    .header("Accept", XML),
            )
            .await;
        require_status(&r, 400);
        // Une seule entrée : le XML sait la servir.
        bench.core.write_direct(|a| {
            for key in ["b", "a,b", "a/b", "x%41"] {
                a.delete(&cur_path(&format!("/ex:top/simple[id='{key}']")))
                    .unwrap_or_else(|e| panic!("delete {key} : {e:?}"));
            }
        });
        let r = bench
            .send(
                get("/restconf/data/ex:top/simple")
                    .without_header("Accept")
                    .header("Accept", XML),
            )
            .await;
        require_status(&r, 200);
        assert_eq!(header(&r, "Content-Type"), Some(XML));
        assert!(text(&r).contains("<valeur"), "{}", text(&r));
    }

    // exigence: RFC8040-4.3-MUST-6
    #[tokio::test]
    async fn get_list_multiple_entries_json_array() {
        let bench = Bench::new();
        let r = bench.send(get("/restconf/data/ex:top/simple")).await;
        require_status(&r, 200);
        assert_eq!(header(&r, "Content-Type"), Some(JSON));
        let v = value_json(&r);
        let array = member(&v, "simple").and_then(Value::as_array);
        assert_eq!(array.map(Vec::len), Some(SIMPLE_ENTRIES), "{}", text(&r));
        let mut ids = Vec::new();
        for entry in array.map(Vec::as_slice).unwrap_or_default() {
            ids.push(
                member(entry, "id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
            );
        }
        ids.sort();
        assert_eq!(ids, ["a", "a,b", "a/b", "b", "x%41"], "{}", text(&r));
    }

    // exigence: RFC8040-4.3-MUST-10
    #[tokio::test]
    async fn get_resource_operation_405() {
        let bench = Bench::new();
        let r = bench.send(get("/restconf/operations/ex:reset")).await;
        require_error(&r, 405, "operation-not-supported");
        assert!(
            permitted_methods(&r).contains(&"POST".to_owned()),
            "Allow : {:?}",
            header(&r, "Allow")
        );
    }

    // exigence: RFC8040-3.5.4-MUST-2, RFC8040-3.5.4-MUST-3
    #[tokio::test]
    async fn get_leaf_default_not_written() {
        let bench = Bench::new();
        // `level` n'a jamais été écrite : `GET` direct rend le défaut (5).
        let r = bench.send(get("/restconf/data/ex:top/niveau")).await;
        require_status(&r, 200);
        let v = value_json(&r);
        assert_eq!(
            member(&v, "niveau").and_then(Value::as_u64),
            Some(5),
            "{}",
            text(&r)
        );
        // Même en mode `trim` : la règle de la feuille cible prime sur le mode de base.
        let r = bench
            .send(get("/restconf/data/ex:top/niveau?with-defaults=trim"))
            .await;
        require_status(&r, 200);
        let v = value_json(&r);
        assert_eq!(
            member(&v, "niveau").and_then(Value::as_u64),
            Some(5),
            "{}",
            text(&r)
        );
        // Le mode de base est `explicit` : le défaut non écrit n'est pas dans le conteneur parent.
        let r = bench.send(get("/restconf/data/ex:top")).await;
        require_status(&r, 200);
        assert!(!text(&r).contains("niveau"), "{}", text(&r));
    }

    // exigence: RFC8040-4.2-MUST-1, RFC8040-4.2-MUST-3
    #[tokio::test]
    async fn head_like_get_without_body() {
        let bench = Bench::new();
        let uri = "/restconf/data/ex:top/simple=a";
        let g = bench.send(get(uri)).await;
        let h = bench.send(request(HttpMethod::Head, uri)).await;
        require_status(&g, 200);
        assert_eq!(h.status, g.status);
        assert!(h.body.is_empty(), "HEAD sans corps : {}", text(&h));
        assert_eq!(header(&h, "Content-Type"), header(&g, "Content-Type"));
        assert!(header(&h, "ETag").is_some(), "ETag de HEAD");
        assert_eq!(header(&h, "ETag"), header(&g, "ETag"));
        assert_eq!(header(&h, "Last-Modified"), header(&g, "Last-Modified"));
    }

    // exigence: RFC8040-4.2-MUST-3
    #[tokio::test]
    async fn head_absent_404() {
        let bench = Bench::new();
        let h = bench
            .send(request(
                HttpMethod::Head,
                "/restconf/data/ex:top/simple=zzz",
            ))
            .await;
        require_status(&h, 404);
        assert!(h.body.is_empty(), "HEAD sans corps : {}", text(&h));
        assert!(header(&h, "Cache-Control").is_some());
    }

    // exigence: RFC8040-4.3-MUST-2
    #[tokio::test]
    async fn get_uri_without_root_404() {
        let bench = Bench::new();
        for uri in ["/", "/data/ex:top", "/ex:top", "/restconfx/data"] {
            let r = bench.send(get(uri)).await;
            require_status(&r, 404);
        }
        let r = bench.send(get("/")).await;
        assert_eq!(r.status, 404);
    }

    // exigence: RFC8040-4.2-MUST-2
    #[tokio::test]
    async fn head_uri_without_root_404() {
        let bench = Bench::new();
        for uri in ["/", "/data/ex:top", "/ex:top"] {
            let r = bench.send(request(HttpMethod::Head, uri)).await;
            require_status(&r, 404);
            assert!(r.body.is_empty(), "HEAD sans corps");
        }
    }

    // ================================================================== OPTIONS (§4.1)

    // exigence: RFC8040-4.1-MUST-1, RFC8040-4.1-MUST-2
    #[tokio::test]
    async fn options_allow_and_accept_patch() {
        let bench = Bench::new();
        let r = bench
            .send(request(
                HttpMethod::Options,
                "/restconf/data/ex:top/simple=a",
            ))
            .await;
        require_status(&r, 200);
        let permitted_items = permitted_methods(&r);
        for m in ["GET", "HEAD", "PUT", "PATCH", "DELETE", "OPTIONS"] {
            assert!(
                permitted_items.contains(&m.to_owned()),
                "{m} absent de Allow : {permitted_items:?}"
            );
        }
        let accept_patch = header(&r, "Accept-Patch").unwrap_or_default();
        assert!(accept_patch.contains(JSON), "Accept-Patch : {accept_patch}");
        assert!(accept_patch.contains(XML), "Accept-Patch : {accept_patch}");
        // Le datastore aussi.
        let r = bench.send(request(HttpMethod::Options, BASE)).await;
        require_status(&r, 200);
        let permitted_items = permitted_methods(&r);
        for m in ["GET", "HEAD", "POST", "PUT", "PATCH", "OPTIONS"] {
            assert!(
                permitted_items.contains(&m.to_owned()),
                "{m} absent de Allow : {permitted_items:?}"
            );
        }
        assert!(header(&r, "Accept-Patch").is_some());
    }

    // exigence: RFC8040-4.1-MUST-1
    #[tokio::test]
    async fn options_operation_allow() {
        let bench = Bench::new();
        let r = bench
            .send(request(
                HttpMethod::Options,
                "/restconf/operations/ex:reset",
            ))
            .await;
        require_status(&r, 200);
        let permitted_items = permitted_methods(&r);
        assert!(permitted_items.contains(&"POST".to_owned()), "{permitted_items:?}");
        assert!(permitted_items.contains(&"OPTIONS".to_owned()), "{permitted_items:?}");
        assert!(!permitted_items.contains(&"PUT".to_owned()), "{permitted_items:?}");
        assert!(!permitted_items.contains(&"PATCH".to_owned()), "{permitted_items:?}");
        assert!(!permitted_items.contains(&"DELETE".to_owned()), "{permitted_items:?}");
    }

    // ================================================================== POST (§4.4.1)

    // exigence: RFC8040-4.4.1-MUST-3, RFC8040-5.4-MUST-1, NSO-NB-RCMETHODE-02, NSO-NB-RCMETHODE-03
    #[tokio::test]
    async fn post_creation_201_location() {
        let bench = Bench::new();
        // Enfant d'un conteneur : une entrée de liste à clé simple.
        let r = bench
            .send(
                request(HttpMethod::Post, "/restconf/data/ex:top")
                    .with_json(r#"{"ex:simple":[{"id":"nouveau","valeur":"vn"}]}"#),
            )
            .await;
        require_status(&r, 201);
        let place = header(&r, "Location").unwrap_or_default();
        assert!(
            place.ends_with("/restconf/data/ex:top/simple=nouveau"),
            "Location : {place}"
        );
        assert!(
            !text(&r).contains("errors"),
            "pas d'informations d'erreur : {}",
            text(&r)
        );
        assert_eq!(
            text_of(&bench.core.running(), "/ex:top/simple[id='nouveau']/valeur").as_deref(),
            Some("vn")
        );
        // Clé composée : une seule clé dans l'URI, séparée par une virgule.
        let r = bench
            .send(
                request(HttpMethod::Post, "/restconf/data/ex:top")
                    .with_json(r#"{"ex:item":[{"k1":"c","k2":"d","val":"cd"}]}"#),
            )
            .await;
        require_status(&r, 201);
        let place = header(&r, "Location").unwrap_or_default();
        assert!(
            place.ends_with("/restconf/data/ex:top/item=c,d"),
            "Location : {place}"
        );
        // Caractères réservés de la clé : codés en %xx dans le `Location`.
        let r = bench
            .send(
                request(HttpMethod::Post, "/restconf/data/ex:top")
                    .with_json(r#"{"ex:simple":[{"id":"p,q/r","valeur":"v"}]}"#),
            )
            .await;
        require_status(&r, 201);
        let place = header(&r, "Location").unwrap_or_default();
        assert!(
            place.ends_with("/restconf/data/ex:top/simple=p%2Cq%2Fr"),
            "Location : {place}"
        );
        assert!(exists(&bench.core.running(), "/ex:top/simple[id='p,q/r']"));
        // Enfant d'une entrée de liste : une feuille.
        let r = bench
            .send(
                request(HttpMethod::Post, "/restconf/data/ex:top/simple=b")
                    .with_json(r#"{"ex:note":"nb"}"#),
            )
            .await;
        require_status(&r, 201);
        let place = header(&r, "Location").unwrap_or_default();
        assert!(
            place.ends_with("/restconf/data/ex:top/simple=b/note"),
            "Location : {place}"
        );
        assert_eq!(
            text_of(&bench.core.running(), "/ex:top/simple[id='b']/note").as_deref(),
            Some("nb")
        );
    }

    // exigence: RFC8040-4.4.1-MUST-4, RFC8040-4.4.1-MUST-5
    #[tokio::test]
    async fn post_existing_409() {
        let bench = Bench::new();
        let prior = bench.core.commit_count();
        let r = bench
            .send(
                request(HttpMethod::Post, "/restconf/data/ex:top")
                    .with_json(r#"{"ex:simple":[{"id":"a","valeur":"autre"}]}"#),
            )
            .await;
        require_error(&r, 409, "data-exists");
        assert_eq!(
            text_of(&bench.core.running(), "/ex:top/simple[id='a']/valeur").as_deref(),
            Some("va"),
            "l'entrée existante n'est pas modifiée"
        );
        assert_eq!(bench.core.commit_count(), prior, "aucun commit");
        // Une feuille existante aussi.
        let r = bench
            .send(
                request(HttpMethod::Post, "/restconf/data/ex:top")
                    .with_json(r#"{"ex:nom":"autre"}"#),
            )
            .await;
        require_error(&r, 409, "data-exists");
    }

    // exigence: RFC8040-4.4.1-MUST-1
    #[tokio::test]
    async fn post_two_instances_400() {
        let bench = Bench::new();
        let prior = bench.core.commit_count();
        // Deux entrées d'une liste dans un seul corps.
        let r = bench
            .send(
                request(HttpMethod::Post, "/restconf/data/ex:top")
                    .with_json(r#"{"ex:simple":[{"id":"x1"},{"id":"x2"}]}"#),
            )
            .await;
        require_error(&r, 400, "malformed-message");
        // Deux membres de premier niveau.
        let r = bench
            .send(
                request(HttpMethod::Post, "/restconf/data/ex:top")
                    .with_json(r#"{"ex:simple":[{"id":"x1"}],"ex:item":[{"k1":"x","k2":"y"}]}"#),
            )
            .await;
        require_error(&r, 400, "malformed-message");
        assert!(!exists(&bench.core.running(), "/ex:top/simple[id='x1']"));
        assert_eq!(bench.core.commit_count(), prior, "aucun commit");
    }

    // exigence: RFC8040-4.4-MUST-1
    #[tokio::test]
    async fn post_datastore_root_container() {
        let bench = Bench::new();
        let r = bench
            .send(request(HttpMethod::Post, BASE).with_json(r#"{"ex:autre":{"x":"1"}}"#))
            .await;
        require_status(&r, 201);
        let place = header(&r, "Location").unwrap_or_default();
        assert!(
            place.ends_with("/restconf/data/ex:autre"),
            "Location : {place}"
        );
        assert_eq!(
            text_of(&bench.core.running(), "/ex:autre/x").as_deref(),
            Some("1")
        );
        // Le conteneur existe maintenant : un second `POST` échoue.
        let r = bench
            .send(request(HttpMethod::Post, BASE).with_json(r#"{"ex:autre":{"x":"2"}}"#))
            .await;
        require_error(&r, 409, "data-exists");
    }

    // ================================================================== PUT (§4.5)

    // exigence: RFC8040-4.5-MUST-1, NSO-NB-RCMETHODE-05
    #[tokio::test]
    async fn put_created_201_replaces_204() {
        let bench = Bench::new();
        let uri = "/restconf/data/ex:top/simple=n1";
        let r = bench
            .send(
                request(HttpMethod::Put, uri)
                    .with_json(r#"{"ex:simple":[{"id":"n1","valeur":"v","note":"n"}]}"#),
            )
            .await;
        require_status(&r, 201);
        assert_eq!(
            text_of(&bench.core.running(), "/ex:top/simple[id='n1']/note").as_deref(),
            Some("n")
        );
        // La ressource existe : remplacement, `204` sans corps ; la feuille absente du corps disparaît.
        let r = bench
            .send(
                request(HttpMethod::Put, uri)
                    .with_json(r#"{"ex:simple":[{"id":"n1","valeur":"v2"}]}"#),
            )
            .await;
        require_status(&r, 204);
        assert!(r.body.is_empty(), "204 sans corps");
        let running = bench.core.running();
        assert_eq!(
            text_of(&running, "/ex:top/simple[id='n1']/valeur").as_deref(),
            Some("v2")
        );
        assert!(
            !exists(&running, "/ex:top/simple[id='n1']/note"),
            "remplacement, pas fusion"
        );
        // Une feuille existante.
        let r = bench
            .send(
                request(HttpMethod::Put, "/restconf/data/ex:top/nom")
                    .with_json(r#"{"ex:nom":"nouveau"}"#),
            )
            .await;
        require_status(&r, 204);
        assert_eq!(
            text_of(&bench.core.running(), "/ex:top/nom").as_deref(),
            Some("nouveau")
        );
    }

    // exigence: RFC8040-4.5-MUST-2, RFC8040-4.5-MUST-3
    #[tokio::test]
    async fn put_without_body_400() {
        let bench = Bench::new();
        let prior = bench.core.commit_count();
        let uri = "/restconf/data/ex:top/simple=a";
        let r = bench.send(request(HttpMethod::Put, uri)).await;
        require_status(&r, 400);
        let r = bench
            .send(request(HttpMethod::Put, uri).with_json(""))
            .await;
        require_status(&r, 400);
        assert_eq!(bench.core.commit_count(), prior, "rien n'est écrit");
        assert!(exists(
            &bench.core.running(),
            "/ex:top/simple[id='a']/valeur"
        ));
    }

    // exigence: RFC8040-4.5-MUST-4
    #[tokio::test]
    async fn put_whole_datastore() {
        let bench = Bench::new();
        let r = bench
            .send(request(HttpMethod::Put, BASE).with_json(
                r#"{"ietf-restconf:data":{"ex:top":{"nom":"seul"},"ex:autre":{"x":"1"}}}"#,
            ))
            .await;
        require_status(&r, 204);
        let running = bench.core.running();
        assert_eq!(text_of(&running, "/ex:top/nom").as_deref(), Some("seul"));
        assert_eq!(text_of(&running, "/ex:autre/x").as_deref(), Some("1"));
        assert!(
            !exists(&running, "/ex:top/simple[id='a']"),
            "toute la config est remplacée"
        );
        assert!(!exists(&running, "/ex:top/item[k1='a'][k2='b']"));
        assert!(!exists(&running, "/ex:top/ex-aug:bonus"));
    }

    // exigence: RFC8040-4.5-MUST-7, RFC8040-4.5-MUST-8
    #[tokio::test]
    async fn put_different_key() {
        let bench = Bench::new();
        let prior = bench.core.commit_count();
        let r = bench
            .send(
                request(HttpMethod::Put, "/restconf/data/ex:top/simple=a")
                    .with_json(r#"{"ex:simple":[{"id":"b","valeur":"x"}]}"#),
            )
            .await;
        require_error(&r, 400, "invalid-value");
        let running = bench.core.running();
        assert_eq!(
            text_of(&running, "/ex:top/simple[id='a']/valeur").as_deref(),
            Some("va")
        );
        assert_eq!(
            text_of(&running, "/ex:top/simple[id='b']/valeur").as_deref(),
            Some("vb")
        );
        assert_eq!(bench.core.commit_count(), prior, "rien n'est modifié");
        // Clé composée : un seul des deux composants change.
        let r = bench
            .send(
                request(HttpMethod::Put, "/restconf/data/ex:top/item=a,b")
                    .with_json(r#"{"ex:item":[{"k1":"a","k2":"z","val":"x"}]}"#),
            )
            .await;
        require_error(&r, 400, "invalid-value");
        assert_eq!(bench.core.commit_count(), prior, "rien n'est modifié");
    }

    // exigence: RFC8040-4.5-MUST-6
    #[tokio::test]
    async fn put_leaf_list_other_value() {
        let bench = Bench::new();
        let prior = bench.core.commit_count();
        let r = bench
            .send(
                request(HttpMethod::Put, "/restconf/data/ex:top/tags=rouge")
                    .with_json(r#"{"ex:tags":["bleu"]}"#),
            )
            .await;
        require_status(&r, 400);
        let running = bench.core.running();
        assert!(
            exists(&running, "/ex:top/tags[.='rouge']"),
            "valeur inchangée"
        );
        assert!(!exists(&running, "/ex:top/tags[.='bleu']"));
        assert_eq!(bench.core.commit_count(), prior, "rien n'est modifié");
    }

    // ================================================================== PATCH (§4.6, §4.6.1)

    // exigence: RFC8040-4.6-MUST-1, NSO-NB-RCMETHODE-04
    #[tokio::test]
    async fn patch_merge_204() {
        let bench = Bench::new();
        let r = bench
            .send(
                request(HttpMethod::Patch, "/restconf/data/ex:top/simple=a")
                    .with_json(r#"{"ex:simple":[{"id":"a","valeur":"nouveau"}]}"#),
            )
            .await;
        require_status(&r, 204);
        assert!(r.body.is_empty(), "204 sans corps");
        let running = bench.core.running();
        assert_eq!(
            text_of(&running, "/ex:top/simple[id='a']/valeur").as_deref(),
            Some("nouveau")
        );
        assert_eq!(
            text_of(&running, "/ex:top/simple[id='a']/note").as_deref(),
            Some("na"),
            "la feuille non envoyée est conservée (fusion)"
        );
        assert_eq!(
            text_of(&running, "/ex:top/simple[id='b']/valeur").as_deref(),
            Some("vb")
        );
    }

    // exigence: RFC8040-4.6-MUST-2
    #[tokio::test]
    async fn patch_absent_404() {
        let bench = Bench::new();
        let prior = bench.core.commit_count();
        let r = bench
            .send(
                request(HttpMethod::Patch, "/restconf/data/ex:top/simple=zzz")
                    .with_json(r#"{"ex:simple":[{"id":"zzz","valeur":"v"}]}"#),
            )
            .await;
        require_error(&r, 404, "invalid-value");
        assert!(
            !exists(&bench.core.running(), "/ex:top/simple[id='zzz']"),
            "rien n'est créé"
        );
        assert_eq!(bench.core.commit_count(), prior, "aucun commit");
    }

    // exigence: RFC8040-4.6.1-MUST-1, RFC8040-4.6.1-MUST-2, RFC8040-5.2-MUST-4
    #[tokio::test]
    async fn patch_without_body_and_bad_type() {
        let bench = Bench::new();
        let prior = bench.core.commit_count();
        let uri = "/restconf/data/ex:top/simple=a";
        let r = bench.send(request(HttpMethod::Patch, uri)).await;
        require_status(&r, 400);
        let r = bench
            .send(request(HttpMethod::Patch, uri).with_body(
                "application/json",
                br#"{"ex:simple":[{"id":"a","valeur":"x"}]}"#,
            ))
            .await;
        require_error(&r, 415, "invalid-value");
        assert_eq!(
            text_of(&bench.core.running(), "/ex:top/simple[id='a']/valeur").as_deref(),
            Some("va")
        );
        assert_eq!(bench.core.commit_count(), prior, "rien n'est modifié");
    }

    // exigence: RFC8040-4.6.1-MUST-4, RFC8040-4.6.1-MUST-5
    #[tokio::test]
    async fn patch_change_key() {
        let bench = Bench::new();
        let prior = bench.core.commit_count();
        let r = bench
            .send(
                request(HttpMethod::Patch, "/restconf/data/ex:top/simple=a")
                    .with_json(r#"{"ex:simple":[{"id":"b","valeur":"x"}]}"#),
            )
            .await;
        require_error(&r, 400, "invalid-value");
        let running = bench.core.running();
        assert_eq!(
            text_of(&running, "/ex:top/simple[id='a']/valeur").as_deref(),
            Some("va")
        );
        assert_eq!(
            text_of(&running, "/ex:top/simple[id='b']/valeur").as_deref(),
            Some("vb")
        );
        assert_eq!(bench.core.commit_count(), prior, "rien n'est modifié");
    }

    // exigence: RFC8040-4.6.1-MUST-3
    #[tokio::test]
    async fn patch_leaf_list() {
        let bench = Bench::new();
        let prior = bench.core.commit_count();
        let r = bench
            .send(
                request(HttpMethod::Patch, "/restconf/data/ex:top/tags=rouge")
                    .with_json(r#"{"ex:tags":["bleu"]}"#),
            )
            .await;
        require_status(&r, 400);
        let running = bench.core.running();
        assert!(
            exists(&running, "/ex:top/tags[.='rouge']"),
            "valeur inchangée"
        );
        assert!(!exists(&running, "/ex:top/tags[.='bleu']"));
        assert_eq!(bench.core.commit_count(), prior, "rien n'est modifié");
    }

    // ================================================================== DELETE (§4.7)

    // exigence: RFC8040-4.7-MUST-1, NSO-NB-RCMETHODE-06
    #[tokio::test]
    async fn delete_204() {
        let bench = Bench::new();
        let r = bench
            .send(request(
                HttpMethod::Delete,
                "/restconf/data/ex:top/simple=b",
            ))
            .await;
        require_status(&r, 204);
        assert!(r.body.is_empty(), "204 sans corps");
        let running = bench.core.running();
        assert!(!exists(&running, "/ex:top/simple[id='b']"));
        assert!(
            exists(&running, "/ex:top/simple[id='a']"),
            "les autres entrées restent"
        );
        let r = bench.send(get("/restconf/data/ex:top/simple=b")).await;
        require_error(&r, 404, "invalid-value");
        // Une entrée de leaf-list.
        let r = bench
            .send(request(
                HttpMethod::Delete,
                "/restconf/data/ex:top/tags=rouge",
            ))
            .await;
        require_status(&r, 204);
        let running = bench.core.running();
        assert!(!exists(&running, "/ex:top/tags[.='rouge']"));
        assert!(exists(&running, "/ex:top/tags[.='a/b']"));
    }

    // exigence: RFC8040-4.7-MUST-1
    #[tokio::test]
    async fn delete_absent_404() {
        let bench = Bench::new();
        let prior = bench.core.commit_count();
        let r = bench
            .send(request(
                HttpMethod::Delete,
                "/restconf/data/ex:top/simple=zzz",
            ))
            .await;
        require_error(&r, 404, "invalid-value");
        let r = bench
            .send(request(HttpMethod::Delete, "/restconf/data/ex:autre"))
            .await;
        require_error(&r, 404, "invalid-value");
        assert_eq!(bench.core.commit_count(), prior, "aucun commit");
    }

    // exigence: RFC8040-4.7-MUST-2, RFC8040-4.7-MUST-3
    #[tokio::test]
    async fn delete_list_without_key_400() {
        let bench = Bench::new();
        let prior = bench.core.commit_count();
        let r = bench
            .send(request(HttpMethod::Delete, "/restconf/data/ex:top/simple"))
            .await;
        require_status(&r, 400);
        let r = bench
            .send(request(HttpMethod::Delete, "/restconf/data/ex:top/tags"))
            .await;
        require_status(&r, 400);
        let running = bench.core.running();
        for key in ["a", "b", "a,b", "a/b", "x%41"] {
            assert!(
                exists(&running, &format!("/ex:top/simple[id='{key}']")),
                "{key} supprimée"
            );
        }
        assert!(exists(&running, "/ex:top/tags[.='rouge']"));
        assert_eq!(bench.core.commit_count(), prior, "rien n'est supprimé");
    }

    // ================================================================== encodage et en-têtes (§5)

    // exigence: RFC8040-5.2-MUST-1, RFC8040-5.2-MUST-3, RFC8040-5.2-MUST-5
    #[tokio::test]
    async fn accept_xml_then_406() {
        let bench = Bench::new();
        let uri = "/restconf/data/ex:top/simple=a";
        let r = bench
            .send(get(uri).without_header("Accept").header("Accept", XML))
            .await;
        require_status(&r, 200);
        assert_eq!(header(&r, "Content-Type"), Some(XML));
        let t = text(&r);
        assert!(t.trim_start().starts_with('<'), "XML : {t}");
        assert!(t.contains("<valeur") && t.contains("va"), "{t}");
        let r = bench.send(get(uri)).await;
        require_status(&r, 200);
        assert_eq!(header(&r, "Content-Type"), Some(JSON));
        let r = bench
            .send(get(uri).without_header("Accept").header("Accept", "text/html"))
            .await;
        require_arbitrary_error_type(&r, 406, "invalid-value");
    }

    /// Comme `require_error`, sans exiger le type de contenu JSON (le client n'a accepté aucun type
    /// servi : le serveur choisit entre les deux types `yang-data`).
    fn require_arbitrary_error_type(r: &RestconfResponse, status: u16, tag: &str) {
        require_status(r, status);
        let content_type = header(r, "Content-Type").unwrap_or_default();
        assert!(
            content_type == JSON || content_type == XML,
            "type de l'erreur : {content_type}"
        );
        let t = text(r);
        assert!(t.contains(tag), "error-tag {tag} : {t}");
    }

    // exigence: RFC8040-5.2-MUST-2
    #[tokio::test]
    async fn body_without_content_type_400() {
        let bench = Bench::new();
        let prior = bench.core.commit_count();
        let mut r = request(HttpMethod::Put, "/restconf/data/ex:top/nom");
        r.body = br#"{"ex:nom":"x"}"#.to_vec();
        let rep = bench.send(r).await;
        require_error(&rep, 400, "malformed-message");
        let mut r = request(HttpMethod::Post, "/restconf/data/ex:top");
        r.body = br#"{"ex:simple":[{"id":"x"}]}"#.to_vec();
        let rep = bench.send(r).await;
        require_error(&rep, 400, "malformed-message");
        assert_eq!(bench.core.commit_count(), prior, "rien n'est écrit");
    }

    // exigence: RFC8040-5.2-MUST-4
    #[tokio::test]
    async fn content_type_unknown_415() {
        let bench = Bench::new();
        let prior = bench.core.commit_count();
        for method in [HttpMethod::Put, HttpMethod::Post, HttpMethod::Patch] {
            let r = bench
                .send(
                    request(method, "/restconf/data/ex:top/nom")
                        .with_body("application/x-foo", br#"{"ex:nom":"x"}"#),
                )
                .await;
            require_error(&r, 415, "invalid-value");
        }
        assert_eq!(bench.core.commit_count(), prior, "rien n'est écrit");
    }

    // exigence: RFC8040-5.5-MUST-1
    #[tokio::test]
    async fn cache_control_everywhere() {
        let bench = Bench::new();
        let mut responses = vec![
            bench.send(get("/restconf/data/ex:top/simple=a")).await,
            bench.send(get(BASE)).await,
            bench.send(get("/restconf/data/ex:top/simple=zzz")).await,
            bench.send(get("/restconf/data/top")).await,
            bench.send(get("/restconf/operations/ex:reset")).await,
            bench.send(request(HttpMethod::Head, "/restconf/data/ex:top"))
                .await,
            bench.send(request(HttpMethod::Options, "/restconf/data/ex:top"))
                .await,
            bench.send(
                request(HttpMethod::Post, "/restconf/data/ex:top")
                    .with_json(r#"{"ex:simple":[{"id":"n"}]}"#),
            )
            .await,
            bench.send(
                request(HttpMethod::Post, "/restconf/data/ex:top")
                    .with_json(r#"{"ex:simple":[{"id":"n"}]}"#),
            )
            .await,
            bench.send(
                request(HttpMethod::Put, "/restconf/data/ex:top/nom")
                    .with_json(r#"{"ex:nom":"z"}"#),
            )
            .await,
            bench.send(
                request(HttpMethod::Patch, "/restconf/data/ex:top/simple=a")
                    .with_json(r#"{"ex:simple":[{"id":"a","note":"z"}]}"#),
            )
            .await,
            bench.send(request(
                HttpMethod::Delete,
                "/restconf/data/ex:top/simple=b",
            ))
            .await,
            bench.send(request(HttpMethod::Put, "/restconf/data/ex:top/nom"))
                .await,
        ];
        responses.push(
            bench.send(
                get("/restconf/data/ex:top")
                    .without_header("Accept")
                    .header("Accept", "text/html"),
            )
            .await,
        );
        let mut statuses: Vec<u16> = responses.iter().map(|r| r.status).collect();
        statuses.sort_unstable();
        for r in &responses {
            let cache = header(r, "Cache-Control");
            assert!(
                cache.is_some_and(|c| c.contains("no-cache") || c.contains("no-store")),
                "Cache-Control absent (statut {}) : {:?}",
                r.status,
                cache
            );
        }
        assert!(
            statuses.iter().any(|s| *s >= 400),
            "des erreurs ont été testées : {statuses:?}"
        );
        assert!(
            statuses.iter().any(|s| *s < 300),
            "des succès ont été testés : {statuses:?}"
        );
    }

    // exigence: RFC8040-5.4-MUST-1
    #[tokio::test]
    async fn responses_2xx_without_errors() {
        let bench = Bench::new();
        let responses = vec![
            bench.send(get("/restconf/data/ex:top")).await,
            bench.send(get(BASE)).await,
            bench.send(request(HttpMethod::Options, BASE)).await,
            bench.send(request(HttpMethod::Head, "/restconf/data/ex:top"))
                .await,
            bench.send(
                request(HttpMethod::Post, "/restconf/data/ex:top")
                    .with_json(r#"{"ex:simple":[{"id":"n"}]}"#),
            )
            .await,
            bench.send(
                request(HttpMethod::Put, "/restconf/data/ex:top/nom")
                    .with_json(r#"{"ex:nom":"z"}"#),
            )
            .await,
            bench.send(
                request(HttpMethod::Patch, "/restconf/data/ex:top/simple=a")
                    .with_json(r#"{"ex:simple":[{"id":"a","note":"z"}]}"#),
            )
            .await,
            bench.send(request(
                HttpMethod::Delete,
                "/restconf/data/ex:top/simple=b",
            ))
            .await,
        ];
        for r in &responses {
            assert!(
                (200..300).contains(&r.status),
                "statut {} : {}",
                r.status,
                text(r)
            );
            assert!(
                !text(r).contains("ietf-restconf:errors") && !text(r).contains("<errors"),
                "pas d'informations d'erreur dans une réponse 2xx : {}",
                text(r)
            );
        }
    }

    // ================================================================== erreurs (§7)

    // exigence: RFC8040-7.1-MUST-1
    #[tokio::test]
    async fn body_json_error() {
        let bench = Bench::new();
        let r = bench.send(get("/restconf/data/ex:top/simple=zzz")).await;
        require_status(&r, 404);
        assert_eq!(header(&r, "Content-Type"), Some(JSON));
        let v = value_json(&r);
        let object_value = v
            .as_object()
            .unwrap_or_else(|| panic!("objet : {}", text(&r)));
        assert_eq!(object_value.len(), 1, "un seul membre : {}", text(&r));
        let errors = object_value
            .get("ietf-restconf:errors")
            .unwrap_or_else(|| panic!("ietf-restconf:errors : {}", text(&r)));
        let list = member(errors, "error").and_then(Value::as_array);
        assert_eq!(list.map(Vec::len), Some(1), "{}", text(&r));
        let e = json_error(&r);
        assert_eq!(
            e.get("error-tag").and_then(Value::as_str),
            Some("invalid-value")
        );
        let kind = e
            .get("error-type")
            .and_then(Value::as_str)
            .unwrap_or_default();
        assert!(
            ["transport", "rpc", "protocol", "application"].contains(&kind),
            "error-type : {kind}"
        );
        // Tous les champs d'une erreur riche.
        let rich = NorthError::Protocol {
            error_type: ErrorType::Application,
            label: ErrorLabel::LockDenied,
            path: Some("/ex:top/simple[id='a']".to_owned()),
            message: "verrou tenu".to_owned(),
            app_tag: Some("candidate-perime".to_owned()),
            info: vec![("session-id".to_owned(), "7".to_owned())],
        };
        let r = error_response(&rich, SituationHttp::General, BodyFormat::Json);
        require_status(&r, 409);
        assert_eq!(header(&r, "Content-Type"), Some(JSON));
        let e = json_error(&r);
        assert_eq!(
            e.get("error-type").and_then(Value::as_str),
            Some("application")
        );
        assert_eq!(
            e.get("error-tag").and_then(Value::as_str),
            Some("lock-denied")
        );
        assert_eq!(
            e.get("error-app-tag").and_then(Value::as_str),
            Some("candidate-perime")
        );
        assert_eq!(
            e.get("error-path").and_then(Value::as_str),
            Some("/ex:top/simple[id='a']")
        );
        assert_eq!(
            e.get("error-message").and_then(Value::as_str),
            Some("verrou tenu")
        );
        let info = e
            .get("error-info")
            .map(Value::to_string)
            .unwrap_or_default();
        assert!(
            info.contains("session-id") && info.contains('7'),
            "error-info : {info}"
        );
        // Le même au format XML.
        let r = error_response(&rich, SituationHttp::General, BodyFormat::Xml);
        require_status(&r, 409);
        assert_eq!(header(&r, "Content-Type"), Some(XML));
        let t = text(&r);
        assert!(t.contains("<error-tag>lock-denied</error-tag>"), "{t}");
        assert!(t.contains("errors"), "{t}");
    }

    // exigence: RFC8040-7.1-MUST-2
    #[tokio::test]
    async fn error_without_accept_type_fixed() {
        let bench = Bench::new();
        let mut types = Vec::new();
        for uri in [
            "/restconf/data/ex:top/simple=zzz",
            "/restconf/data/top",
            "/restconf/data/ex:top/item=a",
            "/restconf/operations/ex:reset",
        ] {
            let r = bench.send(get(uri).without_header("Accept")).await;
            assert!(r.status >= 400, "erreur attendue pour {uri} : {}", r.status);
            let content_type = header(&r, "Content-Type").unwrap_or_default().to_owned();
            assert!(
                content_type == JSON || content_type == XML,
                "type de l'erreur pour {uri} : {content_type}"
            );
            types.push(content_type);
        }
        assert!(
            types.windows(2).all(|p| p[0] == p[1]),
            "toujours le même type : {types:?}"
        );
    }

    // exigence: RFC8040-7.1-MUST-1, BRIEF-TEST-1
    #[tokio::test]
    async fn table_error_tag_to_status() {
        let expected: [(ErrorLabel, u16); 19] = [
            (ErrorLabel::InUse, 409),
            (ErrorLabel::InvalidValue, 400),
            (ErrorLabel::TooBig, 413),
            (ErrorLabel::MissingAttribute, 400),
            (ErrorLabel::BadAttribute, 400),
            (ErrorLabel::UnknownAttribute, 400),
            (ErrorLabel::MissingElement, 400),
            (ErrorLabel::BadElement, 400),
            (ErrorLabel::UnknownElement, 400),
            (ErrorLabel::UnknownNamespace, 400),
            (ErrorLabel::AccessDenied, 403),
            (ErrorLabel::LockDenied, 409),
            (ErrorLabel::ResourceDenied, 409),
            (ErrorLabel::RollbackFailed, 500),
            (ErrorLabel::DataExists, 409),
            (ErrorLabel::DataMissing, 409),
            (ErrorLabel::OperationNotSupported, 501),
            (ErrorLabel::OperationFailed, 500),
            (ErrorLabel::MalformedMessage, 400),
        ];
        assert_eq!(ErrorLabel::ALL_ITEMS.len(), 19);
        let error =
            |tag: ErrorLabel| protocole(ErrorType::Application, tag, "message", Vec::new());
        for (tag, status) in expected {
            assert!(ErrorLabel::ALL_ITEMS.contains(&tag));
            let r = error_response(&error(tag), SituationHttp::General, BodyFormat::Json);
            assert_eq!(r.status, status, "statut de {}", tag.text());
            assert_eq!(header(&r, "Content-Type"), Some(JSON));
            assert_eq!(label(&r), tag.text());
        }
        // `partial-operation` (obsolète) se replie sur `operation-failed`.
        let fallback = ErrorLabel::from_text("partial-operation");
        assert_eq!(fallback, Some(ErrorLabel::OperationFailed));
        // Les autres cas du tableau du contrat.
        let case: [(ErrorLabel, SituationHttp, u16); 8] = [
            (
                ErrorLabel::InvalidValue,
                SituationHttp::AbsentTargetResource,
                404,
            ),
            (
                ErrorLabel::InvalidValue,
                SituationHttp::RepresentationNotServed,
                406,
            ),
            (
                ErrorLabel::InvalidValue,
                SituationHttp::UnsupportedMediaType,
                415,
            ),
            (
                ErrorLabel::TooBig,
                SituationHttp::ResponseTooBig,
                400,
            ),
            (
                ErrorLabel::AccessDenied,
                SituationHttp::NotAuthenticated,
                401,
            ),
            (
                ErrorLabel::OperationNotSupported,
                SituationHttp::MethodDenied,
                405,
            ),
            (
                ErrorLabel::OperationFailed,
                SituationHttp::FalsePrecondition,
                412,
            ),
            (
                ErrorLabel::DataExists,
                SituationHttp::AbsentTargetResource,
                409,
            ),
        ];
        for (tag, situation, status) in case {
            let r = error_response(&error(tag), situation, BodyFormat::Json);
            assert_eq!(r.status, status, "{} en {situation:?}", tag.text());
            assert!(header(&r, "Cache-Control").is_some());
            if status == 401 {
                let auth = header(&r, "WWW-Authenticate").unwrap_or_default();
                assert!(auth.contains("Basic"), "WWW-Authenticate : {auth}");
            }
            if status == 405 {
                assert!(header(&r, "Allow").is_some(), "Allow sur un 405");
            }
        }
    }

    // exigence: RFC7950-8.1-MUST-6
    #[tokio::test]
    async fn write_validation_error_400() {
        let bench = Bench::new();
        let prior = bench.core.commit_count();
        let r = bench
            .send(
                request(HttpMethod::Put, "/restconf/data/ex:top/niveau")
                    .with_json(r#"{"ex:niveau":99}"#),
            )
            .await;
        require_error(&r, 400, "invalid-value");
        let path = json_error(&r)
            .get("error-path")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        assert!(
            path.contains("top") && path.ends_with("niveau"),
            "error-path : {path}"
        );
        assert!(
            !exists(&bench.core.running(), "/ex:top/niveau"),
            "rien n'est écrit"
        );
        assert_eq!(bench.core.commit_count(), prior, "aucun commit");
        // Valeur dans la plage : acceptée (la plage n'est pas refusée en bloc).
        let r = bench
            .send(
                request(HttpMethod::Put, "/restconf/data/ex:top/niveau")
                    .with_json(r#"{"ex:niveau":7}"#),
            )
            .await;
        assert!(
            r.status == 201 || r.status == 204,
            "statut {} : {}",
            r.status,
            text(&r)
        );
        assert_eq!(
            text_of(&bench.core.running(), "/ex:top/niveau").as_deref(),
            Some("7")
        );
    }

    // ================================================================== horodatage et ETag

    // exigence: RFC8040-3.4.1.2-MUST-1, RFC8040-3.4.1.2-MUST-2, RFC8040-3.4.1.2-MUST-3
    #[tokio::test]
    async fn etag_and_last_modified_datastore() {
        let bench = Bench::new();
        let r1 = bench.send(get(BASE)).await;
        require_status(&r1, 200);
        let etag = header(&r1, "ETag").unwrap_or_default().to_owned();
        assert!(
            etag.len() > 2 && etag.trim_start_matches("W/").starts_with('"') && etag.ends_with('"'),
            "ETag entre guillemets : {etag}"
        );
        let modified = header(&r1, "Last-Modified").unwrap_or_default().to_owned();
        assert!(modified.ends_with(" GMT"), "date HTTP : {modified}");
        // Rien n'a changé : mêmes valeurs.
        let r2 = bench.send(get(BASE)).await;
        assert_eq!(header(&r2, "ETag"), Some(etag.as_str()));
        assert_eq!(header(&r2, "Last-Modified"), Some(modified.as_str()));
        // Une écriture de configuration : l'ETag est tenu à jour et rendu dans la réponse de lecture.
        bench.core
            .write_direct(|a| set(a, "/ex:top/nom", "autre-nom"));
        let r3 = bench.send(get(BASE)).await;
        let etag3 = header(&r3, "ETag").unwrap_or_default().to_owned();
        assert!(
            !etag3.is_empty() && etag3 != etag,
            "ETag changé : {etag} -> {etag3}"
        );
        assert_ne!(header(&r3, "Last-Modified"), Some(modified.as_str()));
        // Le `ETag` d'une ressource est servi aussi.
        let r = bench.send(get("/restconf/data/ex:top/simple=a")).await;
        assert!(
            header(&r, "ETag").is_some_and(|e| !e.is_empty()),
            "ETag de la ressource"
        );
    }

    // exigence: RFC8040-3.4.1.2-MUST-4, RFC8040-3.4.1.1-MUST-1, RFC8040-3.5.2-MUST-3
    #[tokio::test]
    async fn etag_write_config_against_state() {
        let bench = Bench::new();
        let prior = bench.send(get(BASE)).await;
        let etag0 = header(&prior, "ETag").unwrap_or_default().to_owned();
        let top0 = bench.send(get("/restconf/data/ex:top")).await;
        let etag_top0 = header(&top0, "ETag").unwrap_or_default().to_owned();
        assert!(!etag0.is_empty() && !etag_top0.is_empty());
        // Écriture de configuration par RESTCONF : l'ETag du datastore change.
        let r = bench
            .send(
                request(HttpMethod::Put, "/restconf/data/ex:top/nom")
                    .with_json(r#"{"ex:nom":"nouveau"}"#),
            )
            .await;
        require_status(&r, 204);
        let after = bench.send(get(BASE)).await;
        let etag1 = header(&after, "ETag").unwrap_or_default().to_owned();
        let modifie1 = header(&after, "Last-Modified")
            .unwrap_or_default()
            .to_owned();
        assert_ne!(
            etag1, etag0,
            "l'ETag change après une écriture de configuration"
        );
        let top1 = bench.send(get("/restconf/data/ex:top")).await;
        let etag_top1 = header(&top1, "ETag").unwrap_or_default().to_owned();
        assert_ne!(etag_top1, etag_top0);
        // Seules les données d'état changent : ni ETag ni horodatage ne bougent, mais la donnée est lue.
        bench.core
            .modify_state(|a| set(a, "/ex:top/etat/compteur", "42"));
        let state = bench.send(get(BASE)).await;
        assert_eq!(
            header(&state, "ETag"),
            Some(etag1.as_str()),
            "ETag insensible à l'état"
        );
        assert_eq!(header(&state, "Last-Modified"), Some(modifie1.as_str()));
        let top2 = bench.send(get("/restconf/data/ex:top")).await;
        assert_eq!(
            header(&top2, "ETag"),
            Some(etag_top1.as_str()),
            "ETag de la ressource"
        );
        let v = value_json(
            &bench
                .send(get("/restconf/data/ex:top/etat/compteur"))
                .await,
        );
        assert_eq!(member(&v, "compteur").and_then(Value::as_u64), Some(42));
    }

    // exigence: RFC8040-3.4.1.2-MUST-1
    #[tokio::test]
    async fn if_match_old_etag_412() {
        let bench = Bench::new();
        let uri = "/restconf/data/ex:top/simple=a";
        let lu = bench.send(get(uri)).await;
        let old = header(&lu, "ETag").unwrap_or_default().to_owned();
        assert!(!old.is_empty());
        // Un autre client modifie la ressource : l'ETag lu est périmé.
        bench.core
            .write_direct(|a| set(a, "/ex:top/simple[id='a']/valeur", "changee-ailleurs"));
        let prior = bench.core.commit_count();
        let r = bench
            .send(
                request(HttpMethod::Put, uri)
                    .header("If-Match", &old)
                    .with_json(r#"{"ex:simple":[{"id":"a","valeur":"mienne"}]}"#),
            )
            .await;
        require_error(&r, 412, "operation-failed");
        assert_eq!(
            text_of(&bench.core.running(), "/ex:top/simple[id='a']/valeur").as_deref(),
            Some("changee-ailleurs"),
            "rien n'est écrit"
        );
        assert_eq!(bench.core.commit_count(), prior);
        // Avec l'ETag courant, l'écriture passe.
        let lu = bench.send(get(uri)).await;
        let current = header(&lu, "ETag").unwrap_or_default().to_owned();
        assert_ne!(current, old);
        let r = bench
            .send(
                request(HttpMethod::Put, uri)
                    .header("If-Match", &current)
                    .with_json(r#"{"ex:simple":[{"id":"a","valeur":"mienne"}]}"#),
            )
            .await;
        require_status(&r, 204);
        assert_eq!(
            text_of(&bench.core.running(), "/ex:top/simple[id='a']/valeur").as_deref(),
            Some("mienne")
        );
    }

    // exigence: RFC8040-3.4.1.1-MUST-1
    #[tokio::test]
    async fn if_unmodified_since_412() {
        let bench = Bench::new();
        let prior = bench.core.commit_count();
        let uri = "/restconf/data/ex:top/simple=a";
        // Modifié après le 1er janvier 2000.
        for method in [HttpMethod::Put, HttpMethod::Patch, HttpMethod::Delete] {
            let mut r = request(method, uri)
                .header("If-Unmodified-Since", "Sat, 01 Jan 2000 00:00:00 GMT");
            if method != HttpMethod::Delete {
                r = r.with_json(r#"{"ex:simple":[{"id":"a","valeur":"x"}]}"#);
            }
            let rep = bench.send(r).await;
            require_error(&rep, 412, "operation-failed");
        }
        assert_eq!(bench.core.commit_count(), prior, "rien n'est écrit");
        assert_eq!(
            text_of(&bench.core.running(), "/ex:top/simple[id='a']/valeur").as_deref(),
            Some("va")
        );
        // Pas modifié depuis le 1er janvier 2100 : la précondition est vraie.
        let r = bench
            .send(
                request(HttpMethod::Put, uri)
                    .header("If-Unmodified-Since", "Fri, 01 Jan 2100 00:00:00 GMT")
                    .with_json(r#"{"ex:simple":[{"id":"a","valeur":"x"}]}"#),
            )
            .await;
        require_status(&r, 204);
    }

    // exigence: RFC8040-3.5.2-MUST-1, RFC8040-3.5.2-MUST-2
    #[tokio::test]
    async fn etag_descendant_resource() {
        let bench = Bench::new();
        let e0 = header(&bench.send(get("/restconf/data/ex:top")).await, "ETag")
            .unwrap_or_default()
            .to_owned();
        let d0 = header(&bench.send(get(BASE)).await, "ETag")
            .unwrap_or_default()
            .to_owned();
        assert!(!e0.is_empty() && !d0.is_empty());
        // Un descendant de configuration change : l'ETag de l'ancêtre change (et celui du datastore).
        bench.core
            .write_direct(|a| set(a, "/ex:top/simple[id='a']/valeur", "autre"));
        let e1 = header(&bench.send(get("/restconf/data/ex:top")).await, "ETag")
            .unwrap_or_default()
            .to_owned();
        let f1 = header(
            &bench.send(get("/restconf/data/ex:top/simple=a")).await,
            "ETag",
        )
        .unwrap_or_default()
        .to_owned();
        let d1 = header(&bench.send(get(BASE)).await, "ETag")
            .unwrap_or_default()
            .to_owned();
        assert_ne!(e1, e0, "ETag de l'ancêtre");
        assert_ne!(d1, d0, "ETag du datastore");
        assert!(!f1.is_empty(), "ETag de la ressource modifiée");
        // Un descendant plus profond encore.
        bench.core
            .write_direct(|a| set(a, "/ex:top/item[k1='a'][k2='b']/val", "profond"));
        let e2 = header(&bench.send(get("/restconf/data/ex:top")).await, "ETag")
            .unwrap_or_default()
            .to_owned();
        assert_ne!(e2, e1);
    }

    // exigence: RFC8040-3.5.1-MUST-1, RFC8040-3.5.1-MUST-2, RFC8040-3.5.1-MUST-4
    #[tokio::test]
    async fn last_modified_resource() {
        let bench = Bench::new();
        let date = |r: &RestconfResponse| header(r, "Last-Modified").unwrap_or_default().to_owned();
        let ds0 = date(&bench.send(get(BASE)).await);
        assert!(ds0.ends_with(" GMT"), "date du datastore : {ds0}");
        // Un descendant de configuration change (commit suivant, une heure plus tard).
        bench.core
            .write_direct(|a| set(a, "/ex:top/simple[id='a']/valeur", "autre"));
        let ds1 = date(&bench.send(get(BASE)).await);
        assert_ne!(ds1, ds0, "le datastore a été modifié");
        let top1 = date(&bench.send(get("/restconf/data/ex:top")).await);
        let entree1 = date(&bench.send(get("/restconf/data/ex:top/simple=a")).await);
        assert_eq!(top1, ds1, "ex:top : un descendant a changé");
        assert_eq!(entree1, ds1, "simple=a : sa feuille a changé");
        // Une ressource intacte : son propre horodatage ou celui du datastore.
        let name = date(&bench.send(get("/restconf/data/ex:top/nom")).await);
        assert!(name == ds0 || name == ds1, "ex:top/nom : {name}");
        // Seule une donnée d'état change : aucun horodatage ne bouge.
        bench.core
            .modify_state(|a| set(a, "/ex:top/etat/compteur", "9"));
        assert_eq!(date(&bench.send(get(BASE)).await), ds1);
        assert_eq!(
            date(&bench.send(get("/restconf/data/ex:top")).await),
            top1
        );
        assert_eq!(
            date(&bench.send(get("/restconf/data/ex:top/simple=a")).await),
            entree1
        );
    }

    // ================================================================== coexistence avec NETCONF

    // exigence: RFC8040-1.4-MUST-1
    #[tokio::test]
    async fn writing_visible_in_running() {
        let bench = Bench::new();
        let r = bench
            .send(
                request(HttpMethod::Put, "/restconf/data/ex:top/simple=n1")
                    .with_json(r#"{"ex:simple":[{"id":"n1","valeur":"v"}]}"#),
            )
            .await;
        require_status(&r, 201);
        // Validée et committée aussitôt dans `running`.
        assert_eq!(
            text_of(&bench.core.running(), "/ex:top/simple[id='n1']/valeur").as_deref(),
            Some("v")
        );
        let r = bench.send(get("/restconf/data/ex:top/simple=n1")).await;
        require_status(&r, 200);
        // Un plan, puis son application, sans jamais passer par `candidate`.
        let calls: Vec<String> = bench
            .core
            .calls()
            .into_iter()
            .filter(|a| a.contains("plan") || a.contains("candidate"))
            .collect();
        assert_eq!(
            calls,
            ["prepare_plan", "apply_plan"],
            "appels du cœur"
        );
        assert_eq!(
            bench.core.commit_count(),
            2,
            "une seule transaction de plus"
        );
    }

    // exigence: RFC8040-1.4-MUST-4, RFC8040-3.4.1-MUST-1
    #[tokio::test]
    async fn writing_denied_lock_netconf() {
        let bench = Bench::new();
        bench.core.set_lock_direct(7);
        let prior = bench.core.commit_count();
        let writes = [
            request(HttpMethod::Put, "/restconf/data/ex:top/nom").with_json(r#"{"ex:nom":"x"}"#),
            request(HttpMethod::Post, "/restconf/data/ex:top")
                .with_json(r#"{"ex:simple":[{"id":"n"}]}"#),
            request(HttpMethod::Patch, "/restconf/data/ex:top/simple=a")
                .with_json(r#"{"ex:simple":[{"id":"a","note":"x"}]}"#),
            request(HttpMethod::Delete, "/restconf/data/ex:top/simple=b"),
        ];
        for e in writes {
            let r = bench.send(e).await;
            require_status(&r, 409);
            let tag = label(&r);
            assert!(tag == "in-use" || tag == "lock-denied", "error-tag : {tag}");
        }
        assert_eq!(bench.core.commit_count(), prior, "aucune écriture");
        let running = bench.core.running();
        assert_eq!(text_of(&running, "/ex:top/nom").as_deref(), Some("coeur"));
        assert!(exists(&running, "/ex:top/simple[id='b']"));
        // La lecture reste possible.
        let r = bench.send(get("/restconf/data/ex:top/nom")).await;
        require_status(&r, 200);
    }

    // exigence: RFC8040-1.4-MUST-2
    #[tokio::test]
    async fn writing_denied_confirmed_commit_persists() {
        let bench = Bench::new();
        bench.core.fix_confirmation(Some(NorthConfirmationState {
            persist: Some("jeton-1".to_owned()),
            seconds_remaining: 120,
            user: "netconf".to_owned(),
        }));
        let prior = bench.core.commit_count();
        let r = bench
            .send(
                request(HttpMethod::Put, "/restconf/data/ex:top/nom")
                    .with_json(r#"{"ex:nom":"x"}"#),
            )
            .await;
        require_error(&r, 409, "in-use");
        let r = bench
            .send(request(
                HttpMethod::Delete,
                "/restconf/data/ex:top/simple=b",
            ))
            .await;
        require_status(&r, 409);
        assert_eq!(bench.core.commit_count(), prior, "aucune écriture");
        assert_eq!(
            text_of(&bench.core.running(), "/ex:top/nom").as_deref(),
            Some("coeur")
        );
        // Le commit est confirmé : l'écriture est de nouveau permise.
        bench.core.fix_confirmation(None);
        let r = bench
            .send(
                request(HttpMethod::Put, "/restconf/data/ex:top/nom")
                    .with_json(r#"{"ex:nom":"x"}"#),
            )
            .await;
        require_status(&r, 204);
        // Cet état n'existe pas pour une confirmation sans `persist` de la même identité : voir NETCONF.
        let _ = ConfirmedNorthbound {
            timeout: Duration::from_secs(1),
            persist: None,
        };
    }

    // exigence: BRIEF-SIG-3, BRIEF-SIG-4
    #[tokio::test]
    async fn writing_transaction_with_author() {
        let bench = Bench::new();
        let r = bench
            .send(
                request(HttpMethod::Post, "/restconf/data/ex:top")
                    .with_json(r#"{"ex:simple":[{"id":"nouveau","valeur":"vn"}]}"#),
            )
            .await;
        require_status(&r, 201);
        // Une transaction M4, avec l'identité de l'utilisateur.
        assert_eq!(bench.core.call_count("apply_plan"), 1);
        let applied_list = bench.core.applied_list();
        assert_eq!(applied_list.len(), 1);
        assert_eq!(applied_list[0].identity.name, "alice");
        assert_eq!(applied_list[0].identity.listener, Listener::Restconf);
        // L'historique (M3) contient l'auteur et la transaction.
        let history_log = bench
            .context
            .core
            .history_log(&identity(), 5)
            .await
            .unwrap_or_else(|e| panic!("historique : {e}"));
        assert_eq!(history_log.len(), 2, "commit initial et celui de RESTCONF");
        assert_eq!(history_log[0].author, "alice");
        assert!(
            history_log[0]
                .message
                .contains(&format!("[transaction {}]", applied_list[0].transaction)),
            "message : {}",
            history_log[0].message
        );
        assert_eq!(history_log[1].author, "systeme");
    }

    // ================================================================== équipements sous ncs:devices

    // exigence: BRIEF-SIG-1
    #[tokio::test]
    async fn device_write_plan_equal_sent() {
        let bench = Bench::with_simulator().await;
        let sim1 = device_id("sim1");
        let prior = bench.core.copy_device("sim1");
        let version = bench.core.device_version("sim1");
        let running_before = bench.core.running();
        let r = bench
            .send(
                request(
                    HttpMethod::Put,
                    "/restconf/data/ncs:devices/device=sim1/config/ex:top/item=a,b",
                )
                .with_json(r#"{"ex:item":[{"k1":"a","k2":"b","val":"v1"}]}"#),
            )
            .await;
        require_status(&r, 201);
        // Le plan que `plan` aurait montré pour la même modification, calculé à part.
        let mut desired = prior.clone();
        set(&mut desired, "/ex:top/item[k1='a'][k2='b']/val", "v1");
        let stored = ConfigStored {
            fingerprint_schema: prior.fingerprint_schema(),
            tree: prior,
            version: CommitNumber(version),
        };
        let expected: Plan = compute_plan(&sim1, &stored, &desired, &test_settings())
            .unwrap_or_else(|e| panic!("plan attendu : {e}"));
        assert!(!expected.load.is_empty());
        // Une seule transaction M4, pour `sim1` seul, avec le plan préparé tel quel.
        assert_eq!(bench.core.call_count("apply_plan"), 1);
        let applied_list = bench.core.applied_list();
        assert_eq!(applied_list.len(), 1);
        assert_eq!(applied_list[0].devices, std::slice::from_ref(&sim1));
        assert_eq!(applied_list[0].load, expected.load, "la charge du plan");
        assert_eq!(
            applied_list[0].fingerprint, expected.fingerprint,
            "l'empreinte du plan"
        );
        // Les octets reçus par le simulateur sont ceux du plan.
        let load = String::from_utf8_lossy(&expected.load).into_owned();
        let sim = bench
            .sim
            .as_ref()
            .unwrap_or_else(|| panic!("simulateur absent"));
        let received_list: Vec<LogMessage> = sim
            .log()
            .into_iter()
            .filter(|m| m.direction == Direction::Received && m.xml.contains("edit-config"))
            .collect();
        assert_eq!(received_list.len(), 1, "un seul edit-config reçu : {received_list:?}");
        assert!(
            received_list[0].xml.contains(&load),
            "charge {load} absente de {}",
            received_list[0].xml
        );
        // Seul l'équipement est touché.
        assert_eq!(
            bench.core.running().size(),
            running_before.size(),
            "le serveur est inchangé"
        );
        assert!(exists(
            &bench.core.copy_device("sim1"),
            "/ex:top/item[k1='a'][k2='b']"
        ));
        bench.stop().await;
    }

    // exigence: NSO-NB-RCRESSOURCE-06
    #[tokio::test]
    async fn device_read_copy_and_errors() {
        let bench = Bench::new();
        let base = "/restconf/data/ncs:devices/device=sim1/config";
        // La copie enregistrée de sim1, lue avec le schéma de sim1.
        let r = bench.send(get(&format!("{base}/ex:top/simple=a"))).await;
        require_status(&r, 200);
        assert!(contains_chain(&r, "copie-sim1"), "{}", text(&r));
        assert!(
            !contains_chain(&r, "va"),
            "pas la valeur du serveur : {}",
            text(&r)
        );
        let r = bench.send(get(&format!("{base}/ex:top/materiel"))).await;
        require_status(&r, 200);
        assert!(contains_chain(&r, "routeur"), "{}", text(&r));
        // Équipement inconnu.
        let r = bench
            .send(get(
                "/restconf/data/ncs:devices/device=inconnu/config/ex:top/simple=a",
            ))
            .await;
        require_error(&r, 404, "invalid-value");
        // Équipement jamais synchronisé.
        let r = bench
            .send(get(
                "/restconf/data/ncs:devices/device=sim2/config/ex:top/simple=a",
            ))
            .await;
        require_error(&r, 409, "operation-failed");
        let message = json_error(&r)
            .get("error-message")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_lowercase();
        assert!(
            message.contains("jamais synchronisé"),
            "message : {message}"
        );
    }

    // exigence: NSO-NB-RCRESSOURCE-06
    #[tokio::test]
    async fn device_prefix_module_absent() {
        let bench = Bench::new();
        let r = bench
            .send(get(
                "/restconf/data/ncs:devices/device=sim1/config/top/simple=a",
            ))
            .await;
        require_error(&r, 400, "unknown-element");
        let r = bench
            .send(
                request(
                    HttpMethod::Put,
                    "/restconf/data/ncs:devices/device=sim1/config/top/simple=a",
                )
                .with_json(r#"{"ex:simple":[{"id":"a","valeur":"x"}]}"#),
            )
            .await;
        require_error(&r, 400, "unknown-element");
        assert_eq!(
            bench.core.call_count("apply_plan"),
            0,
            "rien n'est appliqué"
        );
    }

    // exigence: BRIEF-SIG-4
    #[tokio::test]
    async fn writing_header_transaction_id() {
        let bench = Bench::new();
        let writes: [(HttpMethod, &str, Option<&str>, u16); 4] = [
            (
                HttpMethod::Post,
                "/restconf/data/ex:top",
                Some(r#"{"ex:simple":[{"id":"z1","valeur":"z"}]}"#),
                201,
            ),
            (
                HttpMethod::Put,
                "/restconf/data/ex:top/nom",
                Some(r#"{"ex:nom":"n2"}"#),
                204,
            ),
            (
                HttpMethod::Patch,
                "/restconf/data/ex:top/simple=a",
                Some(r#"{"ex:simple":[{"id":"a","note":"nouvelle"}]}"#),
                204,
            ),
            (
                HttpMethod::Delete,
                "/restconf/data/ex:top/simple=b",
                None,
                204,
            ),
        ];
        for (n, (method, uri, body, status)) in writes.into_iter().enumerate() {
            let mut write_request = request(method, uri);
            if let Some(body) = body {
                write_request = write_request.with_json(body);
            }
            let r = bench.send(write_request).await;
            require_status(&r, status);
            let id = id_header(&r);
            let applied_list = bench.core.applied_list();
            assert_eq!(applied_list.len(), n + 1);
            let last = &applied_list[n];
            assert_eq!(
                id,
                last.transaction.to_string(),
                "en-tête et transaction M4"
            );
            assert_eq!(
                last.message,
                format!("restconf {method:?} {uri}").to_uppercase_method()
            );
            // Le même identifiant dans le message du commit de l'historique.
            let commit = bench.core.history_recent(1);
            assert_eq!(commit[0].author, "alice");
            assert!(
                commit[0].message.starts_with(&last.message),
                "message du commit : {}",
                commit[0].message
            );
            assert!(
                commit[0].message.ends_with(&format!("[transaction {id}]")),
                "message du commit : {}",
                commit[0].message
            );
        }
    }

    /// `restconf Post /restconf/...` -> `restconf POST /restconf/...` (le message de commit porte la
    /// méthode en majuscules).
    trait MethodUppercase {
        fn to_uppercase_method(&self) -> String;
    }

    impl MethodUppercase for String {
        fn to_uppercase_method(&self) -> String {
            let mut parts = self.splitn(3, ' ');
            let listener = parts.next().unwrap_or_default();
            let method = parts.next().unwrap_or_default().to_uppercase();
            let uri = parts.next().unwrap_or_default();
            format!("{listener} {method} {uri}")
        }
    }

    // ================================================================== robustesse (BRIEF-TEST-7)

    fn segment_arbitrary() -> impl Strategy<Value = String> {
        prop_oneof![
            "[a-zA-Z0-9%=,:._-]{0,12}",
            Just("%ff".to_owned()),
            Just("%c3%28".to_owned()),
            Just("%00".to_owned()),
            Just("%".to_owned()),
            Just("=".to_owned()),
            Just(",,".to_owned()),
        ]
    }

    /// Un segment qui ne peut jamais être un identifiant YANG (commence par un chiffre, `-`, `.`, `=`
    /// ou `,`).
    fn segment_invalid() -> impl Strategy<Value = String> {
        ("[0-9=,.-]", "[a-z0-9%=,._-]{0,12}").prop_map(|(a, b)| format!("{a}{b}"))
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 16, failure_persistence: None, ..ProptestConfig::default() })]

        // exigence: BRIEF-TEST-7
        #[test]
        fn uri_aleatoires_sans_panique(
            prior in proptest::collection::vec(segment_arbitrary(), 0..4),
            bad in segment_invalid(),
            after in proptest::collection::vec(segment_arbitrary(), 0..3),
            method in prop_oneof![
                Just(HttpMethod::Get),
                Just(HttpMethod::Head),
                Just(HttpMethod::Delete),
                Just(HttpMethod::Options),
            ],
        ) {
            let mut uri = String::from("/restconf/data");
            for s in prior.iter().chain(std::iter::once(&bad)).chain(after.iter()) {
                uri.push('/');
                uri.push_str(s);
            }
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap_or_else(|e| panic!("runtime : {e}"));
            let bench = Bench::new();
            let r = runtime.block_on(bench.send(request(method, &uri)));
            prop_assert!((400..500).contains(&r.status), "statut {} pour {uri}", r.status);
            prop_assert!(bench.core.commit_count() == 1, "rien n'est écrit pour {uri}");
        }

        // exigence: BRIEF-TEST-7
        #[test]
        fn corps_aleatoires_sans_panique(
            bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..64),
            xml in proptest::prelude::any::<bool>(),
            method in prop_oneof![Just(HttpMethod::Put), Just(HttpMethod::Post), Just(HttpMethod::Patch)],
        ) {
            // Un octet de contrôle en tête : jamais du JSON ni du XML valide.
            let mut body = vec![0x01u8];
            body.extend(bytes);
            let content_type = if xml { XML } else { JSON };
            let uri = if method == HttpMethod::Post {
                "/restconf/data/ex:top"
            } else {
                "/restconf/data/ex:top/nom"
            };
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap_or_else(|e| panic!("runtime : {e}"));
            let bench = Bench::new();
            let r = runtime.block_on(bench.send(request(method, uri).with_body(content_type, &body)));
            prop_assert!(r.status == 400 || r.status == 415, "statut {}", r.status);
            prop_assert!(bench.core.commit_count() == 1, "la config est inchangée");
            prop_assert!(text_of(&bench.core.running(), "/ex:top/nom").as_deref() == Some("coeur"));
        }
    }

    // exigence: BRIEF-TEST-7
    #[tokio::test]
    async fn uri_100000_characters() {
        let bench = Bench::new();
        let uri = format!("/restconf/data/ex:top/{}", "a".repeat(100_000));
        for method in [HttpMethod::Get, HttpMethod::Head, HttpMethod::Delete] {
            let r = bench.send(request(method, &uri)).await;
            assert!(
                r.status == 414 || r.status == 400,
                "statut {} pour {method:?}",
                r.status
            );
            assert!(
                r.body.len() < 64 * 1024,
                "réponse bornée : {} octets",
                r.body.len()
            );
        }
        assert_eq!(bench.core.commit_count(), 1, "rien n'est écrit");
    }
}
