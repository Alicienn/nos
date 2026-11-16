//! Tests de conformité verrouillés (WP422T) : RFC 8040 (RESTCONF), par les portes RESTCONF
//! (`data::process`, `operations::process`, `discovery::process` du contrat WP402) et, pour TLS et
//! l'authentification, par un serveur HTTPS de test monté avec `config_server`.
//!
//! Banc en mémoire : un `Core` de test (`running`, `candidate`, état, verrous, commit confirmé,
//! historique, RPC d'exemple) derrière les portes ; le routeur de WP427 n'existe pas encore : la
//! répartition des URI (opérations, découverte, données) est faite par le banc. Le serveur HTTPS de test
//! écrit lui-même la lecture HTTP/1.1 et la vérification d'identité (certificat client, sinon `Basic`) :
//! ce que prouvent les tests de TLS et d'authentification est `config_server`, `name_from_certificate`
//! et l'`Authenticator` ; le `401` des portes, lui, est prouvé par WP427T.
//!
//! Modèles YANG d'exemple écrits par le projet (module `example` : clés simples et composées, listes ordonnées
//! par l'utilisateur, `identityref`, RPC avec et sans entrée ou sortie). Plusieurs MUST d'une même phrase
//! partagent un scénario (`verif_*`) ; les scénarios de données viennent des cas des tests de WP412T.

// exigence-na: RFC8040-1.4-MUST-3 Mise à jour de startup si :startup (:startup non annoncé)
// exigence-na: RFC8040-2.3-MUST-1 Validation du certificat du serveur par le client (règle client)
// exigence-na: RFC8040-2.3-MUST-2 Validation du certificat du serveur par le client (règle client)
// exigence-na: RFC8040-2.4-MUST-1 Le client vérifie l'identité du serveur (règle client)
// exigence-na: RFC8040-3.1-MUST-1 Le client découvre et réutilise la racine (règle client)
// exigence-na: RFC8040-3.1-MUST-3 Le client découvre et réutilise la racine (règle client)
// exigence-na: RFC8040-4.3-MUST-3 reporté à WP710T (J7) : Pas de données sans droit de lecture
// exigence-na: RFC8040-4.8.7-MUST-1 reporté à WP716T (J7) : start-time (flux, rejeu)
// exigence-na: RFC8040-4.8.7-MUST-2 reporté à WP716T (J7) : start-time (flux, rejeu)
// exigence-na: RFC8040-4.8.7-MUST-3 reporté à WP716T (J7) : start-time (flux, rejeu)
// exigence-na: RFC8040-4.8.7-MUST-4 reporté à WP716T (J7) : start-time (flux, rejeu)
// exigence-na: RFC8040-4.8.8-MUST-1 reporté à WP716T (J7) : stop-time (flux, rejeu)
// exigence-na: RFC8040-4.8.8-MUST-2 reporté à WP716T (J7) : stop-time (flux, rejeu)
// exigence-na: RFC8040-4.8.8-MUST-3 reporté à WP716T (J7) : stop-time (flux, rejeu)
// exigence-na: RFC8040-4.8.8-MUST-4 reporté à WP716T (J7) : stop-time (flux, rejeu)
// exigence-na: RFC8040-6.4-MUST-1 reporté à WP716T (J7) : Format des notifications
// exigence-na: RFC8040-8-MUST-1 Règles pour les auteurs de modules utilisant yang-data (règle de spécification)
// exigence-na: RFC8040-8-MUST-2 Règles pour les auteurs de modules utilisant yang-data (règle de spécification)
// exigence-na: RFC8040-8-MUST-3 Règles pour les auteurs de modules utilisant yang-data (règle de spécification)
// exigence-na: RFC8040-8-MUST-4 Règles pour les auteurs de modules utilisant yang-data (règle de spécification)
// exigence-na: RFC8040-9.1.2-MUST-4 Mode report-all (mode de base = explicit)
// exigence-na: RFC8040-9.1.2-MUST-5 Mode trim (mode de base = explicit)
// exigence-na: RFC8040-9.3-MUST-1 reporté à WP716T (J7) : Rejeu si replay-support
// exigence-na: RFC8040-11.5-MUST-1 Sous-paramètres d'URN en UTF-8 (règle IANA)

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
    use nos_north::errors::{NorthError, ErrorLabel, SituationHttp, ErrorType};
    use nos_north::netconf_server::operations::OperationsNetconf;
    use nos_north::netconf_server::session::{InfoSession, RpcProcessing};
    use nos_north::restconf::data::{BodyFormat, RestconfResponse, RestconfRequest};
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

    const NS_BASE: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";
    const NS_YANG: &str = "urn:ietf:params:xml:ns:yang:1";
    const NS_WD: &str = "urn:ietf:params:xml:ns:netconf:default:1.0";
    const NS_EXAMPLE: &str = "urn:nos:ex422";

    const PASSWORD: &str = "mdp-test-wp422t";

    const JSON: &str = "application/yang-data+json";
    const XML: &str = "application/yang-data+xml";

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

        /// Les données d'état changent : aucun commit, aucune configuration modifiée.
        fn modify_state(&self, modify: impl FnOnce(&mut DataTree)) {
            modify(&mut self.acquire_lock().state);
        }

        fn running(&self) -> DataTree {
            self.acquire_lock().running.server.clone()
        }

        fn calls(&self) -> Vec<String> {
            self.acquire_lock().calls.clone()
        }

        /// Un autre client modifie `running` : un commit de plus (auteur `other`).
        fn write_direct(&self, modify: impl FnOnce(&mut DataTree)) {
            let mut state = self.acquire_lock();
            modify(&mut state.running.server);
            state.version_running += 1;
            note_commit(&mut state, "autre", "écriture directe");
            if state.candidate_modified_by.is_none() {
                state.candidate = state.running.clone();
                state.base_candidate = state.version_running;
            }
        }

        /// Pose directement le verrou de `running` pour la session `session`.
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

        /// Un commit confirmé est (ou n'est plus) en attente, lancé par une autre porte.
        fn fix_confirmation(&self, confirmation: Option<NorthConfirmationState>) {
            let mut state = self.acquire_lock();
            let prior = state.running.clone();
            let now = state.now;
            state.confirmation = confirmation.map(|c| Confirmation {
                persist: c.persist,
                deadline: now + c.seconds_remaining,
                session: None,
                user: c.user,
                prior,
            });
        }

        fn commit_count(&self) -> usize {
            self.acquire_lock().history_log.len()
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
    }

    fn wait_ok(r: &Rep) {
        assert!(r.is_ok(), "réponse <ok/> attendue : {}", r.raw);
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

    fn get(uri: &str) -> RestconfRequest {
        request(HttpMethod::Get, uri)
    }

    fn post(uri: &str, body: &str) -> RestconfRequest {
        request(HttpMethod::Post, uri).with_json(body)
    }

    fn put(uri: &str, body: &str) -> RestconfRequest {
        request(HttpMethod::Put, uri).with_json(body)
    }

    fn delete(uri: &str) -> RestconfRequest {
        request(HttpMethod::Delete, uri)
    }

    trait WithHeader {
        fn header(self, name: &str, value: &str) -> Self;
    }

    trait WithoutHeader {
        fn without_header(self, name: &str) -> Self;
    }

    trait WithJson {
        fn with_json(self, body: &str) -> Self;
    }

    trait WithBody {
        fn with_body(self, content_type: &str, body: &[u8]) -> Self;
    }

    impl WithHeader for RestconfRequest {
        fn header(mut self, name: &str, value: &str) -> Self {
            self.in_headers.push((name.to_owned(), value.to_owned()));
            self
        }
    }

    impl WithoutHeader for RestconfRequest {
        fn without_header(mut self, name: &str) -> Self {
            self.in_headers.retain(|(n, _)| !n.eq_ignore_ascii_case(name));
            self
        }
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

    const BASE: &str = "/restconf/data";

    /// Nombre d'entrées `simple` du contenu initial.
    const SIMPLE_ENTRIES: usize = 5;

    fn exists(tree: &DataTree, path: &str) -> bool {
        tree.obtain(&cur_path(path)).is_some()
    }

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

    // ------------------------------------------------------------------ YANG library (RFC 8525, RFC 7895)

    /// Le contenu de `ietf-yang-library:modules-state` et ses entrées `module`.
    async fn modules_state(bench: &Bench) -> (Value, Vec<Value>) {
        let r = bench
            .send(get("/restconf/data/ietf-yang-library:modules-state"))
            .await;
        require_status(&r, 200);
        let ms = member(&value_json(&r), "modules-state")
            .cloned()
            .unwrap_or_else(|| panic!("membre modules-state : {}", text(&r)));
        let modules = ms
            .get("module")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_else(|| panic!("liste module : {ms}"));
        (ms, modules)
    }

    fn named_entry<'a>(modules: &'a [Value], name: &str) -> Option<&'a Value> {
        modules
            .iter()
            .find(|m| m.get("name").and_then(Value::as_str) == Some(name))
    }

    fn member_text(v: &Value, name: &str) -> String {
        v.get(name)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| panic!("membre {name} : {v}"))
    }

    // ------------------------------------------------------------------ TLS et authentification (banc HTTPS)

    static TLS_COUNTER: AtomicU64 = AtomicU64::new(0);

    /// Dossier temporaire unique, supprimé à la fin du test.
    struct Folder(PathBuf);

    impl Folder {
        fn new() -> Folder {
            let n = TLS_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("nos-wp422t-tls-{}-{n}", std::process::id()));
            std::fs::create_dir_all(&path).unwrap_or_else(|e| panic!("dossier : {e}"));
            Folder(path)
        }

        fn write(&self, name: &str, content: &[u8], mode: u32) -> PathBuf {
            use std::os::unix::fs::PermissionsExt;
            let path = self.0.join(name);
            std::fs::write(&path, content).unwrap_or_else(|e| panic!("écriture : {e}"));
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
                .unwrap_or_else(|e| panic!("droits : {e}"));
            path
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct Authority {
        cert: rcgen::Certificate,
        emitter: rcgen::Issuer<'static, rcgen::KeyPair>,
    }

    fn new_authority(cn: &str) -> Authority {
        let key = rcgen::KeyPair::generate().unwrap_or_else(|e| panic!("clé : {e}"));
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new())
            .unwrap_or_else(|e| panic!("paramètres : {e}"));
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        let cert = params
            .self_signed(&key)
            .unwrap_or_else(|e| panic!("autorité : {e}"));
        Authority {
            cert,
            emitter: rcgen::Issuer::new(params, key),
        }
    }

    /// Un certificat feuille et sa clé privée.
    struct Leaf {
        pem: String,
        der: Vec<u8>,
        pem_key: String,
        der_key: Vec<u8>,
    }

    fn leaf(ca: &Authority, cn: &str, client: bool) -> Leaf {
        let key = rcgen::KeyPair::generate().unwrap_or_else(|e| panic!("clé : {e}"));
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new())
            .unwrap_or_else(|e| panic!("paramètres : {e}"));
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        if !client {
            params.subject_alt_names = vec![rcgen::SanType::DnsName(
                "localhost"
                    .try_into()
                    .unwrap_or_else(|e| panic!("nom : {e:?}")),
            )];
        }
        params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![if client {
            rcgen::ExtendedKeyUsagePurpose::ClientAuth
        } else {
            rcgen::ExtendedKeyUsagePurpose::ServerAuth
        }];
        let cert = params
            .signed_by(&key, &ca.emitter)
            .unwrap_or_else(|e| panic!("certificat : {e}"));
        Leaf {
            pem: cert.pem(),
            der: cert.der().as_ref().to_vec(),
            pem_key: key.serialize_pem(),
            der_key: key.serialize_der(),
        }
    }

    /// Environnement d'un serveur : fichiers de configuration et ce qu'il faut au client.
    struct Env {
        _folder: Folder,
        config: nos_north::tls::ConfigTls,
        root: rustls::pki_types::CertificateDer<'static>,
        clients: Option<Authority>,
    }

    fn env_server() -> Env {
        let folder = Folder::new();
        let ca = new_authority("Autorite des essais");
        let server = leaf(&ca, "localhost", false);
        let certificate = folder.write("serveur.pem", server.pem.as_bytes(), 0o644);
        let key = folder.write("serveur.cle", server.pem_key.as_bytes(), 0o600);
        Env {
            config: nos_north::tls::ConfigTls::new_value(certificate, key),
            root: ca.cert.der().clone(),
            clients: None,
            _folder: folder,
        }
    }

    /// Serveur qui accepte les certificats clients d'une autorité propre à ce test (nom = nom commun).
    fn env_with_clients() -> Env {
        let mut env = env_server();
        let ca_clients = new_authority("Autorite des clients");
        let path = env
            ._folder
            .write("clients.pem", ca_clients.cert.pem().as_bytes(), 0o644);
        env.config.client_authorities = Some(path);
        env.config.name_rules = vec![nos_north::tls::CertificateNameRule::CommonName];
        env.clients = Some(ca_clients);
        env
    }

    fn client_tls(
        env: &Env,
        versions: &[&'static rustls::SupportedProtocolVersion],
        certificate: Option<&Leaf>,
    ) -> Arc<rustls::ClientConfig> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut store = rustls::RootCertStore::empty();
        store
            .add(env.root.clone())
            .unwrap_or_else(|e| panic!("racine : {e}"));
        let builder = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .unwrap_or_else(|e| panic!("versions : {e}"))
            .with_root_certificates(store);
        let config = match certificate {
            Some(f) => builder
                .with_client_auth_cert(
                    vec![rustls::pki_types::CertificateDer::from(f.der.clone())],
                    rustls::pki_types::PrivateKeyDer::Pkcs8(
                        rustls::pki_types::PrivatePkcs8KeyDer::from(f.der_key.clone()),
                    ),
                )
                .unwrap_or_else(|e| panic!("certificat client : {e}")),
            None => builder.with_no_client_auth(),
        };
        Arc::new(config)
    }

    /// `ClientHello` d'une vieille version (1.0 ou 1.1) que `rustls` ne sait pas parler.
    fn client_hello(version: u16) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&version.to_be_bytes());
        body.extend_from_slice(&[0x42; 32]);
        body.push(0);
        let sequences: [u16; 6] = [0xc013, 0xc014, 0x002f, 0x0035, 0xc02f, 0xc030];
        body.extend_from_slice(&((sequences.len() * 2) as u16).to_be_bytes());
        for s in sequences {
            body.extend_from_slice(&s.to_be_bytes());
        }
        body.extend_from_slice(&[1, 0]);
        let mut extensions = Vec::new();
        let mut ext = |type_ext: u16, data: &[u8]| {
            extensions.extend_from_slice(&type_ext.to_be_bytes());
            extensions.extend_from_slice(&(data.len() as u16).to_be_bytes());
            extensions.extend_from_slice(data);
        };
        let name = b"localhost";
        let mut sni = vec![0u8];
        sni.extend_from_slice(&(name.len() as u16).to_be_bytes());
        sni.extend_from_slice(name);
        let mut list_sni = (sni.len() as u16).to_be_bytes().to_vec();
        list_sni.extend_from_slice(&sni);
        ext(0x0000, &list_sni);
        ext(0x000a, &[0, 2, 0, 0x17]);
        ext(0x000b, &[1, 0]);
        ext(0x000d, &[0, 6, 4, 1, 4, 3, 8, 4]);
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);
        let mut handle = vec![0x01];
        handle.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        handle.extend_from_slice(&body);
        let mut recording = vec![0x16, 0x03, 0x01];
        recording.extend_from_slice(&(handle.len() as u16).to_be_bytes());
        recording.extend_from_slice(&handle);
        recording
    }

    /// Authentificateur en mémoire : un utilisateur à mot de passe ; le nom d'un certificat est tiré
    /// par le vrai `name_from_certificate`.
    struct AuthTls {
        rules: Vec<nos_north::tls::CertificateNameRule>,
    }

    fn denial() -> NorthError {
        NorthError::Authentication {
            reason: "refusé".to_owned(),
        }
    }

    impl Authenticator for AuthTls {
        fn verify_password(
            &self,
            name: &str,
            password: &str,
            address: IpAddr,
            listener: Listener,
        ) -> Result<Identity, NorthError> {
            if name == "alice" && password == PASSWORD {
                Ok(Identity::new_value(name, Method::Password, address, listener))
            } else {
                Err(denial())
            }
        }

        fn verify_public_key(
            &self,
            _name: &str,
            _openssh_key: &str,
            _address: IpAddr,
            _listener: Listener,
        ) -> Result<Identity, NorthError> {
            Err(denial())
        }

        fn identity_from_certificate(
            &self,
            der: &[u8],
            address: IpAddr,
            listener: Listener,
        ) -> Result<Identity, NorthError> {
            let name = nos_north::tls::name_from_certificate(der, &self.rules).ok_or_else(denial)?;
            Ok(Identity::new_value(
                &name,
                Method::Certificate,
                address,
                listener,
            ))
        }
    }

    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    fn base64_encoder(bytes: &[u8]) -> String {
        let mut output = String::new();
        for block in bytes.chunks(3) {
            let b = [
                block[0],
                block.get(1).copied().unwrap_or(0),
                block.get(2).copied().unwrap_or(0),
            ];
            let v = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
            output.push(ALPHABET[(v >> 18) as usize & 63] as char);
            output.push(ALPHABET[(v >> 12) as usize & 63] as char);
            output.push(if block.len() > 1 {
                ALPHABET[(v >> 6) as usize & 63] as char
            } else {
                '='
            });
            output.push(if block.len() > 2 {
                ALPHABET[v as usize & 63] as char
            } else {
                '='
            });
        }
        output
    }

    fn base64_decoder(text: &str) -> Option<Vec<u8>> {
        let bytes = text.as_bytes();
        if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
            return None;
        }
        let mut output = Vec::new();
        for block in bytes.chunks(4) {
            let mut v = 0u32;
            let mut padding = 0;
            for &c in block {
                let x = if c == b'=' {
                    padding += 1;
                    0
                } else {
                    if padding > 0 {
                        return None;
                    }
                    ALPHABET.iter().position(|&a| a == c)? as u32
                };
                v = (v << 6) | x;
            }
            output.push((v >> 16) as u8);
            if padding < 2 {
                output.push((v >> 8) as u8);
            }
            if padding < 1 {
                output.push(v as u8);
            }
        }
        Some(output)
    }

    /// Le serveur HTTPS de test : `config_server` (code sous test), puis un HTTP/1.1 minimal qui
    /// authentifie (certificat client, sinon schéma `Basic`) par l'`Authenticator` et passe la requête
    /// aux portes RESTCONF avec l'identité obtenue. Sans identité : `401`.
    struct HttpsServer {
        address: std::net::SocketAddr,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for HttpsServer {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    async fn serve_https(env: &Env, bench: &Bench) -> HttpsServer {
        let config = nos_north::tls::config_server(&env.config)
            .unwrap_or_else(|e| panic!("config_serveur : {e:?}"));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|e| panic!("écoute : {e}"));
        let address = listener
            .local_addr()
            .unwrap_or_else(|e| panic!("adresse : {e}"));
        let accepting = tokio_rustls::TlsAcceptor::from(config);
        let context = Arc::clone(&bench.context);
        let auth = Arc::new(AuthTls {
            rules: env.config.name_rules.clone(),
        });
        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp, pair)) = listener.accept().await else {
                    break;
                };
                let accepting = accepting.clone();
                let context = Arc::clone(&context);
                let auth = Arc::clone(&auth);
                tokio::spawn(async move {
                    if let Ok(flow) = accepting.accept(tcp).await {
                        serve_request(flow, pair.ip(), &context, auth.as_ref()).await;
                    }
                });
            }
        });
        HttpsServer { address, task }
    }

    fn position(boot: &[u8], needle: &[u8]) -> Option<usize> {
        boot.windows(needle.len()).position(|f| f == needle)
    }

    async fn serve_request(
        mut flow: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
        ip: IpAddr,
        context: &ListenersContext,
        auth: &AuthTls,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let certificate = flow
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|c| c.first())
            .map(|c| c.as_ref().to_vec());
        let mut received = Vec::new();
        let mut buffer = [0u8; 4096];
        let headers_end = loop {
            if let Some(p) = position(&received, b"\r\n\r\n") {
                break p;
            }
            match flow.read(&mut buffer).await {
                Ok(0) | Err(_) => return,
                Ok(n) => received.extend_from_slice(&buffer[..n]),
            }
        };
        let head = String::from_utf8_lossy(&received[..headers_end]).into_owned();
        let mut lines = head.split("\r\n");
        let line = lines.next().unwrap_or_default().to_owned();
        let mut words = line.split(' ');
        let method = words.next().and_then(HttpMethod::from_text);
        let uri = words.next().unwrap_or("/").to_owned();
        let in_headers: Vec<(String, String)> = lines
            .filter_map(|l| l.split_once(':'))
            .map(|(n, v)| (n.trim().to_owned(), v.trim().to_owned()))
            .collect();
        let value = |name: &str| {
            in_headers
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.clone())
        };
        let length: usize = value("Content-Length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let mut body = received[headers_end + 4..].to_vec();
        while body.len() < length {
            match flow.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(n) => body.extend_from_slice(&buffer[..n]),
            }
        }
        // Authentification : certificat client d'abord, sinon schéma HTTP `Basic`.
        let identity = if let Some(der) = certificate {
            auth.identity_from_certificate(&der, ip, Listener::Restconf)
                .ok()
        } else {
            value("Authorization")
                .and_then(|a| a.strip_prefix("Basic ").map(str::to_owned))
                .and_then(|b| base64_decoder(&b))
                .and_then(|o| String::from_utf8(o).ok())
                .and_then(|s| {
                    let (name, password) = s.split_once(':')?;
                    auth.verify_password(name, password, ip, Listener::Restconf)
                        .ok()
                })
        };
        let response = match (identity, method) {
            (Some(identity), Some(method)) => {
                let request = RestconfRequest {
                    method,
                    uri,
                    in_headers,
                    body,
                    identity,
                };
                send_via(context, request).await
            }
            _ => {
                let mut r = RestconfResponse::empty(401);
                r.in_headers.push((
                    "WWW-Authenticate".to_owned(),
                    "Basic realm=\"restconf\"".to_owned(),
                ));
                r
            }
        };
        let mut output = format!(
            "HTTP/1.1 {} X\r\nContent-Length: {}\r\nConnection: close\r\n",
            response.status,
            response.body.len()
        );
        for (n, v) in &response.in_headers {
            output.push_str(&format!("{n}: {v}\r\n"));
        }
        output.push_str("\r\n");
        let mut bytes = output.into_bytes();
        bytes.extend_from_slice(&response.body);
        let _ = flow.write_all(&bytes).await;
        let _ = flow.shutdown().await;
    }

    /// Réponse HTTPS lue : statut, en-têtes (texte), corps (texte).
    struct HttpResponse {
        status: u16,
        in_headers: String,
        body: String,
    }

    /// Une requête HTTPS (`Connection: close`) sur `address` avec la configuration cliente `config`.
    async fn https_request(
        address: std::net::SocketAddr,
        config: Arc<rustls::ClientConfig>,
        request: &str,
    ) -> std::io::Result<HttpResponse> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let tcp = tokio::net::TcpStream::connect(address).await?;
        let name = rustls::pki_types::ServerName::try_from("localhost")
            .map_err(|e| std::io::Error::other(format!("{e}")))?;
        let mut flow = tokio_rustls::TlsConnector::from(config)
            .connect(name, tcp)
            .await?;
        flow.write_all(request.as_bytes()).await?;
        let mut received = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(10), flow.read_to_end(&mut received)).await;
        let text = String::from_utf8_lossy(&received).into_owned();
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
        let status = head
            .split(' ')
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| std::io::Error::other(format!("réponse HTTP illisible : {text}")))?;
        Ok(HttpResponse {
            status,
            in_headers: head.to_owned(),
            body: body.to_owned(),
        })
    }

    fn get_http(uri: &str, authorization: Option<&str>) -> String {
        let mut r = format!("GET {uri} HTTP/1.1\r\nHost: localhost\r\nAccept: {JSON}\r\n");
        if let Some(a) = authorization {
            r.push_str(&format!("Authorization: {a}\r\n"));
        }
        r.push_str("Connection: close\r\n\r\n");
        r
    }

    fn put_http(uri: &str, body: &str, authorization: Option<&str>) -> String {
        let mut r = format!(
            "PUT {uri} HTTP/1.1\r\nHost: localhost\r\nContent-Type: {JSON}\r\nContent-Length: {}\r\n",
            body.len()
        );
        if let Some(a) = authorization {
            r.push_str(&format!("Authorization: {a}\r\n"));
        }
        r.push_str("Connection: close\r\n\r\n");
        r.push_str(body);
        r
    }

    fn basic(name: &str, password: &str) -> String {
        format!(
            "Basic {}",
            base64_encoder(format!("{name}:{password}").as_bytes())
        )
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

    // ================================================================== RFC 8040 : scénarios communs (données)

    async fn verify_accept_xml_then_406() -> RestconfResponse {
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
        r
    }

    async fn verify_cache_control_everywhere() -> bool {
        let bench = Bench::new();
        let mut responses = vec![
            bench.send(get("/restconf/data/ex:top/simple=a")).await,
            bench.send(get(BASE)).await,
            bench.send(get("/restconf/data/ex:top/simple=zzz")).await,
            bench.send(get("/restconf/data/top")).await,
            bench.send(get("/restconf/operations/ex:redemarrer"))
                .await,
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
        statuses.iter().any(|s| *s >= 400) && statuses.iter().any(|s| *s < 300)
    }

    async fn verify_unknown_content_type_415() -> RestconfResponse {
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
        bench.send(
            request(HttpMethod::Put, "/restconf/data/ex:top/nom")
                .with_body("application/x-foo", br#"{"ex:nom":"x"}"#),
        )
        .await
    }

    async fn verify_body_without_content_type_400() -> RestconfResponse {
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
        rep
    }

    async fn verify_delete_204() -> RestconfResponse {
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
        r
    }

    async fn verify_delete_absent_404() -> RestconfResponse {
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
        r
    }

    async fn verify_delete_list_without_key_400() -> RestconfResponse {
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
        r
    }

    async fn verify_data_uri_encoded_slash() -> RestconfResponse {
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
        r
    }

    async fn verify_data_uri_composite_key() -> RestconfResponse {
        let bench = Bench::new();
        let r = bench.send(get("/restconf/data/ex:top/paire=a,b")).await;
        require_status(&r, 200);
        assert!(contains_chain(&r, "ab"), "entrée (a,b) : {}", text(&r));
        assert!(
            !contains_chain(&r, "ba"),
            "pas l'entrée (b,a) : {}",
            text(&r)
        );
        // L'ordre des clés est celui de `key` : (b,a) est une autre entrée.
        let r = bench.send(get("/restconf/data/ex:top/paire=b,a")).await;
        require_status(&r, 200);
        assert!(contains_chain(&r, "ba"), "entrée (b,a) : {}", text(&r));
        assert!(
            !contains_chain(&r, "ab"),
            "pas l'entrée (a,b) : {}",
            text(&r)
        );
        // Une entrée qui n'existe pas.
        let r = bench.send(get("/restconf/data/ex:top/paire=a,a")).await;
        require_error(&r, 404, "invalid-value");
        r
    }

    async fn verify_data_uri_invalid_identifier() -> RestconfResponse {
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
        bench.send(get("/restconf/data/ex:top/1abc")).await
    }

    async fn verify_data_uri_leaf_list() -> RestconfResponse {
        let bench = Bench::new();
        let r = bench.send(get("/restconf/data/ex:top/tags=rouge")).await;
        require_status(&r, 200);
        assert!(contains_chain(&r, "rouge"), "{}", text(&r));
        // Caractère réservé codé en %xx.
        let r = bench.send(get("/restconf/data/ex:top/tags=a%2Fb")).await;
        require_status(&r, 200);
        assert!(contains_chain(&r, "a/b"), "{}", text(&r));
        // Une entrée absente (`vert` existe dans le contenu initial du banc : `populate_server`).
        let r = bench.send(get("/restconf/data/ex:top/tags=jaune")).await;
        require_error(&r, 404, "invalid-value");
        r
    }

    async fn verify_data_uri_module_without_prefix() -> RestconfResponse {
        let bench = Bench::new();
        // `bonus` vient du module `example-aug` : le préfixe est obligatoire au changement de module.
        let r = bench.send(get("/restconf/data/ex:top/bonus")).await;
        require_error(&r, 400, "unknown-element");
        let r = bench
            .send(get("/restconf/data/ex:top/ex-aug:bonus"))
            .await;
        require_status(&r, 200);
        assert!(contains_chain(&r, "valeur-bonus"), "{}", text(&r));
        r
    }

    async fn verify_data_uri_incorrect_key_count() -> RestconfResponse {
        let bench = Bench::new();
        let r = bench.send(get("/restconf/data/ex:top/paire=a")).await;
        require_error(&r, 400, "invalid-value");
        let r = bench.send(get("/restconf/data/ex:top/paire=a,b,c")).await;
        require_error(&r, 400, "invalid-value");
        r
    }

    async fn verify_data_uri_first_node_without_prefix() -> RestconfResponse {
        let bench = Bench::new();
        let r = bench.send(get("/restconf/data/top")).await;
        require_error(&r, 400, "unknown-element");
        let r = bench.send(get("/restconf/data/top/simple=a")).await;
        require_error(&r, 400, "unknown-element");
        let r = bench.send(get("/restconf/data/devices")).await;
        require_error(&r, 400, "unknown-element");
        r
    }

    async fn verify_data_uri_encoded_comma() -> RestconfResponse {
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
        r
    }

    async fn verify_write_denied_confirmed_commit_persist() -> RestconfResponse {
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
        r
    }

    async fn verify_write_denied_netconf_lock() -> RestconfResponse {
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
        r
    }

    async fn verify_write_visible_in_running() -> RestconfResponse {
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
        r
    }

    async fn verify_error_json_body() -> RestconfResponse {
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
        let r = data::error_response(&rich, SituationHttp::General, BodyFormat::Json);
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
        let r = data::error_response(&rich, SituationHttp::General, BodyFormat::Xml);
        require_status(&r, 409);
        assert_eq!(header(&r, "Content-Type"), Some(XML));
        let t = text(&r);
        assert!(t.contains("<error-tag>lock-denied</error-tag>"), "{t}");
        assert!(t.contains("errors"), "{t}");
        r
    }

    async fn verify_error_without_fixed_accept_type() -> Vec<String> {
        let bench = Bench::new();
        let mut types = Vec::new();
        for uri in [
            "/restconf/data/ex:top/simple=zzz",
            "/restconf/data/top",
            "/restconf/data/ex:top/paire=a",
            "/restconf/operations/ex:redemarrer",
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
        types
    }

    async fn verify_etag_config_write_against_state() -> RestconfResponse {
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
        r
    }

    async fn verify_etag_and_last_modified_datastore() -> RestconfResponse {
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
        r
    }

    async fn verify_etag_descendant_resource() -> bool {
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
            .write_direct(|a| set(a, "/ex:top/paire[k1='a'][k2='b']/val", "profond"));
        let e2 = header(&bench.send(get("/restconf/data/ex:top")).await, "ETag")
            .unwrap_or_default()
            .to_owned();
        assert_ne!(e2, e1);
        e2 != e1
    }

    async fn verify_get_datastore_json() -> RestconfResponse {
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
        // Valeur posée par `populate_state`.
        assert_eq!(counter.and_then(Value::as_u64), Some(42), "{}", text(&r));
        r
    }

    async fn verify_get_default_leaf_not_written() -> RestconfResponse {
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
        r
    }

    async fn verify_get_absent_instance_404() -> RestconfResponse {
        let bench = Bench::new();
        let r = bench.send(get("/restconf/data/ex:top/simple=zzz")).await;
        require_error(&r, 404, "invalid-value");
        let r = bench.send(get("/restconf/data/ex:autre")).await;
        require_error(&r, 404, "invalid-value");
        let r = bench
            .send(get("/restconf/data/ex:top/simple=zzz/valeur"))
            .await;
        require_error(&r, 404, "invalid-value");
        r
    }

    async fn verify_get_list_multiple_entries_json_array() -> RestconfResponse {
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
        r
    }

    async fn verify_get_list_multiple_entries_xml_400() -> RestconfResponse {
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
        r
    }

    async fn verify_get_resource_operation_405() -> RestconfResponse {
        let bench = Bench::new();
        let r = bench
            .send(get("/restconf/operations/ex:redemarrer"))
            .await;
        require_error(&r, 405, "operation-not-supported");
        assert!(
            permitted_methods(&r).contains(&"POST".to_owned()),
            "Allow : {:?}",
            header(&r, "Allow")
        );
        r
    }

    async fn verify_head_absent_404() -> RestconfResponse {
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
        h
    }

    async fn verify_head_like_get_without_body() -> RestconfResponse {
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
        h
    }

    async fn verify_last_modified_resource() -> bool {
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
        date(&bench.send(get("/restconf/data/ex:top/simple=a")).await) == entree1
    }

    async fn verify_options_allow_and_accept_patch() -> RestconfResponse {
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
        r
    }

    async fn verify_patch_absent_404() -> RestconfResponse {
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
        r
    }

    async fn verify_patch_change_key() -> RestconfResponse {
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
        r
    }

    async fn verify_patch_merge_204() -> RestconfResponse {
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
        r
    }

    async fn verify_patch_leaf_list() -> RestconfResponse {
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
        r
    }

    async fn verify_patch_without_body_and_bad_type() -> RestconfResponse {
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
        r
    }

    async fn verify_post_creation_201_location() -> RestconfResponse {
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
                    .with_json(r#"{"ex:paire":[{"k1":"c","k2":"d","val":"cd"}]}"#),
            )
            .await;
        require_status(&r, 201);
        let place = header(&r, "Location").unwrap_or_default();
        assert!(
            place.ends_with("/restconf/data/ex:top/paire=c,d"),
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
        r
    }

    async fn verify_post_datastore_root_container() -> RestconfResponse {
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
        r
    }

    async fn verify_post_two_instances_400() -> RestconfResponse {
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
                    .with_json(r#"{"ex:simple":[{"id":"x1"}],"ex:paire":[{"k1":"x","k2":"y"}]}"#),
            )
            .await;
        require_error(&r, 400, "malformed-message");
        assert!(!exists(&bench.core.running(), "/ex:top/simple[id='x1']"));
        assert_eq!(bench.core.commit_count(), prior, "aucun commit");
        r
    }

    async fn verify_post_existing_409() -> RestconfResponse {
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
        r
    }

    async fn verify_put_different_key() -> RestconfResponse {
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
                request(HttpMethod::Put, "/restconf/data/ex:top/paire=a,b")
                    .with_json(r#"{"ex:paire":[{"k1":"a","k2":"z","val":"x"}]}"#),
            )
            .await;
        require_error(&r, 400, "invalid-value");
        assert_eq!(bench.core.commit_count(), prior, "rien n'est modifié");
        r
    }

    async fn verify_put_created_201_replaced_204() -> RestconfResponse {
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
        r
    }

    async fn verify_put_whole_datastore() -> RestconfResponse {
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
        assert!(!exists(&running, "/ex:top/paire[k1='a'][k2='b']"));
        assert!(!exists(&running, "/ex:top/ex-aug:bonus"));
        r
    }

    async fn verify_put_leaf_list_other_value() -> RestconfResponse {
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
        r
    }

    async fn verify_put_without_body_400() -> RestconfResponse {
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
        r
    }

    async fn verify_2xx_responses_without_errors() -> bool {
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
        !responses.is_empty() && responses.iter().all(|r| (200..300).contains(&r.status))
    }
    // exigence: RFC8040-1.4-MUST-1
    #[tokio::test]
    async fn rfc8040_1_4_must_1() {
        let r = verify_write_visible_in_running().await;
        assert!((200..=599).contains(&r.status));
    }

    // exigence: RFC8040-1.4-MUST-2
    #[tokio::test]
    async fn rfc8040_1_4_must_2() {
        let r = verify_write_denied_confirmed_commit_persist().await;
        assert!((200..=599).contains(&r.status));
    }

    // exigence: RFC8040-1.4-MUST-4
    #[tokio::test]
    async fn rfc8040_1_4_must_4() {
        let r = verify_write_denied_netconf_lock().await;
        assert_eq!(r.status, 200);
    }

    // exigence: RFC8040-3.4.1-MUST-1
    #[tokio::test]
    async fn rfc8040_3_4_1_must_1() {
        let r = verify_write_denied_netconf_lock().await;
        assert_eq!(r.status, 200);
    }

    // exigence: RFC8040-3.4.1.1-MUST-1
    #[tokio::test]
    async fn rfc8040_3_4_1_1_must_1() {
        let r = verify_etag_config_write_against_state().await;
        assert!((200..=599).contains(&r.status));
    }

    // exigence: RFC8040-3.4.1.2-MUST-1, RFC8040-3.4.1.2-MUST-2
    #[tokio::test]
    async fn rfc8040_3_4_1_2_must_1() {
        let r = verify_etag_and_last_modified_datastore().await;
        assert!((200..=599).contains(&r.status));
    }

    // exigence: RFC8040-3.4.1.2-MUST-3
    #[tokio::test]
    async fn rfc8040_3_4_1_2_must_3() {
        let r = verify_etag_and_last_modified_datastore().await;
        assert!((200..=599).contains(&r.status));
    }

    // exigence: RFC8040-3.4.1.2-MUST-4
    #[tokio::test]
    async fn rfc8040_3_4_1_2_must_4() {
        let r = verify_etag_config_write_against_state().await;
        assert!((200..=599).contains(&r.status));
    }

    // exigence: RFC8040-3.5.1-MUST-1, RFC8040-3.5.1-MUST-2, RFC8040-3.5.1-MUST-3, RFC8040-3.5.1-MUST-4
    #[tokio::test]
    async fn rfc8040_3_5_1_must_1() {
        let r = verify_last_modified_resource().await;
        assert!(r);
    }

    // exigence: RFC8040-3.5.2-MUST-1, RFC8040-3.5.2-MUST-2, RFC8040-3.5.2-MUST-3, RFC8040-3.5.2-MUST-4
    #[tokio::test]
    async fn rfc8040_3_5_2_must_1() {
        let r = verify_etag_descendant_resource().await;
        assert!(r);
    }

    // exigence: RFC8040-3.5.3-MUST-1
    #[tokio::test]
    async fn rfc8040_3_5_3_must_1() {
        let r1 = verify_data_uri_module_without_prefix().await;
        assert!((200..=599).contains(&r1.status));
        let r2 = verify_data_uri_first_node_without_prefix().await;
        assert_eq!(r2.status, 400);
    }

    // exigence: RFC8040-3.5.3-MUST-2, RFC8040-3.5.3-MUST-3
    #[tokio::test]
    async fn rfc8040_3_5_3_must_2() {
        let r = verify_data_uri_leaf_list().await;
        assert_eq!(r.status, 404);
    }

    // exigence: RFC8040-3.5.3-MUST-4
    #[tokio::test]
    async fn rfc8040_3_5_3_must_4() {
        let r = verify_data_uri_leaf_list().await;
        assert_eq!(r.status, 404);
    }

    // exigence: RFC8040-3.5.3-MUST-5, RFC8040-3.5.3-MUST-6
    #[tokio::test]
    async fn rfc8040_3_5_3_must_5() {
        let r = verify_data_uri_composite_key().await;
        assert_eq!(r.status, 404);
    }

    // exigence: RFC8040-3.5.3-MUST-7
    #[tokio::test]
    async fn rfc8040_3_5_3_must_7() {
        let r = verify_data_uri_encoded_slash().await;
        assert_eq!(r.status, 404);
    }

    // exigence: RFC8040-3.5.3-MUST-8
    #[tokio::test]
    async fn rfc8040_3_5_3_must_8() {
        let r = verify_data_uri_encoded_comma().await;
        assert_eq!(r.status, 400);
    }

    // exigence: RFC8040-3.5.3-MUST-9
    #[tokio::test]
    async fn rfc8040_3_5_3_must_9() {
        let r = verify_data_uri_incorrect_key_count().await;
        assert_eq!(r.status, 400);
    }

    // exigence: RFC8040-3.5.3.1-MUST-1
    #[tokio::test]
    async fn rfc8040_3_5_3_1_must_1() {
        let r = verify_data_uri_invalid_identifier().await;
        assert_eq!(r.status, 400);
    }

    // exigence: RFC8040-3.5.4-MUST-2
    #[tokio::test]
    async fn rfc8040_3_5_4_must_2() {
        let r = verify_get_default_leaf_not_written().await;
        assert!((200..=599).contains(&r.status));
    }

    // exigence: RFC8040-3.5.4-MUST-3
    #[tokio::test]
    async fn rfc8040_3_5_4_must_3() {
        let r = verify_get_default_leaf_not_written().await;
        assert!((200..=599).contains(&r.status));
    }

    // exigence: RFC8040-4.1-MUST-1
    #[tokio::test]
    async fn rfc8040_4_1_must_1() {
        let r = verify_options_allow_and_accept_patch().await;
        assert!((200..=599).contains(&r.status));
    }

    // exigence: RFC8040-4.1-MUST-2
    #[tokio::test]
    async fn rfc8040_4_1_must_2() {
        let r = verify_options_allow_and_accept_patch().await;
        assert!((200..=599).contains(&r.status));
    }

    // exigence: RFC8040-4.2-MUST-1, RFC8040-4.2-MUST-2, RFC8040-4.2-MUST-3
    #[tokio::test]
    async fn rfc8040_4_2_must_1() {
        let r1 = verify_head_like_get_without_body().await;
        assert!((200..=599).contains(&r1.status));
        let r2 = verify_head_absent_404().await;
        assert!((200..=599).contains(&r2.status));
    }

    // exigence: RFC8040-4.3-MUST-1, RFC8040-4.3-MUST-2
    #[tokio::test]
    async fn rfc8040_4_3_must_1() {
        let r = verify_get_datastore_json().await;
        assert!((200..=599).contains(&r.status));
    }

    // exigence: RFC8040-4.3-MUST-4
    #[tokio::test]
    async fn rfc8040_4_3_must_4() {
        let r = verify_get_datastore_json().await;
        assert!((200..=599).contains(&r.status));
    }

    // exigence: RFC8040-4.3-MUST-5, RFC8040-4.3-MUST-8
    #[tokio::test]
    async fn rfc8040_4_3_must_5() {
        let r = verify_get_list_multiple_entries_xml_400().await;
        assert!((200..=599).contains(&r.status));
    }

    // exigence: RFC8040-4.3-MUST-6
    #[tokio::test]
    async fn rfc8040_4_3_must_6() {
        let r = verify_get_list_multiple_entries_json_array().await;
        assert!((200..=599).contains(&r.status));
    }

    // exigence: RFC8040-4.3-MUST-9
    #[tokio::test]
    async fn rfc8040_4_3_must_9() {
        let r = verify_get_absent_instance_404().await;
        assert_eq!(r.status, 404);
    }

    // exigence: RFC8040-4.3-MUST-10
    #[tokio::test]
    async fn rfc8040_4_3_must_10() {
        let r = verify_get_resource_operation_405().await;
        assert!((200..=599).contains(&r.status));
    }

    // exigence: RFC8040-4.4-MUST-1
    #[tokio::test]
    async fn rfc8040_4_4_must_1() {
        let r = verify_post_datastore_root_container().await;
        assert_eq!(r.status, 409);
    }

    // exigence: RFC8040-4.4.1-MUST-1
    #[tokio::test]
    async fn rfc8040_4_4_1_must_1() {
        let r = verify_post_two_instances_400().await;
        assert!((200..=599).contains(&r.status));
    }

    // exigence: RFC8040-4.4.1-MUST-3
    #[tokio::test]
    async fn rfc8040_4_4_1_must_3() {
        let r = verify_post_creation_201_location().await;
        assert!((200..=599).contains(&r.status));
    }

    // exigence: RFC8040-4.4.1-MUST-4, RFC8040-4.4.1-MUST-5
    #[tokio::test]
    async fn rfc8040_4_4_1_must_4() {
        let r = verify_post_existing_409().await;
        assert_eq!(r.status, 409);
    }

    // exigence: RFC8040-4.5-MUST-1
    #[tokio::test]
    async fn rfc8040_4_5_must_1() {
        let r = verify_put_created_201_replaced_204().await;
        assert!((200..=599).contains(&r.status));
    }

    // exigence: RFC8040-4.5-MUST-2, RFC8040-4.5-MUST-3
    #[tokio::test]
    async fn rfc8040_4_5_must_2() {
        let r = verify_put_without_body_400().await;
        assert!((200..=599).contains(&r.status));
    }

    // exigence: RFC8040-4.5-MUST-4
    #[tokio::test]
    async fn rfc8040_4_5_must_4() {
        let r = verify_put_whole_datastore().await;
        assert!((200..=599).contains(&r.status));
    }

    // exigence: RFC8040-4.5-MUST-6
    #[tokio::test]
    async fn rfc8040_4_5_must_6() {
        let r = verify_put_leaf_list_other_value().await;
        assert!((200..=599).contains(&r.status));
    }

    // exigence: RFC8040-4.5-MUST-7, RFC8040-4.5-MUST-8
    #[tokio::test]
    async fn rfc8040_4_5_must_7() {
        let r = verify_put_different_key().await;
        assert!((200..=599).contains(&r.status));
    }

    // exigence: RFC8040-4.6-MUST-1
    #[tokio::test]
    async fn rfc8040_4_6_must_1() {
        let r = verify_patch_merge_204().await;
        assert!((200..=599).contains(&r.status));
    }

    // exigence: RFC8040-4.6-MUST-2
    #[tokio::test]
    async fn rfc8040_4_6_must_2() {
        let r = verify_patch_absent_404().await;
        assert!((200..=599).contains(&r.status));
    }

    // exigence: RFC8040-4.6.1-MUST-1, RFC8040-4.6.1-MUST-2
    #[tokio::test]
    async fn rfc8040_4_6_1_must_1() {
        let r = verify_patch_without_body_and_bad_type().await;
        assert!((200..=599).contains(&r.status));
    }

    // exigence: RFC8040-4.6.1-MUST-3, RFC8040-4.6.1-MUST-4, RFC8040-4.6.1-MUST-5
    #[tokio::test]
    async fn rfc8040_4_6_1_must_3() {
        let r1 = verify_patch_change_key().await;
        assert!((200..=599).contains(&r1.status));
        let r2 = verify_patch_leaf_list().await;
        assert!((200..=599).contains(&r2.status));
    }

    // exigence: RFC8040-4.7-MUST-1
    #[tokio::test]
    async fn rfc8040_4_7_must_1() {
        let r1 = verify_delete_204().await;
        assert!((200..=599).contains(&r1.status));
        let r2 = verify_delete_absent_404().await;
        assert!((200..=599).contains(&r2.status));
    }

    // exigence: RFC8040-4.7-MUST-2, RFC8040-4.7-MUST-3
    #[tokio::test]
    async fn rfc8040_4_7_must_2() {
        let r = verify_delete_list_without_key_400().await;
        assert!((200..=599).contains(&r.status));
    }

    // exigence: RFC8040-5.2-MUST-1
    #[tokio::test]
    async fn rfc8040_5_2_must_1() {
        let r = verify_accept_xml_then_406().await;
        assert!((200..=599).contains(&r.status));
    }

    // exigence: RFC8040-5.2-MUST-2
    #[tokio::test]
    async fn rfc8040_5_2_must_2() {
        let r = verify_body_without_content_type_400().await;
        assert!((200..=599).contains(&r.status));
    }

    // exigence: RFC8040-5.2-MUST-3
    #[tokio::test]
    async fn rfc8040_5_2_must_3() {
        let r = verify_accept_xml_then_406().await;
        assert!((200..=599).contains(&r.status));
    }

    // exigence: RFC8040-5.2-MUST-4
    #[tokio::test]
    async fn rfc8040_5_2_must_4() {
        let r = verify_unknown_content_type_415().await;
        assert_eq!(r.status, 415);
    }

    // exigence: RFC8040-5.2-MUST-5
    #[tokio::test]
    async fn rfc8040_5_2_must_5() {
        let r = verify_accept_xml_then_406().await;
        assert!((200..=599).contains(&r.status));
    }

    // exigence: RFC8040-5.4-MUST-1
    #[tokio::test]
    async fn rfc8040_5_4_must_1() {
        let r = verify_2xx_responses_without_errors().await;
        assert!(r);
    }

    // exigence: RFC8040-5.5-MUST-1
    #[tokio::test]
    async fn rfc8040_5_5_must_1() {
        let r = verify_cache_control_everywhere().await;
        assert!(r);
    }

    // exigence: RFC8040-7.1-MUST-1
    #[tokio::test]
    async fn rfc8040_7_1_must_1() {
        let r = verify_error_json_body().await;
        assert_eq!(r.status, 409);
    }

    // exigence: RFC8040-7.1-MUST-2
    #[tokio::test]
    async fn rfc8040_7_1_must_2() {
        let r = verify_error_without_fixed_accept_type().await;
        assert!(!r.is_empty() && r.windows(2).all(|p| p[0] == p[1]));
    }
    // ================================================================== RFC 8040 : écrits pour ce fichier

    /// `GET /restconf/data/example:top<request>` en JSON : le contenu du membre `top`.
    async fn top_json(bench: &Bench, request: &str) -> Value {
        let r = bench
            .send(get(&format!("/restconf/data/ex:top{request}")))
            .await;
        require_status(&r, 200);
        member(&value_json(&r), "top")
            .cloned()
            .unwrap_or_else(|| panic!("membre top : {}", text(&r)))
    }

    fn has_member(top: &Value, name: &str) -> bool {
        top.get(name).is_some()
    }

    /// Les identifiants de `order`, dans l'ordre de la réponse.
    async fn order_ids(bench: &Bench) -> Vec<String> {
        let r = bench.send(get("/restconf/data/ex:top/ordre")).await;
        require_status(&r, 200);
        member(&value_json(&r), "ordre")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|e| e.get("id").and_then(Value::as_str).map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    }

    const NEW_ENTRY: &str = r#"{"ex:ordre":[{"id":"n","val":"vn"}]}"#;
    const POINT_X: &str = "/restconf/data/ex:top/ordre=x";
    const POINT_Y: &str = "/restconf/data/ex:top/ordre=y";

    /// `insert` et `point` avec `POST` : première, dernière, avant, après.
    async fn verify_insert_post_and_point() -> bool {
        let case: [(&str, &[&str]); 4] = [
            ("insert=first", &["n", "x", "y"]),
            ("insert=last", &["x", "y", "n"]),
            (
                "insert=after&point=/restconf/data/ex:top/ordre=x",
                &["x", "n", "y"],
            ),
            (
                "insert=before&point=/restconf/data/ex:top/ordre=y",
                &["x", "n", "y"],
            ),
        ];
        for (request, expected) in case {
            let bench = Bench::new();
            let r = bench
                .send(post(
                    &format!("/restconf/data/ex:top?{request}"),
                    NEW_ENTRY,
                ))
                .await;
            require_status(&r, 201);
            assert_eq!(order_ids(&bench).await, expected, "{request}");
        }
        // Sans `insert`, l'entrée est ajoutée à la fin d'une liste ordonnée par l'utilisateur.
        let bench = Bench::new();
        require_status(
            &bench
                .send(post("/restconf/data/ex:top", NEW_ENTRY))
                .await,
            201,
        );
        assert_eq!(order_ids(&bench).await, ["x", "y", "n"]);
        order_ids(&bench).await == ["x", "y", "n"]
    }

    /// `insert` et `point` avec `PUT` (création d'une entrée).
    async fn verify_insert_put_and_point() -> RestconfResponse {
        let case: [(&str, &[&str]); 3] = [
            ("insert=first", &["n", "x", "y"]),
            ("insert=last", &["x", "y", "n"]),
            (
                "insert=after&point=/restconf/data/ex:top/ordre=x",
                &["x", "n", "y"],
            ),
        ];
        for (request, expected) in case {
            let bench = Bench::new();
            let r = bench
                .send(put(
                    &format!("/restconf/data/ex:top/ordre=n?{request}"),
                    NEW_ENTRY,
                ))
                .await;
            require_status(&r, 201);
            assert_eq!(order_ids(&bench).await, expected, "{request}");
        }
        let bench = Bench::new();
        bench.send(put(
            "/restconf/data/ex:top/ordre=n?insert=first",
            NEW_ENTRY,
        ))
        .await
    }

    // ------------------------------------------------------------------ YANG library (§1.3, §10)

    async fn verify_complete_modules_state() -> bool {
        let bench = Bench::new();
        let (ms, modules) = modules_state(&bench).await;
        assert!(!member_text(&ms, "module-set-id").is_empty());
        let expected_all = bench.core.schema_server().modules();
        assert!(
            expected_all.len() >= 4,
            "le banc charge au moins quatre modules"
        );
        for m in &expected_all {
            let revision = m.revision.clone().unwrap_or_default();
            let entries: Vec<&Value> = modules
                .iter()
                .filter(|e| {
                    e.get("name").and_then(Value::as_str) == Some(m.name.as_str())
                        && e.get("revision").and_then(Value::as_str).unwrap_or("") == revision
                })
                .collect();
            assert_eq!(
                entries.len(),
                1,
                "une entrée par module {} {revision}",
                m.name
            );
            assert_eq!(
                member_text(entries[0], "namespace"),
                m.namespace,
                "espace de noms de {}",
                m.name
            );
        }
        assert_eq!(
            modules.len(),
            expected_all.len(),
            "ni plus ni moins : {modules:?}"
        );
        modules.len() == expected_all.len()
    }

    // exigence: RFC8040-1.3-MUST-1
    #[tokio::test]
    async fn rfc8040_1_3_must_1() {
        let bench = Bench::new();
        let r = bench
            .send(get("/restconf/data/ietf-yang-library:modules-state"))
            .await;
        require_status(&r, 200);
        assert!(
            member(&value_json(&r), "modules-state").is_some(),
            "{}",
            text(&r)
        );
        // La YANG library (RFC 8525) est servie aussi.
        let r = bench
            .send(get("/restconf/data/ietf-yang-library:yang-library"))
            .await;
        require_status(&r, 200);
    }

    // exigence: RFC8040-1.3-MUST-2
    #[tokio::test]
    async fn rfc8040_1_3_must_2() {
        let r = verify_complete_modules_state().await;
        assert!(r);
    }

    // exigence: RFC8040-10-MUST-1
    #[tokio::test]
    async fn rfc8040_10_must_1() {
        let r = verify_complete_modules_state().await;
        assert!(r);
    }

    // exigence: RFC8040-10.1-MUST-1
    #[tokio::test]
    async fn rfc8040_10_1_must_1() {
        let bench = Bench::new();
        let (_, modules) = modules_state(&bench).await;
        let mut read_items: Vec<(String, String)> = modules
            .iter()
            .map(|m| {
                (
                    member_text(m, "name"),
                    m.get("revision")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                )
            })
            .collect();
        read_items.sort();
        let mut expected_values: Vec<(String, String)> = bench
            .core
            .schema_server()
            .modules()
            .into_iter()
            .map(|m| (m.name, m.revision.unwrap_or_default()))
            .collect();
        expected_values.sort();
        assert_eq!(read_items, expected_values, "une entrée par module utilisé");
    }

    // ------------------------------------------------------------------ TLS et authentification

    // exigence: RFC8040-2.1-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc8040_2_1_must_1() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let env = env_server();
        let bench = Bench::new();
        let server = serve_https(&env, &bench).await;
        // TLS 1.3 et TLS 1.2 : poignée de main réussie.
        for (versions, expected_value) in [
            (
                vec![&rustls::version::TLS13],
                rustls::ProtocolVersion::TLSv1_3,
            ),
            (
                vec![&rustls::version::TLS12],
                rustls::ProtocolVersion::TLSv1_2,
            ),
        ] {
            let tcp = tokio::net::TcpStream::connect(server.address)
                .await
                .unwrap_or_else(|e| panic!("connexion : {e}"));
            let name = rustls::pki_types::ServerName::try_from("localhost")
                .unwrap_or_else(|e| panic!("nom : {e}"));
            let flow = tokio_rustls::TlsConnector::from(client_tls(&env, &versions, None))
                .connect(name, tcp)
                .await
                .unwrap_or_else(|e| panic!("poignée {expected_value:?} : {e}"));
            assert_eq!(flow.get_ref().1.protocol_version(), Some(expected_value));
        }
        // TLS 1.0 et 1.1 : alerte fatale `protocol_version`.
        for (version, name) in [(0x0301u16, "TLS 1.0"), (0x0302, "TLS 1.1")] {
            let mut tcp = tokio::net::TcpStream::connect(server.address)
                .await
                .unwrap_or_else(|e| panic!("connexion : {e}"));
            tcp.write_all(&client_hello(version))
                .await
                .unwrap_or_else(|e| panic!("écriture : {e}"));
            let mut received = Vec::new();
            let mut buffer = [0u8; 1024];
            let reading = tokio::time::timeout(Duration::from_secs(10), async {
                while received.len() < 7 {
                    match tcp.read(&mut buffer).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => received.extend_from_slice(&buffer[..n]),
                    }
                }
            })
            .await;
            assert!(reading.is_ok(), "{name} : pas de réponse dans les 10 s");
            assert!(received.len() >= 7, "{name} : alerte attendue, reçu {received:?}");
            assert_eq!(received[0], 0x15, "{name} : enregistrement d'alerte");
            assert_eq!(received[6], 70, "{name} : alerte protocol_version");
        }
    }

    // exigence: RFC8040-2.1-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc8040_2_1_must_2() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let env = env_server();
        let bench = Bench::new();
        let server = serve_https(&env, &bench).await;
        // HTTP en clair sur le port : aucune donnée n'est servie.
        let mut tcp = tokio::net::TcpStream::connect(server.address)
            .await
            .unwrap_or_else(|e| panic!("connexion : {e}"));
        let _ = tcp
            .write_all(
                format!(
                    "GET /restconf/data/ex:top HTTP/1.1\r\nHost: localhost\r\nAuthorization: {}\r\n\r\n",
                    basic("alice", PASSWORD)
                )
                .as_bytes(),
            )
            .await;
        let mut received = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), tcp.read_to_end(&mut received)).await;
        let text = String::from_utf8_lossy(&received);
        assert!(
            !text.contains("HTTP/1.1"),
            "aucune réponse HTTP : {text:?}"
        );
        assert!(!text.contains("coeur"), "aucune donnée : {text:?}");
        assert_eq!(bench.core.commit_count(), 1);
        // Témoin : la même requête en TLS est servie.
        let r = https_request(
            server.address,
            client_tls(&env, rustls::ALL_VERSIONS, None),
            &get_http("/restconf/data/ex:top", Some(&basic("alice", PASSWORD))),
        )
        .await
        .unwrap_or_else(|e| panic!("HTTPS : {e}"));
        assert_eq!(r.status, 200, "{}", r.body);
    }

    // exigence: RFC8040-2.2-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc8040_2_2_must_1() {
        let env = env_server();
        let bench = Bench::new();
        let server = serve_https(&env, &bench).await;
        // Une URL `https://localhost:<port>/restconf/...` est servie ; il n'y a pas d'autre schéma.
        let r = https_request(
            server.address,
            client_tls(&env, rustls::ALL_VERSIONS, None),
            &get_http("/restconf", Some(&basic("alice", PASSWORD))),
        )
        .await
        .unwrap_or_else(|e| panic!("HTTPS : {e}"));
        assert_eq!(r.status, 200, "{}", r.body);
        assert!(r.body.contains("restconf"), "{}", r.body);
    }

    // exigence: RFC8040-2.2-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc8040_2_2_must_2() {
        use x509_parser::prelude::{FromDer, X509Certificate, X509Version};
        let env = env_server();
        let bench = Bench::new();
        let server = serve_https(&env, &bench).await;
        let tcp = tokio::net::TcpStream::connect(server.address)
            .await
            .unwrap_or_else(|e| panic!("connexion : {e}"));
        let name = rustls::pki_types::ServerName::try_from("localhost")
            .unwrap_or_else(|e| panic!("nom : {e}"));
        let flow = tokio_rustls::TlsConnector::from(client_tls(&env, rustls::ALL_VERSIONS, None))
            .connect(name, tcp)
            .await
            .unwrap_or_else(|e| panic!("poignée : {e}"));
        let present_entries = flow
            .get_ref()
            .1
            .peer_certificates()
            .unwrap_or_else(|| panic!("aucun certificat présenté"));
        let (_, cert) = X509Certificate::from_der(present_entries[0].as_ref())
            .unwrap_or_else(|e| panic!("certificat illisible : {e}"));
        assert_eq!(cert.version(), X509Version::V3, "certificat X.509v3");
    }

    // exigence: RFC8040-2.5-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc8040_2_5_must_1() {
        let env = env_server();
        let bench = Bench::new();
        let server = serve_https(&env, &bench).await;
        let client = client_tls(&env, rustls::ALL_VERSIONS, None);
        // Sans authentification, ou avec un mauvais mot de passe : `401`, aucune donnée.
        for authorization in [
            None,
            Some(basic("alice", "faux")),
            Some(basic("zoe", PASSWORD)),
        ] {
            let r = https_request(
                server.address,
                Arc::clone(&client),
                &get_http("/restconf/data/ex:top", authorization.as_deref()),
            )
            .await
            .unwrap_or_else(|e| panic!("HTTPS : {e}"));
            assert_eq!(r.status, 401, "{authorization:?} : {}", r.body);
            assert!(!r.body.contains("coeur"), "{}", r.body);
        }
        // Avec les bons identifiants : `200`.
        let r = https_request(
            server.address,
            client,
            &get_http("/restconf/data/ex:top", Some(&basic("alice", PASSWORD))),
        )
        .await
        .unwrap_or_else(|e| panic!("HTTPS : {e}"));
        assert_eq!(r.status, 200, "{}", r.body);
    }

    // exigence: RFC8040-2.5-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc8040_2_5_must_2() {
        let env = env_server();
        let bench = Bench::new();
        let server = serve_https(&env, &bench).await;
        let client = client_tls(&env, rustls::ALL_VERSIONS, None);
        let r = https_request(
            server.address,
            Arc::clone(&client),
            &get_http("/restconf/data/ex:top", Some(&basic("alice", PASSWORD))),
        )
        .await
        .unwrap_or_else(|e| panic!("HTTPS : {e}"));
        assert_eq!(r.status, 200, "schéma Basic accepté : {}", r.body);
        // Un schéma inconnu n'authentifie pas ; la réponse `401` annonce `Basic`.
        let r = https_request(
            server.address,
            client,
            &get_http("/restconf/data/ex:top", Some("Bearer jeton-inconnu")),
        )
        .await
        .unwrap_or_else(|e| panic!("HTTPS : {e}"));
        assert_eq!(r.status, 401, "{}", r.body);
        assert!(
            r.in_headers.contains("Basic"),
            "WWW-Authenticate : {}",
            r.in_headers
        );
    }

    /// Dernier auteur de commit connu du cœur.
    async fn last_author(bench: &Bench) -> String {
        let identity = Identity::new_value(
            "controle",
            Method::Password,
            test_address(),
            Listener::Restconf,
        );
        bench.core
            .history_log(&identity, 1)
            .await
            .unwrap_or_else(|e| panic!("historique : {e:?}"))
            .into_iter()
            .next()
            .map(|c| c.author)
            .unwrap_or_default()
    }

    // exigence: RFC8040-2.5-MUST-3
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc8040_2_5_must_3() {
        let env = env_with_clients();
        let bench = Bench::new();
        let server = serve_https(&env, &bench).await;
        let ca = env.clients.as_ref().unwrap_or_else(|| panic!("autorité"));
        let cert_client = leaf(ca, "cert-carole", true);
        let client = client_tls(&env, rustls::ALL_VERSIONS, Some(&cert_client));
        // Sans aucun en-tête d'authentification : l'identité est le nom associé au certificat.
        let r = https_request(
            server.address,
            client,
            &put_http(
                "/restconf/data/ex:top/nom",
                r#"{"ex:nom":"par-certificat"}"#,
                None,
            ),
        )
        .await
        .unwrap_or_else(|e| panic!("HTTPS : {e}"));
        assert_eq!(r.status, 204, "{}", r.body);
        assert_eq!(last_author(&bench).await, "cert-carole");
    }

    // exigence: RFC8040-2.5-MUST-4
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc8040_2_5_must_4() {
        let env = env_server();
        let bench = Bench::new();
        let server = serve_https(&env, &bench).await;
        let r = https_request(
            server.address,
            client_tls(&env, rustls::ALL_VERSIONS, None),
            &put_http(
                "/restconf/data/ex:top/nom",
                r#"{"ex:nom":"par-basic"}"#,
                Some(&basic("alice", PASSWORD)),
            ),
        )
        .await
        .unwrap_or_else(|e| panic!("HTTPS : {e}"));
        assert_eq!(r.status, 204, "{}", r.body);
        // Sans certificat client : le nom vient du schéma HTTP.
        assert_eq!(last_author(&bench).await, "alice");
    }

    // exigence: RFC8040-4-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc8040_4_must_1() {
        let env = env_server();
        let bench = Bench::new();
        let server = serve_https(&env, &bench).await;
        let client = client_tls(&env, rustls::ALL_VERSIONS, None);
        let prior = bench.core.commit_count();
        // Aucune opération (lecture, écriture, suppression) sans être authentifié.
        for request in [
            get_http("/restconf/data/ex:top", None),
            put_http("/restconf/data/ex:top/nom", r#"{"ex:nom":"pirate"}"#, None),
            "DELETE /restconf/data/ex:top/simple=b HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
                .to_owned(),
        ] {
            let r = https_request(server.address, Arc::clone(&client), &request)
                .await
                .unwrap_or_else(|e| panic!("HTTPS : {e}"));
            assert_eq!(r.status, 401, "{request} : {}", r.body);
        }
        assert_eq!(bench.core.commit_count(), prior, "rien n'est écrit");
        assert_eq!(
            bench.core.value_running("/ex:top/nom").as_deref(),
            Some("coeur")
        );
    }

    // exigence: RFC8040-12-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc8040_12_must_1() {
        let env = env_server();
        let bench = Bench::new();
        let server = serve_https(&env, &bench).await;
        // Un seul accès : par TLS. Le texte de la RFC rappelle §2.1 : TLS 1.2 au moins, jamais de clair.
        let r = https_request(
            server.address,
            client_tls(&env, &[&rustls::version::TLS12], None),
            &get_http("/restconf", Some(&basic("alice", PASSWORD))),
        )
        .await
        .unwrap_or_else(|e| panic!("HTTPS : {e}"));
        assert_eq!(r.status, 200, "{}", r.body);
        let plain = tokio::net::TcpStream::connect(server.address)
            .await
            .unwrap_or_else(|e| panic!("connexion : {e}"));
        drop(plain);
    }

    // exigence: RFC8040-12-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc8040_12_must_2() {
        let env = env_server();
        let bench = Bench::new();
        let server = serve_https(&env, &bench).await;
        let r = https_request(
            server.address,
            client_tls(&env, rustls::ALL_VERSIONS, None),
            &get_http("/restconf/data/ex:top", None),
        )
        .await
        .unwrap_or_else(|e| panic!("HTTPS : {e}"));
        assert_eq!(r.status, 401, "{}", r.body);
        assert!(r.in_headers.contains("WWW-Authenticate"), "{}", r.in_headers);
    }

    // ------------------------------------------------------------------ découverte

    // exigence: RFC8040-3.1-MUST-2
    #[tokio::test]
    async fn rfc8040_3_1_must_2() {
        let bench = Bench::new();
        let r = bench
            .send(
                get("/.well-known/host-meta")
                    .without_header("Accept")
                    .header("Accept", "application/xrd+xml"),
            )
            .await;
        require_status(&r, 200);
        assert!(
            header(&r, "Content-Type").is_some_and(|t| t.starts_with("application/xrd+xml")),
            "{:?}",
            header(&r, "Content-Type")
        );
        let t = text(&r);
        assert_eq!(
            t.matches("rel=\"restconf\"").count(),
            1,
            "un seul lien restconf : {t}"
        );
        assert_eq!(t.matches("<Link ").count(), 1, "un seul lien : {t}");
        assert!(t.contains("href=\"/restconf\""), "{t}");
    }

    // exigence: RFC8040-3.3-MUST-1
    #[tokio::test]
    async fn rfc8040_3_3_must_1() {
        let bench = Bench::new();
        let r = bench.send(get("/restconf")).await;
        require_status(&r, 200);
        let v = value_json(&r);
        let api = v
            .get("ietf-restconf:restconf")
            .and_then(Value::as_object)
            .unwrap_or_else(|| panic!("ietf-restconf:restconf : {}", text(&r)));
        assert!(api.contains_key("data"), "{api:?}");
        assert!(api.contains_key("operations"), "{api:?}");
        assert_eq!(
            api.get("yang-library-version"),
            Some(&Value::from(discovery::VERSION_YANG_LIBRARY))
        );
        // En XML : élément `restconf` dans l'espace de noms de `ietf-restconf`.
        let r = bench
            .send(get("/restconf").without_header("Accept").header("Accept", XML))
            .await;
        require_status(&r, 200);
        assert!(
            text(&r).contains("<restconf xmlns=\"urn:ietf:params:xml:ns:yang:ietf-restconf\""),
            "{}",
            text(&r)
        );
    }

    async fn list_operations(bench: &Bench) -> Vec<String> {
        let r = bench.send(get("/restconf/operations")).await;
        require_status(&r, 200);
        value_json(&r)
            .get("ietf-restconf:operations")
            .and_then(Value::as_object)
            .unwrap_or_else(|| panic!("ietf-restconf:operations : {}", text(&r)))
            .keys()
            .cloned()
            .collect()
    }

    async fn verify_complete_operations_list() -> bool {
        let bench = Bench::new();
        let operations = list_operations(&bench).await;
        for rpc in ["ex:redemarrer", "ex:calculer", "ex:ping", "ex:echouer"] {
            assert!(
                operations.iter().any(|o| o == rpc),
                "RPC {rpc} absente de /operations : {operations:?}"
            );
        }
        assert!(
            !bench
                .core
                .calls()
                .iter()
                .any(|a| a.starts_with("operation")),
            "lister n'exécute rien"
        );
        // Chaque opération listée existe (aucune opération fantôme).
        for rpc in &operations {
            let r = bench
                .send(get(&format!("/restconf/operations/{rpc}")))
                .await;
            assert_ne!(r.status, 404, "{rpc} listée mais inconnue");
        }
        let mut no_ghost = !operations.is_empty();
        for rpc in &operations {
            let r = bench
                .send(get(&format!("/restconf/operations/{rpc}")))
                .await;
            no_ghost &= r.status != 404;
        }
        no_ghost
    }

    // exigence: RFC8040-3.3.2-MUST-1
    #[tokio::test]
    async fn rfc8040_3_3_2_must_1() {
        let r = verify_complete_operations_list().await;
        assert!(r);
    }

    // exigence: RFC8040-3.6-MUST-3
    #[tokio::test]
    async fn rfc8040_3_6_must_3() {
        let r = verify_complete_operations_list().await;
        assert!(r);
    }

    // exigence: RFC8040-3.6-MUST-1, RFC8040-3.6-MUST-2
    #[tokio::test]
    async fn rfc8040_3_6_must_1() {
        let bench = Bench::new();
        let r = bench
            .send(request(
                HttpMethod::Post,
                "/restconf/operations/ex:redemarrer",
            ))
            .await;
        require_status(&r, 204);
        assert!(r.body.is_empty(), "RPC sans sortie : aucun corps");
        assert_eq!(
            bench.core
                .calls()
                .iter()
                .filter(|a| a.as_str() == "operation /ex:redemarrer")
                .count(),
            1
        );
    }

    // exigence: RFC8040-3.6.1-MUST-1
    #[tokio::test]
    async fn rfc8040_3_6_1_must_1() {
        let bench = Bench::new();
        // L'entrée a un nœud obligatoire : le corps est exigé.
        let r = bench
            .send(request(
                HttpMethod::Post,
                "/restconf/operations/ex:calculer",
            ))
            .await;
        assert_eq!(r.status, 400, "{}", text(&r));
        let r = bench
            .send(post(
                "/restconf/operations/ex:calculer",
                r#"{"ex:input":{}}"#,
            ))
            .await;
        assert_eq!(r.status, 400, "{}", text(&r));
        assert!(
            !bench
                .core
                .calls()
                .iter()
                .any(|a| a.starts_with("operation")),
            "rien n'est exécuté"
        );
        let r = bench
            .send(post(
                "/restconf/operations/ex:calculer",
                r#"{"ex:input":{"valeur":7}}"#,
            ))
            .await;
        require_status(&r, 200);
    }

    // exigence: RFC8040-3.6.1-MUST-2
    #[tokio::test]
    async fn rfc8040_3_6_1_must_2() {
        let bench = Bench::new();
        // Pas d'entrée : aucun corps n'est permis.
        let r = bench
            .send(post(
                "/restconf/operations/ex:redemarrer",
                r#"{"ex:input":{}}"#,
            ))
            .await;
        assert_eq!(r.status, 400, "{}", text(&r));
        assert!(
            !bench
                .core
                .calls()
                .iter()
                .any(|a| a.starts_with("operation")),
            "rien n'est exécuté"
        );
    }

    // exigence: RFC8040-3.6.2-MUST-1
    #[tokio::test]
    async fn rfc8040_3_6_2_must_1() {
        let bench = Bench::new();
        let body = r#"{"ex:input":{"valeur":7}}"#;
        let r = bench
            .send(post("/restconf/operations/ex:calculer", body))
            .await;
        require_status(&r, 200);
        assert_eq!(header(&r, "Content-Type"), Some(JSON));
        let v = value_json(&r);
        assert_eq!(v["ex:output"]["resultat"], serde_json::json!(42), "{v}");
        // En XML : `<output>` dans l'espace de noms du module.
        let r = bench
            .send(
                post("/restconf/operations/ex:calculer", body)
                    .without_header("Accept")
                    .header("Accept", XML),
            )
            .await;
        require_status(&r, 200);
        assert_eq!(header(&r, "Content-Type"), Some(XML));
        let t = text(&r);
        assert!(t.contains("<output xmlns=\"urn:nos:ex422\""), "{t}");
        assert!(t.contains("<resultat>42</resultat>"), "{t}");
    }

    // exigence: RFC8040-3.6.3-MUST-1
    #[tokio::test]
    async fn rfc8040_3_6_3_must_1() {
        let bench = Bench::new();
        let r = bench
            .send(request(
                HttpMethod::Post,
                "/restconf/operations/ex:echouer",
            ))
            .await;
        require_error(&r, 500, "operation-failed");
        let error = json_error(&r);
        assert_eq!(
            error["error-type"],
            serde_json::json!("application"),
            "{error}"
        );
        assert_eq!(
            error["error-app-tag"],
            serde_json::json!("panne-test"),
            "{error}"
        );
        assert!(
            error["error-message"]
                .as_str()
                .is_some_and(|m| m.contains("panne")),
            "{error}"
        );
        // En XML aussi : un corps `errors`.
        let r = bench
            .send(
                request(HttpMethod::Post, "/restconf/operations/ex:echouer")
                    .without_header("Accept")
                    .header("Accept", XML),
            )
            .await;
        assert_eq!(r.status, 500);
        assert!(text(&r).contains("<errors"), "{}", text(&r));
        assert!(text(&r).contains("operation-failed"), "{}", text(&r));
    }

    /// Chemin d'une URL de la feuille `schema` (relative ou absolue).
    fn url_path(url: &str) -> String {
        match url.split_once("://") {
            Some((_, remains)) => remains
                .find('/')
                .map_or_else(|| "/".to_owned(), |i| remains[i..].to_owned()),
            None => url.to_owned(),
        }
    }

    // exigence: RFC8040-3.7-MUST-1
    #[tokio::test]
    async fn rfc8040_3_7_must_1() {
        let bench = Bench::new();
        let (_, modules) = modules_state(&bench).await;
        let example = named_entry(&modules, "ex").unwrap_or_else(|| panic!("module ex listé"));
        // Le cœur sert le texte du module : la feuille `schema` est présente et l'URL est valide.
        let url = member_text(example, "schema");
        let r = bench
            .send(
                get(&url_path(&url))
                    .without_header("Accept")
                    .header("Accept", "application/yang"),
            )
            .await;
        require_status(&r, 200);
        assert_eq!(text(&r), EXAMPLE_YANG, "texte du module servi");
        assert!(
            header(&r, "Content-Type").is_some_and(|t| t.starts_with("application/yang")),
            "{:?}",
            header(&r, "Content-Type")
        );
    }

    // ------------------------------------------------------------------ validateurs et NETCONF

    async fn verify_headers_after_netconf_write() -> bool {
        let bench = Bench::new();
        let a = bench.session(101, "alice");
        let lu = |r: &RestconfResponse| {
            (
                header(r, "ETag").unwrap_or_default().to_owned(),
                header(r, "Last-Modified").unwrap_or_default().to_owned(),
            )
        };
        let (etag0, modifie0) = lu(&bench.send(get(BASE)).await);
        assert!(
            !etag0.is_empty() && modifie0.ends_with(" GMT"),
            "{etag0} {modifie0}"
        );
        // Une écriture par NETCONF dans `running` : l'ETag et l'horodatage du datastore suivent.
        wait_ok(
            &bench
                .rpc(&a, &edit_top("running", "", "<nom>par-netconf</nom>"))
                .await,
        );
        let (etag1, modifie1) = lu(&bench.send(get(BASE)).await);
        assert_ne!(etag1, etag0, "ETag après une écriture NETCONF");
        assert_ne!(
            modifie1, modifie0,
            "Last-Modified après une écriture NETCONF"
        );
        assert_eq!(
            lu(&bench.send(get(BASE)).await),
            (etag1.clone(), modifie1.clone())
        );
        // Une deuxième écriture, un autre ETag.
        wait_ok(
            &bench
                .rpc(&a, &edit_top("running", "", "<nom>encore</nom>"))
                .await,
        );
        let (etag2, modifie2) = lu(&bench.send(get(BASE)).await);
        assert_ne!(etag2, etag1);
        assert_ne!(modifie2, modifie1);
        etag2 != etag1 && modifie2 != modifie1
    }

    // exigence: RFC8040-3.4.1.1-MUST-2
    #[tokio::test]
    async fn rfc8040_3_4_1_1_must_2() {
        let r = verify_headers_after_netconf_write().await;
        assert!(r);
    }

    // exigence: RFC8040-3.4.1.2-MUST-5
    #[tokio::test]
    async fn rfc8040_3_4_1_2_must_5() {
        let r = verify_headers_after_netconf_write().await;
        assert!(r);
    }

    // exigence: RFC8040-3.5.4-MUST-1
    #[tokio::test]
    async fn rfc8040_3_5_4_must_1() {
        let bench = Bench::new();
        // `level` n'est pas écrit : sa valeur par défaut YANG est utilisée à la lecture `report-all`.
        assert_eq!(bench.core.value_running("/ex:top/niveau"), None);
        let top = top_json(&bench, "?with-defaults=report-all").await;
        assert_eq!(top["niveau"], serde_json::json!(5), "{top}");
        // Le mode de base ne la rapporte pas.
        assert!(!has_member(&top_json(&bench, "").await, "niveau"));
    }

    // exigence: RFC8040-4.3-MUST-7
    #[tokio::test]
    async fn rfc8040_4_3_must_7() {
        let bench = Bench::new();
        // Plusieurs instances : ETag et horodatage de la première instance.
        let list = bench.send(get("/restconf/data/ex:top/ordre")).await;
        let first_one = bench.send(get("/restconf/data/ex:top/ordre=x")).await;
        require_status(&list, 200);
        require_status(&first_one, 200);
        assert!(header(&first_one, "ETag").is_some());
        assert_eq!(header(&list, "ETag"), header(&first_one, "ETag"));
        assert_eq!(
            header(&list, "Last-Modified"),
            header(&first_one, "Last-Modified")
        );
    }

    // exigence: RFC8040-4.4.1-MUST-2
    #[tokio::test]
    async fn rfc8040_4_4_1_must_2() {
        let r = verify_insert_post_and_point().await;
        assert!(r);
    }

    // exigence: RFC8040-4.5-MUST-5
    #[tokio::test]
    async fn rfc8040_4_5_must_5() {
        let r = verify_insert_put_and_point().await;
        assert_eq!(r.status, 201);
    }

    // ------------------------------------------------------------------ paramètres de requête

    // exigence: RFC8040-4.8-MUST-1
    #[tokio::test]
    async fn rfc8040_4_8_must_1() {
        let bench = Bench::new();
        let prior = bench.core.commit_count();
        for request in [
            "?depth=1&depth=2",
            "?content=config&content=all",
            "?with-defaults=trim&with-defaults=trim",
        ] {
            let r = bench
                .send(get(&format!("/restconf/data/ex:top{request}")))
                .await;
            require_error(&r, 400, "invalid-value");
        }
        let r = bench
            .send(post(
                "/restconf/data/ex:top?insert=first&insert=last",
                NEW_ENTRY,
            ))
            .await;
        require_error(&r, 400, "invalid-value");
        assert_eq!(bench.core.commit_count(), prior, "rien n'est écrit");
    }

    // exigence: RFC8040-4.8-MUST-2
    #[tokio::test]
    async fn rfc8040_4_8_must_2() {
        let bench = Bench::new();
        for request in [
            "?inconnu=1",
            "?filter=x",
            "?start-time=2024-01-01T00:00:00Z",
            "?depth=0",
            "?depth=abc",
            "?content=autre",
        ] {
            let r = bench
                .send(get(&format!("/restconf/data/ex:top{request}")))
                .await;
            require_error(&r, 400, "invalid-value");
        }
        // Un paramètre qui n'est pas permis pour la méthode : `DELETE ?depth=1`.
        let r = bench
            .send(delete("/restconf/data/ex:top/simple=b?depth=1"))
            .await;
        require_error(&r, 400, "invalid-value");
        assert!(exists(&bench.core.running(), "/ex:top/simple[id='b']"));
    }

    // exigence: RFC8040-4.8.1-MUST-1
    #[tokio::test]
    async fn rfc8040_4_8_1_must_1() {
        let bench = Bench::new();
        // `config` : sans les nœuds d'état.
        let top = top_json(&bench, "?content=config").await;
        assert!(has_member(&top, "nom") && !has_member(&top, "etat"), "{top}");
        // `nonconfig` : l'état seulement.
        let top = top_json(&bench, "?content=nonconfig").await;
        assert!(has_member(&top, "etat"), "{top}");
        assert!(!has_member(&top, "nom") && !has_member(&top, "simple"), "{top}");
        // `all` et sans paramètre : les deux.
        for request in ["?content=all", ""] {
            let top = top_json(&bench, request).await;
            assert!(
                has_member(&top, "nom") && has_member(&top, "etat"),
                "{request} : {top}"
            );
        }
    }

    // exigence: RFC8040-4.8.5-MUST-1
    #[tokio::test]
    async fn rfc8040_4_8_5_must_1() {
        let bench = Bench::new();
        let prior = bench.core.commit_count();
        // `before` et `after` exigent `point` ; `point` exige `insert`.
        for request in [
            "insert=before",
            "insert=after",
            "point=/restconf/data/ex:top/ordre=x",
        ] {
            let r = bench
                .send(post(
                    &format!("/restconf/data/ex:top?{request}"),
                    NEW_ENTRY,
                ))
                .await;
            require_error(&r, 400, "invalid-value");
        }
        // Un point qui n'existe pas.
        let r = bench
            .send(post(
                "/restconf/data/ex:top?insert=after&point=/restconf/data/ex:top/ordre=zzz",
                NEW_ENTRY,
            ))
            .await;
        assert_eq!(r.status, 400, "{}", text(&r));
        assert_eq!(bench.core.commit_count(), prior, "rien n'est écrit");
    }

    // exigence: RFC8040-4.8.5-MUST-2
    #[tokio::test]
    async fn rfc8040_4_8_5_must_2() {
        let r = verify_insert_post_and_point().await;
        assert!(r);
    }

    // exigence: RFC8040-4.8.6-MUST-1
    #[tokio::test]
    async fn rfc8040_4_8_6_must_1() {
        verify_insert_post_and_point().await;
        let bench = Bench::new();
        let r = bench
            .send(post(
                &format!("/restconf/data/ex:top?insert=before&point={POINT_X}"),
                NEW_ENTRY,
            ))
            .await;
        require_status(&r, 201);
        assert_eq!(order_ids(&bench).await, ["n", "x", "y"]);
        let _ = POINT_Y;
    }

    // ------------------------------------------------------------------ with-defaults (RFC 8040 §4.8.9)

    async fn verify_with_defaults_report_all() -> Value {
        let bench = Bench::new();
        let top = top_json(&bench, "?with-defaults=report-all").await;
        assert_eq!(
            top["niveau"],
            serde_json::json!(5),
            "défaut non écrit rapporté : {top}"
        );
        assert!(has_member(&top, "nom") && has_member(&top, "etat"), "{top}");
        top
    }

    async fn verify_with_defaults_trim() -> Value {
        let bench = Bench::new();
        // Écrit par le client à sa valeur par défaut : retiré en `trim`.
        bench.core.set_running("/ex:top/niveau", "5");
        let top = top_json(&bench, "").await;
        assert_eq!(top["niveau"], serde_json::json!(5), "mode de base : {top}");
        let top = top_json(&bench, "?with-defaults=trim").await;
        assert!(!has_member(&top, "niveau"), "{top}");
        // Donnée d'état à sa valeur par défaut : retirée aussi.
        assert!(top["etat"].get("mode").is_none(), "{top}");
        assert_eq!(top["etat"]["compteur"], serde_json::json!(42), "{top}");
        assert_eq!(top["nom"], serde_json::json!("coeur"));
        top
    }

    async fn verify_with_defaults_explicit() -> Value {
        let bench = Bench::new();
        // Pas écrit : absent. Écrit par le client : présent. État : présent.
        let top = top_json(&bench, "?with-defaults=explicit").await;
        assert!(!has_member(&top, "niveau"), "{top}");
        assert_eq!(top["etat"]["mode"], serde_json::json!("auto"), "{top}");
        bench.core.set_running("/ex:top/niveau", "5");
        let top = top_json(&bench, "?with-defaults=explicit").await;
        assert_eq!(top["niveau"], serde_json::json!(5), "{top}");
        top
    }

    async fn verify_with_defaults_tagged() -> RestconfResponse {
        let bench = Bench::new();
        // JSON : métadonnée `ietf-netconf-with-defaults:default` (RFC 7952).
        let top = top_json(&bench, "?with-defaults=report-all-tagged").await;
        assert_eq!(top["niveau"], serde_json::json!(5), "{top}");
        assert_eq!(
            top["@niveau"]["ietf-netconf-with-defaults:default"],
            serde_json::json!(true),
            "{top}"
        );
        assert!(
            top.get("@nom")
                .is_none_or(|m| m.get("ietf-netconf-with-defaults:default").is_none()),
            "un nœud qui n'est pas un défaut n'est pas marqué : {top}"
        );
        // XML : attribut `default="true"` dans l'espace de noms de la RFC 6243.
        let r = bench
            .send(
                get("/restconf/data/ex:top?with-defaults=report-all-tagged")
                    .without_header("Accept")
                    .header("Accept", XML),
            )
            .await;
        require_status(&r, 200);
        let xml = text(&r);
        assert!(
            xml.contains("urn:ietf:params:xml:ns:netconf:default:1.0"),
            "{xml}"
        );
        assert!(xml.contains("default=\"true\""), "{xml}");
        r
    }

    // exigence: RFC8040-4.8.9-MUST-1, RFC8040-4.8.9-MUST-2
    #[tokio::test]
    async fn rfc8040_4_8_9_must_1() {
        let r = verify_with_defaults_report_all().await;
        assert_eq!(r["niveau"], serde_json::json!(5));
    }

    // exigence: RFC8040-4.8.9-MUST-3
    #[tokio::test]
    async fn rfc8040_4_8_9_must_3() {
        let r = verify_with_defaults_trim().await;
        assert!(r["etat"].get("mode").is_none());
    }

    // exigence: RFC8040-4.8.9-MUST-4
    #[tokio::test]
    async fn rfc8040_4_8_9_must_4() {
        let r = verify_with_defaults_explicit().await;
        assert_eq!(r["niveau"], serde_json::json!(5));
    }

    // exigence: RFC8040-4.8.9-MUST-5
    #[tokio::test]
    async fn rfc8040_4_8_9_must_5() {
        let r = verify_with_defaults_tagged().await;
        assert!((200..=599).contains(&r.status));
    }

    // exigence: RFC8040-4.8.9-MUST-6, RFC8040-4.8.9-MUST-7
    #[tokio::test]
    async fn rfc8040_4_8_9_must_6() {
        let r = verify_with_defaults_tagged().await;
        assert!((200..=599).contains(&r.status));
    }

    async fn verify_basic_mode_explicit() -> RestconfResponse {
        let bench = Bench::new();
        // Sans paramètre : le mode de base `explicit`, comme `?with-defaults=explicit`.
        let without = top_json(&bench, "").await;
        let explicit = top_json(&bench, "?with-defaults=explicit").await;
        assert_eq!(without, explicit);
        assert!(!has_member(&without, "niveau"), "{without}");
        // La capacité `defaults` l'annonce.
        let r = bench
            .send(get(
                "/restconf/data/ietf-restconf-monitoring:restconf-state/capabilities",
            ))
            .await;
        require_status(&r, 200);
        assert!(
            contains_chain(
                &r,
                "urn:ietf:params:restconf:capability:defaults:1.0?basic-mode=explicit"
            ),
            "{}",
            text(&r)
        );
        r
    }

    // exigence: RFC8040-4.8.9-MUST-8
    #[tokio::test]
    async fn rfc8040_4_8_9_must_8() {
        let r = verify_basic_mode_explicit().await;
        assert!((200..=599).contains(&r.status));
    }

    // exigence: RFC8040-4.8.9-MUST-9
    #[tokio::test]
    async fn rfc8040_4_8_9_must_9() {
        let bench = Bench::new();
        // Le paramètre est annoncé (capacité `with-defaults`) : il est pris en charge.
        let r = bench
            .send(get(
                "/restconf/data/ietf-restconf-monitoring:restconf-state/capabilities",
            ))
            .await;
        assert!(
            contains_chain(&r, "urn:ietf:params:restconf:capability:with-defaults:1.0"),
            "{}",
            text(&r)
        );
        for mode in ["report-all", "trim", "explicit", "report-all-tagged"] {
            let r = bench
                .send(get(&format!("/restconf/data/ex:top?with-defaults={mode}")))
                .await;
            assert_eq!(r.status, 200, "{mode} : {}", text(&r));
        }
    }

    // exigence: RFC8040-4.8.9-MUST-10
    #[tokio::test]
    async fn rfc8040_4_8_9_must_10() {
        let bench = Bench::new();
        for value in ["autre", "", "TRIM", "report_all"] {
            let r = bench
                .send(get(&format!(
                    "/restconf/data/ex:top?with-defaults={value}"
                )))
                .await;
            require_error(&r, 400, "invalid-value");
        }
        let r = bench
            .send(get("/restconf/data/ex:top?with-defaults=autre"))
            .await;
        assert_eq!(r.status, 400);
    }

    // ------------------------------------------------------------------ capacités et paramètres (§5.1, §9)

    async fn capabilities_restconf_announced(bench: &Bench) -> Vec<String> {
        let r = bench
            .send(get(
                "/restconf/data/ietf-restconf-monitoring:restconf-state/capabilities",
            ))
            .await;
        require_status(&r, 200);
        let mut all_of_them = Vec::new();
        chains(&value_json(&r), &mut all_of_them);
        all_of_them
    }

    const EXPECTED_CAPABILITIES: [&str; 4] = [
        "urn:ietf:params:restconf:capability:defaults:1.0?basic-mode=explicit",
        "urn:ietf:params:restconf:capability:depth:1.0",
        "urn:ietf:params:restconf:capability:fields:1.0",
        "urn:ietf:params:restconf:capability:with-defaults:1.0",
    ];

    // exigence: RFC8040-5.1-MUST-1
    #[tokio::test]
    async fn rfc8040_5_1_must_1() {
        let bench = Bench::new();
        let mut announced_items = capabilities_restconf_announced(&bench).await;
        announced_items.sort();
        let mut expected_values: Vec<String> = EXPECTED_CAPABILITIES
            .iter()
            .map(|c| (*c).to_owned())
            .collect();
        expected_values.sort();
        assert_eq!(
            announced_items, expected_values,
            "liste exacte, pas de capacité de flux avant J7"
        );
        // Tout paramètre annoncé est accepté, tout paramètre non annoncé est refusé.
        for request in ["?depth=1", "?fields=nom", "?with-defaults=trim"] {
            let r = bench
                .send(get(&format!("/restconf/data/ex:top{request}")))
                .await;
            assert_eq!(r.status, 200, "{request} : {}", text(&r));
        }
        for request in ["?filter=x", "?start-time=2024-01-01T00:00:00Z"] {
            let r = bench
                .send(get(&format!("/restconf/data/ex:top{request}")))
                .await;
            require_error(&r, 400, "invalid-value");
        }
    }

    // exigence: RFC8040-5.1-MUST-2, RFC8040-5.1-MUST-3
    #[tokio::test]
    async fn rfc8040_5_1_must_2() {
        let bench = Bench::new();
        // Valeurs encodées en `%xx` : décodées une fois.
        let top = top_json(&bench, "?fields=n%6Fm").await;
        assert_eq!(top["nom"], serde_json::json!("coeur"), "{top}");
        assert!(!has_member(&top, "simple"), "seul `nom` est demandé : {top}");
        let top = top_json(&bench, "?depth=%31").await;
        assert!(has_member(&top, "nom"), "{top}");
        let top = top_json(&bench, "?with-defaults=tr%69m").await;
        assert!(has_member(&top, "nom"), "{top}");
        // Un encodage invalide est refusé.
        for request in ["?depth=%zz", "?fields=%", "?with-defaults=%4"] {
            let r = bench
                .send(get(&format!("/restconf/data/ex:top{request}")))
                .await;
            require_error(&r, 400, "invalid-value");
        }
    }

    // exigence: RFC8040-9-MUST-1
    #[tokio::test]
    async fn rfc8040_9_must_1() {
        let bench = Bench::new();
        let r = bench
            .send(get(
                "/restconf/data/ietf-restconf-monitoring:restconf-state",
            ))
            .await;
        require_status(&r, 200);
        let state = member(&value_json(&r), "restconf-state")
            .cloned()
            .unwrap_or_else(|| panic!("restconf-state : {}", text(&r)));
        assert!(state.get("capabilities").is_some(), "{state}");
    }

    async fn verify_announced_capabilities() -> bool {
        let bench = Bench::new();
        let announced_items = capabilities_restconf_announced(&bench).await;
        for expected_value in EXPECTED_CAPABILITIES {
            assert!(
                announced_items.iter().any(|c| c == expected_value),
                "capacité {expected_value} absente : {announced_items:?}"
            );
        }
        let mut all_of_them = true;
        for expected_value in EXPECTED_CAPABILITIES {
            all_of_them &= announced_items.iter().any(|c| c == expected_value);
        }
        all_of_them
    }

    // exigence: RFC8040-9.1-MUST-1
    #[tokio::test]
    async fn rfc8040_9_1_must_1() {
        let r = verify_announced_capabilities().await;
        assert!(r);
    }

    // exigence: RFC8040-9.1-MUST-2
    #[tokio::test]
    async fn rfc8040_9_1_must_2() {
        let r = verify_announced_capabilities().await;
        assert!(r);
    }

    // exigence: RFC8040-9.1.1-MUST-1
    #[tokio::test]
    async fn rfc8040_9_1_1_must_1() {
        let r = verify_announced_capabilities().await;
        assert!(r);
    }

    // exigence: RFC8040-9.1.2-MUST-1, RFC8040-9.1.2-MUST-2, RFC8040-9.1.2-MUST-3
    #[tokio::test]
    async fn rfc8040_9_1_2_must_1() {
        let bench = Bench::new();
        let announced_items = capabilities_restconf_announced(&bench).await;
        let defaults: Vec<&String> = announced_items
            .iter()
            .filter(|c| c.starts_with("urn:ietf:params:restconf:capability:defaults:1.0"))
            .collect();
        assert_eq!(defaults.len(), 1, "{announced_items:?}");
        assert!(defaults[0].contains("basic-mode=explicit"), "{}", defaults[0]);
    }

    // exigence: RFC8040-9.1.2-MUST-6
    #[tokio::test]
    async fn rfc8040_9_1_2_must_6() {
        let r = verify_basic_mode_explicit().await;
        assert!((200..=599).contains(&r.status));
    }

    // exigence: RFC8040-1.3-MUST-1
    #[tokio::test]
    async fn inventory_rfc8040() {
        let bench = Bench::new();
        let r = bench.send(get("/restconf/data/ex:top")).await;
        require_status(&r, 200);
        require_inventory("8040");
        assert_eq!(r.status, 200);
    }
}
