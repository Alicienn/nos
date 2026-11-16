//! Tests de conformité verrouillés (WP422T) : RFC 6242 (NETCONF sur SSH), par le serveur SSH réel
//! (`start_ssh_server`, contrat WP402 §2 et §4) et un client SSH brut (`russh`).
//!
//! Banc en mémoire : `Core` de test derrière `OperationsNetconf`, serveur SSH sur un port libre de
//! `127.0.0.1`, clé d'hôte générée pendant le test. Le client brut écrit les octets des trames
//! (`]]>]]>` en 1.0, morceaux en 1.1) à la main : il ne dépend d'aucun code du serveur.

// exigence-na: RFC6242-6-MUST-1 règle du client (vérifier la clé d'hôte du serveur) : aucune règle côté serveur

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
    use nos_north::netconf_server::operations::OperationsNetconf;
    use nos_north::netconf_server::session::{
        SshAlgorithms, HostKey, ConfigSsh, SshServer, Subsystem, RpcProcessing,
        start_ssh_server,
    };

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
    use russh::keys::PrivateKey;
    use russh::keys::ssh_key::LineEnding;
    use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};

    // ------------------------------------------------------------------ constantes

    const NS_BASE: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";
    const NS_YANG: &str = "urn:ietf:params:xml:ns:yang:1";
    const NS_WD: &str = "urn:ietf:params:xml:ns:netconf:default:1.0";
    const NS_EXAMPLE: &str = "urn:nos:ex422";

    const PASSWORD: &str = "mdp-test-wp422t";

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

        fn applied_list(&self) -> Vec<Applied> {
            self.acquire_lock().applied_list.clone()
        }

        fn lock(&self, datastore: Datastore) -> Option<NorthboundLock> {
            self.acquire_lock().locks.get(datastore.name()).cloned()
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

    impl Bench {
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

        async fn stop(self) {
            self.server.stop().await;
            let _ = std::fs::remove_dir_all(&self.folder);
        }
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

    // ================================================================== RFC 6242

    // exigence: RFC6242-3-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6242_3_must_1() {
        let bench = SshBench::start().await;
        // Témoin : un nom ordinaire obtient son hello.
        let probe = bench.dialog("alice", &[BASE_10, BASE_11]).await;
        assert!(probe.received().contains("<session-id>"), "{}", probe.received());
        // Un nom que XML ne sait pas représenter (octet de contrôle, `<`) coupe la session.
        for name in ["ali\u{1}ce", "ali<ce"] {
            let mut hello_received = false;
            if let Ok(mut raw) = Raw::netconf(bench.port(), name, PASSWORD).await {
                hello_received = raw.wait_marker(END_10, Duration::from_secs(3)).await
                    && raw.received().contains("<hello");
                assert!(
                    raw.wait_end(Duration::from_secs(5)).await,
                    "la session de {name:?} doit être coupée"
                );
            }
            assert!(!hello_received, "aucun hello pour le nom {name:?}");
        }
        bench.stop().await;
    }

    // exigence: RFC6242-3-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6242_3_must_2() {
        assert_eq!(nos_north::tls::PORT_NETCONF, 830);
        let bench = SshBench::start().await;
        // Le sous-système `netconf` ouvre une session NETCONF...
        let raw = bench.dialog("alice", &[BASE_10, BASE_11]).await;
        assert!(raw.received().contains("<hello"), "{}", raw.received());
        // ... un autre sous-système est refusé.
        let handle = open_ssh(bench.port(), "alice", PASSWORD)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        let channel = handle
            .channel_open_session()
            .await
            .unwrap_or_else(|e| panic!("canal : {e}"));
        let request = channel.request_subsystem(true, "sftp").await;
        let mut other = Raw {
            _handle: handle,
            channel,
            everything: Vec::new(),
            end: false,
        };
        other.wait_end(Duration::from_secs(5)).await;
        assert!(
            request.is_err() || other.end || !other.received().contains("<hello"),
            "sous-système sftp refusé"
        );
        assert!(!other.received().contains("<hello"), "{}", other.received());
        bench.stop().await;
    }

    // exigence: RFC6242-4.1-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6242_4_1_must_1() {
        let bench = SshBench::start().await;
        let mut raw = Raw::netconf(bench.port(), "alice", PASSWORD)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(
            raw.wait_marker(END_10, Duration::from_secs(10)).await,
            "hello du serveur : {}",
            raw.received()
        );
        let received = raw.received();
        assert!(received.contains("<hello"), "{received}");
        assert!(received.trim_end().ends_with("]]>]]>"), "{received}");
        assert_eq!(received.matches("]]>]]>").count(), 1, "{received}");
        bench.stop().await;
    }

    // exigence: RFC6242-4.2-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6242_4_2_must_1() {
        let bench = SshBench::start().await;
        let case: [(&str, &[u8]); 5] = [
            ("taille 0", b"\n#0\n"),
            ("taille > 4294967295", b"\n#4294967296\n"),
            ("taille négative", b"\n#-5\n"),
            ("taille vide", b"\n#\n"),
            ("pas d'en-tête de morceau", b"<rpc/>"),
        ];
        for (name, bytes) in case {
            let mut raw = bench.dialog("alice", &[BASE_10, BASE_11]).await;
            assert!(raw.send(bytes).await);
            assert!(
                raw.wait_end(Duration::from_secs(8)).await,
                "{name} : le canal doit se fermer"
            );
            assert!(!raw.received().contains("<ok/>"), "{name}");
        }
        bench.stop().await;
    }

    // exigence: RFC6242-4.2-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6242_4_2_must_2() {
        let limits = ListenerLimits {
            message_max_size: 4096,
            ..ListenerLimits::default()
        };
        let bench = SshBench::start_with(limits).await;
        let block = vec![b'a'; 5000];
        for case in ["taille maximale annoncée", "un gros morceau", "mode 1.0"] {
            let capabilities: &[&str] = if case == "mode 1.0" {
                &[BASE_10]
            } else {
                &[BASE_10, BASE_11]
            };
            let mut raw = bench.dialog("alice", capabilities).await;
            let brand = raw.everything.len();
            match case {
                "taille maximale annoncée" => {
                    raw.send(b"\n#4294967295\n").await;
                    raw.send(&block).await;
                    raw.send(&block).await;
                }
                "un gros morceau" => {
                    raw.send(b"\n#100000\n").await;
                    for _ in 0..20 {
                        if !raw.send(&block).await {
                            break;
                        }
                    }
                }
                _ => {
                    for _ in 0..5 {
                        if !raw.send(&block).await {
                            break;
                        }
                    }
                }
            }
            assert!(
                raw.wait_end(Duration::from_secs(10)).await,
                "{case} : la session doit se fermer, sans débordement"
            );
            let received = String::from_utf8_lossy(&raw.everything[brand..]).into_owned();
            assert!(!received.contains("<ok/>"), "{case}");
            if received.contains("rpc-error") {
                assert!(received.contains("too-big"), "{case} : {received}");
            }
        }
        bench.stop().await;
    }

    // exigence: RFC6242-4.3-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6242_4_3_must_1() {
        let bench = SshBench::start().await;
        // Le client n'annonce que `base:1.0` : le serveur parle en 1.0, chaque message finit par ]]>]]>.
        let mut raw = bench.dialog("alice", &[BASE_10]).await;
        for (n, id) in ["1", "2"].into_iter().enumerate() {
            let mut message = rpc_raw(id, "<get/>").into_bytes();
            message.extend_from_slice(END_10);
            assert!(raw.send(&message).await);
            assert!(
                wait_marks(&mut raw, n + 2, Duration::from_secs(10)).await,
                "réponse {id} : {}",
                raw.received()
            );
        }
        let received = raw.received();
        assert_eq!(received.matches("<rpc-reply").count(), 2, "{received}");
        assert_eq!(received.matches("]]>]]>").count(), 3, "hello et deux réponses");
        assert!(received.trim_end().ends_with("]]>]]>"), "{received}");
        bench.stop().await;
    }

    /// `close-session` suivi, dans la même écriture, d'une écriture de configuration.
    async fn close_session_then_write(bench: &SshBench) -> Raw {
        let mut raw = bench.dialog("alice", &[BASE_10]).await;
        let mut batch = rpc_raw("1", "<close-session/>").into_bytes();
        batch.extend_from_slice(END_10);
        batch.extend_from_slice(
            rpc_raw("2", &edit_top("running", "", "<nom>pirate</nom>")).as_bytes(),
        );
        batch.extend_from_slice(END_10);
        assert!(raw.send(&batch).await);
        assert!(
            raw.wait_end(Duration::from_secs(8)).await,
            "le canal doit se fermer après close-session"
        );
        raw
    }

    // exigence: RFC6242-5-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6242_5_must_1() {
        let bench = SshBench::start().await;
        let raw = close_session_then_write(&bench).await;
        // Le serveur répond `<ok/>` à close-session, puis ferme la session.
        let received = raw.received();
        assert!(received.contains("message-id=\"1\""), "{received}");
        assert!(received.contains("<ok/>"), "{received}");
        bench.stop().await;
    }

    // exigence: RFC6242-5-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6242_5_must_2() {
        let bench = SshBench::start().await;
        let raw = close_session_then_write(&bench).await;
        let received = raw.received();
        assert!(received.contains("<ok/>"), "{received}");
        assert!(
            !received.contains("message-id=\"2\""),
            "aucune autre réponse : {received}"
        );
        // Rien n'a été traité après close-session.
        assert_eq!(
            bench.bench.core.value_running("/ex:top/nom").as_deref(),
            Some("coeur")
        );
        assert!(bench.bench.core.applied_list().is_empty());
        bench.stop().await;
    }

    // exigence: RFC6242-6-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6242_6_must_2() {
        let bench = SshBench::start().await;
        for bogus in ["faux-1", "faux-2"] {
            let outcome = open_ssh(bench.port(), "alice", bogus).await;
            assert!(outcome.is_err(), "mauvais mot de passe refusé");
        }
        // Aucun échange de données avant l'authentification : aucune session, aucun hello.
        assert_eq!(bench.bench.context.sessions.count(), 0);
        let config = Arc::new(russh::client::Config::default());
        let mut handle = russh::client::connect(config, ("127.0.0.1", bench.port()), Handle)
            .await
            .unwrap_or_else(|e| panic!("connexion : {e}"));
        let attempt = handle.authenticate_password("alice", "faux-3").await;
        assert!(attempt.map(|r| !r.success()).unwrap_or(true));
        if let Ok(channel) = handle.channel_open_session().await {
            let _ = channel.request_subsystem(true, "netconf").await;
            let mut raw = Raw {
                _handle: handle,
                channel,
                everything: Vec::new(),
                end: false,
            };
            while raw.pump(Duration::from_millis(1500)).await {}
            assert!(raw.everything.is_empty(), "{}", raw.received());
        }
        // Témoin : avec le bon mot de passe, la session s'ouvre.
        let ok = bench.dialog("alice", &[BASE_10, BASE_11]).await;
        assert!(ok.received().contains("<hello"));
        bench.stop().await;
    }

    // exigence: RFC6242-6-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn inventory_rfc6242() {
        let bench = SshBench::start().await;
        let raw = bench.dialog("alice", &[BASE_10, BASE_11]).await;
        assert!(raw.received().contains("<hello"));
        bench.stop().await;
        require_inventory("6242");
    }
}
