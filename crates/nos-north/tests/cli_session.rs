//! Tests d'acceptation verrouillés (WP419T) : session de la CLI interactive de `nos-north` (J4) :
//! connexion SSH, modes opérationnel et configuration, commit (dry-run, confirmé, vérification),
//! affichages, édition de ligne, historique, `who` / `logout`, robustesse.
//!
//! Écrits contre le CONTRAT du WP402 (`SessionCli::new_value(listeners_context, info, terminal)`,
//! `opening_bytes`, `receive_bytes`, `prompt`, façade `Core`, serveur SSH de
//! `netconf_server::session`) et contre la spec WP419T. Deux niveaux :
//!
//! - **machine à états** : la session reçoit des octets et rend des octets, sans réseau ; le cœur est
//!   un **cœur en mémoire** (`TestCore`, implémente `Core`) qui garde `running` et `candidate` comme de
//!   vrais `DataTree` (modèle YANG d'exemple maison, `example-cli`), applique les éditions reçues,
//!   calcule un plan par `diff`, simule un équipement (messages reçus, refus à la demande), les verrous,
//!   le commit confirmé (horloge simulée) et note chaque appel ;
//! - **bout en bout SSH** : le serveur de `start_ssh_server` avec `Subsystem::Cli`, une fabrique de
//!   test qui crée une `SessionCli`, un client `russh` avec `pty-req` et `shell`. La clé d'hôte est
//!   générée par le test ; le mot de passe est tiré à chaque test ; l'authentificateur est un
//!   authentificateur de test en mémoire (celui de WP425 vient plus tard).
//!
//! Les sorties sont vérifiées par motifs et par l'état du cœur, jamais par le texte exact de NSO.
//!
//! Écarts entre la spec WP419T (formes de NSO) et le contrat WP402 (voir le rapport `wp419t.md`) :
//! l'invite est contrôlée par sa forme (`#` final, `(config` en configuration), pas par `nos#` ni
//! `admin@hôte#` ; `commit confirmed <n>` est lu en SECONDES (contrat : `confirmed [<seconds>]`) ;
//! `candidate` est partagé : un conflit est une écriture directe sur `running` pendant la copie de
//! travail (`candidate-expired`), pas deux copies privées ; les listes d'intervalles utilisent `slot`
//! (clé entière) et non `item` (clé texte).

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::net::SocketAddr;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use nos_data::tree::{DataTree, IdDatastore};
    use nos_data::path::DataPath;
    use nos_data::codec_json::OperationTree;
    use nos_data::defaults::DefaultMode;
    use nos_data::diff::diff;
    use nos_data::merge::{DefaultOperation, Deletion, apply_edition};
    use nos_north::cli_interactive::session::SessionCli;
    use nos_north::errors::{NorthError, ErrorLabel, ErrorType};
    use nos_north::netconf_server::session::{
        HostKey, ConfigSsh, CliSessionFactory, TerminalParameters, SshServer, SessionBytes,
        Subsystem, start_ssh_server,
    };
    use nos_north::tls::{
        Authenticator, NorthboundTarget, Core, ConfirmedNorthbound, ListenersContext, Datastore,
        NorthConfirmationState, FutureCore, Identity, InfoSession, ListenerLimits, Method,
        NorthboundModification, NorthCommitOptions, NorthPlan, Listener, NorthboundCommitResult, NorthboundLock,
        ReadVersion,
    };
    use nos_store::history_log::CommitSummary;
    use nos_store::engine::{Timestamp, DeviceId, CommitNumber};
    use nos_txn::plan::{ModificationTarget, PlanFingerprint, PlanStep, Plan};
    use nos_txn::tracked::{IdTransaction, commit_message};
    use nos_yang::context::{ContextBuilder, YangContext, FormatSource};
    use proptest::prelude::{
        Just, ProptestConfig, Strategy, any, prop_assert, prop_oneof, proptest,
    };
    use russh::client;
    use russh::keys::PublicKeyOrCertificate;
    use russh::{Channel, ChannelMsg};
    use sha2::{Digest, Sha256};

    // ------------------------------------------------------------------ modèle YANG d'exemple

    /// Modèle écrit par le projet : un conteneur `example/top` avec deux feuilles, une liste ordonnée par
    /// l'utilisateur à clé texte (`item`), une liste à clé entière (`slot`, pour les intervalles) et un
    /// conteneur d'état (`config false`).
    const YANG: &str = r#"
module ex-cli {
  yang-version 1.1;
  namespace "urn:nos:test:ex-cli";
  prefix exc;
  container ex {
    container top {
      leaf name { type string; }
      leaf description { type string; }
      list item {
        key "id";
        ordered-by user;
        leaf id { type string; }
        leaf mtu { type uint16; }
        leaf descr { type string; }
      }
      list slot {
        key "num";
        leaf num { type uint32; }
        leaf mtu { type uint16; }
      }
      container etat {
        config false;
        leaf compteur { type uint32; }
      }
    }
  }
}
"#;

    const NAME: &str = "/ex-cli:ex/top/name";
    const DESCRIPTION: &str = "/ex-cli:ex/top/description";
    const TOP: &str = "/ex-cli:ex/top";

    fn schema() -> Arc<YangContext> {
        static SCHEMA: OnceLock<Arc<YangContext>> = OnceLock::new();
        SCHEMA
            .get_or_init(|| {
                let context = ContextBuilder::new()
                    .add_module_text(YANG, FormatSource::Yang)
                    .and_then(ContextBuilder::compile);
                match context {
                    Ok(c) => Arc::new(c),
                    Err(e) => panic!("modèle d'exemple invalide : {e}"),
                }
            })
            .clone()
    }

    fn path(text: &str) -> DataPath {
        match DataPath::parse(text) {
            Ok(c) => c,
            Err(e) => panic!("chemin de test invalide {text} : {e}"),
        }
    }

    fn set(tree: &mut DataTree, text: &str, value: &str) {
        if let Err(e) = tree.define_text(&path(text), value) {
            panic!("préparation impossible {text} = {value} : {e}");
        }
    }

    fn create(tree: &mut DataTree, text: &str) {
        if let Err(e) = tree.create(&path(text)) {
            panic!("création impossible {text} : {e}");
        }
    }

    /// Lit la valeur canonique d'une feuille.
    fn read(tree: &DataTree, text: &str) -> Option<String> {
        let c = DataPath::parse(text).ok()?;
        tree.obtain(&c)?.value().map(|v| v.canonical_form())
    }

    /// Les entrées d'une liste sous `example/top`, dans l'ordre de l'arbre, sous la forme du chemin
    /// complet (`/example-cli:example/top/item[id='a']`).
    fn entries(tree: &DataTree, list: &str) -> Vec<String> {
        let Some(parent) = tree.obtain(&path(TOP)) else {
            return Vec::new();
        };
        parent
            .children()
            .into_iter()
            .filter(|e| e.name() == list)
            .map(|e| e.path().to_string())
            .collect()
    }

    fn keys(tree: &DataTree, list: &str) -> Vec<String> {
        entries(tree, list)
            .iter()
            .filter_map(|c| {
                let start = c.find("='")? + 2;
                let end = c[start..].find('\'')? + start;
                Some(c[start..end].to_owned())
            })
            .collect()
    }

    fn tree_empty() -> DataTree {
        DataTree::new(schema())
    }

    /// Configuration de départ : un nom, une description, deux entrées `item`.
    fn config_initial() -> DataTree {
        let mut a = tree_empty();
        set(&mut a, NAME, "R1");
        set(&mut a, DESCRIPTION, "coeur");
        create(&mut a, "/ex-cli:ex/top/item[id='a']");
        set(&mut a, "/ex-cli:ex/top/item[id='a']/mtu", "1500");
        create(&mut a, "/ex-cli:ex/top/item[id='b']");
        set(&mut a, "/ex-cli:ex/top/item[id='b']/mtu", "1400");
        a
    }

    // ------------------------------------------------------------------ le cœur en mémoire

    /// Ce que l'équipement simulé a reçu d'un `apply_plan` non `dry-run`.
    #[derive(Debug, Clone)]
    struct Dispatch {
        load: String,
        fingerprint: [u8; 32],
    }

    /// Un appel de `apply_plan` (y compris un `dry-run`).
    #[derive(Debug, Clone)]
    struct CallApply {
        without_effect: bool,
        fingerprint: [u8; 32],
        options: NorthCommitOptions,
        author: String,
    }

    struct Confirmation {
        prior: DataTree,
        session: Option<u32>,
        user: String,
        persist: Option<String>,
        deadline: u64,
    }

    struct CoreState {
        running: DataTree,
        candidate: DataTree,
        state: DataTree,
        version: u64,
        base_candidate: u64,
        locks: HashMap<Datastore, NorthboundLock>,
        confirmation: Option<Confirmation>,
        history_log: Vec<CommitSummary>,
        sends: Vec<Dispatch>,
        applied_list: Vec<CallApply>,
        plans: Vec<[u8; 32]>,
        calls: Vec<String>,
        terminated_items: Vec<u32>,
        confirmations: u32,
        auto_returns: u32,
        denial: bool,
        clock: u64,
        sequence: u64,
    }

    /// Cœur en mémoire des tests : `running` et `candidate` sont de vrais arbres M2 ; un commit
    /// remplace `running` par `candidate` ; l'équipement simulé (`sim-r1`) garde ce qu'il reçoit.
    struct TestCore {
        state: Mutex<CoreState>,
    }

    fn proto(
        label: ErrorLabel,
        message: String,
        path: Option<String>,
        app_tag: Option<&str>,
        info: Vec<(String, String)>,
    ) -> NorthError {
        NorthError::Protocol {
            error_type: ErrorType::Application,
            label,
            path,
            message,
            app_tag: app_tag.map(str::to_owned),
            info,
        }
    }

    fn ready<'a, T: Send + 'a>(r: Result<T, NorthError>) -> FutureCore<'a, T> {
        Box::pin(std::future::ready(r))
    }

    fn fingerprint_of(bytes: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(bytes);
        h.finalize().into()
    }

    fn session_of(identity: &Identity) -> u32 {
        identity.session.unwrap_or(0)
    }

    impl TestCore {
        fn new() -> Arc<TestCore> {
            let mut state = tree_empty();
            set(&mut state, "/ex-cli:ex/top/etat/compteur", "42");
            Arc::new(TestCore {
                state: Mutex::new(CoreState {
                    running: tree_empty(),
                    candidate: tree_empty(),
                    state,
                    version: 0,
                    base_candidate: 0,
                    locks: HashMap::new(),
                    confirmation: None,
                    history_log: Vec::new(),
                    sends: Vec::new(),
                    applied_list: Vec::new(),
                    plans: Vec::new(),
                    calls: Vec::new(),
                    terminated_items: Vec::new(),
                    confirmations: 0,
                    auto_returns: 0,
                    denial: false,
                    clock: 0,
                    sequence: 0,
                }),
            })
        }

        fn g(&self) -> MutexGuard<'_, CoreState> {
            self.state.lock().unwrap_or_else(PoisonError::into_inner)
        }

        /// Fixe `running` et `candidate` (état de départ d'un test).
        fn preload(&self, tree: DataTree) {
            let mut e = self.g();
            e.running = tree.clone();
            e.candidate = tree;
            e.version += 1;
            e.base_candidate = e.version;
        }

        fn running(&self) -> DataTree {
            self.g().running.clone()
        }

        fn candidate(&self) -> DataTree {
            self.g().candidate.clone()
        }

        fn history_len(&self) -> usize {
            self.g().history_log.len()
        }

        fn sends_count(&self) -> usize {
            self.g().sends.len()
        }

        fn calls_count(&self, name: &str) -> usize {
            self.g().calls.iter().filter(|a| a.as_str() == name).count()
        }

        fn refuse_device(&self, denial: bool) {
            self.g().denial = denial;
        }

        /// Écriture d'une autre porte (RESTCONF) : `running` change, `candidate` ne suit pas.
        fn direct_write(&self, text: &str, value: &str) {
            let mut e = self.g();
            set(&mut e.running, text, value);
            e.version += 1;
        }

        /// Fait passer le temps simulé ; un commit confirmé non confirmé revient en arrière.
        fn advance(&self, seconds: u64) {
            let mut e = self.g();
            e.clock += seconds;
            let due = e
                .confirmation
                .as_ref()
                .is_some_and(|c| c.deadline <= e.clock);
            if due && let Some(c) = e.confirmation.take() {
                e.running = c.prior.clone();
                e.candidate = c.prior;
                e.version += 1;
                e.base_candidate = e.version;
                e.auto_returns += 1;
            }
        }

        fn lock_of(&self, ds: Datastore) -> Option<NorthboundLock> {
            self.g().locks.get(&ds).cloned()
        }

        fn set_internal_lock(
            &self,
            identity: &Identity,
            ds: Datastore,
        ) -> Result<(), NorthError> {
            let mut e = self.g();
            let me = session_of(identity);
            if let Some(v) = e.locks.get(&ds)
                && v.session != me
            {
                return Err(proto(
                    ErrorLabel::LockDenied,
                    format!(
                        "verrou {} tenu par la session {} ({})",
                        ds.name(),
                        v.session,
                        v.user
                    ),
                    None,
                    None,
                    vec![("session-id".to_owned(), v.session.to_string())],
                ));
            }
            e.locks.insert(
                ds,
                NorthboundLock {
                    datastore: ds,
                    session: me,
                    user: identity.name.clone(),
                },
            );
            Ok(())
        }

        fn build_plan(e: &mut CoreState) -> Result<NorthPlan, NorthError> {
            let difference =
                diff(&e.running, &e.candidate).map_err(|x| NorthError::Data(Box::new(x)))?;
            let device =
                DeviceId::new("sim-r1").map_err(|x| NorthError::Storage(Box::new(x)))?;
            e.sequence += 1;
            let empty = difference.is_empty();
            let mut plan = Plan {
                id: IdTransaction::from_value(e.sequence),
                device: device.clone(),
                version_base: CommitNumber(e.version),
                target: IdDatastore::Running,
                revision_sent: difference.in_revision(Deletion::Delete),
                difference,
                desired: e.candidate.clone(),
                load: Vec::new(),
                steps: if empty {
                    Vec::new()
                } else {
                    vec![PlanStep::Edit(IdDatastore::Running)]
                },
                fingerprint: PlanFingerprint::from_bytes([0; 32]),
                default_operation: DefaultOperation::Merge,
                fingerprint_schema: e.candidate.fingerprint_schema(),
                defaults_mode: DefaultMode::Explicit,
            };
            let text = plan.summary();
            plan.load = text.into_bytes();
            plan.fingerprint = PlanFingerprint::from_bytes(fingerprint_of(&plan.load));
            e.plans.push(fingerprint_of(&plan.load));
            Ok(NorthPlan {
                fingerprint: plan.fingerprint,
                devices: vec![device],
                empty,
                plan,
            })
        }

        /// La règle de validation de l'exemple (équivalent d'un `must`) : un `mtu` de moins de 576 est
        /// refusé, avec le chemin de la feuille.
        fn validate_tree(tree: &DataTree) -> Result<(), NorthError> {
            for list in ["item", "slot"] {
                for entry in entries(tree, list) {
                    let c = format!("{entry}/mtu");
                    if let Some(v) = read(tree, &c)
                        && v.parse::<u32>().is_ok_and(|n| n < 576)
                    {
                        return Err(proto(
                            ErrorLabel::BadElement,
                            "validation refusee : regle de coherence violee".to_owned(),
                            Some(c),
                            Some("must-violation"),
                            Vec::new(),
                        ));
                    }
                }
            }
            Ok(())
        }
    }

    impl Core for TestCore {
        fn schema_server(&self) -> Arc<YangContext> {
            schema()
        }

        fn schema_device(&self, _id: &DeviceId) -> FutureCore<'_, Arc<YangContext>> {
            ready(Err(NorthError::Usage {
                message: "pas d'équipement dans ces tests".to_owned(),
            }))
        }

        fn list_devices(&self) -> FutureCore<'_, Vec<DeviceId>> {
            ready(Ok(Vec::new()))
        }

        fn read_config(
            &self,
            _identity: &Identity,
            datastore: Datastore,
            target: &NorthboundTarget,
            _version: ReadVersion,
        ) -> FutureCore<'_, Option<DataTree>> {
            let mut e = self.g();
            e.calls.push("lire_config".to_owned());
            let tree = match datastore {
                Datastore::Running => &e.running,
                Datastore::Candidate => &e.candidate,
            };
            let r = if target.path().is_root() {
                tree.clone()
            } else {
                tree.extract(std::slice::from_ref(target.path()))
            };
            ready(Ok(if r.is_empty() { None } else { Some(r) }))
        }

        fn read_state(
            &self,
            _identity: &Identity,
            target: &NorthboundTarget,
        ) -> FutureCore<'_, Option<DataTree>> {
            let mut e = self.g();
            e.calls.push("lire_etat".to_owned());
            let r = if target.path().is_root() {
                e.state.clone()
            } else {
                e.state.extract(std::slice::from_ref(target.path()))
            };
            ready(Ok(if r.is_empty() { None } else { Some(r) }))
        }

        fn prepare_plan(
            &self,
            _identity: &Identity,
            modifications: Vec<NorthboundModification>,
        ) -> FutureCore<'_, NorthPlan> {
            let mut e = self.g();
            e.calls.push("prepare_plan".to_owned());
            let mut desired = e.running.clone();
            for m in modifications {
                match m.target {
                    ModificationTarget::Edition(ed) => {
                        if let Err(x) =
                            apply_edition(&mut desired, &ed, DefaultOperation::Merge)
                        {
                            return ready(Err(NorthError::Data(Box::new(x))));
                        }
                    }
                    ModificationTarget::Wanted(a) => desired = a,
                }
            }
            let saved = std::mem::replace(&mut e.candidate, desired);
            let r = TestCore::build_plan(&mut e);
            e.candidate = saved;
            ready(r)
        }

        fn prepare_candidate_plan(&self, _identity: &Identity) -> FutureCore<'_, NorthPlan> {
            let mut e = self.g();
            e.calls.push("preparer_plan_candidate".to_owned());
            if e.base_candidate != e.version {
                return ready(Err(proto(
                    ErrorLabel::OperationFailed,
                    "CANDIDATE-PERIME : running a change depuis la copie de travail".to_owned(),
                    None,
                    Some("candidate-perime"),
                    Vec::new(),
                )));
            }
            ready(TestCore::build_plan(&mut e))
        }

        fn apply_plan(
            &self,
            identity: &Identity,
            plan: &NorthPlan,
            options: &NorthCommitOptions,
        ) -> FutureCore<'_, NorthboundCommitResult> {
            let mut e = self.g();
            e.calls.push("apply_plan".to_owned());
            let load = String::from_utf8_lossy(&plan.plan.load).into_owned();
            let fingerprint = fingerprint_of(&plan.plan.load);
            e.applied_list.push(CallApply {
                without_effect: options.without_effect,
                fingerprint,
                options: options.clone(),
                author: identity.name.clone(),
            });
            if options.without_effect {
                return ready(Ok(NorthboundCommitResult {
                    transaction: plan.plan.id,
                    version: None,
                    plan_text: Some(load),
                }));
            }
            let me = session_of(identity);
            if let Some(v) = e.locks.get(&Datastore::Running)
                && v.session != me
            {
                let message = format!(
                    "verrou running tenu par la session {} ({})",
                    v.session, v.user
                );
                let info = vec![("session-id".to_owned(), v.session.to_string())];
                return ready(Err(proto(
                    ErrorLabel::LockDenied,
                    message,
                    None,
                    None,
                    info,
                )));
            }
            if plan.plan.version_base != CommitNumber(e.version) {
                return ready(Err(proto(
                    ErrorLabel::OperationFailed,
                    "CANDIDATE-PERIME : plan perime".to_owned(),
                    None,
                    Some("candidate-perime"),
                    Vec::new(),
                )));
            }
            if e.denial {
                return ready(Err(proto(
                    ErrorLabel::OperationFailed,
                    "REFUS-EQUIPEMENT sim-r1 : commande refusee".to_owned(),
                    None,
                    None,
                    Vec::new(),
                )));
            }
            let prior = e.running.clone();
            e.running = plan.plan.desired.clone();
            e.candidate = plan.plan.desired.clone();
            e.version += 1;
            e.base_candidate = e.version;
            e.sends.push(Dispatch { load, fingerprint });
            let mut text = options.message.clone();
            if let Some(c) = &options.comment {
                text.push(' ');
                text.push_str(c);
            }
            if let Some(l) = &options.label {
                text.push(' ');
                text.push_str(l);
            }
            let number_value = CommitNumber(e.version);
            let message = commit_message(&text, plan.plan.id);
            let timestamp = Timestamp(e.clock);
            e.history_log.push(CommitSummary {
                number_value,
                author: identity.name.clone(),
                timestamp,
                message,
                devices: plan.devices.clone(),
            });
            if let Some(ConfirmedNorthbound { timeout, persist }) = &options.confirmed {
                let deadline = e.clock + timeout.as_secs();
                e.confirmation = Some(Confirmation {
                    prior,
                    session: identity.session,
                    user: identity.name.clone(),
                    persist: persist.clone(),
                    deadline,
                });
            }
            ready(Ok(NorthboundCommitResult {
                transaction: plan.plan.id,
                version: Some(number_value),
                plan_text: None,
            }))
        }

        fn modify_candidate(
            &self,
            identity: &Identity,
            modifications: Vec<NorthboundModification>,
        ) -> FutureCore<'_, ()> {
            let mut e = self.g();
            e.calls.push("modifier_candidate".to_owned());
            let me = session_of(identity);
            if let Some(v) = e.locks.get(&Datastore::Candidate)
                && v.session != me
            {
                let message = format!(
                    "verrou candidate tenu par la session {} ({})",
                    v.session, v.user
                );
                let info = vec![("session-id".to_owned(), v.session.to_string())];
                return ready(Err(proto(
                    ErrorLabel::LockDenied,
                    message,
                    None,
                    None,
                    info,
                )));
            }
            for m in modifications {
                match m.target {
                    ModificationTarget::Edition(ed) => {
                        if let Err(x) =
                            apply_edition(&mut e.candidate, &ed, DefaultOperation::Merge)
                        {
                            return ready(Err(NorthError::Data(Box::new(x))));
                        }
                    }
                    ModificationTarget::Wanted(a) => e.candidate = a,
                }
            }
            ready(Ok(()))
        }

        fn validate(&self, _identity: &Identity, datastore: Datastore) -> FutureCore<'_, ()> {
            let mut e = self.g();
            e.calls.push("valider".to_owned());
            let tree = match datastore {
                Datastore::Running => &e.running,
                Datastore::Candidate => &e.candidate,
            };
            ready(TestCore::validate_tree(tree))
        }

        fn cancel_candidate(&self, _identity: &Identity) -> FutureCore<'_, ()> {
            let mut e = self.g();
            e.calls.push("annuler_candidate".to_owned());
            e.candidate = e.running.clone();
            e.base_candidate = e.version;
            ready(Ok(()))
        }

        fn set_lock(&self, identity: &Identity, datastore: Datastore) -> FutureCore<'_, ()> {
            self.g().calls.push("poser_verrou".to_owned());
            ready(self.set_internal_lock(identity, datastore))
        }

        fn release_lock(&self, identity: &Identity, datastore: Datastore) -> FutureCore<'_, ()> {
            let mut e = self.g();
            e.calls.push("liberer_verrou".to_owned());
            let me = session_of(identity);
            if e.locks.get(&datastore).is_some_and(|v| v.session == me) {
                e.locks.remove(&datastore);
                return ready(Ok(()));
            }
            ready(Err(proto(
                ErrorLabel::OperationFailed,
                "verrou non detenu par cette session".to_owned(),
                None,
                None,
                Vec::new(),
            )))
        }

        fn session_terminated(&self, session: u32) -> FutureCore<'_, ()> {
            let mut e = self.g();
            e.calls.push("session_terminee".to_owned());
            e.terminated_items.push(session);
            e.locks.retain(|_, v| v.session != session);
            let to_cancel = e
                .confirmation
                .as_ref()
                .is_some_and(|c| c.session == Some(session) && c.persist.is_none());
            if to_cancel && let Some(c) = e.confirmation.take() {
                e.running = c.prior.clone();
                e.candidate = c.prior;
                e.version += 1;
                e.base_candidate = e.version;
                e.auto_returns += 1;
            }
            ready(Ok(()))
        }

        fn holding_lock(&self, datastore: Datastore) -> FutureCore<'_, Option<NorthboundLock>> {
            ready(Ok(self.lock_of(datastore)))
        }

        fn confirmation_state(&self) -> FutureCore<'_, Option<NorthConfirmationState>> {
            let mut e = self.g();
            e.calls.push("etat_confirmation".to_owned());
            let clock = e.clock;
            ready(Ok(e.confirmation.as_ref().map(|c| NorthConfirmationState {
                persist: c.persist.clone(),
                seconds_remaining: c.deadline.saturating_sub(clock),
                user: c.user.clone(),
            })))
        }

        fn confirm(&self, _identity: &Identity, _persist_id: Option<&str>) -> FutureCore<'_, ()> {
            let mut e = self.g();
            e.calls.push("confirmer".to_owned());
            if e.confirmation.take().is_some() {
                e.confirmations += 1;
                return ready(Ok(()));
            }
            ready(Err(proto(
                ErrorLabel::OperationFailed,
                "aucun commit confirme en cours".to_owned(),
                None,
                None,
                Vec::new(),
            )))
        }

        fn cancel_confirmation(
            &self,
            _identity: &Identity,
            _persist_id: Option<&str>,
        ) -> FutureCore<'_, ()> {
            let mut e = self.g();
            e.calls.push("annuler_confirmation".to_owned());
            if let Some(c) = e.confirmation.take() {
                e.running = c.prior.clone();
                e.candidate = c.prior;
                e.version += 1;
                e.base_candidate = e.version;
                e.auto_returns += 1;
                return ready(Ok(()));
            }
            ready(Err(proto(
                ErrorLabel::OperationFailed,
                "aucun commit confirme en cours".to_owned(),
                None,
                None,
                Vec::new(),
            )))
        }

        fn execute_operation(
            &self,
            _identity: &Identity,
            _device: Option<&DeviceId>,
            _entry: OperationTree,
        ) -> FutureCore<'_, Option<OperationTree>> {
            ready(Err(proto(
                ErrorLabel::OperationNotSupported,
                "aucune operation dans ces tests".to_owned(),
                None,
                None,
                Vec::new(),
            )))
        }

        fn source_module(&self, _name: &str, _revision: Option<&str>) -> FutureCore<'_, String> {
            ready(Ok(YANG.to_owned()))
        }

        fn history_log(
            &self,
            _identity: &Identity,
            limit: usize,
        ) -> FutureCore<'_, Vec<CommitSummary>> {
            let e = self.g();
            ready(Ok(e
                .history_log
                .iter()
                .rev()
                .take(limit)
                .cloned()
                .collect()))
        }
    }

    // ------------------------------------------------------------------ authentificateur de test

    fn counter() -> u64 {
        static C: AtomicU64 = AtomicU64::new(0);
        C.fetch_add(1, Ordering::Relaxed)
    }

    fn nanos() -> u128 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    }

    /// Authentificateur en mémoire : un seul secret, tiré par le test.
    struct AuthTest {
        secret: String,
    }

    impl Authenticator for AuthTest {
        fn verify_password(
            &self,
            name: &str,
            password: &str,
            address: std::net::IpAddr,
            listener: Listener,
        ) -> Result<Identity, NorthError> {
            if password == self.secret {
                Ok(Identity::new_value(name, Method::Password, address, listener))
            } else {
                Err(NorthError::Authentication {
                    reason: "refusée".to_owned(),
                })
            }
        }

        fn verify_public_key(
            &self,
            _name: &str,
            _openssh_key: &str,
            _address: std::net::IpAddr,
            _listener: Listener,
        ) -> Result<Identity, NorthError> {
            Err(NorthError::Authentication {
                reason: "refusée".to_owned(),
            })
        }

        fn identity_from_certificate(
            &self,
            _der: &[u8],
            _address: std::net::IpAddr,
            _listener: Listener,
        ) -> Result<Identity, NorthError> {
            Err(NorthError::Authentication {
                reason: "refusée".to_owned(),
            })
        }
    }

    // ------------------------------------------------------------------ banc et terminal

    struct Bench {
        core: Arc<TestCore>,
        ctx: Arc<ListenersContext>,
        secret: String,
        next: Mutex<u32>,
    }

    impl Bench {
        fn new() -> Bench {
            let core = TestCore::new();
            let secret = format!("t{:x}{:x}", nanos(), counter());
            let auth = Arc::new(AuthTest {
                secret: secret.clone(),
            });
            let ctx = Arc::new(ListenersContext::new(
                core.clone(),
                auth,
                ListenerLimits::default(),
            ));
            Bench {
                core,
                ctx,
                secret,
                next: Mutex::new(100),
            }
        }

        /// Banc dont `running` et `candidate` partent de la configuration initiale.
        fn with_config() -> Bench {
            let b = Bench::new();
            b.core.preload(config_initial());
            b
        }

        fn info(&self, name: &str) -> InfoSession {
            let mut p = self.next.lock().unwrap_or_else(PoisonError::into_inner);
            *p += 1;
            let id = *p;
            InfoSession {
                id,
                identity: Identity::new_value(
                    name,
                    Method::Password,
                    std::net::IpAddr::from([127, 0, 0, 1]),
                    Listener::Cli,
                )
                .with_session(id),
                opened_at: Timestamp(0),
                rpc_received: 0,
                rpc_in_error: 0,
            }
        }

        async fn terminal(&self, name: &str) -> Terminal {
            self.terminal_with(name, TerminalParameters::by_default())
                .await
        }

        async fn terminal_with(&self, name: &str, params: TerminalParameters) -> Terminal {
            self.terminal_for(self.info(name), params).await
        }

        async fn terminal_for(&self, info: InfoSession, params: TerminalParameters) -> Terminal {
            let id = info.id;
            let mut session = SessionCli::new_value(self.ctx.clone(), info, params);
            let opening = clean(&session.opening_bytes());
            Terminal {
                session,
                id,
                opening,
                closed: false,
            }
        }
    }

    struct Terminal {
        session: SessionCli,
        id: u32,
        opening: String,
        closed: bool,
    }

    /// Texte lisible d'une sortie : séquences d'échappement retirées, retours chariot retirés.
    fn clean(bytes: &[u8]) -> String {
        let text = String::from_utf8_lossy(bytes);
        let mut s = String::new();
        let mut it = text.chars().peekable();
        while let Some(c) = it.next() {
            if c == '\u{1b}' {
                if it.peek() == Some(&'[') {
                    it.next();
                    while let Some(&d) = it.peek() {
                        it.next();
                        if d.is_ascii_alphabetic() || d == '~' {
                            break;
                        }
                    }
                } else {
                    it.next();
                }
            } else if c != '\r' {
                s.push(c);
            }
        }
        s
    }

    /// Le corps d'une réponse : sans la ligne d'écho de la commande (jusqu'au premier saut de
    /// ligne) ni la dernière ligne (l'invite, sans saut de ligne final).
    fn body(output: &str) -> String {
        let after = match output.find('\n') {
            Some(i) => &output[i + 1..],
            None => "",
        };
        match after.rfind('\n') {
            Some(i) => after[..=i].to_owned(),
            None => String::new(),
        }
    }

    impl Terminal {
        async fn send(&mut self, bytes: &[u8]) -> String {
            let output = self.session.receive_bytes(bytes).await;
            if output.close {
                self.closed = true;
            }
            clean(&output.bytes)
        }

        /// Tape `text` puis Entrée ; rend tout ce que la session écrit (écho, résultat, invite).
        async fn line(&mut self, text: &str) -> String {
            self.send(format!("{text}\r").as_bytes()).await
        }

        /// Comme `line`, rend seulement le corps du résultat.
        async fn command(&mut self, text: &str) -> String {
            let s = self.line(text).await;
            body(&s)
        }

        fn prompt(&self) -> &'static str {
            self.session.prompt()
        }

        fn in_configuration(&self) -> bool {
            prompt_config(self.prompt())
        }

        fn in_operational(&self) -> bool {
            prompt_operational(self.prompt())
        }
    }

    fn prompt_operational(prompt: &str) -> bool {
        prompt.trim_end().ends_with('#') && !prompt.contains("(config")
    }

    fn prompt_config(prompt: &str) -> bool {
        prompt.trim_end().ends_with('#') && prompt.contains("(config")
    }

    /// Entre en configuration et rend le terminal prêt.
    async fn in_config(b: &Bench, name: &str) -> Terminal {
        let mut t = b.terminal(name).await;
        t.line("configure").await;
        assert!(
            t.in_configuration(),
            "configure doit passer en configuration"
        );
        t
    }

    // ------------------------------------------------------------------ bout en bout SSH

    struct Folder {
        path: PathBuf,
    }

    impl Folder {
        fn new() -> Folder {
            let path = std::env::temp_dir().join(format!(
                "nos-wp419t-{}-{}-{}",
                std::process::id(),
                nanos(),
                counter()
            ));
            if let Err(e) = std::fs::create_dir_all(&path) {
                panic!("dossier temporaire impossible : {e}");
            }
            Folder { path }
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    /// Fabrique de test : une `SessionCli` par session ouverte par le serveur SSH.
    struct TestFactory {
        ctx: Arc<ListenersContext>,
    }

    impl CliSessionFactory for TestFactory {
        fn open(
            &self,
            info: InfoSession,
            terminal: TerminalParameters,
        ) -> Box<dyn SessionBytes> {
            Box::new(SessionCli::new_value(self.ctx.clone(), info, terminal))
        }
    }

    struct Server {
        bench: Bench,
        server: SshServer,
        _folder: Folder,
    }

    impl Server {
        fn address(&self) -> SocketAddr {
            self.server.local_address()
        }
    }

    /// Démarre le serveur SSH de la CLI sur un port libre, avec une clé d'hôte générée ici.
    async fn start(bench: Bench) -> Server {
        let folder = Folder::new();
        let pair = match rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519) {
            Ok(p) => p,
            Err(e) => panic!("clé d'hôte non générée : {e}"),
        };
        let file = folder.path.join("hote_ed25519");
        if let Err(e) = std::fs::write(&file, pair.serialize_pem()) {
            panic!("clé d'hôte non écrite : {e}");
        }
        let config = ConfigSsh::new_value(
            ([127, 0, 0, 1], 0).into(),
            vec![HostKey {
                algorithm: "ssh-ed25519".to_owned(),
                path: file,
            }],
        );
        let factory = Arc::new(TestFactory {
            ctx: bench.ctx.clone(),
        });
        let auth: Arc<dyn Authenticator> = Arc::new(AuthTest {
            secret: bench.secret.clone(),
        });
        let limits = ListenerLimits::default();
        let server = match start_ssh_server(
            &config,
            auth,
            Subsystem::Cli(factory),
            bench.ctx.sessions.clone(),
            &limits,
        )
        .await
        {
            Ok(s) => s,
            Err(e) => panic!("serveur SSH non démarré : {e}"),
        };
        Server {
            bench,
            server,
            _folder: folder,
        }
    }

    struct ClientSsh;

    impl client::Handler for ClientSsh {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            _key: &PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }
    }

    const TIMEOUT: Duration = Duration::from_secs(10);

    async fn connect(
        address: SocketAddr,
        user: &str,
        password: &str,
    ) -> (client::Handle<ClientSsh>, bool) {
        let config = Arc::new(client::Config::default());
        let mut handle = match client::connect(config, address, ClientSsh).await {
            Ok(h) => h,
            Err(e) => panic!("connexion SSH impossible : {e}"),
        };
        let accepted = match handle
            .authenticate_password(user.to_owned(), password.to_owned())
            .await
        {
            Ok(r) => r.success(),
            Err(e) => panic!("échange d'authentification impossible : {e}"),
        };
        (handle, accepted)
    }

    /// Ce que le client a lu sur un canal.
    struct Read {
        text: String,
        closed: bool,
        failures: u32,
    }

    /// Lit sur le canal jusqu'à ce que `finished(text)` soit vrai, que le canal se ferme ou que le délai
    /// passe.
    async fn read_up_to(
        channel: &mut Channel<client::Msg>,
        timeout: Duration,
        finished: impl Fn(&str) -> bool,
    ) -> Read {
        let mut l = Read {
            text: String::new(),
            closed: false,
            failures: 0,
        };
        let end = tokio::time::Instant::now() + timeout;
        while !finished(&l.text) {
            let remains = end.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(remains, channel.wait()).await {
                Err(_) => break,
                Ok(None | Some(ChannelMsg::Eof | ChannelMsg::Close)) => {
                    l.closed = true;
                    break;
                }
                Ok(Some(ChannelMsg::Data { data })) => {
                    l.text.push_str(&clean(&data));
                }
                Ok(Some(ChannelMsg::Failure)) => l.failures += 1,
                Ok(Some(_)) => {}
            }
        }
        l
    }

    /// Ouvre un terminal : `pty-req` puis `shell` ; rend le canal et ce qui est lu jusqu'à l'invite.
    async fn open_shell(handle: &client::Handle<ClientSsh>) -> (Channel<client::Msg>, Read) {
        let mut channel = match handle.channel_open_session().await {
            Ok(c) => c,
            Err(e) => panic!("canal refusé : {e}"),
        };
        if let Err(e) = channel
            .request_pty(true, "xterm-256color", 100, 30, 0, 0, &[])
            .await
        {
            panic!("pty-req refusé : {e}");
        }
        if let Err(e) = channel.request_shell(true).await {
            panic!("shell refusé : {e}");
        }
        let l = read_up_to(&mut channel, TIMEOUT, |t| t.contains('#')).await;
        (channel, l)
    }

    /// Envoie une ligne et lit jusqu'à la prochaine invite (un `#` après le saut de ligne de l'écho).
    async fn ssh_line(channel: &mut Channel<client::Msg>, text: &str) -> Read {
        if let Err(e) = channel.data(format!("{text}\r").as_bytes()).await {
            panic!("envoi impossible : {e}");
        }
        read_up_to(channel, TIMEOUT, |t| match t.find('\n') {
            Some(i) => t[i..].trim_end().ends_with('#'),
            None => false,
        })
        .await
    }

    /// Attend (par sondage) qu'une condition devienne vraie, au plus `TIMEOUT`.
    async fn wait(condition: impl Fn() -> bool) -> bool {
        let end = tokio::time::Instant::now() + TIMEOUT;
        while tokio::time::Instant::now() < end {
            if condition() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        condition()
    }

    // ================================================================== SESSION

    #[tokio::test]
    async fn session_prompt_operational() {
        // exigence: NSO-CLI-MODE-02, NSO-CLI-STYLE-01
        // Machine à états : la session démarre en mode opérationnel, bannière et invite écrites.
        let b = Bench::new();
        let t = b.terminal("admin").await;
        assert!(
            t.opening.trim_end().ends_with('#'),
            "l'ouverture doit finir par l'invite : {:?}",
            t.opening
        );
        assert!(!t.opening.contains("(config"));
        assert!(t.in_operational());
        // Bout en bout : SSH avec un bon mot de passe, `pty-req` puis `shell`.
        let s = start(Bench::new()).await;
        let (handle, accepted) = connect(s.address(), "admin", &s.bench.secret).await;
        assert!(accepted, "le bon mot de passe doit être accepté");
        let (_channel, lu) = open_shell(&handle).await;
        assert_eq!(lu.failures, 0, "pty-req et shell doivent être acceptés");
        assert!(lu.text.contains('#'), "invite attendue : {:?}", lu.text);
        assert!(!lu.text.contains("(config"));
        assert_eq!(s.bench.ctx.sessions.count(), 1);
        s.server.stop().await;
    }

    #[tokio::test]
    async fn session_bad_password() {
        // exigence: BRIEF-SEC-1, RFC6242-6-MUST-2
        let s = start(Bench::new()).await;
        let (handle, accepted) = connect(s.address(), "admin", "mauvais-mot-de-passe").await;
        assert!(!accepted, "un mauvais mot de passe doit être refusé");
        // Aucun échange avant l'authentification : pas de session, pas d'invite.
        assert_eq!(s.bench.ctx.sessions.count(), 0);
        if let Ok(mut channel) = handle.channel_open_session().await {
            let _ = channel.request_shell(true).await;
            let l = read_up_to(&mut channel, Duration::from_millis(800), |t| t.contains('#')).await;
            assert!(
                !l.text.contains('#'),
                "aucune invite sans authentification"
            );
        }
        assert_eq!(s.bench.ctx.sessions.count(), 0);
        s.server.stop().await;
    }

    #[tokio::test]
    async fn session_exit_closed_and_released() {
        // exigence: NSO-CLI-MODE-08
        // Machine à états : `exit` au mode opérationnel ferme la session et la termine côté cœur.
        let b = Bench::new();
        let mut t = b.terminal("admin").await;
        t.line("exit").await;
        assert!(t.closed, "exit en mode opérationnel doit fermer la session");
        assert!(
            b.core.g().terminated_items.contains(&t.id),
            "le cœur doit être prévenu de la fin de la session"
        );
        // Bout en bout : le canal se ferme, la session sort du registre, le verrou est libéré.
        let s = start(Bench::new()).await;
        let (handle, accepted) = connect(s.address(), "admin", &s.bench.secret).await;
        assert!(accepted);
        let (mut channel, _) = open_shell(&handle).await;
        let id = s.bench.ctx.sessions.list_entries().first().map(|i| i.id);
        let Some(id) = id else {
            panic!("la session doit être au registre");
        };
        let identity = Identity::new_value(
            "admin",
            Method::Password,
            std::net::IpAddr::from([127, 0, 0, 1]),
            Listener::Netconf,
        )
        .with_session(id);
        s.bench.core.g().locks.insert(
            Datastore::Running,
            NorthboundLock {
                datastore: Datastore::Running,
                session: session_of(&identity),
                user: "admin".to_owned(),
            },
        );
        if let Err(e) = channel.data(&b"exit\r"[..]).await {
            panic!("envoi impossible : {e}");
        }
        let l = read_up_to(&mut channel, TIMEOUT, |_| false).await;
        assert!(l.closed, "le serveur doit fermer le canal après `exit`");
        let registry = s.bench.ctx.sessions.clone();
        assert!(wait(|| registry.count() == 0).await);
        let core = s.bench.core.clone();
        assert!(wait(|| core.lock_of(Datastore::Running).is_none()).await);
        assert!(core.g().terminated_items.contains(&id));
        s.server.stop().await;
    }

    #[tokio::test]
    async fn session_outage_loses_changes() {
        // exigence: NSO-CLI-MODE-04
        // Une coupure brutale du client avec des changements non validés : rien n'atteint `running`,
        // la session sort du registre, aucun verrou ne reste (le cœur est prévenu).
        let s = start(Bench::with_config()).await;
        let (handle, accepted) = connect(s.address(), "alice", &s.bench.secret).await;
        assert!(accepted);
        let (mut channel, _) = open_shell(&handle).await;
        ssh_line(&mut channel, "configure").await;
        ssh_line(&mut channel, "ex top name R7").await;
        let id = s.bench.ctx.sessions.list_entries().first().map(|i| i.id);
        let Some(id) = id else {
            panic!("la session doit être au registre");
        };
        s.bench.core.g().locks.insert(
            Datastore::Candidate,
            NorthboundLock {
                datastore: Datastore::Candidate,
                session: id,
                user: "alice".to_owned(),
            },
        );
        // Coupure sans `exit` : le client ferme la connexion.
        drop(channel);
        let _ = handle
            .disconnect(russh::Disconnect::ByApplication, "coupure", "fr")
            .await;
        drop(handle);
        let registry = s.bench.ctx.sessions.clone();
        assert!(
            wait(|| registry.count() == 0).await,
            "session non retirée"
        );
        let core = s.bench.core.clone();
        assert!(wait(|| core.lock_of(Datastore::Candidate).is_none()).await);
        assert!(core.g().terminated_items.contains(&id));
        assert_eq!(read(&core.running(), NAME).as_deref(), Some("R1"));
        assert_eq!(core.history_len(), 0);
        s.server.stop().await;
    }

    #[tokio::test]
    async fn session_exec_non_interactive() {
        // exigence: NSO-CLI-COMMANDE-07
        // Choix du contrat : sur le port de la CLI, `exec` est refusé (un message est écrit avant la
        // fermeture du canal) ; une exécution suivie de la fermeture serait aussi admise. Dans les
        // deux cas : le canal se ferme, aucune écriture, la session sort du registre.
        let s = start(Bench::with_config()).await;
        let (handle, accepted) = connect(s.address(), "admin", &s.bench.secret).await;
        assert!(accepted);
        let mut channel = match handle.channel_open_session().await {
            Ok(c) => c,
            Err(e) => panic!("canal refusé : {e}"),
        };
        if let Err(e) = channel.exec(true, "show history").await {
            panic!("envoi de exec impossible : {e}");
        }
        let l = read_up_to(&mut channel, TIMEOUT, |_| false).await;
        assert!(l.closed, "le canal doit être fermé après exec");
        let registry = s.bench.ctx.sessions.clone();
        assert!(wait(|| registry.count() == 0).await);
        assert_eq!(s.bench.core.history_len(), 0);
        assert_eq!(s.bench.core.sends_count(), 0);
        s.server.stop().await;
    }

    // ================================================================== MODES

    #[tokio::test]
    async fn mode_configure_prompt() {
        // exigence: NSO-CLI-MODE-03, NSO-CLI-MODE-06
        let b = Bench::new();
        let mut t = b.terminal("admin").await;
        let op = t.prompt();
        assert!(prompt_operational(op));
        let output = t.line("configure").await;
        assert!(t.in_configuration(), "invite de configuration attendue");
        assert!(output.trim_end().ends_with(t.prompt().trim_end()));
        // `config terminal` : copie de travail sans verrou.
        assert!(b.core.lock_of(Datastore::Candidate).is_none());
        assert!(b.core.lock_of(Datastore::Running).is_none());
        // `exit` au premier niveau : retour au mode opérationnel, sans fermer la session.
        t.line("exit").await;
        assert!(t.in_operational());
        assert_eq!(t.prompt(), op);
        assert!(!t.closed);
    }

    #[tokio::test]
    async fn mode_sub_mode_exit_top_end() {
        // exigence: NSO-CLI-MODE-08
        let b = Bench::with_config();
        let mut t = in_config(&b, "admin").await;
        let root = t.prompt();
        t.line("ex top").await;
        let p1 = t.prompt();
        assert!(prompt_config(p1));
        assert_ne!(p1, root, "l'invite doit changer dans un sous-mode");
        t.line("item a").await;
        let p2 = t.prompt();
        assert!(prompt_config(p2));
        assert_ne!(p2, p1);
        t.line("exit").await;
        assert_eq!(t.prompt(), p1, "exit remonte d'un niveau");
        t.line("item a").await;
        assert_eq!(t.prompt(), p2);
        t.line("top").await;
        assert_eq!(t.prompt(), root, "top revient à la racine");
        // La forme d'une seule ligne entre aussi dans un sous-mode.
        t.line("ex top item a").await;
        assert_ne!(t.prompt(), root);
        t.line("top").await;
        assert_eq!(t.prompt(), root);
        // `end` quitte le mode configuration depuis un sous-mode, sans fermer la session.
        t.line("ex top").await;
        t.line("end").await;
        assert!(t.in_operational(), "end quitte le mode configuration");
        assert!(!t.closed);
    }

    #[tokio::test]
    async fn mode_end_with_invalid_changes() {
        // exigence: NSO-CLI-MODE-04
        // Choix du contrat : `end` avec des changements non validés demande confirmation ou laisse la
        // copie de travail (partagée) en l'état. Dans les deux cas : les changements sont gardés tant
        // que l'utilisateur ne confirme pas l'abandon, et `running` ne change pas.
        let b = Bench::with_config();
        let mut t = in_config(&b, "admin").await;
        t.line("ex top name R9").await;
        let _ = t.line("end").await;
        // On ne confirme rien : Ctrl-C annule toute question en attente.
        let _ = t.send(&[0x03]).await;
        assert_eq!(
            read(&b.core.candidate(), NAME).as_deref(),
            Some("R9"),
            "les changements sont gardés"
        );
        assert_eq!(read(&b.core.running(), NAME).as_deref(), Some("R1"));
        assert_eq!(
            b.core.calls_count("annuler_candidate"),
            0,
            "rien n'a été abandonné"
        );
        assert_eq!(b.core.sends_count(), 0);
    }

    #[tokio::test]
    async fn mode_ctrl_z_and_ctrl_c() {
        // exigence: NSO-CLI-EDITION-06
        let b = Bench::new();
        let mut t = in_config(&b, "admin").await;
        // Ctrl-Z : comme `end`.
        t.send(&[0x1a]).await;
        assert!(t.in_operational(), "Ctrl-Z doit quitter la configuration");
        // Ctrl-C : efface la ligne ; la ligne `configure` n'est donc pas exécutée.
        t.send(b"configure").await;
        t.send(&[0x03]).await;
        t.send(b"\r").await;
        assert!(t.in_operational(), "Ctrl-C doit effacer la ligne en cours");
        assert!(!t.closed);
        // Une ligne tapée après Ctrl-C est bien prise en compte seule.
        t.line("configure").await;
        assert!(t.in_configuration());
    }

    // ================================================================== COPIE DE TRAVAIL ET COMMIT

    #[tokio::test]
    async fn config_private_copy_isolated() {
        // exigence: NSO-CLI-MODE-04, NSO-CLI-MODE-05, NSO-CLI-MODE-06
        let b = Bench::with_config();
        let mut a = in_config(&b, "alice").await;
        let mut other = b.terminal("bob").await;
        a.line("ex top name R2").await;
        // La copie de travail porte le changement ; `running` non.
        assert_eq!(read(&b.core.candidate(), NAME).as_deref(), Some("R2"));
        assert_eq!(read(&b.core.running(), NAME).as_deref(), Some("R1"));
        let view = a.command("show configuration").await;
        assert!(
            view.contains("R2"),
            "show configuration doit montrer le changement : {view:?}"
        );
        // Une autre session voit `running`, donc pas encore le changement.
        let elsewhere = other.command("show running-config").await;
        assert!(elsewhere.contains("R1"), "running affiché : {elsewhere:?}");
        assert!(
            !elsewhere.contains("R2"),
            "le changement n'est pas encore dans running"
        );
        assert_eq!(b.core.sends_count(), 0);
    }

    #[tokio::test]
    async fn commit_reached_running_and_device() {
        // exigence: NSO-CLI-MODE-04, BRIEF-SIG-3
        let b = Bench::with_config();
        let mut t = in_config(&b, "admin").await;
        t.line("ex top name R2").await;
        assert_eq!(
            read(&b.core.running(), NAME).as_deref(),
            Some("R1"),
            "rien avant commit"
        );
        let output = t.line("commit").await;
        assert!(output.trim_end().ends_with(t.prompt().trim_end()));
        assert_eq!(
            read(&b.core.running(), NAME).as_deref(),
            Some("R2"),
            "running change"
        );
        assert_eq!(b.core.sends_count(), 1, "l'équipement simulé a reçu le plan");
        assert!(b.core.g().sends[0].load.contains("R2"));
        let e = b.core.g();
        assert_eq!(e.history_log.len(), 1, "une transaction dans l'historique");
        assert_eq!(e.history_log[0].author, "admin");
        assert!(
            e.history_log[0].message.starts_with("cli commit"),
            "message de commit : {:?}",
            e.history_log[0].message
        );
        let call = &e.applied_list[e.applied_list.len() - 1];
        assert_eq!(call.author, "admin");
        assert!(!call.without_effect);
        drop(e);
        assert!(
            t.in_configuration(),
            "on reste en configuration après commit"
        );
    }

    #[tokio::test]
    async fn commit_failure_guards_copy() {
        // exigence: NSO-CLI-CONFIG-04
        let b = Bench::with_config();
        let mut t = in_config(&b, "admin").await;
        t.line("ex top name R2").await;
        b.core.refuse_device(true);
        let output = t.line("commit").await;
        assert!(
            output.contains("REFUS-EQUIPEMENT"),
            "le message d'erreur doit être affiché : {output:?}"
        );
        assert_eq!(read(&b.core.running(), NAME).as_deref(), Some("R1"));
        assert_eq!(b.core.sends_count(), 0, "l'équipement n'a rien reçu");
        assert_eq!(b.core.history_len(), 0);
        assert_eq!(
            read(&b.core.candidate(), NAME).as_deref(),
            Some("R2"),
            "copie gardée"
        );
        assert!(t.in_configuration());
        // La copie gardée est utilisable : le commit suivant réussit.
        b.core.refuse_device(false);
        t.line("commit").await;
        assert_eq!(read(&b.core.running(), NAME).as_deref(), Some("R2"));
        assert_eq!(b.core.sends_count(), 1);
    }

    #[tokio::test]
    async fn commit_dry_run_equal_to_sent() {
        // exigence: NSO-CLI-CONFIG-03, BRIEF-SIG-1
        let b = Bench::with_config();
        let mut t = in_config(&b, "admin").await;
        t.line("ex top name R9").await;
        t.line("ex top item a mtu 1300").await;
        let shows = t.command("commit dry-run").await;
        assert!(
            shows.contains("R9"),
            "le plan affiché doit montrer la nouvelle valeur : {shows:?}"
        );
        assert!(shows.contains("1300"));
        // Rien n'est envoyé, rien ne change.
        assert_eq!(b.core.sends_count(), 0);
        assert_eq!(b.core.history_len(), 0);
        assert_eq!(read(&b.core.running(), NAME).as_deref(), Some("R1"));
        assert_eq!(read(&b.core.candidate(), NAME).as_deref(), Some("R9"));
        // Un `commit` juste après envoie exactement ce qui a été montré.
        t.line("commit").await;
        let e = b.core.g();
        assert_eq!(e.sends.len(), 1);
        let sent = &e.sends[0];
        assert!(sent.load.contains("R9") && sent.load.contains("1300"));
        // Tous les plans montrés ou envoyés ont la même empreinte que celui qui est appliqué.
        for call in &e.applied_list {
            assert_eq!(
                call.fingerprint, sent.fingerprint,
                "plan différent de celui qui est envoyé"
            );
        }
        for plan in &e.plans {
            assert_eq!(*plan, sent.fingerprint, "second plan différent");
        }
        drop(e);
        assert_eq!(read(&b.core.running(), NAME).as_deref(), Some("R9"));
    }

    #[tokio::test]
    async fn commit_check() {
        // exigence: NSO-CLI-CONFIG-05
        let b = Bench::with_config();
        let mut t = in_config(&b, "admin").await;
        // Copie valide : la vérification passe, rien n'est appliqué.
        t.line("ex top name R2").await;
        let ok = t.command("commit check").await;
        assert!(!ok.contains("must"));
        assert!(
            b.core.calls_count("valider") >= 1,
            "la validation du cœur est appelée"
        );
        assert_eq!(b.core.sends_count(), 0);
        assert_eq!(b.core.history_len(), 0);
        assert_eq!(read(&b.core.running(), NAME).as_deref(), Some("R1"));
        // Copie invalide (valeur sous le minimum) : erreur avec le chemin, copie gardée.
        t.line("ex top item a mtu 100").await;
        let bad = t.command("commit check").await;
        let with_path = bad.contains("[id='a']")
            || bad.contains("{a}")
            || bad.matches("mtu").count() >= 1 && bad.contains("item");
        assert!(with_path, "l'erreur doit citer le chemin : {bad:?}");
        // `validate` donne le même verdict.
        let valid = t.command("validate").await;
        let with_path2 = valid.contains("[id='a']")
            || valid.contains("{a}")
            || valid.matches("mtu").count() >= 1 && valid.contains("item");
        assert!(with_path2, "validate doit citer le chemin : {valid:?}");
        assert_eq!(b.core.sends_count(), 0);
        assert_eq!(
            read(&b.core.candidate(), "/ex-cli:ex/top/item[id='a']/mtu").as_deref(),
            Some("100")
        );
        assert_eq!(
            read(&b.core.running(), "/ex-cli:ex/top/item[id='a']/mtu").as_deref(),
            Some("1500")
        );
    }

    #[tokio::test]
    async fn confirmed_commit() {
        // exigence: NSO-CLI-CONFIG-07
        let b = Bench::with_config();
        let mut t = in_config(&b, "admin").await;
        // Sans confirmation : retour automatique après le délai (90 s, temps simulé).
        t.line("ex top name R2").await;
        t.line("commit confirmed 90").await;
        {
            let e = b.core.g();
            let call = &e.applied_list[e.applied_list.len() - 1];
            let Some(c) = &call.options.confirmed else {
                panic!("le commit doit être demandé confirmé");
            };
            assert_eq!(
                c.timeout,
                Duration::from_secs(90),
                "délai en secondes (contrat)"
            );
            assert!(c.persist.is_none());
        }
        assert_eq!(read(&b.core.running(), NAME).as_deref(), Some("R2"));
        assert_eq!(b.core.sends_count(), 1);
        b.core.advance(91);
        assert_eq!(b.core.g().auto_returns, 1, "retour automatique fait");
        assert_eq!(read(&b.core.running(), NAME).as_deref(), Some("R1"));
        assert_eq!(b.core.g().confirmations, 0, "la CLI n'a rien confirmé");
        // Avec `commit` avant la fin : la configuration reste.
        t.line("abort").await;
        let mut t = in_config(&b, "admin").await;
        t.line("ex top name R3").await;
        t.line("commit confirmed 90").await;
        b.core.advance(30);
        assert_eq!(read(&b.core.running(), NAME).as_deref(), Some("R3"));
        t.line("commit").await;
        assert_eq!(b.core.g().confirmations, 1, "le commit confirme");
        b.core.advance(200);
        assert_eq!(
            b.core.g().auto_returns,
            1,
            "pas de nouveau retour automatique"
        );
        assert_eq!(read(&b.core.running(), NAME).as_deref(), Some("R3"));
        // Sans valeur, le délai est celui du contrat : 600 s.
        t.line("ex top name R4").await;
        t.line("commit confirmed").await;
        {
            let e = b.core.g();
            let call = &e.applied_list[e.applied_list.len() - 1];
            let Some(c) = &call.options.confirmed else {
                panic!("le commit doit être demandé confirmé");
            };
            assert_eq!(c.timeout, Duration::from_secs(600));
        }
        t.line("commit").await;
        assert_eq!(read(&b.core.running(), NAME).as_deref(), Some("R4"));
    }

    #[tokio::test]
    async fn abort_and_revert() {
        // exigence: NSO-CLI-CONFIG-08
        let b = Bench::with_config();
        let mut t = in_config(&b, "admin").await;
        t.line("ex top name R2").await;
        // `revert` : copie remise à `running`, on reste en configuration.
        t.line("revert").await;
        assert!(t.in_configuration(), "revert garde le mode configuration");
        assert_eq!(read(&b.core.candidate(), NAME).as_deref(), Some("R1"));
        assert_eq!(read(&b.core.running(), NAME).as_deref(), Some("R1"));
        // `abort` : copie jetée, retour au mode opérationnel.
        t.line("ex top name R3").await;
        assert_eq!(read(&b.core.candidate(), NAME).as_deref(), Some("R3"));
        t.line("abort").await;
        assert!(t.in_operational(), "abort ramène au mode opérationnel");
        assert_eq!(read(&b.core.candidate(), NAME).as_deref(), Some("R1"));
        assert_eq!(read(&b.core.running(), NAME).as_deref(), Some("R1"));
        assert_eq!(b.core.sends_count(), 0);
        assert_eq!(b.core.history_len(), 0);
    }

    #[tokio::test]
    async fn commit_conflict_between_copies() {
        // exigence: NSO-CLI-CONFIG-04
        // `candidate` est partagé (contrat) : le conflit est une écriture d'une autre porte sur
        // `running` pendant la copie de travail. Le `commit` échoue avec l'erreur de copie périmée,
        // rien n'est écrasé, la copie est gardée.
        let b = Bench::with_config();
        let mut t = in_config(&b, "admin").await;
        t.line("ex top name A1").await;
        b.core.direct_write(NAME, "AUTRE");
        let output = t.line("commit").await;
        assert!(
            output.contains("CANDIDATE-PERIME"),
            "le conflit doit être signalé : {output:?}"
        );
        assert_eq!(
            read(&b.core.running(), NAME).as_deref(),
            Some("AUTRE"),
            "pas d'écrasement silencieux"
        );
        assert_eq!(b.core.sends_count(), 0);
        assert_eq!(
            read(&b.core.candidate(), NAME).as_deref(),
            Some("A1"),
            "copie gardée"
        );
        assert!(t.in_configuration());
    }

    #[tokio::test]
    async fn commit_refused_by_netconf_lock() {
        // exigence: RFC6241-7.5-MUST-3
        // Bout en bout : une autre session (NETCONF) tient le verrou de `running` ; le `commit` de la
        // CLI est refusé avec un message qui cite la session qui tient le verrou.
        let s = start(Bench::with_config()).await;
        // Plusieurs sessions d'attente pour que le numéro du détenteur soit reconnaissable.
        let identity_netconf = Identity::new_value(
            "netconfuser",
            Method::Password,
            std::net::IpAddr::from([127, 0, 0, 1]),
            Listener::Netconf,
        );
        let mut retained = Vec::new();
        for _ in 0..6 {
            match s.bench.ctx.sessions.open(&identity_netconf, Timestamp(0)) {
                Ok(o) => retained.push(o),
                Err(e) => panic!("session d'attente impossible : {e}"),
            }
        }
        let Some(holder) = retained.last().map(|o| o.info.id) else {
            panic!("aucune session d'attente");
        };
        let placed = s.bench.core.set_internal_lock(
            &identity_netconf.clone().with_session(holder),
            Datastore::Running,
        );
        assert!(placed.is_ok());
        let (handle, accepted) = connect(s.address(), "admin", &s.bench.secret).await;
        assert!(accepted);
        let (mut channel, _) = open_shell(&handle).await;
        ssh_line(&mut channel, "configure").await;
        ssh_line(&mut channel, "ex top name R2").await;
        let l = ssh_line(&mut channel, "commit").await;
        assert!(
            l.text.contains(&holder.to_string()),
            "le message doit citer la session qui tient le verrou ({holder}) : {:?}",
            l.text
        );
        assert!(
            l.text.contains("netconfuser"),
            "et son utilisateur : {:?}",
            l.text
        );
        assert_eq!(read(&s.bench.core.running(), NAME).as_deref(), Some("R1"));
        assert_eq!(s.bench.core.sends_count(), 0);
        assert_eq!(read(&s.bench.core.candidate(), NAME).as_deref(), Some("R2"));
        s.server.stop().await;
    }

    #[tokio::test]
    async fn commands_edit_delete_rename_copy_insert_move() {
        // exigence: NSO-CLI-CONFIG-13
        // Départ : `item` a (1500), b (1400). Rien n'atteint `running` avant `commit`.
        let b = Bench::with_config();
        let mut t = in_config(&b, "admin").await;
        t.line("copy ex top item a c").await;
        let c = b.core.candidate();
        assert!(keys(&c, "item").contains(&"c".to_owned()), "copy crée c");
        assert_eq!(
            read(&c, "/ex-cli:ex/top/item[id='c']/mtu").as_deref(),
            Some("1500"),
            "copy recopie le contenu"
        );
        assert!(keys(&c, "item").contains(&"a".to_owned()), "copy garde a");
        t.line("rename ex top item b d").await;
        let c = b.core.candidate();
        assert!(
            !keys(&c, "item").contains(&"b".to_owned()),
            "rename retire b"
        );
        assert_eq!(
            read(&c, "/ex-cli:ex/top/item[id='d']/mtu").as_deref(),
            Some("1400"),
            "rename garde le contenu"
        );
        // Liste ordonnée par l'utilisateur : `insert` crée en tête, `move` déplace.
        t.line("insert ex top item e first").await;
        assert_eq!(
            keys(&b.core.candidate(), "item")
                .first()
                .map(String::as_str),
            Some("e")
        );
        t.line("move ex top item c first").await;
        assert_eq!(
            keys(&b.core.candidate(), "item")
                .first()
                .map(String::as_str),
            Some("c")
        );
        t.line("delete ex top item a").await;
        let c = b.core.candidate();
        assert_eq!(
            keys(&c, "item"),
            vec!["c", "e", "d"],
            "ordre final de la liste"
        );
        assert!(read(&c, "/ex-cli:ex/top/item[id='a']/mtu").is_none());
        // `running` n'a rien vu avant `commit`.
        assert_eq!(keys(&b.core.running(), "item"), vec!["a", "b"]);
        assert_eq!(b.core.sends_count(), 0);
        t.line("commit").await;
        assert_eq!(keys(&b.core.running(), "item"), vec!["c", "e", "d"]);
    }

    #[tokio::test]
    async fn commit_and_quit_comment_label() {
        // exigence: NSO-CLI-CONFIG-16, NSO-CLI-CONFIG-06
        let b = Bench::with_config();
        let mut t = in_config(&b, "admin").await;
        t.line("ex top name R2").await;
        t.line("commit and-quit").await;
        assert!(t.in_operational(), "and-quit revient au mode opérationnel");
        assert_eq!(read(&b.core.running(), NAME).as_deref(), Some("R2"));
        assert_eq!(b.core.history_len(), 1);
        // Commentaire et étiquette dans le message de l'historique.
        t.line("configure").await;
        t.line("ex top name R3").await;
        t.line("commit comment demo-commentaire label etiquette-A")
            .await;
        let e = b.core.g();
        assert_eq!(e.history_log.len(), 2);
        let message = &e.history_log[1].message;
        assert!(
            message.contains("demo-commentaire"),
            "commentaire absent : {message:?}"
        );
        assert!(
            message.contains("etiquette-A"),
            "étiquette absente : {message:?}"
        );
        assert!(message.starts_with("cli commit"));
        let call = &e.applied_list[e.applied_list.len() - 1];
        assert_eq!(
            call.options.comment.as_deref(),
            Some("demo-commentaire")
        );
        assert_eq!(call.options.label.as_deref(), Some("etiquette-A"));
    }

    #[tokio::test]
    async fn revert_under_path() {
        // exigence: NSO-CLI-CONFIG-08
        let b = Bench::with_config();
        let mut t = in_config(&b, "admin").await;
        let mtu_a = "/ex-cli:ex/top/item[id='a']/mtu";
        let descr_a = "/ex-cli:ex/top/item[id='a']/descr";
        t.line("ex top name R2").await;
        t.line("ex top item a mtu 1300").await;
        t.line("ex top item a descr zzz").await;
        // `revert` suivi d'un chemin : seuls les changements sous ce chemin sont annulés.
        t.line("revert ex top item a").await;
        let c = b.core.candidate();
        assert_eq!(read(&c, mtu_a).as_deref(), Some("1500"), "mtu revenu");
        assert!(read(&c, descr_a).is_none(), "descr retiré");
        assert_eq!(read(&c, NAME).as_deref(), Some("R2"), "le reste est gardé");
        assert!(t.in_configuration());
        // Relatif au sous-mode courant.
        t.line("ex top item a").await;
        t.line("mtu 1200").await;
        t.line("descr yyy").await;
        t.line("revert mtu").await;
        let c = b.core.candidate();
        assert_eq!(
            read(&c, mtu_a).as_deref(),
            Some("1500"),
            "revert relatif au sous-mode"
        );
        assert_eq!(
            read(&c, descr_a).as_deref(),
            Some("yyy"),
            "descr non touché"
        );
        assert_eq!(read(&c, NAME).as_deref(), Some("R2"));
        assert_eq!(read(&b.core.running(), NAME).as_deref(), Some("R1"));
    }

    #[tokio::test]
    async fn interval_applied_to_each_instance() {
        // exigence: NSO-CLI-INTERVALLE-05
        let b = Bench::with_config();
        let mut t = in_config(&b, "admin").await;
        t.line("ex top slot 1..3 mtu 1400").await;
        let c = b.core.candidate();
        for n in 1..=3 {
            assert_eq!(
                read(&c, &format!("/ex-cli:ex/top/slot[num='{n}']/mtu")).as_deref(),
                Some("1400"),
                "instance {n} oubliée"
            );
        }
        assert_eq!(
            keys(&c, "slot"),
            vec!["1", "2", "3"],
            "ni plus ni moins que l'intervalle"
        );
        assert!(
            keys(&b.core.running(), "slot").is_empty(),
            "rien dans running avant commit"
        );
        // Une seule transaction au `commit`.
        let prior = b.core.history_len();
        t.line("commit").await;
        assert_eq!(b.core.history_len(), prior + 1, "une seule transaction");
        assert_eq!(b.core.sends_count(), 1);
        assert_eq!(keys(&b.core.running(), "slot"), vec!["1", "2", "3"]);
    }

    // ================================================================== AFFICHAGE

    /// Configuration de démonstration plus riche pour les affichages.
    fn bench_display() -> Bench {
        Bench::with_config()
    }

    fn indentation(line: &str) -> usize {
        line.len() - line.trim_start().len()
    }

    #[tokio::test]
    async fn display_running_config() {
        // exigence: NSO-CLI-AFFICHAGE-01, NSO-CLI-MODE-07
        let b = bench_display();
        let mut t = b.terminal("admin").await;
        let s = t.command("show running-config ex top").await;
        let lines: Vec<&str> = s.lines().collect();
        // Une ligne par feuille.
        assert!(
            lines
                .iter()
                .any(|l| l.contains("name") && l.contains("R1")),
            "ligne de la feuille name : {s:?}"
        );
        let l_mtu = lines
            .iter()
            .find(|l| l.contains("mtu") && l.contains("1500"));
        let l_item = lines.iter().find(|l| {
            let words: Vec<&str> = l.split_whitespace().collect();
            words.contains(&"item") && words.contains(&"a") && !words.contains(&"mtu")
        });
        let (Some(l_mtu), Some(l_item)) = (l_mtu, l_item) else {
            panic!("lignes de l'entrée item a attendues : {s:?}");
        };
        // Indentation par niveau : la feuille est plus à droite que son entrée.
        assert!(
            indentation(l_mtu) > indentation(l_item),
            "indentation : {s:?}"
        );
        // `!` entre les blocs.
        assert!(
            lines.iter().any(|l| l.trim() == "!"),
            "séparateur `!` : {s:?}"
        );
        // `do` : une commande opérationnelle depuis la configuration, sans quitter le mode.
        let mut c = in_config(&b, "bob").await;
        let via_do = c.command("do show running-config ex top").await;
        assert!(
            via_do.contains("R1") && via_do.contains("1500"),
            "do : {via_do:?}"
        );
        assert!(c.in_configuration(), "do ne change pas le mode");
    }

    #[tokio::test]
    async fn display_round_trip() {
        // exigence: NSO-CLI-AFFICHAGE-01
        let source = bench_display();
        let mut t = source.terminal("admin").await;
        let s = t.command("show running-config").await;
        assert!(s.contains("R1"));
        // Rejouer la sortie en mode configuration sur un cœur vide : même configuration.
        let target = Bench::new();
        let mut c = in_config(&target, "admin").await;
        for line in s.lines() {
            let l = line.trim_end();
            if l.trim().is_empty() || l.trim() == "!" {
                continue;
            }
            if indentation(l) == 0 {
                c.line("top").await;
            }
            c.line(l.trim()).await;
        }
        c.line("top").await;
        c.line("commit").await;
        let expected = source.core.running();
        let obtained = target.core.running();
        assert!(!obtained.is_empty(), "la configuration rejouée est vide");
        let d = match diff(&expected, &obtained) {
            Ok(d) => d,
            Err(e) => panic!("diff impossible : {e}"),
        };
        assert!(
            d.is_empty(),
            "aller-retour : différences {:?}",
            d.changes().len()
        );
    }

    /// Le texte entre la première occurrence de `start` et la dernière de `end`.
    fn between(s: &str, start: char, end: char) -> Option<String> {
        let i = s.find(start)?;
        let j = s.rfind(end)?;
        (j >= i).then(|| s[i..=j].to_owned())
    }

    /// Vrai si le texte est du XML bien formé (balises équilibrées).
    fn xml_well_formed(text: &str) -> bool {
        use quick_xml::Reader;
        use quick_xml::events::Event;
        let mut reader = Reader::from_str(text);
        let mut stack: Vec<String> = Vec::new();
        loop {
            match reader.read_event() {
                Ok(Event::Start(e)) => stack.push(e.name().into_inner().to_owned()),
                Ok(Event::End(e)) => {
                    let name = e.name().into_inner().to_owned();
                    if stack.pop().as_deref() != Some(name.as_str()) {
                        return false;
                    }
                }
                Ok(Event::Eof) => return stack.is_empty(),
                Ok(_) => {}
                Err(_) => return false,
            }
        }
    }

    fn find_it<'a>(v: &'a serde_json::Value, key: &str) -> Option<&'a serde_json::Value> {
        match v {
            serde_json::Value::Object(m) => m
                .get(key)
                .or_else(|| m.values().find_map(|x| find_it(x, key))),
            serde_json::Value::Array(a) => a.iter().find_map(|x| find_it(x, key)),
            _ => None,
        }
    }

    #[tokio::test]
    async fn display_xml_and_json() {
        // exigence: NSO-CLI-AFFICHAGE-08
        let b = bench_display();
        let mut t = b.terminal("admin").await;
        let xml = t.command("show running-config ex top | display xml").await;
        let Some(xml) = between(&xml, '<', '>') else {
            panic!("aucun XML dans la sortie : {xml:?}");
        };
        assert!(xml_well_formed(&xml), "XML mal formé : {xml:?}");
        assert!(
            xml.contains("urn:nos:test:ex-cli"),
            "espace de noms : {xml:?}"
        );
        assert!(
            xml.contains("<name") && xml.contains("R1"),
            "feuille name : {xml:?}"
        );
        assert!(xml.contains("1500"));
        let json = t
            .command("show running-config ex top | display json")
            .await;
        let Some(json) = between(&json, '{', '}') else {
            panic!("aucun JSON dans la sortie : {json:?}");
        };
        let v: serde_json::Value = match serde_json::from_str(&json) {
            Ok(v) => v,
            Err(e) => panic!("JSON invalide ({e}) : {json:?}"),
        };
        // RFC 7951 : le nœud de premier niveau est qualifié par le nom du module.
        assert!(
            v.get("ex-cli:ex").is_some(),
            "membre qualifié ex-cli:ex : {json:?}"
        );
        assert_eq!(find_it(&v, "name"), Some(&serde_json::json!("R1")));
        assert_eq!(
            find_it(&v, "mtu"),
            Some(&serde_json::json!(1500)),
            "uint16 en nombre"
        );
    }

    #[tokio::test]
    async fn display_state_data() {
        // exigence: NSO-CLI-MODE-05
        let b = bench_display();
        let mut t = b.terminal("admin").await;
        let state = t.command("show ex top etat").await;
        assert!(
            state.contains("42"),
            "données config false attendues : {state:?}"
        );
        assert!(
            b.core.calls_count("lire_etat") >= 1,
            "les données d'état viennent du cœur"
        );
        // La configuration n'en contient pas.
        let conf = t.command("show running-config ex top").await;
        assert!(
            !conf.contains("42"),
            "l'état n'est pas de la configuration : {conf:?}"
        );
        assert!(conf.contains("R1"));
    }

    /// Cœur avec 120 `slot` : `mtu` de la forme 2000 + numéro.
    fn bench_long() -> Bench {
        let b = Bench::with_config();
        let mut a = config_initial();
        for n in 1..=120 {
            create(&mut a, &format!("/ex-cli:ex/top/slot[num='{n}']"));
            set(
                &mut a,
                &format!("/ex-cli:ex/top/slot[num='{n}']/mtu"),
                &(2000 + n).to_string(),
            );
        }
        b.core.preload(a);
        b
    }

    #[tokio::test]
    async fn display_pagination_more_nomore() {
        // exigence: NSO-CLI-PIPE-07
        let b = bench_long();
        // Terminal de 24 lignes : la sortie longue est paginée.
        let mut t = b.terminal("admin").await;
        let page = t.command("show running-config").await;
        let first_one = t.line("").await;
        drop(first_one);
        assert!(page.contains("2001"), "début de la sortie : {page:?}");
        assert!(!page.contains("2120"), "la sortie doit être paginée");
        // Les pages suivantes arrivent à la touche espace.
        let mut everything = page.clone();
        for _ in 0..60 {
            if everything.contains("2120") {
                break;
            }
            everything.push_str(&t.send(b" ").await);
        }
        assert!(everything.contains("2120"), "la fin doit arriver page après page");
        t.send(&[0x03]).await;
        // `| nomore` supprime la pagination.
        let mut t2 = b.terminal("bob").await;
        let tout2 = t2.command("show running-config | nomore").await;
        assert!(
            tout2.contains("2001") && tout2.contains("2120"),
            "nomore : tout d'un coup"
        );
        // Sans terminal (hauteur inconnue) : pas de pagination.
        let without = TerminalParameters {
            type_terminal: "dumb".to_owned(),
            columns: 0,
            lines: 0,
        };
        let mut t3 = b.terminal_with("carol", without).await;
        let tout3 = t3.command("show running-config").await;
        assert!(
            tout3.contains("2001") && tout3.contains("2120"),
            "sans terminal : pas de pagination"
        );
    }

    #[tokio::test]
    async fn display_show_configuration_full_and_running() {
        // exigence: NSO-CLI-AFFICHAGE-04
        let b = bench_display();
        let mut t = in_config(&b, "admin").await;
        t.line("ex top name R2").await;
        let changes = t.command("show configuration").await;
        let complete = t.command("show full-configuration").await;
        let service = t.command("show configuration running").await;
        // Les changements en cours : la nouvelle valeur, pas le reste.
        assert!(changes.contains("R2"), "changements : {changes:?}");
        assert!(
            !changes.contains("1500"),
            "seulement les changements : {changes:?}"
        );
        // La configuration complète avec les changements locaux.
        assert!(
            complete.contains("R2") && complete.contains("1500"),
            "complète : {complete:?}"
        );
        assert!(!complete.contains("R1"));
        // La configuration sans les changements.
        assert!(
            service.contains("R1") && service.contains("1500"),
            "running : {service:?}"
        );
        assert!(!service.contains("R2"));
        assert_ne!(changes, complete);
        assert_ne!(complete, service);
        assert_ne!(changes, service);
    }

    #[tokio::test]
    async fn display_show_cli() {
        // exigence: NSO-CLI-AFFICHAGE-09
        let b = Bench::new();
        let params = TerminalParameters {
            type_terminal: "xterm".to_owned(),
            columns: 132,
            lines: 43,
        };
        let mut t = b.terminal_with("admin", params).await;
        let s = t.command("show cli").await.to_lowercase();
        assert!(s.contains("132"), "largeur d'écran : {s:?}");
        assert!(s.contains("43"), "longueur d'écran : {s:?}");
        assert!(s.contains("histor"), "historique : {s:?}");
        assert!(
            s.contains("idle")
                || s.contains("inactiv")
                || s.contains("timeout")
                || s.contains("délai"),
            "délai d'inactivité : {s:?}"
        );
        assert!(
            s.contains("pagin") || s.contains("more"),
            "pagination : {s:?}"
        );
        assert!(
            s.contains("complet") || s.contains("space") || s.contains("espace"),
            "complétion à l'espace : {s:?}"
        );
    }

    // ================================================================== ÉDITION DE LIGNE

    #[tokio::test]
    async fn revision_touched_line() {
        // exigence: NSO-CLI-EDITION-02, NSO-CLI-EDITION-03, NSO-CLI-EDITION-04
        let b = Bench::new();
        let mut t = b.terminal("admin").await;
        // Ctrl-A : début de ligne ; on complète « figure » en « configure ».
        t.send(b"figure").await;
        t.send(&[0x01]).await;
        t.send(b"con").await;
        t.send(b"\r").await;
        assert!(t.in_configuration(), "Ctrl-A puis saisie : configure");
        t.line("exit").await;
        assert!(t.in_operational());
        // Ctrl-E : fin de ligne.
        t.send(b"confi").await;
        t.send(&[0x01, 0x05]).await;
        t.send(b"gure\r").await;
        assert!(t.in_configuration(), "Ctrl-A puis Ctrl-E : fin de ligne");
        t.line("exit").await;
        // Retour arrière.
        t.send(b"configurex").await;
        t.send(&[0x7f]).await;
        t.send(b"\r").await;
        assert!(t.in_configuration(), "retour arrière");
        t.line("exit").await;
        // Flèche gauche puis insertion au milieu.
        t.send(b"configre").await;
        t.send(b"\x1b[D\x1b[D").await;
        t.send(b"u").await;
        t.send(b"\r").await;
        assert!(t.in_configuration(), "flèche gauche");
        t.line("exit").await;
        // Ctrl-W : efface le mot précédent.
        t.send(b"configure bogus").await;
        t.send(&[0x17]).await;
        t.send(b"\r").await;
        assert!(t.in_configuration(), "Ctrl-W efface le dernier mot");
        t.line("exit").await;
        // Ctrl-U : efface la ligne.
        t.send(b"xyz").await;
        t.send(&[0x15]).await;
        t.line("configure").await;
        assert!(t.in_configuration(), "Ctrl-U efface la ligne");
        t.line("exit").await;
        // Flèche haut : commande précédente (l'historique opérationnel finit par `configure`).
        let callback = t.send(b"\x1b[A").await;
        assert!(callback.contains("configure"), "flèche haut : {callback:?}");
        t.send(b"\r").await;
        assert!(t.in_configuration(), "la commande rappelée est exécutée");
        t.line("exit").await;
        // Ctrl-P : même effet que la flèche haut.
        let callback = t.send(&[0x10]).await;
        assert!(callback.contains("configure"), "Ctrl-P : {callback:?}");
        t.send(&[0x15]).await;
        // Ctrl-N : commande suivante ; en bas de l'historique la ligne est vide.
        t.send(&[0x10]).await;
        t.send(&[0x0e]).await;
        t.send(b"\r").await;
        assert!(t.in_operational(), "Ctrl-N revient à la ligne vide");
        assert!(!t.closed);
    }

    #[tokio::test]
    async fn revision_tab_and_question_mark() {
        // exigence: NSO-CLI-COMPLETION-01
        let b = Bench::with_config();
        let mut t = b.terminal("admin").await;
        // `?` : aide sans valider la ligne.
        let help = t.send(b"conf?").await;
        assert!(
            help.contains("configure"),
            "l'aide liste les commandes possibles : {help:?}"
        );
        assert!(t.in_operational(), "l'aide ne valide pas la ligne");
        // La ligne est gardée (sans `?`) : Entrée l'exécute comme abréviation unique.
        t.send(b"\r").await;
        assert!(t.in_configuration(), "la ligne `conf` est restée en place");
        t.line("exit").await;
        // Tab : complète un mot unique.
        let c = t.send(b"conf\t").await;
        assert!(c.contains("igure"), "Tab complète en `configure` : {c:?}");
        t.send(b"\r").await;
        assert!(t.in_configuration());
        // En configuration : Tab sur un préfixe de nœud YANG complète, `?` liste les enfants.
        let c2 = t.send(b"ex to\t").await;
        assert!(c2.contains('p'), "complétion de `top` : {c2:?}");
        t.send(&[0x15]).await;
        let children = t.send(b"ex top ?").await;
        for word in ["name", "description", "item", "slot"] {
            assert!(children.contains(word), "l'aide liste {word} : {children:?}");
        }
        t.send(&[0x15]).await;
        assert!(t.in_configuration());
        assert_eq!(b.core.sends_count(), 0);
    }

    #[tokio::test]
    async fn history_show_history() {
        // exigence: NSO-CLI-EDITION-07
        let b = Bench::new();
        let mut t = b.terminal("admin").await;
        t.line("help").await;
        t.line("who").await;
        let everything = t.command("show history").await;
        assert!(everything.contains("help"), "première commande : {everything:?}");
        assert!(everything.contains("who"), "deuxième commande : {everything:?}");
        let line = everything.lines().find(|l| l.contains("help"));
        let Some(line) = line else {
            panic!("ligne de `help` attendue : {everything:?}");
        };
        assert!(
            line.chars().any(|c| c.is_ascii_digit()),
            "la ligne porte une date : {line:?}"
        );
        // Un argument limite le nombre de lignes.
        let item = t.command("show history 1").await;
        assert!(
            !item.contains("help"),
            "show history 1 ne rend que la dernière : {item:?}"
        );
        assert!(!item.trim().is_empty());
    }

    #[tokio::test]
    async fn history_by_mode() {
        // exigence: NSO-CLI-EDITION-01
        let b = Bench::new();
        let mut t = b.terminal("admin").await;
        t.line("who").await;
        t.line("configure").await;
        t.line("validate").await;
        // En configuration : seul l'historique de configuration est lisible.
        let high = t.send(b"\x1b[A").await;
        assert!(
            high.contains("validate"),
            "historique de configuration : {high:?}"
        );
        assert!(
            !high.contains("who"),
            "l'historique opérationnel n'est pas lisible ici : {high:?}"
        );
        t.send(&[0x15]).await;
        t.line("exit").await;
        assert!(t.in_operational());
        // En opérationnel : la dernière commande est `configure`, pas `validate`.
        let high = t.send(b"\x1b[A").await;
        assert!(
            high.contains("configure"),
            "historique opérationnel : {high:?}"
        );
        assert!(
            !high.contains("validate"),
            "l'historique de configuration n'est pas lisible ici"
        );
        t.send(b"\x1b[A").await;
        let still = t.send(b"\x1b[A").await;
        assert!(!still.contains("validate"));
        t.send(&[0x15]).await;
        // Il est retrouvé à l'entrée suivante en configuration.
        t.line("configure").await;
        let high = t.send(b"\x1b[A").await;
        assert!(
            high.contains("validate"),
            "retrouvé aux entrées suivantes : {high:?}"
        );
    }

    #[tokio::test]
    async fn session_who_and_logout() {
        // exigence: NSO-CLI-COMMANDE-08
        // Bout en bout : deux sessions SSH ; `who` les liste, la courante porte `*` ;
        // `logout session <n>` ferme l'autre et libère son verrou.
        let s = start(Bench::with_config()).await;
        let (h_a, ok_a) = connect(s.address(), "alice", &s.bench.secret).await;
        assert!(ok_a);
        let (mut c_a, _) = open_shell(&h_a).await;
        let (h_b, ok_b) = connect(s.address(), "bob", &s.bench.secret).await;
        assert!(ok_b);
        let (mut c_b, _) = open_shell(&h_b).await;
        let sessions = s.bench.ctx.sessions.list_entries();
        assert_eq!(sessions.len(), 2);
        let Some(id_b) = sessions
            .iter()
            .find(|i| i.identity.name == "bob")
            .map(|i| i.id)
        else {
            panic!("la session de bob doit être au registre");
        };
        let who = ssh_line(&mut c_a, "who").await.text;
        let l_alice: Vec<&str> = who
            .lines()
            .filter(|l| l.contains("alice") && l.contains('*'))
            .collect();
        let l_bob: Vec<&str> = who.lines().filter(|l| l.contains("bob")).collect();
        assert!(!l_alice.is_empty(), "la session courante porte * : {who:?}");
        assert!(!l_bob.is_empty(), "bob est listé : {who:?}");
        assert!(
            l_bob.iter().all(|l| !l.contains('*')),
            "seule la courante porte * : {who:?}"
        );
        // Bob tient un verrou (comme une session NETCONF le ferait).
        let identity_b = Identity::new_value(
            "bob",
            Method::Password,
            std::net::IpAddr::from([127, 0, 0, 1]),
            Listener::Cli,
        )
        .with_session(id_b);
        assert!(
            s.bench
                .core
                .set_internal_lock(&identity_b, Datastore::Candidate)
                .is_ok()
        );
        ssh_line(&mut c_a, &format!("logout session {id_b}")).await;
        let l = read_up_to(&mut c_b, TIMEOUT, |_| false).await;
        assert!(l.closed, "la session visée doit être fermée");
        let registry = s.bench.ctx.sessions.clone();
        assert!(
            wait(|| registry.count() == 1).await,
            "bob sort du registre"
        );
        let core = s.bench.core.clone();
        assert!(
            wait(|| core.lock_of(Datastore::Candidate).is_none()).await,
            "le verrou de la session fermée est libéré"
        );
        assert!(core.g().terminated_items.contains(&id_b));
        s.server.stop().await;
    }

    // ================================================================== ROBUSTESSE

    /// Envoie des octets quelconques, puis force la sortie : Ctrl-C, Ctrl-U et `exit` jusqu'à la
    /// fermeture. Rend `true` si la session finit par se fermer.
    async fn burst_then_output(bytes: &[u8]) -> bool {
        let b = Bench::with_config();
        let mut t = b.terminal("admin").await;
        for chunk in bytes.chunks(7) {
            let output = t.session.receive_bytes(chunk).await;
            if output.close {
                return true;
            }
        }
        for _ in 0..12 {
            let _ = t.session.receive_bytes(&[0x03, 0x15]).await;
            let output = t.session.receive_bytes(b"exit\r").await;
            if output.close {
                return true;
            }
        }
        false
    }

    fn terminal_byte() -> impl Strategy<Value = u8> {
        prop_oneof![
            4 => any::<u8>(),
            2 => Just(0x1b_u8),
            2 => Just(b'['),
            1 => Just(b'\r'),
            1 => Just(b'?'),
            1 => Just(b'\t'),
            1 => Just(0x7f_u8),
            1 => Just(0xff_u8),
            2 => 0x20_u8..0x7f_u8,
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 12, failure_persistence: None, ..ProptestConfig::default() })]

        #[test]
        fn octets_aleatoires_sans_panique(bytes in proptest::collection::vec(terminal_byte(), 0..300)) {
            // exigence: BRIEF-TEST-7
            let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                Ok(rt) => rt,
                Err(e) => panic!("exécuteur indisponible : {e}"),
            };
            let closed = rt.block_on(burst_then_output(&bytes));
            prop_assert!(closed, "une ligne `exit` finale doit fermer la session");
        }
    }

    #[tokio::test]
    async fn paste_10000_lines() {
        // exigence: BRIEF-TEST-7
        let b = Bench::with_config();
        let mut t = in_config(&b, "admin").await;
        let mut pasted = String::new();
        for i in 1..=10_000_u32 {
            if i % 2 == 1 {
                pasted.push_str(&format!("ex top name n{i}\r"));
            } else {
                pasted.push_str(&format!("ex top description v{i}\r"));
            }
        }
        let output = t.send(pasted.as_bytes()).await;
        assert!(!t.closed);
        assert!(t.in_configuration(), "la session reste en configuration");
        assert!(output.trim_end().ends_with(t.prompt().trim_end()));
        // Toutes traitées, dans l'ordre : la dernière écriture de chaque feuille gagne.
        let c = b.core.candidate();
        assert_eq!(read(&c, NAME).as_deref(), Some("n9999"));
        assert_eq!(read(&c, DESCRIPTION).as_deref(), Some("v10000"));
        assert_eq!(read(&b.core.running(), NAME).as_deref(), Some("R1"));
        // La session répond encore normalement.
        t.line("commit").await;
        assert_eq!(
            read(&b.core.running(), DESCRIPTION).as_deref(),
            Some("v10000")
        );
    }
}
