//! Tests d'acceptation (WP217T) du commit confirmé demandé par l'utilisateur sur plusieurs
//! équipements et du retour automatique (contrat J2, WP203, §4 et §5) : lancer avec un délai,
//! confirmer, annuler, prolonger, expirer, reprendre après un arrêt, refus des équipements sans
//! `:confirmed-commit:1.1`.
//!
//! Écrits contre les signatures et la documentation du contrat (`nos-txn::confirmed`, proposition
//! `WP203-contrat-j2-txn-devices.md`, §4 et §5), sans lire d'implémentation. Équipements d'en face :
//! le simulateur J2 de `nos-testkit` (SSH réel, local).
//!
//! Notes de conception des tests :
//!
//! - Aucune attente réelle de 600 s : les minuteurs des simulateurs sont sur l'horloge **manuelle**
//!   du simulateur (`SimulatorHandle::advance`) et l'horloge du serveur (`Clock` du contexte) est
//!   une horloge de test réglée en parallèle (`Bench::advance`). Le temps « en pause » de `tokio` n'est
//!   pas utilisé : les échanges SSH sont réels et un temps qui saute les romprait.
//! - Modèle de processus de J2 : la CLI sort après chaque commande ; « arrêt brutal » = le futur est
//!   abandonné, puis un **nouveau contexte** (`ctx_new`, verrous fins neufs) travaille sur le même
//!   magasin.
//! - Les équipements lisent leurs identifiants dans l'environnement et l'édition 2024 interdit
//!   `set_var` sans `unsafe` : chaque test relance le binaire de test sur lui seul (`--exact`) avec des
//!   variables posées par `Command::env` ; le parent vérifie que l'enfant a réussi, l'enfant porte les
//!   vraies assertions.
//! - Le contrat l'emporte sur la spec : `confirm` après l'échéance rend `ConfirmationExpired` ; un
//!   équipement injoignable à la reprise n'est pas une erreur (`IssueResumption::ToResolve`).

use std::collections::BTreeMap;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nos_connect::errors::ConnectionError;
use nos_connect::netconf_client::{
    Capabilities, ClientNetconf, Connector, NetconfConnector, ExchangeObserver, DeviceSession,
};
use nos_connect::netconf_transport::{Authentication, SshTarget, Secret, HostVerification};
use nos_connect::profile::{DeviceProfile, EffectiveSettings};
use nos_data::tree::{DataTree, IdDatastore};
use nos_data::codec_xml::{DecodingOptions, decoder_xml};
use nos_devices::inventory::{Device, Inventory, CredentialsSource};
use nos_devices::sync::sync_from;
use nos_store::history_log::{LogFilter, CommitSummary};
use nos_store::engine::{
    ConfigStored, Timestamp, DeviceId, Store, NewCommit, CommitNumber,
};
use nos_testkit::sim_behaviors::{Trigger, Effect, OperationStep, Failure, Repetition};
use nos_testkit::sim_netconf::{
    Authentication as AuthSim, ConfigSimulator, ModuleYang, SimulatorHandle, Direction, Simulator,
    ConfirmedCommitVersion,
};
use nos_testkit::sim_store::{Datastore, NS_NETCONF_BASE, NodeXml, LightSchema, TagError};
use nos_txn::confirmed::{
    ConfirmationState, MarkWait, OptionsConfirmation, parse_wait_message,
    parse_confirmation_message_in_progress, cancel, confirm, confirmations_state,
    wait_message, confirmation_in_progress_message, extend,
};
use nos_txn::errors::TxnError;
use nos_txn::plan::ModificationTarget;
use nos_txn::tracked::{BrandKind, IdTransaction, UnfinishedTransaction, parse_message};
use nos_txn::transaction::{
    TransactionContext, DeviceProvider, DeviceBrandKind, Clock, IssueResumption,
    OptionsTransaction, TransactionReport, TransactionResult, Transaction,
    parse_device_message, resume_transactions, multiple_unfinished_transactions,
};
use nos_txn::locks::LockManager;
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};

const NS: &str = "urn:nos:wp217t";
const MODULE_NAME: &str = "nos-wp217t";
const VAR_USER: &str = "NOS_WP217T_UTILISATEUR";
const VAR_PASSWORD: &str = "NOS_WP217T_MOT_DE_PASSE";
const VAR_CHILD: &str = "NOS_WP217T_ENFANT";
const URI_ROLLBACK: &str = "urn:ietf:params:netconf:capability:rollback-on-error:1.0";
const LIGHT_SCHEMA: &str =
    "lists:\n  - path: /{urn:nos:wp217t}conf/{urn:nos:wp217t}interface\n    keys: [nom]\n";
const DEPARTURE_MS: u64 = 1_700_000_000_000;

const MODULE_YANG: &str = r#"module nos-wp217t {
  yang-version 1.1;
  namespace "urn:nos:wp217t";
  prefix w;
  revision 2024-01-10 { description "test"; }
  container conf {
    leaf nom { type string; }
    list interface {
      key "nom";
      leaf nom { type string; }
      leaf description { type string; }
      leaf mtu { type uint32; }
    }
  }
}
"#;

// ---------------------------------------------------------------------------------------
// Aides générales (sans unwrap ni expect)
// ---------------------------------------------------------------------------------------

fn ok<T, E: std::fmt::Debug>(outcome: Result<T, E>, context: &str) -> T {
    outcome.unwrap_or_else(|e| panic!("{context} : {e:?}"))
}

fn present<T>(value: Option<T>, context: &str) -> T {
    value.unwrap_or_else(|| panic!("{context} : absent"))
}

/// Chaîne aléatoire (hexadécimale) précédée de `path_prefix`.
fn random(path_prefix: &str) -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut output = String::from(path_prefix);
    for _ in 0..2 {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
        h.write_u128(nanos);
        output.push_str(&format!("{:016x}", h.finish()));
    }
    output
}

/// Garde la valeur pour toute la durée du processus (test seulement : les poignées sont partagées
/// avec des tâches).
fn leak<T>(value: T) -> &'static T {
    Box::leak(Box::new(value))
}

fn _contains_bytes(millstone: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && millstone.windows(needle.len()).any(|f| f == needle)
}

/// Identifiants posés par le parent dans l'environnement de l'enfant.
#[derive(Clone)]
struct Credentials {
    user: String,
    password: String,
}

/// Les équipements lisent leurs identifiants dans l'environnement et l'édition 2024 interdit
/// `set_var` sans `unsafe` : le test relance son propre binaire (`--exact`) avec des variables posées
/// par `Command::env`. Dans l'enfant : rend les identifiants. Dans le parent : lance l'enfant, vérifie
/// qu'il a réussi, rend `None`.
fn parent_or_child(test: &str) -> Option<Credentials> {
    if std::env::var(VAR_CHILD).as_deref() == Ok(test) {
        return Some(Credentials {
            user: ok(std::env::var(VAR_USER), "variable utilisateur"),
            password: ok(std::env::var(VAR_PASSWORD), "variable mot de passe"),
        });
    }
    let exe = ok(std::env::current_exe(), "binaire de test");
    let output: Output = ok(
        Command::new(exe)
            .args([test, "--exact", "--nocapture", "--test-threads=1"])
            .env(VAR_CHILD, test)
            .env(VAR_USER, random("u"))
            .env(VAR_PASSWORD, random("mdp"))
            .output(),
        "lancement du test enfant",
    );
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
        "le test enfant {test} a échoué :\n{text}"
    );
    None
}

// ---------------------------------------------------------------------------------------
// Données de test
// ---------------------------------------------------------------------------------------

fn element(name: &str) -> NodeXml {
    NodeXml::element(Some(NS), name)
}

fn interface(name: &str, description: &str, mtu: u32) -> NodeXml {
    element("interface")
        .with_child(element("nom").with_text(name))
        .with_child(element("description").with_text(description))
        .with_child(element("mtu").with_text(&mtu.to_string()))
}

fn conf(name: &str, interfaces: &[(&str, &str, u32)]) -> NodeXml {
    let mut c = element("conf").with_child(element("nom").with_text(name));
    for (n, d, m) in interfaces {
        c = c.with_child(interface(n, d, *m));
    }
    c
}

fn data(children: Vec<NodeXml>) -> NodeXml {
    let mut d = NodeXml::element(Some(NS_NETCONF_BASE), "data");
    for e in children {
        d = d.with_child(e);
    }
    d
}

/// Config de départ de chaque équipement.
fn config_departure() -> NodeXml {
    data(vec![conf(
        "routeur",
        &[("eth0", "ancienne", 1500), ("eth1", "fibre", 1500)],
    )])
}

/// Config avec les descriptions données pour `eth0` et `eth1`.
fn config_desc(eth0: &str, eth1: &str) -> NodeXml {
    data(vec![conf(
        "routeur",
        &[("eth0", eth0, 1500), ("eth1", eth1, 1500)],
    )])
}

/// Config voulue : la description d'`eth0` change.
fn config_of(description: &str) -> NodeXml {
    config_desc(description, "fibre")
}

fn schema() -> Arc<YangContext> {
    let builder = ok(
        ContextBuilder::new().add_module_text(MODULE_YANG, FormatSource::Yang),
        "module de test",
    );
    Arc::new(ok(builder.compile(), "compilation du module"))
}

/// Arbre de données des racines `conf` d'un `<data>`.
fn tree_of(schema: &Arc<YangContext>, root: &NodeXml) -> DataTree {
    let xml: String = root
        .children
        .iter()
        .filter(|e| e.name == "conf" && e.namespace_names.as_deref() == Some(NS))
        .map(|e| e.serialize())
        .collect();
    if xml.is_empty() {
        return DataTree::new(Arc::clone(schema));
    }
    ok(
        decoder_xml(schema, xml.as_bytes(), &DecodingOptions::default()),
        "décodage de la config",
    )
}

// ---------------------------------------------------------------------------------------
// Horloge, fournisseur d'équipements, connecteur du banc
// ---------------------------------------------------------------------------------------

/// Horloge du serveur pour les tests : ne bouge que par `advance` (aucune lecture ne la fait avancer),
/// réglée en parallèle de celle des simulateurs (`Bench::advance`).
struct TestClock(AtomicU64);

impl TestClock {
    fn new_value() -> TestClock {
        TestClock(AtomicU64::new(DEPARTURE_MS))
    }

    fn advance(&self, duration: Duration) {
        self.0.fetch_add(duration.as_millis() as u64, Ordering::SeqCst);
    }
}

impl Clock for TestClock {
    fn now(&self) -> Timestamp {
        Timestamp(self.0.load(Ordering::SeqCst))
    }
}

/// Un seul module de test ; les réglages viennent du profil de chaque équipement et de ses
/// capacités mémorisées (pas de connexion).
struct BenchProvider {
    schema: Arc<YangContext>,
    profiles: BTreeMap<String, DeviceProfile>,
}

impl DeviceProvider for BenchProvider {
    fn schema(&self, _device: &Device) -> Result<Arc<YangContext>, TxnError> {
        Ok(Arc::clone(&self.schema))
    }

    fn settings(&self, device: &Device) -> Result<EffectiveSettings, TxnError> {
        let profile = self.profiles.get(&device.profile);
        let capabilities = Capabilities::from_uris(&device.capabilities);
        match (profile, capabilities) {
            (Some(p), Ok(c)) => {
                p.effective_settings(&c)
                    .map_err(|_| TxnError::DeviceNotSynchronized {
                        device: device.id.clone(),
                    })
            }
            _ => Err(TxnError::DeviceNotSynchronized {
                device: device.id.clone(),
            }),
        }
    }
}

type Condition = Arc<dyn Fn() -> bool + Send + Sync>;

/// Attend (au plus 10 s) qu'une condition devienne vraie ; sert à imposer un ordre aux équipements
/// (par exemple « `r2` ne se connecte qu'une fois `r1` prêt »).
async fn wait(condition: &Condition) {
    for _ in 0..5000 {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

/// Rendez-vous de connexion : chaque connexion attend que toutes les autres soient arrivées. Une
/// préparation séquentielle ne passe jamais le rendez-vous.
struct Listener {
    expected: usize,
    arrived: AtomicUsize,
    notification: tokio::sync::Notify,
}

impl Listener {
    async fn arrive(&self) -> Result<(), ConnectionError> {
        self.arrived.fetch_add(1, Ordering::SeqCst);
        self.notification.notify_waiters();
        let rendezvous = async {
            loop {
                let notified = self.notification.notified();
                if self.arrived.load(Ordering::SeqCst) >= self.expected {
                    return;
                }
                notified.await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), rendezvous)
            .await
            .map_err(|_| ConnectionError::TimeoutExceeded {
                operation: "rendez-vous de test".to_owned(),
                duration: Duration::from_secs(10),
            })
    }
}

/// Connecteur du banc : une session réelle (simulateur) par équipement, avec le profil de
/// l'équipement (choisi par le port), plus des commandes de test : compter les connexions, retenir
/// une connexion jusqu'à une condition, refuser les connexions (équipement injoignable), rendez-vous.
struct BenchConnector {
    by_port: BTreeMap<u16, NetconfConnector>,
    openings: AtomicUsize,
    retained_items: Mutex<BTreeMap<u16, Condition>>,
    budgets: Mutex<BTreeMap<u16, usize>>,
    listener: Mutex<Option<Arc<Listener>>>,
}

impl Connector for BenchConnector {
    type Session = ClientNetconf;

    async fn open(
        &self,
        target: &SshTarget,
        observer: Option<Arc<dyn ExchangeObserver>>,
    ) -> Result<ClientNetconf, ConnectionError> {
        self.openings.fetch_add(1, Ordering::SeqCst);
        let kept = self
            .retained_items
            .lock()
            .ok()
            .and_then(|g| g.get(&target.port).cloned());
        if let Some(condition) = kept {
            wait(&condition).await;
        }
        let listener = self.listener.lock().ok().and_then(|g| g.clone());
        if let Some(listener) = listener {
            listener.arrive().await?;
        }
        let refused = match self.budgets.lock() {
            Ok(mut budgets) => match budgets.get_mut(&target.port) {
                Some(0) => true,
                Some(remains) => {
                    *remains -= 1;
                    false
                }
                None => false,
            },
            Err(_) => false,
        };
        if refused {
            return Err(ConnectionError::Network {
                host: target.host.clone(),
                message: "équipement injoignable (test)".to_owned(),
            });
        }
        match self.by_port.get(&target.port) {
            Some(connector) => connector.open(target, observer).await,
            None => Err(ConnectionError::Network {
                host: target.host.clone(),
                message: "port inconnu du banc".to_owned(),
            }),
        }
    }
}

// ---------------------------------------------------------------------------------------
// Banc : simulateurs, magasin, inventaire
// ---------------------------------------------------------------------------------------

/// Les types d'équipement du contrat (§2.3) : A = `candidate` + commit confirmé 1.1 + `validate` ;
/// B = `candidate` sans commit confirmé ; C = `running` inscriptible seul.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    A,
    _AWithoutValidate,
    B,
    _C,
    /// `candidate` et `:confirmed-commit:1.0` seul.
    V10,
}

impl Kind {
    fn profile(self) -> &'static str {
        match self {
            Kind::A | Kind::B | Kind::V10 => "p-candidate-valide",
            Kind::_AWithoutValidate => "p-candidate",
            Kind::_C => "p-running",
        }
    }
}

fn profile_yaml(name: &str, target: &str, validate: bool) -> String {
    format!(
        "name: {name}\nbrand: test\nmodel: simulateur\nfamily: test\nsupport_level: simulateur\n\
         recognition:\n  - \"urn:ietf:params:netconf:base:1.0\"\n\
         modules:\n  source: get-schema\n  departure: [\"{MODULE_NAME}\"]\n\
         target_datastore: {target}\nacquire_lock: true\nvalidate_before_commit: {validate}\n\
         read_filters:\n  - '<conf xmlns=\"{NS}\"/>'\n\
         timeouts:\n  connection_s: 10\n  response_s: 30\n"
    )
}

/// Un équipement simulé à créer.
struct Spec {
    name: String,
    kind: Kind,
    outages: Vec<Failure>,
    rollback: bool,
    syncing: bool,
    ignore_timer: bool,
}

impl Spec {
    fn new(name: &str, kind: Kind) -> Spec {
        Spec {
            name: name.to_owned(),
            kind,
            outages: Vec::new(),
            rollback: false,
            syncing: true,
            ignore_timer: false,
        }
    }

    fn with_failures(mut self, outages: Vec<Failure>) -> Spec {
        self.outages = outages;
        self
    }

    fn _with_rollback(mut self) -> Spec {
        self.rollback = true;
        self
    }

    fn without_timer(mut self) -> Spec {
        self.ignore_timer = true;
        self
    }

    fn _not_synced(mut self) -> Spec {
        self.syncing = false;
        self
    }
}

/// `r1`, `r2`... de type A.
fn specs_a(n: usize) -> Vec<Spec> {
    (1..=n)
        .map(|i| Spec::new(&format!("r{i}"), Kind::A))
        .collect()
}

async fn start_sim(ids: &Credentials, spec: &Spec) -> SimulatorHandle {
    let mut cfg = ConfigSimulator::new_j2(
        &format!("sim-{}", spec.name),
        AuthSim::Password {
            user: ids.user.clone(),
            password: ids.password.clone(),
        },
    );
    cfg.config_initial = Some(Arc::new(config_departure()));
    cfg.schema = ok(LightSchema::from_yaml(LIGHT_SCHEMA), "schéma léger");
    cfg.modules = vec![ModuleYang {
        name: MODULE_NAME.to_owned(),
        revision: "2024-01-10".to_owned(),
        namespace_names: NS.to_owned(),
        text: MODULE_YANG.to_owned(),
    }];
    cfg.manual_clock = true;
    cfg.ignore_timer = spec.ignore_timer;
    match spec.kind {
        Kind::A => {}
        Kind::_AWithoutValidate => cfg.with_validate = false,
        Kind::V10 => {
            cfg = cfg.with_confirmed_commit(ConfirmedCommitVersion::V1_0);
        }
        Kind::B => {
            cfg.with_confirmed_commit = false;
            cfg.confirmed_commit_version = ConfirmedCommitVersion::NoneEntry;
        }
        Kind::_C => {
            cfg.with_candidate = false;
            cfg.with_confirmed_commit = false;
            cfg.confirmed_commit_version = ConfirmedCommitVersion::NoneEntry;
            cfg.with_validate = false;
        }
    }
    if spec.rollback {
        cfg.capabilities_additional.push(URI_ROLLBACK.to_owned());
    }
    cfg.behaviors.outages = spec.outages.clone();
    ok(Simulator::start(cfg).await, "démarrage du simulateur")
}

/// Une panne à une étape précise, une seule fois.
fn failure_step(operation: &str, step: OperationStep, effect: Effect) -> Failure {
    Failure {
        trigger: Trigger::Step {
            operation: operation.to_owned(),
            step,
        },
        effect,
        repetition: Repetition::Once,
    }
}

/// Consomme le premier `commit` reçu (le commit confirmé provisoire) sans rien changer : la panne
/// suivante sur `commit` vise donc la confirmation.
fn ignore_first_commit() -> Failure {
    failure_step("commit", OperationStep::Received, Effect::Timeout(Duration::ZERO))
}

/// `<rpc-error>` à chaque occurrence de l'opération (une seule fois).
fn failure_error_rpc(operation: &str, tag: TagError) -> Failure {
    Failure {
        trigger: Trigger::Operation(operation.to_owned()),
        effect: Effect::RpcError {
            tag,
            message: "refusé pour le test".to_owned(),
        },
        repetition: Repetition::Once,
    }
}

/// Le magasin vu du test : dernier numéro de commit et commits écrits depuis le début du banc.
struct Bench {
    sims: BTreeMap<String, SimulatorHandle>,
    store: Store,
    schema: Arc<YangContext>,
    ids: Credentials,
    connector: BenchConnector,
    provider: BenchProvider,
    locks: LockManager,
    clock: TestClock,
    base: CommitNumber,
}

impl Bench {
    /// Démarre les simulateurs, déclare les équipements et synchronise ceux qui doivent l'être.
    async fn create(ids: Credentials, specs: Vec<Spec>) -> &'static Bench {
        let store = ok(Store::in_memory(), "magasin");
        let schema = schema();
        let mut profiles = BTreeMap::new();
        for (name, target, validate) in [
            ("p-candidate-valide", "candidate", true),
            ("p-candidate", "candidate", false),
            ("p-running", "running", false),
        ] {
            profiles.insert(
                name.to_owned(),
                ok(
                    DeviceProfile::from_yaml(&profile_yaml(name, target, validate)),
                    "profil",
                ),
            );
        }
        let profile_names: Vec<String> = profiles.keys().cloned().collect();
        let mut sims = BTreeMap::new();
        let mut by_port = BTreeMap::new();
        let mut devices = Vec::new();
        for spec in &specs {
            let sim = start_sim(&ids, spec).await;
            let port = sim.address().port();
            if let Some(profile) = profiles.get(spec.kind.profile()) {
                by_port.insert(port, NetconfConnector::per_profile(profile.clone()));
            }
            let eq = ok(
                Device::new(
                    &spec.name,
                    "127.0.0.1",
                    spec.kind.profile(),
                    CredentialsSource::Environment {
                        user: VAR_USER.to_owned(),
                        password: VAR_PASSWORD.to_owned(),
                    },
                    &sim.fingerprint_host_key(),
                ),
                "équipement",
            )
            .with_port(port);
            ok(
                Inventory::on(&store).add(
                    eq,
                    &profile_names,
                    "alice",
                    Timestamp(DEPARTURE_MS),
                ),
                "déclaration de l'équipement",
            );
            devices.push((spec.name.clone(), spec.syncing));
            sims.insert(spec.name.clone(), sim);
        }
        let connector = BenchConnector {
            by_port,
            openings: AtomicUsize::new(0),
            retained_items: Mutex::new(BTreeMap::new()),
            budgets: Mutex::new(BTreeMap::new()),
            listener: Mutex::new(None),
        };
        for (i, (name, syncing)) in devices.iter().enumerate() {
            if !*syncing {
                continue;
            }
            let id = ok(DeviceId::new(name), "identifiant");
            let eq = present(
                ok(
                    Inventory::on(&store).obtain(&id),
                    "obtenir l'équipement",
                ),
                "équipement déclaré",
            );
            ok(
                sync_from(
                    &connector,
                    &eq,
                    None,
                    &schema,
                    &store,
                    "alice",
                    Timestamp(DEPARTURE_MS + 1 + i as u64),
                )
                .await,
                "synchronisation initiale",
            );
        }
        for sim in sims.values() {
            sim.clear_log();
        }
        connector.openings.store(0, Ordering::SeqCst);
        let base = present(
            ok(store.last_commit(), "dernier commit"),
            "au moins un commit",
        );
        leak(Bench {
            sims,
            store,
            schema: Arc::clone(&schema),
            ids,
            connector,
            provider: BenchProvider { schema, profiles },
            locks: LockManager::new(),
            clock: TestClock::new_value(),
            base,
        })
    }

    /// Fait avancer d'un même temps l'horloge du serveur et celle de chaque simulateur.
    fn advance(&self, duration: Duration) {
        self.clock.advance(duration);
        for sim in self.sims.values() {
            sim.advance(duration);
        }
    }

    fn now(&self) -> Timestamp {
        self.clock.now()
    }

    fn id(&self, name: &str) -> DeviceId {
        ok(DeviceId::new(name), "identifiant")
    }

    fn sim(&self, name: &str) -> &SimulatorHandle {
        match self.sims.get(name) {
            Some(s) => s,
            None => panic!("simulateur {name} inconnu"),
        }
    }

    /// Contexte de transaction avec les réglages par défaut.
    fn ctx(&self) -> TransactionContext<'_, BenchConnector> {
        TransactionContext::new(
            &self.store,
            &self.connector,
            &self.locks,
            &self.provider,
            &self.clock,
        )
    }

    /// Contexte d'un « nouveau processus » sur le même magasin : verrous fins neufs.
    fn ctx_new(&'static self) -> TransactionContext<'static, BenchConnector> {
        let locks = leak(LockManager::new());
        TransactionContext::new(
            &self.store,
            &self.connector,
            locks,
            &self.provider,
            &self.clock,
        )
    }

    fn tree(&self, root: &NodeXml) -> DataTree {
        tree_of(&self.schema, root)
    }

    /// Transaction qui change une description par équipement (config voulue complète).
    fn transaction(&self, requested: &[(&str, NodeXml)]) -> Transaction {
        let mut t = Transaction::new_value();
        for (name, desired) in requested {
            ok(
                t.modify(self.id(name), ModificationTarget::Wanted(self.tree(desired))),
                "modifier",
            );
        }
        t
    }

    fn options(&self) -> OptionsTransaction {
        OptionsTransaction::new_items("alice", "deploy 1")
    }

    fn copy(&self, name: &str) -> ConfigStored {
        present(
            ok(
                self.store.read_config(&self.id(name), &self.schema),
                "lire la copie",
            ),
            "copie",
        )
    }

    /// Config actuelle (`running`) de l'équipement simulé, décodée.
    fn running(&self, name: &str) -> DataTree {
        tree_of(&self.schema, &self.sim(name).config(Datastore::Running))
    }

    fn departure(&self) -> DataTree {
        self.tree(&config_departure())
    }

    fn last_commit(&self) -> Option<CommitNumber> {
        ok(self.store.last_commit(), "dernier commit")
    }

    fn log(&self) -> Vec<CommitSummary> {
        ok(self.store.log(&LogFilter::default()), "journal")
    }

    /// Commits écrits depuis le début du banc, du plus ancien au plus récent.
    fn commits(&self) -> Vec<CommitSummary> {
        let mut commits: Vec<CommitSummary> = self
            .log()
            .into_iter()
            .filter(|c| c.number_value > self.base)
            .collect();
        commits.reverse();
        commits
    }

    /// Commits de **configuration** écrits depuis le début du banc (ceux qui touchent un équipement ;
    /// les marqueurs n'en touchent aucun).
    fn commits_config(&self) -> Vec<CommitSummary> {
        self.commits()
            .into_iter()
            .filter(|c| !c.devices.is_empty())
            .collect()
    }

    fn openings(&self) -> usize {
        self.connector.openings.load(Ordering::SeqCst)
    }

    /// `true` si aucun simulateur n'a reçu le moindre message.
    fn no_message(&self) -> bool {
        self.sims.values().all(|s| s.log().is_empty())
    }

    fn retain(&self, name: &str, condition: Condition) {
        let port = self.sim(name).address().port();
        if let Ok(mut g) = self.connector.retained_items.lock() {
            g.insert(port, condition);
        }
    }

    /// Autorise `n` connexions de plus vers l'équipement, puis les refuse (injoignable).
    fn limit_connections(&self, name: &str, n: usize) {
        let port = self.sim(name).address().port();
        if let Ok(mut g) = self.connector.budgets.lock() {
            g.insert(port, n);
        }
    }

    fn render_reachable(&self, name: &str) {
        let port = self.sim(name).address().port();
        if let Ok(mut g) = self.connector.budgets.lock() {
            g.remove(&port);
        }
    }

    fn _install_listener(&self, expected: usize) {
        if let Ok(mut g) = self.connector.listener.lock() {
            *g = Some(Arc::new(Listener {
                expected,
                arrived: AtomicUsize::new(0),
                notification: tokio::sync::Notify::new(),
            }));
        }
    }

    /// Condition « l'équipement a fini sa préparation » : deux `get-config` reçus (contrôle de
    /// synchro et relecture).
    fn condition_prepare(&'static self, name: &str) -> Condition {
        let sim = self.sim(name);
        Arc::new(move || {
            ops_of(sim)
                .iter()
                .filter(|o| o.as_str() == "get-config:running")
                .count()
                >= 2
        })
    }

    /// Condition « l'équipement a reçu cette opération » (nom de `operation_name`).
    fn condition_received(&'static self, name: &str, operation: &'static str) -> Condition {
        let sim = self.sim(name);
        Arc::new(move || ops_of(sim).iter().any(|o| o == operation))
    }

    /// Session ordinaire du client de test (sans passer par les compteurs du banc).
    async fn session(&self, name: &str) -> ClientNetconf {
        let sim = self.sim(name);
        let mut target = SshTarget::new_value(
            "127.0.0.1",
            &self.ids.user,
            Authentication::Password(Secret::new(self.ids.password.clone())),
            HostVerification::Fingerprint(sim.fingerprint_host_key()),
        );
        target.port = sim.address().port();
        match self.connector.by_port.get(&target.port) {
            Some(connector) => ok(
                connector.open(&target, None).await,
                "ouverture d'une session de test",
            ),
            None => panic!("port inconnu"),
        }
    }

    /// Un autre client peut verrouiller `candidate` de l'équipement (les verrous sont rendus) ;
    /// quelques essais, car la fermeture d'une session coupée se constate côté équipement.
    async fn other_locked_client(&self, name: &str) -> bool {
        for _ in 0..300 {
            let mut session = self.session(name).await;
            let locked = session.acquire_lock(IdDatastore::Candidate).await.is_ok();
            if locked {
                let _ = session.unlock(IdDatastore::Candidate).await;
            }
            let _ = session.close().await;
            if locked {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        false
    }

    /// Commit sans changement (marqueur fabriqué à la main).
    fn _marker(&self, message: &str) -> CommitNumber {
        ok(
            self.store.validate_commit(NewCommit {
                author: "alice".to_owned(),
                message: message.to_owned(),
                timestamp: Timestamp(DEPARTURE_MS + 500_000),
                changes: Vec::new(),
            }),
            "marqueur",
        )
    }
}

// ---------------------------------------------------------------------------------------
// Journal des simulateurs : ce que chaque équipement a reçu
// ---------------------------------------------------------------------------------------

/// Nom de l'opération d'un message reçu, avec son datastore : `hello`, `lock:candidate`,
/// `get-config:running`, `edit-config:candidate`, `validate:candidate`, `commit` (simple),
/// `commit-confirmed` (`<confirmed/>`), `commit-confirmation` (`<persist-id>`), `cancel-commit`,
/// `cancel-commit:persist-id`, `discard-changes`, `unlock:running`, `close-session`.
fn operation_name(xml: &str) -> String {
    let Ok(root) = NodeXml::parse(xml) else {
        return "illisible".to_owned();
    };
    if root.name == "hello" {
        return "hello".to_owned();
    }
    let Some(op) = root.children.first() else {
        return root.name;
    };
    let has_child = |name: &str| op.children.iter().any(|e| e.name == name);
    let datastore = |container: &str| {
        op.children
            .iter()
            .find(|e| e.name == container)
            .and_then(|c| c.children.first())
            .map(|d| d.name.clone())
            .unwrap_or_default()
    };
    match op.name.as_str() {
        "lock" | "unlock" | "edit-config" => format!("{}:{}", op.name, datastore("target")),
        "get-config" | "validate" => format!("{}:{}", op.name, datastore("source")),
        // `<confirmed/>` d'abord : une prolongation porte `<confirmed/>` ET `<persist-id>`
        // (RFC 6241 § 8.4.1) ; seule une confirmation a `<persist-id>` sans `<confirmed/>`
        "commit" if has_child("confirmed") => "commit-confirme".to_owned(),
        "commit" if has_child("persist-id") => "commit-confirmation".to_owned(),
        "cancel-commit" if has_child("persist-id") => "cancel-commit:persist-id".to_owned(),
        other => other.to_owned(),
    }
}

/// Opérations reçues par le simulateur, dans l'ordre (le `<hello>` en premier).
fn ops_of(sim: &SimulatorHandle) -> Vec<String> {
    sim.log()
        .into_iter()
        .filter(|m| m.direction == Direction::Received)
        .map(|m| operation_name(&m.xml))
        .collect()
}

/// Opérations reçues avec le numéro de session.
fn _session_ops(sim: &SimulatorHandle) -> Vec<(u32, String)> {
    sim.log()
        .into_iter()
        .filter(|m| m.direction == Direction::Received)
        .map(|m| (m.session_id, operation_name(&m.xml)))
        .collect()
}

/// Texte d'un enfant direct de l'opération du premier message reçu qui porte ce nom d'opération.
fn text_of(sim: &SimulatorHandle, operation: &str, child: &str) -> Option<String> {
    sim.log()
        .into_iter()
        .filter(|m| m.direction == Direction::Received && operation_name(&m.xml) == operation)
        .find_map(|m| {
            let root = NodeXml::parse(&m.xml).ok()?;
            let op = root.children.first()?;
            let e = op.children.iter().find(|e| e.name == child)?;
            Some(e.text.clone().unwrap_or_default())
        })
}

/// Octets du premier message reçu qui porte ce nom d'opération.
fn _bytes_of(sim: &SimulatorHandle, operation: &str) -> Option<Vec<u8>> {
    sim.log()
        .into_iter()
        .find(|m| m.direction == Direction::Received && operation_name(&m.xml) == operation)
        .map(|m| m.bytes)
}

fn _as_strings(ops: &[&str]) -> Vec<String> {
    ops.iter().map(|o| (*o).to_owned()).collect()
}

/// Journal complet d'un équipement de type A (contrat §2.3) : 13 messages avec `validate`, 12 sans.
fn _ops_type_a(validate: bool) -> Vec<String> {
    let mut ops = _as_strings(&[
        "hello",
        "lock:candidate",
        "lock:running",
        "discard-changes",
        "get-config:running",
        "edit-config:candidate",
    ]);
    if validate {
        ops.push("validate:candidate".to_owned());
    }
    ops.extend(_as_strings(&[
        "commit-confirme",
        "get-config:running",
        "commit-confirmation",
        "unlock:running",
        "unlock:candidate",
        "close-session",
    ]));
    ops
}

/// Journal complet d'un équipement de type B : 12 messages avec `validate`, 11 sans.
fn _ops_type_b(validate: bool) -> Vec<String> {
    let mut ops = _as_strings(&[
        "hello",
        "lock:candidate",
        "lock:running",
        "discard-changes",
        "get-config:running",
        "edit-config:candidate",
    ]);
    if validate {
        ops.push("validate:candidate".to_owned());
    }
    ops.extend(_as_strings(&[
        "commit",
        "get-config:running",
        "unlock:running",
        "unlock:candidate",
        "close-session",
    ]));
    ops
}

/// Journal complet d'un équipement de type C : 7 messages.
fn _ops_type_c() -> Vec<String> {
    _as_strings(&[
        "hello",
        "lock:running",
        "get-config:running",
        "edit-config:running",
        "get-config:running",
        "unlock:running",
        "close-session",
    ])
}

/// L'équipement a été défait comme l'exige le contrat (§2.6) : s'il a reçu un commit confirmé
/// provisoire, un `cancel-commit` avec `persist-id` ; s'il a reçu une édition sans commit, un
/// `discard-changes` après elle ; dans tous les cas la dernière session rend ses verrous
/// (`unlock:running` puis `unlock:candidate`, puis `close-session`).
fn _verify_undone(name: &str, ops: &[String]) {
    let position = |target: &str| ops.iter().position(|o| o == target);
    if let Some(i) = position("commit-confirme") {
        assert!(
            ops.iter().skip(i).any(|o| o == "cancel-commit:persist-id"),
            "{name} : commit confirmé sans cancel-commit après lui : {ops:?}"
        );
    } else if let Some(i) = position("edit-config:candidate") {
        assert!(
            ops.iter().skip(i).any(|o| o == "discard-changes"),
            "{name} : édition de candidate sans discard-changes après elle : {ops:?}"
        );
    }
    assert!(
        ops.ends_with(&_as_strings(&[
            "unlock:running",
            "unlock:candidate",
            "close-session"
        ])),
        "{name} : les verrous ne sont pas rendus à la fin : {ops:?}"
    );
}

// ---------------------------------------------------------------------------------------
// Marqueurs du magasin
// ---------------------------------------------------------------------------------------

/// Un marqueur de suivi lu dans l'historique.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Mark {
    Begin {
        id: IdTransaction,
        device: String,
    },
    Success {
        id: IdTransaction,
    },
    DeviceFailure {
        id: IdTransaction,
        device: String,
        effect: String,
    },
    DeviceClosure {
        id: IdTransaction,
        device: String,
        reason: String,
    },
    GlobalFailure {
        id: IdTransaction,
        effect: String,
    },
    GlobalClosure {
        id: IdTransaction,
        reason: String,
    },
}

fn mark_of(message: &str) -> Option<Mark> {
    if let Some(m) = parse_device_message(message) {
        return Some(match m.kind {
            DeviceBrandKind::Failure { effect } => Mark::DeviceFailure {
                id: m.id,
                device: m.device.as_str().to_owned(),
                effect,
            },
            DeviceBrandKind::Closure { reason } => Mark::DeviceClosure {
                id: m.id,
                device: m.device.as_str().to_owned(),
                reason,
            },
        });
    }
    parse_message(message).map(|m| match m.kind {
        BrandKind::Begin { device, .. } => Mark::Begin {
            id: m.id,
            device,
        },
        BrandKind::Success => Mark::Success { id: m.id },
        BrandKind::Failure { effect } => Mark::GlobalFailure { id: m.id, effect },
        BrandKind::Closure { reason } => Mark::GlobalClosure { id: m.id, reason },
    })
}

impl Bench {
    /// Marqueurs écrits depuis le début du banc, du plus ancien au plus récent.
    fn marks(&self) -> Vec<Mark> {
        self.commits()
            .iter()
            .filter_map(|c| mark_of(&c.message))
            .collect()
    }

    /// Lignes de vie à résoudre (par transaction et par équipement).
    fn unfinished(&self) -> Vec<UnfinishedTransaction> {
        ok(
            multiple_unfinished_transactions(&self.store),
            "transactions inachevées",
        )
    }

    /// Équipements à résoudre, triés.
    fn unfinished_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .unfinished()
            .iter()
            .map(|t| t.device.as_str().to_owned())
            .collect();
        names.sort();
        names.dedup();
        names
    }

    /// Chaque équipement du plan a un seul marqueur de début.
    fn starts_of(&self, id: IdTransaction) -> Vec<String> {
        let mut names: Vec<String> = self
            .marks()
            .into_iter()
            .filter_map(|m| match m {
                Mark::Begin { id: i, device } if i == id => Some(device),
                _ => None,
            })
            .collect();
        names.sort();
        names
    }

    /// Marqueurs de fin par équipement (échec ou clôture) de la transaction.
    fn ends_of(&self, id: IdTransaction) -> Vec<Mark> {
        self.marks()
            .into_iter()
            .filter(|m| match m {
                Mark::DeviceFailure { id: i, .. } | Mark::DeviceClosure { id: i, .. } => {
                    *i == id
                }
                _ => false,
            })
            .collect()
    }
}

/// Tous les marqueurs de début sont clos « échec (effet inchange) » (un par équipement donné).
fn _assert_ends_unchanged(bench: &Bench, id: IdTransaction, names: &[&str]) {
    let ends = bench.ends_of(id);
    for name in names {
        assert!(
            ends.iter().any(|m| matches!(m,
                Mark::DeviceFailure { device, effect, .. }
                    if device == name && effect == "inchange")),
            "{name} : fin « échec (effet inchange) » absente : {ends:?}"
        );
    }
    assert!(bench.unfinished().is_empty(), "plus rien à résoudre");
}

/// État final d'une transaction qui a échoué proprement : tous les équipements et toutes les copies
/// sont à leur config de départ, le magasin n'a aucun commit de configuration de plus.
fn assert_all_to_copy(bench: &Bench, names: &[&str]) {
    for name in names {
        assert!(
            bench.running(name) == bench.departure(),
            "{name} : l'équipement n'est pas revenu à sa config de départ"
        );
        assert!(
            bench.copy(name).tree == bench.departure(),
            "{name} : la copie a changé"
        );
    }
    assert!(
        bench.commits_config().is_empty(),
        "aucun commit de configuration attendu : {:?}",
        bench.commits_config()
    );
}

/// Le couple (erreur, étape) d'un `DeviceFailure`.
fn _device_failure(e: &TxnError) -> (&DeviceId, &str) {
    match e {
        TxnError::DeviceFailure {
            device, step, ..
        } => (device, step.as_str()),
        other => panic!("EchecEquipement attendue, obtenu {other:?}"),
    }
}

/// L'application doit échouer : rend l'erreur.
fn failure(outcome: Result<TransactionReport, TxnError>) -> TxnError {
    match outcome {
        Err(e) => e,
        Ok(report) => panic!("un échec était attendu, reçu {report:?}"),
    }
}

/// L'application doit réussir : rend le rapport.
fn succeeded(outcome: Result<TransactionReport, TxnError>) -> TransactionReport {
    match outcome {
        Ok(report) => report,
        Err(e) => panic!("un succès était attendu, reçu {e:?}"),
    }
}

fn _version_of(report: &TransactionReport) -> CommitNumber {
    match &report.outcome {
        TransactionResult::WasApplied { version } => *version,
        other => panic!("Appliquee attendue, obtenu {other:?}"),
    }
}

fn names_of(ids: &[DeviceId]) -> Vec<String> {
    ids.iter().map(|i| i.as_str().to_owned()).collect()
}

// ---------------------------------------------------------------------------------------
// Aides propres au commit confirmé
// ---------------------------------------------------------------------------------------

/// Un commit confirmé lancé par l'utilisateur.
struct Launch {
    id: IdTransaction,
    token: String,
    until: Timestamp,
}

fn seconds(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// Config attendue de `name` après un lancement par `launch`.
fn new_config(bench: &Bench, name: &str) -> DataTree {
    bench.tree(&config_of(&format!("nouvelle-{name}")))
}

/// Lance `apply` avec `--confirmed` sur les équipements `names` (une description par équipement).
/// Sans délai : celui des réglages (`confirmation_timeout`).
async fn launch(
    bench: &'static Bench,
    names: &[&str],
    timeout: Option<Duration>,
    persist: Option<&str>,
    message: &str,
) -> Launch {
    let requested: Vec<(&str, NodeXml)> = names
        .iter()
        .map(|n| (*n, config_of(&format!("nouvelle-{n}"))))
        .collect();
    let txn = bench.transaction(&requested);
    let ctx = bench.ctx();
    let mut options = OptionsTransaction::new_items("alice", message);
    options.confirmed = Some(timeout.unwrap_or(ctx.settings.confirmation_timeout));
    options.persist = persist.map(str::to_owned);
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    let report = succeeded(txn.apply(&ctx, &plan, &options).await);
    match report.outcome {
        TransactionResult::Waiting {
            until,
            persist_id,
        } => Launch {
            id: txn.id(),
            token: persist_id,
            until,
        },
        other => panic!("EnAttente attendue, obtenu {other:?}"),
    }
}

fn options_conf(author: &str) -> OptionsConfirmation {
    OptionsConfirmation::new_items(author)
}

/// Les confirmations non terminées à l'heure du serveur.
fn state(bench: &Bench) -> Vec<nos_txn::confirmed::ConfirmationInProgress> {
    ok(
        confirmations_state(&bench.store, bench.now()),
        "état des confirmations",
    )
}

/// L'opération doit échouer : rend l'erreur.
fn error<T: std::fmt::Debug>(outcome: Result<T, TxnError>) -> TxnError {
    match outcome {
        Err(e) => e,
        Ok(v) => panic!("un échec était attendu, reçu {v:?}"),
    }
}

/// Vide le journal de chaque simulateur et remet à zéro le compteur de connexions.
fn restart_from_zero(bench: &Bench) {
    for sim in bench.sims.values() {
        sim.clear_log();
    }
    bench.connector.openings.store(0, Ordering::SeqCst);
}

/// Toutes les marques « clôture » d'un équipement pour la transaction, avec leur raison.
fn closures_of(bench: &Bench, id: IdTransaction) -> Vec<(String, String)> {
    bench.ends_of(id)
        .into_iter()
        .filter_map(|m| match m {
            Mark::DeviceClosure {
                device, reason, ..
            } => Some((device, reason)),
            _ => None,
        })
        .collect()
}

/// L'équipement a rendu ses verrous (quelques essais : la fermeture d'une session coupée est
/// constatée côté équipement).
async fn wait_locks_released(bench: &'static Bench, names: &[&str]) {
    for name in names {
        assert!(
            bench.other_locked_client(name).await,
            "{name} : verrou jamais rendu"
        );
    }
}

/// Dernier message de commit qui se lit comme un marqueur d'attente.
fn wait_markers(bench: &Bench) -> Vec<(CommitSummary, MarkWait)> {
    bench.commits()
        .into_iter()
        .filter_map(|c| parse_wait_message(&c.message).map(|m| (c, m)))
        .collect()
}

// ---------------------------------------------------------------------------------------
// Lancement
// ---------------------------------------------------------------------------------------

// exigence: RFC6241-8.4.1-MUST-1, NSO-TXN-CONFIRME-02, NSO-TXN-CONFIRME-05
#[tokio::test]
async fn confirmed_launch_default_timeout() {
    let Some(ids) = parent_or_child("confirmed_launch_default_timeout") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    assert_eq!(bench.ctx().settings.confirmation_timeout, seconds(600));
    let l = launch(bench, &["r1", "r2"], None, None, "").await;

    assert_eq!(l.token, format!("nos-{}", l.id));
    assert_eq!(l.until, Timestamp(DEPARTURE_MS + 600_000));
    for name in ["r1", "r2"] {
        let sim = bench.sim(name);
        assert_eq!(
            text_of(sim, "commit-confirme", "confirm-timeout"),
            Some("600".to_owned()),
            "{name} : délai"
        );
        assert_eq!(
            text_of(sim, "commit-confirme", "persist"),
            Some(l.token.clone()),
            "{name} : jeton"
        );
        assert!(
            bench.running(name) == new_config(bench, name),
            "{name} : running montre la nouvelle config"
        );
        // pas de commit de confirmation : l'équipement attend
        assert!(!ops_of(sim).iter().any(|o| o == "commit-confirmation"));
    }
    let waits = state(bench);
    assert_eq!(waits.len(), 1);
    assert_eq!(waits[0].state, ConfirmationState::Waiting);
    assert_eq!(waits[0].brand.id, l.id);
    assert_eq!(waits[0].brand.token, l.token);
    assert_eq!(waits[0].brand.until, l.until);
    assert_eq!(waits[0].author, "alice");
    assert_eq!(names_of(&waits[0].brand.devices), ["r1", "r2"]);
}

// exigence: RFC6241-8.4.1-MUST-3
#[tokio::test]
async fn confirmed_explicit_timeout_and_user_token() {
    let Some(ids) = parent_or_child("confirmed_explicit_timeout_and_user_token") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let l = launch(
        bench,
        &["r1", "r2"],
        Some(seconds(90)),
        Some("mon-jeton"),
        "",
    )
    .await;

    assert_eq!(l.token, "mon-jeton");
    assert_eq!(l.until, Timestamp(DEPARTURE_MS + 90_000));
    for name in ["r1", "r2"] {
        let sim = bench.sim(name);
        assert_eq!(
            text_of(sim, "commit-confirme", "confirm-timeout"),
            Some("90".to_owned())
        );
        assert_eq!(
            text_of(sim, "commit-confirme", "persist"),
            Some("mon-jeton".to_owned())
        );
    }
    let waits = state(bench);
    assert_eq!(waits.len(), 1);
    assert_eq!(waits[0].brand.token, "mon-jeton");
}

// exigence: NSO-TXN-CONFIRME-02, BRIEF-PRUD-1
#[tokio::test]
async fn confirmed_no_config_commit_before_confirmation() {
    let Some(ids) = parent_or_child("confirmed_no_config_commit_before_confirmation") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let versions: Vec<CommitNumber> = ["r1", "r2"].iter().map(|n| bench.copy(n).version).collect();
    let l = launch(bench, &["r1", "r2"], None, None, "deploy 3").await;

    // le magasin n'a que des marqueurs : un début par équipement, puis l'attente
    let commits = bench.commits();
    assert_eq!(commits.len(), 3, "2 débuts et 1 attente : {commits:?}");
    assert!(bench.commits_config().is_empty());
    assert_eq!(bench.starts_of(l.id), ["r1", "r2"]);
    assert_eq!(wait_markers(bench).len(), 1);
    for (i, name) in ["r1", "r2"].iter().enumerate() {
        assert_eq!(
            bench.copy(name).version,
            versions[i],
            "{name} : copie inchangée"
        );
        assert!(bench.copy(name).tree == bench.departure());
    }
}

// exigence: RFC6241-8.4.1-MUST-1, BRIEF-TRACE-1
#[tokio::test]
async fn confirmed_utc_deadline_recorded() {
    let Some(ids) = parent_or_child("confirmed_utc_deadline_recorded") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let l = launch(bench, &["r1", "r2"], Some(seconds(300)), None, "").await;

    let expected = DEPARTURE_MS + 300_000;
    assert_eq!(l.until, Timestamp(expected));
    let markers = wait_markers(bench);
    assert_eq!(markers.len(), 1);
    assert_eq!(markers[0].1.until, Timestamp(expected));
    assert!(
        markers[0]
            .0
            .message
            .contains(&format!("jusqu'à {expected},")),
        "millisecondes UTC dans le marqueur : {}",
        markers[0].0.message
    );
    // l'horloge « murale » du serveur change : l'échéance enregistrée ne bouge pas
    bench.clock.advance(seconds(3600));
    let lu = ok(
        confirmations_state(&bench.store, Timestamp(DEPARTURE_MS + 7_200_000)),
        "état",
    );
    assert_eq!(lu.len(), 1);
    assert_eq!(lu[0].brand.until, Timestamp(expected));
}

// ---------------------------------------------------------------------------------------
// Marqueurs (fonctions pures)
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TRACE-1
#[test]
fn confirmed_marker_wait_format() {
    let eq = |name: &str| ok(DeviceId::new(name), "identifiant");
    let id = IdTransaction::from_value(7);
    let mut brand = MarkWait {
        id,
        until: Timestamp(1_700_000_090_000),
        token: "nos-0000000000000007".to_owned(),
        devices: vec![eq("r1"), eq("r2")],
        message: "deploy 7\nsuite sur une deuxième ligne".to_owned(),
    };
    let latest = "transaction 0000000000000007 : attente (jusqu'à 1700000090000, jeton nos-0000000000000007, équipements r1,r2)";
    let text = wait_message(&brand);
    assert_eq!(
        text,
        format!("deploy 7\nsuite sur une deuxième ligne\n\n{latest}")
    );
    assert_eq!(parse_wait_message(&text), Some(brand.clone()));
    // J1 inchangé : il ne reconnaît pas ce marqueur
    assert!(parse_message(&text).is_none());
    assert!(parse_message(latest).is_none());

    // message vide : le marqueur seul
    brand.message = String::new();
    let only = wait_message(&brand);
    assert_eq!(only, latest);
    assert_eq!(parse_wait_message(&only), Some(brand));

    // autres textes : jamais reconnus, jamais de panique
    for other in [
        "",
        "rien",
        "transaction 0000000000000001",
        "transaction 0000000000000001 : début (équipement r1, empreinte aa)",
        "transaction 0000000000000001 : échec (effet inchange)",
        "transaction 0000000000000001 : attente (jusqu'à abc, jeton x, équipements r1)",
    ] {
        assert!(parse_wait_message(other).is_none(), "{other:?}");
    }

    // marqueur « confirmation en cours »
    let in_progress = confirmation_in_progress_message(id, "nos-0000000000000007");
    assert_eq!(
        in_progress,
        "transaction 0000000000000007 : confirmation en cours (jeton nos-0000000000000007)"
    );
    assert_eq!(
        parse_confirmation_message_in_progress(&in_progress),
        Some((id, "nos-0000000000000007".to_owned()))
    );
    assert!(parse_message(&in_progress).is_none());
    assert!(parse_wait_message(&in_progress).is_none());
    assert!(parse_confirmation_message_in_progress(latest).is_none());
}

// ---------------------------------------------------------------------------------------
// Expiration et reprise
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-PRUD-1, RFC6241-8.4.1-MUST-1
#[tokio::test]
async fn confirmed_expires_without_confirmation() {
    let Some(ids) = parent_or_child("confirmed_expires_without_confirmation") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let l = launch(bench, &["r1", "r2"], None, None, "").await;

    bench.advance(seconds(601));
    // retour fait par les équipements eux-mêmes
    for name in ["r1", "r2"] {
        assert!(
            bench.running(name) == bench.departure(),
            "{name} : retour automatique"
        );
    }
    let waits = state(bench);
    assert_eq!(waits.len(), 1);
    assert_eq!(waits[0].state, ConfirmationState::Expired);

    // la commande suivante constate par relecture et clôt
    let ctx = bench.ctx_new();
    let report = ok(
        resume_transactions(&ctx, "alice", false).await,
        "reprise",
    );
    let t = present(
        report.transactions.iter().find(|t| t.id == l.id),
        "transaction reprise",
    );
    assert_eq!(t.reason, "expirée");
    assert!(
        t.devices
            .iter()
            .all(|(_, issue)| *issue == IssueResumption::AlreadyCopied),
        "{:?}",
        t.devices
    );
    let mut closures = closures_of(bench, l.id);
    closures.sort();
    assert_eq!(
        closures,
        [
            ("r1".to_owned(), "expirée".to_owned()),
            ("r2".to_owned(), "expirée".to_owned())
        ]
    );
    assert!(bench.unfinished().is_empty());
    assert!(state(bench).is_empty());
    assert_all_to_copy(bench, &["r1", "r2"]);
}

// exigence: BRIEF-TEST-6, RFC6241-8.4.1-MUST-5
#[tokio::test]
async fn confirmed_abrupt_stop_timeout_passed() {
    let Some(ids) = parent_or_child("confirmed_abrupt_stop_timeout_passed") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let l = launch(bench, &["r1", "r2"], None, None, "").await;

    // arrêt brutal : plus rien du processus ; l'échéance passe pendant qu'il est arrêté
    bench.advance(seconds(700));
    let ctx = bench.ctx_new();
    let report = ok(
        resume_transactions(&ctx, "alice", false).await,
        "reprise",
    );
    let t = present(
        report.transactions.iter().find(|t| t.id == l.id),
        "transaction reprise",
    );
    assert_eq!(t.reason, "expirée");
    let names: Vec<String> = t
        .devices
        .iter()
        .map(|(e, _)| e.as_str().to_owned())
        .collect();
    assert_eq!(names, ["r1", "r2"]);
    assert_eq!(closures_of(bench, l.id).len(), 2);
    assert!(bench.unfinished().is_empty());
    assert_all_to_copy(bench, &["r1", "r2"]);
}

// exigence: NSO-TXN-CONFIRME-05, BRIEF-PRUD-1
#[tokio::test]
async fn confirmed_device_unreachable_at_finding() {
    let Some(ids) = parent_or_child("confirmed_device_unreachable_at_finding") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let l = launch(bench, &["r1", "r2"], None, None, "").await;

    bench.advance(seconds(601));
    bench.limit_connections("r2", 0);
    let ctx = bench.ctx_new();
    let report = ok(
        resume_transactions(&ctx, "alice", false).await,
        "reprise",
    );
    let t = present(
        report.transactions.iter().find(|t| t.id == l.id),
        "transaction reprise",
    );
    let issue = |name: &str| {
        t.devices
            .iter()
            .find(|(e, _)| e.as_str() == name)
            .map(|(_, i)| *i)
    };
    assert_eq!(issue("r1"), Some(IssueResumption::AlreadyCopied));
    assert_eq!(issue("r2"), Some(IssueResumption::ToResolve));
    // r1 est clos, r2 reste ouvert « à resynchroniser »
    assert_eq!(
        closures_of(bench, l.id),
        [("r1".to_owned(), "expirée".to_owned())]
    );
    assert_eq!(bench.unfinished_names(), ["r2"]);
    // et r2 refuse une autre transaction
    let other = bench.transaction(&[("r2", config_of("autre"))]);
    let options = bench.options();
    let plan = ok(other.schedule(&ctx, &options), "plan");
    let e = failure(other.apply(&ctx, &plan, &options).await);
    assert!(
        matches!(&e, TxnError::UnfinishedTransaction { device, transaction, .. }
            if device.as_str() == "r2" && *transaction == l.id),
        "{e:?}"
    );

    // l'équipement revient : une nouvelle reprise le clôt
    bench.render_reachable("r2");
    let report = ok(
        resume_transactions(&ctx, "alice", false).await,
        "reprise 2",
    );
    assert!(report.transactions.iter().any(|t| t.id == l.id));
    assert!(bench.unfinished().is_empty());
    assert_eq!(closures_of(bench, l.id).len(), 2);
    assert_all_to_copy(bench, &["r1", "r2"]);
}

// exigence: BRIEF-PRUD-1
#[tokio::test]
async fn confirmed_device_does_not_return_alone() {
    let Some(ids) = parent_or_child("confirmed_device_does_not_return_alone") else {
        return;
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1", Kind::A),
            Spec::new("r2", Kind::A).without_timer(),
        ],
    )
    .await;
    let l = launch(bench, &["r1", "r2"], None, None, "").await;

    bench.advance(seconds(601));
    assert!(bench.running("r1") == bench.departure(), "r1 revient seul");
    assert!(
        bench.running("r2") == new_config(bench, "r2"),
        "r2 ignore son minuteur"
    );
    let ctx = bench.ctx_new();
    let report = ok(
        resume_transactions(&ctx, "alice", false).await,
        "reprise",
    );
    let t = present(
        report.transactions.iter().find(|t| t.id == l.id),
        "transaction reprise",
    );
    let issue = |name: &str| {
        t.devices
            .iter()
            .find(|(e, _)| e.as_str() == name)
            .map(|(_, i)| *i)
    };
    assert_eq!(issue("r1"), Some(IssueResumption::AlreadyCopied));
    assert!(
        matches!(
            issue("r2"),
            Some(IssueResumption::WasCancelled | IssueResumption::Restored)
        ),
        "r2 doit être ramené par la reprise : {:?}",
        issue("r2")
    );
    assert!(bench.unfinished().is_empty());
    assert_all_to_copy(bench, &["r1", "r2"]);
}

// exigence: BRIEF-PRUD-1, BRIEF-TEST-6
#[tokio::test]
async fn confirmed_resumption_manual_change_refused() {
    let Some(ids) = parent_or_child("confirmed_resumption_manual_change_refused") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let l = launch(bench, &["r1", "r2"], None, None, "").await;

    bench.advance(seconds(601));
    // quelqu'un change r1 à la main après le retour automatique
    bench.sim("r1")
        .replace_config(Datastore::Running, config_of("manuelle"));
    let ctx = bench.ctx_new();
    let report = ok(
        resume_transactions(&ctx, "alice", false).await,
        "reprise",
    );
    assert!(
        report
            .manual_changes
            .iter()
            .any(|(id, eq, _)| *id == l.id && eq.as_str() == "r1"),
        "changement manuel signalé"
    );
    assert!(
        bench.running("r1") == bench.tree(&config_of("manuelle")),
        "rien n'est écrasé sans --ecraser"
    );
    assert_eq!(bench.unfinished_names(), ["r1"]);
    assert!(bench.running("r2") == bench.departure());

    // avec --ecraser : retour à la copie
    ok(
        resume_transactions(&ctx, "alice", true).await,
        "reprise --ecraser",
    );
    assert!(bench.running("r1") == bench.departure());
    assert!(bench.unfinished().is_empty());
    assert!(bench.commits_config().is_empty());
}

// ---------------------------------------------------------------------------------------
// Confirmer
// ---------------------------------------------------------------------------------------

// exigence: RFC6241-8.4.1-MUST-3, NSO-TXN-CONFIRME-02
#[tokio::test]
async fn confirmed_confirm_before_end() {
    let Some(ids) = parent_or_child("confirmed_confirm_before_end") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let l = launch(bench, &["r1", "r2"], None, None, "").await;

    bench.advance(seconds(100));
    restart_from_zero(bench);
    let ctx = bench.ctx_new();
    let report = ok(
        confirm(&ctx, None, &options_conf("alice")).await,
        "confirmer",
    );
    let TransactionResult::WasApplied { version } = report.outcome else {
        panic!("Appliquee attendue : {:?}", report.outcome);
    };
    assert_eq!(report.id, l.id);
    assert_eq!(names_of(&report.devices), ["r1", "r2"]);

    for name in ["r1", "r2"] {
        let ops = ops_of(bench.sim(name));
        let conf = present(
            ops.iter().position(|o| o == "commit-confirmation"),
            "commit de confirmation",
        );
        let rereading = present(
            ops.iter().rposition(|o| o == "get-config:running"),
            "relecture",
        );
        assert!(
            conf < rereading,
            "{name} : relecture après la confirmation : {ops:?}"
        );
        assert_eq!(
            text_of(bench.sim(name), "commit-confirmation", "persist-id"),
            Some(l.token.clone())
        );
        assert!(!ops.iter().any(|o| o.starts_with("cancel-commit")));
    }
    // un seul commit de config, pour tous ; marqueurs clos par le succès
    let commits = bench.commits_config();
    assert_eq!(commits.len(), 1, "{commits:?}");
    assert_eq!(commits[0].number_value, version);
    assert_eq!(names_of(&commits[0].devices), ["r1", "r2"]);
    assert_eq!(Some(version), bench.last_commit());
    assert!(
        commits[0]
            .message
            .ends_with(&format!("transaction {}", l.id))
    );
    assert!(bench.unfinished().is_empty());
    assert!(state(bench).is_empty());
    // avancer ensuite les horloges ne change plus rien
    bench.advance(seconds(5000));
    for name in ["r1", "r2"] {
        assert!(bench.running(name) == new_config(bench, name), "{name}");
        assert!(
            bench.copy(name).tree == new_config(bench, name),
            "{name} : copie"
        );
    }
}

// exigence: RFC6241-8.4.1-MUST-1
#[tokio::test]
async fn confirmed_confirm_after_expiration_refused() {
    let Some(ids) = parent_or_child("confirmed_confirm_after_expiration_refused") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let l = launch(bench, &["r1", "r2"], None, None, "").await;

    bench.advance(seconds(700));
    restart_from_zero(bench);
    let prior = bench.commits().len();
    let ctx = bench.ctx_new();
    let e = error(confirm(&ctx, Some(l.id), &options_conf("alice")).await);
    assert!(
        matches!(&e, TxnError::ConfirmationExpired { transaction, until }
            if *transaction == l.id && *until == l.until),
        "{e:?}"
    );
    // rien n'est envoyé, rien n'est écrit
    assert!(bench.no_message());
    assert_eq!(bench.openings(), 0);
    assert_eq!(bench.commits().len(), prior);
    assert_all_to_copy(bench, &["r1", "r2"]);
}

// exigence: RFC6241-8.4.1-MUST-3
#[tokio::test]
async fn confirmed_invalid_token() {
    let Some(ids) = parent_or_child("confirmed_invalid_token") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let l = launch(bench, &["r1", "r2"], None, None, "").await;

    restart_from_zero(bench);
    let prior = bench.commits().len();
    let ctx = bench.ctx_new();
    let mut options = options_conf("alice");
    options.persist_id = Some("faux-jeton".to_owned());
    let e = error(confirm(&ctx, Some(l.id), &options).await);
    assert!(matches!(e, TxnError::InvalidToken { .. }), "{e:?}");
    assert!(
        !e.to_string().contains("faux-jeton"),
        "le jeton n'est pas recopié"
    );
    assert!(bench.no_message());
    assert_eq!(bench.commits().len(), prior);
    // l'attente reste valable
    let waits = state(bench);
    assert_eq!(waits.len(), 1);
    assert_eq!(waits[0].state, ConfirmationState::Waiting);
    for name in ["r1", "r2"] {
        assert!(bench.running(name) == new_config(bench, name), "{name}");
    }
    // le bon jeton réussit ensuite
    options.persist_id = Some(l.token.clone());
    let report = ok(confirm(&ctx, Some(l.id), &options).await, "confirmer");
    assert!(matches!(
        report.outcome,
        TransactionResult::WasApplied { .. }
    ));
    assert_eq!(bench.commits_config().len(), 1);
}

// exigence: NSO-CLI-CONFIG-07, BRIEF-TRACE-1
#[tokio::test]
async fn confirmed_original_message_preserved() {
    let Some(ids) = parent_or_child("confirmed_original_message_preserved") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let t1 = launch(bench, &["r1"], None, None, "deploy 7").await;
    let t2 = launch(bench, &["r2"], None, None, "deploy 8").await;
    let ctx = bench.ctx_new();

    // sans message : celui du lancement, l'identifiant, l'auteur de la confirmation
    ok(
        confirm(&ctx, Some(t1.id), &options_conf("bob")).await,
        "confirmer 1",
    );
    // avec message : c'est celui-là
    let mut options = options_conf("carole");
    options.message = Some("autre message".to_owned());
    ok(confirm(&ctx, Some(t2.id), &options).await, "confirmer 2");

    let commits = bench.commits_config();
    assert_eq!(commits.len(), 2, "{commits:?}");
    let c1 = present(
        commits.iter().find(|c| names_of(&c.devices) == ["r1"]),
        "commit de t1",
    );
    assert!(c1.message.starts_with("deploy 7"), "{}", c1.message);
    assert!(c1.message.ends_with(&format!("transaction {}", t1.id)));
    assert_eq!(c1.author, "bob");
    let c2 = present(
        commits.iter().find(|c| names_of(&c.devices) == ["r2"]),
        "commit de t2",
    );
    assert!(c2.message.starts_with("autre message"), "{}", c2.message);
    assert!(!c2.message.contains("deploy 8"));
    assert!(c2.message.ends_with(&format!("transaction {}", t2.id)));
    assert_eq!(c2.author, "carole");
}

// exigence: RFC6241-8.4.1-MUST-3, BRIEF-PRUD-1
#[tokio::test]
async fn confirmed_ambiguous_without_identifier() {
    let Some(ids) = parent_or_child("confirmed_ambiguous_without_identifier") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let t1 = launch(bench, &["r1"], Some(seconds(300)), None, "").await;
    let t2 = launch(bench, &["r2"], Some(seconds(100)), None, "").await;

    restart_from_zero(bench);
    let prior = bench.commits().len();
    let ctx = bench.ctx_new();
    for e in [
        error(confirm(&ctx, None, &options_conf("alice")).await),
        error(cancel(&ctx, None, &options_conf("alice")).await),
    ] {
        // de la plus proche à la plus lointaine échéance
        assert!(
            matches!(&e, TxnError::AmbiguousConfirmation { waiting }
                if *waiting == [t2.id, t1.id]),
            "{e:?}"
        );
    }
    assert!(bench.no_message());
    assert_eq!(bench.commits().len(), prior);
}

// exigence: BRIEF-PRUD-1, NSO-TXN-CONFIRME-02
#[tokio::test]
async fn confirmed_confirmation_verifies_reread_config() {
    let Some(ids) = parent_or_child("confirmed_confirmation_verifies_reread_config") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let l = launch(bench, &["r1", "r2"], None, None, "").await;

    // quelqu'un change r1 à la main pendant l'attente : la config relue n'est plus celle du plan
    bench.sim("r1")
        .replace_config(Datastore::Running, config_of("modif-manuelle"));
    bench.advance(seconds(100));
    let ctx = bench.ctx_new();
    let e = error(confirm(&ctx, Some(l.id), &options_conf("alice")).await);
    assert!(
        matches!(&e, TxnError::VerificationFailed { device, .. }
            if device.as_str() == "r1"),
        "{e:?}"
    );
    // retour à la copie de tous les équipements
    assert_all_to_copy(bench, &["r1", "r2"]);
}

// exigence: RFC6241-8.4.1-MUST-5, BRIEF-PRUD-1
#[tokio::test]
async fn confirmed_device_restarts_during_wait() {
    let Some(ids) = parent_or_child("confirmed_device_restarts_during_wait") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let l = launch(bench, &["r1", "r2"], None, None, "").await;

    // r2 redémarre : il oublie le commit en attente et revient à l'état d'avant
    bench.sim("r2").restart_server();
    bench.advance(seconds(100));
    let ctx = bench.ctx_new();
    let e = error(confirm(&ctx, Some(l.id), &options_conf("alice")).await);
    assert!(e.to_string().contains("r2"), "l'erreur nomme r2 : {e}");
    // r1, éventuellement déjà confirmé, est ramené à la copie ; aucun commit de config
    assert_all_to_copy(bench, &["r1", "r2"]);
}

// ---------------------------------------------------------------------------------------
// Annuler
// ---------------------------------------------------------------------------------------

// exigence: RFC6241-8.4.4.1-MUST-2, NSO-CLI-CONFIG-07
#[tokio::test]
async fn confirmed_explicit_cancel() {
    let Some(ids) = parent_or_child("confirmed_explicit_cancel") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let l = launch(bench, &["r1", "r2"], None, None, "").await;

    bench.advance(seconds(100));
    restart_from_zero(bench);
    let ctx = bench.ctx_new();
    let report = ok(cancel(&ctx, None, &options_conf("alice")).await, "annuler");
    assert_eq!(report.id, l.id);
    assert_eq!(report.outcome, TransactionResult::NothingToDo);
    assert_eq!(names_of(&report.devices), ["r1", "r2"]);
    assert_eq!(report.closures.len(), 2);

    for name in ["r1", "r2"] {
        let sim = bench.sim(name);
        assert!(
            ops_of(sim).iter().any(|o| o == "cancel-commit:persist-id"),
            "{name} : cancel-commit avec persist-id : {:?}",
            ops_of(sim)
        );
        assert_eq!(
            text_of(sim, "cancel-commit:persist-id", "persist-id"),
            Some(l.token.clone())
        );
        // retour immédiat, vérifié par relecture
        assert!(ops_of(sim).iter().any(|o| o == "get-config:running"));
        assert!(bench.running(name) == bench.departure());
    }
    let mut closures = closures_of(bench, l.id);
    closures.sort();
    assert_eq!(
        closures,
        [
            ("r1".to_owned(), "annulée".to_owned()),
            ("r2".to_owned(), "annulée".to_owned())
        ]
    );
    assert!(bench.unfinished().is_empty());
    assert!(state(bench).is_empty());
    assert_all_to_copy(bench, &["r1", "r2"]);
    // l'horloge qui passe l'ancienne échéance ne change rien
    bench.advance(seconds(5000));
    assert_all_to_copy(bench, &["r1", "r2"]);
}

// exigence: RFC6241-8.4.4.1-MUST-2
#[tokio::test]
async fn confirmed_cancel_unknown() {
    let Some(ids) = parent_or_child("confirmed_cancel_unknown") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    restart_from_zero(bench);
    let ctx = bench.ctx_new();

    // identifiant inconnu
    let unknown = IdTransaction::from_value(999);
    let e = error(cancel(&ctx, Some(unknown), &options_conf("alice")).await);
    assert!(
        matches!(&e, TxnError::UnknownConfirmation { transaction: Some(t) } if *t == unknown),
        "{e:?}"
    );
    // aucune attente et pas d'identifiant
    let e = error(cancel(&ctx, None, &options_conf("alice")).await);
    assert!(
        matches!(e, TxnError::UnknownConfirmation { transaction: None }),
        "{e:?}"
    );
    assert!(bench.no_message());

    // déjà terminée : confirmée, puis demandes répétées
    let l = launch(bench, &["r1"], None, None, "").await;
    ok(
        confirm(&ctx, Some(l.id), &options_conf("alice")).await,
        "confirmer",
    );
    restart_from_zero(bench);
    let prior = bench.commits().len();
    let e = error(cancel(&ctx, Some(l.id), &options_conf("alice")).await);
    assert!(matches!(e, TxnError::UnknownConfirmation { .. }), "{e:?}");
    let e = error(confirm(&ctx, Some(l.id), &options_conf("alice")).await);
    assert!(matches!(e, TxnError::UnknownConfirmation { .. }), "{e:?}");
    assert!(bench.no_message());
    assert_eq!(bench.commits().len(), prior);
    assert!(bench.running("r1") == new_config(bench, "r1"));
}

// ---------------------------------------------------------------------------------------
// Prolonger
// ---------------------------------------------------------------------------------------

// exigence: RFC6241-8.4.1-MUST-1, RFC6241-8.4.1-MUST-3
#[tokio::test]
async fn confirmed_extend_new_timeout() {
    let Some(ids) = parent_or_child("confirmed_extend_new_timeout") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let l = launch(bench, &["r1", "r2"], Some(seconds(100)), None, "").await;

    bench.advance(seconds(50));
    restart_from_zero(bench);
    let ctx = bench.ctx_new();
    let report = ok(
        extend(&ctx, None, seconds(120), &options_conf("alice")).await,
        "prolonger",
    );
    // « maintenant » relevé avant le premier commit : 50 s après le lancement
    let new_value = Timestamp(DEPARTURE_MS + 50_000 + 120_000);
    assert_eq!(
        report.outcome,
        TransactionResult::Waiting {
            until: new_value,
            persist_id: l.token.clone()
        }
    );
    for name in ["r1", "r2"] {
        let sim = bench.sim(name);
        assert!(ops_of(sim).iter().any(|o| o == "commit-confirme"), "{name}");
        assert_eq!(
            text_of(sim, "commit-confirme", "persist"),
            Some(l.token.clone())
        );
        assert_eq!(
            text_of(sim, "commit-confirme", "confirm-timeout"),
            Some("120".to_owned())
        );
    }
    let waits = state(bench);
    assert_eq!(waits.len(), 1);
    assert_eq!(waits[0].brand.until, new_value);
    assert_eq!(waits[0].brand.token, l.token);
    assert_eq!(waits[0].state, ConfirmationState::Waiting);

    // à l'ancienne échéance (100 s) rien ne revient
    bench.advance(seconds(51));
    for name in ["r1", "r2"] {
        assert!(
            bench.running(name) == new_config(bench, name),
            "{name} : avant la nouvelle échéance"
        );
    }
    assert_eq!(state(bench)[0].state, ConfirmationState::Waiting);
    // à la nouvelle (170 s) tout revient : 101 s + 70 s = 171 s
    bench.advance(seconds(70));
    for name in ["r1", "r2"] {
        assert!(
            bench.running(name) == bench.departure(),
            "{name} : après la nouvelle échéance"
        );
    }
    assert_eq!(state(bench)[0].state, ConfirmationState::Expired);
    assert!(bench.commits_config().is_empty());
}

// ---------------------------------------------------------------------------------------
// Refus avant toute connexion
// ---------------------------------------------------------------------------------------

// exigence: NSO-TXN-CONFIRME-04
#[tokio::test]
async fn confirmed_rejects_device_without_confirmed_commit() {
    let Some(ids) = parent_or_child("confirmed_rejects_device_without_confirmed_commit") else {
        return;
    };
    let bench = Bench::create(
        ids,
        vec![Spec::new("r1", Kind::A), Spec::new("r2", Kind::B)],
    )
    .await;
    let txn = bench.transaction(&[
        ("r1", config_of("nouvelle-r1")),
        ("r2", config_of("nouvelle-r2")),
    ]);
    let ctx = bench.ctx();
    let mut options = bench.options();
    options.confirmed = Some(seconds(600));
    let e = error(txn.schedule(&ctx, &options).map(|_| ()));
    assert!(
        matches!(&e, TxnError::UnsupportedConfirmation { devices }
            if names_of(devices) == ["r2"]),
        "{e:?}"
    );
    assert_eq!(bench.openings(), 0, "aucune connexion");
    assert!(bench.no_message());
    assert!(bench.commits().is_empty(), "aucun marqueur");
}

// exigence: NSO-TXN-CONFIRME-04, RFC6241-8.4.1-MUST-2
#[tokio::test]
async fn confirmed_rejects_device_in_1_0_only() {
    let Some(ids) = parent_or_child("confirmed_rejects_device_in_1_0_only") else {
        return;
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1", Kind::A),
            Spec::new("r2", Kind::V10),
        ],
    )
    .await;
    let txn = bench.transaction(&[
        ("r1", config_of("nouvelle-r1")),
        ("r2", config_of("nouvelle-r2")),
    ]);
    let ctx = bench.ctx();
    let mut options = bench.options();
    options.confirmed = Some(seconds(600));
    let e = error(txn.schedule(&ctx, &options).map(|_| ()));
    assert!(
        matches!(&e, TxnError::UnsupportedConfirmation { devices }
            if names_of(devices) == ["r2"]),
        "{e:?}"
    );
    assert_eq!(bench.openings(), 0);
    assert!(bench.commits().is_empty());
}

// exigence: NSO-DEVICE-DATASTORE-09
// exigence: RFC6241-8.4.1-MUST-4, RFC6241-7.9-MUST-1, BRIEF-PRUD-1
#[tokio::test]
async fn confirmed_fallback_1_0_abandon_closes_session() {
    let Some(ids) = parent_or_child("confirmed_fallback_1_0_abandon_closes_session") else {
        return;
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1", Kind::V10),
            Spec::new("r2", Kind::A).with_failures(vec![failure_error_rpc(
                "edit-config",
                TagError::InvalidValue,
            )]),
        ],
    )
    .await;
    // r2 ne se connecte qu'une fois r1 prêt (commit confirmé 1.0 fait)
    bench.retain("r2", bench.condition_prepare("r1"));
    let txn = bench.transaction(&[
        ("r1", config_of("nouvelle-r1")),
        ("r2", config_of("nouvelle-r2")),
    ]);
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    let e = failure(txn.apply(&ctx, &plan, &options).await);
    assert!(matches!(e, TxnError::DeviceFailure { .. }), "{e:?}");

    let ops1 = ops_of(bench.sim("r1"));
    assert!(ops1.iter().any(|o| o == "commit-confirme"), "{ops1:?}");
    assert_eq!(
        text_of(bench.sim("r1"), "commit-confirme", "persist"),
        None,
        "1.0 : pas de persist"
    );
    // abandon = fermeture de la session ; jamais de cancel-commit vers un équipement sans 1.1
    assert!(
        !ops1.iter().any(|o| o.starts_with("cancel-commit")),
        "{ops1:?}"
    );
    assert_all_to_copy(bench, &["r1", "r2"]);
}

// ---------------------------------------------------------------------------------------
// Équipements disjoints et verrouillage
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-PRUD-1
#[tokio::test]
async fn confirmed_two_waits_on_disjoint_devices() {
    let Some(ids) = parent_or_child("confirmed_two_waits_on_disjoint_devices") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let t1 = launch(bench, &["r1"], Some(seconds(100)), None, "").await;
    let t2 = launch(bench, &["r2"], Some(seconds(300)), None, "").await;
    assert_ne!(t1.token, t2.token);
    assert_ne!(t1.until, t2.until);

    // confirmer T1 ne touche pas r2
    bench.advance(seconds(50));
    restart_from_zero(bench);
    let ctx = bench.ctx_new();
    ok(
        confirm(&ctx, Some(t1.id), &options_conf("alice")).await,
        "confirmer t1",
    );
    assert!(bench.sim("r2").log().is_empty(), "r2 n'a rien reçu");
    let waits = state(bench);
    assert_eq!(waits.len(), 1);
    assert_eq!(waits[0].brand.id, t2.id);
    assert_eq!(waits[0].brand.until, t2.until);

    // T2 expire seule
    bench.advance(seconds(260));
    assert!(bench.running("r2") == bench.departure(), "r2 est revenu");
    assert!(
        bench.running("r1") == new_config(bench, "r1"),
        "r1 est confirmé"
    );
    assert_eq!(state(bench)[0].state, ConfirmationState::Expired);
    assert_eq!(bench.commits_config().len(), 1);
}

// exigence: NSO-TXN-HORSBANDE-01, RFC6241-8.4.1-SHOULD-1
#[tokio::test]
async fn confirmed_device_pending_refuses_another_transaction() {
    let Some(ids) = parent_or_child("confirmed_device_pending_refuses_another_transaction")
    else {
        return;
    };
    let bench = Bench::create(ids, specs_a(3)).await;
    let l = launch(bench, &["r1"], None, None, "").await;
    restart_from_zero(bench);
    let ctx = bench.ctx_new();

    // nouvelle transaction sur r1 : refusée sans connexion
    let other = bench.transaction(&[("r1", config_of("autre-r1"))]);
    let options = bench.options();
    let plan = ok(other.schedule(&ctx, &options), "plan");
    let e = failure(other.apply(&ctx, &plan, &options).await);
    assert!(
        matches!(&e, TxnError::UnfinishedTransaction { device, transaction, .. }
            if device.as_str() == "r1" && *transaction == l.id),
        "{e:?}"
    );
    assert_eq!(bench.openings(), 0, "aucune connexion");
    assert!(bench.no_message());

    // une transaction sur r3 passe sans attendre
    let on_r3 = bench.transaction(&[("r3", config_of("nouvelle-r3"))]);
    let plan = ok(on_r3.schedule(&ctx, &options), "plan r3");
    let report = succeeded(on_r3.apply(&ctx, &plan, &options).await);
    assert!(matches!(
        report.outcome,
        TransactionResult::WasApplied { .. }
    ));
    assert!(bench.running("r3") == new_config(bench, "r3"));
    // r1 attend toujours
    assert!(bench.running("r1") == new_config(bench, "r1"));
    assert_eq!(state(bench).len(), 1);
}

// ---------------------------------------------------------------------------------------
// Arrêts brutaux
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-6, RFC6241-8.4.1-MUST-3
#[tokio::test]
async fn confirmed_abrupt_stop_wait_continues() {
    let Some(ids) = parent_or_child("confirmed_abrupt_stop_wait_continues") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let l = launch(bench, &["r1", "r2"], None, None, "").await;

    // arrêt du processus : tout le contexte a disparu ; un nouveau contexte, même magasin
    bench.advance(seconds(100));
    let ctx = bench.ctx_new();
    let waits = state(bench);
    assert_eq!(waits.len(), 1);
    assert_eq!(waits[0].state, ConfirmationState::Waiting);
    assert_eq!(waits[0].brand.id, l.id);
    assert_eq!(waits[0].brand.token, l.token);
    assert_eq!(waits[0].brand.until, l.until);

    let report = ok(
        confirm(&ctx, Some(l.id), &options_conf("alice")).await,
        "confirmer après redémarrage",
    );
    assert!(matches!(
        report.outcome,
        TransactionResult::WasApplied { .. }
    ));
    assert_eq!(bench.commits_config().len(), 1);
    for name in ["r1", "r2"] {
        assert!(bench.copy(name).tree == new_config(bench, name), "{name}");
    }
}

/// Arrêt brutal **pendant** `confirm` : r2 ne répond pas à sa confirmation, le futur est abandonné
/// à ce moment. Rend le banc et le lancement.
async fn stop_during_confirmation(ids: Credentials) -> (&'static Bench, Launch) {
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1", Kind::A),
            Spec::new("r2", Kind::A).with_failures(vec![
                ignore_first_commit(),
                failure_step("commit", OperationStep::Received, Effect::Silent),
            ]),
        ],
    )
    .await;
    let l = launch(bench, &["r1", "r2"], None, None, "").await;
    bench.advance(seconds(100));
    let ctx = bench.ctx_new();
    let condition = bench.condition_received("r2", "commit-confirmation");
    let opts = options_conf("alice");
    {
        let future = confirm(&ctx, Some(l.id), &opts);
        tokio::select! {
            r = future => panic!("confirmer ne devait pas finir : {r:?}"),
            () = wait(&condition) => {}
        }
    }
    assert!(condition(), "r2 a reçu sa confirmation");
    wait_locks_released(bench, &["r2"]).await;
    (bench, l)
}

// exigence: BRIEF-TEST-6, RFC6241-8.4.1-MUST-3, BRIEF-PRUD-1
#[tokio::test]
async fn confirmed_stop_during_confirmation_then_replay() {
    let Some(ids) = parent_or_child("confirmed_stop_during_confirmation_then_replay") else {
        return;
    };
    let (bench, l) = stop_during_confirmation(ids).await;

    // le marqueur « confirmation en cours » est écrit : ce n'est plus une attente
    let waits = state(bench);
    assert_eq!(waits.len(), 1);
    assert_eq!(waits[0].state, ConfirmationState::InConfirmation);
    assert!(
        bench.commits()
            .iter()
            .any(|c| parse_confirmation_message_in_progress(&c.message)
                == Some((l.id, l.token.clone()))),
        "marqueur « confirmation en cours »"
    );
    assert!(bench.commits_config().is_empty());

    // confirmer est rejouable : un équipement déjà confirmé est accepté si sa relecture est bonne
    let ctx = bench.ctx_new();
    let report = ok(
        confirm(&ctx, Some(l.id), &options_conf("alice")).await,
        "confirmer rejoué",
    );
    assert!(matches!(
        report.outcome,
        TransactionResult::WasApplied { .. }
    ));
    assert_eq!(bench.commits_config().len(), 1);
    for name in ["r1", "r2"] {
        assert!(bench.running(name) == new_config(bench, name), "{name}");
        assert!(
            bench.copy(name).tree == new_config(bench, name),
            "{name} : copie"
        );
    }
    assert!(bench.unfinished().is_empty());
    assert!(state(bench).is_empty());
}

// exigence: BRIEF-TEST-6, BRIEF-PRUD-1
#[tokio::test]
async fn confirmed_stop_during_confirmation_then_resume() {
    let Some(ids) = parent_or_child("confirmed_stop_during_confirmation_then_resume")
    else {
        return;
    };
    let (bench, l) = stop_during_confirmation(ids).await;

    // la reprise traite la confirmation interrompue comme une transaction interrompue : copie
    let ctx = bench.ctx_new();
    let report = ok(
        resume_transactions(&ctx, "alice", false).await,
        "reprise",
    );
    let t = present(
        report.transactions.iter().find(|t| t.id == l.id),
        "transaction reprise",
    );
    assert_eq!(t.reason, "reprise : retour à la copie");
    assert_eq!(t.devices.len(), 2);
    assert!(
        t.devices
            .iter()
            .all(|(_, issue)| *issue != IssueResumption::ToResolve),
        "{:?}",
        t.devices
    );
    let closures = closures_of(bench, l.id);
    assert_eq!(closures.len(), 2);
    assert!(
        closures
            .iter()
            .all(|(_, reason)| reason == "reprise : retour à la copie")
    );
    assert!(bench.unfinished().is_empty());
    assert!(state(bench).is_empty());
    assert_all_to_copy(bench, &["r1", "r2"]);
}

// exigence: BRIEF-TEST-6, BRIEF-PRUD-1
#[tokio::test]
async fn confirmed_stop_during_launch_resumption() {
    let Some(ids) = parent_or_child("confirmed_stop_during_launch_resumption") else {
        return;
    };
    // r2 ne répond pas à son commit confirmé : arrêt du processus à ce moment
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1", Kind::A),
            Spec::new("r2", Kind::A).with_failures(vec![failure_step(
                "commit",
                OperationStep::Received,
                Effect::Silent,
            )]),
        ],
    )
    .await;
    let txn = bench.transaction(&[
        ("r1", config_of("nouvelle-r1")),
        ("r2", config_of("nouvelle-r2")),
    ]);
    let ctx = bench.ctx_new();
    let mut options = bench.options();
    options.confirmed = Some(seconds(600));
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    let condition = bench.condition_received("r2", "commit-confirme");
    {
        let future = txn.apply(&ctx, &plan, &options);
        tokio::select! {
            r = future => panic!("le lancement ne devait pas finir : {r:?}"),
            () = wait(&condition) => {}
        }
    }
    assert!(condition());
    wait_locks_released(bench, &["r2"]).await;

    // le processus est reparti ; l'échéance passe ; la reprise ramène tout à la copie
    bench.advance(seconds(601));
    let ctx = bench.ctx_new();
    ok(
        resume_transactions(&ctx, "alice", false).await,
        "reprise",
    );
    assert!(bench.unfinished().is_empty());
    assert!(state(bench).is_empty());
    assert_all_to_copy(bench, &["r1", "r2"]);
}

// exigence: RFC6241-8.4.1-MUST-3, BRIEF-TRACE-1
#[tokio::test]
async fn confirmed_marker_wait_written_before_first_confirmed_commit() {
    let Some(ids) =
        parent_or_child("confirmed_marker_wait_written_before_first_confirmed_commit")
    else {
        return;
    };
    // r1 coupe la connexion en recevant son commit confirmé : le lancement échoue, mais le marqueur
    // d'attente (avec le jeton de --persist) est déjà écrit
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1", Kind::A).with_failures(vec![failure_step(
                "commit",
                OperationStep::Received,
                Effect::CutConnection,
            )]),
            Spec::new("r2", Kind::A),
        ],
    )
    .await;
    let txn = bench.transaction(&[
        ("r1", config_of("nouvelle-r1")),
        ("r2", config_of("nouvelle-r2")),
    ]);
    let ctx = bench.ctx();
    let mut options = bench.options();
    options.confirmed = Some(seconds(600));
    options.persist = Some("mon-jeton".to_owned());
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    let _ = failure(txn.apply(&ctx, &plan, &options).await);

    let markers = wait_markers(bench);
    assert_eq!(markers.len(), 1, "marqueur d'attente déjà écrit");
    let (commit, brand) = &markers[0];
    assert_eq!(brand.id, txn.id());
    assert_eq!(brand.token, "mon-jeton");
    assert_eq!(brand.until, Timestamp(DEPARTURE_MS + 600_000));
    assert_eq!(names_of(&brand.devices), ["r1", "r2"]);
    // l'auteur n'est pas dans le texte : c'est l'auteur du commit
    assert_eq!(commit.author, "alice");
    assert!(!commit.message.contains("alice"), "{}", commit.message);
    assert!(bench.commits_config().is_empty());
    assert!(bench.running("r1") == bench.departure());
}

// ---------------------------------------------------------------------------------------
// État
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-PRUD-1, NSO-CLI-CONFIG-07
#[tokio::test]
async fn confirmed_state_sorted_by_deadline() {
    let Some(ids) = parent_or_child("confirmed_state_sorted_by_deadline") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(3)).await;
    let t1 = launch(bench, &["r1"], Some(seconds(300)), None, "").await;
    let t2 = launch(bench, &["r2"], Some(seconds(100)), None, "").await;
    let t3 = launch(bench, &["r3"], Some(seconds(200)), None, "").await;

    let order = |a: &[nos_txn::confirmed::ConfirmationInProgress]| -> Vec<IdTransaction> {
        a.iter().map(|c| c.brand.id).collect()
    };
    let waits = state(bench);
    assert_eq!(order(&waits), [t2.id, t3.id, t1.id]);
    assert!(
        waits
            .iter()
            .all(|c| c.state == ConfirmationState::Waiting)
    );

    // T2 est échue : signalée, sans rien modifier
    bench.advance(seconds(150));
    restart_from_zero(bench);
    let prior = bench.commits().len();
    let waits = state(bench);
    assert_eq!(order(&waits), [t2.id, t3.id, t1.id]);
    assert_eq!(waits[0].state, ConfirmationState::Expired);
    assert_eq!(waits[1].state, ConfirmationState::Waiting);
    assert_eq!(waits[2].state, ConfirmationState::Waiting);
    assert!(
        bench.no_message(),
        "lecture seule du journal, aucune connexion"
    );
    assert_eq!(bench.openings(), 0);
    assert_eq!(bench.commits().len(), prior);
}
