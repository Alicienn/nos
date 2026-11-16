//! Propriétés (WP216T) des transactions tout ou rien sur plusieurs équipements : tout ou rien malgré
//! une panne engendrée, le plan est ce qui est envoyé, les ensembles disjoints ne se bloquent jamais,
//! pas de config mélangée sous concurrence, verrous toujours rendus, ordre des plans déterministe,
//! marqueurs résolus après toute issue sans arrêt brutal (contrat J2, WP203, §2, §5 et §10).
//!
//! Écrites contre les signatures et la documentation du contrat, sans lire d'implémentation. Les
//! équipements sont des simulateurs en mémoire du processus (SSH réel, local). Ils lisent leurs
//! identifiants dans l'environnement : chaque propriété relance le binaire de test sur elle seule
//! (`--exact`) avec des variables posées par `Command::env` ; le parent vérifie que l'enfant a réussi,
//! l'enfant exécute `TestRunner` (`failure_persistence: None`, quelques cas, car chaque cas démarre
//! des simulateurs et se connecte pour de bon ; un moteur `tokio` à un seul fil par cas).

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
use nos_data::path::DataPath;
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
use nos_txn::errors::TxnError;
use nos_txn::plan::ModificationTarget;
use nos_txn::tracked::{BrandKind, IdTransaction, UnfinishedTransaction, parse_message};
use nos_txn::transaction::{
    TransactionContext, DeviceProvider, DeviceBrandKind, Clock, OptionsTransaction,
    TransactionReport, TransactionSettings, TransactionResult, Transaction,
    parse_device_message, multiple_unfinished_transactions,
};
use nos_txn::locks::LockManager;
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};
use proptest::prelude::{Just, ProptestConfig, Strategy, prop_assert, prop_assert_eq};
use proptest::test_runner::TestRunner;

const NS: &str = "urn:nos:wp216t";
const MODULE_NAME: &str = "nos-wp216t";
const VAR_USER: &str = "NOS_WP216T_UTILISATEUR";
const VAR_PASSWORD: &str = "NOS_WP216T_MOT_DE_PASSE";
const VAR_CHILD: &str = "NOS_WP216T_ENFANT";
const URI_ROLLBACK: &str = "urn:ietf:params:netconf:capability:rollback-on-error:1.0";
const LIGHT_SCHEMA: &str =
    "lists:\n  - path: /{urn:nos:wp216t}conf/{urn:nos:wp216t}interface\n    keys: [nom]\n";
const DEPARTURE_MS: u64 = 1_700_000_000_000;

const MODULE_YANG: &str = r#"module nos-wp216t {
  yang-version 1.1;
  namespace "urn:nos:wp216t";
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
  container sonde {
    presence "sonde active";
    leaf seuil { type uint32; mandatory true; }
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

fn contains_bytes(millstone: &[u8], needle: &[u8]) -> bool {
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

/// Horloge de test : chaque lecture avance d'une seconde (heures de commit strictement croissantes).
struct TestClock(AtomicU64);

impl TestClock {
    fn new_value() -> TestClock {
        TestClock(AtomicU64::new(DEPARTURE_MS))
    }
}

impl Clock for TestClock {
    fn now(&self) -> Timestamp {
        Timestamp(self.0.fetch_add(1000, Ordering::SeqCst))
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
    _openings: AtomicUsize,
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
        self._openings.fetch_add(1, Ordering::SeqCst);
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
    _B,
    _C,
}

impl Kind {
    fn profile(self) -> &'static str {
        match self {
            Kind::A | Kind::_B => "p-candidate-valide",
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
}

impl Spec {
    fn new(name: &str, kind: Kind) -> Spec {
        Spec {
            name: name.to_owned(),
            kind,
            outages: Vec::new(),
            rollback: false,
            syncing: true,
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
    match spec.kind {
        Kind::A => {}
        Kind::_AWithoutValidate => cfg.with_validate = false,
        Kind::_B => {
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
    _ids: Credentials,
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
            _openings: AtomicUsize::new(0),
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
        connector._openings.store(0, Ordering::SeqCst);
        let base = present(
            ok(store.last_commit(), "dernier commit"),
            "au moins un commit",
        );
        leak(Bench {
            sims,
            store,
            schema: Arc::clone(&schema),
            _ids: ids,
            connector,
            provider: BenchProvider { schema, profiles },
            locks: LockManager::new(),
            clock: TestClock::new_value(),
            base,
        })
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

    fn ctx_with(&self, settings: TransactionSettings) -> TransactionContext<'_, BenchConnector> {
        self.ctx().with_settings(settings)
    }

    /// Contexte d'un « nouveau processus » sur le même magasin : verrous fins neufs.
    fn _ctx_new(&'static self) -> TransactionContext<'static, BenchConnector> {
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

    /// Config voulue invalide : la copie de l'équipement plus le conteneur `probe` sans sa feuille
    /// obligatoire `threshold`.
    fn _invalid_config(&self, name: &str) -> DataTree {
        let mut tree = self.copy(name).tree.clone();
        let path = ok(
            DataPath::parse("/nos-wp216t:sonde"),
            "chemin de la sonde",
        );
        ok(tree.create(&path), "création de la sonde");
        tree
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

    fn _last_commit(&self) -> Option<CommitNumber> {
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

    fn _openings(&self) -> usize {
        self.connector._openings.load(Ordering::SeqCst)
    }

    /// `true` si aucun simulateur n'a reçu le moindre message.
    fn _no_message(&self) -> bool {
        self.sims.values().all(|s| s.log().is_empty())
    }

    fn _retain(&self, name: &str, condition: Condition) {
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

    fn _make_reachable(&self, name: &str) {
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
    fn _condition_prepare(&'static self, name: &str) -> Condition {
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
    fn _condition_received(&'static self, name: &str, operation: &'static str) -> Condition {
        let sim = self.sim(name);
        Arc::new(move || ops_of(sim).iter().any(|o| o == operation))
    }

    /// Session ordinaire du client de test (sans passer par les compteurs du banc).
    async fn _session(&self, name: &str) -> ClientNetconf {
        let sim = self.sim(name);
        let mut target = SshTarget::new_value(
            "127.0.0.1",
            &self._ids.user,
            Authentication::Password(Secret::new(self._ids.password.clone())),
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
    async fn _other_client_locked(&self, name: &str) -> bool {
        for _ in 0..300 {
            let mut _session = self._session(name).await;
            let locked = _session.acquire_lock(IdDatastore::Candidate).await.is_ok();
            if locked {
                let _ = _session.unlock(IdDatastore::Candidate).await;
            }
            let _ = _session.close().await;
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
        "commit" if has_child("persist-id") => "commit-confirmation".to_owned(),
        "commit" if has_child("confirmed") => "commit-confirme".to_owned(),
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
fn _text_of(sim: &SimulatorHandle, operation: &str, child: &str) -> Option<String> {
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
fn bytes_of(sim: &SimulatorHandle, operation: &str) -> Option<Vec<u8>> {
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
enum _Brand {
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

fn _brand_of(message: &str) -> Option<_Brand> {
    if let Some(m) = parse_device_message(message) {
        return Some(match m.kind {
            DeviceBrandKind::Failure { effect } => _Brand::DeviceFailure {
                id: m.id,
                device: m.device.as_str().to_owned(),
                effect,
            },
            DeviceBrandKind::Closure { reason } => _Brand::DeviceClosure {
                id: m.id,
                device: m.device.as_str().to_owned(),
                reason,
            },
        });
    }
    parse_message(message).map(|m| match m.kind {
        BrandKind::Begin { device, .. } => _Brand::Begin {
            id: m.id,
            device,
        },
        BrandKind::Success => _Brand::Success { id: m.id },
        BrandKind::Failure { effect } => _Brand::GlobalFailure { id: m.id, effect },
        BrandKind::Closure { reason } => _Brand::GlobalClosure { id: m.id, reason },
    })
}

impl Bench {
    /// Marqueurs écrits depuis le début du banc, du plus ancien au plus récent.
    fn _marks(&self) -> Vec<_Brand> {
        self.commits()
            .iter()
            .filter_map(|c| _brand_of(&c.message))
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
    fn _starts(&self, id: IdTransaction) -> Vec<String> {
        let mut names: Vec<String> = self
            ._marks()
            .into_iter()
            .filter_map(|m| match m {
                _Brand::Begin { id: i, device } if i == id => Some(device),
                _ => None,
            })
            .collect();
        names.sort();
        names
    }

    /// Marqueurs de fin par équipement (échec ou clôture) de la transaction.
    fn _ends(&self, id: IdTransaction) -> Vec<_Brand> {
        self._marks()
            .into_iter()
            .filter(|m| match m {
                _Brand::DeviceFailure { id: i, .. }
                | _Brand::DeviceClosure { id: i, .. } => *i == id,
                _ => false,
            })
            .collect()
    }
}

/// Tous les marqueurs de début sont clos « échec (effet inchange) » (un par équipement donné).
fn _assert_ends_unchanged(bench: &Bench, id: IdTransaction, names: &[&str]) {
    let ends = bench._ends(id);
    for name in names {
        assert!(
            ends.iter().any(|m| matches!(m,
                _Brand::DeviceFailure { device, effect, .. }
                    if device == name && effect == "inchange")),
            "{name} : fin « échec (effet inchange) » absente : {ends:?}"
        );
    }
    assert!(bench.unfinished().is_empty(), "plus rien à résoudre");
}

/// État final d'une transaction qui a échoué proprement : tous les équipements et toutes les copies
/// sont à leur config de départ, le magasin n'a aucun commit de configuration de plus.
fn _assert_all_to_copy(bench: &Bench, names: &[&str]) {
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
fn _failure(outcome: Result<TransactionReport, TxnError>) -> TxnError {
    match outcome {
        Err(e) => e,
        Ok(report) => panic!("un échec était attendu, reçu {report:?}"),
    }
}

/// L'application doit réussir : rend le rapport.
fn _succeeded(outcome: Result<TransactionReport, TxnError>) -> TransactionReport {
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
// Capture des spans et des événements `tracing`
// ---------------------------------------------------------------------------------------

/// Un span vu par la capture.
#[derive(Clone, Debug)]
struct _SpanSeen {
    name: String,
    parent: Option<u64>,
    fields: BTreeMap<String, String>,
}

/// Un événement vu par la capture ; `scope` : spans qui le contiennent, du plus proche à la racine.
#[derive(Clone, Debug)]
struct _EventSeen {
    level: tracing::Level,
    target: String,
    fields: BTreeMap<String, String>,
    scope: Vec<u64>,
}

#[derive(Default)]
struct _StateCapture {
    _spans: Mutex<BTreeMap<u64, _SpanSeen>>,
    _events: Mutex<Vec<_EventSeen>>,
}

impl _StateCapture {
    fn _events(&self) -> Vec<_EventSeen> {
        self._events
            .lock()
            .map(|e| e.clone())
            .unwrap_or_default()
    }

    fn _spans(&self) -> BTreeMap<u64, _SpanSeen> {
        self._spans.lock().map(|s| s.clone()).unwrap_or_default()
    }
}

struct _Visitor<'a>(&'a mut BTreeMap<String, String>);

impl tracing::field::Visit for _Visitor<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0
            .insert(field.name().to_owned(), format!("{value:?}"));
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.0.insert(field.name().to_owned(), value.to_owned());
    }
}

struct _CaptureLayer(Arc<_StateCapture>);

impl<S> tracing_subscriber::Layer<S> for _CaptureLayer
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    fn on_new_span(
        &self,
        attributes: &tracing::span::Attributes<'_>,
        id: &tracing::span::Id,
        ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let mut fields = BTreeMap::new();
        attributes.record(&mut _Visitor(&mut fields));
        let parent = ctx
            .span(id)
            .and_then(|s| s.parent())
            .map(|p| p.id().into_u64());
        if let Ok(mut _spans) = self.0._spans.lock() {
            _spans.insert(
                id.into_u64(),
                _SpanSeen {
                    name: attributes.metadata().name().to_owned(),
                    parent,
                    fields,
                },
            );
        }
    }

    fn on_record(
        &self,
        id: &tracing::span::Id,
        values: &tracing::span::Record<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        if let Ok(mut _spans) = self.0._spans.lock()
            && let Some(span) = _spans.get_mut(&id.into_u64())
        {
            values.record(&mut _Visitor(&mut span.fields));
        }
    }

    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let mut fields = BTreeMap::new();
        event.record(&mut _Visitor(&mut fields));
        let scope: Vec<u64> = ctx
            .event_scope(event)
            .map(|s| s.map(|sp| sp.id().into_u64()).collect())
            .unwrap_or_default();
        if let Ok(mut _events) = self.0._events.lock() {
            _events.push(_EventSeen {
                level: *event.metadata().level(),
                target: event.metadata().target().to_owned(),
                fields,
                scope,
            });
        }
    }
}

/// Installe la capture pour le fil courant (les tests utilisent le moteur à un seul fil) ; elle
/// s'arrête quand la garde est détruite.
fn _install_capture() -> (Arc<_StateCapture>, tracing::subscriber::DefaultGuard) {
    use tracing_subscriber::layer::SubscriberExt;
    let state = Arc::new(_StateCapture::default());
    let subscriber = tracing_subscriber::registry().with(_CaptureLayer(Arc::clone(&state)));
    (state, tracing::subscriber::set_default(subscriber))
}

// ---------------------------------------------------------------------------------------
// Transactions concurrentes et pannes engendrées
// ---------------------------------------------------------------------------------------

/// Lance en même temps une transaction par ensemble d'équipements (indices dans `names`) ; la
/// transaction `k` met la description d'`eth0` à `t<k>`. Les plans sont tous calculés avant le
/// lancement. Rend, pour chaque transaction, son identifiant et son issue.
async fn launch_concurrent(
    bench: &'static Bench,
    names: &[String],
    sets: &[Vec<usize>],
) -> Vec<(IdTransaction, Result<TransactionReport, TxnError>)> {
    let mut prepared_entries = Vec::new();
    for (k, set) in sets.iter().enumerate() {
        let desired = config_of(&format!("t{k}"));
        let requested: Vec<(&str, NodeXml)> = set
            .iter()
            .filter_map(|i| names.get(*i))
            .map(|n| (n.as_str(), desired.clone()))
            .collect();
        let txn = bench.transaction(&requested);
        let options = bench.options();
        let plan = ok(txn.schedule(&bench.ctx(), &options), "plan concurrent");
        prepared_entries.push((txn, plan, options));
    }
    let ids: Vec<IdTransaction> = prepared_entries.iter().map(|(t, _, _)| t.id()).collect();
    let local = tokio::task::LocalSet::new();
    let outputs = local
        .run_until(async move {
            let mut set_tasks = tokio::task::JoinSet::new();
            for (k, (txn, plan, options)) in prepared_entries.into_iter().enumerate() {
                set_tasks.spawn_local(async move {
                    let ctx = bench.ctx();
                    (k, txn.apply(&ctx, &plan, &options).await)
                });
            }
            let mut outputs = Vec::new();
            while let Some(end) = set_tasks.join_next().await {
                outputs.push(ok(end, "tâche de transaction"));
            }
            outputs
        })
        .await;
    let mut sorted_entries: Vec<(usize, Result<TransactionReport, TxnError>)> = outputs;
    sorted_entries.sort_by_key(|(k, _)| *k);
    sorted_entries
        .into_iter()
        .map(|(k, r)| {
            (
                ids.get(k).copied().unwrap_or_else(IdTransaction::new),
                r,
            )
        })
        .collect()
}

/// Vérifie l'état final après des transactions concurrentes : chaque transaction a réussi ou a
/// échoué proprement (`TransactionConflict`, `LockNotObtained`) ; la config finale de chaque
/// équipement est celle de la dernière transaction réussie qui le touche (dans l'ordre des commits
/// du magasin) ; une seule version de config par succès ; rien de mélangé ; rien à résoudre ; verrous
/// rendus.
fn verify_concurrent(
    bench: &Bench,
    names: &[String],
    sets: &[Vec<usize>],
    results: &[(IdTransaction, Result<TransactionReport, TxnError>)],
) -> Result<(), String> {
    let commits = bench.commits_config();
    let mut success: Vec<(usize, CommitNumber)> = Vec::new();
    for (k, (_, outcome)) in results.iter().enumerate() {
        match outcome {
            Ok(report) => match &report.outcome {
                TransactionResult::WasApplied { version } => success.push((k, *version)),
                other => return Err(format!("transaction {k} : résultat inattendu {other:?}")),
            },
            Err(TxnError::TransactionConflict { .. } | TxnError::LockNotObtained { .. }) => {}
            Err(other) => return Err(format!("transaction {k} : échec impropre {other:?}")),
        }
    }
    if commits.len() != success.len() {
        return Err(format!(
            "{} commit(s) de config pour {} succès",
            commits.len(),
            success.len()
        ));
    }
    for (k, version) in &success {
        let expected_all: Vec<String> = sets
            .get(*k)
            .map(|e| e.iter().filter_map(|i| names.get(*i).cloned()).collect())
            .unwrap_or_default();
        let Some(commit) = commits.iter().find(|c| c.number_value == *version) else {
            return Err(format!("transaction {k} : commit {version:?} absent"));
        };
        let mut touches = names_of(&commit.devices);
        touches.sort();
        let mut expected_all = expected_all;
        expected_all.sort();
        if touches != expected_all {
            return Err(format!(
                "transaction {k} : le commit touche {touches:?}, attendu {expected_all:?}"
            ));
        }
    }
    for (i, name) in names.iter().enumerate() {
        // dernière transaction réussie (dans l'ordre des commits) qui touche l'équipement
        let latest = success
            .iter()
            .filter(|(k, _)| sets.get(*k).is_some_and(|e| e.contains(&i)))
            .max_by_key(|(_, v)| *v)
            .map(|(k, _)| *k);
        let expected_value = match latest {
            Some(k) => bench.tree(&config_of(&format!("t{k}"))),
            None => bench.departure(),
        };
        if bench.running(name) != expected_value {
            return Err(format!("{name} : config de l'équipement mélangée"));
        }
        if bench.copy(name).tree != expected_value {
            return Err(format!("{name} : la copie diffère de l'équipement"));
        }
    }
    if !bench.locks.state().is_empty() {
        return Err("verrous fins non rendus".to_owned());
    }
    if !bench.unfinished().is_empty() {
        return Err("une transaction reste à résoudre".to_owned());
    }
    Ok(())
}

/// Les pannes engendrées : numéro 0 à 11. Rend les pannes de l'équipement visé, si la panne rend
/// l'équipement injoignable ensuite (`irrecuperable`), si l'équipement se tait (`silent`).
fn failures(choice: usize) -> (Vec<Failure>, bool, bool) {
    let outage = |operation: &str, step: OperationStep| {
        failure_step(operation, step, Effect::CutConnection)
    };
    match choice % 12 {
        0 => (Vec::new(), false, false),
        1 => (
            vec![failure_error_rpc("lock", TagError::LockDenied)],
            false,
            false,
        ),
        2 => (
            vec![failure_error_rpc("edit-config", TagError::InvalidValue)],
            false,
            false,
        ),
        3 => (
            vec![failure_error_rpc("validate", TagError::InvalidValue)],
            false,
            false,
        ),
        4 => (
            vec![failure_error_rpc("commit", TagError::OperationFailed)],
            false,
            false,
        ),
        5 => (vec![outage("lock", OperationStep::Received)], false, false),
        6 => (
            vec![outage("edit-config", OperationStep::Applied)],
            false,
            false,
        ),
        7 => (
            vec![outage("commit", OperationStep::Applied)],
            false,
            false,
        ),
        8 => (
            vec![
                ignore_first_commit(),
                outage("commit", OperationStep::Received),
            ],
            false,
            false,
        ),
        9 => (
            vec![
                ignore_first_commit(),
                outage("commit", OperationStep::Applied),
            ],
            false,
            false,
        ),
        10 => (
            vec![failure_step("lock", OperationStep::Applied, Effect::Silent)],
            false,
            true,
        ),
        _ => (
            vec![outage("commit", OperationStep::Applied)],
            true,
            false,
        ),
    }
}

/// Ce qu'une transaction à `n` équipements de type A (`r1`...) avec la panne `choice` sur l'équipement
/// d'indice `k % n` a laissé derrière elle.
struct Issue {
    bench: &'static Bench,
    names: Vec<String>,
    targeted: String,
    outcome: Result<TransactionReport, TxnError>,
}

async fn execute_default(ids: Credentials, n: usize, choice: usize, k: usize) -> Issue {
    let (outages, irrecuperable, silent) = failures(choice);
    let names: Vec<String> = (1..=n).map(|i| format!("r{i}")).collect();
    let targeted = names.get(k % n).cloned().unwrap_or_default();
    let specs: Vec<Spec> = names
        .iter()
        .map(|name| {
            let spec = Spec::new(name, Kind::A);
            if *name == targeted {
                spec.with_failures(outages.clone())
            } else {
                spec
            }
        })
        .collect();
    let bench = Bench::create(ids, specs).await;
    if irrecuperable {
        bench.limit_connections(&targeted, 1);
    }
    let requested: Vec<(&str, NodeXml)> = names
        .iter()
        .map(|name| (name.as_str(), config_of(&format!("nouvelle-{name}"))))
        .collect();
    let txn = bench.transaction(&requested);
    let mut settings = TransactionSettings::default();
    if silent {
        settings.prepare_timeout = Duration::from_millis(300);
    }
    let ctx = bench.ctx_with(settings);
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    let outcome = txn.apply(&ctx, &plan, &options).await;
    Issue {
        bench,
        names,
        targeted,
        outcome,
    }
}

/// Invariant T1 : tout ou rien (`IncompleteAbandon` seulement si la panne a rendu l'équipement
/// injoignable).
fn verify_all_or_nothing(issue: &Issue, choice: usize) -> Result<(), String> {
    let bench = issue.bench;
    let commits = bench.commits_config();
    match &issue.outcome {
        Ok(_) => {
            if commits.len() != 1 {
                return Err(format!(
                    "{} commit(s) de config au lieu d'un",
                    commits.len()
                ));
            }
            for name in &issue.names {
                let desired = bench.tree(&config_of(&format!("nouvelle-{name}")));
                if bench.running(name) != desired {
                    return Err(format!("{name} : pas la config voulue"));
                }
                if bench.copy(name).tree != desired {
                    return Err(format!("{name} : la copie n'est pas la config voulue"));
                }
            }
            let touches = commits.first().map(|c| names_of(&c.devices));
            let mut touches = touches.unwrap_or_default();
            touches.sort();
            if touches != issue.names {
                return Err(format!("le commit touche {touches:?}"));
            }
            Ok(())
        }
        Err(TxnError::IncompleteAbandon { devices, .. }) => {
            if choice % 12 != 11 {
                return Err(
                    "AbandonIncomplet alors que la reprise de connexion était possible".to_owned(),
                );
            }
            let list = names_of(devices);
            if !list.contains(&issue.targeted) {
                return Err(format!("AbandonIncomplet ne liste pas {}", issue.targeted));
            }
            if !commits.is_empty() {
                return Err("commit de config malgré l'abandon".to_owned());
            }
            for name in issue.names.iter().filter(|n| !list.contains(n)) {
                if bench.running(name) != bench.departure() || bench.copy(name).tree != bench.departure() {
                    return Err(format!("{name} : non listé mais pas revenu à la copie"));
                }
            }
            Ok(())
        }
        Err(_) => {
            if !commits.is_empty() {
                return Err("commit de config malgré l'échec".to_owned());
            }
            for name in &issue.names {
                if bench.running(name) != bench.departure() {
                    return Err(format!("{name} : pas revenu à sa config de départ"));
                }
                if bench.copy(name).tree != bench.departure() {
                    return Err(format!("{name} : la copie a changé"));
                }
            }
            Ok(())
        }
    }
}
/// Un cas de propriété : un moteur `tokio` à un seul fil par cas.
fn do_block<F: std::future::Future>(future: F) -> F::Output {
    ok(
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build(),
        "moteur tokio",
    )
    .block_on(future)
}

fn setting() -> ProptestConfig {
    ProptestConfig {
        cases: 8,
        max_shrink_iters: 0,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

// ---------------------------------------------------------------------------------------
// Aides propres à ces propriétés
// ---------------------------------------------------------------------------------------

/// Descriptions possibles (certaines égales à la config de départ : plan vide pour l'équipement).
const DESCRIPTIONS: [&str; 4] = ["ancienne", "fibre-1", "lien principal", "secours"];
const MTUS: [u32; 3] = [1500, 1400, 9000];

/// Config voulue engendrée : description et MTU d'`eth0` (la description d'`eth1` ne change pas).
fn config_generated(description: usize, mtu: usize) -> NodeXml {
    data(vec![conf(
        "routeur",
        &[
            (
                "eth0",
                DESCRIPTIONS[description % DESCRIPTIONS.len()],
                MTUS[mtu % MTUS.len()],
            ),
            ("eth1", "fibre", 1500),
        ],
    )])
}

/// Ensembles d'équipements d'un jeu de `n` : un masque non vide par transaction.
fn set_of_mask(masked: usize, n: usize) -> Vec<usize> {
    (0..n).filter(|i| masked & (1 << i) != 0).collect()
}

// ---------------------------------------------------------------------------------------
// Propriétés
// ---------------------------------------------------------------------------------------

// exigence: NSO-TXN-ATOMIQUE-21, NSO-TXN-ATOMIQUE-22, BRIEF-TEST-2
#[test]
fn prop_all_or_nothing() {
    let Some(ids) = parent_or_child("prop_all_or_nothing") else {
        return;
    };
    let mut runner = TestRunner::new(setting());
    let outcome = runner.run(&(2usize..=3, 0usize..12, 0usize..3), |(n, choice, k)| {
        let issue = do_block(execute_default(ids.clone(), n, choice, k));
        let verdict = verify_all_or_nothing(&issue, choice);
        prop_assert!(
            verdict.is_ok(),
            "{verdict:?} ({:?})",
            issue.outcome.as_ref().err()
        );
        Ok(())
    });
    assert!(outcome.is_ok(), "{outcome:?}");
}

// exigence: BRIEF-SIG-1, BRIEF-TEST-2
#[test]
fn prop_plan_equal_to_what_is_sent() {
    let Some(ids) = parent_or_child("prop_plan_equal_to_what_is_sent") else {
        return;
    };
    let mut runner = TestRunner::new(setting());
    let outcome = runner.run(
        &(
            2usize..=3,
            proptest::collection::vec((0usize..4, 0usize..3), 3),
        ),
        |(n, choice)| {
            let verdict = do_block(async {
                let bench = Bench::create(ids.clone(), specs_a(n)).await;
                let names: Vec<String> = (1..=n).map(|i| format!("r{i}")).collect();
                let requested: Vec<(&str, NodeXml)> = names
                    .iter()
                    .zip(choice.iter())
                    .map(|(name, (d, m))| (name.as_str(), config_generated(*d, *m)))
                    .collect();
                let txn = bench.transaction(&requested);
                let ctx = bench.ctx();
                let options = bench.options();
                let plan = ok(txn.schedule(&ctx, &options), "plan");
                if plan.is_empty() {
                    return Ok(());
                }
                if let Err(e) = txn.apply(&ctx, &plan, &options).await {
                    return Err(format!("application : {e:?}"));
                }
                for (name, desired) in &requested {
                    let Some(pe) = plan.plan_of(&bench.id(name)) else {
                        return Err(format!("{name} : absent du plan"));
                    };
                    if pe.plan.is_empty() {
                        // retiré de la préparation : aucun message
                        if !ops_of(bench.sim(name)).is_empty() {
                            return Err(format!("{name} : message reçu malgré un plan vide"));
                        }
                    } else {
                        let Some(edit) = bytes_of(bench.sim(name), "edit-config:candidate") else {
                            return Err(format!("{name} : aucun edit-config"));
                        };
                        if !contains_bytes(&edit, pe.plan.native()) {
                            return Err(format!("{name} : edit-config différent du natif du plan"));
                        }
                    }
                    if bench.running(name) != bench.tree(desired) {
                        return Err(format!("{name} : la config relue n'est pas celle du plan"));
                    }
                    if bench.copy(name).tree != bench.running(name) {
                        return Err(format!("{name} : copie différente de la relecture"));
                    }
                }
                Ok(())
            });
            prop_assert!(verdict.is_ok(), "{verdict:?}");
            Ok(())
        },
    );
    assert!(outcome.is_ok(), "{outcome:?}");
}

// exigence: NSO-TXN-VERROU-05, BRIEF-TEST-2
#[test]
fn prop_disjoint_devices_never_block() {
    let Some(ids) = parent_or_child("prop_disjoint_devices_never_block") else {
        return;
    };
    let mut runner = TestRunner::new(setting());
    // 4 équipements : le masque (1 à 14) donne l'ensemble lent, le complément l'ensemble rapide
    let outcome = runner.run(&(1usize..15, 0usize..4), |(masked, slow)| {
        let verdict = do_block(async {
            let names: Vec<String> = (1..=4).map(|i| format!("r{i}")).collect();
            let a = set_of_mask(masked, 4);
            let b: Vec<usize> = (0..4).filter(|i| !a.contains(i)).collect();
            // l'équipement très lent (muet dès le premier verrou) est dans l'ensemble `a`
            let silent = a.get(slow % a.len()).copied().unwrap_or_default();
            let specs: Vec<Spec> = names
                .iter()
                .enumerate()
                .map(|(i, name)| {
                    let spec = Spec::new(name, Kind::A);
                    if i == silent {
                        spec.with_failures(vec![failure_step(
                            "lock",
                            OperationStep::Applied,
                            Effect::Silent,
                        )])
                    } else {
                        spec
                    }
                })
                .collect();
            let bench = Bench::create(ids.clone(), specs).await;
            let requested = |set: &[usize], label: &str| -> Vec<(String, NodeXml)> {
                set
                    .iter()
                    .filter_map(|i| names.get(*i))
                    .map(|n| (n.clone(), config_of(&format!("{label}-{n}"))))
                    .collect()
            };
            let va = requested(&a, "lente");
            let vb = requested(&b, "rapide");
            fn refs(v: &[(String, NodeXml)]) -> Vec<(&str, NodeXml)> {
                v.iter().map(|(n, c)| (n.as_str(), c.clone())).collect()
            }
            let sluggish = bench.transaction(&refs(&va));
            let fast = bench.transaction(&refs(&vb));
            let options = bench.options();
            let plan_slow = ok(sluggish.schedule(&bench.ctx(), &options), "plan lent");
            let plan_fast = ok(fast.schedule(&bench.ctx(), &options), "plan rapide");
            let local = tokio::task::LocalSet::new();
            local
                .run_until(async move {
                    let options_slow = options.clone();
                    let task = tokio::task::spawn_local(async move {
                        let ctx = bench.ctx();
                        let _ = sluggish.apply(&ctx, &plan_slow, &options_slow).await;
                    });
                    let ctx = bench.ctx();
                    // l'autre transaction finit sans attendre la première (garde de 20 s)
                    let end = tokio::time::timeout(
                        Duration::from_secs(20),
                        fast.apply(&ctx, &plan_fast, &options),
                    )
                    .await;
                    let verdict = match end {
                        Err(_) => {
                            Err("la transaction disjointe attend la transaction lente".to_owned())
                        }
                        Ok(Err(e)) => Err(format!("la transaction disjointe a échoué : {e:?}")),
                        Ok(Ok(_)) if task.is_finished() => {
                            Err("la transaction lente aurait dû rester bloquée".to_owned())
                        }
                        Ok(Ok(_)) => Ok(()),
                    };
                    task.abort();
                    let _ = task.await;
                    verdict
                })
                .await
        });
        prop_assert!(verdict.is_ok(), "{verdict:?}");
        Ok(())
    });
    assert!(outcome.is_ok(), "{outcome:?}");
}

// exigence: NSO-TXN-CONCURRENCE-02, BRIEF-TEST-2
#[test]
fn prop_no_mixed_config() {
    let Some(ids) = parent_or_child("prop_no_mixed_config") else {
        return;
    };
    let mut runner = TestRunner::new(setting());
    let outcome = runner.run(&proptest::collection::vec(1usize..8, 2..=5), |masks| {
        let verdict = do_block(async {
            let bench = Bench::create(ids.clone(), specs_a(3)).await;
            let names: Vec<String> = (1..=3).map(|i| format!("r{i}")).collect();
            let sets: Vec<Vec<usize>> =
                masks.iter().map(|m| set_of_mask(*m, 3)).collect();
            let results = launch_concurrent(bench, &names, &sets).await;
            verify_concurrent(bench, &names, &sets, &results)
        });
        prop_assert!(verdict.is_ok(), "{verdict:?}");
        Ok(())
    });
    assert!(outcome.is_ok(), "{outcome:?}");
}

// exigence: RFC6241-7.6-MUST-1, BRIEF-TEST-2
#[test]
fn prop_locks_always_released() {
    let Some(ids) = parent_or_child("prop_locks_always_released") else {
        return;
    };
    let mut runner = TestRunner::new(setting());
    let outcome = runner.run(&(2usize..=3, 0usize..12, 0usize..3), |(n, choice, k)| {
        let issue = do_block(execute_default(ids.clone(), n, choice, k));
        prop_assert!(
            issue.bench.locks.state().is_empty(),
            "verrous fins non rendus : {:?}",
            issue.bench.locks.state()
        );
        Ok(())
    });
    assert!(outcome.is_ok(), "{outcome:?}");
}

// exigence: BRIEF-SIG-1, BRIEF-TEST-2
#[test]
fn prop_plan_order_deterministic() {
    let Some(ids) = parent_or_child("prop_plan_order_deterministic") else {
        return;
    };
    let mut runner = TestRunner::new(setting());
    let outcome = runner.run(
        &(2usize..=5).prop_flat_map(|n| {
            (
                Just((0..n).collect::<Vec<usize>>()).prop_shuffle(),
                proptest::collection::vec((0usize..4, 0usize..3), n),
            )
        }),
        |(order, choice)| {
            let verdict = do_block(async {
                let n = order.len();
                let bench = Bench::create(ids.clone(), specs_a(n)).await;
                let names: Vec<String> = (1..=n).map(|i| format!("r{i}")).collect();
                let build = |order: &[usize]| {
                    let requested: Vec<(&str, NodeXml)> = order
                        .iter()
                        .filter_map(|i| {
                            let (d, m) = choice.get(*i)?;
                            Some((names.get(*i)?.as_str(), config_generated(*d, *m)))
                        })
                        .collect();
                    bench.transaction(&requested)
                };
                let identity: Vec<usize> = (0..n).collect();
                let ctx = bench.ctx();
                let options = bench.options();
                let t1 = build(&identity);
                let t2 = build(&order);
                let (Ok(p1), Ok(p2)) = (t1.schedule(&ctx, &options), t2.schedule(&ctx, &options))
                else {
                    return Err("planification impossible".to_owned());
                };
                if p1.fingerprint != p2.fingerprint {
                    return Err("l'empreinte dépend de l'ordre d'appel".to_owned());
                }
                if p1.display() != p2.display() {
                    return Err("le plan affiché dépend de l'ordre d'appel".to_owned());
                }
                let noms1: Vec<&str> = p1
                    .devices
                    .iter()
                    .map(|e| e.sequence.device.as_str())
                    .collect();
                let noms2: Vec<&str> = p2
                    .devices
                    .iter()
                    .map(|e| e.sequence.device.as_str())
                    .collect();
                let mut sorted_entries = noms1.clone();
                sorted_entries.sort();
                if noms1 != sorted_entries || noms1 != noms2 {
                    return Err(format!("plans non triés par nom : {noms1:?} / {noms2:?}"));
                }
                if p1.is_empty() {
                    return Ok(());
                }
                // l'ordre des équipements du rapport est celui des noms
                let report = match t2.apply(&ctx, &p2, &options).await {
                    Ok(r) => r,
                    Err(e) => return Err(format!("application : {e:?}")),
                };
                let expected_all: Vec<String> = names
                    .iter()
                    .filter(|name| {
                        p2.plan_of(&bench.id(name))
                            .is_some_and(|pe| !pe.plan.is_empty())
                    })
                    .cloned()
                    .collect();
                let seen_items: Vec<String> = names_of(&report.devices)
                    .into_iter()
                    .filter(|n| expected_all.contains(n))
                    .collect();
                if seen_items != expected_all {
                    return Err(format!("ordre du rapport : {seen_items:?}, attendu {expected_all:?}"));
                }
                Ok(())
            });
            prop_assert!(verdict.is_ok(), "{verdict:?}");
            Ok(())
        },
    );
    assert!(outcome.is_ok(), "{outcome:?}");
}

// exigence: NSO-TXN-HORSBANDE-01, BRIEF-TEST-2
#[test]
fn prop_markers_resolved_after_any_outcome_without_abrupt_stop() {
    let Some(ids) = parent_or_child("prop_markers_resolved_after_any_outcome_without_abrupt_stop")
    else {
        return;
    };
    let mut runner = TestRunner::new(setting());
    let outcome = runner.run(&(2usize..=3, 0usize..12, 0usize..3), |(n, choice, k)| {
        let issue = do_block(execute_default(ids.clone(), n, choice, k));
        let remaining_entries = issue.bench.unfinished_names();
        match &issue.outcome {
            Err(TxnError::IncompleteAbandon { devices, .. }) => {
                let mut expected_all = names_of(devices);
                expected_all.sort();
                prop_assert_eq!(remaining_entries, expected_all, "exactement les équipements de l'erreur");
            }
            _ => {
                prop_assert!(remaining_entries.is_empty(), "rien à résoudre : {remaining_entries:?}");
            }
        }
        Ok(())
    });
    assert!(outcome.is_ok(), "{outcome:?}");
}
