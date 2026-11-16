//! Tests d'acceptation (WP216T) des transactions tout ou rien sur plusieurs équipements (contrat
//! J2, WP203) : déroulé normal, messages NETCONF de chaque type d'équipement, refus, validations,
//! conflits, options, retour en arrière, marqueurs de suivi par équipement.
//!
//! Écrits contre les signatures et la documentation du contrat (`nos-txn`, proposition
//! `WP203-contrat-j2-txn-devices.md`, §2 à §5 et §9), sans lire d'implémentation. Équipements d'en
//! face : le simulateur J2 de `nos-testkit` (SSH réel, local).
//!
//! Notes de conception des tests :
//!
//! - Les équipements lisent leurs identifiants dans l'environnement et l'édition 2024 interdit
//!   `set_var` sans `unsafe` : chaque test relance le binaire de test sur lui seul (`--exact`) avec des
//!   variables posées par `Command::env` ; le parent vérifie que l'enfant a réussi, l'enfant porte les
//!   vraies assertions.
//! - Le « journal » d'un équipement est la liste de ses messages reçus (`SimulatorHandle::log`).
//! - Les minuteurs de commit confirmé des simulateurs sont sur l'horloge manuelle du simulateur ;
//!   l'horloge du serveur est celle du test (`Clock`), strictement croissante.
//! - Ordre entre équipements : le connecteur du banc peut retenir la connexion d'un équipement
//!   jusqu'à ce qu'un autre ait fini sa préparation ; aucun test ne dépend d'un délai réel, sauf le
//!   délai de préparation (500 ms) des tests d'équipement muet.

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
use nos_data::errors::ValidationKind;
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
use nos_txn::errors::{EffectOnDevice, TxnError};
use nos_txn::plan::{ModificationTarget, PlanFingerprint};
use nos_txn::tracked::{
    TransactionState, BrandKind, IdTransaction, UnfinishedTransaction, parse_message,
    close_transactions_unfinished, commit_message, start_message, unfinished_transactions,
};
use nos_txn::transaction::{
    ReturnTarget, TransactionContext, DeviceProvider, DeviceBrandKind, Clock,
    DeviceMark, ModeProtection, OptionsTransaction, PlanTransaction, TransactionReport,
    TransactionSettings, TransactionResult, Transaction, ReturnVerifier,
    parse_device_message, message_target, closure_device_message, start_target_message,
    device_failure_message, mode_protection, multiple_unfinished_transactions,
};
use nos_txn::locks::LockManager;
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};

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
    WithoutValidate,
    B,
    C,
}

impl Kind {
    fn profile(self) -> &'static str {
        match self {
            Kind::A | Kind::B => "p-candidate-valide",
            Kind::WithoutValidate => "p-candidate",
            Kind::C => "p-running",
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

    fn with_rollback(mut self) -> Spec {
        self.rollback = true;
        self
    }

    fn not_synced(mut self) -> Spec {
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
        Kind::WithoutValidate => cfg.with_validate = false,
        Kind::B => {
            cfg.with_confirmed_commit = false;
            cfg.confirmed_commit_version = ConfirmedCommitVersion::NoneEntry;
        }
        Kind::C => {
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
fn _ignore_first_commit() -> Failure {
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
    fn config_invalid(&self, name: &str) -> DataTree {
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
    fn _limit_connections(&self, name: &str, n: usize) {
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

    fn install_listener(&self, expected: usize) {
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
    fn marker(&self, message: &str) -> CommitNumber {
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
fn bytes_of(sim: &SimulatorHandle, operation: &str) -> Option<Vec<u8>> {
    sim.log()
        .into_iter()
        .find(|m| m.direction == Direction::Received && operation_name(&m.xml) == operation)
        .map(|m| m.bytes)
}

fn in_strings(ops: &[&str]) -> Vec<String> {
    ops.iter().map(|o| (*o).to_owned()).collect()
}

/// Journal complet d'un équipement de type A (contrat §2.3) : 13 messages avec `validate`, 12 sans.
fn ops_type_a(validate: bool) -> Vec<String> {
    let mut ops = in_strings(&[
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
    ops.extend(in_strings(&[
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
fn ops_type_b(validate: bool) -> Vec<String> {
    let mut ops = in_strings(&[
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
    ops.extend(in_strings(&[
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
    in_strings(&[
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
fn verify_undone(name: &str, ops: &[String]) {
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
        ops.ends_with(&in_strings(&[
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
    fn _unfinished_names(&self) -> Vec<String> {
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
fn assert_ends_unchanged(bench: &Bench, id: IdTransaction, names: &[&str]) {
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
fn device_failure(e: &TxnError) -> (&DeviceId, &str) {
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

fn version_of(report: &TransactionReport) -> CommitNumber {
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
struct SeenSpan {
    name: String,
    parent: Option<u64>,
    fields: BTreeMap<String, String>,
}

/// Un événement vu par la capture ; `scope` : spans qui le contiennent, du plus proche à la racine.
#[derive(Clone, Debug)]
struct SeenEvent {
    _level: tracing::Level,
    target: String,
    _fields: BTreeMap<String, String>,
    scope: Vec<u64>,
}

#[derive(Default)]
struct CaptureState {
    spans: Mutex<BTreeMap<u64, SeenSpan>>,
    events: Mutex<Vec<SeenEvent>>,
}

impl CaptureState {
    fn events(&self) -> Vec<SeenEvent> {
        self.events
            .lock()
            .map(|e| e.clone())
            .unwrap_or_default()
    }

    fn spans(&self) -> BTreeMap<u64, SeenSpan> {
        self.spans.lock().map(|s| s.clone()).unwrap_or_default()
    }
}

struct Visitor<'a>(&'a mut BTreeMap<String, String>);

impl tracing::field::Visit for Visitor<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0
            .insert(field.name().to_owned(), format!("{value:?}"));
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.0.insert(field.name().to_owned(), value.to_owned());
    }
}

struct CaptureLayer(Arc<CaptureState>);

impl<S> tracing_subscriber::Layer<S> for CaptureLayer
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
        attributes.record(&mut Visitor(&mut fields));
        let parent = ctx
            .span(id)
            .and_then(|s| s.parent())
            .map(|p| p.id().into_u64());
        if let Ok(mut spans) = self.0.spans.lock() {
            spans.insert(
                id.into_u64(),
                SeenSpan {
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
        if let Ok(mut spans) = self.0.spans.lock()
            && let Some(span) = spans.get_mut(&id.into_u64())
        {
            values.record(&mut Visitor(&mut span.fields));
        }
    }

    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let mut fields = BTreeMap::new();
        event.record(&mut Visitor(&mut fields));
        let scope: Vec<u64> = ctx
            .event_scope(event)
            .map(|s| s.map(|sp| sp.id().into_u64()).collect())
            .unwrap_or_default();
        if let Ok(mut events) = self.0.events.lock() {
            events.push(SeenEvent {
                _level: *event.metadata().level(),
                target: event.metadata().target().to_owned(),
                _fields: fields,
                scope,
            });
        }
    }
}

/// Installe la capture pour le fil courant (les tests utilisent le moteur à un seul fil) ; elle
/// s'arrête quand la garde est détruite.
fn install_capture() -> (Arc<CaptureState>, tracing::subscriber::DefaultGuard) {
    use tracing_subscriber::layer::SubscriberExt;
    let state = Arc::new(CaptureState::default());
    let subscriber = tracing_subscriber::registry().with(CaptureLayer(Arc::clone(&state)));
    (state, tracing::subscriber::set_default(subscriber))
}

// ---------------------------------------------------------------------------------------
// Transactions concurrentes et pannes engendrées
// ---------------------------------------------------------------------------------------

/// Lance en même temps une transaction par ensemble d'équipements (indices dans `names`) ; la
/// transaction `k` met la description d'`eth0` à `t<k>`. Les plans sont tous calculés avant le
/// lancement. Rend, pour chaque transaction, son identifiant et son issue.
async fn _launch_concurrent(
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
fn _verify_concurrent(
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
fn _failures_of(choice: usize) -> (Vec<Failure>, bool, bool) {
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
                _ignore_first_commit(),
                outage("commit", OperationStep::Received),
            ],
            false,
            false,
        ),
        9 => (
            vec![
                _ignore_first_commit(),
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
struct _Issue {
    bench: &'static Bench,
    names: Vec<String>,
    targeted: String,
    outcome: Result<TransactionReport, TxnError>,
}

async fn _execute_default(ids: Credentials, n: usize, choice: usize, k: usize) -> _Issue {
    let (outages, irrecuperable, silent) = _failures_of(choice);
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
        bench._limit_connections(&targeted, 1);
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
    _Issue {
        bench,
        names,
        targeted,
        outcome,
    }
}

/// Invariant T1 : tout ou rien (`IncompleteAbandon` seulement si la panne a rendu l'équipement
/// injoignable).
fn _verify_all_or_nothing(issue: &_Issue, choice: usize) -> Result<(), String> {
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

// ---------------------------------------------------------------------------------------
// Aides propres à ces tests
// ---------------------------------------------------------------------------------------

/// Transaction `t1` sur `r1` et `r2` planifiée, puis une autre transaction change `r1` (branche
/// `eth0`) et se termine : `t1` est périmée. Rend `t1`, son plan et la version de base de `r1`.
async fn prepare_conflict(bench: &'static Bench) -> (Transaction, PlanTransaction, CommitNumber) {
    let ctx = bench.ctx();
    let options = bench.options();
    let t1 = bench.transaction(&[
        ("r1", config_of("nouvelle-r1")),
        ("r2", config_of("nouvelle-r2")),
    ]);
    let plan1 = ok(t1.schedule(&ctx, &options), "plan de t1");
    let base = present(plan1.plan_of(&bench.id("r1")), "plan de r1")
        .plan
        .version_base;
    let t2 = bench.transaction(&[("r1", config_of("autre"))]);
    let plan2 = ok(t2.schedule(&ctx, &options), "plan de t2");
    succeeded(t2.apply(&ctx, &plan2, &options).await);
    (t1, plan1, base)
}

/// Écrit un commit sans changement dans un magasin.
fn write_marker(store: &Store, message: &str, rank: u64) {
    ok(
        store.validate_commit(NewCommit {
            author: "alice".to_owned(),
            message: message.to_owned(),
            timestamp: Timestamp(DEPARTURE_MS + rank),
            changes: Vec::new(),
        }),
        "marqueur",
    );
}

fn fingerprint_of(byte: u8) -> PlanFingerprint {
    PlanFingerprint::from_bytes([byte; 32])
}

/// Début de J2 pour `device` dans la transaction `id`.
fn start_j2(id: IdTransaction, device: &str) -> String {
    start_target_message(
        id,
        &ok(DeviceId::new(device), "identifiant"),
        &fingerprint_of(1),
        &fingerprint_of(2),
    )
}

/// Vérificateur de retour du test : note les appels et si les verrous fins étaient tenus.
struct TestVerifier<'a> {
    locks: &'a LockManager,
    calls: AtomicUsize,
    held_locks: Mutex<Vec<bool>>,
    refuse: bool,
    /// Cible recalculée rendue (config trouvée plus le retour).
    recalculated: DataTree,
    /// Version trouvée sous les verrous.
    found_version: CommitNumber,
}

impl ReturnVerifier for TestVerifier<'_> {
    fn verify_freshness(&self, returns: &[ReturnTarget]) -> Result<Vec<ReturnTarget>, TxnError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let state = self.locks.state();
        let held_locks = returns
            .iter()
            .all(|r| state.holders.contains_key(&r.device));
        if let Ok(mut v) = self.held_locks.lock() {
            v.push(held_locks);
        }
        match (self.refuse, returns.first()) {
            (true, Some(r)) => Err(TxnError::TransactionConflict {
                device: r.device.clone(),
                base: r.base,
                present: Some(CommitNumber(r.base.0 + 1)),
                branches: Vec::new(),
            }),
            // comme WP202 : `base` = version trouvée, `target` = config trouvée plus le retour
            _ => Ok(returns
                .iter()
                .map(|r| ReturnTarget {
                    device: r.device.clone(),
                    target: self.recalculated.clone(),
                    base: self.found_version,
                })
                .collect()),
        }
    }
}

// ---------------------------------------------------------------------------------------
// Déroulé normal
// ---------------------------------------------------------------------------------------

// exigence: NSO-TXN-ATOMIQUE-08
// exigence: NSO-TXN-ATOMIQUE-14
// exigence: NSO-TXN-ATOMIQUE-19
// exigence: NSO-TXN-ATOMIQUE-01, RFC6241-8.3.4.1-MUST-2, RFC6241-7.5-MUST-1, BRIEF-SIG-1
#[tokio::test]
async fn txn_two_devices_message_order() {
    let Some(ids) = parent_or_child("txn_two_devices_message_order") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let txn = bench.transaction(&[
        ("r1", config_of("nouvelle-r1")),
        ("r2", config_of("nouvelle-r2")),
    ]);
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    let report = succeeded(txn.apply(&ctx, &plan, &options).await);

    assert!(matches!(
        report.outcome,
        TransactionResult::WasApplied { .. }
    ));
    assert_eq!(names_of(&report.devices), ["r1", "r2"]);
    let token = format!("nos-{}", txn.id());
    for name in ["r1", "r2"] {
        let sim = bench.sim(name);
        // le journal de chaque équipement suit l'ordre du contrat, le même pour tous
        assert_eq!(ops_of(sim), ops_type_a(true), "{name} : messages reçus");
        // le contenu d'edit-config est le natif du plan de cet équipement
        let native = present(plan.plan_of(&bench.id(name)), "plan de l'équipement")
            .plan
            .native()
            .to_vec();
        let edit = present(bytes_of(sim, "edit-config:candidate"), "edit-config");
        assert!(contains_bytes(&edit, &native), "{name} : natif du plan");
        // jeton persist et délai de décision du commit confirmé provisoire
        assert_eq!(
            text_of(sim, "commit-confirme", "persist"),
            Some(token.clone())
        );
        assert_eq!(
            text_of(sim, "commit-confirme", "confirm-timeout"),
            Some(plan.decision_timeout.as_secs().to_string())
        );
        assert_eq!(
            text_of(sim, "commit-confirmation", "persist-id"),
            Some(token.clone())
        );
    }
    let natif1 = present(plan.plan_of(&bench.id("r1")), "plan r1")
        .plan
        .native();
    let natif2 = present(plan.plan_of(&bench.id("r2")), "plan r2")
        .plan
        .native();
    assert_ne!(
        natif1, natif2,
        "les deux équipements ont des changements propres"
    );
}

// exigence: BRIEF-SIG-3, NSO-TXN-ATOMIQUE-01
#[tokio::test]
async fn txn_single_config_commit_for_all() {
    let Some(ids) = parent_or_child("txn_single_config_commit_for_all") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let prior = present(bench.last_commit(), "dernier commit");
    let txn = bench.transaction(&[
        ("r1", config_of("nouvelle-r1")),
        ("r2", config_of("nouvelle-r2")),
    ]);
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    let report = succeeded(txn.apply(&ctx, &plan, &options).await);
    let version = version_of(&report);

    // un seul commit de config, qui touche r1 et r2 ; sa version est le numéro rendu
    let commits = bench.commits_config();
    assert_eq!(commits.len(), 1, "un seul commit de config : {commits:?}");
    let commit = &commits[0];
    assert_eq!(commit.number_value, version);
    let mut touches = names_of(&commit.devices);
    touches.sort();
    assert_eq!(touches, ["r1", "r2"]);
    // N marqueurs de début, puis le commit final : version = n + N + 1
    assert_eq!(version, CommitNumber(prior.0 + 3));
    assert!(
        commit
            .message
            .ends_with(&format!("transaction {}", txn.id())),
        "message du commit : {}",
        commit.message
    );
    // les copies sont égales à la relecture des équipements
    for name in ["r1", "r2"] {
        assert!(
            bench.copy(name).tree == bench.running(name),
            "{name} : copie = relecture"
        );
        assert_eq!(bench.copy(name).version, version);
    }
    // un marqueur de début par équipement, aucune fin par équipement, un seul succès
    assert_eq!(bench.starts_of(txn.id()), ["r1", "r2"]);
    assert!(bench.ends_of(txn.id()).is_empty());
    let success = bench
        .marks()
        .into_iter()
        .filter(|m| matches!(m, Mark::Success { id } if *id == txn.id()))
        .count();
    assert_eq!(success, 1);
    assert!(bench.unfinished().is_empty());
}

// exigence: RFC6241-8.4.1-MUST-1, NSO-TXN-CONFIRME-02
#[tokio::test]
async fn txn_without_validate_no_validate() {
    let Some(ids) = parent_or_child("txn_without_validate_no_validate") else {
        return;
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1", Kind::A),
            Spec::new("r2", Kind::WithoutValidate),
        ],
    )
    .await;
    let txn = bench.transaction(&[
        ("r1", config_of("nouvelle-r1")),
        ("r2", config_of("nouvelle-r2")),
    ]);
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    succeeded(txn.apply(&ctx, &plan, &options).await);
    let ops1 = ops_of(bench.sim("r1"));
    let ops2 = ops_of(bench.sim("r2"));
    assert_eq!(
        ops1.iter().filter(|o| *o == "validate:candidate").count(),
        1
    );
    assert!(!ops2.iter().any(|o| o.starts_with("validate")), "{ops2:?}");
    assert_eq!(ops1, ops_type_a(true));
    assert_eq!(ops2, ops_type_a(false));
}

// exigence: NSO-TXN-CONFIRME-04
#[tokio::test]
async fn txn_candidate_without_confirmed_commit() {
    let Some(ids) = parent_or_child("txn_candidate_without_confirmed_commit") else {
        return;
    };
    let bench = Bench::create(
        ids,
        vec![Spec::new("r1", Kind::B), Spec::new("r2", Kind::A)],
    )
    .await;
    let txn = bench.transaction(&[
        ("r1", config_of("nouvelle-r1")),
        ("r2", config_of("nouvelle-r2")),
    ]);
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    assert_eq!(
        present(plan.plan_of(&bench.id("r1")), "plan r1")
            .sequence
            .mode,
        ModeProtection::CandidateSimple
    );
    succeeded(txn.apply(&ctx, &plan, &options).await);
    // commit simple, sans persist ni confirmation ; relecture après le commit
    assert_eq!(ops_of(bench.sim("r1")), ops_type_b(true));
    assert_eq!(ops_of(bench.sim("r2")), ops_type_a(true));
    assert!(bench.sim("r1").confirmation_pending().is_none());
    assert!(bench.running("r1") == bench.tree(&config_of("nouvelle-r1")));
    assert!(bench.running("r2") == bench.tree(&config_of("nouvelle-r2")));
}

// exigence: NSO-DEVICE-DATASTORE-09
// exigence: NSO-TXN-ATOMIQUE-08
// exigence: NSO-TXN-CONFIRME-04, NSO-TXN-ATOMIQUE-06
#[tokio::test]
async fn txn_running_only_restoration() {
    let Some(ids) = parent_or_child("txn_running_only_restoration") else {
        return;
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r2", Kind::A).with_failures(vec![failure_error_rpc(
                "edit-config",
                TagError::InvalidValue,
            )]),
            Spec::new("r3", Kind::C),
        ],
    )
    .await;
    // r2 ne se connecte qu'une fois r3 prêt : r3 a donc édité running quand r2 échoue
    bench.retain("r2", bench.condition_prepare("r3"));
    let txn = bench.transaction(&[
        ("r2", config_of("nouvelle-r2")),
        ("r3", config_of("nouvelle-r3")),
    ]);
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    assert_eq!(
        present(plan.plan_of(&bench.id("r3")), "plan r3")
            .sequence
            .mode,
        ModeProtection::RunningOnly
    );
    let e = failure(txn.apply(&ctx, &plan, &options).await);
    assert_eq!(device_failure(&e).0.as_str(), "r2");

    // r3 : edit-config direct sur running, relecture, puis le plan inverse (edit-config sur running)
    let ops3 = ops_of(bench.sim("r3"));
    let editions = ops3
        .iter()
        .filter(|o| o.as_str() == "edit-config:running")
        .count();
    assert_eq!(editions, 2, "édition directe puis plan inverse : {ops3:?}");
    assert!(ops3.ends_with(&in_strings(&["unlock:running", "close-session"])));
    assert!(
        bench.running("r3") == bench.departure(),
        "r3 est revenu à la copie"
    );
    assert!(bench.running("r2") == bench.departure());
    assert!(bench.commits_config().is_empty());
}

// ---------------------------------------------------------------------------------------
// Refus et pannes simples
// ---------------------------------------------------------------------------------------

// exigence: NSO-TXN-VALIDATION-01, RFC7950-8.3.3-MUST-1
#[tokio::test]
async fn txn_local_validation_refused_nothing_sent() {
    let Some(ids) = parent_or_child("txn_local_validation_refused_nothing_sent") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let prior = bench.last_commit();
    let mut txn = Transaction::new_value();
    ok(
        txn.modify(
            bench.id("r1"),
            ModificationTarget::Wanted(bench.tree(&config_of("nouvelle-r1"))),
        ),
        "modifier r1",
    );
    ok(
        txn.modify(
            bench.id("r2"),
            ModificationTarget::Wanted(bench.config_invalid("r2")),
        ),
        "modifier r2",
    );
    let e = match txn.schedule(&bench.ctx(), &bench.options()) {
        Err(e) => e,
        Ok(plan) => panic!("la planification devait échouer : {plan:?}"),
    };
    match &e {
        TxnError::DeviceValidationDenied {
            device,
            report,
        } => {
            assert_eq!(device.as_str(), "r2", "l'erreur nomme l'équipement");
            assert!(
            report.errors.iter().any(|x| x.path.to_string().contains("sonde")
                && matches!(&x.kind, ValidationKind::MissingMandatory { name } if name == "seuil")),
            "le rapport nomme le chemin et la règle : {report:?}"
            );
        }
        other => panic!("ValidationRefuseeEquipement attendue, obtenu {other:?}"),
    }
    // aucun équipement n'a reçu de message (pas même <hello>), aucun commit (pas même un marqueur)
    assert!(bench.no_message());
    assert_eq!(bench.openings(), 0);
    assert_eq!(bench.last_commit(), prior);
    assert!(bench.commits().is_empty());
}

// exigence: NSO-TXN-ATOMIQUE-08
// exigence: NSO-TXN-ATOMIQUE-19
// exigence: NSO-TXN-ATOMIQUE-21, NSO-TXN-ATOMIQUE-06, RFC6241-7.6-MUST-1
#[tokio::test]
async fn txn_denial_edit_config_second_device() {
    let Some(ids) = parent_or_child("txn_denial_edit_config_second_device") else {
        return;
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1", Kind::A),
            Spec::new("r2", Kind::A).with_failures(vec![failure_error_rpc(
                "edit-config",
                TagError::InvalidValue,
            )]),
        ],
    )
    .await;
    // r2 ne se connecte qu'une fois r1 prêt (commit provisoire fait) : r1 doit donc être défait
    bench.retain("r2", bench.condition_prepare("r1"));
    let txn = bench.transaction(&[
        ("r1", config_of("nouvelle-r1")),
        ("r2", config_of("nouvelle-r2")),
    ]);
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    let e = failure(txn.apply(&ctx, &plan, &options).await);

    // le rapport donne l'error-tag, l'équipement et l'étape
    let (device, step) = device_failure(&e);
    assert_eq!(device.as_str(), "r2");
    assert_eq!(step, "envoi");
    assert_eq!(e.rpc_label(), Some("invalid-value"));
    assert_eq!(e.effect_on_device(), EffectOnDevice::Unchanged);

    // r1 avait commité : cancel-commit avec le persist-id, relecture, puis ses verrous
    let ops1 = ops_of(bench.sim("r1"));
    assert_eq!(
        ops1[..9],
        ops_type_a(true)[..9],
        "préparation complète de r1"
    );
    assert_eq!(
        ops1[9..],
        in_strings(&[
            "cancel-commit:persist-id",
            "get-config:running",
            "unlock:running",
            "unlock:candidate",
            "close-session"
        ]),
        "{ops1:?}"
    );
    assert_eq!(
        text_of(bench.sim("r1"), "cancel-commit:persist-id", "persist-id"),
        Some(format!("nos-{}", txn.id()))
    );
    // r2 : édition refusée, donc discard-changes puis unlock
    let ops2 = ops_of(bench.sim("r2"));
    assert_eq!(ops2[5], "edit-config:candidate");
    assert_eq!(
        ops2[6..],
        in_strings(&[
            "discard-changes",
            "unlock:running",
            "unlock:candidate",
            "close-session"
        ]),
        "{ops2:?}"
    );
    assert_all_to_copy(bench, &["r1", "r2"]);
    assert_ends_unchanged(bench, txn.id(), &["r1", "r2"]);
}

// exigence: RFC6241-7.5-MUST-1, NSO-TXN-VERROU-05
#[tokio::test]
async fn txn_netconf_lock_refused() {
    let Some(ids) = parent_or_child("txn_netconf_lock_refused") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    // une autre session tient le verrou de candidate de r2
    let mut other = bench.session("r2").await;
    ok(
        other.acquire_lock(IdDatastore::Candidate).await,
        "verrou du client de test",
    );
    bench.sim("r2").clear_log();
    bench.retain("r2", bench.condition_prepare("r1"));
    let txn = bench.transaction(&[
        ("r1", config_of("nouvelle-r1")),
        ("r2", config_of("nouvelle-r2")),
    ]);
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    let e = failure(txn.apply(&ctx, &plan, &options).await);
    let (device, step) = device_failure(&e);
    assert_eq!(device.as_str(), "r2");
    assert_eq!(step, "verrou");
    assert_eq!(e.rpc_label(), Some("lock-denied"));
    assert_eq!(e.effect_on_device(), EffectOnDevice::Unchanged);
    // r1 est défait, r2 n'a rien reçu d'autre que le verrou refusé
    verify_undone("r1", &ops_of(bench.sim("r1")));
    assert!(
        !ops_of(bench.sim("r2"))
            .iter()
            .any(|o| o.starts_with("edit-config"))
    );
    assert!(bench.running("r1") == bench.departure());
    assert!(bench.running("r2") == bench.departure());
    assert!(bench.commits_config().is_empty());
    assert_ends_unchanged(bench, txn.id(), &["r1", "r2"]);
    let _ = other.unlock(IdDatastore::Candidate).await;
    let _ = other.close().await;
}

// ---------------------------------------------------------------------------------------
// Conflits
// ---------------------------------------------------------------------------------------

// exigence: NSO-TXN-CONCURRENCE-02, NSO-TXN-CONCURRENCE-04
#[tokio::test]
async fn txn_conflict_version_names_device_and_branches() {
    let Some(ids) = parent_or_child("txn_conflict_version_names_device_and_branches") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let (t1, plan1, base) = prepare_conflict(bench).await;
    let e = failure(t1.apply(&bench.ctx(), &plan1, &bench.options()).await);
    match &e {
        TxnError::TransactionConflict {
            device,
            base: base_vue,
            present,
            branches,
        } => {
            assert_eq!(device.as_str(), "r1");
            assert_eq!(*base_vue, base);
            assert_eq!(*present, Some(bench.copy("r1").version));
            assert_ne!(Some(*base_vue), *present);
            assert!(!branches.is_empty(), "les branches changées sont nommées");
            assert!(branches.iter().any(|b| b.to_string().contains("conf")));
        }
        other => panic!("ConflitTransaction attendue, obtenu {other:?}"),
    }
    assert_eq!(e.effect_on_device(), EffectOnDevice::Unchanged);
}

// exigence: NSO-TXN-CONCURRENCE-02
#[tokio::test]
async fn txn_conflict_no_message_sent() {
    let Some(ids) = parent_or_child("txn_conflict_no_message_sent") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let (t1, plan1, _) = prepare_conflict(bench).await;
    for name in ["r1", "r2"] {
        bench.sim(name).clear_log();
    }
    let prior = bench.last_commit();
    let openings = bench.openings();
    let e = failure(t1.apply(&bench.ctx(), &plan1, &bench.options()).await);
    assert!(matches!(e, TxnError::TransactionConflict { .. }), "{e:?}");
    // ni r1 ni r2 n'ont reçu quoi que ce soit ; aucun marqueur
    assert!(bench.no_message());
    assert_eq!(bench.openings(), openings);
    assert_eq!(bench.last_commit(), prior);
    assert!(bench.starts_of(t1.id()).is_empty());
    assert!(bench.locks.state().is_empty());
}

// exigence: NSO-TXN-DRYRUN-01
#[tokio::test]
async fn txn_plan_empty_no_message_nor_marker() {
    let Some(ids) = parent_or_child("txn_plan_empty_no_message_nor_marker") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let txn = bench.transaction(&[("r1", config_departure()), ("r2", config_departure())]);
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    assert!(plan.is_empty());
    let report = succeeded(txn.apply(&ctx, &plan, &options).await);
    assert_eq!(report.outcome, TransactionResult::NothingToDo);
    assert!(bench.no_message());
    assert_eq!(bench.openings(), 0);
    assert!(bench.commits().is_empty(), "ni commit ni marqueur");
}

// exigence: BRIEF-SIG-1
#[tokio::test]
async fn txn_plan_displayed_equal_edit_config_received() {
    let Some(ids) = parent_or_child("txn_plan_displayed_equal_edit_config_received") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let requested = [
        ("r1", config_of("nouvelle-r1")),
        ("r2", config_of("nouvelle-r2")),
    ];
    let txn = bench.transaction(&requested);
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    // l'empreinte est stable d'un appel à l'autre (et d'une transaction à l'autre)
    let still = ok(txn.schedule(&ctx, &options), "second plan");
    assert_eq!(plan.fingerprint, still.fingerprint);
    assert_eq!(plan.display(), still.display());
    let other_txn = bench.transaction(&requested);
    let other_plan = ok(
        other_txn.schedule(&ctx, &options),
        "plan d'une autre transaction",
    );
    assert_eq!(plan.fingerprint, other_plan.fingerprint);

    let text = plan.display();
    assert!(
        text.starts_with(&format!(
            "transaction : 2 équipement(s)\nempreinte : {}\n\n--- r1\n",
            plan.fingerprint
        )),
        "en-tête : {text}"
    );
    assert!(text.contains("\n--- r2\n"));
    assert!(text.contains("commit confirmé 120 s (persist)"));
    assert!(text.contains("commit (persist-id)"));

    succeeded(txn.apply(&ctx, &plan, &options).await);
    for name in ["r1", "r2"] {
        let native = present(plan.plan_of(&bench.id(name)), "plan")
            .plan
            .native()
            .to_vec();
        // le natif affiché est, octet pour octet, le contenu de <config> de l'edit-config reçu
        assert!(text.contains(&String::from_utf8_lossy(&native).into_owned()));
        let edit = present(
            bytes_of(bench.sim(name), "edit-config:candidate"),
            "edit-config",
        );
        assert!(contains_bytes(&edit, &native), "{name} : natif envoyé");
        let editions = ops_of(bench.sim(name))
            .iter()
            .filter(|o| o.starts_with("edit-config"))
            .count();
        assert_eq!(editions, 1, "{name} : une seule édition");
    }
}

// exigence: BRIEF-SIG-4, NSO-TXN-PROGRESSION-03
#[tokio::test]
async fn txn_traces_same_identifier() {
    let Some(ids) = parent_or_child("txn_traces_same_identifier") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let txn = bench.transaction(&[
        ("r1", config_of("nouvelle-r1")),
        ("r2", config_of("nouvelle-r2")),
    ]);
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    let (capture, guard) = install_capture();
    let report = succeeded(txn.apply(&ctx, &plan, &options).await);
    drop(guard);
    let id = txn.id().to_string();

    let spans = capture.spans();
    let roots: Vec<(&u64, &SeenSpan)> = spans
        .iter()
        .filter(|(_, s)| s.name == "transaction")
        .collect();
    assert_eq!(roots.len(), 1, "un seul span racine `transaction`");
    let (id_racine, root) = roots[0];
    assert!(root.parent.is_none());
    assert!(
        root
            .fields
            .get("transaction_id")
            .is_some_and(|v| v.contains(&id)),
        "champ transaction_id : {:?}",
        root.fields
    );
    // chaque équipement a son span `device`, et ses spans d'étape lui sont rattachés
    let ancestors = |mut current: Option<u64>| {
        let mut chain = Vec::new();
        while let Some(c) = current {
            chain.push(c);
            current = spans.get(&c).and_then(|s| s.parent);
        }
        chain
    };
    for name in ["r1", "r2"] {
        let devices: Vec<u64> = spans
            .iter()
            .filter(|(_, s)| {
                s.name == "equipement" && s.fields.get("equipement").is_some_and(|v| v.contains(name))
            })
            .map(|(i, _)| *i)
            .collect();
        assert_eq!(devices.len(), 1, "un span `equipement` pour {name}");
        for step in ["connexion", "verrou", "envoi"] {
            let attached = spans
                .iter()
                .any(|(i, s)| s.name == step && ancestors(Some(*i)).contains(&devices[0]));
            assert!(attached, "{name} : span `{step}` rattaché à l'équipement");
        }
    }
    // tous les événements de nos-txn sont dans le span racine ; l'identifiant est celui du commit final
    for event in capture
        .events()
        .iter()
        .filter(|e| e.target.starts_with("nos_txn"))
    {
        assert_eq!(
            event.scope.last(),
            Some(id_racine),
            "événement hors du span racine : {event:?}"
        );
    }
    let commit = &bench.commits_config()[0];
    assert_eq!(
        IdTransaction::from_message(&commit.message),
        Some(txn.id())
    );
    assert_eq!(report.id, txn.id());
    assert_eq!(plan.id, txn.id());
}

// exigence: NSO-TXN-ATOMIQUE-05
#[tokio::test]
async fn txn_parallelism_three_slow_devices() {
    let Some(ids) = parent_or_child("txn_parallelism_three_slow_devices") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(3)).await;
    // chaque connexion attend les deux autres : une préparation séquentielle ne passe jamais le
    // rendez-vous (il échoue après 10 s), une préparation parallèle le passe tout de suite
    bench.install_listener(3);
    let txn = bench.transaction(&[
        ("r1", config_of("nouvelle-r1")),
        ("r2", config_of("nouvelle-r2")),
        ("r3", config_of("nouvelle-r3")),
    ]);
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    let report = succeeded(txn.apply(&ctx, &plan, &options).await);
    assert!(matches!(
        report.outcome,
        TransactionResult::WasApplied { .. }
    ));
    for name in ["r1", "r2", "r3"] {
        assert!(bench.running(name) == bench.tree(&config_of(&format!("nouvelle-{name}"))));
    }
}

// exigence: BRIEF-SIG-1, NSO-TXN-ATOMIQUE-21
#[tokio::test]
async fn txn_reread_different_restored() {
    let Some(ids) = parent_or_child("txn_reread_different_restored") else {
        return;
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1", Kind::A),
            // la réponse au commit provisoire de r2 traîne : le test change running entre-temps
            Spec::new("r2", Kind::A).with_failures(vec![failure_step(
                "commit",
                OperationStep::BeforeResponse,
                Effect::Timeout(Duration::from_millis(400)),
            )]),
        ],
    )
    .await;
    let txn = bench.transaction(&[
        ("r1", config_of("nouvelle-r1")),
        ("r2", config_of("nouvelle-r2")),
    ]);
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    let sim2 = bench.sim("r2");
    // r2 « accepte mais ignore » le changement : sa running redevient celle d'avant
    let ignore = async {
        let condition: Condition = Arc::new(move || {
            ops_of(sim2).iter().any(|o| o == "commit-confirme")
                && sim2.confirmation_pending().is_some()
        });
        wait(&condition).await;
        sim2.replace_config(Datastore::Running, config_departure());
    };
    let (outcome, ()) = tokio::join!(txn.apply(&ctx, &plan, &options), ignore);
    let e = failure(outcome);
    match &e {
        TxnError::VerificationFailed { device, .. } => assert_eq!(device.as_str(), "r2"),
        other => panic!("VerificationEchouee attendue, obtenu {other:?}"),
    }
    // `VerificationFailed` est classée « modifié » depuis J1 (erreurs.rs, test application.rs) ;
    // le retour à la copie se lit dans les marqueurs de fin et l'état des simulateurs ci-dessous.
    assert_eq!(e.effect_on_device(), EffectOnDevice::Modified);
    assert_all_to_copy(bench, &["r1", "r2"]);
    assert_ends_unchanged(bench, txn.id(), &["r1", "r2"]);
    assert!(bench.sim("r2").confirmation_pending().is_none());
}

// ---------------------------------------------------------------------------------------
// Contrôles avant toute connexion
// ---------------------------------------------------------------------------------------

// exigence: NSO-TXN-ATOMIQUE-01
#[tokio::test]
async fn txn_unknown_device() {
    let Some(ids) = parent_or_child("txn_unknown_device") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(1)).await;
    let txn = bench.transaction(&[
        ("r1", config_of("nouvelle-r1")),
        ("r9", config_of("nouvelle-r9")),
    ]);
    match txn.schedule(&bench.ctx(), &bench.options()) {
        Err(TxnError::UnknownDevice { device }) => assert_eq!(device.as_str(), "r9"),
        other => panic!("EquipementInconnu attendue, obtenu {other:?}"),
    }
    assert!(bench.no_message());
    assert_eq!(bench.openings(), 0);
    assert!(bench.commits().is_empty());
}

// exigence: NSO-TXN-ATOMIQUE-01
#[tokio::test]
async fn txn_device_twice_refused() {
    let Some(ids) = parent_or_child("txn_device_twice_refused") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let mut txn = Transaction::new_value();
    ok(
        txn.modify(
            bench.id("r1"),
            ModificationTarget::Wanted(bench.tree(&config_of("une"))),
        ),
        "première modification de r1",
    );
    let second = txn.modify(
        bench.id("r1"),
        ModificationTarget::Wanted(bench.tree(&config_of("deux"))),
    );
    match second {
        Err(TxnError::DeviceAlreadyModified { device }) => {
            assert_eq!(device.as_str(), "r1");
        }
        other => panic!("EquipementDejaModifie attendue, obtenu {other:?}"),
    }
    // r2 reste modifiable
    ok(
        txn.modify(
            bench.id("r2"),
            ModificationTarget::Wanted(bench.tree(&config_of("trois"))),
        ),
        "modification de r2",
    );
}

// exigence: NSO-TXN-ATOMIQUE-01
#[tokio::test]
async fn txn_transaction_empty() {
    let Some(ids) = parent_or_child("txn_transaction_empty") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let txn = Transaction::new_value();
    let e = match txn.schedule(&bench.ctx(), &bench.options()) {
        Err(e) => e,
        Ok(plan) => panic!("TransactionVide attendue, plan {plan:?}"),
    };
    assert!(matches!(e, TxnError::EmptyTransaction), "{e:?}");
    assert!(bench.no_message());
    assert!(bench.commits().is_empty());
}

// exigence: NSO-TXN-HORSBANDE-01
#[tokio::test]
async fn txn_device_not_synced() {
    let Some(ids) = parent_or_child("txn_device_not_synced") else {
        return;
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1", Kind::A),
            Spec::new("r2", Kind::A).not_synced(),
        ],
    )
    .await;
    let mut txn = Transaction::new_value();
    ok(
        txn.modify(
            bench.id("r1"),
            ModificationTarget::Wanted(bench.tree(&config_of("nouvelle-r1"))),
        ),
        "modifier r1",
    );
    ok(
        txn.modify(
            bench.id("r2"),
            ModificationTarget::Wanted(bench.tree(&config_of("nouvelle-r2"))),
        ),
        "modifier r2",
    );
    match txn.schedule(&bench.ctx(), &bench.options()) {
        Err(TxnError::DeviceNotSynchronized { device }) => {
            assert_eq!(device.as_str(), "r2");
        }
        other => panic!("EquipementNonSynchronise attendue, obtenu {other:?}"),
    }
    assert!(bench.no_message());
    assert_eq!(bench.openings(), 0);
    assert!(bench.commits().is_empty());
}

// exigence: NSO-TXN-HORSBANDE-01
#[tokio::test]
async fn txn_transaction_unfinished_refused_before_connection() {
    let Some(ids) = parent_or_child("txn_transaction_unfinished_refused_before_connection") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    // une transaction précédente a laissé un début sans fin sur r2
    let former = IdTransaction::from_value(7);
    bench.marker(&start_message(former, &bench.id("r2"), &fingerprint_of(1)));
    let prior = bench.last_commit();
    let txn = bench.transaction(&[
        ("r1", config_of("nouvelle-r1")),
        ("r2", config_of("nouvelle-r2")),
    ]);
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    let e = failure(txn.apply(&ctx, &plan, &options).await);
    match &e {
        TxnError::UnfinishedTransaction {
            device,
            transaction,
            ..
        } => {
            assert_eq!(device.as_str(), "r2");
            assert_eq!(*transaction, former);
        }
        other => panic!("TransactionInachevee attendue, obtenu {other:?}"),
    }
    assert!(bench.no_message());
    assert_eq!(bench.openings(), 0);
    assert_eq!(bench.last_commit(), prior, "aucun commit de plus");

    // la clôture explicite (J1) lève le refus
    let closures = ok(
        close_transactions_unfinished(
            &bench.store,
            &bench.id("r2"),
            "alice",
            Timestamp(DEPARTURE_MS + 600_000),
            "sync-from r2",
        ),
        "clôture",
    );
    assert_eq!(closures.len(), 1);
    let report = succeeded(txn.apply(&ctx, &plan, &options).await);
    assert!(matches!(
        report.outcome,
        TransactionResult::WasApplied { .. }
    ));
}

// exigence: NSO-TXN-HORSBANDE-03
#[tokio::test]
async fn txn_out_of_sync_sends_nothing() {
    let Some(ids) = parent_or_child("txn_out_of_sync_sends_nothing") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    // r2 est modifié hors de l'outil (running et candidate, comme le commit d'une autre session)
    for ds in [Datastore::Running, Datastore::Candidate] {
        bench.sim("r2")
            .replace_config(ds, config_of("modifiee a la main"));
    }
    // r1 ne se connecte qu'une fois la différence de r2 constatée
    bench.retain("r1", bench.condition_received("r2", "get-config:running"));
    let txn = bench.transaction(&[
        ("r1", config_of("nouvelle-r1")),
        ("r2", config_of("nouvelle-r2")),
    ]);
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    let e = failure(txn.apply(&ctx, &plan, &options).await);
    match &e {
        TxnError::OutOfSync {
            device,
            difference,
        } => {
            assert_eq!(device.as_str(), "r2");
            assert!(!difference.changes().is_empty());
        }
        other => panic!("HorsSynchro attendue, obtenu {other:?}"),
    }
    // ni edit-config ni commit à personne ; les verrous sont rendus ; pas de contournement
    for name in ["r1", "r2"] {
        let ops = ops_of(bench.sim(name));
        assert!(
            !ops.iter()
                .any(|o| o.starts_with("edit-config") || o.starts_with("commit")),
            "{name} : {ops:?}"
        );
        let locks = ops.iter().filter(|o| o.starts_with("lock:")).count();
        let rendered_items = ops.iter().filter(|o| o.starts_with("unlock:")).count();
        assert_eq!(locks, rendered_items, "{name} : verrous rendus : {ops:?}");
    }
    assert_eq!(
        ops_of(bench.sim("r2")),
        in_strings(&[
            "hello",
            "lock:candidate",
            "lock:running",
            "discard-changes",
            "get-config:running",
            "unlock:running",
            "unlock:candidate",
            "close-session"
        ])
    );
    assert!(bench.running("r1") == bench.departure());
    assert!(bench.commits_config().is_empty());
    assert_ends_unchanged(bench, txn.id(), &["r1", "r2"]);
}

// exigence: BRIEF-SIG-1
#[tokio::test]
async fn txn_fingerprint_expected_different() {
    let Some(ids) = parent_or_child("txn_fingerprint_expected_different") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let txn = bench.transaction(&[
        ("r1", config_of("nouvelle-r1")),
        ("r2", config_of("nouvelle-r2")),
    ]);
    let ctx = bench.ctx();
    let mut options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    options.fingerprint_expected = Some(fingerprint_of(9));
    let e = failure(txn.apply(&ctx, &plan, &options).await);
    match &e {
        TxnError::DifferentFingerprint { expected_value, computed } => {
            assert_eq!(*expected_value, fingerprint_of(9));
            assert_eq!(*computed, plan.fingerprint);
        }
        other => panic!("EmpreinteDifferente attendue, obtenu {other:?}"),
    }
    assert!(bench.no_message());
    assert_eq!(bench.openings(), 0);
    assert!(bench.commits().is_empty());
}

// exigence: NSO-TXN-ATOMIQUE-01
#[tokio::test]
async fn txn_device_special_case() {
    let Some(ids) = parent_or_child("txn_device_special_case") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(1)).await;
    let prior = present(bench.last_commit(), "dernier commit");
    let txn = bench.transaction(&[("r1", config_of("nouvelle-r1"))]);
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    let report = succeeded(txn.apply(&ctx, &plan, &options).await);
    // mêmes messages qu'appliquer_plan de J1 (plus le commit confirmé de sécurité) ; version n + 2
    assert_eq!(ops_of(bench.sim("r1")), ops_type_a(true));
    assert_eq!(version_of(&report), CommitNumber(prior.0 + 2));
    assert_eq!(bench.commits_config().len(), 1);
    assert_eq!(bench.starts_of(txn.id()), ["r1"]);
    assert!(bench.running("r1") == bench.tree(&config_of("nouvelle-r1")));
}

// exigence: NSO-TXN-ATOMIQUE-22
#[tokio::test]
async fn txn_timeout_prepare_device_silent() {
    let Some(ids) = parent_or_child("txn_timeout_prepare_device_silent") else {
        return;
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1", Kind::A),
            // r2 verrouille puis se tait
            Spec::new("r2", Kind::A).with_failures(vec![failure_step(
                "lock",
                OperationStep::Applied,
                Effect::Silent,
            )]),
        ],
    )
    .await;
    let settings = TransactionSettings {
        prepare_timeout: Duration::from_millis(500),
        ..TransactionSettings::default()
    };
    let txn = bench.transaction(&[
        ("r1", config_of("nouvelle-r1")),
        ("r2", config_of("nouvelle-r2")),
    ]);
    let ctx = bench.ctx_with(settings);
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    let e = failure(txn.apply(&ctx, &plan, &options).await);
    let (device, step) = device_failure(&e);
    assert_eq!(device.as_str(), "r2");
    assert!(step == "verrou" || step == "envoi", "étape : {step}");
    match &e {
        TxnError::DeviceFailure { source, .. } => match source.cause() {
            ConnectionError::TimeoutExceeded { duration, .. } => {
                assert_eq!(*duration, Duration::from_millis(500), "le délai est nommé");
            }
            other => panic!("délai dépassé attendu, obtenu {other:?}"),
        },
        other => panic!("EchecEquipement attendue, obtenu {other:?}"),
    }
    assert!(e.to_string().contains("r2"));
    // les autres sont défaits, rien dans le magasin de config
    let ops1 = ops_of(bench.sim("r1"));
    if !ops1.is_empty() {
        verify_undone("r1", &ops1);
    }
    assert!(bench.running("r1") == bench.departure());
    assert!(bench.running("r2") == bench.departure());
    assert!(bench.commits_config().is_empty());
    assert!(bench.unfinished().is_empty());
}

// exigence: NSO-TXN-CONFIRME-02
#[tokio::test]
async fn txn_options_rollback_on_error_and_test_then_set() {
    let Some(ids) = parent_or_child("txn_options_rollback_on_error_and_test_then_set") else {
        return;
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1", Kind::A).with_rollback(),
            Spec::new("r2", Kind::WithoutValidate),
        ],
    )
    .await;
    let txn = bench.transaction(&[
        ("r1", config_of("nouvelle-r1")),
        ("r2", config_of("nouvelle-r2")),
    ]);
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    succeeded(txn.apply(&ctx, &plan, &options).await);
    let sim1 = bench.sim("r1");
    let sim2 = bench.sim("r2");
    // avec la capacité : error-option rollback-on-error, et test-option test-then-set (validate annoncée)
    assert_eq!(
        text_of(sim1, "edit-config:candidate", "error-option"),
        Some("rollback-on-error".to_owned())
    );
    assert_eq!(
        text_of(sim1, "edit-config:candidate", "test-option"),
        Some("test-then-set".to_owned())
    );
    // sans la capacité : l'option est absente
    assert_eq!(
        text_of(sim2, "edit-config:candidate", "error-option"),
        None
    );
    assert_eq!(text_of(sim2, "edit-config:candidate", "test-option"), None);
    // le contenu de <config> reste le natif du plan
    for name in ["r1", "r2"] {
        let native = present(plan.plan_of(&bench.id(name)), "plan")
            .plan
            .native()
            .to_vec();
        let edit = present(
            bytes_of(bench.sim(name), "edit-config:candidate"),
            "edit-config",
        );
        assert!(contains_bytes(&edit, &native), "{name} : natif du plan");
    }
}

// exigence: RFC6241-7.6-MUST-1
#[tokio::test]
async fn txn_locks_released_on_all_paths() {
    let Some(ids) = parent_or_child("txn_locks_released_on_all_paths") else {
        return;
    };
    // succès
    let bench = Bench::create(ids.clone(), specs_a(2)).await;
    let txn = bench.transaction(&[
        ("r1", config_of("nouvelle-r1")),
        ("r2", config_of("nouvelle-r2")),
    ]);
    let plan = ok(txn.schedule(&bench.ctx(), &bench.options()), "plan");
    succeeded(txn.apply(&bench.ctx(), &plan, &bench.options()).await);
    rendered_locks(bench, &["r1", "r2"]).await;

    // refus de validation (planification)
    let bench = Bench::create(ids.clone(), specs_a(2)).await;
    let mut txn = Transaction::new_value();
    ok(
        txn.modify(
            bench.id("r1"),
            ModificationTarget::Wanted(bench.config_invalid("r1")),
        ),
        "modifier r1",
    );
    assert!(matches!(
        txn.schedule(&bench.ctx(), &bench.options()),
        Err(TxnError::DeviceValidationDenied { .. })
    ));
    rendered_locks(bench, &["r1", "r2"]).await;

    // refus d'équipement
    let bench = Bench::create(
        ids.clone(),
        vec![
            Spec::new("r1", Kind::A),
            Spec::new("r2", Kind::A).with_failures(vec![failure_error_rpc(
                "edit-config",
                TagError::InvalidValue,
            )]),
        ],
    )
    .await;
    let txn = bench.transaction(&[
        ("r1", config_of("nouvelle-r1")),
        ("r2", config_of("nouvelle-r2")),
    ]);
    let plan = ok(txn.schedule(&bench.ctx(), &bench.options()), "plan");
    failure(txn.apply(&bench.ctx(), &plan, &bench.options()).await);
    rendered_locks(bench, &["r1", "r2"]).await;

    // conflit
    let bench = Bench::create(ids.clone(), specs_a(2)).await;
    let (t1, plan1, _) = prepare_conflict(bench).await;
    failure(t1.apply(&bench.ctx(), &plan1, &bench.options()).await);
    rendered_locks(bench, &["r1", "r2"]).await;

    // délai de préparation dépassé
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1", Kind::A),
            Spec::new("r2", Kind::A).with_failures(vec![failure_step(
                "lock",
                OperationStep::Applied,
                Effect::Silent,
            )]),
        ],
    )
    .await;
    let settings = TransactionSettings {
        prepare_timeout: Duration::from_millis(500),
        ..TransactionSettings::default()
    };
    let txn = bench.transaction(&[
        ("r1", config_of("nouvelle-r1")),
        ("r2", config_of("nouvelle-r2")),
    ]);
    let ctx = bench.ctx_with(settings);
    let plan = ok(txn.schedule(&ctx, &bench.options()), "plan");
    failure(txn.apply(&ctx, &plan, &bench.options()).await);
    rendered_locks(bench, &["r1", "r2"]).await;
}

/// Les verrous fins sont vides et un autre client NETCONF obtient le verrou de chaque équipement.
async fn rendered_locks(bench: &'static Bench, names: &[&str]) {
    assert!(bench.locks.state().is_empty(), "verrous fins vides");
    for name in names {
        assert!(
            bench.other_locked_client(name).await,
            "{name} : un autre client doit pouvoir verrouiller candidate"
        );
    }
}

// exigence: BRIEF-SIG-4
#[tokio::test]
async fn txn_errors_without_secret() {
    let Some(ids) = parent_or_child("txn_errors_without_secret") else {
        return;
    };
    let forbidden = [
        "SECRET-VOULUE".to_owned(),
        "SECRET-HORS-BANDE".to_owned(),
        ids.password.clone(),
        ids.user.clone(),
    ];
    let verify = |text: &str, what: &str| {
        for interdit in &forbidden {
            assert!(
                !text.contains(interdit.as_str()),
                "{what} contient une valeur de config ou un secret : {text}"
            );
        }
    };

    // succès : plan et rapport
    let bench = Bench::create(ids.clone(), specs_a(2)).await;
    let txn = bench.transaction(&[
        ("r1", config_of("SECRET-VOULUE-1")),
        ("r2", config_of("SECRET-VOULUE-2")),
    ]);
    let plan = ok(txn.schedule(&bench.ctx(), &bench.options()), "plan");
    verify(&format!("{plan:?}"), "Debug du plan");
    // un conflit : une autre transaction passe avant
    let other = bench.transaction(&[("r1", config_of("SECRET-VOULUE-AUTRE"))]);
    let plan_other = ok(other.schedule(&bench.ctx(), &bench.options()), "plan");
    let report = succeeded(
        other
            .apply(&bench.ctx(), &plan_other, &bench.options())
            .await,
    );
    verify(&format!("{report:?}"), "Debug du rapport");
    let e = failure(txn.apply(&bench.ctx(), &plan, &bench.options()).await);
    verify(&format!("{e:?}"), "Debug du conflit");
    verify(&e.to_string(), "Display du conflit");

    // hors synchro : la différence contient des valeurs de config
    let bench = Bench::create(ids.clone(), specs_a(2)).await;
    for ds in [Datastore::Running, Datastore::Candidate] {
        bench.sim("r2")
            .replace_config(ds, config_of("SECRET-HORS-BANDE"));
    }
    let txn = bench.transaction(&[
        ("r1", config_of("SECRET-VOULUE-1")),
        ("r2", config_of("SECRET-VOULUE-2")),
    ]);
    let plan = ok(txn.schedule(&bench.ctx(), &bench.options()), "plan");
    let e = failure(txn.apply(&bench.ctx(), &plan, &bench.options()).await);
    assert!(matches!(e, TxnError::OutOfSync { .. }), "{e:?}");
    verify(&format!("{e:?}"), "Debug de HorsSynchro");
    verify(&e.to_string(), "Display de HorsSynchro");

    // refus d'un équipement
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1", Kind::A),
            Spec::new("r2", Kind::A).with_failures(vec![failure_error_rpc(
                "edit-config",
                TagError::InvalidValue,
            )]),
        ],
    )
    .await;
    let txn = bench.transaction(&[
        ("r1", config_of("SECRET-VOULUE-1")),
        ("r2", config_of("SECRET-VOULUE-2")),
    ]);
    let plan = ok(txn.schedule(&bench.ctx(), &bench.options()), "plan");
    let e = failure(txn.apply(&bench.ctx(), &plan, &bench.options()).await);
    verify(&format!("{e:?}"), "Debug du refus");
    verify(&e.to_string(), "Display du refus");
}

// exigence: BRIEF-SIG-3
#[tokio::test]
async fn txn_message_and_author_in_history() {
    let Some(ids) = parent_or_child("txn_message_and_author_in_history") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(2)).await;
    let txn = bench.transaction(&[
        ("r1", config_of("nouvelle-r1")),
        ("r2", config_of("nouvelle-r2")),
    ]);
    let ctx = bench.ctx();
    let options = OptionsTransaction::new_items("alice", "deploy 1");
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    let report = succeeded(txn.apply(&ctx, &plan, &options).await);
    let version = version_of(&report);
    let commits = bench.commits_config();
    assert_eq!(commits.len(), 1);
    assert_eq!(commits[0].author, "alice");
    assert_eq!(
        commits[0].message,
        format!("deploy 1\n\ntransaction {}", txn.id())
    );
    assert_eq!(
        IdTransaction::from_message(&commits[0].message),
        Some(txn.id())
    );
    // l'historique par équipement montre ce commit pour r1 et pour r2
    for name in ["r1", "r2"] {
        let history_log = ok(
            bench.store.log(&LogFilter {
                device: Some(bench.id(name)),
                ..LogFilter::default()
            }),
            "historique",
        );
        assert!(
            history_log.iter().any(|c| c.number_value == version
                && c.message.ends_with(&format!("transaction {}", txn.id()))),
            "{name} : le commit final est dans l'historique"
        );
    }
    // heures de commit strictement croissantes (horloge du contexte)
    let all = bench.commits();
    assert!(
        all.windows(2).all(|w| w[0].timestamp < w[1].timestamp),
        "heures croissantes : {:?}",
        all.iter().map(|c| c.timestamp).collect::<Vec<_>>()
    );
    assert!(all.iter().all(|c| c.author == "alice"));
}

// exigence: NSO-TXN-CONFIRME-05, NSO-TXN-ATOMIQUE-22
#[tokio::test]
async fn txn_timeout_decision_computed_for_n_devices() {
    let Some(ids) = parent_or_child("txn_timeout_decision_computed_for_n_devices") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(3)).await;
    let requested = [
        ("r1", config_of("nouvelle-r1")),
        ("r2", config_of("nouvelle-r2")),
        ("r3", config_of("nouvelle-r3")),
    ];
    let options = bench.options();
    // un équipement à la fois : (3 + 1) × 30 s + 3 × 20 s = 180 s
    let sequential = TransactionSettings {
        decision_step_timeout: Duration::from_secs(20),
        parallelism: 1,
        ..TransactionSettings::default()
    };
    let plan = ok(
        bench.transaction(&requested)
            .schedule(&bench.ctx_with(sequential), &options),
        "plan séquentiel",
    );
    assert_eq!(plan.decision_timeout, Duration::from_secs(180));
    // tous en même temps : (1 + 1) × 30 s + 20 s = 80 s, donc le délai demandé (120 s) l'emporte
    let parallel = TransactionSettings {
        decision_step_timeout: Duration::from_secs(20),
        ..TransactionSettings::default()
    };
    let plan = ok(
        bench.transaction(&requested)
            .schedule(&bench.ctx_with(parallel), &options),
        "plan parallèle",
    );
    assert_eq!(plan.decision_timeout, Duration::from_secs(120));
    // le délai calculé est celui du commit confirmé provisoire
    let txn = bench.transaction(&requested);
    let ctx = bench.ctx_with(TransactionSettings {
        decision_step_timeout: Duration::from_secs(20),
        parallelism: 1,
        ..TransactionSettings::default()
    });
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    succeeded(txn.apply(&ctx, &plan, &options).await);
    assert_eq!(
        text_of(bench.sim("r1"), "commit-confirme", "confirm-timeout"),
        Some("180".to_owned())
    );
}

// ---------------------------------------------------------------------------------------
// Retour en arrière (CibleRetour) sous les verrous
// ---------------------------------------------------------------------------------------

// exigence: NSO-TXN-CONCURRENCE-02, NSO-TXN-CONCURRENCE-04
#[tokio::test]
async fn txn_return_verified_under_locks() {
    let Some(ids) = parent_or_child("txn_return_verified_under_locks") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(1)).await;
    let options = bench.options();
    // 1. une première transaction change eth0 ; la copie passe à la version v1
    let t0 = bench.transaction(&[("r1", config_of("nouvelle"))]);
    let plan0 = ok(t0.schedule(&bench.ctx(), &options), "plan 0");
    succeeded(t0.apply(&bench.ctx(), &plan0, &options).await);
    let v1 = bench.copy("r1").version;
    // 2. le retour est préparé : revenir à la config de départ, vue à la version v1
    let mut returned = Transaction::new_value();
    ok(
        returned.modify_rollback(ReturnTarget {
            device: bench.id("r1"),
            target: bench.departure(),
            base: v1,
        }),
        "retour",
    );
    let plan = ok(returned.schedule(&bench.ctx(), &options), "plan du retour");
    // 3. une écriture faite ailleurs (autre branche : eth1) passe entre la préparation et l'application
    let other = bench.transaction(&[("r1", config_desc("nouvelle", "autre"))]);
    let plan_other = ok(other.schedule(&bench.ctx(), &options), "plan de l'autre");
    succeeded(other.apply(&bench.ctx(), &plan_other, &options).await);
    let v2 = bench.copy("r1").version;
    assert_ne!(v2, v1);
    // le vérificateur rend la cible recalculée : config trouvée plus le seul retour (eth0)
    let verifier = TestVerifier {
        locks: &bench.locks,
        calls: AtomicUsize::new(0),
        held_locks: Mutex::new(Vec::new()),
        refuse: false,
        recalculated: bench.tree(&config_desc("ancienne", "autre")),
        found_version: v2,
    };
    let ctx = bench.ctx().with_return_verifier(&verifier);
    bench.sim("r1").clear_log();
    // 4. le retour s'applique : fraîcheur contrôlée sous les verrous, écriture ailleurs conservée
    let report = succeeded(returned.apply(&ctx, &plan, &options).await);
    assert!(matches!(
        report.outcome,
        TransactionResult::WasApplied { .. }
    ));
    assert_eq!(verifier.calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        verifier
            .held_locks
            .lock()
            .map(|v| v.clone())
            .unwrap_or_default(),
        [true],
        "verifier_fraicheur est appelé sous les verrous fins"
    );
    let expected_value = bench.tree(&config_desc("ancienne", "autre"));
    assert!(
        bench.running("r1") == expected_value,
        "retour fait, écriture ailleurs conservée"
    );
    assert!(bench.copy("r1").tree == expected_value);
    // l'edit-config vient de la cible recalculée : il ne contient que le retour, pas l'écriture ailleurs
    let edit = present(
        bytes_of(bench.sim("r1"), "edit-config:candidate"),
        "edit-config",
    );
    assert!(contains_bytes(&edit, b"ancienne"));
    assert!(!contains_bytes(&edit, b"autre"));
    // la version attendue du commit final est la version trouvée sous les verrous
    assert_eq!(
        bench.commits_config().last().map(|c| c.number_value),
        Some(version_of(&report))
    );
}

// exigence: NSO-TXN-CONCURRENCE-02, NSO-TXN-CONCURRENCE-04
#[tokio::test]
async fn txn_return_conflict_no_message() {
    let Some(ids) = parent_or_child("txn_return_conflict_no_message") else {
        return;
    };
    let bench = Bench::create(ids, specs_a(1)).await;
    let options = bench.options();
    let t0 = bench.transaction(&[("r1", config_of("nouvelle"))]);
    let plan0 = ok(t0.schedule(&bench.ctx(), &options), "plan 0");
    succeeded(t0.apply(&bench.ctx(), &plan0, &options).await);
    let v1 = bench.copy("r1").version;
    let verifier = TestVerifier {
        locks: &bench.locks,
        calls: AtomicUsize::new(0),
        held_locks: Mutex::new(Vec::new()),
        refuse: true,
        recalculated: bench.departure(),
        found_version: v1,
    };
    let ctx = bench.ctx().with_return_verifier(&verifier);
    let mut returned = Transaction::new_value();
    ok(
        returned.modify_rollback(ReturnTarget {
            device: bench.id("r1"),
            target: bench.departure(),
            base: v1,
        }),
        "retour",
    );
    let plan = ok(returned.schedule(&ctx, &options), "plan du retour");
    let other = bench.transaction(&[("r1", config_desc("nouvelle", "autre"))]);
    let plan_other = ok(other.schedule(&bench.ctx(), &options), "plan de l'autre");
    succeeded(other.apply(&bench.ctx(), &plan_other, &options).await);
    bench.sim("r1").clear_log();
    let prior = bench.last_commit();
    let e = failure(returned.apply(&ctx, &plan, &options).await);
    assert!(matches!(e, TxnError::TransactionConflict { .. }), "{e:?}");
    // rien n'est envoyé, rien n'est écrit, les verrous sont rendus
    assert!(bench.no_message());
    assert_eq!(bench.last_commit(), prior);
    assert!(bench.locks.state().is_empty());
    assert!(bench.running("r1") == bench.tree(&config_desc("nouvelle", "autre")));
}

// ---------------------------------------------------------------------------------------
// Fonctions pures et marqueurs
// ---------------------------------------------------------------------------------------

// exigence: NSO-TXN-ATOMIQUE-22, NSO-TXN-ATOMIQUE-05
#[test]
fn txn_settings_invalid() {
    assert!(TransactionSettings::default().verify().is_ok());
    let invalid = |settings: TransactionSettings| match settings.verify() {
        Err(TxnError::InvalidSettings { field, .. }) => field,
        other => panic!("ReglagesInvalides attendue, obtenu {other:?}"),
    };
    let default_value = TransactionSettings::default;
    let c = invalid(TransactionSettings {
        prepare_timeout: Duration::ZERO,
        ..default_value()
    });
    assert!(c.contains("preparation"), "champ : {c}");
    let c = invalid(TransactionSettings {
        prepare_timeout: Duration::from_secs(25 * 3600),
        decision_timeout: Duration::from_secs(26 * 3600),
        ..default_value()
    });
    assert!(c.contains("preparation"), "champ : {c}");
    let c = invalid(TransactionSettings {
        parallelism: 0,
        ..default_value()
    });
    assert!(c.contains("parallelisme"), "champ : {c}");
    let c = invalid(TransactionSettings {
        parallelism: 1025,
        ..default_value()
    });
    assert!(c.contains("parallelisme"), "champ : {c}");
    // le délai de décision doit couvrir 2 × préparation + une étape de décision
    let c = invalid(TransactionSettings {
        decision_timeout: Duration::from_secs(10),
        ..default_value()
    });
    assert!(c.contains("decision"), "champ : {c}");
    let c = invalid(TransactionSettings {
        confirmation_timeout: Duration::from_millis(500),
        ..default_value()
    });
    assert!(c.contains("confirmation"), "champ : {c}");
    assert!(
        TransactionSettings {
            decision_timeout: Duration::from_secs(70),
            ..default_value()
        }
        .verify()
        .is_ok(),
        "2 × 30 s + 10 s = 70 s est la borne"
    );
}

// exigence: NSO-DEVICE-DATASTORE-09
// exigence: NSO-TXN-CONFIRME-04, NSO-TXN-ATOMIQUE-13
#[test]
fn txn_protection_mode_per_capabilities() {
    let base = "urn:ietf:params:netconf:base:1.0";
    let candidate = "urn:ietf:params:netconf:capability:candidate:1.0";
    let confirmed_1_1 = "urn:ietf:params:netconf:capability:confirmed-commit:1.1";
    let confirmed_1_0 = "urn:ietf:params:netconf:capability:confirmed-commit:1.0";
    let running = "urn:ietf:params:netconf:capability:writable-running:1.0";
    let mode = |profile: &str, target: &str, caps: &[&str]| {
        let profile = ok(
            DeviceProfile::from_yaml(&profile_yaml(profile, target, false)),
            "profil",
        );
        let uris: Vec<String> = caps.iter().map(|c| (*c).to_owned()).collect();
        let device = ok(
            Device::new(
                "r1",
                "127.0.0.1",
                &profile.name,
                CredentialsSource::Environment {
                    user: VAR_USER.to_owned(),
                    password: VAR_PASSWORD.to_owned(),
                },
                "SHA256:AAAA",
            ),
            "équipement",
        )
        .with_capabilities(uris.clone());
        let settings = ok(
            profile.effective_settings(&ok(Capabilities::from_uris(&uris), "capacités")),
            "réglages",
        );
        mode_protection(&device, &settings)
    };
    assert_eq!(
        mode("p1", "candidate", &[base, candidate, confirmed_1_1]),
        ModeProtection::ConfirmedCandidate { with_persist: true }
    );
    assert_eq!(
        mode("p2", "candidate", &[base, candidate, confirmed_1_0]),
        ModeProtection::ConfirmedCandidate {
            with_persist: false
        }
    );
    assert_eq!(
        mode("p3", "candidate", &[base, candidate]),
        ModeProtection::CandidateSimple
    );
    assert_eq!(
        mode("p4", "running", &[base, running, candidate, confirmed_1_1]),
        ModeProtection::RunningOnly
    );
}

// exigence: NSO-TXN-HORSBANDE-01, NSO-TXN-ATOMIQUE-13
#[test]
fn txn_formats_markers_j2() {
    let id = IdTransaction::from_value(1);
    let r1 = ok(DeviceId::new("r1"), "identifiant");
    let failure_msg = device_failure_message(id, &r1, EffectOnDevice::Unchanged);
    assert_eq!(
        failure_msg,
        "transaction 0000000000000001 : équipement r1 : échec (effet inchange)"
    );
    let closure = closure_device_message(id, &r1, "annulée");
    assert_eq!(
        closure,
        "transaction 0000000000000001 : équipement r1 : clôture (annulée)"
    );
    assert_eq!(
        closure_device_message(id, &r1, "a\nb"),
        "transaction 0000000000000001 : équipement r1 : clôture (a b)"
    );
    // lecture : aller-retour, avec des lignes de message avant la dernière
    let lu = parse_device_message(&format!("texte\n\n{closure}"));
    assert_eq!(
        lu,
        Some(DeviceMark {
            id,
            device: r1.clone(),
            kind: DeviceBrandKind::Closure {
                reason: "annulée".to_owned()
            },
        })
    );
    assert_eq!(
        parse_device_message(&failure_msg).map(|m| m.kind),
        Some(DeviceBrandKind::Failure {
            effect: "inchange".to_owned()
        })
    );
    // J1 ne reconnaît pas ces formats, J2 ne reconnaît pas ceux de J1
    assert!(parse_message(&failure_msg).is_none());
    assert!(parse_message(&closure).is_none());
    assert!(parse_device_message("transaction 0000000000000001").is_none());
    assert!(parse_device_message("n'importe quoi").is_none());
    assert!(parse_device_message(&start_message(id, &r1, &fingerprint_of(1))).is_none());
    // marqueur de début de J2 : première ligne `target`, dernière ligne lue par J1 sans changement
    let start = start_target_message(id, &r1, &fingerprint_of(1), &fingerprint_of(2));
    assert_eq!(start.lines().count(), 2);
    assert_eq!(
        start.lines().next(),
        Some(format!("cible {}", fingerprint_of(2)).as_str())
    );
    assert_eq!(message_target(&start), Some(fingerprint_of(2)));
    assert_eq!(
        parse_message(&start),
        parse_message(&start_message(id, &r1, &fingerprint_of(1)))
    );
    assert!(matches!(
        parse_message(&start).map(|m| m.kind),
        Some(BrandKind::Begin { .. })
    ));
    assert!(message_target(&start_message(id, &r1, &fingerprint_of(1))).is_none());
}

// exigence: NSO-TXN-HORSBANDE-01, NSO-TXN-ATOMIQUE-13
#[test]
fn txn_unfinished_multiple_devices() {
    let id = IdTransaction::from_value(0x10);
    let r1 = ok(DeviceId::new("r1"), "identifiant");
    let r2 = ok(DeviceId::new("r2"), "identifiant");
    let names = |t: &[UnfinishedTransaction]| {
        let mut n: Vec<String> = t.iter().map(|x| x.device.as_str().to_owned()).collect();
        n.sort();
        n
    };

    // deux débuts de la même transaction : les deux équipements sont à résoudre (bug de J1)
    let store = ok(Store::in_memory(), "magasin");
    write_marker(&store, &start_j2(id, "r1"), 1);
    write_marker(&store, &start_j2(id, "r2"), 2);
    let multiples = ok(multiple_unfinished_transactions(&store), "lecteur J2");
    assert_eq!(names(&multiples), ["r1", "r2"]);
    assert!(
        multiples
            .iter()
            .all(|t| t.id == id && t.state == TransactionState::Opened)
    );
    let j1 = ok(unfinished_transactions(&store, None), "lecteur J1");
    assert_eq!(
        names(&j1),
        ["r1", "r2"],
        "transactions_inachevees voit les deux équipements"
    );
    let j1_r2 = ok(
        unfinished_transactions(&store, Some(&r2)),
        "lecteur J1 limité",
    );
    assert_eq!(names(&j1_r2), ["r2"]);

    // la fin de r1 ne ferme pas r2
    write_marker(&store, &closure_device_message(id, &r1, "annulée"), 3);
    let multiples = ok(multiple_unfinished_transactions(&store), "lecteur J2");
    assert_eq!(names(&multiples), ["r2"]);
    assert_eq!(
        names(&ok(unfinished_transactions(&store, None), "J1")),
        ["r2"]
    );
    // un échec d'effet incertain fixe l'état de r2 sans le fermer
    write_marker(
        &store,
        &device_failure_message(id, &r2, EffectOnDevice::Uncertain),
        4,
    );
    let multiples = ok(multiple_unfinished_transactions(&store), "lecteur J2");
    assert_eq!(names(&multiples), ["r2"]);
    assert_eq!(multiples[0].state, TransactionState::UncertainFailure);
    // un échec d'effet inchangé le ferme
    write_marker(
        &store,
        &device_failure_message(id, &r2, EffectOnDevice::Unchanged),
        5,
    );
    assert!(ok(multiple_unfinished_transactions(&store), "lecteur J2").is_empty());

    // le succès de l'identifiant ferme tout, et l'emporte sur un échec plus récent
    let store = ok(Store::in_memory(), "magasin");
    write_marker(&store, &start_j2(id, "r1"), 1);
    write_marker(&store, &start_j2(id, "r2"), 2);
    write_marker(&store, &commit_message("deploy", id), 3);
    write_marker(
        &store,
        &device_failure_message(id, &r2, EffectOnDevice::Uncertain),
        4,
    );
    assert!(ok(multiple_unfinished_transactions(&store), "lecteur J2").is_empty());
    assert!(ok(unfinished_transactions(&store, None), "lecteur J1").is_empty());
}

// exigence: NSO-TXN-HORSBANDE-01
#[test]
fn txn_close_unfinished_multiple_devices() {
    let id = IdTransaction::from_value(0x20);
    let r1 = ok(DeviceId::new("r1"), "identifiant");
    let r2 = ok(DeviceId::new("r2"), "identifiant");
    let r3 = ok(DeviceId::new("r3"), "identifiant");
    let store = ok(Store::in_memory(), "magasin");
    write_marker(&store, &start_j2(id, "r1"), 1);
    write_marker(&store, &start_j2(id, "r2"), 2);
    // transaction à un seul équipement : forme de J1 inchangée
    let sole = IdTransaction::from_value(0x21);
    write_marker(&store, &start_message(sole, &r3, &fingerprint_of(3)), 3);

    let h = Timestamp(DEPARTURE_MS + 100);
    let closures = ok(
        close_transactions_unfinished(&store, &r1, "alice", h, "sync-from r1"),
        "clôture de r1",
    );
    assert_eq!(closures.len(), 1);
    let log = ok(store.log(&LogFilter::default()), "journal");
    assert_eq!(
        log[0].message,
        "transaction 0000000000000020 : équipement r1 : clôture (sync-from r1)"
    );
    // r2 reste à résoudre, r1 non
    let remaining_entries = ok(multiple_unfinished_transactions(&store), "lecteur");
    let mut names: Vec<&str> = remaining_entries.iter().map(|t| t.device.as_str()).collect();
    names.sort();
    assert_eq!(names, ["r2", "r3"]);
    // idempotente
    assert!(
        ok(
            close_transactions_unfinished(&store, &r1, "alice", h, "sync-from r1"),
            "second appel"
        )
        .is_empty()
    );
    // r2 : même forme J2 ; r3 (un seul équipement) : forme de J1
    ok(
        close_transactions_unfinished(&store, &r2, "alice", h, "sync-from r2"),
        "clôture de r2",
    );
    ok(
        close_transactions_unfinished(&store, &r3, "alice", h, "sync-from r3"),
        "clôture de r3",
    );
    let log = ok(store.log(&LogFilter::default()), "journal");
    assert_eq!(
        log[1].message,
        "transaction 0000000000000020 : équipement r2 : clôture (sync-from r2)"
    );
    assert_eq!(
        log[0].message,
        "transaction 0000000000000021 : clôture (sync-from r3)"
    );
    assert!(ok(multiple_unfinished_transactions(&store), "lecteur").is_empty());
}
