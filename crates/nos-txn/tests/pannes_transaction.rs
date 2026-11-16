//! Scénarios de panne (WP216T) des transactions tout ou rien sur plusieurs équipements : coupure
//! réseau, silence, refus, arrêt brutal du serveur puis reprise, accès concurrents, refus du magasin
//! au commit final. Chaque test vérifie l'état final de **chaque** équipement (config relue
//! directement dans le simulateur) et du magasin : aucun équipement modifié sans trace, jamais un
//! état non accepté dans le magasin, reprise toujours possible (contrat J2, WP203, §2.6 et §5).
//!
//! Écrits contre les signatures et la documentation du contrat, sans lire d'implémentation.
//!
//! Notes de conception des tests :
//!
//! - Les équipements lisent leurs identifiants dans l'environnement : chaque test relance son propre
//!   binaire (`--exact`) avec des variables posées par `Command::env` (le parent vérifie, l'enfant
//!   porte les assertions).
//! - Les pannes sont posées par les déclencheurs d'étape du simulateur (`received`, `applied`,
//!   `avant_reponse`) ; la première panne `commit` « consomme » le commit confirmé provisoire pour que
//!   la suivante vise la confirmation. Les minuteurs de commit confirmé sont sur l'horloge manuelle du
//!   simulateur (`advance`).
//! - « Arrêt brutal » : le futur d'`apply` est détruit (`abort`) à un point d'attente précis, sans
//!   fin propre ; un nouveau contexte (verrous neufs) sur le **même** magasin reprend.
//! - L'ordre entre équipements est imposé par le connecteur du banc (connexion retenue jusqu'à une
//!   condition), pas par un délai réel ; seuls les tests d'équipement muet attendent un délai de
//!   préparation de 500 ms.

use std::cell::RefCell;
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
use nos_data::diff::diff;
use nos_devices::drifts::verify_drifts;
use nos_devices::inventory::{Device, Inventory, CredentialsSource};
use nos_devices::sync::sync_from;
use nos_store::errors::StorageError;
use nos_store::history_log::{LogFilter, CommitSummary};
use nos_store::engine::{
    DeviceChange, ConfigStored, Timestamp, DeviceId, Store, NewCommit,
    CommitNumber, TransactionWrite,
};
use nos_testkit::sim_behaviors::{Trigger, Effect, OperationStep, Failure, Repetition};
use nos_testkit::sim_netconf::{
    Authentication as AuthSim, ConfigSimulator, ModuleYang, SimulatorHandle, Direction, Simulator,
    ConfirmedCommitVersion,
};
use nos_testkit::sim_store::{Datastore, NS_NETCONF_BASE, NodeXml, LightSchema, TagError};
use nos_txn::errors::{EffectOnDevice, TxnError};
use nos_txn::plan::ModificationTarget;
use nos_txn::tracked::{
    TransactionState, BrandKind, IdTransaction, UnfinishedTransaction, parse_message,
};
use nos_txn::transaction::{
    TransactionContext, DeviceProvider, DeviceBrandKind, Clock, IssueResumption,
    OptionsTransaction, ResumptionReport, TransactionReport, TransactionSettings,
    TransactionResult, Transaction, parse_device_message, resume_transactions,
    multiple_unfinished_transactions,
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
    fn _condition_received(&'static self, name: &str, operation: &'static str) -> Condition {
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
fn ops_per_session(sim: &SimulatorHandle) -> Vec<(u32, String)> {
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

fn in_strings(ops: &[&str]) -> Vec<String> {
    ops.iter().map(|o| (*o).to_owned()).collect()
}

/// Journal complet d'un équipement de type A (contrat §2.3) : 13 messages avec `validate`, 12 sans.
fn _ops_type_a(validate: bool) -> Vec<String> {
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
fn _ops_type_b(validate: bool) -> Vec<String> {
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
    _name: String,
    _parent: Option<u64>,
    fields: BTreeMap<String, String>,
}

/// Un événement vu par la capture ; `scope` : spans qui le contiennent, du plus proche à la racine.
#[derive(Clone, Debug)]
struct SeenEvent {
    level: tracing::Level,
    _target: String,
    fields: BTreeMap<String, String>,
    _scope: Vec<u64>,
}

#[derive(Default)]
struct CaptureState {
    _spans: Mutex<BTreeMap<u64, SeenSpan>>,
    events: Mutex<Vec<SeenEvent>>,
}

impl CaptureState {
    fn events(&self) -> Vec<SeenEvent> {
        self.events
            .lock()
            .map(|e| e.clone())
            .unwrap_or_default()
    }

    fn _spans(&self) -> BTreeMap<u64, SeenSpan> {
        self._spans.lock().map(|s| s.clone()).unwrap_or_default()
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
        if let Ok(mut _spans) = self.0._spans.lock() {
            _spans.insert(
                id.into_u64(),
                SeenSpan {
                    _name: attributes.metadata().name().to_owned(),
                    _parent: parent,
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
                level: *event.metadata().level(),
                _target: event.metadata().target().to_owned(),
                fields,
                _scope: scope,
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
// Aides propres aux scénarios de panne
// ---------------------------------------------------------------------------------------

thread_local! {
    /// Transaction d'écriture gardée ouverte par un test : tant qu'elle l'est, toute écriture du
    /// magasin faite dans ce fil échoue tout de suite (contrat M3, `Store::writing`).
    static BLOQUEUR: RefCell<Option<TransactionWrite<'static>>> = const { RefCell::new(None) };
}

/// Pannes de l'équipement qui ne répond plus à la confirmation (le commit provisoire passe, la
/// confirmation est reçue puis jamais traitée).
fn confirmation_silent() -> Vec<Failure> {
    vec![
        ignore_first_commit(),
        failure_step("commit", OperationStep::Received, Effect::Silent),
    ]
}

/// L'équipement a reçu une confirmation (`commit` avec `persist-id`).
fn condition_confirmation_received(bench: &'static Bench, names: &[&str]) -> Condition {
    let sims: Vec<&'static SimulatorHandle> = names.iter().map(|n| bench.sim(n)).collect();
    Arc::new(move || {
        sims.iter()
            .all(|s| ops_of(s).iter().any(|o| o == "commit-confirmation"))
    })
}

/// Lance la transaction dans une tâche, attend la condition, puis l'abandonne brutalement (sans fin
/// propre : le futur est détruit à son point d'attente, comme un processus qui meurt). Rend
/// l'identifiant de la transaction.
async fn abrupt_stop(
    bench: &'static Bench,
    names: &[&str],
    settings: TransactionSettings,
    condition: Condition,
) -> IdTransaction {
    let requested: Vec<(&str, NodeXml)> = names
        .iter()
        .map(|n| (*n, config_of(&format!("nouvelle-{n}"))))
        .collect();
    let txn = bench.transaction(&requested);
    let id = txn.id();
    let options = bench.options();
    let plan = ok(
        txn.schedule(&bench.ctx_with(settings.clone()), &options),
        "plan",
    );
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async move {
            let task = tokio::task::spawn_local(async move {
                let ctx = bench.ctx_with(settings);
                let _ = txn.apply(&ctx, &plan, &options).await;
            });
            wait(&condition).await;
            assert!(
                condition(),
                "la condition de l'arrêt brutal n'est jamais venue"
            );
            task.abort();
            let _ = task.await;
        })
        .await;
    id
}

/// Deux équipements de type A dont les confirmations restent sans réponse ; le serveur « meurt »
/// quand les deux ont reçu leur confirmation. Rend le banc et l'identifiant de la transaction.
async fn two_devices_interrupted(ids: Credentials) -> (&'static Bench, IdTransaction) {
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1", Kind::A).with_failures(confirmation_silent()),
            Spec::new("r2", Kind::A).with_failures(confirmation_silent()),
        ],
    )
    .await;
    let id = abrupt_stop(
        bench,
        &["r1", "r2"],
        TransactionSettings::default(),
        condition_confirmation_received(bench, &["r1", "r2"]),
    )
    .await;
    (bench, id)
}

/// Les équipements ramenés à leur copie, plus rien à résoudre, aucun commit de config.
fn assert_resumed(bench: &Bench, names: &[&str]) {
    for name in names {
        assert!(
            bench.running(name) == bench.departure(),
            "{name} : revenu à la copie"
        );
        assert!(
            bench.copy(name).tree == bench.departure(),
            "{name} : copie inchangée"
        );
        assert!(
            bench.sim(name).confirmation_pending().is_none(),
            "{name} : plus de commit en attente"
        );
    }
    assert!(bench.unfinished().is_empty(), "plus rien à résoudre");
    assert!(bench.commits_config().is_empty());
}

fn issues(report: &ResumptionReport, id: IdTransaction) -> Vec<(String, IssueResumption)> {
    report
        .transactions
        .iter()
        .find(|t| t.id == id)
        .map(|t| {
            t.devices
                .iter()
                .map(|(e, i)| (e.as_str().to_owned(), *i))
                .collect()
        })
        .unwrap_or_default()
}

/// Équipements clos par la reprise, avec la raison écrite.
fn resumption_closures(bench: &Bench, id: IdTransaction) -> Vec<(String, String)> {
    let mut closures: Vec<(String, String)> = bench
        .ends_of(id)
        .into_iter()
        .filter_map(|m| match m {
            Mark::DeviceClosure {
                device, reason, ..
            } => Some((device, reason)),
            _ => None,
        })
        .collect();
    closures.sort();
    closures
}

// ---------------------------------------------------------------------------------------
// Coupures pendant la transaction
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-6, RFC6241-8.4.4.1-MUST-2, NSO-TXN-ATOMIQUE-13
#[tokio::test]
async fn failure_outage_network_during_commit() {
    let Some(ids) = parent_or_child("failure_outage_network_during_commit") else {
        return;
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1", Kind::A),
            // le commit provisoire de r2 est appliqué, la réponse n'arrive jamais
            Spec::new("r2", Kind::A).with_failures(vec![failure_step(
                "commit",
                OperationStep::Applied,
                Effect::CutConnection,
            )]),
        ],
    )
    .await;
    bench.retain("r2", bench.condition_prepare("r1"));
    let txn = bench.transaction(&[
        ("r1", config_of("nouvelle-r1")),
        ("r2", config_of("nouvelle-r2")),
    ]);
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    let e = failure(txn.apply(&ctx, &plan, &options).await);

    // la transaction échoue en nommant r2 ; tout est revenu, donc pas d'AbandonIncomplet
    let (device, step) = device_failure(&e);
    assert_eq!(device.as_str(), "r2");
    assert_eq!(step, "commit");
    // nouvelle session vers r2 : cancel-commit avec le persist-id, puis relecture
    let by_session = ops_per_session(bench.sim("r2"));
    let session_commit = by_session
        .iter()
        .find(|(_, o)| o == "commit-confirme")
        .map(|(s, _)| *s);
    let session_cancel = by_session
        .iter()
        .find(|(_, o)| o == "cancel-commit:persist-id")
        .map(|(s, _)| *s);
    assert!(
        session_commit.is_some() && session_cancel.is_some(),
        "{by_session:?}"
    );
    assert_ne!(
        session_commit, session_cancel,
        "annulation par une nouvelle session"
    );
    assert_eq!(
        text_of(bench.sim("r2"), "cancel-commit:persist-id", "persist-id"),
        Some(format!("nos-{}", txn.id()))
    );
    assert_all_to_copy(bench, &["r1", "r2"]);
    assert!(bench.sim("r2").confirmation_pending().is_none());
    assert_ends_unchanged(bench, txn.id(), &["r1", "r2"]);
    assert!(bench.locks.state().is_empty());
}

// exigence: BRIEF-TEST-6, NSO-TXN-ATOMIQUE-13, RFC6241-8.4.4.1-MUST-2
#[tokio::test]
async fn failure_outage_during_commit_reconnection_impossible() {
    let Some(ids) = parent_or_child("failure_outage_during_commit_reconnection_impossible") else {
        return;
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1", Kind::A),
            Spec::new("r2", Kind::A).with_failures(vec![failure_step(
                "commit",
                OperationStep::Applied,
                Effect::CutConnection,
            )]),
        ],
    )
    .await;
    bench.retain("r2", bench.condition_prepare("r1"));
    // une seule connexion vers r2 : la reconnexion de l'abandon est refusée
    bench.limit_connections("r2", 1);
    let txn = bench.transaction(&[
        ("r1", config_of("nouvelle-r1")),
        ("r2", config_of("nouvelle-r2")),
    ]);
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    let e = failure(txn.apply(&ctx, &plan, &options).await);
    match &e {
        TxnError::IncompleteAbandon {
            transaction,
            devices,
            cause,
        } => {
            assert_eq!(*transaction, txn.id());
            assert_eq!(names_of(devices), ["r2"]);
            assert!(
                matches!(**cause, TxnError::DeviceFailure { .. }),
                "cause : {cause:?}"
            );
        }
        other => panic!("AbandonIncomplet attendue, obtenu {other:?}"),
    }
    assert_eq!(e.effect_on_device(), EffectOnDevice::Uncertain);
    // r2 reste « à résoudre », r1 est revenu, rien dans le magasin de config
    assert_eq!(bench.unfinished_names(), ["r2"]);
    assert!(bench.running("r1") == bench.departure());
    assert!(bench.commits_config().is_empty());
    assert!(bench.locks.state().is_empty());
    // la reprise (r2 de nouveau joignable) le ramène à sa copie
    bench.render_reachable("r2");
    let report = ok(
        resume_transactions(&bench.ctx_new(), "alice", false).await,
        "reprise",
    );
    assert_eq!(
        issues(&report, txn.id()),
        [("r2".to_owned(), IssueResumption::WasCancelled)]
    );
    assert_resumed(bench, &["r1", "r2"]);
}

// exigence: BRIEF-TEST-6, NSO-TXN-ATOMIQUE-06
#[tokio::test]
async fn failure_outage_during_confirmation_not_applied() {
    let Some(ids) = parent_or_child("failure_outage_during_confirmation_not_applied") else {
        return;
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1", Kind::A),
            // la confirmation de r2 est coupée à la réception (non appliquée)
            Spec::new("r2", Kind::A).with_failures(vec![
                ignore_first_commit(),
                failure_step("commit", OperationStep::Received, Effect::CutConnection),
            ]),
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
    let e = failure(txn.apply(&ctx, &plan, &options).await);
    // jamais un succès annoncé ; l'erreur nomme r2
    assert_eq!(device_failure(&e).0.as_str(), "r2");
    // r2 : reconnexion et cancel-commit avec le persist-id
    assert!(
        ops_of(bench.sim("r2"))
            .iter()
            .any(|o| o == "cancel-commit:persist-id"),
        "r2 : cancel-commit après la reconnexion"
    );
    // r1 (confirmé ou non au moment de la panne) est ramené à sa copie
    assert_all_to_copy(bench, &["r1", "r2"]);
    assert!(bench.sim("r1").confirmation_pending().is_none());
    assert!(bench.sim("r2").confirmation_pending().is_none());
    assert_ends_unchanged(bench, txn.id(), &["r1", "r2"]);
}

// exigence: BRIEF-TEST-6, NSO-TXN-ATOMIQUE-13
#[tokio::test]
async fn failure_outage_during_confirmation_applied() {
    let Some(ids) = parent_or_child("failure_outage_during_confirmation_applied") else {
        return;
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1", Kind::A),
            // la confirmation de r2 est appliquée, la réponse est perdue
            Spec::new("r2", Kind::A).with_failures(vec![
                // le commit provisoire consomme ce déclencheur « Applique » : la panne suivante
                // frappe bien la confirmation (chaque déclencheur ne regarde que son étape)
                failure_step(
                    "commit",
                    OperationStep::Applied,
                    Effect::Timeout(Duration::ZERO),
                ),
                failure_step("commit", OperationStep::Applied, Effect::CutConnection),
            ]),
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
    // la relecture après reconnexion montre la config cible : la transaction réussit
    let report = succeeded(txn.apply(&ctx, &plan, &options).await);
    let version = version_of(&report);
    assert_eq!(bench.commits_config().len(), 1);
    assert_eq!(bench.commits_config()[0].number_value, version);
    for name in ["r1", "r2"] {
        let desired = bench.tree(&config_of(&format!("nouvelle-{name}")));
        assert!(bench.running(name) == desired, "{name} : config voulue");
        assert!(bench.copy(name).tree == desired, "{name} : copie");
    }
    // r2 a été relu par une nouvelle session, sans nouvelle édition
    let by_session = ops_per_session(bench.sim("r2"));
    let first_one = by_session.first().map(|(s, _)| *s).unwrap_or_default();
    let reread_entry = by_session
        .iter()
        .any(|(s, o)| *s != first_one && o == "get-config:running");
    assert!(reread_entry, "relecture après reconnexion : {by_session:?}");
    assert_eq!(
        by_session
            .iter()
            .filter(|(_, o)| o == "edit-config:candidate")
            .count(),
        1,
        "aucune édition de plus"
    );
    assert!(bench.unfinished().is_empty());
    assert!(bench.locks.state().is_empty());
}

// exigence: BRIEF-TEST-6, NSO-TXN-ATOMIQUE-22
#[tokio::test]
async fn failure_device_silent_after_lock() {
    let Some(ids) = parent_or_child("failure_device_silent_after_lock") else {
        return;
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1", Kind::A),
            Spec::new("r2", Kind::A),
            Spec::new("r3", Kind::A).with_failures(vec![failure_step(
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
        ("r3", config_of("nouvelle-r3")),
    ]);
    let ctx = bench.ctx_with(settings);
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    let e = failure(txn.apply(&ctx, &plan, &options).await);
    // l'erreur vient après le délai et nomme r3 et le délai
    assert_eq!(device_failure(&e).0.as_str(), "r3");
    match &e {
        TxnError::DeviceFailure { source, .. } => match source.cause() {
            ConnectionError::TimeoutExceeded { duration, .. } => {
                assert_eq!(*duration, Duration::from_millis(500));
            }
            other => panic!("délai dépassé attendu, obtenu {other:?}"),
        },
        other => panic!("EchecEquipement attendue, obtenu {other:?}"),
    }
    for name in ["r1", "r2"] {
        let ops = ops_of(bench.sim(name));
        if !ops.is_empty() {
            verify_undone(name, &ops);
        }
    }
    assert_all_to_copy(bench, &["r1", "r2", "r3"]);
    assert!(bench.unfinished().is_empty());
    // r3 : sa session a été fermée, son verrou est rendu
    assert!(bench.other_locked_client("r3").await);
}

// exigence: BRIEF-TEST-6, NSO-TXN-ATOMIQUE-22
#[tokio::test]
async fn failure_two_devices_cut() {
    let Some(ids) = parent_or_child("failure_two_devices_cut") else {
        return;
    };
    let outage = || {
        vec![failure_step(
            "commit",
            OperationStep::Applied,
            Effect::CutConnection,
        )]
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1", Kind::A).with_failures(outage()),
            Spec::new("r2", Kind::A).with_failures(outage()),
            Spec::new("r3", Kind::A),
        ],
    )
    .await;
    // r1 et r2 ne se reconnectent pas : leur état est incertain
    bench.limit_connections("r1", 1);
    bench.limit_connections("r2", 1);
    let txn = bench.transaction(&[
        ("r1", config_of("nouvelle-r1")),
        ("r2", config_of("nouvelle-r2")),
        ("r3", config_of("nouvelle-r3")),
    ]);
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    let e = failure(txn.apply(&ctx, &plan, &options).await);
    match &e {
        TxnError::IncompleteAbandon {
            transaction,
            devices,
            cause,
        } => {
            assert_eq!(*transaction, txn.id());
            let mut list = names_of(devices);
            list.sort();
            assert_eq!(list, ["r1", "r2"], "l'erreur nomme les deux");
            assert!(
                matches!(**cause, TxnError::DeviceFailure { .. }),
                "cause : {cause:?}"
            );
        }
        other => panic!("AbandonIncomplet attendue, obtenu {other:?}"),
    }
    // r3 est défait ; rien dans le magasin de config ; r1 et r2 restent à résoudre
    assert!(bench.running("r3") == bench.departure());
    assert!(bench.commits_config().is_empty());
    assert_eq!(bench.unfinished_names(), ["r1", "r2"]);
    assert!(bench.unfinished().iter().all(|t| matches!(
        t.state,
        TransactionState::UncertainFailure | TransactionState::ModifiedFailure
    )));
    assert!(bench.locks.state().is_empty());
    // la reprise est toujours possible une fois les équipements joignables
    bench.render_reachable("r1");
    bench.render_reachable("r2");
    let report = ok(
        resume_transactions(&bench.ctx_new(), "alice", false).await,
        "reprise",
    );
    assert_eq!(
        issues(&report, txn.id()),
        [
            ("r1".to_owned(), IssueResumption::WasCancelled),
            ("r2".to_owned(), IssueResumption::WasCancelled)
        ]
    );
    assert_resumed(bench, &["r1", "r2", "r3"]);
}

// exigence: RFC6241-8.3.4.1-MUST-1, NSO-TXN-ATOMIQUE-21
#[tokio::test]
async fn failure_commit_refused_after_validate_ok() {
    let Some(ids) = parent_or_child("failure_commit_refused_after_validate_ok") else {
        return;
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1", Kind::A),
            Spec::new("r2", Kind::A)
                .with_failures(vec![failure_error_rpc("commit", TagError::OperationFailed)]),
        ],
    )
    .await;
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
    assert_eq!(step, "commit");
    assert_eq!(e.rpc_label(), Some("operation-failed"));
    assert_eq!(e.effect_on_device(), EffectOnDevice::Unchanged);
    // r2 a validé puis refusé le commit : running n'a pas bougé, candidate est abandonnée
    let ops2 = ops_of(bench.sim("r2"));
    let validate = ops2.iter().position(|o| o == "validate:candidate");
    let commit = ops2.iter().position(|o| o == "commit-confirme");
    assert!(
        validate.is_some() && commit.is_some() && validate < commit,
        "{ops2:?}"
    );
    assert!(
        ops2[commit.unwrap_or_default()..]
            .iter()
            .any(|o| o == "discard-changes")
    );
    verify_undone("r1", &ops_of(bench.sim("r1")));
    assert_all_to_copy(bench, &["r1", "r2"]);
    assert_ends_unchanged(bench, txn.id(), &["r1", "r2"]);
}

// ---------------------------------------------------------------------------------------
// Arrêt brutal et reprise
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-6, RFC6241-8.4.1-MUST-1
#[tokio::test]
async fn failure_abrupt_stop_before_confirmation_then_resumption() {
    let Some(ids) = parent_or_child("failure_abrupt_stop_before_confirmation_then_resumption") else {
        return;
    };
    let (bench, id) = two_devices_interrupted(ids).await;
    // juste après l'arrêt : les deux équipements ont commité provisoirement, rien n'est confirmé
    assert!(bench.locks.state().is_empty(), "verrous fins rendus");
    assert_eq!(bench.unfinished_names(), ["r1", "r2"]);
    assert!(bench.commits_config().is_empty());
    for name in ["r1", "r2"] {
        assert!(bench.sim(name).confirmation_pending().is_some());
        assert!(bench.running(name) == bench.tree(&config_of(&format!("nouvelle-{name}"))));
    }
    // un nouveau contexte sur le même magasin : la reprise ramène tout à la copie
    let report = ok(
        resume_transactions(&bench.ctx_new(), "alice", false).await,
        "reprise",
    );
    assert_eq!(report.transactions.len(), 1);
    assert_eq!(
        issues(&report, id),
        [
            ("r1".to_owned(), IssueResumption::WasCancelled),
            ("r2".to_owned(), IssueResumption::WasCancelled)
        ]
    );
    let t = &report.transactions[0];
    assert_eq!(t.reason, "reprise : retour à la copie");
    assert_eq!(t.closures.len(), 2);
    assert!(report.waiting.is_empty() && report.manual_changes.is_empty());
    assert_eq!(
        resumption_closures(bench, id),
        [
            ("r1".to_owned(), "reprise : retour à la copie".to_owned()),
            ("r2".to_owned(), "reprise : retour à la copie".to_owned())
        ]
    );
    assert_resumed(bench, &["r1", "r2"]);
    // la copie et les équipements sont d'accord
    for name in ["r1", "r2"] {
        let eq = present(
            ok(
                Inventory::on(&bench.store).obtain(&bench.id(name)),
                "obtenir",
            ),
            "équipement",
        );
        let drifts = ok(
            verify_drifts(&bench.connector, &eq, None, &bench.schema, &bench.store).await,
            "vérification des écarts",
        );
        assert!(drifts.in_phase(), "{name} : en phase");
    }
}

// exigence: BRIEF-TEST-6, NSO-TXN-ATOMIQUE-09
#[tokio::test]
async fn failure_abrupt_stop_before_final_commit_then_resumption() {
    let Some(ids) = parent_or_child("failure_abrupt_stop_before_final_commit_then_resumption") else {
        return;
    };
    // les confirmations sont appliquées, mais leurs réponses n'arrivent jamais : le serveur meurt
    // avant d'avoir pu écrire le commit final
    let late = || {
        vec![
            // le commit provisoire consomme ce déclencheur « AvantReponse » : la panne suivante
            // frappe bien la confirmation
            failure_step(
                "commit",
                OperationStep::BeforeResponse,
                Effect::Timeout(Duration::ZERO),
            ),
            failure_step("commit", OperationStep::BeforeResponse, Effect::Silent),
        ]
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1", Kind::A).with_failures(late()),
            Spec::new("r2", Kind::A).with_failures(late()),
        ],
    )
    .await;
    let received_items = condition_confirmation_received(bench, &["r1", "r2"]);
    let applied_all: Condition = {
        let (s1, s2) = (bench.sim("r1"), bench.sim("r2"));
        Arc::new(move || {
            received_items()
                && s1.confirmation_pending().is_none()
                && s2.confirmation_pending().is_none()
        })
    };
    let id = abrupt_stop(
        bench,
        &["r1", "r2"],
        TransactionSettings::default(),
        applied_all,
    )
    .await;
    // les deux équipements ont la config voulue, la copie ne l'a pas : pas de succès inventé
    assert!(bench.commits_config().is_empty());
    for name in ["r1", "r2"] {
        assert!(bench.running(name) == bench.tree(&config_of(&format!("nouvelle-{name}"))));
        assert!(bench.copy(name).tree == bench.departure());
    }
    assert_eq!(bench.unfinished_names(), ["r1", "r2"]);
    // règle « revenir à la copie » : restaurer_copie, jamais finir la transaction
    let report = ok(
        resume_transactions(&bench.ctx_new(), "alice", false).await,
        "reprise",
    );
    assert_eq!(
        issues(&report, id),
        [
            ("r1".to_owned(), IssueResumption::Restored),
            ("r2".to_owned(), IssueResumption::Restored)
        ]
    );
    assert_eq!(resumption_closures(bench, id).len(), 2);
    assert_resumed(bench, &["r1", "r2"]);
}

// exigence: BRIEF-TEST-6, NSO-TXN-ATOMIQUE-13
#[tokio::test]
async fn failure_future_abandoned_guard_drop() {
    let Some(ids) = parent_or_child("failure_future_abandoned_guard_drop") else {
        return;
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1", Kind::A),
            // le commit provisoire de r2 reste sans réponse : le futur est abandonné à cet instant
            Spec::new("r2", Kind::A).with_failures(vec![failure_step(
                "commit",
                OperationStep::Received,
                Effect::Silent,
            )]),
        ],
    )
    .await;
    let (capture, guard) = install_capture();
    let received: Condition = {
        let (s1, s2) = (bench.sim("r1"), bench.sim("r2"));
        Arc::new(move || {
            ops_of(s1).iter().any(|o| o == "commit-confirme")
                && ops_of(s2).iter().any(|o| o == "commit-confirme")
        })
    };
    let id = abrupt_stop(bench, &["r1", "r2"], TransactionSettings::default(), received).await;
    drop(guard);
    // verrous fins rendus, événement ERROR d'effet incertain, marqueurs encore ouverts, rien en config
    assert!(
        bench.locks.state().is_empty(),
        "verrous fins rendus au drop"
    );
    let errors: Vec<SeenEvent> = capture
        .events()
        .into_iter()
        .filter(|e| {
            e.level == tracing::Level::ERROR
                && e.fields
                    .get("effet")
                    .is_some_and(|v| v.contains("incertain"))
        })
        .collect();
    assert!(!errors.is_empty(), "événement ERROR avec effet=incertain");
    assert_eq!(bench.unfinished_names(), ["r1", "r2"]);
    assert!(bench.commits_config().is_empty());
    // la reprise est toujours possible
    let report = ok(
        resume_transactions(&bench.ctx_new(), "alice", false).await,
        "reprise",
    );
    let issues = issues(&report, id);
    assert_eq!(
        issues,
        [
            ("r1".to_owned(), IssueResumption::WasCancelled),
            ("r2".to_owned(), IssueResumption::AlreadyCopied)
        ]
    );
    assert_resumed(bench, &["r1", "r2"]);
}

// exigence: BRIEF-TEST-6, NSO-TXN-HORSBANDE-01
#[tokio::test]
async fn failure_resumption_device_unreachable_remains_to_resolve() {
    let Some(ids) = parent_or_child("failure_resumption_device_unreachable_remains_to_resolve")
    else {
        return;
    };
    let (bench, id) = two_devices_interrupted(ids).await;
    // à la reprise, r2 est éteint
    bench.limit_connections("r2", 0);
    let report = ok(
        resume_transactions(&bench.ctx_new(), "alice", false).await,
        "la reprise ne rend pas d'erreur pour un équipement injoignable",
    );
    assert_eq!(
        issues(&report, id),
        [
            ("r1".to_owned(), IssueResumption::WasCancelled),
            ("r2".to_owned(), IssueResumption::ToResolve)
        ]
    );
    // r1 est restauré et clos ; r2 reste « à résoudre », sans rien écrire pour lui
    assert_eq!(
        resumption_closures(bench, id),
        [("r1".to_owned(), "reprise : retour à la copie".to_owned())]
    );
    assert_eq!(bench.unfinished_names(), ["r2"]);
    assert!(bench.running("r1") == bench.departure());
    // un nouvel appliquer sur r2 est refusé
    let txn = bench.transaction(&[("r2", config_of("autre"))]);
    let plan = ok(txn.schedule(&bench.ctx(), &bench.options()), "plan");
    let e = failure(txn.apply(&bench.ctx(), &plan, &bench.options()).await);
    match &e {
        TxnError::UnfinishedTransaction {
            device,
            transaction,
            ..
        } => {
            assert_eq!(device.as_str(), "r2");
            assert_eq!(*transaction, id);
        }
        other => panic!("TransactionInachevee attendue, obtenu {other:?}"),
    }
    // r2 de nouveau joignable : la reprise le résout
    bench.render_reachable("r2");
    let report = ok(
        resume_transactions(&bench.ctx_new(), "alice", false).await,
        "seconde reprise",
    );
    assert_eq!(
        issues(&report, id),
        [("r2".to_owned(), IssueResumption::WasCancelled)]
    );
    assert_resumed(bench, &["r1", "r2"]);
}

// exigence: BRIEF-TEST-6
#[tokio::test]
async fn failure_resumption_idempotent() {
    let Some(ids) = parent_or_child("failure_resumption_idempotent") else {
        return;
    };
    // zéro transaction ouverte : aucun message, aucune connexion, aucun commit
    let empty = Bench::create(ids.clone(), specs_a(2)).await;
    let prior = empty.last_commit();
    let report = ok(
        resume_transactions(&empty.ctx_new(), "alice", false).await,
        "reprise à vide",
    );
    assert!(report.transactions.is_empty() && report.waiting.is_empty());
    assert!(empty.no_message());
    assert_eq!(empty.openings(), 0);
    assert_eq!(empty.last_commit(), prior);

    // après une vraie reprise, la seconde ne fait rien
    let (bench, id) = two_devices_interrupted(ids).await;
    let first_one = ok(
        resume_transactions(&bench.ctx_new(), "alice", false).await,
        "première reprise",
    );
    assert_eq!(first_one.transactions.len(), 1);
    assert_eq!(first_one.transactions[0].id, id);
    for name in ["r1", "r2"] {
        bench.sim(name).clear_log();
    }
    let prior = bench.last_commit();
    let openings = bench.openings();
    let second = ok(
        resume_transactions(&bench.ctx_new(), "alice", false).await,
        "seconde reprise",
    );
    assert!(second.transactions.is_empty() && second.waiting.is_empty());
    assert!(bench.no_message());
    assert_eq!(bench.openings(), openings);
    assert_eq!(bench.last_commit(), prior);
    assert_resumed(bench, &["r1", "r2"]);
}

// exigence: BRIEF-TEST-6, NSO-TXN-HORSBANDE-03, NSO-TXN-ATOMIQUE-09
#[tokio::test]
async fn failure_manual_change_refused_then_overwrite() {
    let Some(ids) = parent_or_child("failure_manual_change_refused_then_overwrite") else {
        return;
    };
    let (bench, id) = two_devices_interrupted(ids).await;
    // r1 revient seul (minuteur du commit confirmé), puis quelqu'un le modifie à la main
    bench.sim("r1").advance(Duration::from_secs(3600));
    for ds in [Datastore::Running, Datastore::Candidate] {
        bench.sim("r1").replace_config(ds, config_of("manuelle"));
    }
    let report = ok(
        resume_transactions(&bench.ctx_new(), "alice", false).await,
        "reprise",
    );
    // la reprise refuse d'écraser le changement manuel : r1 reste à résoudre, la différence est donnée
    assert_eq!(
        issues(&report, id),
        [
            ("r1".to_owned(), IssueResumption::ToResolve),
            ("r2".to_owned(), IssueResumption::WasCancelled)
        ]
    );
    assert_eq!(report.manual_changes.len(), 1);
    let (transaction, device, difference) = &report.manual_changes[0];
    assert_eq!(*transaction, id);
    assert_eq!(device.as_str(), "r1");
    assert!(!difference.changes().is_empty());
    assert!(
        bench.running("r1") == bench.tree(&config_of("manuelle")),
        "rien écrasé"
    );
    assert_eq!(bench.unfinished_names(), ["r1"]);
    assert!(bench.commits_config().is_empty());
    // avec l'option explicite, retour à la copie
    let report = ok(
        resume_transactions(&bench.ctx_new(), "alice", true).await,
        "reprise avec --ecraser",
    );
    assert_eq!(
        issues(&report, id),
        [("r1".to_owned(), IssueResumption::Restored)]
    );
    assert!(report.manual_changes.is_empty());
    assert_resumed(bench, &["r1", "r2"]);
}

// ---------------------------------------------------------------------------------------
// Magasin refusé au commit final
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-6, NSO-TXN-ATOMIQUE-21
#[tokio::test]
async fn failure_disk_full_not_testable() {
    // exigence-na: BRIEF-TEST-6 disque plein, pas de point d'injection dans M3 (reporté)
    let Some(ids) = parent_or_child("failure_disk_full_not_testable") else {
        return;
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1", Kind::A),
            // la confirmation de r2 traîne : le temps d'écrire ailleurs dans la copie de r1
            Spec::new("r2", Kind::A).with_failures(vec![
                ignore_first_commit(),
                failure_step(
                    "commit",
                    OperationStep::Received,
                    Effect::Timeout(Duration::from_millis(400)),
                ),
            ]),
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
    let write_elsewhere = async {
        let condition: Condition =
            Arc::new(move || ops_of(sim2).iter().any(|o| o == "commit-confirmation"));
        wait(&condition).await;
        let copy = bench.copy("r1");
        let concurrent = bench.tree(&config_of("concurrent"));
        let difference = ok(diff(&copy.tree, &concurrent), "différence");
        ok(
            bench.store.validate_commit(NewCommit {
                author: "bob".to_owned(),
                message: "concurrent".to_owned(),
                timestamp: Timestamp(DEPARTURE_MS + 700_000),
                changes: vec![DeviceChange::Config {
                    device: bench.id("r1"),
                    base: Some(copy.version),
                    difference,
                }],
            }),
            "écriture concurrente",
        );
    };
    let (outcome, ()) = tokio::join!(txn.apply(&ctx, &plan, &options), write_elsewhere);
    let e = failure(outcome);
    // le magasin refuse (base obsolète) : refus certain, donc restauration puis Stockage ; jamais un succès
    assert!(
        matches!(&e, TxnError::Storage(StorageError::BaseObsolete { .. })),
        "Stockage(BaseObsolete) attendue, obtenu {e:?}"
    );
    // les équipements sont ramenés à leur copie
    assert!(bench.running("r2") == bench.departure());
    assert!(bench.copy("r2").tree == bench.departure());
    assert!(
        bench.running("r1") == bench.copy("r1").tree,
        "r1 est ramené à sa copie"
    );
    // seule l'écriture concurrente est dans le magasin de config
    let commits = bench.commits_config();
    assert_eq!(commits.len(), 1);
    assert_eq!(commits[0].author, "bob");
    assert_ends_unchanged(bench, txn.id(), &["r1", "r2"]);
    assert!(bench.sim("r1").confirmation_pending().is_none());
    assert!(bench.locks.state().is_empty());
}

// exigence: BRIEF-TEST-6, NSO-TXN-ATOMIQUE-09
#[tokio::test]
async fn failure_copy_not_recorded_then_resumption() {
    let Some(ids) = parent_or_child("failure_copy_not_recorded_then_resumption") else {
        return;
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1", Kind::A),
            Spec::new("r2", Kind::A).with_failures(vec![
                ignore_first_commit(),
                failure_step(
                    "commit",
                    OperationStep::Received,
                    Effect::Timeout(Duration::from_millis(400)),
                ),
            ]),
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
    // pendant que la confirmation de r2 traîne, le magasin devient indisponible pour ce fil
    let block_the_store = async {
        let condition: Condition =
            Arc::new(move || ops_of(sim2).iter().any(|o| o == "commit-confirmation"));
        wait(&condition).await;
        BLOQUEUR.with(|b| *b.borrow_mut() = bench.store.writing().ok());
    };
    let (outcome, ()) = tokio::join!(txn.apply(&ctx, &plan, &options), block_the_store);
    BLOQUEUR.with(|b| drop(b.borrow_mut().take()));
    let e = failure(outcome);
    // la copie a peut-être été écrite : erreur du moteur, équipements laissés tels quels, jamais un succès
    assert!(matches!(e, TxnError::UnrecordedCopy { .. }), "{e:?}");
    assert!(!e.copy_certainly_unchanged());
    for name in ["r1", "r2"] {
        assert!(
            bench.running(name) == bench.tree(&config_of(&format!("nouvelle-{name}"))),
            "{name} : laissé tel quel"
        );
        assert!(
            bench.copy(name).tree == bench.departure(),
            "{name} : copie inchangée"
        );
    }
    assert!(bench.commits_config().is_empty());
    assert_eq!(
        bench.unfinished_names(),
        ["r1", "r2"],
        "les deux restent à résoudre"
    );
    // remède : la reprise revient à la copie (la relecture est la cible : pas un changement manuel)
    let report = ok(
        resume_transactions(&bench.ctx_new(), "alice", false).await,
        "reprise",
    );
    assert_eq!(
        issues(&report, txn.id()),
        [
            ("r1".to_owned(), IssueResumption::Restored),
            ("r2".to_owned(), IssueResumption::Restored)
        ]
    );
    assert!(report.manual_changes.is_empty());
    assert_resumed(bench, &["r1", "r2"]);
}

// ---------------------------------------------------------------------------------------
// Accès concurrents
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-6, NSO-TXN-CONCURRENCE-02
#[tokio::test]
async fn failure_concurrent_access_twenty_transactions_five_devices() {
    let Some(ids) = parent_or_child("failure_concurrent_access_twenty_transactions_five_devices")
    else {
        return;
    };
    let bench = Bench::create(ids, specs_a(5)).await;
    let names: Vec<String> = (1..=5).map(|i| format!("r{i}")).collect();
    // 20 ensembles de 1 à 3 équipements, qui se chevauchent
    let sets: Vec<Vec<usize>> = (0..20)
        .map(|k| {
            let size = 1 + k % 3;
            let start = (k * 2) % 5;
            let mut e: Vec<usize> = (0..size).map(|i| (start + i) % 5).collect();
            e.sort();
            e.dedup();
            e
        })
        .collect();
    let results = launch_concurrent(bench, &names, &sets).await;
    assert_eq!(results.len(), 20);
    let succeeded_items = results.iter().filter(|(_, r)| r.is_ok()).count();
    assert!(succeeded_items >= 1, "au moins une transaction passe");
    let verdict = verify_concurrent(bench, &names, &sets, &results);
    assert!(verdict.is_ok(), "{verdict:?}");
}
