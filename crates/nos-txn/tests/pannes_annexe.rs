//! Pannes (WP325T) : annexes de transaction (`nos-txn`). Coupure réseau, équipement muet, arrêt brutal,
//! futur abandonné : le commit final n'a pas eu lieu, donc **aucune** annexe n'est écrite, ni dans un
//! commit de configuration ni dans un marqueur de suivi, et la config reste celle de la copie.
//! Deux transactions concurrentes sur la même clé d'annexe : la valeur finale est entière.
//!
//! Montage : celui de WP216T, réduit aux équipements de type A. Les déclencheurs de panne du
//! simulateur ne regardent que leur propre étape et se consomment au premier passage : pour viser la
//! confirmation (2e `commit`), un premier déclencheur consomme le commit provisoire.

use nos_txn::transaction::{
    IssueResumption, TransactionSettings, resume_transactions, multiple_unfinished_transactions,
};

use std::collections::BTreeMap;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nos_connect::errors::ConnectionError;
use nos_connect::netconf_client::{
    Capabilities, ClientNetconf, Connector, NetconfConnector, ExchangeObserver,
};
use nos_connect::netconf_transport::SshTarget;
use nos_connect::profile::{DeviceProfile, EffectiveSettings};
use nos_data::tree::DataTree;
use nos_data::codec_xml::{DecodingOptions, decoder_xml};
use nos_devices::inventory::{Device, Inventory, CredentialsSource};
use nos_devices::sync::sync_from;
use nos_store::history_log::{LogFilter, CommitSummary};
use nos_store::engine::{ConfigStored, Timestamp, DeviceId, Store, CommitNumber};
use nos_testkit::sim_behaviors::{Trigger, Effect, OperationStep, Failure, Repetition};
use nos_testkit::sim_netconf::{
    Authentication as AuthSim, ConfigSimulator, ModuleYang, SimulatorHandle, Direction, Simulator,
};
use nos_testkit::sim_store::{Datastore, NS_NETCONF_BASE, NodeXml, LightSchema};
use nos_txn::errors::TxnError;
use nos_txn::plan::ModificationTarget;
use nos_txn::tracked::IdTransaction;
use nos_txn::transaction::{
    TransactionContext, DeviceProvider, Clock, OptionsTransaction, TransactionReport,
    TransactionResult, Transaction,
};
use nos_txn::locks::LockManager;
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};

const NS: &str = "urn:nos:wp325t";
const MODULE_NAME: &str = "nos-wp325t";
const VAR_USER: &str = "NOS_WP325T_UTILISATEUR";
const VAR_PASSWORD: &str = "NOS_WP325T_MOT_DE_PASSE";
const VAR_CHILD: &str = "NOS_WP325T_ENFANT";
const LIGHT_SCHEMA: &str =
    "lists:\n  - path: /{urn:nos:wp325t}conf/{urn:nos:wp325t}interface\n    keys: [nom]\n";
const DEPARTURE_MS: u64 = 1_700_000_000_000;
const MODULE_YANG: &str = r#"module nos-wp325t {
  yang-version 1.1;
  namespace "urn:nos:wp325t";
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

/// Config voulue : la description d'`eth0` change.
fn config_of(description: &str) -> NodeXml {
    data(vec![conf(
        "routeur",
        &[("eth0", description, 1500), ("eth1", "fibre", 1500)],
    )])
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
    profile: DeviceProfile,
}

impl DeviceProvider for BenchProvider {
    fn schema(&self, _device: &Device) -> Result<Arc<YangContext>, TxnError> {
        Ok(Arc::clone(&self.schema))
    }

    fn settings(&self, device: &Device) -> Result<EffectiveSettings, TxnError> {
        match Capabilities::from_uris(&device.capabilities) {
            Ok(c) => self.profile.effective_settings(&c).map_err(|_| {
                TxnError::DeviceNotSynchronized {
                    device: device.id.clone(),
                }
            }),
            Err(_) => Err(TxnError::DeviceNotSynchronized {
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

/// Connecteur du banc : une session réelle (simulateur) par équipement, plus des commandes de test :
/// compter les connexions, retenir une connexion jusqu'à une condition.
struct BenchConnector {
    by_port: BTreeMap<u16, NetconfConnector>,
    openings: AtomicUsize,
    retained_items: Mutex<BTreeMap<u16, Condition>>,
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
// Banc : simulateurs, magasin, inventaire (équipements de type A : `candidate`, commit confirmé 1.1,
// `validate`)
// ---------------------------------------------------------------------------------------

const PROFILE: &str = "p-candidate-valide";

fn profile_yaml() -> String {
    format!(
        "name: {PROFILE}\nbrand: test\nmodel: simulateur\nfamily: test\nsupport_level: simulateur\n\
         recognition:\n  - \"urn:ietf:params:netconf:base:1.0\"\n\
         modules:\n  source: get-schema\n  departure: [\"{MODULE_NAME}\"]\n\
         target_datastore: candidate\nacquire_lock: true\nvalidate_before_commit: true\n\
         read_filters:\n  - '<conf xmlns=\"{NS}\"/>'\n\
         timeouts:\n  connection_s: 10\n  response_s: 30\n"
    )
}

/// Un équipement simulé à créer.
struct Spec {
    name: String,
    outages: Vec<Failure>,
}

impl Spec {
    fn new(name: &str) -> Spec {
        Spec {
            name: name.to_owned(),
            outages: Vec::new(),
        }
    }

    fn with_failures(mut self, outages: Vec<Failure>) -> Spec {
        self.outages = outages;
        self
    }
}

/// `r1`, `r2`... sans panne.
fn specs(n: usize) -> Vec<Spec> {
    (1..=n).map(|i| Spec::new(&format!("r{i}"))).collect()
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
    cfg.behaviors.outages = spec.outages.clone();
    ok(Simulator::start(cfg).await, "démarrage du simulateur")
}

/// Une panne à une étape précise, une seule fois. Le déclencheur ne regarde que **son** étape et se
/// consomme au premier passage.
fn failing_step(operation: &str, step: OperationStep, effect: Effect) -> Failure {
    Failure {
        trigger: Trigger::Step {
            operation: operation.to_owned(),
            step,
        },
        effect,
        repetition: Repetition::Once,
    }
}

/// Le magasin vu du test : dernier numéro de commit et commits écrits depuis le début du banc.
struct Bench {
    sims: BTreeMap<String, SimulatorHandle>,
    store: Store,
    schema: Arc<YangContext>,
    connector: BenchConnector,
    provider: BenchProvider,
    locks: LockManager,
    clock: TestClock,
    base: CommitNumber,
}

impl Bench {
    /// Démarre les simulateurs, déclare les équipements et les synchronise.
    async fn create(ids: Credentials, specs: Vec<Spec>) -> &'static Bench {
        let store = ok(Store::in_memory(), "magasin");
        let schema = schema();
        let profile = ok(DeviceProfile::from_yaml(&profile_yaml()), "profil");
        let profile_names = vec![PROFILE.to_owned()];
        let mut sims = BTreeMap::new();
        let mut by_port = BTreeMap::new();
        for spec in &specs {
            let sim = start_sim(&ids, spec).await;
            let port = sim.address().port();
            by_port.insert(port, NetconfConnector::per_profile(profile.clone()));
            let eq = ok(
                Device::new(
                    &spec.name,
                    "127.0.0.1",
                    PROFILE,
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
            sims.insert(spec.name.clone(), sim);
        }
        let connector = BenchConnector {
            by_port,
            openings: AtomicUsize::new(0),
            retained_items: Mutex::new(BTreeMap::new()),
        };
        for (i, spec) in specs.iter().enumerate() {
            let id = ok(DeviceId::new(&spec.name), "identifiant");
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
            connector,
            provider: BenchProvider { schema, profile },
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

    fn tree(&self, root: &NodeXml) -> DataTree {
        tree_of(&self.schema, root)
    }

    /// Transaction qui change une description par équipement (config voulue complète), avec des
    /// annexes (`Some` : écrite, `None` : retirée).
    fn transaction(
        &self,
        requested: &[(&str, NodeXml)],
        annexes: &[(&str, Option<&[u8]>)],
    ) -> Transaction {
        let mut t = Transaction::new_value();
        for (name, desired) in requested {
            ok(
                t.modify(self.id(name), ModificationTarget::Wanted(self.tree(desired))),
                "modifier",
            );
        }
        for (key, bytes) in annexes {
            match bytes {
                Some(o) => t.write_annex(key, o.to_vec()),
                None => t.remove_annex(key),
            }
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

    /// Commits écrits depuis le début du banc, du plus ancien au plus récent.
    fn commits(&self) -> Vec<CommitSummary> {
        let mut commits: Vec<CommitSummary> =
            ok(self.store.log(&LogFilter::default()), "journal")
                .into_iter()
                .filter(|c| c.number_value > self.base)
                .collect();
        commits.reverse();
        commits
    }

    /// Commits de **configuration** écrits depuis le début du banc (ceux qui touchent un équipement).
    fn commits_config(&self) -> Vec<CommitSummary> {
        self.commits()
            .into_iter()
            .filter(|c| !c.devices.is_empty())
            .collect()
    }

    /// Annexe lue dans le magasin.
    fn annex(&self, key: &str) -> Option<Vec<u8>> {
        ok(self.store.read_annex(key), "lecture de l'annexe")
    }

    fn retain(&self, name: &str, condition: Condition) {
        let port = self.sim(name).address().port();
        if let Ok(mut g) = self.connector.retained_items.lock() {
            g.insert(port, condition);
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

    /// Aucune annexe dans le magasin (toutes clés confondues).
    fn no_annex(&self) -> bool {
        ok(self.store.annex_keys(""), "clés des annexes").is_empty()
    }

    /// Nombre de commits de config écrits (au plus un : le commit final) et leurs annexes.
    fn commit_annexes(&self, number_value: CommitNumber) -> Vec<nos_store::format::RecordedAnnex> {
        present(
            ok(
                self.store.commit_annexes(number_value, &self.schema),
                "annexes du commit",
            ),
            "commit présent",
        )
    }
}

// ---------------------------------------------------------------------------------------
// Journal des simulateurs : ce que chaque équipement a reçu
// ---------------------------------------------------------------------------------------

/// Nom de l'opération d'un message reçu, avec son datastore : `hello`, `lock:candidate`,
/// `get-config:running`, `edit-config:candidate`, `validate:candidate`, `commit-confirmed`, etc.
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

/// État final d'une transaction qui a échoué proprement : tous les équipements et toutes les copies
/// sont à leur config de départ, le magasin n'a aucun commit de configuration de plus et **aucune
/// annexe**.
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
    assert!(bench.no_annex(), "aucune annexe ne doit être écrite");
}

/// Annexe d'essai : jamais écrite si la transaction n'aboutit pas.
const KEY: &str = "services.memoire";
const BYTES: &[u8] = b"memoire-de-service";

/// Aucun commit écrit depuis le début du banc (marqueurs de suivi compris) ne porte d'annexe.
fn assert_none_annex_in_commits(bench: &Bench) {
    assert!(bench.no_annex(), "aucune annexe dans le magasin");
    assert_eq!(bench.annex(KEY), None);
    for commit in bench.commits() {
        assert!(
            bench.commit_annexes(commit.number_value).is_empty(),
            "le commit {} (marqueur ou config) ne doit porter aucune annexe",
            commit.number_value
        );
    }
}

fn requested_of<'a>(names: &[&'a str]) -> Vec<(&'a str, NodeXml)> {
    names.iter()
        .map(|n| (*n, config_of(&format!("nouvelle-{n}"))))
        .collect()
}

/// L'équipement a reçu une confirmation (`commit` avec `persist-id`).
fn condition_confirmation_received(bench: &'static Bench, names: &[&str]) -> Condition {
    let sims: Vec<&'static SimulatorHandle> = names.iter().map(|n| bench.sim(n)).collect();
    Arc::new(move || {
        sims.iter()
            .all(|s| ops_of(s).iter().any(|o| o == "commit-confirmation"))
    })
}

/// Lance la transaction (avec l'annexe d'essai) dans une tâche, attend la condition, puis l'abandonne
/// brutalement (sans fin propre : le futur est détruit à son point d'attente, comme un processus qui
/// meurt). Rend l'identifiant de la transaction.
async fn abrupt_stop(bench: &'static Bench, names: &[&str], condition: Condition) -> IdTransaction {
    let txn = bench.transaction(&requested_of(names), &[(KEY, Some(BYTES))]);
    let id = txn.id();
    let options = bench.options();
    let plan = ok(txn.schedule(&bench.ctx(), &options), "plan");
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async move {
            let task = tokio::task::spawn_local(async move {
                let ctx = bench.ctx();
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

/// Équipements encore « à résoudre » (marqueur de début sans fin), triés.
fn unfinished_names(bench: &Bench) -> Vec<String> {
    let mut names: Vec<String> = ok(
        multiple_unfinished_transactions(&bench.store),
        "transactions inachevées",
    )
    .iter()
    .map(|t| t.device.as_str().to_owned())
    .collect();
    names.sort();
    names.dedup();
    names
}

// ---------------------------------------------------------------------------------------
// Coupures et silences pendant la transaction
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-6
#[tokio::test]
async fn failure_outage_network_during_commit_no_annex() {
    let Some(ids) = parent_or_child("failure_outage_network_during_commit_no_annex") else {
        return;
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1"),
            // le commit provisoire de r2 est appliqué, la réponse n'arrive jamais
            Spec::new("r2").with_failures(vec![failing_step(
                "commit",
                OperationStep::Applied,
                Effect::CutConnection,
            )]),
        ],
    )
    .await;
    bench.retain("r2", bench.condition_prepare("r1"));
    let txn = bench.transaction(&requested_of(&["r1", "r2"]), &[(KEY, Some(BYTES))]);
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    assert_eq!(plan.annexes(), [(KEY.to_owned(), Some(BYTES.len()))]);
    let e = failure(txn.apply(&ctx, &plan, &options).await);
    assert!(matches!(e, TxnError::DeviceFailure { .. }), "{e:?}");
    // abandon : tout est revenu, la copie est celle d'avant, aucune annexe nulle part
    assert_all_to_copy(bench, &["r1", "r2"]);
    assert!(bench.sim("r2").confirmation_pending().is_none());
    assert_none_annex_in_commits(bench);
    assert!(bench.locks.state().is_empty());
}

// exigence: NSO-TXN-ATOMIQUE-22
#[tokio::test]
async fn failure_device_silent_no_annex() {
    let Some(ids) = parent_or_child("failure_device_silent_no_annex") else {
        return;
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1"),
            Spec::new("r2"),
            Spec::new("r3").with_failures(vec![failing_step(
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
    let txn = bench.transaction(&requested_of(&["r1", "r2", "r3"]), &[(KEY, Some(BYTES))]);
    let ctx = bench.ctx().with_settings(settings);
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    let e = failure(txn.apply(&ctx, &plan, &options).await);
    match &e {
        TxnError::DeviceFailure {
            device, source, ..
        } => {
            assert_eq!(device.as_str(), "r3");
            assert!(
                matches!(source.cause(), ConnectionError::TimeoutExceeded { duration, .. }
                    if *duration == Duration::from_millis(500)),
                "{source:?}"
            );
        }
        other => panic!("EchecEquipement attendue, obtenu {other:?}"),
    }
    assert_all_to_copy(bench, &["r1", "r2", "r3"]);
    assert_none_annex_in_commits(bench);
    assert!(bench.locks.state().is_empty());
}

// ---------------------------------------------------------------------------------------
// Arrêt brutal et futur abandonné
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-6
#[tokio::test]
async fn failure_abrupt_stop_before_final_commit_no_annex() {
    let Some(ids) = parent_or_child("failure_abrupt_stop_before_final_commit_no_annex") else {
        return;
    };
    // les confirmations sont appliquées, mais leurs réponses n'arrivent jamais : le serveur meurt
    // avant d'avoir pu écrire le commit final (le premier déclencheur consomme le commit provisoire,
    // le second frappe la confirmation)
    let late = || {
        vec![
            failing_step(
                "commit",
                OperationStep::BeforeResponse,
                Effect::Timeout(Duration::ZERO),
            ),
            failing_step("commit", OperationStep::BeforeResponse, Effect::Silent),
        ]
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1").with_failures(late()),
            Spec::new("r2").with_failures(late()),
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
    let id = abrupt_stop(bench, &["r1", "r2"], applied_all).await;
    // les deux équipements ont la config voulue, la copie ne l'a pas : pas de commit final, donc
    // pas d'annexe
    assert!(bench.commits_config().is_empty());
    assert_none_annex_in_commits(bench);
    for name in ["r1", "r2"] {
        assert!(bench.running(name) == bench.tree(&config_of(&format!("nouvelle-{name}"))));
        assert!(bench.copy(name).tree == bench.departure());
    }
    assert_eq!(unfinished_names(bench), ["r1", "r2"]);
    // règle « revenir à la copie » : la reprise restaure, jamais ne finit la transaction
    let ctx = TransactionContext::new(
        &bench.store,
        &bench.connector,
        leak(LockManager::new()),
        &bench.provider,
        &bench.clock,
    );
    let report = ok(
        resume_transactions(&ctx, "alice", false).await,
        "reprise",
    );
    let issues: Vec<(String, IssueResumption)> = report
        .transactions
        .iter()
        .filter(|t| t.id == id)
        .flat_map(|t| {
            t.devices
                .iter()
                .map(|(e, i)| (e.as_str().to_owned(), *i))
        })
        .collect();
    assert_eq!(
        issues,
        [
            ("r1".to_owned(), IssueResumption::Restored),
            ("r2".to_owned(), IssueResumption::Restored)
        ]
    );
    for name in ["r1", "r2"] {
        assert!(
            bench.running(name) == bench.departure(),
            "{name} : revenu à la copie"
        );
        assert!(
            bench.copy(name).tree == bench.departure(),
            "{name} : copie inchangée"
        );
    }
    assert!(unfinished_names(bench).is_empty(), "marqueurs clos");
    assert!(bench.commits_config().is_empty());
    assert_none_annex_in_commits(bench);
}

// exigence: BRIEF-TEST-6
#[tokio::test]
async fn failure_future_abandoned_guard_drop_no_annex() {
    let Some(ids) = parent_or_child("failure_future_abandoned_guard_drop_no_annex") else {
        return;
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1"),
            // le commit provisoire de r2 reste sans réponse : le futur est abandonné à cet instant
            Spec::new("r2").with_failures(vec![failing_step(
                "commit",
                OperationStep::Received,
                Effect::Silent,
            )]),
        ],
    )
    .await;
    let received: Condition = {
        let (s1, s2) = (bench.sim("r1"), bench.sim("r2"));
        Arc::new(move || {
            ops_of(s1).iter().any(|o| o == "commit-confirme")
                && ops_of(s2).iter().any(|o| o == "commit-confirme")
        })
    };
    abrupt_stop(bench, &["r1", "r2"], received).await;
    // verrous fins rendus, marqueurs encore ouverts, rien en config, aucune annexe
    assert!(bench.locks.state().is_empty(), "verrous rendus au drop");
    assert_eq!(unfinished_names(bench), ["r1", "r2"]);
    assert!(bench.commits_config().is_empty());
    assert_none_annex_in_commits(bench);
}

// ---------------------------------------------------------------------------------------
// Concurrence
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-6
#[tokio::test]
async fn failure_two_concurrent_transactions_same_key() {
    let Some(ids) = parent_or_child("failure_two_concurrent_transactions_same_key") else {
        return;
    };
    let bench = Bench::create(ids, specs(2)).await;
    let value_1 = vec![0xAAu8; 4096];
    let value_2 = vec![0xBBu8; 4096];
    // équipements disjoints, même clé d'annexe
    let t1 = bench.transaction(&requested_of(&["r1"]), &[(KEY, Some(&value_1))]);
    let t2 = bench.transaction(&requested_of(&["r2"]), &[(KEY, Some(&value_2))]);
    let options = bench.options();
    let p1 = ok(t1.schedule(&bench.ctx(), &options), "plan 1");
    let p2 = ok(t2.schedule(&bench.ctx(), &options), "plan 2");
    let ctx1 = bench.ctx();
    let ctx2 = bench.ctx();
    let (r1, r2) = tokio::join!(
        t1.apply(&ctx1, &p1, &options),
        t2.apply(&ctx2, &p2, &options)
    );
    let v1 = version_of(&succeeded(r1));
    let v2 = version_of(&succeeded(r2));
    assert_ne!(v1, v2, "deux commits finaux distincts");
    // la valeur finale est celle d'une des deux, entière, et vient du commit le plus récent
    let ultimate = present(bench.annex(KEY), "annexe finale");
    assert!(ultimate == value_1 || ultimate == value_2, "valeur mélangée");
    let last = v1.max(v2);
    assert_eq!(
        ok(bench.store.commit_number_annex(KEY), "numéro de l'annexe"),
        Some(last)
    );
    let annexes = bench.commit_annexes(last);
    assert_eq!(annexes.len(), 1);
    assert_eq!(annexes[0].bytes.as_deref(), Some(ultimate.as_slice()));
    assert_eq!(bench.commits_config().len(), 2);
    assert!(bench.locks.state().is_empty());
}
