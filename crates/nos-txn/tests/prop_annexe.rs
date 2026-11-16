//! Propriétés (WP325T) : annexes de transaction (`nos-txn`), `failure_persistence: None`, peu de cas
//! (chaque cas démarre des simulateurs SSH réels).

use proptest::prelude::{ProptestConfig, Strategy, any, prop, prop_assert};
use proptest::test_runner::TestRunner;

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
use nos_store::engine::{Timestamp, DeviceId, Store};
use nos_testkit::sim_behaviors::{Trigger, Effect, Failure, Repetition};
use nos_testkit::sim_netconf::{
    Authentication as AuthSim, ConfigSimulator, ModuleYang, SimulatorHandle, Direction, Simulator,
};
use nos_testkit::sim_store::{NS_NETCONF_BASE, NodeXml, LightSchema, TagError};
use nos_txn::errors::TxnError;
use nos_txn::plan::ModificationTarget;
use nos_txn::transaction::{
    TransactionContext, DeviceProvider, Clock, OptionsTransaction, TransactionReport,
    Transaction,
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

/// Le magasin vu du test : dernier numéro de commit et commits écrits depuis le début du banc.
struct Bench {
    sims: BTreeMap<String, SimulatorHandle>,
    store: Store,
    schema: Arc<YangContext>,
    connector: BenchConnector,
    provider: BenchProvider,
    locks: LockManager,
    clock: TestClock,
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
        leak(Bench {
            sims,
            store,
            schema: Arc::clone(&schema),
            connector,
            provider: BenchProvider { schema, profile },
            locks: LockManager::new(),
            clock: TestClock::new_value(),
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

    /// Annexe lue dans le magasin.
    fn annex(&self, key: &str) -> Option<Vec<u8>> {
        ok(self.store.read_annex(key), "lecture de l'annexe")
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

fn in_strings(ops: &[&str]) -> Vec<String> {
    ops.iter().map(|o| (*o).to_owned()).collect()
}

/// Journal complet d'un équipement de type A (contrat WP203 §2.3) : 13 messages.
fn ops_type_a() -> Vec<String> {
    in_strings(&[
        "hello",
        "lock:candidate",
        "lock:running",
        "discard-changes",
        "get-config:running",
        "edit-config:candidate",
        "validate:candidate",
        "commit-confirme",
        "get-config:running",
        "commit-confirmation",
        "unlock:running",
        "unlock:candidate",
        "close-session",
    ])
}

/// L'application doit réussir : rend le rapport.
fn succeeded(outcome: Result<TransactionReport, TxnError>) -> TransactionReport {
    match outcome {
        Ok(report) => report,
        Err(e) => panic!("un succès était attendu, reçu {e:?}"),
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

/// Peu de cas : chaque cas démarre des simulateurs SSH réels.
fn setting() -> ProptestConfig {
    ProptestConfig {
        cases: 4,
        max_shrink_iters: 0,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

const KEYS: [&str; 3] = ["a", "service_memoire//l3vpn:vpn[name='v1']", "é x"];

/// Une demande d'annexe : clé (indice dans `KEYS`), octets (`None` : retrait).
fn request_generated() -> impl Strategy<Value = (usize, Option<Vec<u8>>)> {
    (
        0usize..KEYS.len(),
        prop::option::of(prop::collection::vec(any::<u8>(), 0..8)),
    )
}

/// Applique au modèle (dernier appel gagne, retrait d'une absente sans effet).
fn apply_model(model: &mut BTreeMap<String, Vec<u8>>, requests: &[(usize, Option<Vec<u8>>)]) {
    for (c, o) in requests {
        match o {
            Some(bytes) => {
                model.insert(KEYS[*c].to_owned(), bytes.clone());
            }
            None => {
                model.remove(KEYS[*c]);
            }
        }
    }
}

fn requests_as_annexes(
    requests: &[(usize, Option<Vec<u8>>)],
) -> Vec<(&'static str, Option<&[u8]>)> {
    requests
        .iter()
        .map(|(c, o)| (KEYS[*c], o.as_deref()))
        .collect()
}

fn reading(bench: &Bench) -> BTreeMap<String, Vec<u8>> {
    let mut seen = BTreeMap::new();
    for key in ok(bench.store.annex_keys(""), "clés des annexes") {
        if let Some(bytes) = bench.annex(&key) {
            seen.insert(key, bytes);
        }
    }
    seen
}

// exigence: BRIEF-TEST-2
#[test]
fn prop_annex_all_or_nothing_with_config() {
    let Some(ids) = parent_or_child("prop_annex_all_or_nothing_with_config") else {
        return;
    };
    let mut runner = TestRunner::new(setting());
    let strategy = (
        1usize..=3,
        0usize..=3,
        request_generated(),
        prop::collection::vec(request_generated(), 0..3),
    );
    let outcome = runner.run(&strategy, |(n, denial, first_one, others)| {
        // la première demande est toujours une écriture : le cas n'est jamais vide
        let mut requests = vec![(first_one.0, Some(first_one.1.unwrap_or_default()))];
        requests.extend(others);
        let verdict = do_block(async {
            // l'équipement d'indice `denial - 1` refuse l'édition (0 : aucun refus)
            let specs: Vec<Spec> = (1..=n)
                .map(|i| {
                    let spec = Spec::new(&format!("r{i}"));
                    if denial == i {
                        spec.with_failures(vec![Failure {
                            trigger: Trigger::Operation("edit-config".to_owned()),
                            effect: Effect::RpcError {
                                tag: TagError::InvalidValue,
                                message: "refusé pour le test".to_owned(),
                            },
                            repetition: Repetition::Once,
                        }])
                    } else {
                        spec
                    }
                })
                .collect();
            let bench = Bench::create(ids.clone(), specs).await;
            let names: Vec<String> = (1..=n).map(|i| format!("r{i}")).collect();
            let requested: Vec<(&str, NodeXml)> = names
                .iter()
                .map(|name| (name.as_str(), config_of(&format!("nouvelle-{name}"))))
                .collect();
            let txn = bench.transaction(&requested, &requests_as_annexes(&requests));
            let ctx = bench.ctx();
            let options = bench.options();
            let plan = ok(txn.schedule(&ctx, &options), "plan");
            let issue = txn.apply(&ctx, &plan, &options).await;
            let mut expected = BTreeMap::new();
            let seen = reading(bench);
            // un refus ne compte que s'il désigne un équipement de la transaction (1..=n)
            let effective_denial = denial != 0 && denial <= n;
            match issue {
                Ok(_) => {
                    apply_model(&mut expected, &requests);
                    (seen == expected && !effective_denial, "réussite", seen.len())
                }
                Err(_) => (seen.is_empty() && effective_denial, "échec", seen.len()),
            }
        });
        prop_assert!(
            verdict.0,
            "annexes incohérentes après {} ({} clés)",
            verdict.1,
            verdict.2
        );
        Ok(())
    });
    assert!(outcome.is_ok(), "{outcome:?}");
}

// exigence: BRIEF-TEST-2
#[test]
fn prop_annex_last_written_wins() {
    let Some(ids) = parent_or_child("prop_annex_last_written_wins") else {
        return;
    };
    let mut runner = TestRunner::new(setting());
    let strategy = prop::collection::vec(
        (
            any::<bool>(),
            prop::collection::vec(request_generated(), 0..3),
        ),
        1..4,
    );
    let outcome = runner.run(&strategy, |steps| {
        let verdict = do_block(async {
            let bench = Bench::create(ids.clone(), specs(1)).await;
            let mut model = BTreeMap::new();
            for (k, (avec_equipement, requests)) in steps.iter().enumerate() {
                if !avec_equipement && requests.is_empty() {
                    continue;
                }
                let requested: Vec<(&str, NodeXml)> = if *avec_equipement {
                    vec![("r1", config_of(&format!("etape-{k}")))]
                } else {
                    Vec::new()
                };
                let txn = bench.transaction(&requested, &requests_as_annexes(requests));
                let ctx = bench.ctx();
                let options = bench.options();
                let plan = ok(txn.schedule(&ctx, &options), "plan");
                succeeded(txn.apply(&ctx, &plan, &options).await);
                apply_model(&mut model, requests);
                if reading(bench) != model {
                    return false;
                }
            }
            true
        });
        prop_assert!(verdict, "le magasin diffère du modèle");
        Ok(())
    });
    assert!(outcome.is_ok(), "{outcome:?}");
}

// exigence: BRIEF-SIG-1
#[test]
fn prop_annex_does_not_change_messages_to_devices() {
    let Some(ids) = parent_or_child("prop_annex_does_not_change_messages_to_devices")
    else {
        return;
    };
    let mut runner = TestRunner::new(setting());
    let strategy = (
        1usize..=2,
        prop::collection::vec((0usize..KEYS.len(), prop::option::of(1u16..500)), 1..4),
    );
    let outcome = runner.run(&strategy, |(n, raw_values)| {
        // octets reconnaissables : un préfixe fixe et un numéro, jamais dans un message
        let requests: Vec<(usize, Option<Vec<u8>>)> = raw_values
            .iter()
            .map(|(c, o)| (*c, o.map(|x| format!("ANNEXE-PROP-{x}-FIN").into_bytes())))
            .collect();
        let verdict = do_block(async {
            let bench = Bench::create(ids.clone(), specs(n)).await;
            let names: Vec<String> = (1..=n).map(|i| format!("r{i}")).collect();
            let requested: Vec<(&str, NodeXml)> = names
                .iter()
                .map(|name| (name.as_str(), config_of(&format!("nouvelle-{name}"))))
                .collect();
            let without = bench.transaction(&requested, &[]);
            let with = bench.transaction(&requested, &requests_as_annexes(&requests));
            let plan_without = ok(without.schedule(&bench.ctx(), &bench.options()), "plan sans");
            let ctx = bench.ctx();
            let options = bench.options();
            let plan_with = ok(with.schedule(&ctx, &options), "plan avec");
            let mut ok_plan = plan_without.fingerprint == plan_with.fingerprint
                && plan_without.summary() == plan_with.summary()
                && plan_without.is_empty() == plan_with.is_empty();
            succeeded(with.apply(&ctx, &plan_with, &options).await);
            for name in &names {
                let sim = bench.sim(name);
                ok_plan &= ops_of(sim) == ops_type_a();
                for message in sim.log() {
                    for (_, o) in &requests {
                        if let Some(bytes) = o {
                            ok_plan &= !message.bytes.windows(bytes.len()).any(|f| f == bytes);
                        }
                    }
                }
            }
            ok_plan
        });
        prop_assert!(verdict, "une annexe a changé le plan ou les messages");
        Ok(())
    });
    assert!(outcome.is_ok(), "{outcome:?}");
}
