//! Tests verrouillés (WP316T) : cycle de vie d'un service (`CycleServices::compute`, `schedule`,
//! `apply`) sur de vrais simulateurs d'équipements, pannes comprises (contrat WP302 §5).
//!
//! Montage : celui de `crates/nos-txn/tests/pannes_annexe.rs` (WP325T). Chaque test qui a besoin des
//! simulateurs relance le binaire sur lui seul (identifiants posés par `Command::env`). Les tests de
//! calcul pur (`compute`) n'ouvrent aucun simulateur.
//!
//! Les déclencheurs de panne du simulateur ne regardent que leur propre étape et se consomment au premier
//! passage : pour viser la confirmation (2e `commit`), un premier déclencheur consomme le commit
//! provisoire.
//!
//! Le module `tailf-ncs` ci-dessous est une **écriture minimale inventée** (il ne définit que
//! l'extension `servicepoint`) ; aucun modèle de Cisco n'est lu ni versionné.
//!
//! Ces tests dépendent de WP316 (corps du cycle), de WP315 (mémoire), de WP313 / WP314 (templates), de
//! WP319 (registre), de WP310 (`service_point` de `nos-yang`) et de WP325 (annexes de transaction) :
//! ils échouent tant qu'un de ces corps est en `unimplemented!`.

use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, BTreeSet};
use std::hash::{BuildHasher, Hasher};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nos_connect::errors::ConnectionError;
use nos_connect::netconf_client::{
    Capabilities, ClientNetconf, Connector, NetconfConnector, ExchangeObserver,
};
use nos_connect::netconf_transport::SshTarget;
use nos_connect::profile::{DeviceProfile, EffectiveSettings};
use nos_data::tree::DataTree;
use nos_data::path::DataPath;
use nos_data::codec_xml::{DecodingOptions, decoder_xml};
use nos_data::value::DataValue;
use nos_devices::drifts::{SyncState, verify_drifts};
use nos_devices::inventory::{Device, Inventory, CredentialsSource};
use nos_devices::sync::sync_from;
use nos_services::cycle::{
    ServiceWarning, CycleServices, CycleEntry, TransactionExecutor, OperationService,
    PlanService, ServiceResult,
};
use nos_services::errors::ServiceError;
use nos_services::memory::{
    AnnexesService, ServiceLoading, DevicesState, ServiceFreshness, IdInstance,
    ServiceMemory, DATA_ANNEX_PREFIX, MEMORY_ANNEX_PREFIX, MemoryStorage,
    plan_annexes,
};
use nos_services::servicepoint::{Implementation, ServiceCallback, ServicePointRegistry};
use nos_services::template::evaluation::{
    TemplateContext, DeviceEffect, Effects, SchemasProvider,
};
use nos_services::template::{OperationTemplate, Template};
use nos_store::history_log::{LogFilter, CommitSummary};
use nos_store::engine::{ConfigStored, Timestamp, DeviceId, Store, CommitNumber};
use nos_testkit::sim_behaviors::{Trigger, Effect, OperationStep, Failure, Repetition};
use nos_testkit::sim_netconf::{
    Authentication as AuthSim, ConfigSimulator, ModuleYang, SimulatorHandle, Direction, Simulator,
};
use nos_testkit::sim_store::{Datastore, NS_NETCONF_BASE, NodeXml, LightSchema, TagError};
use nos_txn::errors::TxnError;
use nos_txn::plan::ModificationTarget;
use nos_txn::tracked::IdTransaction;
use nos_txn::transaction::{
    TransactionContext, DeviceProvider, Clock, OptionsTransaction, PlanTransaction,
    TransactionReport, TransactionSettings, TransactionResult, Transaction,
    resume_transactions, multiple_unfinished_transactions,
};
use nos_txn::locks::LockManager;
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};

const NS: &str = "urn:nos:wp316t";
const NS_SVC: &str = "urn:nos:wp316t:svc";
const MODULE_NAME: &str = "nos-wp316t";
const VAR_USER: &str = "NOS_WP316T_UTILISATEUR";
const VAR_PASSWORD: &str = "NOS_WP316T_MOT_DE_PASSE";
const VAR_CHILD: &str = "NOS_WP316T_ENFANT";
const LIGHT_SCHEMA: &str =
    "lists:\n  - path: /{urn:nos:wp316t}conf/{urn:nos:wp316t}interface\n    keys: [nom]\n";
const DEPARTURE_MS: u64 = 1_700_000_000_000;
const PROFILE: &str = "p-candidate-valide";

/// Modèle des équipements : `mtu` ne dépasse pas 9000 (règle `must` vérifiée par `validate_complete`).
const MODULE_YANG: &str = r#"module nos-wp316t {
  yang-version 1.1;
  namespace "urn:nos:wp316t";
  prefix w;
  revision 2024-01-10 { description "test"; }
  container conf {
    list interface {
      key "nom";
      leaf nom { type string; }
      leaf description { type string; }
      leaf mtu {
        type uint32;
        must ". <= 9000" { error-message "mtu trop grand"; }
      }
    }
  }
}
"#;

/// Écriture minimale inventée du module qui définit `servicepoint` (aucun modèle de Cisco).
const MODULE_NCS: &str = r#"module tailf-ncs {
  yang-version 1.1;
  namespace "http://tail-f.com/ns/ncs";
  prefix ncs;
  extension servicepoint { argument name; }
}
"#;

/// Modèle de service : `vpn` (template) et `cb` (rappel Rust).
const MODULE_SVC: &str = r#"module svc-wp316t {
  yang-version 1.1;
  namespace "urn:nos:wp316t:svc";
  prefix s;
  import tailf-ncs { prefix ncs; }
  list vpn {
    key "name";
    ncs:servicepoint "vpn-p1";
    leaf name { type string; }
    leaf desc { type string; }
    list ep {
      key "device";
      leaf device { type string; }
      leaf iface { type string; }
      leaf mtu { type uint32; }
    }
  }
  list cb {
    key "name";
    ncs:servicepoint "cb-p1";
    leaf name { type string; }
  }
}
"#;

/// Template du point `vpn-p1` : une interface par terminaison.
const TEMPLATE_VPN: &str = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0" servicepoint="vpn-p1">
  <devices xmlns="http://tail-f.com/ns/ncs">
    <?foreach {ep}?>
    <device>
      <name>{device}</name>
      <config>
        <conf xmlns="urn:nos:wp316t">
          <interface>
            <nom>{iface}</nom>
            <description>{../desc}</description>
            <mtu>{mtu}</mtu>
          </interface>
        </conf>
      </config>
    </device>
    <?end?>
  </devices>
</config-template>
"#;

/// Config de départ de chaque équipement : (interface, description, mtu).
const DEPARTURE: [(&str, &str, u32); 2] = [("eth0", "ancienne", 1500), ("eth1", "fibre", 1500)];

// ---------------------------------------------------------------------------------------
// Aides générales (sans unwrap ni expect)
// ---------------------------------------------------------------------------------------

fn ok<T, E: std::fmt::Debug>(outcome: Result<T, E>, context: &str) -> T {
    outcome.unwrap_or_else(|e| panic!("{context} : {e:?}"))
}

fn present<T>(value: Option<T>, context: &str) -> T {
    value.unwrap_or_else(|| panic!("{context} : absent"))
}

/// L'opération doit échouer : rend l'erreur.
fn failure<T: std::fmt::Debug>(outcome: Result<T, ServiceError>) -> ServiceError {
    match outcome {
        Err(e) => e,
        Ok(v) => panic!("un échec était attendu, reçu {v:?}"),
    }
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

/// Garde la valeur pour toute la durée du processus (test seulement).
fn leak<T>(value: T) -> &'static T {
    Box::leak(Box::new(value))
}

/// Identifiants posés par le parent dans l'environnement de l'enfant.
#[derive(Clone)]
struct Credentials {
    user: String,
    password: String,
}

/// Les équipements lisent leurs identifiants dans l'environnement et l'édition 2024 interdit `set_var`
/// sans `unsafe` : le test relance son propre binaire (`--exact`) avec des variables posées par
/// `Command::env`. Dans l'enfant : rend les identifiants. Dans le parent : lance l'enfant, vérifie qu'il a
/// réussi, rend `None`.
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

fn contains_bytes(millstone: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && millstone.windows(needle.len()).any(|f| f == needle)
}

// ---------------------------------------------------------------------------------------
// Modèles, données de service, configs d'équipements
// ---------------------------------------------------------------------------------------

fn compile(modules: &[&str]) -> Arc<YangContext> {
    let mut builder = ContextBuilder::new();
    for text in modules {
        builder = ok(
            builder.add_module_text(text, FormatSource::Yang),
            "module de test",
        );
    }
    Arc::new(ok(builder.compile(), "compilation des modules"))
}

fn schema_device() -> Arc<YangContext> {
    compile(&[MODULE_YANG])
}

fn schema_service() -> Arc<YangContext> {
    compile(&[MODULE_NCS, MODULE_SVC])
}

fn decoder(schema: &Arc<YangContext>, xml: &str) -> DataTree {
    if xml.is_empty() {
        return DataTree::new(Arc::clone(schema));
    }
    ok(
        decoder_xml(schema, xml.as_bytes(), &DecodingOptions::default()),
        "décodage",
    )
}

/// Config d'un équipement (texte XML) : une entrée par (interface, description, mtu).
fn tree_conf(schema: &Arc<YangContext>, interfaces: &[(&str, &str, u32)]) -> DataTree {
    let mut xml = format!("<conf xmlns=\"{NS}\">");
    for (n, d, m) in interfaces {
        xml.push_str(&format!(
            "<interface><nom>{n}</nom><description>{d}</description><mtu>{m}</mtu></interface>"
        ));
    }
    xml.push_str("</conf>");
    decoder(schema, &xml)
}

/// Une instance de service `vpn` : nom, description, terminaisons (équipement, interface, mtu).
struct Vpn {
    name: String,
    desc: String,
    eps: Vec<(String, String, u32)>,
}

fn vpn(name: &str, desc: &str, eps: &[(&str, &str, u32)]) -> Vpn {
    Vpn {
        name: name.to_owned(),
        desc: desc.to_owned(),
        eps: eps
            .iter()
            .map(|(d, i, m)| ((*d).to_owned(), (*i).to_owned(), *m))
            .collect(),
    }
}

/// Vue de données de NSO qui contient ces instances.
fn data_vpn(schema: &Arc<YangContext>, vpns: &[Vpn]) -> DataTree {
    let mut xml = String::new();
    for v in vpns {
        xml.push_str(&format!(
            "<vpn xmlns=\"{NS_SVC}\"><name>{}</name><desc>{}</desc>",
            v.name, v.desc
        ));
        for (d, i, m) in &v.eps {
            xml.push_str(&format!(
                "<ep><device>{d}</device><iface>{i}</iface><mtu>{m}</mtu></ep>"
            ));
        }
        xml.push_str("</vpn>");
    }
    decoder(schema, &xml)
}

/// Vue de données qui contient ces instances `cb` (point de service à rappel Rust).
fn data_cb(schema: &Arc<YangContext>, names: &[&str]) -> DataTree {
    let xml: String = names
        .iter()
        .map(|n| format!("<cb xmlns=\"{NS_SVC}\"><name>{n}</name></cb>"))
        .collect();
    decoder(schema, &xml)
}

fn path(text: &str) -> DataPath {
    ok(DataPath::parse(text), "chemin")
}

fn id(name: &str) -> IdInstance {
    IdInstance::from_path(&path(&format!("/svc-wp316t:vpn[name='{name}']")))
}

fn id_cb(name: &str) -> IdInstance {
    IdInstance::from_path(&path(&format!("/svc-wp316t:cb[name='{name}']")))
}

fn create(name: &str) -> OperationService {
    OperationService::Create {
        instance: id(name),
        point: "vpn-p1".to_owned(),
    }
}

fn modify(name: &str) -> OperationService {
    OperationService::Modify {
        instance: id(name),
        point: "vpn-p1".to_owned(),
    }
}

fn delete(name: &str) -> OperationService {
    OperationService::Delete { instance: id(name) }
}

fn memory_key(name: &str) -> String {
    format!("{MEMORY_ANNEX_PREFIX}{}", id(name).text())
}

fn data_key(name: &str) -> String {
    format!("{DATA_ANNEX_PREFIX}{}", id(name).text())
}

/// Chemin d'une interface dans la config d'un équipement.
fn interface_path(name: &str) -> DataPath {
    path(&format!("/nos-wp316t:conf/interface[nom='{name}']"))
}

fn names(list: &[&str]) -> BTreeSet<String> {
    list.iter().map(|n| (*n).to_owned()).collect()
}

/// Appliquer le plan à des configs, comme le ferait l'équipement : les cibles remplacent les copies.
fn with_targets(configs: &DevicesState, plan: &PlanService) -> DevicesState {
    let mut sequence = configs.clone();
    for (device, target) in plan.targets() {
        sequence.insert(device.clone(), target.clone());
    }
    sequence
}

// ---------------------------------------------------------------------------------------
// Schémas, registre, cycle
// ---------------------------------------------------------------------------------------

struct SchemasTest {
    schema: Arc<YangContext>,
    names: Vec<String>,
}

impl SchemasTest {
    fn new(names: &[&str]) -> Arc<SchemasTest> {
        Arc::new(SchemasTest {
            schema: schema_device(),
            names: names.iter().map(|n| (*n).to_owned()).collect(),
        })
    }
}

impl SchemasProvider for SchemasTest {
    fn schema(&self, device: &str) -> Option<Arc<YangContext>> {
        self.names
            .iter()
            .any(|n| n == device)
            .then(|| Arc::clone(&self.schema))
    }

    fn profile(&self, device: &str) -> Option<String> {
        self.names
            .iter()
            .any(|n| n == device)
            .then(|| PROFILE.to_owned())
    }

    fn devices(&self) -> Vec<String> {
        self.names.clone()
    }
}

fn vpn_registry() -> Arc<ServicePointRegistry> {
    let registry = ServicePointRegistry::new();
    let template = ok(Template::parse("vpn", TEMPLATE_VPN), "template vpn");
    ok(
        registry.record("vpn-p1", Implementation::OnlyTemplate(Arc::new(template))),
        "enregistrement du point vpn-p1",
    );
    Arc::new(registry)
}

/// Rappel Rust de test : compte ses appels, note l'instance reçue, peut échouer.
struct TestCallback {
    calls: AtomicUsize,
    instances: Mutex<Vec<String>>,
    failure: AtomicBool,
}

impl ServiceCallback for TestCallback {
    fn create(&self, context: &TemplateContext<'_>) -> Result<Effects, ServiceError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut g) = self.instances.lock() {
            g.push(context.instance().to_string());
        }
        if self.failure.load(Ordering::SeqCst) {
            return Err(ServiceError::CallbackFailed {
                point: "cb-p1".to_owned(),
                reason: "refus de test".to_owned(),
            });
        }
        Ok(Effects::new(vec![DeviceEffect {
            device: "r1".to_owned(),
            path: path("/nos-wp316t:conf/interface[nom='cb1']/mtu"),
            operation: OperationTemplate::Merge,
            value: Some(DataValue::Uint32(1234)),
            insertion: None,
        }]))
    }
}

/// Montage de calcul pur : aucun simulateur.
struct Pure {
    cycle: CycleServices,
    eq: Arc<YangContext>,
    svc: Arc<YangContext>,
    names: Vec<String>,
}

fn pure(devices: &[&str], registry: Arc<ServicePointRegistry>) -> Pure {
    let schemas: Arc<dyn SchemasProvider> = SchemasTest::new(devices);
    Pure {
        cycle: CycleServices::new(registry, schemas),
        eq: schema_device(),
        svc: schema_service(),
        names: devices.iter().map(|n| (*n).to_owned()).collect(),
    }
}

impl Pure {
    /// Config de départ de chaque équipement.
    fn configs(&self) -> DevicesState {
        self.names
            .iter()
            .map(|n| (n.clone(), tree_conf(&self.eq, &DEPARTURE)))
            .collect()
    }

    fn data(&self, vpns: &[Vpn]) -> DataTree {
        data_vpn(&self.svc, vpns)
    }

    fn compute(
        &self,
        data: &DataTree,
        configs: &DevicesState,
        memory: &ServiceMemory,
        operations: &[OperationService],
    ) -> Result<PlanService, ServiceError> {
        self.cycle.compute(&CycleEntry {
            data,
            configs,
            memory,
            operations,
        })
    }
}

// ---------------------------------------------------------------------------------------
// Horloge, fournisseur d'équipements, connecteur du banc
// ---------------------------------------------------------------------------------------

/// Horloge de test : chaque lecture avance d'une seconde.
struct TestClock(AtomicU64);

impl Clock for TestClock {
    fn now(&self) -> Timestamp {
        Timestamp(self.0.fetch_add(1000, Ordering::SeqCst))
    }
}

/// Un seul module d'équipement ; réglages tirés du profil et des capacités mémorisées.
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

/// Attend (au plus 10 s) qu'une condition devienne vraie.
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

fn element(name: &str) -> NodeXml {
    NodeXml::element(Some(NS), name)
}

fn config_departure_xml() -> NodeXml {
    let mut c = element("conf");
    for (n, d, m) in DEPARTURE {
        c = c.with_child(
            element("interface")
                .with_child(element("nom").with_text(n))
                .with_child(element("description").with_text(d))
                .with_child(element("mtu").with_text(&m.to_string())),
        );
    }
    NodeXml::element(Some(NS_NETCONF_BASE), "data").with_child(c)
}

/// Arbre de données des racines `conf` d'un `<data>`.
fn tree_of(schema: &Arc<YangContext>, root: &NodeXml) -> DataTree {
    let xml: String = root
        .children
        .iter()
        .filter(|e| e.name == "conf" && e.namespace_names.as_deref() == Some(NS))
        .map(|e| e.serialize())
        .collect();
    decoder(schema, &xml)
}

async fn start_sim(ids: &Credentials, spec: &Spec) -> SimulatorHandle {
    let mut cfg = ConfigSimulator::new_j2(
        &format!("sim-{}", spec.name),
        AuthSim::Password {
            user: ids.user.clone(),
            password: ids.password.clone(),
        },
    );
    cfg.config_initial = Some(Arc::new(config_departure_xml()));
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

struct Bench {
    sims: BTreeMap<String, SimulatorHandle>,
    store: Store,
    schema: Arc<YangContext>,
    schema_svc: Arc<YangContext>,
    schemas: Arc<SchemasTest>,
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
        let schema = schema_device();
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
        let names: Vec<&str> = specs.iter().map(|s| s.name.as_str()).collect();
        leak(Bench {
            sims,
            store,
            schema: Arc::clone(&schema),
            schema_svc: schema_service(),
            schemas: SchemasTest::new(&names),
            connector,
            provider: BenchProvider { schema, profile },
            locks: LockManager::new(),
            clock: TestClock(AtomicU64::new(DEPARTURE_MS)),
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

    fn ctx(&self) -> TransactionContext<'_, BenchConnector> {
        TransactionContext::new(
            &self.store,
            &self.connector,
            &self.locks,
            &self.provider,
            &self.clock,
        )
    }

    fn conf(&self, interfaces: &[(&str, &str, u32)]) -> DataTree {
        tree_conf(&self.schema, interfaces)
    }

    fn departure(&self) -> DataTree {
        self.conf(&DEPARTURE)
    }

    fn data(&self, vpns: &[Vpn]) -> DataTree {
        data_vpn(&self.schema_svc, vpns)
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

    /// Copies gardées de tous les équipements.
    fn configs(&self) -> DevicesState {
        self.sims
            .keys()
            .map(|n| (n.clone(), self.copy(n).tree))
            .collect()
    }

    /// Fraîcheur vue par `compute` : copies des équipements touchés, annexes de mémoire des instances
    /// connues ou visées.
    fn freshness(
        &self,
        memory: &ServiceMemory,
        operations: &[OperationService],
        plan: &PlanService,
    ) -> ServiceFreshness {
        let mut f = ServiceFreshness::default();
        for name in plan.touched_devices() {
            f.copies.insert(name.clone(), self.copy(&name).version);
        }
        let mut instances: BTreeSet<IdInstance> = memory.instances().into_iter().collect();
        for o in operations {
            instances.insert(o.instance().clone());
        }
        for i in instances {
            let key = format!("{MEMORY_ANNEX_PREFIX}{}", i.text());
            let number_value = ok(self.store.commit_number_annex(&key), "numéro d'annexe");
            f.annexes.insert(key, number_value);
        }
        f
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

    /// Commits de **configuration** (ceux qui touchent un équipement).
    fn commits_config(&self) -> Vec<CommitSummary> {
        self.commits()
            .into_iter()
            .filter(|c| !c.devices.is_empty())
            .collect()
    }

    fn annex(&self, key: &str) -> Option<Vec<u8>> {
        ok(self.store.read_annex(key), "lecture de l'annexe")
    }

    /// Aucune annexe dans le magasin (toutes clés confondues).
    fn no_annex(&self) -> bool {
        ok(self.store.annex_keys(""), "clés des annexes").is_empty()
    }

    fn openings(&self) -> usize {
        self.connector.openings.load(Ordering::SeqCst)
    }

    /// `true` si aucun simulateur n'a reçu le moindre message.
    fn no_message(&self) -> bool {
        self.sims.values().all(|s| s.log().is_empty())
    }

    fn clear_logs(&self) {
        for sim in self.sims.values() {
            sim.clear_log();
        }
        self.connector.openings.store(0, Ordering::SeqCst);
    }

    fn retain(&self, name: &str, condition: Condition) {
        let port = self.sim(name).address().port();
        if let Ok(mut g) = self.connector.retained_items.lock() {
            g.insert(port, condition);
        }
    }

    /// Condition « l'équipement a fini sa préparation » : le contrôle de synchro est fait (une
    /// lecture `get-config` de `running` ; le journal est vidé après la synchronisation initiale,
    /// et la transaction attend tous les équipements avant d'écrire).
    fn condition_prepare(&'static self, name: &str) -> Condition {
        let sim = self.sim(name);
        Arc::new(move || {
            ops_of(sim)
                .iter()
                .any(|o| o.as_str() == "get-config:running")
        })
    }

    /// Un autre auteur (hors service) change la description de `eth1` sur `name` : la copie de
    /// l'équipement avance, sans passer par le cycle de service.
    async fn writing_out_of_service(&self, name: &str, desired: &[(&str, &str, u32)]) {
        let mut t = Transaction::new_value();
        ok(
            t.modify(self.id(name), ModificationTarget::Wanted(self.conf(desired))),
            "modifier hors service",
        );
        let ctx = self.ctx();
        let options = OptionsTransaction::new_items("bob", "hors service");
        let plan = ok(t.schedule(&ctx, &options), "plan hors service");
        let report = ok(t.apply(&ctx, &plan, &options).await, "application");
        assert!(matches!(
            report.outcome,
            TransactionResult::WasApplied { .. }
        ));
    }
}

// ---------------------------------------------------------------------------------------
// Journal des simulateurs : ce que chaque équipement a reçu
// ---------------------------------------------------------------------------------------

/// Nom de l'opération d'un message reçu, avec son datastore.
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

/// Octets de chaque `edit-config` reçu par le simulateur.
fn revisions_of(sim: &SimulatorHandle) -> Vec<Vec<u8>> {
    sim.log()
        .into_iter()
        .filter(|m| m.direction == Direction::Received && operation_name(&m.xml).starts_with("edit-config"))
        .map(|m| m.bytes)
        .collect()
}

// ---------------------------------------------------------------------------------------
// Atelier : le cycle, un exécuteur et un stockage au-dessus du banc
// ---------------------------------------------------------------------------------------

/// Stockage de la mémoire : les annexes du magasin. `record` prépare les annexes du plan
/// (`plan_annexes`) et note l'identifiant de transaction reçu ; un refus peut être demandé.
struct BenchStorage {
    bench: &'static Bench,
    denial: AtomicBool,
    ids: Mutex<Vec<IdTransaction>>,
}

fn store_error(e: impl std::fmt::Display) -> ServiceError {
    ServiceError::MemoryStorage {
        reason: e.to_string(),
    }
}

impl BenchStorage {
    fn identifiers(&self) -> Vec<IdTransaction> {
        self.ids.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl MemoryStorage for BenchStorage {
    async fn do_load(&self) -> Result<ServiceLoading, ServiceError> {
        let store = &self.bench.store;
        let mut annexes = Vec::new();
        let mut freshness = ServiceFreshness::default();
        for key in store
            .annex_keys(MEMORY_ANNEX_PREFIX)
            .map_err(store_error)?
        {
            let bytes = store
                .read_annex(&key)
                .map_err(store_error)?
                .ok_or_else(|| store_error("annexe disparue"))?;
            let number_value = store
                .commit_number_annex(&key)
                .map_err(store_error)?;
            let text = key.trim_start_matches(MEMORY_ANNEX_PREFIX);
            let path =
                DataPath::parse(text).map_err(|e| ServiceError::Data(Box::new(e)))?;
            annexes.push((IdInstance::from_path(&path), bytes));
            freshness.annexes.insert(key, number_value);
        }
        let memory = ServiceMemory::since_annexes(&annexes)?;
        let mut data = BTreeMap::new();
        for key in store
            .annex_keys(DATA_ANNEX_PREFIX)
            .map_err(store_error)?
        {
            let bytes = store
                .read_annex(&key)
                .map_err(store_error)?
                .ok_or_else(|| store_error("annexe disparue"))?;
            let text = key.trim_start_matches(DATA_ANNEX_PREFIX);
            let path =
                DataPath::parse(text).map_err(|e| ServiceError::Data(Box::new(e)))?;
            data.insert(
                IdInstance::from_path(&path),
                String::from_utf8_lossy(&bytes).into_owned(),
            );
        }
        Ok(ServiceLoading {
            memory,
            data,
            freshness,
        })
    }

    async fn record(
        &self,
        plan: &PlanService,
        transaction: &IdTransaction,
    ) -> Result<AnnexesService, ServiceError> {
        if let Ok(mut g) = self.ids.lock() {
            g.push(*transaction);
        }
        if self.denial.load(Ordering::SeqCst) {
            return Err(ServiceError::MemoryStorage {
                reason: "disque refusé pour le test".to_owned(),
            });
        }
        plan_annexes(plan)
    }
}

/// Exécuteur au-dessus du banc (ce que `nos-server` réalise) : verrous d'instances (un verrou par clé,
/// pris dans l'ordre), planification, contrôle de fraîcheur puis application, annexe seule. Il note ce
/// qu'il reçoit.
struct ExecBench {
    bench: &'static Bench,
    settings: TransactionSettings,
    locks: Mutex<BTreeMap<String, Arc<tokio::sync::Mutex<()>>>>,
    events: Mutex<Vec<String>>,
    ids: Mutex<Vec<IdTransaction>>,
    id_annex_only: Mutex<Option<IdTransaction>>,
}

fn service(e: TxnError) -> ServiceError {
    ServiceError::Transaction(Box::new(e))
}

impl ExecBench {
    fn note(&self, event: String) {
        if let Ok(mut g) = self.events.lock() {
            g.push(event);
        }
    }

    fn events(&self) -> Vec<String> {
        self.events
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    fn ids(&self) -> Vec<IdTransaction> {
        self.ids.lock().map(|g| g.clone()).unwrap_or_default()
    }

    fn id_annex(&self) -> Option<IdTransaction> {
        self.id_annex_only.lock().map(|g| *g).unwrap_or_default()
    }

    fn ctx(&self) -> TransactionContext<'_, BenchConnector> {
        self.bench.ctx().with_settings(self.settings.clone())
    }

    /// Fraîcheur sous les verrous : copies des équipements et annexes lues par `compute`.
    fn check(&self, freshness: &ServiceFreshness) -> Result<(), ServiceError> {
        for (device, seen) in &freshness.copies {
            let id = DeviceId::new(device).map_err(|e| {
                ServiceError::InvalidDevice {
                    device: device.clone(),
                    reason: e.to_string(),
                }
            })?;
            let current = self
                .bench
                .store
                .read_config(&id, &self.bench.schema)
                .map_err(store_error)?
                .map(|c| c.version);
            if current != Some(*seen) {
                return Err(ServiceError::ServiceConflict {
                    element: format!("equipement {device}"),
                });
            }
        }
        for (key, seen) in &freshness.annexes {
            let current = self
                .bench
                .store
                .commit_number_annex(key)
                .map_err(store_error)?;
            if current != *seen {
                return Err(ServiceError::ServiceConflict {
                    element: format!("annexe {key}"),
                });
            }
        }
        Ok(())
    }
}

impl TransactionExecutor for ExecBench {
    type Guard = Vec<tokio::sync::OwnedMutexGuard<()>>;

    async fn lock_instances(&self, keys: &[String]) -> Result<Self::Guard, ServiceError> {
        self.note(format!("verrous {}", keys.join(",")));
        let mut guards = Vec::new();
        for key in keys {
            let lock = {
                let mut table = self.locks.lock().unwrap_or_else(|e| e.into_inner());
                Arc::clone(table.entry(key.clone()).or_default())
            };
            guards.push(lock.lock_owned().await);
        }
        Ok(guards)
    }

    fn schedule(
        &self,
        transaction: &Transaction,
        options: &OptionsTransaction,
        _annexes: &AnnexesService,
    ) -> Result<PlanTransaction, TxnError> {
        self.note("planifier".to_owned());
        if let Ok(mut g) = self.ids.lock() {
            g.push(transaction.id());
        }
        transaction.schedule(&self.ctx(), options)
    }

    async fn apply(
        &self,
        transaction: &Transaction,
        plan: &PlanTransaction,
        options: &OptionsTransaction,
        _annexes: &AnnexesService,
        freshness: &ServiceFreshness,
    ) -> Result<TransactionReport, ServiceError> {
        self.note("appliquer".to_owned());
        if let Ok(mut g) = self.ids.lock() {
            g.push(transaction.id());
        }
        self.check(freshness)?;
        let ctx = self.ctx();
        transaction
            .apply(&ctx, plan, options)
            .await
            .map_err(service)
    }

    async fn write_annex_only(
        &self,
        id: IdTransaction,
        options: &OptionsTransaction,
        annexes: &AnnexesService,
        freshness: &ServiceFreshness,
    ) -> Result<TransactionReport, ServiceError> {
        self.note("annexe_seule".to_owned());
        if let Ok(mut g) = self.id_annex_only.lock() {
            *g = Some(id);
        }
        self.check(freshness)?;
        let mut t = Transaction::new_value();
        for a in &annexes.writes {
            t.write_annex(&a.key, a.bytes.clone());
        }
        for key in &annexes.removals {
            t.remove_annex(key);
        }
        let ctx = self.ctx();
        let plan = t.schedule(&ctx, options).map_err(service)?;
        t.apply(&ctx, &plan, options).await.map_err(service)
    }
}

struct Workshop {
    bench: &'static Bench,
    cycle: CycleServices,
    exec: ExecBench,
    storage: BenchStorage,
}

impl Workshop {
    fn new(bench: &'static Bench) -> Workshop {
        Workshop::with_settings(bench, TransactionSettings::default())
    }

    fn with_settings(bench: &'static Bench, settings: TransactionSettings) -> Workshop {
        let schemas: Arc<dyn SchemasProvider> = Arc::clone(&bench.schemas) as _;
        Workshop {
            bench,
            cycle: CycleServices::new(vpn_registry(), schemas),
            exec: ExecBench {
                bench,
                settings,
                locks: Mutex::new(BTreeMap::new()),
                events: Mutex::new(Vec::new()),
                ids: Mutex::new(Vec::new()),
                id_annex_only: Mutex::new(None),
            },
            storage: BenchStorage {
                bench,
                denial: AtomicBool::new(false),
                ids: Mutex::new(Vec::new()),
            },
        }
    }

    fn options(&self) -> OptionsTransaction {
        OptionsTransaction::new_items("alice", "service vpn")
    }

    async fn memory(&self) -> ServiceMemory {
        ok(self.storage.do_load().await, "chargement").memory
    }

    /// Une opération complète, comme le ferait `nos-server` : verrous d'instances, chargement de la
    /// mémoire, copies, `compute`, fraîcheur, `apply`. Les verrous restent tenus jusqu'à la fin.
    async fn operate(
        &self,
        operations: &[OperationService],
        data: &DataTree,
    ) -> Result<(PlanService, ServiceResult), ServiceError> {
        let keys = self.cycle.lock_keys(data, operations)?;
        let _guard = self.exec.lock_instances(&keys).await?;
        let memory = self.storage.do_load().await?.memory;
        let configs = self.bench.configs();
        let plan = self.cycle.compute(&CycleEntry {
            data,
            configs: &configs,
            memory: &memory,
            operations,
        })?;
        let freshness = self.bench.freshness(&memory, operations, &plan);
        let outcome = self
            .cycle
            .apply(
                &plan,
                &self.exec,
                self.options(),
                &self.storage,
                &freshness,
            )
            .await?;
        Ok((plan, outcome))
    }

    /// Calcule seulement (copies et mémoire lues maintenant) : plan et fraîcheur vue.
    async fn compute(
        &self,
        operations: &[OperationService],
        data: &DataTree,
    ) -> Result<(PlanService, ServiceFreshness), ServiceError> {
        let memory = self.storage.do_load().await?.memory;
        let configs = self.bench.configs();
        let plan = self.cycle.compute(&CycleEntry {
            data,
            configs: &configs,
            memory: &memory,
            operations,
        })?;
        let freshness = self.bench.freshness(&memory, operations, &plan);
        Ok((plan, freshness))
    }
}

/// Un service `v1` sur `r1` et `r2`, interface `svc1`.
fn vpn_v1(mtu_r1: u32, mtu_r2: u32) -> Vpn {
    vpn(
        "v1",
        "vpn-a",
        &[("r1", "svc1", mtu_r1), ("r2", "svc1", mtu_r2)],
    )
}

fn departure_with_svc1(mtu: u32) -> Vec<(&'static str, &'static str, u32)> {
    vec![DEPARTURE[0], DEPARTURE[1], ("svc1", "vpn-a", mtu)]
}

// ---------------------------------------------------------------------------------------
// Création, modification, suppression
// ---------------------------------------------------------------------------------------

// exigence: NSO-SERVICE-CREATE-01
// exigence: NSO-SERVICE-MULTI-01
#[tokio::test]
async fn cycle_creation_two_devices() {
    let Some(ids) = parent_or_child("cycle_creation_two_devices") else {
        return;
    };
    let bench = Bench::create(ids, specs(2)).await;
    let at = Workshop::new(bench);
    let data = bench.data(&[vpn_v1(1400, 1400)]);
    let (plan, res) = ok(at.operate(&[create("v1")], &data).await, "création");
    // deux différences, une seule transaction
    assert_eq!(plan.touched_devices(), names(&["r1", "r2"]));
    assert_eq!(plan.differences().len(), 2);
    assert!(matches!(
        res.transaction,
        TransactionResult::WasApplied { .. }
    ));
    assert_eq!(bench.commits_config().len(), 1, "un seul commit de config");
    assert_eq!(
        at.exec
            .events()
            .iter()
            .filter(|e| *e == "appliquer")
            .count(),
        1
    );
    // les deux équipements et leur copie ont la config
    let expected = bench.conf(&departure_with_svc1(1400));
    for name in ["r1", "r2"] {
        assert!(bench.running(name) == expected, "{name} : running");
        assert!(bench.copy(name).tree == expected, "{name} : copie");
    }
    // la mémoire contient l'instance, dans le magasin et dans le résultat
    assert!(res.memory.contains(&id("v1")));
    let reread_entry = at.memory().await;
    assert!(
        reread_entry == res.memory,
        "la mémoire relue est celle du résultat"
    );
    assert_eq!(reread_entry.instances(), vec![id("v1")]);
    // les deux annexes de l'instance sont dans le magasin
    assert!(bench.annex(&memory_key("v1")).is_some());
    assert!(bench.annex(&data_key("v1")).is_some());
    assert!(bench.locks.state().is_empty());
}

// exigence: NSO-SERVICE-MODIFY-01
// exigence: NSO-SERVICE-MODIFY-02
// exigence: BRIEF-PERF-5
#[tokio::test]
async fn cycle_modification_delta_minimal() {
    let Some(ids) = parent_or_child("cycle_modification_delta_minimal") else {
        return;
    };
    let bench = Bench::create(ids, specs(2)).await;
    let at = Workshop::new(bench);
    ok(
        at.operate(&[create("v1")], &bench.data(&[vpn_v1(1400, 1400)]))
            .await,
        "création",
    );
    bench.clear_logs();
    // le paramètre ne change que la terminaison de r2
    let after = bench.data(&[vpn_v1(1400, 1450)]);
    let (plan, res) = ok(at.operate(&[modify("v1")], &after).await, "modification");
    assert_eq!(plan.touched_devices(), names(&["r2"]));
    assert!(matches!(
        res.transaction,
        TransactionResult::WasApplied { .. }
    ));
    // r1 : aucun message, aucun verrou, aucune connexion
    assert!(bench.sim("r1").log().is_empty(), "r1 n'a rien reçu");
    assert_eq!(bench.openings(), 1, "une seule connexion (r2)");
    // r2 : un seul edit-config, qui ne porte que la différence
    let editions = revisions_of(bench.sim("r2"));
    assert_eq!(editions.len(), 1);
    assert!(contains_bytes(&editions[0], b"1450"));
    for absent in ["vpn-a", "ancienne", "fibre", "eth1"] {
        assert!(
            !contains_bytes(&editions[0], absent.as_bytes()),
            "l'edit-config ne doit pas contenir {absent}"
        );
    }
    // état final
    let expected_r2 = bench.conf(&departure_with_svc1(1450));
    assert!(bench.running("r2") == expected_r2);
    assert!(bench.running("r1") == bench.conf(&departure_with_svc1(1400)));
}

// exigence: NSO-SERVICE-MODIFY-03
#[tokio::test]
async fn cycle_modification_without_change_nothing_to_do() {
    let Some(ids) = parent_or_child("cycle_modification_without_change_nothing_to_do") else {
        return;
    };
    let bench = Bench::create(ids, specs(2)).await;
    let at = Workshop::new(bench);
    let data = bench.data(&[vpn_v1(1400, 1400)]);
    ok(at.operate(&[create("v1")], &data).await, "création");
    bench.clear_logs();
    let events_before = at.exec.events().len();
    let commit_count = bench.commits().len();
    // mêmes données : plan vide, mémoire inchangée
    let (plan, res) = ok(at.operate(&[modify("v1")], &data).await, "modification");
    assert!(plan.is_empty());
    assert!(!plan.memory_modified());
    assert_eq!(res.transaction, TransactionResult::NothingToDo);
    assert!(res.report.is_none());
    // aucun appel à l'exécuteur après les verrous, aucun commit, rien envoyé
    assert_eq!(
        at.exec.events().len(),
        events_before + 1,
        "les verrous seulement"
    );
    assert_eq!(bench.commits().len(), commit_count);
    assert!(bench.no_message());
    assert_eq!(bench.openings(), 0);
}

// exigence: NSO-SERVICE-DELETE-01
// exigence: NSO-SERVICE-DELETE-03
// exigence: NSO-SERVICE-FASTMAP-04
#[tokio::test]
async fn cycle_deletion_reset_state() {
    let Some(ids) = parent_or_child("cycle_deletion_reset_state") else {
        return;
    };
    let bench = Bench::create(ids, specs(2)).await;
    let at = Workshop::new(bench);
    ok(
        at.operate(&[create("v1")], &bench.data(&[vpn_v1(1400, 1400)]))
            .await,
        "création",
    );
    assert!(bench.running("r1") != bench.departure());
    let (plan, res) = ok(
        at.operate(&[delete("v1")], &bench.data(&[])).await,
        "suppression",
    );
    assert_eq!(plan.touched_devices(), names(&["r1", "r2"]));
    assert!(matches!(
        res.transaction,
        TransactionResult::WasApplied { .. }
    ));
    // exactement les configs d'avant la création
    for name in ["r1", "r2"] {
        assert!(bench.running(name) == bench.departure(), "{name} : running");
        assert!(bench.copy(name).tree == bench.departure(), "{name} : copie");
    }
    // la mémoire et les deux annexes de l'instance ont disparu
    assert!(!res.memory.contains(&id("v1")));
    assert!(at.memory().await == ServiceMemory::new_value());
    assert!(
        bench.no_annex(),
        "annexes de mémoire et de données retirées"
    );
}

// exigence: NSO-SERVICE-DELETE-01
#[test]
fn cycle_deletion_instance_still_present_accepted() {
    let p = pure(&["r1", "r2"], vpn_registry());
    let configs = p.configs();
    let data = p.data(&[vpn_v1(1400, 1400)]);
    let creation = ok(
        p.compute(
            &data,
            &configs,
            &ServiceMemory::new_value(),
            &[create("v1")],
        ),
        "création",
    );
    let after_creation = with_targets(&configs, &creation);
    // la donnée est encore dans la vue : Supprimer l'accepte quand même (la vue n'est pas consultée)
    let deletion = ok(
        p.compute(
            &data,
            &after_creation,
            creation.memory_after(),
            &[delete("v1")],
        ),
        "suppression",
    );
    assert_eq!(with_targets(&after_creation, &deletion), configs);
    assert!(deletion.memory_after() == &ServiceMemory::new_value());
}

// exigence: NSO-SERVICE-CREATE-02
#[tokio::test]
async fn cycle_creation_identical_plan_empty() {
    let Some(ids) = parent_or_child("cycle_creation_identical_plan_empty") else {
        return;
    };
    let bench = Bench::create(ids, specs(2)).await;
    let at = Workshop::new(bench);
    let v1 = vpn("v1", "vpn-a", &[("r1", "svc1", 1400), ("r2", "svc1", 1400)]);
    ok(
        at.operate(&[create("v1")], &bench.data(&[v1])).await,
        "création de v1",
    );
    bench.clear_logs();
    let commits_before = bench.commits().len();
    let config_before = bench.commits_config().len();
    let ids_service_before = at.storage.identifiers().len();
    // v2 : mêmes effets que v1
    let v1 = vpn("v1", "vpn-a", &[("r1", "svc1", 1400), ("r2", "svc1", 1400)]);
    let v2 = vpn("v2", "vpn-a", &[("r1", "svc1", 1400), ("r2", "svc1", 1400)]);
    let data = bench.data(&[v1, v2]);
    let (plan, res) = ok(at.operate(&[create("v2")], &data).await, "création de v2");
    // plan vide d'équipements, mémoire modifiée
    assert!(plan.is_empty());
    assert!(plan.touched_devices().is_empty());
    assert!(plan.memory_modified());
    // aucune transaction vers un équipement : ni connexion, ni message, ni commit de config
    assert_eq!(bench.openings(), 0);
    assert!(bench.no_message());
    assert_eq!(bench.commits_config().len(), config_before);
    // un seul commit de plus, qui ne contient que les annexes de v2
    let commits = bench.commits();
    assert_eq!(commits.len(), commits_before + 1);
    assert!(commits[commits.len() - 1].devices.is_empty());
    assert!(matches!(
        res.transaction,
        TransactionResult::WasApplied { .. }
    ));
    assert!(res.report.is_some());
    assert!(bench.annex(&memory_key("v2")).is_some());
    assert!(bench.annex(&data_key("v2")).is_some());
    // identifiant de transaction neuf : celui du stockage, celui de l'exécuteur, celui du rapport
    let ids_storage = at.storage.identifiers();
    assert_eq!(ids_storage.len(), ids_service_before + 1);
    let new = ids_storage[ids_storage.len() - 1];
    assert_eq!(at.exec.id_annex(), Some(new));
    assert!(
        !at.exec.ids().contains(&new),
        "ce n'est l'identifiant d'aucune Transaction construite"
    );
    // la mémoire contient les deux instances, le nœud partagé est compté deux fois
    let reread_entry = at.memory().await;
    assert!(reread_entry == res.memory);
    assert_eq!(reread_entry.instances(), vec![id("v1"), id("v2")]);
    assert_eq!(reread_entry.counter("r1", &interface_path("svc1")), Some(2));
    assert_eq!(reread_entry.counter("r2", &interface_path("svc1")), Some(2));
}

// exigence: NSO-SERVICE-MODIFY-01
#[test]
fn cycle_conflict_modify_and_delete() {
    let p = pure(&["r1", "r2"], vpn_registry());
    let configs = p.configs();
    let data = p.data(&[vpn_v1(1400, 1400)]);
    let creation = ok(
        p.compute(
            &data,
            &configs,
            &ServiceMemory::new_value(),
            &[create("v1")],
        ),
        "création",
    );
    let configs_after = with_targets(&configs, &creation);
    let memory = creation.memory_after().clone();
    for operations in [
        [modify("v1"), delete("v1")],
        [delete("v1"), modify("v1")],
    ] {
        let e = failure(p.compute(&data, &configs_after, &memory, &operations));
        assert!(
            matches!(&e, ServiceError::OperationsConflict { instance } if *instance == id("v1")),
            "{e:?}"
        );
    }
    // rien n'a été calculé ni modifié
    assert!(memory == *creation.memory_after());
    assert_eq!(configs_after, with_targets(&configs, &creation));
}

// exigence: NSO-TXN-ATOMIQUE-09
// exigence: NSO-SERVICE-CREATE-01
#[tokio::test]
async fn cycle_local_commit_refused_nothing_sent() {
    let Some(ids) = parent_or_child("cycle_local_commit_refused_nothing_sent") else {
        return;
    };
    let bench = Bench::create(ids, specs(2)).await;
    let at = Workshop::new(bench);
    let last = ok(bench.store.last_commit(), "dernier commit");
    // mtu 9100 de r2 viole le `must` du modèle d'équipement
    let data = bench.data(&[vpn_v1(1400, 9100)]);
    let e = failure(at.operate(&[create("v1")], &data).await);
    match e {
        ServiceError::Transaction(t) => match *t {
            TxnError::DeviceValidationDenied { device, .. } => {
                assert_eq!(
                    device.as_str(),
                    "r2",
                    "l'erreur nomme l'équipement fautif"
                );
            }
            other => panic!("ValidationRefuseeEquipement attendue, obtenu {other:?}"),
        },
        other => panic!("Transaction attendue, obtenu {other:?}"),
    }
    // aucune connexion, aucun message, aucun commit, aucune annexe, mémoire inchangée
    assert_eq!(bench.openings(), 0);
    assert!(bench.no_message());
    assert_eq!(ok(bench.store.last_commit(), "dernier commit"), last);
    assert!(bench.no_annex());
    assert!(at.memory().await == ServiceMemory::new_value());
    assert!(bench.locks.state().is_empty());
}

// exigence: NSO-SERVICE-FASTMAP-03
#[test]
fn cycle_commutativity_creations() {
    let p = pure(&["r1", "r2"], vpn_registry());
    let configs = p.configs();
    // deux instances qui posent `mtu` différemment sur le même nœud
    let data = p.data(&[
        vpn("va", "d", &[("r1", "eth0", 1400)]),
        vpn("vb", "d", &[("r1", "eth0", 9000), ("r2", "svc1", 1300)]),
    ]);
    let memory = ServiceMemory::new_value();
    let direct = ok(
        p.compute(&data, &configs, &memory, &[create("va"), create("vb")]),
        "ordre direct",
    );
    let inverse = ok(
        p.compute(&data, &configs, &memory, &[create("vb"), create("va")]),
        "ordre inverse",
    );
    assert_eq!(direct.operations(), inverse.operations());
    assert_eq!(direct.operations(), [create("va"), create("vb")]);
    assert_eq!(direct.targets(), inverse.targets());
    assert!(direct.memory_after() == inverse.memory_after());
    assert_eq!(direct.warnings(), inverse.warnings());
    assert_eq!(direct.touched_devices(), inverse.touched_devices());
    for (device, difference) in direct.differences() {
        let other = present(inverse.differences().get(device), "différence");
        assert_eq!(difference.changes(), other.changes());
    }
    // la dernière instance (ordre des identifiants) l'emporte
    let expected = tree_conf(&p.eq, &[("eth0", "d", 9000), DEPARTURE[1]]);
    assert_eq!(direct.targets().get("r1"), Some(&expected));
}

// exigence: BRIEF-SIG-1
// exigence: NSO-SERVICE-FASTMAP-03
#[tokio::test]
async fn cycle_preview_equal_send() {
    let Some(ids) = parent_or_child("cycle_preview_equal_send") else {
        return;
    };
    let bench = Bench::create(ids, specs(2)).await;
    let at = Workshop::new(bench);
    let data = bench.data(&[vpn_v1(1400, 1400)]);
    let (plan, freshness) = ok(at.compute(&[create("v1")], &data).await, "calcul");
    let annexes = ok(plan_annexes(&plan), "annexes du plan");
    // l'aperçu : planifier deux fois donne la même empreinte et les mêmes charges
    let preview = ok(
        at.cycle.schedule(&plan, &at.exec, &at.options(), &annexes),
        "aperçu",
    );
    let other = ok(
        at.cycle.schedule(&plan, &at.exec, &at.options(), &annexes),
        "second aperçu",
    );
    assert_eq!(preview.fingerprint, other.fingerprint);
    assert_eq!(preview.devices.len(), 2);
    for (a, b) in preview.devices.iter().zip(&other.devices) {
        assert!(!a.plan.load.is_empty());
        assert_eq!(a.plan.load, b.plan.load);
    }
    // les annexes sont portées dès la planification
    let mut keys: Vec<String> = annexes.writes.iter().map(|a| a.key.clone()).collect();
    keys.sort();
    let scopes: Vec<String> = preview.annexes().into_iter().map(|(c, _)| c).collect();
    assert_eq!(scopes, keys);
    assert_eq!(bench.openings(), 0, "planifier ne se connecte à rien");
    assert!(bench.no_message());
    // une empreinte attendue différente est refusée avant toute connexion
    let (plan_other, _) = ok(
        at.compute(&[create("v1")], &bench.data(&[vpn_v1(1500, 1500)]))
            .await,
        "autre plan",
    );
    let fingerprint_other = ok(
        at.cycle.schedule(
            &plan_other,
            &at.exec,
            &at.options(),
            &ok(plan_annexes(&plan_other), "annexes"),
        ),
        "autre aperçu",
    )
    .fingerprint;
    let mut options = at.options();
    options.fingerprint_expected = Some(fingerprint_other);
    let e = failure(
        at.cycle
            .apply(&plan, &at.exec, options, &at.storage, &freshness)
            .await,
    );
    assert!(
        matches!(&e, ServiceError::Transaction(t) if matches!(**t, TxnError::DifferentFingerprint { .. })),
        "{e:?}"
    );
    assert_eq!(bench.openings(), 0);
    assert!(bench.no_message());
    // l'empreinte vue est acceptée ; ce qui part est exactement ce qui a été annoncé
    let mut options = at.options();
    options.fingerprint_expected = Some(preview.fingerprint);
    let res = ok(
        at.cycle
            .apply(&plan, &at.exec, options, &at.storage, &freshness)
            .await,
        "application",
    );
    assert!(matches!(
        res.transaction,
        TransactionResult::WasApplied { .. }
    ));
    for announcement in &preview.devices {
        let name = announcement.sequence.device.as_str();
        let editions = revisions_of(bench.sim(name));
        assert_eq!(editions.len(), 1, "{name} : un seul edit-config");
        assert!(
            contains_bytes(&editions[0], &announcement.plan.load),
            "{name} : la charge annoncée est celle qui est envoyée, octet pour octet"
        );
    }
}

// exigence: NSO-SERVICE-MODIFY-04
#[test]
fn cycle_concurrent_write_warning() {
    let p = pure(&["r1", "r2"], vpn_registry());
    let configs = p.configs();
    let data = p.data(&[
        vpn("va", "d", &[("r1", "eth0", 1400)]),
        vpn("vb", "d", &[("r1", "eth0", 9000)]),
    ]);
    let plan = ok(
        p.compute(
            &data,
            &configs,
            &ServiceMemory::new_value(),
            &[create("vb"), create("va")],
        ),
        "calcul",
    );
    // la dernière (ordre des identifiants) l'emporte
    let expected = tree_conf(&p.eq, &[("eth0", "d", 9000), DEPARTURE[1]]);
    assert_eq!(plan.targets().get("r1"), Some(&expected));
    // un avertissement par nœud en conflit, avec les deux instances
    match plan.warnings() {
        [
            ServiceWarning::ConcurrentWrite {
                device,
                path,
                instances,
            },
        ] => {
            assert_eq!(device, "r1");
            assert!(path.to_string().ends_with("mtu"), "{path}");
            assert_eq!(instances, &vec![id("va"), id("vb")]);
        }
        other => panic!("un seul avertissement attendu, obtenu {other:?}"),
    }
}

// exigence: BRIEF-SIG-1
// exigence: NSO-SERVICE-FASTMAP-03
#[tokio::test]
async fn cycle_pure_calculation_without_entry_output() {
    let Some(ids) = parent_or_child("cycle_pure_calculation_without_entry_output") else {
        return;
    };
    let bench = Bench::create(ids, specs(2)).await;
    let at = Workshop::new(bench);
    let data = bench.data(&[vpn_v1(1400, 1400)]);
    let configs = bench.configs();
    let memory = ServiceMemory::new_value();
    let last = ok(bench.store.last_commit(), "dernier commit");
    let prior = configs.clone();
    let operations = [create("v1")];
    let plan = ok(
        at.cycle.compute(&CycleEntry {
            data: &data,
            configs: &configs,
            memory: &memory,
            operations: &operations,
        }),
        "calcul",
    );
    assert_eq!(plan.touched_devices(), names(&["r1", "r2"]));
    // ni connexion, ni message, ni écriture au magasin, entrées inchangées
    assert_eq!(bench.openings(), 0);
    assert!(bench.no_message());
    assert_eq!(ok(bench.store.last_commit(), "dernier commit"), last);
    assert!(bench.no_annex());
    assert_eq!(configs, prior);
    assert!(memory == ServiceMemory::new_value());
    assert!(at.exec.events().is_empty());
    assert!(bench.running("r1") == bench.departure());
}

// exigence: NSO-SERVICE-MULTI-01
#[test]
fn cycle_unknown_device() {
    // le template vise r9, absent de la vue des équipements
    let p = pure(&["r1"], vpn_registry());
    let configs = p.configs();
    let prior = configs.clone();
    let data = p.data(&[vpn(
        "v1",
        "vpn-a",
        &[("r1", "svc1", 1400), ("r9", "svc1", 1400)],
    )]);
    let memory = ServiceMemory::new_value();
    let e = failure(p.compute(&data, &configs, &memory, &[create("v1")]));
    assert!(
        matches!(&e, ServiceError::AbsentDeviceSchema { device } if device == "r9"),
        "{e:?}"
    );
    // rien n'est gardé
    assert_eq!(configs, prior);
    assert!(memory == ServiceMemory::new_value());
}

// exigence: NSO-SERVICE-MAPPING-06
// exigence: NSO-SERVICE-MAPPING-08
#[test]
fn cycle_callback_rust_used() {
    let callback = Arc::new(TestCallback {
        calls: AtomicUsize::new(0),
        instances: Mutex::new(Vec::new()),
        failure: AtomicBool::new(false),
    });
    let registry = ServicePointRegistry::new();
    ok(
        registry.record("cb-p1", Implementation::Callback(Arc::clone(&callback) as _)),
        "enregistrement du rappel",
    );
    let p = pure(&["r1"], Arc::new(registry));
    let configs = p.configs();
    let data = data_cb(&p.svc, &["c1"]);
    let operation = OperationService::Create {
        instance: id_cb("c1"),
        point: "cb-p1".to_owned(),
    };
    let memory = ServiceMemory::new_value();
    // appelé une fois, avec le contexte de l'instance ; ses effets sont appliqués
    let plan = ok(
        p.compute(
            &data,
            &configs,
            &memory,
            std::slice::from_ref(&operation),
        ),
        "calcul",
    );
    assert_eq!(callback.calls.load(Ordering::SeqCst), 1);
    let views = callback
        .instances
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    assert_eq!(views, vec![id_cb("c1").text().to_owned()]);
    assert_eq!(plan.touched_devices(), names(&["r1"]));
    let target = present(plan.targets().get("r1"), "cible de r1");
    let mtu = target
        .obtain(&path("/nos-wp316t:conf/interface[nom='cb1']/mtu"))
        .and_then(|v| v.value().cloned());
    assert_eq!(mtu, Some(DataValue::Uint32(1234)));
    // un rappel qui échoue : RappelEchoue, aucun effet, aucun plan
    callback.failure.store(true, Ordering::SeqCst);
    let e = failure(p.compute(&data, &configs, &memory, &[operation]));
    assert!(
        matches!(&e, ServiceError::CallbackFailed { point, .. } if point == "cb-p1"),
        "{e:?}"
    );
    assert_eq!(callback.calls.load(Ordering::SeqCst), 2);
    assert!(memory == ServiceMemory::new_value());
}

// exigence: NSO-SERVICE-CREATE-01
// exigence: NSO-SERVICE-MODIFY-01
#[test]
fn cycle_service_point_and_lock_keys() {
    let p = pure(&["r1"], vpn_registry());
    let data = p.data(&[vpn("va", "d", &[("r1", "svc1", 1400)])]);
    // clés triées, sans doublon, `service:<point>/<instance>` ; le point est celui du schéma
    let keys = ok(
        p.cycle.lock_keys(
            &data,
            &[create("vb"), create("va"), delete("vc"), create("va")],
        ),
        "clés de verrou",
    );
    let expected: Vec<String> = ["va", "vb", "vc"]
        .iter()
        .map(|n| format!("service:vpn-p1/{}", id(n).text()))
        .collect();
    assert_eq!(keys, expected);
    // un point d'opération différent de celui du schéma : PointServiceInconnu, au verrou comme au calcul
    let other_point = OperationService::Create {
        instance: id("va"),
        point: "cb-p1".to_owned(),
    };
    let e = failure(
        p.cycle
            .lock_keys(&data, std::slice::from_ref(&other_point)),
    );
    assert!(
        matches!(&e, ServiceError::UnknownServicePoint { point } if point == "cb-p1"),
        "{e:?}"
    );
    let e = failure(p.compute(
        &data,
        &p.configs(),
        &ServiceMemory::new_value(),
        &[other_point],
    ));
    assert!(
        matches!(&e, ServiceError::UnknownServicePoint { point } if point == "cb-p1"),
        "{e:?}"
    );
}

// ---------------------------------------------------------------------------------------
// Refus d'un équipement, copie périmée, opérations concurrentes
// ---------------------------------------------------------------------------------------

// exigence: NSO-TXN-ATOMIQUE-01
// exigence: NSO-SERVICE-MULTI-01
#[tokio::test]
async fn cycle_one_device_refused_all_restored() {
    let Some(ids) = parent_or_child("cycle_one_device_refused_all_restored") else {
        return;
    };
    let denial = Failure {
        trigger: Trigger::Operation("edit-config".to_owned()),
        effect: Effect::RpcError {
            tag: TagError::InvalidValue,
            message: "refusé pour le test".to_owned(),
        },
        repetition: Repetition::Once,
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1"),
            Spec::new("r2").with_failures(vec![denial]),
        ],
    )
    .await;
    let at = Workshop::new(bench);
    let e = failure(
        at.operate(&[create("v1")], &bench.data(&[vpn_v1(1400, 1400)]))
            .await,
    );
    match e {
        ServiceError::Transaction(t) => match *t {
            TxnError::DeviceFailure { device, .. } => {
                assert_eq!(device.as_str(), "r2");
            }
            other => panic!("EchecEquipement attendue, obtenu {other:?}"),
        },
        other => panic!("Transaction attendue, obtenu {other:?}"),
    }
    // r1 est revenu à sa config d'avant, r2 n'a rien gardé ; mémoire non enregistrée ; pas de commit
    for name in ["r1", "r2"] {
        assert!(bench.running(name) == bench.departure(), "{name} : running");
        assert!(bench.copy(name).tree == bench.departure(), "{name} : copie");
    }
    assert!(bench.commits_config().is_empty());
    assert!(bench.no_annex());
    assert!(at.memory().await == ServiceMemory::new_value());
    assert!(bench.locks.state().is_empty());
}

// exigence: NSO-TXN-ATOMIQUE-09
// exigence: BRIEF-TEST-1
#[tokio::test]
async fn cycle_expired_copy_conflict_nothing_written() {
    let Some(ids) = parent_or_child("cycle_expired_copy_conflict_nothing_written") else {
        return;
    };
    let bench = Bench::create(ids, specs(2)).await;
    let at = Workshop::new(bench);
    ok(
        at.operate(&[create("v1")], &bench.data(&[vpn_v1(1400, 1400)]))
            .await,
        "création",
    );
    // le plan de la modification est calculé sur les copies d'aujourd'hui
    let (plan, freshness) = ok(
        at.compute(&[modify("v1")], &bench.data(&[vpn_v1(1450, 1450)]))
            .await,
        "calcul",
    );
    assert_eq!(plan.touched_devices(), names(&["r1", "r2"]));
    // puis la copie de r1 change hors du cycle de service (synchronisation, retour en arrière...)
    bench.writing_out_of_service(
        "r1",
        &[
            DEPARTURE[0],
            ("eth1", "hors-bande", 1500),
            ("svc1", "vpn-a", 1400),
        ],
    )
    .await;
    let memory_before = at.memory().await;
    let annex_before = ok(
        bench.store.commit_number_annex(&memory_key("v1")),
        "numéro",
    );
    let commits_before = bench.commits().len();
    bench.clear_logs();
    let e = failure(
        at.cycle
            .apply(&plan, &at.exec, at.options(), &at.storage, &freshness)
            .await,
    );
    assert!(
        matches!(&e, ServiceError::ServiceConflict { element } if element.contains("r1")),
        "{e:?}"
    );
    // rien n'est écrit ni envoyé : ni commit, ni annexe, ni message
    assert_eq!(bench.commits().len(), commits_before);
    assert!(bench.no_message());
    assert_eq!(bench.openings(), 0);
    assert!(at.memory().await == memory_before);
    assert_eq!(
        ok(
            bench.store.commit_number_annex(&memory_key("v1")),
            "numéro"
        ),
        annex_before
    );
    assert!(bench.running("r2") == bench.conf(&departure_with_svc1(1400)));
    assert!(bench.locks.state().is_empty());
}

// exigence: NSO-TXN-ATOMIQUE-09
// exigence: NSO-SERVICE-MODIFY-01
#[tokio::test]
async fn cycle_two_calculations_without_lock_second_is_refused() {
    let Some(ids) = parent_or_child("cycle_two_calculations_without_lock_second_is_refused") else {
        return;
    };
    let bench = Bench::create(ids, specs(2)).await;
    let at = Workshop::new(bench);
    ok(
        at.operate(&[create("v1")], &bench.data(&[vpn_v1(1400, 1400)]))
            .await,
        "création",
    );
    // deux opérations sur la même instance calculées sur le même état, sans se sérialiser
    let (plan_a, fraicheur_a) = ok(
        at.compute(&[modify("v1")], &bench.data(&[vpn_v1(1450, 1450)]))
            .await,
        "calcul A",
    );
    let (plan_b, fraicheur_b) = ok(
        at.compute(&[modify("v1")], &bench.data(&[vpn_v1(1480, 1480)]))
            .await,
        "calcul B",
    );
    ok(
        at.cycle
            .apply(&plan_a, &at.exec, at.options(), &at.storage, &fraicheur_a)
            .await,
        "application de A",
    );
    let commits_after_a = bench.commits().len();
    let memory_after_a = at.memory().await;
    let e = failure(
        at.cycle
            .apply(&plan_b, &at.exec, at.options(), &at.storage, &fraicheur_b)
            .await,
    );
    assert!(matches!(e, ServiceError::ServiceConflict { .. }), "{e:?}");
    // l'état est celui de A, en entier
    assert_eq!(bench.commits().len(), commits_after_a);
    assert!(at.memory().await == memory_after_a);
    for name in ["r1", "r2"] {
        assert!(
            bench.running(name) == bench.conf(&departure_with_svc1(1450)),
            "{name}"
        );
        assert!(
            bench.copy(name).tree == bench.conf(&departure_with_svc1(1450)),
            "{name}"
        );
    }
}

// exigence: NSO-SERVICE-MODIFY-01
// exigence: NSO-TXN-ATOMIQUE-01
#[tokio::test]
async fn cycle_two_concurrent_operations_same_instance_serialized() {
    let Some(ids) =
        parent_or_child("cycle_two_concurrent_operations_same_instance_serialized")
    else {
        return;
    };
    let bench = Bench::create(ids, specs(2)).await;
    let at = Workshop::new(bench);
    ok(
        at.operate(&[create("v1")], &bench.data(&[vpn_v1(1400, 1400)]))
            .await,
        "création",
    );
    // deux modifications de la même instance en même temps : le verrou de l'instance les sérialise,
    // la seconde recalcule sur l'état de la première (pas de conflit de fraîcheur)
    let data_a = bench.data(&[vpn_v1(1450, 1450)]);
    let data_b = bench.data(&[vpn_v1(1480, 1480)]);
    let operations = [modify("v1")];
    let (a, b) = tokio::join!(
        at.operate(&operations, &data_a),
        at.operate(&operations, &data_b)
    );
    ok(a, "opération A");
    ok(b, "opération B");
    // création + deux modifications, chacune en un commit de config
    assert_eq!(bench.commits_config().len(), 3);
    // l'état final est celui d'une des deux opérations, en entier, partout, mémoire cohérente
    let ultimate_a = bench.conf(&departure_with_svc1(1450));
    let ultimate_b = bench.conf(&departure_with_svc1(1480));
    let r1 = bench.running("r1");
    assert!(r1 == ultimate_a || r1 == ultimate_b, "valeur mélangée");
    assert!(bench.running("r2") == r1);
    assert!(bench.copy("r1").tree == r1);
    assert!(bench.copy("r2").tree == r1);
    let memory = at.memory().await;
    assert_eq!(memory.instances(), vec![id("v1")]);
    assert_eq!(memory.counter("r1", &interface_path("svc1")), Some(1));
    // les deux opérations ont pris le même verrou fin d'instance
    let key = format!("service:vpn-p1/{}", id("v1").text());
    let locks: Vec<String> = at
        .exec
        .events()
        .into_iter()
        .filter(|e| e.starts_with("verrous"))
        .collect();
    assert_eq!(locks.len(), 3);
    assert!(locks.iter().all(|v| *v == format!("verrous {key}")));
    assert!(bench.locks.state().is_empty());
}

// ---------------------------------------------------------------------------------------
// Pannes
// ---------------------------------------------------------------------------------------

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

/// Lance la création de `v1` (r1 et r2) dans une tâche, attend la condition, puis l'abandonne
/// brutalement (sans fin propre, comme un processus qui meurt).
async fn abrupt_stop_creation(bench: &'static Bench, condition: Condition) {
    let data = bench.data(&[vpn_v1(1400, 1400)]);
    let task = tokio::spawn(async move {
        let at = Workshop::new(bench);
        let _ = at.operate(&[create("v1")], &data).await;
    });
    wait(&condition).await;
    assert!(
        condition(),
        "la condition de l'arrêt brutal n'est jamais venue"
    );
    task.abort();
    let _ = task.await;
}

/// Nouveau contexte sur le même magasin (le processus a redémarré) : reprise des transactions.
async fn resumption(bench: &'static Bench) {
    let ctx = TransactionContext::new(
        &bench.store,
        &bench.connector,
        leak(LockManager::new()),
        &bench.provider,
        &bench.clock,
    );
    ok(
        resume_transactions(&ctx, "alice", false).await,
        "reprise",
    );
}

/// Les équipements sont-ils « en phase » avec leur copie ?
async fn in_phase(bench: &'static Bench, name: &str) -> bool {
    let eq = present(
        ok(
            Inventory::on(&bench.store).obtain(&bench.id(name)),
            "obtenir l'équipement",
        ),
        "équipement déclaré",
    );
    let report = ok(
        verify_drifts(&bench.connector, &eq, None, &bench.schema, &bench.store).await,
        "vérification des écarts",
    );
    report.state == SyncState::InPhase
}

/// L'équipement et sa copie sont à la config de départ.
fn has_copied(bench: &Bench, name: &str) -> bool {
    bench.running(name) == bench.departure() && bench.copy(name).tree == bench.departure()
}

// exigence: BRIEF-TEST-6
// exigence: NSO-TXN-ATOMIQUE-09
#[tokio::test]
async fn failure_abrupt_stop_during_creation_then_resumption() {
    let Some(ids) = parent_or_child("failure_abrupt_stop_during_creation_then_resumption") else {
        return;
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1"),
            // le commit provisoire de r2 reste sans réponse : la tâche est abandonnée à cet instant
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
    abrupt_stop_creation(bench, received).await;
    // verrous fins rendus, marqueurs encore ouverts, rien en config, aucune mémoire
    assert!(bench.locks.state().is_empty(), "verrous rendus au drop");
    assert_eq!(unfinished_names(bench), ["r1", "r2"]);
    assert!(bench.commits_config().is_empty());
    assert!(bench.no_annex());
    // nouveau contexte sur le même magasin, puis reprise : revenir à la copie
    resumption(bench).await;
    for name in ["r1", "r2"] {
        assert!(has_copied(bench, name), "{name} : revenu à la copie");
        assert!(in_phase(bench, name).await, "{name} : en phase");
    }
    assert!(unfinished_names(bench).is_empty(), "marqueurs clos");
    assert!(bench.commits_config().is_empty());
    assert!(
        bench.no_annex(),
        "aucune mémoire d'instance enregistrée"
    );
    assert!(Workshop::new(bench).memory().await == ServiceMemory::new_value());
}

// exigence: BRIEF-TEST-6
// exigence: NSO-TXN-ATOMIQUE-09
#[tokio::test]
async fn failure_abrupt_stop_during_confirmation_then_resumption() {
    let Some(ids) = parent_or_child("failure_abrupt_stop_during_confirmation_then_resumption") else {
        return;
    };
    // les confirmations sont appliquées, mais leurs réponses n'arrivent jamais : le serveur meurt avant
    // d'avoir pu écrire le commit final (le premier déclencheur consomme le commit provisoire, le
    // second frappe la confirmation)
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
    let applied_all: Condition = {
        let (s1, s2) = (bench.sim("r1"), bench.sim("r2"));
        Arc::new(move || {
            [s1, s2].iter().all(|s| {
                ops_of(s).iter().any(|o| o == "commit-confirmation")
                    && s.confirmation_pending().is_none()
            })
        })
    };
    abrupt_stop_creation(bench, applied_all).await;
    // les deux équipements ont la config voulue, la copie ne l'a pas : pas de commit final, pas d'annexe
    assert!(bench.commits_config().is_empty());
    assert!(bench.no_annex());
    for name in ["r1", "r2"] {
        assert!(
            bench.running(name) == bench.conf(&departure_with_svc1(1400)),
            "{name}"
        );
        assert!(
            bench.copy(name).tree == bench.departure(),
            "{name} : copie inchangée"
        );
    }
    assert_eq!(unfinished_names(bench), ["r1", "r2"]);
    resumption(bench).await;
    for name in ["r1", "r2"] {
        assert!(has_copied(bench, name), "{name} : revenu à la copie");
        assert!(in_phase(bench, name).await, "{name} : en phase");
    }
    assert!(unfinished_names(bench).is_empty(), "marqueurs clos");
    assert!(bench.commits_config().is_empty());
    assert!(bench.no_annex());
    assert!(Workshop::new(bench).memory().await == ServiceMemory::new_value());
}

// exigence: BRIEF-TEST-6
// exigence: NSO-TXN-ATOMIQUE-09
#[tokio::test]
async fn failure_abrupt_stop_during_preparation_then_resumption() {
    let Some(ids) = parent_or_child("failure_abrupt_stop_during_preparation_then_resumption") else {
        return;
    };
    let bench = Bench::create(ids, specs(2)).await;
    // r2 n'est pas encore connecté quand r1 a fini sa préparation : l'arrêt tombe entre les deux
    bench.retain("r2", Arc::new(|| false));
    abrupt_stop_creation(bench, bench.condition_prepare("r1")).await;
    assert!(bench.commits_config().is_empty());
    assert!(bench.no_annex());
    resumption(bench).await;
    for name in ["r1", "r2"] {
        assert!(has_copied(bench, name), "{name} : rien n'a changé");
    }
    assert!(unfinished_names(bench).is_empty());
    assert!(bench.commits_config().is_empty());
    assert!(bench.no_annex());
    assert!(Workshop::new(bench).memory().await == ServiceMemory::new_value());
}

// exigence: BRIEF-TEST-6
// exigence: NSO-TXN-ATOMIQUE-01
#[tokio::test]
async fn failure_outage_network_during_commit() {
    let Some(ids) = parent_or_child("failure_outage_network_during_commit") else {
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
    let at = Workshop::new(bench);
    let e = failure(
        at.operate(&[create("v1")], &bench.data(&[vpn_v1(1400, 1400)]))
            .await,
    );
    assert!(
        matches!(&e, ServiceError::Transaction(t) if matches!(**t, TxnError::DeviceFailure { .. })),
        "{e:?}"
    );
    // abandon : tout est revenu, la copie est celle d'avant, aucune mémoire
    for name in ["r1", "r2"] {
        assert!(has_copied(bench, name), "{name} : revenu à la copie");
    }
    assert!(bench.sim("r2").confirmation_pending().is_none());
    assert!(bench.commits_config().is_empty());
    assert!(bench.no_annex());
    assert!(at.memory().await == ServiceMemory::new_value());
    assert!(bench.locks.state().is_empty());
}

// exigence: BRIEF-TEST-6
// exigence: NSO-TXN-ATOMIQUE-09
#[tokio::test]
async fn failure_device_silent_timeout_abandon() {
    let Some(ids) = parent_or_child("failure_device_silent_timeout_abandon") else {
        return;
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1"),
            Spec::new("r2").with_failures(vec![failing_step(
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
    let at = Workshop::with_settings(bench, settings);
    let e = failure(
        at.operate(&[create("v1")], &bench.data(&[vpn_v1(1400, 1400)]))
            .await,
    );
    match e {
        ServiceError::Transaction(t) => match *t {
            TxnError::DeviceFailure {
                device, source, ..
            } => {
                assert_eq!(
                    device.as_str(),
                    "r2",
                    "l'erreur nomme l'équipement muet"
                );
                assert!(
                    matches!(source.cause(), ConnectionError::TimeoutExceeded { duration, .. }
                        if *duration == Duration::from_millis(500)),
                    "{source:?}"
                );
            }
            other => panic!("EchecEquipement attendue, obtenu {other:?}"),
        },
        other => panic!("Transaction attendue, obtenu {other:?}"),
    }
    for name in ["r1", "r2"] {
        assert!(has_copied(bench, name), "{name} : revenu à la copie");
    }
    assert!(bench.commits_config().is_empty());
    assert!(bench.no_annex());
    assert!(at.memory().await == ServiceMemory::new_value());
    assert!(bench.locks.state().is_empty());
}

// exigence: BRIEF-TEST-6
// exigence: NSO-TXN-ATOMIQUE-09
#[tokio::test]
async fn failure_storage_memory_refused_abandoned_all() {
    let Some(ids) = parent_or_child("failure_storage_memory_refused_abandoned_all") else {
        return;
    };
    let bench = Bench::create(ids, specs(2)).await;
    let at = Workshop::new(bench);
    at.storage.denial.store(true, Ordering::SeqCst);
    let e = failure(
        at.operate(&[create("v1")], &bench.data(&[vpn_v1(1400, 1400)]))
            .await,
    );
    assert!(matches!(e, ServiceError::MemoryStorage { .. }), "{e:?}");
    // le refus est rendu avant toute connexion : tous les équipements sont intacts, aucun commit
    assert_eq!(bench.openings(), 0);
    assert!(bench.no_message());
    for name in ["r1", "r2"] {
        assert!(has_copied(bench, name), "{name} : intact");
    }
    assert!(bench.commits_config().is_empty());
    assert!(bench.commits().is_empty());
    // la mémoire du stockage est celle d'avant
    assert!(bench.no_annex());
    assert!(at.memory().await == ServiceMemory::new_value());
    assert!(bench.locks.state().is_empty());
}
