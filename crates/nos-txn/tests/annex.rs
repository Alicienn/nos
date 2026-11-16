//! Tests d'acceptation (WP325T) : annexes de transaction (`nos-txn`). Une annexe est un jeu d'octets
//! opaque (la mémoire d'un service) écrit dans le **commit final unique** de la transaction, après les
//! configs, jamais envoyé à un équipement, jamais écrit si la transaction n'aboutit pas (contrat WP302
//! §5.3 et §12 ; spec WP325T).
//!
//! Écarts de forme avec la spec de WP325T, dus à des fichiers qu'on ne peut pas casser :
//!
//! - les annexes se déclarent sur la `Transaction` (`write_annex`, `remove_annex`) et non sur
//!   `OptionsTransaction` (littéral de structure dans `nos-server`) ;
//! - le refus de `confirmed` avec une annexe est `TxnError::InvalidSettings { field: "confirmed" }`
//!   (une nouvelle variante casserait le `match` exhaustif de `nos-north`) ;
//! - le contenu du commit final se lit par `detail_commit` (équipements) et `commit_annexes`
//!   (annexes, listées après les configs).
//!
//! Montage : celui de WP216T (simulateur J2 de `nos-testkit`, SSH réel local), réduit aux équipements
//! de type A. Chaque test relance le binaire sur lui seul pour poser les identifiants dans
//! l'environnement de l'enfant.

use std::collections::BTreeMap;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nos_connect::errors::ConnectionError;
use nos_connect::netconf_client::DeviceSession;
use nos_connect::netconf_client::{
    Capabilities, ClientNetconf, Connector, NetconfConnector, ExchangeObserver,
};
use nos_connect::netconf_transport::{Authentication, SshTarget, Secret, HostVerification};
use nos_connect::profile::{DeviceProfile, EffectiveSettings};
use nos_data::tree::{DataTree, IdDatastore};
use nos_data::path::DataPath;
use nos_data::codec_xml::{DecodingOptions, decoder_xml};
use nos_devices::inventory::{Device, Inventory, CredentialsSource};
use nos_devices::sync::sync_from;
use nos_store::history_log::{LogFilter, CommitSummary};
use nos_store::engine::{ConfigStored, Timestamp, DeviceId, Store, CommitNumber};
use nos_testkit::sim_behaviors::{Trigger, Effect, OperationStep, Failure, Repetition};
use nos_testkit::sim_netconf::{
    Authentication as AuthSim, ConfigSimulator, ModuleYang, SimulatorHandle, Direction, Simulator,
};
use nos_testkit::sim_store::{Datastore, NS_NETCONF_BASE, NodeXml, LightSchema, TagError};
use nos_txn::errors::TxnError;
use nos_txn::plan::ModificationTarget;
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
    ids: Credentials,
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
            ids,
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

/// Octets d'annexe reconnaissables : ils ne doivent jamais apparaître dans un message d'équipement.
const SECRET: &[u8] = b"ANNEXE-NE-JAMAIS-ENVOYEE";

// ---------------------------------------------------------------------------------------
// Écriture dans le commit final
// ---------------------------------------------------------------------------------------

// exigence: NSO-SERVICE-FASTMAP-02
#[tokio::test]
async fn txn_annex_written_in_final_commit() {
    let Some(ids) = parent_or_child("txn_annex_written_in_final_commit") else {
        return;
    };
    let bench = Bench::create(ids, specs(2)).await;
    let txn = bench.transaction(
        &[
            ("r1", config_of("nouvelle-r1")),
            ("r2", config_of("nouvelle-r2")),
        ],
        &[("services.memoire", Some(b"memoire"))],
    );
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    let report = succeeded(txn.apply(&ctx, &plan, &options).await);
    let version = version_of(&report);

    assert_eq!(bench.annex("services.memoire"), Some(b"memoire".to_vec()));
    // un seul commit de config, celui qui écrit aussi l'annexe et les deux configs
    let commits = bench.commits_config();
    assert_eq!(commits.len(), 1);
    assert_eq!(commits[0].number_value, version);
    assert_eq!(
        ok(
            bench.store.commit_number_annex("services.memoire"),
            "numéro de l'annexe"
        ),
        Some(version)
    );
    assert_eq!(bench.copy("r1").version, version);
    assert_eq!(bench.copy("r2").version, version);
}

// exigence: BRIEF-SIG-1
#[tokio::test]
async fn txn_annex_final_commit_order_config_then_annexes() {
    let Some(ids) = parent_or_child("txn_annex_final_commit_order_config_then_annexes") else {
        return;
    };
    let bench = Bench::create(ids, specs(2)).await;
    let txn = bench.transaction(
        &[
            ("r2", config_of("nouvelle-r2")),
            ("r1", config_of("nouvelle-r1")),
        ],
        &[("b", Some(b"deux")), ("a", Some(b"un"))],
    );
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    let version = version_of(&succeeded(txn.apply(&ctx, &plan, &options).await));

    let detail = present(
        ok(bench.store.detail_commit(version, &bench.schema), "détail"),
        "commit final",
    );
    // les configs d'abord, par nom d'équipement ; les annexes ensuite, par clé
    let names: Vec<String> = detail
        .changes
        .iter()
        .map(|c| c.device().as_str().to_owned())
        .collect();
    assert_eq!(names, ["r1", "r2"]);
    let annexes = bench.commit_annexes(version);
    let expected = |key: &str, bytes: &[u8]| nos_store::format::RecordedAnnex {
        key: key.to_owned(),
        bytes: Some(bytes.to_vec()),
    };
    assert_eq!(annexes, vec![expected("a", b"un"), expected("b", b"deux")]);
}

// exigence: NSO-TXN-ATOMIQUE-01
#[tokio::test]
async fn txn_annex_empty_plan_written_only() {
    let Some(ids) = parent_or_child("txn_annex_empty_plan_written_only") else {
        return;
    };
    let bench = Bench::create(ids, specs(2)).await;
    // la config voulue est celle de la copie : plan vide pour les deux équipements
    let txn = bench.transaction(
        &[("r1", config_departure()), ("r2", config_departure())],
        &[("services.memoire", Some(b"memoire"))],
    );
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    assert!(plan.is_empty(), "les annexes ne comptent pas dans est_vide");
    assert_eq!(plan.annexes(), [("services.memoire".to_owned(), Some(7))]);
    let report = succeeded(txn.apply(&ctx, &plan, &options).await);
    let version = version_of(&report);

    assert!(bench.no_message(), "aucun équipement n'est contacté");
    assert_eq!(bench.openings(), 0);
    let commits = bench.commits();
    assert_eq!(commits.len(), 1, "ni marqueur de début ni autre commit");
    assert_eq!(commits[0].number_value, version);
    assert!(commits[0].devices.is_empty());
    assert_eq!(bench.annex("services.memoire"), Some(b"memoire".to_vec()));
    assert_eq!(bench.commit_annexes(version).len(), 1);
}

// exigence: NSO-TXN-ATOMIQUE-01
#[tokio::test]
async fn txn_annex_without_device_written_only() {
    let Some(ids) = parent_or_child("txn_annex_without_device_written_only") else {
        return;
    };
    let bench = Bench::create(ids, specs(1)).await;
    // contrat WP302 §12.3 : aucune modification d'équipement, des annexes seulement
    let txn = bench.transaction(&[], &[("k1", Some(b"v1")), ("k2", None), ("k3", Some(b""))]);
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan sans équipement");
    assert!(plan.is_empty());
    assert_eq!(
        plan.annexes(),
        [
            ("k1".to_owned(), Some(2)),
            ("k2".to_owned(), None),
            ("k3".to_owned(), Some(0))
        ]
    );
    let report = succeeded(txn.apply(&ctx, &plan, &options).await);
    let version = version_of(&report);
    assert!(report.devices.is_empty());
    assert!(bench.no_message());
    assert_eq!(bench.openings(), 0);
    let commits = bench.commits();
    assert_eq!(commits.len(), 1);
    assert_eq!(commits[0].number_value, version);
    assert_eq!(bench.annex("k1"), Some(b"v1".to_vec()));
    assert_eq!(bench.annex("k2"), None);
    assert_eq!(bench.annex("k3"), Some(Vec::new()));
}

// exigence: NSO-TXN-ATOMIQUE-01
#[tokio::test]
async fn txn_annex_none_and_plan_empty_nothing_to_do() {
    let Some(ids) = parent_or_child("txn_annex_none_and_plan_empty_nothing_to_do") else {
        return;
    };
    let bench = Bench::create(ids, specs(2)).await;
    let txn = bench.transaction(&[("r1", config_departure()), ("r2", config_departure())], &[]);
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    assert!(plan.is_empty());
    assert!(plan.annexes().is_empty());
    let report = succeeded(txn.apply(&ctx, &plan, &options).await);
    assert_eq!(report.outcome, TransactionResult::NothingToDo);
    assert!(bench.commits().is_empty());
    assert!(bench.no_message());
}

// exigence: NSO-TXN-ATOMIQUE-09
#[tokio::test]
async fn txn_annex_refused_with_confirmed() {
    let Some(ids) = parent_or_child("txn_annex_refused_with_confirmed") else {
        return;
    };
    let bench = Bench::create(ids, specs(2)).await;
    let txn = bench.transaction(
        &[
            ("r1", config_of("nouvelle-r1")),
            ("r2", config_of("nouvelle-r2")),
        ],
        &[("k", Some(b"v"))],
    );
    let mut options = bench.options();
    options.confirmed = Some(Duration::from_secs(60));
    let e = match txn.schedule(&bench.ctx(), &options) {
        Err(e) => e,
        Ok(plan) => panic!("la planification devait échouer : {plan:?}"),
    };
    // écart avec la spec (variante AnnexeEtConfirmation) : voir le rapport de WP325T
    match &e {
        TxnError::InvalidSettings { field, reason } => {
            assert_eq!(field, "confirme");
            assert!(reason.contains("annexe"), "{reason}");
        }
        other => panic!("ReglagesInvalides attendue, obtenu {other:?}"),
    }
    assert!(bench.no_message());
    assert_eq!(bench.openings(), 0);
    assert!(bench.commits().is_empty());
    assert!(bench.no_annex());
}

// exigence: BRIEF-TEST-7
#[tokio::test]
async fn txn_annex_invalid_key_before_any_connection() {
    let Some(ids) = parent_or_child("txn_annex_invalid_key_before_any_connection") else {
        return;
    };
    let bench = Bench::create(ids, specs(2)).await;
    for key in ["", "a\nb", "a\0b"] {
        let txn = bench.transaction(
            &[
                ("r1", config_of("nouvelle-r1")),
                ("r2", config_of("nouvelle-r2")),
            ],
            &[(key, Some(b"v"))],
        );
        let e = match txn.schedule(&bench.ctx(), &bench.options()) {
            Err(e) => e,
            Ok(plan) => panic!("{key:?} : la planification devait échouer : {plan:?}"),
        };
        assert!(
            matches!(
                &e,
                TxnError::Storage(nos_store::errors::StorageError::InvalidIdentifier { .. })
            ),
            "{key:?} : {e:?}"
        );
    }
    assert!(bench.no_message());
    assert_eq!(bench.openings(), 0);
    assert!(bench.locks.state().is_empty(), "aucun verrou pris");
    assert!(bench.commits().is_empty());
}

// exigence: BRIEF-SIG-1
#[tokio::test]
async fn txn_annex_multiple_keys_and_replacement() {
    let Some(ids) = parent_or_child("txn_annex_multiple_keys_and_replacement") else {
        return;
    };
    let bench = Bench::create(ids, specs(1)).await;
    let txn = bench.transaction(
        &[("r1", config_of("nouvelle-r1"))],
        &[
            ("k", Some(b"v1")),
            ("service_memoire//l3vpn:vpn[name='v1']", Some(b"x")),
            ("k", Some(b"valeur-2")),
        ],
    );
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    // une ligne par clé, triée par clé ; le dernier appel gagne
    assert_eq!(
        plan.annexes(),
        [
            ("k".to_owned(), Some(8)),
            ("service_memoire//l3vpn:vpn[name='v1']".to_owned(), Some(1))
        ]
    );
    succeeded(txn.apply(&ctx, &plan, &options).await);
    assert_eq!(bench.annex("k"), Some(b"valeur-2".to_vec()));
    assert_eq!(
        bench.annex("service_memoire//l3vpn:vpn[name='v1']"),
        Some(b"x".to_vec())
    );
}

// exigence: NSO-SERVICE-FASTMAP-02
#[tokio::test]
async fn txn_annex_removal() {
    let Some(ids) = parent_or_child("txn_annex_removal") else {
        return;
    };
    let bench = Bench::create(ids, specs(1)).await;
    ok(
        bench.store
            .validate_commit(nos_store::engine::NewCommit {
                author: "alice".to_owned(),
                message: "annexe de départ".to_owned(),
                timestamp: Timestamp(DEPARTURE_MS + 10),
                changes: vec![nos_store::engine::DeviceChange::Annex {
                    key: "k".to_owned(),
                    bytes: Some(b"ancien".to_vec()),
                }],
            }),
        "annexe de départ",
    );
    assert_eq!(bench.annex("k"), Some(b"ancien".to_vec()));
    let txn = bench.transaction(&[("r1", config_of("nouvelle-r1"))], &[("k", None)]);
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    assert_eq!(plan.annexes(), [("k".to_owned(), None)]);
    let version = version_of(&succeeded(txn.apply(&ctx, &plan, &options).await));
    assert_eq!(bench.annex("k"), None);
    assert_eq!(
        bench.commit_annexes(version),
        vec![nos_store::format::RecordedAnnex {
            key: "k".to_owned(),
            bytes: None
        }]
    );
}

// exigence: BRIEF-SIG-1
#[tokio::test]
async fn txn_annex_not_sent_to_devices() {
    let Some(ids) = parent_or_child("txn_annex_not_sent_to_devices") else {
        return;
    };
    let bench = Bench::create(ids, specs(2)).await;
    let txn = bench.transaction(
        &[
            ("r1", config_of("nouvelle-r1")),
            ("r2", config_of("nouvelle-r2")),
        ],
        &[("k", Some(SECRET)), ("retire", None)],
    );
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    succeeded(txn.apply(&ctx, &plan, &options).await);
    for name in ["r1", "r2"] {
        let sim = bench.sim(name);
        // exactement les messages d'une transaction sans annexe (déroulé du contrat WP203 §2.3)
        assert_eq!(ops_of(sim), ops_type_a(), "{name} : messages reçus");
        for message in sim.log() {
            assert!(
                !message
                    .bytes
                    .windows(SECRET.len())
                    .any(|window| window == SECRET),
                "{name} : une annexe est partie vers l'équipement"
            );
            assert!(
                !message.xml.contains("retire"),
                "{name} : clé d'annexe envoyée"
            );
        }
    }
    assert_eq!(bench.annex("k"), Some(SECRET.to_vec()));
}

// exigence: BRIEF-SIG-1
#[tokio::test]
async fn txn_annex_plan_fingerprint_unchanged() {
    let Some(ids) = parent_or_child("txn_annex_plan_fingerprint_unchanged") else {
        return;
    };
    let bench = Bench::create(ids, specs(2)).await;
    let requested = [
        ("r1", config_of("nouvelle-r1")),
        ("r2", config_of("nouvelle-r2")),
    ];
    let without = bench.transaction(&requested, &[]);
    let with = bench.transaction(&requested, &[("k", Some(b"v")), ("z", None)]);
    let plan_without = ok(
        without.schedule(&bench.ctx(), &bench.options()),
        "plan sans annexe",
    );
    let plan_with = ok(
        with.schedule(&bench.ctx(), &bench.options()),
        "plan avec annexes",
    );
    assert!(plan_without.annexes().is_empty());
    assert_eq!(plan_with.annexes().len(), 2);
    assert_eq!(plan_without.fingerprint, plan_with.fingerprint);
    assert_eq!(plan_without.summary(), plan_with.summary());
    assert!(!plan_with.is_empty());
    assert!(bench.no_message());
}

// ---------------------------------------------------------------------------------------
// Aucune annexe quand la transaction n'aboutit pas
// ---------------------------------------------------------------------------------------

// exigence: NSO-TXN-ATOMIQUE-09
#[tokio::test]
async fn txn_annex_absent_if_local_validation_refused() {
    let Some(ids) = parent_or_child("txn_annex_absent_if_local_validation_refused") else {
        return;
    };
    let bench = Bench::create(ids, specs(2)).await;
    let mut txn = bench.transaction(&[("r1", config_of("nouvelle-r1"))], &[("k", Some(b"v"))]);
    // r2 : la copie plus le conteneur `probe` sans sa feuille obligatoire `threshold`
    let mut invalid = bench.copy("r2").tree.clone();
    let path = ok(
        DataPath::parse("/nos-wp325t:sonde"),
        "chemin de la sonde",
    );
    ok(invalid.create(&path), "création de la sonde");
    ok(
        txn.modify(bench.id("r2"), ModificationTarget::Wanted(invalid)),
        "modifier r2",
    );
    let e = match txn.schedule(&bench.ctx(), &bench.options()) {
        Err(e) => e,
        Ok(plan) => panic!("la planification devait échouer : {plan:?}"),
    };
    assert!(
        matches!(e, TxnError::DeviceValidationDenied { .. }),
        "{e:?}"
    );
    assert!(bench.no_message());
    assert!(bench.commits().is_empty());
    assert!(bench.no_annex());
}

// exigence: NSO-TXN-ATOMIQUE-21
#[tokio::test]
async fn txn_annex_absent_if_device_refused() {
    let Some(ids) = parent_or_child("txn_annex_absent_if_device_refused") else {
        return;
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1"),
            Spec::new("r2").with_failures(vec![Failure {
                trigger: Trigger::Operation("edit-config".to_owned()),
                effect: Effect::RpcError {
                    tag: TagError::InvalidValue,
                    message: "refusé pour le test".to_owned(),
                },
                repetition: Repetition::Once,
            }]),
        ],
    )
    .await;
    // r2 ne se connecte qu'une fois r1 prêt (commit provisoire fait) : r1 doit donc être défait
    bench.retain("r2", bench.condition_prepare("r1"));
    let txn = bench.transaction(
        &[
            ("r1", config_of("nouvelle-r1")),
            ("r2", config_of("nouvelle-r2")),
        ],
        &[("k", Some(b"v"))],
    );
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    let e = failure(txn.apply(&ctx, &plan, &options).await);
    assert!(matches!(e, TxnError::DeviceFailure { .. }), "{e:?}");
    assert_all_to_copy(bench, &["r1", "r2"]);
    assert_eq!(bench.annex("k"), None);
}

// exigence: NSO-TXN-ATOMIQUE-09
#[tokio::test]
async fn txn_annex_absent_if_reread_different() {
    let Some(ids) = parent_or_child("txn_annex_absent_if_reread_different") else {
        return;
    };
    let bench = Bench::create(
        ids,
        vec![
            Spec::new("r1"),
            // la réponse au commit provisoire de r2 traîne : le test change running entre-temps
            Spec::new("r2").with_failures(vec![failing_step(
                "commit",
                OperationStep::BeforeResponse,
                Effect::Timeout(Duration::from_millis(400)),
            )]),
        ],
    )
    .await;
    let txn = bench.transaction(
        &[
            ("r1", config_of("nouvelle-r1")),
            ("r2", config_of("nouvelle-r2")),
        ],
        &[("k", Some(b"v"))],
    );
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
    assert!(matches!(e, TxnError::VerificationFailed { .. }), "{e:?}");
    assert_all_to_copy(bench, &["r1", "r2"]);
    assert_eq!(bench.annex("k"), None);
}

// exigence: NSO-TXN-ATOMIQUE-21
#[tokio::test]
async fn txn_annex_absent_if_lock_refused() {
    let Some(ids) = parent_or_child("txn_annex_absent_if_lock_refused") else {
        return;
    };
    let bench = Bench::create(ids, specs(2)).await;
    // une autre session tient le verrou de candidate de r2
    let mut other = bench.session("r2").await;
    ok(
        other.acquire_lock(IdDatastore::Candidate).await,
        "verrou du client de test",
    );
    bench.sim("r2").clear_log();
    bench.retain("r2", bench.condition_prepare("r1"));
    let txn = bench.transaction(
        &[
            ("r1", config_of("nouvelle-r1")),
            ("r2", config_of("nouvelle-r2")),
        ],
        &[("k", Some(b"v"))],
    );
    let ctx = bench.ctx();
    let options = bench.options();
    let plan = ok(txn.schedule(&ctx, &options), "plan");
    let e = failure(txn.apply(&ctx, &plan, &options).await);
    assert!(matches!(e, TxnError::DeviceFailure { .. }), "{e:?}");
    assert!(bench.running("r1") == bench.departure());
    assert!(bench.running("r2") == bench.departure());
    assert!(bench.commits_config().is_empty());
    assert_eq!(bench.annex("k"), None);
    assert!(bench.no_annex());
    let _ = other.unlock(IdDatastore::Candidate).await;
    let _ = other.close().await;
}
