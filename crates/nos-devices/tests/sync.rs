//! Tests d'acceptation (WP121T) de la lecture de la config d'un équipement (`sync-from`) : la copie
//! enregistrée est remplacée par ce que l'équipement renvoie, avec une version dans l'historique.
//!
//! Écrits contre les signatures et la documentation du contrat `contrats/nos-devices/` (WP105),
//! sans lire `src/` au-delà des signatures publiques. Là où la spec du paquet et le contrat
//! divergent, le test suit le contrat (voir `agentwork/reports/wp121t.md`).
//!
//! Équipement d'en face : le simulateur de `nos-testkit` (SSH réel, local). La plupart des tests
//! ouvrent la session eux-mêmes et appellent `sync_on_session` (les identifiants sont
//! alors passés directement à `SshTarget`). `sync_from` lit ses identifiants dans
//! l'environnement ; l'édition 2024 interdit `set_var` sans `unsafe` (`unsafe_code = "forbid"`),
//! donc les tests qui l'appellent relancent le binaire de test sur un seul test (`--exact`) avec
//! des variables posées par `Command::env` (valeurs aléatoires tirées par le parent). Le parent
//! vérifie que l'enfant a réussi ; l'enfant porte les vraies assertions.
//!
//! Le simulateur ne sait pas renvoyer un XML mal formé : `sync_unreadable_response` utilise une
//! doublure de `DeviceSession` (le contrat prévoit `sync_on_session` pour elles).

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nos_connect::errors::ConnectionError;
use nos_connect::netconf_client::{
    Capabilities, ClientNetconf, Connector, NetconfConnector, Filter, OptionsEdition,
    DeviceSession,
};
use nos_connect::netconf_transport::{Authentication, SshTarget, Secret, HostVerification};
use nos_connect::profile::{DeviceProfile, EffectiveSettings};
use nos_connect::schemas::CacheSchemas;
use nos_data::tree::{DataTree, IdDatastore};
use nos_data::path::DataPath;
use nos_data::codec_xml::{DecodingOptions, decoder_xml};
use nos_data::diff::diff;
use nos_devices::errors::DeviceError;
use nos_devices::inventory::{Device, Inventory, CredentialsSource, decode_record};
use nos_devices::sync::{
    SyncReport, load_models, sync_from, sync_on_session,
};
use nos_store::errors::StorageError;
use nos_store::format::RecordedChange;
use nos_store::history_log::LogFilter;
use nos_store::engine::{
    DeviceChange, Timestamp, DeviceId, Store, NewCommit, CommitNumber,
};
use nos_testkit::sim_netconf::{
    Authentication as AuthSim, ConfigSimulator, ModuleYang, SimulatorHandle, Direction, Simulator,
};
use nos_testkit::sim_store::{Datastore, NS_NETCONF_BASE, NodeXml};
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};

const NS: &str = "urn:nos:wp121t";
const PROFILE_NAME: &str = "profil-wp121t";
const VAR_USER: &str = "NOS_WP121T_UTILISATEUR";
const VAR_PASSWORD: &str = "NOS_WP121T_MOT_DE_PASSE";
const VAR_CHILD: &str = "NOS_WP121T_ENFANT";

const MODULE_YANG: &str = r#"module nos-wp121t {
  yang-version 1.1;
  namespace "urn:nos:wp121t";
  prefix w;
  revision 2024-01-10 { description "test"; }
  container conf {
    leaf nom { type string; }
    list interface {
      key "nom";
      leaf nom { type string; }
      leaf mtu { type uint32; }
    }
  }
  container autre {
    leaf x { type string; }
  }
}
"#;

/// Profil de test : une seule racine lue (`conf`), le module `nos-wp121t` comme point de départ.
const YAML_PROFILE: &str = r#"name: profil-wp121t
brand: test
model: simulateur
family: test
support_level: simulateur
recognition:
  - "urn:ietf:params:netconf:base:1.0"
modules:
  source: get-schema
  departure: ["nos-wp121t"]
target_datastore: running
read_filters:
  - '<conf xmlns="urn:nos:wp121t"/>'
"#;

// ---------------------------------------------------------------------------------------
// Aides générales (sans unwrap ni expect)
// ---------------------------------------------------------------------------------------

/// Déballe un `Result` en citant le contexte.
fn ok<T, E: std::fmt::Debug>(outcome: Result<T, E>, context: &str) -> T {
    outcome.unwrap_or_else(|e| panic!("{context} : {e:?}"))
}

/// Déballe un `Option` en citant le contexte.
fn present<T>(value: Option<T>, context: &str) -> T {
    value.unwrap_or_else(|| panic!("{context} : absent"))
}

/// Chaîne aléatoire (hexadécimale) précédée de `path_prefix`, tirée à l'exécution.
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

/// Dossier temporaire supprimé à la fin du test.
struct Folder(PathBuf);

impl Folder {
    fn new() -> Folder {
        let path = std::env::temp_dir().join(random("nos-wp121t-sync-"));
        ok(std::fs::create_dir_all(&path), "création du dossier");
        Folder(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Identifiants posés par le processus parent dans l'environnement de l'enfant.
struct Credentials {
    user: String,
    password: String,
}

/// Dans l'enfant : rend les identifiants posés par le parent. Dans le parent : relance le binaire
/// de test sur `test` seul, avec deux variables aléatoires, et rend la sortie de l'enfant.
fn in_child(test: &str) -> Result<Credentials, Output> {
    if std::env::var(VAR_CHILD).as_deref() == Ok(test) {
        return Ok(Credentials {
            user: ok(std::env::var(VAR_USER), "variable utilisateur"),
            password: ok(std::env::var(VAR_PASSWORD), "variable mot de passe"),
        });
    }
    let exe = ok(std::env::current_exe(), "binaire de test");
    let output = Command::new(exe)
        .args([test, "--exact", "--nocapture", "--test-threads=1"])
        .env(VAR_CHILD, test)
        .env(VAR_USER, random("u"))
        .env(VAR_PASSWORD, random("mdp"))
        .output();
    Err(ok(output, "lancement du test enfant"))
}

/// L'enfant a réussi et a bien exécuté exactement un test (un filtre qui ne trouve rien échoue).
fn succeeded(output: &Output) -> bool {
    output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed")
}

/// Texte de diagnostic d'un enfant.
fn text(output: &Output) -> String {
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

// ---------------------------------------------------------------------------------------
// Données de test
// ---------------------------------------------------------------------------------------

fn element(name: &str) -> NodeXml {
    NodeXml::element(Some(NS), name)
}

fn interface(name: &str, mtu: u32) -> NodeXml {
    element("interface")
        .with_child(element("nom").with_text(name))
        .with_child(element("mtu").with_text(&mtu.to_string()))
}

/// `<conf>` avec un nom et les interfaces données.
fn conf(name: &str, interfaces: &[(&str, u32)]) -> NodeXml {
    let mut c = element("conf").with_child(element("nom").with_text(name));
    for (n, mtu) in interfaces {
        c = c.with_child(interface(n, *mtu));
    }
    c
}

/// Élément `<data>` d'un simulateur.
fn data(children: Vec<NodeXml>) -> NodeXml {
    let mut d = NodeXml::element(Some(NS_NETCONF_BASE), "data");
    for e in children {
        d = d.with_child(e);
    }
    d
}

/// Config de départ : une dizaine de nœuds.
fn config_a() -> NodeXml {
    data(vec![conf(
        "routeur",
        &[
            ("eth0", 1500),
            ("eth1", 1500),
            ("eth2", 9000),
            ("eth3", 1400),
        ],
    )])
}

/// Autre config : `eth0` modifiée, `eth1` disparue, `eth4` ajoutée.
fn config_b() -> NodeXml {
    data(vec![conf(
        "routeur",
        &[
            ("eth0", 9000),
            ("eth2", 9000),
            ("eth3", 1400),
            ("eth4", 1200),
        ],
    )])
}

fn schema() -> Arc<YangContext> {
    schema_of(MODULE_YANG)
}

fn schema_of(text: &str) -> Arc<YangContext> {
    let builder = ok(
        ContextBuilder::new().add_module_text(text, FormatSource::Yang),
        "module de test",
    );
    Arc::new(ok(builder.compile(), "compilation du module"))
}

fn path(text: &str) -> DataPath {
    ok(DataPath::parse(text), "chemin")
}

/// Ce que doit contenir la copie : les racines `conf` de la config du simulateur, décodées.
fn expected(schema: &Arc<YangContext>, sim: &SimulatorHandle) -> DataTree {
    let root = sim.config(Datastore::Running);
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
        "décodage de la config du simulateur",
    )
}

/// Nombre de messages `get-schema` reçus par le simulateur.
fn get_schema_count(sim: &SimulatorHandle) -> usize {
    sim.log()
        .iter()
        .filter(|m| matches!(m.direction, Direction::Received) && m.xml.contains("get-schema"))
        .count()
}

/// Fichiers d'un dossier, récursivement.
fn files(folder: &Path, output: &mut Vec<PathBuf>) {
    if let Ok(entries) = std::fs::read_dir(folder) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                files(&path, output);
            } else {
                output.push(path);
            }
        }
    }
}

/// Octets des racines `conf` de la config courante du simulateur (réponse d'un `get-config`).
fn conf_bytes(bench: &Bench) -> Vec<u8> {
    let root = bench.sim.config(Datastore::Running);
    root
        .children
        .iter()
        .filter(|e| e.name == "conf")
        .map(|e| e.serialize())
        .collect::<String>()
        .into_bytes()
}

/// État observable du magasin pour `r1`.
#[derive(Debug, PartialEq)]
struct State {
    last: Option<CommitNumber>,
    commits: usize,
    copy: Option<(CommitNumber, DataTree)>,
}

/// Simulateur, magasin, inventaire à un équipement `r1` et profil de test.
struct Bench {
    sim: SimulatorHandle,
    store: Store,
    schema: Arc<YangContext>,
    profile: DeviceProfile,
    user: String,
    password: String,
    clock: AtomicU64,
}

impl Bench {
    /// Banc avec des identifiants aléatoires.
    async fn new(config: NodeXml) -> Bench {
        Bench::with(config, random("u"), random("mdp")).await
    }

    /// Banc avec ces identifiants, `r1` déclaré dans l'inventaire.
    async fn with(config: NodeXml, user: String, password: String) -> Bench {
        let mut cfg = ConfigSimulator::new_value(
            "sim-wp121t",
            AuthSim::Password {
                user: user.clone(),
                password: password.clone(),
            },
        );
        cfg.config_initial = Some(Arc::new(config));
        cfg.modules = vec![ModuleYang {
            name: "nos-wp121t".to_owned(),
            revision: "2024-01-10".to_owned(),
            namespace_names: NS.to_owned(),
            text: MODULE_YANG.to_owned(),
        }];
        let sim = ok(Simulator::start(cfg).await, "démarrage du simulateur");
        let store = ok(Store::in_memory(), "magasin");
        let profile = ok(DeviceProfile::from_yaml(YAML_PROFILE), "profil de test");
        let r1 = ok(
            Device::new(
                "r1",
                "127.0.0.1",
                PROFILE_NAME,
                CredentialsSource::Environment {
                    user: VAR_USER.to_owned(),
                    password: VAR_PASSWORD.to_owned(),
                },
                &sim.fingerprint_host_key(),
            ),
            "équipement",
        )
        .with_port(sim.address().port());
        ok(
            Inventory::on(&store).add(
                r1,
                &[PROFILE_NAME.to_owned()],
                "alice",
                Timestamp(1_700_000_000_000),
            ),
            "déclaration de r1",
        );
        Bench {
            sim,
            store,
            schema: schema(),
            profile,
            user,
            password,
            clock: AtomicU64::new(1),
        }
    }

    fn id(&self) -> DeviceId {
        ok(DeviceId::new("r1"), "identifiant")
    }

    fn timestamp(&self) -> Timestamp {
        Timestamp(1_700_000_000_000 + self.clock.fetch_add(1, Ordering::Relaxed))
    }

    /// Fiche courante de `r1`.
    fn device(&self) -> Device {
        present(
            ok(
                Inventory::on(&self.store).obtain(&self.id()),
                "obtenir r1",
            ),
            "r1",
        )
    }

    fn connector(&self) -> NetconfConnector {
        NetconfConnector::per_profile(self.profile.clone())
    }

    fn target(&self) -> SshTarget {
        let mut target = SshTarget::new_value(
            "127.0.0.1",
            &self.user,
            Authentication::Password(Secret::new(self.password.clone())),
            HostVerification::Fingerprint(self.sim.fingerprint_host_key()),
        );
        target.port = self.sim.address().port();
        target
    }

    async fn session(&self) -> ClientNetconf {
        ok(
            self.connector().open(&self.target(), None).await,
            "ouverture de la session",
        )
    }

    /// Réglages calculés d'après le `<hello>` du simulateur.
    fn settings(&self) -> EffectiveSettings {
        let capabilities = ok(
            Capabilities::from_uris(&self.sim.capabilities()),
            "capacités du simulateur",
        );
        ok(self.profile.effective_settings(&capabilities), "réglages")
    }

    /// `sync-from` de `r1` sur une session ouverte ici, fermée ensuite.
    async fn sync_with(
        &self,
        schema: &Arc<YangContext>,
        author: &str,
    ) -> Result<SyncReport, Box<DeviceError>> {
        let mut session = self.session().await;
        let outcome = sync_on_session(
            &mut session,
            &self.device(),
            None,
            schema,
            &self.store,
            author,
            self.timestamp(),
        )
        .await;
        let _ = session.close().await;
        outcome.map_err(Box::new)
    }

    async fn syncing(&self, author: &str) -> Result<SyncReport, Box<DeviceError>> {
        self.sync_with(&self.schema, author).await
    }

    fn state(&self) -> State {
        let id = self.id();
        State {
            last: ok(self.store.last_commit(), "dernier commit"),
            commits: ok(self.store.log(&LogFilter::default()), "journal").len(),
            copy: ok(
                self.store.read_config(&id, &self.schema),
                "lire la config",
            )
            .map(|c| (c.version, c.tree)),
        }
    }

    fn copy(&self) -> Option<DataTree> {
        self.state().copy.map(|(_, tree)| tree)
    }
}

/// Doublure de session : renvoie une réponse imposée au `get-config`.
struct TestDouble<'a> {
    capabilities: Capabilities,
    response: Result<Vec<u8>, ConnectionError>,
    filters: Arc<Mutex<Vec<Option<Filter>>>>,
    /// Action exécutée au `get-config`, avant la réponse (écriture concurrente dans le magasin).
    during_read: Option<Box<dyn Fn() + Send + 'a>>,
}

impl TestDouble<'_> {
    fn new_value(bench: &Bench, response: Result<Vec<u8>, ConnectionError>) -> TestDouble<'static> {
        TestDouble {
            during_read: None,
            capabilities: ok(
                Capabilities::from_uris(&bench.sim.capabilities()),
                "capacités du simulateur",
            ),
            response,
            filters: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

impl DeviceSession for TestDouble<'_> {
    fn capabilities(&self) -> &Capabilities {
        &self.capabilities
    }

    fn is_usable(&self) -> bool {
        true
    }

    fn settings(&self) -> Option<&EffectiveSettings> {
        None
    }

    async fn read_config(
        &mut self,
        _source: IdDatastore,
        filter: Option<&Filter>,
    ) -> Result<Vec<u8>, ConnectionError> {
        if let Some(action) = &self.during_read {
            action();
        }
        if let Ok(mut filters) = self.filters.lock() {
            filters.push(filter.cloned());
        }
        self.response.clone()
    }

    async fn read_state(&mut self, _filter: Option<&Filter>) -> Result<Vec<u8>, ConnectionError> {
        Err(ConnectionError::ClosedSession)
    }

    async fn obtain_schema(
        &mut self,
        _identifier: &str,
        _version: Option<&str>,
        _format: &str,
    ) -> Result<String, ConnectionError> {
        Err(ConnectionError::ClosedSession)
    }

    async fn edit(
        &mut self,
        _target: IdDatastore,
        _config: &[u8],
        _options: &OptionsEdition,
    ) -> Result<(), ConnectionError> {
        Err(ConnectionError::ClosedSession)
    }

    async fn acquire_lock(&mut self, _target: IdDatastore) -> Result<(), ConnectionError> {
        Err(ConnectionError::ClosedSession)
    }

    async fn unlock(&mut self, _target: IdDatastore) -> Result<(), ConnectionError> {
        Err(ConnectionError::ClosedSession)
    }

    async fn validate(&mut self, _source: IdDatastore) -> Result<(), ConnectionError> {
        Err(ConnectionError::ClosedSession)
    }

    async fn validate_candidate(&mut self) -> Result<(), ConnectionError> {
        Err(ConnectionError::ClosedSession)
    }

    async fn abandon(&mut self) -> Result<(), ConnectionError> {
        Err(ConnectionError::ClosedSession)
    }

    async fn close(self) -> Result<(), ConnectionError> {
        Ok(())
    }
}

/// Nombre de `close-session` reçus par le simulateur.
fn close_session_count(sim: &SimulatorHandle) -> usize {
    sim.log()
        .iter()
        .filter(|m| matches!(m.direction, Direction::Received) && m.xml.contains("close-session"))
        .count()
}

/// Attend que le simulateur ait reçu au moins `n` `close-session`.
async fn wait_close_session(sim: &SimulatorHandle, n: usize) -> bool {
    for _ in 0..100 {
        if close_session_count(sim) >= n {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    close_session_count(sim) >= n
}

/// Attend que le simulateur n'ait plus de session ouverte (la fermeture arrive de façon asynchrone).
async fn wait_close(sim: &SimulatorHandle) -> bool {
    for _ in 0..100 {
        if sim.sessions_open() == 0 {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    sim.sessions_open() == 0
}

// ---------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------

// exigence: NSO-DEVICE-SYNCFROM-01
#[tokio::test(flavor = "multi_thread")]
async fn sync_read_and_recorded() {
    let bench = Bench::new(config_a()).await;
    assert!(
        bench.copy().is_none(),
        "pas de copie avant la synchronisation"
    );

    let report = ok(bench.syncing("alice").await, "synchronisation");
    let expected = expected(&bench.schema, &bench.sim);
    assert!(!expected.is_empty());
    assert!(!report.unchanged, "première synchronisation : changée");
    assert!(report.version.is_some());
    assert_eq!(report.size, expected.size());
    assert!(report.changes.created_items >= 1);
    let copy = present(bench.copy(), "copie enregistrée");
    assert!(copy == expected, "la copie égale la config du simulateur");
}

// exigence: NSO-DEVICE-SYNCFROM-01
#[tokio::test(flavor = "multi_thread")]
async fn sync_replaces_copy() {
    let bench = Bench::new(config_a()).await;
    ok(bench.syncing("alice").await, "première synchronisation");
    let a = present(bench.copy(), "copie A");
    assert!(
        a.obtain(&path("/nos-wp121t:conf/interface[nom='eth1']"))
            .is_some(),
        "eth1 est dans la copie A"
    );

    // modifié hors de l'outil
    bench.sim.replace_config(Datastore::Running, config_b());
    let report = ok(bench.syncing("alice").await, "seconde synchronisation");
    let b = present(bench.copy(), "copie B");
    assert!(b == expected(&bench.schema, &bench.sim), "copie = B");
    assert!(b != a);
    assert!(
        b.obtain(&path("/nos-wp121t:conf/interface[nom='eth1']"))
            .is_none(),
        "le nœud présent seulement dans A a disparu (remplacement, pas fusion)"
    );
    assert!(
        b.obtain(&path("/nos-wp121t:conf/interface[nom='eth4']"))
            .is_some()
    );
    assert!(!report.unchanged);
    assert!(report.changes.deleted_items >= 1);
    assert!(report.changes.created_items >= 1);
    assert!(report.changes.modifies >= 1);
}

// exigence: NSO-DEVICE-SYNCFROM-01
#[tokio::test(flavor = "multi_thread")]
async fn sync_profile_roots() {
    let other = element("autre").with_child(element("x").with_text("hors profil"));
    let bench = Bench::new(data(vec![conf("routeur", &[("eth0", 1500)]), other])).await;
    ok(bench.syncing("alice").await, "synchronisation");

    let received_list: Vec<String> = bench
        .sim
        .log()
        .into_iter()
        .filter(|m| matches!(m.direction, Direction::Received) && m.xml.contains("get-config"))
        .map(|m| m.xml)
        .collect();
    assert_eq!(received_list.len(), 1, "un seul get-config : {received_list:?}");
    let request = &received_list[0];
    assert!(request.contains("filter"), "le get-config porte un filtre");
    assert!(request.contains("subtree"));
    assert!(
        request.contains("<conf xmlns=\"urn:nos:wp121t\""),
        "filtre sur la racine du profil"
    );
    assert!(
        !request.contains("autre"),
        "la racine hors profil n'est pas demandée"
    );

    let copy = present(bench.copy(), "copie");
    assert!(
        copy.obtain(&path("/nos-wp121t:autre")).is_none(),
        "la copie ne contient que la racine du profil"
    );
    assert!(copy == expected(&bench.schema, &bench.sim));
    assert!(copy.obtain(&path("/nos-wp121t:conf/nom")).is_some());
}

// exigence: BRIEF-SIG-3
#[tokio::test(flavor = "multi_thread")]
async fn sync_created_version() {
    let bench = Bench::new(config_a()).await;
    let prior = bench.state();
    let report = ok(bench.syncing("alice").await, "synchronisation");
    let after = bench.state();
    let number_value = present(report.version, "version créée");

    assert_eq!(after.commits, prior.commits + 1, "une version de plus");
    assert_eq!(after.last, Some(number_value));
    let filter = LogFilter {
        device: Some(bench.id()),
        ..LogFilter::default()
    };
    let log = ok(bench.store.log(&filter), "journal de r1");
    let latest = &log[0];
    assert_eq!(latest.number_value, number_value, "la plus récente d'abord");
    assert_eq!(latest.author, "alice");
    assert!(latest.devices.contains(&bench.id()));
    assert!(
        latest.message.contains("sync-from"),
        "message : {}",
        latest.message
    );

    // la fiche (capacités du <hello>) et la config sont écrites dans le même commit
    let detail = present(
        ok(bench.store.detail_commit(number_value, &bench.schema), "détail"),
        "détail du commit",
    );
    let record = detail.changes.iter().find_map(|c| match c {
        RecordedChange::Record { record: Some(f), .. } => Some(f.clone()),
        _ => None,
    });
    let a_config = detail
        .changes
        .iter()
        .any(|c| matches!(c, RecordedChange::Config { .. }));
    assert!(a_config, "la config est dans le commit");
    let record = present(record, "la fiche est dans le même commit");
    assert!(!report.capabilities.is_empty());
    let reread_entry = ok(decode_record(&bench.id(), &record), "décodage de la fiche");
    assert_eq!(reread_entry.capabilities, report.capabilities);
    assert_eq!(bench.device().capabilities, report.capabilities);
}

// exigence: BRIEF-SIG-3, NSO-DEVICE-SYNCFROM-03
#[tokio::test(flavor = "multi_thread")]
async fn sync_identical_without_version() {
    let bench = Bench::new(config_a()).await;
    let first = ok(bench.syncing("alice").await, "première synchronisation");
    assert!(!first.unchanged);
    let prior = bench.state();

    let second = ok(bench.syncing("alice").await, "seconde synchronisation");
    assert!(second.unchanged, "résultat « inchangé »");
    assert_eq!(second.version, None, "aucune version créée");
    assert_eq!(second.changes.created_items, 0);
    assert_eq!(second.changes.deleted_items, 0);
    assert_eq!(second.changes.modifies, 0);
    assert_eq!(second.changes.moved, 0);
    let after = bench.state();
    assert_eq!(after.commits, prior.commits, "nombre de versions inchangé");
    assert!(after == prior);
}

// exigence: NSO-DEVICE-SYNCFROM-03
#[tokio::test(flavor = "multi_thread")]
async fn sync_unreachable_device() {
    let ids = match in_child("sync_unreachable_device") {
        Ok(ids) => ids,
        Err(output) => {
            assert!(succeeded(&output), "{}", text(&output));
            return;
        }
    };
    let bench = Bench::with(config_a(), ids.user, ids.password).await;
    ok(bench.syncing("alice").await, "synchronisation initiale");
    let prior = bench.state();
    let Bench {
        sim,
        store,
        schema,
        profile,
        ..
    } = bench;
    let eq = present(
        ok(
            Inventory::on(&store).obtain(&ok(DeviceId::new("r1"), "id")),
            "obtenir",
        ),
        "r1",
    );
    sim.stop().await; // l'équipement ne répond plus

    let connector = NetconfConnector::per_profile(profile);
    let outcome = sync_from(
        &connector,
        &eq,
        None,
        &schema,
        &store,
        "alice",
        Timestamp(1_800_000_000_000),
    )
    .await;
    match outcome {
        Err(DeviceError::Connection {
            device, source, ..
        }) => {
            assert_eq!(device.as_str(), "r1");
            assert!(
                matches!(source.cause(), ConnectionError::Network { .. }),
                "cause : {source:?}"
            );
            let message = DeviceError::Connection { device, source }.to_string();
            assert!(message.contains("r1"), "le message nomme r1 : {message}");
        }
        other => panic!("Connexion attendue, reçu {other:?}"),
    }
    let id = ok(DeviceId::new("r1"), "id");
    let after = State {
        last: ok(store.last_commit(), "dernier"),
        commits: ok(store.log(&LogFilter::default()), "journal").len(),
        copy: ok(store.read_config(&id, &schema), "config").map(|c| (c.version, c.tree)),
    };
    assert!(after == prior, "copie et historique inchangés");
}

// exigence: BRIEF-TEST-3
#[tokio::test(flavor = "multi_thread")]
async fn sync_unreadable_response() {
    let bench = Bench::new(config_a()).await;
    ok(bench.syncing("alice").await, "synchronisation initiale");
    let prior = bench.state();
    let settings = bench.settings();

    // 1. le client rend un fragment qui n'est pas du XML bien formé (la balise `conf` est fermée
    //    par `name`) : le décodage échoue, `Data`
    let unreadable = format!("<conf xmlns=\"{NS}\"><nom>x</conf>").into_bytes();
    let mut test_double = TestDouble::new_value(&bench, Ok(unreadable));
    let outcome = sync_on_session(
        &mut test_double,
        &bench.device(),
        Some(&settings),
        &bench.schema,
        &bench.store,
        "alice",
        bench.timestamp(),
    )
    .await;
    match outcome {
        Err(DeviceError::Data { device, .. }) => {
            assert_eq!(device.as_str(), "r1");
        }
        other => panic!("Donnees attendue, reçu {other:?}"),
    }
    assert!(bench.state() == prior, "rien n'est écrit (XML mal formé)");

    // 2. le client signale lui-même une réponse illisible ou une trame cassée : `Connection`
    let broken = [
        ConnectionError::XmlInvalid {
            reason: "réponse sans <data>".to_owned(),
        },
        ConnectionError::InvalidFrame {
            reason: "taille de morceau nulle".to_owned(),
        },
    ];
    for cassee in broken {
        let mut test_double = TestDouble::new_value(&bench, Err(cassee.clone()));
        let outcome = sync_on_session(
            &mut test_double,
            &bench.device(),
            Some(&settings),
            &bench.schema,
            &bench.store,
            "alice",
            bench.timestamp(),
        )
        .await;
        match outcome {
            Err(DeviceError::Connection { device, .. }) => {
                assert_eq!(device.as_str(), "r1", "cause : {cassee:?}");
            }
            other => panic!("Connexion attendue pour {cassee:?}, reçu {other:?}"),
        }
        assert!(bench.state() == prior, "rien n'est écrit ({cassee:?})");
    }
}

// exigence: NSO-DEVICE-SYNCFROM-01
#[tokio::test(flavor = "multi_thread")]
async fn sync_obsolete_base() {
    let bench = Bench::new(config_a()).await;
    ok(bench.syncing("alice").await, "synchronisation initiale");
    let (version, copy) = present(bench.state().copy, "copie");
    let id = bench.id();

    // une autre écriture modifie la copie pendant la lecture de l'équipement
    let written = AtomicU64::new(0);
    let writing = || {
        let mut altered = copy.clone();
        ok(
            altered.define_text(&path("/nos-wp121t:conf/nom"), "modifie-ailleurs"),
            "modification concurrente",
        );
        let difference = ok(diff(&copy, &altered), "différence");
        let number_value = ok(
            bench.store.validate_commit(NewCommit {
                author: "bob".to_owned(),
                message: "écriture concurrente".to_owned(),
                timestamp: bench.timestamp(),
                changes: vec![DeviceChange::Config {
                    device: id.clone(),
                    base: Some(version),
                    difference,
                }],
            }),
            "commit concurrent",
        );
        written.store(number_value.0, Ordering::SeqCst);
    };
    // l'équipement a changé : un commit est tenté, sur une base devenue périmée
    bench.sim.replace_config(Datastore::Running, config_b());
    let bytes = conf_bytes(&bench);
    let mut test_double = TestDouble::new_value(&bench, Ok(bytes));
    test_double.during_read = Some(Box::new(writing));
    let settings = bench.settings();
    let prior = bench.state();
    let outcome = sync_on_session(
        &mut test_double,
        &bench.device(),
        Some(&settings),
        &bench.schema,
        &bench.store,
        "alice",
        bench.timestamp(),
    )
    .await;
    drop(test_double);
    match outcome {
        Err(DeviceError::Storage {
            device, source, ..
        }) => {
            assert_eq!(device.as_str(), "r1");
            assert!(
                matches!(source, StorageError::BaseObsolete { .. }),
                "source : {source:?}"
            );
        }
        other => panic!("Stockage(BaseObsolete) attendue, reçu {other:?}"),
    }
    // le seul commit en plus est celui de l'écriture concurrente
    let after = bench.state();
    let number_value = written.load(Ordering::SeqCst);
    assert!(number_value > 0, "l'écriture concurrente a eu lieu");
    assert_eq!(after.last, Some(CommitNumber(number_value)));
    assert_eq!(after.commits, prior.commits + 1);
}

// exigence: NSO-DEVICE-SYNCFROM-01
#[tokio::test(flavor = "multi_thread")]
async fn sync_incompatible_schema() {
    let bench = Bench::new(config_a()).await;
    // la copie est écrite avec un autre jeu de modèles (une feuille de plus et une autre révision :
    // l'empreinte de nos-yang dépend du nom et de la révision des modules, pas de leur texte)
    let other_text = MODULE_YANG
        .replace(
            "leaf nom { type string; }\n    list interface",
            "leaf nom { type string; }\n    leaf extra { type string; }\n    list interface",
        )
        .replace("revision 2024-01-10 {", "revision 2024-01-11 {");
    assert_ne!(other_text, MODULE_YANG);
    let other = schema_of(&other_text);
    assert!(other.fingerprint() != bench.schema.fingerprint());
    let empty = DataTree::new(Arc::clone(&other));
    let mut full = DataTree::new(Arc::clone(&other));
    ok(
        full.define_text(&path("/nos-wp121t:conf/nom"), "ancien"),
        "arbre de l'autre schéma",
    );
    ok(
        bench.store.validate_commit(NewCommit {
            author: "bob".to_owned(),
            message: "copie d'un autre jeu de modèles".to_owned(),
            timestamp: bench.timestamp(),
            changes: vec![DeviceChange::Config {
                device: bench.id(),
                base: None,
                difference: ok(diff(&empty, &full), "différence"),
            }],
        }),
        "commit",
    );
    let last = ok(bench.store.last_commit(), "dernier");
    let commits = ok(bench.store.log(&LogFilter::default()), "journal").len();

    match bench.syncing("alice").await.map_err(|e| *e) {
        Err(DeviceError::Storage {
            device, source, ..
        }) => {
            assert_eq!(device.as_str(), "r1");
            assert!(
                matches!(source, StorageError::SchemaIncompatible { .. }),
                "source : {source:?}"
            );
        }
        other => panic!("Stockage(SchemaIncompatible) attendue, reçu {other:?}"),
    }
    // refus : rien n'est converti ni remplacé
    assert_eq!(ok(bench.store.last_commit(), "dernier"), last);
    assert_eq!(
        ok(bench.store.log(&LogFilter::default()), "journal").len(),
        commits
    );
}

// exigence: NSO-DEVICE-SYNCFROM-03
#[tokio::test(flavor = "multi_thread")]
async fn sync_outage_during_read() {
    let bench = Bench::new(config_a()).await;
    ok(bench.syncing("alice").await, "synchronisation initiale");
    let prior = bench.state();

    let outage = ConnectionError::Network {
        host: "127.0.0.1".to_owned(),
        message: "connexion réinitialisée".to_owned(),
    };
    let mut test_double = TestDouble::new_value(&bench, Err(outage));
    let settings = bench.settings();
    let outcome = sync_on_session(
        &mut test_double,
        &bench.device(),
        Some(&settings),
        &bench.schema,
        &bench.store,
        "alice",
        bench.timestamp(),
    )
    .await;
    match outcome {
        Err(DeviceError::Connection {
            device, source, ..
        }) => {
            assert_eq!(device.as_str(), "r1");
            assert!(matches!(source.cause(), ConnectionError::Network { .. }));
        }
        other => panic!("Connexion attendue, reçu {other:?}"),
    }
    assert!(
        bench.state() == prior,
        "dernier commit et copie inchangés après la coupure"
    );
}

// exigence: NSO-DEVICE-SYNCFROM-03
#[tokio::test(flavor = "multi_thread")]
async fn sync_node_out_of_schema() {
    let bench = Bench::new(config_a()).await;
    ok(bench.syncing("alice").await, "synchronisation initiale");
    let prior = bench.state();

    let unknown = element("inconnu").with_text("1");
    bench.sim.replace_config(
        Datastore::Running,
        data(vec![
            conf("routeur", &[("eth0", 1500)]).with_child(unknown),
        ]),
    );
    match bench.syncing("alice").await.map_err(|e| *e) {
        Err(DeviceError::Data {
            device, source, ..
        }) => {
            assert_eq!(device.as_str(), "r1");
            let path = present(source.path(), "chemin de l'élément hors schéma");
            let latest = present(path.last_step(), "dernière étape");
            assert_eq!(latest.name, "inconnu", "chemin : {path}");
        }
        other => panic!("Donnees attendue, reçu {other:?}"),
    }
    assert!(bench.state() == prior, "copie inchangée");
}

// exigence: NSO-DEVICE-SYNCFROM-02
#[tokio::test(flavor = "multi_thread")]
async fn sync_unknown_device() {
    let bench = Bench::new(config_a()).await;
    let prior = bench.state();
    let r9 = ok(
        Device::new(
            "r9",
            "127.0.0.1",
            PROFILE_NAME,
            CredentialsSource::Environment {
                user: VAR_USER.to_owned(),
                password: VAR_PASSWORD.to_owned(),
            },
            &bench.sim.fingerprint_host_key(),
        ),
        "r9",
    )
    .with_port(bench.sim.address().port());

    let outcome = sync_from(
        &bench.connector(),
        &r9,
        None,
        &bench.schema,
        &bench.store,
        "alice",
        bench.timestamp(),
    )
    .await;
    match outcome {
        Err(DeviceError::UnknownDevice { id }) => assert_eq!(id.as_str(), "r9"),
        other => panic!("EquipementInconnu attendue, reçu {other:?}"),
    }
    assert!(
        bench.sim.log().is_empty(),
        "aucun message échangé : pas de connexion"
    );
    assert!(bench.state() == prior);
}

// exigence: NSO-DEVICE-SYNCFROM-01
#[tokio::test(flavor = "multi_thread")]
async fn sync_big_config() {
    let mut c = element("conf").with_child(element("nom").with_text("grand"));
    for i in 0..12_500u32 {
        c = c.with_child(interface(&format!("if{i}"), 1500 + i % 1000));
    }
    let data = data(vec![c]);
    let lines = data.serialize_indented().lines().count();
    assert!(lines >= 50_000, "{lines} lignes");
    let bench = Bench::new(data).await;

    let start = Instant::now();
    let report = ok(bench.syncing("alice").await, "synchronisation");
    println!(
        "synchro_grande_config : {lines} lignes, {} nœuds, durée du rapport {:?}, durée mesurée {:?}",
        report.size,
        report.duration,
        start.elapsed()
    );
    let expected = expected(&bench.schema, &bench.sim);
    assert_eq!(report.size, expected.size());
    let copy = present(bench.copy(), "copie");
    assert!(copy == expected, "copie égale à la config du simulateur");
}

// exigence: NSO-DEVICE-SYNCFROM-01
#[tokio::test(flavor = "multi_thread")]
async fn sync_first_connection_load_models() {
    let bench = Bench::new(config_a()).await;
    let folder = Folder::new();
    let directory = folder.path().join("cache");
    let mut cache = ok(
        CacheSchemas::new(directory.clone()),
        "cache de modèles",
    );
    let id = bench.id();

    let mut session = bench.session().await;
    let schema = ok(
        load_models(&id, &mut session, &bench.profile, &mut cache).await,
        "chargement des modèles",
    );
    assert!(
        get_schema_count(&bench.sim) >= 1,
        "les modèles sont téléchargés par get-schema"
    );
    let mut in_cache = Vec::new();
    files(&directory, &mut in_cache);
    assert!(
        in_cache
            .iter()
            .any(|f| f.to_string_lossy().contains("nos-wp121t")),
        "le module est dans le cache donné : {in_cache:?}"
    );

    // la config est décodée avec ces modèles
    let report = ok(
        sync_on_session(
            &mut session,
            &bench.device(),
            None,
            &schema,
            &bench.store,
            "alice",
            bench.timestamp(),
        )
        .await,
        "synchronisation",
    );
    let _ = session.close().await;
    assert!(report.version.is_some());
    let stored = present(
        ok(bench.store.read_config(&id, &schema), "lire la config"),
        "copie",
    );
    assert!(stored.tree == expected(&schema, &bench.sim));

    // cache plein : aucun nouveau get-schema, même schéma
    bench.sim.clear_log();
    let mut session = bench.session().await;
    let schema2 = ok(
        load_models(&id, &mut session, &bench.profile, &mut cache).await,
        "second chargement",
    );
    let _ = session.close().await;
    assert_eq!(
        get_schema_count(&bench.sim),
        0,
        "cache plein : aucun get-schema"
    );
    assert!(schema2.fingerprint() == schema.fingerprint());
}

// exigence: NSO-DEVICE-SYNCFROM-01
#[tokio::test(flavor = "multi_thread")]
async fn sync_config_empty_first_time() {
    let bench = Bench::new(data(Vec::new())).await;
    assert!(bench.copy().is_none());

    let report = ok(bench.syncing("alice").await, "synchronisation");
    let number_value = present(
        report.version,
        "un commit est écrit même pour une config vide",
    );
    assert!(!report.unchanged);
    let (version, tree) = present(bench.state().copy, "lire_config rend Some");
    assert!(tree.is_empty(), "arbre vide");
    assert_eq!(version, number_value);
    let devices = ok(bench.store.devices(), "équipements");
    assert!(devices.contains(&bench.id()));
}

// exigence: NSO-DEVICE-SYNCFROM-01
#[tokio::test(flavor = "multi_thread")]
async fn sync_config_read_empty_copy_filled() {
    let bench = Bench::new(config_a()).await;
    ok(bench.syncing("alice").await, "première synchronisation");
    assert!(!present(bench.copy(), "copie A").is_empty());

    // la vérité de l'équipement prime : la copie est vidée, le journal garde l'ancienne
    bench.sim
        .replace_config(Datastore::Running, data(Vec::new()));
    let prior = bench.state();
    let report = ok(bench.syncing("alice").await, "seconde synchronisation");
    assert!(!report.unchanged);
    assert!(report.changes.deleted_items >= 1);
    let after = bench.state();
    assert_eq!(after.commits, prior.commits + 1);
    assert!(present(after.copy, "copie vide").1.is_empty());
}

// exigence: NSO-DEVICE-SYNCFROM-01, BRIEF-SIG-3
#[tokio::test(flavor = "multi_thread")]
async fn sync_capacities_only_record_commit() {
    let bench = Bench::new(config_a()).await;
    let first = ok(bench.syncing("alice").await, "première synchronisation");
    let (version_copie, _) = present(bench.state().copy, "copie");

    // la fiche garde d'autres capacités que celles du <hello>
    let others = vec!["urn:ietf:params:netconf:base:1.0".to_owned()];
    assert_ne!(others, first.capabilities);
    ok(
        Inventory::on(&bench.store).memorize_capabilities(
            &bench.id(),
            &others,
            "alice",
            bench.timestamp(),
        ),
        "mémoriser",
    );
    let prior = bench.state();

    let report = ok(bench.syncing("alice").await, "seconde synchronisation");
    assert!(report.unchanged, "la config n'a pas changé");
    let number_value = present(report.version, "commit de fiche seul");
    let after = bench.state();
    assert_eq!(after.last, Some(number_value));
    assert_eq!(after.commits, prior.commits + 1);
    let (version_apres, tree_after) = present(after.copy, "copie");
    assert_eq!(version_apres, version_copie, "la copie n'est pas réécrite");
    assert!(Some(&tree_after) == prior.copy.as_ref().map(|(_, a)| a));
    assert_eq!(bench.device().capabilities, report.capabilities);
}

// exigence: NSO-DEVICE-SYNCFROM-01, NSO-DEVICE-SYNCFROM-03
#[tokio::test(flavor = "multi_thread")]
async fn sync_closed_session() {
    let ids = match in_child("sync_closed_session") {
        Ok(ids) => ids,
        Err(output) => {
            assert!(succeeded(&output), "{}", text(&output));
            return;
        }
    };
    let bench = Bench::with(config_a(), ids.user, ids.password).await;

    // succès : la session est fermée après le commit
    let report = ok(
        sync_from(
            &bench.connector(),
            &bench.device(),
            None,
            &bench.schema,
            &bench.store,
            "alice",
            bench.timestamp(),
        )
        .await,
        "synchronisation",
    );
    assert!(report.version.is_some());
    assert!(
        wait_close(&bench.sim).await,
        "session fermée après le succès"
    );
    assert!(
        wait_close_session(&bench.sim, 1).await,
        "close-session reçu après le succès"
    );
    assert!(present(bench.copy(), "copie") == expected(&bench.schema, &bench.sim));

    // erreur : la session est aussi fermée
    bench.sim.replace_config(
        Datastore::Running,
        data(vec![conf("routeur", &[]).with_child(element("inconnu"))]),
    );
    let outcome = sync_from(
        &bench.connector(),
        &bench.device(),
        None,
        &bench.schema,
        &bench.store,
        "alice",
        bench.timestamp(),
    )
    .await;
    assert!(outcome.is_err(), "élément hors schéma : erreur");
    assert!(
        wait_close(&bench.sim).await,
        "session fermée après l'erreur"
    );
    assert!(
        wait_close_session(&bench.sim, 2).await,
        "close-session reçu après l'erreur"
    );
}
