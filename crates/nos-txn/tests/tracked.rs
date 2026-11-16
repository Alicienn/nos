//! Tests d'acceptation (WP124T) du suivi de bout en bout d'une transaction (`BRIEF-SIG-4`) : un
//! span racine `transaction` et un span enfant par étape, un identifiant unique relié à l'historique,
//! un événement `ERROR` à l'échec, aucun secret.
//!
//! Écrits contre les signatures et la documentation du contrat `nos-txn` (WP106, §5), sans lire
//! d'implémentation. Les spans et événements sont capturés par une couche `tracing-subscriber`
//! écrite dans ce fichier. Équipement d'en face : le simulateur de `nos-testkit` (SSH réel, local),
//! dans un processus enfant (les identifiants se lisent dans l'environnement ; l'édition 2024
//! interdit `set_var` sans `unsafe`) ; `validate` est joué par un espion de session (le simulateur
//! ne le connaît pas), comme dans `tests/application.rs`.
//!
//! `tracked_parse_message_four_formats` lit les quatre formats dans l'historique d'une vraie
//! suite de transactions (échec, succès, clôture) plutôt que sur des textes fabriqués : la fonction
//! `parse_message` est déjà écrite dans le squelette, un test qui ne ferait que l'appeler
//! passerait avant le code ; ce test échoue tant que `apply_plan` ne fonctionne pas.

use std::time::Duration;

use nos_txn::application::ApplicationResult;
use nos_txn::tracked::{BrandKind, IdTransaction, close_transactions_unfinished, start_message};

impl Bench {
    fn close(&self, reason: &str) -> Vec<CommitNumber> {
        ok(
            close_transactions_unfinished(
                self.store,
                &self.id(),
                "alice",
                self.timestamp(),
                reason,
            ),
            "clôture",
        )
    }
}

use std::collections::BTreeMap;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use nos_connect::errors::{ConnectionError, RpcError, RpcLabel, RpcSeverity, RpcErrorType};
use nos_connect::netconf_client::{
    Capabilities, ClientNetconf, Connector, NetconfConnector, Filter, ExchangeObserver,
    OptionsEdition, DeviceSession,
};
use nos_connect::netconf_transport::{Authentication, SshTarget, Secret, HostVerification};
use nos_connect::profile::{DeviceProfile, EffectiveSettings};
use nos_data::tree::{DataTree, IdDatastore};
use nos_data::codec_xml::{DecodingOptions, decoder_xml};

use nos_devices::inventory::{Device, Inventory, CredentialsSource};
use nos_devices::sync::sync_on_session;
use nos_store::history_log::LogFilter;
use nos_store::engine::{
    ConfigStored, Timestamp, DeviceId, Store, NewCommit, CommitNumber,
};
use nos_testkit::sim_behaviors::{Trigger, Effect, Failure, Repetition};
use nos_testkit::sim_netconf::{
    Authentication as AuthSim, ConfigSimulator, ModuleYang, SimulatorHandle, Simulator,
};
use nos_testkit::sim_store::{NS_NETCONF_BASE, NodeXml, LightSchema, TagError};
use nos_txn::application::{OptionsApplication, ApplicationReport, apply_plan};
use nos_txn::errors::TxnError;
use nos_txn::plan::{Plan, compute_plan};
use nos_txn::tracked::{TransactionMark, parse_message};
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};

const NS: &str = "urn:nos:wp124t";
const PROFILE_NAME: &str = "profil-wp124t";
const VAR_USER: &str = "NOS_WP124T_UTILISATEUR";
const VAR_PASSWORD: &str = "NOS_WP124T_MOT_DE_PASSE";
const VAR_CHILD: &str = "NOS_WP124T_ENFANT";
const URI_VALIDATE: &str = "urn:ietf:params:netconf:capability:validate:1.0";
const LIGHT_SCHEMA: &str =
    "lists:\n  - path: /{urn:nos:wp124t}conf/{urn:nos:wp124t}interface\n    keys: [nom]\n";

const MODULE_YANG: &str = r#"module nos-wp124t {
  yang-version 1.1;
  namespace "urn:nos:wp124t";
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
/// avec les rappels de l'espion).
fn leak<T>(value: T) -> &'static T {
    Box::leak(Box::new(value))
}

/// Identifiants posés par le parent dans l'environnement de l'enfant.
#[derive(Clone)]
struct Credentials {
    user: String,
    password: String,
}

/// L'équipement lit ses identifiants dans l'environnement et l'édition 2024 interdit `set_var` sans
/// `unsafe` : le test relance son propre binaire (`--exact`) avec des variables posées par
/// `Command::env`. Dans l'enfant : rend les identifiants. Dans le parent : lance l'enfant, vérifie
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

/// `<conf>` avec un nom et les interfaces `(name, description, mtu)`.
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

/// Config de départ de l'équipement.
fn config_departure() -> NodeXml {
    data(vec![conf(
        "routeur",
        &[("eth0", "ancienne", 1500), ("eth1", "fibre", 1500)],
    )])
}

/// Config voulue : `eth0` change de description, `eth2` est créée.
fn wanted_config() -> NodeXml {
    data(vec![conf(
        "routeur",
        &[
            ("eth0", "nouvelle", 1500),
            ("eth1", "fibre", 1500),
            ("eth2", "backup", 1400),
        ],
    )])
}

/// Autre config voulue (deuxième modification, à partir de `wanted_config`).
fn wanted_config_second() -> NodeXml {
    data(vec![conf(
        "routeur",
        &[
            ("eth0", "nouvelle", 9000),
            ("eth1", "fibre", 1500),
            ("eth2", "backup", 1400),
        ],
    )])
}

fn schema() -> Arc<YangContext> {
    let builder = ok(
        ContextBuilder::new().add_module_text(MODULE_YANG, FormatSource::Yang),
        "module de test",
    );
    Arc::new(ok(builder.compile(), "compilation du module"))
}

/// Arbre de données des racines `conf` d'un `<data>` (ce que la copie contient après `sync-from`).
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

fn failure_error_rpc(operation: &str, repetition: Repetition) -> Failure {
    Failure {
        trigger: Trigger::Operation(operation.to_owned()),
        effect: Effect::RpcError {
            tag: TagError::InvalidValue,
            message: "refusé pour le test".to_owned(),
        },
        repetition,
    }
}

fn rpc_error_invalid_value() -> RpcError {
    RpcError {
        error_type: RpcErrorType::Protocol,
        label: RpcLabel::InvalidValue,
        severity: RpcSeverity::Error,
        label_app: None,
        path: None,
        message: Some("refusé pour le test".to_owned()),
        info: Vec::new(),
    }
}

// ---------------------------------------------------------------------------------------
// Espion : session et connecteur qui notent les opérations et portent des rappels de test
// ---------------------------------------------------------------------------------------

type Callback = Arc<dyn Fn() + Send + Sync>;

/// État partagé entre le banc et les sessions ouvertes par `apply_plan`.
#[derive(Default)]
struct Ctx {
    ops: Mutex<Vec<String>>,
    reads: AtomicUsize,
    validate_refused: AtomicBool,
    commit_sent: AtomicBool,
    freeze_after_commit: AtomicBool,
    after_commit: Mutex<Option<Callback>>,
    before_reread: Mutex<Option<Callback>>,
}

impl Ctx {
    fn note(&self, op: &str) {
        if let Ok(mut ops) = self.ops.lock() {
            ops.push(op.to_owned());
        }
    }

    fn callback(location: &Mutex<Option<Callback>>) -> Option<Callback> {
        location.lock().ok().and_then(|g| g.clone())
    }
}

/// Session réelle (simulateur) enveloppée : le simulateur ne sait pas répondre à `validate`, donc
/// l'espion le joue lui-même (sans rien envoyer) et peut le refuser.
struct Spy {
    inner: ClientNetconf,
    ctx: Arc<Ctx>,
}

impl DeviceSession for Spy {
    fn capabilities(&self) -> &Capabilities {
        DeviceSession::capabilities(&self.inner)
    }

    fn is_usable(&self) -> bool {
        DeviceSession::is_usable(&self.inner)
    }

    fn settings(&self) -> Option<&EffectiveSettings> {
        DeviceSession::settings(&self.inner)
    }

    async fn read_config(
        &mut self,
        source: IdDatastore,
        filter: Option<&Filter>,
    ) -> Result<Vec<u8>, ConnectionError> {
        self.ctx.note("get-config");
        if self.ctx.reads.fetch_add(1, Ordering::SeqCst) == 1
            && let Some(callback) = Ctx::callback(&self.ctx.before_reread)
        {
            callback();
        }
        self.inner.read_config(source, filter).await
    }

    async fn read_state(&mut self, filter: Option<&Filter>) -> Result<Vec<u8>, ConnectionError> {
        self.ctx.note("get");
        self.inner.read_state(filter).await
    }

    async fn obtain_schema(
        &mut self,
        identifier: &str,
        version: Option<&str>,
        format: &str,
    ) -> Result<String, ConnectionError> {
        self.inner
            .obtain_schema(identifier, version, format)
            .await
    }

    async fn edit(
        &mut self,
        target: IdDatastore,
        config: &[u8],
        options: &OptionsEdition,
    ) -> Result<(), ConnectionError> {
        self.ctx.note("edit-config");
        self.inner.edit(target, config, options).await
    }

    async fn acquire_lock(&mut self, target: IdDatastore) -> Result<(), ConnectionError> {
        self.ctx.note("lock");
        self.inner.acquire_lock(target).await
    }

    async fn unlock(&mut self, target: IdDatastore) -> Result<(), ConnectionError> {
        self.ctx.note("unlock");
        self.inner.unlock(target).await
    }

    async fn validate(&mut self, _source: IdDatastore) -> Result<(), ConnectionError> {
        self.ctx.note("validate");
        if self.ctx.validate_refused.load(Ordering::SeqCst) {
            return Err(ConnectionError::Rpc {
                device: "r1".to_owned(),
                errors: vec![rpc_error_invalid_value()],
            });
        }
        Ok(())
    }

    async fn validate_candidate(&mut self) -> Result<(), ConnectionError> {
        self.ctx.note("commit");
        let outcome = self.inner.validate_candidate().await;
        if outcome.is_ok() {
            self.ctx.commit_sent.store(true, Ordering::SeqCst);
            if let Some(callback) = Ctx::callback(&self.ctx.after_commit) {
                callback();
            }
            if self.ctx.freeze_after_commit.load(Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
        }
        outcome
    }

    async fn abandon(&mut self) -> Result<(), ConnectionError> {
        self.ctx.note("discard-changes");
        self.inner.abandon().await
    }

    async fn close(self) -> Result<(), ConnectionError> {
        self.ctx.note("close-session");
        self.inner.close().await
    }
}

struct SpyWatcher {
    inner: NetconfConnector,
    ctx: Arc<Ctx>,
}

impl Connector for SpyWatcher {
    type Session = Spy;

    async fn open(
        &self,
        target: &SshTarget,
        observer: Option<Arc<dyn ExchangeObserver>>,
    ) -> Result<Spy, ConnectionError> {
        let inner = self.inner.open(target, observer).await?;
        Ok(Spy {
            inner,
            ctx: Arc::clone(&self.ctx),
        })
    }
}

// ---------------------------------------------------------------------------------------
// Banc : simulateur, magasin, inventaire à un équipement `r1`, profil
// ---------------------------------------------------------------------------------------

/// Réglages d'un banc.
struct Params {
    departure: NodeXml,
    target: &'static str,
    lock: bool,
    validate: bool,
    outages: Vec<Failure>,
    response_s: u64,
}

impl Params {
    /// Profil `candidate` avec verrou et `validate`.
    fn candidate(departure: NodeXml) -> Params {
        Params {
            departure,
            target: "candidate",
            lock: true,
            validate: true,
            outages: Vec::new(),
            response_s: 30,
        }
    }

    fn with_failures(mut self, outages: Vec<Failure>) -> Params {
        self.outages = outages;
        self
    }

    fn profile_yaml(&self) -> String {
        format!(
            "name: {PROFILE_NAME}\nbrand: test\nmodel: simulateur\nfamily: test\nsupport_level: simulateur\n\
             recognition:\n  - \"urn:ietf:params:netconf:base:1.0\"\n\
             modules:\n  source: get-schema\n  departure: [\"nos-wp124t\"]\n\
             target_datastore: {}\nacquire_lock: {}\nvalidate_before_commit: {}\n\
             read_filters:\n  - '<conf xmlns=\"{NS}\"/>'\n\
             timeouts:\n  connection_s: 10\n  response_s: {}\n",
            self.target, self.lock, self.validate, self.response_s
        )
    }
}

async fn start_sim(
    ids: &Credentials,
    params: &Params,
    outages: Vec<Failure>,
) -> SimulatorHandle {
    let mut cfg = ConfigSimulator::new_value(
        "sim-wp124t",
        AuthSim::Password {
            user: ids.user.clone(),
            password: ids.password.clone(),
        },
    );
    cfg.config_initial = Some(Arc::new(params.departure.clone()));
    cfg.schema = ok(LightSchema::from_yaml(LIGHT_SCHEMA), "schéma léger");
    cfg.modules = vec![ModuleYang {
        name: "nos-wp124t".to_owned(),
        revision: "2024-01-10".to_owned(),
        namespace_names: NS.to_owned(),
        text: MODULE_YANG.to_owned(),
    }];
    if params.validate {
        cfg.capabilities_additional = vec![URI_VALIDATE.to_owned()];
    }
    cfg.behaviors.outages = outages;
    ok(Simulator::start(cfg).await, "démarrage du simulateur")
}

struct Bench {
    sim: &'static SimulatorHandle,
    store: &'static Store,
    schema: Arc<YangContext>,
    profile: DeviceProfile,
    ids: Credentials,
    ctx: Arc<Ctx>,
    clock: AtomicU64,
}

impl Bench {
    /// Banc avec une copie synchronisée : un premier simulateur (sans panne) sert à la
    /// synchronisation, puis le simulateur de test (avec les pannes demandées, compteurs à zéro)
    /// prend sa place pour l'application.
    async fn create(ids: Credentials, params: Params) -> Bench {
        let sim_sync = start_sim(&ids, &params, Vec::new()).await;
        let sim = leak(start_sim(&ids, &params, params.outages.clone()).await);
        let store = leak(ok(Store::in_memory(), "magasin"));
        let profile = ok(
            DeviceProfile::from_yaml(&params.profile_yaml()),
            "profil",
        );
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
            Inventory::on(store).add(
                r1,
                &[PROFILE_NAME.to_owned()],
                "alice",
                Timestamp(1_700_000_000_000),
            ),
            "déclaration de r1",
        );
        let bench = Bench {
            sim,
            store,
            schema: schema(),
            profile,
            ids,
            ctx: Arc::new(Ctx::default()),
            clock: AtomicU64::new(1),
        };
        bench.sync_on(&sim_sync).await;
        sim_sync.stop().await;
        bench
    }

    fn id(&self) -> DeviceId {
        ok(DeviceId::new("r1"), "identifiant")
    }

    fn timestamp(&self) -> Timestamp {
        Timestamp(1_700_000_000_000 + self.clock.fetch_add(1, Ordering::Relaxed))
    }

    fn device(&self) -> Device {
        present(
            ok(
                Inventory::on(self.store).obtain(&self.id()),
                "obtenir r1",
            ),
            "r1",
        )
    }

    fn target_of(&self, sim: &SimulatorHandle) -> SshTarget {
        let mut target = SshTarget::new_value(
            "127.0.0.1",
            &self.ids.user,
            Authentication::Password(Secret::new(self.ids.password.clone())),
            HostVerification::Fingerprint(sim.fingerprint_host_key()),
        );
        target.port = sim.address().port();
        target
    }

    fn connector(&self) -> NetconfConnector {
        NetconfConnector::per_profile(self.profile.clone())
    }

    fn settings(&self) -> EffectiveSettings {
        let capabilities = ok(
            Capabilities::from_uris(&self.sim.capabilities()),
            "capacités du simulateur",
        );
        ok(self.profile.effective_settings(&capabilities), "réglages")
    }

    /// `sync-from` de `r1` depuis `sim` (la copie devient la config de ce simulateur).
    async fn sync_on(&self, sim: &SimulatorHandle) {
        let mut session = ok(
            self.connector().open(&self.target_of(sim), None).await,
            "session de synchronisation",
        );
        ok(
            sync_on_session(
                &mut session,
                &self.device(),
                None,
                &self.schema,
                self.store,
                "alice",
                self.timestamp(),
            )
            .await,
            "synchronisation",
        );
        let _ = session.close().await;
    }

    fn copy(&self) -> ConfigStored {
        present(
            ok(
                self.store.read_config(&self.id(), &self.schema),
                "lire la config",
            ),
            "copie de r1",
        )
    }

    /// Marques de transaction du journal, de la plus récente à la plus ancienne.
    fn marks(&self) -> Vec<TransactionMark> {
        ok(self.store.log(&LogFilter::default()), "journal")
            .iter()
            .filter_map(|c| parse_message(&c.message))
            .collect()
    }

    /// Config voulue (un `<data>`) décodée.
    fn tree(&self, root: &NodeXml) -> DataTree {
        tree_of(&self.schema, root)
    }

    fn plan_to(&self, desired: &NodeXml) -> Plan {
        let copy = self.copy();
        ok(
            compute_plan(&self.id(), &copy, &self.tree(desired), &self.settings()),
            "calcul du plan",
        )
    }

    fn options(&self, author: &str, message: &str) -> OptionsApplication {
        OptionsApplication::new_items(
            author,
            message,
            self.timestamp(),
            Arc::clone(&self.schema),
            self.settings(),
        )
    }

    async fn apply(&self, plan: &Plan) -> Result<ApplicationReport, TxnError> {
        self.apply_with(plan, &self.options("alice", "j1"))
            .await
    }

    async fn apply_with(
        &self,
        plan: &Plan,
        options: &OptionsApplication,
    ) -> Result<ApplicationReport, TxnError> {
        if let Ok(mut ops) = self.ctx.ops.lock() {
            ops.clear();
        }
        self.ctx.reads.store(0, Ordering::SeqCst);
        let connector = SpyWatcher {
            inner: self.connector(),
            ctx: Arc::clone(&self.ctx),
        };
        apply_plan(plan, &connector, &self.device(), self.store, options).await
    }

    /// Écrit un commit sans changement (marqueur fabriqué à la main).
    fn marker(&self, message: &str) -> CommitNumber {
        ok(
            self.store.validate_commit(NewCommit {
                author: "alice".to_owned(),
                message: message.to_owned(),
                timestamp: self.timestamp(),
                changes: Vec::new(),
            }),
            "marqueur",
        )
    }
}

// ---------------------------------------------------------------------------------------
// Capture des étendues et des événements `tracing` (couche écrite ici, sans dépendance de plus)
// ---------------------------------------------------------------------------------------

/// Une étendue vue par la capture.
#[derive(Clone, Debug)]
struct SeenSpan {
    id: u64,
    name: String,
    parent: Option<String>,
    fields: BTreeMap<String, String>,
    is_open: u64,
    closed: Option<u64>,
    start: std::time::Instant,
    duration: Option<std::time::Duration>,
}

/// Un événement vu par la capture.
#[derive(Clone, Debug)]
struct SeenEvent {
    level: tracing::Level,
    span: Option<String>,
    fields: BTreeMap<String, String>,
}

#[derive(Default)]
struct CaptureState {
    spans: Mutex<Vec<SeenSpan>>,
    events: Mutex<Vec<SeenEvent>>,
    clock: AtomicU64,
}

impl CaptureState {
    fn spans(&self) -> Vec<SeenSpan> {
        self.spans.lock().map(|s| s.clone()).unwrap_or_default()
    }

    fn events(&self) -> Vec<SeenEvent> {
        self.events
            .lock()
            .map(|e| e.clone())
            .unwrap_or_default()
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
        attrs: &tracing::span::Attributes<'_>,
        id: &tracing::span::Id,
        ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let mut fields = BTreeMap::new();
        attrs.record(&mut Visitor(&mut fields));
        let parent = ctx
            .span(id)
            .and_then(|s| s.parent())
            .map(|p| p.name().to_owned());
        let is_open = self.0.clock.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut spans) = self.0.spans.lock() {
            spans.push(SeenSpan {
                id: id.into_u64(),
                name: attrs.metadata().name().to_owned(),
                parent,
                fields,
                is_open,
                closed: None,
                start: std::time::Instant::now(),
                duration: None,
            });
        }
    }

    fn on_record(
        &self,
        id: &tracing::span::Id,
        values: &tracing::span::Record<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        if let Ok(mut spans) = self.0.spans.lock()
            && let Some(s) = spans.iter_mut().find(|s| s.id == id.into_u64())
        {
            values.record(&mut Visitor(&mut s.fields));
        }
    }

    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let mut fields = BTreeMap::new();
        event.record(&mut Visitor(&mut fields));
        let span = ctx.event_span(event).map(|s| s.name().to_owned());
        if let Ok(mut events) = self.0.events.lock() {
            events.push(SeenEvent {
                level: *event.metadata().level(),
                span,
                fields,
            });
        }
    }

    fn on_close(&self, id: tracing::span::Id, _ctx: tracing_subscriber::layer::Context<'_, S>) {
        let end = self.0.clock.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut spans) = self.0.spans.lock()
            && let Some(s) = spans.iter_mut().find(|s| s.id == id.into_u64())
        {
            s.closed = Some(end);
            s.duration = Some(s.start.elapsed());
        }
    }
}

/// Installe la capture pour le fil courant (les tests utilisent le moteur à un seul fil) ; la
/// capture s'arrête quand la garde est détruite.
fn install_capture() -> (Arc<CaptureState>, tracing::subscriber::DefaultGuard) {
    use tracing_subscriber::layer::SubscriberExt;
    let state = Arc::new(CaptureState::default());
    let subscriber = tracing_subscriber::registry().with(CaptureLayer(Arc::clone(&state)));
    (state, tracing::subscriber::set_default(subscriber))
}

// ---------------------------------------------------------------------------------------
// Aides propres à ces tests
// ---------------------------------------------------------------------------------------

/// L'application doit réussir : rend le rapport et le numéro du commit final.
fn applied(outcome: Result<ApplicationReport, TxnError>) -> (ApplicationReport, CommitNumber) {
    let report = ok(outcome, "application");
    match report.outcome {
        ApplicationResult::Applied(n) => (report, n),
        ApplicationResult::NothingToDo => panic!("« appliqué » attendu, reçu « rien à faire »"),
    }
}

/// L'application doit échouer : rend l'erreur.
fn failure(outcome: Result<ApplicationReport, TxnError>) -> TxnError {
    match outcome {
        Err(e) => e,
        Ok(report) => panic!("un échec était attendu, reçu {report:?}"),
    }
}

/// Étendues enfants de la racine, dans l'ordre d'ouverture.
fn children(capture: &CaptureState) -> Vec<SeenSpan> {
    let mut v: Vec<SeenSpan> = capture
        .spans()
        .into_iter()
        .filter(|s| s.name != "transaction")
        .collect();
    v.sort_by_key(|s| s.is_open);
    v
}

fn roots(capture: &CaptureState) -> Vec<SeenSpan> {
    capture
        .spans()
        .into_iter()
        .filter(|s| s.name == "transaction")
        .collect()
}

// ---------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-SIG-4, NSO-TXN-PROGRESSION-03
#[tokio::test]
async fn tracked_span_transaction() {
    let Some(ids) = parent_or_child("tracked_span_transaction") else {
        return;
    };
    let bench = Bench::create(ids, Params::candidate(config_departure())).await;
    let plan = bench.plan_to(&wanted_config());
    let (capture, _guard) = install_capture();
    let (report, _) = applied(bench.apply(&plan).await);
    let roots = roots(&capture);
    assert_eq!(roots.len(), 1, "un seul span racine `transaction`");
    let root = &roots[0];
    assert!(root.parent.is_none(), "c'est la racine");
    assert_eq!(
        root.fields.get("transaction_id"),
        Some(&report.id.to_string())
    );
    assert_eq!(
        root.fields.get("equipement").map(String::as_str),
        Some("r1")
    );
    assert_eq!(
        root.fields.get("fingerprint_plan"),
        Some(&plan.fingerprint.to_string())
    );
}

// exigence: NSO-TXN-ATOMIQUE-14
// exigence: NSO-TXN-PROGRESSION-01
// exigence: BRIEF-SIG-4
#[tokio::test]
async fn tracked_steps_in_order() {
    let Some(ids) = parent_or_child("tracked_steps_in_order") else {
        return;
    };
    let bench = Bench::create(ids, Params::candidate(config_departure())).await;
    let plan = bench.plan_to(&wanted_config());
    let (capture, _guard) = install_capture();
    applied(bench.apply(&plan).await);
    let steps = children(&capture);
    let names: Vec<&str> = steps.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "controle_plan",
            "enregistrement",
            "connexion",
            "verrou",
            "controle_synchro",
            "envoi",
            "validation",
            "commit",
            "relecture",
            "deverrouillage",
            "enregistrement"
        ]
    );
    assert_eq!(names.iter().filter(|n| **n == "connexion").count(), 1);
    assert!(
        steps
            .iter()
            .all(|s| s.parent.as_deref() == Some("transaction")),
        "enfants de la racine"
    );
    // ouverts et fermés dans cet ordre
    let closings: Vec<Option<u64>> = steps.iter().map(|s| s.closed).collect();
    assert!(closings.iter().all(Option::is_some), "toutes fermées");
    assert!(
        closings.windows(2).all(|w| w[0] < w[1]),
        "fermées dans l'ordre d'ouverture : {closings:?}"
    );
}

// exigence: BRIEF-SIG-4, BRIEF-SIG-3
#[tokio::test]
async fn tracked_unique_identifier_and_history() {
    let Some(ids) = parent_or_child("tracked_unique_identifier_and_history") else {
        return;
    };
    let bench = Bench::create(ids, Params::candidate(config_departure())).await;
    let (capture, _guard) = install_capture();
    let plan1 = bench.plan_to(&wanted_config());
    let (r1, n1) = applied(bench.apply(&plan1).await);
    let plan2 = bench.plan_to(&wanted_config_second());
    let (r2, n2) = applied(bench.apply(&plan2).await);
    assert_ne!(r1.id, r2.id, "deux transactions, deux identifiants");

    let mut seen_items: Vec<String> = roots(&capture)
        .iter()
        .filter_map(|s| s.fields.get("transaction_id").cloned())
        .collect();
    seen_items.sort();
    let mut expected_all = vec![r1.id.to_string(), r2.id.to_string()];
    expected_all.sort();
    assert_eq!(
        seen_items, expected_all,
        "les spans portent les identifiants des rapports"
    );

    let log = ok(bench.store.log(&LogFilter::default()), "journal");
    for (report, number_value) in [(&r1, n1), (&r2, n2)] {
        let commit = present(
            log.iter().find(|c| c.number_value == number_value),
            "commit final dans l'historique",
        );
        let brand = present(parse_message(&commit.message), "marque de transaction");
        assert_eq!(brand.id, report.id, "l'identifiant du commit final");
    }
}

// exigence: BRIEF-SIG-4
#[tokio::test]
async fn tracked_error_event() {
    let Some(ids) = parent_or_child("tracked_error_event") else {
        return;
    };
    let params = Params::candidate(config_departure())
        .with_failures(vec![failure_error_rpc("edit-config", Repetition::Always)]);
    let bench = Bench::create(ids, params).await;
    let plan = bench.plan_to(&wanted_config());
    let (capture, _guard) = install_capture();
    let e = failure(bench.apply(&plan).await);
    assert!(matches!(e, TxnError::DeviceFailure { .. }), "{e:?}");
    let errors: Vec<SeenEvent> = capture
        .events()
        .into_iter()
        .filter(|evnt| evnt.level == tracing::Level::ERROR)
        .collect();
    assert_eq!(errors.len(), 1, "un événement ERROR : {errors:?}");
    let evnt = &errors[0];
    assert_eq!(evnt.span.as_deref(), Some("envoi"), "dans le span de l'étape");
    let field = |name: &str| evnt.fields.get(name).map(String::as_str);
    assert_eq!(field("equipement"), Some("r1"));
    assert_eq!(field("etape"), Some("envoi"));
    assert_eq!(field("effet"), Some("inchange"));
    assert_eq!(field("error_tag"), Some("invalid-value"));
}

// exigence: BRIEF-SIG-4
#[tokio::test]
async fn tracked_duration_per_step() {
    let Some(ids) = parent_or_child("tracked_duration_per_step") else {
        return;
    };
    let bench = Bench::create(ids, Params::candidate(config_departure())).await;
    let plan = bench.plan_to(&wanted_config());
    let (capture, _guard) = install_capture();
    let (report, _) = applied(bench.apply(&plan).await);
    let roots = roots(&capture);
    assert_eq!(roots.len(), 1);
    let root_duration = present(roots[0].duration, "racine fermée");
    let steps = children(&capture);
    assert!(!steps.is_empty());
    let mut checksum = Duration::ZERO;
    for s in &steps {
        checksum += present(s.duration, &format!("étape {} fermée", s.name));
    }
    assert!(
        checksum <= root_duration,
        "somme des étapes {checksum:?} > racine {root_duration:?}"
    );
    // la chronologie du rapport suit les mêmes étapes
    assert!(!report.chronology.steps().is_empty());
}

// exigence: BRIEF-SIG-4, NSO-TXN-DRYRUN-01
#[tokio::test]
async fn tracked_empty_plan() {
    let Some(ids) = parent_or_child("tracked_empty_plan") else {
        return;
    };
    let bench = Bench::create(ids, Params::candidate(config_departure())).await;
    let plan = bench.plan_to(&config_departure());
    assert!(plan.is_empty());
    let (capture, _guard) = install_capture();
    let report = ok(bench.apply(&plan).await, "application d'un plan vide");
    assert_eq!(report.outcome, ApplicationResult::NothingToDo);
    let roots = roots(&capture);
    assert_eq!(roots.len(), 1);
    assert_eq!(
        roots[0].fields.get("resultat").map(String::as_str),
        Some("rien à faire")
    );
    assert!(
        children(&capture).iter().all(|s| s.name != "connexion"),
        "aucune connexion"
    );
}

// exigence: BRIEF-SEC-1
#[tokio::test]
async fn tracked_no_secret() {
    let Some(ids) = parent_or_child("tracked_no_secret") else {
        return;
    };
    let secrets = [ids.password.clone(), ids.user.clone()];
    // un succès puis un échec : tout ce que la capture voit
    let params = Params::candidate(config_departure())
        .with_failures(vec![failure_error_rpc("edit-config", Repetition::Once)]);
    let bench = Bench::create(ids, params).await;
    let plan = bench.plan_to(&wanted_config());
    let (capture, _guard) = install_capture();
    let e = failure(bench.apply(&plan).await);
    assert!(matches!(e, TxnError::DeviceFailure { .. }), "{e:?}");
    let plan2 = bench.plan_to(&wanted_config());
    applied(bench.apply(&plan2).await);

    let mut texts: Vec<String> = Vec::new();
    for s in capture.spans() {
        texts.push(s.name.clone());
        texts.extend(s.fields.into_values());
    }
    for evnt in capture.events() {
        texts.extend(evnt.fields.into_values());
    }
    assert!(texts.len() > 10, "la capture a vu quelque chose");
    for text in &texts {
        for secret in &secrets {
            assert!(
                !text.contains(secret.as_str()),
                "secret dans le suivi : {text}"
            );
        }
        for config in ["<conf", "backup"] {
            assert!(
                !text.contains(config),
                "contenu de configuration dans le suivi : {text}"
            );
        }
    }
}

// exigence: BRIEF-SIG-3, BRIEF-SIG-4
#[tokio::test]
async fn tracked_parse_message_four_formats() {
    let Some(ids) = parent_or_child("tracked_parse_message_four_formats") else {
        return;
    };
    // les quatre formats viennent de vraies transactions : un échec (début puis échec), un succès,
    // une clôture explicite
    let params = Params::candidate(config_departure())
        .with_failures(vec![failure_error_rpc("edit-config", Repetition::Once)]);
    let bench = Bench::create(ids, params).await;
    let plan1 = bench.plan_to(&wanted_config());
    let e = failure(bench.apply(&plan1).await);
    assert!(matches!(e, TxnError::DeviceFailure { .. }), "{e:?}");
    let plan2 = bench.plan_to(&wanted_config());
    let (report, _) = applied(bench.apply(&plan2).await);
    let id_closure = IdTransaction::new();
    bench.marker(&start_message(id_closure, &bench.id(), &plan2.fingerprint));
    assert_eq!(bench.close("acquittement").len(), 1);

    // du plus récent au plus ancien : clôture, succès, début, échec, début
    let marks = bench.marks();
    assert_eq!(marks.len(), 6, "{marks:?}");
    assert_eq!(marks[0].id, id_closure);
    assert_eq!(
        marks[0].kind,
        BrandKind::Closure {
            reason: "acquittement".to_owned()
        }
    );
    assert_eq!(
        marks[1].kind,
        BrandKind::Begin {
            device: "r1".to_owned(),
            fingerprint: plan2.fingerprint.to_string()
        }
    );
    assert_eq!(marks[1].id, id_closure);
    assert_eq!(marks[2].id, report.id);
    assert_eq!(marks[2].kind, BrandKind::Success);
    assert_eq!(marks[3].id, report.id);
    assert_eq!(
        marks[3].kind,
        BrandKind::Begin {
            device: "r1".to_owned(),
            fingerprint: plan2.fingerprint.to_string()
        }
    );
    assert_eq!(marks[4].id, plan1.id);
    assert_eq!(
        marks[4].kind,
        BrandKind::Failure {
            effect: "inchange".to_owned()
        }
    );
    assert_eq!(marks[5].id, plan1.id);
    assert!(matches!(marks[5].kind, BrandKind::Begin { .. }));

    // un message d'utilisateur quelconque n'est reconnu comme aucun marqueur
    assert!(parse_message("sync-from r1").is_none());
    assert!(parse_message("j1\n\ntransaction pas-un-identifiant").is_none());
    assert!(
        parse_message("transaction 0000000000000001 : échec (effet inchange)\nsuite").is_none(),
        "seule la dernière ligne compte"
    );
}
