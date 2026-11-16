//! Tests d'acceptation verrouillés (WP616T) : un point de service servi par du code **externe** (le
//! Python, dans un processus séparé) suit exactement le cycle de vie d'un service de J3 (mémoire de
//! service, recalcul partiel, prévisualisation, bac à sable), selon le contrat WP601 § 5.
//!
//! Le « Python » est simulé par `Fake`, une implémentation de test de `ExternalServiceCallback` : elle
//! écrit dans des équipements par `ServiceTransactionAccess`, applique un template, échoue, attend,
//! renvoie des propriétés, compte ses appels. Aucun processus, aucune socket, aucun réseau : les
//! équipements sont des configs en mémoire (le « faux équipement » reçoit les configs cibles du plan).
//!
//! Le registre est celui de J3 (`ServicePointRegistry`), le cycle est `CycleServices::compute`.
//!
//! **Exécution** : `compute` est synchrone et l'adaptateur attend le futur externe par
//! `block_in_place` + `Handle::block_on` (contrat § 5.1.1). Ce couple exige un fil **de travail** du
//! runtime multi-fils : le fil principal d'un `#[tokio::test]` n'en est pas un. Chaque appel de
//! `compute` passe donc par `tokio::spawn` (comme en production) ; les tests s'écrivent en
//! `#[tokio::test(flavor = "multi_thread")]`.
//!
//! Choix d'interprétation (contrat muet ou ambigu, le plus prudent est retenu ; voir le rapport) :
//!
//! - chemins de l'accès : forme du contrat (`/ncs:devices/device{r1}/config/<module>:conf/mtu`) ;
//! - les écritures sont validées sur le contenu des configs cibles et sur `ServiceMemory::modifications`
//!   (aucune API de J3 ne montre les données auxiliaires ni les propriétés : elles s'observent par leurs
//!   effets) ;
//! - un template appliqué par nom depuis un rappel est cherché dans le même registre (`record_template`,
//!   par `Template::name()`) : le contrat ne dit pas où l'adaptateur trouve les templates ;
//! - un rappel retiré donne `UnknownServicePoint` ou `CallbackFailed` « aucun rappel » (les deux sont admis).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use nos_data::tree::DataTree;
use nos_data::path::DataPath;
use nos_data::codec_xml::{DecodingOptions, decoder_xml};
use nos_data::diff::diff;
use nos_data::value::DataValue;
use nos_services::sandbox::Sandbox;
use nos_services::cycle::{CycleServices, CycleEntry, OperationService, PlanService};
use nos_services::errors::ServiceError;
use nos_services::memory::{DevicesState, IdInstance, ServiceMemory};
use nos_services::preview::{
    PreviewFormat, PreviewOptions, make_preview,
};
use nos_services::recalculation::RecalculationEngine;
use nos_services::redeployment::redeploy;
use nos_services::servicepoint::{
    ServiceTransactionAccess, CallbackCapabilities, ChangeContext, CallbackContext,
    ExternalCallbackError, FutureCallback, Implementation, TemplateParameters, Properties,
    ServiceCallback, ExternalServiceCallback, ServicePointRegistry, CallbackResult,
};
use nos_services::template::evaluation::{
    TemplateContext, DeviceEffect, Effects, SchemasProvider,
};
use nos_services::template::{OperationTemplate, Template};
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};

const NS_DEVICE: &str = "urn:nos:wp616t:eq";
const NS_SVC: &str = "urn:nos:wp616t:svc";
const MOD_DEVICE: &str = "nos-wp616t-eq";
const MOD_SVC: &str = "svc-wp616t";

/// Écriture minimale inventée du module qui définit `servicepoint` (aucun modèle de Cisco).
const YANG_NCS: &str = r#"module tailf-ncs {
  yang-version 1.1;
  namespace "http://tail-f.com/ns/ncs";
  prefix ncs;
  extension servicepoint { argument name; }
}
"#;

/// Modèle des équipements (inventé) : cinq feuilles sous `conf`.
const YANG_DEV: &str = r#"module nos-wp616t-eq {
  yang-version 1.1;
  namespace "urn:nos:wp616t:eq";
  prefix e;
  container conf {
    leaf mtu { type uint32; }
    leaf description { type string; }
    leaf hote { type string; }
    leaf serveur { type string; }
    leaf vitesse { type uint32; }
  }
}
"#;

/// Modèle de service (inventé) : cinq points ; `masked` est une donnée auxiliaire (`config false`).
const YANG_SVC: &str = r#"module svc-wp616t {
  yang-version 1.1;
  namespace "urn:nos:wp616t:svc";
  prefix s;
  import tailf-ncs { prefix ncs; }
  container globaux { leaf valeur { type uint32; } }
  container reserve { leaf note { type string; } }
  list vpn {
    key name;
    ncs:servicepoint "vpn-ext-p";
    leaf name { type string; }
    leaf debit { type uint32; }
    leaf masque { type string; config false; }
  }
  list lien {
    key name;
    ncs:servicepoint "lien-ext-p";
    leaf name { type string; }
    leaf debit { type uint32; }
  }
  list natif {
    key name;
    ncs:servicepoint "natif-p";
    leaf name { type string; }
    leaf debit { type uint32; }
  }
  list partage {
    key name;
    ncs:servicepoint "partage-ext-p";
    leaf name { type string; }
    leaf debit { type uint32; }
  }
  list prive {
    key name;
    ncs:servicepoint "prive-ext-p";
    leaf name { type string; }
    leaf debit { type uint32; }
  }
}
"#;

/// Les feuilles de `conf`, dans l'ordre du modèle.
const LEAVES: [&str; 5] = ["mtu", "description", "hote", "serveur", "vitesse"];
const DEVICES: [&str; 4] = ["r1", "r2", "r3", "r4"];

// ---------------------------------------------------------------------------------------
// Aides générales (les assertions sont dans les tests)
// ---------------------------------------------------------------------------------------

fn ok<T, E: Debug>(outcome: Result<T, E>, context: &str) -> T {
    outcome.unwrap_or_else(|e| panic!("{context} : {e:?}"))
}

fn present<T>(value: Option<T>, context: &str) -> T {
    value.unwrap_or_else(|| panic!("{context} : absent"))
}

/// L'opération doit échouer : rend l'erreur.
fn expect_failure<T: Debug>(outcome: Result<T, ServiceError>) -> ServiceError {
    match outcome {
        Err(e) => e,
        Ok(v) => panic!("un échec était attendu, reçu {v:?}"),
    }
}

fn path(text: &str) -> DataPath {
    ok(DataPath::parse(text), "chemin")
}

fn set_of(elements: &[&str]) -> BTreeSet<String> {
    elements.iter().map(|e| (*e).to_owned()).collect()
}

fn pairs(elements: &[(&str, &str)]) -> BTreeSet<(String, String)> {
    elements
        .iter()
        .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
        .collect()
}

/// Attend (au plus 20 s) qu'une condition devienne vraie.
async fn wait_on(condition: impl Fn() -> bool) {
    for _ in 0..4000 {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("condition jamais atteinte");
}

fn compile(modules: &[&str]) -> Arc<YangContext> {
    let mut builder = ContextBuilder::new();
    for text in modules {
        builder = ok(
            builder.add_module_text(text, FormatSource::Yang),
            "module de test",
        );
    }
    Arc::new(ok(builder.compile(), "compilation"))
}

fn schema_dev() -> Arc<YangContext> {
    static S: OnceLock<Arc<YangContext>> = OnceLock::new();
    Arc::clone(S.get_or_init(|| compile(&[YANG_DEV])))
}

fn schema_svc() -> Arc<YangContext> {
    static S: OnceLock<Arc<YangContext>> = OnceLock::new();
    Arc::clone(S.get_or_init(|| compile(&[YANG_NCS, YANG_SVC])))
}

fn decoder(schema: &Arc<YangContext>, xml: &str) -> DataTree {
    ok(
        decoder_xml(schema, xml.as_bytes(), &DecodingOptions::default()),
        "décodage",
    )
}

// ---------------------------------------------------------------------------------------
// Configs d'équipements : valeurs par feuille
// ---------------------------------------------------------------------------------------

/// Valeurs des feuilles de `conf`, par équipement.
type Values = BTreeMap<String, BTreeMap<&'static str, String>>;

/// Config de départ : `description = base`, `speed = 100` sur chaque équipement.
fn departure() -> Values {
    DEVICES
        .iter()
        .map(|e| {
            let mut f = BTreeMap::new();
            f.insert("description", "base".to_owned());
            f.insert("vitesse", "100".to_owned());
            ((*e).to_owned(), f)
        })
        .collect()
}

/// `base` où les écritures (équipement, feuille, valeur) s'appliquent, la dernière l'emportant.
fn with(mut base: Values, writes: &[(&str, &str, &str)]) -> Values {
    for (device, leaf, value) in writes {
        let name = present(
            LEAVES.iter().find(|f| **f == *leaf),
            "feuille connue du modèle",
        );
        base.entry((*device).to_owned())
            .or_default()
            .insert(name, (*value).to_owned());
    }
    base
}

fn tree_device(values: &BTreeMap<&'static str, String>) -> DataTree {
    let mut xml = format!("<conf xmlns=\"{NS_DEVICE}\">");
    for leaf in LEAVES {
        if let Some(v) = values.get(leaf) {
            xml.push_str(&format!("<{leaf}>{v}</{leaf}>"));
        }
    }
    xml.push_str("</conf>");
    decoder(&schema_dev(), &xml)
}

fn configs(values: &Values) -> DevicesState {
    values
        .iter()
        .map(|(e, v)| (e.clone(), tree_device(v)))
        .collect()
}

/// Valeur d'une feuille de `conf` dans une config d'équipement.
fn leaf(tree: &DataTree, name: &str) -> Option<String> {
    tree
        .obtain(&path(&format!("/{MOD_DEVICE}:conf/{name}")))
        .and_then(|v| v.value().map(|x| x.canonical_form()))
}

fn last_name(c: &DataPath) -> String {
    c.steps().last().map(|e| e.name.clone()).unwrap_or_default()
}

/// (équipement, feuille) écrits par l'instance, d'après la mémoire du plan.
fn modifications(plan: &PlanService, instance: &IdInstance) -> BTreeSet<(String, String)> {
    ok(
        plan.memory_after().modifications(instance),
        "modifications",
    )
    .iter()
    .map(|m| (m.device.clone(), last_name(&m.path)))
    .filter(|(_, name)| LEAVES.contains(&name.as_str()))
    .collect()
}

/// Les configs cibles du plan sont exactement `expected` pour `touches`, et ne touchent rien d'autre.
fn verify_plan(plan: &PlanService, expected: &Values, touches: &[&str]) {
    assert_eq!(
        plan.touched_devices(),
        set_of(touches),
        "équipements touchés"
    );
    for device in touches {
        let wanted = tree_device(present(expected.get(*device), "valeurs attendues"));
        assert!(
            plan.targets().get(*device) == Some(&wanted),
            "config cible de {device} inattendue"
        );
    }
}

// ---------------------------------------------------------------------------------------
// Monde : schémas, registre, cycle ; données de service
// ---------------------------------------------------------------------------------------

struct Schemas;

impl SchemasProvider for Schemas {
    fn schema(&self, device: &str) -> Option<Arc<YangContext>> {
        DEVICES.contains(&device).then(schema_dev)
    }

    fn profile(&self, device: &str) -> Option<String> {
        DEVICES
            .contains(&device)
            .then(|| "profil-wp616t".to_owned())
    }

    fn devices(&self) -> Vec<String> {
        DEVICES.iter().map(|e| (*e).to_owned()).collect()
    }
}

struct World {
    cycle: CycleServices,
    registry: Arc<ServicePointRegistry>,
}

fn world() -> Arc<World> {
    let registry = Arc::new(ServicePointRegistry::new());
    let schemas: Arc<dyn SchemasProvider> = Arc::new(Schemas);
    Arc::new(World {
        cycle: CycleServices::new(Arc::clone(&registry), schemas),
        registry,
    })
}

fn point_of(list: &str) -> &'static str {
    match list {
        "vpn" => "vpn-ext-p",
        "lien" => "lien-ext-p",
        "natif" => "natif-p",
        "partage" => "partage-ext-p",
        "prive" => "prive-ext-p",
        other => panic!("liste inconnue {other}"),
    }
}

fn id(list: &str, name: &str) -> IdInstance {
    IdInstance::from_path(&path(&format!("/{MOD_SVC}:{list}[name='{name}']")))
}

fn create(list: &str, name: &str) -> OperationService {
    OperationService::Create {
        instance: id(list, name),
        point: point_of(list).to_owned(),
    }
}

fn modify(list: &str, name: &str) -> OperationService {
    OperationService::Modify {
        instance: id(list, name),
        point: point_of(list).to_owned(),
    }
}

fn delete(list: &str, name: &str) -> OperationService {
    OperationService::Delete {
        instance: id(list, name),
    }
}

/// Vue de données de service : instances (liste, nom, débit) et, si donné, `/global_values/value`.
fn data_with(elements: &[(&str, &str, u32)], global_values: Option<u32>) -> DataTree {
    let mut xml = String::new();
    if let Some(v) = global_values {
        xml.push_str(&format!(
            "<globaux xmlns=\"{NS_SVC}\"><valeur>{v}</valeur></globaux>"
        ));
    }
    for (list, name, throughput) in elements {
        xml.push_str(&format!(
            "<{list} xmlns=\"{NS_SVC}\"><name>{name}</name><debit>{throughput}</debit></{list}>"
        ));
    }
    decoder(&schema_svc(), &xml)
}

fn data(elements: &[(&str, &str, u32)]) -> DataTree {
    data_with(elements, None)
}

/// État du service entre deux opérations : données, configs des équipements, mémoire.
#[derive(Clone)]
struct State {
    data: DataTree,
    configs: DevicesState,
    memory: ServiceMemory,
}

fn initial_state(data: DataTree) -> State {
    State {
        data,
        configs: configs(&departure()),
        memory: ServiceMemory::new_value(),
    }
}

/// État après application du plan (le faux équipement reçoit les configs cibles).
fn next(state: &State, data: DataTree, plan: &PlanService) -> State {
    let mut configs = state.configs.clone();
    for (device, target) in plan.targets() {
        configs.insert(device.clone(), target.clone());
    }
    State {
        data,
        configs,
        memory: plan.memory_after().clone(),
    }
}

/// `compute` dans une tâche du runtime (fil de travail) : voir l'en-tête du fichier.
async fn compute(
    m: &Arc<World>,
    state: &State,
    operations: Vec<OperationService>,
) -> Result<PlanService, ServiceError> {
    let (m, e) = (Arc::clone(m), state.clone());
    match tokio::spawn(async move {
        m.cycle.compute(&CycleEntry {
            data: &e.data,
            configs: &e.configs,
            memory: &e.memory,
            operations: &operations,
        })
    })
    .await
    {
        Ok(outcome) => outcome,
        Err(e) => panic!("la tâche de calcul a échoué : {e}"),
    }
}

async fn redeploy_instance(
    m: &Arc<World>,
    state: &State,
    instance: &IdInstance,
) -> Result<PlanService, ServiceError> {
    let (m, e, i) = (Arc::clone(m), state.clone(), instance.clone());
    match tokio::spawn(async move {
        redeploy(
            &m.cycle,
            &CycleEntry {
                data: &e.data,
                configs: &e.configs,
                memory: &e.memory,
                operations: &[],
            },
            &i,
        )
    })
    .await
    {
        Ok(outcome) => outcome,
        Err(e) => panic!("la tâche de redéploiement a échoué : {e}"),
    }
}

// ---------------------------------------------------------------------------------------
// Le faux rappel externe
// ---------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    Exception,
    Absent,
    Timeout,
    VmDead,
}

impl Fault {
    fn error(self) -> ExternalCallbackError {
        match self {
            Fault::Exception => ExternalCallbackError::Exception {
                class_name: "ValueError".to_owned(),
                message: "mauvaise valeur".to_owned(),
                trace: "Traceback (test)".to_owned(),
            },
            Fault::Absent => ExternalCallbackError::Absent,
            Fault::Timeout => ExternalCallbackError::TimeoutExceeded { timeout_ms: 100 },
            Fault::VmDead => ExternalCallbackError::VmDead {
                vm: "vm-test".to_owned(),
            },
        }
    }
}

/// Point de passage de test : le rappel signale qu'il est entré, puis attend la libération.
struct Pause {
    between: AtomicBool,
    released: AtomicBool,
}

impl Pause {
    fn new_value() -> Arc<Pause> {
        Arc::new(Pause {
            between: AtomicBool::new(false),
            released: AtomicBool::new(false),
        })
    }

    async fn pass(&self) {
        self.between.store(true, Ordering::SeqCst);
        for _ in 0..4000 {
            if self.released.load(Ordering::SeqCst) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

/// Rendez-vous : chaque rappel attend (au plus 8 s) que les autres soient entrés.
struct Rendezvous {
    arrived: AtomicUsize,
    expected_all: usize,
    joined: AtomicBool,
}

impl Rendezvous {
    fn new(expected_all: usize) -> Arc<Rendezvous> {
        Arc::new(Rendezvous {
            arrived: AtomicUsize::new(0),
            expected_all,
            joined: AtomicBool::new(false),
        })
    }

    async fn join(&self) {
        self.arrived.fetch_add(1, Ordering::SeqCst);
        for _ in 0..1600 {
            if self.arrived.load(Ordering::SeqCst) >= self.expected_all {
                self.joined.store(true, Ordering::SeqCst);
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

/// Ce que le rappel a vu à son entrée.
#[derive(Clone, Debug)]
struct View {
    service_path: String,
    properties: Properties,
    exists: bool,
    throughput: Option<String>,
    mtu_at_departure: Option<String>,
}

type Write = (String, String, String);

fn writing(device: &str, leaf: &str, value: &str) -> Write {
    (device.to_owned(), leaf.to_owned(), value.to_owned())
}

fn dev_path(device: &str, leaf: &str) -> String {
    format!("/ncs:devices/device{{{device}}}/config/{MOD_DEVICE}:conf/{leaf}")
}

fn service(e: ServiceError) -> ExternalCallbackError {
    ExternalCallbackError::Service(Box::new(e))
}

async fn write_device(
    access: &Arc<dyn ServiceTransactionAccess>,
    writing: &Write,
) -> Result<(), ExternalCallbackError> {
    access
        .write(&dev_path(&writing.0, &writing.1), &writing.2)
        .await
        .map_err(service)
}

/// Faux rappel « Python ». Par défaut, pour chaque équipement de `devices` : `mtu` = débit du
/// service (lu dans sa transaction) et `description` = `brand`.
struct Fake {
    brand: &'static str,
    devices: Vec<String>,
    /// Lire ce chemin absolu au lieu du `throughput` du service.
    source_mtu: Option<String>,
    extras: Vec<Write>,
    /// Écrites seulement par un appel qui échoue après ses écritures.
    ghosts: Vec<Write>,
    writes_pre: Vec<Write>,
    writes_post: Vec<Write>,
    capabilities: CallbackCapabilities,
    dependencies: Vec<String>,
    auxiliary_mask: Option<String>,
    template: Option<TemplateParameters>,
    latency: Duration,
    pause: Option<Arc<Pause>>,
    rendezvous: Option<Arc<Rendezvous>>,
    failure: Mutex<Option<Fault>>,
    after_writes: AtomicBool,
    properties: Mutex<Properties>,
    calls: AtomicUsize,
    terminated: AtomicBool,
    views: Mutex<Vec<View>>,
    log: Mutex<Vec<String>>,
}

impl Fake {
    fn new(brand: &'static str, devices: &[&str]) -> Fake {
        Fake {
            brand,
            devices: devices.iter().map(|e| (*e).to_owned()).collect(),
            source_mtu: None,
            extras: Vec::new(),
            ghosts: Vec::new(),
            writes_pre: Vec::new(),
            writes_post: Vec::new(),
            capabilities: CallbackCapabilities::default(),
            dependencies: vec!["/".to_owned()],
            auxiliary_mask: None,
            template: None,
            latency: Duration::ZERO,
            pause: None,
            rendezvous: None,
            failure: Mutex::new(None),
            after_writes: AtomicBool::new(false),
            properties: Mutex::new(Vec::new()),
            calls: AtomicUsize::new(0),
            terminated: AtomicBool::new(false),
            views: Mutex::new(Vec::new()),
            log: Mutex::new(Vec::new()),
        }
    }

    fn set(&self, failure: Option<Fault>) {
        if let Ok(mut g) = self.failure.lock() {
            *g = failure;
        }
    }

    fn render_properties(&self, properties: &[(&str, &str)]) {
        if let Ok(mut g) = self.properties.lock() {
            *g = properties
                .iter()
                .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
                .collect();
        }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    fn views(&self) -> Vec<View> {
        self.views.lock().map(|g| g.clone()).unwrap_or_default()
    }

    fn log(&self) -> Vec<String> {
        self.log.lock().map(|g| g.clone()).unwrap_or_default()
    }

    fn note(&self, event: &str) {
        if let Ok(mut g) = self.log.lock() {
            g.push(event.to_owned());
        }
    }

    async fn execute(&self, ctx: &CallbackContext) -> Result<CallbackResult, ExternalCallbackError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.note("creer");
        let access = &ctx.access;
        let exists = access.exists(&ctx.service_path).await.map_err(service)?;
        let throughput = access
            .read(&format!("{}/debit", ctx.service_path))
            .await
            .map_err(service)?;
        let mtu_at_departure = match self.devices.first() {
            Some(first) => access
                .read(&dev_path(first, "mtu"))
                .await
                .map_err(service)?,
            None => None,
        };
        if let Ok(mut g) = self.views.lock() {
            g.push(View {
                service_path: ctx.service_path.clone(),
                properties: ctx.properties.clone(),
                exists,
                throughput: throughput.clone(),
                mtu_at_departure,
            });
        }
        if let Some(rendezvous) = &self.rendezvous {
            rendezvous.join().await;
        }
        let failure = self.failure.lock().ok().and_then(|g| *g);
        let after = self.after_writes.load(Ordering::SeqCst);
        if let Some(d) = failure
            && !after
        {
            tokio::time::sleep(self.latency).await;
            return Err(d.error());
        }
        let value_mtu = match &self.source_mtu {
            Some(chemin_source) => access.read(chemin_source).await.map_err(service)?,
            None => throughput,
        }
        .unwrap_or_else(|| "0".to_owned());
        for (i, device) in self.devices.iter().enumerate() {
            write_device(access, &writing(device, "mtu", &value_mtu)).await?;
            write_device(access, &writing(device, "description", self.brand)).await?;
            if i == 0
                && let Some(pause) = &self.pause
            {
                pause.pass().await;
            }
        }
        for e in &self.extras {
            write_device(access, e).await?;
        }
        if let Some(masked) = &self.auxiliary_mask {
            access
                .write(&format!("{}/masque", ctx.service_path), masked)
                .await
                .map_err(service)?;
        }
        if let Some(parameters) = &self.template {
            access
                .apply_template(parameters)
                .await
                .map_err(service)?;
        }
        if let Some(d) = failure {
            for e in &self.ghosts {
                write_device(access, e).await?;
            }
            tokio::time::sleep(self.latency).await;
            return Err(d.error());
        }
        let properties = self
            .properties
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        Ok(CallbackResult { properties })
    }
}

impl ExternalServiceCallback for Fake {
    fn create(
        &self,
        context: CallbackContext,
    ) -> FutureCallback<'_, Result<CallbackResult, ExternalCallbackError>> {
        Box::pin(async move {
            let outcome = self.execute(&context).await;
            self.terminated.store(true, Ordering::SeqCst);
            outcome
        })
    }

    fn pre_modification(
        &self,
        context: ChangeContext,
    ) -> FutureCallback<'_, Result<(), ExternalCallbackError>> {
        Box::pin(async move {
            self.note(&format!("pre:{:?}", context.operation));
            for e in &self.writes_pre {
                write_device(&context.access, e).await?;
            }
            Ok(())
        })
    }

    fn post_modification(
        &self,
        context: ChangeContext,
    ) -> FutureCallback<'_, Result<(), ExternalCallbackError>> {
        Box::pin(async move {
            self.note(&format!("post:{:?}", context.operation));
            for e in &self.writes_post {
                write_device(&context.access, e).await?;
            }
            Ok(())
        })
    }

    fn capabilities(&self) -> CallbackCapabilities {
        self.capabilities
    }

    fn dependencies(&self) -> Vec<String> {
        self.dependencies.clone()
    }
}

/// Enregistre un faux rappel sur un point.
fn record(m: &World, point: &str, bogus: &Arc<Fake>) {
    let callback: Arc<dyn ExternalServiceCallback> = bogus.clone();
    ok(
        m.registry.record_external_callback(point, callback),
        "enregistrement du rappel externe",
    );
}

/// Faux rappel par défaut, prêt à enregistrer.
fn bogus(brand: &'static str, devices: &[&str]) -> Arc<Fake> {
    Arc::new(Fake::new(brand, devices))
}

// ---------------------------------------------------------------------------------------
// Rappel Rust de J3 (pour R19) et templates
// ---------------------------------------------------------------------------------------

struct NativeCallback {
    calls: AtomicUsize,
}

impl ServiceCallback for NativeCallback {
    fn create(&self, _context: &TemplateContext<'_>) -> Result<Effects, ServiceError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(Effects::new(vec![DeviceEffect {
            device: "r3".to_owned(),
            path: path(&format!("/{MOD_DEVICE}:conf/serveur")),
            operation: OperationTemplate::Merge,
            value: Some(DataValue::Chain("natif".to_owned())),
            insertion: None,
        }]))
    }
}

/// Template d'un point : écrit `server = {masked}` sur `r1`.
fn source_template(point: &str) -> String {
    format!(
        r#"<config-template xmlns="http://tail-f.com/ns/config/1.0" servicepoint="{point}">
  <devices xmlns="http://tail-f.com/ns/ncs">
    <device>
      <name>r1</name>
      <config>
        <conf xmlns="{NS_DEVICE}"><serveur>{{masked}}</serveur></conf>
      </config>
    </device>
  </devices>
</config-template>
"#
    )
}

fn template(name: &str, point: &str) -> Template {
    ok(Template::parse(name, &source_template(point)), "template")
}

fn params_template(name: &str) -> TemplateParameters {
    TemplateParameters {
        name: name.to_owned(),
        variables: Vec::new(),
        context_path: None,
        flags: 0,
    }
}

// ---------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------

// exigence: NSO-SERVICE-MAPPING-06, NSO-SERVICE-MAPPING-07, NSO-SERVICE-CREATE-01, NSO-PYAPI-CBCREATE-01
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r01_external_callback_called_once_on_creation() {
    let m = world();
    let f = bogus("a", &["r1"]);
    record(&m, "vpn-ext-p", &f);
    let state = initial_state(data(&[("vpn", "v1", 1400)]));
    let plan = ok(
        compute(&m, &state, vec![create("vpn", "v1")]).await,
        "création",
    );
    // appelé une fois, avec le nœud du service, la transaction (lecture) et des propriétés vides
    assert_eq!(f.calls(), 1);
    let views = f.views();
    assert_eq!(views.len(), 1);
    assert!(views[0].service_path.contains("vpn") && views[0].service_path.contains("v1"));
    assert!(views[0].properties.is_empty());
    assert!(
        views[0].exists,
        "le nœud du service existe dans la transaction"
    );
    assert_eq!(views[0].throughput.as_deref(), Some("1400"));
    // la création est validée dans la transaction : la config voulue porte la valeur lue
    let expected = with(
        departure(),
        &[("r1", "mtu", "1400"), ("r1", "description", "a")],
    );
    verify_plan(&plan, &expected, &["r1"]);
    assert!(plan.memory_after().contains(&id("vpn", "v1")));
}

// exigence: NSO-SERVICE-FASTMAP-02, NSO-PYAPI-CBCREATE-01, BRIEF-SIG-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r02_writes_to_two_devices_go_to_memory() {
    let m = world();
    let f = bogus("a", &["r1", "r2"]);
    record(&m, "vpn-ext-p", &f);
    let state = initial_state(data(&[("vpn", "v1", 1400)]));
    let plan = ok(
        compute(&m, &state, vec![create("vpn", "v1")]).await,
        "création",
    );
    // le plan est exactement ce que le rappel a écrit, et rien d'autre
    let expected = with(
        departure(),
        &[
            ("r1", "mtu", "1400"),
            ("r1", "description", "a"),
            ("r2", "mtu", "1400"),
            ("r2", "description", "a"),
        ],
    );
    verify_plan(&plan, &expected, &["r1", "r2"]);
    assert!(plan.targets().get("r3").is_none(), "r3 n'est pas touché");
    // les écritures sont dans la mémoire de service, par équipement, avec l'inverse
    let v1 = id("vpn", "v1");
    assert_eq!(
        modifications(&plan, &v1),
        pairs(&[
            ("r1", "mtu"),
            ("r1", "description"),
            ("r2", "mtu"),
            ("r2", "description")
        ])
    );
    let inverse_items = ok(plan.memory_after().inverse_modifications(&v1), "inverse");
    assert_eq!(
        inverse_items.len(),
        ok(plan.memory_after().modifications(&v1), "directes").len()
    );
}

// exigence: NSO-TEMPLATE-API-03, NSO-SERVICE-DELETE-03, NSO-SERVICE-MAPPING-03
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r03_template_and_leaf_in_same_memory() {
    let m = world();
    // le template est enregistré dans le même registre, sous son propre point
    ok(
        m.registry
            .record_template(template("gabarits/masque", "gabarit-p")),
        "template",
    );
    let mut f = Fake::new("a", &["r2"]);
    f.auxiliary_mask = Some("255.255.255.0".to_owned());
    f.template = Some(params_template("gabarits/masque"));
    let f = Arc::new(f);
    record(&m, "vpn-ext-p", &f);
    let state = initial_state(data(&[("vpn", "v1", 1400)]));
    let plan = ok(
        compute(&m, &state, vec![create("vpn", "v1")]).await,
        "création",
    );
    // le template voit la donnée auxiliaire écrite par le rappel
    let expected = with(
        departure(),
        &[
            ("r2", "mtu", "1400"),
            ("r2", "description", "a"),
            ("r1", "serveur", "255.255.255.0"),
        ],
    );
    verify_plan(&plan, &expected, &["r1", "r2"]);
    // l'écriture directe du rappel et celle du template sont dans la même mémoire de service
    let v1 = id("vpn", "v1");
    let sources = modifications(&plan, &v1);
    assert!(
        sources.contains(&("r1".to_owned(), "serveur".to_owned())),
        "template"
    );
    assert!(
        sources.contains(&("r2".to_owned(), "mtu".to_owned())),
        "écriture directe"
    );
    // la suppression retire les deux
    let sequence = next(&state, data(&[("vpn", "v1", 1400)]), &plan);
    let after = ok(
        compute(&m, &sequence, vec![delete("vpn", "v1")]).await,
        "suppression",
    );
    let end = next(&sequence, data(&[]), &after);
    assert_eq!(end.configs, state.configs);
    assert!(!after.memory_after().contains(&v1));
}

// exigence: NSO-SERVICE-DELETE-01, NSO-SERVICE-DELETE-03, NSO-SERVICE-REFCOUNT-03
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r04_deletion_reverts_config_to_initial_state() {
    let m = world();
    let mut f = Fake::new("a", &["r1", "r2"]);
    f.extras = vec![writing("r1", "hote", "commun")];
    let f = Arc::new(f);
    record(&m, "vpn-ext-p", &f);
    record(&m, "lien-ext-p", &f);
    let prior = initial_state(data(&[("vpn", "v1", 1400), ("lien", "l1", 1400)]));
    let plan = ok(
        compute(&m, &prior, vec![create("vpn", "v1"), create("lien", "l1")]).await,
        "créations",
    );
    let created = next(
        &prior,
        data(&[("vpn", "v1", 1400), ("lien", "l1", 1400)]),
        &plan,
    );
    assert_eq!(f.calls(), 2);
    // supprimer la première instance : la ressource partagée reste, il n'y a rien à envoyer
    let p1 = ok(
        compute(&m, &created, vec![delete("vpn", "v1")]).await,
        "suppression 1",
    );
    assert!(
        p1.is_empty(),
        "la dernière instance garde la ressource partagée"
    );
    let middle = next(&created, data(&[("lien", "l1", 1400)]), &p1);
    assert!(!middle.memory.contains(&id("vpn", "v1")));
    assert_eq!(
        leaf(present(middle.configs.get("r1"), "r1"), "hote").as_deref(),
        Some("commun")
    );
    // supprimer la dernière : la config revient exactement à l'état d'avant la création
    let p2 = ok(
        compute(&m, &middle, vec![delete("lien", "l1")]).await,
        "suppression 2",
    );
    let end = next(&middle, data(&[]), &p2);
    assert_eq!(end.configs, prior.configs);
    assert!(end.memory.instances().is_empty());
}

// exigence: NSO-SERVICE-MODIFY-01, NSO-SERVICE-MODIFY-02, NSO-SERVICE-FASTMAP-04
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r05_modification_recalls_create_from_zero_and_sends_only_difference() {
    let m = world();
    let mut f = Fake::new("a", &["r1", "r2"]);
    f.extras = vec![writing("r1", "hote", "fixe")];
    let f = Arc::new(f);
    record(&m, "vpn-ext-p", &f);
    let prior = initial_state(data(&[("vpn", "v1", 1400)]));
    let creation = ok(
        compute(&m, &prior, vec![create("vpn", "v1")]).await,
        "création",
    );
    let created = next(&prior, data(&[("vpn", "v1", 1400)]), &creation);
    // modification du seul paramètre
    let after = data(&[("vpn", "v1", 1500)]);
    let new_value = State {
        data: after.clone(),
        ..created.clone()
    };
    let plan = ok(
        compute(&m, &new_value, vec![modify("vpn", "v1")]).await,
        "modification",
    );
    assert_eq!(f.calls(), 2, "create rappelé");
    // create repart d'une page blanche : il ne voit pas son propre effet précédent
    let views = f.views();
    assert_eq!(views[0].mtu_at_departure, None);
    assert_eq!(views[1].mtu_at_departure, None);
    assert_eq!(views[1].throughput.as_deref(), Some("1500"));
    // seule la différence est envoyée : la feuille `mtu` de chaque équipement
    assert_eq!(plan.touched_devices(), set_of(&["r1", "r2"]));
    for device in ["r1", "r2"] {
        let d = present(plan.differences().get(device), "différence");
        let names: Vec<String> = d.touched_paths().iter().map(last_name).collect();
        assert_eq!(
            names,
            vec!["mtu".to_owned()],
            "{device} : seule la feuille mtu change"
        );
    }
    let expected = with(
        departure(),
        &[
            ("r1", "mtu", "1500"),
            ("r1", "description", "a"),
            ("r1", "hote", "fixe"),
            ("r2", "mtu", "1500"),
            ("r2", "description", "a"),
        ],
    );
    verify_plan(&plan, &expected, &["r1", "r2"]);
}

// exigence: NSO-SERVICE-REDEPLOY-01, NSO-SERVICE-REDEPLOY-05, NSO-SERVICE-CREATE-02
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r06_redeployment_without_change_empty_plan() {
    let m = world();
    let f = bogus("a", &["r1", "r2"]);
    record(&m, "vpn-ext-p", &f);
    let prior = initial_state(data(&[("vpn", "v1", 1400)]));
    let creation = ok(
        compute(&m, &prior, vec![create("vpn", "v1")]).await,
        "création",
    );
    let created = next(&prior, data(&[("vpn", "v1", 1400)]), &creation);
    // re-deploy : le code est relancé, rien à envoyer
    let plan = ok(
        redeploy_instance(&m, &created, &id("vpn", "v1")).await,
        "re-deploy",
    );
    assert_eq!(f.calls(), 2, "create rappelé par le re-deploy");
    assert!(plan.is_empty());
    // idempotent : un second re-deploy donne le même résultat
    let still = ok(
        redeploy_instance(&m, &created, &id("vpn", "v1")).await,
        "re-deploy 2",
    );
    assert_eq!(f.calls(), 3);
    assert!(still.is_empty());
    // modification sans changement de paramètre : même chose
    let modification = ok(
        compute(&m, &created, vec![modify("vpn", "v1")]).await,
        "modification",
    );
    assert!(modification.is_empty());
    assert_eq!(f.calls(), 4);
}

// exigence: NSO-SERVICE-MAPPING-12, NSO-PYAPI-CBCREATE-02
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r07_properties_preserved_and_retransmitted() {
    let m = world();
    let f = bogus("a", &["r1"]);
    record(&m, "vpn-ext-p", &f);
    f.render_properties(&[("etat", "42"), ("clé", "é;=x")]);
    let d1 = data(&[("vpn", "v1", 1400)]);
    let e0 = initial_state(d1.clone());
    let p1 = ok(
        compute(&m, &e0, vec![create("vpn", "v1")]).await,
        "création",
    );
    let e1 = next(&e0, d1, &p1);
    // la création ne reçoit aucune propriété
    assert!(f.views()[0].properties.is_empty());
    // la modification suivante reçoit celles de la création, intactes
    let p2 = ok(
        compute(&m, &e1, vec![modify("vpn", "v1")]).await,
        "modification",
    );
    let expected_values: Properties = vec![
        ("etat".to_owned(), "42".to_owned()),
        ("clé".to_owned(), "é;=x".to_owned()),
    ];
    assert_eq!(f.views()[1].properties, expected_values);
    // une autre instance n'hérite pas de celles de v1
    let d2 = data(&[("vpn", "v1", 1400), ("vpn", "v2", 1400)]);
    let e2 = State {
        data: d2.clone(),
        ..next(&e1, e1.data.clone(), &p2)
    };
    let p3 = ok(
        compute(&m, &e2, vec![create("vpn", "v2")]).await,
        "création de v2",
    );
    assert!(f.views()[2].properties.is_empty());
    // le rappel change les propriétés : le re-deploy suivant les reçoit à son tour
    f.render_properties(&[("etat", "43")]);
    let e3 = next(&e2, d2, &p3);
    ok(
        redeploy_instance(&m, &e3, &id("vpn", "v1")).await,
        "re-deploy",
    );
    assert_eq!(f.views()[3].properties, expected_values);
    ok(
        redeploy_instance(&m, &e3, &id("vpn", "v1")).await,
        "re-deploy 2",
    );
    assert_eq!(
        f.views()[4].properties,
        vec![("etat".to_owned(), "43".to_owned())]
    );
}

// exigence: NSO-SERVICE-MAPPING-09, NSO-SERVICE-MAPPING-10, NSO-SERVICE-DELETE-04, NSO-PYAPI-CBCREATE-03
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r08_pre_and_post_modification_out_of_memory() {
    let m = world();
    let mut f = Fake::new("a", &["r1"]);
    f.capabilities = CallbackCapabilities {
        pre_modification: true,
        post_modification: true,
    };
    f.writes_pre = vec![writing("r1", "hote", "pre")];
    f.writes_post = vec![writing("r1", "serveur", "post")];
    let f = Arc::new(f);
    record(&m, "vpn-ext-p", &f);
    let d1 = data(&[("vpn", "v1", 1400)]);
    let e0 = initial_state(d1.clone());
    let plan = ok(
        compute(&m, &e0, vec![create("vpn", "v1")]).await,
        "création",
    );
    // avant puis après create ; les écritures de pre et de post sont dans le plan
    assert_eq!(f.log(), vec!["pre:Creation", "creer", "post:Creation"]);
    let expected = with(
        departure(),
        &[
            ("r1", "mtu", "1400"),
            ("r1", "description", "a"),
            ("r1", "hote", "pre"),
            ("r1", "serveur", "post"),
        ],
    );
    verify_plan(&plan, &expected, &["r1"]);
    // mais hors du périmètre suivi : la mémoire ne connaît que les écritures de create
    assert_eq!(
        modifications(&plan, &id("vpn", "v1")),
        pairs(&[("r1", "mtu"), ("r1", "description")])
    );
    // modification : mêmes appels, avec l'opération `Modification`
    let e1 = next(&e0, d1, &plan);
    let d2 = data(&[("vpn", "v1", 1500)]);
    let e1b = State {
        data: d2.clone(),
        ..e1
    };
    let modification = ok(
        compute(&m, &e1b, vec![modify("vpn", "v1")]).await,
        "modification",
    );
    let log = f.log();
    assert_eq!(
        log[3..],
        ["pre:Modification", "creer", "post:Modification"]
    );
    // suppression : la config de pre/post reste, celle de create disparaît
    let e2 = next(&e1b, d2, &modification);
    let deletion = ok(
        compute(&m, &e2, vec![delete("vpn", "v1")]).await,
        "suppression",
    );
    let remains = with(
        departure(),
        &[("r1", "hote", "pre"), ("r1", "serveur", "post")],
    );
    verify_plan(&deletion, &remains, &["r1"]);
    // un create qui échoue : pas de post_modification, l'erreur remonte
    let mut g = Fake::new("b", &["r2"]);
    g.capabilities = f.capabilities;
    let g = Arc::new(g);
    g.set(Some(Fault::Exception));
    record(&m, "lien-ext-p", &g);
    let e3 = initial_state(data(&[("lien", "l1", 1400)]));
    let error = expect_failure(compute(&m, &e3, vec![create("lien", "l1")]).await);
    assert!(
        matches!(error, ServiceError::CallbackFailed { .. }),
        "{error:?}"
    );
    assert_eq!(g.log(), vec!["pre:Creation", "creer"]);
}

// exigence: BRIEF-PROD-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r09_point_without_callback_refused() {
    let m = world();
    let f = bogus("a", &["r1"]);
    record(&m, "vpn-ext-p", &f);
    let state = initial_state(data(&[("vpn", "v1", 1400)]));
    // le rappel signale lui-même qu'il n'a rien d'enregistré : la transaction est refusée
    f.set(Some(Fault::Absent));
    let e = expect_failure(compute(&m, &state, vec![create("vpn", "v1")]).await);
    assert!(
        matches!(&e, ServiceError::CallbackFailed { point, reason }
            if point == "vpn-ext-p" && reason.contains("aucun rappel")),
        "{e:?}"
    );
    // le rappel est retiré : plus rien n'est appelé et la transaction est refusée
    f.set(None);
    ok(m.registry.remove_external_callback("vpn-ext-p"), "retrait");
    assert!(m.registry.obtain_external_callback("vpn-ext-p").is_none());
    let calls = f.calls();
    let e = expect_failure(compute(&m, &state, vec![create("vpn", "v1")]).await);
    assert!(
        matches!(&e, ServiceError::UnknownServicePoint { .. })
            || matches!(&e, ServiceError::CallbackFailed { reason, .. } if reason.contains("aucun rappel")),
        "{e:?}"
    );
    assert_eq!(f.calls(), calls, "le rappel retiré n'est plus appelé");
    // rien n'a été conservé : l'état de départ est intact et un nouveau rappel fonctionne
    let g = bogus("n", &["r1"]);
    record(&m, "vpn-ext-p", &g);
    let plan = ok(
        compute(&m, &state, vec![create("vpn", "v1")]).await,
        "création",
    );
    assert_eq!(plan.touched_devices(), set_of(&["r1"]));
}

// exigence: BRIEF-PROD-1, BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r10_callback_in_error_aborts_whole_transaction() {
    let m = world();
    let good = bogus("a", &["r1"]);
    let bad = bogus("b", &["r2"]);
    record(&m, "vpn-ext-p", &good);
    record(&m, "lien-ext-p", &bad);
    let state = initial_state(data(&[("vpn", "v1", 1400), ("lien", "l1", 1500)]));
    let case = [
        (Fault::Exception, "ValueError"),
        (Fault::Absent, "aucun rappel"),
        (Fault::Timeout, "délai dépassé"),
        (Fault::VmDead, "vm-test"),
    ];
    for (failure, text) in case {
        bad.set(Some(failure));
        // deux services dans la même transaction : l'échec de l'un abandonne tout
        let e = expect_failure(compute(&m, &state, vec![create("vpn", "v1"), create("lien", "l1")]).await);
        match &e {
            ServiceError::CallbackFailed { point, reason } => {
                assert_eq!(point, "lien-ext-p", "l'erreur nomme le point de service");
                assert!(reason.contains(text), "{failure:?} : {reason}");
            }
            other => panic!("RappelEchoue attendu, reçu {other:?}"),
        }
    }
    let exception = expect_failure({
        bad.set(Some(Fault::Exception));
        compute(&m, &state, vec![create("lien", "l1")]).await
    });
    assert!(
        matches!(&exception, ServiceError::CallbackFailed { reason, .. }
            if reason.contains("ValueError") && reason.contains("mauvaise valeur")),
        "classe et message dans l'erreur : {exception:?}"
    );
    // la panne levée, la même transaction passe
    bad.set(None);
    let plan = ok(
        compute(&m, &state, vec![create("vpn", "v1"), create("lien", "l1")]).await,
        "après la panne",
    );
    assert_eq!(plan.touched_devices(), set_of(&["r1", "r2"]));
}

// exigence: BRIEF-PROD-1, BRIEF-SIG-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r11_error_after_partial_writes_nothing_is_kept() {
    let m = world();
    let mut f = Fake::new("a", &["r1", "r2"]);
    f.ghosts = vec![
        writing("r2", "hote", "fantome"),
        writing("r3", "serveur", "fantome"),
    ];
    let f = Arc::new(f);
    record(&m, "vpn-ext-p", &f);
    let state = initial_state(data(&[("vpn", "v1", 1400)]));
    f.after_writes.store(true, Ordering::SeqCst);
    f.set(Some(Fault::Exception));
    let e = expect_failure(compute(&m, &state, vec![create("vpn", "v1")]).await);
    assert!(matches!(e, ServiceError::CallbackFailed { .. }), "{e:?}");
    assert_eq!(f.calls(), 1);
    // l'état d'entrée n'a pas bougé (configs et mémoire)
    assert_eq!(state.configs, configs(&departure()));
    assert!(state.memory == ServiceMemory::new_value());
    // le rappel réussit ensuite : le plan ne contient aucune trace des écritures de l'échec
    f.set(None);
    let plan = ok(
        compute(&m, &state, vec![create("vpn", "v1")]).await,
        "nouvel essai",
    );
    let expected = with(
        departure(),
        &[
            ("r1", "mtu", "1400"),
            ("r1", "description", "a"),
            ("r2", "mtu", "1400"),
            ("r2", "description", "a"),
        ],
    );
    verify_plan(&plan, &expected, &["r1", "r2"]);
    assert_eq!(
        modifications(&plan, &id("vpn", "v1")),
        pairs(&[
            ("r1", "mtu"),
            ("r1", "description"),
            ("r2", "mtu"),
            ("r2", "description")
        ])
    );
}

// exigence: BRIEF-PROD-1, BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r12_timeout_exceeded_abandoned_and_others_advance() {
    let m = world();
    let mut slow = Fake::new("lent", &[]);
    slow.latency = Duration::from_millis(1500);
    let slow = Arc::new(slow);
    slow.set(Some(Fault::Timeout));
    let fast = bogus("rapide", &["r2"]);
    record(&m, "vpn-ext-p", &slow);
    record(&m, "lien-ext-p", &fast);
    let e_slow = initial_state(data(&[("vpn", "v1", 1400)]));
    let e_fast = initial_state(data(&[("lien", "l1", 1500)]));
    let task = {
        let (m2, e2) = (Arc::clone(&m), e_slow.clone());
        tokio::spawn(async move { compute(&m2, &e2, vec![create("vpn", "v1")]).await })
    };
    wait_on(|| slow.calls() == 1).await;
    // pendant l'attente du premier, une autre transaction sur un autre équipement avance
    let plan = ok(
        compute(&m, &e_fast, vec![create("lien", "l1")]).await,
        "transaction rapide",
    );
    assert!(
        !slow.terminated.load(Ordering::SeqCst),
        "l'autre transaction ne doit pas wait le rappel en retard"
    );
    assert_eq!(plan.touched_devices(), set_of(&["r2"]));
    // le rappel en retard abandonne sa transaction, avec le délai dans l'erreur
    let outcome = ok(task.await, "tâche lente");
    let e = expect_failure(outcome);
    assert!(
        matches!(&e, ServiceError::CallbackFailed { point, reason }
            if point == "vpn-ext-p" && reason.contains("délai dépassé")),
        "{e:?}"
    );
}

// exigence: BRIEF-SIG-1, NSO-SERVICE-CREATE-04
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r13_preview_equal_application() {
    let m = world();
    let f = bogus("a", &["r1", "r2"]);
    record(&m, "vpn-ext-p", &f);
    let state = initial_state(data(&[("vpn", "v1", 1400)]));
    // dry-run : le rappel s'exécute et le plan est rendu, mais rien n'est appliqué ni conservé
    let plan = ok(
        compute(&m, &state, vec![create("vpn", "v1")]).await,
        "dry-run",
    );
    assert_eq!(f.calls(), 1);
    assert!(!plan.is_empty());
    let text = ok(
        make_preview(
            &plan,
            None,
            PreviewFormat::Diff,
            &PreviewOptions::default(),
        ),
        "prévisualisation",
    );
    assert!(text.contains("mtu") && text.contains("1400"), "{text}");
    assert_eq!(state.configs, configs(&departure()), "rien n'est appliqué");
    assert!(
        state.memory == ServiceMemory::new_value(),
        "rien n'est conservé"
    );
    // l'application qui suit envoie exactement le plan annoncé
    let real = ok(
        compute(&m, &state, vec![create("vpn", "v1")]).await,
        "application",
    );
    assert_eq!(f.calls(), 2);
    assert_eq!(real.targets(), plan.targets());
    assert!(real.memory_after() == plan.memory_after());
    let real_text = ok(
        make_preview(
            &real,
            None,
            PreviewFormat::Diff,
            &PreviewOptions::default(),
        ),
        "texte réel",
    );
    assert_eq!(real_text, text);
    let expected = with(
        departure(),
        &[
            ("r1", "mtu", "1400"),
            ("r1", "description", "a"),
            ("r2", "mtu", "1400"),
            ("r2", "description", "a"),
        ],
    );
    verify_plan(&real, &expected, &["r1", "r2"]);
}

// exigence: BRIEF-SIG-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r14_sandbox_without_device() {
    let m = world();
    let f = bogus("a", &["r1", "r2"]);
    record(&m, "vpn-ext-p", &f);
    let eq = schema_dev();
    let mut sandbox = Sandbox::with_data_schema(Arc::clone(&m.registry), schema_svc());
    for device in ["r1", "r2"] {
        // l'arbre doit être bâti sur le schéma fourni au bac
        let config = decoder(
            &eq,
            &format!(
                "<conf xmlns=\"{NS_DEVICE}\"><description>base</description><vitesse>100</vitesse></conf>"
            ),
        );
        ok(
            sandbox.add_device(device, "profil-wp616t", Arc::clone(&eq), config),
            "équipement virtuel",
        );
    }
    sandbox.load_data(data(&[("vpn", "v1", 1400)]));
    // le bac tourne dans une tâche : le rappel externe est attendu comme en production
    let (sandbox, outcome) = ok(
        tokio::spawn(async move {
            let r = sandbox.execute(&[create("vpn", "v1")]);
            (sandbox, r.map(|r| r.plan.touched_devices()))
        })
        .await,
        "tâche du bac",
    );
    assert_eq!(ok(outcome, "exécution"), set_of(&["r1", "r2"]));
    assert_eq!(f.calls(), 1);
    let expected = with(
        departure(),
        &[
            ("r1", "mtu", "1400"),
            ("r1", "description", "a"),
            ("r2", "mtu", "1400"),
            ("r2", "description", "a"),
        ],
    );
    for device in ["r1", "r2"] {
        let wanted = tree_device(present(expected.get(device), "attendu"));
        assert!(
            sandbox.config(device) == Some(&wanted),
            "config de {device}"
        );
    }
    assert!(sandbox.memory().contains(&id("vpn", "v1")));
}

// exigence: BRIEF-PERF-5
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r15_recalculation_partial_three_instances_of_five_hundred() {
    let m = world();
    let mut shared = Fake::new("p", &["r1", "r2", "r3"]);
    shared.source_mtu = Some(format!("/{MOD_SVC}:globaux/valeur"));
    shared.dependencies = vec!["/globaux/valeur".to_owned()];
    let shared = Arc::new(shared);
    let mut private = Fake::new("q", &[]);
    private.extras = vec![writing("r4", "hote", "commun")];
    private.dependencies = vec!["/reserve/note".to_owned()];
    let private = Arc::new(private);
    record(&m, "partage-ext-p", &shared);
    record(&m, "prive-ext-p", &private);
    // 3 instances `shared` et 497 instances `private`
    let private_names: Vec<String> = (0..497).map(|i| format!("q{i:03}")).collect();
    let mut elements: Vec<(&str, &str, u32)> = vec![
        ("partage", "p1", 1),
        ("partage", "p2", 1),
        ("partage", "p3", 1),
    ];
    elements.extend(private_names.iter().map(|n| ("prive", n.as_str(), 1)));
    let prior = data_with(&elements, Some(10));
    let e0 = initial_state(prior.clone());
    let operations: Vec<OperationService> = elements.iter().map(|(l, n, _)| create(l, n)).collect();
    let creation = ok(
        compute(&m, &e0, operations).await,
        "création des 500 instances",
    );
    assert_eq!(creation.memory_after().instances().len(), 500);
    assert_eq!((shared.calls(), private.calls()), (3, 497));
    let e1 = next(&e0, prior.clone(), &creation);
    // index de recalcul : les dépendances viennent du rappel enregistré pour chaque point
    let mut engine = RecalculationEngine::new();
    for (list, name, _) in &elements {
        let dependencies = match ok(m.registry.obtain(point_of(list)), "point") {
            Implementation::Callback(r) => r.dependencies(),
            other => panic!("rappel attendu, reçu {other:?}"),
        };
        engine.index(&id(list, name), &dependencies);
    }
    // le paramètre partagé change : seules les 3 instances qui le lisent sont réévaluées
    let after = data_with(&elements, Some(20));
    let difference = ok(diff(&prior, &after), "différence");
    let touched = engine.touched_instances(&difference, &e1.memory);
    assert_eq!(
        touched,
        [
            id("partage", "p1"),
            id("partage", "p2"),
            id("partage", "p3")
        ]
        .into_iter()
        .collect::<BTreeSet<_>>()
    );
    let engine = Arc::new(engine);
    let plan = {
        let (m2, mo, e2, d2) = (
            Arc::clone(&m),
            Arc::clone(&engine),
            e1.clone(),
            after.clone(),
        );
        match tokio::spawn(async move {
            mo.recalculate(
                &m2.cycle,
                &CycleEntry {
                    data: &d2,
                    configs: &e2.configs,
                    memory: &e2.memory,
                    operations: &[],
                },
                &difference,
            )
        })
        .await
        {
            Ok(r) => ok(r, "recalcul"),
            Err(e) => panic!("tâche de recalcul : {e}"),
        }
    };
    assert_eq!(shared.calls(), 6, "create rappelé pour les 3 instances");
    assert_eq!(private.calls(), 497, "aucune des 497 autres n'est rappelée");
    assert_eq!(plan.operations().len(), 3);
    assert_eq!(plan.touched_devices(), set_of(&["r1", "r2", "r3"]));
    for device in ["r1", "r2", "r3"] {
        let target = present(plan.targets().get(device), "cible");
        assert_eq!(leaf(target, "mtu").as_deref(), Some("20"), "{device}");
    }
}

// exigence: BRIEF-TEST-6, NSO-SERVICE-MAPPING-06
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r16_two_services_in_parallel() {
    let m = world();
    let rendezvous = Rendezvous::new(2);
    let mut a = Fake::new("a", &["r1"]);
    a.rendezvous = Some(Arc::clone(&rendezvous));
    let a = Arc::new(a);
    let mut b = Fake::new("b", &["r2"]);
    b.rendezvous = Some(Arc::clone(&rendezvous));
    let b = Arc::new(b);
    record(&m, "vpn-ext-p", &a);
    record(&m, "lien-ext-p", &b);
    let ea = initial_state(data(&[("vpn", "v1", 1400)]));
    let eb = initial_state(data(&[("lien", "l1", 1500)]));
    let start = Instant::now();
    let (pa, problem) = tokio::join!(
        compute(&m, &ea, vec![create("vpn", "v1")]),
        compute(&m, &eb, vec![create("lien", "l1")])
    );
    let (pa, problem) = (ok(pa, "service a"), ok(problem, "service b"));
    // les deux rappels ont été en cours en même temps
    assert!(rendezvous.joined.load(Ordering::SeqCst), "rappels concurrents");
    assert!(start.elapsed() < Duration::from_secs(7));
    // résultats indépendants, mémoire de chaque instance séparée
    verify_plan(
        &pa,
        &with(
            departure(),
            &[("r1", "mtu", "1400"), ("r1", "description", "a")],
        ),
        &["r1"],
    );
    verify_plan(
        &problem,
        &with(
            departure(),
            &[("r2", "mtu", "1500"), ("r2", "description", "b")],
        ),
        &["r2"],
    );
    assert_eq!(pa.memory_after().instances(), vec![id("vpn", "v1")]);
    assert_eq!(problem.memory_after().instances(), vec![id("lien", "l1")]);
    assert_eq!(a.views()[0].throughput.as_deref(), Some("1400"));
    assert_eq!(b.views()[0].throughput.as_deref(), Some("1500"));
}

// exigence: NSO-SERVICE-MAPPING-03, NSO-TEMPLATE-API-03
#[test]
fn r17_template_and_callback_on_same_point_refused() {
    let m = world();
    let f = bogus("a", &["r1"]);
    let already = |e: &ServiceError, expected: &str| matches!(e, ServiceError::ServicePointAlreadyRecorded { point } if point == expected);
    // template d'abord : le rappel externe est refusé, le template reste en service
    ok(
        m.registry
            .record_template(template("gabarits/un", "point-un")),
        "template",
    );
    let callback: Arc<dyn ExternalServiceCallback> = f.clone();
    let e = expect_failure(
        m.registry
            .record_external_callback("point-un", callback.clone()),
    );
    assert!(already(&e, "point-un"), "{e:?}");
    assert!(m.registry.obtain_external_callback("point-un").is_none());
    assert!(matches!(
        ok(m.registry.obtain("point-un"), "point"),
        Implementation::OnlyTemplate(t) if t.name() == "gabarits/un"
    ));
    let e = expect_failure(
        m.registry
            .replace_external_callback("point-un", callback.clone()),
    );
    assert!(already(&e, "point-un"), "{e:?}");
    // rappel externe d'abord : le template est refusé, le rappel reste
    ok(
        m.registry
            .record_external_callback("point-deux", callback.clone()),
        "externe",
    );
    let e = expect_failure(
        m.registry
            .record_template(template("gabarits/deux", "point-deux")),
    );
    assert!(already(&e, "point-deux"), "{e:?}");
    let remains = present(
        m.registry.obtain_external_callback("point-deux"),
        "rappel en service",
    );
    assert!(Arc::ptr_eq(&remains, &callback));
    // deux rappels externes : le second est refusé, le premier reste
    let other: Arc<dyn ExternalServiceCallback> = bogus("b", &["r2"]);
    let e = expect_failure(m.registry.record_external_callback("point-deux", other));
    assert!(already(&e, "point-deux"), "{e:?}");
    let remains = present(
        m.registry.obtain_external_callback("point-deux"),
        "premier rappel",
    );
    assert!(Arc::ptr_eq(&remains, &callback));
    // rappel Rust de J3 puis rappel externe : refusé
    let native: Arc<dyn ServiceCallback> = Arc::new(NativeCallback {
        calls: AtomicUsize::new(0),
    });
    ok(
        m.registry
            .record("point-trois", Implementation::Callback(native)),
        "rappel Rust",
    );
    let e = expect_failure(m.registry.record_external_callback("point-trois", callback));
    assert!(already(&e, "point-trois"), "{e:?}");
    assert!(m.registry.obtain_external_callback("point-trois").is_none());
}

// exigence: BRIEF-PROD-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r18_callback_replacement_on_reload() {
    let m = world();
    let pause = Pause::new_value();
    let mut old = Fake::new("ancien", &["r1", "r2"]);
    old.pause = Some(Arc::clone(&pause));
    let old = Arc::new(old);
    let new = bogus("nouveau", &["r1", "r2"]);
    record(&m, "vpn-ext-p", &old);
    let d1 = data(&[("vpn", "v1", 1400)]);
    let e0 = initial_state(d1.clone());
    // un create en vol, arrêté entre l'écriture de r1 et celle de r2
    let task = {
        let (m2, e2) = (Arc::clone(&m), e0.clone());
        tokio::spawn(async move { compute(&m2, &e2, vec![create("vpn", "v1")]).await })
    };
    wait_on(|| pause.between.load(Ordering::SeqCst)).await;
    let substitute: Arc<dyn ExternalServiceCallback> = new.clone();
    ok(
        m.registry
            .replace_external_callback("vpn-ext-p", substitute.clone()),
        "remplacement",
    );
    pause.released.store(true, Ordering::SeqCst);
    // le create en vol finit avec l'ancien rappel, jamais d'état mélangé
    let plan = ok(ok(task.await, "tâche"), "create en vol");
    let expected = with(
        departure(),
        &[
            ("r1", "mtu", "1400"),
            ("r1", "description", "ancien"),
            ("r2", "mtu", "1400"),
            ("r2", "description", "ancien"),
        ],
    );
    verify_plan(&plan, &expected, &["r1", "r2"]);
    assert_eq!((old.calls(), new.calls()), (1, 0));
    // le suivant utilise le nouveau
    let e1 = next(&e0, d1, &plan);
    let e1b = State {
        data: data(&[("vpn", "v1", 1500)]),
        ..e1
    };
    let sequence = ok(
        compute(&m, &e1b, vec![modify("vpn", "v1")]).await,
        "suivant",
    );
    let expected = with(
        departure(),
        &[
            ("r1", "mtu", "1500"),
            ("r1", "description", "nouveau"),
            ("r2", "mtu", "1500"),
            ("r2", "description", "nouveau"),
        ],
    );
    verify_plan(&sequence, &expected, &["r1", "r2"]);
    assert_eq!((old.calls(), new.calls()), (1, 1));
    let service = present(m.registry.obtain_external_callback("vpn-ext-p"), "rappel");
    assert!(Arc::ptr_eq(&service, &substitute));
    // retirer puis enregistrer reste possible (hors rechargement)
    ok(m.registry.remove_external_callback("vpn-ext-p"), "retrait");
    assert!(m.registry.obtain_external_callback("vpn-ext-p").is_none());
    record(&m, "vpn-ext-p", &old);
    assert!(m.registry.obtain_external_callback("vpn-ext-p").is_some());
}

// exigence: NSO-SERVICE-MAPPING-06, NSO-SERVICE-MAPPING-03
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r19_external_and_rust_callbacks_coexist() {
    let m = world();
    let external = bogus("a", &["r1"]);
    record(&m, "vpn-ext-p", &external);
    let native = Arc::new(NativeCallback {
        calls: AtomicUsize::new(0),
    });
    let callback: Arc<dyn ServiceCallback> = native.clone();
    ok(
        m.registry
            .record("natif-p", Implementation::Callback(callback)),
        "rappel Rust",
    );
    let state = initial_state(data(&[("vpn", "v1", 1400), ("natif", "n1", 1)]));
    // les deux points dans la même transaction : un seul plan
    let plan = ok(
        compute(&m, &state, vec![create("vpn", "v1"), create("natif", "n1")]).await,
        "création",
    );
    assert_eq!(external.calls(), 1);
    assert_eq!(native.calls.load(Ordering::SeqCst), 1);
    let expected = with(
        departure(),
        &[
            ("r1", "mtu", "1400"),
            ("r1", "description", "a"),
            ("r3", "serveur", "natif"),
        ],
    );
    verify_plan(&plan, &expected, &["r1", "r3"]);
    assert_eq!(
        plan.memory_after().instances(),
        vec![id("natif", "n1"), id("vpn", "v1")]
    );
}

// exigence: NSO-SERVICE-MAPPING-08, NSO-SERVICE-REDEPLOY-11, NSO-SERVICE-FASTMAP-03
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r20_callback_called_several_times_same_result() {
    let m = world();
    let f = bogus("a", &["r1", "r2"]);
    record(&m, "vpn-ext-p", &f);
    let d = data(&[("vpn", "v1", 1400)]);
    let e0 = initial_state(d.clone());
    let creation = ok(
        compute(&m, &e0, vec![create("vpn", "v1")]).await,
        "création",
    );
    let e1 = next(&e0, d, &creation);
    let v1 = id("vpn", "v1");
    // re-deploy et modification sans changement : mêmes paramètres, même résultat
    let a = ok(redeploy_instance(&m, &e1, &v1).await, "re-deploy");
    let b = ok(
        compute(&m, &e1, vec![modify("vpn", "v1")]).await,
        "modification",
    );
    let c = ok(redeploy_instance(&m, &e1, &v1).await, "re-deploy 2");
    assert_eq!(f.calls(), 4);
    for plan in [&a, &b, &c] {
        assert!(plan.is_empty());
        // aucun effet de bord côté M7 : la mémoire de l'instance est celle d'avant
        assert_eq!(plan.memory_after().instances(), e1.memory.instances());
        assert_eq!(
            ok(plan.memory_after().modifications(&v1), "après"),
            ok(e1.memory.modifications(&v1), "avant")
        );
    }
    // le rappel a reçu la même demande à chaque appel
    let views = f.views();
    assert_eq!(views.len(), 4);
    for view in &views[1..] {
        assert_eq!(view.service_path, views[0].service_path);
        assert_eq!(view.throughput, views[0].throughput);
        assert_eq!(view.properties, views[0].properties);
        assert_eq!(view.mtu_at_departure, None, "toujours une page blanche");
    }
}

// exigence: NSO-SERVICE-MAPPING-06, BRIEF-PROD-1
#[tokio::test(flavor = "current_thread")]
async fn r21_runtime_not_multithreaded_refused_cleanly() {
    let m = world();
    let f = bogus("a", &["r1"]);
    record(&m, "vpn-ext-p", &f);
    let state = initial_state(data(&[("vpn", "v1", 1400)]));
    // appel direct, sur un runtime à un seul fil : erreur nette, ni panique ni blocage
    let e = expect_failure(m.cycle.compute(&CycleEntry {
        data: &state.data,
        configs: &state.configs,
        memory: &state.memory,
        operations: &[create("vpn", "v1")],
    }));
    assert!(
        matches!(&e, ServiceError::CallbackFailed { point, reason }
            if point == "vpn-ext-p" && reason.contains("multi-fils")),
        "{e:?}"
    );
    assert_eq!(f.calls(), 0, "le rappel n'a pas été lancé");
}

// exigence: NSO-SERVICE-MAPPING-06, BRIEF-PROD-1
#[test]
fn r22_without_runtime_refused_cleanly() {
    let m = world();
    let f = bogus("a", &["r1"]);
    record(&m, "vpn-ext-p", &f);
    let state = initial_state(data(&[("vpn", "v1", 1400)]));
    let e = expect_failure(m.cycle.compute(&CycleEntry {
        data: &state.data,
        configs: &state.configs,
        memory: &state.memory,
        operations: &[create("vpn", "v1")],
    }));
    assert!(
        matches!(&e, ServiceError::CallbackFailed { point, reason }
            if point == "vpn-ext-p" && reason.contains("aucun runtime")),
        "{e:?}"
    );
    assert_eq!(f.calls(), 0);
}

// Cas d'exemple des trois propriétés de `prop_servicepoint.rs` (la ligne `done_when` de WP616T cherche ces
// noms dans ce fichier ; les propriétés complètes, avec écritures tirées au hasard, sont dans l'autre).

/// Montage commun : un faux rappel qui écrit sur trois équipements, dont une feuille partagée.
fn mount_example() -> (Arc<World>, Arc<Fake>, State) {
    let m = world();
    let mut f = Fake::new("a", &["r1", "r2", "r3"]);
    f.extras = vec![writing("r3", "hote", "x"), writing("r1", "serveur", "y")];
    let f = Arc::new(f);
    record(&m, "vpn-ext-p", &f);
    (m, f, initial_state(data(&[("vpn", "v1", 7)])))
}

// exigence: NSO-SERVICE-DELETE-01, NSO-SERVICE-REFCOUNT-03, BRIEF-TEST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p01_create_then_delete_is_identity() {
    let (m, _f, prior) = mount_example();
    let creation = ok(
        compute(&m, &prior, vec![create("vpn", "v1")]).await,
        "création",
    );
    let created = next(&prior, data(&[("vpn", "v1", 7)]), &creation);
    let deletion = ok(
        compute(&m, &created, vec![delete("vpn", "v1")]).await,
        "suppression",
    );
    let end = next(&created, data(&[]), &deletion);
    assert_eq!(end.configs, prior.configs);
}

// exigence: BRIEF-SIG-1, BRIEF-TEST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p02_plan_announcement_equal_writes_sent() {
    let (m, _f, prior) = mount_example();
    let announcement = ok(
        compute(&m, &prior, vec![create("vpn", "v1")]).await,
        "dry-run",
    );
    let real = ok(
        compute(&m, &prior, vec![create("vpn", "v1")]).await,
        "application",
    );
    assert_eq!(announcement.targets(), real.targets());
    let expected = with(
        departure(),
        &[
            ("r1", "mtu", "7"),
            ("r1", "description", "a"),
            ("r1", "serveur", "y"),
            ("r2", "mtu", "7"),
            ("r2", "description", "a"),
            ("r3", "mtu", "7"),
            ("r3", "description", "a"),
            ("r3", "hote", "x"),
        ],
    );
    verify_plan(&real, &expected, &["r1", "r2", "r3"]);
}

// exigence: NSO-SERVICE-FASTMAP-03, NSO-SERVICE-CREATE-02, BRIEF-TEST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p03_create_is_idempotent() {
    let (m, _f, prior) = mount_example();
    let first = ok(
        compute(&m, &prior, vec![create("vpn", "v1")]).await,
        "premier create",
    );
    let created = next(&prior, data(&[("vpn", "v1", 7)]), &first);
    let second = ok(
        compute(&m, &created, vec![modify("vpn", "v1")]).await,
        "second create",
    );
    assert!(second.is_empty());
}
