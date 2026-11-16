//! Propriétés (WP616T) d'un point de service servi par un rappel externe : créer puis supprimer
//! redonne la config de départ, le plan annoncé est ce qui est écrit, `create` est idempotent.
//!
//! Même montage que `servicepoint_python.rs` (faux rappel de test, équipements en mémoire, `compute`
//! dans une tâche d'un runtime multi-fils : voir l'en-tête de ce fichier). Les chemins de l'accès
//! suivent la forme du contrat WP601 (`/ncs:devices/device{r1}/config/<module>:conf/<leaf>`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::future::Future;
use std::sync::{Arc, OnceLock};

use nos_data::tree::DataTree;
use nos_data::path::DataPath;
use nos_data::codec_xml::{DecodingOptions, decoder_xml};
use nos_services::cycle::{CycleServices, CycleEntry, OperationService, PlanService};
use nos_services::errors::ServiceError;
use nos_services::memory::{DevicesState, IdInstance, ServiceMemory};
use nos_services::preview::{
    PreviewFormat, PreviewOptions, make_preview,
};
use nos_services::servicepoint::{
    CallbackContext, ExternalCallbackError, FutureCallback, ExternalServiceCallback, ServicePointRegistry,
    CallbackResult,
};
use nos_services::template::evaluation::SchemasProvider;
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};
use proptest::prelude::*;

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

/// Modèle de service (inventé) : un point.
const YANG_SVC: &str = r#"module svc-wp616t {
  yang-version 1.1;
  namespace "urn:nos:wp616t:svc";
  prefix s;
  import tailf-ncs { prefix ncs; }
  list vpn {
    key name;
    ncs:servicepoint "vpn-ext-p";
    leaf name { type string; }
    leaf debit { type uint32; }
  }
}
"#;

/// Les feuilles de `conf`, dans l'ordre du modèle.
const LEAVES: [&str; 5] = ["mtu", "description", "hote", "serveur", "vitesse"];
const DEVICES: [&str; 3] = ["r1", "r2", "r3"];

fn ok<T, E: Debug>(outcome: Result<T, E>, context: &str) -> T {
    outcome.unwrap_or_else(|e| panic!("{context} : {e:?}"))
}

fn path(text: &str) -> DataPath {
    ok(DataPath::parse(text), "chemin")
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

/// Runtime multi-fils partagé par les cas.
fn runtime() -> &'static tokio::runtime::Runtime {
    static R: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    R.get_or_init(|| {
        ok(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build(),
            "runtime",
        )
    })
}

fn do_block<F: Future>(future: F) -> F::Output {
    runtime().block_on(future)
}

type Values = BTreeMap<String, BTreeMap<&'static str, String>>;

/// (équipement, indice de feuille, valeur).
type Write = (String, usize, String);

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

/// `base` où les écritures s'appliquent, la dernière l'emportant.
fn with(mut base: Values, writes: &[Write]) -> Values {
    for (device, index_value, value) in writes {
        base.entry(device.clone())
            .or_default()
            .insert(LEAVES[*index_value], value.clone());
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

fn leaf(tree: &DataTree, name: &str) -> Option<String> {
    tree
        .obtain(&path(&format!("/{MOD_DEVICE}:conf/{name}")))
        .and_then(|v| v.value().map(|x| x.canonical_form()))
}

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

/// Faux rappel « Python » : fait exactement les écritures données, dans la transaction du service.
struct Fake {
    writes: Vec<Write>,
}

impl ExternalServiceCallback for Fake {
    fn create(
        &self,
        context: CallbackContext,
    ) -> FutureCallback<'_, Result<CallbackResult, ExternalCallbackError>> {
        Box::pin(async move {
            for (device, index_value, value) in &self.writes {
                let path = format!(
                    "/ncs:devices/device{{{device}}}/config/{MOD_DEVICE}:conf/{}",
                    LEAVES[*index_value]
                );
                context
                    .access
                    .write(&path, value)
                    .await
                    .map_err(|e| ExternalCallbackError::Service(Box::new(e)))?;
            }
            Ok(CallbackResult::default())
        })
    }
}

struct World {
    cycle: CycleServices,
}

/// Monde dont le point `vpn-ext-p` est servi par un faux rappel qui fait ces écritures.
fn world(writes: &[Write]) -> Arc<World> {
    let registry = Arc::new(ServicePointRegistry::new());
    let callback: Arc<dyn ExternalServiceCallback> = Arc::new(Fake {
        writes: writes.to_vec(),
    });
    ok(
        registry.record_external_callback("vpn-ext-p", callback),
        "enregistrement",
    );
    let schemas: Arc<dyn SchemasProvider> = Arc::new(Schemas);
    Arc::new(World {
        cycle: CycleServices::new(registry, schemas),
    })
}

fn id() -> IdInstance {
    IdInstance::from_path(&path(&format!("/{MOD_SVC}:vpn[name='v1']")))
}

fn create() -> OperationService {
    OperationService::Create {
        instance: id(),
        point: "vpn-ext-p".to_owned(),
    }
}

fn modify() -> OperationService {
    OperationService::Modify {
        instance: id(),
        point: "vpn-ext-p".to_owned(),
    }
}

fn delete() -> OperationService {
    OperationService::Delete { instance: id() }
}

fn data(present: bool) -> DataTree {
    let xml = if present {
        format!("<vpn xmlns=\"{NS_SVC}\"><name>v1</name><debit>1</debit></vpn>")
    } else {
        String::new()
    };
    decoder(&schema_svc(), &xml)
}

#[derive(Clone)]
struct State {
    data: DataTree,
    configs: DevicesState,
    memory: ServiceMemory,
}

fn initial_state() -> State {
    State {
        data: data(true),
        configs: configs(&departure()),
        memory: ServiceMemory::new_value(),
    }
}

/// État après application du plan (le faux équipement reçoit les configs cibles).
fn next(state: &State, present: bool, plan: &PlanService) -> State {
    let mut configs = state.configs.clone();
    for (device, target) in plan.targets() {
        configs.insert(device.clone(), target.clone());
    }
    State {
        data: data(present),
        configs,
        memory: plan.memory_after().clone(),
    }
}

/// `compute` dans une tâche du runtime multi-fils (l'adaptateur attend le rappel par `block_in_place`).
fn compute(
    m: &Arc<World>,
    state: &State,
    operations: Vec<OperationService>,
) -> Result<PlanService, ServiceError> {
    let (m, e) = (Arc::clone(m), state.clone());
    do_block(async move {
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
    })
}

/// Config d'un équipement dans l'état (un équipement absent serait un défaut du montage).
fn config_of<'a>(state: &'a State, device: &str) -> &'a DataTree {
    match state.configs.get(device) {
        Some(c) => c,
        None => panic!("équipement {device} absent du montage"),
    }
}

/// Suites de 1 à 8 écritures : équipement, feuille (numérique ou texte), valeur.
fn writes() -> impl Strategy<Value = Vec<Write>> {
    let item = (0usize..3, 0usize..5, 0u32..5000, "[a-z]{1,6}").prop_map(|(e, f, n, t)| {
        let value = if f == 0 || f == 4 { n.to_string() } else { t };
        (DEVICES[e].to_owned(), f, value)
    });
    prop::collection::vec(item, 1..=8)
}

proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, cases: 24, ..ProptestConfig::default() })]

    // exigence: NSO-SERVICE-DELETE-01, NSO-SERVICE-REFCOUNT-03, BRIEF-TEST-2
    #[test]
    fn p01_create_then_delete_is_identity(ecr in writes()) {
        let m = world(&ecr);
        let prior = initial_state();
        let creation = ok(compute(&m, &prior, vec![create()]), "création");
        let created = next(&prior, true, &creation);
        prop_assert!(created.memory.contains(&id()));
        let deletion = ok(compute(&m, &created, vec![delete()]), "suppression");
        let end = next(&created, false, &deletion);
        prop_assert_eq!(end.configs, prior.configs);
        prop_assert!(end.memory.instances().is_empty());
    }

    // exigence: BRIEF-SIG-1, BRIEF-TEST-2
    #[test]
    fn p02_plan_announcement_equal_writes_sent(ecr in writes()) {
        let m = world(&ecr);
        let prior = initial_state();
        // annoncé : dry-run et prévisualisation
        let announcement = ok(compute(&m, &prior, vec![create()]), "dry-run");
        let text = ok(
            make_preview(&announcement, None, PreviewFormat::Diff, &PreviewOptions::default()),
            "prévisualisation",
        );
        // reçu : ce que le faux équipement reçoit à l'application
        let real = ok(compute(&m, &prior, vec![create()]), "application");
        prop_assert_eq!(announcement.targets(), real.targets());
        let real_text = ok(
            make_preview(&real, None, PreviewFormat::Diff, &PreviewOptions::default()),
            "texte réel",
        );
        prop_assert_eq!(text, real_text);
        // et c'est exactement ce que le rappel a écrit (la dernière écriture l'emporte)
        let wanted = with(departure(), &ecr);
        let base = departure();
        let mut expected_all: BTreeSet<(String, &str, String)> = BTreeSet::new();
        for (device, values) in &wanted {
            for f in LEAVES {
                let after = values.get(f).cloned();
                if after != base.get(device).and_then(|b| b.get(f)).cloned() {
                    expected_all.insert((device.clone(), f, after.unwrap_or_default()));
                }
            }
        }
        let mut received_list: BTreeSet<(String, &str, String)> = BTreeSet::new();
        for (device, target) in announcement.targets() {
            let depart_eq = config_of(&prior, device);
            for f in LEAVES {
                let after = leaf(target, f);
                if after != leaf(depart_eq, f) {
                    received_list.insert((device.clone(), f, after.unwrap_or_default()));
                }
            }
        }
        prop_assert_eq!(expected_all, received_list);
    }

    // exigence: NSO-SERVICE-FASTMAP-03, NSO-SERVICE-CREATE-02, BRIEF-TEST-2
    #[test]
    fn p03_create_is_idempotent(ecr in writes()) {
        let m = world(&ecr);
        let prior = initial_state();
        let first = ok(compute(&m, &prior, vec![create()]), "premier create");
        let created = next(&prior, true, &first);
        // mêmes paramètres, deuxième exécution du create : rien à envoyer
        let second = ok(compute(&m, &created, vec![modify()]), "second create");
        prop_assert!(second.is_empty());
        prop_assert_eq!(second.memory_after().instances(), created.memory.instances());
        let still = next(&created, true, &second);
        prop_assert_eq!(still.configs, created.configs);
    }
}
