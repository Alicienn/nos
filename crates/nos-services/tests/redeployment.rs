//! Tests d'acceptation verrouillés (WP317T) : `redeploy` (`re-deploy`) et `verify_sync`
//! (`check-sync`), contrat J3 (WP302, §6.3).
//!
//! Écrits contre les signatures et la documentation du contrat, sans lire d'implémentation. Modèles
//! YANG inventés, écrits ci-dessous ; le seul module appelé `tailf-ncs` est un module minimal écrit
//! pour ces tests (il ne déclare que `servicepoint`).
//!
//! Notes de conception :
//!
//! - Le service de test est un **rappel Rust** (`ServiceCallback`) : il pose la MTU et une description
//!   sur chaque équipement nommé par l'instance ; l'équipement `r2` lit sa MTU dans une donnée hors
//!   instance (`/example-svc:defaults/mtu`), les autres dans l'instance.
//! - « Appliquer » un plan, c'est ici fusionner `PlanService::targets()` dans les configs gardées et
//!   garder `memory_after()` : `nos-services` n'a pas `nos-connect` (contrat WP302, §5.4), un test
//!   d'intégration ne peut pas nommer le connecteur de `nos-txn`. L'envoi réel est vérifié par WP316T
//!   et WP324T ; aucun message ne part ici (tout est calcul pur).
//! - Les états de départ passent par `CycleServices::compute` (WP316) ou par
//!   `ServiceMemory::record` (WP315) : ces tests échouent d'abord sur ces corps tant qu'ils ne
//!   sont pas écrits.
//! - Aucun fichier `proptest-regressions/` : un cas de régression trouvé devient un test ordinaire.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use nos_data::tree::{DataTree, IdDatastore};
use nos_data::path::DataPath;
use nos_data::codec_xml::{DecodingOptions, EncodingOptions, decoder_xml, encoder_edition_xml};
use nos_data::defaults::DefaultMode;
use nos_data::diff::{ChangeKind, diff};
use nos_data::merge::{DefaultOperation, Deletion};
use nos_data::value::DataValue;
use nos_services::cycle::{CycleServices, CycleEntry, OperationService, PlanService};
use nos_services::errors::ServiceError;
use nos_services::memory::{DevicesState, IdInstance, ServiceMemory};
use nos_services::preview::{
    PreviewFormat, PreviewOptions, make_preview,
};
use nos_services::redeployment::{ServiceDrift, ServiceSyncState, redeploy, verify_sync};
use nos_services::servicepoint::{Implementation, ServiceCallback, ServicePointRegistry};
use nos_services::template::OperationTemplate;
use nos_services::template::evaluation::{
    TemplateContext, DeviceEffect, Effects, SchemasProvider,
};
use nos_store::engine::{DeviceId, CommitNumber};
use nos_txn::plan::{PlanFingerprint, PlanStep, Plan};
use nos_txn::tracked::IdTransaction;
use nos_txn::transaction::{ModeProtection, DevicePlan, PlanTransaction, DeviceSequence};
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};
use proptest::prelude::*;

const MODULE_NCS: &str = r#"module tailf-ncs {
  yang-version 1.1;
  namespace "urn:nos-test:tailf-ncs-minimal";
  prefix ncs;
  description "Module minimal de test : il ne déclare que l'extension servicepoint (inventé).";
  extension servicepoint {
    argument name;
  }
}
"#;

const MODULE_SVC: &str = r#"module ex-svc {
  yang-version 1.1;
  namespace "urn:nos-test:ex-svc";
  prefix svc;
  import tailf-ncs { prefix ncs; }
  list vpn {
    key "name";
    ncs:servicepoint "vpn-p";
    leaf name { type string; }
    leaf mtu { type uint32; }
    leaf-list device { type string; }
  }
  container defaults {
    leaf mtu { type uint32; }
  }
}
"#;

const MODULE_DEVICE: &str = r#"module ex-eq {
  yang-version 1.1;
  namespace "urn:nos-test:ex-eq";
  prefix eq;
  container conf {
    list interface {
      key "nom";
      leaf nom { type string; }
      leaf mtu { type uint32; }
      leaf description { type string; }
    }
    list route {
      key "id";
      ordered-by user;
      leaf id { type string; }
    }
  }
}
"#;

const POINT: &str = "vpn-p";
const MTU: &str = "/ex-eq:conf/interface[nom='eth0']/mtu";
const DESCRIPTION: &str = "/ex-eq:conf/interface[nom='eth0']/description";

// ---------------------------------------------------------------------------------------
// Aides (sans unwrap ni expect ; aucune assertion cachée)
// ---------------------------------------------------------------------------------------

fn ok<T, E: std::fmt::Debug>(outcome: Result<T, E>, context: &str) -> T {
    outcome.unwrap_or_else(|e| panic!("{context} : {e:?}"))
}

fn compile(modules: &[&str]) -> Arc<YangContext> {
    let mut c = ContextBuilder::new();
    for m in modules {
        c = ok(c.add_module_text(m, FormatSource::Yang), "module");
    }
    Arc::new(ok(c.compile(), "compilation du schéma"))
}

fn schema_device() -> Arc<YangContext> {
    static S: OnceLock<Arc<YangContext>> = OnceLock::new();
    S.get_or_init(|| compile(&[MODULE_DEVICE])).clone()
}

fn schema_service() -> Arc<YangContext> {
    static S: OnceLock<Arc<YangContext>> = OnceLock::new();
    S.get_or_init(|| compile(&[MODULE_NCS, MODULE_SVC]))
        .clone()
}

fn path(text: &str) -> DataPath {
    ok(DataPath::parse(text), "chemin")
}

fn id(name: &str) -> IdInstance {
    IdInstance::from_path(&path(&format!("/ex-svc:vpn[name='{name}']")))
}

struct Schemas;

impl SchemasProvider for Schemas {
    fn schema(&self, device: &str) -> Option<Arc<YangContext>> {
        matches!(device, "r1" | "r2").then(schema_device)
    }
    fn profile(&self, device: &str) -> Option<String> {
        matches!(device, "r1" | "r2").then(|| "generique".to_owned())
    }
    fn devices(&self) -> Vec<String> {
        vec!["r1".to_owned(), "r2".to_owned()]
    }
}

/// Service de test : pour chaque `device` de l'instance, l'interface `eth0` reçoit une MTU et une
/// description. `r2` lit sa MTU dans `/example-svc:defaults/mtu` (donnée hors instance), les autres dans
/// l'instance.
struct VpnCallback;

impl ServiceCallback for VpnCallback {
    fn create(&self, context: &TemplateContext<'_>) -> Result<Effects, ServiceError> {
        let data = context.data();
        let root =
            data
                .obtain(context.instance())
                .ok_or_else(|| ServiceError::CallbackFailed {
                    point: POINT.to_owned(),
                    reason: "instance absente".to_owned(),
                })?;
        let mut mtu = 0;
        let mut devices = Vec::new();
        for child in root.children() {
            match (child.name(), child.value()) {
                ("mtu", Some(DataValue::Uint32(n))) => mtu = *n,
                ("device", Some(DataValue::Chain(s))) => devices.push(s.clone()),
                _ => {}
            }
        }
        let default_value = match data
            .obtain(&path("/ex-svc:defaults/mtu"))
            .and_then(|v| v.value().cloned())
        {
            Some(DataValue::Uint32(n)) => n,
            _ => 0,
        };
        let mut effects = Vec::new();
        for device in devices {
            let value = if device == "r2" { default_value } else { mtu };
            let new_item = |c: &str, v: Option<DataValue>| DeviceEffect {
                device: device.clone(),
                path: path(c),
                operation: OperationTemplate::Merge,
                value: v,
                insertion: None,
            };
            effects.push(new_item("/ex-eq:conf/interface[nom='eth0']", None));
            effects.push(new_item(MTU, Some(DataValue::Uint32(value))));
            effects.push(new_item(DESCRIPTION, Some(DataValue::Chain("vpn".to_owned()))));
        }
        Ok(Effects::new(effects))
    }
}

fn cycle_with_point(record: bool) -> CycleServices {
    let registry = ServicePointRegistry::new();
    if record {
        ok(
            registry.record(POINT, Implementation::Callback(Arc::new(VpnCallback))),
            "enregistrement du point",
        );
    }
    CycleServices::new(Arc::new(registry), Arc::new(Schemas))
}

fn data_service(mtu: u32, default_value: u32, devices: &[&str]) -> DataTree {
    let devices: String = devices
        .iter()
        .map(|d| format!("<device>{d}</device>"))
        .collect();
    let xml = format!(
        "<vpn xmlns=\"urn:nos-test:ex-svc\"><name>v1</name><mtu>{mtu}</mtu>{devices}</vpn>\
         <defaults xmlns=\"urn:nos-test:ex-svc\"><mtu>{default_value}</mtu></defaults>"
    );
    ok(
        decoder_xml(
            &schema_service(),
            xml.as_bytes(),
            &DecodingOptions::default(),
        ),
        "données de service",
    )
}

fn config_device() -> DataTree {
    let mut a = DataTree::new(schema_device());
    ok(a.define_text(&path(MTU), "1500"), "mtu");
    ok(
        a.define_text(&path(DESCRIPTION), "ancienne"),
        "description",
    );
    a
}

/// Change une feuille d'un équipement (changement hors bande) et rend les nouvelles configs.
fn out_of_band(
    configs: &DevicesState,
    device: &str,
    c: &str,
    text: &str,
) -> DevicesState {
    let mut copy = configs.clone();
    match copy.get_mut(device) {
        Some(tree) => ok(
            tree.define_text(&path(c), text),
            "changement hors bande",
        ),
        None => panic!("équipement {device} absent"),
    }
    copy
}

fn entry<'a>(
    data: &'a DataTree,
    configs: &'a DevicesState,
    memory: &'a ServiceMemory,
) -> CycleEntry<'a> {
    CycleEntry {
        data,
        configs,
        memory,
        operations: &[],
    }
}

/// « Applique » : les configs voulues du plan remplacent celles des équipements touchés.
fn apply(configs: &DevicesState, plan: &PlanService) -> DevicesState {
    let mut after = configs.clone();
    for (name, target) in plan.targets() {
        after.insert(name.clone(), target.clone());
    }
    after
}

/// Service `v1` créé sur `devices`, appliqué : l'état de départ des scénarios.
struct World {
    cycle: CycleServices,
    data: DataTree,
    configs: DevicesState,
    memory: ServiceMemory,
}

fn world(mtu: u32, default_value: u32, devices: &[&str]) -> World {
    let cycle = cycle_with_point(true);
    let data = data_service(mtu, default_value, devices);
    let mut configs = DevicesState::new();
    configs.insert("r1".to_owned(), config_device());
    configs.insert("r2".to_owned(), config_device());
    let memory = ServiceMemory::new_value();
    let operations = [OperationService::Create {
        instance: id("v1"),
        point: POINT.to_owned(),
    }];
    let plan = ok(
        cycle.compute(&CycleEntry {
            data: &data,
            configs: &configs,
            memory: &memory,
            operations: &operations,
        }),
        "création de départ",
    );
    let configs = apply(&configs, &plan);
    let memory = plan.memory_after().clone();
    World {
        cycle,
        data,
        configs,
        memory,
    }
}

fn drift_mtu(expected: &str, found: Option<&str>) -> ServiceDrift {
    ServiceDrift {
        device: "r1".to_owned(),
        path: path(MTU),
        expected: Some(expected.to_owned()),
        found: found.map(str::to_owned),
    }
}

/// `DevicePlan` de J1 de `r1` : l'édition nette entre deux configs, comme `compute_plan`.
fn plan_transaction_r1(prior: &DataTree, after: &DataTree) -> PlanTransaction {
    let difference = ok(diff(prior, after), "différence");
    let edition = difference.in_revision(Deletion::Delete);
    let load = ok(
        encoder_edition_xml(&edition, &EncodingOptions::default()),
        "encodage",
    )
    .into_bytes();
    let device = ok(DeviceId::new("r1"), "identifiant d'équipement");
    let plan = Plan {
        id: IdTransaction::new(),
        device: device.clone(),
        version_base: CommitNumber(1),
        target: IdDatastore::Running,
        difference,
        desired: after.clone(),
        revision_sent: edition,
        load,
        steps: vec![PlanStep::Edit(IdDatastore::Running)],
        fingerprint: PlanFingerprint::from_bytes([1; 32]),
        default_operation: DefaultOperation::default(),
        fingerprint_schema: after.fingerprint_schema(),
        defaults_mode: DefaultMode::Reduce,
    };
    PlanTransaction {
        id: IdTransaction::new(),
        devices: vec![DevicePlan {
            plan,
            sequence: DeviceSequence {
                device,
                mode: ModeProtection::RunningOnly,
                preparation: Vec::new(),
                decision: Vec::new(),
                end: Vec::new(),
            },
        }],
        fingerprint: PlanFingerprint::from_bytes([7; 32]),
        confirmed: None,
        token: "nos-test".to_owned(),
        decision_timeout: Duration::from_secs(120),
        annexes: std::collections::BTreeMap::new(),
    }
}

fn effect(device: &str, c: &str, value: Option<DataValue>) -> DeviceEffect {
    DeviceEffect {
        device: device.to_owned(),
        path: path(c),
        operation: OperationTemplate::Merge,
        value,
        insertion: None,
    }
}

// ---------------------------------------------------------------------------------------
// check-sync
// ---------------------------------------------------------------------------------------

// exigence: NSO-SERVICE-CHECKSYNC-02
#[test]
fn check_sync_in_phase() {
    let m = world(9000, 1400, &["r1", "r2"]);
    let state = ok(
        verify_sync(
            &m.cycle,
            &entry(&m.data, &m.configs, &m.memory),
            &m.configs,
            &id("v1"),
        ),
        "verify_sync",
    );
    assert_eq!(state, ServiceSyncState::Synced);
}

// exigence: NSO-SERVICE-CHECKSYNC-04, NSO-SERVICE-CHECKSYNC-01
#[test]
fn check_sync_detects_out_of_band_drift() {
    let m = world(9000, 1400, &["r1", "r2"]);
    // La MTU posée par le service est changée à la main sur `r1` : la mémoire ne le sait pas, seule la
    // config relue le montre.
    let real_values = out_of_band(&m.configs, "r1", MTU, "1400");
    let state = ok(
        verify_sync(
            &m.cycle,
            &entry(&m.data, &m.configs, &m.memory),
            &real_values,
            &id("v1"),
        ),
        "verify_sync",
    );
    assert_eq!(
        state,
        ServiceSyncState::NotSynced {
            drifts: vec![drift_mtu("9000", Some("1400"))]
        }
    );
}

// exigence: NSO-SERVICE-CHECKSYNC-01
#[test]
fn check_sync_modifies_nothing() {
    let m = world(9000, 1400, &["r1", "r2"]);
    let real_values = out_of_band(&m.configs, "r1", MTU, "1400");
    let (reelles_avant, configs_avant, memory_before, data_before) = (
        real_values.clone(),
        m.configs.clone(),
        m.memory.clone(),
        m.data.clone(),
    );
    let state = ok(
        verify_sync(
            &m.cycle,
            &entry(&m.data, &m.configs, &m.memory),
            &real_values,
            &id("v1"),
        ),
        "verify_sync",
    );
    assert!(matches!(state, ServiceSyncState::NotSynced { .. }));
    assert_eq!(real_values, reelles_avant);
    assert_eq!(m.configs, configs_avant);
    assert_eq!(m.memory, memory_before);
    assert_eq!(m.data, data_before);
}

// exigence: NSO-SERVICE-CHECKSYNC-04
#[test]
fn check_sync_device_absent_from_real() {
    let m = world(9000, 1400, &["r1", "r2"]);
    // `r1` n'est pas dans les configs relues : il est vu vide, un écart par chemin du service.
    let mut real_values = m.configs.clone();
    real_values.remove("r1");
    let state = ok(
        verify_sync(
            &m.cycle,
            &entry(&m.data, &m.configs, &m.memory),
            &real_values,
            &id("v1"),
        ),
        "verify_sync",
    );
    let drifts = match state {
        ServiceSyncState::NotSynced { drifts } => drifts,
        ServiceSyncState::Synced => panic!("un équipement absent n'est pas en phase"),
    };
    let modifications_r1 = ok(m.memory.modifications(&id("v1")), "modifications")
        .into_iter()
        .filter(|x| x.device == "r1")
        .count();
    assert!(
        modifications_r1 >= 2,
        "MTU et description sont écrites sur r1"
    );
    assert_eq!(
        drifts.len(),
        modifications_r1,
        "un écart par chemin du service"
    );
    assert!(
        drifts
            .iter()
            .all(|e| e.device == "r1" && e.found.is_none()),
        "{drifts:?}"
    );
    assert!(drifts.contains(&drift_mtu("9000", None)), "{drifts:?}");
    assert!(
        drifts
            .iter()
            .any(|e| e.path == path(DESCRIPTION) && e.expected.as_deref() == Some("vpn")),
        "{drifts:?}"
    );
    // Triés par (équipement, chemin).
    let mut sorted_entries = drifts.clone();
    sorted_entries.sort_by(|a, b| (&a.device, &a.path).cmp(&(&b.device, &b.path)));
    assert_eq!(drifts, sorted_entries);
}

// exigence: NSO-SERVICE-CHECKSYNC-04
#[test]
fn check_sync_shared_node_overwritten_value() {
    // v1 pose 1400, v2 pose 9000 sur la même feuille : la config vaut 9000. L'écart est pour v1 (elle
    // attendait 1400), pas pour v2.
    let cycle = cycle_with_point(false);
    let data = DataTree::new(schema_service());
    let mut configs = DevicesState::new();
    configs.insert("r1".to_owned(), config_device());
    let mut memory = ServiceMemory::new_value();
    for (name, value) in [("v1", 1400), ("v2", 9000)] {
        let effects = Effects::new(vec![effect("r1", MTU, Some(DataValue::Uint32(value)))]);
        let _net = ok(
            memory.record(&id(name), &mut configs, &effects),
            "enregistrer",
        );
    }
    let e = entry(&data, &configs, &memory);
    let first_one = ok(verify_sync(&cycle, &e, &configs, &id("v1")), "v1");
    assert_eq!(
        first_one,
        ServiceSyncState::NotSynced {
            drifts: vec![drift_mtu("1400", Some("9000"))]
        }
    );
    let second = ok(verify_sync(&cycle, &e, &configs, &id("v2")), "v2");
    assert_eq!(second, ServiceSyncState::Synced);
}

// exigence: NSO-SERVICE-CHECKSYNC-04
#[test]
fn check_sync_list_order_ordered_by_user_not_compared() {
    let cycle = cycle_with_point(false);
    let data = DataTree::new(schema_service());
    let mut configs = DevicesState::new();
    configs.insert("r1".to_owned(), DataTree::new(schema_device()));
    let mut memory = ServiceMemory::new_value();
    let mut effects = Vec::new();
    for route in ["a", "b"] {
        let mut e = effect("r1", &format!("/ex-eq:conf/route[id='{route}']"), None);
        e.insertion = Some(nos_services::template::evaluation::PositionInsertion::Last);
        effects.push(e);
    }
    let _net = ok(
        memory.record(&id("v1"), &mut configs, &Effects::new(effects)),
        "enregistrer",
    );
    let e = entry(&data, &configs, &memory);

    // Mêmes routes dans l'ordre inverse : l'ordre n'est pas comparé, seule la présence l'est.
    let mut inverted = DataTree::new(schema_device());
    for route in ["b", "a"] {
        ok(
            inverted.create(&path(&format!("/ex-eq:conf/route[id='{route}']"))),
            "route",
        );
    }
    let mut real_values = DevicesState::new();
    real_values.insert("r1".to_owned(), inverted);
    let state = ok(
        verify_sync(&cycle, &e, &real_values, &id("v1")),
        "verify_sync",
    );
    assert_eq!(state, ServiceSyncState::Synced);

    // Une route absente est un écart.
    let mut partial_value = DataTree::new(schema_device());
    ok(
        partial_value.create(&path("/ex-eq:conf/route[id='b']")),
        "route",
    );
    let mut real_values = DevicesState::new();
    real_values.insert("r1".to_owned(), partial_value);
    let state = ok(
        verify_sync(&cycle, &e, &real_values, &id("v1")),
        "verify_sync",
    );
    match state {
        ServiceSyncState::NotSynced { drifts } => assert!(
            drifts
                .iter()
                .any(|x| x.path == path("/ex-eq:conf/route[id='a']") && x.found.is_none()),
            "{drifts:?}"
        ),
        ServiceSyncState::Synced => panic!("la route a manque"),
    }
}

// exigence: NSO-SERVICE-CHECKSYNC-01
#[test]
fn check_sync_unknown_instance() {
    let m = world(9000, 1400, &["r1", "r2"]);
    let r = verify_sync(
        &m.cycle,
        &entry(&m.data, &m.configs, &m.memory),
        &m.configs,
        &id("v9"),
    );
    assert!(
        matches!(r, Err(ServiceError::InstanceUnknown { .. })),
        "{r:?}"
    );
}

// ---------------------------------------------------------------------------------------
// re-deploy
// ---------------------------------------------------------------------------------------

// exigence: NSO-SERVICE-REDEPLOY-01
#[test]
fn redeploy_fixes_drift() {
    let m = world(9000, 1400, &["r1", "r2"]);
    // Après un `sync-from` qui a intégré le changement hors bande : les copies gardées sont à jour.
    let configs_up_to_date = out_of_band(&m.configs, "r1", MTU, "1400");
    let plan = ok(
        redeploy(
            &m.cycle,
            &entry(&m.data, &configs_up_to_date, &m.memory),
            &id("v1"),
        ),
        "redeployer",
    );
    // Le plan ne contient que la feuille qui a dérivé.
    assert_eq!(
        plan.touched_devices().into_iter().collect::<Vec<_>>(),
        vec!["r1".to_owned()]
    );
    let changes = match plan.differences().get("r1") {
        Some(d) => d.changes().to_vec(),
        None => panic!("r1 doit être dans le plan"),
    };
    assert_eq!(changes.len(), 1, "{changes:?}");
    assert_eq!(changes[0].path, path(MTU));
    assert_eq!(
        changes[0].kind,
        ChangeKind::ModifiedValue {
            prior: DataValue::Uint32(1400),
            after: DataValue::Uint32(9000)
        }
    );
    // Le plan est celui d'une opération `Modify` de l'instance, avec son point.
    assert!(matches!(
        plan.operations(),
        [OperationService::Modify { instance, point }] if *instance == id("v1") && point == POINT
    ));
    // Après application, le contrôle est en phase.
    let after = apply(&configs_up_to_date, &plan);
    let memory = plan.memory_after().clone();
    let state = ok(
        verify_sync(
            &m.cycle,
            &entry(&m.data, &after, &memory),
            &after,
            &id("v1"),
        ),
        "verify_sync",
    );
    assert_eq!(state, ServiceSyncState::Synced);
}

// exigence: NSO-SERVICE-REDEPLOY-02
#[test]
fn redeploy_data_read_changed() {
    let m = world(9000, 1400, &["r1", "r2"]);
    // La donnée hors instance que lit `r2` change : 1400 devient 1600.
    let mut data = m.data.clone();
    ok(
        data.define_text(&path("/ex-svc:defaults/mtu"), "1600"),
        "donnée lue",
    );
    let plan = ok(
        redeploy(
            &m.cycle,
            &entry(&data, &m.configs, &m.memory),
            &id("v1"),
        ),
        "redeployer",
    );
    // Seul l'équipement qui la lit est touché, et la nouvelle valeur est propagée.
    assert_eq!(
        plan.touched_devices().into_iter().collect::<Vec<_>>(),
        vec!["r2".to_owned()]
    );
    let changes = match plan.differences().get("r2") {
        Some(d) => d.changes().to_vec(),
        None => panic!("r2 doit être dans le plan"),
    };
    assert_eq!(changes.len(), 1, "{changes:?}");
    assert_eq!(changes[0].path, path(MTU));
    assert_eq!(
        changes[0].kind,
        ChangeKind::ModifiedValue {
            prior: DataValue::Uint32(1400),
            after: DataValue::Uint32(1600)
        }
    );
}

// exigence: NSO-SERVICE-REDEPLOY-05
#[test]
fn redeploy_without_change_empty_plan() {
    let m = world(9000, 1400, &["r1", "r2"]);
    let plan = ok(
        redeploy(
            &m.cycle,
            &entry(&m.data, &m.configs, &m.memory),
            &id("v1"),
        ),
        "redeployer",
    );
    // Plan vide : aucun équipement touché, donc rien à envoyer à aucun simulateur ; mémoire identique.
    assert!(plan.is_empty());
    assert!(plan.touched_devices().is_empty());
    assert!(plan.targets().is_empty());
    assert!(!plan.memory_modified());
    assert_eq!(plan.memory_after(), &m.memory);
    let text = ok(
        make_preview(
            &plan,
            None,
            PreviewFormat::Diff,
            &PreviewOptions::default(),
        ),
        "previsualiser",
    );
    assert_eq!(text, "aucun changement\n");
}

// exigence: NSO-SERVICE-REDEPLOY-01
#[test]
fn redeploy_unknown_instance() {
    let m = world(9000, 1400, &["r1", "r2"]);
    // Jamais créée : hors mémoire.
    let r = redeploy(
        &m.cycle,
        &entry(&m.data, &m.configs, &m.memory),
        &id("v9"),
    );
    assert!(
        matches!(&r, Err(ServiceError::InstanceUnknown { instance }) if *instance == id("v9")),
        "{r:?}"
    );
    // Dans la mémoire mais absente des données : même erreur.
    let empties = DataTree::new(schema_service());
    let r = redeploy(&m.cycle, &entry(&empties, &m.configs, &m.memory), &id("v1"));
    assert!(
        matches!(&r, Err(ServiceError::InstanceUnknown { instance }) if *instance == id("v1")),
        "{r:?}"
    );
}

// exigence: NSO-SERVICE-REDEPLOY-01
#[test]
fn redeploy_service_point_not_registered() {
    let m = world(9000, 1400, &["r1", "r2"]);
    let without_point = cycle_with_point(false);
    let r = redeploy(
        &without_point,
        &entry(&m.data, &m.configs, &m.memory),
        &id("v1"),
    );
    assert!(
        matches!(r, Err(ServiceError::UnknownServicePoint { .. })),
        "{r:?}"
    );
}

// exigence: NSO-SERVICE-REDEPLOY-01
#[test]
fn redeploy_ignores_entry_operations() {
    let m = world(9000, 1400, &["r1", "r2"]);
    let configs_up_to_date = out_of_band(&m.configs, "r1", MTU, "1400");
    let normal = ok(
        redeploy(
            &m.cycle,
            &entry(&m.data, &configs_up_to_date, &m.memory),
            &id("v1"),
        ),
        "redeployer",
    );
    // `entry.operations` est ignoré sans erreur, y compris pour l'instance redéployée.
    let operations = [OperationService::Delete { instance: id("v1") }];
    let with_operations = ok(
        redeploy(
            &m.cycle,
            &CycleEntry {
                data: &m.data,
                configs: &configs_up_to_date,
                memory: &m.memory,
                operations: &operations,
            },
            &id("v1"),
        ),
        "redeployer avec operations",
    );
    assert_eq!(with_operations.operations(), normal.operations());
    assert_eq!(with_operations.targets(), normal.targets());
    assert_eq!(with_operations.memory_after(), normal.memory_after());
    assert_eq!(
        with_operations.touched_devices(),
        normal.touched_devices()
    );
}

// exigence: NSO-SERVICE-REDEPLOY-04, NSO-SERVICE-DRYRUN-04
#[test]
fn redeploy_dry_run_three_formats() {
    let m = world(9000, 1400, &["r1", "r2"]);
    let configs_up_to_date = out_of_band(&m.configs, "r1", MTU, "1400");
    let plan = ok(
        redeploy(
            &m.cycle,
            &entry(&m.data, &configs_up_to_date, &m.memory),
            &id("v1"),
        ),
        "redeployer",
    );
    let (avant_r1, apres_r1) = match (configs_up_to_date.get("r1"), plan.targets().get("r1")) {
        (Some(a), Some(b)) => (a, b),
        _ => panic!("r1 doit être dans le plan"),
    };
    let point = plan_transaction_r1(avant_r1, apres_r1);
    let options = PreviewOptions::default();
    let output = |f| {
        ok(
            make_preview(&plan, Some(&point), f, &options),
            "previsualiser",
        )
    };

    // Les trois formats montrent la même différence : la MTU de `r1`, rien d'autre.
    let native = output(PreviewFormat::Native);
    assert!(native.starts_with("équipement : r1\n"), "{native}");
    assert!(native.contains("<mtu>9000</mtu>"), "{native}");
    assert!(
        !native.contains("r2") && !native.contains("description"),
        "{native}"
    );

    let diff_text = output(PreviewFormat::Diff);
    assert_eq!(
        diff_text,
        "équipement : r1\n\
- /ex-eq:conf/interface[nom='eth0']/mtu = 1400\n\
+ /ex-eq:conf/interface[nom='eth0']/mtu = 9000\n"
    );

    let xml = output(PreviewFormat::Xml);
    assert!(
        xml.starts_with("<plan-service>\n") && xml.ends_with("</plan-service>\n"),
        "{xml}"
    );
    assert!(xml.contains("<equipement nom=\"r1\">"), "{xml}");
    assert!(xml.contains("9000"), "{xml}");
    assert!(!xml.contains("r2") && !xml.contains("description"), "{xml}");
}

// ---------------------------------------------------------------------------------------
// Propriété
// ---------------------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, max_shrink_iters: 64, failure_persistence: None, ..ProptestConfig::default() })]

    // exigence: NSO-SERVICE-REDEPLOY-05, BRIEF-TEST-2
    #[test]
    fn prop_redeploy_idempotent(
        mtu in 1000u32..9000,
        default_value in 1000u32..9000,
        r1 in any::<bool>(),
        r2 in any::<bool>(),
    ) {
        let mut devices = Vec::new();
        if r1 || !r2 {
            devices.push("r1");
        }
        if r2 {
            devices.push("r2");
        }
        let m = world(mtu, default_value, &devices);
        // Le service est appliqué : un premier `redeploy`, puis un second, rendent un plan vide.
        let first = ok(
            redeploy(&m.cycle, &entry(&m.data, &m.configs, &m.memory), &id("v1")),
            "premier redeployer",
        );
        prop_assert!(first.is_empty());
        prop_assert!(first.touched_devices().is_empty());
        let configs = apply(&m.configs, &first);
        let memory = first.memory_after().clone();
        let second = ok(
            redeploy(&m.cycle, &entry(&m.data, &configs, &memory), &id("v1")),
            "second redeployer",
        );
        prop_assert!(second.is_empty());
        prop_assert_eq!(second.memory_after(), &m.memory);
        prop_assert_eq!(&configs, &m.configs);
    }
}
