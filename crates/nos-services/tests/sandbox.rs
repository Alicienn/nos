//! Locked acceptance tests (WP319T): the sandbox of `nos-services` (testing a service without a device,
//! `BRIEF-SIG-2`), according to the WP302 §8 contract (final version).
//!
//! The sandbox runs **the same** `CycleServices::compute` as production, in memory: no
//! network, no store, no file, no `async`. This file opens no socket and
//! uses no connection: each test is an ordinary function.
//!
//! The models and templates are invented and written here; only the names imposed by
//! interoperability (module `tailf-ncs` reduced to `servicepoint`, root `config-template`, names
//! `devices`, `device`, `name`, `config`) are taken over. No fixture file.
//!
//! Points left free (the contract does not fix them): the text of error messages; the exact
//! form of the path in a validation error beyond "it names the faulty leaf"; the plan's
//! warnings; the content of `Debug`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use nos_data::errors::DataError;
use nos_data::path::DataPath;
use nos_data::tree::DataTree;
use nos_data::value::DataValue;
use nos_services::cycle::{CycleEntry, CycleServices, OperationService, PlanService};
use nos_services::errors::ServiceError;
use nos_services::memory::{DevicesState, IdInstance, ServiceMemory};
use nos_services::sandbox::Sandbox;
use nos_services::servicepoint::ServicePointRegistry;
use nos_services::template::Template;
use nos_services::template::evaluation::SchemasProvider;
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};
use proptest::prelude::*;

/// Minimal test module (invented): it only declares the extension `servicepoint`.
const T_NCS: &str = r#"
module tailf-ncs {
  yang-version 1.1;
  namespace "urn:nos-test:tailf-ncs-minimal";
  prefix ncs;
  extension servicepoint { argument name; }
}
"#;

/// Service model (invented): three lists, each linked to a service point.
const T_SVC: &str = r#"
module t-svc {
  yang-version 1.1; namespace "urn:nos:test:svc"; prefix ts;
  import tailf-ncs { prefix ncs; }
  list vpn {
    key nom;
    ncs:servicepoint "vpn-p1";
    leaf nom { type string; }
    leaf equipement { type string; }
    leaf mtu { type uint32; }
    leaf vrf { type string; }
  }
  list vpn-double {
    key nom;
    ncs:servicepoint "vpn-p2";
    leaf nom { type string; }
    leaf equipement { type string; }
    leaf secours { type string; }
  }
  list acl {
    key nom;
    ncs:servicepoint "acl-p3";
    leaf nom { type string; }
    leaf equipement { type string; }
  }
}
"#;

/// Device model (invented): `vrf` is a reference to the device's list `vrf`.
const T_DEVICE: &str = r#"
module t-equip {
  yang-version 1.1; namespace "urn:nos:test:equip"; prefix te;
  container systeme { leaf nom-hote { type string; } }
  list vrf {
    key nom;
    leaf nom { type string; }
    leaf rd { type string; }
  }
  list interface {
    key nom;
    leaf nom { type string; }
    leaf description { type string; }
    leaf mtu { type uint16 { range "68..9216"; } }
    leaf vrf { type leafref { path "/vrf/nom"; require-instance true; } }
  }
}
"#;

const TPL_VPN: &str = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0" servicepoint="vpn-p1">
  <devices xmlns="urn:nos-test:tailf-ncs-minimal">
    <device>
      <name>{/equipement}</name>
      <config>
        <interface xmlns="urn:nos:test:equip">
          <nom>{/nom}</nom>
          <description>vpn-{/nom}</description>
          <mtu>{/mtu}</mtu>
          <vrf>{/vrf}</vrf>
        </interface>
      </config>
    </device>
  </devices>
</config-template>
"#;

const TPL_DOUBLE: &str = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0" servicepoint="vpn-p2">
  <devices xmlns="urn:nos-test:tailf-ncs-minimal">
    <device>
      <name>{/equipement}</name>
      <config>
        <interface xmlns="urn:nos:test:equip">
          <nom>{/nom}</nom>
          <description>double-{/nom}</description>
        </interface>
      </config>
    </device>
    <device>
      <name>{/secours}</name>
      <config>
        <interface xmlns="urn:nos:test:equip">
          <nom>{/nom}</nom>
          <description>double-{/nom}</description>
        </interface>
      </config>
    </device>
  </devices>
</config-template>
"#;

const TPL_ACL: &str = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0" servicepoint="acl-p3">
  <devices xmlns="urn:nos-test:tailf-ncs-minimal">
    <device>
      <name>{/equipement}</name>
      <config>
        <systeme xmlns="urn:nos:test:equip"><nom-hote>acl-{/nom}</nom-hote></systeme>
      </config>
    </device>
  </devices>
</config-template>
"#;

// --- Helpers (no assertion here: they are all in the tests) ---

trait Expected<T> {
    fn expected(self) -> T;
}

impl<T, E: Debug> Expected<T> for Result<T, E> {
    fn expected(self) -> T {
        match self {
            Ok(v) => v,
            Err(e) => panic!("résultat attendu, obtenu l'erreur {e:?}"),
        }
    }
}

/// Service and device contexts, compiled fresh.
fn build_models() -> (Arc<YangContext>, Arc<YangContext>) {
    let svc = ContextBuilder::new()
        .add_module_text(T_NCS, FormatSource::Yang)
        .expected()
        .add_module_text(T_SVC, FormatSource::Yang)
        .expected()
        .compile()
        .expected();
    let device_ref = ContextBuilder::new()
        .add_module_text(T_DEVICE, FormatSource::Yang)
        .expected()
        .compile()
        .expected();
    (Arc::new(svc), Arc::new(device_ref))
}

fn models() -> &'static (Arc<YangContext>, Arc<YangContext>) {
    static M: OnceLock<(Arc<YangContext>, Arc<YangContext>)> = OnceLock::new();
    M.get_or_init(build_models)
}

fn p(text: &str) -> DataPath {
    DataPath::parse(text).expected()
}

/// Registry with the three templates of the service model.
fn registry_complete() -> Arc<ServicePointRegistry> {
    let registry = ServicePointRegistry::new();
    for (name, source) in [
        ("vpn", TPL_VPN),
        ("vpn-double", TPL_DOUBLE),
        ("acl", TPL_ACL),
    ] {
        let t = Template::parse(name, source).expected();
        registry.record_template(t).expected();
    }
    Arc::new(registry)
}

/// Config of a device: a hostname and the VRF "blanc".
fn config_initial(device_ref: &Arc<YangContext>, name: &str) -> DataTree {
    let mut a = DataTree::new(device_ref.clone());
    a.define_text(&p("/t-equip:systeme/nom-hote"), name)
        .expected();
    a.define_text(&p("/t-equip:vrf[nom='blanc']/rd"), "65000:1")
        .expected();
    a
}

fn data_empties(svc: &Arc<YangContext>) -> DataTree {
    DataTree::new(svc.clone())
}

fn write(a: &mut DataTree, path: &str, text: &str) {
    a.define_text(&p(path), text).expected();
}

fn add_vpn(a: &mut DataTree, name: &str, device: &str, mtu: u32) {
    let base = format!("/t-svc:vpn[nom='{name}']");
    write(a, &format!("{base}/equipement"), device);
    write(a, &format!("{base}/mtu"), &mtu.to_string());
}

fn id_vpn(name: &str) -> IdInstance {
    IdInstance::from_path(&p(&format!("/t-svc:vpn[nom='{name}']")))
}

fn create_vpn(name: &str) -> OperationService {
    OperationService::Create {
        instance: id_vpn(name),
        point: "vpn-p1".to_owned(),
    }
}

/// Value of a leaf of a tree, if it exists.
fn value(a: &DataTree, path: &str) -> Option<DataValue> {
    a.obtain(&p(path)).and_then(|v| v.value().cloned())
}

fn text(s: &str) -> Option<DataValue> {
    Some(DataValue::Chain(s.to_owned()))
}

/// A sandbox with the given devices (initial config of each) and the service data.
fn sandbox_with(registry: &Arc<ServicePointRegistry>, devices: &[&str], data: DataTree) -> Sandbox {
    let (_, device_ref) = models();
    let mut sandbox = Sandbox::new(registry.clone());
    for name in devices {
        sandbox
            .add_device(
                name,
                "profil-test",
                device_ref.clone(),
                config_initial(device_ref, name),
            )
            .expected();
    }
    sandbox.load_data(data);
    sandbox
}

/// Schema provider of production, built on the same devices as the sandbox.
struct Provider(BTreeMap<String, Arc<YangContext>>);

impl SchemasProvider for Provider {
    fn schema(&self, device: &str) -> Option<Arc<YangContext>> {
        self.0.get(device).cloned()
    }

    fn profile(&self, device: &str) -> Option<String> {
        self.0
            .contains_key(device)
            .then(|| "profil-test".to_owned())
    }

    fn devices(&self) -> Vec<String> {
        self.0.keys().cloned().collect()
    }
}

/// The plan of `CycleServices::compute` (the production one) for the same inputs as the sandbox.
fn plan_of_cycle(
    registry: &Arc<ServicePointRegistry>,
    devices: &[&str],
    data: &DataTree,
    operations: &[OperationService],
) -> PlanService {
    let (_, device_ref) = models();
    let provider = Provider(
        devices
            .iter()
            .map(|n| ((*n).to_owned(), device_ref.clone()))
            .collect(),
    );
    let configs: DevicesState = devices
        .iter()
        .map(|n| ((*n).to_owned(), config_initial(device_ref, n)))
        .collect();
    let cycle = CycleServices::new(registry.clone(), Arc::new(provider));
    let memory = ServiceMemory::new_value();
    cycle
        .compute(&CycleEntry {
            data,
            configs: &configs,
            memory: &memory,
            operations,
        })
        .expected()
}

/// The entries (names) of a folder, to compare before and after.
fn list_entries(folder: &std::path::Path) -> BTreeSet<String> {
    match std::fs::read_dir(folder) {
        Ok(entries) => entries
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect(),
        Err(_) => BTreeSet::new(),
    }
}

// --- Tests ---

// exigence: BRIEF-SIG-2
#[test]
fn sandbox_synchronous_execution_without_network() {
    let (svc, _) = models();
    let mut data = data_empties(svc);
    write(&mut data, "/t-svc:vpn-double[nom='d1']/equipement", "r1");
    write(&mut data, "/t-svc:vpn-double[nom='d1']/secours", "r2");
    let mut sandbox = sandbox_with(&registry_complete(), &["r1", "r2"], data);

    // Call from an ordinary function: `execute` is not asynchronous (otherwise, this does not compile).
    let outcome = sandbox.execute(&[OperationService::Create {
        instance: IdInstance::from_path(&p("/t-svc:vpn-double[nom='d1']")),
        point: "vpn-p2".to_owned(),
    }]);
    assert!(outcome.is_ok(), "exécution attendue : {outcome:?}");
    let Ok(outcome) = outcome else { return };

    assert!(!outcome.plan.is_empty());
    let touches: BTreeSet<String> = outcome.plan.touched_devices();
    assert_eq!(touches, BTreeSet::from(["r1".to_owned(), "r2".to_owned()]));
    for eq in ["r1", "r2"] {
        let config = sandbox.config(eq);
        assert!(config.is_some(), "config de {eq}");
        let Some(config) = config else { return };
        assert_eq!(
            value(config, "/t-equip:interface[nom='d1']/description"),
            text("double-d1"),
            "équipement {eq}"
        );
    }
}

// exigence: BRIEF-SIG-2
#[test]
fn sandbox_parity_with_cycle() {
    let (svc, _) = models();
    let mut data = data_empties(svc);
    add_vpn(&mut data, "v1", "r1", 1500);
    add_vpn(&mut data, "v2", "r2", 9000);
    write(&mut data, "/t-svc:vpn[nom='v2']/vrf", "blanc");
    let operations = [create_vpn("v1"), create_vpn("v2")];
    let registry = registry_complete();

    let mut sandbox = sandbox_with(&registry, &["r1", "r2"], data.clone());
    let outcome = sandbox.execute(&operations).expected();
    let plan_cycle = plan_of_cycle(&registry, &["r1", "r2"], &data, &operations);

    assert_eq!(outcome.plan.differences(), plan_cycle.differences());
    assert_eq!(outcome.plan.memory_after(), plan_cycle.memory_after());
    assert_eq!(sandbox.memory(), plan_cycle.memory_after());
    assert_eq!(
        outcome.plan.touched_devices(),
        BTreeSet::from(["r1".to_owned(), "r2".to_owned()])
    );
    // The sandbox configs are the plan's targets.
    for eq in ["r1", "r2"] {
        assert_eq!(
            sandbox.config(eq),
            plan_cycle.targets().get(eq),
            "config de {eq}"
        );
    }
}

// exigence: BRIEF-SIG-2
#[test]
fn sandbox_execution_speed() {
    let start = Instant::now();
    let (svc, device_ref) = build_models();
    let registry = registry_complete();
    let mut data = data_empties(&svc);
    add_vpn(&mut data, "v1", "r1", 1500);
    let mut sandbox = Sandbox::new(registry);
    for name in ["r1", "r2"] {
        sandbox
            .add_device(
                name,
                "profil-test",
                device_ref.clone(),
                config_initial(&device_ref, name),
            )
            .expected();
    }
    sandbox.load_data(data);
    let outcome = sandbox.execute(&[create_vpn("v1")]).expected();
    let duration = start.elapsed();

    assert!(!outcome.plan.is_empty());
    assert!(
        duration < Duration::from_secs(2),
        "cycle complet en {duration:?} (limite 2 s)"
    );
}

// exigence: BRIEF-SIG-2
#[test]
fn sandbox_disk_cleanup() {
    const CHILD_VARIABLE: &str = "NOS_BAC_NETTOYAGE_ENFANT";
    let (svc, _) = models();
    let mut data = data_empties(svc);
    add_vpn(&mut data, "v1", "r1", 1500);

    if std::env::var_os(CHILD_VARIABLE).is_some() {
        // Child process: its temporary folder (TMPDIR) and its current folder are the reserved
        // folder, empty at the start; the sandbox must leave nothing there.
        let temporary = std::env::temp_dir();
        let current = std::env::current_dir().unwrap_or_else(|_| temporary.clone());
        let before_temp = list_entries(&temporary);
        let before_cwd = list_entries(&current);
        let mut sandbox = sandbox_with(&registry_complete(), &["r1"], data);
        let outcome = sandbox.execute(&[create_vpn("v1")]).expected();
        assert!(!outcome.plan.is_empty());
        assert!(before_temp.is_empty() && before_cwd.is_empty());
        assert!(
            list_entries(&temporary).is_empty(),
            "fichier créé dans le dossier temporaire"
        );
        assert!(
            list_entries(&current).is_empty(),
            "fichier créé dans le dossier courant"
        );
        return;
    }

    // Parent process: folder reserved for this test, test re-run as a child with TMPDIR and the
    // current folder pointing to it (no interference with the other tests running in parallel).
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let reserve =
        std::env::temp_dir().join(format!("nos-bac-nettoyage-{}-{nanos}", std::process::id()));
    assert!(std::fs::create_dir(&reserve).is_ok(), "dossier réservé");
    let output = std::process::Command::new(std::env::current_exe().expected())
        .args(["sandbox_disk_cleanup", "--exact", "--nocapture"])
        .env(CHILD_VARIABLE, "1")
        .env("TMPDIR", &reserve)
        .current_dir(&reserve)
        .output()
        .expected();
    let leftovers = list_entries(&reserve);
    let _ = std::fs::remove_dir_all(&reserve);

    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        output.status.success() && text.contains("1 passed"),
        "l'enfant doit exécuter le scénario : {text} {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        leftovers.is_empty(),
        "rien ne doit rester sur le disque : {leftovers:?}"
    );
}

// exigence: BRIEF-SIG-2
#[test]
fn sandbox_updates_configs_and_memory() {
    let (svc, device_ref) = models();
    let mut data = data_empties(svc);
    add_vpn(&mut data, "v1", "r1", 1500);
    let mut sandbox = sandbox_with(&registry_complete(), &["r1", "r2"], data);
    assert!(sandbox.memory().instances().is_empty());

    let outcome = sandbox.execute(&[create_vpn("v1")]).expected();
    assert_eq!(
        outcome.plan.touched_devices(),
        BTreeSet::from(["r1".to_owned()])
    );

    let r1 = sandbox.config("r1");
    assert!(r1.is_some());
    let Some(r1) = r1 else { return };
    assert_eq!(
        value(r1, "/t-equip:interface[nom='v1']/mtu"),
        Some(DataValue::Uint16(1500))
    );
    assert_eq!(
        value(r1, "/t-equip:interface[nom='v1']/description"),
        text("vpn-v1")
    );
    // The original config is kept.
    assert_eq!(value(r1, "/t-equip:systeme/nom-hote"), text("r1"));

    // The other device did not move; an unknown device has no config.
    assert_eq!(
        sandbox.config("r2"),
        Some(&config_initial(device_ref, "r2"))
    );
    assert!(sandbox.config("r9").is_none());

    assert_eq!(sandbox.memory().instances(), vec![id_vpn("v1")]);
    assert!(sandbox.memory().contains(&id_vpn("v1")));
    assert_eq!(sandbox.memory(), outcome.plan.memory_after());
}

// exigence: BRIEF-SIG-2
#[test]
fn sandbox_deletion_restores_config() {
    let (svc, device_ref) = models();
    let mut data = data_empties(svc);
    add_vpn(&mut data, "v1", "r1", 1500);
    let mut sandbox = sandbox_with(&registry_complete(), &["r1"], data);

    sandbox.execute(&[create_vpn("v1")]).expected();
    assert_ne!(
        sandbox.config("r1"),
        Some(&config_initial(device_ref, "r1"))
    );

    let outcome = sandbox
        .execute(&[OperationService::Delete {
            instance: id_vpn("v1"),
        }])
        .expected();
    assert!(!outcome.plan.is_empty());
    assert_eq!(
        sandbox.config("r1"),
        Some(&config_initial(device_ref, "r1"))
    );
    assert!(sandbox.memory().instances().is_empty());
    assert_eq!(sandbox.memory(), &ServiceMemory::new_value());
}

// exigence: BRIEF-SIG-2
#[test]
fn sandbox_modification_updates() {
    let (svc, _) = models();
    let mut data = data_empties(svc);
    add_vpn(&mut data, "v1", "r1", 1500);
    let registry = registry_complete();
    let mut sandbox = sandbox_with(&registry, &["r1"], data.clone());
    sandbox.execute(&[create_vpn("v1")]).expected();

    // The data changes: the change recomputes the instance.
    write(&mut data, "/t-svc:vpn[nom='v1']/mtu", "9000");
    sandbox.load_data(data);
    let outcome = sandbox
        .execute(&[OperationService::Modify {
            instance: id_vpn("v1"),
            point: "vpn-p1".to_owned(),
        }])
        .expected();

    assert!(!outcome.plan.is_empty());
    let r1 = sandbox.config("r1");
    assert!(r1.is_some());
    let Some(r1) = r1 else { return };
    assert_eq!(
        value(r1, "/t-equip:interface[nom='v1']/mtu"),
        Some(DataValue::Uint16(9000))
    );
    assert_eq!(sandbox.memory().instances(), vec![id_vpn("v1")]);
}

// exigence: BRIEF-TEST-1
#[test]
fn sandbox_unknown_device() {
    let (svc, device_ref) = models();
    let mut data = data_empties(svc);
    add_vpn(&mut data, "v9", "r9", 1500);
    let mut sandbox = sandbox_with(&registry_complete(), &["r1"], data);

    let denial = sandbox.execute(&[create_vpn("v9")]);
    assert!(
        matches!(&denial, Err(ServiceError::AbsentDeviceSchema { device }) if device == "r9"),
        "SchemaEquipementAbsent(r9) attendu, obtenu {denial:?}"
    );
    // Sandbox unchanged.
    assert_eq!(
        sandbox.config("r1"),
        Some(&config_initial(device_ref, "r1"))
    );
    assert!(sandbox.config("r9").is_none());
    assert!(sandbox.memory().instances().is_empty());
}

// exigence: BRIEF-TEST-1
#[test]
fn sandbox_atomic_failure() {
    let (svc, device_ref) = models();
    let mut data = data_empties(svc);
    add_vpn(&mut data, "v1", "r1", 1500);
    add_vpn(&mut data, "v9", "r9", 1500);
    let mut sandbox = sandbox_with(&registry_complete(), &["r1"], data);

    // v1 is computable, v9 is not: nothing is kept, not even v1.
    let denial = sandbox.execute(&[create_vpn("v1"), create_vpn("v9")]);
    assert!(
        matches!(&denial, Err(ServiceError::AbsentDeviceSchema { device }) if device == "r9"),
        "{denial:?}"
    );
    assert_eq!(
        sandbox.config("r1"),
        Some(&config_initial(device_ref, "r1"))
    );
    assert!(sandbox.memory().instances().is_empty());

    // The sandbox remains usable after the error.
    let outcome = sandbox.execute(&[create_vpn("v1")]).expected();
    assert!(!outcome.plan.is_empty());
    assert_eq!(sandbox.memory().instances(), vec![id_vpn("v1")]);
}

// exigence: BRIEF-TEST-1
#[test]
fn sandbox_empty_profile_refused() {
    let (_, device_ref) = models();
    let mut sandbox = Sandbox::new(registry_complete());

    // Empty profile.
    let denial = sandbox.add_device(
        "r1",
        "",
        device_ref.clone(),
        config_initial(device_ref, "r1"),
    );
    assert!(
        matches!(&denial, Err(ServiceError::InvalidDevice { .. })),
        "profil vide : {denial:?}"
    );
    assert!(sandbox.config("r1").is_none(), "bac inchangé");

    // Empty identifier.
    let denial = sandbox.add_device(
        "",
        "profil-test",
        device_ref.clone(),
        config_initial(device_ref, "x"),
    );
    assert!(
        matches!(&denial, Err(ServiceError::InvalidDevice { .. })),
        "identifiant vide : {denial:?}"
    );

    // First correct addition, then identifier already added: the original config remains.
    let origin = config_initial(device_ref, "origine");
    sandbox
        .add_device("r1", "profil-test", device_ref.clone(), origin.clone())
        .expected();
    let denial = sandbox.add_device(
        "r1",
        "profil-test",
        device_ref.clone(),
        config_initial(device_ref, "autre"),
    );
    assert!(
        matches!(&denial, Err(ServiceError::InvalidDevice { .. })),
        "identifiant déjà ajouté : {denial:?}"
    );
    assert_eq!(sandbox.config("r1"), Some(&origin));
}

// exigence: BRIEF-TEST-1
#[test]
fn sandbox_config_on_other_schema_refused() {
    let (svc, device_ref) = models();
    let mut sandbox = Sandbox::new(registry_complete());

    // The config is built on the service's schema, not on the one given for the device.
    let denial = sandbox.add_device(
        "r1",
        "profil-test",
        device_ref.clone(),
        DataTree::new(svc.clone()),
    );
    assert!(
        matches!(&denial, Err(ServiceError::InvalidDevice { .. })),
        "{denial:?}"
    );
    assert!(sandbox.config("r1").is_none());
}

// exigence: NSO-SERVICE-MAPPING-03
#[test]
fn sandbox_instance_without_service_point() {
    let (svc, device_ref) = models();
    let mut data = data_empties(svc);
    add_vpn(&mut data, "v1", "r1", 1500);
    let mut sandbox = sandbox_with(&registry_complete(), &["r1"], data.clone());

    // Point never registered.
    let denial = sandbox.execute(&[OperationService::Create {
        instance: id_vpn("v1"),
        point: "inconnu-p".to_owned(),
    }]);
    assert!(
        matches!(&denial, Err(ServiceError::UnknownServicePoint { point }) if point == "inconnu-p"),
        "{denial:?}"
    );
    assert_eq!(
        sandbox.config("r1"),
        Some(&config_initial(device_ref, "r1"))
    );
    assert!(sandbox.memory().instances().is_empty());

    // Empty registry: even the right point is unknown.
    let empty = Arc::new(ServicePointRegistry::new());
    let mut sandbox = sandbox_with(&empty, &["r1"], data);
    let denial = sandbox.execute(&[create_vpn("v1")]);
    assert!(
        matches!(&denial, Err(ServiceError::UnknownServicePoint { point }) if point == "vpn-p1"),
        "{denial:?}"
    );
    assert_eq!(
        sandbox.config("r1"),
        Some(&config_initial(device_ref, "r1"))
    );
}

// exigence: BRIEF-TEST-1
#[test]
fn sandbox_unknown_instance_without_data() {
    let (_, device_ref) = models();
    let mut sandbox = Sandbox::new(registry_complete());
    sandbox
        .add_device(
            "r1",
            "profil-test",
            device_ref.clone(),
            config_initial(device_ref, "r1"),
        )
        .expected();

    // Without `load_data`, no instance exists.
    let denial = sandbox.execute(&[create_vpn("v1")]);
    assert!(
        matches!(&denial, Err(ServiceError::InstanceUnknown { .. })),
        "{denial:?}"
    );
    assert_eq!(
        sandbox.config("r1"),
        Some(&config_initial(device_ref, "r1"))
    );
}

// exigence: BRIEF-TEST-1
#[test]
fn sandbox_invalid_data() {
    let (svc, device_ref) = models();

    // A value of the wrong type is refused as soon as the data tree is built.
    let mut bad = data_empties(svc);
    let denial = bad.define_text(&p("/t-svc:vpn[nom='v1']/mtu"), "abc");
    assert!(denial.is_err(), "{denial:?}");

    // What `execute` detects: the obtained config violates the device's schema (reference to a VRF that
    // does not exist on the device).
    let mut data = data_empties(svc);
    add_vpn(&mut data, "v1", "r1", 1500);
    write(&mut data, "/t-svc:vpn[nom='v1']/vrf", "inconnue");
    let mut sandbox = sandbox_with(&registry_complete(), &["r1"], data);

    let denial = sandbox.execute(&[create_vpn("v1")]);
    let named = match &denial {
        Err(ServiceError::Data(d)) => match &**d {
            DataError::Validation(report) => report
                .errors
                .iter()
                .any(|e| e.path.to_string().contains("interface[nom='v1']/vrf")),
            _ => false,
        },
        _ => false,
    };
    assert!(
        named,
        "Donnees(Validation) qui nomme la feuille fautive attendu, obtenu {denial:?}"
    );
    // Nothing applied.
    assert_eq!(
        sandbox.config("r1"),
        Some(&config_initial(device_ref, "r1"))
    );
    assert!(sandbox.memory().instances().is_empty());
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

    // exigence: BRIEF-TEST-2, BRIEF-SIG-2
    #[test]
    fn prop_bac_a_sable_plan_egal_cycle(
        nb_equipements in 1usize..=3,
        instances in proptest::collection::vec((0usize..3, 68u32..=9216), 1..=4),
    ) {
        let (svc, _) = models();
        let names: Vec<String> = (0..nb_equipements).map(|i| format!("r{i}")).collect();
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();

        let mut data = data_empties(svc);
        let mut operations = Vec::new();
        for (i, (target, mtu)) in instances.iter().enumerate() {
            let name = format!("v{i}");
            add_vpn(&mut data, &name, &names[target % nb_equipements], *mtu);
            operations.push(create_vpn(&name));
        }
        let registry = registry_complete();

        let mut first = sandbox_with(&registry, &refs, data.clone());
        let r1 = first.execute(&operations).expected();
        let plan_cycle = plan_of_cycle(&registry, &refs, &data, &operations);
        prop_assert_eq!(r1.plan.differences(), plan_cycle.differences());
        prop_assert_eq!(r1.plan.memory_after(), plan_cycle.memory_after());
        prop_assert_eq!(first.memory(), plan_cycle.memory_after());

        // Two executions on the same inputs give the same plan.
        let mut second = sandbox_with(&registry, &refs, data);
        let r2 = second.execute(&operations).expected();
        prop_assert_eq!(r1.plan.differences(), r2.plan.differences());
        prop_assert_eq!(r1.plan.memory_after(), r2.plan.memory_after());
        prop_assert_eq!(r1.plan.touched_devices(), r2.plan.touched_devices());
    }
}
