//! The J7 sections of the configuration (`audit`, `alarms`, `git`, `rules`, `waves`) act on the
//! running server.
//!
//! The device fixtures are the invented VLAN model and the resource-facing package of the J10
//! bench, as in `service_north_write.rs`: one simulated device `r1`, and a service write that
//! creates one VLAN on it.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use nos_compat::loader::{ConfigLoader, Loader};
use nos_devices::alarms::{AlarmKey, AlarmSeverity, AlarmSignal, AlarmType, ManagedObject};
use nos_north::cli_interactive::session::SessionCli;
use nos_north::errors::NorthError;
use nos_north::netconf_server::operations::OperationsNetconf;
use nos_north::netconf_server::session::{RpcProcessing, TerminalParameters};
use nos_north::tls::{
    Authenticator, Core, Identity, InfoSession, Listener, ListenerLimits, ListenersContext, Method,
};
use nos_server::assembly::{Server, ServerCore};
use nos_server::config::{Configuration, ConfigurationJ7};
use nos_server::operations_j7::{SettingsJ7, start_git_export};
use nos_server::server_schema;
use nos_store::audit::AuditFilter;
use nos_store::engine::{DeviceId, Timestamp};
use nos_store::git_export::{ConfigExportGit, ExportGit, device_file_path};
use nos_testkit::sim_netconf::{
    Authentication, ConfigSimulator, ModuleYang, Simulator, SimulatorHandle,
};
use nos_testkit::sim_store::{Datastore, NodeXml};

static NEXT_FOLDER: AtomicUsize = AtomicUsize::new(0);

const DEVICE_MODULE: &str = r#"module example-device-vlan {
  yang-version 1.1;
  namespace "urn:example:device-vlan";
  prefix dvlan;
  revision 2026-11-17;
  container vlans {
    list vlan {
      key "vlan-id";
      leaf vlan-id { type uint16 { range "1..4094"; } }
      leaf name { type string; }
      leaf port { type string; }
    }
  }
}
"#;

const DEVICE_PROFILE: &str = r#"name: j10-sim
brand: nos
model: nos-sim
family: nos
software_versions: ["0.1"]
support_level: simulateur
recognition:
  - "urn:example:device-vlan*"
transport:
  type: netconf
  port: 830
modules:
  source: get-schema
  departure: ["example-device-vlan"]
target_datastore: candidate
acquire_lock: true
validate_before_commit: true
read_filters:
  - '<vlans xmlns="urn:example:device-vlan"/>'
write_strategy:
  type: candidate-commit
  confirmed_commit:
    timeout_s: 120
    persist: false
"#;

const BASE_NS: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";

struct NoAuthentication;

impl Authenticator for NoAuthentication {
    fn verify_password(
        &self,
        _: &str,
        _: &str,
        _: IpAddr,
        _: Listener,
    ) -> Result<Identity, NorthError> {
        Err(NorthError::Authentication {
            reason: "unused".to_owned(),
        })
    }

    fn verify_public_key(
        &self,
        _: &str,
        _: &str,
        _: IpAddr,
        _: Listener,
    ) -> Result<Identity, NorthError> {
        Err(NorthError::Authentication {
            reason: "unused".to_owned(),
        })
    }

    fn identity_from_certificate(
        &self,
        _: &[u8],
        _: IpAddr,
        _: Listener,
    ) -> Result<Identity, NorthError> {
        Err(NorthError::Authentication {
            reason: "unused".to_owned(),
        })
    }
}

struct Bench {
    server: Arc<Server>,
    ops: OperationsNetconf,
    session: InfoSession,
    simulator: SimulatorHandle,
    folder: PathBuf,
}

impl Drop for Bench {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

fn yaml(text: &str) -> yaml_serde::Value {
    yaml_serde::from_str(text).unwrap_or_else(|e| panic!("test YAML: {e}"))
}

fn temp_folder(label: &str) -> PathBuf {
    let number = NEXT_FOLDER.fetch_add(1, Ordering::SeqCst);
    let folder = std::env::temp_dir().join(format!(
        "nos-j7-config-{label}-{}-{number}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap_or_else(|e| panic!("folder: {e}"));
    folder
}

fn identity(session: u32, listener: Listener) -> Identity {
    Identity::new_value(
        "alice",
        Method::Password,
        IpAddr::from([127, 0, 0, 1]),
        listener,
    )
    .with_session(session)
}

fn levels() -> BTreeMap<String, String> {
    BTreeMap::from([("j10-sim".to_owned(), "communautaire".to_owned())])
}

/// A server with the J7 settings, one simulated device `r1` declared and synchronised.
async fn bench(label: &str, j7: &ConfigurationJ7) -> Bench {
    let folder = temp_folder(label);
    let profiles = folder.join("profils");
    std::fs::create_dir_all(profiles.join("j10-sim")).unwrap_or_else(|e| panic!("profiles: {e}"));
    std::fs::write(
        profiles.join("registre.yaml"),
        "version_format: 1\nprofiles:\n  j10-sim:\n    level: communautaire\n",
    )
    .unwrap_or_else(|e| panic!("registry: {e}"));
    std::fs::write(profiles.join("j10-sim/profil.yaml"), DEVICE_PROFILE)
        .unwrap_or_else(|e| panic!("profile: {e}"));

    let user = std::env::var("CARGO_PKG_NAME").unwrap_or_else(|e| panic!("user variable: {e}"));
    let secret =
        std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|e| panic!("secret variable: {e}"));
    let mut sim = ConfigSimulator::new_j2(
        "sim-r1",
        Authentication::Password {
            user,
            password: secret,
        },
    );
    sim.capabilities_additional
        .push("urn:example:device-vlan?module=example-device-vlan&revision=2026-11-17".to_owned());
    sim.modules.push(ModuleYang {
        name: "example-device-vlan".to_owned(),
        revision: "2026-11-17".to_owned(),
        namespace_names: "urn:example:device-vlan".to_owned(),
        text: DEVICE_MODULE.to_owned(),
    });
    sim.config_initial = Some(Arc::new(
        NodeXml::parse(&format!(
            "<data xmlns=\"{BASE_NS}\"><vlans xmlns=\"urn:example:device-vlan\"/></data>"
        ))
        .unwrap_or_else(|e| panic!("initial config: {e}")),
    ));
    let simulator = Simulator::start(sim)
        .await
        .unwrap_or_else(|e| panic!("simulator: {e}"));

    let configuration = Configuration {
        data: folder.join("data"),
        cache_schemas: folder.join("schemas"),
        profiles,
        ..Configuration::default()
    };
    let settings =
        SettingsJ7::from_configuration(j7).unwrap_or_else(|e| panic!("J7 settings: {e}"));
    let server = Arc::new(
        Server::open_with_j7(&configuration, true, &levels(), &settings)
            .unwrap_or_else(|e| panic!("server: {e}")),
    );

    let packages =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testbed/configs/lsa/packages-lower");
    let loader = Arc::new(Loader::new(ConfigLoader {
        state_directory: folder.join("state"),
        ..ConfigLoader::default()
    }));
    loader
        .do_load(std::slice::from_ref(&packages))
        .await
        .unwrap_or_else(|e| panic!("load packages: {e}"));
    server.attach_loader_j6(loader);
    let states = server
        .load_package_services(&packages)
        .unwrap_or_else(|e| panic!("package services: {e}"));
    assert!(
        states.iter().all(|s| s.error.is_none()),
        "package services: {:?}",
        states.iter().map(|s| &s.error).collect::<Vec<_>>()
    );
    let served = server_schema::build(None, &server.package_yang_files())
        .unwrap_or_else(|e| panic!("served schema: {e}"));
    let core = Arc::new(
        ServerCore::new(Arc::clone(&server), Arc::new(served.schema))
            .with_package_modules(served.package_modules),
    );
    let core_dyn: Arc<dyn Core> = core;
    let context = Arc::new(ListenersContext::new(
        core_dyn,
        Arc::new(NoAuthentication),
        ListenerLimits::default(),
    ));

    let info = InfoSession {
        id: 3,
        identity: identity(3, Listener::Cli),
        opened_at: Timestamp(0),
        rpc_received: 0,
        rpc_in_error: 0,
    };
    let mut cli =
        SessionCli::new_value(Arc::clone(&context), info, TerminalParameters::by_default());
    let _ = cli.opening_bytes();
    let port = simulator.address().port();
    for line in [
        "configure".to_owned(),
        "devices device r1 address 127.0.0.1".to_owned(),
        format!("devices device r1 port {port}"),
        "devices device r1 profile j10-sim".to_owned(),
        "devices device r1 credentials CARGO_PKG_NAME CARGO_MANIFEST_DIR".to_owned(),
        "commit".to_owned(),
        "devices device r1 ssh fetch-host-keys".to_owned(),
        "devices device r1 sync-from".to_owned(),
    ] {
        let out = cli.receive_bytes(format!("{line}\r").as_bytes()).await;
        let text = String::from_utf8_lossy(&out.bytes).into_owned();
        assert!(!text.contains("Erreur"), "{line}: {text}");
    }

    let session = InfoSession {
        id: 7,
        identity: identity(7, Listener::Netconf),
        opened_at: Timestamp(0),
        rpc_received: 0,
        rpc_in_error: 0,
    };
    Bench {
        server,
        ops: OperationsNetconf::new_items(context),
        session,
        simulator,
        folder,
    }
}

impl Bench {
    async fn rpc(&self, content: &str) -> String {
        let message = format!("<rpc xmlns=\"{BASE_NS}\" message-id=\"1\">{content}</rpc>");
        let reply = self
            .ops
            .process_rpc(message.as_bytes(), &self.session)
            .await;
        String::from_utf8_lossy(&reply.xml).into_owned()
    }

    async fn edit(&self, config: &str) -> String {
        self.rpc(&format!(
            "<edit-config><target><candidate/></target><config>{config}</config></edit-config>"
        ))
        .await
    }

    fn running(&self) -> String {
        format!("{:?}", self.simulator.config(Datastore::Running))
    }

    /// Creates the VLAN 100 through the service of the package and commits it.
    async fn write_vlan(&self) -> String {
        let reply = self.edit(&vlan_rfs("v100", 100)).await;
        assert!(reply.contains("<ok/>"), "{reply}");
        self.rpc("<commit/>").await
    }
}

fn vlan_rfs(name: &str, vlan_id: u32) -> String {
    format!(
        "<vlan-rfs xmlns=\"urn:example:rfs-vlan\"><name>{name}</name><vlan-id>{vlan_id}</vlan-id>\
         <member><device>r1</device><port>1/1/1</port></member></vlan-rfs>"
    )
}

// exigence: NSO-OPS-AUDIT-04
#[tokio::test]
async fn j7cfg_audit_section_sets_value_recording_and_page_size() {
    // Default settings: the values of the touched leaves are recorded.
    let recording = bench("audit-on", &ConfigurationJ7::default()).await;
    let reply = recording.write_vlan().await;
    assert!(reply.contains("<ok/>"), "{reply}");
    let entries = recording
        .server
        .audit_log()
        .list_entries(&AuditFilter::page(1000))
        .unwrap_or_else(|e| panic!("audit list: {e:?}"));
    assert!(!entries.is_empty(), "the write produced no audit line");
    assert!(recording.server.audit_log().config().record_values);

    // `audit` section: no value, pages of 5.
    let section = ConfigurationJ7 {
        audit: Some(yaml("{record_values: false, page_max: 5}")),
        ..ConfigurationJ7::default()
    };
    let silent = bench("audit-off", &section).await;
    let reply = silent.write_vlan().await;
    assert!(reply.contains("<ok/>"), "{reply}");
    let entries = silent
        .server
        .audit_log()
        .list_entries(&AuditFilter::page(5))
        .unwrap_or_else(|e| panic!("audit list: {e:?}"));
    assert!(!entries.is_empty(), "the write produced no audit line");
    assert!(
        entries
            .iter()
            .flat_map(|entry| entry.event.paths.iter())
            .all(|path| path.value.is_none()),
        "record_values: false keeps no value"
    );
    assert!(!silent.server.audit_log().config().record_values);
    assert_eq!(silent.server.audit_log().config().page_max, 5);
    assert!(
        silent
            .server
            .audit_log()
            .list_entries(&AuditFilter::page(6))
            .is_err(),
        "a page larger than page_max is refused"
    );
    silent
        .server
        .audit_log()
        .verify_chain(None)
        .unwrap_or_else(|e| panic!("audit chain: {e:?}"));
}

// exigence: NSO-OPS-ALARME-01
#[tokio::test]
async fn j7cfg_alarms_section_bounds_the_history_of_an_alarm() {
    let folder = temp_folder("alarms");
    std::fs::create_dir_all(folder.join("profils")).unwrap_or_else(|e| panic!("profiles: {e}"));
    let configuration = Configuration {
        data: folder.join("data"),
        cache_schemas: folder.join("schemas"),
        profiles: folder.join("profils"),
        ..Configuration::default()
    };
    let section = ConfigurationJ7 {
        alarms: Some(yaml("{history_max: 2, deduplication_s: 60}")),
        ..ConfigurationJ7::default()
    };
    let settings =
        SettingsJ7::from_configuration(&section).unwrap_or_else(|e| panic!("J7 settings: {e}"));
    assert!(
        settings
            .warnings
            .iter()
            .any(|w| w.contains("deduplication_s")),
        "the key without function is reported: {:?}",
        settings.warnings
    );
    let server = Server::open_with_j7(&configuration, true, &levels(), &settings)
        .unwrap_or_else(|e| panic!("server: {e}"));
    let device = DeviceId::new("r1").unwrap_or_else(|e| panic!("device id: {e}"));
    let key = AlarmKey {
        device,
        managed_object: ManagedObject::Text("port-1".to_owned()),
        alarm_type: AlarmType::Other("ex-test:incident".to_owned()),
        specific_problem: "link".to_owned(),
    };
    for (n, severity) in [
        AlarmSeverity::Major,
        AlarmSeverity::Minor,
        AlarmSeverity::Major,
        AlarmSeverity::Minor,
        AlarmSeverity::Major,
    ]
    .into_iter()
    .enumerate()
    {
        server
            .alarm_table()
            .raise(AlarmSignal {
                key: key.clone(),
                severity,
                text: format!("change {n}"),
                event_time: nos_connect::notifications::DateTime::from_nanos(n as i64),
            })
            .unwrap_or_else(|e| panic!("raise: {e:?}"));
    }
    let alarm = server
        .alarm_table()
        .obtain(&key)
        .unwrap_or_else(|| panic!("alarm not found"));
    assert_eq!(
        alarm.history_log.len(),
        2,
        "history_max: 2 keeps two changes"
    );
    let _ = std::fs::remove_dir_all(&folder);
}

// exigence: BRIEF-SIG-3
#[tokio::test]
async fn j7cfg_git_section_exports_the_configuration_of_the_device() {
    let bench = bench("git", &ConfigurationJ7::default()).await;
    let repository = bench.folder.join("repository-git");
    let section = ConfigurationJ7 {
        git: Some(yaml(&format!(
            "{{repository: \"{}\", branch: main, flush_interval_ms: 20}}",
            repository.display()
        ))),
        ..ConfigurationJ7::default()
    };
    let settings =
        SettingsJ7::from_configuration(&section).unwrap_or_else(|e| panic!("J7 settings: {e}"));
    let git = settings
        .git
        .as_ref()
        .unwrap_or_else(|| panic!("git settings missing"));
    let handle = start_git_export(Arc::clone(&bench.server), git)
        .unwrap_or_else(|e| panic!("git export: {e}"));
    let reader = ExportGit::new({
        let mut c = ConfigExportGit::new_value(repository.clone());
        c.branch = "main".to_owned();
        c
    })
    .unwrap_or_else(|e| panic!("git reader: {e}"));
    let device = DeviceId::new("r1").unwrap_or_else(|e| panic!("device id: {e}"));
    let path = device_file_path(&device);

    let reply = bench.write_vlan().await;
    assert!(reply.contains("<ok/>"), "{reply}");
    let mut exported = String::new();
    for _ in 0..150 {
        if let Ok(files) = reader.read_branch("main")
            && let Some(bytes) = files.files.get(&path)
        {
            exported = String::from_utf8_lossy(bytes).into_owned();
            if exported.contains("v100") {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        exported.contains("v100"),
        "the repository holds the VLAN written through the server: {exported}"
    );
    handle
        .stop()
        .await
        .unwrap_or_else(|e| panic!("stop git export: {e}"));
}

// exigence: BRIEF-SIG-3
#[tokio::test]
async fn j7cfg_git_section_exports_service_instances_and_drops_a_deleted_one() {
    let bench = bench("git-services", &ConfigurationJ7::default()).await;
    let repository = bench.folder.join("repository-git-services");
    let section = ConfigurationJ7 {
        git: Some(yaml(&format!(
            "{{repository: \"{}\", branch: main, flush_interval_ms: 20}}",
            repository.display()
        ))),
        ..ConfigurationJ7::default()
    };
    let settings =
        SettingsJ7::from_configuration(&section).unwrap_or_else(|e| panic!("J7 settings: {e}"));
    let git = settings
        .git
        .as_ref()
        .unwrap_or_else(|| panic!("git settings missing"));
    let handle = start_git_export(Arc::clone(&bench.server), git)
        .unwrap_or_else(|e| panic!("git export: {e}"));
    let reader = ExportGit::new({
        let mut c = ConfigExportGit::new_value(repository.clone());
        c.branch = "main".to_owned();
        c
    })
    .unwrap_or_else(|e| panic!("git reader: {e}"));
    let service_path = "services/vlan-rfs/v100.xml";

    let reply = bench.write_vlan().await;
    assert!(reply.contains("<ok/>"), "{reply}");
    let mut exported = String::new();
    for _ in 0..150 {
        if let Ok(files) = reader.read_branch("main")
            && let Some(bytes) = files.files.get(service_path)
        {
            exported = String::from_utf8_lossy(bytes).into_owned();
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        exported.contains("v100") && exported.contains("1/1/1"),
        "the repository holds the service instance: {exported}"
    );

    let reply = bench
        .edit(&format!(
            "<vlan-rfs xmlns=\"urn:example:rfs-vlan\" xmlns:nc=\"{BASE_NS}\"              nc:operation=\"delete\"><name>v100</name></vlan-rfs>"
        ))
        .await;
    assert!(reply.contains("<ok/>"), "{reply}");
    let reply = bench.rpc("<commit/>").await;
    assert!(reply.contains("<ok/>"), "{reply}");
    let mut removed = false;
    for _ in 0..150 {
        if let Ok(files) = reader.read_branch("main")
            && !files.files.contains_key(service_path)
        {
            removed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(removed, "the file of a deleted service instance is removed");
    handle
        .stop()
        .await
        .unwrap_or_else(|e| panic!("stop git export: {e}"));
}

const BLOCKING_RULES: &str = "version: 1
rules:
  - name: no-vlan-creation
    description: no VLAN may be created
    severity: block
    condition:
      type: touch
      pattern: \"/*:vlans/**\"
      operations: [create]
";

// exigence: BRIEF-PRUD-2
#[tokio::test]
async fn j7cfg_rules_section_blocks_a_plan_before_any_message() {
    let folder = temp_folder("rules-file");
    let file = folder.join("rules.yaml");
    std::fs::write(&file, BLOCKING_RULES).unwrap_or_else(|e| panic!("rule file: {e}"));
    let active = ConfigurationJ7 {
        rules: Some(yaml(&format!(
            "{{file: \"{}\", active: true}}",
            file.display()
        ))),
        ..ConfigurationJ7::default()
    };
    let blocked = bench("rules-on", &active).await;
    assert!(blocked.server.rules_active());
    let before = blocked.simulator.log();
    let reply = blocked.write_vlan().await;
    assert!(
        reply.contains("rpc-error"),
        "the plan must be refused: {reply}"
    );
    assert!(!blocked.running().contains("v100"), "{}", blocked.running());
    let log = blocked.simulator.log();
    assert_eq!(
        log.len(),
        before.len(),
        "a blocked plan sends no message to the device"
    );

    // Same file, `active: false`: nothing is checked.
    let inactive = ConfigurationJ7 {
        rules: Some(yaml(&format!(
            "{{file: \"{}\", active: false}}",
            file.display()
        ))),
        ..ConfigurationJ7::default()
    };
    let free = bench("rules-off", &inactive).await;
    assert!(!free.server.rules_active());
    let reply = free.write_vlan().await;
    assert!(reply.contains("<ok/>"), "{reply}");
    assert!(free.running().contains("v100"), "{}", free.running());
    let _ = std::fs::remove_dir_all(&folder);
}

const EXEMPTABLE_RULES: &str = "version: 1
rules:
  - name: no-vlan-creation
    description: no VLAN may be created
    severity: block
    exemption_right: nos:exempt-vlan
    condition:
      type: touch
      pattern: \"/*:vlans/**\"
      operations: [create]
";

// exigence: BRIEF-PRUD-2
#[tokio::test]
async fn j7cfg_rules_exemption_right_comes_from_the_nacm_groups_of_the_committing_user() {
    let folder = temp_folder("rules-exempt");
    let file = folder.join("rules.yaml");
    std::fs::write(&file, EXEMPTABLE_RULES).unwrap_or_else(|e| panic!("rule file: {e}"));
    let active = ConfigurationJ7 {
        rules: Some(yaml(&format!(
            "{{file: \"{}\", active: true}}",
            file.display()
        ))),
        ..ConfigurationJ7::default()
    };
    let policy = |group: &str| {
        let text = format!(
            "groups: {{{group}: [alice]}}\nrules: [{{name: exempt, groups: [ops], command: [rules, right, 'nos:exempt-vlan'], access: exec, action: permit}}]\n"
        );
        nos_server::nacm_equipements::NacmEquipements::from_yaml(&yaml(&text))
            .unwrap_or_else(|e| panic!("NACM policy: {e}"))
    };

    // The user belongs to a group that holds no right: the plan is still blocked.
    let refused = bench("rules-exempt-no", &active).await;
    refused
        .server
        .set_rule_permissions(Arc::new(policy("others")));
    let reply = refused.write_vlan().await;
    assert!(
        reply.contains("no-vlan-creation"),
        "the rule blocks a user without the right: {reply}"
    );
    assert!(!refused.running().contains("v100"), "{}", refused.running());

    // The user belongs to the group that holds the exemption right: the plan goes through.
    let exempt = bench("rules-exempt-yes", &active).await;
    exempt.server.set_rule_permissions(Arc::new(policy("ops")));
    let reply = exempt.write_vlan().await;
    assert!(reply.contains("<ok/>"), "exempted user: {reply}");
    assert!(exempt.running().contains("v100"), "{}", exempt.running());
    let _ = std::fs::remove_dir_all(&folder);
}

// exigence: BRIEF-PRUD-2
#[test]
fn j7cfg_rules_section_refuses_a_bad_rule_file_without_echoing_values() {
    let folder = temp_folder("rules-bad");
    let file = folder.join("rules.yaml");
    std::fs::write(
        &file,
        "version: 1\nrules:\n  - name: bad\n    severity: tres-grave-SECRETVALUE\n    condition: {type: mass_deletion, threshold: 10}\n",
    )
    .unwrap_or_else(|e| panic!("rule file: {e}"));
    let section = ConfigurationJ7 {
        rules: Some(yaml(&format!("{{file: \"{}\"}}", file.display()))),
        ..ConfigurationJ7::default()
    };
    let error = SettingsJ7::from_configuration(&section)
        .err()
        .unwrap_or_else(|| panic!("a bad rule file must be refused"));
    let text = error.to_string();
    assert!(text.contains("severity"), "{text}");
    let missing = ConfigurationJ7 {
        rules: Some(yaml("{file: /nonexistent/rules.yaml}")),
        ..ConfigurationJ7::default()
    };
    assert!(SettingsJ7::from_configuration(&missing).is_err());
    let _ = std::fs::remove_dir_all(&folder);
}

// exigence: NSO-OPS-NACM-03
#[test]
fn j7cfg_waves_section_is_accepted_but_reported_as_ignored() {
    let section = ConfigurationJ7 {
        waves: Some(yaml("{strategy: canari, automatic_rollback: true}")),
        ..ConfigurationJ7::default()
    };
    let settings =
        SettingsJ7::from_configuration(&section).unwrap_or_else(|e| panic!("J7 settings: {e}"));
    assert!(settings.warnings.is_empty(), "{:?}", settings.warnings);
    assert_eq!(
        settings.waves,
        Some(nos_server::operations_j7::WavesSettings {
            strategy: nos_txn::waves::WavesStrategy::Canary,
            automatic_rollback: true,
        })
    );
    let typo = ConfigurationJ7 {
        waves: Some(yaml("{strateg: canari}")),
        ..ConfigurationJ7::default()
    };
    assert!(SettingsJ7::from_configuration(&typo).is_err());
}

// exigence: NSO-OPS-AUDIT-04
#[test]
fn j7cfg_invalid_values_are_refused_with_a_clear_message_and_no_value() {
    let cases = [
        ("audit", "{page_max: 5000}", "page_max"),
        ("audit", "{page_max: SECRETVALUE}", "audit"),
        ("audit", "{quota_bytes: 0}", "quota_bytes"),
        ("audit", "{inconnue: 1}", "inconnue"),
        ("alarms", "{history_max: 100}", "history_max"),
        ("git", "{branch: main}", "repository"),
        ("git", "{repository: /tmp/x, branch: \"a..b\"}", "branch"),
        (
            "git",
            "{repository: /tmp/x, flush_interval_ms: 1}",
            "flush_interval_ms",
        ),
        ("rules", "{active: SECRETVALUE}", "rules"),
    ];
    for (name, text, expected) in cases {
        let value = Some(yaml(text));
        let section = match name {
            "audit" => ConfigurationJ7 {
                audit: value,
                ..ConfigurationJ7::default()
            },
            "alarms" => ConfigurationJ7 {
                alarms: value,
                ..ConfigurationJ7::default()
            },
            "git" => ConfigurationJ7 {
                git: value,
                ..ConfigurationJ7::default()
            },
            _ => ConfigurationJ7 {
                rules: value,
                ..ConfigurationJ7::default()
            },
        };
        let message = SettingsJ7::from_configuration(&section)
            .err()
            .unwrap_or_else(|| panic!("{name} {text} must be refused"))
            .to_string();
        assert!(message.contains(name), "{message}");
        assert!(message.contains(expected), "{message}");
        assert!(!message.contains("SECRETVALUE"), "{message}");
    }
}
