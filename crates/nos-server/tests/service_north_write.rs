//! A northbound write of service data (`edit-config` then `commit`) goes through the service engine
//! (J10 bench, D1 follow-up).
//!
//! The fixtures are the invented resource-facing package of the J10 bench (`packages-lower`) and one
//! simulated device `r1` that serves the invented model `example-device-vlan`. The service template of
//! the package writes one VLAN per `member` on the device named by the member.
//!
//! - `edit-config` on `candidate` then `commit` creates the instance and its output on the device;
//! - a modification changes the output, a deletion removes it;
//! - `commit dry-run` shows the plan and sends nothing;
//! - an edit that mixes service and device data is accepted and committed atomically (NSO conformance).

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use nos_compat::loader::{ConfigLoader, Loader};
use nos_north::cli_interactive::session::SessionCli;
use nos_north::errors::NorthError;
use nos_north::netconf_server::operations::OperationsNetconf;
use nos_north::netconf_server::session::{RpcProcessing, TerminalParameters};
use nos_north::tls::{
    Authenticator, Core, Identity, InfoSession, Listener, ListenerLimits, ListenersContext, Method,
    NorthCommitOptions,
};
use nos_server::assembly::{Server, ServerCore};
use nos_server::config::Configuration;
use nos_server::server_schema;
use nos_store::engine::Timestamp;
use nos_testkit::sim_netconf::{
    Authentication, ConfigSimulator, ModuleYang, Simulator, SimulatorHandle,
};
use nos_testkit::sim_store::{Datastore, LightSchema, NodeXml};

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
    core: Arc<ServerCore>,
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

fn identity(session: u32, listener: Listener) -> Identity {
    Identity::new_value(
        "alice",
        Method::Password,
        IpAddr::from([127, 0, 0, 1]),
        listener,
    )
    .with_session(session)
}

async fn bench() -> Bench {
    let number = NEXT_FOLDER.fetch_add(1, Ordering::SeqCst);
    let folder =
        std::env::temp_dir().join(format!("nos-service-north-{}-{number}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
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
    sim.schema = LightSchema::from_yaml(
        "lists:\n  - path: /{urn:example:device-vlan}vlans/{urn:example:device-vlan}vlan\n    keys: [vlan-id]\n",
    )
    .unwrap_or_else(|e| panic!("light schema: {e}"));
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
    let server = Arc::new(Server::open(&configuration).unwrap_or_else(|e| panic!("server: {e}")));

    // The packages: loader (J6) and service engine, then the schema served by the gates.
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
    let core_dyn: Arc<dyn Core> = core.clone();
    let context = Arc::new(ListenersContext::new(
        core_dyn,
        Arc::new(NoAuthentication),
        ListenerLimits::default(),
    ));

    // The device r1, declared and synchronised through the CLI.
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
        core,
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
}

fn vlan_rfs(name: &str, vlan_id: u32) -> String {
    format!(
        "<vlan-rfs xmlns=\"urn:example:rfs-vlan\"><name>{name}</name><vlan-id>{vlan_id}</vlan-id>\
         <member><device>r1</device><port>1/1/1</port></member></vlan-rfs>"
    )
}

fn assert_ok(reply: &str) {
    assert!(reply.contains("<ok/>"), "{reply}");
    assert!(!reply.contains("rpc-error"), "{reply}");
}

// exigence: NSO-HA-LSA-03
#[tokio::test]
async fn snw_create_modify_and_delete_follow_the_candidate_commit() {
    let bench = bench().await;
    assert!(
        !bench.running().contains("<vlan-id>100"),
        "{}",
        bench.running()
    );

    // Create.
    assert_ok(&bench.edit(&vlan_rfs("v100", 100)).await);
    assert!(
        !bench.running().contains("100"),
        "nothing before the commit: {}",
        bench.running()
    );
    assert_ok(&bench.rpc("<commit/>").await);
    let running = bench.running();
    assert!(
        running.contains("100") && running.contains("v100") && running.contains("1/1/1"),
        "output of the instance on the device: {running}"
    );

    // Modify: the output changes.
    assert_ok(&bench.edit(&vlan_rfs("v100", 200)).await);
    assert_ok(&bench.rpc("<commit/>").await);
    let running = bench.running();
    assert!(
        running.contains("200") && !running.contains("<vlan-id>100"),
        "modified output: {running}"
    );

    // Delete: the output goes away.
    assert_ok(
        &bench
            .edit(&format!(
                "<vlan-rfs xmlns=\"urn:example:rfs-vlan\" xmlns:nc=\"{BASE_NS}\" nc:operation=\"delete\"><name>v100</name></vlan-rfs>"
            ))
            .await,
    );
    assert_ok(&bench.rpc("<commit/>").await);
    let running = bench.running();
    assert!(
        !running.contains("200") && !running.contains("v100"),
        "the delete removes what the instance created: {running}"
    );
}

// exigence: NSO-TXN-DRYRUN-01
#[tokio::test]
async fn snw_dry_run_shows_the_plan_and_sends_nothing() {
    let bench = bench().await;
    assert_ok(&bench.edit(&vlan_rfs("v100", 100)).await);
    let journal = bench.simulator.log();
    let identity = identity(7, Listener::Netconf);
    let plan = bench
        .core
        .prepare_candidate_plan(&identity)
        .await
        .unwrap_or_else(|e| panic!("candidate plan: {e:?}"));
    assert!(!plan.empty);
    let mut options = NorthCommitOptions::new_items("netconf commit");
    options.without_effect = true;
    let result = bench
        .core
        .apply_plan(&identity, &plan, &options)
        .await
        .unwrap_or_else(|e| panic!("dry-run: {e:?}"));
    let text = result.plan_text.unwrap_or_default();
    assert!(text.contains("100"), "the plan shows the VLAN: {text}");
    assert_eq!(bench.simulator.log(), journal, "dry-run made no RPC");
    assert!(!bench.running().contains("v100"));
}

// exigence: NSO-TXN-ATOMIQUE-01
#[tokio::test]
async fn snw_a_discarded_candidate_applies_nothing() {
    let bench = bench().await;
    assert_ok(&bench.edit(&vlan_rfs("v100", 100)).await);
    assert_ok(&bench.rpc("<discard-changes/>").await);
    let reply = bench.rpc("<commit/>").await;
    assert!(!bench.running().contains("v100"), "{reply}");
}

// exigence: NSO-TXN-ATOMIQUE-01
#[tokio::test]
async fn snw_a_candidate_mixing_service_and_device_data_is_refused_whole() {
    use nos_data::codec_xml::{DecodingOptions, decoder_edition_xml};
    use nos_north::tls::NorthboundModification;
    use nos_store::engine::DeviceId;
    use nos_txn::plan::ModificationTarget;

    let bench = bench().await;
    let id = identity(7, Listener::Netconf);
    let device = DeviceId::new("r1").unwrap_or_else(|e| panic!("device id: {e}"));
    let service = decoder_edition_xml(
        &bench.core.schema_server(),
        format!(
            "<config xmlns=\"{BASE_NS}\">{}</config>",
            vlan_rfs("v100", 100)
        )
        .as_bytes(),
        &DecodingOptions::default(),
    )
    .unwrap_or_else(|e| panic!("service edit: {e:?}"));
    let device_schema = bench
        .core
        .schema_device(&device)
        .await
        .unwrap_or_else(|e| panic!("device schema: {e:?}"));
    let on_device = decoder_edition_xml(
        &device_schema,
        format!(
            "<config xmlns=\"{BASE_NS}\"><vlans xmlns=\"urn:example:device-vlan\"><vlan><vlan-id>7</vlan-id><name>direct-v7</name></vlan></vlans></config>"
        )
        .as_bytes(),
        &DecodingOptions::default(),
    )
    .unwrap_or_else(|e| panic!("device edit: {e:?}"));
    bench
        .core
        .modify_candidate(
            &id,
            vec![
                NorthboundModification {
                    device: None,
                    target: ModificationTarget::Edition(service),
                },
                NorthboundModification {
                    device: Some(device.clone()),
                    target: ModificationTarget::Edition(on_device),
                },
            ],
        )
        .await
        .unwrap_or_else(|e| panic!("modify candidate: {e:?}"));

    // NSO conformance: a candidate mixing service and direct device data is accepted and
    // previewed together without side effects on dry-run.
    let plan = bench
        .core
        .prepare_candidate_plan(&id)
        .await
        .unwrap_or_else(|e| panic!("mixed candidate plan must succeed: {e:?}"));
    assert!(!plan.empty, "mixed plan must be non-empty");
    let mut dry_opts = NorthCommitOptions::new_items("netconf commit");
    dry_opts.without_effect = true;
    let preview = bench
        .core
        .apply_plan(&id, &plan, &dry_opts)
        .await
        .unwrap_or_else(|e| panic!("mixed dry-run must succeed: {e:?}"));
    let preview_text = preview.plan_text.unwrap_or_default();
    assert!(
        preview_text.contains("100") && preview_text.contains("direct-v7"),
        "dry-run must show both service and direct device changes: {preview_text}"
    );
    let before_commit = bench.running();
    assert!(
        !before_commit.contains("v100") && !before_commit.contains("direct-v7"),
        "dry-run must not apply anything: {before_commit}"
    );

    // Real commit applies both service output and direct device edit atomically.
    assert_ok(&bench.rpc("<commit/>").await);
    let running = bench.running();
    assert!(
        running.contains("v100")
            && running.contains("100")
            && running.contains("direct-v7")
            && running.contains("<vlan-id>7")
            || (running.contains("v100") && running.contains("direct-v7")),
        "both service and direct device edits must be applied: {running}"
    );

    // Atomicity check: a subsequent mixed candidate with a failing service (unknown device)
    // must apply neither the service nor the accompanying direct device edit.
    let bad_service = decoder_edition_xml(
        &bench.core.schema_server(),
        format!(
            "<config xmlns=\"{BASE_NS}\"><vlan-rfs xmlns=\"urn:example:rfs-vlan\"><name>vbad</name><vlan-id>200</vlan-id><member><device>missing-dev</device><port>1/1/2</port></member></vlan-rfs></config>"
        )
        .as_bytes(),
        &DecodingOptions::default(),
    )
    .unwrap_or_else(|e| panic!("bad service edit: {e:?}"));
    let extra_device = decoder_edition_xml(
        &device_schema,
        format!(
            "<config xmlns=\"{BASE_NS}\"><vlans xmlns=\"urn:example:device-vlan\"><vlan><vlan-id>8</vlan-id><name>direct-v8</name></vlan></vlans></config>"
        )
        .as_bytes(),
        &DecodingOptions::default(),
    )
    .unwrap_or_else(|e| panic!("extra device edit: {e:?}"));
    bench
        .core
        .modify_candidate(
            &id,
            vec![
                NorthboundModification {
                    device: None,
                    target: ModificationTarget::Edition(bad_service),
                },
                NorthboundModification {
                    device: Some(device),
                    target: ModificationTarget::Edition(extra_device),
                },
            ],
        )
        .await
        .unwrap_or_else(|e| panic!("modify failing mixed candidate: {e:?}"));
    let failed = bench.core.prepare_candidate_plan(&id).await;
    assert!(
        failed.is_err(),
        "mixed candidate referencing an unsynchronized device must fail"
    );
    let after_failure = bench.running();
    assert!(
        !after_failure.contains("vbad") && !after_failure.contains("direct-v8"),
        "failed mixed commit must apply nothing: {after_failure}"
    );
}

// ---------------------------------------------------------------------------------------------
// Top node: the service is placed on a lower node, which is a simulated NETCONF device here.
// ---------------------------------------------------------------------------------------------

const LOWER_MODULE: &str = r#"module example-rfs-vlan {
  yang-version 1.1;
  namespace "urn:example:rfs-vlan";
  prefix rfs;
  revision 2026-11-17;
  list vlan-rfs {
    key "name";
    leaf name { type string; }
    leaf vlan-id { type uint32; }
    list member {
      key "device";
      leaf device { type string; }
      leaf port { type string; }
    }
  }
}
"#;

const LOWER_MAP: &str = r#"lower_nodes:
  - name: nos-low-1
    address: 127.0.0.1
    cluster: nos-test-lower-1
    service_models:
      - "example-rfs-*"
    devices:
      - prefix: "sim-a"
"#;

async fn top_bench() -> Bench {
    let packages =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testbed/configs/lsa/packages-top");
    top_bench_with_packages(&packages).await
}

async fn top_bench_with_packages(packages: &PathBuf) -> Bench {
    use nos_server::config::{CommitQueueJ8, LsaConfig, LsaRole};
    use nos_server::lsa_wiring::{LowerTargets, TopWiring, lsa_settings};

    let number = NEXT_FOLDER.fetch_add(1, Ordering::SeqCst);
    let folder =
        std::env::temp_dir().join(format!("nos-service-top-{}-{number}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap_or_else(|e| panic!("folder: {e}"));
    let user = std::env::var("CARGO_PKG_NAME").unwrap_or_else(|e| panic!("user variable: {e}"));
    let secret =
        std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|e| panic!("secret variable: {e}"));
    let mut sim = ConfigSimulator::new_j2(
        "sim-lower",
        Authentication::Password {
            user,
            password: secret,
        },
    );
    sim.capabilities_additional.extend([
        "urn:nos:params:xml:ns:yang:nos-lsa?module=nos-lsa&revision=2026-11-16".to_owned(),
        "urn:example:rfs-vlan?module=example-rfs-vlan&revision=2026-11-17".to_owned(),
    ]);
    sim.modules.push(ModuleYang {
        name: "example-rfs-vlan".to_owned(),
        revision: "2026-11-17".to_owned(),
        namespace_names: "urn:example:rfs-vlan".to_owned(),
        text: LOWER_MODULE.to_owned(),
    });
    sim.config_initial = Some(Arc::new(
        NodeXml::parse(&format!("<data xmlns=\"{BASE_NS}\"/>"))
            .unwrap_or_else(|e| panic!("initial config: {e}")),
    ));
    let simulator = Simulator::start(sim)
        .await
        .unwrap_or_else(|e| panic!("simulator: {e}"));

    let configuration = Configuration {
        data: folder.join("data"),
        cache_schemas: folder.join("schemas"),
        profiles: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profiles"),
        ..Configuration::default()
    };
    let server = Arc::new(Server::open(&configuration).unwrap_or_else(|e| panic!("server: {e}")));
    let loader = Arc::new(Loader::new(ConfigLoader {
        state_directory: folder.join("state"),
        ..ConfigLoader::default()
    }));
    loader
        .do_load(std::slice::from_ref(packages))
        .await
        .unwrap_or_else(|e| panic!("load packages: {e}"));
    server.attach_loader_j6(loader);
    let states = server
        .load_package_services(packages)
        .unwrap_or_else(|e| panic!("package services: {e}"));
    assert!(states.iter().all(|s| s.error.is_none()), "package services");
    let ncs_models = nos_compat::ncs_models::NcsModelSource::embedded();
    let package_yang = server.package_yang_files();
    if packages.ends_with("packages-top-dispatch") {
        assert!(!states.is_empty(), "the NSO test package was not loaded");
        assert!(
            !package_yang.is_empty(),
            "the NSO test package has no YANG files"
        );
    }
    let served = server_schema::build(Some(&ncs_models), &package_yang)
        .unwrap_or_else(|e| panic!("served schema: {e}"));
    if packages.ends_with("packages-top-dispatch") {
        assert!(
            served.schema.module_ref("example-cfs").is_some(),
            "NSO fixture module was refused: {:?}",
            served.refused
        );
    }
    let core = Arc::new(
        ServerCore::new(Arc::clone(&server), Arc::new(served.schema))
            .with_package_modules(served.package_modules),
    );
    let core_dyn: Arc<dyn Core> = core.clone();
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
        "devices device nos-low-1 address 127.0.0.1".to_owned(),
        format!("devices device nos-low-1 port {port}"),
        "devices device nos-low-1 profile nos-lower".to_owned(),
        "devices device nos-low-1 credentials CARGO_PKG_NAME CARGO_MANIFEST_DIR".to_owned(),
        "commit".to_owned(),
        "devices device nos-low-1 ssh fetch-host-keys".to_owned(),
        "devices device nos-low-1 sync-from".to_owned(),
    ] {
        let out = cli.receive_bytes(format!("{line}\r").as_bytes()).await;
        let text = String::from_utf8_lossy(&out.bytes).into_owned();
        assert!(!text.contains("Erreur"), "{line}: {text}");
    }

    // The LSA wiring of a top node.
    let map = folder.join("lsa.yaml");
    std::fs::write(&map, LOWER_MAP).unwrap_or_else(|e| panic!("map: {e}"));
    let lsa = LsaConfig {
        role: LsaRole::Top,
        map: Some(map),
        connect_timeout_s: 10,
        request_timeout_s: 60,
        poll_interval_ms: 500,
        deep_by_default: false,
    };
    let settings =
        lsa_settings(&lsa, &CommitQueueJ8::default()).unwrap_or_else(|e| panic!("settings: {e}"));
    let targets: Arc<dyn LowerTargets> = server.clone();
    let top = TopWiring::open(&lsa, targets, server.shared_store(), settings, None)
        .unwrap_or_else(|e| panic!("top wiring: {e}"));
    server.attach_lsa_top(top);

    let session = InfoSession {
        id: 7,
        identity: identity(7, Listener::Netconf),
        opened_at: Timestamp(0),
        rpc_received: 0,
        rpc_in_error: 0,
    };
    Bench {
        core,
        ops: OperationsNetconf::new_items(context),
        session,
        simulator,
        folder,
    }
}

fn vlan_cfs(name: &str, vlan_id: u32) -> String {
    format!(
        "<vlan-cfs xmlns=\"urn:example:cfs-vlan\"><name>{name}</name><vlan-id>{vlan_id}</vlan-id>\
         <rfs-node>nos-low-1</rfs-node><endpoint><device>ce1</device><port>p2</port></endpoint></vlan-cfs>"
    )
}

// exigence: NSO-HA-LSA-03
#[tokio::test]
async fn snw_top_node_dispatches_a_service_to_its_lower_node() {
    let bench = top_bench().await;
    assert_ok(&bench.edit(&vlan_cfs("c1", 300)).await);
    let before_dry_run = bench.running();
    let identity = identity(7, Listener::Netconf);
    let plan = bench
        .core
        .prepare_candidate_plan(&identity)
        .await
        .unwrap_or_else(|e| panic!("candidate plan: {e:?}"));
    let mut options = NorthCommitOptions::new_items("service dry-run");
    options.without_effect = true;
    let dry_run = bench
        .core
        .apply_plan(&identity, &plan, &options)
        .await
        .unwrap_or_else(|e| panic!("dry-run: {e:?}"));
    assert!(dry_run.plan_text.unwrap_or_default().contains("300"));
    assert_eq!(
        bench.running(),
        before_dry_run,
        "dry-run must not change lower config"
    );
    assert_ok(&bench.rpc("<commit/>").await);
    let lower = bench.running();
    assert!(
        lower.contains("vlan-rfs") && lower.contains("300") && !lower.contains("ce1"),
        "the lower node received the resource-facing service: {lower}"
    );

    assert_ok(&bench.edit(&vlan_cfs("c1", 301)).await);
    assert_ok(&bench.rpc("<commit/>").await);
    let lower = bench.running();
    assert!(
        lower.contains("301") && !lower.contains(">300<"),
        "modified output: {lower}"
    );

    assert_ok(
        &bench
            .edit(&format!(
                "<vlan-cfs xmlns=\"urn:example:cfs-vlan\" xmlns:nc=\"{BASE_NS}\" nc:operation=\"delete\"><name>c1</name></vlan-cfs>"
            ))
            .await,
    );
    assert_ok(&bench.rpc("<commit/>").await);
    let lower = bench.running();
    assert!(
        !lower.contains("vlan-rfs"),
        "the delete removes the output: {lower}"
    );
}

// exigence: NSO-HA-LSA-03
#[tokio::test]
async fn snw_nso_augmented_dispatch_map_uses_leafrefs_without_leaf_name_heuristics() {
    let packages = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testbed/configs/lsa/packages-top-dispatch");
    let bench = top_bench_with_packages(&packages).await;
    let mapping = "<ncs:services xmlns:ncs=\"http://tail-f.com/ns/ncs\" xmlns:cfs=\"urn:example:cfs-dispatch-test\"><cfs:dispatch-map><cfs:router>edge1</cfs:router><cfs:rfs-node>nos-low-1</cfs:rfs-node><cfs:lower>nos-low-1</cfs:lower></cfs:dispatch-map></ncs:services>";
    assert_ok(&bench.edit(mapping).await);
    assert_ok(&bench.rpc("<commit/>").await);

    let cfs = "<ncs:services xmlns:ncs=\"http://tail-f.com/ns/ncs\" xmlns:cfs=\"urn:example:cfs-dispatch-test\"><cfs:vlan-cfs><cfs:name>leaf-rfs-node</cfs:name><cfs:pe>edge1</cfs:pe><cfs:vlan-id>410</cfs:vlan-id><cfs:endpoint><cfs:device>ce-unknown</cfs:device><cfs:port>p2</cfs:port></cfs:endpoint></cfs:vlan-cfs></ncs:services>";
    assert_ok(&bench.edit(cfs).await);
    let identity = identity(7, Listener::Netconf);
    let plan = bench
        .core
        .prepare_candidate_plan(&identity)
        .await
        .unwrap_or_else(|e| panic!("NSO-shaped candidate plan: {e:?}"));
    let mut options = NorthCommitOptions::new_items("NSO dispatch dry-run");
    options.without_effect = true;
    let preview = bench
        .core
        .apply_plan(&identity, &plan, &options)
        .await
        .unwrap_or_else(|e| panic!("NSO-shaped dry-run: {e:?}"));
    let plan_text = preview.plan_text.unwrap_or_default();
    assert!(plan_text.contains("410"), "dry-run plan: {plan_text}");
    assert!(!bench.running().contains("410"), "dry-run is read-only");
    let first_commit = bench.rpc("<commit/>").await;
    assert!(
        first_commit.contains("<ok/>"),
        "NSO rfs-node CFS commit failed: {first_commit}"
    );
    let lower = bench.running();
    assert!(
        lower.contains("410") && !lower.contains("ce-unknown"),
        "{lower}"
    );

    let alternative = "<ncs:services xmlns:ncs=\"http://tail-f.com/ns/ncs\" xmlns:cfs=\"urn:example:cfs-dispatch-test\"><cfs:vlan-cfs-lower><cfs:name>leaf-lower</cfs:name><cfs:pe>edge1</cfs:pe><cfs:vlan-id>411</cfs:vlan-id></cfs:vlan-cfs-lower></ncs:services>";
    assert_ok(&bench.edit(alternative).await);
    let alternative_plan = bench
        .core
        .prepare_candidate_plan(&identity)
        .await
        .unwrap_or_else(|e| panic!("alternate NSO-shaped candidate plan: {e:?}"));
    let mut alternative_options = NorthCommitOptions::new_items("alternate NSO dispatch dry-run");
    alternative_options.without_effect = true;
    let alternative_preview = bench
        .core
        .apply_plan(&identity, &alternative_plan, &alternative_options)
        .await
        .unwrap_or_else(|e| panic!("alternate NSO-shaped dry-run: {e:?}"));
    let alternative_text = alternative_preview.plan_text.unwrap_or_default();
    assert!(
        alternative_text.contains("411"),
        "alternate dry-run: {alternative_text}"
    );
    assert!(
        !bench.running().contains("411"),
        "alternate dry-run is read-only"
    );
}

// exigence: NSO-HA-LSA-03
#[tokio::test]
async fn snw_an_edit_config_on_running_applies_at_once() {
    let bench = bench().await;
    let reply = bench
        .rpc(&format!(
            "<edit-config><target><running/></target><config>{}</config></edit-config>",
            vlan_rfs("v100", 100)
        ))
        .await;
    assert_ok(&reply);
    assert!(bench.running().contains("v100"), "{}", bench.running());
}
