//! End-to-end integration tests for NSO-conformant atomic mixed commits:
//! - classic services + direct device configuration (including overlapping nodes & FASTMAP preexisting memory);
//! - classic services + package server configuration (e.g. `dispatch-map`);
//! - nano-services + package server configuration + devices (including `NanoEngine` rollback on failure);
//! - all data classes combined in one transaction (classic service + nano-service + server config + direct device edit);
//! - northbound parity across NETCONF (`edit-config` + `commit` and `<running/>`), RESTCONF (`PATCH /restconf/data` + `?dry-run`), and JSON-RPC (`validate_commit` + `commit`).

use std::fmt::Display;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use nos_compat::ncs_models::NcsModelSource;
use nos_data::codec_xml::{DecodingOptions, decoder_edition_xml};
use nos_data::path::DataPath;
use nos_north::cli_interactive::session::SessionCli;
use nos_north::errors::NorthError;
use nos_north::jsonrpc::{HttpRequest, JsonRpcState, process as jsonrpc_process};
use nos_north::netconf_server::operations::OperationsNetconf;
use nos_north::netconf_server::session::{RpcProcessing, TerminalParameters};
use nos_north::restconf::data::{RestconfRequest, process as restconf_process};
use nos_north::restconf::request::HttpMethod;
use nos_north::tls::{
    Authenticator, Core, Datastore as NorthDatastore, Identity, InfoSession, Listener,
    ListenerLimits, ListenersContext, Method, NorthCommitOptions, NorthboundModification,
    NorthboundTarget, ReadVersion,
};
use nos_server::assembly::{Server, ServerCore};
use nos_server::config::Configuration;
use nos_server::server_schema::{self, PackageYang};
use nos_services::memory::IdInstance;
use nos_store::engine::{DeviceId, Timestamp};
use nos_testkit::sim_behaviors::{Effect, Failure, Repetition, Trigger};
use nos_testkit::sim_netconf::{
    Authentication, ConfigSimulator, ModuleYang, Simulator, SimulatorHandle,
};
use nos_testkit::sim_store::{Datastore, LightSchema, NodeXml, TagError};
use nos_txn::plan::ModificationTarget;

static NEXT_DIR: AtomicUsize = AtomicUsize::new(1);

const BASE_NS: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";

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

const DEVICE_PROFILE: &str = r#"name: mixed-sim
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

const MIXED_PKG_META: &str = r#"<ncs-package xmlns="http://tail-f.com/ns/ncs-packages">
  <name>mixed-pkg</name>
  <package-version>1.0</package-version>
  <ncs-min-version>6.0</ncs-min-version>
</ncs-package>
"#;

const MIXED_PKG_YANG: &str = r#"module mixed-pkg {
  yang-version 1.1;
  namespace "urn:test:mixed-pkg";
  prefix mp;
  import tailf-ncs { prefix ncs; }

  identity vm { base ncs:plan-component-type; }
  identity vm-requested { base ncs:plan-state; }

  ncs:plan-outline vm-plan {
    ncs:component-type "ncs:self" {
      ncs:state "ncs:init";
      ncs:state "ncs:ready";
    }
    ncs:component-type "mp:vm" {
      ncs:state "ncs:init";
      ncs:state "mp:vm-requested" {
        ncs:create {
          ncs:nano-callback;
          ncs:pre-condition {
            ncs:monitor "/mp:allocations/mp:entry[mp:name=$SERVICE/name]" {
              ncs:trigger-expr "ip != ''";
            }
          }
        }
      }
      ncs:state "ncs:ready";
    }
  }

  ncs:service-behavior-tree vm-nano-sp {
    ncs:plan-outline-ref "vm-plan";
    ncs:selector {
      ncs:create-component "'vm1'" {
        ncs:component-type-ref "mp:vm";
      }
    }
  }

  container dispatch-map {
    list entry {
      key router;
      must "router != 'invalid'";
      leaf router { type string; }
      leaf device { type leafref { path "/ncs:devices/ncs:device/ncs:name"; } }
    }
  }

  container allocations {
    list entry {
      key name;
      must "ip != '0.0.0.0'";
      leaf name { type string; }
      leaf ip { type string; }
    }
  }

  augment /ncs:services {
    list vlan-svc {
      key name;
      ncs:servicepoint "vlan-svc-sp";
      uses ncs:service-data;
      leaf name { type string; }
      leaf router { type leafref { path "/mp:dispatch-map/mp:entry/mp:router"; } }
      leaf vlan-id { type uint16; }
      leaf extra-vlan-id { type uint16; }
    }

    list vm-svc {
      key name;
      ncs:servicepoint "vm-nano-sp";
      uses ncs:service-data;
      uses ncs:nano-plan-data;
      leaf name { type string; }
      leaf vlan-id { type uint16; }
      leaf device { type string; }
    }
  }
}
"#;

const CLASSIC_TEMPLATE_XML: &str = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0"
                 xmlns:mp="urn:test:mixed-pkg"
                 servicepoint="vlan-svc-sp">
  <devices xmlns="http://tail-f.com/ns/ncs">
    <device>
      <name>{deref(router)/../mp:device}</name>
      <config>
        <vlans xmlns="urn:example:device-vlan">
          <vlan tags="nocreate">
            <vlan-id>7</vlan-id>
            <port tags="merge">1/1/77</port>
          </vlan>
          <vlan>
            <vlan-id>{vlan-id}</vlan-id>
            <name>{name}</name>
            <port>1/1/1</port>
          </vlan>
          <vlan>
            <vlan-id>{extra-vlan-id}</vlan-id>
            <name>{name}-extra</name>
            <port>1/1/2</port>
          </vlan>
        </vlans>
      </config>
    </device>
  </devices>
</config-template>
"#;

const NANO_TEMPLATE_XML: &str = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0"
                 servicepoint="vm-nano-sp"
                 componenttype="mp:vm"
                 state="mp:vm-requested">
  <devices xmlns="http://tail-f.com/ns/ncs">
    <device>
      <name>{device}</name>
      <config>
        <vlans xmlns="urn:example:device-vlan">
          <vlan>
            <vlan-id>{vlan-id}</vlan-id>
            <name>{name}</name>
            <port>1/1/3</port>
          </vlan>
        </vlans>
      </config>
    </device>
  </devices>
</config-template>
"#;

fn ok<T, E: Display>(r: Result<T, E>, ctx: &str) -> T {
    r.unwrap_or_else(|e| panic!("{ctx}: {e}"))
}

fn some<T>(o: Option<T>, ctx: &str) -> T {
    o.unwrap_or_else(|| panic!("expected Some for {ctx}"))
}

struct TestDir(PathBuf);

impl TestDir {
    fn new(tag: &str) -> Self {
        let n = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir();
        let dir = base.join(format!("srv-mixed-{tag}-{}-{n}", std::process::id()));
        ok(fs::create_dir_all(&dir), "create test dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct PasswordAuth;

impl Authenticator for PasswordAuth {
    fn verify_password(
        &self,
        user: &str,
        password: &str,
        address: IpAddr,
        listener: Listener,
    ) -> Result<Identity, NorthError> {
        if user == "admin" && password == "secret" {
            Ok(Identity::new_value(
                user,
                Method::Password,
                address,
                listener,
            ))
        } else {
            Err(NorthError::Authentication {
                reason: "invalid credentials".to_owned(),
            })
        }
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

struct MixedBench {
    server: Arc<Server>,
    core: Arc<ServerCore>,
    context: Arc<ListenersContext>,
    ops: OperationsNetconf,
    session: InfoSession,
    simulator: SimulatorHandle,
    simulator_two: SimulatorHandle,
    _dir: TestDir,
}

impl MixedBench {
    async fn new(tag: &str) -> Self {
        let dir = TestDir::new(tag);
        let data_dir = dir.path().join("data");
        let profiles_dir = dir.path().join("profiles");
        let packages_dir = dir.path().join("packages");
        let pkg_dir = packages_dir.join("mixed-pkg");
        let yang_file = pkg_dir.join("src/yang/mixed-pkg.yang");

        ok(fs::create_dir_all(&data_dir), "mkdir data");
        ok(
            fs::create_dir_all(profiles_dir.join("mixed-sim")),
            "mkdir profile",
        );
        ok(fs::create_dir_all(pkg_dir.join("src/yang")), "mkdir yang");
        ok(fs::create_dir_all(pkg_dir.join("templates")), "mkdir tmpl");

        ok(
            fs::write(
                profiles_dir.join("registre.yaml"),
                "version_format: 1\nprofiles:\n  mixed-sim:\n    level: communautaire\n",
            ),
            "write profile registry",
        );
        ok(
            fs::write(profiles_dir.join("mixed-sim/profil.yaml"), DEVICE_PROFILE),
            "write profile",
        );
        ok(
            fs::write(pkg_dir.join("package-meta-data.xml"), MIXED_PKG_META),
            "write meta",
        );
        ok(fs::write(&yang_file, MIXED_PKG_YANG), "write yang");
        ok(
            fs::write(pkg_dir.join("templates/vlan-svc.xml"), CLASSIC_TEMPLATE_XML),
            "write classic template",
        );
        ok(
            fs::write(
                pkg_dir.join("templates/vm-requested.xml"),
                NANO_TEMPLATE_XML,
            ),
            "write nano template",
        );

        let user = ok(std::env::var("CARGO_PKG_NAME"), "CARGO_PKG_NAME");
        let secret = ok(std::env::var("CARGO_MANIFEST_DIR"), "CARGO_MANIFEST_DIR");
        let mut sim = ConfigSimulator::new_j2(
            "sim-r1",
            Authentication::Password {
                user,
                password: secret,
            },
        );
        sim.schema = ok(
            LightSchema::from_yaml(
                "lists:\n  - path: /{urn:example:device-vlan}vlans/{urn:example:device-vlan}vlan\n    keys: [vlan-id]\n",
            ),
            "light schema",
        );
        // Any `edit-config` whose payload contains `poison` triggers a simulated device refusal.
        sim.behaviors.outages.push(Failure {
            trigger: Trigger::Content {
                operation: "edit-config".to_owned(),
                contains: "poison".to_owned(),
            },
            effect: Effect::RpcError {
                tag: TagError::InvalidValue,
                message: "device refused poisoned configuration".to_owned(),
            },
            repetition: Repetition::Always,
        });
        sim.capabilities_additional.push(
            "urn:example:device-vlan?module=example-device-vlan&revision=2026-11-17".to_owned(),
        );
        sim.modules.push(ModuleYang {
            name: "example-device-vlan".to_owned(),
            revision: "2026-11-17".to_owned(),
            namespace_names: "urn:example:device-vlan".to_owned(),
            text: DEVICE_MODULE.to_owned(),
        });
        sim.config_initial = Some(Arc::new(ok(
            NodeXml::parse(&format!(
                "<data xmlns=\"{BASE_NS}\"><vlans xmlns=\"urn:example:device-vlan\"/></data>"
            )),
            "initial config",
        )));
        let mut sim_two = sim.clone();
        sim_two.name = "sim-r2".to_owned();
        let simulator_two = ok(Simulator::start(sim_two).await, "start second simulator");
        sim.behaviors.outages.push(Failure {
            trigger: Trigger::Content {
                operation: "edit-config".to_owned(),
                contains: "mixed-queue-r1".to_owned(),
            },
            effect: Effect::CutConnection,
            repetition: Repetition::Once,
        });
        let simulator = ok(Simulator::start(sim).await, "start simulator");

        let cfg = Configuration {
            data: data_dir,
            cache_schemas: dir.path().join("schemas"),
            profiles: profiles_dir,
            packages: Some(packages_dir),
            ..Configuration::default()
        };
        let server = Arc::new(ok(Server::open(&cfg), "open server"));
        let served = ok(
            server_schema::build(
                Some(&NcsModelSource::embedded()),
                &[PackageYang {
                    package: "mixed-pkg".to_owned(),
                    files: vec![yang_file],
                }],
            ),
            "build server schema",
        );
        let core = Arc::new(
            ServerCore::new(Arc::clone(&server), Arc::new(served.schema))
                .with_package_modules(served.package_modules)
                .with_commit_queue_settings(nos_txn::commit_queue::QueueSettings {
                    new_attempt_timeout: Duration::from_millis(100),
                    ..nos_txn::commit_queue::QueueSettings::default()
                }),
        );
        let context = Arc::new(ListenersContext::new(
            Arc::clone(&core) as Arc<dyn Core>,
            Arc::new(PasswordAuth),
            ListenerLimits::default(),
        ));

        // Onboard and sync `r1` through the interactive CLI.
        let cli_info = InfoSession {
            id: 3,
            identity: Identity::new_value(
                "admin",
                Method::Password,
                IpAddr::from([127, 0, 0, 1]),
                Listener::Cli,
            )
            .with_session(3),
            opened_at: Timestamp(0),
            rpc_received: 0,
            rpc_in_error: 0,
        };
        let mut cli = SessionCli::new_value(
            Arc::clone(&context),
            cli_info,
            TerminalParameters::by_default(),
        );
        let _ = cli.opening_bytes();
        let port = simulator.address().port();
        let port_two = simulator_two.address().port();
        for line in [
            "configure".to_owned(),
            "devices device r1 address 127.0.0.1".to_owned(),
            format!("devices device r1 port {port}"),
            "devices device r1 profile mixed-sim".to_owned(),
            "devices device r1 credentials CARGO_PKG_NAME CARGO_MANIFEST_DIR".to_owned(),
            "commit".to_owned(),
            "devices device r1 ssh fetch-host-keys".to_owned(),
            "devices device r1 sync-from".to_owned(),
            "devices device r2 address 127.0.0.1".to_owned(),
            format!("devices device r2 port {port_two}"),
            "devices device r2 profile mixed-sim".to_owned(),
            "devices device r2 credentials CARGO_PKG_NAME CARGO_MANIFEST_DIR".to_owned(),
            "commit".to_owned(),
            "devices device r2 ssh fetch-host-keys".to_owned(),
            "devices device r2 sync-from".to_owned(),
        ] {
            let out = tokio::time::timeout(
                Duration::from_secs(20),
                cli.receive_bytes(format!("{line}\r").as_bytes()),
            )
            .await
            .unwrap_or_else(|_| panic!("CLI request timed out: {line}"));
            let text = String::from_utf8_lossy(&out.bytes).into_owned();
            assert!(!text.contains("Error"), "{line}: {text}");
        }

        let session = InfoSession {
            id: 7,
            identity: Identity::new_value(
                "admin",
                Method::Password,
                IpAddr::from([127, 0, 0, 1]),
                Listener::Netconf,
            )
            .with_session(7),
            opened_at: Timestamp(0),
            rpc_received: 0,
            rpc_in_error: 0,
        };
        Self {
            server,
            core,
            context: Arc::clone(&context),
            ops: OperationsNetconf::new_items(context),
            session,
            simulator,
            simulator_two,
            _dir: dir,
        }
    }

    fn identity(&self) -> Identity {
        self.session.identity.clone()
    }

    async fn rpc(&self, body: &str) -> String {
        let msg = format!("<rpc xmlns=\"{BASE_NS}\" message-id=\"1\">{body}</rpc>");
        let reply = self.ops.process_rpc(msg.as_bytes(), &self.session).await;
        String::from_utf8_lossy(&reply.xml).into_owned()
    }

    fn device_running(&self) -> String {
        format!("{:?}", self.simulator.config(Datastore::Running))
    }

    fn device_two_running(&self) -> String {
        format!("{:?}", self.simulator_two.config(Datastore::Running))
    }

    async fn server_running_xml(&self) -> String {
        let tree = some(
            ok(
                self.core
                    .read_config(
                        &self.identity(),
                        NorthDatastore::Running,
                        &NorthboundTarget::Server(DataPath::root()),
                        ReadVersion::Current,
                    )
                    .await,
                "read server running",
            ),
            "server running tree",
        );
        nos_data::codec_xml::encoder_xml(&tree, &nos_data::codec_xml::EncodingOptions::default())
    }
}

fn assert_rpc_ok(reply: &str) {
    assert!(
        reply.contains("<ok/>") && !reply.contains("rpc-error"),
        "{reply}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mixed_service_and_device_overlap_candidate_visibility_and_failure_atomicity() {
    let bench = MixedBench::new("svc-dev").await;
    let id = bench.identity();
    let r1 = ok(DeviceId::new("r1"), "device id");
    let dev_schema = ok(bench.core.schema_device(&r1).await, "device schema");

    // Seed `dispatch-map` for `edge1 -> r1` first so the classic service test isolates service+device.
    assert_rpc_ok(
        &bench
            .rpc(
                r#"<edit-config><target><candidate/></target><config xmlns:mp="urn:test:mixed-pkg">
                  <mp:dispatch-map><mp:entry><mp:router>edge1</mp:router><mp:device>r1</mp:device></mp:entry></mp:dispatch-map>
                </config></edit-config>"#,
            )
            .await,
    );
    assert_rpc_ok(&bench.rpc("<commit/>").await);

    // In ONE candidate commit:
    // (1) Direct device edit creates VLAN 7 (`name="direct-7"`, without `port`) -> the classic
    //     template uses `tags="nocreate"` on VLAN 7 to set `port="1/1/77"`, proving FASTMAP sees
    //     the candidate device configuration!
    // (2) Overlapping node: direct edit writes VLAN 100 (`name="direct-100"`, `port="1/1/9"`),
    //     while service `svc100` also writes VLAN 100 (`name="svc100"`, `port="1/1/1"`) AND
    //     non-overlapping VLAN 101 (`name="svc100-extra"`).
    let svc_edit = ok(
        decoder_edition_xml(
            &bench.core.schema_server(),
            br#"<config xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"
                        xmlns:ncs="http://tail-f.com/ns/ncs"
                        xmlns:mp="urn:test:mixed-pkg">
                  <ncs:services>
                    <mp:vlan-svc>
                      <mp:name>svc100</mp:name>
                      <mp:router>edge1</mp:router>
                      <mp:vlan-id>100</mp:vlan-id>
                      <mp:extra-vlan-id>101</mp:extra-vlan-id>
                    </mp:vlan-svc>
                  </ncs:services>
                </config>"#,
            &DecodingOptions::default(),
        ),
        "decode service edit",
    );
    let dev_edit = ok(
        decoder_edition_xml(
            &dev_schema,
            br#"<config xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
                  <vlans xmlns="urn:example:device-vlan">
                    <vlan><vlan-id>7</vlan-id><name>direct-7</name></vlan>
                    <vlan><vlan-id>100</vlan-id><name>direct-100</name><port>1/1/9</port></vlan>
                  </vlans>
                </config>"#,
            &DecodingOptions::default(),
        ),
        "decode direct device edit",
    );
    ok(
        bench
            .core
            .modify_candidate(
                &id,
                vec![
                    NorthboundModification {
                        device: None,
                        target: ModificationTarget::Edition(svc_edit),
                    },
                    NorthboundModification {
                        device: Some(r1.clone()),
                        target: ModificationTarget::Edition(dev_edit),
                    },
                ],
            )
            .await,
        "modify mixed candidate",
    );

    // Dry-run sees candidate device config (`1/1/77` via `nocreate`), shows direct-100 winning
    // over svc100, and applies nothing.
    let plan = ok(bench.core.prepare_candidate_plan(&id).await, "prepare plan");
    let mut dry_opts = NorthCommitOptions::new_items("mixed dry-run");
    dry_opts.without_effect = true;
    let preview = ok(
        bench.core.apply_plan(&id, &plan, &dry_opts).await,
        "mixed dry-run",
    );
    let preview_text = preview.plan_text.unwrap_or_default();
    assert!(
        preview_text.contains("direct-7")
            && preview_text.contains("1/1/77")
            && preview_text.contains("direct-100")
            && preview_text.contains("svc100-extra"),
        "dry-run must preview candidate-visible nocreate effect, direct edits (winning on overlap), and service output:\n{preview_text}"
    );
    assert!(!bench.device_running().contains("direct-7"));

    // Real commit applies everything atomically.
    ok(
        bench
            .core
            .apply_plan(&id, &plan, &NorthCommitOptions::new_items("mixed commit"))
            .await,
        "mixed commit",
    );
    let after_commit = bench.device_running();
    assert!(
        after_commit.contains("direct-7")
            && after_commit.contains("1/1/77")
            && after_commit.contains("direct-100")
            && after_commit.contains("1/1/9")
            && after_commit.contains("svc100-extra")
            && !after_commit.contains("\"svc100\""),
        "direct edit must win on overlapping node while candidate-visible nocreate and non-overlapping service nodes are applied: {after_commit}"
    );

    // Delete the service: FASTMAP removes service-only VLAN 101 and `1/1/77`, and preserves VLAN 100
    // (`direct-100`, `1/1/9`) and VLAN 7 (`direct-7`) as preexisting!
    assert_rpc_ok(
        &bench
            .rpc(
                r#"<edit-config><target><candidate/></target><config xmlns:ncs="http://tail-f.com/ns/ncs" xmlns:mp="urn:test:mixed-pkg" xmlns:nc="urn:ietf:params:xml:ns:netconf:base:1.0">
                  <ncs:services>
                    <mp:vlan-svc nc:operation="delete"><mp:name>svc100</mp:name></mp:vlan-svc>
                  </ncs:services>
                </config></edit-config>"#,
            )
            .await,
    );
    assert_rpc_ok(&bench.rpc("<commit/>").await);
    let after_delete = bench.device_running();
    assert!(
        !after_delete.contains("svc100-extra")
            && !after_delete.contains("1/1/77")
            && after_delete.contains("direct-100")
            && after_delete.contains("1/1/9")
            && after_delete.contains("direct-7"),
        "deleting service must keep overlapping direct edit as preexisting in FASTMAP memory: {after_delete}"
    );

    // Voluntary device failure atomicity: direct edit triggers simulator `poison` error alongside a service.
    let failing_svc = ok(
        decoder_edition_xml(
            &bench.core.schema_server(),
            br#"<config xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"
                        xmlns:ncs="http://tail-f.com/ns/ncs"
                        xmlns:mp="urn:test:mixed-pkg">
                  <ncs:services>
                    <mp:vlan-svc>
                      <mp:name>svc-atomic</mp:name>
                      <mp:router>edge1</mp:router>
                      <mp:vlan-id>102</mp:vlan-id>
                      <mp:extra-vlan-id>103</mp:extra-vlan-id>
                    </mp:vlan-svc>
                  </ncs:services>
                </config>"#,
            &DecodingOptions::default(),
        ),
        "decode failing svc",
    );
    let poison_dev = ok(
        decoder_edition_xml(
            &dev_schema,
            br#"<config xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
                  <vlans xmlns="urn:example:device-vlan">
                    <vlan><vlan-id>88</vlan-id><name>poison-dev</name></vlan>
                  </vlans>
                </config>"#,
            &DecodingOptions::default(),
        ),
        "decode poison device edit",
    );
    ok(
        bench
            .core
            .modify_candidate(
                &id,
                vec![
                    NorthboundModification {
                        device: None,
                        target: ModificationTarget::Edition(failing_svc),
                    },
                    NorthboundModification {
                        device: Some(r1),
                        target: ModificationTarget::Edition(poison_dev),
                    },
                ],
            )
            .await,
        "stage failing mixed candidate",
    );
    let fail_plan = ok(
        bench.core.prepare_candidate_plan(&id).await,
        "plan failing mixed commit",
    );
    let err = bench
        .core
        .apply_plan(
            &id,
            &fail_plan,
            &NorthCommitOptions::new_items("failing mixed commit"),
        )
        .await
        .expect_err("poisoned device edit must fail the whole mixed commit");
    assert!(!err.to_string().is_empty());
    let dev_after_fail = bench.device_running();
    let srv_after_fail = bench.server_running_xml().await;
    assert!(
        !dev_after_fail.contains("poison-dev") && !dev_after_fail.contains("svc100-extra"),
        "device must be untouched after failed mixed commit: {dev_after_fail}"
    );
    assert!(
        !srv_after_fail.contains("svc-atomic"),
        "service instance must not be persisted after failed mixed commit: {srv_after_fail}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mixed_service_commit_splits_queue_enabled_devices_from_direct_devices() {
    let bench = MixedBench::new("mixed-queue").await;
    let id = bench.identity();

    // Enable the queue for r1 only. The commit below targets both r1 and r2 through service
    // instances in the same candidate transaction.
    let cli_info = InfoSession {
        id: 31,
        identity: Identity::new_value(
            "admin",
            Method::Password,
            IpAddr::from([127, 0, 0, 1]),
            Listener::Cli,
        )
        .with_session(31),
        opened_at: Timestamp(0),
        rpc_received: 0,
        rpc_in_error: 0,
    };
    let mut cli = SessionCli::new_value(
        Arc::clone(&bench.context),
        cli_info,
        TerminalParameters::by_default(),
    );
    let _ = cli.opening_bytes();
    for line in [
        "configure",
        "devices device r1 commit-queue enabled true",
        "commit",
    ] {
        let out = cli.receive_bytes(format!("{line}\r").as_bytes()).await;
        let text = String::from_utf8_lossy(&out.bytes).into_owned();
        assert!(!text.contains("Error"), "{line}: {text}");
    }

    assert_rpc_ok(
        &bench
            .rpc(
                r#"<edit-config><target><candidate/></target><config xmlns:mp="urn:test:mixed-pkg">
                  <mp:dispatch-map><mp:entry><mp:router>edge1</mp:router><mp:device>r1</mp:device></mp:entry>
                    <mp:entry><mp:router>edge2</mp:router><mp:device>r2</mp:device></mp:entry></mp:dispatch-map>
                </config></edit-config>"#,
            )
            .await,
    );
    assert_rpc_ok(&bench.rpc("<commit/>").await);
    let edit = ok(
        decoder_edition_xml(
            &bench.core.schema_server(),
            br#"<config xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"
                        xmlns:ncs="http://tail-f.com/ns/ncs"
                        xmlns:mp="urn:test:mixed-pkg">
                  <ncs:services>
                    <mp:vlan-svc><mp:name>mixed-queue-r1</mp:name><mp:router>edge1</mp:router><mp:vlan-id>701</mp:vlan-id></mp:vlan-svc>
                    <mp:vlan-svc><mp:name>mixed-queue-r2</mp:name><mp:router>edge2</mp:router><mp:vlan-id>702</mp:vlan-id></mp:vlan-svc>
                  </ncs:services>
                </config>"#,
            &DecodingOptions::default(),
        ),
        "decode multi-device service edit",
    );
    ok(
        bench
            .core
            .modify_candidate(
                &id,
                vec![NorthboundModification {
                    device: None,
                    target: ModificationTarget::Edition(edit),
                }],
            )
            .await,
        "stage multi-device service candidate",
    );
    let plan = ok(bench.core.prepare_candidate_plan(&id).await, "prepare plan");
    let result = ok(
        tokio::time::timeout(
            Duration::from_secs(20),
            bench.core.apply_plan(
                &id,
                &plan,
                &NorthCommitOptions::new_items("mixed queue commit"),
            ),
        )
        .await
        .unwrap_or_else(|_| panic!("mixed queue commit timed out")),
        "mixed queue commit",
    );
    let item_id = some(result.queue_id, "queue item id");

    let direct = bench.device_two_running();
    assert!(direct.contains("702"), "r2 is sent directly: {direct}");
    assert!(!bench.device_running().contains("701"));

    let wait = <ServerCore as Core>::commit_queue_operation(
        &bench.core,
        &id,
        nos_north::tls::CommitQueueOperation::Wait {
            id: item_id,
            timeout: Duration::from_secs(5),
        },
    );
    let status = tokio::time::timeout(Duration::from_secs(6), wait)
        .await
        .expect("queue wait call must be bounded")
        .expect("wait for queued device completion");
    assert!(status.contains("completed"), "queued item status: {status}");
    let queued = bench.device_running();
    assert!(
        queued.contains("701"),
        "r1 is replayed after reconnect: {queued}"
    );
    assert!(bench.device_two_running().contains("702"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mixed_service_and_server_config_visibility_and_failure_atomicity() {
    let bench = MixedBench::new("svc-cfg").await;
    let id = bench.identity();

    // Commit `dispatch-map` and classic `vlan-svc` (which resolves its target device from candidate `dispatch-map`) together.
    let combined = ok(
        decoder_edition_xml(
            &bench.core.schema_server(),
            br#"<config xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"
                        xmlns:ncs="http://tail-f.com/ns/ncs"
                        xmlns:mp="urn:test:mixed-pkg">
                  <mp:dispatch-map>
                    <mp:entry><mp:router>pe1</mp:router><mp:device>r1</mp:device></mp:entry>
                  </mp:dispatch-map>
                  <ncs:services>
                    <mp:vlan-svc>
                      <mp:name>cust1</mp:name>
                      <mp:router>pe1</mp:router>
                      <mp:vlan-id>210</mp:vlan-id>
                      <mp:extra-vlan-id>211</mp:extra-vlan-id>
                    </mp:vlan-svc>
                  </ncs:services>
                </config>"#,
            &DecodingOptions::default(),
        ),
        "decode combined svc + server config",
    );
    ok(
        bench
            .core
            .modify_candidate(
                &id,
                vec![NorthboundModification {
                    device: None,
                    target: ModificationTarget::Edition(combined),
                }],
            )
            .await,
        "modify candidate",
    );
    let plan = ok(bench.core.prepare_candidate_plan(&id).await, "prepare plan");
    let mut dry = NorthCommitOptions::new_items("dry-run");
    dry.without_effect = true;
    let preview = ok(bench.core.apply_plan(&id, &plan, &dry).await, "dry-run");
    let text = preview.plan_text.unwrap_or_default();
    assert!(
        text.contains("cust1") && text.contains("server configuration will change"),
        "dry-run must preview both service output and server config change:\n{text}"
    );
    assert!(!bench.device_running().contains("cust1"));

    ok(
        bench
            .core
            .apply_plan(&id, &plan, &NorthCommitOptions::new_items("commit"))
            .await,
        "commit mixed service + server config",
    );
    assert!(bench.device_running().contains("cust1"));
    let running = bench.server_running_xml().await;
    assert!(running.contains("pe1") && running.contains("cust1"));

    // Voluntary failure 1: server config `must` violation (`router = invalid`) rejects the whole commit.
    let invalid_cfg = ok(
        decoder_edition_xml(
            &bench.core.schema_server(),
            br#"<config xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"
                        xmlns:ncs="http://tail-f.com/ns/ncs"
                        xmlns:mp="urn:test:mixed-pkg">
                  <mp:dispatch-map>
                    <mp:entry><mp:router>invalid</mp:router><mp:device>r1</mp:device></mp:entry>
                  </mp:dispatch-map>
                  <ncs:services>
                    <mp:vlan-svc>
                      <mp:name>cust-badval</mp:name>
                      <mp:router>invalid</mp:router>
                      <mp:vlan-id>212</mp:vlan-id>
                      <mp:extra-vlan-id>213</mp:extra-vlan-id>
                    </mp:vlan-svc>
                  </ncs:services>
                </config>"#,
            &DecodingOptions::default(),
        ),
        "decode invalid server config",
    );
    ok(
        bench
            .core
            .modify_candidate(
                &id,
                vec![NorthboundModification {
                    device: None,
                    target: ModificationTarget::Edition(invalid_cfg),
                }],
            )
            .await,
        "modify invalid candidate",
    );
    assert!(
        bench.core.prepare_candidate_plan(&id).await.is_err(),
        "must violation on server config must fail mixed commit"
    );
    ok(bench.core.cancel_candidate(&id).await, "discard candidate");

    // Voluntary failure 2: valid server config + service whose output on `r1` is rejected (`poison`).
    let poison_svc = ok(
        decoder_edition_xml(
            &bench.core.schema_server(),
            br#"<config xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"
                        xmlns:ncs="http://tail-f.com/ns/ncs"
                        xmlns:mp="urn:test:mixed-pkg">
                  <mp:dispatch-map>
                    <mp:entry><mp:router>pe-fail</mp:router><mp:device>r1</mp:device></mp:entry>
                  </mp:dispatch-map>
                  <ncs:services>
                    <mp:vlan-svc>
                      <mp:name>poison-cust</mp:name>
                      <mp:router>pe-fail</mp:router>
                      <mp:vlan-id>214</mp:vlan-id>
                      <mp:extra-vlan-id>215</mp:extra-vlan-id>
                    </mp:vlan-svc>
                  </ncs:services>
                </config>"#,
            &DecodingOptions::default(),
        ),
        "decode poison service",
    );
    ok(
        bench
            .core
            .modify_candidate(
                &id,
                vec![NorthboundModification {
                    device: None,
                    target: ModificationTarget::Edition(poison_svc),
                }],
            )
            .await,
        "modify poison candidate",
    );
    let fail_plan = ok(
        bench.core.prepare_candidate_plan(&id).await,
        "prepare poison",
    );
    assert!(
        bench
            .core
            .apply_plan(&id, &fail_plan, &NorthCommitOptions::new_items("poison"))
            .await
            .is_err(),
        "device refusal must roll back the entire service + server config transaction"
    );
    let running_after = bench.server_running_xml().await;
    assert!(
        !running_after.contains("pe-fail") && !running_after.contains("poison-cust"),
        "neither server config nor service may persist on device refusal: {running_after}"
    );
    assert!(!bench.device_running().contains("poison-cust"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mixed_nano_and_server_config_and_device_failure_atomicity() {
    let bench = MixedBench::new("nano-cfg").await;
    let id = bench.identity();

    // Commit `allocations` + nano-service `vm-svc` (whose template writes VLAN 250 on `r1`) together.
    let combined = ok(
        decoder_edition_xml(
            &bench.core.schema_server(),
            br#"<config xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"
                        xmlns:ncs="http://tail-f.com/ns/ncs"
                        xmlns:mp="urn:test:mixed-pkg">
                  <mp:allocations>
                    <mp:entry><mp:name>vm-ok</mp:name><mp:ip>10.9.0.1</mp:ip></mp:entry>
                  </mp:allocations>
                  <ncs:services>
                    <mp:vm-svc>
                      <mp:name>vm-ok</mp:name>
                      <mp:vlan-id>250</mp:vlan-id>
                      <mp:device>r1</mp:device>
                    </mp:vm-svc>
                  </ncs:services>
                </config>"#,
            &DecodingOptions::default(),
        ),
        "decode nano + server config",
    );
    ok(
        bench
            .core
            .modify_candidate(
                &id,
                vec![NorthboundModification {
                    device: None,
                    target: ModificationTarget::Edition(combined),
                }],
            )
            .await,
        "modify nano candidate",
    );
    let plan = ok(bench.core.prepare_candidate_plan(&id).await, "prepare nano");
    let mut dry = NorthCommitOptions::new_items("nano dry-run");
    dry.without_effect = true;
    let preview = ok(bench.core.apply_plan(&id, &plan, &dry).await, "nano dry");
    let text = preview.plan_text.unwrap_or_default();
    assert!(
        text.contains("vm-requested")
            && text.contains("vm-ok")
            && text.contains("server configuration will change"),
        "nano dry-run must show nano state, device diff, and server config:\n{text}"
    );
    let ok_inst = IdInstance::from_path(&ok(
        DataPath::parse("/tailf-ncs:services/mixed-pkg:vm-svc[name='vm-ok']"),
        "vm-ok path",
    ));
    assert!(
        !some(
            bench
                .server
                .with_nano_engine(|e| e.plan(&ok_inst).is_some()),
            "nano engine"
        ),
        "dry-run must not mutate NanoEngine"
    );

    ok(
        bench
            .core
            .apply_plan(&id, &plan, &NorthCommitOptions::new_items("nano commit"))
            .await,
        "commit nano + server config",
    );
    assert!(bench.device_running().contains("vm-ok"));
    assert!(bench.server_running_xml().await.contains("10.9.0.1"));
    assert!(some(
        bench
            .server
            .with_nano_engine(|e| e.plan(&ok_inst).is_some()),
        "nano engine after commit"
    ));

    // Voluntary device refusal: `name = poison-vm` triggers `r1` simulator RpcError.
    // Must roll back `NanoEngine` snapshot AND persist neither `allocations` nor `vm-svc`!
    let poison_nano = ok(
        decoder_edition_xml(
            &bench.core.schema_server(),
            br#"<config xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"
                        xmlns:ncs="http://tail-f.com/ns/ncs"
                        xmlns:mp="urn:test:mixed-pkg">
                  <mp:allocations>
                    <mp:entry><mp:name>poison-vm</mp:name><mp:ip>10.9.0.9</mp:ip></mp:entry>
                  </mp:allocations>
                  <ncs:services>
                    <mp:vm-svc>
                      <mp:name>poison-vm</mp:name>
                      <mp:vlan-id>251</mp:vlan-id>
                      <mp:device>r1</mp:device>
                    </mp:vm-svc>
                  </ncs:services>
                </config>"#,
            &DecodingOptions::default(),
        ),
        "decode poison nano",
    );
    ok(
        bench
            .core
            .modify_candidate(
                &id,
                vec![NorthboundModification {
                    device: None,
                    target: ModificationTarget::Edition(poison_nano),
                }],
            )
            .await,
        "modify poison nano",
    );
    let fail_plan = ok(bench.core.prepare_candidate_plan(&id).await, "prepare fail");
    assert!(
        bench
            .core
            .apply_plan(&id, &fail_plan, &NorthCommitOptions::new_items("fail"))
            .await
            .is_err(),
        "device refusal must fail nano + server config commit"
    );
    let poison_inst = IdInstance::from_path(&ok(
        DataPath::parse("/tailf-ncs:services/mixed-pkg:vm-svc[name='poison-vm']"),
        "poison-vm path",
    ));
    assert!(
        !some(
            bench
                .server
                .with_nano_engine(|e| e.plan(&poison_inst).is_some()),
            "nano engine rolled back"
        ),
        "NanoEngine must be restored to pre-commit snapshot on failure"
    );
    let running_after = bench.server_running_xml().await;
    assert!(
        !running_after.contains("10.9.0.9") && !running_after.contains("poison-vm"),
        "store must remain untouched on nano commit failure: {running_after}"
    );
    assert!(!bench.device_running().contains("poison-vm"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mixed_all_three_classes_together_and_failure_atomicity() {
    let bench = MixedBench::new("all-three").await;
    let id = bench.identity();
    let r1 = ok(DeviceId::new("r1"), "device id");
    let dev_schema = ok(bench.core.schema_device(&r1).await, "device schema");

    // Combine server config (`dispatch-map` + `allocations`), classic service (`vlan-svc`),
    // nano-service (`vm-svc`), and direct device edit (`vlan 302`) in ONE single commit!
    let server_and_services = ok(
        decoder_edition_xml(
            &bench.core.schema_server(),
            br#"<config xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"
                        xmlns:ncs="http://tail-f.com/ns/ncs"
                        xmlns:mp="urn:test:mixed-pkg">
                  <mp:dispatch-map>
                    <mp:entry><mp:router>all-pe</mp:router><mp:device>r1</mp:device></mp:entry>
                  </mp:dispatch-map>
                  <mp:allocations>
                    <mp:entry><mp:name>all-vm</mp:name><mp:ip>10.8.0.1</mp:ip></mp:entry>
                  </mp:allocations>
                  <ncs:services>
                    <mp:vlan-svc>
                      <mp:name>all-classic</mp:name>
                      <mp:router>all-pe</mp:router>
                      <mp:vlan-id>300</mp:vlan-id>
                      <mp:extra-vlan-id>301</mp:extra-vlan-id>
                    </mp:vlan-svc>
                    <mp:vm-svc>
                      <mp:name>all-vm</mp:name>
                      <mp:vlan-id>303</mp:vlan-id>
                      <mp:device>r1</mp:device>
                    </mp:vm-svc>
                  </ncs:services>
                </config>"#,
            &DecodingOptions::default(),
        ),
        "decode all-in-one server edit",
    );
    let direct_dev = ok(
        decoder_edition_xml(
            &dev_schema,
            br#"<config xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
                  <vlans xmlns="urn:example:device-vlan">
                    <vlan><vlan-id>302</vlan-id><name>all-direct</name><port>1/1/8</port></vlan>
                  </vlans>
                </config>"#,
            &DecodingOptions::default(),
        ),
        "decode direct device edit",
    );
    ok(
        bench
            .core
            .modify_candidate(
                &id,
                vec![
                    NorthboundModification {
                        device: None,
                        target: ModificationTarget::Edition(server_and_services),
                    },
                    NorthboundModification {
                        device: Some(r1.clone()),
                        target: ModificationTarget::Edition(direct_dev),
                    },
                ],
            )
            .await,
        "stage all-in-one candidate",
    );

    let plan = ok(bench.core.prepare_candidate_plan(&id).await, "prepare all");
    let mut dry = NorthCommitOptions::new_items("all dry-run");
    dry.without_effect = true;
    let preview = ok(bench.core.apply_plan(&id, &plan, &dry).await, "all dry");
    let dry_text = preview.plan_text.unwrap_or_default();
    assert!(
        dry_text.contains("all-classic")
            && dry_text.contains("all-vm")
            && dry_text.contains("all-direct")
            && dry_text.contains("server configuration will change"),
        "dry-run must display all four classes:\n{dry_text}"
    );
    assert!(!bench.device_running().contains("all-direct"));

    let committed = ok(
        bench
            .core
            .apply_plan(&id, &plan, &NorthCommitOptions::new_items("all commit"))
            .await,
        "commit all classes together",
    );
    assert!(committed.version.is_some());
    let dev_running = bench.device_running();
    assert!(
        dev_running.contains("all-classic")
            && dev_running.contains("all-vm")
            && dev_running.contains("all-direct"),
        "device must receive classic + nano + direct outputs: {dev_running}"
    );
    let srv_running = bench.server_running_xml().await;
    assert!(
        srv_running.contains("all-pe")
            && srv_running.contains("10.8.0.1")
            && srv_running.contains("all-classic")
            && srv_running.contains("all-vm"),
        "server running must contain server config + classic + nano instances: {srv_running}"
    );

    // Voluntary failure across all classes together (poison in direct device edit).
    let fail_srv = ok(
        decoder_edition_xml(
            &bench.core.schema_server(),
            br#"<config xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"
                        xmlns:ncs="http://tail-f.com/ns/ncs"
                        xmlns:mp="urn:test:mixed-pkg">
                  <mp:dispatch-map>
                    <mp:entry><mp:router>fail-pe</mp:router><mp:device>r1</mp:device></mp:entry>
                  </mp:dispatch-map>
                  <mp:allocations>
                    <mp:entry><mp:name>fail-vm</mp:name><mp:ip>10.8.0.9</mp:ip></mp:entry>
                  </mp:allocations>
                  <ncs:services>
                    <mp:vlan-svc>
                      <mp:name>fail-classic</mp:name>
                      <mp:router>fail-pe</mp:router>
                      <mp:vlan-id>310</mp:vlan-id>
                      <mp:extra-vlan-id>311</mp:extra-vlan-id>
                    </mp:vlan-svc>
                    <mp:vm-svc>
                      <mp:name>fail-vm</mp:name>
                      <mp:vlan-id>313</mp:vlan-id>
                      <mp:device>r1</mp:device>
                    </mp:vm-svc>
                  </ncs:services>
                </config>"#,
            &DecodingOptions::default(),
        ),
        "decode failing all-in-one",
    );
    let fail_dev = ok(
        decoder_edition_xml(
            &dev_schema,
            br#"<config xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
                  <vlans xmlns="urn:example:device-vlan">
                    <vlan><vlan-id>399</vlan-id><name>poison-all</name></vlan>
                  </vlans>
                </config>"#,
            &DecodingOptions::default(),
        ),
        "decode poison direct edit",
    );
    ok(
        bench
            .core
            .modify_candidate(
                &id,
                vec![
                    NorthboundModification {
                        device: None,
                        target: ModificationTarget::Edition(fail_srv),
                    },
                    NorthboundModification {
                        device: Some(r1),
                        target: ModificationTarget::Edition(fail_dev),
                    },
                ],
            )
            .await,
        "stage failing all-in-one",
    );
    let fail_plan = ok(
        bench.core.prepare_candidate_plan(&id).await,
        "plan fail all",
    );
    assert!(
        bench
            .core
            .apply_plan(&id, &fail_plan, &NorthCommitOptions::new_items("fail all"))
            .await
            .is_err(),
        "poisoned all-in-one commit must fail atomically"
    );
    let dev_after = bench.device_running();
    assert!(
        !dev_after.contains("fail-classic")
            && !dev_after.contains("fail-vm")
            && !dev_after.contains("poison-all"),
        "device must contain none of the failed transaction outputs: {dev_after}"
    );
    let srv_after = bench.server_running_xml().await;
    assert!(
        !srv_after.contains("fail-pe")
            && !srv_after.contains("10.8.0.9")
            && !srv_after.contains("fail-classic")
            && !srv_after.contains("fail-vm"),
        "server store must contain none of the failed transaction data: {srv_after}"
    );
    let fail_vm_inst = IdInstance::from_path(&ok(
        DataPath::parse("/tailf-ncs:services/mixed-pkg:vm-svc[name='fail-vm']"),
        "fail-vm path",
    ));
    assert!(
        !some(
            bench
                .server
                .with_nano_engine(|e| e.plan(&fail_vm_inst).is_some()),
            "nano engine"
        ),
        "NanoEngine must have rolled back fail-vm"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mixed_commit_over_netconf_restconf_and_jsonrpc() {
    let bench = MixedBench::new("north-gates").await;

    // 1. NETCONF single `<edit-config>` mixing server config + classic service + direct `<devices>` on `<candidate/>`, then `<commit/>`.
    assert_rpc_ok(
        &bench
            .rpc(
                r#"<edit-config>
                  <target><candidate/></target>
                  <config xmlns:ncs="http://tail-f.com/ns/ncs" xmlns:mp="urn:test:mixed-pkg">
                    <mp:dispatch-map>
                      <mp:entry><mp:router>nc-pe</mp:router><mp:device>r1</mp:device></mp:entry>
                    </mp:dispatch-map>
                    <ncs:services>
                      <mp:vlan-svc>
                        <mp:name>nc-svc</mp:name>
                        <mp:router>nc-pe</mp:router>
                        <mp:vlan-id>400</mp:vlan-id>
                        <mp:extra-vlan-id>401</mp:extra-vlan-id>
                      </mp:vlan-svc>
                    </ncs:services>
                    <ncs:devices>
                      <ncs:device>
                        <ncs:name>r1</ncs:name>
                        <ncs:config>
                          <vlans xmlns="urn:example:device-vlan">
                            <vlan><vlan-id>402</vlan-id><name>nc-direct</name><port>1/1/4</port></vlan>
                          </vlans>
                        </ncs:config>
                      </ncs:device>
                    </ncs:devices>
                  </config>
                </edit-config>"#,
            )
            .await,
    );
    assert_rpc_ok(&bench.rpc("<commit/>").await);
    let dev = bench.device_running();
    assert!(
        dev.contains("nc-svc") && dev.contains("nc-direct"),
        "NETCONF mixed candidate edit-config + commit failed: {dev}"
    );

    // 2. NETCONF single `<edit-config>` directly on `<running/>` mixing nano + allocations + device, plus failing poison check.
    assert_rpc_ok(
        &bench
            .rpc(
                r#"<edit-config>
                  <target><running/></target>
                  <config xmlns:ncs="http://tail-f.com/ns/ncs" xmlns:mp="urn:test:mixed-pkg">
                    <mp:allocations>
                      <mp:entry><mp:name>nc-run-vm</mp:name><mp:ip>10.4.0.1</mp:ip></mp:entry>
                    </mp:allocations>
                    <ncs:services>
                      <mp:vm-svc>
                        <mp:name>nc-run-vm</mp:name>
                        <mp:vlan-id>410</mp:vlan-id>
                        <mp:device>r1</mp:device>
                      </mp:vm-svc>
                    </ncs:services>
                    <ncs:devices>
                      <ncs:device>
                        <ncs:name>r1</ncs:name>
                        <ncs:config>
                          <vlans xmlns="urn:example:device-vlan">
                            <vlan><vlan-id>411</vlan-id><name>nc-run-direct</name></vlan>
                          </vlans>
                        </ncs:config>
                      </ncs:device>
                    </ncs:devices>
                  </config>
                </edit-config>"#,
            )
            .await,
    );
    let dev = bench.device_running();
    assert!(
        dev.contains("nc-run-vm") && dev.contains("nc-run-direct"),
        "NETCONF mixed running edit-config failed: {dev}"
    );

    let poison_reply = bench
        .rpc(
            r#"<edit-config>
              <target><running/></target>
              <config xmlns:ncs="http://tail-f.com/ns/ncs" xmlns:mp="urn:test:mixed-pkg">
                <mp:allocations>
                  <mp:entry><mp:name>nc-fail-vm</mp:name><mp:ip>10.4.0.9</mp:ip></mp:entry>
                </mp:allocations>
                <ncs:devices>
                  <ncs:device>
                    <ncs:name>r1</ncs:name>
                    <ncs:config>
                      <vlans xmlns="urn:example:device-vlan">
                        <vlan><vlan-id>419</vlan-id><name>poison-nc-run</name></vlan>
                      </vlans>
                    </ncs:config>
                  </ncs:device>
                </ncs:devices>
              </config>
            </edit-config>"#,
        )
        .await;
    assert!(
        poison_reply.contains("rpc-error"),
        "poisoned NETCONF running edit-config must fail: {poison_reply}"
    );
    assert!(!bench.server_running_xml().await.contains("nc-fail-vm"));

    // 3. RESTCONF `PATCH /restconf/data` mixing server config (`allocations`) + nano-service (`vm-svc`)
    //    with `?dry-run=cli` first, then real commit, then voluntary failure atomicity.
    let rc_identity = Identity::new_value(
        "admin",
        Method::Password,
        IpAddr::from([127, 0, 0, 1]),
        Listener::Restconf,
    );
    let rc_body = br#"{
      "mixed-pkg:allocations": {
        "entry": [{"name": "rc-vm", "ip": "10.5.0.1"}]
      },
      "tailf-ncs:services": {
        "mixed-pkg:vm-svc": [{"name": "rc-vm", "vlan-id": 500, "device": "r1"}]
      }
    }"#;
    let rc_dry = restconf_process(
        &bench.context,
        &RestconfRequest {
            method: HttpMethod::Patch,
            uri: "/restconf/data?dry-run=cli".to_owned(),
            in_headers: vec![
                (
                    "Content-Type".to_owned(),
                    "application/yang-data+json".to_owned(),
                ),
                ("Accept".to_owned(), "application/yang-data+json".to_owned()),
            ],
            body: rc_body.to_vec(),
            identity: rc_identity.clone(),
        },
    )
    .await;
    assert_eq!(
        rc_dry.status,
        200,
        "RESTCONF dry-run body: {}",
        String::from_utf8_lossy(&rc_dry.body)
    );
    let rc_dry_text = String::from_utf8_lossy(&rc_dry.body);
    assert!(
        rc_dry_text.contains("rc-vm") && rc_dry_text.contains("server configuration will change"),
        "RESTCONF dry-run must show nano + server config: {rc_dry_text}"
    );
    assert!(!bench.device_running().contains("rc-vm"));

    let rc_apply = restconf_process(
        &bench.context,
        &RestconfRequest {
            method: HttpMethod::Patch,
            uri: "/restconf/data".to_owned(),
            in_headers: vec![
                (
                    "Content-Type".to_owned(),
                    "application/yang-data+json".to_owned(),
                ),
                ("Accept".to_owned(), "application/yang-data+json".to_owned()),
            ],
            body: rc_body.to_vec(),
            identity: rc_identity.clone(),
        },
    )
    .await;
    assert_eq!(
        rc_apply.status,
        204,
        "RESTCONF mixed PATCH body: {}",
        String::from_utf8_lossy(&rc_apply.body)
    );
    assert!(bench.device_running().contains("rc-vm"));
    assert!(bench.server_running_xml().await.contains("10.5.0.1"));

    // RESTCONF voluntary failure (`poison-rc` rejected by `r1` simulator).
    let rc_fail = restconf_process(
        &bench.context,
        &RestconfRequest {
            method: HttpMethod::Patch,
            uri: "/restconf/data".to_owned(),
            in_headers: vec![
                (
                    "Content-Type".to_owned(),
                    "application/yang-data+json".to_owned(),
                ),
                ("Accept".to_owned(), "application/yang-data+json".to_owned()),
            ],
            body: br#"{
              "mixed-pkg:allocations": {
                "entry": [{"name": "poison-rc", "ip": "10.5.0.9"}]
              },
              "tailf-ncs:services": {
                "mixed-pkg:vm-svc": [{"name": "poison-rc", "vlan-id": 509, "device": "r1"}]
              }
            }"#
            .to_vec(),
            identity: rc_identity,
        },
    )
    .await;
    assert!(
        rc_fail.status >= 400,
        "RESTCONF poisoned mixed PATCH must fail: {}",
        rc_fail.status
    );
    assert!(!bench.server_running_xml().await.contains("10.5.0.9"));

    // 4. JSON-RPC (`login` -> `new_trans` -> `set_value` mixing server config + service -> `validate_commit` -> `commit`).
    let jr_state = JsonRpcState::new();
    let call_jr = |cookie: Option<&str>, body: String| {
        let mut headers = vec![("Content-Type".to_owned(), "application/json".to_owned())];
        if let Some(c) = cookie {
            headers.push(("Cookie".to_owned(), c.to_owned()));
        }
        let req = HttpRequest {
            method: "POST".to_owned(),
            path: "/jsonrpc".to_owned(),
            in_headers: headers,
            body: body.into_bytes(),
            address: IpAddr::from([127, 0, 0, 1]),
        };
        let ctx = Arc::clone(&bench.context);
        let st = &jr_state;
        async move { jsonrpc_process(&ctx, st, &req).await }
    };
    let extract_th = |body: &[u8]| -> u64 {
        let text = String::from_utf8_lossy(body);
        let after = some(text.split("\"th\":").nth(1), "th field in new_trans reply");
        let digits: String = after
            .trim_start()
            .chars()
            .take_while(char::is_ascii_digit)
            .collect();
        ok(digits.parse::<u64>(), "parse th number")
    };

    let login = call_jr(
        None,
        r#"{"jsonrpc":"2.0","id":1,"method":"login","params":{"user":"admin","passwd":"secret"}}"#
            .to_owned(),
    )
    .await;
    assert_eq!(login.status, 200);
    let cookie = some(
        login
            .in_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
            .map(|(_, v)| v.split(';').next().unwrap_or(v).to_owned()),
        "jsonrpc session cookie",
    );

    let new_tx = call_jr(
        Some(&cookie),
        r#"{"jsonrpc":"2.0","id":2,"method":"new_trans","params":{"db":"running","mode":"read_write","conf_mode":"private"}}"#
            .to_owned(),
    )
    .await;
    let th = extract_th(&new_tx.body);

    for (idx, (path, value)) in [
        ("/mixed-pkg:allocations/entry{jr-vm}/ip", "10.6.0.1"),
        ("/tailf-ncs:services/mixed-pkg:vm-svc{jr-vm}/vlan-id", "600"),
        ("/tailf-ncs:services/mixed-pkg:vm-svc{jr-vm}/device", "r1"),
    ]
    .into_iter()
    .enumerate()
    {
        let resp = call_jr(
            Some(&cookie),
            format!(
                r#"{{"jsonrpc":"2.0","id":{},"method":"set_value","params":{{"th":{th},"path":"{path}","value":"{value}"}}}}"#,
                10 + idx
            ),
        )
        .await;
        let text = String::from_utf8_lossy(&resp.body);
        assert!(
            !text.contains("\"error\""),
            "JSON-RPC edit {path} failed: {text}"
        );
    }

    let validate = call_jr(
        Some(&cookie),
        format!(r#"{{"jsonrpc":"2.0","id":20,"method":"validate_commit","params":{{"th":{th}}}}}"#),
    )
    .await;
    let val_text = String::from_utf8_lossy(&validate.body);
    assert!(
        val_text.contains("\"valid\":true"),
        "JSON-RPC validate_commit failed: {val_text}"
    );

    let commit = call_jr(
        Some(&cookie),
        format!(r#"{{"jsonrpc":"2.0","id":21,"method":"commit","params":{{"th":{th}}}}}"#),
    )
    .await;
    let commit_text = String::from_utf8_lossy(&commit.body);
    assert!(
        !commit_text.contains("\"error\""),
        "JSON-RPC mixed commit failed: {commit_text}"
    );
    assert!(bench.device_running().contains("jr-vm"));
    assert!(bench.server_running_xml().await.contains("10.6.0.1"));

    // JSON-RPC voluntary failure (`poison-jr` rejected by `r1` simulator).
    let fail_tx = call_jr(
        Some(&cookie),
        r#"{"jsonrpc":"2.0","id":30,"method":"new_trans","params":{"db":"running","mode":"read_write","conf_mode":"private"}}"#
            .to_owned(),
    )
    .await;
    let fail_th = extract_th(&fail_tx.body);
    for (idx, (path, value)) in [
        ("/mixed-pkg:allocations/entry{poison-jr}/ip", "10.6.0.9"),
        (
            "/tailf-ncs:services/mixed-pkg:vm-svc{poison-jr}/vlan-id",
            "609",
        ),
        (
            "/tailf-ncs:services/mixed-pkg:vm-svc{poison-jr}/device",
            "r1",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let resp = call_jr(
            Some(&cookie),
            format!(
                r#"{{"jsonrpc":"2.0","id":{},"method":"set_value","params":{{"th":{fail_th},"path":"{path}","value":"{value}"}}}}"#,
                31 + idx
            ),
        )
        .await;
        let text = String::from_utf8_lossy(&resp.body);
        assert!(!text.contains("\"error\""), "{text}");
    }
    let val_fail = call_jr(
        Some(&cookie),
        format!(
            r#"{{"jsonrpc":"2.0","id":40,"method":"validate_commit","params":{{"th":{fail_th}}}}}"#
        ),
    )
    .await;
    assert!(String::from_utf8_lossy(&val_fail.body).contains("\"valid\":true"));
    let commit_fail = call_jr(
        Some(&cookie),
        format!(r#"{{"jsonrpc":"2.0","id":41,"method":"commit","params":{{"th":{fail_th}}}}}"#),
    )
    .await;
    let commit_fail_text = String::from_utf8_lossy(&commit_fail.body);
    assert!(
        commit_fail_text.contains("\"error\""),
        "poisoned JSON-RPC mixed commit must fail: {commit_fail_text}"
    );
    assert!(!bench.server_running_xml().await.contains("10.6.0.9"));
    assert!(!bench.device_running().contains("poison-jr"));
}
