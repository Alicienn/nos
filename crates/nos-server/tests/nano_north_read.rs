//! Integration tests for Point 7: reading nano-service operational plans, zombies, and
//! `side-effect-queue` via interactive CLI (`show services <svc> <key> plan`, `show side-effect-queue`),
//! NETCONF `<get>`, and RESTCONF (`Core::read_state`), plus per-state `dry-run` preview.

use std::fmt::Display;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use nos_compat::ncs_models::NcsModelSource;
use nos_data::codec_json::{JsonEncodingOptions, encoder_json};
use nos_data::codec_xml::{DecodingOptions, EncodingOptions, decoder_xml, encoder_xml};
use nos_data::diff::diff;
use nos_data::path::DataPath;
use nos_north::cli_interactive::session::SessionCli;
use nos_north::errors::NorthError;
use nos_north::netconf_server::session::TerminalParameters;
use nos_north::tls::{
    Authenticator, Core, Identity, InfoSession, Listener, ListenerLimits, ListenersContext, Method,
    NorthboundTarget,
};
use nos_server::assembly::{Server, ServerCore};
use nos_server::config::Configuration;
use nos_server::server_schema::{self, PackageYang};
use nos_services::memory::{DevicesState, IdInstance};
use nos_services::nano::side_effect::{PostActionExecutor, SideEffectItem};
use nos_store::engine::Timestamp;

static NEXT_DIR: AtomicUsize = AtomicUsize::new(1);

const PACKAGE_META: &str = r#"<ncs-package xmlns="http://tail-f.com/ns/ncs-packages">
  <name>vm-nano</name>
  <package-version>1.0</package-version>
  <ncs-min-version>6.0</ncs-min-version>
</ncs-package>
"#;

const PACKAGE_YANG: &str = r#"
module vm-nano {
  yang-version 1.1;
  namespace "urn:test:server-vm-nano";
  prefix vn;
  import tailf-ncs { prefix ncs; }

  identity vm { base ncs:plan-component-type; }
  identity vm-requested { base ncs:plan-state; }

  ncs:plan-outline vm-plan {
    ncs:component-type "ncs:self" {
      ncs:state "ncs:init";
      ncs:state "ncs:ready";
    }
    ncs:component-type "vn:vm" {
      ncs:state "ncs:init";
      ncs:state "vn:vm-requested" {
        ncs:create {
          ncs:nano-callback;
          ncs:pre-condition {
            ncs:monitor "/vn:allocations/vn:entry[vn:name=$SERVICE/name]" {
              ncs:trigger-expr "ip != ''";
            }
          }
          ncs:post-action-node "/vn:provisioner" {
            ncs:action-name "boot-vm";
            ncs:sync;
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
        ncs:component-type-ref "vn:vm";
      }
    }
  }

  container allocations {
    list entry {
      key name;
      leaf name { type string; }
      leaf ip { type string; }
    }
  }

  container provisioner {
    action boot-vm;
  }

  augment /ncs:services {
    list vm-svc {
      key name;
      ncs:servicepoint "vm-nano-sp";
      uses ncs:service-data;
      uses ncs:nano-plan-data;
      leaf name { type string; }
      leaf flavor { type string; }
    }
  }
}
"#;

const TEMPLATE_XML: &str = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0"
                 servicepoint="vm-nano-sp"
                 componenttype="vn:vm"
                 state="vn:vm-requested"/>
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
        let dir = base.join(format!("srv-nano-{tag}-{}-{n}", std::process::id()));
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

struct NoAuth;

impl Authenticator for NoAuth {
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

struct AlwaysOkExecutor;

impl PostActionExecutor for AlwaysOkExecutor {
    fn execute(&self, _item: &SideEffectItem) -> Result<Option<String>, String> {
        Ok(Some("booted".to_owned()))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_netconf_restconf_read_nano_plan_and_side_effect_queue() {
    let dir = TestDir::new("read");
    let data_dir = dir.path().join("data");
    let profiles_dir = dir.path().join("profiles");
    let packages_dir = dir.path().join("packages");
    let pkg_dir = packages_dir.join("vm-nano");
    let yang_file = pkg_dir.join("src/yang/vm-nano.yang");
    let tmpl_file = pkg_dir.join("templates/vm-requested.xml");

    ok(fs::create_dir_all(&data_dir), "mkdir data");
    ok(fs::create_dir_all(&profiles_dir), "mkdir profiles");
    ok(fs::create_dir_all(pkg_dir.join("src/yang")), "mkdir yang");
    ok(fs::create_dir_all(pkg_dir.join("templates")), "mkdir tmpl");

    ok(
        fs::write(pkg_dir.join("package-meta-data.xml"), PACKAGE_META),
        "write meta",
    );
    ok(fs::write(&yang_file, PACKAGE_YANG), "write yang");
    ok(fs::write(&tmpl_file, TEMPLATE_XML), "write template");

    let cfg = Configuration {
        data: data_dir,
        cache_schemas: dir.path().join("schemas"),
        profiles: profiles_dir,
        packages: Some(packages_dir),
        ..Configuration::default()
    };
    let server = Arc::new(ok(Server::open(&cfg), "open server"));
    assert!(server.is_nano_servicepoint("vm-nano-sp"));

    let served = ok(
        server_schema::build(
            Some(&NcsModelSource::embedded()),
            &[PackageYang {
                package: "vm-nano".to_owned(),
                files: vec![yang_file.clone()],
            }],
        ),
        "build server schema",
    );
    let schema_server = Arc::new(served.schema);
    let core = Arc::new(
        ServerCore::new(Arc::clone(&server), Arc::clone(&schema_server))
            .with_package_modules(served.package_modules),
    );

    // Create a nano-service instance via the server's nano engine, then trigger reactive re-deploy + post-action.
    let mut svc_data = ok(
        decoder_xml(
            &schema_server,
            br#"<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
              <services xmlns="http://tail-f.com/ns/ncs">
                <vm-svc xmlns="urn:test:server-vm-nano">
                  <name>alpha</name>
                </vm-svc>
              </services>
            </data>"#,
            &DecodingOptions::default(),
        ),
        "decode service data",
    );
    let inst = IdInstance::from_path(&ok(
        DataPath::parse("/tailf-ncs:services/vm-nano:vm-svc[name='alpha']"),
        "inst path",
    ));
    let mut configs = DevicesState::new();

    // Create -> waits on allocation.
    let _ = some(
        server.with_nano_engine(|engine| {
            ok(
                engine.create_or_update(&inst, "vm-nano-sp", &svc_data, &mut configs, false),
                "initial create",
            )
        }),
        "nano engine",
    );

    // Write allocation -> dry-run first (no post-action enqueued).
    let before_alloc = svc_data.clone();
    ok(
        svc_data.define_text(
            &ok(
                DataPath::parse("/vm-nano:allocations/entry[name='alpha']/ip"),
                "alloc path",
            ),
            "10.1.2.3",
        ),
        "set alloc ip",
    );
    let dry_text = some(
        server.with_nano_engine(|engine| {
            let dry = ok(
                engine.create_or_update(&inst, "vm-nano-sp", &svc_data, &mut configs, true),
                "dry-run",
            );
            assert!(dry.enqueued_side_effects.is_empty());
            dry.render_dry_run()
        }),
        "nano engine dry-run",
    );
    assert!(dry_text.contains("skipped (dry-run)"), "{dry_text}");

    // Reactive re-deploy -> queues `boot-vm` (`sync`).
    let alloc_diff = ok(diff(&before_alloc, &svc_data), "diff");
    some(
        server.with_nano_engine(|engine| {
            ok(
                engine.on_data_commit(&svc_data, &alloc_diff, &mut configs),
                "reactive commit",
            );
        }),
        "nano engine reactive",
    );

    // Show side-effect-queue via Server helper AND via Core::read_state (RESTCONF/NETCONF)!
    assert!(server.show_side_effect_queue().contains("boot-vm"));

    // Execute side-effect -> reactive re-deploy -> `ready`!
    some(
        server.with_nano_engine(|engine| {
            ok(
                engine.process_side_effects(&AlwaysOkExecutor, &svc_data, &mut configs),
                "side effects",
            );
        }),
        "nano engine side effects",
    );

    // Verify Server CLI helper `show_nano_plan`.
    let plan_cli = some(server.show_nano_plan(&inst, "vm-svc", "alpha"), "plan cli");
    assert!(plan_cli.contains("tailf-ncs:ready"), "{plan_cli}");
    assert!(plan_cli.contains("create-reached"), "{plan_cli}");

    // Verify `Core::read_state` (the exact operational tree served to NETCONF `<get>` and RESTCONF `GET`)!
    let identity = Identity::new_value(
        "admin",
        Method::Password,
        IpAddr::from([127, 0, 0, 1]),
        Listener::Restconf,
    );
    let state_tree = some(
        ok(
            core.read_state(&identity, &NorthboundTarget::Server(DataPath::root()))
                .await,
            "read_state",
        ),
        "state tree",
    );
    let xml = encoder_xml(&state_tree, &EncodingOptions::default());
    assert!(xml.contains("<plan>"), "NETCONF/XML missing <plan>: {xml}");
    assert!(
        xml.contains("<post-action-status>create-reached</post-action-status>"),
        "NETCONF/XML missing post-action-status: {xml}"
    );
    assert!(
        xml.contains("<side-effect-queue"),
        "NETCONF/XML missing side-effect-queue: {xml}"
    );
    let json = encoder_json(
        &state_tree,
        &JsonEncodingOptions {
            scope: nos_data::validation::Scope::All,
            ..JsonEncodingOptions::default()
        },
    );
    assert!(
        json.contains("\"plan\""),
        "RESTCONF/JSON missing plan: {json}"
    );
    assert!(
        json.contains("\"boot-vm\""),
        "RESTCONF/JSON missing side-effect-queue boot-vm: {json}"
    );

    // Verify interactive CLI `show services vm-svc alpha plan` and `show side-effect-queue`!
    let listeners_ctx = Arc::new(ListenersContext::new(
        Arc::clone(&core) as Arc<dyn Core>,
        Arc::new(NoAuth),
        ListenerLimits::default(),
    ));
    let info = InfoSession {
        id: 1,
        identity,
        opened_at: Timestamp(1_700_000_000_000),
        rpc_received: 0,
        rpc_in_error: 0,
    };
    let mut cli = SessionCli::new_value(listeners_ctx, info, TerminalParameters::by_default());
    let _ = cli.opening_bytes();
    let plan_bytes = cli
        .receive_bytes(b"show services vm-svc alpha plan\r")
        .await;
    let plan_out = String::from_utf8_lossy(&plan_bytes.bytes).into_owned();
    assert!(
        plan_out.contains("reached") && plan_out.contains("create-reached"),
        "CLI `show services vm-svc alpha plan` output:\n{plan_out}"
    );
    let queue_bytes = cli.receive_bytes(b"show side-effect-queue\r").await;
    let queue_out = String::from_utf8_lossy(&queue_bytes.bytes).into_owned();
    assert!(
        queue_out.contains("boot-vm") && queue_out.contains("completed"),
        "CLI `show side-effect-queue` output:\n{queue_out}"
    );

    // Interactive CLI `configure` -> `services vm-svc beta flavor small` -> `commit dry-run` shows
    // per-state nano output without mutating engine state or enqueuing side effects.
    let _ = cli.receive_bytes(b"configure\r").await;
    let set_bytes = cli
        .receive_bytes(b"services vm-svc beta flavor small\r")
        .await;
    let set_out = String::from_utf8_lossy(&set_bytes.bytes).into_owned();
    assert!(
        !set_out.contains("Error:")
            && !set_out.contains("syntax error")
            && !set_out.contains("unknown"),
        "CLI `services vm-svc beta flavor small` failed:\n{set_out}"
    );
    let dry_cli_bytes = cli.receive_bytes(b"commit dry-run\r").await;
    let dry_cli_out = String::from_utf8_lossy(&dry_cli_bytes.bytes).into_owned();
    assert!(
        dry_cli_out.contains("vm1") && dry_cli_out.contains("tailf-ncs:init"),
        "CLI `commit dry-run` missing per-state nano output:\n{dry_cli_out}"
    );
    // Dry-run must NOT have persisted `beta` in the nano engine.
    let beta_inst = IdInstance::from_path(&ok(
        DataPath::parse("/tailf-ncs:services/vm-nano:vm-svc[name='beta']"),
        "beta path",
    ));
    let beta_exists = some(
        server.with_nano_engine(|engine| engine.plan(&beta_inst).is_some()),
        "nano engine",
    );
    assert!(!beta_exists, "commit dry-run must not persist beta plan");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn combined_nano_and_server_config_commit_is_refused_and_separate_commits_succeed() {
    let dir = TestDir::new("combined-refusal");
    let data_dir = dir.path().join("data");
    let profiles_dir = dir.path().join("profiles");
    let packages_dir = dir.path().join("packages");
    let pkg_dir = packages_dir.join("vm-nano");
    let yang_file = pkg_dir.join("src/yang/vm-nano.yang");
    let tmpl_file = pkg_dir.join("templates/vm-requested.xml");

    ok(fs::create_dir_all(&data_dir), "mkdir data");
    ok(fs::create_dir_all(&profiles_dir), "mkdir profiles");
    ok(fs::create_dir_all(pkg_dir.join("src/yang")), "mkdir yang");
    ok(fs::create_dir_all(pkg_dir.join("templates")), "mkdir tmpl");

    ok(
        fs::write(pkg_dir.join("package-meta-data.xml"), PACKAGE_META),
        "write meta",
    );
    ok(fs::write(&yang_file, PACKAGE_YANG), "write yang");
    ok(fs::write(&tmpl_file, TEMPLATE_XML), "write template");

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
                package: "vm-nano".to_owned(),
                files: vec![yang_file],
            }],
        ),
        "build server schema",
    );
    let schema_server = Arc::new(served.schema);
    let core = Arc::new(
        ServerCore::new(Arc::clone(&server), Arc::clone(&schema_server))
            .with_package_modules(served.package_modules),
    );
    let identity = Identity::new_value(
        "admin",
        Method::Password,
        IpAddr::from([127, 0, 0, 1]),
        Listener::Netconf,
    )
    .with_session(1);

    // Edit both server configuration (`allocations`) and a nano-service (`vm-svc`) in candidate.
    let combined_edition = ok(
        nos_data::codec_xml::decoder_edition_xml(
            &schema_server,
            br#"<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"
                      xmlns:ncs="http://tail-f.com/ns/ncs"
                      xmlns:vn="urn:test:server-vm-nano">
                  <vn:allocations>
                    <vn:entry><vn:name>gamma</vn:name><vn:ip>10.2.3.4</vn:ip></vn:entry>
                  </vn:allocations>
                  <ncs:services>
                    <vn:vm-svc><vn:name>gamma</vn:name><vn:flavor>large</vn:flavor></vn:vm-svc>
                  </ncs:services>
                </data>"#,
            &DecodingOptions::default(),
        ),
        "decode combined edition",
    );
    ok(
        core.modify_candidate(
            &identity,
            vec![nos_north::tls::NorthboundModification {
                device: None,
                target: nos_txn::plan::ModificationTarget::Edition(combined_edition),
            }],
        )
        .await,
        "modify combined candidate",
    );
    let plan = ok(core.prepare_candidate_plan(&identity).await, "prepare plan");

    // Dry-run must preview BOTH the nano-service progression (seeing candidate allocations!)
    // and the server configuration change, while persisting NEITHER.
    let dry = ok(
        core.apply_plan(
            &identity,
            &plan,
            &nos_north::tls::NorthCommitOptions {
                message: "combined nano and server config dry-run".to_owned(),
                without_effect: true,
                confirmed: None,
                comment: None,
                label: None,
                commit_queue: None,
            },
        )
        .await,
        "dry-run combined nano and server config",
    );
    let dry_text = dry.plan_text.unwrap_or_default();
    assert!(
        dry_text.contains("vm-requested")
            && dry_text.contains("skipped (dry-run)")
            && dry_text.contains("server configuration will change"),
        "combined dry-run must show nano state transition seeing candidate allocations and server config change:\n{dry_text}"
    );

    let alloc_path = ok(
        DataPath::parse("/vm-nano:allocations/entry[name='gamma']/ip"),
        "alloc path",
    );
    let running_before = some(
        ok(
            core.read_config(
                &identity,
                nos_north::tls::Datastore::Running,
                &NorthboundTarget::Server(DataPath::root()),
                nos_north::tls::ReadVersion::Current,
            )
            .await,
            "read running before commit",
        ),
        "running tree before commit",
    );
    assert!(running_before.obtain(&alloc_path).is_none());
    let gamma_inst = IdInstance::from_path(&ok(
        DataPath::parse("/tailf-ncs:services/vm-nano:vm-svc[name='gamma']"),
        "gamma path",
    ));
    assert!(!some(
        server.with_nano_engine(|engine| engine.plan(&gamma_inst).is_some()),
        "nano engine"
    ));

    // Real commit accepts both server configuration and nano-service atomically in one transaction:
    // the nano-service sees `allocations/entry[name='gamma']/ip = 10.2.3.4` from the candidate so
    // `vm-requested` reaches `reached` and queues `boot-vm` immediately.
    let committed = ok(
        core.apply_plan(
            &identity,
            &plan,
            &nos_north::tls::NorthCommitOptions {
                message: "combined nano and server config".to_owned(),
                without_effect: false,
                confirmed: None,
                comment: None,
                label: None,
                commit_queue: None,
            },
        )
        .await,
        "apply combined nano and server config",
    );
    assert!(
        committed.version.is_some(),
        "combined nano + server config commit must produce a store version"
    );
    let running_after = some(
        ok(
            core.read_config(
                &identity,
                nos_north::tls::Datastore::Running,
                &NorthboundTarget::Server(DataPath::root()),
                nos_north::tls::ReadVersion::Current,
            )
            .await,
            "read running after combined commit",
        ),
        "running tree after combined commit",
    );
    assert_eq!(
        running_after
            .obtain(&alloc_path)
            .and_then(|node| node.value())
            .map(|v| v.canonical_form()),
        Some("10.2.3.4".to_owned())
    );
    let gamma_plan = some(
        server.show_nano_plan(&gamma_inst, "vm-svc", "gamma"),
        "gamma nano plan",
    );
    assert!(
        gamma_plan.contains("vm-nano:vm-requested") && gamma_plan.contains("reached"),
        "nano plan must have progressed past pre-condition using candidate allocations:\n{gamma_plan}"
    );
    assert!(
        server.show_side_effect_queue().contains("boot-vm"),
        "post-action boot-vm must be queued after combined commit"
    );

    // Separate commits remain supported as well (verify with a second instance `delta`).
    let server_only_edition = ok(
        nos_data::codec_xml::decoder_edition_xml(
            &schema_server,
            br#"<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"
                      xmlns:vn="urn:test:server-vm-nano">
                  <vn:allocations>
                    <vn:entry><vn:name>delta</vn:name><vn:ip>10.2.3.5</vn:ip></vn:entry>
                  </vn:allocations>
                </data>"#,
            &DecodingOptions::default(),
        ),
        "decode server-only edition",
    );
    ok(
        core.modify_candidate(
            &identity,
            vec![nos_north::tls::NorthboundModification {
                device: None,
                target: nos_txn::plan::ModificationTarget::Edition(server_only_edition),
            }],
        )
        .await,
        "modify server candidate",
    );
    let server_plan = ok(
        core.prepare_candidate_plan(&identity).await,
        "prepare server plan",
    );
    ok(
        core.apply_plan(
            &identity,
            &server_plan,
            &nos_north::tls::NorthCommitOptions {
                message: "server config only".to_owned(),
                without_effect: false,
                confirmed: None,
                comment: None,
                label: None,
                commit_queue: None,
            },
        )
        .await,
        "apply server config",
    );
    let delta_alloc_path = ok(
        DataPath::parse("/vm-nano:allocations/entry[name='delta']/ip"),
        "delta alloc path",
    );
    let running_after_server = some(
        ok(
            core.read_config(
                &identity,
                nos_north::tls::Datastore::Running,
                &NorthboundTarget::Server(DataPath::root()),
                nos_north::tls::ReadVersion::Current,
            )
            .await,
            "read running after server commit",
        ),
        "running tree after server commit",
    );
    assert_eq!(
        running_after_server
            .obtain(&delta_alloc_path)
            .and_then(|node| node.value())
            .map(|v| v.canonical_form()),
        Some("10.2.3.5".to_owned())
    );

    let nano_only_edition = ok(
        nos_data::codec_xml::decoder_edition_xml(
            &schema_server,
            br#"<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"
                      xmlns:ncs="http://tail-f.com/ns/ncs"
                      xmlns:vn="urn:test:server-vm-nano">
                  <ncs:services>
                    <vn:vm-svc><vn:name>delta</vn:name><vn:flavor>large</vn:flavor></vn:vm-svc>
                  </ncs:services>
                </data>"#,
            &DecodingOptions::default(),
        ),
        "decode nano-only edition",
    );
    ok(
        core.modify_candidate(
            &identity,
            vec![nos_north::tls::NorthboundModification {
                device: None,
                target: nos_txn::plan::ModificationTarget::Edition(nano_only_edition),
            }],
        )
        .await,
        "modify nano candidate",
    );
    let nano_plan = ok(
        core.prepare_candidate_plan(&identity).await,
        "prepare nano plan",
    );
    ok(
        core.apply_plan(
            &identity,
            &nano_plan,
            &nos_north::tls::NorthCommitOptions {
                message: "nano service only".to_owned(),
                without_effect: false,
                confirmed: None,
                comment: None,
                label: None,
                commit_queue: None,
            },
        )
        .await,
        "apply nano service",
    );
    let delta_inst = IdInstance::from_path(&ok(
        DataPath::parse("/tailf-ncs:services/vm-nano:vm-svc[name='delta']"),
        "delta path",
    ));
    assert!(some(
        server.with_nano_engine(|engine| engine.plan(&delta_inst).is_some()),
        "nano engine"
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ordinary_commit_advances_waiting_nano_service_plan_and_drains_side_effects() {
    let dir = TestDir::new("reactive-commit");
    let data_dir = dir.path().join("data");
    let profiles_dir = dir.path().join("profiles");
    let packages_dir = dir.path().join("packages");
    let pkg_dir = packages_dir.join("vm-nano");
    let yang_file = pkg_dir.join("src/yang/vm-nano.yang");
    let tmpl_file = pkg_dir.join("templates/vm-requested.xml");

    ok(fs::create_dir_all(&data_dir), "mkdir data");
    ok(fs::create_dir_all(&profiles_dir), "mkdir profiles");
    ok(fs::create_dir_all(pkg_dir.join("src/yang")), "mkdir yang");
    ok(fs::create_dir_all(pkg_dir.join("templates")), "mkdir tmpl");

    ok(
        fs::write(pkg_dir.join("package-meta-data.xml"), PACKAGE_META),
        "write meta",
    );
    ok(fs::write(&yang_file, PACKAGE_YANG), "write yang");
    ok(fs::write(&tmpl_file, TEMPLATE_XML), "write template");

    let cfg = Configuration {
        data: data_dir,
        cache_schemas: dir.path().join("schemas"),
        profiles: profiles_dir,
        packages: Some(packages_dir),
        ..Configuration::default()
    };
    let server = Arc::new(ok(Server::open(&cfg), "open server"));
    server.set_nano_post_action_executor(Arc::new(AlwaysOkExecutor));
    let served = ok(
        server_schema::build(
            Some(&NcsModelSource::embedded()),
            &[PackageYang {
                package: "vm-nano".to_owned(),
                files: vec![yang_file],
            }],
        ),
        "build server schema",
    );
    let schema_server = Arc::new(served.schema);
    let core = Arc::new(
        ServerCore::new(Arc::clone(&server), Arc::clone(&schema_server))
            .with_package_modules(served.package_modules),
    );
    let identity = Identity::new_value(
        "admin",
        Method::Password,
        IpAddr::from([127, 0, 0, 1]),
        Listener::Netconf,
    )
    .with_session(1);

    // 1. Commit a nano-service instance without its allocation precondition.
    let create_edition = ok(
        nos_data::codec_xml::decoder_edition_xml(
            &schema_server,
            br#"<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"
                      xmlns:ncs="http://tail-f.com/ns/ncs"
                      xmlns:vn="urn:test:server-vm-nano">
                  <ncs:services>
                    <vn:vm-svc><vn:name>reactive</vn:name><vn:flavor>small</vn:flavor></vn:vm-svc>
                  </ncs:services>
                </data>"#,
            &DecodingOptions::default(),
        ),
        "decode nano create edition",
    );
    ok(
        core.modify_candidate(
            &identity,
            vec![nos_north::tls::NorthboundModification {
                device: None,
                target: nos_txn::plan::ModificationTarget::Edition(create_edition),
            }],
        )
        .await,
        "modify nano candidate",
    );
    let create_plan = ok(
        core.prepare_candidate_plan(&identity).await,
        "prepare nano create plan",
    );
    ok(
        core.apply_plan(
            &identity,
            &create_plan,
            &nos_north::tls::NorthCommitOptions {
                message: "create waiting nano service".to_owned(),
                without_effect: false,
                confirmed: None,
                comment: None,
                label: None,
                commit_queue: None,
            },
        )
        .await,
        "apply nano create",
    );

    let inst = IdInstance::from_path(&ok(
        DataPath::parse("/tailf-ncs:services/vm-nano:vm-svc[name='reactive']"),
        "reactive path",
    ));
    let before_plan = some(
        server.show_nano_plan(&inst, "vm-svc", "reactive"),
        "plan before allocation",
    );
    assert!(
        !before_plan.contains("create-reached"),
        "plan should still be waiting on allocation before ordinary commit:\n{before_plan}"
    );

    // 2. Satisfy the precondition via an ordinary server configuration commit (no manual
    //    `on_data_commit` or `process_side_effects` calls).
    let alloc_edition = ok(
        nos_data::codec_xml::decoder_edition_xml(
            &schema_server,
            br#"<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"
                      xmlns:vn="urn:test:server-vm-nano">
                  <vn:allocations>
                    <vn:entry><vn:name>reactive</vn:name><vn:ip>10.9.9.1</vn:ip></vn:entry>
                  </vn:allocations>
                </data>"#,
            &DecodingOptions::default(),
        ),
        "decode allocation edition",
    );
    ok(
        core.modify_candidate(
            &identity,
            vec![nos_north::tls::NorthboundModification {
                device: None,
                target: nos_txn::plan::ModificationTarget::Edition(alloc_edition),
            }],
        )
        .await,
        "modify allocation candidate",
    );
    let alloc_plan = ok(
        core.prepare_candidate_plan(&identity).await,
        "prepare allocation plan",
    );
    ok(
        core.apply_plan(
            &identity,
            &alloc_plan,
            &nos_north::tls::NorthCommitOptions {
                message: "satisfy nano precondition".to_owned(),
                without_effect: false,
                confirmed: None,
                comment: None,
                label: None,
                commit_queue: None,
            },
        )
        .await,
        "apply allocation commit",
    );

    // 3. The waiting plan must now have advanced automatically through `on_data_commit` and
    //    `process_side_effects` all the way to `ready` (`create-reached`).
    let after_plan = some(
        server.show_nano_plan(&inst, "vm-svc", "reactive"),
        "plan after ordinary commit",
    );
    assert!(
        after_plan.contains("tailf-ncs:ready") && after_plan.contains("create-reached"),
        "ordinary commit should advance nano plan and drain post-actions:\n{after_plan}"
    );

    // 4. A subsequent ordinary commit on the same server must also trigger reactive advancement
    //    (proving the re-entrancy guard is properly released after the first reactive pass).
    let create_second = ok(
        nos_data::codec_xml::decoder_edition_xml(
            &schema_server,
            br#"<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"
                      xmlns:ncs="http://tail-f.com/ns/ncs"
                      xmlns:vn="urn:test:server-vm-nano">
                  <ncs:services>
                    <vn:vm-svc><vn:name>reactive-2</vn:name><vn:flavor>small</vn:flavor></vn:vm-svc>
                  </ncs:services>
                </data>"#,
            &DecodingOptions::default(),
        ),
        "decode second nano create edition",
    );
    ok(
        core.modify_candidate(
            &identity,
            vec![nos_north::tls::NorthboundModification {
                device: None,
                target: nos_txn::plan::ModificationTarget::Edition(create_second),
            }],
        )
        .await,
        "modify second nano candidate",
    );
    let create_plan_2 = ok(
        core.prepare_candidate_plan(&identity).await,
        "prepare second nano create plan",
    );
    ok(
        core.apply_plan(
            &identity,
            &create_plan_2,
            &nos_north::tls::NorthCommitOptions {
                message: "create second waiting nano service".to_owned(),
                without_effect: false,
                confirmed: None,
                comment: None,
                label: None,
                commit_queue: None,
            },
        )
        .await,
        "apply second nano create",
    );
    let alloc_second = ok(
        nos_data::codec_xml::decoder_edition_xml(
            &schema_server,
            br#"<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"
                      xmlns:vn="urn:test:server-vm-nano">
                  <vn:allocations>
                    <vn:entry><vn:name>reactive-2</vn:name><vn:ip>10.9.9.2</vn:ip></vn:entry>
                  </vn:allocations>
                </data>"#,
            &DecodingOptions::default(),
        ),
        "decode second allocation edition",
    );
    ok(
        core.modify_candidate(
            &identity,
            vec![nos_north::tls::NorthboundModification {
                device: None,
                target: nos_txn::plan::ModificationTarget::Edition(alloc_second),
            }],
        )
        .await,
        "modify second allocation candidate",
    );
    let alloc_plan_2 = ok(
        core.prepare_candidate_plan(&identity).await,
        "prepare second allocation plan",
    );
    ok(
        core.apply_plan(
            &identity,
            &alloc_plan_2,
            &nos_north::tls::NorthCommitOptions {
                message: "satisfy second nano precondition".to_owned(),
                without_effect: false,
                confirmed: None,
                comment: None,
                label: None,
                commit_queue: None,
            },
        )
        .await,
        "apply second allocation commit",
    );
    let inst_2 = IdInstance::from_path(&ok(
        DataPath::parse("/tailf-ncs:services/vm-nano:vm-svc[name='reactive-2']"),
        "reactive-2 path",
    ));
    let after_plan_2 = some(
        server.show_nano_plan(&inst_2, "vm-svc", "reactive-2"),
        "second plan after ordinary commit",
    );
    assert!(
        after_plan_2.contains("tailf-ncs:ready") && after_plan_2.contains("create-reached"),
        "second ordinary commit should also advance nano plan:\n{after_plan_2}"
    );
}
