//! Integration tests for `WP-F1-1`: per-session private candidate datastores, 3-way rebase with
//! conflict detection and secret masking, CLI exclusive disconnect cleanup, `DryRunPreviewFormat::Cli`,
//! and historical `ReadVersion::Commit` server reads.

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use nos_compat::loader::{ConfigLoader, Loader};
    use nos_compat::ncs_models::NcsModelSource;
    use nos_data::merge::{Edition, OperationKind};
    use nos_data::path::DataPath;
    use nos_data::tree::DataTree;
    use nos_data::value::DataValue;
    use nos_north::cli_interactive::session::SessionCli;
    use nos_north::errors::{ErrorLabel, NorthError};
    use nos_north::netconf_server::session::TerminalParameters;
    use nos_north::sensitive::MASK;
    use nos_north::tls::{
        Authenticator, Core, Datastore, DryRunPreviewFormat, Identity, InfoSession, Listener,
        ListenerLimits, ListenersContext, Method, NorthCommitOptions, NorthboundModification,
        NorthboundTarget, ReadVersion,
    };
    use nos_server::assembly::{Server, ServerCore};
    use nos_server::config::Configuration;
    use nos_server::server_schema;
    use nos_store::engine::{CommitNumber, DeviceId, Timestamp};
    use nos_testkit::sim_netconf::{
        Authentication, ConfigSimulator, ModuleYang, Simulator, SimulatorHandle,
    };
    use nos_testkit::sim_store::{LightSchema, NodeXml};
    use nos_txn::plan::ModificationTarget;

    static NEXT_BENCH: AtomicUsize = AtomicUsize::new(0);

    const DEVICE_MODULE: &str = r#"module example-device-vlan {
  yang-version 1.1;
  namespace "urn:example:device-vlan";
  prefix dvlan;
  revision 2026-11-17;
  typedef encrypted-string { type string; }
  container vlans {
    list vlan {
      key "vlan-id";
      leaf vlan-id { type uint16 { range "1..4094"; } }
      leaf name { type string; }
      leaf port { type string; }
      leaf auth-secret { type encrypted-string; }
    }
  }
}
"#;

    const DEVICE_PROFILE: &str = r#"name: f1-sim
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

    struct PrivateBench {
        core: Arc<ServerCore>,
        _simulator: SimulatorHandle,
        folder: PathBuf,
    }

    impl Drop for PrivateBench {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.folder);
        }
    }

    fn cli_id(user: &str, session: u32) -> Identity {
        Identity::new_value(
            user,
            Method::Password,
            IpAddr::from([127, 0, 0, 1]),
            Listener::Cli,
        )
        .with_session(session)
    }

    async fn setup_bench() -> PrivateBench {
        let idx = NEXT_BENCH.fetch_add(1, Ordering::SeqCst);
        let folder = std::env::temp_dir().join(format!("nos-f1-priv-{}-{idx}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        let profiles = folder.join("profils");
        std::fs::create_dir_all(profiles.join("f1-sim")).expect("profiles dir");
        std::fs::write(
            profiles.join("registre.yaml"),
            "version_format: 1\nprofiles:\n  f1-sim:\n    level: communautaire\n",
        )
        .expect("registry yaml");
        std::fs::write(profiles.join("f1-sim/profil.yaml"), DEVICE_PROFILE).expect("profile yaml");

        let user = std::env::var("CARGO_PKG_NAME").expect("user var");
        let secret = std::env::var("CARGO_MANIFEST_DIR").expect("secret var");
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
    .expect("light schema");
        sim.capabilities_additional.push(
            "urn:example:device-vlan?module=example-device-vlan&revision=2026-11-17".to_owned(),
        );
        sim.modules.push(ModuleYang {
            name: "example-device-vlan".to_owned(),
            revision: "2026-11-17".to_owned(),
            namespace_names: "urn:example:device-vlan".to_owned(),
            text: DEVICE_MODULE.to_owned(),
        });
        sim.config_initial = Some(Arc::new(
        NodeXml::parse(&format!(
            "<data xmlns=\"{BASE_NS}\"><vlans xmlns=\"urn:example:device-vlan\"><vlan><vlan-id>100</vlan-id><name>initial</name></vlan></vlans></data>"
        ))
        .expect("initial xml"),
    ));
        let simulator = Simulator::start(sim).await.expect("simulator start");

        let configuration = Configuration {
            data: folder.join("data"),
            cache_schemas: folder.join("schemas"),
            profiles,
            ..Configuration::default()
        };
        let server = Arc::new(Server::open(&configuration).expect("open server"));
        let packages = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../testbed/configs/lsa/packages-lower");
        let loader = Arc::new(Loader::new(ConfigLoader {
            state_directory: folder.join("state"),
            ..ConfigLoader::default()
        }));
        loader
            .do_load(std::slice::from_ref(&packages))
            .await
            .expect("load packages");
        server.attach_loader_j6(loader);
        server
            .load_package_services(&packages)
            .expect("load services");
        let extra_yang = folder.join("example-device-vlan.yang");
        std::fs::write(&extra_yang, DEVICE_MODULE).expect("write device yang");
        let mut pkg_yangs = server.package_yang_files();
        pkg_yangs.push(server_schema::PackageYang {
            package: "f1-device-vlan".to_owned(),
            files: vec![extra_yang],
        });
        let served = server_schema::build(Some(&NcsModelSource::embedded()), &pkg_yangs)
            .expect("build server schema");
        let core = Arc::new(
            ServerCore::new(Arc::clone(&server), Arc::new(served.schema))
                .with_package_modules(served.package_modules),
        );
        let core_dyn: Arc<dyn Core> = core.clone();
        let context = Arc::new(ListenersContext::new(
            core_dyn,
            Arc::new(NoAuth),
            ListenerLimits::default(),
        ));

        let info = InfoSession {
            id: 1,
            identity: cli_id("bootstrap", 1),
            opened_at: Timestamp(0),
            rpc_received: 0,
            rpc_in_error: 0,
        };
        let mut cli = SessionCli::new_value(context, info, TerminalParameters::by_default());
        let _ = cli.opening_bytes();
        let port = simulator.address().port();
        for line in [
            "configure".to_owned(),
            "devices device r1 address 127.0.0.1".to_owned(),
            format!("devices device r1 port {port}"),
            "devices device r1 profile f1-sim".to_owned(),
            "devices device r1 credentials CARGO_PKG_NAME CARGO_MANIFEST_DIR".to_owned(),
            "commit".to_owned(),
            "devices device r1 ssh fetch-host-keys".to_owned(),
            "devices device r1 sync-from".to_owned(),
            "exit".to_owned(),
        ] {
            let out = cli.receive_bytes(format!("{line}\r").as_bytes()).await;
            let text = String::from_utf8_lossy(&out.bytes);
            assert!(!text.contains("Error:"), "{line}: {text}");
        }

        PrivateBench {
            core,
            _simulator: simulator,
            folder,
        }
    }

    async fn edit_device_leaf(
        core: &ServerCore,
        identity: &Identity,
        device: &str,
        path_str: &str,
        value: &str,
    ) {
        let dev_id = DeviceId::new(device).expect("device id");
        let schema = core.schema_device(&dev_id).await.expect("device schema");
        let path = DataPath::parse(path_str).expect("valid path");
        let mut tmp = DataTree::new(Arc::clone(&schema));
        tmp.define_text(&path, value).expect("define leaf");
        let val: DataValue = tmp
            .obtain(&path)
            .and_then(|v| v.value().cloned())
            .expect("leaf value");
        let mut edition = Edition::new_value(schema);
        edition
            .add(&path, Some(OperationKind::Merge), Some(val), None)
            .expect("add edition");
        core.modify_candidate(
            identity,
            vec![NorthboundModification {
                device: Some(dev_id),
                target: ModificationTarget::Edition(edition),
            }],
        )
        .await
        .expect("modify_candidate");
    }

    async fn read_leaf(
        core: &ServerCore,
        identity: &Identity,
        ds: Datastore,
        device: &str,
        path_str: &str,
    ) -> Option<String> {
        let dev_id = DeviceId::new(device).expect("device id");
        let target = NorthboundTarget::Device {
            id: dev_id,
            path: DataPath::root(),
        };
        let tree = core
            .read_config(identity, ds, &target, ReadVersion::Current)
            .await
            .expect("read_config")?;
        let p = DataPath::parse(path_str).expect("path");
        tree.obtain(&p)
            .and_then(|v| v.value())
            .map(DataValue::canonical_form)
    }

    #[tokio::test]
    async fn disjoint_private_candidates_isolate_edits_and_auto_rebase_on_commit() {
        let bench = setup_bench().await;
        let alice = cli_id("alice", 10);
        let bob = cli_id("bob", 11);
        let observer = cli_id("carol", 12);

        bench
            .core
            .open_private_candidate(&alice)
            .await
            .expect("alice open private");
        bench
            .core
            .open_private_candidate(&bob)
            .await
            .expect("bob open private");

        edit_device_leaf(
            &bench.core,
            &alice,
            "r1",
            "/example-device-vlan:vlans/vlan[vlan-id='10']/name",
            "alice-net",
        )
        .await;
        edit_device_leaf(
            &bench.core,
            &bob,
            "r1",
            "/example-device-vlan:vlans/vlan[vlan-id='20']/name",
            "bob-net",
        )
        .await;

        // Complete isolation: Alice sees only vlan 10, Bob sees only vlan 20, shared candidate sees neither.
        assert_eq!(
            read_leaf(
                &bench.core,
                &alice,
                Datastore::Candidate,
                "r1",
                "/example-device-vlan:vlans/vlan[vlan-id='10']/name"
            )
            .await
            .as_deref(),
            Some("alice-net")
        );
        assert_eq!(
            read_leaf(
                &bench.core,
                &alice,
                Datastore::Candidate,
                "r1",
                "/example-device-vlan:vlans/vlan[vlan-id='20']/name"
            )
            .await,
            None
        );
        assert_eq!(
            read_leaf(
                &bench.core,
                &observer,
                Datastore::Candidate,
                "r1",
                "/example-device-vlan:vlans/vlan[vlan-id='10']/name"
            )
            .await,
            None
        );

        // Alice commits first.
        let plan_a = bench
            .core
            .prepare_candidate_plan(&alice)
            .await
            .expect("alice plan");
        bench
            .core
            .apply_plan(&alice, &plan_a, &NorthCommitOptions::new_items("alice"))
            .await
            .expect("alice commit");

        // Bob commits second without manual rebase: automatic 3-way merge onto Alice's commit!
        let plan_b = bench
            .core
            .prepare_candidate_plan(&bob)
            .await
            .expect("bob auto-rebased plan");
        bench
            .core
            .apply_plan(&bob, &plan_b, &NorthCommitOptions::new_items("bob"))
            .await
            .expect("bob commit");

        // Both VLANs exist in running!
        assert_eq!(
            read_leaf(
                &bench.core,
                &observer,
                Datastore::Running,
                "r1",
                "/example-device-vlan:vlans/vlan[vlan-id='10']/name"
            )
            .await
            .as_deref(),
            Some("alice-net")
        );
        assert_eq!(
            read_leaf(
                &bench.core,
                &observer,
                Datastore::Running,
                "r1",
                "/example-device-vlan:vlans/vlan[vlan-id='20']/name"
            )
            .await
            .as_deref(),
            Some("bob-net")
        );

        bench
            .core
            .close_private_candidate(&alice)
            .await
            .expect("close alice");
        bench
            .core
            .close_private_candidate(&bob)
            .await
            .expect("close bob");
    }

    #[tokio::test]
    async fn conflicting_private_candidates_mask_secrets_and_rebase_after_resolution() {
        let bench = setup_bench().await;
        let alice = cli_id("alice", 20);
        let bob = cli_id("bob", 21);

        bench
            .core
            .open_private_candidate(&alice)
            .await
            .expect("alice private");
        bench
            .core
            .open_private_candidate(&bob)
            .await
            .expect("bob private");

        // Both modify vlan 100's secret and name differently; Bob also adds disjoint vlan 30.
        edit_device_leaf(
            &bench.core,
            &alice,
            "r1",
            "/example-device-vlan:vlans/vlan[vlan-id='100']/auth-secret",
            "alice-top-secret",
        )
        .await;
        edit_device_leaf(
            &bench.core,
            &bob,
            "r1",
            "/example-device-vlan:vlans/vlan[vlan-id='100']/auth-secret",
            "bob-top-secret",
        )
        .await;
        edit_device_leaf(
            &bench.core,
            &bob,
            "r1",
            "/example-device-vlan:vlans/vlan[vlan-id='30']/name",
            "bob-vlan-30",
        )
        .await;

        let plan_a = bench
            .core
            .prepare_candidate_plan(&alice)
            .await
            .expect("alice plan");
        bench
            .core
            .apply_plan(&alice, &plan_a, &NorthCommitOptions::new_items("alice"))
            .await
            .expect("alice commit");

        // Bob's explicit rebase reports the conflict with masked values (no secret in clear!).
        let report = bench
            .core
            .rebase_private_candidate(&bob)
            .await
            .expect("rebase call");
        assert_eq!(report.conflicts.len(), 1);
        assert!(report.conflicts[0].path.contains("auth-secret"));
        assert_eq!(report.conflicts[0].running_value.as_deref(), Some(MASK));
        assert_eq!(report.conflicts[0].candidate_value.as_deref(), Some(MASK));

        // Bob's commit attempt also fails with masked conflict message.
        let err = bench
            .core
            .prepare_candidate_plan(&bob)
            .await
            .expect_err("conflict refuses commit");
        let msg = err.to_string();
        assert!(!msg.contains("alice-top-secret"), "leaked: {msg}");
        assert!(!msg.contains("bob-top-secret"), "leaked: {msg}");
        assert!(msg.contains(MASK), "{msg}");
        assert!(msg.contains("compare running"), "{msg}");

        // Bob aligns conflicting leaf to running ("alice-top-secret") while keeping vlan 30.
        edit_device_leaf(
            &bench.core,
            &bob,
            "r1",
            "/example-device-vlan:vlans/vlan[vlan-id='100']/auth-secret",
            "alice-top-secret",
        )
        .await;
        let report_ok = bench
            .core
            .rebase_private_candidate(&bob)
            .await
            .expect("rebase after revert");
        assert!(report_ok.conflicts.is_empty());
        assert_eq!(report_ok.rebased_targets, 1);

        let plan_b = bench
            .core
            .prepare_candidate_plan(&bob)
            .await
            .expect("bob plan after rebase");
        bench
            .core
            .apply_plan(&bob, &plan_b, &NorthCommitOptions::new_items("bob"))
            .await
            .expect("bob commit after rebase");

        assert_eq!(
            read_leaf(
                &bench.core,
                &alice,
                Datastore::Running,
                "r1",
                "/example-device-vlan:vlans/vlan[vlan-id='30']/name"
            )
            .await
            .as_deref(),
            Some("bob-vlan-30")
        );
    }

    #[tokio::test]
    async fn exclusive_cli_disconnect_discards_dirty_shared_candidate_and_releases_lock() {
        let bench = setup_bench().await;
        let alice = cli_id("alice", 30);
        let bob = cli_id("bob", 31);

        bench
            .core
            .set_lock(&alice, Datastore::Candidate)
            .await
            .expect("alice locks candidate");
        bench
            .core
            .register_exclusive_cli(&alice, true)
            .await
            .expect("register exclusive");

        edit_device_leaf(
            &bench.core,
            &alice,
            "r1",
            "/example-device-vlan:vlans/vlan[vlan-id='999']/name",
            "dirty-exclusive",
        )
        .await;

        // Bob is blocked from locking candidate AND from opening a private candidate while Alice is exclusive.
        let err_lock = bench
            .core
            .set_lock(&bob, Datastore::Candidate)
            .await
            .expect_err("bob lock denied");
        assert!(matches!(
            err_lock,
            NorthError::Protocol {
                label: ErrorLabel::LockDenied,
                ..
            }
        ));
        let err_priv = bench
            .core
            .open_private_candidate(&bob)
            .await
            .expect_err("bob private denied during exclusive maintenance");
        assert!(
            err_priv.to_string().contains("alice"),
            "expected lock holder name: {err_priv}"
        );

        // Simulate sudden SSH disconnect of Alice's session 30.
        bench
            .core
            .session_terminated(30)
            .await
            .expect("session_terminated");

        // Shared candidate was scrubbed clean and Bob can immediately take exclusive lock!
        assert_eq!(
            read_leaf(
                &bench.core,
                &bob,
                Datastore::Candidate,
                "r1",
                "/example-device-vlan:vlans/vlan[vlan-id='999']/name"
            )
            .await,
            None
        );
        bench
            .core
            .set_lock(&bob, Datastore::Candidate)
            .await
            .expect("bob acquires exclusive lock after alice disconnect");
    }

    #[tokio::test]
    async fn preview_plan_cli_native_xml_masks_secrets_and_historical_server_read_works() {
        let bench = setup_bench().await;
        let alice = cli_id("alice", 40);

        // Record commit before adding vlan 50 so we can test historical server read.
        edit_device_leaf(
            &bench.core,
            &alice,
            "r1",
            "/example-device-vlan:vlans/vlan[vlan-id='40']/name",
            "v40-first",
        )
        .await;
        let p1 = bench.core.prepare_candidate_plan(&alice).await.expect("p1");
        let c1 = bench
            .core
            .apply_plan(&alice, &p1, &NorthCommitOptions::new_items("c1"))
            .await
            .expect("c1")
            .version
            .expect("c1 version");

        // Open private candidate and stage a change with a sensitive leaf.
        bench
            .core
            .open_private_candidate(&alice)
            .await
            .expect("open private");
        edit_device_leaf(
            &bench.core,
            &alice,
            "r1",
            "/example-device-vlan:vlans/vlan[vlan-id='50']/name",
            "v50-preview",
        )
        .await;
        edit_device_leaf(
            &bench.core,
            &alice,
            "r1",
            "/example-device-vlan:vlans/vlan[vlan-id='50']/auth-secret",
            "super-secret-value-50",
        )
        .await;

        let plan = bench
            .core
            .prepare_candidate_plan(&alice)
            .await
            .expect("preview plan");
        for fmt in [
            DryRunPreviewFormat::Cli,
            DryRunPreviewFormat::Native,
            DryRunPreviewFormat::Xml,
        ] {
            let items = bench
                .core
                .preview_plan(&alice, &plan, fmt)
                .await
                .expect("preview_plan ok")
                .expect("structured preview");
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].name, "r1");
            assert!(
                !items[0].data.contains("super-secret-value-50"),
                "secret leaked in {fmt:?}: {}",
                items[0].data
            );
            assert!(
                items[0].data.contains(MASK),
                "mask missing in {fmt:?}: {}",
                items[0].data
            );
            assert!(items[0].data.contains("v50-preview"), "{}", items[0].data);
        }

        // Running was NOT modified by preview_plan.
        assert_eq!(
            read_leaf(
                &bench.core,
                &alice,
                Datastore::Running,
                "r1",
                "/example-device-vlan:vlans/vlan[vlan-id='50']/name"
            )
            .await,
            None
        );

        // Commit vlan 50, then read the historical server tree at `c1` (before vlan 50 existed).
        bench
            .core
            .apply_plan(&alice, &plan, &NorthCommitOptions::new_items("c2"))
            .await
            .expect("c2");
        let srv_root = NorthboundTarget::Server(DataPath::root());
        let hist_tree = bench
            .core
            .read_config(
                &alice,
                Datastore::Running,
                &srv_root,
                ReadVersion::Commit(c1),
            )
            .await
            .expect("historical server read")
            .expect("tree present");
        let hist_xml = nos_data::codec_xml::encoder_xml(
            &hist_tree,
            &nos_data::codec_xml::EncodingOptions::default(),
        );
        assert!(hist_xml.contains("v40-first"), "{hist_xml}");
        assert!(!hist_xml.contains("v50-preview"), "{hist_xml}");

        let srv_devices =
            NorthboundTarget::Server(DataPath::parse("/tailf-ncs:devices").expect("devices path"));
        let hist_devices = bench
            .core
            .read_config(
                &alice,
                Datastore::Running,
                &srv_devices,
                ReadVersion::Commit(c1),
            )
            .await
            .expect("historical devices read")
            .expect("devices tree present");
        let dev_xml = nos_data::codec_xml::encoder_xml(
            &hist_devices,
            &nos_data::codec_xml::EncodingOptions::default(),
        );
        assert!(dev_xml.contains("<name>r1</name>"), "{dev_xml}");

        // Unknown future commit returns an error cleanly.
        assert!(
            bench
                .core
                .read_config(
                    &alice,
                    Datastore::Running,
                    &srv_root,
                    ReadVersion::Commit(CommitNumber(999_999)),
                )
                .await
                .is_err()
        );
    }
}
