//! End-to-end multi-operator CLI suite (`WP-F1-4`): real `ServerCore`, NETCONF device simulator,
//! FASTMAP service package, NACM enforcement, secret masking across `commit dry-run outformat
//! cli|native|xml`, concurrent `configure private` 3-way rebase & conflict recovery, `configure
//! exclusive` disconnect cleanup, `| match`, `| compare rollback`, and `terminal length 0`.

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use nos_compat::loader::{ConfigLoader, Loader};
    use nos_compat::ncs_models::NcsModelSource;
    use nos_north::cli_interactive::session::SessionCli;
    use nos_north::errors::NorthError;
    use nos_north::netconf_server::session::{SessionBytes, TerminalParameters};
    use nos_north::sensitive::MASK;
    use nos_north::tls::{
        Authenticator, Core, Identity, InfoSession, Listener, ListenerLimits, ListenersContext,
        Method,
    };
    use nos_server::assembly::{Server, ServerCore};
    use nos_server::config::Configuration;
    use nos_server::nacm_equipements::NacmEquipements;
    use nos_server::server_schema;
    use nos_store::engine::Timestamp;
    use nos_testkit::sim_netconf::{
        Authentication, ConfigSimulator, ModuleYang, Simulator, SimulatorHandle,
    };
    use nos_testkit::sim_store::{LightSchema, NodeXml};

    static NEXT_E2E: AtomicUsize = AtomicUsize::new(0);

    const DEVICE_YANG: &str = r#"module example-device-vlan {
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

    const PROFILE_YAML: &str = r#"name: f1-e2e-sim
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

    const NACM_YAML: &str = r#"
enable_nacm: true
cmd_read_default: permit
cmd_exec_default: permit
data_read_default: permit
data_write_default: deny
data_exec_default: permit
groups:
  admins: [alice, bob]
  auditors: [carol]
"#;

    const BASE_NS: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";

    struct UnusedAuth;

    impl Authenticator for UnusedAuth {
        fn verify_password(
            &self,
            _: &str,
            _: &str,
            _: IpAddr,
            _: Listener,
        ) -> Result<Identity, NorthError> {
            Err(NorthError::Authentication {
                reason: "unused".into(),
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
                reason: "unused".into(),
            })
        }
        fn identity_from_certificate(
            &self,
            _: &[u8],
            _: IpAddr,
            _: Listener,
        ) -> Result<Identity, NorthError> {
            Err(NorthError::Authentication {
                reason: "unused".into(),
            })
        }
    }

    struct MultiOpBench {
        core: Arc<ServerCore>,
        context: Arc<ListenersContext>,
        _simulator: SimulatorHandle,
        folder: PathBuf,
    }

    impl Drop for MultiOpBench {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.folder);
        }
    }

    impl MultiOpBench {
        async fn build(with_nacm: bool) -> Self {
            let idx = NEXT_E2E.fetch_add(1, Ordering::SeqCst);
            let folder =
                std::env::temp_dir().join(format!("nos-f1-multiop-{}-{idx}", std::process::id()));
            let _ = std::fs::remove_dir_all(&folder);
            let profiles = folder.join("profils");
            std::fs::create_dir_all(profiles.join("f1-e2e-sim")).expect("profiles dir");
            std::fs::write(
                profiles.join("registre.yaml"),
                "version_format: 1\nprofiles:\n  f1-e2e-sim:\n    level: communautaire\n",
            )
            .expect("registry");
            std::fs::write(profiles.join("f1-e2e-sim/profil.yaml"), PROFILE_YAML).expect("profile");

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
                text: DEVICE_YANG.to_owned(),
            });
            sim.config_initial = Some(Arc::new(
            NodeXml::parse(&format!(
                "<data xmlns=\"{BASE_NS}\"><vlans xmlns=\"urn:example:device-vlan\"><vlan><vlan-id>100</vlan-id><name>initial-v100</name></vlan></vlans></data>"
            ))
            .expect("initial xml"),
        ));
            let simulator = Simulator::start(sim).await.expect("simulator");

            let configuration = Configuration {
                data: folder.join("data"),
                cache_schemas: folder.join("schemas"),
                profiles,
                ..Configuration::default()
            };
            let server = Arc::new(Server::open(&configuration).expect("server"));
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
            std::fs::write(&extra_yang, DEVICE_YANG).expect("write device yang");
            let mut pkg_yangs = server.package_yang_files();
            pkg_yangs.push(server_schema::PackageYang {
                package: "f1-device-vlan".to_owned(),
                files: vec![extra_yang],
            });
            let served = server_schema::build(Some(&NcsModelSource::embedded()), &pkg_yangs)
                .expect("served schema");
            let mut server_core = ServerCore::new(Arc::clone(&server), Arc::new(served.schema))
                .with_package_modules(served.package_modules);
            if with_nacm {
                let yaml_val: yaml_serde::Value =
                    yaml_serde::from_str(NACM_YAML).expect("parse nacm yaml");
                let nacm = NacmEquipements::from_yaml(&yaml_val).expect("nacm from yaml");
                server_core = server_core.avec_nacm_equipements(nacm);
            }
            let core = Arc::new(server_core);
            let core_dyn: Arc<dyn Core> = core.clone();
            let context = Arc::new(ListenersContext::new(
                core_dyn,
                Arc::new(UnusedAuth),
                ListenerLimits::default(),
            ));

            let bench = Self {
                core,
                context,
                _simulator: simulator,
                folder,
            };

            let mut admin = bench.cli("alice", 1, 24);
            let port = bench._simulator.address().port();
            for cmd in [
                "configure".to_owned(),
                "devices device r1 address 127.0.0.1".to_owned(),
                format!("devices device r1 port {port}"),
                "devices device r1 profile f1-e2e-sim".to_owned(),
                "devices device r1 credentials CARGO_PKG_NAME CARGO_MANIFEST_DIR".to_owned(),
                "commit".to_owned(),
                "devices device r1 ssh fetch-host-keys".to_owned(),
                "devices device r1 sync-from".to_owned(),
                "exit".to_owned(),
            ] {
                let out = run(&mut admin, &cmd).await;
                assert!(!out.contains("Error:"), "{cmd}: {out}");
            }
            bench
        }

        fn cli(&self, user: &str, session_id: u32, lines: u16) -> SessionCli {
            let identity = Identity::new_value(
                user,
                Method::Password,
                IpAddr::from([127, 0, 0, 1]),
                Listener::Cli,
            )
            .with_session(session_id);
            let info = InfoSession {
                id: session_id,
                identity,
                opened_at: Timestamp(0),
                rpc_received: 0,
                rpc_in_error: 0,
            };
            let mut cli = SessionCli::new_value(
                Arc::clone(&self.context),
                info,
                TerminalParameters {
                    type_terminal: "xterm".into(),
                    columns: 100,
                    lines,
                },
            );
            let _ = cli.opening_bytes();
            cli
        }
    }

    async fn run(cli: &mut SessionCli, line: &str) -> String {
        let out = cli.receive_bytes(format!("{line}\r").as_bytes()).await;
        String::from_utf8_lossy(&out.bytes).into_owned()
    }

    #[tokio::test]
    async fn e2e_cu1_and_cu2_two_engineers_configure_private_auto_rebase_and_conflict_recovery() {
        let bench = MultiOpBench::build(false).await;
        let mut alice = bench.cli("alice", 10, 40);
        let mut bob = bench.cli("bob", 11, 40);

        // CU-1: Disjoint private edits auto-rebase seamlessly on second commit.
        run(&mut alice, "configure private").await;
        run(&mut bob, "configure private").await;
        assert_eq!(alice.prompt(), "nos(config-priv)# ");
        assert_eq!(bob.prompt(), "nos(config-priv)# ");

        run(
            &mut alice,
            "devices device r1 config vlans vlan 10 name backbone-a",
        )
        .await;
        run(
            &mut bob,
            "devices device r1 config vlans vlan 20 name backbone-b",
        )
        .await;

        let commit_a = run(&mut alice, "commit").await;
        assert!(commit_a.contains("Commit finished."), "{commit_a}");

        let commit_b = run(&mut bob, "commit").await;
        assert!(commit_b.contains("Commit finished."), "{commit_b}");

        let running = run(&mut alice, "do show running-config | nomore").await;
        assert!(
            running.contains("backbone-a") && running.contains("backbone-b"),
            "{running}"
        );

        // CU-2: Overlapping edits on vlan 100 trigger explicit conflict -> compare -> revert -> rebase -> commit!
        run(
            &mut alice,
            "devices device r1 config vlans vlan 100 name alice-core-100",
        )
        .await;
        run(
            &mut bob,
            "devices device r1 config vlans vlan 100 name bob-core-100",
        )
        .await;
        run(
            &mut bob,
            "devices device r1 config vlans vlan 30 name bob-edge-30",
        )
        .await;

        assert!(run(&mut alice, "commit").await.contains("Commit finished."));

        let conflict = run(&mut bob, "commit").await;
        assert!(conflict.contains("Error:"), "{conflict}");
        assert!(conflict.contains("vlan-id='100'"), "{conflict}");
        assert!(conflict.contains("compare running"), "{conflict}");

        let cmp = run(&mut bob, "show configuration | compare running").await;
        assert!(
            cmp.contains("bob-core-100") && cmp.contains("bob-edge-30"),
            "{cmp}"
        );

        let rev = run(
            &mut bob,
            "revert devices device r1 config vlans vlan 100 name",
        )
        .await;
        assert!(!rev.contains("Error:"), "{rev}");

        let rebased = run(&mut bob, "rebase").await;
        assert!(rebased.contains("Rebased 1 target(s)"), "{rebased}");

        let resolved_commit = run(&mut bob, "commit and-quit").await;
        assert!(
            resolved_commit.contains("Commit finished."),
            "{resolved_commit}"
        );
        assert_eq!(bob.prompt(), "nos# ");

        let final_running = run(&mut bob, "show running-config | nomore").await;
        assert!(final_running.contains("alice-core-100"), "{final_running}");
        assert!(final_running.contains("bob-edge-30"), "{final_running}");
    }

    #[tokio::test]
    async fn e2e_cu3_configure_exclusive_blocks_peers_and_cleans_up_on_ssh_drop() {
        let bench = MultiOpBench::build(false).await;
        let mut alice = bench.cli("alice", 30, 24);
        let mut bob = bench.cli("bob", 31, 24);

        run(&mut alice, "configure exclusive").await;
        assert_eq!(alice.prompt(), "nos(config-excl)# ");
        run(&mut alice, "devices device r1 config").await;
        assert_eq!(alice.prompt(), "nos(config-excl-device-r1)# ");
        run(&mut alice, "vlans vlan 900 name abandoned-on-drop").await;

        // Bob is refused in both `configure exclusive` and `configure private` with Alice's name & session.
        let excl_denied = run(&mut bob, "configure exclusive").await;
        assert!(
            excl_denied.contains("locked by alice (session 30)"),
            "{excl_denied}"
        );
        let priv_denied = run(&mut bob, "configure private").await;
        assert!(priv_denied.contains("alice"), "{priv_denied}");

        // Simulate sudden SSH disconnect of Alice's session 30.
        bench
            .core
            .session_terminated(30)
            .await
            .expect("session_terminated");

        // Bob immediately enters `configure exclusive`; shared candidate has zero trace of vlan 900.
        let enter_bob = run(&mut bob, "configure exclusive").await;
        assert!(!enter_bob.contains("Error:"), "{enter_bob}");
        assert_eq!(bob.prompt(), "nos(config-excl)# ");
        let cand = run(&mut bob, "show full-configuration | nomore").await;
        assert!(!cand.contains("abandoned-on-drop"), "{cand}");
        run(&mut bob, "exit").await;
        assert_eq!(bob.prompt(), "nos# ");
    }

    #[tokio::test]
    async fn e2e_cu4_cu5_and_nacm_dry_run_outformat_secret_masking_pipes_and_terminal_length() {
        let bench = MultiOpBench::build(true).await;
        let mut alice = bench.cli("alice", 50, 5);
        let mut carol = bench.cli("carol", 51, 24);

        // NACM auditor Carol can read running-config, but cannot enter any configuration mode.
        for cmd in ["configure", "configure private", "configure exclusive"] {
            let denied = run(&mut carol, cmd).await;
            assert!(
                denied.contains("Error: access denied"),
                "carol must be denied '{cmd}': {denied}"
            );
        }

        // CU-5: `terminal length 0` suppresses `--More--` even after PTY `resize(80, 5)`.
        run(&mut alice, "terminal length 0").await;
        alice.resize(&TerminalParameters {
            type_terminal: "xterm".into(),
            columns: 80,
            lines: 5,
        });

        // CU-4: Stage device edits + sensitive `auth-secret` leaf in `configure private`, preview all 3 formats.
        let alice_id = Identity::new_value(
            "alice",
            Method::Password,
            IpAddr::from([127, 0, 0, 1]),
            Listener::Cli,
        )
        .with_session(50);
        let commit_before = bench
            .core
            .history_log(&alice_id, 64)
            .await
            .expect("history_log")
            .first()
            .map(|c| c.number_value);
        run(&mut alice, "configure private").await;
        for v in 201..=208 {
            run(
                &mut alice,
                &format!("devices device r1 config vlans vlan {v} name net-{v}"),
            )
            .await;
        }
        run(
            &mut alice,
            "devices device r1 config vlans vlan 201 auth-secret ultra-secret-bgp-key",
        )
        .await;

        for (fmt, marker) in [
            ("cli", "cli {"),
            ("native", "native {"),
            ("xml", "result-xml {"),
        ] {
            let preview = run(&mut alice, &format!("commit dry-run outformat {fmt}")).await;
            assert!(preview.contains(marker), "{fmt}: {preview}");
            assert!(
                !preview.contains("ultra-secret-bgp-key"),
                "secret leaked in {fmt}: {preview}"
            );
            assert!(preview.contains(MASK), "expected mask in {fmt}: {preview}");
            assert!(
                !preview.contains("--More--"),
                "pagination must remain disabled: {preview}"
            );
        }

        // Chained pipe on `commit dry-run outformat cli | match ...`.
        let piped_dry = run(
            &mut alice,
            "commit dry-run outformat cli | match \"net-(201|202)\"",
        )
        .await;
        assert!(
            piped_dry.contains("net-201") && piped_dry.contains("net-202"),
            "{piped_dry}"
        );
        assert!(!piped_dry.contains("net-208"), "{piped_dry}");

        // Store commit number did not move during any dry-run preview!
        assert_eq!(
            bench
                .core
                .history_log(&alice_id, 64)
                .await
                .expect("history_log")
                .first()
                .map(|c| c.number_value),
            commit_before
        );

        // Commit #1, then Commit #2 changing vlan 201 name -> test `| match` and `| compare rollback 1`.
        assert!(run(&mut alice, "commit").await.contains("Commit finished."));
        run(
            &mut alice,
            "devices device r1 config vlans vlan 201 name net-201-updated",
        )
        .await;
        assert!(
            run(&mut alice, "commit and-quit")
                .await
                .contains("Commit finished.")
        );

        let matched = run(
            &mut alice,
            "show running-config | match \"name net-(201-updated|205)\"",
        )
        .await;
        assert!(
            matched.contains("net-201-updated") && matched.contains("net-205"),
            "{matched}"
        );
        assert!(!matched.contains("net-203"), "{matched}");

        let cmp_rb = run(&mut alice, "show running-config | compare rollback 1").await;
        assert!(cmp_rb.contains("net-201"), "{cmp_rb}");
        assert!(cmp_rb.contains("net-201-updated"), "{cmp_rb}");
        assert!(!cmp_rb.contains("ultra-secret-bgp-key"), "{cmp_rb}");
    }
}
