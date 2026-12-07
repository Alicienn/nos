//! Integration tests for F2 industrial southbound onboarding (`WP-F2-4`):
//! 1. `CompiledSchemaCache` single-flight compilation across 20 concurrent tasks (`Arc::ptr_eq`
//!    and 1 `libyang` compilation) + LRU eviction;
//! 2. `fetch-host-keys` strict TOFU (`Updated` -> `Unchanged` -> `ChangedRefused` on server key
//!    change) and explicit `replace: true` rotation (`AllowRotation`) with `host_key_rotated`
//!    audit log verification + fleet batch probing;
//! 3. End-to-end onboarding with `modules.source: local-dir` (submodules, zero `<get-schema>`),
//!    encrypted SSH-key `authgroups` (`umap` + `default-map`), `sync-from`, northbound config
//!    commit, and exhaustive zero-leak verification across `DataTree`, `dry-run`, `git_snapshot`,
//!    `audit_log`, and `server_configuration` annex;
//! 4. NACM `noc-n1` access denial and cluster follower write fencing (`keep_cluster_write()`).

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use nos_compat::ncs_models::NcsModelSource;
use nos_connect::errors::ConnectionError;
use nos_connect::netconf_transport::generate_ephemeral_ed25519_keypair;
use nos_data::codec_json::{NodeOperation, OperationDirection, OperationTree};
use nos_data::codec_xml::{EncodingOptions, encoder_xml};
use nos_data::merge::Edition;
use nos_data::path::DataPath;
use nos_data::tree::DataTree;
use nos_data::value::DataValue;
use nos_devices::authgroups::{AuthgroupEntryInput, SecretBuffer};
use nos_devices::identifiers::MasterKey;
use nos_devices::inventory::{CredentialsSource, Device, DeviceModification, Inventory};
use nos_north::commands::Engine as _;
use nos_north::errors::{ErrorLabel, NorthError};
use nos_north::tls::{
    Core as _, Datastore, Identity, Listener, Method, NorthCommitOptions, NorthboundModification,
    NorthboundTarget, ReadVersion,
};
use nos_server::assembly::{
    CompiledSchemaCache, HostKeyFetchOutcome, HostKeyFetchPolicy, Server, ServerCore,
    SharedSchemaKey,
};
use nos_server::cluster::{
    ClusterAlarmSignal, ClusterNode, ConfigNode, LeaderTasks, ResumptionReport, TaskErrorCategory,
};
use nos_server::config::Configuration;
use nos_server::nacm_equipements::NacmEquipements;
use nos_server::server_schema;
use nos_store::audit::AuditFilter;
use nos_store::engine::{DeviceId, Store, Timestamp};
use nos_store::replication::network::NodeCertificates;
use nos_store::replication::{ConfigCluster, PairConfigure, RaftTimeouts, Role};
use nos_testkit::sim_netconf::{Authentication as SimAuth, ConfirmedCommitVersion, Simulator};
use nos_testkit::sim_sros::{MODULE_NOKIA_CONF_TEST, config_sros};
use nos_txn::plan::ModificationTarget;
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};
use nos_yang::schema::NodeKind;

static NEXT_TEST_ID: AtomicU64 = AtomicU64::new(1);

fn ok<T, E: std::fmt::Debug>(res: Result<T, E>, ctx: &str) -> T {
    res.unwrap_or_else(|err| panic!("{ctx}: {err:?}"))
}

fn temp_test_dir(tag: &str) -> PathBuf {
    let n = NEXT_TEST_ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "nos-onboarding-f2-{tag}-{}-{n}",
        std::process::id()
    ));
    ok(std::fs::create_dir_all(&dir), "create temp test dir");
    dir
}

fn build_server_schema() -> Arc<YangContext> {
    let ncs = NcsModelSource::embedded();
    let served = ok(
        server_schema::build(Some(&ncs), &[]),
        "compile server schema with nos-onboarding",
    );
    Arc::new(served.schema)
}

fn identity_for(user: &str, session: u32) -> Identity {
    let mut id = Identity::new_value(
        user,
        Method::Password,
        std::net::IpAddr::from([127, 0, 0, 1]),
        Listener::Netconf,
    );
    id.session = Some(session);
    id
}

fn write_local_dir_profile(profiles_root: &Path, profile_name: &str) {
    let profile_dir = profiles_root.join(profile_name);
    let yang_dir = profile_dir.join("yang");
    ok(std::fs::create_dir_all(&yang_dir), "create local yang dir");

    // Root module + included submodule (no namespace on submodule, matching SR Linux / IOS-XR).
    let root_yang = MODULE_NOKIA_CONF_TEST.replacen(
        "prefix nc;",
        "prefix nc; include nokia-conf-sub { revision-date 2025-10-01; }",
        1,
    );
    let sub_yang = r#"submodule nokia-conf-sub {
  yang-version 1.1;
  belongs-to nokia-conf { prefix nc; }
  revision 2025-10-01;
  grouping onboarding-meta {
    leaf site-tag { type string; }
  }
}
"#;
    ok(
        std::fs::write(yang_dir.join("nokia-conf@2025-10-01.yang"), root_yang),
        "write root yang",
    );
    ok(
        std::fs::write(yang_dir.join("nokia-conf-sub@2025-10-01.yang"), sub_yang),
        "write submodule yang",
    );

    let profil_yaml = format!(
        r#"name: {profile_name}
brand: nokia
model: SR-OS Local Bundle
family: sros
support_level: simulateur
recognition: ["urn:nokia.com:sros:ns:yang:sr:conf"]
modules:
  source: local-dir
  departure: [nokia-conf]
  local_dir:
    paths: [yang]
    recursive: true
    fallback_get_schema: false
target_datastore: candidate
acquire_lock: true
validate_before_commit: true
read_filters:
  - '<configure xmlns="urn:nokia.com:sros:ns:yang:sr:conf"/>'
"#
    );
    ok(
        std::fs::write(profile_dir.join("profil.yaml"), profil_yaml),
        "write profil.yaml",
    );
    ok(
        std::fs::write(
            profiles_root.join("registre.yaml"),
            format!("version_format: 1\nprofiles:\n  {profile_name}:\n    level: simulateur\n"),
        ),
        "write registre.yaml",
    );
}

fn rpc_input(schema: &Arc<YangContext>, op_path: &str, leaves: &[(&str, &str)]) -> OperationTree {
    let path = ok(DataPath::parse(op_path), "parse rpc path");
    let rpc_node = ok(schema.node(op_path), "find rpc node");
    let input_node = rpc_node
        .children()
        .into_iter()
        .find(|n| n.kind() == NodeKind::Entry)
        .unwrap_or_else(|| panic!("missing input node on {op_path}"));
    let mut nodes = Vec::new();
    for (name, val) in leaves {
        let child = input_node
            .children()
            .into_iter()
            .find(|c| c.name() == *name)
            .unwrap_or_else(|| panic!("missing input child {name} on {op_path}"));
        let dv = ok(DataValue::from_lexical(child, val), "parse input leaf");
        if child.kind() == NodeKind::LeavesList {
            nodes.push(NodeOperation::ListLeaf {
                node: child.id(),
                value: dv,
            });
        } else {
            nodes.push(NodeOperation::Leaf {
                node: child.id(),
                value: dv,
            });
        }
    }
    OperationTree {
        schema: Arc::clone(schema),
        operation: path,
        direction: OperationDirection::Entry,
        nodes,
    }
}

fn output_leaf(tree: &OperationTree, leaf_name: &str) -> Option<String> {
    for node in &tree.nodes {
        if let NodeOperation::Leaf { node: id, value } = node
            && tree
                .schema
                .node_by_id(*id)
                .is_some_and(|s| s.name() == leaf_name)
        {
            return Some(value.canonical_form());
        }
    }
    None
}

#[tokio::test]
async fn compiled_schema_cache_single_flight_deduplicates_20_concurrent_compilations() {
    let cache = Arc::new(CompiledSchemaCache::new(2));
    let key = SharedSchemaKey::new("srl-bundle", [0x5a; 32]);
    let barrier = Arc::new(tokio::sync::Barrier::new(20));

    let mut handles = Vec::with_capacity(20);
    for _ in 0..20 {
        let cache_clone = Arc::clone(&cache);
        let key_clone = key.clone();
        let barrier_clone = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            barrier_clone.wait().await;
            cache_clone
                .get_or_compile(key_clone, || {
                    std::thread::sleep(Duration::from_millis(25));
                    ContextBuilder::new()
                        .add_module_text(MODULE_NOKIA_CONF_TEST, FormatSource::Yang)
                        .and_then(ContextBuilder::compile)
                        .map_err(ConnectionError::Schema)
                })
                .await
        }));
    }

    let mut contexts = Vec::with_capacity(20);
    for handle in handles {
        let joined = ok(handle.await, "join concurrent compile task");
        contexts.push(ok(joined, "compile schema via single-flight cache"));
    }

    assert_eq!(
        cache.compilation_count(),
        1,
        "20 concurrent callers on the same key must run libyang compilation exactly once"
    );
    let first = &contexts[0];
    for ctx in &contexts[1..] {
        assert!(
            Arc::ptr_eq(first, ctx),
            "every concurrent caller must receive the exact same Arc<YangContext>"
        );
    }

    // Verify bounded LRU eviction (capacity = 2).
    let k2 = SharedSchemaKey::new("srl-bundle-2", [0x5b; 32]);
    let k3 = SharedSchemaKey::new("srl-bundle-3", [0x5c; 32]);
    for k in [k2, k3] {
        let _ = ok(
            cache
                .get_or_compile(k, || {
                    ContextBuilder::new()
                        .add_module_text(MODULE_NOKIA_CONF_TEST, FormatSource::Yang)
                        .and_then(ContextBuilder::compile)
                        .map_err(ConnectionError::Schema)
                })
                .await,
            "compile additional key",
        );
    }
    assert_eq!(cache.len(), 2, "LRU cache must stay bounded to capacity");
}

#[tokio::test]
async fn fetch_host_keys_enforces_tofu_refuses_mitm_and_audits_explicit_rotation() {
    let root = temp_test_dir("hostkeys");
    let profiles = root.join("profiles");
    write_local_dir_profile(&profiles, "sros-local");

    let server = Arc::new(ok(
        Server::open(&Configuration {
            data: root.join("data"),
            cache_schemas: root.join("cache"),
            profiles,
            ..Configuration::default()
        }),
        "open server",
    ));
    server.set_master_key(MasterKey::from_bytes([0x33; 32]));

    let mut sim1_cfg = config_sros("sim-tofu-1", "netops", "unused-pass");
    sim1_cfg.confirmed_commit_version = ConfirmedCommitVersion::V1_1;
    let sim1 = ok(Simulator::start(sim1_cfg).await, "start sim1");
    let fp1 = sim1.fingerprint_host_key();

    // Add device r1 with unpinned placeholder fingerprint.
    let placeholder = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let dev = ok(
        Device::new(
            "r1",
            "127.0.0.1",
            "sros-local",
            CredentialsSource::Environment {
                user: "USER".to_owned(),
                password: "PATH".to_owned(),
            },
            placeholder,
        ),
        "construct r1",
    )
    .with_port(sim1.address().port());
    let _ = ok(server.add_device(dev, "alice").await, "add r1");
    let r1 = ok(DeviceId::new("r1"), "r1 id");

    // 1. Initial TOFU records fp1.
    let first = ok(
        server
            .fetch_device_host_key(&r1, HostKeyFetchPolicy::TofuStrict, "alice")
            .await,
        "initial TOFU fetch",
    );
    assert_eq!(
        first,
        HostKeyFetchOutcome::Updated {
            fingerprint: fp1.clone(),
            previous: None,
            rotated: false,
        }
    );

    // 2. Second TOFU call against same key returns Unchanged.
    let second = ok(
        server
            .fetch_device_host_key(&r1, HostKeyFetchPolicy::TofuStrict, "alice")
            .await,
        "repeat TOFU fetch",
    );
    assert_eq!(
        second,
        HostKeyFetchOutcome::Unchanged {
            fingerprint: fp1.clone(),
        }
    );

    // 3. Start a second simulator with a distinct generated host key and point r1 to its port.
    let sim2 = ok(
        Simulator::start(config_sros("sim-tofu-2", "netops", "unused-pass")).await,
        "start sim2",
    );
    let fp2 = sim2.fingerprint_host_key();
    assert_ne!(fp1, fp2);
    let _ = ok(
        Inventory::on(&server.shared_store()).modify(
            &r1,
            DeviceModification {
                port: Some(sim2.address().port()),
                ..DeviceModification::default()
            },
            &["sros-local".to_owned()],
            "alice",
            Timestamp(100),
        ),
        "repoint r1 port to sim2",
    );

    // Under TofuStrict, changed host key MUST be refused without modifying inventory.
    let refused = ok(
        server
            .fetch_device_host_key(&r1, HostKeyFetchPolicy::TofuStrict, "alice")
            .await,
        "TOFU strict on rotated key",
    );
    assert_eq!(
        refused,
        HostKeyFetchOutcome::ChangedRefused {
            expected: fp1.clone(),
            received: fp2.clone(),
        }
    );
    let stored_after_refusal = ok(
        Inventory::on(&server.shared_store()).obtain(&r1),
        "read r1 after refusal",
    )
    .unwrap_or_else(|| panic!("r1 missing"));
    assert_eq!(stored_after_refusal.fingerprint_host, fp1);

    // 4. Explicit rotation via `nos-onboarding:device-fetch-host-keys` with `replace = true`
    // updates inventory AND writes an audited `host_key_rotated` entry.
    let schema = build_server_schema();
    let core = ServerCore::new(Arc::clone(&server), Arc::clone(&schema));
    let admin = identity_for("alice", 1);
    let rotate_op = rpc_input(
        &schema,
        "/nos-onboarding:device-fetch-host-keys",
        &[("device", "r1"), ("replace", "true")],
    );
    let rotate_out = ok(
        core.execute_operation(&admin, None, rotate_op).await,
        "execute device-fetch-host-keys replace=true",
    )
    .unwrap_or_else(|| panic!("expected output tree"));
    assert_eq!(
        output_leaf(&rotate_out, "result").as_deref(),
        Some("updated")
    );
    assert_eq!(
        output_leaf(&rotate_out, "fingerprint").as_deref(),
        Some(fp2.as_str())
    );
    assert_eq!(
        output_leaf(&rotate_out, "previous-fingerprint").as_deref(),
        Some(fp1.as_str())
    );

    let stored_after_rotation = ok(
        Inventory::on(&server.shared_store()).obtain(&r1),
        "read r1 after rotation",
    )
    .unwrap_or_else(|| panic!("r1 missing"));
    assert_eq!(stored_after_rotation.fingerprint_host, fp2);

    let audit_entries = ok(
        server.audit_log().list_entries(&AuditFilter::page(50)),
        "list audit entries",
    );
    assert!(
        audit_entries.iter().any(|entry| {
            let has_path_with_both = entry.event.paths.iter().any(|p| {
                p.device.as_ref() == Some(&r1)
                    && p.path.contains("host-fingerprint")
                    && p.value
                        .as_deref()
                        .is_some_and(|v| v.contains(&fp1) && v.contains(&fp2))
            });
            let has_rotation_tag = entry.event.details.iter().any(|detail| {
                detail.contains("ssh_host_fingerprint_rotated") || detail.contains("host_key")
            });
            has_path_with_both && has_rotation_tag
        }),
        "audit log must record host-key rotation with old and new fingerprints: {audit_entries:?}"
    );

    // 5. Batch `devices-fetch-host-keys` across fleet succeeds with bounded parallelism.
    let batch_op = rpc_input(
        &schema,
        "/nos-onboarding:devices-fetch-host-keys",
        &[("device", "r1"), ("max-parallel", "4")],
    );
    let batch_out = ok(
        core.execute_operation(&admin, None, batch_op).await,
        "execute devices-fetch-host-keys",
    );
    assert!(batch_out.is_some());

    sim1.stop().await;
    sim2.stop().await;
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn end_to_end_local_dir_ssh_key_authgroup_sync_commit_and_zero_secret_leak() {
    let root = temp_test_dir("e2e");
    let profiles = root.join("profiles");
    let cache_dir = root.join("schema-cache");
    write_local_dir_profile(&profiles, "sros-local");

    // Dynamically generate an encrypted Ed25519 SSH keypair (zero literal PEM in repo!).
    let passphrase_secret = "PassPhrase-F2-UltraSecret-8841!";
    let fallback_pw_secret = "FallbackPw-F2-UltraSecret-9912!";
    let (private_openssh, public_openssh, expected_key_fp) = ok(
        generate_ephemeral_ed25519_keypair("f2-netops", Some(passphrase_secret)),
        "generate ephemeral ed25519 keypair",
    );
    let secret_key_body_fragment = private_openssh
        .lines()
        .nth(1)
        .unwrap_or("non-empty-fragment")
        .to_owned();

    // Start a NETCONF simulator requiring SSH public-key authentication AND serving ZERO
    // `<get-schema>` modules (`modules.clear()`), proving `local-dir` never calls `<get-schema>`.
    let mut sim_cfg = config_sros("sim-e2e-local", "netops-key", "ignored");
    sim_cfg.authentication = SimAuth::PublicKeys {
        user: "netops-key".to_owned(),
        openssh_keys: vec![public_openssh],
    };
    sim_cfg.modules.clear();
    sim_cfg.confirmed_commit_version = ConfirmedCommitVersion::V1_1;
    let sim = ok(Simulator::start(sim_cfg).await, "start key-only simulator");

    let server = Arc::new(ok(
        Server::open(&Configuration {
            data: root.join("data"),
            cache_schemas: cache_dir.clone(),
            profiles,
            ..Configuration::default()
        }),
        "open server",
    ));
    server.set_master_key(MasterKey::from_bytes([0x77; 32]));
    let schema = build_server_schema();
    let core = ServerCore::new(Arc::clone(&server), Arc::clone(&schema));
    let operator = identity_for("alice", 7);

    // 1. Configure authgroup `prod-key` via northbound candidate edit to `/tailf-ncs:devices/authgroups`,
    // check `dry-run` masking, and commit.
    let group_base = "/tailf-ncs:devices/authgroups/group[name='prod-key']";
    let mut edition = Edition::new_value(Arc::clone(&schema));
    for (rel, val) in [
        ("name", "prod-key"),
        ("default-map/remote-name", "netops-key"),
        ("default-map/remote-password", fallback_pw_secret),
        ("default-map/private-key", private_openssh.as_str()),
        ("default-map/passphrase", passphrase_secret),
    ] {
        let p = ok(DataPath::parse(&format!("{group_base}/{rel}")), "leaf path");
        let schema_path = if rel == "name" {
            "/tailf-ncs:devices/authgroups/group/name".to_owned()
        } else {
            format!("/tailf-ncs:devices/authgroups/group/{rel}")
        };
        let node_schema = ok(schema.node(&schema_path), "resolve authgroup leaf");
        let dv = ok(DataValue::from_lexical(node_schema, val), "leaf value");
        ok(edition.add(&p, None, Some(dv), None), "edition.add");
    }
    ok(
        core.modify_candidate(
            &operator,
            vec![NorthboundModification {
                device: None,
                target: ModificationTarget::Edition(edition),
            }],
        )
        .await,
        "modify_candidate authgroups",
    );

    // Dry-run preview MUST mask every secret and never leak private key, passphrase, or password.
    let dry_plan = ok(
        core.prepare_candidate_plan(&operator).await,
        "prepare candidate plan for authgroup",
    );
    let mut dry_opts = NorthCommitOptions::new_items("f2-dry-run");
    dry_opts.without_effect = true;
    let dry_res = ok(
        core.apply_plan(&operator, &dry_plan, &dry_opts).await,
        "dry-run authgroup commit",
    );
    let preview_text = dry_res.plan_text.unwrap_or_default();
    assert!(preview_text.contains("********"), "{preview_text}");
    for secret in [
        passphrase_secret,
        fallback_pw_secret,
        secret_key_body_fragment.as_str(),
    ] {
        assert!(
            !preview_text.contains(secret),
            "dry-run leaked secret into preview: {preview_text}"
        );
    }

    // Commit the authgroup.
    let commit_res = ok(
        core.apply_plan(
            &operator,
            &dry_plan,
            &NorthCommitOptions::new_items("f2-authgroup-commit"),
        )
        .await,
        "commit authgroup",
    );
    assert!(commit_res.version.is_some());

    // Also add a per-operator `umap` override for `alice` via `nos-onboarding:authgroup-upsert`.
    let (_, _, alice_fp) = ok(
        server.upsert_authgroup_entry(
            "prod-key",
            Some("alice"),
            AuthgroupEntryInput {
                remote_name: "netops-key".to_owned(),
                remote_password: None,
                remote_secondary_password: None,
                ssh_private_key_pem: Some(SecretBuffer::new(private_openssh.clone())),
                ssh_passphrase: Some(SecretBuffer::new(passphrase_secret)),
            },
            "alice",
        ),
        "upsert umap entry for alice",
    )
    .1
    .umap
    .get("alice")
    .map(|s| {
        (
            s.remote_name.clone(),
            s.has_ssh_key,
            s.ssh_public_key_fingerprint.clone(),
        )
    })
    .unwrap_or_else(|| panic!("missing alice umap summary"));
    assert_eq!(alice_fp.as_deref(), Some(expected_key_fp.as_str()));

    // 2. Add device `r-sros` bound to `CredentialsSource::Authgroup("prod-key")`, probe host key
    // via TOFU, synchronize (`sync-from`), and apply a configuration edit!
    let placeholder = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let dev = ok(
        Device::new(
            "r-sros",
            "127.0.0.1",
            "sros-local",
            CredentialsSource::Authgroup("prod-key".to_owned()),
            placeholder,
        ),
        "build r-sros",
    )
    .with_port(sim.address().port());
    let _ = ok(server.add_device(dev, "alice").await, "add r-sros");
    let r_id = ok(DeviceId::new("r-sros"), "r-sros id");

    let tofu = ok(
        server
            .fetch_device_host_key(&r_id, HostKeyFetchPolicy::TofuStrict, "alice")
            .await,
        "fetch host key for r-sros",
    );
    assert!(matches!(
        tofu,
        HostKeyFetchOutcome::Updated { rotated: false, .. }
    ));

    let sync_report = ok(
        server.sync_from(&r_id, "alice").await,
        "sync-from r-sros using local-dir YANGs and SSH-key authgroup",
    );
    assert!(sync_report.version.is_some());
    assert_eq!(
        server.compiled_schema_cache().compilation_count(),
        1,
        "local-dir schema must be compiled once through CompiledSchemaCache"
    );

    // Verify zero `<get-schema>` files were written to `cache_dir`.
    let cache_entries = std::fs::read_dir(&cache_dir)
        .map(|it| it.count())
        .unwrap_or(0);
    assert_eq!(
        cache_entries, 0,
        "fallback_get_schema=false must write 0 downloaded schemas to CacheSchemas"
    );

    // Apply a real northbound edit on `r-sros` to prove transactions resolve `CredentialsSource::Authgroup`!
    let dev_schema = ok(server.models(&r_id).await, "obtain r-sros schema");
    let current_cfg = ok(server.read_config(&r_id, None).await, "read synced config")
        .unwrap_or_else(|| DataTree::new(Arc::clone(&dev_schema)));
    let mut desired = current_cfg;
    let sys_name_path = ok(
        DataPath::parse("/nokia-conf:configure/system/name"),
        "system name path",
    );
    ok(
        desired.define_text(&sys_name_path, "router-f2-onboarded"),
        "set system name",
    );
    let plan = ok(
        core.prepare_plan(
            &operator,
            vec![NorthboundModification {
                device: Some(r_id.clone()),
                target: ModificationTarget::Wanted(desired),
            }],
        )
        .await,
        "compute northbound device plan",
    );
    let tx_res = ok(
        core.apply_plan(
            &operator,
            &plan,
            &NorthCommitOptions::new_items("f2-device-commit"),
        )
        .await,
        "apply northbound device plan over SSH key authgroup",
    );
    let tx_commit = tx_res
        .version
        .unwrap_or_else(|| panic!("expected committed version"));

    // 3. Exhaustive anti-leak verification across northbound read, server_configuration annex,
    // Git export snapshot, and audit log!
    let projected = ok(
        core.read_config(
            &operator,
            Datastore::Running,
            &NorthboundTarget::Server(ok(DataPath::parse("/tailf-ncs:devices"), "devices target")),
            ReadVersion::Current,
        )
        .await,
        "read /tailf-ncs:devices",
    )
    .unwrap_or_else(|| panic!("expected /tailf-ncs:devices tree"));
    let projected_xml = encoder_xml(&projected, &EncodingOptions::default());
    assert!(
        projected_xml.contains("<authgroup>prod-key</authgroup>"),
        "device must project its bound authgroup: {projected_xml}"
    );
    assert!(
        projected_xml.contains(&expected_key_fp),
        "authgroup summary must project public SSH key fingerprint: {projected_xml}"
    );
    assert!(
        projected_xml.contains("<ssh-key-configured>true</ssh-key-configured>"),
        "{projected_xml}"
    );

    let server_cfg_annex = ok(
        server.shared_store().read_annex("server_configuration"),
        "read server_configuration annex",
    )
    .map(|b| String::from_utf8_lossy(&b).into_owned())
    .unwrap_or_default();

    let (git_snap, _, _) = ok(server.git_snapshot(tx_commit), "build git snapshot");
    let git_debug = format!("{git_snap:?}");
    let audit_dump = format!(
        "{:?}",
        ok(
            server.audit_log().list_entries(&AuditFilter::page(100)),
            "read audit log"
        )
    );

    for secret in [
        passphrase_secret,
        fallback_pw_secret,
        secret_key_body_fragment.as_str(),
    ] {
        assert!(
            !projected_xml.contains(secret),
            "projected /tailf-ncs:devices leaked secret!"
        );
        assert!(
            !server_cfg_annex.contains(secret),
            "server_configuration annex leaked secret!"
        );
        assert!(!git_debug.contains(secret), "git snapshot leaked secret!");
        assert!(!audit_dump.contains(secret), "audit log leaked secret!");
    }

    sim.stop().await;
    let _ = std::fs::remove_dir_all(root);
}

#[derive(Default)]
struct NoopLeaderTasks;

impl LeaderTasks for NoopLeaderTasks {
    fn conclude_intentions(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<ResumptionReport, TaskErrorCategory>> + Send + '_>>
    {
        Box::pin(async { Ok(ResumptionReport::default()) })
    }

    fn start(
        &self,
        _term: u64,
    ) -> Pin<Box<dyn Future<Output = Result<(), TaskErrorCategory>> + Send + '_>> {
        Box::pin(async { Ok(()) })
    }

    fn stop(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async {})
    }
}

#[derive(Default)]
struct NoopClusterAlarms;

impl ClusterAlarmSignal for NoopClusterAlarms {
    fn raise(&self, _alarm_type: &'static str, _node: Option<u64>, _text: &str) {}
    fn erase(&self, _alarm_type: &'static str, _node: Option<u64>) {}
}

#[tokio::test]
async fn nacm_noc_n1_and_cluster_follower_refuse_onboarding_mutations() {
    let root = temp_test_dir("nacm-cluster");
    let profiles = root.join("profiles");
    write_local_dir_profile(&profiles, "sros-local");

    let server = Arc::new(ok(
        Server::open(&Configuration {
            data: root.join("data"),
            cache_schemas: root.join("cache"),
            profiles,
            ..Configuration::default()
        }),
        "open server",
    ));
    server.set_master_key(MasterKey::from_bytes([0x55; 32]));

    let nacm_yaml: yaml_serde::Value = ok(
        yaml_serde::from_str(
            r#"
enable_nacm: true
cmd_read_default: permit
cmd_exec_default: deny
data_read_default: permit
data_write_default: deny
data_exec_default: deny
groups:
  admins: [alice]
  noc-n1: [bob]
rules:
  - name: noc-read-devices
    groups: [noc-n1]
    path: /tailf-ncs:devices
    access: read
    action: permit
"#,
        ),
        "parse NACM policy",
    );
    let nacm = ok(
        NacmEquipements::from_yaml(&nacm_yaml),
        "build NacmEquipements",
    );
    let schema = build_server_schema();
    let core =
        ServerCore::new(Arc::clone(&server), Arc::clone(&schema)).avec_nacm_equipements(nacm);

    let bob_noc = identity_for("bob", 11);
    let alice_admin = identity_for("alice", 12);

    // 1. NACM: `bob` (`noc-n1`) MUST be denied on `authgroup-upsert` and `device-fetch-host-keys`.
    let upsert_op = rpc_input(
        &schema,
        "/nos-onboarding:authgroup-upsert",
        &[
            ("name", "prod"),
            ("remote-name", "admin"),
            ("remote-password", "DeniedSecret!"),
        ],
    );
    let err = core
        .execute_operation(&bob_noc, None, upsert_op.clone())
        .await
        .err()
        .unwrap_or_else(|| panic!("noc-n1 must be denied authgroup-upsert"));
    assert!(
        matches!(
            err,
            NorthError::Protocol {
                label: ErrorLabel::AccessDenied,
                ..
            }
        ),
        "expected AccessDenied for noc-n1, got {err:?}"
    );

    let fetch_op = rpc_input(
        &schema,
        "/nos-onboarding:device-fetch-host-keys",
        &[("device", "r1")],
    );
    let err_fetch = core
        .execute_operation(&bob_noc, None, fetch_op.clone())
        .await
        .err()
        .unwrap_or_else(|| panic!("noc-n1 must be denied device-fetch-host-keys"));
    assert!(
        matches!(
            err_fetch,
            NorthError::Protocol {
                label: ErrorLabel::AccessDenied,
                ..
            }
        ),
        "expected AccessDenied for noc-n1 fetch-host-keys, got {err_fetch:?}"
    );

    // Admin `alice` succeeds before cluster follower attachment.
    let admin_ok = ok(
        core.execute_operation(&alice_admin, None, upsert_op.clone())
            .await,
        "admin executes authgroup-upsert",
    );
    assert!(admin_ok.is_some());

    // 2. Attach a cluster follower node and verify `keep_cluster_write()` fences mutations even for admin!
    let key = ok(rcgen::KeyPair::generate(), "generate cert key");
    let cert = ok(
        ok(
            rcgen::CertificateParams::new(Vec::<String>::new()),
            "cert params",
        )
        .self_signed(&key),
        "self-sign cert",
    );
    let pem = cert.pem();
    let certs = ok(
        NodeCertificates::from_pem(
            pem.as_bytes(),
            pem.as_bytes(),
            key.serialize_pem().as_bytes(),
        ),
        "build NodeCertificates",
    );
    let mut addrs = Vec::new();
    for _ in 0..3 {
        let l = ok(std::net::TcpListener::bind("127.0.0.1:0"), "bind ephemeral");
        addrs.push(ok(l.local_addr(), "local_addr").to_string());
    }
    let pairs: Vec<PairConfigure> = addrs
        .iter()
        .enumerate()
        .map(|(idx, addr)| PairConfigure {
            id: idx as u64 + 1,
            address: addr.clone(),
            name: format!("node-{}", idx + 1),
        })
        .collect();
    let cluster_name = format!(
        "cluster-f2-test-{}",
        NEXT_TEST_ID.fetch_add(1, Ordering::Relaxed)
    );
    let mut nodes = Vec::new();
    for (idx, addr) in addrs.iter().enumerate() {
        let st = Arc::new(ok(Store::in_memory(), "in-memory store"));
        let cfg = ConfigNode {
            cluster: ConfigCluster {
                cluster_name: cluster_name.clone(),
                node_id: idx as u64 + 1,
                address: addr.clone(),
                pairs: pairs.clone(),
                certificates: certs.clone(),
                folder_raft: None,
                timeouts: RaftTimeouts {
                    heartbeat: Duration::from_millis(50),
                    election_min: Duration::from_millis(150),
                    election_max: Duration::from_millis(300),
                    write_timeout: Duration::from_secs(2),
                    network_timeout: Duration::from_secs(2),
                },
                log_bytes_cap: None,
            },
            max_protocol: 1,
            create: true,
        };
        let node = ok(
            ClusterNode::start(
                cfg,
                st,
                Arc::new(NoopLeaderTasks),
                Arc::new(NoopClusterAlarms),
            )
            .await,
            "start cluster node",
        );
        nodes.push(Arc::new(node));
    }
    // Wait until a leader is elected and pick a follower node.
    let mut follower = None;
    for _ in 0..40 {
        if let Some(f) = nodes.iter().find(|n| n.status().role == Role::Follower)
            && nodes.iter().any(|n| n.status().role == Role::Leader)
        {
            follower = Some(Arc::clone(f));
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let follower_node =
        follower.unwrap_or_else(|| panic!("expected a follower node in 3-node cluster"));
    core.attach_cluster(follower_node);

    let follower_err = core
        .execute_operation(&alice_admin, None, upsert_op)
        .await
        .err()
        .unwrap_or_else(|| panic!("follower node must refuse authgroup-upsert"));
    assert!(
        matches!(
            &follower_err,
            NorthError::Protocol {
                app_tag: Some(tag),
                ..
            } if tag == "not-leader"
        ),
        "expected not-leader error on follower, got {follower_err:?}"
    );

    for n in nodes {
        let _ = n.stop_shared().await;
    }
    let _ = std::fs::remove_dir_all(root);
}
