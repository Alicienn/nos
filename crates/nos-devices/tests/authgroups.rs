//! Integration tests for F2 WP-F2-3: encrypted AES-256-GCM AAD `authgroups` and
//! `inventory.rs` Tag 3 (`CredentialsSource::Authgroup`).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use nos_connect::netconf_client::NetconfConnector;
use nos_connect::netconf_transport::{TransportTimeouts, generate_ephemeral_ed25519_keypair};
use nos_connect::profile::EffectiveSettings;
use nos_data::defaults::DefaultMode;
use nos_data::merge::{DefaultOperation, Deletion};
use nos_data::tree::IdDatastore;
use nos_devices::authgroups::{
    AuthgroupDefinition, AuthgroupEntryInput, AuthgroupName, AuthgroupStore, SecretBuffer,
};
use nos_devices::drifts::{SyncState, verify_drifts_with_key_and_user};
use nos_devices::errors::DeviceError;
use nos_devices::identifiers::{MasterKey, encrypt};
use nos_devices::inventory::{
    CredentialsSource, Device, DeviceModification, Inventory, decode_record, encode_record,
};
use nos_devices::sync::sync_from_with_key;
use nos_store::engine::{DeviceChange, DeviceId, Store, Timestamp};
use nos_testkit::sim_netconf::{Authentication as SimAuth, ConfigSimulator, Simulator};
use nos_yang::context::{ContextBuilder, FormatSource};

fn must_ok<T, E: std::fmt::Debug>(res: Result<T, E>, ctx: &str) -> T {
    match res {
        Ok(v) => v,
        Err(e) => panic!("{ctx}: {e:?}"),
    }
}

#[test]
fn authgroup_aes_gcm_aad_roundtrip_umap_precedence_and_summary_without_master_key() {
    let store = must_ok(Store::in_memory(), "in-memory store");
    let ag_store = AuthgroupStore::on(&store);
    let master_key = MasterKey::from_bytes([0x7B; 32]);

    let passphrase = "ag-passphrase-ultra-secret-901";
    let default_pwd = "ag-default-pwd-ultra-secret-902";
    let default_sec_pwd = "ag-enable-pwd-ultra-secret-903";
    let alice_pwd = "ag-alice-personal-secret-904";

    let (enc_priv_pem, _pub_str, expected_fp) = must_ok(
        generate_ephemeral_ed25519_keypair("f2-authgroup-default", Some(passphrase)),
        "generate runtime encrypted Ed25519 key",
    );
    let (alice_priv_pem, _alice_pub, alice_fp) = must_ok(
        generate_ephemeral_ed25519_keypair("f2-authgroup-alice", None),
        "generate runtime unencrypted Ed25519 key",
    );

    let ag_name = must_ok(AuthgroupName::new("core-pe-prod"), "valid authgroup name");
    let mut umap = BTreeMap::new();
    umap.insert(
        "alice".to_owned(),
        AuthgroupEntryInput {
            remote_name: "alice-netops".to_owned(),
            remote_password: Some(SecretBuffer::new(alice_pwd)),
            remote_secondary_password: None,
            ssh_private_key_pem: Some(SecretBuffer::new(alice_priv_pem.clone())),
            ssh_passphrase: None,
        },
    );

    let def = AuthgroupDefinition {
        name: ag_name.clone(),
        default_map: Some(AuthgroupEntryInput {
            remote_name: "noc-ro".to_owned(),
            remote_password: Some(SecretBuffer::new(default_pwd)),
            remote_secondary_password: Some(SecretBuffer::new(default_sec_pwd)),
            ssh_private_key_pem: Some(SecretBuffer::new(enc_priv_pem.clone())),
            ssh_passphrase: Some(SecretBuffer::new(passphrase)),
        }),
        umap,
    };

    let (_commit, summary) = must_ok(
        ag_store.upsert(&def, &master_key, "secadmin", Timestamp(1_000)),
        "upsert authgroup",
    );

    // 1. Listing and summary retrieval work WITHOUT any MasterKey!
    let listed = must_ok(
        ag_store.list_summaries(),
        "list_summaries without MasterKey",
    );
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0], summary);

    let Some(def_sum) = &listed[0].default_map else {
        panic!("expected default_map summary");
    };
    assert_eq!(def_sum.remote_name, "noc-ro");
    assert!(def_sum.has_password);
    assert!(def_sum.has_secondary_password);
    assert!(def_sum.has_ssh_key);
    assert!(def_sum.has_ssh_passphrase);
    assert_eq!(def_sum.ssh_key_algorithm.as_deref(), Some("ssh-ed25519"));
    assert_eq!(
        def_sum.ssh_public_key_fingerprint.as_deref(),
        Some(expected_fp.as_str())
    );

    let Some(alice_sum) = listed[0].umap.get("alice") else {
        panic!("expected umap['alice'] summary");
    };
    assert_eq!(alice_sum.remote_name, "alice-netops");
    assert_eq!(
        alice_sum.ssh_public_key_fingerprint.as_deref(),
        Some(alice_fp.as_str())
    );

    // 2. Resolution for `alice` picks `umap["alice"]`; resolution for `bob` or `None` picks `default-map`
    let resolved_alice = must_ok(
        ag_store.resolve_for_user(&ag_name, Some("alice"), &master_key, None),
        "resolve for alice",
    );
    assert_eq!(resolved_alice.remote_name, "alice-netops");
    assert_eq!(
        resolved_alice
            .remote_password
            .as_ref()
            .map(SecretBuffer::expose),
        Some(alice_pwd)
    );
    assert_eq!(
        resolved_alice
            .ssh_private_key_pem
            .as_ref()
            .map(SecretBuffer::expose),
        Some(alice_priv_pem.as_str())
    );

    let resolved_bob = must_ok(
        ag_store.resolve_for_user(&ag_name, Some("bob"), &master_key, None),
        "resolve fallback for bob",
    );
    assert_eq!(resolved_bob.remote_name, "noc-ro");
    assert_eq!(
        resolved_bob
            .remote_password
            .as_ref()
            .map(SecretBuffer::expose),
        Some(default_pwd)
    );
    assert_eq!(
        resolved_bob
            .remote_secondary_password
            .as_ref()
            .map(SecretBuffer::expose),
        Some(default_sec_pwd)
    );
    assert_eq!(
        resolved_bob
            .ssh_passphrase
            .as_ref()
            .map(SecretBuffer::expose),
        Some(passphrase)
    );

    // 3. Systematic anti-leak check across Debug representations and raw redb annex bytes!
    let raw_annex = must_ok(
        store.read_annex(&ag_name.annex_key()),
        "read raw authgroup annex",
    )
    .unwrap_or_default();
    let raw_annex_lossy = String::from_utf8_lossy(&raw_annex);
    let combined_debug = format!("{def:?}\n{summary:?}\n{resolved_alice:?}\n{resolved_bob:?}");

    for secret_needle in [
        passphrase,
        default_pwd,
        default_sec_pwd,
        alice_pwd,
        &enc_priv_pem[..24],
        &alice_priv_pem[..24],
    ] {
        assert!(
            !combined_debug.contains(secret_needle),
            "secret leaked in Debug output"
        );
        assert!(
            !raw_annex_lossy.contains(secret_needle),
            "plaintext secret leaked into nos-store annex bytes"
        );
    }
}

#[test]
fn authgroup_detects_meta_tampering_wrong_key_and_annex_relocation() {
    let store = must_ok(Store::in_memory(), "in-memory store");
    let ag_store = AuthgroupStore::on(&store);
    let key_a = MasterKey::from_bytes([0x11; 32]);
    let key_b = MasterKey::from_bytes([0x22; 32]);

    let name_prod = must_ok(AuthgroupName::new("ag-prod"), "ag-prod");
    let name_lab = must_ok(AuthgroupName::new("ag-lab"), "ag-lab");

    let (_c, _s) = must_ok(
        ag_store.upsert_entry(
            &name_prod,
            None,
            AuthgroupEntryInput {
                remote_name: "admin".to_owned(),
                remote_password: Some(SecretBuffer::new("prod-secret-7741")),
                remote_secondary_password: None,
                ssh_private_key_pem: None,
                ssh_passphrase: None,
            },
            &key_a,
            "admin",
            Timestamp(100),
        ),
        "upsert ag-prod",
    );

    // 1. Wrong MasterKey -> DecryptionImpossible
    let wrong_key_res = ag_store.resolve_for_user(&name_prod, None, &key_b, None);
    assert!(matches!(
        wrong_key_res,
        Err(DeviceError::DecryptionImpossible { .. })
    ));

    // 2. Relocating raw annex bytes from `authgroup/ag-prod` to `authgroup/ag-lab` -> DecryptionImpossible
    let prod_bytes =
        must_ok(store.read_annex(&name_prod.annex_key()), "read prod bytes").unwrap_or_default();
    {
        let mut tx = must_ok(store.writing(), "open write tx");
        must_ok(
            tx.add(DeviceChange::Annex {
                key: name_lab.annex_key(),
                bytes: Some(prod_bytes.clone()),
            }),
            "copy annex to ag-lab",
        );
        must_ok(
            tx.validate(
                "attacker".to_owned(),
                "copy annex".to_owned(),
                Timestamp(101),
            ),
            "commit copied annex",
        );
    }
    let moved_res = ag_store.resolve_for_user(&name_lab, None, &key_a, None);
    assert!(matches!(
        moved_res,
        Err(DeviceError::DecryptionImpossible { .. })
    ));
    let moved_sum_res = ag_store.get_summary(&name_lab);
    assert!(matches!(
        moved_sum_res,
        Err(DeviceError::DecryptionImpossible { .. })
    ));

    // 3. Tampering with cleartext `META_BYTES` (`"admin"` -> `"admiX"`, same length!) fails GCM AAD verification!
    let Some(pos) = prod_bytes.windows(5).position(|w| w == b"admin") else {
        panic!("expected cleartext remote_name 'admin' in META_BYTES");
    };
    let mut tampered = prod_bytes;
    tampered[pos + 4] = b'X';
    {
        let mut tx = must_ok(store.writing(), "open write tx");
        must_ok(
            tx.add(DeviceChange::Annex {
                key: name_prod.annex_key(),
                bytes: Some(tampered),
            }),
            "write tampered META_BYTES",
        );
        must_ok(
            tx.validate(
                "attacker".to_owned(),
                "tamper meta".to_owned(),
                Timestamp(102),
            ),
            "commit tampered meta",
        );
    }
    let tampered_res = ag_store.resolve_for_user(&name_prod, None, &key_a, None);
    assert!(
        matches!(tampered_res, Err(DeviceError::DecryptionImpossible { .. })),
        "META_BYTES tampering must fail AES-256-GCM AAD verification"
    );
}

#[test]
fn authgroup_delete_enforces_referential_integrity_unless_forced() {
    let store = must_ok(Store::in_memory(), "in-memory store");
    let ag_store = AuthgroupStore::on(&store);
    let inventory = Inventory::on(&store);
    let key = MasterKey::from_bytes([0x99; 32]);

    let ag_name = must_ok(AuthgroupName::new("backbone"), "backbone");
    must_ok(
        ag_store.upsert_entry(
            &ag_name,
            None,
            AuthgroupEntryInput {
                remote_name: "netadmin".to_owned(),
                remote_password: Some(SecretBuffer::new("backbone-pwd")),
                remote_secondary_password: None,
                ssh_private_key_pem: None,
                ssh_passphrase: None,
            },
            &key,
            "admin",
            Timestamp(10),
        ),
        "create backbone authgroup",
    );

    let pe1 = must_ok(
        Device::new(
            "pe1",
            "192.0.2.11",
            "nokia-sros",
            CredentialsSource::Authgroup("backbone".to_owned()),
            "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ),
        "build pe1",
    );
    must_ok(
        inventory.add(pe1, &["nokia-sros".to_owned()], "admin", Timestamp(11)),
        "add pe1",
    );

    // `force = false` must reject deletion and name `pe1`
    let del_blocked = ag_store.delete(&ag_name, false, "admin", Timestamp(12));
    match del_blocked {
        Err(DeviceError::AuthgroupInUse { authgroup, devices }) => {
            assert_eq!(authgroup, "backbone");
            assert_eq!(devices, vec![must_ok(DeviceId::new("pe1"), "pe1 id")]);
        }
        other => panic!("expected AuthgroupInUse, got {other:?}"),
    }

    // Reassign `pe1` to another authgroup or Environment, then `force = false` succeeds
    let pe1_id = must_ok(DeviceId::new("pe1"), "pe1 id");
    must_ok(
        inventory.modify(
            &pe1_id,
            DeviceModification {
                identifiers: Some(CredentialsSource::Environment {
                    user: "NOS_U".to_owned(),
                    password: "NOS_P".to_owned(),
                }),
                ..DeviceModification::default()
            },
            &["nokia-sros".to_owned()],
            "admin",
            Timestamp(13),
        ),
        "detach pe1 from backbone",
    );

    let deleted_commit = must_ok(
        ag_store.delete(&ag_name, false, "admin", Timestamp(14)),
        "delete unused authgroup",
    );
    assert!(deleted_commit.is_some());
    assert!(must_ok(ag_store.get_summary(&ag_name), "get_summary after delete").is_none());
}

#[test]
fn inventory_record_binary_backward_compatibility_tags_1_2_and_3() {
    let r1_id = must_ok(DeviceId::new("r1"), "r1");

    // Exact frozen v1 Tag 1 (`Environment`) binary blob:
    // "NOSEQ" | 1u8 | "r1" | "192.0.2.1" | 830u16 LE | "p1" | 1u8 | "U_VAR" | "P_VAR" | "SHA256:fp" | 0u32 LE
    let mut frozen_tag1 = Vec::new();
    frozen_tag1.extend_from_slice(b"NOSEQ");
    frozen_tag1.push(1);
    for s in ["r1", "192.0.2.1"] {
        frozen_tag1.extend_from_slice(&(s.len() as u32).to_le_bytes());
        frozen_tag1.extend_from_slice(s.as_bytes());
    }
    frozen_tag1.extend_from_slice(&830u16.to_le_bytes());
    frozen_tag1.extend_from_slice(&2u32.to_le_bytes());
    frozen_tag1.extend_from_slice(b"p1");
    frozen_tag1.push(1); // Tag 1
    for s in ["U_VAR", "P_VAR", "SHA256:fp"] {
        frozen_tag1.extend_from_slice(&(s.len() as u32).to_le_bytes());
        frozen_tag1.extend_from_slice(s.as_bytes());
    }
    frozen_tag1.extend_from_slice(&0u32.to_le_bytes());

    let decoded_t1 = must_ok(decode_record(&r1_id, &frozen_tag1), "decode frozen tag 1");
    assert_eq!(encode_record(&decoded_t1), frozen_tag1);

    // Tag 2 (`Digits`) roundtrip
    let key = MasterKey::from_bytes([0x55; 32]);
    let enc_creds = must_ok(encrypt("u", "p", &key, &r1_id), "encrypt tag 2");
    let dev_t2 = must_ok(
        Device::new(
            "r1",
            "192.0.2.1",
            "p1",
            CredentialsSource::Digits(enc_creds),
            "SHA256:fp",
        ),
        "dev_t2",
    );
    let bytes_t2 = encode_record(&dev_t2);
    assert_eq!(bytes_t2[5], 1, "VERSION_RECORD must remain 1");
    assert_eq!(
        must_ok(decode_record(&r1_id, &bytes_t2), "decode tag 2"),
        dev_t2
    );

    // Tag 3 (`Authgroup`) deterministic encoding & validation
    let dev_t3 = must_ok(
        Device::new(
            "r1",
            "192.0.2.1",
            "p1",
            CredentialsSource::Authgroup("xr-core.v1".to_owned()),
            "SHA256:fp",
        ),
        "dev_t3",
    );
    must_ok(dev_t3.validate(), "validate tag 3");
    let bytes_t3 = encode_record(&dev_t3);
    assert_eq!(bytes_t3[5], 1, "VERSION_RECORD must remain 1 for tag 3");
    assert_eq!(
        must_ok(decode_record(&r1_id, &bytes_t3), "decode tag 3"),
        dev_t3
    );
}

#[tokio::test]
async fn sync_from_and_verify_drifts_authenticate_end_to_end_via_ssh_key_authgroup() {
    let (priv_pem, pub_openssh, _fp) = must_ok(
        generate_ephemeral_ed25519_keypair("f2-e2e-sync", None),
        "generate Ed25519 key",
    );

    let sim_cfg = ConfigSimulator::new_value(
        "sim-f2-ag-sync",
        SimAuth::PublicKeys {
            user: "xr-operator".to_owned(),
            openssh_keys: vec![pub_openssh],
        },
    );
    let sim = must_ok(Simulator::start(sim_cfg).await, "start simulator");

    let store = must_ok(Store::in_memory(), "store");
    let ag_store = AuthgroupStore::on(&store);
    let inventory = Inventory::on(&store);
    let master_key = MasterKey::from_bytes([0xA5; 32]);

    let ag_name = must_ok(AuthgroupName::new("ssh-ed25519-group"), "ag_name");
    must_ok(
        ag_store.upsert_entry(
            &ag_name,
            Some("alice"),
            AuthgroupEntryInput {
                remote_name: "xr-operator".to_owned(),
                remote_password: None,
                remote_secondary_password: None,
                ssh_private_key_pem: Some(SecretBuffer::new(priv_pem)),
                ssh_passphrase: None,
            },
            &master_key,
            "secadmin",
            Timestamp(1),
        ),
        "upsert ssh key authgroup",
    );

    let dev = must_ok(
        Device::new(
            "pe-xr-1",
            "127.0.0.1",
            "syn-prof",
            CredentialsSource::Authgroup("ssh-ed25519-group".to_owned()),
            &sim.fingerprint_host_key(),
        ),
        "build pe-xr-1",
    )
    .with_port(sim.address().port());

    must_ok(
        inventory.add(dev.clone(), &["syn-prof".to_owned()], "admin", Timestamp(2)),
        "add pe-xr-1",
    );

    let yang_mod = r#"module syn-box {
      yang-version 1.1;
      namespace "urn:syn:box";
      prefix sb;
      container box {
        leaf hostname { type string; }
      }
    }"#;
    let schema = Arc::new(must_ok(
        must_ok(
            ContextBuilder::new().add_module_text(yang_mod, FormatSource::Yang),
            "add_module_text",
        )
        .compile(),
        "compile schema",
    ));
    let settings = EffectiveSettings {
        target: IdDatastore::Candidate,
        acquire_lock: true,
        validate: true,
        deletion: Deletion::Delete,
        default_operation: DefaultOperation::Merge,
        defaults_mode: DefaultMode::Explicit,
        read_filters: vec![r#"<box xmlns="urn:syn:box"/>"#.to_owned()],
        strict_read_schema: false,
    };

    let connector = NetconfConnector::new().with_timeouts(TransportTimeouts {
        connection: Duration::from_secs(10),
        response: Duration::from_secs(10),
    });

    let sync_report = must_ok(
        sync_from_with_key(
            &connector,
            &dev,
            Some(&settings),
            &schema,
            &store,
            "alice",
            Timestamp(3),
            Some(&master_key),
        )
        .await,
        "sync_from_with_key via SSH-key authgroup umap['alice']",
    );
    assert!(sync_report.version.is_some());

    let drift_report = must_ok(
        verify_drifts_with_key_and_user(
            &connector,
            &dev,
            Some(&settings),
            &schema,
            &store,
            Some(&master_key),
            Some("alice"),
        )
        .await,
        "verify_drifts via SSH-key authgroup umap['alice']",
    );
    assert_eq!(drift_report.state, SyncState::InPhase);

    sim.stop().await;
}
