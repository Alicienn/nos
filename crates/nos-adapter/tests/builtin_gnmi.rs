//! Tests of the built-in gNMI adapter (`BuiltinKind::Gnmi`) against the gNMI simulator of the
//! testkit: connection with a pinned TLS fingerprint, `get_config`, `prepare` / `commit` /
//! `revert`, conflict detection and refused credentials.

use std::sync::Arc;
use std::time::Duration;

use nos_adapter::backend::{AdapterBackend, Change, ChangeOp, ConnectionTarget};
use nos_adapter::builtin;
use nos_adapter::credentials::Credentials;
use nos_adapter::errors::AdapterError;
use nos_adapter::package::{AdapterCatalog, BuiltinKind, RuntimeSpec, validate_settings};
use nos_testkit::sim_gnmi::{
    ConfigGnmiSimulator, FixtureTls, GnmiAuthentication, GnmiIdentifier, GnmiSimulator,
    GnmiSimulatorHandle, OptionsFixtureTls, SecretGnmi,
};
use serde_json::{Value, json};

const DEVICE: &str = "eos-1";
const USER: &str = "operator";
const PASSWORD: &str = "test-password-1";
const IF1: &str = "/interfaces/interface[name='Ethernet1']";

/// Unwraps a setup result, naming what failed.
fn ok<T, E: std::fmt::Debug>(result: Result<T, E>, what: &str) -> T {
    match result {
        Ok(value) => value,
        Err(error) => panic!("{what}: {error:?}"),
    }
}

async fn simulator() -> GnmiSimulatorHandle {
    let fixture = ok(
        FixtureTls::generate(&OptionsFixtureTls::by_default()),
        "TLS fixture",
    );
    let mut config = ConfigGnmiSimulator::new_value("adapter-sim", fixture.identity_server());
    config.authentication = GnmiAuthentication::Credentials(vec![GnmiIdentifier {
        user: USER.to_owned(),
        password: SecretGnmi::new(PASSWORD),
    }]);
    config.data_initial.insert(
        "openconfig".to_owned(),
        json!({"interfaces": {"interface": [
            {"name": "Ethernet1", "config": {"name": "Ethernet1", "mtu": 1500, "description": "uplink"}}
        ]}}),
    );
    ok(GnmiSimulator::start(config).await, "simulator")
}

fn target(sim: &GnmiSimulatorHandle, settings: Value) -> ConnectionTarget {
    ConnectionTarget {
        device: DEVICE.to_owned(),
        address: "127.0.0.1".to_owned(),
        port: sim.address().port(),
        settings_json: settings.to_string(),
        host_fingerprint: None,
    }
}

fn settings(sim: &GnmiSimulatorHandle) -> Value {
    json!({
        "tls": {"pinned_sha256": sim.fingerprint_certificate(), "server_name": "localhost"},
        "origin": "openconfig",
        "read_paths": ["/interfaces"],
        "timeouts": {"request_seconds": 10, "connect_seconds": 10}
    })
}

fn credentials(password: &str) -> Credentials {
    let mut credentials = Credentials::with_username(USER);
    credentials.insert_secret("password", password.as_bytes().to_vec());
    credentials
}

async fn connected(sim: &GnmiSimulatorHandle) -> Arc<dyn AdapterBackend> {
    let backend = ok(builtin::create(BuiltinKind::Gnmi), "gnmi backend");
    ok(
        backend
            .connect(&target(sim, settings(sim)), &credentials(PASSWORD))
            .await,
        "connect",
    );
    backend
}

fn change(op: ChangeOp, path: &str, value: &str, order: u32) -> Change {
    Change {
        path: path.to_owned(),
        op,
        value_json: value.to_owned(),
        order,
    }
}

fn mtu(sim: &GnmiSimulatorHandle) -> Value {
    sim.data("openconfig")
        .and_then(|data| data.pointer("/interfaces/interface/0/config/mtu").cloned())
        .unwrap_or(Value::Null)
}

#[tokio::test(flavor = "multi_thread")]
async fn describe_and_get_config_read_the_device() {
    let sim = simulator().await;
    let backend = connected(&sim).await;
    let caps = backend.describe().await.expect("describe");
    assert_eq!(caps.adapter_name, "gnmi");
    assert!(caps.atomic_commit);
    let config: Value =
        serde_json::from_str(&backend.get_config(DEVICE, &[]).await.expect("get_config"))
            .expect("JSON");
    assert_eq!(
        config.pointer("/interfaces/interface/0/config/mtu"),
        Some(&json!(1500))
    );
    let filtered: Value = serde_json::from_str(
        &backend
            .get_config(DEVICE, &[format!("{IF1}/config/description")])
            .await
            .expect("filtered get_config"),
    )
    .expect("JSON");
    assert_eq!(
        filtered.pointer("/interfaces/interface/0/config/description"),
        Some(&json!("uplink"))
    );
    backend.disconnect(DEVICE).await.expect("disconnect");
    sim.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn prepare_commit_then_revert_restores_the_device() {
    let sim = simulator().await;
    let backend = connected(&sim).await;
    let changes = [
        change(ChangeOp::Merge, &format!("{IF1}/config/mtu"), "9000", 1),
        change(
            ChangeOp::Create,
            "/interfaces/interface[name='Ethernet2']",
            r#"[{"name":"Ethernet2","config":{"name":"Ethernet2","mtu":1400}}]"#,
            2,
        ),
    ];
    // Dry run: a plan, no change on the device.
    let dry = backend
        .prepare(DEVICE, "tx-dry", &changes, None, true)
        .await
        .expect("dry run");
    assert!(!dry.nothing_to_do);
    assert_eq!(dry.plan.len(), 2);
    assert!(
        dry.plan[0].text.contains("gNMI Set update"),
        "{:?}",
        dry.plan
    );
    assert_eq!(mtu(&sim), json!(1500));

    let prepared = backend
        .prepare(DEVICE, "tx-1", &changes, None, false)
        .await
        .expect("prepare");
    assert_eq!(mtu(&sim), json!(1500), "prepare must not write");
    let outcome = backend
        .commit(DEVICE, "tx-1", &prepared.token)
        .await
        .expect("commit");
    assert_eq!(outcome.steps_applied, 2);
    assert_eq!(mtu(&sim), json!(9000));
    let data = sim.data("openconfig").expect("data");
    assert_eq!(
        data.pointer("/interfaces/interface")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(2)
    );

    backend
        .revert(DEVICE, "tx-1", &outcome.revert_token)
        .await
        .expect("revert");
    assert_eq!(mtu(&sim), json!(1500));
    let data = sim.data("openconfig").expect("data");
    assert_eq!(
        data.pointer("/interfaces/interface")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(1)
    );
    // A second revert is a no-op.
    backend
        .revert(DEVICE, "tx-1", &outcome.revert_token)
        .await
        .expect("idempotent revert");
    sim.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn unchanged_values_give_nothing_to_do() {
    let sim = simulator().await;
    let backend = connected(&sim).await;
    let plan = backend
        .prepare(
            DEVICE,
            "tx-noop",
            &[change(
                ChangeOp::Merge,
                &format!("{IF1}/config/mtu"),
                "1500",
                1,
            )],
            None,
            false,
        )
        .await
        .expect("prepare");
    assert!(plan.nothing_to_do);
    sim.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_change_is_a_conflict_and_nothing_is_written() {
    let sim = simulator().await;
    let backend = connected(&sim).await;
    let other = connected(&sim).await;
    let mtu_path = format!("{IF1}/config/mtu");
    let prepared = backend
        .prepare(
            DEVICE,
            "tx-a",
            &[change(ChangeOp::Merge, &mtu_path, "9000", 1)],
            None,
            false,
        )
        .await
        .expect("prepare");
    // Somebody else changes the same leaf between prepare and commit.
    let rival = other
        .prepare(
            DEVICE,
            "tx-b",
            &[change(ChangeOp::Merge, &mtu_path, "2000", 1)],
            None,
            false,
        )
        .await
        .expect("rival prepare");
    other
        .commit(DEVICE, "tx-b", &rival.token)
        .await
        .expect("rival commit");
    let error = backend
        .commit(DEVICE, "tx-a", &prepared.token)
        .await
        .expect_err("conflict");
    assert!(matches!(error, AdapterError::Conflict { .. }), "{error:?}");
    assert_eq!(mtu(&sim), json!(2000));
    sim.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn delete_of_a_missing_node_is_refused_but_remove_is_not() {
    let sim = simulator().await;
    let backend = connected(&sim).await;
    let missing = "/interfaces/interface[name='Ethernet9']";
    let error = backend
        .prepare(
            DEVICE,
            "tx-d",
            &[change(ChangeOp::Delete, missing, "", 1)],
            None,
            true,
        )
        .await
        .expect_err("delete of a missing node");
    assert!(
        matches!(error, AdapterError::Validation { .. }),
        "{error:?}"
    );
    let plan = backend
        .prepare(
            DEVICE,
            "tx-r",
            &[change(ChangeOp::Remove, missing, "", 1)],
            None,
            true,
        )
        .await
        .expect("remove of a missing node");
    assert!(plan.nothing_to_do);
    sim.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_password_is_an_authentication_failure() {
    let sim = simulator().await;
    let backend = builtin::create(BuiltinKind::Gnmi).expect("gnmi backend");
    let error = tokio::time::timeout(
        Duration::from_secs(30),
        backend.connect(&target(&sim, settings(&sim)), &credentials("wrong")),
    )
    .await
    .expect("no hang")
    .expect_err("refused");
    assert!(
        matches!(error, AdapterError::AuthFailed { .. }),
        "{error:?}"
    );
    sim.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn settings_without_tls_are_refused() {
    let sim = simulator().await;
    let backend = builtin::create(BuiltinKind::Gnmi).expect("gnmi backend");
    let error = backend
        .connect(
            &target(&sim, json!({"origin": "openconfig"})),
            &credentials(PASSWORD),
        )
        .await
        .expect_err("tls is mandatory");
    assert!(
        matches!(error, AdapterError::InvalidSettings { .. }),
        "{error:?}"
    );
    sim.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn fingerprint_follows_the_configuration() {
    let sim = simulator().await;
    let backend = connected(&sim).await;
    let before = backend.fingerprint(DEVICE).await.expect("fingerprint");
    let prepared = backend
        .prepare(
            DEVICE,
            "tx-f",
            &[change(
                ChangeOp::Merge,
                &format!("{IF1}/config/mtu"),
                "9000",
                1,
            )],
            None,
            false,
        )
        .await
        .expect("prepare");
    backend
        .commit(DEVICE, "tx-f", &prepared.token)
        .await
        .expect("commit");
    let after = backend.fingerprint(DEVICE).await.expect("fingerprint");
    assert_ne!(before.value, after.value);
    sim.stop().await;
}

#[test]
fn shipped_package_is_a_valid_builtin_gnmi_package_for_derived_settings() {
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../adapters/gnmi");
    let temp = std::env::temp_dir().join(format!("nos-gnmi-pkg-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp);
    let package = temp.join("gnmi");
    std::fs::create_dir_all(package.join("yang")).expect("temp package");
    for file in [
        "adapter.yaml",
        "README.md",
        "yang/nos-gnmi-placeholder.yang",
    ] {
        std::fs::copy(source.join(file), package.join(file)).expect("copy package file");
    }
    let catalog = AdapterCatalog::scan(&temp).expect("scan");
    let found = catalog.get("gnmi").expect("package gnmi");
    assert_eq!(
        found.manifest.runtime,
        RuntimeSpec::Builtin {
            kind: BuiltinKind::Gnmi
        }
    );
    let settings = nos_adapter::builtin::gnmi::profile_settings(
        "json_ietf",
        "openconfig",
        &["/interfaces".to_owned()],
        &["openconfig-interfaces".to_owned()],
        Some("eos1"),
    );
    validate_settings("gnmi", &found.manifest.settings_schema, &settings)
        .expect("derived settings fit the manifest");
    let _ = std::fs::remove_dir_all(&temp);
}
