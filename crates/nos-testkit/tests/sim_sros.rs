//! Acceptance tests for the local SR OS simulator preset.

use std::time::Duration;

use nos_testkit::client_netconf::{ClientNetconf, ConnectionParameters, HostKeyPolicy, Secret};
use nos_testkit::sim_netconf::Simulator;
use nos_testkit::sim_sros::{MODULE_NOKIA_CONF_TEST, config_sros};
use nos_testkit::sim_store::Datastore;

const CAP_NOKIA: &str = "urn:nokia.com:sros:ns:yang:sr:conf?module=nokia-conf&revision=2025-10-01";

async fn fixture() -> (nos_testkit::sim_netconf::SimulatorHandle, String, String) {
    let user = "sros-test-user".to_owned();
    let password = "sros-test-password".to_owned();
    let config = config_sros("sros-test", &user, &password);
    let sim = Simulator::start(config)
        .await
        .unwrap_or_else(|error| panic!("simulator startup: {error}"));
    (sim, user, password)
}

async fn session(
    sim: &nos_testkit::sim_netconf::SimulatorHandle,
    user: &str,
    password: &str,
) -> nos_testkit::client_netconf::SessionNetconf {
    tokio::time::timeout(
        Duration::from_secs(10),
        ClientNetconf::connect(ConnectionParameters {
            host: "127.0.0.1".to_owned(),
            port: sim.address().port(),
            user: user.to_owned(),
            secret: Secret::Password(password.to_owned()),
            host_key: HostKeyPolicy::AcceptEverything,
            timeout: Duration::from_secs(10),
            versions: vec![
                nos_testkit::sim_netconf::VersionBase::V1_0,
                nos_testkit::sim_netconf::VersionBase::V1_1,
            ],
        }),
    )
    .await
    .unwrap_or_else(|_| panic!("NETCONF connection timed out"))
    .unwrap_or_else(|error| panic!("NETCONF connection: {error}"))
}

// exigence: BRIEF-TEST-4
#[tokio::test]
async fn sros_annonce_candidate_validate_commit_confirme_et_l_espace_nokia() {
    let (sim, user, password) = fixture().await;
    let capabilities = sim.capabilities();
    assert!(
        capabilities
            .iter()
            .any(|value| value.contains(":candidate:"))
    );
    assert!(
        capabilities
            .iter()
            .any(|value| value.contains(":validate:"))
    );
    assert!(
        capabilities
            .iter()
            .any(|value| value.contains("confirmed-commit:1.1"))
    );
    assert!(capabilities.iter().any(|value| value == CAP_NOKIA));
    let _connection = session(&sim, &user, &password).await;
}

// exigence: NSO-DEVICE-ARBRE-11
#[tokio::test]
async fn sros_sert_le_module_nokia_conf_par_get_schema() {
    let (sim, user, password) = fixture().await;
    let mut connection = session(&sim, &user, &password).await;
    let response = connection
        .rpc("<get-schema xmlns=\"urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring\"><identifier>nokia-conf</identifier><version>2025-10-01</version><format>yang</format></get-schema>")
        .await
        .unwrap_or_else(|error| panic!("get-schema: {error}"));
    assert!(response.ok, "get-schema response: {}", response.raw);
    assert!(response.raw.contains(MODULE_NOKIA_CONF_TEST));
}

// exigence: NSO-DEVICE-SYNCFROM-01
#[tokio::test]
async fn sros_demarre_avec_une_config_initiale_lisible() {
    let (sim, user, password) = fixture().await;
    let mut connection = session(&sim, &user, &password).await;
    let response = connection
        .get_config(Datastore::Running, None)
        .await
        .unwrap_or_else(|error| panic!("get-config running: {error}"));
    assert!(response.ok, "get-config response: {}", response.raw);
    assert!(response.raw.contains("sr-initial"));
}

// exigence: BRIEF-JUR-1
#[test]
fn sros_n_a_aucun_texte_copie_du_constructeur() {
    let config = config_sros("sros-legal-test", "test-user", "test-password");
    assert!(MODULE_NOKIA_CONF_TEST.len() < 20 * 1024);
    assert!(
        !MODULE_NOKIA_CONF_TEST
            .to_ascii_lowercase()
            .contains("copyright")
    );
    assert!(
        !MODULE_NOKIA_CONF_TEST
            .to_ascii_lowercase()
            .contains("license")
    );
    assert!(!MODULE_NOKIA_CONF_TEST.contains("All rights reserved"));
    assert!(config.capabilities_additional.iter().any(|capability| {
        capability == "urn:nokia.com:sros:ns:yang:sr:conf?module=nokia-conf&revision=2025-10-01"
    }));
}
