//! The RESTCONF driver of the conformance kit talks to a real HTTPS server (the in-memory
//! RESTCONF simulator), instead of answering "unavailable" to every call.

use nos_testkit::conformance::{OperationsFragment, RestconfDriver, ServerDriver, ValueToPath};
use nos_testkit::sim_restconf::{SimRestconf, SimRestconfConfig};
use serde_json::json;

fn pem(handle: &nos_testkit::sim_restconf::SimRestconfHandle) -> String {
    String::from_utf8_lossy(handle.ca_pem()).into_owned()
}

#[tokio::test]
async fn the_driver_reaches_the_server_over_https_and_trusts_only_its_authority() {
    let sim = SimRestconf::start(SimRestconfConfig::default())
        .await
        .expect("simulator started");
    let url = format!("https://127.0.0.1:{}", sim.address().port());
    let trusted = RestconfDriver::new(&url, &pem(&sim), "");
    assert!(
        trusted.available().await.expect("probe"),
        "the server answers on /restconf"
    );
    // Another authority: the TLS handshake fails, the server is reported unavailable.
    let other = SimRestconf::start(SimRestconfConfig::default())
        .await
        .expect("second simulator");
    let untrusted = RestconfDriver::new(&url, &pem(&other), "");
    assert!(!untrusted.available().await.expect("probe"));
    // Without any authority no connection is attempted.
    let anonymous = RestconfDriver::new(&url, "", "");
    assert!(anonymous.available().await.is_err() || std::env::var("NOS_CONFORMANCE_CA").is_ok());
}

#[tokio::test]
async fn plain_http_is_refused() {
    let driver = RestconfDriver::new("http://127.0.0.1:1", "", "");
    assert!(driver.available().await.is_err());
}

#[tokio::test]
async fn an_update_fragment_is_sent_as_one_patch_of_the_device_configuration() {
    let sim = SimRestconf::start(SimRestconfConfig::default())
        .await
        .expect("simulator started");
    let url = format!("https://127.0.0.1:{}", sim.address().port());
    let driver = RestconfDriver::new(&url, &pem(&sim), "");
    let fragment = OperationsFragment {
        deletions: Vec::new(),
        replacements: Vec::new(),
        updates: vec![ValueToPath {
            path: "/m:interfaces/interface[name=eth0]/mtu".to_owned(),
            value: json!(1500),
        }],
    };
    let _ = driver.apply("r1", &fragment, None).await.expect("sent");
    let log = sim.log().await;
    let patch = log
        .iter()
        .find(|entry| entry.method == "PATCH")
        .expect("one PATCH reached the server");
    assert!(
        patch
            .path
            .starts_with("/restconf/data/tailf-ncs:devices/device=r1/config"),
        "{}",
        patch.path
    );
    let body: serde_json::Value = serde_json::from_str(&patch.body).expect("JSON body");
    assert_eq!(
        body,
        json!({"m:interfaces": {"interface": [{"name": "eth0", "mtu": 1500}]}})
    );
    assert_eq!(
        log.iter().filter(|entry| entry.method == "PATCH").count(),
        1
    );
}

#[tokio::test]
async fn a_fragment_that_cannot_be_one_request_is_refused_and_the_plan_is_not_faked() {
    let sim = SimRestconf::start(SimRestconfConfig::default())
        .await
        .expect("simulator started");
    let url = format!("https://127.0.0.1:{}", sim.address().port());
    let driver = RestconfDriver::new(&url, &pem(&sim), "");
    let mixed = OperationsFragment {
        deletions: vec!["/m:a/b".to_owned()],
        replacements: Vec::new(),
        updates: vec![ValueToPath {
            path: "/m:a/c".to_owned(),
            value: json!(1),
        }],
    };
    assert!(driver.apply("r1", &mixed, None).await.is_err());
    assert!(
        sim.log().await.is_empty(),
        "nothing is sent for a refused fragment"
    );
    assert!(driver.display_plan("r1", &mixed, None).await.is_err());
    assert!(sim.log().await.is_empty());
    // A plan request carries `?dry-run=native` (the simulator has no plan, so it cannot answer).
    let update = OperationsFragment {
        updates: vec![ValueToPath {
            path: "/m:a/c".to_owned(),
            value: json!(1),
        }],
        ..OperationsFragment::default()
    };
    assert!(driver.display_plan("r1", &update, None).await.is_err());
    let log = sim.log().await;
    assert!(
        log.iter()
            .any(|entry| entry.method == "PATCH" && entry.path.ends_with("?dry-run=native")),
        "{log:?}"
    );
    assert!(driver.apply("bad name", &mixed, None).await.is_err());
}
