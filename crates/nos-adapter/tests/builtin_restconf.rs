//! Locked acceptance tests (WP1121T): the built-in RESTCONF adapter (`runtime: builtin`,
//! `kind: restconf`) of `nos-adapter`, built on the native RESTCONF client of `nos-connect`.
//!
//! The adapter is reached through `nos_adapter::builtin::restconf::create()` (and, for the
//! package test, through the supervisor). The device is the RESTCONF simulator of the testkit
//! (`nos_testkit::sim_restconf`) on the loopback interface: its request journal (method, path and
//! query, body; never a header) is the independent oracle for what the adapter really sent.
//! Every credential, hostname and identifier is drawn at random at run time.
//!
//! Conventions chosen by these tests where the contract leaves room (also listed in the report):
//! - `settings` of the profile: `auth` (`basic`, `bearer`, `mtls`), `tls.ca_file` or
//!   `tls.pinned_sha256`, optional `root`, `use_yang_patch` (`auto`); the resolved secrets are
//!   `password` (basic), `token` (bearer), `private_key` (mtls) and the username of `Credentials`;
//! - the device address given to `connect` is `localhost` (the simulator certificate covers it);
//! - `Change.path` is an RFC 7951 instance path (`/example-sys:system/hostname`), `value_json` an
//!   RFC 7951 value; the native plan of a server without YANG-patch holds one step per HTTP request,
//!   written `<METHOD> <path> ...`, in ascending `Change.order` whatever the slice order;
//! - a leaf is sensitive when its name says so (`admin-password`); the step is flagged
//!   `sensitive`, displayed `***`, and the real value is what the device receives;
//! - an action path is `/<module>:<operation>`, its input `{"<module>:input": {...}}`;
//! - a `Delete` of an absent node may be refused at `prepare` or at `commit`: both leave the device
//!   unchanged (`AdapterEffect::Unchanged`);
//! - the fingerprint is the `ETag` of the data root (kind `DeviceSignature`); the SHA-256 fallback
//!   (server without `ETag`) cannot be exercised: the simulator always sends one.
//!
//! Waits are on events with a wide guard delay, never on a measured duration.

use std::error::Error;
use std::future::Future;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use nos_adapter::backend::{
    AdapterBackend, Change, ChangeOp, CommitOutcome, ConnectionTarget, FingerprintKind,
    RollbackStrategy,
};
use nos_adapter::builtin::restconf;
use nos_adapter::credentials::Credentials;
use nos_adapter::errors::{AdapterEffect, AdapterError};
use nos_adapter::package::{AdapterCatalog, BuiltinKind, RuntimeSpec};
use nos_adapter::supervisor::{AdapterStatus, AdapterSupervisor, SupervisorConfig};
use nos_testkit::sim_restconf::{
    RestconfLogEntry, SimRestconf, SimRestconfConfig, SimRestconfHandle,
};
use serde_json::{Value, json};
use tokio_stream::StreamExt;

type R<T = ()> = Result<T, Box<dyn Error>>;

/// Wide guard delay: only reached when the awaited event never happens.
const GUARD: Duration = Duration::from_secs(30);

// ------------------------------------------------------------------ helpers

/// `n` random bytes rendered in lowercase hexadecimal (system random source).
fn random_hex(n: usize) -> R<String> {
    use std::io::Read;
    let mut buf = vec![0u8; n];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut buf)?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

/// Awaits `fut` with the guard delay, so a hang becomes a failure.
async fn guard<F: Future>(fut: F) -> R<F::Output> {
    tokio::time::timeout(GUARD, fut)
        .await
        .map_err(|_| "guard delay elapsed".into())
}

/// The error of a result whose success type is not `Debug`.
fn err_of<T>(result: Result<T, AdapterError>) -> R<AdapterError> {
    match result {
        Ok(_) => Err("expected an error, got success".into()),
        Err(e) => Ok(e),
    }
}

fn backend() -> R<Arc<dyn AdapterBackend>> {
    Ok(restconf::create()?)
}

fn tx_id() -> R<String> {
    Ok(format!("tx-{}", random_hex(6)?))
}

fn find_key<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    match value {
        Value::Object(map) => map
            .get(key)
            .or_else(|| map.values().find_map(|child| find_key(child, key))),
        Value::Array(items) => items.iter().find_map(|child| find_key(child, key)),
        _ => None,
    }
}

fn change(path: &str, op: ChangeOp, value: Option<&str>, order: u32) -> Change {
    Change {
        path: path.to_owned(),
        op,
        value_json: value.map(|v| json!(v).to_string()).unwrap_or_default(),
        order,
    }
}

fn merge(path: &str, value: &str, order: u32) -> Change {
    change(path, ChangeOp::Merge, Some(value), order)
}

fn is_write(entry: &RestconfLogEntry) -> bool {
    !matches!(entry.method.as_str(), "GET" | "HEAD" | "OPTIONS")
}

async fn writes(sim: &SimRestconfHandle) -> Vec<RestconfLogEntry> {
    sim.log().await.into_iter().filter(is_write).collect()
}

// ------------------------------------------------------------------ the simulated device

/// A running simulator plus the credentials and files the profile needs.
struct Lab {
    sim: SimRestconfHandle,
    dir: PathBuf,
    device: String,
    user: String,
    password: String,
    token: String,
    host: String,
    ntp: String,
}

impl Lab {
    async fn new(yang_patch: bool) -> R<Self> {
        Self::build(yang_patch, false, Vec::new()).await
    }

    async fn build(yang_patch: bool, mtls: bool, extras: Vec<(&str, Value)>) -> R<Self> {
        let host = format!("host-{}", random_hex(4)?);
        let ntp = format!("ntp-{}", random_hex(4)?);
        let user = format!("user-{}", random_hex(3)?);
        let password = format!("pw-{}", random_hex(8)?);
        let token = format!("tok-{}", random_hex(12)?);
        let modules: Value = if yang_patch {
            json!(["example-sys", "ietf-yang-patch"])
        } else {
            json!(["example-sys"])
        };
        let mut data = json!({
            "example-sys:system": { "hostname": host, "ntp": { "server-address": ntp } },
            "example-sys:system-state": { "uptime": 4242 },
            "nos-sim:options": { "yang-patch": yang_patch, "nonconfig": ["example-sys:system-state"] },
            "nos-sim:modules": modules,
        });
        if let Value::Object(map) = &mut data {
            for (key, value) in extras {
                map.insert(key.to_owned(), value);
            }
        }
        let mut basic_users = std::collections::BTreeMap::new();
        basic_users.insert(user.clone(), password.clone());
        let sim = SimRestconf::start(SimRestconfConfig {
            initial_data: data,
            basic_users,
            bearer_tokens: vec![token.clone()],
            require_mtls: mtls,
            ..SimRestconfConfig::default()
        })
        .await?;
        let dir = std::env::temp_dir().join(format!("nsrcb{}", random_hex(4)?));
        std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
        std::fs::write(dir.join("ca.pem"), sim.ca_pem())?;
        Ok(Self {
            sim,
            dir,
            device: format!("dev-{}", random_hex(3)?),
            user,
            password,
            token,
            host,
            ntp,
        })
    }

    fn ca_file(&self) -> String {
        self.dir.join("ca.pem").to_string_lossy().into_owned()
    }

    fn settings(&self, auth: &str) -> Value {
        json!({ "auth": auth, "tls": { "ca_file": self.ca_file() }, "use_yang_patch": "auto" })
    }

    fn target(&self, settings: &Value) -> ConnectionTarget {
        ConnectionTarget {
            device: self.device.clone(),
            address: "localhost".to_owned(),
            port: self.sim.address().port(),
            settings_json: settings.to_string(),
            host_fingerprint: None,
        }
    }

    fn basic(&self) -> Credentials {
        let mut c = Credentials::with_username(self.user.clone());
        c.insert_secret("password", self.password.clone().into_bytes());
        c
    }

    fn bearer(&self) -> Credentials {
        let mut c = Credentials::with_username(self.user.clone());
        c.insert_secret("token", self.token.clone().into_bytes());
        c
    }

    /// A fresh backend connected with basic authentication and the CA file.
    async fn open(&self) -> R<Arc<dyn AdapterBackend>> {
        let b = backend()?;
        let target = self.target(&self.settings("basic"));
        guard(b.connect(&target, &self.basic())).await??;
        Ok(b)
    }

    /// The `example-sys:system` container as the adapter reads it.
    async fn system(&self, b: &Arc<dyn AdapterBackend>) -> R<Value> {
        let text = guard(b.get_config(&self.device, &[])).await??;
        let value: Value = serde_json::from_str(&text)?;
        find_key(&value, "example-sys:system")
            .cloned()
            .ok_or_else(|| format!("no example-sys:system in {text}").into())
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// `prepare` then `commit`; the error of either step. A failed commit is followed by an abort.
async fn apply(
    b: &Arc<dyn AdapterBackend>,
    device: &str,
    changes: &[Change],
) -> R<Result<CommitOutcome, AdapterError>> {
    let tx = tx_id()?;
    let plan = match guard(b.prepare(device, &tx, changes, None, false)).await? {
        Ok(plan) => plan,
        Err(e) => return Ok(Err(e)),
    };
    let result = guard(b.commit(device, &tx, &plan.token)).await?;
    if result.is_err() {
        let _ = guard(b.abort(device, &tx, &plan.token)).await;
    }
    Ok(result)
}

// ------------------------------------------------------------------ capabilities, reading

// exigence: NSO-TXN-ATOMIQUE-01
#[tokio::test]
async fn rcb_describe_reports_atomic_commit_only_when_the_server_supports_yang_patch() -> R {
    // Static facts, before any device is connected.
    let fresh = backend()?;
    let caps = guard(fresh.describe()).await??;
    assert_eq!(caps.protocol_version, 1);
    assert!(!caps.adapter_name.is_empty());
    assert!(!caps.adapter_version.is_empty());
    assert_eq!(caps.native_plan_language, "http");
    assert!(caps.actions && caps.notifications && caps.state_data);
    assert_eq!(caps.fingerprint, FingerprintKind::DeviceSignature);
    assert!(caps.fingerprint_cheap);
    assert!(!caps.needs_full_config);
    assert!(caps.max_changes_per_prepare > 0);
    let schema: Value = serde_json::from_str(&caps.settings_schema_json)?;
    assert!(schema.is_object());
    for key in ["auth", "tls"] {
        assert!(
            caps.settings_schema_json.contains(key),
            "settings schema lacks {key}: {}",
            caps.settings_schema_json
        );
    }

    // A server without YANG-patch: the adapter undoes by itself with inverse requests.
    let plain = Lab::new(false).await?;
    let b = plain.open().await?;
    let caps = guard(b.describe()).await??;
    assert!(!caps.atomic_commit, "no YANG-patch, no atomic commit");
    assert_eq!(caps.rollback, RollbackStrategy::InverseCommands);

    // A server with YANG-patch (RFC 8072): all or nothing on the server side.
    let patching = Lab::new(true).await?;
    let b = patching.open().await?;
    let caps = guard(b.describe()).await??;
    assert!(caps.atomic_commit, "YANG-patch gives an atomic commit");
    Ok(())
}

// exigence: NSO-DEVICE-ARBRE-11
#[tokio::test]
async fn rcb_connect_get_config_and_get_state_through_restconf() -> R {
    let lab = Lab::new(false).await?;
    let b = backend()?;

    // Not connected yet: every device call is refused.
    let e = err_of(guard(b.get_config(&lab.device, &[])).await?)?;
    assert!(matches!(e, AdapterError::NotConnected { .. }), "got {e:?}");

    guard(b.connect(&lab.target(&lab.settings("basic")), &lab.basic())).await??;
    let ping = guard(b.ping()).await??;
    assert_eq!(ping.devices_connected, 1);

    // Configuration: the config nodes only, never the simulator's reserved members.
    let text = guard(b.get_config(&lab.device, &[])).await??;
    let config: Value = serde_json::from_str(&text)?;
    assert_eq!(
        find_key(&config, "hostname"),
        Some(&json!(lab.host)),
        "{text}"
    );
    assert_eq!(
        find_key(&config, "server-address"),
        Some(&json!(lab.ntp)),
        "{text}"
    );
    assert!(!text.contains("uptime"), "state data in the config: {text}");
    assert!(!text.contains("nos-sim:"), "{text}");
    let filter = vec!["/example-sys:system".to_owned()];
    let filtered = guard(b.get_config(&lab.device, &filter)).await??;
    assert!(filtered.contains(&lab.host), "{filtered}");

    // State: the `config false` nodes only.
    let text = guard(b.get_state(&lab.device, &[])).await??;
    let state: Value = serde_json::from_str(&text)?;
    assert_eq!(find_key(&state, "uptime"), Some(&json!(4242)), "{text}");
    assert!(!text.contains(&lab.host), "config in the state: {text}");
    let paths = vec!["/example-sys:system-state".to_owned()];
    let text = guard(b.get_state(&lab.device, &paths)).await??;
    assert!(text.contains("4242"), "{text}");

    guard(b.disconnect(&lab.device)).await??;
    let e = err_of(guard(b.get_config(&lab.device, &[])).await?)?;
    assert!(matches!(e, AdapterError::NotConnected { .. }), "got {e:?}");
    Ok(())
}

// ------------------------------------------------------------------ native plan, dry run

// exigence: NSO-TXN-DRYRUN-03
#[tokio::test]
async fn rcb_prepare_builds_the_native_plan_as_http_requests() -> R {
    let lab = Lab::new(false).await?;
    let b = lab.open().await?;
    let new_host = format!("new-{}", random_hex(4)?);
    let new_ntp = format!("ntp-{}", random_hex(4)?);
    let changes = [
        merge("/example-sys:system/hostname", &new_host, 0),
        merge("/example-sys:system/ntp/server-address", &new_ntp, 1),
    ];
    let tx = tx_id()?;
    let plan = guard(b.prepare(&lab.device, &tx, &changes, None, false)).await??;
    assert!(!plan.token.is_empty());
    assert!(!plan.nothing_to_do);
    assert_eq!(plan.plan.len(), 2, "one step per HTTP request: {plan:?}");
    for step in &plan.plan {
        assert!(
            step.text.starts_with("PATCH /restconf/data/"),
            "native step: {}",
            step.text
        );
        assert!(!step.sensitive);
    }
    // Preparing is read-only: the device was not written.
    assert!(writes(&lab.sim).await.is_empty());

    // A delete is a DELETE request.
    let delete = [change(
        "/example-sys:system/ntp/server-address",
        ChangeOp::Delete,
        None,
        0,
    )];
    let tx_delete = tx_id()?;
    let plan_delete = guard(b.prepare(&lab.device, &tx_delete, &delete, None, false)).await??;
    assert_eq!(plan_delete.plan.len(), 1, "{plan_delete:?}");
    assert!(
        plan_delete.plan[0]
            .text
            .starts_with("DELETE /restconf/data/"),
        "{}",
        plan_delete.plan[0].text
    );

    // A change that equals the current value needs nothing.
    let same = [merge("/example-sys:system/hostname", &lab.host, 0)];
    let tx_same = tx_id()?;
    let plan_same = guard(b.prepare(&lab.device, &tx_same, &same, None, false)).await??;
    assert!(plan_same.nothing_to_do, "{plan_same:?}");
    assert!(plan_same.plan.is_empty());

    // Abort is idempotent and writes nothing.
    guard(b.abort(&lab.device, &tx, &plan.token)).await??;
    guard(b.abort(&lab.device, &tx, &plan.token)).await??;
    assert!(writes(&lab.sim).await.is_empty());
    Ok(())
}

// exigence: NSO-TXN-DRYRUN-01
#[tokio::test]
async fn rcb_dry_run_prepare_sends_no_write_request() -> R {
    let lab = Lab::new(false).await?;
    let b = lab.open().await?;
    let before = lab.system(&b).await?;
    let changes = [
        merge(
            "/example-sys:system/hostname",
            &format!("dry-{}", random_hex(4)?),
            0,
        ),
        merge(
            "/example-sys:system/ntp/server-address",
            &format!("dry-{}", random_hex(4)?),
            1,
        ),
    ];

    let tx_dry = tx_id()?;
    let dry = guard(b.prepare(&lab.device, &tx_dry, &changes, None, true)).await??;
    assert_eq!(dry.plan.len(), 2, "{dry:?}");
    assert!(dry.plan.iter().all(|s| s.text.starts_with("PATCH ")));
    assert!(
        writes(&lab.sim).await.is_empty(),
        "a dry run must not write: {:?}",
        writes(&lab.sim).await
    );
    assert_eq!(lab.system(&b).await?, before, "the device is untouched");

    // The dry-run plan is exactly the sequence that a real preparation would apply.
    let tx_real = tx_id()?;
    let real = guard(b.prepare(&lab.device, &tx_real, &changes, None, false)).await??;
    let dry_texts: Vec<&str> = dry.plan.iter().map(|s| s.text.as_str()).collect();
    let real_texts: Vec<&str> = real.plan.iter().map(|s| s.text.as_str()).collect();
    assert_eq!(dry_texts, real_texts);
    assert!(writes(&lab.sim).await.is_empty());
    Ok(())
}

// ------------------------------------------------------------------ commit, undo, revert

// exigence: NSO-TXN-ATOMIQUE-02
#[tokio::test]
async fn rcb_commit_with_yang_patch_is_all_or_nothing() -> R {
    let lab = Lab::new(true).await?;
    let b = lab.open().await?;
    let before = lab.system(&b).await?;

    // Success: one single YANG-patch request carries every edit.
    let new_host = format!("new-{}", random_hex(4)?);
    let new_ntp = format!("ntp-{}", random_hex(4)?);
    let ok = [
        merge("/example-sys:system/hostname", &new_host, 0),
        merge("/example-sys:system/ntp/server-address", &new_ntp, 1),
    ];
    let outcome = guard(apply(&b, &lab.device, &ok))
        .await??
        .map_err(|e| e.to_string())?;
    assert!(outcome.steps_applied >= 1);
    let sent = writes(&lab.sim).await;
    assert_eq!(sent.len(), 1, "one request for all the edits: {sent:?}");
    assert_eq!(sent[0].method, "PATCH");
    assert!(sent[0].body.contains("yang-patch"), "{}", sent[0].body);
    assert!(sent[0].body.contains(&new_host) && sent[0].body.contains(&new_ntp));
    let after = lab.system(&b).await?;
    assert_eq!(find_key(&after, "hostname"), Some(&json!(new_host)));
    assert_eq!(find_key(&after, "server-address"), Some(&json!(new_ntp)));

    // Failure: the second edit deletes a node that does not exist; the first one is not kept.
    let current = lab.system(&b).await?;
    let bad = [
        merge(
            "/example-sys:system/hostname",
            &format!("lost-{}", random_hex(4)?),
            0,
        ),
        change("/example-sys:system/nosuch-leaf", ChangeOp::Delete, None, 1),
    ];
    let e = err_of(guard(apply(&b, &lab.device, &bad)).await??)?;
    assert_eq!(e.effect(), AdapterEffect::Unchanged, "{e:?}");
    assert_eq!(lab.system(&b).await?, current, "all or nothing");
    assert_ne!(current, before);
    Ok(())
}

// exigence: NSO-TXN-ATOMIQUE-03
#[tokio::test]
async fn rcb_commit_without_yang_patch_undoes_applied_requests_on_failure() -> R {
    let lab = Lab::new(false).await?;
    let b = lab.open().await?;

    // Success: the requests leave in ascending `order`, whatever the slice order, and the native
    // plan lists exactly the requests that were sent.
    let new_host = format!("new-{}", random_hex(4)?);
    let new_ntp = format!("ntp-{}", random_hex(4)?);
    let ordered = [
        merge("/example-sys:system/ntp/server-address", &new_ntp, 1),
        merge("/example-sys:system/hostname", &new_host, 0),
    ];
    let tx = tx_id()?;
    let plan = guard(b.prepare(&lab.device, &tx, &ordered, None, false)).await??;
    let outcome = guard(b.commit(&lab.device, &tx, &plan.token)).await??;
    assert_eq!(outcome.steps_applied as usize, plan.plan.len());
    let sent = writes(&lab.sim).await;
    assert_eq!(sent.len(), plan.plan.len(), "{sent:?} against {plan:?}");
    for (request, step) in sent.iter().zip(&plan.plan) {
        assert!(
            step.text.starts_with(&request.method),
            "step {} / request {} {}",
            step.text,
            request.method,
            request.path
        );
    }
    assert!(sent[0].body.contains(&new_host), "order 0 first: {sent:?}");
    assert!(sent[1].body.contains(&new_ntp), "order 1 second: {sent:?}");

    // Failure: whatever was applied is undone, the device ends as it was.
    let current = lab.system(&b).await?;
    let bad = [
        merge(
            "/example-sys:system/hostname",
            &format!("lost-{}", random_hex(4)?),
            0,
        ),
        merge(
            "/example-sys:system/ntp/server-address",
            &format!("lost-{}", random_hex(4)?),
            1,
        ),
        change("/example-sys:system/nosuch-leaf", ChangeOp::Delete, None, 2),
    ];
    let e = err_of(guard(apply(&b, &lab.device, &bad)).await??)?;
    assert_eq!(e.effect(), AdapterEffect::Unchanged, "undone: {e:?}");
    assert_eq!(
        lab.system(&b).await?,
        current,
        "the applied requests are undone"
    );
    Ok(())
}

// exigence: NSO-TXN-ROLLBACK-01
#[tokio::test]
async fn rcb_revert_restores_the_previous_values_with_inverse_requests() -> R {
    let lab = Lab::new(false).await?;
    let b = lab.open().await?;
    let before = lab.system(&b).await?;

    // A replaced value, a created leaf and a deleted leaf.
    let changes = [
        merge(
            "/example-sys:system/hostname",
            &format!("new-{}", random_hex(4)?),
            0,
        ),
        merge(
            "/example-sys:system/location",
            &format!("room-{}", random_hex(4)?),
            1,
        ),
        change(
            "/example-sys:system/ntp/server-address",
            ChangeOp::Delete,
            None,
            2,
        ),
    ];
    let tx = tx_id()?;
    let plan = guard(b.prepare(&lab.device, &tx, &changes, None, false)).await??;
    let outcome = guard(b.commit(&lab.device, &tx, &plan.token)).await??;
    assert!(!outcome.revert_token.is_empty());
    let changed = lab.system(&b).await?;
    assert_ne!(changed, before);
    assert!(find_key(&changed, "location").is_some());
    assert!(find_key(&changed, "server-address").is_none());

    let writes_before_revert = writes(&lab.sim).await.len();
    guard(b.revert(&lab.device, &tx, &outcome.revert_token)).await??;
    assert_eq!(lab.system(&b).await?, before, "previous values restored");
    let revert_requests: Vec<RestconfLogEntry> = writes(&lab.sim)
        .await
        .into_iter()
        .skip(writes_before_revert)
        .collect();
    assert!(
        revert_requests.iter().any(|r| r.method == "DELETE"),
        "the created leaf is removed by an inverse request: {revert_requests:?}"
    );

    // Idempotent: a second revert succeeds and changes nothing.
    let count = writes(&lab.sim).await.len();
    guard(b.revert(&lab.device, &tx, &outcome.revert_token)).await??;
    assert_eq!(lab.system(&b).await?, before);
    assert_eq!(writes(&lab.sim).await.len(), count, "no second effect");
    Ok(())
}

// ------------------------------------------------------------------ fingerprint, conflict

// exigence: NSO-DEVICE-CHECKSYNC-01
#[tokio::test]
async fn rcb_fingerprint_uses_the_etag_or_a_hash_of_the_config() -> R {
    let lab = Lab::new(false).await?;
    let b = lab.open().await?;
    let first = guard(b.fingerprint(&lab.device)).await??;
    assert_eq!(first.kind, FingerprintKind::DeviceSignature);
    assert!(!first.value.is_empty());
    assert!(first.taken_at_ms > 0);
    let again = guard(b.fingerprint(&lab.device)).await??;
    assert_eq!(
        first.value, again.value,
        "stable while the device is stable"
    );

    // A change on the device rotates the ETag of the root, and so the fingerprint.
    let etag = lab
        .sim
        .change_out_of_band(json!({
            "example-sys:system": { "hostname": format!("oob-{}", random_hex(4)?) }
        }))
        .await?;
    let changed = guard(b.fingerprint(&lab.device)).await??;
    assert_ne!(changed.value, first.value);
    assert!(
        changed.value.contains(etag.trim_matches('"')),
        "fingerprint {} is not the ETag {etag}",
        changed.value
    );
    Ok(())
}

// exigence: NSO-TXN-ATOMIQUE-02
#[tokio::test]
async fn rcb_stale_base_through_etag_gives_a_conflict_fault() -> R {
    for yang_patch in [false, true] {
        let lab = Lab::new(yang_patch).await?;
        let b = lab.open().await?;
        let tx = tx_id()?;
        let changes = [merge(
            "/example-sys:system/hostname",
            &format!("mine-{}", random_hex(4)?),
            0,
        )];
        let plan = guard(b.prepare(&lab.device, &tx, &changes, None, false)).await??;

        // Somebody else changes the device between `prepare` and `commit`.
        let theirs = format!("theirs-{}", random_hex(4)?);
        lab.sim
            .change_out_of_band(json!({ "example-sys:system": { "hostname": theirs } }))
            .await?;
        let e = err_of(guard(b.commit(&lab.device, &tx, &plan.token)).await?)?;
        assert!(
            matches!(e, AdapterError::Conflict { .. }),
            "yang_patch={yang_patch}: {e:?}"
        );
        assert_eq!(e.effect(), AdapterEffect::Unchanged);
        assert!(writes(&lab.sim).await.is_empty(), "nothing was written");
        let seen = lab.system(&b).await?;
        assert_eq!(find_key(&seen, "hostname"), Some(&json!(theirs)));

        // A fresh preparation starts from the new base and succeeds.
        let mine = format!("mine-{}", random_hex(4)?);
        let again = [merge("/example-sys:system/hostname", &mine, 0)];
        guard(apply(&b, &lab.device, &again))
            .await??
            .map_err(|e| e.to_string())?;
        let seen = lab.system(&b).await?;
        assert_eq!(find_key(&seen, "hostname"), Some(&json!(mine)));
    }
    Ok(())
}

// ------------------------------------------------------------------ credentials, TLS

/// Connects with `settings` and `credentials`, then reads the configuration.
async fn attempt(
    lab: &Lab,
    settings: &Value,
    credentials: &Credentials,
) -> R<Result<String, AdapterError>> {
    let b = backend()?;
    let target = lab.target(settings);
    if let Err(e) = guard(b.connect(&target, credentials)).await? {
        return Ok(Err(e));
    }
    guard(b.get_config(&lab.device, &[])).await
}

// exigence: NSO-DEVICE-AUTHGROUP-01
#[tokio::test]
async fn rcb_credentials_are_resolved_from_refs_for_basic_bearer_and_mtls() -> R {
    let lab = Lab::new(false).await?;

    // Basic: `password` with the username.
    let text = guard(attempt(&lab, &lab.settings("basic"), &lab.basic()))
        .await??
        .map_err(|e| e.to_string())?;
    assert!(text.contains(&lab.host));
    let mut wrong = Credentials::with_username(lab.user.clone());
    let wrong_password = format!("bad-{}", random_hex(8)?);
    wrong.insert_secret("password", wrong_password.clone().into_bytes());
    let e = err_of(guard(attempt(&lab, &lab.settings("basic"), &wrong)).await??)?;
    assert!(matches!(e, AdapterError::AuthFailed { .. }), "got {e:?}");
    assert!(!format!("{e} {e:?}").contains(&wrong_password));

    // Bearer: `token`.
    let text = guard(attempt(&lab, &lab.settings("bearer"), &lab.bearer()))
        .await??
        .map_err(|e| e.to_string())?;
    assert!(text.contains(&lab.host));
    let mut wrong = Credentials::with_username(lab.user.clone());
    let wrong_token = format!("bad-{}", random_hex(8)?);
    wrong.insert_secret("token", wrong_token.clone().into_bytes());
    let e = err_of(guard(attempt(&lab, &lab.settings("bearer"), &wrong)).await??)?;
    assert!(matches!(e, AdapterError::AuthFailed { .. }), "got {e:?}");
    assert!(!format!("{e} {e:?}").contains(&wrong_token));

    // The secret that the method needs is missing: refused before any request.
    let before = lab.sim.log().await.len();
    let none = Credentials::with_username(lab.user.clone());
    assert!(
        guard(attempt(&lab, &lab.settings("basic"), &none))
            .await??
            .is_err()
    );
    assert!(
        guard(attempt(&lab, &lab.settings("bearer"), &none))
            .await??
            .is_err()
    );
    assert!(
        guard(attempt(&lab, &lab.settings("kerberos"), &lab.basic()))
            .await??
            .is_err(),
        "an unknown auth method is refused"
    );
    assert_eq!(lab.sim.log().await.len(), before, "no request was sent");

    // Mutual TLS: a device that requires a client certificate refuses an unknown identity.
    let strict = Lab::build(false, true, Vec::new()).await?;
    let private_key = format!("not-a-key-{}", random_hex(8)?);
    let mut identity = Credentials::with_username(strict.user.clone());
    identity.insert_secret("private_key", private_key.clone().into_bytes());
    let e = err_of(guard(attempt(&strict, &strict.settings("mtls"), &identity)).await??)?;
    assert!(!format!("{e} {e:?}").contains(&private_key), "{e:?}");
    assert!(
        strict.sim.log().await.is_empty(),
        "no HTTP request got through"
    );
    Ok(())
}

// exigence: BRIEF-SEC-1
#[tokio::test]
async fn rcb_tls_settings_ca_and_fingerprint_come_from_the_profile_settings() -> R {
    let lab = Lab::new(false).await?;

    // The CA file.
    assert!(
        guard(attempt(&lab, &lab.settings("basic"), &lab.basic()))
            .await??
            .is_ok()
    );
    // The pinned SHA-256 fingerprint of the server certificate.
    let pinned = json!({
        "auth": "basic",
        "tls": { "pinned_sha256": lab.sim.fingerprint_sha256() },
    });
    assert!(guard(attempt(&lab, &pinned, &lab.basic())).await??.is_ok());

    // Refusals: nothing reaches the device.
    let other = Lab::new(false).await?;
    let wrong_pin = json!({
        "auth": "basic",
        "tls": { "pinned_sha256": random_hex(32)? },
    });
    let wrong_ca = json!({
        "auth": "basic",
        "tls": { "ca_file": other.ca_file() },
    });
    let missing_ca = json!({
        "auth": "basic",
        "tls": { "ca_file": lab.dir.join("absent.pem").to_string_lossy() },
    });
    let none = json!({ "auth": "basic" });
    let empty = json!({ "auth": "basic", "tls": {} });
    let fresh = Lab::new(false).await?;
    for (name, settings) in [
        ("wrong pin", wrong_pin),
        ("wrong CA", wrong_ca),
        ("missing CA file", missing_ca),
        ("no tls settings", none),
        ("empty tls settings", empty),
    ] {
        let result = guard(attempt(&fresh, &settings, &fresh.basic())).await??;
        let text = format!("{result:?}");
        assert!(result.is_err(), "{name} must be refused: {text}");
        assert!(!text.contains(&fresh.password), "{name}: secret leaked");
        assert!(
            fresh.sim.log().await.is_empty(),
            "{name}: no request may reach the device"
        );
    }
    Ok(())
}

// ------------------------------------------------------------------ events, actions

// exigence: NSO-DEVICE-NOTIF-01
#[tokio::test]
async fn rcb_notifications_come_from_the_event_stream() -> R {
    let interface = format!("eth{}", random_hex(3)?);
    let events: Vec<Value> = (1..=3)
        .map(|seq| json!({ "example-sys:link-event": { "seq": seq, "interface": interface } }))
        .collect();
    let lab = Lab::build(
        false,
        false,
        vec![("nos-sim:notifications", Value::Array(events))],
    )
    .await?;
    let b = lab.open().await?;
    let mut stream = guard(b.notifications(std::slice::from_ref(&lab.device))).await??;

    let mut sequences = Vec::new();
    for expected in 1..=3_i64 {
        let item = guard(stream.next())
            .await?
            .ok_or("the stream ended too early")??;
        assert_eq!(item.device, lab.device);
        let payload: Value = serde_json::from_str(&item.payload_json)?;
        assert_eq!(find_key(&payload, "seq"), Some(&json!(expected)));
        assert_eq!(find_key(&payload, "interface"), Some(&json!(interface)));
        sequences.push(item.sequence);
    }
    assert!(
        sequences.windows(2).all(|w| w[0] < w[1]),
        "strictly increasing sequence numbers: {sequences:?}"
    );
    Ok(())
}

// exigence: NSO-DEVICE-ACTION-03
#[tokio::test]
async fn rcb_actions_map_to_restconf_operations() -> R {
    let status = format!("st-{}", random_hex(4)?);
    let lab = Lab::build(
        false,
        false,
        vec![(
            "nos-sim:rpcs",
            json!({
                "example-sys:reboot": { "example-sys:output": { "status": status } },
                "example-sys:ping": null,
            }),
        )],
    )
    .await?;
    let b = lab.open().await?;
    let delay = 5_000 + i64::from(u16::from_str_radix(&random_hex(2)?, 16)?);
    let input = json!({ "example-sys:input": { "delay": delay } }).to_string();

    let output = guard(b.action(&lab.device, "/example-sys:reboot", &input)).await??;
    let value: Value = serde_json::from_str(&output)?;
    assert_eq!(find_key(&value, "status"), Some(&json!(status)), "{output}");
    let posts: Vec<RestconfLogEntry> = lab
        .sim
        .log()
        .await
        .into_iter()
        .filter(|e| e.method == "POST")
        .collect();
    assert_eq!(posts.len(), 1, "{posts:?}");
    assert!(
        posts[0].path.contains("/restconf/operations/"),
        "{}",
        posts[0].path
    );
    assert!(posts[0].path.contains("reboot"), "{}", posts[0].path);
    assert!(
        posts[0].body.contains(&delay.to_string()),
        "{}",
        posts[0].body
    );

    // An operation without output succeeds too; an unknown one is refused.
    guard(b.action(&lab.device, "/example-sys:ping", "{}")).await??;
    let e = err_of(guard(b.action(&lab.device, "/example-sys:nosuch", "{}")).await?)?;
    assert!(!e.to_string().is_empty());
    assert!(writes(&lab.sim).await.iter().all(|w| w.method == "POST"));
    Ok(())
}

// ------------------------------------------------------------------ masking, package

// exigence: BRIEF-SEC-5
#[tokio::test]
async fn rcb_sensitive_values_are_masked_in_the_displayed_plan() -> R {
    let lab = Lab::new(false).await?;
    let b = lab.open().await?;
    let secret = format!("S3cr3t-{}", random_hex(8)?);
    let visible = format!("vis-{}", random_hex(4)?);
    let changes = [
        merge("/example-sys:system/hostname", &visible, 0),
        merge("/example-sys:system/admin-password", &secret, 1),
    ];
    let tx = tx_id()?;
    let plan = guard(b.prepare(&lab.device, &tx, &changes, None, false)).await??;
    assert!(
        plan.plan.iter().any(|s| s.sensitive),
        "the password step is flagged: {plan:?}"
    );
    assert!(plan.plan.iter().any(|s| !s.sensitive), "{plan:?}");
    for step in &plan.plan {
        if step.sensitive {
            assert_eq!(step.display_text(), "***");
        }
        assert!(!step.display_text().contains(&secret));
    }
    assert!(!format!("{plan:?}").contains(&secret), "Debug of the plan");
    assert!(plan.warnings.iter().all(|w| !w.contains(&secret)));

    // The device receives the real value.
    guard(b.commit(&lab.device, &tx, &plan.token)).await??;
    let sent = writes(&lab.sim).await;
    assert!(
        sent.iter().any(|w| w.body.contains(&secret)),
        "the real value is sent: {sent:?}"
    );
    Ok(())
}

/// A temporary directory (mode `0700`) removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> R<Self> {
        let root = std::env::temp_dir().join(format!("nsrp{}", random_hex(4)?));
        std::fs::DirBuilder::new().mode(0o700).create(&root)?;
        Ok(Self(root))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// exigence: NSO-DEVICE-NEDID-04
#[tokio::test]
async fn rcb_builtin_package_with_kind_restconf_loads_and_is_served_without_a_process() -> R {
    let temp = TempDir::new()?;
    let name = format!("rc{}", random_hex(3)?);
    let package = temp.0.join("packages").join(&name);
    std::fs::create_dir_all(package.join("yang"))?;
    std::fs::create_dir_all(temp.0.join("state"))?;
    std::fs::write(
        package.join("yang").join("nos-rc-test.yang"),
        "module nos-rc-test {\n  yang-version 1.1;\n  namespace \"urn:nos:test:rc\";\n  prefix rt;\n  container system { leaf hostname { type string; } }\n}\n",
    )?;
    std::fs::write(package.join("README.md"), format!("# {name}\n"))?;
    std::fs::write(
        package.join("adapter.yaml"),
        format!(
            "name: {name}\nversion: 0.1.0\nprotocol: nos.adapter.v1\nruntime:\n  type: builtin\n  kind: restconf\nyang_dir: yang\n"
        ),
    )?;

    let catalog = AdapterCatalog::scan(&temp.0.join("packages"))?;
    let loaded = catalog.get(&name).ok_or("the package is in the catalog")?;
    assert_eq!(
        loaded.manifest.runtime,
        RuntimeSpec::Builtin {
            kind: BuiltinKind::Restconf
        }
    );

    let config = SupervisorConfig {
        state_directory: temp.0.join("state"),
        health_interval: Duration::from_secs(3600),
        stop_timeout: Duration::from_millis(500),
        ..SupervisorConfig::default()
    };
    let supervisor = guard(AdapterSupervisor::start(catalog, config)).await??;
    let served = guard(supervisor.ensure_running(&name)).await??;

    let caps = guard(served.describe()).await??;
    assert_eq!(caps.protocol_version, 1);
    let report = supervisor
        .status()
        .into_iter()
        .find(|r| r.name == name)
        .ok_or("no status report")?;
    assert_eq!(report.status, AdapterStatus::Running);
    assert!(report.pid.is_none(), "a built-in adapter has no process");
    assert!(
        !temp
            .0
            .join("state")
            .join("adapters")
            .join(format!("{name}.sock"))
            .exists(),
        "and no socket"
    );

    // The served backend is the real RESTCONF adapter: it reaches a device.
    let lab = Lab::new(false).await?;
    guard(served.connect(&lab.target(&lab.settings("basic")), &lab.basic())).await??;
    let text = guard(served.get_config(&lab.device, &[])).await??;
    assert!(text.contains(&lab.host), "{text}");
    supervisor.stop_all().await;
    Ok(())
}
