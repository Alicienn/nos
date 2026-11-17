//! Locked tests of WP1109T: `sync-from`, `check-sync`, `compare-config` and the native dry-run of
//! a device managed through an adapter (`nos_adapter::sync`).
//!
//! Every test drives the real gRPC client (`GrpcBackend`) against the scripted mock adapter
//! (`MockAdapter::spawn_in_process`) and a real in-memory `Store`. The store is seeded directly
//! through the store API (never through `sync_from`), so each test only depends on the function
//! it checks. Device names, tokens, configuration values, signatures and transaction identifiers
//! are random per run. Waits are on events (a response), never on a duration; the only delay is
//! the wide guard that bounds a hung call.
//!
//! Choices made where the contract is open (also listed in `agentwork/reports/wp1109t.md`):
//! - the annex `adapter/fingerprint/<device>` holds the signature as UTF-8 text;
//! - an adapter that cannot tell the reverse of a change yields `reverse_steps == None` and a
//!   warning that mentions `reverse`;
//! - an invalid configuration is refused with `InvalidData`, `Validation` or `ProtocolViolation`.

use std::collections::BTreeMap;
use std::error::Error;
use std::future::Future;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use nos_adapter::backend::{AdapterBackend, Change, ChangeOp, ConnectionTarget};
use nos_adapter::client::{GrpcBackend, GrpcClientConfig};
use nos_adapter::credentials::Credentials;
use nos_adapter::errors::AdapterError;
use nos_adapter::mock::{
    MockAdapter, MockCapabilitiesSpec, MockDeviceSpec, MockFailPoint, MockFaultSpec, MockHandle,
    MockScript,
};
use nos_adapter::protocol::{MAX_MESSAGE_BYTES, RPC_DEADLINES};
use nos_adapter::sync::{
    CheckSyncReport, CheckSyncStatus, NativeDryRunDevice, NativeDryRunReport, SyncFromReport,
    check_sync, compare_config, dry_run_native, fingerprint_annex_key, sync_from,
};
use nos_data::codec_json::{JsonDecodingContext, JsonDecodingOptions, decoder_json};
use nos_data::defaults::DefaultMode;
use nos_data::diff::{Difference, diff};
use nos_data::tree::DataTree;
use nos_devices::drifts::{DriftReport, SyncState, compare};
use nos_devices::inventory::{CredentialsSource, Device, Inventory};
use nos_store::engine::{
    CommitNumber, DeviceChange, DeviceId, Store, Timestamp, validate_annex_key,
};
use nos_store::history_log::LogFilter;
use nos_txn::participant::NativeStep;
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};
use serde_json::{Value, json};

type R<T = ()> = Result<T, Box<dyn Error>>;

/// Wide guard delay: only reached when the awaited event never happens.
const GUARD: Duration = Duration::from_secs(30);

const MODULE_YANG: &str = r#"module example {
  yang-version 1.1;
  namespace "urn:example:wp1109t";
  prefix ex;
  container system {
    leaf name { type string; }
    leaf contact { type string; }
  }
}
"#;

const ANNEX_PREFIX: &str = "adapter/fingerprint/";
const PROFILE: &str = "adapter-test";

// ------------------------------------------------------------------ random values, directories

/// `n` random bytes rendered in lowercase hexadecimal (read from the system random source).
fn random_hex(n: usize) -> R<String> {
    use std::io::Read;
    let mut buf = vec![0u8; n];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut buf)?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

/// Temporary directory (mode 0700, short path), removed on drop.
struct TestDir(PathBuf);

impl TestDir {
    fn new() -> R<Self> {
        let path = std::env::temp_dir().join(format!("sy{}", random_hex(4)?));
        std::fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Awaits `future` with the wide guard delay.
async fn guard<T>(future: impl Future<Output = T>) -> R<T> {
    tokio::time::timeout(GUARD, future)
        .await
        .map_err(|_| "guard delay elapsed: the awaited event never happened".into())
}

// ------------------------------------------------------------------ fixture

/// Adapter capabilities of a fixture.
#[derive(Clone, Copy)]
struct Caps {
    fingerprint: &'static str,
    cheap: bool,
    rollback: &'static str,
}

impl Caps {
    /// Cheap configuration hash and native rollback.
    const CHEAP: Caps = Caps {
        fingerprint: "hash_of_config",
        cheap: true,
        rollback: "native",
    };
    /// No fingerprint at all.
    const NO_FINGERPRINT: Caps = Caps {
        fingerprint: "none",
        cheap: false,
        rollback: "native",
    };
    /// A fingerprint that is not cheap (a hash of the whole configuration).
    const COSTLY: Caps = Caps {
        fingerprint: "hash_of_config",
        cheap: false,
        rollback: "native",
    };
    /// Cheap fingerprint but no rollback: the adapter cannot tell the reverse.
    const NO_ROLLBACK: Caps = Caps {
        fingerprint: "hash_of_config",
        cheap: true,
        rollback: "none",
    };
}

/// RFC 7951 configuration of the modeled container for a given system name.
fn config(name: &str) -> Value {
    json!({ "example:system": { "name": name, "contact": "none" } })
}

fn fail_point(rpc: &str, code: &str, message: &str) -> MockFailPoint {
    MockFailPoint {
        rpc: rpc.to_owned(),
        device: None,
        nth: 1,
        fault: MockFaultSpec {
            code: code.to_owned(),
            message: message.to_owned(),
            effect: "UNCHANGED".to_owned(),
            retryable: false,
        },
    }
}

struct Fx {
    _dir: TestDir,
    handle: Option<MockHandle>,
    backend: GrpcBackend,
    schema: Arc<YangContext>,
    store: Store,
    /// Device identifiers, in creation order.
    devs: Vec<DeviceId>,
    /// Random system name of the live configuration of each device in the mock.
    live: Vec<String>,
}

fn schema() -> R<Arc<YangContext>> {
    let builder = ContextBuilder::new().add_module_text(MODULE_YANG, FormatSource::Yang)?;
    Ok(Arc::new(builder.compile()?))
}

async fn fixture_with(count: usize, caps: Caps, faults: Vec<MockFailPoint>) -> R<Fx> {
    let run = random_hex(3)?;
    let mut devs = Vec::new();
    let mut live = Vec::new();
    let mut devices = BTreeMap::new();
    for index in 0..count {
        let id = DeviceId::new(&format!("d{index}-{run}"))?;
        let name = format!("live-{}", random_hex(4)?);
        devices.insert(
            id.to_string(),
            MockDeviceSpec {
                config: config(&name),
                state: json!({}),
            },
        );
        devs.push(id);
        live.push(name);
    }
    let script = MockScript {
        capabilities: MockCapabilitiesSpec {
            fingerprint: caps.fingerprint.to_owned(),
            fingerprint_cheap: caps.cheap,
            rollback: caps.rollback.to_owned(),
            ..MockCapabilitiesSpec::default()
        },
        devices,
        fail_points: faults,
        ..MockScript::default()
    };
    let dir = TestDir::new()?;
    let token = random_hex(32)?;
    let handle = MockAdapter::spawn_in_process(dir.path(), &token, script).await?;
    let backend = GrpcBackend::connect(GrpcClientConfig {
        socket_path: handle.socket_path().to_path_buf(),
        token,
        max_message_bytes: MAX_MESSAGE_BYTES,
        deadlines: RPC_DEADLINES,
        notification_buffer: 256,
    })
    .await?;
    let store = Store::in_memory()?;
    for id in &devs {
        let target = ConnectionTarget {
            device: id.to_string(),
            address: "192.0.2.10".to_owned(),
            port: 22,
            settings_json: "{}".to_owned(),
            host_fingerprint: None,
        };
        let mut credentials = Credentials::with_username(format!("u{}", random_hex(3)?));
        credentials.insert_secret("password", random_hex(8)?.into_bytes());
        backend.connect(&target, &credentials).await?;
        let record = Device::new(
            id.as_str(),
            "192.0.2.10",
            PROFILE,
            CredentialsSource::Environment {
                user: "NOS_TEST_USER".to_owned(),
                password: "NOS_TEST_PASSWORD".to_owned(),
            },
            "SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ",
        )?;
        Inventory::on(&store).add(record, &[PROFILE.to_owned()], "seed", Timestamp(1))?;
    }
    Ok(Fx {
        _dir: dir,
        handle: Some(handle),
        backend,
        schema: schema()?,
        store,
        devs,
        live,
    })
}

async fn fixture(count: usize, caps: Caps) -> R<Fx> {
    fixture_with(count, caps, Vec::new()).await
}

impl Fx {
    fn handle(&self) -> R<&MockHandle> {
        self.handle
            .as_ref()
            .ok_or_else(|| "mock already stopped".into())
    }

    fn dev(&self, index: usize) -> R<&DeviceId> {
        self.devs.get(index).ok_or_else(|| "no such device".into())
    }

    fn live_name(&self, index: usize) -> R<&str> {
        self.live
            .get(index)
            .map(String::as_str)
            .ok_or_else(|| "no such device".into())
    }

    fn tree(&self, value: &Value) -> R<DataTree> {
        Ok(decoder_json(
            &self.schema,
            value.to_string().as_bytes(),
            &JsonDecodingContext::Data,
            &JsonDecodingOptions::default(),
        )?)
    }

    /// Writes a copy of `config(name)` for `dev`, and the fingerprint annex when given, in one
    /// store commit (the state `sync-from` leaves behind).
    fn seed(&self, dev: &DeviceId, name: &str, signature: Option<&str>) -> R<CommitNumber> {
        let empty = DataTree::new(Arc::clone(&self.schema));
        let difference = diff(&empty, &self.tree(&config(name))?)?;
        let mut tx = self.store.writing()?;
        tx.add(DeviceChange::Config {
            device: dev.clone(),
            base: None,
            difference,
        })?;
        if let Some(signature) = signature {
            tx.add(DeviceChange::Annex {
                key: format!("{ANNEX_PREFIX}{dev}"),
                bytes: Some(signature.as_bytes().to_vec()),
            })?;
        }
        Ok(tx.validate("seed".to_owned(), "seed".to_owned(), Timestamp(2))?)
    }

    fn copy(&self, dev: &DeviceId) -> R<Option<DataTree>> {
        Ok(self.store.read_config(dev, &self.schema)?.map(|c| c.tree))
    }

    fn commits(&self) -> R<usize> {
        Ok(self.store.log(&LogFilter::default())?.len())
    }

    fn annex(&self, dev: &DeviceId) -> R<Option<Vec<u8>>> {
        Ok(self.store.read_annex(&format!("{ANNEX_PREFIX}{dev}"))?)
    }

    /// Signature the mock reports for the current configuration of `dev`.
    async fn live_signature(&self, dev: &DeviceId) -> R<String> {
        Ok(guard(self.backend.fingerprint(dev.as_str())).await??.value)
    }

    async fn sync(&self, dev: &DeviceId, dry_run: bool) -> R<Result<SyncFromReport, AdapterError>> {
        guard(sync_from(
            &self.backend,
            dev,
            &self.schema,
            &self.store,
            "alice",
            Timestamp(10),
            dry_run,
        ))
        .await
    }

    async fn check(
        &self,
        dev: &DeviceId,
        full: bool,
        locked: bool,
    ) -> R<Result<CheckSyncReport, AdapterError>> {
        guard(check_sync(
            &self.backend,
            dev,
            &self.schema,
            &self.store,
            full,
            locked,
        ))
        .await
    }

    async fn native(
        &self,
        dev: &DeviceId,
        desired_name: &str,
        reverse: bool,
    ) -> R<Result<NativeDryRunDevice, AdapterError>> {
        let current = self.tree(&config(self.live_name(self.index_of(dev)?)?))?;
        let desired = self.tree(&config(desired_name))?;
        let difference: Difference = diff(&current, &desired)?;
        let transaction = format!("tx-{}", random_hex(6)?);
        guard(dry_run_native(
            &self.backend,
            dev,
            &transaction,
            &desired,
            &difference,
            reverse,
        ))
        .await
    }

    fn index_of(&self, dev: &DeviceId) -> R<usize> {
        self.devs
            .iter()
            .position(|d| d == dev)
            .ok_or_else(|| "unknown device".into())
    }

    fn calls(&self, rpc: &str) -> R<usize> {
        Ok(self.handle()?.calls(rpc))
    }
}

fn texts(steps: &[NativeStep]) -> Vec<String> {
    steps.iter().map(|s| s.text.clone()).collect()
}

// ------------------------------------------------------------------ sync-from

// exigence: NSO-DEVICE-SYNCFROM-01
#[tokio::test]
async fn syn_sync_from_stores_the_adapter_config_as_the_device_copy() -> R {
    let fx = fixture(1, Caps::CHEAP).await?;
    let dev = fx.dev(0)?.clone();
    let old = fx.seed(&dev, &format!("old-{}", random_hex(4)?), None)?;
    let commits = fx.commits()?;

    let report = fx.sync(&dev, false).await??;

    let version = report
        .version
        .ok_or("a changed configuration must create a commit")?;
    assert!(version > old, "the new copy has a later version");
    assert!(!report.unchanged);
    assert!(!report.dry_run);
    assert!(
        fx.calls("GetConfig")? >= 1,
        "the configuration is read from the adapter"
    );
    assert_eq!(
        fx.copy(&dev)?,
        Some(fx.tree(&config(fx.live_name(0)?))?),
        "the copy is what the adapter returned"
    );
    assert_eq!(fx.store.last_commit()?, Some(version));
    assert_eq!(fx.commits()?, commits + 1, "exactly one commit");
    Ok(())
}

// exigence: NSO-DEVICE-SYNCFROM-01
#[tokio::test]
async fn syn_sync_from_refuses_json_outside_the_adapter_model_and_keeps_the_copy() -> R {
    let fx = fixture(1, Caps::CHEAP).await?;
    let dev = fx.dev(0)?.clone();
    let old = format!("old-{}", random_hex(4)?);
    let signature = format!("sig-{}", random_hex(8)?);
    fx.seed(&dev, &old, Some(&signature))?;
    let commits = fx.commits()?;
    let before = fx.copy(&dev)?;
    fx.handle()?.change_out_of_band(
        dev.as_str(),
        json!({ "example:system": { "name": "x", "leaf-outside-the-model": random_hex(4)? } }),
    )?;

    let outcome = fx.sync(&dev, false).await?;

    assert!(
        matches!(
            outcome,
            Err(AdapterError::InvalidData { .. }
                | AdapterError::Validation { .. }
                | AdapterError::ProtocolViolation { .. })
        ),
        "JSON outside the model is refused with a validation error, got {outcome:?}"
    );
    assert_eq!(fx.copy(&dev)?, before, "the previous copy is unchanged");
    assert_eq!(fx.commits()?, commits, "nothing was committed");
    assert_eq!(
        fx.annex(&dev)?,
        Some(signature.into_bytes()),
        "the annex is unchanged"
    );
    Ok(())
}

// exigence: NSO-DEVICE-CHECKSYNC-02
#[tokio::test]
async fn syn_sync_from_stores_the_fingerprint_annex_in_the_same_commit() -> R {
    let fx = fixture(1, Caps::CHEAP).await?;
    let dev = fx.dev(0)?.clone();
    let commits = fx.commits()?;
    let signature = fx.live_signature(&dev).await?;

    let report = fx.sync(&dev, false).await??;

    let version = report.version.ok_or("the first sync creates a commit")?;
    let key = fingerprint_annex_key(&dev)?;
    assert_eq!(key, format!("{ANNEX_PREFIX}{dev}"));
    assert_eq!(
        fx.store.read_annex(&key)?,
        Some(signature.clone().into_bytes())
    );
    assert_eq!(report.fingerprint, Some(signature));
    assert_eq!(
        fx.store.commit_number_annex(&key)?,
        Some(version),
        "the annex was written by the commit that wrote the copy"
    );
    let stored = fx
        .store
        .read_config(&dev, &fx.schema)?
        .ok_or("no copy stored")?;
    assert_eq!(stored.version, version);
    assert_eq!(
        fx.commits()?,
        commits + 1,
        "copy and annex share one commit"
    );
    Ok(())
}

// exigence: NSO-DEVICE-SYNCFROM-05
#[tokio::test]
async fn syn_sync_from_dry_run_reports_without_writing() -> R {
    let fx = fixture(1, Caps::CHEAP).await?;
    let dev = fx.dev(0)?.clone();
    let signature = format!("sig-{}", random_hex(8)?);
    fx.seed(&dev, &format!("old-{}", random_hex(4)?), Some(&signature))?;
    let last = fx.store.last_commit()?;
    let commits = fx.commits()?;
    let before = fx.copy(&dev)?;

    let report = fx.sync(&dev, true).await??;

    assert!(report.dry_run);
    assert_eq!(report.version, None, "a dry run creates no commit");
    assert!(!report.unchanged, "the copy differs from the device");
    assert!(
        !report.changes_summary.is_empty(),
        "the report says what would be written"
    );
    assert_eq!(fx.store.last_commit()?, last);
    assert_eq!(fx.commits()?, commits);
    assert_eq!(fx.copy(&dev)?, before, "the copy is intact");
    assert_eq!(
        fx.annex(&dev)?,
        Some(signature.into_bytes()),
        "the annex is intact"
    );
    Ok(())
}

// ------------------------------------------------------------------ check-sync

// exigence: NSO-DEVICE-CHECKSYNC-03
#[tokio::test]
async fn syn_check_sync_in_sync_when_the_fingerprint_matches() -> R {
    let fx = fixture(1, Caps::CHEAP).await?;
    let dev = fx.dev(0)?.clone();
    let signature = fx.live_signature(&dev).await?;
    fx.seed(&dev, fx.live_name(0)?, Some(&signature))?;

    let report = fx.check(&dev, false, false).await??;

    assert_eq!(report.status, CheckSyncStatus::InSync);
    assert_eq!(report.status.as_str(), "in-sync");
    assert_eq!(report.received_signature, Some(signature.clone()));
    assert_eq!(report.expected_signature, Some(signature));
    assert!(!report.full_compare_used, "the cheap fingerprint is enough");
    assert_eq!(fx.calls("GetConfig")?, 0, "the configuration is not read");
    Ok(())
}

// exigence: NSO-DEVICE-CHECKSYNC-05
#[tokio::test]
async fn syn_check_sync_out_of_sync_reports_both_signatures() -> R {
    let fx = fixture(1, Caps::CHEAP).await?;
    let dev = fx.dev(0)?.clone();
    let stale = format!("stale-{}", random_hex(8)?);
    fx.seed(&dev, fx.live_name(0)?, Some(&stale))?;
    let signature = fx.live_signature(&dev).await?;
    assert_ne!(signature, stale);

    let report = fx.check(&dev, false, false).await??;

    assert_eq!(report.status, CheckSyncStatus::OutOfSync);
    assert_eq!(report.status.as_str(), "out-of-sync");
    assert_eq!(
        report.received_signature,
        Some(signature),
        "signature received from the device"
    );
    assert_eq!(
        report.expected_signature,
        Some(stale),
        "signature expected by the store"
    );
    Ok(())
}

// exigence: NSO-DEVICE-CHECKSYNC-04
#[tokio::test]
async fn syn_check_sync_unsupported_when_the_adapter_has_no_cheap_fingerprint() -> R {
    // No fingerprint at all: only the copy exists.
    let none = fixture(1, Caps::NO_FINGERPRINT).await?;
    let dev = none.dev(0)?.clone();
    none.seed(&dev, none.live_name(0)?, None)?;
    let report = none.check(&dev, false, false).await??;
    assert_eq!(report.status, CheckSyncStatus::Unsupported);
    assert_eq!(report.status.as_str(), "unsupported");
    assert!(report.reason.is_some(), "the reason says why");
    assert!(!report.full_compare_used);
    assert_eq!(none.calls("Fingerprint")?, 0);
    assert_eq!(none.calls("GetConfig")?, 0, "no full read unless asked");

    // A fingerprint that is not cheap, with a stored signature.
    let costly = fixture(1, Caps::COSTLY).await?;
    let dev = costly.dev(0)?.clone();
    costly.seed(
        &dev,
        costly.live_name(0)?,
        Some(&format!("sig-{}", random_hex(8)?)),
    )?;
    let report = costly.check(&dev, false, false).await??;
    assert_eq!(report.status, CheckSyncStatus::Unsupported);
    assert_eq!(
        costly.calls("Fingerprint")?,
        0,
        "a costly fingerprint is not read without `full`"
    );
    assert_eq!(costly.calls("GetConfig")?, 0);
    Ok(())
}

// exigence: NSO-DEVICE-CHECKSYNC-07
#[tokio::test]
async fn syn_check_sync_full_compares_the_config_when_asked() -> R {
    // The adapter has no fingerprint: `full` rereads the whole configuration.
    let fx = fixture(1, Caps::NO_FINGERPRINT).await?;
    let dev = fx.dev(0)?.clone();
    fx.seed(&dev, fx.live_name(0)?, None)?;

    let same = fx.check(&dev, true, false).await??;
    assert_eq!(same.status, CheckSyncStatus::InSync);
    assert!(same.full_compare_used, "the full comparison is reported");
    assert!(
        fx.calls("GetConfig")? >= 1,
        "the whole configuration was read"
    );

    fx.handle()?
        .change_out_of_band(dev.as_str(), config(&format!("drift-{}", random_hex(4)?)))?;
    let drifted = fx.check(&dev, true, false).await??;
    assert_eq!(drifted.status, CheckSyncStatus::OutOfSync);
    assert!(drifted.full_compare_used);

    // A costly fingerprint does not stop `full`: the configuration is compared instead.
    let costly = fixture(1, Caps::COSTLY).await?;
    let dev = costly.dev(0)?.clone();
    costly.seed(
        &dev,
        costly.live_name(0)?,
        Some(&format!("sig-{}", random_hex(8)?)),
    )?;
    let report = costly.check(&dev, true, false).await??;
    assert_eq!(report.status, CheckSyncStatus::InSync);
    assert!(report.full_compare_used);
    assert!(costly.calls("GetConfig")? >= 1);
    Ok(())
}

// exigence: NSO-DEVICE-CHECKSYNC-04
#[tokio::test]
async fn syn_check_sync_unknown_before_the_first_sync() -> R {
    let fx = fixture(1, Caps::CHEAP).await?;
    let dev = fx.dev(0)?.clone();

    let plain = fx.check(&dev, false, false).await??;
    assert_eq!(plain.status, CheckSyncStatus::Unknown);
    assert_eq!(plain.status.as_str(), "unknown");
    assert_eq!(plain.received_signature, None);
    assert_eq!(plain.expected_signature, None);

    let full = fx.check(&dev, true, false).await??;
    assert_eq!(
        full.status,
        CheckSyncStatus::Unknown,
        "there is no copy to compare with"
    );
    Ok(())
}

// exigence: NSO-DEVICE-CHECKSYNC-03
#[tokio::test]
async fn syn_check_sync_error_when_the_adapter_is_unreachable() -> R {
    // The adapter reports the device as unreachable.
    let secret = random_hex(8)?;
    let fx = fixture_with(
        1,
        Caps::CHEAP,
        vec![fail_point(
            "Fingerprint",
            "UNREACHABLE",
            &format!("link down {secret}"),
        )],
    )
    .await?;
    let dev = fx.dev(0)?.clone();
    fx.seed(
        &dev,
        fx.live_name(0)?,
        Some(&format!("sig-{}", random_hex(8)?)),
    )?;
    let report = fx.check(&dev, false, false).await??;
    assert_eq!(report.status, CheckSyncStatus::Error);
    assert_eq!(report.status.as_str(), "error");
    let reason = report.reason.ok_or("an error comes with its reason")?;
    assert!(!reason.is_empty());
    assert!(
        !reason.chars().any(char::is_control),
        "the reason is sanitized"
    );

    // The full read fails.
    let fx = fixture_with(
        1,
        Caps::NO_FINGERPRINT,
        vec![fail_point("GetConfig", "UNREACHABLE", "link down")],
    )
    .await?;
    let dev = fx.dev(0)?.clone();
    fx.seed(&dev, fx.live_name(0)?, None)?;
    let report = fx.check(&dev, true, false).await??;
    assert_eq!(report.status, CheckSyncStatus::Error);
    assert!(report.reason.is_some());

    // The adapter is gone.
    let mut fx = fixture(1, Caps::CHEAP).await?;
    let dev = fx.dev(0)?.clone();
    fx.seed(
        &dev,
        fx.live_name(0)?,
        Some(&format!("sig-{}", random_hex(8)?)),
    )?;
    if let Some(handle) = fx.handle.take() {
        handle.stop().await;
    }
    let report = fx.check(&dev, false, false).await??;
    assert_eq!(report.status, CheckSyncStatus::Error);
    assert!(report.reason.is_some());
    Ok(())
}

// exigence: NSO-DEVICE-CHECKSYNC-04
#[tokio::test]
async fn syn_check_sync_locked_when_the_device_is_locked() -> R {
    let fx = fixture(2, Caps::CHEAP).await?;
    let seeded = fx.dev(0)?.clone();
    let never_synced = fx.dev(1)?.clone();
    fx.seed(
        &seeded,
        fx.live_name(0)?,
        Some(&format!("sig-{}", random_hex(8)?)),
    )?;
    let journal = fx.handle()?.journal().len();

    for dev in [&seeded, &never_synced] {
        for full in [false, true] {
            let report = fx.check(dev, full, true).await??;
            assert_eq!(report.status, CheckSyncStatus::Locked);
            assert_eq!(report.status.as_str(), "locked");
        }
    }
    assert_eq!(
        fx.handle()?.journal().len(),
        journal,
        "the adapter was not called for a locked device"
    );
    Ok(())
}

// ------------------------------------------------------------------ compare-config

// exigence: NSO-DEVICE-COMPARE-02
#[tokio::test]
async fn syn_compare_config_text_has_the_same_format_as_the_netconf_comparison() -> R {
    let fx = fixture(1, Caps::CHEAP).await?;
    let dev = fx.dev(0)?.clone();
    let old = format!("old-{}", random_hex(4)?);
    fx.seed(&dev, &old, None)?;

    let report = guard(compare_config(&fx.backend, &dev, &fx.schema, &fx.store)).await??;

    let kept = fx.tree(&config(&old))?;
    let read = fx.tree(&config(fx.live_name(0)?))?;
    let expected = DriftReport {
        state: SyncState::Drift,
        difference: compare(&kept, &read, DefaultMode::Reduce)?,
        version_reference: None,
    }
    .text();
    assert!(!expected.is_empty());
    assert_eq!(
        report.text(),
        expected,
        "same text as `DriftReport::text` on a NETCONF device"
    );
    assert_eq!(report.state, SyncState::Drift);
    let text = report.text();
    let lines: Vec<&str> = text.lines().collect();
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("- ") && l.contains(&old)),
        "copy side: {lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("+ ") && l.contains(fx.live_name(0).unwrap_or_default())),
        "device side: {lines:?}"
    );
    Ok(())
}

// exigence: NSO-DEVICE-COMPARE-01
#[tokio::test]
async fn syn_compare_config_is_empty_when_the_configs_are_identical() -> R {
    let fx = fixture(1, Caps::CHEAP).await?;
    let dev = fx.dev(0)?.clone();
    fx.seed(&dev, fx.live_name(0)?, None)?;

    let report = guard(compare_config(&fx.backend, &dev, &fx.schema, &fx.store)).await??;

    assert_eq!(report.text(), "", "an empty output means identical");
    assert!(report.difference.is_empty());
    assert!(report.in_phase());
    assert!(
        fx.calls("GetConfig")? >= 1,
        "the device configuration was read"
    );
    Ok(())
}

// ------------------------------------------------------------------ native dry-run

/// Journal entries of the `Prepare` calls on `dev`.
fn prepares(fx: &Fx, dev: &DeviceId) -> R<Vec<Value>> {
    Ok(fx
        .handle()?
        .journal()
        .into_iter()
        .filter(|e| e.rpc == "Prepare" && e.device.as_deref() == Some(dev.as_str()))
        .map(|e| e.args)
        .collect())
}

// exigence: NSO-TXN-DRYRUN-01
#[tokio::test]
async fn syn_dry_run_native_has_no_effect_on_the_adapter() -> R {
    let fx = fixture(1, Caps::CHEAP).await?;
    let dev = fx.dev(0)?.clone();
    let before = guard(fx.backend.get_config(dev.as_str(), &[])).await??;

    let plan = fx
        .native(&dev, &format!("new-{}", random_hex(4)?), false)
        .await??;

    assert!(
        !plan.steps.is_empty(),
        "the dry run returns the native plan"
    );
    let calls = prepares(&fx, &dev)?;
    assert!(!calls.is_empty(), "the plan comes from `Prepare`");
    for args in &calls {
        assert_eq!(
            args["dry_run"],
            json!(true),
            "only dry-run Prepare calls: {args}"
        );
    }
    assert_eq!(fx.calls("Commit")?, 0, "nothing is committed");
    let after = guard(fx.backend.get_config(dev.as_str(), &[])).await??;
    assert_eq!(after, before, "the device configuration is untouched");
    Ok(())
}

// exigence: BRIEF-SIG-1
#[tokio::test]
async fn syn_dry_run_native_text_is_the_text_applied_at_commit() -> R {
    let fx = fixture(1, Caps::CHEAP).await?;
    let dev = fx.dev(0)?.clone();
    let new_name = format!("new-{}", random_hex(4)?);

    let plan = fx.native(&dev, &new_name, false).await??;

    assert_eq!(plan.device, dev);
    assert!(!plan.steps.is_empty());
    assert!(
        plan.steps
            .iter()
            .all(|s| s.text.contains("/example:system/name")),
        "the plan names the changed path: {:?}",
        texts(&plan.steps)
    );
    assert_eq!(plan.reverse_steps, None, "no reverse unless asked");

    // The same changes, prepared for real, give the same plan.
    let sent = prepares(&fx, &dev)?
        .into_iter()
        .next()
        .ok_or("no Prepare call in the journal")?;
    let mut changes = Vec::new();
    for entry in sent["changes"]
        .as_array()
        .ok_or("no changes in the Prepare call")?
    {
        let op = match entry["op"].as_str() {
            Some("create") => ChangeOp::Create,
            Some("merge") => ChangeOp::Merge,
            Some("replace") => ChangeOp::Replace,
            Some("delete") => ChangeOp::Delete,
            Some("remove") => ChangeOp::Remove,
            other => return Err(format!("unexpected operation {other:?}").into()),
        };
        let value_json = if matches!(op, ChangeOp::Delete | ChangeOp::Remove) {
            String::new()
        } else {
            serde_json::to_string(&new_name)?
        };
        changes.push(Change {
            path: entry["path"].as_str().ok_or("no path")?.to_owned(),
            op,
            value_json,
            order: u32::try_from(entry["order"].as_u64().ok_or("no order")?)?,
        });
    }
    let transaction = format!("tx-{}", random_hex(6)?);
    let real = guard(
        fx.backend
            .prepare(dev.as_str(), &transaction, &changes, None, false),
    )
    .await??;
    let dry: Vec<(String, bool)> = plan
        .steps
        .iter()
        .map(|s| (s.text.clone(), s.sensitive))
        .collect();
    let applied: Vec<(String, bool)> = real
        .plan
        .iter()
        .map(|s| (s.text.clone(), s.sensitive))
        .collect();
    assert_eq!(dry, applied, "the plan shown is the plan applied");
    let outcome = guard(fx.backend.commit(dev.as_str(), &transaction, &real.token)).await??;
    assert_eq!(usize::try_from(outcome.steps_applied)?, plan.steps.len());
    Ok(())
}

// exigence: NSO-TXN-DRYRUN-03
#[tokio::test]
async fn syn_dry_run_native_groups_steps_by_device_in_the_nso_native_layout() -> R {
    let fx = fixture(2, Caps::CHEAP).await?;
    let first = fx.dev(0)?.clone();
    let second = fx.dev(1)?.clone();
    let plan_a = fx
        .native(&first, &format!("new-{}", random_hex(4)?), false)
        .await??;
    let plan_b = fx
        .native(&second, &format!("new-{}", random_hex(4)?), false)
        .await??;
    let secret = format!("secret-{}", random_hex(8)?);
    let masked = NativeDryRunDevice {
        device: DeviceId::new(&format!("z-{}", random_hex(3)?))?,
        steps: vec![NativeStep {
            text: format!("set password {secret}"),
            sensitive: true,
        }],
        reverse_steps: None,
        warnings: Vec::new(),
    };
    let report = NativeDryRunReport {
        devices: vec![plan_a.clone(), plan_b.clone(), masked.clone()],
    };

    let text = report.format_nso_native();

    assert_eq!(
        text.matches("device {").count(),
        3,
        "one block per device: {text}"
    );
    assert!(
        text.matches('}').count() >= 3,
        "each block is closed: {text}"
    );
    assert!(!text.contains(&secret), "sensitive steps are masked");
    assert!(text.contains("***"), "the mask is shown");
    // Blocks follow the device order; inside a block: `name`, then `data`, then the steps.
    let mut cursor = 0;
    for (device, steps) in [
        (&plan_a.device, texts(&plan_a.steps)),
        (&plan_b.device, texts(&plan_b.steps)),
        (&masked.device, vec!["***".to_owned()]),
    ] {
        let block = text[cursor..]
            .find("device {")
            .ok_or("missing device block")?
            + cursor;
        let name = text[block..]
            .find(&format!("name {device}"))
            .ok_or_else(|| format!("missing `name {device}` in {text}"))?
            + block;
        let data = text[name..].find("data").ok_or("missing `data`")? + name;
        let mut position = data;
        for step in steps {
            position = text[position..]
                .find(&step)
                .ok_or_else(|| format!("missing step `{step}` in {text}"))?
                + position;
        }
        cursor = position;
    }
    Ok(())
}

// exigence: NSO-TXN-DRYRUN-06
#[tokio::test]
async fn syn_dry_run_reverse_shows_the_undo_steps_when_the_adapter_can_tell() -> R {
    let fx = fixture(1, Caps::CHEAP).await?;
    let dev = fx.dev(0)?.clone();
    let new_name = format!("new-{}", random_hex(4)?);
    let forward = fx.native(&dev, &new_name, false).await??;
    let both = fx.native(&dev, &new_name, true).await??;

    assert_eq!(
        both.steps, forward.steps,
        "`reverse` does not change the forward plan"
    );
    let reverse = both
        .reverse_steps
        .ok_or("the adapter can undo: reverse steps expected")?;
    assert!(!reverse.is_empty());
    assert!(
        reverse
            .iter()
            .all(|s| s.text.contains("/example:system/name")),
        "the reverse steps name the changed path: {:?}",
        texts(&reverse)
    );
    assert_eq!(
        fx.calls("Commit")?,
        0,
        "the reverse is computed without effect"
    );

    // An adapter without rollback cannot tell: a clear message instead of invented steps.
    let blind = fixture(1, Caps::NO_ROLLBACK).await?;
    let dev = blind.dev(0)?.clone();
    let answer = blind.native(&dev, &new_name, true).await??;
    assert_eq!(answer.reverse_steps, None);
    assert!(
        answer
            .warnings
            .iter()
            .any(|w| w.to_lowercase().contains("reverse")),
        "a warning explains why there is no reverse: {:?}",
        answer.warnings
    );
    assert!(!answer.steps.is_empty(), "the forward plan is still given");
    assert_eq!(blind.calls("Commit")?, 0);
    Ok(())
}

// ------------------------------------------------------------------ fingerprint annex key

// exigence: NSO-DEVICE-CHECKSYNC-02
#[tokio::test]
async fn syn_fingerprint_annex_key_is_per_device_and_validated() -> R {
    // Any permitted device name gives a valid key.
    for name in ["a", "r1.sub_dev-2", &"x".repeat(64)] {
        let id = DeviceId::new(name)?;
        let key = fingerprint_annex_key(&id)?;
        assert_eq!(key, format!("{ANNEX_PREFIX}{name}"));
        validate_annex_key(&key)?;
    }

    // The annex written by `sync-from` is under the key of its own device only.
    let fx = fixture(2, Caps::CHEAP).await?;
    let first = fx.dev(0)?.clone();
    let second = fx.dev(1)?.clone();
    let key_first = fingerprint_annex_key(&first)?;
    let key_second = fingerprint_annex_key(&second)?;
    assert_ne!(key_first, key_second);

    fx.sync(&first, false).await??;
    assert_eq!(fx.store.annex_keys(ANNEX_PREFIX)?, vec![key_first.clone()]);
    assert_eq!(
        fx.store.read_annex(&key_second)?,
        None,
        "the other device has no annex yet"
    );

    fx.sync(&second, false).await??;
    let mut expected = vec![key_first.clone(), key_second.clone()];
    expected.sort();
    assert_eq!(fx.store.annex_keys(ANNEX_PREFIX)?, expected);
    assert_eq!(
        fx.store.read_annex(&key_first)?,
        Some(fx.live_signature(&first).await?.into_bytes())
    );
    assert_eq!(
        fx.store.read_annex(&key_second)?,
        Some(fx.live_signature(&second).await?.into_bytes())
    );
    Ok(())
}
