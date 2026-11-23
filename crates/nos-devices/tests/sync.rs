//! Acceptance tests (WP121T) for reading a device's config (`sync-from`): the kept copy
//! is replaced by what the device returns, with a version in the history.
//!
//! Written against the signatures and the documentation of contract `contrats/nos-devices/` (WP105),
//! without reading `src/` beyond the public signatures. Where the package spec and the contract
//! diverge, the test follows the contract (see `agentwork/reports/wp121t.md`).
//!
//! Device on the other side: the simulator of `nos-testkit` (real SSH, local). Most tests
//! open the session themselves and call `sync_on_session` (the credentials are
//! then passed directly to `SshTarget`). `sync_from` reads its credentials from
//! the environment; the 2024 edition forbids `set_var` without `unsafe` (`unsafe_code = "forbid"`),
//! so the tests that call it re-run the test binary on a single test (`--exact`) with
//! variables set by `Command::env` (random values drawn by the parent). The parent
//! checks that the child succeeded; the child carries the real assertions.
//!
//! The simulator cannot return malformed XML: `sync_unreadable_response` uses a
//! test double of `DeviceSession` (the contract provides `sync_on_session` for them).

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nos_connect::errors::ConnectionError;
use nos_connect::netconf_client::{
    Capabilities, ClientNetconf, Connector, DeviceSession, Filter, NetconfConnector, OptionsEdition,
};
use nos_connect::netconf_transport::{Authentication, HostVerification, Secret, SshTarget};
use nos_connect::profile::{DeviceProfile, EffectiveSettings};
use nos_connect::schemas::CacheSchemas;
use nos_data::codec_xml::{DecodingOptions, decoder_xml};
use nos_data::diff::diff;
use nos_data::path::DataPath;
use nos_data::tree::{DataTree, IdDatastore};
use nos_devices::errors::DeviceError;
use nos_devices::inventory::{CredentialsSource, Device, Inventory, decode_record};
use nos_devices::sync::{SyncReport, load_models, sync_from, sync_on_session};
use nos_store::engine::{CommitNumber, DeviceChange, DeviceId, NewCommit, Store, Timestamp};
use nos_store::errors::StorageError;
use nos_store::format::RecordedChange;
use nos_store::history_log::LogFilter;
use nos_testkit::sim_netconf::{
    Authentication as AuthSim, ConfigSimulator, Direction, ModuleYang, Simulator, SimulatorHandle,
};
use nos_testkit::sim_store::{Datastore, NS_NETCONF_BASE, NodeXml};
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};

const NS: &str = "urn:nos:wp121t";
const PROFILE_NAME: &str = "profil-wp121t";
const VAR_USER: &str = "NOS_WP121T_UTILISATEUR";
const VAR_PASSWORD: &str = "NOS_WP121T_MOT_DE_PASSE";
const VAR_CHILD: &str = "NOS_WP121T_ENFANT";

const MODULE_YANG: &str = r#"module nos-wp121t {
  yang-version 1.1;
  namespace "urn:nos:wp121t";
  prefix w;
  revision 2024-01-10 { description "test"; }
  container conf {
    leaf nom { type string; }
    list interface {
      key "nom";
      leaf nom { type string; }
      leaf mtu { type uint32; }
    }
  }
  container autre {
    leaf x { type string; }
  }
}
"#;

/// Test profile: a single root read (`conf`), the module `nos-wp121t` as starting point.
const YAML_PROFILE: &str = r#"name: profil-wp121t
brand: test
model: simulateur
family: test
support_level: simulateur
recognition:
  - "urn:ietf:params:netconf:base:1.0"
modules:
  source: get-schema
  departure: ["nos-wp121t"]
target_datastore: running
read_filters:
  - '<conf xmlns="urn:nos:wp121t"/>'
"#;

// ---------------------------------------------------------------------------------------
// General helpers (no unwrap nor expect)
// ---------------------------------------------------------------------------------------

/// Unwraps a `Result`, citing the context.
fn ok<T, E: std::fmt::Debug>(outcome: Result<T, E>, context: &str) -> T {
    outcome.unwrap_or_else(|e| panic!("{context} : {e:?}"))
}

/// Unwraps a `Option`, citing the context.
fn present<T>(value: Option<T>, context: &str) -> T {
    value.unwrap_or_else(|| panic!("{context} : absent"))
}

/// Random (hexadecimal) string prefixed with `path_prefix`, drawn at runtime.
fn random(path_prefix: &str) -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut output = String::from(path_prefix);
    for _ in 0..2 {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
        h.write_u128(nanos);
        output.push_str(&format!("{:016x}", h.finish()));
    }
    output
}

/// Temporary directory removed at the end of the test.
struct Folder(PathBuf);

impl Folder {
    fn new() -> Folder {
        let path = std::env::temp_dir().join(random("nos-wp121t-sync-"));
        ok(std::fs::create_dir_all(&path), "creating directory");
        Folder(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Credentials set by the parent process in the child's environment.
struct Credentials {
    user: String,
    password: String,
}

/// In the child: returns the credentials set by the parent. In the parent: re-runs the test binary
/// on `test` only, with two random variables, and returns the child's output.
fn in_child(test: &str) -> Result<Credentials, Output> {
    if std::env::var(VAR_CHILD).as_deref() == Ok(test) {
        return Ok(Credentials {
            user: ok(std::env::var(VAR_USER), "user variable"),
            password: ok(std::env::var(VAR_PASSWORD), "password variable"),
        });
    }
    let exe = ok(std::env::current_exe(), "test binary");
    let output = Command::new(exe)
        .args([test, "--exact", "--nocapture", "--test-threads=1"])
        .env(VAR_CHILD, test)
        .env(VAR_USER, random("u"))
        .env(VAR_PASSWORD, random("pass"))
        .output();
    Err(ok(output, "launch of the child test"))
}

/// The child succeeded and ran exactly one test (a filter that matches nothing fails).
fn succeeded(output: &Output) -> bool {
    output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed")
}

/// Diagnostic text of a child.
fn text(output: &Output) -> String {
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

// ---------------------------------------------------------------------------------------
// Test data
// ---------------------------------------------------------------------------------------

fn element(name: &str) -> NodeXml {
    NodeXml::element(Some(NS), name)
}

fn interface(name: &str, mtu: u32) -> NodeXml {
    element("interface")
        .with_child(element("nom").with_text(name))
        .with_child(element("mtu").with_text(&mtu.to_string()))
}

/// `<conf>` with a name and the given interfaces.
fn conf(name: &str, interfaces: &[(&str, u32)]) -> NodeXml {
    let mut c = element("conf").with_child(element("nom").with_text(name));
    for (n, mtu) in interfaces {
        c = c.with_child(interface(n, *mtu));
    }
    c
}

/// `<data>` item of a simulator.
fn data(children: Vec<NodeXml>) -> NodeXml {
    let mut d = NodeXml::element(Some(NS_NETCONF_BASE), "data");
    for e in children {
        d = d.with_child(e);
    }
    d
}

/// Starting config: about ten nodes.
fn config_a() -> NodeXml {
    data(vec![conf(
        "router",
        &[
            ("eth0", 1500),
            ("eth1", 1500),
            ("eth2", 9000),
            ("eth3", 1400),
        ],
    )])
}

/// Other config: `eth0` modified, `eth1` removed, `eth4` added.
fn config_b() -> NodeXml {
    data(vec![conf(
        "router",
        &[
            ("eth0", 9000),
            ("eth2", 9000),
            ("eth3", 1400),
            ("eth4", 1200),
        ],
    )])
}

fn schema() -> Arc<YangContext> {
    schema_of(MODULE_YANG)
}

fn schema_of(text: &str) -> Arc<YangContext> {
    let builder = ok(
        ContextBuilder::new().add_module_text(text, FormatSource::Yang),
        "test module",
    );
    Arc::new(ok(builder.compile(), "module compilation"))
}

fn path(text: &str) -> DataPath {
    ok(DataPath::parse(text), "path")
}

/// What the copy must contain: the `conf` roots of the simulator config, decoded.
fn expected(schema: &Arc<YangContext>, sim: &SimulatorHandle) -> DataTree {
    let root = sim.config(Datastore::Running);
    let xml: String = root
        .children
        .iter()
        .filter(|e| e.name == "conf" && e.namespace_names.as_deref() == Some(NS))
        .map(|e| e.serialize())
        .collect();
    if xml.is_empty() {
        return DataTree::new(Arc::clone(schema));
    }
    ok(
        decoder_xml(schema, xml.as_bytes(), &DecodingOptions::default()),
        "decoding the simulator config",
    )
}

/// Count of `get-schema` messages received by the simulator.
fn get_schema_count(sim: &SimulatorHandle) -> usize {
    sim.log()
        .iter()
        .filter(|m| matches!(m.direction, Direction::Received) && m.xml.contains("get-schema"))
        .count()
}

/// Files of a directory, recursively.
fn files(folder: &Path, output: &mut Vec<PathBuf>) {
    if let Ok(entries) = std::fs::read_dir(folder) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                files(&path, output);
            } else {
                output.push(path);
            }
        }
    }
}

/// Bytes of the `conf` roots of the simulator's current config (reply of a `get-config`).
fn conf_bytes(bench: &Bench) -> Vec<u8> {
    let root = bench.sim.config(Datastore::Running);
    root.children
        .iter()
        .filter(|e| e.name == "conf")
        .map(|e| e.serialize())
        .collect::<String>()
        .into_bytes()
}

/// Observable state of the store for `r1`.
#[derive(Debug, PartialEq)]
struct State {
    last: Option<CommitNumber>,
    commits: usize,
    copy: Option<(CommitNumber, DataTree)>,
}

/// Simulator, store, inventory with one device `r1` and test profile.
struct Bench {
    sim: SimulatorHandle,
    store: Store,
    schema: Arc<YangContext>,
    profile: DeviceProfile,
    user: String,
    password: String,
    clock: AtomicU64,
}

impl Bench {
    /// Bench with random credentials.
    async fn new(config: NodeXml) -> Bench {
        Bench::with(config, random("u"), random("pass")).await
    }

    /// Bench with these credentials, `r1` declared in the inventory.
    async fn with(config: NodeXml, user: String, password: String) -> Bench {
        let mut cfg = ConfigSimulator::new_value(
            "sim-wp121t",
            AuthSim::Password {
                user: user.clone(),
                password: password.clone(),
            },
        );
        cfg.config_initial = Some(Arc::new(config));
        cfg.modules = vec![ModuleYang {
            name: "nos-wp121t".to_owned(),
            revision: "2024-01-10".to_owned(),
            namespace_names: NS.to_owned(),
            text: MODULE_YANG.to_owned(),
        }];
        let sim = ok(Simulator::start(cfg).await, "starting simulator");
        let store = ok(Store::in_memory(), "store");
        let profile = ok(DeviceProfile::from_yaml(YAML_PROFILE), "test profile");
        let r1 = ok(
            Device::new(
                "r1",
                "127.0.0.1",
                PROFILE_NAME,
                CredentialsSource::Environment {
                    user: VAR_USER.to_owned(),
                    password: VAR_PASSWORD.to_owned(),
                },
                &sim.fingerprint_host_key(),
            ),
            "device",
        )
        .with_port(sim.address().port());
        ok(
            Inventory::on(&store).add(
                r1,
                &[PROFILE_NAME.to_owned()],
                "alice",
                Timestamp(1_700_000_000_000),
            ),
            "declaration of r1",
        );
        Bench {
            sim,
            store,
            schema: schema(),
            profile,
            user,
            password,
            clock: AtomicU64::new(1),
        }
    }

    fn id(&self) -> DeviceId {
        ok(DeviceId::new("r1"), "identifier")
    }

    fn timestamp(&self) -> Timestamp {
        Timestamp(1_700_000_000_000 + self.clock.fetch_add(1, Ordering::Relaxed))
    }

    /// Current record of `r1`.
    fn device(&self) -> Device {
        present(
            ok(Inventory::on(&self.store).obtain(&self.id()), "get r1"),
            "r1",
        )
    }

    fn connector(&self) -> NetconfConnector {
        NetconfConnector::per_profile(self.profile.clone())
    }

    fn target(&self) -> SshTarget {
        let mut target = SshTarget::new_value(
            "127.0.0.1",
            &self.user,
            Authentication::Password(Secret::new(self.password.clone())),
            HostVerification::Fingerprint(self.sim.fingerprint_host_key()),
        );
        target.port = self.sim.address().port();
        target
    }

    async fn session(&self) -> ClientNetconf {
        ok(
            self.connector().open(&self.target(), None).await,
            "opening the session",
        )
    }

    /// Settings computed from the simulator's `<hello>`.
    fn settings(&self) -> EffectiveSettings {
        let capabilities = ok(
            Capabilities::from_uris(&self.sim.capabilities()),
            "simulator capabilities",
        );
        ok(self.profile.effective_settings(&capabilities), "settings")
    }

    /// `sync-from` of `r1` on a session opened here, closed afterwards.
    async fn sync_with(
        &self,
        schema: &Arc<YangContext>,
        author: &str,
    ) -> Result<SyncReport, Box<DeviceError>> {
        let mut session = self.session().await;
        let outcome = sync_on_session(
            &mut session,
            &self.device(),
            None,
            schema,
            &self.store,
            author,
            self.timestamp(),
        )
        .await;
        let _ = session.close().await;
        outcome.map_err(Box::new)
    }

    async fn syncing(&self, author: &str) -> Result<SyncReport, Box<DeviceError>> {
        self.sync_with(&self.schema, author).await
    }

    fn state(&self) -> State {
        let id = self.id();
        State {
            last: ok(self.store.last_commit(), "last commit"),
            commits: ok(self.store.log(&LogFilter::default()), "log").len(),
            copy: ok(self.store.read_config(&id, &self.schema), "read the config")
                .map(|c| (c.version, c.tree)),
        }
    }

    fn copy(&self) -> Option<DataTree> {
        self.state().copy.map(|(_, tree)| tree)
    }
}

/// Session test double: returns an imposed reply to the `get-config`.
struct TestDouble<'a> {
    capabilities: Capabilities,
    response: Result<Vec<u8>, ConnectionError>,
    filters: Arc<Mutex<Vec<Option<Filter>>>>,
    /// Action run at the `get-config`, before the reply (concurrent write into the store).
    during_read: Option<Box<dyn Fn() + Send + 'a>>,
}

impl TestDouble<'_> {
    fn new_value(bench: &Bench, response: Result<Vec<u8>, ConnectionError>) -> TestDouble<'static> {
        TestDouble {
            during_read: None,
            capabilities: ok(
                Capabilities::from_uris(&bench.sim.capabilities()),
                "simulator capabilities",
            ),
            response,
            filters: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

impl DeviceSession for TestDouble<'_> {
    fn capabilities(&self) -> &Capabilities {
        &self.capabilities
    }

    fn is_usable(&self) -> bool {
        true
    }

    fn settings(&self) -> Option<&EffectiveSettings> {
        None
    }

    async fn read_config(
        &mut self,
        _source: IdDatastore,
        filter: Option<&Filter>,
    ) -> Result<Vec<u8>, ConnectionError> {
        if let Some(action) = &self.during_read {
            action();
        }
        if let Ok(mut filters) = self.filters.lock() {
            filters.push(filter.cloned());
        }
        self.response.clone()
    }

    async fn read_state(&mut self, _filter: Option<&Filter>) -> Result<Vec<u8>, ConnectionError> {
        Err(ConnectionError::ClosedSession)
    }

    async fn obtain_schema(
        &mut self,
        _identifier: &str,
        _version: Option<&str>,
        _format: &str,
    ) -> Result<String, ConnectionError> {
        Err(ConnectionError::ClosedSession)
    }

    async fn edit(
        &mut self,
        _target: IdDatastore,
        _config: &[u8],
        _options: &OptionsEdition,
    ) -> Result<(), ConnectionError> {
        Err(ConnectionError::ClosedSession)
    }

    async fn acquire_lock(&mut self, _target: IdDatastore) -> Result<(), ConnectionError> {
        Err(ConnectionError::ClosedSession)
    }

    async fn unlock(&mut self, _target: IdDatastore) -> Result<(), ConnectionError> {
        Err(ConnectionError::ClosedSession)
    }

    async fn validate(&mut self, _source: IdDatastore) -> Result<(), ConnectionError> {
        Err(ConnectionError::ClosedSession)
    }

    async fn validate_candidate(&mut self) -> Result<(), ConnectionError> {
        Err(ConnectionError::ClosedSession)
    }

    async fn abandon(&mut self) -> Result<(), ConnectionError> {
        Err(ConnectionError::ClosedSession)
    }

    async fn close(self) -> Result<(), ConnectionError> {
        Ok(())
    }
}

/// Count of `close-session` received by the simulator.
fn close_session_count(sim: &SimulatorHandle) -> usize {
    sim.log()
        .iter()
        .filter(|m| matches!(m.direction, Direction::Received) && m.xml.contains("close-session"))
        .count()
}

/// Waits until the simulator has received at least `n` `close-session`.
async fn wait_close_session(sim: &SimulatorHandle, n: usize) -> bool {
    for _ in 0..100 {
        if close_session_count(sim) >= n {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    close_session_count(sim) >= n
}

/// Waits until the simulator has no open session (the close arrives asynchronously).
async fn wait_close(sim: &SimulatorHandle) -> bool {
    for _ in 0..100 {
        if sim.sessions_open() == 0 {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    sim.sessions_open() == 0
}

// ---------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------

// exigence: NSO-DEVICE-SYNCFROM-01
#[tokio::test(flavor = "multi_thread")]
async fn sync_read_and_recorded() {
    let bench = Bench::new(config_a()).await;
    assert!(bench.copy().is_none(), "no copy before synchronization");

    let report = ok(bench.syncing("alice").await, "synchronization");
    let expected = expected(&bench.schema, &bench.sim);
    assert!(!expected.is_empty());
    assert!(!report.unchanged, "first synchronization: changed");
    assert!(report.version.is_some());
    assert_eq!(report.size, expected.size());
    assert!(report.changes.created_items >= 1);
    let copy = present(bench.copy(), "copy saved");
    assert!(copy == expected, "the copy equals the simulator config");
}

// exigence: NSO-DEVICE-SYNCFROM-01
#[tokio::test(flavor = "multi_thread")]
async fn sync_replaces_copy() {
    let bench = Bench::new(config_a()).await;
    ok(bench.syncing("alice").await, "first synchronization");
    let a = present(bench.copy(), "copy A");
    assert!(
        a.obtain(&path("/nos-wp121t:conf/interface[nom='eth1']"))
            .is_some(),
        "eth1 is in copy A"
    );

    // changed outside the tool
    bench.sim.replace_config(Datastore::Running, config_b());
    let report = ok(bench.syncing("alice").await, "second synchronization");
    let b = present(bench.copy(), "copy B");
    assert!(b == expected(&bench.schema, &bench.sim), "copy = B");
    assert!(b != a);
    assert!(
        b.obtain(&path("/nos-wp121t:conf/interface[nom='eth1']"))
            .is_none(),
        "the node present only in A is gone (replacement, not merge)"
    );
    assert!(
        b.obtain(&path("/nos-wp121t:conf/interface[nom='eth4']"))
            .is_some()
    );
    assert!(!report.unchanged);
    assert!(report.changes.deleted_items >= 1);
    assert!(report.changes.created_items >= 1);
    assert!(report.changes.modifies >= 1);
}

// exigence: NSO-DEVICE-SYNCFROM-01
#[tokio::test(flavor = "multi_thread")]
async fn sync_profile_roots() {
    let other = element("autre").with_child(element("x").with_text("outside profile"));
    let bench = Bench::new(data(vec![conf("router", &[("eth0", 1500)]), other])).await;
    ok(bench.syncing("alice").await, "synchronization");

    let received_list: Vec<String> = bench
        .sim
        .log()
        .into_iter()
        .filter(|m| matches!(m.direction, Direction::Received) && m.xml.contains("get-config"))
        .map(|m| m.xml)
        .collect();
    assert_eq!(
        received_list.len(),
        1,
        "a single get-config: {received_list:?}"
    );
    let request = &received_list[0];
    assert!(
        request.contains("filter"),
        "the get-config carries a filter"
    );
    assert!(request.contains("subtree"));
    assert!(
        request.contains("<conf xmlns=\"urn:nos:wp121t\""),
        "filter on the profile root"
    );
    assert!(
        !request.contains("autre"),
        "the root outside the profile is not requested"
    );

    let copy = present(bench.copy(), "copy");
    assert!(
        copy.obtain(&path("/nos-wp121t:autre")).is_none(),
        "the copy only contains the profile root"
    );
    assert!(copy == expected(&bench.schema, &bench.sim));
    assert!(copy.obtain(&path("/nos-wp121t:conf/nom")).is_some());
}

// exigence: BRIEF-SIG-3
#[tokio::test(flavor = "multi_thread")]
async fn sync_created_version() {
    let bench = Bench::new(config_a()).await;
    let prior = bench.state();
    let report = ok(bench.syncing("alice").await, "synchronization");
    let after = bench.state();
    let number_value = present(report.version, "version created");

    assert_eq!(after.commits, prior.commits + 1, "one more version");
    assert_eq!(after.last, Some(number_value));
    let filter = LogFilter {
        device: Some(bench.id()),
        ..LogFilter::default()
    };
    let log = ok(bench.store.log(&filter), "log of r1");
    let latest = &log[0];
    assert_eq!(latest.number_value, number_value, "most recent first");
    assert_eq!(latest.author, "alice");
    assert!(latest.devices.contains(&bench.id()));
    assert!(
        latest.message.contains("sync-from"),
        "message : {}",
        latest.message
    );

    // the record (<hello> capabilities) and the config are written in the same commit
    let detail = present(
        ok(
            bench.store.detail_commit(number_value, &bench.schema),
            "detail",
        ),
        "commit detail",
    );
    let record = detail.changes.iter().find_map(|c| match c {
        RecordedChange::Record {
            record: Some(f), ..
        } => Some(f.clone()),
        _ => None,
    });
    let a_config = detail
        .changes
        .iter()
        .any(|c| matches!(c, RecordedChange::Config { .. }));
    assert!(a_config, "the config is in the commit");
    let record = present(record, "the record is in the same commit");
    assert!(!report.capabilities.is_empty());
    let reread_entry = ok(decode_record(&bench.id(), &record), "decoding the record");
    assert_eq!(reread_entry.capabilities, report.capabilities);
    assert_eq!(bench.device().capabilities, report.capabilities);
}

// exigence: BRIEF-SIG-3, NSO-DEVICE-SYNCFROM-03
#[tokio::test(flavor = "multi_thread")]
async fn sync_identical_without_version() {
    let bench = Bench::new(config_a()).await;
    let first = ok(bench.syncing("alice").await, "first synchronization");
    assert!(!first.unchanged);
    let prior = bench.state();

    let second = ok(bench.syncing("alice").await, "second synchronization");
    assert!(second.unchanged, "result « unchanged »");
    assert_eq!(second.version, None, "no version created");
    assert_eq!(second.changes.created_items, 0);
    assert_eq!(second.changes.deleted_items, 0);
    assert_eq!(second.changes.modifies, 0);
    assert_eq!(second.changes.moved, 0);
    let after = bench.state();
    assert_eq!(after.commits, prior.commits, "number of versions unchanged");
    assert!(after == prior);
}

// exigence: NSO-DEVICE-SYNCFROM-03
#[tokio::test(flavor = "multi_thread")]
async fn sync_unreachable_device() {
    let ids = match in_child("sync_unreachable_device") {
        Ok(ids) => ids,
        Err(output) => {
            assert!(succeeded(&output), "{}", text(&output));
            return;
        }
    };
    let bench = Bench::with(config_a(), ids.user, ids.password).await;
    ok(bench.syncing("alice").await, "initial synchronization");
    let prior = bench.state();
    let Bench {
        sim,
        store,
        schema,
        profile,
        ..
    } = bench;
    let eq = present(
        ok(
            Inventory::on(&store).obtain(&ok(DeviceId::new("r1"), "id")),
            "get",
        ),
        "r1",
    );
    sim.stop().await; // the device no longer responds

    let connector = NetconfConnector::per_profile(profile);
    let outcome = sync_from(
        &connector,
        &eq,
        None,
        &schema,
        &store,
        "alice",
        Timestamp(1_800_000_000_000),
    )
    .await;
    match outcome {
        Err(DeviceError::Connection { device, source, .. }) => {
            assert_eq!(device.as_str(), "r1");
            assert!(
                matches!(source.cause(), ConnectionError::Network { .. }),
                "cause : {source:?}"
            );
            let message = DeviceError::Connection { device, source }.to_string();
            assert!(message.contains("r1"), "the message names r1: {message}");
        }
        other => panic!("Connection expected, received {other:?}"),
    }
    let id = ok(DeviceId::new("r1"), "id");
    let after = State {
        last: ok(store.last_commit(), "last"),
        commits: ok(store.log(&LogFilter::default()), "log").len(),
        copy: ok(store.read_config(&id, &schema), "config").map(|c| (c.version, c.tree)),
    };
    assert!(after == prior, "copy and history unchanged");
}

// exigence: BRIEF-TEST-3
#[tokio::test(flavor = "multi_thread")]
async fn sync_unreadable_response() {
    let bench = Bench::new(config_a()).await;
    ok(bench.syncing("alice").await, "initial synchronization");
    let prior = bench.state();
    let settings = bench.settings();

    // 1. the client returns a fragment that is not well-formed XML (the tag `conf` is closed
    //    by `name`): decoding fails, `Data`
    let unreadable = format!("<conf xmlns=\"{NS}\"><nom>x</conf>").into_bytes();
    let mut test_double = TestDouble::new_value(&bench, Ok(unreadable));
    let outcome = sync_on_session(
        &mut test_double,
        &bench.device(),
        Some(&settings),
        &bench.schema,
        &bench.store,
        "alice",
        bench.timestamp(),
    )
    .await;
    match outcome {
        Err(DeviceError::Data { device, .. }) => {
            assert_eq!(device.as_str(), "r1");
        }
        other => panic!("Data expected, received {other:?}"),
    }
    assert!(bench.state() == prior, "nothing is written (malformed XML)");

    // 2. the client itself reports an unreadable reply or a broken frame: `Connection`
    let broken = [
        ConnectionError::XmlInvalid {
            reason: "reply without <data>".to_owned(),
        },
        ConnectionError::InvalidFrame {
            reason: "zero chunk size".to_owned(),
        },
    ];
    for broken in broken {
        let mut test_double = TestDouble::new_value(&bench, Err(broken.clone()));
        let outcome = sync_on_session(
            &mut test_double,
            &bench.device(),
            Some(&settings),
            &bench.schema,
            &bench.store,
            "alice",
            bench.timestamp(),
        )
        .await;
        match outcome {
            Err(DeviceError::Connection { device, .. }) => {
                assert_eq!(device.as_str(), "r1", "cause : {broken:?}");
            }
            other => panic!("Connection expected for {broken:?}, received {other:?}"),
        }
        assert!(bench.state() == prior, "nothing is written ({broken:?})");
    }
}

// exigence: NSO-DEVICE-SYNCFROM-03
#[tokio::test(flavor = "multi_thread")]
async fn sync_ignores_unknown_device_nodes_at_every_depth() {
    let bench = Bench::new(config_a()).await;
    let settings = bench.settings();
    let reply = format!(
        "<conf xmlns=\"{NS}\"><nom>router-new</nom><future-leaf>secret-value</future-leaf><future-container><nested-leaf>hidden</nested-leaf></future-container><interface><nom>eth9</nom><mtu>9000</mtu><future-under-list>private</future-under-list></interface><future-entry><nom>lost</nom></future-entry></conf>"
    );
    let mut test_double = TestDouble::new_value(&bench, Ok(reply.into_bytes()));

    let report = sync_on_session(
        &mut test_double,
        &bench.device(),
        Some(&settings),
        &bench.schema,
        &bench.store,
        "alice",
        bench.timestamp(),
    )
    .await;

    let report = ok(report, "sync with newer device fields");
    assert!(
        report.size > 0,
        "known data remains in the synchronized tree"
    );
    let config = ok(
        bench.store.read_config(&bench.id(), &bench.schema),
        "stored config",
    );
    let config = present(config, "stored config");
    assert_eq!(
        config
            .tree
            .obtain(&path("/nos-wp121t:conf/nom"))
            .and_then(|node| node.value())
            .map(|value| value.canonical_form()),
        Some("router-new".to_owned())
    );
    assert_eq!(
        config
            .tree
            .obtain(&path("/nos-wp121t:conf/interface[nom='eth9']/mtu"))
            .and_then(|node| node.value())
            .map(|value| value.canonical_form()),
        Some("9000".to_owned())
    );
    let encoded = nos_data::codec_xml::encoder_xml(&config.tree, &Default::default());
    for discarded in [
        "future-leaf",
        "future-container",
        "nested-leaf",
        "future-under-list",
        "future-entry",
        "secret-value",
        "private",
    ] {
        assert!(
            !encoded.contains(discarded),
            "discarded device data leaked: {discarded}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn sync_still_rejects_invalid_values_on_known_nodes() {
    let bench = Bench::new(config_a()).await;
    ok(bench.syncing("alice").await, "initial synchronization");
    let prior = bench.state();
    let settings = bench.settings();
    let reply = format!(
        "<conf xmlns=\"{NS}\"><nom>router-new</nom><interface><nom>eth9</nom><mtu>not-a-number</mtu></interface></conf>"
    );
    let mut test_double = TestDouble::new_value(&bench, Ok(reply.into_bytes()));

    let outcome = sync_on_session(
        &mut test_double,
        &bench.device(),
        Some(&settings),
        &bench.schema,
        &bench.store,
        "alice",
        bench.timestamp(),
    )
    .await;

    assert!(
        matches!(outcome, Err(DeviceError::Data { .. })),
        "known invalid value must fail: {outcome:?}"
    );
    assert!(
        bench.state() == prior,
        "invalid known data does not change the stored copy"
    );
}

// exigence: NSO-DEVICE-SYNCFROM-01
#[tokio::test(flavor = "multi_thread")]
async fn sync_obsolete_base() {
    let bench = Bench::new(config_a()).await;
    ok(bench.syncing("alice").await, "initial synchronization");
    let (version, copy) = present(bench.state().copy, "copy");
    let id = bench.id();

    // another write modifies the copy during the read of the device
    let written = AtomicU64::new(0);
    let writing = || {
        let mut altered = copy.clone();
        ok(
            altered.define_text(&path("/nos-wp121t:conf/nom"), "modified-elsewhere"),
            "concurrent modification",
        );
        let difference = ok(diff(&copy, &altered), "difference");
        let number_value = ok(
            bench.store.validate_commit(NewCommit {
                author: "bob".to_owned(),
                message: "concurrent write".to_owned(),
                timestamp: bench.timestamp(),
                changes: vec![DeviceChange::Config {
                    device: id.clone(),
                    base: Some(version),
                    difference,
                }],
            }),
            "commit concurrent",
        );
        written.store(number_value.0, Ordering::SeqCst);
    };
    // the device changed: a commit is attempted, on a base that has become stale
    bench.sim.replace_config(Datastore::Running, config_b());
    let bytes = conf_bytes(&bench);
    let mut test_double = TestDouble::new_value(&bench, Ok(bytes));
    test_double.during_read = Some(Box::new(writing));
    let settings = bench.settings();
    let prior = bench.state();
    let outcome = sync_on_session(
        &mut test_double,
        &bench.device(),
        Some(&settings),
        &bench.schema,
        &bench.store,
        "alice",
        bench.timestamp(),
    )
    .await;
    drop(test_double);
    match outcome {
        Err(DeviceError::Storage { device, source, .. }) => {
            assert_eq!(device.as_str(), "r1");
            assert!(
                matches!(source, StorageError::BaseObsolete { .. }),
                "source : {source:?}"
            );
        }
        other => panic!("Storage(BaseObsolete) expected, received {other:?}"),
    }
    // the only extra commit is that of the concurrent write
    let after = bench.state();
    let number_value = written.load(Ordering::SeqCst);
    assert!(number_value > 0, "the concurrent write took place");
    assert_eq!(after.last, Some(CommitNumber(number_value)));
    assert_eq!(after.commits, prior.commits + 1);
}

// exigence: NSO-DEVICE-SYNCFROM-01
#[tokio::test(flavor = "multi_thread")]
async fn sync_incompatible_schema() {
    let bench = Bench::new(config_a()).await;
    // the copy is written with another set of models (one extra leaf and another revision:
    // the nos-yang fingerprint depends on the name and revision of the modules, not on their text)
    let other_text = MODULE_YANG
        .replace(
            "leaf nom { type string; }\n    list interface",
            "leaf nom { type string; }\n    leaf extra { type string; }\n    list interface",
        )
        .replace("revision 2024-01-10 {", "revision 2024-01-11 {");
    assert_ne!(other_text, MODULE_YANG);
    let other = schema_of(&other_text);
    assert!(other.fingerprint() != bench.schema.fingerprint());
    let empty = DataTree::new(Arc::clone(&other));
    let mut full = DataTree::new(Arc::clone(&other));
    ok(
        full.define_text(&path("/nos-wp121t:conf/nom"), "old"),
        "tree of the other schema",
    );
    ok(
        bench.store.validate_commit(NewCommit {
            author: "bob".to_owned(),
            message: "copy from another set of models".to_owned(),
            timestamp: bench.timestamp(),
            changes: vec![DeviceChange::Config {
                device: bench.id(),
                base: None,
                difference: ok(diff(&empty, &full), "difference"),
            }],
        }),
        "commit",
    );
    let last = ok(bench.store.last_commit(), "last");
    let commits = ok(bench.store.log(&LogFilter::default()), "log").len();

    match bench.syncing("alice").await.map_err(|e| *e) {
        Err(DeviceError::Storage { device, source, .. }) => {
            assert_eq!(device.as_str(), "r1");
            assert!(
                matches!(source, StorageError::SchemaIncompatible { .. }),
                "source : {source:?}"
            );
        }
        other => panic!("Storage(SchemaIncompatible) expected, received {other:?}"),
    }
    // refused: nothing is converted or replaced
    assert_eq!(ok(bench.store.last_commit(), "last"), last);
    assert_eq!(
        ok(bench.store.log(&LogFilter::default()), "log").len(),
        commits
    );
}

// exigence: NSO-DEVICE-SYNCFROM-03
#[tokio::test(flavor = "multi_thread")]
async fn sync_outage_during_read() {
    let bench = Bench::new(config_a()).await;
    ok(bench.syncing("alice").await, "initial synchronization");
    let prior = bench.state();

    let outage = ConnectionError::Network {
        host: "127.0.0.1".to_owned(),
        message: "connection reset".to_owned(),
    };
    let mut test_double = TestDouble::new_value(&bench, Err(outage));
    let settings = bench.settings();
    let outcome = sync_on_session(
        &mut test_double,
        &bench.device(),
        Some(&settings),
        &bench.schema,
        &bench.store,
        "alice",
        bench.timestamp(),
    )
    .await;
    match outcome {
        Err(DeviceError::Connection { device, source, .. }) => {
            assert_eq!(device.as_str(), "r1");
            assert!(matches!(source.cause(), ConnectionError::Network { .. }));
        }
        other => panic!("Connection expected, received {other:?}"),
    }
    assert!(
        bench.state() == prior,
        "last commit and copy unchanged after the outage"
    );
}

// exigence: NSO-DEVICE-SYNCFROM-03
#[tokio::test(flavor = "multi_thread")]
async fn sync_node_out_of_schema() {
    let mut bench = Bench::new(config_a()).await;
    bench.profile.strict_read_schema = true;
    ok(bench.syncing("alice").await, "initial synchronization");
    let prior = bench.state();

    let unknown = element("unknown").with_text("1");
    bench.sim.replace_config(
        Datastore::Running,
        data(vec![conf("router", &[("eth0", 1500)]).with_child(unknown)]),
    );
    match bench.syncing("alice").await.map_err(|e| *e) {
        Err(DeviceError::Data { device, source, .. }) => {
            assert_eq!(device.as_str(), "r1");
            let path = present(source.path(), "path of the element outside the schema");
            let latest = present(path.last_step(), "last step");
            assert_eq!(latest.name, "unknown", "path : {path}");
        }
        other => panic!("Data expected, received {other:?}"),
    }
    assert!(bench.state() == prior, "copy unchanged");
}

// exigence: NSO-DEVICE-SYNCFROM-02
#[tokio::test(flavor = "multi_thread")]
async fn sync_unknown_device() {
    let bench = Bench::new(config_a()).await;
    let prior = bench.state();
    let r9 = ok(
        Device::new(
            "r9",
            "127.0.0.1",
            PROFILE_NAME,
            CredentialsSource::Environment {
                user: VAR_USER.to_owned(),
                password: VAR_PASSWORD.to_owned(),
            },
            &bench.sim.fingerprint_host_key(),
        ),
        "r9",
    )
    .with_port(bench.sim.address().port());

    let outcome = sync_from(
        &bench.connector(),
        &r9,
        None,
        &bench.schema,
        &bench.store,
        "alice",
        bench.timestamp(),
    )
    .await;
    match outcome {
        Err(DeviceError::UnknownDevice { id }) => assert_eq!(id.as_str(), "r9"),
        other => panic!("UnknownDevice expected, received {other:?}"),
    }
    assert!(
        bench.sim.log().is_empty(),
        "no message exchanged: no connection"
    );
    assert!(bench.state() == prior);
}

// exigence: NSO-DEVICE-SYNCFROM-01
#[tokio::test(flavor = "multi_thread")]
async fn sync_big_config() {
    let mut c = element("conf").with_child(element("nom").with_text("large"));
    for i in 0..12_500u32 {
        c = c.with_child(interface(&format!("if{i}"), 1500 + i % 1000));
    }
    let data = data(vec![c]);
    let lines = data.serialize_indented().lines().count();
    assert!(lines >= 50_000, "{lines} lines");
    let bench = Bench::new(data).await;

    let start = Instant::now();
    let report = ok(bench.syncing("alice").await, "synchronization");
    println!(
        "big_config_sync: {lines} lines, {} nodes, report duration {:?}, measured duration {:?}",
        report.size,
        report.duration,
        start.elapsed()
    );
    let expected = expected(&bench.schema, &bench.sim);
    assert_eq!(report.size, expected.size());
    let copy = present(bench.copy(), "copy");
    assert!(copy == expected, "copy equal to the simulator config");
}

// exigence: NSO-DEVICE-SYNCFROM-01
#[tokio::test(flavor = "multi_thread")]
async fn sync_first_connection_load_models() {
    let bench = Bench::new(config_a()).await;
    let folder = Folder::new();
    let directory = folder.path().join("cache");
    let mut cache = ok(CacheSchemas::new(directory.clone()), "model cache");
    let id = bench.id();

    let mut session = bench.session().await;
    let schema = ok(
        load_models(&id, &mut session, &bench.profile, &mut cache).await,
        "loading models",
    );
    assert!(
        get_schema_count(&bench.sim) >= 1,
        "models are downloaded by get-schema"
    );
    let mut in_cache = Vec::new();
    files(&directory, &mut in_cache);
    assert!(
        in_cache
            .iter()
            .any(|f| f.to_string_lossy().contains("nos-wp121t")),
        "the module is in the given cache: {in_cache:?}"
    );

    // the config is decoded with these models
    let report = ok(
        sync_on_session(
            &mut session,
            &bench.device(),
            None,
            &schema,
            &bench.store,
            "alice",
            bench.timestamp(),
        )
        .await,
        "synchronization",
    );
    let _ = session.close().await;
    assert!(report.version.is_some());
    let stored = present(
        ok(bench.store.read_config(&id, &schema), "read the config"),
        "copy",
    );
    assert!(stored.tree == expected(&schema, &bench.sim));

    // cache full: no new get-schema, same schema
    bench.sim.clear_log();
    let mut session = bench.session().await;
    let schema2 = ok(
        load_models(&id, &mut session, &bench.profile, &mut cache).await,
        "second load",
    );
    let _ = session.close().await;
    assert_eq!(get_schema_count(&bench.sim), 0, "cache full: no get-schema");
    assert!(schema2.fingerprint() == schema.fingerprint());
}

// exigence: NSO-DEVICE-SYNCFROM-01
#[tokio::test(flavor = "multi_thread")]
async fn sync_config_empty_first_time() {
    let bench = Bench::new(data(Vec::new())).await;
    assert!(bench.copy().is_none());

    let report = ok(bench.syncing("alice").await, "synchronization");
    let number_value = present(
        report.version,
        "a commit is written even for an empty config",
    );
    assert!(!report.unchanged);
    let (version, tree) = present(bench.state().copy, "lire_config returns Some");
    assert!(tree.is_empty(), "empty tree");
    assert_eq!(version, number_value);
    let devices = ok(bench.store.devices(), "devices");
    assert!(devices.contains(&bench.id()));
}

// exigence: NSO-DEVICE-SYNCFROM-01
#[tokio::test(flavor = "multi_thread")]
async fn sync_config_read_empty_copy_filled() {
    let bench = Bench::new(config_a()).await;
    ok(bench.syncing("alice").await, "first synchronization");
    assert!(!present(bench.copy(), "copy A").is_empty());

    // the device's truth takes precedence: the copy is emptied, the log keeps the old one
    bench
        .sim
        .replace_config(Datastore::Running, data(Vec::new()));
    let prior = bench.state();
    let report = ok(bench.syncing("alice").await, "second synchronization");
    assert!(!report.unchanged);
    assert!(report.changes.deleted_items >= 1);
    let after = bench.state();
    assert_eq!(after.commits, prior.commits + 1);
    assert!(present(after.copy, "empty copy").1.is_empty());
}

// exigence: NSO-DEVICE-SYNCFROM-01, BRIEF-SIG-3
#[tokio::test(flavor = "multi_thread")]
async fn sync_capacities_only_record_commit() {
    let bench = Bench::new(config_a()).await;
    let first = ok(bench.syncing("alice").await, "first synchronization");
    let (version_copie, _) = present(bench.state().copy, "copy");

    // the record keeps other capabilities than those of the <hello>
    let others = vec!["urn:ietf:params:netconf:base:1.0".to_owned()];
    assert_ne!(others, first.capabilities);
    ok(
        Inventory::on(&bench.store).memorize_capabilities(
            &bench.id(),
            &others,
            "alice",
            bench.timestamp(),
        ),
        "memorize",
    );
    let prior = bench.state();

    let report = ok(bench.syncing("alice").await, "second synchronization");
    assert!(report.unchanged, "the config did not change");
    let number_value = present(report.version, "record-only commit");
    let after = bench.state();
    assert_eq!(after.last, Some(number_value));
    assert_eq!(after.commits, prior.commits + 1);
    let (version_apres, tree_after) = present(after.copy, "copy");
    assert_eq!(version_apres, version_copie, "the copy is not rewritten");
    assert!(Some(&tree_after) == prior.copy.as_ref().map(|(_, a)| a));
    assert_eq!(bench.device().capabilities, report.capabilities);
}

// exigence: NSO-DEVICE-SYNCFROM-01, NSO-DEVICE-SYNCFROM-03
#[tokio::test(flavor = "multi_thread")]
async fn sync_closed_session() {
    let ids = match in_child("sync_closed_session") {
        Ok(ids) => ids,
        Err(output) => {
            assert!(succeeded(&output), "{}", text(&output));
            return;
        }
    };
    let mut bench = Bench::with(config_a(), ids.user, ids.password).await;

    // success: the session is closed after the commit
    let report = ok(
        sync_from(
            &bench.connector(),
            &bench.device(),
            None,
            &bench.schema,
            &bench.store,
            "alice",
            bench.timestamp(),
        )
        .await,
        "synchronization",
    );
    assert!(report.version.is_some());
    assert!(wait_close(&bench.sim).await, "session closed after success");
    assert!(
        wait_close_session(&bench.sim, 1).await,
        "close-session received after success"
    );
    assert!(present(bench.copy(), "copy") == expected(&bench.schema, &bench.sim));

    // error: the session is also closed
    bench.profile.strict_read_schema = true;
    bench.sim.replace_config(
        Datastore::Running,
        data(vec![conf("router", &[]).with_child(element("unknown"))]),
    );
    let outcome = sync_from(
        &bench.connector(),
        &bench.device(),
        None,
        &bench.schema,
        &bench.store,
        "alice",
        bench.timestamp(),
    )
    .await;
    assert!(outcome.is_err(), "element outside schema: error");
    assert!(wait_close(&bench.sim).await, "session closed after error");
    assert!(
        wait_close_session(&bench.sim, 2).await,
        "close-session received after error"
    );
}
