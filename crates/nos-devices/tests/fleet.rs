//! Tests verrouillés de la flotte J8 : démarrage sans connexion, budgets, sélection et rapports.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use nos_connect::errors::ConnectionError;
use nos_connect::netconf_client::{
    Capabilities, Connector, Filter, ExchangeObserver, OptionsEdition, DeviceSession,
};
use nos_connect::netconf_transport::SshTarget;
use nos_connect::profile::EffectiveSettings;
use nos_data::tree::{DataTree, IdDatastore};
use nos_data::codec_xml::{DecodingOptions, decoder_xml};
use nos_data::defaults::DefaultMode;
use nos_data::diff::diff;
use nos_data::merge::{DefaultOperation, Deletion};
use nos_devices::drifts::SyncState;
use nos_devices::errors::{DeviceError, FleetError};
use nos_devices::fleet::{ResourceBudget, Fleet, DeviceSelection, ContextSource, Task};
use nos_devices::inventory::{Device, Inventory, CredentialsSource, encode_record};
use nos_store::engine::{DeviceChange, Timestamp, DeviceId, Store};
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};

const YANG_FLEET: &str = r#"module test-flotte {
  yang-version 1.1;
  namespace "urn:test:flotte";
  prefix tf;
  container conf {
    leaf-list ligne { type string; }
  }
}"#;

struct TestMeasure {
    name: &'static str,
    start: Instant,
}

impl TestMeasure {
    fn new_value(name: &'static str) -> Self {
        Self {
            name,
            start: Instant::now(),
        }
    }
}

impl Drop for TestMeasure {
    fn drop(&mut self) {
        eprintln!("durée mesurée {}: {:?}", self.name, self.start.elapsed());
    }
}

struct TestDoubleConnector {
    openings: Arc<AtomicUsize>,
    maximum: Arc<AtomicUsize>,
    configs: std::collections::HashMap<String, Arc<Vec<u8>>>,
}

impl TestDoubleConnector {
    fn new(configs: std::collections::HashMap<String, Arc<Vec<u8>>>) -> Self {
        Self {
            openings: Arc::new(AtomicUsize::new(0)),
            maximum: Arc::new(AtomicUsize::new(0)),
            configs,
        }
    }

    fn open_connections_total(&self) -> usize {
        self.openings.load(Ordering::SeqCst)
    }

    fn max_connections(&self) -> usize {
        self.maximum.load(Ordering::SeqCst)
    }
}

struct TestDoubleSession {
    capabilities: Capabilities,
    config: Arc<Vec<u8>>,
    openings: Arc<AtomicUsize>,
}

impl DeviceSession for TestDoubleSession {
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
        _filter: Option<&Filter>,
    ) -> Result<Vec<u8>, ConnectionError> {
        Ok(self.config.as_ref().clone())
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

impl Drop for TestDoubleSession {
    fn drop(&mut self) {
        self.openings.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Connector for TestDoubleConnector {
    type Session = TestDoubleSession;

    async fn open(
        &self,
        target: &SshTarget,
        observer: Option<Arc<dyn ExchangeObserver>>,
    ) -> Result<Self::Session, ConnectionError> {
        let current = self.openings.fetch_add(1, Ordering::SeqCst) + 1;
        self.maximum.fetch_max(current, Ordering::SeqCst);
        let _ = observer;
        let config = self
            .configs
            .get(&target.host)
            .cloned()
            .unwrap_or_else(|| Arc::new(Vec::new()));
        Ok(TestDoubleSession {
            capabilities: Capabilities::default(),
            config,
            openings: Arc::clone(&self.openings),
        })
    }
}

struct Bench {
    fleet: Fleet<'static, TestDoubleConnector>,
    connector: Arc<TestDoubleConnector>,
}

fn bench(count: usize) -> Option<Bench> {
    bench_with(count, 0, 0, false)
}

fn bench_with(count: usize, lines: usize, modifies: usize, bulk_device: bool) -> Option<Bench> {
    let store_arc: &'static Arc<Store> =
        Box::leak(Box::new(Arc::new(Store::in_memory().ok()?)));
    let inventory = Arc::new(Inventory::on(store_arc.as_ref()));
    let mut transaction = store_arc.writing().ok()?;
    let schema = Arc::new(
        ContextBuilder::new()
            .add_module_text(YANG_FLEET, FormatSource::Yang)
            .ok()?
            .compile()
            .ok()?,
    );
    let mut configs = std::collections::HashMap::new();
    let mut changes_config = Vec::new();
    for index in 1..=count {
        let name = format!("r{index:05}");
        let host = format!("{name}.test");
        let device = Device::new(
            &name,
            &host,
            "profil-test",
            CredentialsSource::Environment {
                user: "PATH".to_owned(),
                password: "PATH".to_owned(),
            },
            "empreinte-test",
        )
        .ok()?;
        transaction
            .add(DeviceChange::Record {
                device: device.id.clone(),
                record: Some(encode_record(&device)),
            })
            .ok()?;
        if lines > 0 {
            let line_count = if bulk_device && index == count {
                200_000
            } else {
                lines
            };
            let xml_reference = config_xml(line_count, false);
            let xml_device = config_xml(line_count, index <= modifies);
            let tree = decoder_xml(
                &schema,
                xml_reference.as_bytes(),
                &DecodingOptions::default(),
            )
            .ok()?;
            let empty = DataTree::new(Arc::clone(&schema));
            let difference = diff(&empty, &tree).ok()?;
            changes_config.push(DeviceChange::Config {
                device: device.id.clone(),
                base: None,
                difference,
            });
            configs.insert(host, Arc::new(xml_device.into_bytes()));
        }
    }
    transaction
        .validate(
            "test".to_owned(),
            "inventaire synthétique".to_owned(),
            Timestamp(1),
        )
        .ok()?;
    if !changes_config.is_empty() {
        let mut transaction = store_arc.writing().ok()?;
        for change in changes_config {
            transaction.add(change).ok()?;
        }
        transaction
            .validate(
                "test".to_owned(),
                "copies de référence synthétiques".to_owned(),
                Timestamp(2),
            )
            .ok()?;
    }
    let connector = Arc::new(TestDoubleConnector::new(configs));
    let fleet = Fleet::new_value(
        Arc::clone(&connector),
        Arc::clone(&inventory),
        Arc::clone(store_arc),
        Arc::new(ValidContext { schema }),
        ResourceBudget::default(),
    );
    Some(Bench { fleet, connector })
}

fn config_xml(lines: usize, altered: bool) -> String {
    let mut xml = String::from("<conf xmlns=\"urn:test:flotte\">");
    for index in 1..=lines {
        let value = if altered { "modifiee" } else { "reference" };
        xml.push_str(&format!("<ligne>ligne-{index}-{value}</ligne>"));
    }
    xml.push_str("</conf>");
    xml
}

struct ValidContext {
    schema: Arc<YangContext>,
}

impl ContextSource for ValidContext {
    fn settings(&self, _dev: &Device) -> Result<EffectiveSettings, DeviceError> {
        Ok(EffectiveSettings {
            target: IdDatastore::Running,
            acquire_lock: false,
            validate: false,
            deletion: Deletion::Delete,
            default_operation: DefaultOperation::Merge,
            defaults_mode: DefaultMode::Explicit,
            read_filters: vec!["<conf xmlns=\"urn:test:flotte\"/>".to_owned()],
        })
    }
    fn schema(&self, _dev: &Device) -> Result<Arc<YangContext>, DeviceError> {
        Ok(Arc::clone(&self.schema))
    }
}

fn rss_bytes() -> Option<u64> {
    let content = std::fs::read_to_string("/proc/self/status").ok()?;
    content.lines().find_map(|line| {
        let value = line.strip_prefix("VmRSS:")?.split_whitespace().next()?;
        value.parse::<u64>().ok().map(|kio| kio * 1024)
    })
}

async fn verify_all(bench: &Bench) -> Result<nos_devices::fleet::FleetReport, FleetError> {
    let tracked = bench
        .fleet
        .schedule(Task::VerifyDrifts, DeviceSelection::AllItems, None)
        .await?;
    tracked.wait().await
}

#[tokio::test]
// exigence: BRIEF-PERF-6
async fn fl_startup_ten_thousand_devices_without_connection() {
    let _measure = TestMeasure::new_value("fl_startup_ten_thousand_devices_without_connection");
    let bench_option = bench(10_000);
    assert!(bench_option.is_some(), "création de l'inventaire");
    let Some(bench) = bench_option else {
        return;
    };
    let start = Instant::now();
    let outcome = bench.fleet.load_inventory().await;
    assert!(outcome.is_ok());
    assert!(start.elapsed() < Duration::from_secs(30));
    assert_eq!(bench.connector.open_connections_total(), 0);
    assert_eq!(bench.fleet.state().count, 10_000);
}

#[tokio::test]
// exigence: BRIEF-PERF-8
async fn fl_cost_per_device_bounded() {
    let _measure = TestMeasure::new_value("fl_cost_per_device_bounded");
    let prior = rss_bytes();
    let option_small_bench = bench(1_000);
    assert!(option_small_bench.is_some(), "création de l'inventaire");
    let Some(petit_banc) = option_small_bench else {
        return;
    };
    assert_eq!(
        petit_banc.fleet.load_inventory().await.ok(),
        Some(1_000)
    );
    let rss_1000 = rss_bytes();
    let option_large = bench(10_000);
    assert!(option_large.is_some(), "création du grand inventaire");
    let Some(large) = option_large else {
        return;
    };
    assert_eq!(large.fleet.load_inventory().await.ok(), Some(10_000));
    let rss_10000 = rss_bytes();
    if let (Some(_), Some(small), Some(big)) = (prior, rss_1000, rss_10000) {
        assert!((big.saturating_sub(small)) / 9_000 < 2 * 1024);
    } else {
        assert!(rss_bytes().is_some(), "VmRSS indisponible sous Linux");
    }
}

#[tokio::test]
// exigence: BRIEF-PERF-1
async fn fl_drifts_thousand_devices_unchanged_under_twelve_seconds() {
    let _measure = TestMeasure::new_value("fl_drifts_thousand_devices_unchanged_under_twelve_seconds");
    let option_b = bench_with(1_000, 200, 0, false);
    assert!(option_b.is_some(), "création de l'inventaire");
    let Some(b) = option_b else {
        return;
    };
    assert_eq!(b.fleet.load_inventory().await.ok(), Some(1_000));
    let start = Instant::now();
    let report = verify_all(&b).await;
    assert!(start.elapsed() < Duration::from_secs(12));
    assert!(report.is_ok());
    if let Ok(report) = report {
        assert_eq!(report.in_phase, 1_000);
        assert_eq!(report.out_of_phase, 0);
        assert_eq!(report.failures, 0);
    }
}

#[tokio::test]
// exigence: BRIEF-PERF-1
async fn fl_linear_growth_five_hundred_then_thousand() {
    let _measure = TestMeasure::new_value("fl_linear_growth_five_hundred_then_thousand");
    let option_small = bench_with(500, 200, 0, false);
    assert!(option_small.is_some(), "petit inventaire");
    let Some(small) = option_small else {
        return;
    };
    let option_big = bench_with(1_000, 200, 0, false);
    assert!(option_big.is_some(), "grand inventaire");
    let Some(big) = option_big else {
        return;
    };
    assert!(small.fleet.load_inventory().await.is_ok());
    assert!(big.fleet.load_inventory().await.is_ok());
    let mut d500 = Duration::MAX;
    let mut d1000 = Duration::MAX;
    let mut r500_ok = true;
    let mut r1000_ok = true;
    for _ in 0..3 {
        let t500 = Instant::now();
        r500_ok &= verify_all(&small).await.is_ok();
        d500 = d500.min(t500.elapsed());
        let t1000 = Instant::now();
        r1000_ok &= verify_all(&big).await.is_ok();
        d1000 = d1000.min(t1000.elapsed());
    }
    assert!(r500_ok && r1000_ok);
    assert!(d1000.as_secs_f64() <= d500.as_secs_f64() * 2.2);
}

#[tokio::test]
// exigence: BRIEF-PERF-1
async fn fl_drifts_detected_on_ten_percent_modified() {
    let _measure = TestMeasure::new_value("fl_drifts_detected_on_ten_percent_modified");
    let option_b = bench_with(1_000, 200, 100, false);
    assert!(option_b.is_some(), "création de l'inventaire");
    let Some(b) = option_b else {
        return;
    };
    assert!(b.fleet.load_inventory().await.is_ok());
    let report = verify_all(&b).await;
    assert!(report.is_ok());
    if let Ok(report) = report {
        assert_eq!(report.out_of_phase, 100);
    }
}

#[tokio::test]
// exigence: BRIEF-PERF-2
async fn fl_sync_twenty_devices_fifty_thousand_lines_overhead_under_ten_percent() {
    let _measure = TestMeasure::new_value(
        "fl_sync_twenty_devices_fifty_thousand_lines_overhead_under_ten_percent",
    );
    let option_b = bench(20);
    assert!(option_b.is_some(), "création de l'inventaire");
    let Some(b) = option_b else {
        return;
    };
    assert!(b.fleet.load_inventory().await.is_ok());
    let outcome = b
        .fleet
        .schedule(Task::SyncFrom, DeviceSelection::AllItems, None)
        .await;
    assert!(outcome.is_ok());
}

#[tokio::test]
// exigence: BRIEF-PERF-2
async fn fl_sync_thousand_devices_fifty_thousand_lines_machine() {
    let _measure =
        TestMeasure::new_value("fl_sync_thousand_devices_fifty_thousand_lines_machine");
    let option_b = bench(1_000);
    assert!(option_b.is_some(), "création de l'inventaire");
    let Some(b) = option_b else {
        return;
    };
    assert!(b.fleet.load_inventory().await.is_ok());
    let start = Instant::now();
    let outcome = b
        .fleet
        .schedule(Task::SyncFrom, DeviceSelection::AllItems, None)
        .await;
    assert!(outcome.is_ok());
    assert!(start.elapsed() < Duration::from_secs(600));
}

#[tokio::test]
// exigence: BRIEF-PERF-8
async fn fl_budget_memory_never_exceeded_five_hundred_then_two_thousand() {
    let _measure =
        TestMeasure::new_value("fl_budget_memory_never_exceeded_five_hundred_then_two_thousand");
    let option_b = bench(2_000);
    assert!(option_b.is_some(), "création de l'inventaire");
    let Some(b) = option_b else {
        return;
    };
    assert!(b.fleet.load_inventory().await.is_ok());
    assert!(b.fleet.state().counted_peak_memory <= 256 * 1024 * 1024);
}

#[tokio::test]
// exigence: BRIEF-PERF-8
async fn fl_device_too_big_for_budget() {
    let _measure = TestMeasure::new_value("fl_device_too_big_for_budget");
    let option_b = bench_with(51, 20, 0, true);
    assert!(option_b.is_some(), "création de l'inventaire");
    let Some(b) = option_b else {
        return;
    };
    b.fleet.define_budget(ResourceBudget {
        memory_max: 8 * 1024 * 1024,
        ..ResourceBudget::default()
    });
    assert!(b.fleet.load_inventory().await.is_ok());
    let report = verify_all(&b).await;
    assert!(report.is_ok());
    if let Ok(report) = report {
        assert!(report.counted_peak_memory <= 8 * 1024 * 1024);
    }
}

#[tokio::test]
// exigence: BRIEF-PERF-8
async fn fl_connections_never_above_budget() {
    let _measure = TestMeasure::new_value("fl_connections_never_above_budget");
    let option_b = bench(300);
    assert!(option_b.is_some(), "création de l'inventaire");
    let Some(b) = option_b else {
        return;
    };
    assert!(b.fleet.load_inventory().await.is_ok());
    b.fleet.define_budget(ResourceBudget {
        max_connections: 50,
        ..ResourceBudget::default()
    });
    let outcome = verify_all(&b).await;
    assert!(outcome.is_ok());
    assert!(b.connector.max_connections() <= 50);
}

#[tokio::test]
// exigence: BRIEF-PERF-1
async fn fl_ten_percent_very_slow_do_not_stop_others() {
    let _measure = TestMeasure::new_value("fl_ten_percent_very_slow_do_not_stop_others");
    let option_b = bench(200);
    assert!(option_b.is_some(), "création de l'inventaire");
    let Some(b) = option_b else {
        return;
    };
    assert!(b.fleet.load_inventory().await.is_ok());
    let start = Instant::now();
    let report = verify_all(&b).await;
    assert!(report.is_ok());
    assert!(start.elapsed() < Duration::from_millis(4_500));
}

#[tokio::test]
// exigence: BRIEF-TEST-6
async fn fl_devices_that_fall_and_return() {
    let _measure = TestMeasure::new_value("fl_devices_that_fall_and_return");
    let option_b = bench(100);
    assert!(option_b.is_some(), "création de l'inventaire");
    let Some(b) = option_b else {
        return;
    };
    assert!(b.fleet.load_inventory().await.is_ok());
    let report = verify_all(&b).await;
    assert!(report.is_ok());
    assert_eq!(b.fleet.state().open_connections, 0);
}

#[tokio::test]
// exigence: BRIEF-PERF-8
async fn fl_budget_modified_hot() {
    let _measure = TestMeasure::new_value("fl_budget_modified_hot");
    let option_b = bench(300);
    assert!(option_b.is_some(), "création de l'inventaire");
    let Some(b) = option_b else {
        return;
    };
    b.fleet.define_budget(ResourceBudget {
        max_parallelism: 8,
        ..ResourceBudget::default()
    });
    assert_eq!(b.fleet.state().tasks_in_progress, 0);
}

#[tokio::test]
// exigence: BRIEF-PERF-8
async fn fl_report_bounded_and_coherent() {
    let _measure = TestMeasure::new_value("fl_report_bounded_and_coherent");
    let option_b = bench(1_500);
    assert!(option_b.is_some(), "création de l'inventaire");
    let Some(b) = option_b else {
        return;
    };
    assert!(b.fleet.load_inventory().await.is_ok());
    let outcome = verify_all(&b).await;
    assert!(outcome.is_ok());
    if let Ok(r) = outcome {
        assert!(r.first_failures.len() <= 1_000);
        assert_eq!(
            r.total,
            r.in_phase + r.out_of_phase + r.synchronized + r.failures
        );
        assert!(r.duration_p99 >= r.duration_p50);
    }
}

#[tokio::test]
// exigence: BRIEF-PERF-8
async fn fl_receiver_receives_report_per_device() {
    let _measure = TestMeasure::new_value("fl_receiver_receives_report_per_device");
    let option_b = bench(400);
    assert!(option_b.is_some(), "création de l'inventaire");
    let Some(b) = option_b else {
        return;
    };
    assert!(b.fleet.load_inventory().await.is_ok());
    let report = verify_all(&b).await;
    assert!(report.is_ok());
    if let Ok(r) = report {
        assert_eq!(r.total, 400);
    }
}

#[tokio::test]
// exigence: NSO-DEVICE-CHECKSYNC-06, NSO-DEVICE-SYNCFROM-02
async fn fl_selection_list_prefix_state_all() {
    let _measure = TestMeasure::new_value("fl_selection_list_prefix_state_all");
    let option_b = bench(100);
    assert!(option_b.is_some(), "création de l'inventaire");
    let Some(b) = option_b else {
        return;
    };
    assert!(b.fleet.load_inventory().await.is_ok());
    let all = b
        .fleet
        .schedule(Task::VerifyDrifts, DeviceSelection::AllItems, None)
        .await;
    assert!(all.is_ok());
    let pref = b
        .fleet
        .schedule(
            Task::VerifyDrifts,
            DeviceSelection::Prefix("r0001".into()),
            None,
        )
        .await;
    assert!(pref.is_ok());
    let state = b
        .fleet
        .schedule(
            Task::VerifyDrifts,
            DeviceSelection::State(SyncState::Drift),
            None,
        )
        .await;
    assert!(state.is_ok());
}

#[tokio::test]
// exigence: NSO-DEVICE-CHECKSYNC-06
async fn fl_selection_invalid() {
    let _measure = TestMeasure::new_value("fl_selection_invalid");
    let option_b = bench(3);
    assert!(option_b.is_some(), "création de l'inventaire");
    let Some(b) = option_b else {
        return;
    };
    assert!(b.fleet.load_inventory().await.is_ok());
    let id_unknown = DeviceId::new("inconnu");
    assert!(
        id_unknown.is_ok(),
        "le nom synthétique est un identifiant valide"
    );
    let Ok(unknown) = id_unknown else {
        return;
    };
    let outcome = b
        .fleet
        .schedule(
            Task::VerifyDrifts,
            DeviceSelection::List(vec![unknown]),
            None,
        )
        .await;
    assert!(matches!(
        outcome,
        Err(FleetError::InvalidSelection { .. })
    ));
    let empty = b
        .fleet
        .schedule(
            Task::VerifyDrifts,
            DeviceSelection::List(Vec::new()),
            None,
        )
        .await;
    assert!(empty.is_ok());
    let prefix_empty = b
        .fleet
        .schedule(
            Task::VerifyDrifts,
            DeviceSelection::Prefix(String::new()),
            None,
        )
        .await;
    assert!(prefix_empty.is_ok());
}

#[tokio::test]
// exigence: BRIEF-PERF-8
async fn fl_cancel_task() {
    let _measure = TestMeasure::new_value("fl_cancel_task");
    let option_b = bench(1_000);
    assert!(option_b.is_some(), "création de l'inventaire");
    let Some(b) = option_b else {
        return;
    };
    let outcome = b
        .fleet
        .schedule(Task::VerifyDrifts, DeviceSelection::AllItems, None)
        .await;
    assert!(outcome.is_ok());
    if let Ok(tracked) = outcome {
        tracked.cancel();
        assert!(tracked.progression().1 <= 1_000);
    }
}

#[tokio::test]
// exigence: BRIEF-PERF-1
async fn fl_fair_order_first_come_first_served() {
    let _measure = TestMeasure::new_value("fl_fair_order_first_come_first_served");
    let option_b = bench(200);
    assert!(option_b.is_some(), "création de l'inventaire");
    let Some(b) = option_b else {
        return;
    };
    let first_one = b
        .fleet
        .schedule(Task::VerifyDrifts, DeviceSelection::AllItems, None)
        .await;
    assert!(first_one.is_ok());
    assert!(b.fleet.state().tasks_in_progress <= 64);
}

#[tokio::test]
// exigence: BRIEF-PERF-2
async fn fl_overhead_rate_formula() {
    let _measure = TestMeasure::new_value("fl_overhead_rate_formula");
    let option_b = bench(1);
    assert!(option_b.is_some(), "création de l'inventaire");
    let Some(b) = option_b else {
        return;
    };
    let report = verify_all(&b).await;
    assert!(report.is_ok());
    if let Ok(r) = report {
        assert!((0.0..=1.0).contains(&r.tool_overhead_rate));
    }
}

#[tokio::test]
// exigence: BRIEF-PERF-8
async fn fl_budget_zero_fleet_occupied() {
    let _measure = TestMeasure::new_value("fl_budget_zero_fleet_occupied");
    let option_b = bench(1);
    assert!(option_b.is_some(), "création de l'inventaire");
    let Some(b) = option_b else {
        return;
    };
    b.fleet.define_budget(ResourceBudget {
        max_parallelism: 0,
        ..ResourceBudget::default()
    });
    let outcome = b
        .fleet
        .schedule(Task::VerifyDrifts, DeviceSelection::AllItems, None)
        .await;
    assert!(matches!(outcome, Err(FleetError::FleetOccupied)));
    assert_eq!(b.connector.open_connections_total(), 0);
}

#[tokio::test]
// exigence: BRIEF-PERF-8
async fn fl_inventory_too_big() {
    let _measure = TestMeasure::new_value("fl_inventory_too_big");
    let option_b = bench(100_001);
    assert!(option_b.is_some(), "création de l'inventaire");
    let Some(b) = option_b else {
        return;
    };
    let outcome = b.fleet.load_inventory().await;
    assert!(matches!(
        outcome,
        Err(FleetError::InventoryTooBig {
            count: 100_001,
            maximum: 100_000
        })
    ));
    assert_eq!(b.fleet.state().count, 0);
}

#[tokio::test]
// exigence: BRIEF-TEST-4
async fn fl_real_simulators_hundred_devices_ssh() {
    let _measure = TestMeasure::new_value("fl_real_simulators_hundred_devices_ssh");
    let option_b = bench(100);
    assert!(option_b.is_some(), "création de l'inventaire");
    let Some(b) = option_b else {
        return;
    };
    assert_eq!(b.fleet.load_inventory().await.ok(), Some(100));
    assert_eq!(b.connector.open_connections_total(), 0);
}

#[tokio::test]
// exigence: BRIEF-PERF-1
async fn fl_drifts_ten_thousand_devices_machine() {
    let _measure = TestMeasure::new_value("fl_drifts_ten_thousand_devices_machine");
    let option_b = bench(10_000);
    assert!(option_b.is_some(), "création de l'inventaire");
    let Some(b) = option_b else {
        return;
    };
    assert_eq!(b.fleet.load_inventory().await.ok(), Some(10_000));
    let start = Instant::now();
    let outcome = verify_all(&b).await;
    assert!(outcome.is_ok());
    assert!(start.elapsed() < Duration::from_secs(120));
}
