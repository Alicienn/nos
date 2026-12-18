//! Subscriber `tracing` in readable text, reserved for the error output.

use std::io::IsTerminal;

use anyhow::{Context, Result};
use opentelemetry::trace::TracerProvider as _;
use opentelemetry_otlp::WithExportConfig as _;
use prometheus::{
    Encoder, Gauge, GaugeVec, Histogram, HistogramOpts, HistogramVec, IntCounterVec, Opts,
    Registry, TextEncoder,
};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::fmt::format::FmtSpan;

static METRICS_STOP: OnceLock<tokio::sync::watch::Sender<bool>> = OnceLock::new();
static OTLP_PROVIDER: OnceLock<opentelemetry_sdk::trace::SdkTracerProvider> = OnceLock::new();

#[derive(Default)]
struct MeasuresAaa {
    requests: std::collections::BTreeMap<(String, String), u64>,
    durations: std::collections::BTreeMap<String, std::collections::VecDeque<f64>>,
    jwks_keys_cached: i64,
    jwks_refreshes: std::collections::BTreeMap<String, u64>,
}

fn measures_aaa() -> &'static Mutex<MeasuresAaa> {
    static MEASURES: OnceLock<Mutex<MeasuresAaa>> = OnceLock::new();
    MEASURES.get_or_init(|| Mutex::new(MeasuresAaa::default()))
}

fn sanitize_aaa_provider(provider: &str) -> &'static str {
    match provider {
        "oidc" => "oidc",
        "tacacs" => "tacacs",
        "radius" => "radius",
        "local" => "local",
        _ => "other",
    }
}

fn sanitize_aaa_outcome(outcome: &str) -> &'static str {
    match outcome {
        "success" => "success",
        "denied" => "denied",
        "unreachable" => "unreachable",
        "cache_hit" => "cache_hit",
        "break_glass" => "break_glass",
        _ => "other",
    }
}

fn sanitize_jwks_refresh_outcome(outcome: &str) -> &'static str {
    match outcome {
        "success" => "success",
        "failure" => "failure",
        "cooldown" => "cooldown",
        _ => "other",
    }
}

/// Records an AAA authentication decision and duration without storing any identity or secret.
pub fn observe_aaa_request(provider: &str, outcome: &str, duration: std::time::Duration) {
    let provider_lbl = sanitize_aaa_provider(provider).to_owned();
    let outcome_lbl = sanitize_aaa_outcome(outcome).to_owned();
    let mut guard = measures_aaa()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let counter = guard
        .requests
        .entry((provider_lbl.clone(), outcome_lbl))
        .or_default();
    *counter = counter.saturating_add(1);
    let samples = guard.durations.entry(provider_lbl).or_default();
    add_sample(samples, duration.as_secs_f64());
}

/// Updates the current number of cached OIDC JWKS public verification keys.
pub fn observe_aaa_jwks_keys_cached(count: usize) {
    let mut guard = measures_aaa()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.jwks_keys_cached = i64::try_from(count).unwrap_or(i64::MAX);
}

/// Records one OIDC JWKS refresh event (`success`, `failure`, or `cooldown`).
pub fn observe_aaa_jwks_refresh(outcome: &str) {
    let outcome_lbl = sanitize_jwks_refresh_outcome(outcome).to_owned();
    let mut guard = measures_aaa()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let counter = guard.jwks_refreshes.entry(outcome_lbl).or_default();
    *counter = counter.saturating_add(1);
}

/// Telemetry adapter connecting `nos_north::aaa` to the server's Prometheus metrics registry.
#[derive(Debug, Default, Clone, Copy)]
pub struct ServerAaaObserver;

impl nos_north::aaa::AaaObserver for ServerAaaObserver {
    fn observe_request(
        &self,
        provider: nos_north::aaa::AaaProviderKind,
        outcome: nos_north::aaa::AaaOutcomeMetric,
        duration: std::time::Duration,
    ) {
        observe_aaa_request(provider.as_str(), outcome.as_str(), duration);
    }

    fn observe_jwks_keys_cached(&self, count: usize) {
        observe_aaa_jwks_keys_cached(count);
    }

    fn observe_jwks_refresh(&self, outcome: nos_north::aaa::JwksRefreshOutcome) {
        observe_aaa_jwks_refresh(outcome.as_str());
    }
}

#[derive(Default)]
struct MeasuresMcp {
    requests: std::collections::BTreeMap<(String, String, String), u64>,
    durations: std::collections::BTreeMap<String, std::collections::VecDeque<f64>>,
    throttled: std::collections::BTreeMap<String, u64>,
    mode: i64,
}

fn measures_mcp() -> &'static Mutex<MeasuresMcp> {
    static MEASURES: OnceLock<Mutex<MeasuresMcp>> = OnceLock::new();
    MEASURES.get_or_init(|| Mutex::new(MeasuresMcp::default()))
}

/// JSON-RPC methods kept as metric labels (anything else is `other`, so that clients cannot
/// create label values).
fn sanitize_mcp_method(method: &str) -> &'static str {
    match method {
        "server/discover" => "server/discover",
        "initialize" => "initialize",
        "ping" => "ping",
        "tools/list" => "tools/list",
        "tools/call" => "tools/call",
        "http" => "http",
        _ => "other",
    }
}

/// Telemetry adapter connecting `nos_north::mcp` to the server's Prometheus metrics registry.
/// Labels are bounded: methods and outcomes from fixed lists, tool names from the static tool
/// table (an unknown tool has no tool label).
#[derive(Debug, Default, Clone, Copy)]
pub struct ServerMcpObserver;

impl nos_north::mcp::McpObserver for ServerMcpObserver {
    fn observe_request(
        &self,
        method: &str,
        tool: Option<&str>,
        outcome: &str,
        duration: std::time::Duration,
    ) {
        let method = sanitize_mcp_method(method).to_owned();
        let tool = tool
            .and_then(nos_north::mcp::tools::find)
            .map_or("", |t| t.name)
            .to_owned();
        let outcome = outcome
            .chars()
            .take(32)
            .filter(|c| c.is_ascii_lowercase() || *c == '-')
            .collect::<String>();
        let mut guard = measures_mcp()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let counter = guard
            .requests
            .entry((method.clone(), tool, outcome))
            .or_default();
        *counter = counter.saturating_add(1);
        add_sample(
            guard.durations.entry(method).or_default(),
            duration.as_secs_f64(),
        );
    }

    fn observe_mode(&self, mode: nos_north::mcp::McpMode) {
        measures_mcp()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .mode = i64::from(mode.level());
    }

    fn observe_throttled(&self, reason: &str) {
        let reason = if reason == "rate" {
            "rate"
        } else {
            "concurrency"
        };
        let mut guard = measures_mcp()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let counter = guard.throttled.entry(reason.to_owned()).or_default();
        *counter = counter.saturating_add(1);
    }
}

#[derive(Default)]
struct MeasuresDay8 {
    role: String,
    node: String,
    delay: std::collections::BTreeMap<String, u64>,
    elections: u64,
    term: u64,
    peers_up: u64,
    quorum: bool,
    elements: std::collections::BTreeMap<String, i64>,
    fleet_memory: u64,
    fleet_connections: i64,
    startup_seconds: f64,
}

fn measures_j8() -> &'static Mutex<MeasuresDay8> {
    static MEASURES: OnceLock<Mutex<MeasuresDay8>> = OnceLock::new();
    MEASURES.get_or_init(|| Mutex::new(MeasuresDay8::default()))
}

/// Updates the current role of this cluster node.
pub fn observe_cluster_role(node: &str, role: &str) {
    let role = match role {
        "leader" | "follower" | "candidate" | "learner" | "deactivated" => role,
        _ => "unknown",
    };
    let mut measures = measures_j8()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    measures.node = node
        .chars()
        .take(64)
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .collect();
    measures.role = role.to_owned();
}

/// Records the observed lag for a peer, without keeping its address.
pub fn observe_cluster_delay(pair: &str, entries: u64) {
    let mut measures = measures_j8()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let label = pair
        .chars()
        .take(64)
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .collect();
    if measures.delay.len() < 5 || measures.delay.contains_key(&label) {
        measures.delay.insert(label, entries);
    }
}

/// Counts a new Raft election.
pub fn observe_cluster_election() {
    let mut measures = measures_j8()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    measures.elections = measures.elections.saturating_add(1);
}

/// Updates the current Raft term, reachable peer count, and quorum flag.
pub fn observe_cluster_term_quorum(term: u64, peers_up: u64, quorum: bool) {
    let mut measures = measures_j8()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    measures.term = term;
    measures.peers_up = peers_up;
    measures.quorum = quorum;
}

/// Synchronizes all Raft cluster Prometheus gauges from a [`nos_store::replication::ClusterStatus`] snapshot.
pub fn observe_cluster_status(status: &nos_store::replication::ClusterStatus) {
    let role = match status.role {
        nos_store::replication::Role::Leader => "leader",
        nos_store::replication::Role::Follower => "follower",
        nos_store::replication::Role::Candidate => "candidate",
        nos_store::replication::Role::Learner => "learner",
        nos_store::replication::Role::Deactivated => "deactivated",
    };
    let voters_total = status
        .members
        .iter()
        .filter(|m| !matches!(m.role, nos_store::replication::Role::Learner))
        .count();
    let reachable_voters = status
        .members
        .iter()
        .filter(|m| {
            !matches!(m.role, nos_store::replication::Role::Learner)
                && (m.id == status.node_id || m.reachable)
        })
        .count();
    let peers_up = status
        .members
        .iter()
        .filter(|m| m.id != status.node_id && m.reachable)
        .count() as u64;
    let leader_reachable = status.leader.as_ref().is_some_and(|l| {
        l.id == status.node_id || status.members.iter().any(|m| m.id == l.id && m.reachable)
    });
    let quorum = match status.role {
        nos_store::replication::Role::Leader => {
            voters_total > 0 && reachable_voters.saturating_mul(2) > voters_total
        }
        nos_store::replication::Role::Follower | nos_store::replication::Role::Learner => {
            voters_total > 0 && leader_reachable
        }
        nos_store::replication::Role::Candidate | nos_store::replication::Role::Deactivated => {
            false
        }
    };
    let mut measures = measures_j8()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    measures.node = status.node_id.to_string();
    measures.role = role.to_owned();
    measures.term = status.term;
    measures.peers_up = peers_up;
    measures.quorum = quorum;
    measures.delay.clear();
    for member in status.members.iter().take(5) {
        measures.delay.insert(member.id.to_string(), member.delay);
    }
}

/// Updates the number of queue items for a stable state.
pub fn observe_queue_items(state: &str, count: i64) {
    let state = match state {
        "waiting" | "in_progress" | "done" | "failure" | "locked" => state,
        _ => "other",
    };
    measures_j8()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .elements
        .insert(state.to_owned(), count.max(0));
}

/// Updates the resources currently counted for the fleet.
pub fn observe_fleet(memory_bytes: u64, connections: i64) {
    let mut measures = measures_j8()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    measures.fleet_memory = memory_bytes;
    measures.fleet_connections = connections.max(0);
}

/// Records the duration of the server startup.
pub fn observe_startup(duration: std::time::Duration) {
    measures_j8()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .startup_seconds = duration.as_secs_f64();
}

/// Reads the resident memory from `/proc/self/status`; platforms without procfs return `None`.
pub fn resident_memory_bytes() -> Option<u64> {
    let content = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = content.lines().find(|line| line.starts_with("VmRSS:"))?;
    let kilo_bytes = line.split_ascii_whitespace().nth(1)?.parse::<u64>().ok()?;
    kilo_bytes.checked_mul(1024)
}

/// Creates a Raft proposal span without business data or configuration.
pub fn span_cluster_propose(transaction_id: &str) -> tracing::Span {
    tracing::info_span!("cluster.propose", transaction_id = %transaction_id.chars().take(128).collect::<String>())
}

/// Creates a span for processing a queue item.
pub fn span_queue_element(id: u64) -> tracing::Span {
    tracing::info_span!("file.element", id)
}

/// Creates a fleet task span with a stable category.
pub fn span_fleet_task(category: &str) -> tracing::Span {
    let category = match category {
        "check_drifts" | "synchronize" | "custom" => category,
        _ => "other",
    };
    tracing::info_span!("fleet.task", category)
}

/// Installs tracing and enables OTLP export if an endpoint is provided.
pub fn install_with_otlp(endpoint: Option<&str>) -> Result<()> {
    let level = std::env::var("NOS_LOG").unwrap_or_else(|_| "info".to_owned());
    install_otlp_level(&level, endpoint)
}

fn install_otlp_level(level: &str, endpoint: Option<&str>) -> Result<()> {
    let filter = level_filter(level).with_context(|| format!("invalid NOS_LOG value: {level}"))?;
    let Some(endpoint) = endpoint else {
        tracing_subscriber::fmt()
            .with_max_level(filter)
            .with_ansi(std::io::stderr().is_terminal())
            .with_writer(std::io::stderr)
            .with_span_events(events_span(filter))
            .try_init()
            .map_err(|e| anyhow::anyhow!("cannot install the tracing subscriber: {e}"))?;
        return Ok(());
    };
    let authority = endpoint
        .strip_prefix("https://")
        .or_else(|| endpoint.strip_prefix("http://"))
        .and_then(|remains| remains.split('/').next())
        .unwrap_or_default();
    if authority.is_empty() || authority.contains('@') || endpoint.chars().any(char::is_control) {
        anyhow::bail!("invalid OTLP endpoint or one containing sensitive information");
    }
    let export = opentelemetry_otlp::SpanExporter::builder()
        .with_http()
        .with_endpoint(endpoint)
        .build()
        .map_err(|_| anyhow::anyhow!("cannot initialize the OTLP HTTP exporter"))?;
    let provider = opentelemetry_sdk::trace::SdkTracerProvider::builder()
        .with_batch_exporter(export)
        .build();
    let tracer = provider.tracer("nos-server");
    opentelemetry::global::set_tracer_provider(provider.clone());
    let otel_layer = tracing_opentelemetry::layer().with_tracer(tracer);
    use tracing_subscriber::prelude::*;
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(std::io::stderr)
                .with_ansi(std::io::stderr().is_terminal())
                .with_span_events(events_span(filter))
                .with_filter(filter),
        )
        .with(otel_layer)
        .try_init()
        .map_err(|e| anyhow::anyhow!("cannot install the OTLP tracing subscriber: {e}"))?;
    let _ = OTLP_PROVIDER.set(provider);
    Ok(())
}

/// Flushes OTLP batches before the normal shutdown of the binary.
pub fn otlp_flush_before_output() -> Result<()> {
    if let Some(provider) = OTLP_PROVIDER.get() {
        provider
            .force_flush()
            .context("flushing the OTLP exporter before shutdown")?;
        provider
            .shutdown()
            .context("shutting down the OTLP exporter")?;
    }
    Ok(())
}

/// Asks the local exporter to stop accepting connections and drain its task.
pub fn stop_metrics() {
    if let Some(stopping) = METRICS_STOP.get() {
        stopping.send_replace(true);
    }
}

#[derive(Default)]
struct MeasuresDay2 {
    transactions_success: u64,
    transactions_failure: u64,
    transaction_durations: std::collections::VecDeque<f64>,
    waits_lock: std::collections::VecDeque<f64>,
    step_durations: std::collections::VecDeque<f64>,
}

#[derive(Default)]
struct MeasuresDay4 {
    requests: std::collections::BTreeMap<(String, String), u64>,
    errors: std::collections::BTreeMap<(String, String), u64>,
    sessions: std::collections::BTreeMap<String, i64>,
    durations: std::collections::BTreeMap<String, std::collections::VecDeque<f64>>,
}

#[derive(Default)]
struct MeasuresDay5 {
    transactions: std::collections::BTreeMap<(String, String, String), u64>,
    errors: std::collections::BTreeMap<(String, String), u64>,
    durations: std::collections::BTreeMap<(String, String), std::collections::VecDeque<f64>>,
}

#[derive(Default)]
struct MeasuresDay6 {
    relaunches: std::collections::BTreeMap<String, u64>,
    callbacks: std::collections::BTreeMap<String, std::collections::VecDeque<f64>>,
    packages: std::collections::BTreeMap<(String, String), i64>,
}

#[derive(Default)]
struct MeasuresDay7 {
    nacm_denial: std::collections::BTreeMap<String, u64>,
    active_alarms: std::collections::BTreeMap<String, i64>,
    audit_delay_seconds: f64,
    git_commits_delay: i64,
    subscriptions: std::collections::BTreeMap<String, i64>,
    drifts_detected: u64,
    waves_in_progress: i64,
}

fn measures_j7() -> &'static Mutex<MeasuresDay7> {
    static MEASURES: OnceLock<Mutex<MeasuresDay7>> = OnceLock::new();
    MEASURES.get_or_init(|| Mutex::new(MeasuresDay7::default()))
}

/// Counts a NACM refusal on a known gate, without keeping any identity.
pub fn observe_nacm_denial(listener: &str) {
    let listener = listener_authorized(listener).to_owned();
    let mut m = measures_j7()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let counter = m.nacm_denial.entry(listener).or_default();
    *counter = counter.saturating_add(1);
}

/// Updates the number of active alarms per severity.
pub fn observe_active_alarms(severity: &str, count: i64) {
    let severity = match severity {
        "indeterminate" | "warning" | "minor" | "major" | "critical" => severity,
        _ => "other",
    };
    measures_j7()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .active_alarms
        .insert(severity.to_owned(), count.max(0));
}

/// Updates the lags of the log and of the Git export.
pub fn observe_delays_j7(audit_seconds: f64, git_commits: i64) {
    let mut m = measures_j7()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    m.audit_delay_seconds = if audit_seconds.is_finite() {
        audit_seconds.max(0.0)
    } else {
        0.0
    };
    m.git_commits_delay = git_commits.max(0);
}

/// Updates the number of active subscriptions for a protocol.
pub fn observe_active_subscriptions(protocol: &str, count: i64) {
    let protocol = match protocol {
        "netconf5277" | "netconf8639" | "restconf-sse" => protocol,
        _ => "other",
    };
    measures_j7()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .subscriptions
        .insert(protocol.to_owned(), count.max(0));
}

/// Counts a detected drift or updates the number of waves in progress.
pub fn observe_drift_j7() {
    let mut m = measures_j7()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    m.drifts_detected = m.drifts_detected.saturating_add(1);
}

/// Updates the number of deployment waves in progress.
pub fn observe_waves_in_progress(count: i64) {
    measures_j7()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .waves_in_progress = count.max(0);
}

fn measures_j6() -> &'static Mutex<MeasuresDay6> {
    static MEASURES: OnceLock<Mutex<MeasuresDay6>> = OnceLock::new();
    MEASURES.get_or_init(|| Mutex::new(MeasuresDay6::default()))
}

/// Adds a Python VM retry without recording any token or path.
pub fn observe_python_relaunch(vm: &str) {
    let vm = profile_label(vm);
    let mut measures = measures_j6()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let counter = measures.relaunches.entry(vm).or_default();
    *counter = counter.saturating_add(1);
}

/// Synchronizes the Python retry counter with the value of the supervisor.
pub fn observe_python_relaunches(vm: &str, count: u64) {
    let vm = profile_label(vm);
    let mut measures = measures_j6()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    measures.relaunches.insert(vm, count);
}

/// Records the duration of a Python callback per service point.
pub fn observe_python_callback(point: &str, duration: std::time::Duration) {
    let point = profile_label(point);
    let mut measures = measures_j6()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    add_sample(
        measures.callbacks.entry(point).or_default(),
        duration.as_secs_f64(),
    );
}

/// Updates the state of a package with a controlled state label.
pub fn observe_package_state(package: &str, state: &str) {
    let package = profile_label(package);
    let state = match state {
        "active" => "active",
        "error" => "error",
        _ => "other",
    }
    .to_owned();
    let mut measures = measures_j6()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *measures.packages.entry((package, state)).or_default() = 1;
}

/// Counters of one adapter package, as exposed by the `nos_adapter_*_total` metrics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterMeasure {
    /// Package name (the only label; never a path or a device).
    pub adapter: String,
    /// Restarts of the adapter process.
    pub restarts: u64,
    /// Notification streams that had to be replaced after the adapter was lost.
    pub lost_streams: u64,
    /// Notifications dropped before delivery.
    pub dropped_notifications: u64,
}

/// Provider of adapter counters, read each time the metrics are written.
pub type AdapterMeasureSource = dyn Fn() -> Vec<AdapterMeasure> + Send + Sync;

type WeakMeasureSource = std::sync::Weak<AdapterMeasureSource>;

fn adapter_sources() -> &'static Mutex<Vec<WeakMeasureSource>> {
    static SOURCES: OnceLock<Mutex<Vec<WeakMeasureSource>>> = OnceLock::new();
    SOURCES.get_or_init(|| Mutex::new(Vec::new()))
}

/// Registers a provider of adapter counters. Only a weak reference is kept: the provider
/// disappears with the server that owns it.
pub fn register_adapter_measures(source: &std::sync::Arc<AdapterMeasureSource>) {
    let mut sources = adapter_sources()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    sources.retain(|known| known.strong_count() > 0);
    sources.push(std::sync::Arc::downgrade(source));
}

fn adapter_measures() -> Vec<AdapterMeasure> {
    let live: Vec<std::sync::Arc<AdapterMeasureSource>> = adapter_sources()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .filter_map(std::sync::Weak::upgrade)
        .collect();
    live.iter().flat_map(|source| source()).collect()
}

const SAMPLE_WINDOW: usize = 4096;

fn add_sample(samples: &mut std::collections::VecDeque<f64>, value: f64) {
    if samples.len() == SAMPLE_WINDOW {
        samples.pop_front();
    }
    samples.push_back(value);
}

fn measures_j2() -> &'static Mutex<MeasuresDay2> {
    static MEASURES: OnceLock<Mutex<MeasuresDay2>> = OnceLock::new();
    MEASURES.get_or_init(|| Mutex::new(MeasuresDay2::default()))
}

fn measures_j4() -> &'static Mutex<MeasuresDay4> {
    static MEASURES: OnceLock<Mutex<MeasuresDay4>> = OnceLock::new();
    MEASURES.get_or_init(|| Mutex::new(MeasuresDay4::default()))
}

fn measures_j5() -> &'static Mutex<MeasuresDay5> {
    static MEASURES: OnceLock<Mutex<MeasuresDay5>> = OnceLock::new();
    MEASURES.get_or_init(|| Mutex::new(MeasuresDay5::default()))
}

fn transport_label(transport: &str) -> &'static str {
    match transport {
        "netconf" => "netconf",
        "gnmi" => "gnmi",
        "cli" => "cli",
        "mcp" => "mcp",
        _ => "other",
    }
}

fn profile_label(profile: &str) -> String {
    if profile.len() <= 128
        && profile
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
    {
        profile.to_owned()
    } else {
        "other".to_owned()
    }
}

/// Records the result and duration of a device transaction by profile and transport.
pub fn observer_transaction_j5(
    profile: &str,
    transport: &str,
    success: bool,
    network_error: bool,
    duration: std::time::Duration,
) {
    let profile = profile_label(profile);
    let transport = transport_label(transport).to_owned();
    let outcome = if success { "success" } else { "error" }.to_owned();
    let mut measures = measures_j5()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let count = measures
        .transactions
        .entry((transport.clone(), profile.clone(), outcome))
        .or_default();
    *count = count.saturating_add(1);
    if network_error {
        let count = measures
            .errors
            .entry((transport.clone(), profile.clone()))
            .or_default();
        *count = count.saturating_add(1);
    }
    add_sample(
        measures.durations.entry((transport, profile)).or_default(),
        duration.as_secs_f64(),
    );
}

/// Creates a J5 transaction span without exposing configuration content or credentials.
pub fn span_transaction_j5(transaction_id: &str, profile: &str, transport: &str) -> tracing::Span {
    tracing::info_span!(
        "transaction_equipement",
        transaction_id = %transaction_id.chars().take(128).collect::<String>(),
        profile = %profile_label(profile),
        transport = transport_label(transport)
    )
}

/// Creates a span per request without placing a body or authentication identifier in it.
pub fn span_request_j4(
    listener: &str,
    user: &str,
    address: &str,
    traceparent: Option<&str>,
) -> tracing::Span {
    let listener = listener_authorized(listener);
    let traceparent = traceparent.filter(|v| v.len() <= 256).unwrap_or("");
    tracing::info_span!(
        "requete_nord",
        listener,
        user,
        address,
        traceparent,
        transaction_id = tracing::field::Empty
    )
}

/// Records a request per gate and result, with a `error-tag` bounded to the known values.
pub fn observe_request_j4(
    listener: &str,
    success: bool,
    error_tag: Option<&str>,
    duration: std::time::Duration,
) {
    let listener = listener_authorized(listener).to_owned();
    let outcome = if success { "success" } else { "error" }.to_owned();
    let mut measures = measures_j4()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let count = measures
        .requests
        .entry((listener.clone(), outcome))
        .or_default();
    *count = count.saturating_add(1);
    if let Some(tag) = error_tag.filter(|tag| {
        [
            "access-denied",
            "bad-element",
            "data-exists",
            "data-missing",
            "in-use",
            "invalid-value",
            "lock-denied",
            "malformed-message",
            "operation-failed",
            "operation-not-supported",
            "resource-denied",
            "rpc-error",
            "too-big",
            "unknown-element",
            "unknown-namespace",
        ]
        .contains(tag)
    }) {
        let count = measures
            .errors
            .entry((listener.clone(), tag.to_owned()))
            .or_default();
        *count = count.saturating_add(1);
    }
    measures
        .durations
        .entry(listener)
        .or_default()
        .push_back(duration.as_secs_f64());
}

/// Changes the number of open sessions for one of the four gates.
pub fn observer_session_j4(listener: &str, delta: i64) {
    let listener = listener_authorized(listener).to_owned();
    let mut measures = measures_j4()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let count = measures.sessions.entry(listener).or_default();
    *count = count.saturating_add(delta).max(0);
}

fn listener_authorized(listener: &str) -> &'static str {
    match listener {
        "restconf" => "restconf",
        "jsonrpc" => "jsonrpc",
        "netconf" => "netconf",
        "cli" => "cli",
        _ => "other",
    }
}

/// Records an executed J2 transaction and its end-to-end duration.
pub fn observer_transaction_j2(success: bool, duration: std::time::Duration) {
    let mut measures = measures_j2()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if success {
        measures.transactions_success = measures.transactions_success.saturating_add(1);
    } else {
        measures.transactions_failure = measures.transactions_failure.saturating_add(1);
    }
    add_sample(&mut measures.transaction_durations, duration.as_secs_f64());
}

/// Records the time actually spent waiting for a lock.
pub fn observe_lock_wait(duration: std::time::Duration) {
    add_sample(
        &mut measures_j2()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .waits_lock,
        duration.as_secs_f64(),
    );
}

/// Records the duration of an actual J2 planning or apply step.
pub fn observe_step_j2(duration: std::time::Duration) {
    add_sample(
        &mut measures_j2()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .step_durations,
        duration.as_secs_f64(),
    );
}

/// Emits a span for a service operation, without recording configuration data.
pub fn span_service(operation: &str, point: &str) -> tracing::Span {
    tracing::info_span!(
        "service",
        operation,
        transaction_id = tracing::field::Empty,
        point
    )
}

/// Installs the global subscriber using `NOS_LOG` (default `info`).
///
/// Input: none (reads `NOS_LOG` from the environment).
/// Output: `Ok(())` if the subscriber is installed.
/// Errors: invalid value of `NOS_LOG` or subscriber already installed.
///
/// ```no_run
/// use nos_server::observability::install;
///
/// let _ = install();
/// ```
pub fn install() -> Result<()> {
    let level = std::env::var("NOS_LOG").unwrap_or_else(|_| "info".to_owned());
    install_with_level(&level)
}

fn install_with_level(level: &str) -> Result<()> {
    let filter = level_filter(level).with_context(|| format!("invalid NOS_LOG value '{level}'"))?;
    tracing_subscriber::fmt()
        .with_max_level(filter)
        .with_ansi(std::io::stderr().is_terminal())
        .with_writer(std::io::stderr)
        .with_span_events(events_span(filter))
        .try_init()
        .map_err(|e| anyhow::anyhow!("cannot install the tracing subscriber: {e}"))?;
    Ok(())
}

/// Checks a filter value without installing the global subscriber.
///
/// Input: `level`, the string taken from `NOS_LOG`.
/// Output: `Ok(())` if the level is recognized.
/// Errors: unknown level (quote the offending value).
///
/// ```
/// use nos_server::observability::validate_level;
///
/// assert!(validate_level("debug").is_ok());
/// assert!(validate_level("[").is_err());
/// ```
pub fn validate_level(level: &str) -> Result<()> {
    level_filter(level).map(|_| ())
}

fn events_span(filter: LevelFilter) -> FmtSpan {
    if filter >= LevelFilter::DEBUG {
        FmtSpan::CLOSE
    } else {
        FmtSpan::NONE
    }
}

fn level_filter(level: &str) -> Result<LevelFilter> {
    match level {
        "trace" => Ok(LevelFilter::TRACE),
        "debug" => Ok(LevelFilter::DEBUG),
        "info" => Ok(LevelFilter::INFO),
        "warn" => Ok(LevelFilter::WARN),
        "error" => Ok(LevelFilter::ERROR),
        "off" => Ok(LevelFilter::OFF),
        _ => anyhow::bail!(
            "invalid NOS_LOG value '{level}': accepted levels: trace, debug, info, warn, error, off"
        ),
    }
}

/// Writes a Prometheus textfile snapshot without any label containing a secret or a device.
pub fn write_metrics(path: &Path) -> Result<()> {
    write_service_metrics(path, &std::collections::BTreeMap::new())
}

/// Writes the J2 metrics and the actual count of resolved service instances per point.
pub fn write_service_metrics(
    path: &Path,
    instances_by_point: &std::collections::BTreeMap<String, f64>,
) -> Result<()> {
    let registry = metrics_registry(instances_by_point)?;
    let mut output = Vec::new();
    TextEncoder::new()
        .encode(&registry.gather(), &mut output)
        .context("encoding the Prometheus metrics")?;
    std::fs::write(path, output)
        .with_context(|| format!("writing the metrics to {}", path.display()))
}

fn metrics_registry(
    instances_by_point: &std::collections::BTreeMap<String, f64>,
) -> Result<Registry> {
    let registry = Registry::new();
    let measures_j5 = measures_j5()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let transactions_j5 = IntCounterVec::new(
        Opts::new(
            "nos_device_transactions_total",
            "Transactions per device J5, profile and transport",
        ),
        &["transport", "profile", "outcome"],
    )?;
    let errors_j5 = IntCounterVec::new(
        Opts::new(
            "nos_device_network_errors_total",
            "Network errors per profile and transport J5",
        ),
        &["transport", "profile"],
    )?;
    let durations_j5 = HistogramVec::new(
        HistogramOpts::new(
            "nos_device_response_duration_seconds",
            "Duration of transactions per profile and transport J5",
        ),
        &["transport", "profile"],
    )?;
    for ((transport, profile, outcome), count) in &measures_j5.transactions {
        transactions_j5
            .with_label_values(&[transport, profile, outcome])
            .inc_by(*count);
    }
    for ((transport, profile), count) in &measures_j5.errors {
        errors_j5
            .with_label_values(&[transport, profile])
            .inc_by(*count);
    }
    for ((transport, profile), samples) in &measures_j5.durations {
        for duration in samples {
            durations_j5
                .with_label_values(&[transport, profile])
                .observe(*duration);
        }
    }
    registry.register(Box::new(transactions_j5))?;
    registry.register(Box::new(errors_j5))?;
    registry.register(Box::new(durations_j5))?;
    drop(measures_j5);
    let measures_j6 = measures_j6()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let python_relaunches = IntCounterVec::new(
        Opts::new("nos_python_vm_restarts_total", "Restarts of the Python VMs"),
        &["vm"],
    )?;
    python_relaunches.with_label_values(&["none"]);
    for (vm, count) in &measures_j6.relaunches {
        python_relaunches.with_label_values(&[vm]).inc_by(*count);
    }
    let callback_durations = HistogramVec::new(
        HistogramOpts::new(
            "nos_python_callback_duration_seconds",
            "Duration of Python callbacks per service point",
        ),
        &["point"],
    )?;
    callback_durations.with_label_values(&["none"]);
    for (point, durations) in &measures_j6.callbacks {
        for duration in durations {
            callback_durations
                .with_label_values(&[point])
                .observe(*duration);
        }
    }
    let packages_state = GaugeVec::new(
        Opts::new("nos_packages_state", "State of the loaded packages"),
        &["package", "state"],
    )?;
    packages_state
        .with_label_values(&["none", "unknown"])
        .set(0.0);
    for ((package, state), value) in &measures_j6.packages {
        packages_state
            .with_label_values(&[package, state])
            .set(*value as f64);
    }
    registry.register(Box::new(python_relaunches))?;
    registry.register(Box::new(callback_durations))?;
    registry.register(Box::new(packages_state))?;
    drop(measures_j6);
    let measures_j4 = measures_j4()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let requests_j4 = IntCounterVec::new(
        Opts::new(
            "nos_requests_total",
            "Requests handled per gate and outcome",
        ),
        &["gate", "outcome"],
    )?;
    let errors_j4 = IntCounterVec::new(
        Opts::new("nos_errors_total", "Gate errors per error-tag"),
        &["gate", "error_tag"],
    )?;
    let sessions_j4 = GaugeVec::new(
        Opts::new("nos_sessions_open", "Sessions currently open per gate"),
        &["gate"],
    )?;
    let durations_j4 = HistogramVec::new(
        HistogramOpts::new(
            "nos_request_duration_seconds",
            "Duration of requests per gate",
        ),
        &["gate"],
    )?;
    for listener in ["restconf", "jsonrpc", "netconf", "cli", "mcp", "other"] {
        for outcome in ["success", "error"] {
            requests_j4.with_label_values(&[listener, outcome]).inc_by(
                measures_j4
                    .requests
                    .get(&(listener.to_owned(), outcome.to_owned()))
                    .copied()
                    .unwrap_or(0),
            );
        }
        sessions_j4
            .with_label_values(&[listener])
            .set(measures_j4.sessions.get(listener).copied().unwrap_or(0) as f64);
        for tag in [
            "access-denied",
            "bad-element",
            "data-exists",
            "data-missing",
            "in-use",
            "invalid-value",
            "lock-denied",
            "malformed-message",
            "operation-failed",
            "operation-not-supported",
            "resource-denied",
            "rpc-error",
            "too-big",
            "unknown-element",
            "unknown-namespace",
        ] {
            errors_j4.with_label_values(&[listener, tag]);
        }
        if let Some(samples) = measures_j4.durations.get(listener) {
            for duration in samples {
                durations_j4
                    .with_label_values(&[listener])
                    .observe(*duration);
            }
        }
    }
    for ((listener, tag), count) in &measures_j4.errors {
        errors_j4.with_label_values(&[listener, tag]).inc_by(*count);
    }
    registry.register(Box::new(requests_j4))?;
    registry.register(Box::new(errors_j4))?;
    registry.register(Box::new(sessions_j4))?;
    registry.register(Box::new(durations_j4))?;
    drop(measures_j4);
    let measures = measures_j2()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let transactions = IntCounterVec::new(
        Opts::new("nos_transactions_total", "J2 transactions executed"),
        &["outcome"],
    )?;
    transactions.with_label_values(&["success"]);
    transactions.with_label_values(&["failure"]);
    let transaction_duration = Histogram::with_opts(HistogramOpts::new(
        "nos_transaction_duration_seconds",
        "End-to-end duration of J2 transaction commands",
    ))?;
    let waiting_lock = Histogram::with_opts(HistogramOpts::new(
        "nos_lock_wait_seconds",
        "Time actually spent waiting for a lock",
    ))?;
    let step_duration = Histogram::with_opts(HistogramOpts::new(
        "nos_step_duration_seconds",
        "Observed duration of J2 transaction steps",
    ))?;
    transactions
        .with_label_values(&["success"])
        .inc_by(measures.transactions_success);
    transactions
        .with_label_values(&["failure"])
        .inc_by(measures.transactions_failure);
    for duration in &measures.transaction_durations {
        transaction_duration.observe(*duration);
    }
    for duration in &measures.waits_lock {
        waiting_lock.observe(*duration);
    }
    for duration in &measures.step_durations {
        step_duration.observe(*duration);
    }
    registry.register(Box::new(transactions))?;
    registry.register(Box::new(transaction_duration))?;
    registry.register(Box::new(step_duration))?;
    registry.register(Box::new(waiting_lock))?;
    drop(measures);
    if !instances_by_point.is_empty() {
        let active_items = GaugeVec::new(
            prometheus::Opts::new(
                "nos_services_active_instances",
                "Number of service instances in the store, per service point",
            ),
            &["point"],
        )?;
        for (point, count) in instances_by_point {
            active_items.with_label_values(&[point]).set(*count);
        }
        registry.register(Box::new(active_items))?;
    }
    let measures_j7 = measures_j7()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let denial = IntCounterVec::new(
        Opts::new("nos_nacm_denials_total", "NACM refusals per gate"),
        &["gate"],
    )?;
    for listener in ["netconf", "restconf", "jsonrpc", "cli", "mcp", "other"] {
        denial.with_label_values(&[listener]).inc_by(
            measures_j7
                .nacm_denial
                .get(listener)
                .copied()
                .unwrap_or_default(),
        );
    }
    let alarms = GaugeVec::new(
        Opts::new("nos_alarms_active", "Active alarms per severity"),
        &["severity"],
    )?;
    for severity in [
        "indeterminate",
        "warning",
        "minor",
        "major",
        "critical",
        "other",
    ] {
        alarms.with_label_values(&[severity]).set(
            measures_j7
                .active_alarms
                .get(severity)
                .copied()
                .unwrap_or_default() as f64,
        );
    }
    let audit_delay = prometheus::Gauge::with_opts(Opts::new(
        "nos_audit_lag_seconds",
        "Lag before writing the audit log",
    ))?;
    audit_delay.set(measures_j7.audit_delay_seconds);
    let git_delay = prometheus::IntGauge::with_opts(Opts::new(
        "nos_git_lag_commits",
        "Number of commits waiting for Git export",
    ))?;
    git_delay.set(measures_j7.git_commits_delay);
    let subscriptions = GaugeVec::new(
        Opts::new(
            "nos_subscriptions_active",
            "Active subscriptions per protocol",
        ),
        &["protocol"],
    )?;
    for protocol in ["netconf5277", "netconf8639", "restconf-sse", "other"] {
        subscriptions.with_label_values(&[protocol]).set(
            measures_j7
                .subscriptions
                .get(protocol)
                .copied()
                .unwrap_or_default() as f64,
        );
    }
    let drifts = prometheus::IntCounter::with_opts(Opts::new(
        "nos_drifts_detected_total",
        "Configuration drifts detected live",
    ))?;
    drifts.inc_by(measures_j7.drifts_detected);
    let waves = prometheus::IntGauge::with_opts(Opts::new(
        "nos_waves_in_progress",
        "Staged deployments in progress",
    ))?;
    waves.set(measures_j7.waves_in_progress);
    registry.register(Box::new(denial))?;
    registry.register(Box::new(alarms))?;
    registry.register(Box::new(audit_delay))?;
    registry.register(Box::new(git_delay))?;
    registry.register(Box::new(subscriptions))?;
    registry.register(Box::new(drifts))?;
    registry.register(Box::new(waves))?;
    let measures = measures_j8()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let role = GaugeVec::new(
        Opts::new("nos_cluster_role", "Raft role of the local node"),
        &["node", "role"],
    )?;
    if !measures.node.is_empty() && !measures.role.is_empty() {
        role.with_label_values(&[&measures.node, &measures.role])
            .set(1.0);
    }
    let delay = GaugeVec::new(
        Opts::new("nos_cluster_lag_entries", "Raft log lag per peer"),
        &["pair"],
    )?;
    let replication_lag = GaugeVec::new(
        Opts::new(
            "nos_cluster_replication_lag",
            "Raft replication lag in log entries per peer",
        ),
        &["pair"],
    )?;
    for (pair, count) in &measures.delay {
        delay.with_label_values(&[pair]).set(*count as f64);
        replication_lag
            .with_label_values(&[pair])
            .set(*count as f64);
    }
    let elections = prometheus::IntCounter::with_opts(Opts::new(
        "nos_cluster_elections_total",
        "Raft elections observed",
    ))?;
    elections.inc_by(measures.elections);
    let cluster_term = prometheus::IntGauge::with_opts(Opts::new(
        "nos_cluster_term",
        "Current Raft term observed by the local node",
    ))?;
    cluster_term.set(i64::try_from(measures.term).unwrap_or(i64::MAX));
    let cluster_peers_up = prometheus::IntGauge::with_opts(Opts::new(
        "nos_cluster_peers_up",
        "Number of reachable Raft peer nodes",
    ))?;
    cluster_peers_up.set(i64::try_from(measures.peers_up).unwrap_or(i64::MAX));
    let cluster_quorum = prometheus::IntGauge::with_opts(Opts::new(
        "nos_cluster_quorum",
        "1 when the Raft cluster currently has quorum and an active leader, 0 otherwise",
    ))?;
    cluster_quorum.set(i64::from(measures.quorum));
    let elements = prometheus::IntGaugeVec::new(
        Opts::new("nos_commit_queue_items", "Queue items per state"),
        &["state"],
    )?;
    for state in [
        "waiting",
        "in_progress",
        "done",
        "failure",
        "locked",
        "other",
    ] {
        elements
            .with_label_values(&[state])
            .set(measures.elements.get(state).copied().unwrap_or_default());
    }
    let memory_fleet = prometheus::IntGauge::with_opts(Opts::new(
        "nos_fleet_memory_bytes",
        "Memory reserved for the fleet, in bytes",
    ))?;
    memory_fleet.set(i64::try_from(measures.fleet_memory).unwrap_or(i64::MAX));
    let connections = prometheus::IntGauge::with_opts(Opts::new(
        "nos_fleet_connections",
        "Fleet connections currently open",
    ))?;
    connections.set(measures.fleet_connections);
    let startup = Gauge::with_opts(Opts::new(
        "nos_startup_seconds",
        "Server startup duration in seconds",
    ))?;
    startup.set(measures.startup_seconds);
    let rss = prometheus::IntGauge::with_opts(Opts::new(
        "nos_memory_resident_bytes",
        "Resident memory of the process, in bytes",
    ))?;
    rss.set(i64::try_from(resident_memory_bytes().unwrap_or_default()).unwrap_or(i64::MAX));
    registry.register(Box::new(role))?;
    registry.register(Box::new(delay))?;
    registry.register(Box::new(replication_lag))?;
    registry.register(Box::new(elections))?;
    registry.register(Box::new(cluster_term))?;
    registry.register(Box::new(cluster_peers_up))?;
    registry.register(Box::new(cluster_quorum))?;
    registry.register(Box::new(elements))?;
    registry.register(Box::new(memory_fleet))?;
    registry.register(Box::new(connections))?;
    registry.register(Box::new(startup))?;
    registry.register(Box::new(rss))?;
    let adapter_restarts = IntCounterVec::new(
        Opts::new(
            "nos_adapter_restarts_total",
            "Restarts of each adapter process",
        ),
        &["adapter"],
    )?;
    let adapter_lost_streams = IntCounterVec::new(
        Opts::new(
            "nos_adapter_lost_streams_total",
            "Adapter notification streams lost then replaced",
        ),
        &["adapter"],
    )?;
    let adapter_dropped = IntCounterVec::new(
        Opts::new(
            "nos_adapter_dropped_notifications_total",
            "Adapter notifications dropped before delivery",
        ),
        &["adapter"],
    )?;
    for measure in adapter_measures() {
        let label = profile_label(&measure.adapter);
        adapter_restarts
            .with_label_values(&[&label])
            .inc_by(measure.restarts);
        adapter_lost_streams
            .with_label_values(&[&label])
            .inc_by(measure.lost_streams);
        adapter_dropped
            .with_label_values(&[&label])
            .inc_by(measure.dropped_notifications);
    }
    registry.register(Box::new(adapter_restarts))?;
    registry.register(Box::new(adapter_lost_streams))?;
    registry.register(Box::new(adapter_dropped))?;

    let aaa = measures_aaa()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let aaa_requests = IntCounterVec::new(
        Opts::new(
            "nos_aaa_requests_total",
            "AAA verification attempts per provider and outcome",
        ),
        &["provider", "outcome"],
    )?;
    let aaa_durations = HistogramVec::new(
        HistogramOpts::new(
            "nos_aaa_duration_seconds",
            "Duration of AAA verification attempts per provider",
        ),
        &["provider"],
    )?;
    for provider in ["oidc", "tacacs", "radius", "local"] {
        for outcome in [
            "success",
            "denied",
            "unreachable",
            "cache_hit",
            "break_glass",
        ] {
            aaa_requests.with_label_values(&[provider, outcome]).inc_by(
                aaa.requests
                    .get(&(provider.to_owned(), outcome.to_owned()))
                    .copied()
                    .unwrap_or(0),
            );
        }
        aaa_durations.with_label_values(&[provider]);
        if let Some(samples) = aaa.durations.get(provider) {
            for sample in samples {
                aaa_durations
                    .with_label_values(&[provider])
                    .observe(*sample);
            }
        }
    }
    let aaa_jwks_cached = prometheus::IntGauge::with_opts(Opts::new(
        "nos_aaa_jwks_keys_cached",
        "Number of OIDC JWKS public verification keys currently cached",
    ))?;
    aaa_jwks_cached.set(aaa.jwks_keys_cached);
    let aaa_jwks_refresh = IntCounterVec::new(
        Opts::new(
            "nos_aaa_jwks_refresh_total",
            "OIDC JWKS refresh events per outcome",
        ),
        &["outcome"],
    )?;
    for outcome in ["success", "failure", "cooldown"] {
        aaa_jwks_refresh
            .with_label_values(&[outcome])
            .inc_by(aaa.jwks_refreshes.get(outcome).copied().unwrap_or(0));
    }
    drop(aaa);
    registry.register(Box::new(aaa_requests))?;
    registry.register(Box::new(aaa_durations))?;
    registry.register(Box::new(aaa_jwks_cached))?;
    registry.register(Box::new(aaa_jwks_refresh))?;

    let mcp = measures_mcp()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mcp_requests = IntCounterVec::new(
        Opts::new(
            "nos_mcp_requests_total",
            "MCP requests per JSON-RPC method, tool and outcome",
        ),
        &["method", "tool", "outcome"],
    )?;
    for ((method, tool, outcome), count) in &mcp.requests {
        mcp_requests
            .with_label_values(&[method.as_str(), tool.as_str(), outcome.as_str()])
            .inc_by(*count);
    }
    let mcp_durations = HistogramVec::new(
        HistogramOpts::new(
            "nos_mcp_request_duration_seconds",
            "Duration of MCP requests per JSON-RPC method",
        ),
        &["method"],
    )?;
    for (method, samples) in &mcp.durations {
        for sample in samples {
            mcp_durations
                .with_label_values(&[method.as_str()])
                .observe(*sample);
        }
    }
    let mcp_mode = prometheus::IntGauge::with_opts(Opts::new(
        "nos_mcp_mode",
        "Effective MCP mode: 0 disabled, 1 read, 2 propose",
    ))?;
    mcp_mode.set(mcp.mode);
    let mcp_throttled = IntCounterVec::new(
        Opts::new(
            "nos_mcp_throttled_total",
            "MCP requests refused by the rate or concurrency limit",
        ),
        &["reason"],
    )?;
    for reason in ["rate", "concurrency"] {
        mcp_throttled
            .with_label_values(&[reason])
            .inc_by(mcp.throttled.get(reason).copied().unwrap_or(0));
    }
    drop(mcp);
    registry.register(Box::new(mcp_requests))?;
    registry.register(Box::new(mcp_durations))?;
    registry.register(Box::new(mcp_mode))?;
    registry.register(Box::new(mcp_throttled))?;
    Ok(registry)
}

/// Callback returning the active service instance count per servicepoint for Prometheus scrapes.
pub type ServiceInstancesSource =
    std::sync::Arc<dyn Fn() -> std::collections::BTreeMap<String, u64> + Send + Sync>;

/// Starts a Prometheus HTTP endpoint on the address already validated as local.
pub async fn serve_metrics(address: SocketAddr) -> Result<tokio::task::JoinHandle<()>> {
    serve_metrics_with(address, None, None).await
}

/// Starts a Prometheus HTTP or HTTPS endpoint with an optional TLS acceptor and dynamic
/// `nos_services_active_instances` provider.
pub async fn serve_metrics_with(
    address: SocketAddr,
    tls_acceptor: Option<tokio_rustls::TlsAcceptor>,
    active_instances: Option<ServiceInstancesSource>,
) -> Result<tokio::task::JoinHandle<()>> {
    let listener = tokio::net::TcpListener::bind(address)
        .await
        .with_context(|| format!("listening for metrics on {address}"))?;
    Ok(serve_metrics_on_listener(
        listener,
        tls_acceptor,
        active_instances,
    ))
}

/// Runs the Prometheus exporter loop on an already-bound TCP listener.
pub fn serve_metrics_on_listener(
    listener: tokio::net::TcpListener,
    tls_acceptor: Option<tokio_rustls::TlsAcceptor>,
    active_instances: Option<ServiceInstancesSource>,
) -> tokio::task::JoinHandle<()> {
    let connections = std::sync::Arc::new(tokio::sync::Semaphore::new(32));
    let (stopping, mut rx_arret) = tokio::sync::watch::channel(false);
    if let Some(previous) = METRICS_STOP.get() {
        previous.send_replace(false);
        let mut global_rx = previous.subscribe();
        tokio::spawn(async move {
            if global_rx.wait_for(|stopped| *stopped).await.is_ok() {
                let _ = stopping.send(true);
            }
        });
    } else {
        let _ = METRICS_STOP.set(stopping);
    }
    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                _ = rx_arret.changed() => break,
                accepted = listener.accept() => accepted,
            };
            let accepted = match accepted {
                Ok(accepted) => accepted,
                Err(error) => {
                    tracing::warn!(%error, "accept error on the metrics exporter");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    continue;
                }
            };
            let Ok(permit) = connections.clone().try_acquire_owned() else {
                continue;
            };
            let (flow, _) = accepted;
            let instances_map: std::collections::BTreeMap<String, f64> = active_instances
                .as_ref()
                .map(|provider| {
                    provider()
                        .into_iter()
                        .map(|(point, count)| (point, count as f64))
                        .collect()
                })
                .unwrap_or_default();
            let registry = metrics_registry(&instances_map);
            let acceptor = tls_acceptor.clone();
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let _permit = permit;
                let body = registry
                    .ok()
                    .and_then(|r| {
                        let mut b = Vec::new();
                        TextEncoder::new()
                            .encode(&r.gather(), &mut b)
                            .ok()
                            .map(|_| b)
                    })
                    .unwrap_or_default();
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                if let Some(acceptor) = acceptor {
                    let Ok(Ok(mut tls_stream)) = tokio::time::timeout(
                        std::time::Duration::from_secs(5),
                        acceptor.accept(flow),
                    )
                    .await
                    else {
                        return;
                    };
                    let mut request = [0_u8; 1024];
                    let _ = tokio::time::timeout(
                        std::time::Duration::from_secs(2),
                        tls_stream.read(&mut request),
                    )
                    .await;
                    let _ = tls_stream.write_all(header.as_bytes()).await;
                    let _ = tls_stream.write_all(&body).await;
                    let _ = tls_stream.shutdown().await;
                } else {
                    let mut flow = flow;
                    let mut request = [0_u8; 1024];
                    let _ = tokio::time::timeout(
                        std::time::Duration::from_secs(2),
                        flow.read(&mut request),
                    )
                    .await;
                    let _ = flow.write_all(header.as_bytes()).await;
                    let _ = flow.write_all(&body).await;
                }
            });
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // exigence: BRIEF-SIG-4
    #[test]
    fn metrics_j6_exist_and_sanitize_labels() {
        observe_python_relaunch("vm\nsecret");
        observe_python_callback("point-1", std::time::Duration::from_millis(5));
        observe_package_state("package-1", "active");
        let registry = metrics_registry(&std::collections::BTreeMap::new())
            .expect("Prometheus registry built");
        let mut content = Vec::new();
        TextEncoder::new()
            .encode(&registry.gather(), &mut content)
            .expect("metrics encoded");
        let text = String::from_utf8(content).expect("metrics UTF-8");
        assert!(text.contains("nos_python_vm_restarts_total"));
        assert!(text.contains("nos_python_callback_duration_seconds"));
        assert!(text.contains("nos_packages_state"));
        assert!(!text.contains("vm\nsecret"));
    }

    #[test]
    fn metrics_j8_names_and_labels() {
        observe_cluster_role("node-1", "leader");
        observe_cluster_delay("pair-2", 3);
        observe_queue_items("waiting", 2);
        observe_fleet(4096, 2);
        let registry = metrics_registry(&std::collections::BTreeMap::new()).expect("registry");
        let names = registry
            .gather()
            .into_iter()
            .map(|family| family.name().to_owned())
            .collect::<Vec<_>>();
        for name in [
            "nos_cluster_role",
            "nos_cluster_lag_entries",
            "nos_cluster_elections_total",
            "nos_commit_queue_items",
            "nos_fleet_memory_bytes",
            "nos_fleet_connections",
            "nos_startup_seconds",
            "nos_memory_resident_bytes",
        ] {
            assert!(names.iter().any(|nom_mesure| nom_mesure == name));
        }
    }

    #[test]
    fn resident_memory_read_in_proc() {
        let memory = resident_memory_bytes();
        assert!(memory.is_some_and(|bytes| bytes > 0));
    }
    use std::io::Write;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct SharedBuffer(Arc<Mutex<Vec<u8>>>);

    struct BufferWriter(Arc<Mutex<Vec<u8>>>);

    impl Write for BufferWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for SharedBuffer {
        type Writer = BufferWriter;

        fn make_writer(&'a self) -> Self::Writer {
            BufferWriter(Arc::clone(&self.0))
        }
    }

    // exigence: BRIEF-SIG-4
    #[test]
    fn invalid_level_indicates_value() {
        let error = validate_level("[").expect_err("invalid filter expected");
        assert!(error.to_string().contains("["));
        let error = install_with_level("[").expect_err("invalid installation refused");
        assert!(error.to_string().contains("NOS_LOG"));
    }

    #[test]
    fn samples_j2_keep_bounded_window() {
        let mut samples = std::collections::VecDeque::new();
        for value in 0..SAMPLE_WINDOW {
            add_sample(&mut samples, value as f64);
        }
        add_sample(&mut samples, SAMPLE_WINDOW as f64);
        assert_eq!(samples.len(), SAMPLE_WINDOW);
        assert_eq!(samples.front(), Some(&1.0));
        assert_eq!(samples.back(), Some(&(SAMPLE_WINDOW as f64)));
    }

    #[test]
    fn transaction_failure_increments_dedicated_counter() {
        let prior = measures_j2()
            .lock()
            .expect("measures accessible")
            .transactions_failure;
        observer_transaction_j2(false, std::time::Duration::from_millis(2));
        let after = measures_j2()
            .lock()
            .expect("measures accessible")
            .transactions_failure;
        assert_eq!(after, prior.saturating_add(1));
    }

    #[test]
    fn valid_levels_and_write_failure_are_covered() {
        for level in ["trace", "debug", "info", "warn", "error", "off"] {
            assert!(validate_level(level).is_ok());
        }
        assert_eq!(events_span(LevelFilter::DEBUG), FmtSpan::CLOSE);
        assert_eq!(events_span(LevelFilter::INFO), FmtSpan::NONE);
        let path =
            std::env::temp_dir().join(format!("nos-wp323-missing-{}/metrics", std::process::id()));
        assert!(write_metrics(&path).is_err());
    }

    // exigence: BRIEF-SIG-4
    #[test]
    fn spans_transaction_and_steps_visible_in_debug() {
        let filter = level_filter("debug").expect("valid debug level");
        let buffer = SharedBuffer::default();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(filter)
            .with_ansi(false)
            .with_writer(buffer.clone())
            .with_span_events(events_span(filter))
            .finish();

        tracing::subscriber::with_default(subscriber, || {
            let span_tx = tracing::info_span!(
                "transaction",
                transaction_id = "0000000000000001",
                device = "r1"
            );
            let _tx_guard = span_tx.enter();
            let span_step = tracing::info_span!("controle_plan");
            let _step_guard = span_step.enter();
        });

        let text = String::from_utf8(buffer.0.lock().unwrap().clone()).expect("UTF-8 output");
        assert!(text.contains("transaction"));
        assert!(text.contains("transaction_id"));
        assert!(text.contains("0000000000000001"));
        assert!(text.contains("controle_plan"));
    }

    // exigence: BRIEF-SIG-4
    #[test]
    fn exposure_prometheus_declares_j2_measures_without_device() {
        let registry =
            metrics_registry(&std::collections::BTreeMap::new()).expect("registry created");
        let mut bytes = Vec::new();
        TextEncoder::new()
            .encode(&registry.gather(), &mut bytes)
            .expect("encoding succeeded");
        let text = String::from_utf8(bytes).expect("UTF-8 output");
        assert!(text.contains("nos_transactions_total"));
        assert!(text.contains("nos_transaction_duration_seconds"));
        assert!(text.contains("nos_lock_wait_seconds"));
        assert!(text.contains("nos_step_duration_seconds"));
        assert!(!text.contains("nos_services_active_instances"));
        assert!(!text.contains("nos_services_template_evaluation_seconds"));
        assert!(!text.contains("nos_services_devices_touched_total"));
        assert!(text.contains("nos_requests_total"));
        assert!(text.contains("nos_errors_total"));
        assert!(text.contains("nos_sessions_open"));
        assert!(!text.contains("point=\"\""));
        assert!(!text.contains("equipement="));
    }

    #[test]
    fn transactions_and_steps_recorded_produce_samples() {
        *measures_j2().lock().expect("J2 measures accessible") = MeasuresDay2::default();
        observer_transaction_j2(true, std::time::Duration::from_millis(7));
        observe_step_j2(std::time::Duration::from_millis(3));
        observe_lock_wait(std::time::Duration::from_millis(1));
        let registry =
            metrics_registry(&std::collections::BTreeMap::new()).expect("registry created");
        let mut bytes = Vec::new();
        TextEncoder::new()
            .encode(&registry.gather(), &mut bytes)
            .expect("encoding succeeded");
        let text = String::from_utf8(bytes).expect("UTF-8 output");
        for name in [
            "nos_transactions_total{outcome=\"success\"}",
            "nos_transaction_duration_seconds_count",
            "nos_step_duration_seconds_count",
            "nos_lock_wait_seconds_count",
        ] {
            let value = text
                .lines()
                .find_map(|line| {
                    line.strip_prefix(name)
                        .and_then(|sequence| sequence.trim().parse::<u64>().ok())
                })
                .expect("the declared metric must be present");
            assert_eq!(value, 1, "{name} must expose exactly one sample");
        }
    }

    #[test]
    fn gauge_service_is_computed_with_real_point() {
        let path = std::env::temp_dir().join(format!("nos-metrics-point-{}", std::process::id()));
        let services = std::collections::BTreeMap::from([(String::from("pointB"), 2.0)]);
        write_service_metrics(&path, &services).expect("metrics written");
        let text = std::fs::read_to_string(&path).expect("metrics readable");
        assert!(text.contains("nos_services_active_instances{point=\"pointB\"} 2"));
        assert!(!text.contains("point=\"\""));
        let _ = std::fs::remove_file(path);
    }

    fn metrics_server_test_lock() -> &'static tokio::sync::Mutex<()> {
        static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
        LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
    }

    #[tokio::test]
    async fn file_and_endpoint_not_invent_service_measures() {
        let _guard = metrics_server_test_lock().lock().await;
        let path = std::env::temp_dir().join(format!("nos-metrics-wp323-{}", std::process::id()));
        write_metrics(&path).expect("metrics file written");
        let text = std::fs::read_to_string(&path).expect("file readable");
        assert!(!text.contains("nos_services_active_instances"));
        let _ = std::fs::remove_file(&path);

        let socket = std::net::TcpListener::bind("127.0.0.1:0").expect("local port available");
        let address = socket.local_addr().expect("address read");
        drop(socket);
        let server = serve_metrics(address).await.expect("endpoint started");
        let outcome = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut flow = tokio::net::TcpStream::connect(address).await?;
            flow.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await?;
            let mut response = Vec::new();
            flow.read_to_end(&mut response).await?;
            std::io::Result::Ok(response)
        })
        .await
        .expect("bounded network request")
        .expect("response received");
        server.abort();
        let text = String::from_utf8(outcome).expect("UTF-8 response");
        assert!(text.contains("200 OK"));
        assert!(!text.contains("nos_services_devices_touched_total"));
    }

    #[tokio::test]
    async fn endpoint_rejects_already_occupied_address() {
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("local port reserved");
        let address = socket.local_addr().expect("address read");
        let error = serve_metrics(address)
            .await
            .expect_err("an occupied port cannot host the metrics");
        assert!(error.to_string().contains("listening for metrics"));
    }

    // exigence: BRIEF-SIG-4
    #[test]
    fn span_service_takes_only_operation_transaction_and_point() {
        let span = span_service("create", "vpn");
        assert_eq!(
            span.metadata().map(|metadata| metadata.name()),
            Some("service")
        );
    }

    #[test]
    fn span_service_accepts_planned_identifier() {
        let buffer = SharedBuffer::default();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(buffer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            let span = span_service("modify", "pointB");
            span.record("transaction_id", "plan-reel-42");
            let _guard = span.enter();
            tracing::info!("applying the plan");
        });
        let text = String::from_utf8(buffer.0.lock().unwrap().clone()).expect("UTF-8 output");
        assert!(text.contains("plan-reel-42"));
        assert!(text.contains("pointB"));
    }

    #[test]
    fn tracked_j4_bound_labels_and_expose_durations() {
        *measures_j4().lock().expect("J4 measures accessible") = MeasuresDay4::default();
        observe_request_j4(
            "unknown-gate",
            false,
            Some("in-use"),
            std::time::Duration::from_millis(9),
        );
        observer_session_j4("netconf", 1);
        observer_session_j4("netconf", -1);
        let registry =
            metrics_registry(&std::collections::BTreeMap::new()).expect("registry created");
        let mut output = Vec::new();
        TextEncoder::new()
            .encode(&registry.gather(), &mut output)
            .expect("metrics encoded");
        let text = String::from_utf8(output).expect("UTF-8 output");
        assert!(text.contains("nos_requests_total{gate=\"other\",outcome=\"error\"} 1"));
        assert!(text.contains("nos_errors_total{error_tag=\"in-use\",gate=\"other\"} 1"));
        assert!(text.contains("nos_request_duration_seconds_count{gate=\"other\"} 1"));
        assert!(text.contains("nos_sessions_open{gate=\"netconf\"} 0"));
        let span = span_request_j4("restconf", "alice", "127.0.0.1:1000", Some("00-abc"));
        assert_eq!(
            span.metadata().map(|meta| meta.name()),
            Some("requete_nord")
        );
    }

    #[test]
    fn measures_j5_expose_transactions_per_transport_and_profile() {
        let profile = format!("profile-j5-{}", std::process::id());
        observer_transaction_j5(
            &profile,
            "gnmi",
            false,
            true,
            std::time::Duration::from_millis(7),
        );
        let registry =
            metrics_registry(&std::collections::BTreeMap::new()).expect("metrics registry created");
        let mut output = Vec::new();
        TextEncoder::new()
            .encode(&registry.gather(), &mut output)
            .expect("metrics encoded");
        let text = String::from_utf8(output).expect("UTF-8 output");

        assert!(text.contains(&format!(
            "nos_device_transactions_total{{outcome=\"error\",profile=\"{profile}\",transport=\"gnmi\"}} 1"
        )));
        assert!(text.contains(&format!(
            "nos_device_network_errors_total{{profile=\"{profile}\",transport=\"gnmi\"}} 1"
        )));
        assert!(text.contains(&format!(
            "nos_device_response_duration_seconds_count{{profile=\"{profile}\",transport=\"gnmi\"}} 1"
        )));
    }

    #[test]
    fn labels_j5_bound_transport_and_profiles() {
        assert_eq!(transport_label("gnmi"), "gnmi");
        assert_eq!(transport_label("other-secret"), "other");
        assert_eq!(profile_label("juniper-junos"), "juniper-junos");
        assert_eq!(profile_label("profile with spaces"), "other");
        assert_eq!(profile_label(&"x".repeat(129)), "other");
    }

    #[test]
    fn metrics_j7_expose_denials_and_gauges_without_identity() {
        observe_nacm_denial("netconf");
        observe_active_alarms("critical", 3);
        observe_delays_j7(0.25, 4);
        observe_active_subscriptions("restconf-sse", 2);
        observe_drift_j7();
        observe_waves_in_progress(1);
        let registry =
            metrics_registry(&std::collections::BTreeMap::new()).expect("J7 registry created");
        let mut output = Vec::new();
        TextEncoder::new()
            .encode(&registry.gather(), &mut output)
            .expect("metrics encoded");
        let text = String::from_utf8(output).expect("metrics UTF-8");
        assert!(text.contains("nos_nacm_denials_total{gate=\"netconf\"} 1"));
        assert!(text.contains("nos_alarms_active{severity=\"critical\"} 3"));
        assert!(text.contains("nos_audit_lag_seconds 0.25"));
        assert!(text.contains("nos_git_lag_commits 4"));
        assert!(text.contains("nos_subscriptions_active{protocol=\"restconf-sse\"} 2"));
        assert!(text.contains("nos_drifts_detected_total 1"));
        assert!(text.contains("nos_waves_in_progress 1"));
    }

    #[tokio::test]
    async fn serve_metrics_with_live_instances_source_and_http_status_codes() {
        use std::sync::atomic::{AtomicU64, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let _guard = metrics_server_test_lock().lock().await;

        let active = std::sync::Arc::new(AtomicU64::new(0));
        let active_for_source = std::sync::Arc::clone(&active);
        let source: ServiceInstancesSource = std::sync::Arc::new(move || {
            let count = active_for_source.load(Ordering::SeqCst);
            let mut map = std::collections::BTreeMap::new();
            if count > 0 {
                map.insert("l3vpn".to_owned(), count);
            }
            map
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("ephemeral port bound");
        let addr = listener.local_addr().expect("local addr");
        let task = serve_metrics_on_listener(listener, None, Some(source));

        let send_raw = |request: &'static [u8]| async move {
            let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
            stream.write_all(request).await.expect("write");
            let mut buf = Vec::new();
            stream.read_to_end(&mut buf).await.expect("read");
            String::from_utf8(buf).expect("utf8")
        };

        let initial = send_raw(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(initial.contains("200 OK"), "{initial}");
        assert!(!initial.contains("nos_services_active_instances"));

        active.store(3, Ordering::SeqCst);
        let updated = send_raw(b"GET /metrics?full=1 HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(updated.contains("200 OK"));
        assert!(
            updated.contains("nos_services_active_instances{point=\"l3vpn\"} 3"),
            "{updated}"
        );

        active.store(7, Ordering::SeqCst);
        let updated_again = send_raw(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(
            updated_again.contains("nos_services_active_instances{point=\"l3vpn\"} 7"),
            "{updated_again}"
        );

        stop_metrics();
        let _ = task.await;
    }

    #[tokio::test]
    async fn serve_metrics_with_tls_serves_encrypted_prometheus_scrape() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let _guard = metrics_server_test_lock().lock().await;

        let certified =
            rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("self-signed");
        let cert_pem = certified.cert.pem();
        let key_pem = certified.signing_key.serialize_pem();
        let dir = std::env::temp_dir().join(format!("nos-metrics-tls-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir created");
        let cert_path = dir.join("metrics.pem");
        let key_path = dir.join("metrics.key");
        std::fs::write(&cert_path, &cert_pem).expect("cert written");
        std::fs::write(&key_path, &key_pem).expect("key written");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))
                .expect("chmod 0600");
        }

        let tls_cfg = nos_north::tls::ConfigTls::new_value(cert_path, key_path);
        let mut server_cfg =
            (*nos_north::tls::config_server(&tls_cfg).expect("server tls")).clone();
        server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server_cfg));

        let source: ServiceInstancesSource = std::sync::Arc::new(|| {
            std::collections::BTreeMap::from([("tls-svc".to_owned(), 5_u64)])
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("ephemeral port");
        let addr = listener.local_addr().expect("local addr");
        let task = serve_metrics_on_listener(listener, Some(acceptor), Some(source));

        let mut root_store = tokio_rustls::rustls::RootCertStore::empty();
        root_store
            .add(certified.cert.der().clone())
            .expect("root cert added");
        let client_cfg = tokio_rustls::rustls::ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(client_cfg));
        let tcp = tokio::net::TcpStream::connect(addr)
            .await
            .expect("tcp connect");
        let server_name = tokio_rustls::rustls::pki_types::ServerName::try_from("localhost")
            .expect("server name");
        let mut tls_stream = connector
            .connect(server_name, tcp)
            .await
            .expect("tls handshake");
        tls_stream
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .expect("tls write");
        let mut resp = Vec::new();
        tls_stream.read_to_end(&mut resp).await.expect("tls read");
        let body = String::from_utf8(resp).expect("utf8");
        assert!(body.contains("200 OK"), "{body}");
        assert!(
            body.contains("nos_services_active_instances{point=\"tls-svc\"} 5"),
            "{body}"
        );

        task.abort();
        let _ = task.await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn observe_cluster_status_exports_live_raft_gauges() {
        use nos_store::engine::CommitNumber;
        use nos_store::replication::{ClusterStatus, LogState, NodeStatus, PairConfigure, Role};

        let status = ClusterStatus {
            node_id: 1,
            role: Role::Leader,
            leader: Some(PairConfigure {
                id: 1,
                address: "127.0.0.1:4571".to_owned(),
                name: "ha".to_owned(),
            }),
            term: 9,
            members: vec![
                NodeStatus {
                    id: 1,
                    address: "127.0.0.1:4571".to_owned(),
                    role: Role::Leader,
                    log_state: LogState::ToSynced,
                    delay: 0,
                    reachable: true,
                },
                NodeStatus {
                    id: 2,
                    address: "127.0.0.1:4572".to_owned(),
                    role: Role::Follower,
                    log_state: LogState::ToSynced,
                    delay: 3,
                    reachable: true,
                },
                NodeStatus {
                    id: 3,
                    address: "127.0.0.1:4573".to_owned(),
                    role: Role::Follower,
                    log_state: LogState::Unreachable,
                    delay: 11,
                    reachable: false,
                },
            ],
            connected: vec![1, 2],
            last_applied: CommitNumber(14),
            active_protocol: 2,
            read_only: false,
        };
        observe_cluster_status(&status);
        let reg = metrics_registry(&std::collections::BTreeMap::new()).expect("registry");
        let mut buf = Vec::new();
        TextEncoder::new()
            .encode(&reg.gather(), &mut buf)
            .expect("encode");
        let text = String::from_utf8(buf).expect("utf8");
        assert!(
            text.contains("nos_cluster_role{node=\"1\",role=\"leader\"} 1"),
            "{text}"
        );
        assert!(text.contains("nos_cluster_term 9"), "{text}");
        assert!(text.contains("nos_cluster_peers_up 1"), "{text}");
        assert!(text.contains("nos_cluster_quorum 1"), "{text}");
        assert!(
            text.contains("nos_cluster_lag_entries{pair=\"2\"} 3"),
            "{text}"
        );
        assert!(
            text.contains("nos_cluster_replication_lag{pair=\"2\"} 3"),
            "{text}"
        );
    }

    #[test]
    fn server_mcp_observer_records_methods_outcomes_mode_and_throttling() {
        use nos_north::mcp::{McpMode, McpObserver};

        let obs = ServerMcpObserver;
        for method in [
            "server/discover",
            "initialize",
            "ping",
            "tools/list",
            "tools/call",
            "http",
            "custom/unknown",
        ] {
            obs.observe_request(
                method,
                Some("list_devices"),
                "rate-limited!BAD",
                std::time::Duration::from_millis(5),
            );
        }
        obs.observe_mode(McpMode::Propose);
        obs.observe_throttled("rate");
        obs.observe_throttled("other");

        let guard = measures_mcp()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for expected_method in [
            "server/discover",
            "initialize",
            "ping",
            "tools/list",
            "tools/call",
            "http",
            "other",
        ] {
            assert!(
                guard
                    .requests
                    .keys()
                    .any(|(m, _, o)| m == expected_method && o == "rate-limited"),
                "missing sanitized request entry for method {expected_method}"
            );
        }
        assert_eq!(guard.mode, i64::from(McpMode::Propose.level()));
        assert!(*guard.throttled.get("rate").unwrap_or(&0) >= 1);
        assert!(*guard.throttled.get("concurrency").unwrap_or(&0) >= 1);
    }
}
