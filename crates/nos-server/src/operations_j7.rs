//! Wiring of the J7 sections of the server configuration (`audit`, `alarms`, `git`, `rules`,
//! `waves`) to the modules that implement them.
//!
//! [`SettingsJ7::from_configuration`] reads and validates the sections once, at startup. A wrong
//! key or value is refused with a message that names the section and the key, never the value.
//! `Server::open_with_j7` applies the audit, alarm and rule settings; [`start_git_export`] starts
//! the asynchronous export to Git.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use nos_store::audit::{ActorIdentity, ConfigAudit, EntryListener};
use nos_store::engine::CommitNumber;
use nos_store::errors::GitError;
use nos_store::git_export::{
    ConfigExportGit, ExportGit, GitFileExport, SnapshotConfig, SnapshotSource,
};
use nos_txn::rules::{RuleDefinition, RuleRegistry, RuleSet, SeverityLevel};
use serde::Deserialize;

use crate::assembly::Server;
use crate::config::ConfigurationJ7;

/// Maximum size of a rule file.
const RULES_FILE_MAX_BYTES: u64 = 1024 * 1024;
/// Maximum length of a text of a rule file.
const RULE_TEXT_MAX_BYTES: usize = 4096;
/// Bounds of `git.flush_interval_ms`.
const GIT_INTERVAL_MS: std::ops::RangeInclusive<u64> = 10..=60_000;
/// Bounds of `direct_drifts.poll_interval_s`.
const DRIFTS_INTERVAL_S: std::ops::RangeInclusive<u64> = 1..=86_400;
/// Bounds of `direct_drifts.poll_interval_ms`.
const DRIFTS_INTERVAL_MS: std::ops::RangeInclusive<u64> = 100..=86_400_000;

/// Settings of periodic live drift detection (`direct_drifts` section).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectDriftsSettings {
    /// Interval between two full drift sweeps.
    pub poll_interval: Duration,
    /// Optional device name allowlist (empty = monitor all inventory devices).
    pub devices: Vec<String>,
}

/// Settings of the Git export (`git` section).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitSettings {
    /// Local repository directory (created when missing).
    pub repository: PathBuf,
    /// Export branch.
    pub branch: String,
    /// Interval between two looks at the store for new commits.
    pub flush_interval: Duration,
}

/// Validated settings of the `waves:` section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WavesSettings {
    /// Default splitting strategy (`canary`, `fixed:<n>`, or `percent:<1..100>`).
    pub strategy: nos_txn::waves::WavesStrategy,
    /// Whether to undo previously confirmed waves on failure (`true`: `WholeDeployment`, `false`: `WaveCurrent`).
    pub automatic_rollback: bool,
}

impl Default for WavesSettings {
    fn default() -> Self {
        Self {
            strategy: nos_txn::waves::WavesStrategy::Canary,
            automatic_rollback: true,
        }
    }
}

/// Validated J7 settings.
#[derive(Debug, Clone)]
pub struct SettingsJ7 {
    /// Audit log settings (`audit` section).
    pub audit: ConfigAudit,
    /// Alarm table settings (`alarms` section).
    pub alarms: nos_devices::alarms::AlarmSettings,
    /// Git export; `None` when the section is absent.
    pub git: Option<GitSettings>,
    /// Security rules in force; `None` when the section is absent or `active: false`.
    pub rules: Option<RuleSet>,
    /// Periodic live drift detection; `None` when the section is absent or `active: false`.
    pub direct_drifts: Option<DirectDriftsSettings>,
    /// Wave deployment defaults (`waves` section); `None` when the section is absent.
    pub waves: Option<WavesSettings>,
    /// Sections or keys that are accepted but have no function behind them. The caller logs them.
    pub warnings: Vec<String>,
}

impl Default for SettingsJ7 {
    fn default() -> Self {
        Self {
            audit: ConfigAudit::default(),
            alarms: nos_devices::alarms::AlarmSettings::by_default(),
            git: None,
            rules: None,
            direct_drifts: None,
            waves: None,
            warnings: Vec::new(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditYaml {
    record_values: Option<bool>,
    page_max: Option<usize>,
    quota_bytes: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AlarmsYaml {
    history_max: Option<usize>,
    deduplication_s: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GitYaml {
    repository: Option<PathBuf>,
    branch: Option<String>,
    flush_interval_ms: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RulesYaml {
    file: Option<PathBuf>,
    active: Option<bool>,
    #[serde(default, alias = "disable")]
    disabled: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DirectDriftsYaml {
    #[serde(alias = "enabled")]
    active: Option<bool>,
    #[serde(alias = "period_s")]
    poll_interval_s: Option<u64>,
    poll_interval_ms: Option<u64>,
    #[serde(default)]
    devices: Vec<String>,
    #[serde(rename = "preferred_source", alias = "source_preferee")]
    _preferred_source: Option<String>,
}

/// Keys of the `waves` section.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WavesYaml {
    strategy: Option<String>,
    automatic_rollback: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RulesFileYaml {
    version: u32,
    #[serde(default, alias = "disable")]
    disabled: Vec<String>,
    #[serde(default)]
    rules: Vec<RuleYaml>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleYaml {
    name: String,
    #[serde(default)]
    description: String,
    severity: String,
    condition: ConditionYaml,
    exemption_right: Option<String>,
    derogation_right: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum ConditionYaml {
    Touch {
        pattern: String,
        operations: Vec<String>,
    },
    ForbiddenValue {
        pattern: String,
        values: Vec<String>,
    },
    MassDeletion {
        threshold: u64,
    },
    FleetWithoutWaves {
        threshold: u64,
    },
}

/// Reads one section without ever echoing a value of the configuration in the error.
fn read_section<T: serde::de::DeserializeOwned>(
    section: &str,
    value: &yaml_serde::Value,
) -> Result<T> {
    yaml_serde::from_value::<T>(value.clone()).map_err(|error| {
        let text = error.to_string();
        if text.starts_with("unknown field") {
            // "unknown field `x`, expected one of ..." names keys only.
            let first_line = text.lines().next().unwrap_or("unknown field");
            anyhow!("invalid `{section}` section: {first_line}")
        } else {
            anyhow!(
                "invalid `{section}` section: a key has a value of the wrong type or out of range"
            )
        }
    })
}

impl SettingsJ7 {
    /// Reads and validates the J7 sections.
    ///
    /// # Errors
    ///
    /// An unknown key, a value out of range, an unreadable or invalid rule file.
    pub fn from_configuration(j7: &ConfigurationJ7) -> Result<SettingsJ7> {
        let mut settings = SettingsJ7::default();
        if let Some(value) = j7.audit.as_ref() {
            let section: AuditYaml = read_section("audit", value)?;
            if let Some(record) = section.record_values {
                settings.audit.record_values = record;
            }
            if let Some(page_max) = section.page_max {
                if !(1..=nos_store::audit::ABSOLUTE_PAGE_MAX).contains(&page_max) {
                    bail!(
                        "invalid `audit` section: page_max must be between 1 and {}",
                        nos_store::audit::ABSOLUTE_PAGE_MAX
                    );
                }
                settings.audit.page_max = page_max;
            }
            if let Some(quota) = section.quota_bytes {
                if quota == 0 {
                    bail!("invalid `audit` section: quota_bytes must be greater than zero");
                }
                settings.audit.quota_bytes = Some(quota);
            }
        }
        if let Some(value) = j7.alarms.as_ref() {
            let section: AlarmsYaml = read_section("alarms", value)?;
            if let Some(history) = section.history_max {
                settings.alarms.history_max = history;
            }
            settings.alarms.verify().map_err(|_| {
                anyhow!("invalid `alarms` section: history_max must be between 1 and 32")
            })?;
            if section.deduplication_s.is_some() {
                settings.warnings.push(
                    "alarms.deduplication_s is accepted but ignored: the alarm table deduplicates by alarm key without a time window"
                        .to_owned(),
                );
            }
        }
        if let Some(value) = j7.git.as_ref() {
            let section: GitYaml = read_section("git", value)?;
            let Some(repository) = section.repository else {
                bail!("invalid `git` section: repository is required");
            };
            if repository.as_os_str().is_empty() {
                bail!("invalid `git` section: repository must not be empty");
            }
            let branch = section.branch.unwrap_or_else(|| "nos-config".to_owned());
            if !branch_valid(&branch) {
                bail!(
                    "invalid `git` section: branch must be 1 to 128 characters among letters, digits, '.', '_', '-' and '/', without '..'"
                );
            }
            let interval_ms = section.flush_interval_ms.unwrap_or(1000);
            if !GIT_INTERVAL_MS.contains(&interval_ms) {
                bail!(
                    "invalid `git` section: flush_interval_ms must be between {} and {}",
                    GIT_INTERVAL_MS.start(),
                    GIT_INTERVAL_MS.end()
                );
            }
            settings.git = Some(GitSettings {
                repository,
                branch,
                flush_interval: Duration::from_millis(interval_ms),
            });
        }
        if let Some(value) = j7.rules.as_ref() {
            let section: RulesYaml = read_section("rules", value)?;
            if section.active.unwrap_or(true) {
                settings.rules = Some(rule_set(section.file.as_deref(), &section.disabled)?);
            }
        }
        if let Some(value) = j7.direct_drifts.as_ref() {
            let section: DirectDriftsYaml = read_section("direct_drifts", value)?;
            if section.active.unwrap_or(true) {
                let poll_interval = if let Some(ms) = section.poll_interval_ms {
                    if !DRIFTS_INTERVAL_MS.contains(&ms) {
                        bail!(
                            "invalid `direct_drifts` section: poll_interval_ms must be between {} and {}",
                            DRIFTS_INTERVAL_MS.start(),
                            DRIFTS_INTERVAL_MS.end()
                        );
                    }
                    Duration::from_millis(ms)
                } else {
                    let secs = section.poll_interval_s.unwrap_or(300);
                    if !DRIFTS_INTERVAL_S.contains(&secs) {
                        bail!(
                            "invalid `direct_drifts` section: poll_interval_s must be between {} and {}",
                            DRIFTS_INTERVAL_S.start(),
                            DRIFTS_INTERVAL_S.end()
                        );
                    }
                    Duration::from_secs(secs)
                };
                settings.direct_drifts = Some(DirectDriftsSettings {
                    poll_interval,
                    devices: section.devices,
                });
            }
        }
        if let Some(value) = j7.waves.as_ref() {
            let raw: WavesYaml = read_section("waves", value)?;
            let strategy = match raw.strategy.as_deref() {
                Some(text) => crate::waves_wiring::parse_strategy(text)
                    .map_err(|msg| anyhow!("waves.strategy: {msg}"))?,
                None => nos_txn::waves::WavesStrategy::Canary,
            };
            settings.waves = Some(WavesSettings {
                strategy,
                automatic_rollback: raw.automatic_rollback.unwrap_or(true),
            });
        }
        Ok(settings)
    }
}

fn branch_valid(branch: &str) -> bool {
    !branch.is_empty()
        && branch.len() <= 128
        && !branch.contains("..")
        && !branch.starts_with('/')
        && !branch.ends_with('/')
        && !branch.starts_with('-')
        && branch
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
}

/// The standard rules, minus any rule listed in `disabled` or overridden in `file`, followed by
/// the rules compiled from `file` when there is one.
fn rule_set(file: Option<&Path>, disabled_section: &[String]) -> Result<RuleSet> {
    let mut set = RuleSet::standard();
    set.rules
        .retain(|standard| !disabled_section.iter().any(|name| name == &standard.name));
    let Some(file) = file else {
        return Ok(set);
    };
    let metadata = std::fs::metadata(file)
        .map_err(|_| anyhow!("invalid `rules` section: the rule file cannot be read"))?;
    if !metadata.is_file() || metadata.len() > RULES_FILE_MAX_BYTES {
        bail!("invalid `rules` section: the rule file is not a regular file of at most 1 MiB");
    }
    let text = std::fs::read_to_string(file)
        .map_err(|_| anyhow!("invalid `rules` section: the rule file is not readable UTF-8"))?;
    let document: RulesFileYaml = yaml_serde::from_str(&text).map_err(|error| {
        let message = error.to_string();
        if message.starts_with("unknown field") || message.starts_with("missing field") {
            anyhow!(
                "invalid rule file: {}",
                message.lines().next().unwrap_or("invalid field")
            )
        } else {
            anyhow!("invalid rule file: not a valid version 1 rule document")
        }
    })?;
    if document.version != 1 {
        bail!("invalid rule file: version must be 1");
    }
    let mut definitions = Vec::with_capacity(document.rules.len());
    for rule in document.rules {
        definitions.push(definition(rule)?);
    }
    let from_file = RuleSet::compile(definitions)
        .map_err(|error| anyhow!("invalid rule file: {}", rule_error_text(&error)))?;
    set.rules.retain(|standard| {
        !document.disabled.iter().any(|name| name == &standard.name)
            && !from_file
                .rules
                .iter()
                .any(|custom| custom.name == standard.name)
    });
    set.rules.extend(from_file.rules);
    Ok(set)
}

fn rule_error_text(error: &nos_txn::errors::RuleError) -> String {
    use nos_txn::errors::RuleError;
    match error {
        RuleError::InvalidExpression { rule, reason } => format!("rule `{rule}`: {reason}"),
        RuleError::DuplicateRule { rule } => format!("rule `{rule}` is defined twice"),
        RuleError::TooManyRules { max, .. } => format!("more than {max} rules"),
        _ => "rule refused".to_owned(),
    }
}

fn definition(rule: RuleYaml) -> Result<RuleDefinition> {
    let severity = match rule.severity.as_str() {
        "warn" => SeverityLevel::Warn,
        "block" => SeverityLevel::Blocked,
        _ => bail!(
            "invalid rule file: rule `{}`: severity must be `warn` or `block`",
            rule.name
        ),
    };
    let too_long = |text: &str| text.len() > RULE_TEXT_MAX_BYTES;
    let (kind, pattern, operations, values, threshold) = match rule.condition {
        ConditionYaml::Touch {
            pattern,
            operations,
        } => ("touch", Some(pattern), operations, Vec::new(), None),
        ConditionYaml::ForbiddenValue { pattern, values } => {
            ("forbidden-value", Some(pattern), Vec::new(), values, None)
        }
        ConditionYaml::MassDeletion { threshold } => (
            "mass-deletion",
            None,
            Vec::new(),
            Vec::new(),
            Some(threshold),
        ),
        ConditionYaml::FleetWithoutWaves { threshold } => (
            "fleet-without-waves",
            None,
            Vec::new(),
            Vec::new(),
            Some(threshold),
        ),
    };
    let any_too_long = too_long(&rule.name)
        || too_long(&rule.description)
        || rule.exemption_right.as_deref().is_some_and(too_long)
        || rule.derogation_right.as_deref().is_some_and(too_long)
        || pattern.as_deref().is_some_and(too_long)
        || operations.iter().any(|text| too_long(text))
        || values.iter().any(|text| too_long(text));
    if any_too_long {
        bail!(
            "invalid rule file: rule `{}`: a text is longer than {RULE_TEXT_MAX_BYTES} bytes",
            rule.name
        );
    }
    Ok(RuleDefinition {
        name: rule.name,
        description: rule.description,
        severity,
        kind: kind.to_owned(),
        pattern,
        operations,
        values,
        threshold,
        permission_exemption: rule.exemption_right,
        permission_waiver: rule.derogation_right,
    })
}

/// Builds the registry the server installs on its transactions.
pub fn rule_registry(set: RuleSet) -> Arc<RuleRegistry> {
    Arc::new(RuleRegistry::new(set))
}

/// Reads the commits of the store for the Git export.
struct StoreSource {
    server: Arc<Server>,
}

impl SnapshotSource for StoreSource {
    fn last_commit(&self) -> Result<Option<CommitNumber>, GitError> {
        self.server.last_commit_number()
    }

    fn snapshot(
        &self,
        number: CommitNumber,
    ) -> Result<(SnapshotConfig, ActorIdentity, String), GitError> {
        self.server.git_snapshot(number)
    }
}

/// The running Git export. [`GitExportHandle::stop`] drains the queue and releases the server.
pub struct GitExportHandle {
    file: Arc<GitFileExport>,
    poller: tokio::task::JoinHandle<()>,
}

impl std::fmt::Debug for GitExportHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GitExportHandle")
            .field("delay", &self.file.delay())
            .finish_non_exhaustive()
    }
}

impl GitExportHandle {
    /// Number of commits not yet written to Git.
    pub fn delay(&self) -> u64 {
        self.file.delay()
    }

    /// Stops the look at the store, writes what is queued, then stops the export.
    ///
    /// # Errors
    ///
    /// The last export error.
    pub async fn stop(self) -> Result<()> {
        self.poller.abort();
        let _ = self.poller.await;
        match Arc::try_unwrap(self.file) {
            Ok(file) => file
                .stop()
                .await
                .map_err(|error| anyhow!("Git export stopped with an error: {error}")),
            Err(_) => Ok(()),
        }
    }
}

/// Starts the asynchronous Git export: it catches up with the commits already in the store, then
/// follows the new ones.
///
/// # Errors
///
/// The repository is unusable, or there is no `tokio` runtime.
pub fn start_git_export(server: Arc<Server>, settings: &GitSettings) -> Result<GitExportHandle> {
    let mut configuration = ConfigExportGit::new_value(settings.repository.clone());
    configuration.branch = settings.branch.clone();
    let export = Arc::new(
        ExportGit::new(configuration)
            .map_err(|error| anyhow!("cannot open the Git export repository: {error}"))?,
    );
    let source: Arc<dyn SnapshotSource> = Arc::new(StoreSource {
        server: Arc::clone(&server),
    });
    let file = Arc::new(
        GitFileExport::start(export, source)
            .map_err(|error| anyhow!("cannot start the Git export: {error}"))?,
    );
    let task_file = Arc::clone(&file);
    let interval = settings.flush_interval;
    let notify = server.git_export_notifier();
    let poller = tokio::spawn(async move {
        let mut last_seen: u64 = 0;
        let mut ticker = tokio::time::interval(interval);
        loop {
            tokio::select! {
                _ = ticker.tick() => {}
                _ = notify.notified() => {}
            }
            let Ok(Some(last)) = server.last_commit_number() else {
                continue;
            };
            if last.0 > last_seen {
                for n in (last_seen + 1)..=last.0 {
                    if task_file.submit(CommitNumber(n)).is_err() {
                        tracing::warn!(
                            "the Git export queue is stopped; commits are no longer exported"
                        );
                        return;
                    }
                    last_seen = n;
                }
            }
            crate::observability::observe_delays_j7(
                0.0,
                i64::try_from(task_file.delay()).unwrap_or(i64::MAX),
            );
        }
    });
    Ok(GitExportHandle { file, poller })
}

/// Handle of the running periodic live drift detector. Calling [`Self::stop`] cancels the task.
pub struct DirectDriftsHandle {
    poller: tokio::task::JoinHandle<()>,
}

impl DirectDriftsHandle {
    /// Stops the periodic live drift polling loop.
    pub async fn stop(self) {
        self.poller.abort();
        let _ = self.poller.await;
    }
}

/// Runs a single live drift detection sweep across inventory devices (optionally filtered by
/// `filter_devices`), raising `out-of-sync` alarms in [`Server::alarm_table`] for drifted devices
/// and clearing them once devices return in sync. Returns the number of drifted devices detected.
pub async fn poll_direct_drifts_once(server: &Server, filter_devices: &[String]) -> usize {
    use nos_connect::notifications::DateTime;
    use nos_devices::alarms::{AlarmKey, AlarmSeverity, AlarmSignal, AlarmType, ManagedObject};
    use nos_devices::drifts::SyncState;
    use nos_north::commands::Engine;

    let Ok(devices) = Engine::list_devices(server).await else {
        return 0;
    };
    let mut drifted = 0usize;
    for device in devices {
        if !filter_devices.is_empty()
            && !filter_devices
                .iter()
                .any(|allowed| allowed == device.id.as_str())
        {
            continue;
        }
        let key = AlarmKey {
            device: device.id.clone(),
            managed_object: ManagedObject::Text("running".to_owned()),
            alarm_type: AlarmType::OutOfSync,
            specific_problem: String::new(),
        };
        match Engine::verify_drifts(server, &device.id).await {
            Ok(report) if report.state == SyncState::Drift => {
                drifted += 1;
                let _ = server.alarm_table().raise(AlarmSignal {
                    key,
                    severity: AlarmSeverity::Warning,
                    text: "out-of-band configuration drift detected".to_owned(),
                    event_time: DateTime::now(),
                });
            }
            Ok(report) if report.state == SyncState::InPhase => {
                let _ = server
                    .alarm_table()
                    .erase(&key, DateTime::now(), "device is back in sync");
            }
            Ok(_) => {}
            Err(error) => {
                tracing::debug!(device = %device.id, %error, "direct drift poll skipped device");
            }
        }
    }
    drifted
}

/// Starts the background periodic live drift detection task.
pub fn start_direct_drifts(
    server: Arc<Server>,
    settings: &DirectDriftsSettings,
) -> DirectDriftsHandle {
    let interval = settings.poll_interval;
    let devices = settings.devices.clone();
    let poller = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Skip the immediate tick at boot so devices can finish initial sync.
        ticker.tick().await;
        loop {
            ticker.tick().await;
            let _ = poll_direct_drifts_once(server.as_ref(), &devices).await;
        }
    });
    DirectDriftsHandle { poller }
}

/// Actor recorded for an author name; `None` when the name is not usable.
pub fn actor_for_author(author: &str) -> Option<ActorIdentity> {
    ActorIdentity::new_value(author, EntryListener::Cli).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Configuration, ConfigurationJ7};
    use nos_devices::inventory::{CredentialsSource, Device};
    use nos_north::commands::Engine;

    #[test]
    fn rules_yaml_supports_disabled_list_and_overrides_standard_rules() {
        let standard_names: Vec<String> = RuleSet::standard()
            .rules
            .into_iter()
            .map(|r| r.name)
            .collect();
        assert!(
            standard_names.len() >= 2,
            "expected built-in standard rules: {standard_names:?}"
        );
        let first_std = &standard_names[0];
        let second_std = &standard_names[1];

        // 1. Inline `disabled:` (and `disable:` alias) without a rule file.
        let inline_j7 = ConfigurationJ7 {
            rules: Some(
                yaml_serde::from_str(&format!("disable: [{first_std}]\n"))
                    .expect("valid inline rules yaml"),
            ),
            ..ConfigurationJ7::default()
        };
        let settings = SettingsJ7::from_configuration(&inline_j7).expect("inline rules parsed");
        let compiled = settings.rules.expect("rule set active");
        assert!(!compiled.rules.iter().any(|r| &r.name == first_std));
        assert!(compiled.rules.iter().any(|r| &r.name == second_std));

        // 2. External rule file with its own `disabled:` AND an override of a standard rule name.
        let dir = std::env::temp_dir().join(format!("nos-j7-rules-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let rules_file = dir.join("rules.yaml");
        std::fs::write(
            &rules_file,
            format!(
                "version: 1\ndisabled: [{first_std}]\nrules:\n  - name: {second_std}\n    description: overridden threshold\n    severity: warn\n    condition:\n      type: mass_deletion\n      threshold: 85\n  - name: custom-fleet-cap\n    description: cap direct fleet size\n    severity: block\n    condition:\n      type: fleet_without_waves\n      threshold: 12\n"
            ),
        )
        .expect("rules file written");

        let file_j7 = ConfigurationJ7 {
            rules: Some(
                yaml_serde::from_str(&format!("file: {}\n", rules_file.display()))
                    .expect("valid file rules yaml"),
            ),
            waves: Some(
                yaml_serde::from_str("strategy: canary\nautomatic_rollback: true\n")
                    .expect("waves yaml"),
            ),
            ..ConfigurationJ7::default()
        };
        let file_settings = SettingsJ7::from_configuration(&file_j7).expect("file rules parsed");
        assert!(file_settings.warnings.is_empty());
        assert_eq!(
            file_settings.waves,
            Some(WavesSettings {
                strategy: nos_txn::waves::WavesStrategy::Canary,
                automatic_rollback: true,
            })
        );
        let merged = file_settings.rules.expect("merged rule set");
        assert!(!merged.rules.iter().any(|r| &r.name == first_std));
        let overridden = merged
            .rules
            .iter()
            .filter(|r| &r.name == second_std)
            .collect::<Vec<_>>();
        assert_eq!(
            overridden.len(),
            1,
            "standard rule must be replaced, not duplicated"
        );
        assert_eq!(overridden[0].severity, SeverityLevel::Warn);
        assert!(merged.rules.iter().any(|r| r.name == "custom-fleet-cap"));

        assert!(branch_valid("nos-config"));
        assert!(branch_valid("ops/prod-1.2"));
        assert!(!branch_valid(""));
        assert!(!branch_valid("../bad"));
        assert!(!branch_valid("-bad"));
        assert!(!branch_valid("/bad"));
        assert!(!branch_valid("bad/"));

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn git_export_poller_exports_all_sequential_commits_from_start() {
        use nos_north::commands::TransactionsEngine;
        use nos_testkit::sim_netconf::{Authentication, ConfigSimulator, ModuleYang, Simulator};
        use nos_txn::plan::ModificationTarget;

        let var_u = "CARGO_PKG_NAME";
        let var_p = "CARGO_MANIFEST_DIR";
        let user = std::env::var(var_u).expect("user env");
        let secret = std::env::var(var_p).expect("secret env");
        let sim_yang = r#"module demo-git {
            yang-version 1.1;
            namespace "urn:demo:git";
            prefix dg;
            revision 2026-11-17;
            container box { leaf label { type string; } }
        }"#;
        let mut sim_cfg = ConfigSimulator::new_j2(
            "sim-git",
            Authentication::Password {
                user: user.clone(),
                password: secret.clone(),
            },
        );
        sim_cfg
            .capabilities_additional
            .push("urn:demo:git?module=demo-git&revision=2026-11-17".to_owned());
        sim_cfg.modules.push(ModuleYang {
            name: "demo-git".to_owned(),
            revision: "2026-11-17".to_owned(),
            namespace_names: "urn:demo:git".to_owned(),
            text: sim_yang.to_owned(),
        });
        sim_cfg.config_initial = Some(Arc::new(
            nos_testkit::sim_store::NodeXml::parse(
                "<data xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><box xmlns=\"urn:demo:git\"/></data>",
            )
            .expect("initial xml"),
        ));
        let sim = Simulator::start(sim_cfg).await.expect("simulator started");

        let root = std::env::temp_dir().join(format!("nos-j7-git-seq-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let profiles = root.join("profiles");
        let prof_dir = profiles.join("demo-sim");
        std::fs::create_dir_all(&prof_dir).expect("prof dir");
        std::fs::write(
            prof_dir.join("profil.yaml"),
            "name: demo-sim\nbrand: demo\nmodel: sim\nfamily: demo\nsupport_level: simulateur\nrecognition: ['urn:demo:git*']\nmodules: { source: get-schema, departure: [demo-git] }\ntarget_datastore: candidate\nacquire_lock: true\nvalidate_before_commit: true\nread_filters: ['<box xmlns=\"urn:demo:git\"/>']\n",
        )
        .expect("profil written");

        let server = Arc::new(
            Server::open(&Configuration {
                data: root.join("data"),
                cache_schemas: root.join("cache"),
                profiles,
                ..Configuration::default()
            })
            .expect("server opened"),
        );

        let r1 = nos_store::engine::DeviceId::new("r1").expect("r1");
        server
            .add_device(
                Device::new(
                    "r1",
                    "127.0.0.1",
                    "demo-sim",
                    CredentialsSource::Environment {
                        user: var_u.to_owned(),
                        password: var_p.to_owned(),
                    },
                    &sim.fingerprint_host_key(),
                )
                .expect("device")
                .with_port(sim.address().port()),
                "alice",
            )
            .await
            .expect("r1 added");
        // Commit 2: initial sync-from.
        server.sync_from(&r1, "alice").await.expect("r1 synced");

        let apply_label =
            |srv: Arc<Server>, dev: nos_store::engine::DeviceId, val: &'static str| async move {
                let mut tree = srv
                    .read_config(&dev, None)
                    .await
                    .expect("read")
                    .expect("tree");
                tree.define_text(
                    &nos_data::path::DataPath::parse("/demo-git:box/label").expect("path"),
                    val,
                )
                .expect("set label");
                let plan = srv
                    .schedule_transaction(vec![(dev, ModificationTarget::Wanted(tree))], None, None)
                    .await
                    .expect("schedule");
                let rep = srv
                    .apply_transaction(&plan, Some(plan.fingerprint), val, "alice")
                    .await
                    .expect("apply");
                match rep.outcome {
                    nos_txn::transaction::TransactionResult::WasApplied { version } => version,
                    other => panic!("expected WasApplied, got {other:?}"),
                }
            };

        // Commits before `start_git_export`: catch-up must export all of them sequentially!
        let _c1 = apply_label(Arc::clone(&server), r1.clone(), "step-1").await;
        let _c2 = apply_label(Arc::clone(&server), r1.clone(), "step-2").await;

        let repo_dir = root.join("git-repo");
        let git_settings = GitSettings {
            repository: repo_dir.clone(),
            branch: "nos-config".to_owned(),
            // Long polling interval proves post-commit `git_export_notify` wakes the exporter immediately.
            flush_interval: Duration::from_secs(60),
        };
        let handle =
            start_git_export(Arc::clone(&server), &git_settings).expect("git export started");

        // Rapid burst of two more commits so the poller processes a multi-commit range!
        let _c3 = apply_label(Arc::clone(&server), r1.clone(), "step-3").await;
        let last_commit = apply_label(Arc::clone(&server), r1.clone(), "step-4").await;

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let inspector =
                ExportGit::new(ConfigExportGit::new_value(repo_dir.clone())).expect("inspector");
            if inspector.last_exported().expect("last exported") == Some(last_commit) {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for {last_commit} to be exported"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        handle.stop().await.expect("git export stopped cleanly");
        sim.stop().await;
        drop(server);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn direct_drifts_yaml_validates_defaults_bounds_and_disable() {
        let default_j7 = ConfigurationJ7 {
            direct_drifts: Some(
                yaml_serde::from_str("source_preferee: yang-push\n").expect("valid yaml"),
            ),
            ..ConfigurationJ7::default()
        };
        let parsed = SettingsJ7::from_configuration(&default_j7).expect("default direct_drifts");
        let dd = parsed.direct_drifts.expect("enabled by default");
        assert_eq!(dd.poll_interval, Duration::from_secs(300));
        assert!(dd.devices.is_empty());

        let custom_j7 = ConfigurationJ7 {
            direct_drifts: Some(
                yaml_serde::from_str("poll_interval_ms: 250\ndevices: [r1]\n")
                    .expect("custom yaml"),
            ),
            ..ConfigurationJ7::default()
        };
        let dd_custom = SettingsJ7::from_configuration(&custom_j7)
            .expect("custom direct_drifts")
            .direct_drifts
            .expect("custom enabled");
        assert_eq!(dd_custom.poll_interval, Duration::from_millis(250));
        assert_eq!(dd_custom.devices, vec!["r1".to_owned()]);

        let disabled_j7 = ConfigurationJ7 {
            direct_drifts: Some(yaml_serde::from_str("active: false\n").expect("disabled yaml")),
            ..ConfigurationJ7::default()
        };
        assert!(
            SettingsJ7::from_configuration(&disabled_j7)
                .expect("disabled ok")
                .direct_drifts
                .is_none()
        );

        for bad in ["poll_interval_s: 0\n", "poll_interval_ms: 50\n"] {
            let j7 = ConfigurationJ7 {
                direct_drifts: Some(yaml_serde::from_str(bad).expect("yaml")),
                ..ConfigurationJ7::default()
            };
            assert!(SettingsJ7::from_configuration(&j7).is_err(), "{bad}");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn direct_drifts_poll_raises_and_clears_out_of_sync_alarm() {
        use nos_testkit::sim_netconf::{Authentication, ConfigSimulator, ModuleYang, Simulator};
        use nos_testkit::sim_store::{Datastore, NodeXml};

        let var_u = "CARGO_PKG_NAME";
        let var_p = "CARGO_MANIFEST_DIR";
        let user = std::env::var(var_u).expect("user env");
        let secret = std::env::var(var_p).expect("secret env");

        let sim_yang = r#"module demo-drift {
  yang-version 1.1;
  namespace "urn:demo:drift";
  prefix dd;
  revision 2026-11-17;
  container box {
    leaf label { type string; }
  }
}"#;
        let mut sim_cfg = ConfigSimulator::new_j2(
            "sim-drift",
            Authentication::Password {
                user,
                password: secret,
            },
        );
        sim_cfg
            .capabilities_additional
            .push("urn:demo:drift?module=demo-drift&revision=2026-11-17".to_owned());
        sim_cfg.modules.push(ModuleYang {
            name: "demo-drift".to_owned(),
            revision: "2026-11-17".to_owned(),
            namespace_names: "urn:demo:drift".to_owned(),
            text: sim_yang.to_owned(),
        });
        sim_cfg.config_initial = Some(Arc::new(
            NodeXml::parse(
                "<data xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><box xmlns=\"urn:demo:drift\"><label>clean</label></box></data>",
            )
            .expect("initial xml"),
        ));
        let sim = Simulator::start(sim_cfg).await.expect("simulator started");

        let root = std::env::temp_dir().join(format!("nos-j7-drift-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let profiles = root.join("profiles");
        let prof_dir = profiles.join("demo-sim");
        std::fs::create_dir_all(&prof_dir).expect("prof dir");
        std::fs::write(
            prof_dir.join("profil.yaml"),
            "name: demo-sim\nbrand: demo\nmodel: sim\nfamily: demo\nsupport_level: simulateur\nrecognition: ['urn:demo:drift*']\nmodules: { source: get-schema, departure: [demo-drift] }\ntarget_datastore: candidate\nacquire_lock: true\nvalidate_before_commit: true\nread_filters: ['<box xmlns=\"urn:demo:drift\"/>']\n",
        )
        .expect("profil written");

        let server = Arc::new(
            Server::open(&Configuration {
                data: root.join("data"),
                cache_schemas: root.join("cache"),
                profiles,
                ..Configuration::default()
            })
            .expect("server opened"),
        );

        let r1 = nos_store::engine::DeviceId::new("r1").expect("r1");
        server
            .add_device(
                Device::new(
                    "r1",
                    "127.0.0.1",
                    "demo-sim",
                    CredentialsSource::Environment {
                        user: var_u.to_owned(),
                        password: var_p.to_owned(),
                    },
                    &sim.fingerprint_host_key(),
                )
                .expect("device")
                .with_port(sim.address().port()),
                "alice",
            )
            .await
            .expect("add device");
        Engine::load_models(server.as_ref(), &r1, "alice")
            .await
            .expect("load models");
        Engine::sync_from(server.as_ref(), &r1, "alice")
            .await
            .expect("sync from");

        // In-sync initially -> 0 drifted.
        assert_eq!(poll_direct_drifts_once(server.as_ref(), &[]).await, 0);

        // Out-of-band modification directly on the simulator.
        sim.replace_config(
            Datastore::Running,
            NodeXml::parse(
                "<data xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><box xmlns=\"urn:demo:drift\"><label>rogue</label></box></data>",
            )
            .expect("rogue xml"),
        );

        // Filtered out when `devices` does not include `r1`.
        assert_eq!(
            poll_direct_drifts_once(server.as_ref(), &["other".to_owned()]).await,
            0
        );

        // Background monitor detects drift and raises `out-of-sync` alarm.
        let handle = start_direct_drifts(
            Arc::clone(&server),
            &DirectDriftsSettings {
                poll_interval: Duration::from_millis(100),
                devices: vec!["r1".to_owned()],
            },
        );
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let snap = server.alarm_table().snapshot().expect("alarm snapshot");
            if snap.alarms.iter().any(|a| {
                a.key.device == r1
                    && a.key.alarm_type == nos_devices::alarms::AlarmType::OutOfSync
                    && !a.is_erased
            }) {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for out-of-sync alarm"
            );
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        handle.stop().await;

        // Reconcile via `sync-from` -> next sweep clears the alarm.
        Engine::sync_from(server.as_ref(), &r1, "alice")
            .await
            .expect("re-sync");
        assert_eq!(poll_direct_drifts_once(server.as_ref(), &[]).await, 0);
        let snap_after = server.alarm_table().snapshot().expect("alarm snapshot");
        assert!(
            snap_after.alarms.iter().any(|a| {
                a.key.device == r1
                    && a.key.alarm_type == nos_devices::alarms::AlarmType::OutOfSync
                    && a.is_erased
            }),
            "out-of-sync alarm should be cleared after sync-from"
        );

        sim.stop().await;
        drop(server);
        let _ = std::fs::remove_dir_all(root);
    }
}
