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
/// Bounds of `git.intervalle_flush_ms`.
const GIT_INTERVAL_MS: std::ops::RangeInclusive<u64> = 10..=60_000;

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

/// Validated J7 settings.
#[derive(Debug, Clone)]
pub struct SettingsJ7 {
    /// Audit log settings (`audit` section).
    pub audit: ConfigAudit,
    /// Alarm table settings (`alarms` section).
    pub alarms: nos_devices::alarms::AlarmSettings,
    /// Git export; `None` when the section is absent.
    pub git: Option<GitSettings>,
    /// Security rules in force; `None` when the section is absent or `actives: false`.
    pub rules: Option<RuleSet>,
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
            warnings: Vec::new(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditYaml {
    consigner_valeurs: Option<bool>,
    page_max: Option<usize>,
    quota_octets: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AlarmsYaml {
    historique_max: Option<usize>,
    deduplication_s: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GitYaml {
    depot: Option<PathBuf>,
    branche: Option<String>,
    intervalle_flush_ms: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RulesYaml {
    fichier: Option<PathBuf>,
    actives: Option<bool>,
}

/// Keys of the `waves` section: read for validation only, nothing consumes them yet.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WavesYaml {
    #[serde(rename = "strategie")]
    _strategy: Option<String>,
    #[serde(rename = "rollback_automatique")]
    _automatic_rollback: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RulesFileYaml {
    version: u32,
    #[serde(default)]
    regles: Vec<RuleYaml>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleYaml {
    nom: String,
    #[serde(default)]
    description: String,
    gravite: String,
    condition: ConditionYaml,
    droit_exemption: Option<String>,
    droit_derogation: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum ConditionYaml {
    Toucher {
        motif: String,
        operations: Vec<String>,
    },
    ValeurInterdite {
        motif: String,
        valeurs: Vec<String>,
    },
    SuppressionMassive {
        seuil: u64,
    },
    FlotteSansVagues {
        seuil: u64,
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
            if let Some(record) = section.consigner_valeurs {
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
            if let Some(quota) = section.quota_octets {
                if quota == 0 {
                    bail!("invalid `audit` section: quota_octets must be greater than zero");
                }
                settings.audit.quota_bytes = Some(quota);
            }
        }
        if let Some(value) = j7.alarms.as_ref() {
            let section: AlarmsYaml = read_section("alarms", value)?;
            if let Some(history) = section.historique_max {
                settings.alarms.history_max = history;
            }
            settings.alarms.verify().map_err(|_| {
                anyhow!("invalid `alarms` section: historique_max must be between 1 and 32")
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
            let Some(repository) = section.depot else {
                bail!("invalid `git` section: depot is required");
            };
            if repository.as_os_str().is_empty() {
                bail!("invalid `git` section: depot must not be empty");
            }
            let branch = section.branche.unwrap_or_else(|| "nos-config".to_owned());
            if !branch_valid(&branch) {
                bail!(
                    "invalid `git` section: branch must be 1 to 128 characters among letters, digits, '.', '_', '-' and '/', without '..'"
                );
            }
            let interval_ms = section.intervalle_flush_ms.unwrap_or(1000);
            if !GIT_INTERVAL_MS.contains(&interval_ms) {
                bail!(
                    "invalid `git` section: intervalle_flush_ms must be between {} and {}",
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
            if section.actives.unwrap_or(true) {
                settings.rules = Some(rule_set(section.fichier.as_deref())?);
            }
        }
        if let Some(value) = j7.waves.as_ref() {
            let _: WavesYaml = read_section("waves", value)?;
            settings.warnings.push(
                "waves section is accepted but ignored: no server command launches a wave deployment yet"
                    .to_owned(),
            );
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

/// The standard rules, followed by those of the file when there is one.
fn rule_set(file: Option<&Path>) -> Result<RuleSet> {
    let mut set = RuleSet::standard();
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
    let mut definitions = Vec::with_capacity(document.regles.len());
    for rule in document.regles {
        definitions.push(definition(rule)?);
    }
    let from_file = RuleSet::compile(definitions)
        .map_err(|error| anyhow!("invalid rule file: {}", rule_error_text(&error)))?;
    for rule in &from_file.rules {
        if set.rules.iter().any(|standard| standard.name == rule.name) {
            bail!(
                "invalid rule file: rule `{}` has the name of a standard rule",
                rule.name
            );
        }
    }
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
    let severity = match rule.gravite.as_str() {
        "avertit" => SeverityLevel::Warn,
        "bloque" => SeverityLevel::Blocked,
        _ => bail!(
            "invalid rule file: rule `{}`: severity must be `avertit` or `bloque`",
            rule.nom
        ),
    };
    let too_long = |text: &str| text.len() > RULE_TEXT_MAX_BYTES;
    let (kind, pattern, operations, values, threshold) = match rule.condition {
        ConditionYaml::Toucher { motif, operations } => {
            ("toucher", Some(motif), operations, Vec::new(), None)
        }
        ConditionYaml::ValeurInterdite { motif, valeurs } => {
            ("valeur-interdite", Some(motif), Vec::new(), valeurs, None)
        }
        ConditionYaml::SuppressionMassive { seuil } => (
            "suppression-massive",
            None,
            Vec::new(),
            Vec::new(),
            Some(seuil),
        ),
        ConditionYaml::FlotteSansVagues { seuil } => (
            "flotte-sans-vagues",
            None,
            Vec::new(),
            Vec::new(),
            Some(seuil),
        ),
    };
    let any_too_long = too_long(&rule.nom)
        || too_long(&rule.description)
        || rule.droit_exemption.as_deref().is_some_and(too_long)
        || rule.droit_derogation.as_deref().is_some_and(too_long)
        || pattern.as_deref().is_some_and(too_long)
        || operations.iter().any(|text| too_long(text))
        || values.iter().any(|text| too_long(text));
    if any_too_long {
        bail!(
            "invalid rule file: rule `{}`: a text is longer than {RULE_TEXT_MAX_BYTES} bytes",
            rule.nom
        );
    }
    Ok(RuleDefinition {
        name: rule.nom,
        description: rule.description,
        severity,
        kind: kind.to_owned(),
        pattern,
        operations,
        values,
        threshold,
        permission_exemption: rule.droit_exemption,
        permission_waiver: rule.droit_derogation,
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
    let poller = tokio::spawn(async move {
        let mut last_seen: Option<CommitNumber> = None;
        let mut ticker = tokio::time::interval(interval);
        loop {
            ticker.tick().await;
            let Ok(Some(last)) = server.last_commit_number() else {
                continue;
            };
            if last_seen != Some(last) {
                if task_file.submit(last).is_err() {
                    tracing::warn!(
                        "the Git export queue is stopped; commits are no longer exported"
                    );
                    return;
                }
                last_seen = Some(last);
            }
            crate::observability::observe_delays_j7(
                0.0,
                i64::try_from(task_file.delay()).unwrap_or(i64::MAX),
            );
        }
    });
    Ok(GitExportHandle { file, poller })
}

/// Actor recorded for an author name; `None` when the name is not usable.
pub fn actor_for_author(author: &str) -> Option<ActorIdentity> {
    ActorIdentity::new_value(author, EntryListener::Cli).ok()
}
