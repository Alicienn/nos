//! YAML declaration of a generic CLI adapter, with no Rust code to write.
//!
//! WP1101 contract (section 9); the full implementation is delivered in WP1124.
//!
//! Declarative format: session rules (prompts, pagination, timeouts), secret patterns,
//! regex/table parsing rules for `show` output, command templates for each operation
//! (no plaintext secret interpolation and no arbitrary execution), inverse commands and
//! text fingerprint normalization.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use nos_data::diff::Difference;
use nos_data::tree::DataTree;
use nos_yang::context::YangContext;
use serde::{Deserialize, Serialize};

use crate::errors::ConnectionError;
use crate::plugin_cli::{CliSessionRules, RollbackCapabilities};

/// Confirmation / rollback mode declared by a YAML CLI profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CliRollbackDeclaration {
    /// The device has a native commit/abort.
    NativeCommit,
    /// The device accepts inverse commands computed from the difference.
    InverseCommands,
    /// No rollback available.
    #[default]
    NoneValue,
}

impl From<CliRollbackDeclaration> for RollbackCapabilities {
    fn from(value: CliRollbackDeclaration) -> Self {
        match value {
            CliRollbackDeclaration::NativeCommit => RollbackCapabilities::NativeCommit,
            CliRollbackDeclaration::InverseCommands => RollbackCapabilities::InverseCommands,
            CliRollbackDeclaration::NoneValue => RollbackCapabilities::NoneValue,
        }
    }
}

/// Rule extracting a `show` command output into a target YANG node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliShowRule {
    /// `show` command to run (without trailing newline).
    pub command: String,
    /// Root YANG path receiving the extracted data.
    pub yang_path: String,
    /// Named regular expression used to extract the fields (bounded).
    pub pattern: String,
    /// Mapping from regex field to relative YANG leaf.
    #[serde(default)]
    pub fields: BTreeMap<String, String>,
}

/// Rendering template of an operation on a YANG path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliCommandTemplate {
    /// YANG path prefix concerned.
    pub yang_path: String,
    /// Lines emitted on a create or modify.
    #[serde(default)]
    pub set_lines: Vec<String>,
    /// Lines emitted on a delete.
    #[serde(default)]
    pub delete_lines: Vec<String>,
}

/// Complete declaration loaded from a generic CLI adapter YAML file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliDeclaration {
    /// Unique name of the CLI adapter (`[a-z0-9_-]{1,64}`).
    pub name: String,
    /// End marker of the main prompt (`#`, `>`).
    pub prompt: String,
    /// Optional pagination prompt (`--More--`).
    #[serde(default)]
    pub pagination_prompt: Option<String>,
    /// String sent to advance one page (`" "` by default).
    #[serde(default)]
    pub pagination_response: Option<String>,
    /// Maximum timeout per command in milliseconds (bounded by the core).
    #[serde(default)]
    pub command_timeout_ms: Option<u64>,
    /// Rollback mode.
    #[serde(default)]
    pub rollback: CliRollbackDeclaration,
    /// Lines entering configuration mode (`configure terminal`).
    #[serde(default)]
    pub enter_config: Vec<String>,
    /// Native validation lines (`commit`).
    #[serde(default)]
    pub commit_lines: Vec<String>,
    /// Native abandon lines (`abort` / `discard`).
    #[serde(default)]
    pub abort_lines: Vec<String>,
    /// Lines leaving configuration mode (`end`).
    #[serde(default)]
    pub exit_config: Vec<String>,
    /// Additional keywords identifying secrets to mask.
    #[serde(default)]
    pub secret_patterns: Vec<String>,
    /// Configuration/state parsing rules.
    #[serde(default)]
    pub show_rules: Vec<CliShowRule>,
    /// Command generation rules.
    #[serde(default)]
    pub command_templates: Vec<CliCommandTemplate>,
    /// Line prefixes ignored when computing the text fingerprint (timestamps, banners).
    #[serde(default)]
    pub fingerprint_ignore_prefixes: Vec<String>,
}

impl CliDeclaration {
    /// Parses and validates a CLI declaration from YAML text.
    pub fn from_yaml(yaml: &str) -> Result<Self, ConnectionError> {
        let decl: Self =
            yaml_serde::from_str(yaml).map_err(|err| ConnectionError::PluginCliError {
                plugin: "generic-cli".to_owned(),
                message: format!("invalid CLI YAML: {err}"),
            })?;
        if decl.name.trim().is_empty() {
            return Err(ConnectionError::PluginCliError {
                plugin: "generic-cli".to_owned(),
                message: "empty CLI declaration name".to_owned(),
            });
        }
        if decl.prompt.is_empty() {
            return Err(ConnectionError::PluginCliError {
                plugin: decl.name,
                message: "empty CLI prompt".to_owned(),
            });
        }
        Ok(decl)
    }

    /// Parses the text output of a `show` command into a [`DataTree`] validated by `schema`.
    pub fn parse_show(
        &self,
        _path: &str,
        _text: &str,
        _schema: &Arc<YangContext>,
    ) -> Result<DataTree, ConnectionError> {
        Err(ConnectionError::PluginCliError {
            plugin: self.name.clone(),
            message: "parse_show not implemented (delivered by WP1124)".to_owned(),
        })
    }

    /// Generates the configuration commands matching `diff` (deterministic order).
    pub fn render_commands(&self, _diff: &Difference) -> Result<Vec<String>, ConnectionError> {
        Err(ConnectionError::PluginCliError {
            plugin: self.name.clone(),
            message: "render_commands not implemented (delivered by WP1124)".to_owned(),
        })
    }

    /// Generates the inverse commands undoing the `sent_lines` actually sent.
    pub fn render_inverse(
        &self,
        _diff: &Difference,
        _sent_lines: &[String],
    ) -> Result<Vec<String>, ConnectionError> {
        Err(ConnectionError::PluginCliError {
            plugin: self.name.clone(),
            message: "render_inverse not implemented (delivered by WP1124)".to_owned(),
        })
    }

    /// Builds the bounded [`CliSessionRules`] for this declaration.
    pub fn session_rules(&self) -> CliSessionRules {
        let mut rules = CliSessionRules::by_default(&self.prompt);
        rules.pagination = self.pagination_prompt.clone();
        if let Some(ref response) = self.pagination_response {
            rules.pagination_response = response.clone();
        }
        if let Some(ms) = self.command_timeout_ms {
            let requested = Duration::from_millis(ms);
            if requested < rules.command_timeout && !requested.is_zero() {
                rules.command_timeout = requested;
            }
        }
        rules
    }

    /// Returns the declared secret patterns used to mask logs and errors.
    pub fn secret_patterns(&self) -> Vec<String> {
        self.secret_patterns.clone()
    }

    /// Normalizes CLI output by dropping ignored prefixes and computes a hexadecimal fingerprint.
    pub fn fingerprint_text(&self, text: &str) -> String {
        use sha2::{Digest, Sha256};

        let mut hasher = Sha256::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty()
                || self
                    .fingerprint_ignore_prefixes
                    .iter()
                    .any(|p| trimmed.starts_with(p))
            {
                continue;
            }
            hasher.update(trimmed.as_bytes());
            hasher.update(b"\n");
        }
        let digest = hasher.finalize();
        let mut hex = String::with_capacity(digest.len() * 2);
        for byte in digest {
            hex.push_str(&format!("{byte:02x}"));
        }
        hex
    }
}
