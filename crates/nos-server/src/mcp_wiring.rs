//! Wiring of the MCP endpoint (`nos_north::mcp`): the `mcp:` configuration section, the
//! operator override of the mode (replicated in the cluster), and the `nos-server mcp ...`
//! control commands.
//!
//! # Mode in force
//!
//! `effective = min(mcp.mode of the configuration, operator override)`:
//!
//! - the configuration gives the **ceiling** (and the mode without override); `SIGHUP` reloads
//!   it without restart;
//! - `nos-server mcp mode <disabled|read|propose>` sets the **override** at once on every node of
//!   the cluster (a replicated annex, written by the leader and recorded in the commit history);
//!   `nos-server mcp mode --clear` removes it. An override can lower the mode (kill switch) but
//!   never raise it above the ceiling.

use std::sync::Arc;

use anyhow::{Context, Result, bail};
use nos_north::commands::separate_globals_j2;
use nos_north::errors::NorthError;
use nos_north::mcp::{McpMode, McpPolicy, McpRuntime, McpScopes};
use nos_store::engine::{DeviceChange, NewCommit, Store};

use crate::cluster::ClusterNode;

/// Replicated annex holding the operator override (`disabled`, `read` or `propose`).
pub const MCP_MODE_ANNEX_KEY: &str = "mcp/mode_v1";

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct McpYaml {
    mode: String,
    #[serde(default)]
    resource: Option<String>,
    #[serde(default)]
    authorization_servers: Vec<String>,
    #[serde(default)]
    scopes: Option<ScopesYaml>,
    #[serde(default)]
    allowed_origins: Vec<String>,
    #[serde(default)]
    rate_limit: Option<RateLimitYaml>,
    #[serde(default)]
    max_concurrent_calls: Option<usize>,
    #[serde(default)]
    max_result_bytes: Option<usize>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ScopesYaml {
    #[serde(default)]
    read: Option<String>,
    #[serde(default)]
    propose: Option<String>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RateLimitYaml {
    #[serde(default)]
    requests_per_minute: Option<u32>,
    #[serde(default)]
    burst: Option<u32>,
}

/// Reads the `mcp:` section. `None` (no section) gives a disabled policy.
///
/// An enabled mode needs the HTTPS listener (`https_enabled`) and an OIDC provider
/// (`oidc_issuer`): the endpoint only accepts OAuth Bearer tokens. Without
/// `authorization_servers`, the OIDC issuer is advertised.
///
/// # Errors
///
/// A message naming the faulty `mcp.*` key.
pub fn parse_mcp_section(
    value: Option<&yaml_serde::Value>,
    oidc_issuer: Option<&str>,
    https_enabled: bool,
) -> Result<McpPolicy> {
    let Some(value) = value else {
        return Ok(McpPolicy::new(McpMode::Disabled, ""));
    };
    let raw: McpYaml = yaml_serde::from_value(value.clone()).context("mcp: invalid section")?;
    let Some(mode) = McpMode::parse(raw.mode.trim()) else {
        bail!("mcp.mode must be disabled, read or propose");
    };
    let mut policy = McpPolicy::new(mode, raw.resource.as_deref().unwrap_or("").trim());
    policy.authorization_servers = raw.authorization_servers;
    if policy.authorization_servers.is_empty()
        && let Some(issuer) = oidc_issuer
    {
        policy.authorization_servers = vec![issuer.to_owned()];
    }
    if let Some(scopes) = raw.scopes {
        let defaults = McpScopes::default();
        policy.scopes = McpScopes {
            read: scopes.read.unwrap_or(defaults.read),
            propose: scopes.propose.unwrap_or(defaults.propose),
        };
    }
    policy.allowed_origins = raw.allowed_origins;
    if let Some(rate) = raw.rate_limit {
        if let Some(rpm) = rate.requests_per_minute {
            policy.requests_per_minute = rpm;
        }
        if let Some(burst) = rate.burst {
            policy.burst = burst;
        }
    }
    if let Some(calls) = raw.max_concurrent_calls {
        policy.max_concurrent_calls = calls;
    }
    if let Some(bytes) = raw.max_result_bytes {
        policy.max_result_bytes = bytes;
    }
    if mode.is_enabled() {
        if !https_enabled {
            bail!(
                "mcp.mode {} needs listeners.restconf (MCP is served on the HTTPS listener)",
                mode.name()
            );
        }
        if oidc_issuer.is_none() {
            bail!(
                "mcp.mode {} needs authentication.oidc: the MCP endpoint only accepts OAuth Bearer tokens",
                mode.name()
            );
        }
        if raw.resource.is_none() {
            bail!(
                "mcp.resource is required: the public https URL of the endpoint, e.g. https://nos.example.net:8888/mcp"
            );
        }
    }
    policy.validate().map_err(anyhow::Error::msg)?;
    Ok(policy)
}

/// Operator override stored in the replicated annex, or `None` (no override, or an unreadable
/// value, which is logged and ignored so that the configuration applies).
pub fn read_override(store: &Store) -> Option<McpMode> {
    match store.read_annex(MCP_MODE_ANNEX_KEY) {
        Ok(Some(bytes)) => {
            let text = String::from_utf8_lossy(&bytes);
            let mode = McpMode::parse(text.trim());
            if mode.is_none() && !text.trim().is_empty() {
                tracing::warn!(target: "nos::mcp", "unreadable MCP mode override ignored");
            }
            mode
        }
        Ok(None) => None,
        Err(error) => {
            tracing::warn!(target: "nos::mcp", %error, "MCP mode override unreadable");
            None
        }
    }
}

/// Whether `command` is an `mcp ...` control command.
pub fn is_mcp_command(command: &[String]) -> bool {
    let tokens = match separate_globals_j2(command) {
        Ok((_, rest)) => rest,
        Err(_) => command,
    };
    tokens.first().map(String::as_str) == Some("mcp")
}

/// Usage of the `mcp` commands.
pub const MCP_USAGE: &str = "usage : nos-server mcp status\n        nos-server mcp mode <disabled|read|propose> [--reason <text>]\n        nos-server mcp mode --clear [--reason <text>]\n";

/// What the `mcp` commands act on.
pub struct McpControl {
    /// Live runtime of the daemon (`None` when the command runs without daemon: the override
    /// is written and applies at the next start).
    pub runtime: Option<Arc<McpRuntime>>,
    /// Store holding the replicated annex.
    pub store: Arc<Store>,
    /// Cluster node, to refuse writes on a follower.
    pub cluster: Option<Arc<ClusterNode>>,
}

impl McpControl {
    /// Runs `nos-server mcp ...`; returns the exit code (0 success, 1 failure, 2 usage).
    pub async fn execute(
        &self,
        command: &[String],
        output: &mut impl std::io::Write,
        errors: &mut impl std::io::Write,
    ) -> u8 {
        let tokens = match separate_globals_j2(command) {
            Ok((_, rest)) => rest,
            Err(_) => command,
        };
        let args: Vec<&str> = tokens.iter().skip(1).map(String::as_str).collect();
        match args.as_slice() {
            ["status"] => {
                let _ = output.write_all(self.status().as_bytes());
                0
            }
            ["mode", rest @ ..] => {
                let (target, reason) = match parse_mode_args(rest) {
                    Ok(parsed) => parsed,
                    Err(message) => {
                        let _ = writeln!(errors, "error: {message}");
                        let _ = errors.write_all(MCP_USAGE.as_bytes());
                        return 2;
                    }
                };
                match self.set_override(target, reason.as_deref()).await {
                    Ok(()) => {
                        let _ = output.write_all(self.status().as_bytes());
                        0
                    }
                    Err(error) => {
                        let _ = writeln!(errors, "error: {error}");
                        1
                    }
                }
            }
            _ => {
                let _ = errors.write_all(MCP_USAGE.as_bytes());
                2
            }
        }
    }

    fn status(&self) -> String {
        let stored = read_override(&self.store);
        let show = |mode: Option<McpMode>| mode.map_or("none", McpMode::name);
        match &self.runtime {
            Some(runtime) => {
                let policy = runtime.policy();
                format!(
                    "mcp effective-mode {}\nmcp configured-mode {}\nmcp override {}\nmcp resource {}\nmcp scopes {} {}\n",
                    runtime.effective_mode().name(),
                    policy.ceiling.name(),
                    show(runtime.override_mode()),
                    if policy.resource.is_empty() {
                        "-"
                    } else {
                        &policy.resource
                    },
                    policy.scopes.read,
                    policy.scopes.propose,
                )
            }
            None => format!(
                "mcp override {} (no running daemon: the configured mode is read at start)\n",
                show(stored)
            ),
        }
    }

    async fn set_override(
        &self,
        mode: Option<McpMode>,
        reason: Option<&str>,
    ) -> Result<(), NorthError> {
        crate::assembly::refuse_if_follower(self.cluster.as_deref())?;
        let message = match (mode, reason) {
            (Some(mode), Some(reason)) => {
                format!("mcp: mode override set to {} ({reason})", mode.name())
            }
            (Some(mode), None) => format!("mcp: mode override set to {}", mode.name()),
            (None, Some(reason)) => format!("mcp: mode override cleared ({reason})"),
            (None, None) => "mcp: mode override cleared".to_owned(),
        };
        let store = Arc::clone(&self.store);
        tokio::task::spawn_blocking(move || {
            store.validate_commit(NewCommit {
                author: "nos-server-control".to_owned(),
                message,
                timestamp: crate::assembly::now(),
                changes: vec![DeviceChange::Annex {
                    key: MCP_MODE_ANNEX_KEY.to_owned(),
                    bytes: mode.map(|m| m.name().as_bytes().to_vec()),
                }],
            })
        })
        .await
        .map_err(|error| NorthError::Usage {
            message: format!("MCP mode task failed: {error}"),
        })?
        .map_err(crate::users_sync::map_store_error)?;
        if let Some(runtime) = &self.runtime {
            runtime.set_override(mode);
            if let Some(requested) = mode
                && requested > runtime.effective_mode()
            {
                tracing::warn!(
                    target: "nos::mcp",
                    requested = requested.name(),
                    ceiling = runtime.policy().ceiling.name(),
                    "MCP override above the configured mode: the configured mode applies"
                );
            }
        }
        Ok(())
    }
}

/// `mode` arguments: `<mode>` or `--clear`, then an optional `--reason <text>`.
fn parse_mode_args(args: &[&str]) -> Result<(Option<McpMode>, Option<String>), String> {
    let (target, rest) = match args {
        ["--clear", rest @ ..] => (None, rest),
        [mode, rest @ ..] => match McpMode::parse(mode) {
            Some(mode) => (Some(mode), rest),
            None => return Err(format!("unknown MCP mode {mode}")),
        },
        [] => return Err("a mode or --clear is required".to_owned()),
    };
    let reason = match rest {
        [] => None,
        ["--reason", text]
            if !text.is_empty() && text.len() <= 256 && !text.chars().any(char::is_control) =>
        {
            Some((*text).to_owned())
        }
        _ => return Err("--reason expects one text of at most 256 characters".to_owned()),
    };
    Ok((target, reason))
}

/// Re-reads the `mcp:` section of `path` and installs it (`SIGHUP`). An invalid file keeps the
/// previous policy.
pub fn reload_policy(path: &std::path::Path, runtime: &McpRuntime) {
    match crate::config::load_j4(path) {
        Ok(configuration) => match runtime.set_policy(configuration.mcp) {
            Ok(()) => tracing::info!(
                target: "nos::mcp",
                mode = runtime.effective_mode().name(),
                "MCP configuration reloaded by SIGHUP"
            ),
            Err(error) => {
                tracing::warn!(target: "nos::mcp", %error, "MCP configuration refused; previous one kept")
            }
        },
        Err(error) => {
            tracing::warn!(target: "nos::mcp", error = %format!("{error:#}"), "configuration unreadable; previous MCP configuration kept")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn yaml(text: &str) -> yaml_serde::Value {
        yaml_serde::from_str(text).unwrap_or(yaml_serde::Value::Null)
    }

    const ISSUER: Option<&str> = Some("https://idp.example/realms/noc");

    // absent section is disabled
    // exigence: BRIEF-TEST-1
    #[test]
    fn absent_or_disabled_section() {
        assert_eq!(
            parse_mcp_section(None, None, false).map(|p| p.ceiling).ok(),
            Some(McpMode::Disabled)
        );
        let disabled = yaml("mode: disabled");
        assert_eq!(
            parse_mcp_section(Some(&disabled), None, false)
                .map(|p| p.ceiling)
                .ok(),
            Some(McpMode::Disabled)
        );
    }

    // enabled mode requires OIDC, HTTPS and a resource
    // exigence: BRIEF-SEC-1, BRIEF-TEST-1
    #[test]
    fn enabled_mode_requirements() {
        let read = yaml("mode: read\nresource: https://nos.example.net:8888/mcp");
        let policy = parse_mcp_section(Some(&read), ISSUER, true);
        assert!(policy.is_ok());
        let policy = policy.unwrap_or_else(|_| McpPolicy::new(McpMode::Disabled, ""));
        assert_eq!(
            policy.authorization_servers,
            vec![ISSUER.unwrap_or_default().to_owned()]
        );
        assert_eq!(policy.scopes, McpScopes::default());
        assert!(parse_mcp_section(Some(&read), None, true).is_err());
        assert!(parse_mcp_section(Some(&read), ISSUER, false).is_err());
        let no_resource = yaml("mode: propose");
        assert!(parse_mcp_section(Some(&no_resource), ISSUER, true).is_err());
        let bad_mode = yaml("mode: write\nresource: https://n/mcp");
        assert!(parse_mcp_section(Some(&bad_mode), ISSUER, true).is_err());
        let unknown_key = yaml("mode: read\nresource: https://n/mcp\nwrite: true");
        assert!(parse_mcp_section(Some(&unknown_key), ISSUER, true).is_err());
    }

    #[test]
    fn full_section() {
        let full = yaml(
            "mode: propose\nresource: https://nos.example.net/mcp\nauthorization_servers: [https://as.example]\nscopes: {read: noc.read, propose: noc.plan}\nallowed_origins: [https://chat.example]\nrate_limit: {requests_per_minute: 60, burst: 10}\nmax_concurrent_calls: 8\nmax_result_bytes: 65536",
        );
        let policy = parse_mcp_section(Some(&full), ISSUER, true);
        assert_eq!(
            policy
                .as_ref()
                .map(|p| (
                    p.ceiling,
                    p.scopes.propose.as_str(),
                    p.burst,
                    p.max_concurrent_calls
                ))
                .ok(),
            Some((McpMode::Propose, "noc.plan", 10, 8))
        );
        assert_eq!(
            policy.map(|p| p.authorization_servers).ok(),
            Some(vec!["https://as.example".to_owned()])
        );
    }

    #[test]
    fn mode_arguments() {
        assert_eq!(parse_mode_args(&["read"]), Ok((Some(McpMode::Read), None)));
        assert_eq!(
            parse_mode_args(&["--clear", "--reason", "incident 42"]),
            Ok((None, Some("incident 42".to_owned())))
        );
        assert!(parse_mode_args(&[]).is_err());
        assert!(parse_mode_args(&["write"]).is_err());
        assert!(parse_mode_args(&["read", "--reason"]).is_err());
        assert!(parse_mode_args(&["read", "--reason", ""]).is_err());
        assert!(parse_mode_args(&["read", "--reason", &"a".repeat(257)]).is_err());
        assert!(parse_mode_args(&["read", "--reason", "bad\nline"]).is_err());
        assert!(is_mcp_command(&["mcp".to_owned(), "status".to_owned()]));
        assert!(!is_mcp_command(&["cluster".to_owned()]));
    }

    #[tokio::test]
    async fn mcp_control_status_mode_override_and_clear() {
        let store = Arc::new(Store::in_memory().expect("in-memory store"));
        let mut policy = McpPolicy::new(McpMode::Read, "https://nos.example/mcp");
        policy.authorization_servers = vec!["https://idp.example".to_owned()];
        let runtime = Arc::new(McpRuntime::new(
            policy,
            Arc::new(crate::observability::ServerMcpObserver),
        ));
        let control = McpControl {
            runtime: Some(Arc::clone(&runtime)),
            store: Arc::clone(&store),
            cluster: None,
        };

        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = control
            .execute(&["mcp".to_owned(), "status".to_owned()], &mut out, &mut err)
            .await;
        assert_eq!(code, 0);
        let status_text = String::from_utf8(out).expect("utf8");
        assert!(
            status_text.contains("mcp effective-mode read"),
            "{status_text}"
        );
        assert!(status_text.contains("mcp override none"), "{status_text}");

        // Invalid subcommand returns usage error code 2.
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = control
            .execute(&["mcp".to_owned(), "bogus".to_owned()], &mut out, &mut err)
            .await;
        assert_eq!(code, 2);

        // Set override to disabled with reason: persisted in annex and applied live.
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = control
            .execute(
                &[
                    "mcp".to_owned(),
                    "mode".to_owned(),
                    "disabled".to_owned(),
                    "--reason".to_owned(),
                    "maintenance".to_owned(),
                ],
                &mut out,
                &mut err,
            )
            .await;
        assert_eq!(code, 0);
        assert_eq!(read_override(&store), Some(McpMode::Disabled));
        assert_eq!(runtime.effective_mode(), McpMode::Disabled);
        let out_text = String::from_utf8(out).expect("utf8");
        assert!(
            out_text.contains("mcp effective-mode disabled"),
            "{out_text}"
        );

        // Clear override: annex cleared and configured read ceiling restored.
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = control
            .execute(
                &["mcp".to_owned(), "mode".to_owned(), "--clear".to_owned()],
                &mut out,
                &mut err,
            )
            .await;
        assert_eq!(code, 0);
        assert_eq!(read_override(&store), None);
        assert_eq!(runtime.effective_mode(), McpMode::Read);
    }

    #[test]
    fn reload_policy_updates_runtime_from_yaml_and_keeps_previous_on_error() {
        let dir = std::env::temp_dir().join(format!(
            "nos-mcp-reload-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let cfg_path = dir.join("config.yaml");
        let mut initial = McpPolicy::new(McpMode::Read, "https://nos.example/mcp");
        initial.authorization_servers = vec!["https://idp.example".to_owned()];
        let runtime = McpRuntime::new(initial, Arc::new(crate::observability::ServerMcpObserver));
        assert_eq!(runtime.policy().ceiling, McpMode::Read);

        // Unreadable file keeps previous policy.
        reload_policy(&cfg_path, &runtime);
        assert_eq!(runtime.policy().ceiling, McpMode::Read);

        // Valid config with mcp.mode: disabled updates runtime ceiling.
        std::fs::write(&cfg_path, "version: 1\nmcp:\n  mode: disabled\n").expect("write config");
        reload_policy(&cfg_path, &runtime);
        assert_eq!(runtime.policy().ceiling, McpMode::Disabled);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
