//! Server wiring for progressive wave deployments (`nos_txn::waves`):
//!
//! - `nos-server wave plan [--strategy <canary|fixed:N|percent:P>] [--devices <d1,d2,...>] [--json]`
//! - `nos-server wave list [--json]`
//! - `nos-server wave status <id> [--json]`
//! - `nos-server wave pause <id>`
//! - `nos-server wave resume <id>`
//! - `nos-server wave cancel <id>`
//!
//! Consumes the validated `waves:` configuration defaults (`operations_j7::WavesSettings`) and
//! connects operator commands to `nos_txn::waves::WaveDeployment` / `WaveDriver` as well as the
//! persisted wave annexes (`vagues/<id>`) stored in `nos_store`.

use std::collections::BTreeMap;
use std::io::Write;
use std::sync::{Arc, Mutex, PoisonError};

use nos_devices::inventory::Inventory;
use nos_north::commands::separate_globals_j2;
use nos_store::engine::{DeviceId, Store};
use nos_txn::waves::{
    DeploymentState, FailurePolicy, WAVE_ANNEX_PREFIX, WaveDeployment, WaveDriver, WaveOptions,
    WavesStrategy,
};

use crate::cluster::ClusterNode;
use crate::operations_j7::WavesSettings;

/// Usage text for `nos-server wave ...` commands.
pub const WAVE_USAGE: &str = "\
usage : nos-server wave plan [--strategy <canary|fixed:N|percent:P>] [--devices <d1,d2,...>] [--json]
        nos-server wave list [--json]
        nos-server wave status <id> [--json]
        nos-server wave pause <id>
        nos-server wave resume <id>
        nos-server wave cancel <id>
";

/// Whether `command` is a `wave ...` or `waves ...` control command.
pub fn is_wave_command(command: &[String]) -> bool {
    let tokens = match separate_globals_j2(command) {
        Ok((_, rest)) => rest,
        Err(_) => command,
    };
    matches!(tokens.first().map(String::as_str), Some("wave" | "waves"))
}

/// Parses a wave splitting strategy:
/// - `canary` / `canari` -> [`WavesStrategy::Canary`]
/// - `fixed:<N>` (`N >= 1`) -> [`WavesStrategy::FixedSize(N)`]
/// - `percent:<P>` or `<P>%` (`1 <= P <= 100`) -> [`WavesStrategy::Percentage(P)`]
pub fn parse_strategy(raw: &str) -> Result<WavesStrategy, String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed == "canary" || trimmed == "canari" {
        return Ok(WavesStrategy::Canary);
    }
    if let Some(rest) = trimmed.strip_prefix("fixed:") {
        let size = rest
            .parse::<usize>()
            .map_err(|_| format!("invalid fixed wave size `{rest}`"))?;
        if size == 0 {
            return Err("fixed wave size must be >= 1".to_owned());
        }
        return Ok(WavesStrategy::FixedSize(size));
    }
    if let Some(rest) = trimmed
        .strip_prefix("percent:")
        .or_else(|| trimmed.strip_suffix('%'))
    {
        let pct = rest
            .parse::<u8>()
            .map_err(|_| format!("invalid percentage `{rest}`"))?;
        if !(1..=100).contains(&pct) {
            return Err("percentage must be between 1 and 100".to_owned());
        }
        return Ok(WavesStrategy::Percentage(pct));
    }
    Err(format!(
        "unknown wave strategy `{raw}` (expected canary, fixed:<N>, or percent:<1..100>)"
    ))
}

/// Converts [`WavesSettings`] into [`WaveOptions`] applying the configured failure policy.
pub fn options_from_settings(settings: &WavesSettings) -> WaveOptions {
    WaveOptions {
        policy: if settings.automatic_rollback {
            FailurePolicy::WholeDeployment
        } else {
            FailurePolicy::WaveCurrent
        },
        ..WaveOptions::default()
    }
}

/// Registry of active in-flight wave deployments inside the running daemon.
#[derive(Debug, Default)]
pub struct WaveRegistry {
    drivers: Mutex<BTreeMap<String, WaveDriver>>,
}

impl WaveRegistry {
    /// Registers a live [`WaveDriver`] under `id`.
    pub fn register(&self, id: impl Into<String>, driver: WaveDriver) {
        self.drivers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id.into(), driver);
    }

    /// Removes a completed [`WaveDriver`] from the active registry.
    pub fn remove(&self, id: &str) {
        self.drivers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(id);
    }

    /// Looks up a live [`WaveDriver`] by identifier.
    pub fn get(&self, id: &str) -> Option<WaveDriver> {
        self.drivers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(id)
            .cloned()
    }

    /// Snapshots all active deployment identifiers and states.
    pub fn snapshot(&self) -> Vec<(String, DeploymentState)> {
        self.drivers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(id, drv)| (id.clone(), drv.state()))
            .collect()
    }
}

/// Control facade for executing `nos-server wave ...` commands.
pub struct WaveControl {
    /// Store holding inventory and persisted `vagues/` annexes.
    pub store: Arc<Store>,
    /// Active wave drivers for live pause/resume/cancel in daemon mode.
    pub registry: Arc<WaveRegistry>,
    /// Default wave settings loaded from `config.yaml` (`waves:` section).
    pub defaults: WavesSettings,
    /// Cluster node, used to refuse mutating commands on followers.
    pub cluster: Option<Arc<ClusterNode>>,
}

impl WaveControl {
    /// Executes a `nos-server wave ...` command and returns an exit code
    /// (`0` success, `1` execution error, `2` usage error).
    pub fn execute(
        &self,
        command: &[String],
        output: &mut impl Write,
        errors: &mut impl Write,
    ) -> u8 {
        let tokens = match separate_globals_j2(command) {
            Ok((_, rest)) => rest,
            Err(_) => command,
        };
        let args: Vec<&str> = tokens.iter().skip(1).map(String::as_str).collect();
        match args.as_slice() {
            ["plan", rest @ ..] => self.cmd_plan(rest, output, errors),
            ["list", rest @ ..] => self.cmd_list(rest, output, errors),
            ["status", id, rest @ ..] => self.cmd_status(id, rest, output, errors),
            ["pause", id] => self.cmd_driver_action(id, DriverAction::Pause, output, errors),
            ["resume", id] => self.cmd_driver_action(id, DriverAction::Resume, output, errors),
            ["cancel", id] => self.cmd_driver_action(id, DriverAction::Cancel, output, errors),
            ["--help" | "-h" | "help"] => {
                let _ = output.write_all(WAVE_USAGE.as_bytes());
                0
            }
            _ => {
                let _ = errors.write_all(WAVE_USAGE.as_bytes());
                2
            }
        }
    }

    fn cmd_plan(&self, rest: &[&str], output: &mut impl Write, errors: &mut impl Write) -> u8 {
        let mut strategy = self.defaults.strategy.clone();
        let mut explicit_devices: Option<Vec<DeviceId>> = None;
        let mut as_json = false;
        let mut i = 0;
        while i < rest.len() {
            match rest[i] {
                "--strategy" => {
                    let Some(raw) = rest.get(i + 1) else {
                        let _ = writeln!(errors, "error: --strategy expects a value");
                        return 2;
                    };
                    match parse_strategy(raw) {
                        Ok(parsed) => strategy = parsed,
                        Err(msg) => {
                            let _ = writeln!(errors, "error: {msg}");
                            return 2;
                        }
                    }
                    i += 2;
                }
                "--devices" => {
                    let Some(raw) = rest.get(i + 1) else {
                        let _ = writeln!(errors, "error: --devices expects a comma-separated list");
                        return 2;
                    };
                    let mut list = Vec::new();
                    for item in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                        match DeviceId::new(item) {
                            Ok(id) => list.push(id),
                            Err(_) => {
                                let _ = writeln!(errors, "error: invalid device `{item}`");
                                return 2;
                            }
                        }
                    }
                    explicit_devices = Some(list);
                    i += 2;
                }
                "--json" => {
                    as_json = true;
                    i += 1;
                }
                other => {
                    let _ = writeln!(errors, "error: unknown option `{other}`");
                    return 2;
                }
            }
        }

        let devices = match explicit_devices {
            Some(list) => list,
            None => match Inventory::on(&self.store).list_entries() {
                Ok(entries) => entries.into_iter().map(|d| d.id).collect(),
                Err(err) => {
                    let _ = writeln!(errors, "error: {err}");
                    return 1;
                }
            },
        };

        let plan = match WaveDeployment::build(strategy, devices) {
            Ok(p) => p,
            Err(err) => {
                let _ = writeln!(errors, "error: {err}");
                return 1;
            }
        };

        if as_json {
            let waves_json: Vec<String> = plan
                .waves
                .iter()
                .map(|w| {
                    let devs: Vec<String> = w
                        .devices
                        .iter()
                        .map(|d| json_string(&d.to_string()))
                        .collect();
                    format!(
                        "{{\"wave\":{},\"devices\":[{}]}}",
                        w.number_value,
                        devs.join(",")
                    )
                })
                .collect();
            let _ = writeln!(
                output,
                "{{\"strategy\":{},\"automatic_rollback\":{},\"waves\":[{}]}}",
                json_string(&strategy_label(&plan.strategy)),
                self.defaults.automatic_rollback,
                waves_json.join(",")
            );
            return 0;
        }

        if plan.waves.is_empty() {
            let _ = writeln!(output, "no devices to schedule");
            return 0;
        }
        let _ = writeln!(
            output,
            "strategy: {} (automatic_rollback: {})",
            strategy_label(&plan.strategy),
            self.defaults.automatic_rollback
        );
        for w in &plan.waves {
            let names: Vec<String> = w.devices.iter().map(ToString::to_string).collect();
            let _ = writeln!(
                output,
                "wave {}\t{} device(s)\t{}",
                w.number_value,
                w.devices.len(),
                names.join(", ")
            );
        }
        0
    }

    fn cmd_list(&self, rest: &[&str], output: &mut impl Write, errors: &mut impl Write) -> u8 {
        let mut as_json = false;
        for arg in rest {
            if *arg == "--json" {
                as_json = true;
            } else {
                let _ = writeln!(errors, "error: unknown option `{arg}`");
                return 2;
            }
        }
        let active = self.registry.snapshot();
        let persisted_keys = match self.store.annex_keys(WAVE_ANNEX_PREFIX) {
            Ok(keys) => keys,
            Err(err) => {
                let _ = writeln!(errors, "error: {err}");
                return 1;
            }
        };

        let mut entries: BTreeMap<String, String> = BTreeMap::new();
        for key in persisted_keys {
            if let Some(id) = key.strip_prefix(WAVE_ANNEX_PREFIX) {
                entries.insert(id.to_owned(), "persisted".to_owned());
            }
        }
        for (id, state) in active {
            entries.insert(id, state_label(&state));
        }

        if as_json {
            let items: Vec<String> = entries
                .iter()
                .map(|(id, st)| {
                    format!(
                        "{{\"id\":{},\"state\":{}}}",
                        json_string(id),
                        json_string(st)
                    )
                })
                .collect();
            let _ = writeln!(output, "{{\"waves\":[{}]}}", items.join(","));
            return 0;
        }

        if entries.is_empty() {
            let _ = writeln!(output, "no wave deployments");
            return 0;
        }
        for (id, state) in entries {
            let _ = writeln!(output, "{id}\t{state}");
        }
        0
    }

    fn cmd_status(
        &self,
        id: &str,
        rest: &[&str],
        output: &mut impl Write,
        errors: &mut impl Write,
    ) -> u8 {
        let mut as_json = false;
        for arg in rest {
            if *arg == "--json" {
                as_json = true;
            } else {
                let _ = writeln!(errors, "error: unknown option `{arg}`");
                return 2;
            }
        }
        if let Some(driver) = self.registry.get(id) {
            let label = state_label(&driver.state());
            if as_json {
                let _ = writeln!(
                    output,
                    "{{\"id\":{},\"live\":true,\"state\":{}}}",
                    json_string(id),
                    json_string(&label)
                );
            } else {
                let _ = writeln!(output, "wave {id}: {label} (live)");
            }
            return 0;
        }
        let key = format!("{WAVE_ANNEX_PREFIX}{id}");
        match self.store.read_annex(&key) {
            Ok(Some(bytes)) => {
                if as_json {
                    let _ = writeln!(
                        output,
                        "{{\"id\":{},\"live\":false,\"state\":\"persisted\",\"bytes\":{}}}",
                        json_string(id),
                        bytes.len()
                    );
                } else {
                    let _ = writeln!(output, "wave {id}: persisted ({} bytes)", bytes.len());
                }
                0
            }
            Ok(None) => {
                let _ = writeln!(errors, "error: wave deployment `{id}` not found");
                1
            }
            Err(err) => {
                let _ = writeln!(errors, "error: {err}");
                1
            }
        }
    }

    fn cmd_driver_action(
        &self,
        id: &str,
        action: DriverAction,
        output: &mut impl Write,
        errors: &mut impl Write,
    ) -> u8 {
        if let Err(err) = crate::assembly::refuse_if_follower(self.cluster.as_deref()) {
            let _ = writeln!(errors, "error: {err}");
            return 1;
        }
        let Some(driver) = self.registry.get(id) else {
            let _ = writeln!(errors, "error: no live wave deployment `{id}`");
            return 1;
        };
        let verb = match action {
            DriverAction::Pause => {
                driver.pause();
                "paused"
            }
            DriverAction::Resume => {
                driver.resume();
                "resumed"
            }
            DriverAction::Cancel => {
                driver.cancel();
                "cancelled"
            }
        };
        let _ = writeln!(
            output,
            "wave {id} {verb} ({})",
            state_label(&driver.state())
        );
        0
    }
}

#[derive(Clone, Copy)]
enum DriverAction {
    Pause,
    Resume,
    Cancel,
}

fn strategy_label(strategy: &WavesStrategy) -> String {
    match strategy {
        WavesStrategy::Canary => "canary".to_owned(),
        WavesStrategy::FixedSize(n) => format!("fixed:{n}"),
        WavesStrategy::Percentage(p) => format!("percent:{p}"),
        WavesStrategy::Groups(g) => format!("groups:{}", g.len()),
    }
}

fn state_label(state: &DeploymentState) -> String {
    match state {
        DeploymentState::InProgress { wave } => format!("in-progress(wave={wave})"),
        DeploymentState::Paused { wave } => format!("paused(wave={wave})"),
        DeploymentState::Finished => "finished".to_owned(),
        DeploymentState::Failed { .. } => "failed".to_owned(),
        DeploymentState::Cancelled => "cancelled".to_owned(),
        DeploymentState::Partial { .. } => "partial".to_owned(),
    }
}

fn json_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vec_s(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn command_detection_and_strategy_parsing() {
        assert!(is_wave_command(&vec_s(&["wave", "plan"])));
        assert!(is_wave_command(&vec_s(&["waves", "list"])));
        assert!(!is_wave_command(&vec_s(&["mcp", "status"])));

        assert_eq!(parse_strategy("canary"), Ok(WavesStrategy::Canary));
        assert_eq!(parse_strategy("canari"), Ok(WavesStrategy::Canary));
        assert_eq!(parse_strategy("fixed:5"), Ok(WavesStrategy::FixedSize(5)));
        assert_eq!(
            parse_strategy("percent:25"),
            Ok(WavesStrategy::Percentage(25))
        );
        assert_eq!(parse_strategy("10%"), Ok(WavesStrategy::Percentage(10)));

        assert!(parse_strategy("fixed:0").is_err());
        assert!(parse_strategy("fixed:abc").is_err());
        assert!(parse_strategy("percent:0").is_err());
        assert!(parse_strategy("percent:101").is_err());
        assert!(parse_strategy("bogus").is_err());

        let roll_all = options_from_settings(&WavesSettings {
            strategy: WavesStrategy::Canary,
            automatic_rollback: true,
        });
        assert_eq!(roll_all.policy, FailurePolicy::WholeDeployment);
        let roll_cur = options_from_settings(&WavesSettings {
            strategy: WavesStrategy::FixedSize(2),
            automatic_rollback: false,
        });
        assert_eq!(roll_cur.policy, FailurePolicy::WaveCurrent);
    }

    #[test]
    fn wave_control_plan_list_status_and_live_driver_lifecycle() {
        let store = Arc::new(Store::in_memory().expect("in-memory store"));
        let registry = Arc::new(WaveRegistry::default());
        let control = WaveControl {
            store: Arc::clone(&store),
            registry: Arc::clone(&registry),
            defaults: WavesSettings::default(),
            cluster: None,
        };

        // Empty list & help & unknown.
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(
            control.execute(&vec_s(&["wave", "list"]), &mut out, &mut err),
            0
        );
        assert!(
            String::from_utf8(out)
                .unwrap()
                .contains("no wave deployments")
        );

        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(
            control.execute(&vec_s(&["wave", "help"]), &mut out, &mut err),
            0
        );
        assert_eq!(
            control.execute(&vec_s(&["wave", "bogus"]), &mut out, &mut err),
            2
        );

        // Plan canary split for 6 devices (1, 2, 3) in text and JSON.
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = control.execute(
            &vec_s(&[
                "wave",
                "plan",
                "--strategy",
                "canary",
                "--devices",
                "pe-1,pe-2,pe-3,pe-4,pe-5,pe-6",
            ]),
            &mut out,
            &mut err,
        );
        assert_eq!(code, 0);
        let plan_text = String::from_utf8(out).expect("utf8");
        assert!(plan_text.contains("wave 1\t1 device(s)"), "{plan_text}");
        assert!(plan_text.contains("wave 2\t2 device(s)"), "{plan_text}");
        assert!(plan_text.contains("wave 3\t3 device(s)"), "{plan_text}");

        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = control.execute(
            &vec_s(&[
                "wave",
                "plan",
                "--strategy",
                "fixed:2",
                "--devices",
                "pe-1,pe-2,pe-3",
                "--json",
            ]),
            &mut out,
            &mut err,
        );
        assert_eq!(code, 0);
        let json_text = String::from_utf8(out).expect("utf8");
        assert!(
            json_text.contains("\"strategy\":\"fixed:2\""),
            "{json_text}"
        );
        assert!(json_text.contains("\"wave\":1"), "{json_text}");
        assert!(json_text.contains("\"wave\":2"), "{json_text}");

        // Live driver pause -> status -> resume -> cancel.
        let driver = WaveDriver::new();
        registry.register("deploy-42", driver.clone());

        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(
            control.execute(&vec_s(&["wave", "pause", "deploy-42"]), &mut out, &mut err),
            0
        );
        assert_eq!(driver.state(), DeploymentState::Paused { wave: 0 });

        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(
            control.execute(
                &vec_s(&["wave", "status", "deploy-42", "--json"]),
                &mut out,
                &mut err
            ),
            0
        );
        let status_json = String::from_utf8(out).expect("utf8");
        assert!(status_json.contains("\"live\":true"), "{status_json}");
        assert!(status_json.contains("paused(wave=0)"), "{status_json}");

        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(
            control.execute(&vec_s(&["wave", "resume", "deploy-42"]), &mut out, &mut err),
            0
        );
        assert_eq!(driver.state(), DeploymentState::InProgress { wave: 0 });

        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(
            control.execute(&vec_s(&["wave", "cancel", "deploy-42"]), &mut out, &mut err),
            0
        );
        assert_eq!(driver.state(), DeploymentState::Cancelled);

        // Missing wave returns 1; invalid options return 2.
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(
            control.execute(&vec_s(&["wave", "status", "missing"]), &mut out, &mut err),
            1
        );
        assert_eq!(
            control.execute(&vec_s(&["wave", "pause", "missing"]), &mut out, &mut err),
            1
        );
        for bad in [
            vec_s(&["wave", "plan", "--strategy", "nope"]),
            vec_s(&["wave", "plan", "--bogus"]),
            vec_s(&["wave", "list", "--bogus"]),
            vec_s(&["wave", "status", "deploy-42", "--bogus"]),
        ] {
            let (mut out, mut err) = (Vec::new(), Vec::new());
            assert_eq!(control.execute(&bad, &mut out, &mut err), 2);
        }
    }
}
