//! Interface of CLI plugins (contract of WP501, implementation WP516).
//!
//! A device without NETCONF or gNMI (like Cisco IOS after v1.0) is driven by a **CLI
//! plugin**: a small Rust module that knows how to read the configuration as text and rewrite it as commands.
//! No real plugin is shipped in J5 (`BRIEF-PROD-2`, no NED).
//!
//! # What a plugin is, and what the core guarantees
//!
//! **A plugin is Rust code compiled with the core, in the same process and with the same
//! rights.** It is **not** isolation: a malicious plugin could open a socket or read the
//! environment. Separation is an **interface convention** (and a code review):
//!
//! - the plugin only receives [`SessionCli`], which sends one line and reads a response, with no method
//!   that gives a secret, a socket or a transport. The core opens the session and authenticates;
//! - the core **constrains the session**: [`SupervisedCliSession`] refuses any line containing `\n`,
//!   `\r`, `\0`, ESC or another control character, caps the length of a line
//!   ([`CliSessionRules::line_max`]), the number of lines of a plan
//!   ([`CliSessionRules::max_lines_per_plan`]) and the total duration of a write
//!   ([`CliSessionRules::write_deadline`]);
//! - the core **enforces the plan**: every line sent must be the **next line** of the displayed plan
//!   (`PlanCli` already contains the preamble, validation and exit); it keeps a **log** of the lines actually sent
//!   ([`SupervisedCliSession::log`]) and shows it to a [`CliObserver`] (`BRIEF-SIG-1` tests);
//! - the core calls the plugin in a blocking thread (`spawn_blocking`) and catches panics
//!   (`catch_unwind(AssertUnwindSafe(..))`): a panic becomes
//!   [`ConnectionError::PluginCliError`] instead of stopping the process. `AssertUnwindSafe` is a
//!   deliberate choice: the plugin has no session state, but a shared state (poisoned lock)
//!   may remain inconsistent; after a panic, the core no longer uses this session and the
//!   `SupervisedCliSession` becomes unusable;
//! - the plugin is registered **statically** (no dynamic library);
//! - every error and trace uses only masked lines ([`mask_line`]).
//!
//! # Lifecycle of a write ([`apply_with_return`])
//!
//! 1. [`build_cli_plan`]: the **displayed plan** is `enter_config`, the commands of
//!    `compute_commands(diff)`, `validate`, `exit_config`: **preamble and validation included**, as
//!    they will be sent (`BRIEF-SIG-1`). Plan without command (empty diff): **no** line
//!    is sent, the session is not touched (`w02`).
//! 2. The session receives the plan ([`SupervisedCliSession::impose_plan`]); `apply` sends the
//!    lines in order, one by one, up to the first error ([`ConnectionError::CliCommandRefused`],
//!    `w03`): the following ones are not sent. The core **counts the lines actually sent**; it
//!    is not the plugin that counts them.
//! 3. Success: for `NativeCommit`, [`PluginCli::validate_native`]; then report.
//! 4. Failure: rollback according to [`RollbackCapabilities`], with the list of lines **actually
//!    sent**. Settled rules:
//!    - the **current** line at the time of a timeout or a refusal counts as **sent** (cautious: we undo
//!      what may have had an effect);
//!    - the **preamble** (`enter_config`) is not given to `inverse_commands`: only the
//!      lines of `commands` sent are.
//!    - rollback lines **escape cancellation** (`CliCancellation`) and
//!      `write_deadline`: they have **their own bounded deadline**
//!      ([`CliSessionRules::rollback_deadline`], 2 min), because interrupting a rollback would leave
//!      the device half-modified; past this deadline: `DeviceDesynchronized`;
//!    - `exit_config` is sent **after** the rollback (only once, even if the write
//!      failed before validation);
//!    - `NativeCommit`: [`PluginCli::abandon_native`] (nothing took effect before validation). If
//!      `validate_native` **fails**: `abandon_native`; if it **times out** (`TimeoutExceeded`), the effect is
//!      unknown and **no blind abort** is sent: [`ConnectionError::DeviceDesynchronized`];
//!    - `InverseCommands`: [`PluginCli::inverse_commands`]`(diff, lines_parts)` returns the
//!      rollback commands **in the order in which they must be sent**; the core allows them one
//!      by one in the log and sends them; these are the inverses of the only lines sent;
//!    - `NoneValue`: [`ConnectionError::DeviceDesynchronized`], **without retry** (`r03`).
//!
//!    Successful rollback: [`ConnectionError::CliApplicationCancelled`] (effect `Unchanged`); failed
//!    rollback: `DeviceDesynchronized` (effect `Uncertain`).
//! 5. **After any error, the CLI session is unusable** ([`SupervisedCliSession::is_usable`]
//!    is `false`), except to send the rollback lines authorized in point 4.
//! 6. A **cancellation** flag ([`CliCancellation`]) is checked at **every** `send_line`: a
//!    cancellation (server stop, global deadline) interrupts sending and triggers point 4.
//!
//! ```no_run
//! use std::sync::Arc;
//! use nos_connect::plugin_cli::CliPluginRegistry;
//! # fn example(plugin: Arc<dyn nos_connect::plugin_cli::PluginCli>) -> Result<(), nos_connect::errors::ConnectionError> {
//! let mut registry = CliPluginRegistry::new();
//! registry.record(plugin)?;
//! let p = registry.obtain("exemple-cli")?;
//! println!("{}", p.name());
//! # Ok(()) }
//! ```

use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use nos_data::diff::Difference;
use nos_data::tree::DataTree;
use nos_yang::context::YangContext;

use crate::errors::ConnectionError;

/// Core cap on `CliPluginCapabilities::command_timeout`: 300 s.
///
/// ```
/// assert_eq!(nos_connect::plugin_cli::COMMAND_TIMEOUT_CAP.as_secs(), 300);
/// ```
pub const COMMAND_TIMEOUT_CAP: Duration = Duration::from_secs(300);

/// YANG module provided by a plugin: the plugin brings **its own** model (no vendor model
/// copied into the repository).
///
/// ```
/// use nos_connect::plugin_cli::ModuleYang;
/// let m = ModuleYang { name: "ex-cli".to_owned(), revision: Some("2026-01-01".to_owned()), text: "module ex-cli { }".to_owned() };
/// assert_eq!(m.name, "ex-cli");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleYang {
    /// Module name.
    pub name: String,
    /// Revision, if the module has one.
    pub revision: Option<String>,
    /// Module text (YANG).
    pub text: String,
}

/// How to undo a failed write.
///
/// ```
/// use nos_connect::plugin_cli::RollbackCapabilities;
/// assert_ne!(RollbackCapabilities::NativeCommit, RollbackCapabilities::NoneValue);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RollbackCapabilities {
    /// The device has a native commit: `apply` prepares, `validate_native` validates,
    /// `abandon_native` aborts.
    NativeCommit,
    /// The plugin knows how to write the inverse commands of the sent lines (`inverse_commands`).
    InverseCommands,
    /// No means: a failure leaves the device in an unknown state.
    NoneValue,
}

/// Capabilities declared by a plugin. The core
/// **bounds** the values ([`CliSessionRules::with_capabilities`]): a plugin can
/// neither exceed the core caps nor raise them.
///
/// ```
/// use std::time::Duration;
/// use nos_connect::plugin_cli::{CliPluginCapabilities, RollbackCapabilities};
/// let c = CliPluginCapabilities {
///     rollback: RollbackCapabilities::NoneValue,
///     prompt_pagination: Some("--More--".to_owned()),
///     command_timeout: Duration::from_secs(30),
///     enter_config: vec!["configure terminal".to_owned()],
///     validate: Vec::new(),
///     exit_config: vec!["end".to_owned()],
///     secret_patterns: vec!["enable".to_owned()],
/// };
/// assert_eq!(c.enter_config.len(), 1);
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct CliPluginCapabilities {
    /// Rollback means.
    pub rollback: RollbackCapabilities,
    /// Text of the paging prompt (`--More--`), or `None`. The core answers it itself (`l03`).
    pub prompt_pagination: Option<String>,
    /// Maximum wait time for a response, per command; bounded to [`COMMAND_TIMEOUT_CAP`].
    pub command_timeout: Duration,
    /// **Preamble** lines sent before the commands (`configure terminal`). They are part of the
    /// displayed plan.
    pub enter_config: Vec<String>,
    /// **Validation** lines sent after the commands (`commit`). They are part of the
    /// displayed plan.
    pub validate: Vec<String>,
    /// **Exit** lines of the configuration mode (`end`). They are part of the displayed plan.
    pub exit_config: Vec<String>,
    /// **Additional** keywords after which a value is secret (`mask_line`), in addition
    /// to the default words.
    pub secret_patterns: Vec<String>,
}

impl std::fmt::Debug for CliPluginCapabilities {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CapacitesPluginCli")
            .field("retour_arriere", &self.rollback)
            .field("invite_pagination", &self.prompt_pagination)
            .field("delai_commande", &self.command_timeout)
            .field("entrer_config", &self.enter_config.len())
            .field("valider", &self.validate.len())
            .field("sortir_config", &self.exit_config.len())
            .field("motifs_secrets", &"[masked]")
            .finish()
    }
}

/// A CLI write, as it is **displayed** and as it will be sent.
///
/// ```
/// use nos_connect::plugin_cli::PlanCli;
/// let p = PlanCli { enter: vec!["conf t".to_owned()], commands: vec!["hostname r1".to_owned()], validate: Vec::new(), exit: vec!["end".to_owned()] };
/// assert_eq!(p.lines(), vec!["conf t", "hostname r1", "end"]);
/// ```
#[derive(Clone, Default, PartialEq, Eq)]
pub struct PlanCli {
    /// Preamble (`enter_config`).
    pub enter: Vec<String>,
    /// Commands computed by the plugin.
    pub commands: Vec<String>,
    /// Validation (`validate`).
    pub validate: Vec<String>,
    /// Output (`exit_config`).
    pub exit: Vec<String>,
}

impl PlanCli {
    /// All lines, in send order. **Empty** when `commands` is empty: a plan with no
    /// command sends nothing (the preamble alone makes no sense).
    ///
    /// ```
    /// use nos_connect::plugin_cli::PlanCli;
    /// assert!(PlanCli::default().lines().is_empty());
    /// ```
    pub fn lines(&self) -> Vec<&str> {
        if self.commands.is_empty() {
            return Vec::new();
        }
        self.enter
            .iter()
            .chain(self.commands.iter())
            .chain(self.validate.iter())
            .chain(self.exit.iter())
            .map(String::as_str)
            .collect()
    }

    /// Copy of the plan usable for display or logs, with secrets masked.
    pub fn display_masked(&self, additional_patterns: &[String]) -> PlanCli {
        PlanCli {
            enter: self
                .enter
                .iter()
                .map(|l| mask_line(l, additional_patterns))
                .collect(),
            commands: self
                .commands
                .iter()
                .map(|l| mask_line(l, additional_patterns))
                .collect(),
            validate: self
                .validate
                .iter()
                .map(|l| mask_line(l, additional_patterns))
                .collect(),
            exit: self
                .exit
                .iter()
                .map(|l| mask_line(l, additional_patterns))
                .collect(),
        }
    }
}

fn line_plan(plan: &PlanCli, index_value: usize) -> Option<&str> {
    let commands_empty = plan.commands.is_empty();
    if commands_empty {
        return None;
    }
    if index_value < plan.enter.len() {
        return Some(&plan.enter[index_value]);
    }
    let index_value = index_value - plan.enter.len();
    if index_value < plan.commands.len() {
        return Some(&plan.commands[index_value]);
    }
    let index_value = index_value - plan.commands.len();
    if index_value < plan.validate.len() {
        return Some(&plan.validate[index_value]);
    }
    plan.exit
        .get(index_value - plan.validate.len())
        .map(String::as_str)
}

impl std::fmt::Debug for PlanCli {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlanCli")
            .field("entrer", &vec!["***"; self.enter.len()])
            .field("commandes", &vec!["***"; self.commands.len()])
            .field("valider", &vec!["***"; self.validate.len()])
            .field("sortir", &vec!["***"; self.exit.len()])
            .finish()
    }
}

/// CLI session **provided by the core**. **Synchronous** methods: the plugin runs in a
/// blocking thread. It gives access to no secret and no socket.
///
/// ```
/// use std::time::Duration;
/// use nos_connect::errors::ConnectionError;
/// use nos_connect::plugin_cli::SessionCli;
/// struct Quiet;
/// impl SessionCli for Quiet {
///     fn send_line(&mut self, _ligne: &str) -> Result<String, ConnectionError> { Ok(String::new()) }
///     fn wait_prompt(&mut self, _invite: &str, _timeout: Duration) -> Result<String, ConnectionError> { Ok(String::new()) }
/// }
/// let _s: &mut dyn SessionCli = &mut Quiet;
/// ```
pub trait SessionCli {
    /// Sends **one** line (the core adds the end of line), then reads up to the next device
    /// prompt. Returns the **cleaned** output (UTF-8 with replacement, ANSI and control characters
    /// removed except `\n` and `\t`, echo removed, paging already handled) and **bounded**.
    ///
    /// Refusal **before** sending (`DeniedOperation`, nothing was sent): line containing `\n`, `\r`,
    /// `\0`, ESC or another control character (except tab); line longer than
    /// `line_max`; more than `max_lines_per_plan` lines; **off-plan** line (neither the next line of the
    /// plan nor an authorized rollback line); cancellation requested; session unusable;
    /// global deadline passed. Read failure: `TimeoutExceeded` (`operation` = `cli`) or
    /// `ClosedSession`.
    fn send_line(&mut self, line: &str) -> Result<String, ConnectionError>;

    /// Waits until `prompt` appears **on the last complete line** of the
    /// output (anchored at the end of the line, never in the middle of a
    /// text), for at most `timeout`. The delay actually used is `min(timeout, command_timeout, time remaining de write_deadline)`: a plugin
    /// cannot wait longer than the core allows (during rollback, the
    /// remaining time is that of `rollback_deadline`). Timeout: `TimeoutExceeded` (`operation` = `cli`).
    fn wait_prompt(&mut self, prompt: &str, timeout: Duration) -> Result<String, ConnectionError>;
}

/// Plugin CLI. `Send + Sync`: a plugin is shared between tasks (`Arc`), with no session state.
///
/// Any method may panic without consequence for the process (the core intercepts it), but see the
/// module documentation: **this is not isolation**.
///
/// ```
/// use std::time::Duration;
/// use nos_connect::errors::ConnectionError;
/// use nos_connect::plugin_cli::{CliPluginCapabilities, RollbackCapabilities, ModuleYang, PluginCli, SessionCli};
/// use nos_data::tree::DataTree;
/// use nos_data::diff::Difference;
/// struct Exemple;
/// impl PluginCli for Exemple {
///     fn name(&self) -> &str { "exemple-cli" }
///     fn modules_yang(&self) -> &[ModuleYang] { &[] }
///     fn read_config(&self, _s: &mut dyn SessionCli, _c: &std::sync::Arc<nos_yang::context::YangContext>) -> Result<DataTree, ConnectionError> {
///         Err(ConnectionError::ClosedSession)
///     }
///     fn compute_commands(&self, _x: &Difference) -> Result<Vec<String>, ConnectionError> { Ok(Vec::new()) }
///     fn apply(&self, _s: &mut dyn SessionCli, _c: &[String]) -> Result<(), ConnectionError> { Ok(()) }
///     fn capabilities(&self) -> CliPluginCapabilities {
///         CliPluginCapabilities {
///             rollback: RollbackCapabilities::NoneValue,
///             prompt_pagination: None,
///             command_timeout: Duration::from_secs(30),
///             enter_config: Vec::new(),
///             validate: Vec::new(),
///             exit_config: Vec::new(),
///             secret_patterns: Vec::new(),
///         }
///     }
/// }
/// assert_eq!(Exemple.name(), "exemple-cli");
/// ```
pub trait PluginCli: Send + Sync {
    /// Unique name of the plugin (lowercase letters, digits, `-`, `_`; 1 to 64 characters): the one that
    /// the profile cites (`transport.plugin`).
    fn name(&self) -> &str;

    /// YANG modules of the plugin: the schema of the configuration it reads and writes. The core builds the
    /// [`YangContext`] that it passes to `read_config`.
    fn modules_yang(&self) -> &[ModuleYang];

    /// Reads the configuration (show commands sent by `session`) and renders it as an M2 tree
    /// of the `context`. The core **validates** the rendered tree; an out-of-schema tree is refused
    /// ([`ConnectionError::Data`]) and nothing is kept (`l02`).
    ///
    /// Deviation from the text of package WP501: the parameter `context` is added, because without a schema a plugin
    /// cannot build a `DataTree`.
    fn read_config(
        &self,
        session: &mut dyn SessionCli,
        context: &Arc<YangContext>,
    ) -> Result<DataTree, ConnectionError>;

    /// Translates an M2 difference into configuration lines (**without** preamble or validation, which
    /// come from the capabilities): the core makes them the displayed plan (`BRIEF-SIG-1`, `w01`). **Pure**
    /// function (no session) and deterministic. Empty difference: empty list. The lines respect the
    /// session limits (no control character, bounded length).
    fn compute_commands(&self, diff: &Difference) -> Result<Vec<String>, ConnectionError>;

    /// Sends the commands in order, with `session`. Stops at the first error
    /// ([`ConnectionError::CliCommandRefused`]). Does not validate: validation is a line of the plan
    /// (`validate`) or [`PluginCli::validate_native`].
    fn apply(
        &self,
        session: &mut dyn SessionCli,
        commands: &[String],
    ) -> Result<(), ConnectionError>;

    /// Plugin capabilities.
    fn capabilities(&self) -> CliPluginCapabilities;

    /// Native abort lines allowed by the plugin. An empty list means that no native abort
    /// can be proven by the session.
    fn lines_abandoned_native(&self) -> Vec<String> {
        vec!["abandonner".to_owned()]
    }

    /// Undo commands for the lines of `commands` **actually sent** (`applied_all`, counted
    /// by the core; the line in progress at the time of failure is part of
    /// it; the preamble is not part of it), in the order in which they must
    /// be sent (generally the reverse order). The plugin is only entitled
    /// to the inverses of these lines: any other line is refused by the
    /// session. Default: error `PluginCliError` ("no inverse commands").
    fn inverse_commands(
        &self,
        _diff: &Difference,
        _applied: &[String],
    ) -> Result<Vec<String>, ConnectionError> {
        Err(ConnectionError::PluginCliError {
            plugin: self.name().to_owned(),
            message: "no reverse commands".to_owned(),
        })
    }

    /// Pairs (original line actually sent, inverse line) in send order. The core
    /// checks that each source appears exactly once, in reverse order.
    fn paired_inverse_commands(
        &self,
        diff: &Difference,
        applied_all: &[String],
    ) -> Result<Vec<(String, String)>, ConnectionError> {
        let inverse_items = self.inverse_commands(diff, applied_all)?;
        if inverse_items.len() != applied_all.len() {
            return Err(ConnectionError::PluginCliError {
                plugin: self.name().to_owned(),
                message: "inconsistent reverse command count".to_owned(),
            });
        }
        Ok(applied_all
            .iter()
            .rev()
            .cloned()
            .zip(inverse_items)
            .collect())
    }

    /// Validates the prepared changes (`NativeCommit`). Default: does nothing.
    fn validate_native(&self, _session: &mut dyn SessionCli) -> Result<(), ConnectionError> {
        Ok(())
    }

    /// Aborts the prepared changes (`NativeCommit`). Default: error `PluginCliError`
    /// ("no native abort").
    fn abandon_native(&self, _session: &mut dyn SessionCli) -> Result<(), ConnectionError> {
        Err(ConnectionError::PluginCliError {
            plugin: self.name().to_owned(),
            message: "no native abort".to_owned(),
        })
    }
}

/// Plugin registry, filled at startup (**static** registration: no dynamic library
/// loading).
///
/// ```
/// use nos_connect::plugin_cli::CliPluginRegistry;
/// assert!(CliPluginRegistry::new().names().is_empty());
/// ```
#[derive(Default)]
pub struct CliPluginRegistry {
    plugins: BTreeMap<String, Arc<dyn PluginCli>>,
}

impl CliPluginRegistry {
    /// Empty registry: no plugin pre-registered (`e01`).
    ///
    /// ```
    /// use nos_connect::plugin_cli::CliPluginRegistry;
    /// assert!(CliPluginRegistry::new().names().is_empty());
    /// ```
    pub fn new() -> CliPluginRegistry {
        CliPluginRegistry::default()
    }

    /// Registers a plugin under its name.
    ///
    /// # Errors
    ///
    /// [`ConnectionError::DuplicateCliPlugin`] if the name already exists (the old one remains, `e04`);
    /// [`ConnectionError::PluginCliError`] if the name is not a valid identifier.
    ///
    /// ```no_run
    /// # fn example(r: &mut nos_connect::plugin_cli::CliPluginRegistry, p: std::sync::Arc<dyn nos_connect::plugin_cli::PluginCli>) -> Result<(), nos_connect::errors::ConnectionError> {
    /// r.record(p)?;
    /// # Ok(()) }
    /// ```
    pub fn record(&mut self, plugin: Arc<dyn PluginCli>) -> Result<(), ConnectionError> {
        let name = call_plugin("plugin-cli", || Ok(plugin.name().to_owned()))?;
        if !valid_name(&name) {
            return Err(ConnectionError::PluginCliError {
                plugin: name,
                message: "invalid plugin name".to_owned(),
            });
        }
        if self.plugins.contains_key(&name) {
            return Err(ConnectionError::DuplicateCliPlugin { plugin: name });
        }
        self.plugins.insert(name, plugin);
        Ok(())
    }

    /// Looks up a plugin by name (`e02`).
    ///
    /// # Errors
    ///
    /// [`ConnectionError::UnknownCliPlugin`] (`e03`).
    ///
    /// ```no_run
    /// # fn example(r: &nos_connect::plugin_cli::CliPluginRegistry) -> Result<(), nos_connect::errors::ConnectionError> {
    /// let _p = r.obtain("exemple-cli")?;
    /// # Ok(()) }
    /// ```
    pub fn obtain(&self, name: &str) -> Result<Arc<dyn PluginCli>, ConnectionError> {
        self.plugins
            .get(name)
            .cloned()
            .ok_or_else(|| ConnectionError::UnknownCliPlugin {
                plugin: name.to_owned(),
            })
    }

    /// Registered names, sorted.
    ///
    /// ```
    /// use nos_connect::plugin_cli::CliPluginRegistry;
    /// assert_eq!(CliPluginRegistry::new().names().len(), 0);
    /// ```
    pub fn names(&self) -> Vec<&str> {
        self.plugins.keys().map(String::as_str).collect()
    }
}

/// Raw transport of a CLI session: bytes of a terminal. **Only the core owns it**; the plugin
/// does not see it. SSH (PTY) connection is done with the first real plugin, after v1.0;
/// in J5, the tests provide a fake device.
///
/// ```
/// use std::time::Duration;
/// use nos_connect::errors::ConnectionError;
/// use nos_connect::plugin_cli::TransportCli;
/// struct Empty;
/// impl TransportCli for Empty {
///     fn write(&mut self, _bytes: &[u8]) -> Result<(), ConnectionError> { Ok(()) }
///     fn read(&mut self, _timeout: Duration) -> Result<Vec<u8>, ConnectionError> { Ok(Vec::new()) }
/// }
/// let _t: Box<dyn TransportCli> = Box::new(Empty);
/// ```
pub trait TransportCli: Send {
    /// Writes bytes to the device.
    fn write(&mut self, bytes: &[u8]) -> Result<(), ConnectionError>;
    /// Reads the available bytes, waiting at most `timeout`; returns `TimeoutExceeded` if there are none,
    /// `ClosedSession` if the stream is finished.
    fn read(&mut self, timeout: Duration) -> Result<Vec<u8>, ConnectionError>;
}

/// Rules of the supervised session.
///
/// ```
/// use nos_connect::plugin_cli::CliSessionRules;
/// let r = CliSessionRules::by_default("#");
/// assert_eq!(r.prompt, "#");
/// assert_eq!(r.max_output_size, 16 * 1024 * 1024);
/// assert_eq!(r.line_max, 1024);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliSessionRules {
    /// End of the device prompt (`#`, `>`...): the response is finished when the **last complete line**
    /// of the output ends with it (anchored at the end of the line).
    pub prompt: String,
    /// Text of the paging prompt, or `None`.
    pub pagination: Option<String>,
    /// Text sent to skip a page (space by default).
    pub pagination_response: String,
    /// Timeout per command (30 s by default); at most [`COMMAND_TIMEOUT_CAP`].
    pub command_timeout: Duration,
    /// Maximum output size of a command (16 MiB); beyond that: `PluginCliError`
    /// ("output too large").
    pub max_output_size: usize,
    /// Maximum number of pages of a command (10,000); avoids endless paging.
    pub pages_max: usize,
    /// Maximum length of a sent line, in bytes (1,024).
    pub line_max: usize,
    /// Maximum number of lines of a plan, preamble included (10,000).
    pub max_lines_per_plan: usize,
    /// Maximum total duration of a write, from the first line to the last (10 min); once passed,
    /// any `send_line` is refused. It also bounds `wait_prompt`.
    pub write_deadline: Duration,
    /// Maximum duration of the rollback, **independent** of `write_deadline` and of the cancellation
    /// (2 min).
    pub rollback_deadline: Duration,
    /// Regular expressions (matched line by line on a command's response) that make a response a
    /// **refusal**: typically the `errors` of the CLI profile (`^% Invalid`, `^ERROR:`). The
    /// default error shape of the CLIs, a line starting with `%` followed by a space
    /// (`% Invalid input`, `% Incomplete command`), is always applied in addition. Anything else,
    /// such as `Enter configuration commands, one per line`, is harmless output.
    pub error_patterns: Vec<String>,
}

impl CliSessionRules {
    /// Default rules for a prompt.
    ///
    /// ```
    /// use nos_connect::plugin_cli::CliSessionRules;
    /// assert_eq!(CliSessionRules::by_default(">").pages_max, 10_000);
    /// ```
    pub fn by_default(prompt: &str) -> CliSessionRules {
        CliSessionRules {
            prompt: prompt.to_owned(),
            pagination: None,
            pagination_response: " ".to_owned(),
            command_timeout: Duration::from_secs(30),
            max_output_size: 16 * 1024 * 1024,
            pages_max: 10_000,
            line_max: 1024,
            max_lines_per_plan: 10_000,
            write_deadline: Duration::from_secs(600),
            rollback_deadline: Duration::from_secs(120),
            error_patterns: Vec::new(),
        }
    }

    /// Takes over a plugin's capabilities **while bounding them**:
    /// `command_timeout` = the smaller of the plugin's request and [`COMMAND_TIMEOUT_CAP`] (and
    /// never more than the current value if that one is smaller);
    /// `pagination` = that of the plugin. The other caps (`line_max`, `max_lines_per_plan`, `write_deadline`,
    /// `max_output_size`, `pages_max`) are **not** adjustable by a plugin.
    ///
    /// ```
    /// use std::time::Duration;
    /// use nos_connect::plugin_cli::{CliPluginCapabilities, RollbackCapabilities, CliSessionRules};
    /// let c = CliPluginCapabilities {
    ///     rollback: RollbackCapabilities::NoneValue,
    ///     prompt_pagination: None,
    ///     command_timeout: Duration::from_secs(86_400),
    ///     enter_config: Vec::new(),
    ///     validate: Vec::new(),
    ///     exit_config: Vec::new(),
    ///     secret_patterns: Vec::new(),
    /// };
    /// let r = CliSessionRules::by_default("#").with_capabilities(&c);
    /// assert_eq!(r.command_timeout, Duration::from_secs(30));
    /// ```
    pub fn with_capabilities(mut self, capabilities: &CliPluginCapabilities) -> CliSessionRules {
        self.command_timeout = self
            .command_timeout
            .min(capabilities.command_timeout)
            .min(COMMAND_TIMEOUT_CAP);
        self.pagination = capabilities.prompt_pagination.clone();
        self
    }
}

/// Shared cancellation flag: the server (shutdown, deadline) raises it, the session **checks** it at every
/// `send_line`.
///
/// ```
/// use nos_connect::plugin_cli::CliCancellation;
/// let a = CliCancellation::new_value();
/// let b = a.clone();
/// assert!(!b.is_cancelled());
/// a.cancel();
/// assert!(b.is_cancelled());
/// ```
#[derive(Debug, Clone, Default)]
pub struct CliCancellation {
    flag: Arc<AtomicBool>,
}

impl CliCancellation {
    /// Lowered flag.
    ///
    /// ```
    /// assert!(!nos_connect::plugin_cli::CliCancellation::new_value().is_cancelled());
    /// ```
    pub fn new_value() -> CliCancellation {
        CliCancellation::default()
    }

    /// Raises the flag (irreversible).
    ///
    /// ```
    /// let a = nos_connect::plugin_cli::CliCancellation::new_value();
    /// a.cancel();
    /// assert!(a.is_cancelled());
    /// ```
    pub fn cancel(&self) {
        self.flag.store(true, Ordering::SeqCst);
    }

    /// Is the flag raised?
    ///
    /// ```
    /// assert!(!nos_connect::plugin_cli::CliCancellation::new_value().is_cancelled());
    /// ```
    pub fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::SeqCst)
    }
}

/// Observes the lines **actually sent** by the session (proof of `BRIEF-SIG-1`: the test
/// compares what goes out with the displayed plan). Receives the **exact** line, possibly therefore a secret:
/// an observer must not log it.
///
/// ```
/// use nos_connect::plugin_cli::CliObserver;
/// struct Rien;
/// impl CliObserver for Rien {
///     fn was_sent(&self, _ligne: &str) {}
///     fn received_entry(&self, _taille: usize) {}
/// }
/// let _o: &dyn CliObserver = &Rien;
/// ```
pub trait CliObserver: Send + Sync {
    /// A line has just been written to the device (after all checks).
    fn was_sent(&self, line: &str);
    /// An output of `size` bytes (cleaned) has just been read.
    fn received_entry(&self, size: usize);
}

/// CLI session supervised by the core: implements [`SessionCli`]
/// on top of a [`TransportCli`]. Never panics, whatever bytes are
/// received (`s04`). `Debug` only displays counters.
///
/// ```no_run
/// use nos_connect::plugin_cli::{CliSessionRules, SupervisedCliSession, TransportCli};
/// # fn example(t: Box<dyn TransportCli>) {
/// let s = SupervisedCliSession::new_value(t, CliSessionRules::by_default("#"));
/// assert!(s.is_usable());
/// # }
/// ```
pub struct SupervisedCliSession {
    transport: Box<dyn TransportCli>,
    rules: CliSessionRules,
    usable: bool,
    cancellation: CliCancellation,
    log: Vec<String>,
    log_plan_start: usize,
    plan_imposed: Option<PlanCli>,
    observer: Option<Arc<dyn CliObserver>>,
    cursor_plan: usize,
    return_allowed: Vec<String>,
    cursor_return: usize,
    return_active: bool,
    validation_native_active: bool,
    native_validation_lines: Vec<String>,
    validation_native_max: usize,
    deadline: Option<Instant>,
    return_deadline: Option<Instant>,
    line_number: usize,
    error_regexes: Vec<regex::Regex>,
}

/// Default refusal shape: a line starting with `%` then a space (`% Invalid input detected`).
/// A syslog-style `%SYS-5-CONFIG_I: ...` notice has no space after the `%` and is not a refusal.
const DEFAULT_REFUSAL_PATTERN: &str = r"^\s*%\s+\S";

fn compile_refusal_patterns(rules: &CliSessionRules) -> Vec<regex::Regex> {
    std::iter::once(DEFAULT_REFUSAL_PATTERN)
        .chain(rules.error_patterns.iter().map(String::as_str))
        .filter_map(|pattern| {
            regex::RegexBuilder::new(pattern)
                .size_limit(1 << 20)
                .build()
                .ok()
        })
        .collect()
}

impl SupervisedCliSession {
    /// Creates the session (usable, no imposed plan, cancellation flag lowered).
    ///
    /// ```no_run
    /// # fn example(t: Box<dyn nos_connect::plugin_cli::TransportCli>) {
    /// let _s = nos_connect::plugin_cli::SupervisedCliSession::new_value(t, nos_connect::plugin_cli::CliSessionRules::by_default("#"));
    /// # }
    /// ```
    pub fn new_value(
        transport: Box<dyn TransportCli>,
        rules: CliSessionRules,
    ) -> SupervisedCliSession {
        let pagination_valid = !rules.pagination.as_ref().is_some_and(String::is_empty);
        let error_regexes = compile_refusal_patterns(&rules);
        SupervisedCliSession {
            transport,
            rules,
            usable: pagination_valid,
            cancellation: CliCancellation::new_value(),
            log: Vec::new(),
            log_plan_start: 0,
            plan_imposed: None,
            observer: None,
            cursor_plan: 0,
            return_allowed: Vec::new(),
            cursor_return: 0,
            return_active: false,
            validation_native_active: false,
            native_validation_lines: Vec::new(),
            validation_native_max: 0,
            deadline: None,
            return_deadline: None,
            line_number: 0,
            error_regexes,
        }
    }

    /// Attaches an observer of the sent lines.
    ///
    /// ```no_run
    /// # fn example(s: nos_connect::plugin_cli::SupervisedCliSession, o: std::sync::Arc<dyn nos_connect::plugin_cli::CliObserver>) {
    /// let s = s.with_observer(o);
    /// assert!(s.observer().is_some());
    /// # }
    /// ```
    pub fn with_observer(mut self, observer: Arc<dyn CliObserver>) -> SupervisedCliSession {
        self.observer = Some(observer);
        self
    }

    /// Observer attached, if there is one.
    ///
    /// ```no_run
    /// # fn example(s: &nos_connect::plugin_cli::SupervisedCliSession) -> bool { s.observer().is_some() }
    /// ```
    pub fn observer(&self) -> Option<&Arc<dyn CliObserver>> {
        self.observer.as_ref()
    }

    /// Rules in force.
    ///
    /// ```no_run
    /// # fn example(s: &nos_connect::plugin_cli::SupervisedCliSession) -> &str { &s.rules().prompt }
    /// ```
    pub fn rules(&self) -> &CliSessionRules {
        &self.rules
    }

    /// `false` after any error (except to send the allowed rollback lines) and after
    /// a cancellation.
    ///
    /// ```no_run
    /// # fn example(s: &nos_connect::plugin_cli::SupervisedCliSession) -> bool { s.is_usable() }
    /// ```
    pub fn is_usable(&self) -> bool {
        self.usable
    }

    /// Handle of this session's cancellation flag.
    ///
    /// ```no_run
    /// # fn example(s: &nos_connect::plugin_cli::SupervisedCliSession) { s.cancellation().cancel(); }
    /// ```
    pub fn cancellation(&self) -> &CliCancellation {
        &self.cancellation
    }

    /// Log of the lines **actually sent**, in order, exact lines (so never to be logged or displayed without
    /// [`mask_line`]).
    ///
    /// ```no_run
    /// # fn example(s: &nos_connect::plugin_cli::SupervisedCliSession) -> usize { s.log().len() }
    /// ```
    pub fn log(&self) -> &[String] {
        &self.log
    }

    /// Plan currently imposed, if there is one.
    ///
    /// ```no_run
    /// # fn example(s: &nos_connect::plugin_cli::SupervisedCliSession) -> bool { s.plan_imposed().is_some() }
    /// ```
    pub fn plan_imposed(&self) -> Option<&PlanCli> {
        self.plan_imposed.as_ref()
    }

    /// Imposes the plan: from now on, each sent line must be the **next** line of the plan
    /// (`plan.lines()`). Refused (`DeniedOperation`) if a plan is already in progress or if the plan
    /// exceeds `max_lines_per_plan`.
    ///
    /// ```no_run
    /// # fn example(s: &mut nos_connect::plugin_cli::SupervisedCliSession, p: nos_connect::plugin_cli::PlanCli) -> Result<(), nos_connect::errors::ConnectionError> {
    /// s.impose_plan(p)?;
    /// # Ok(()) }
    /// ```
    pub fn impose_plan(&mut self, plan: PlanCli) -> Result<(), ConnectionError> {
        if self.plan_imposed.is_some()
            || !self.usable
            || plan.lines().len() > self.rules.max_lines_per_plan
        {
            return Err(session_denial(
                "plan already imposed, session unusable or too many lines",
            ));
        }
        self.cursor_plan = 0;
        self.log_plan_start = self.log.len();
        self.return_allowed.clear();
        self.cursor_return = 0;
        self.return_active = false;
        self.deadline = Some(
            Instant::now()
                .checked_add(self.rules.write_deadline)
                .unwrap_or_else(Instant::now),
        );
        self.plan_imposed = Some(plan);
        Ok(())
    }

    /// Allows **rollback** lines (the only ones, in that order) after a failure. Refused if they
    /// exceed the session limits.
    ///
    /// ```no_run
    /// # fn example(s: &mut nos_connect::plugin_cli::SupervisedCliSession) -> Result<(), nos_connect::errors::ConnectionError> {
    /// s.authorize_rollback(vec!["no hostname r1".to_owned()])?;
    /// # Ok(()) }
    /// ```
    pub fn authorize_rollback(&mut self, lines: Vec<String>) -> Result<(), ConnectionError> {
        if self.usable
            || self.plan_imposed.is_none()
            || lines.is_empty()
            || lines.len() > self.rules.max_lines_per_plan
        {
            return Err(session_denial("rollback allowed only after a failure"));
        }
        if lines.iter().any(|l| !line_valid(l, self.rules.line_max)) {
            return Err(session_denial("invalid rollback line"));
        }
        self.return_allowed = lines;
        self.cursor_return = 0;
        self.return_active = true;
        self.return_deadline = Some(
            Instant::now()
                .checked_add(self.rules.rollback_deadline)
                .unwrap_or_else(Instant::now),
        );
        Ok(())
    }

    /// **Resynchronizes** after inconsistent output (prompt lost, truncated output): sends an empty line, reads up to an
    /// anchored prompt, discards everything before it. Failure: the session becomes
    /// unusable.
    ///
    /// ```no_run
    /// # fn example(s: &mut nos_connect::plugin_cli::SupervisedCliSession) -> Result<(), nos_connect::errors::ConnectionError> {
    /// s.resynchronize()?;
    /// # Ok(()) }
    /// ```
    pub fn resynchronize(&mut self) -> Result<(), ConnectionError> {
        if !self.usable {
            return Err(ConnectionError::ClosedSession);
        }
        self.transport.write(b"\n")?;
        let timeout = self.rules.command_timeout.min(Duration::from_secs(2));
        let deadline = Instant::now()
            .checked_add(timeout)
            .unwrap_or_else(Instant::now);
        let scan_size = self
            .rules
            .prompt
            .len()
            .saturating_add(256)
            .min(self.rules.max_output_size);
        let mut queue = Vec::new();
        for _ in 0..self.rules.pages_max {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                self.usable = false;
                return Err(ConnectionError::TimeoutExceeded {
                    operation: "cli".to_owned(),
                    duration: timeout,
                });
            }
            match self.transport.read(remaining) {
                Ok(bytes) => {
                    add_queue(&mut queue, &bytes, scan_size);
                    if prompt_at_end(&queue, &self.rules.prompt) {
                        return Ok(());
                    }
                }
                Err(e) => {
                    self.usable = false;
                    return Err(e);
                }
            }
        }
        self.usable = false;
        Err(plugin_error("", "resynchronization without prompt"))
    }

    /// Number of lines of the imposed plan actually sent so far (`enter` + `commands` + `validate` + `exit`).
    pub fn cursor_plan(&self) -> usize {
        self.cursor_plan
    }
}

impl std::fmt::Debug for SupervisedCliSession {
    /// Counters only: never a line or an output.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionCliSupervisee")
            .field("utilisable", &self.usable)
            .field("lignes_envoyees", &self.log.len())
            .finish_non_exhaustive()
    }
}

impl SessionCli for SupervisedCliSession {
    /// See [`SessionCli::send_line`]: checks (characters, length, plan, cancellation,
    /// deadline), sending, log, observer, cleanup, paging, anchored prompt, limits.
    fn send_line(&mut self, line: &str) -> Result<String, ConnectionError> {
        if !line_valid(line, self.rules.line_max)
            || (!self.usable && !self.return_active)
            || (self.cancellation.is_cancelled() && !self.return_active)
        {
            self.usable = false;
            return Err(session_denial(
                "invalid line, session unusable or cancellation requested",
            ));
        }
        let rollback = self.return_active;
        let expected = if rollback {
            self.return_allowed
                .get(self.cursor_return)
                .map(String::as_str)
        } else {
            self.plan_imposed
                .as_ref()
                .and_then(|p| line_plan(p, self.cursor_plan))
        };
        if self.plan_imposed.is_some() && expected != Some(line) && !self.validation_native_active {
            return Err(session_denial("line outside the imposed plan"));
        }
        if self.validation_native_active
            && self.native_validation_lines.len() >= self.validation_native_max
        {
            return Err(plugin_error("", "too many native validation lines"));
        }
        if rollback && expected.is_none() {
            self.return_active = false;
            self.usable = false;
            return Err(session_denial("rollback already completed"));
        }
        let deadline = if rollback {
            self.return_deadline
        } else {
            self.deadline
        };
        let remaining = deadline
            .map(|e| e.saturating_duration_since(Instant::now()))
            .unwrap_or(self.rules.write_deadline);
        if remaining.is_zero() {
            return Err(session_denial("write deadline exceeded"));
        }
        if let Err(e) = self.transport.write(format!("{line}\n").as_bytes()) {
            self.usable = false;
            return Err(e);
        }
        self.line_number = self.line_number.saturating_add(1);
        self.log.push(line.to_owned());
        if self.plan_imposed.is_none() && self.log.len() >= LOG_OUT_OF_PLAN_MAX {
            let to_remove = self.log.len() - LOG_OUT_OF_PLAN_TARGET;
            self.log.drain(..to_remove);
        }
        if self.validation_native_active {
            self.native_validation_lines.push(line.to_owned());
        }
        if rollback {
            self.cursor_return = self.cursor_return.saturating_add(1);
            if self.cursor_return == self.return_allowed.len() {
                self.return_active = false;
            }
        } else {
            self.cursor_plan = self.cursor_plan.saturating_add(1);
        }
        if let Some(o) = &self.observer {
            o.was_sent(line);
        }
        let waiting = self.rules.command_timeout.min(remaining);
        match self.read_response(line, waiting) {
            // A refusal is a response line matching the error patterns, not any response
            // containing a `%` and not any non-empty output: banners such as `Enter configuration
            // commands, one per line` or a `50% done` progress line are harmless.
            Ok(s)
                if s.lines()
                    .any(|l| self.error_regexes.iter().any(|r| r.is_match(l))) =>
            {
                self.usable = false;
                Err(ConnectionError::CliCommandRefused {
                    plugin: String::new(),
                    number_value: self.line_number,
                    line: mask_line(line, &[]),
                    response: truncate_characters(&mask_line(&s, &[]), 512),
                })
            }
            Ok(s) => Ok(s),
            Err(e) => {
                self.usable = false;
                Err(e)
            }
        }
    }

    /// See [`SessionCli::wait_prompt`].
    fn wait_prompt(&mut self, prompt: &str, timeout: Duration) -> Result<String, ConnectionError> {
        if prompt.is_empty() || !self.usable {
            return Err(ConnectionError::ClosedSession);
        }
        let deadline = if self.return_active {
            self.return_deadline
        } else {
            self.deadline
        };
        let remaining = deadline
            .map(|e| e.saturating_duration_since(Instant::now()))
            .unwrap_or(timeout);
        let timeout = timeout.min(self.rules.command_timeout).min(remaining);
        let wait_deadline = Instant::now()
            .checked_add(timeout)
            .unwrap_or_else(Instant::now);
        let mut buffer = Vec::new();
        let mut pages = 0usize;
        let scan_size = prompt
            .len()
            .max(self.rules.pagination.as_ref().map_or(0, String::len))
            .saturating_add(256)
            .min(self.rules.max_output_size);
        let mut queue = Vec::new();
        loop {
            let remaining = wait_deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() || buffer.len() >= self.rules.max_output_size {
                self.usable = false;
                return Err(ConnectionError::TimeoutExceeded {
                    operation: "cli".to_owned(),
                    duration: timeout.min(self.rules.command_timeout),
                });
            }
            let remaining_buf = self.rules.max_output_size.saturating_sub(buffer.len());
            let chunks = match self.transport.read(remaining) {
                Ok(b) => b,
                Err(e) => {
                    self.usable = false;
                    return Err(e);
                }
            };
            if chunks.is_empty() {
                self.usable = false;
                return Err(ConnectionError::ClosedSession);
            }
            if chunks.len() > remaining_buf {
                self.usable = false;
                return Err(plugin_error("", "output too large"));
            }
            add_queue(&mut queue, &chunks, scan_size);
            buffer.extend_from_slice(&chunks);
            if prompt_at_end(&queue, prompt) {
                break;
            }
            if let Some(page) = self.rules.pagination.as_ref()
                && contains_marker(&queue, page)
            {
                pages = pages.saturating_add(1);
                if pages > self.rules.pages_max {
                    self.usable = false;
                    return Err(plugin_error("", "too many pages"));
                }
                remove_marker(&mut queue, page);
                let page = self.rules.pagination_response.as_bytes();
                if self.transport.write(page).is_err() {
                    self.usable = false;
                    return Err(ConnectionError::ClosedSession);
                }
            }
        }
        if let Some(o) = &self.observer {
            o.received_entry(buffer.len());
        }
        let mut own = clean_output(&buffer);
        if let Some(pos) = own.find('\n')
            && own[..pos].trim_end() == prompt
        {
            own.drain(..=pos);
        }
        let echo = own.find('\n').map(|p| own[..p].trim());
        if echo.is_some_and(|e| e == self.log.last().map(String::as_str).unwrap_or(""))
            && let Some(pos) = own.find('\n')
        {
            own.drain(..=pos);
        }
        if let Some(page) = &self.rules.pagination {
            own = own.replace(page, "");
        }
        remove_last_prompt_line(&mut own, prompt);
        Ok(own)
    }
}

impl SupervisedCliSession {
    fn read_response(&mut self, line: &str, timeout: Duration) -> Result<String, ConnectionError> {
        let mut buffer = Vec::new();
        let mut pages = 0usize;
        let deadline = Instant::now()
            .checked_add(timeout)
            .unwrap_or_else(Instant::now);
        let scan_size = self
            .rules
            .prompt
            .len()
            .max(self.rules.pagination.as_ref().map_or(0, String::len))
            .saturating_add(256)
            .min(self.rules.max_output_size);
        let mut queue = Vec::new();
        loop {
            let remaining_time = deadline.saturating_duration_since(Instant::now());
            if remaining_time.is_zero() {
                return Err(ConnectionError::TimeoutExceeded {
                    operation: "cli".to_owned(),
                    duration: timeout,
                });
            }
            let remaining = self.rules.max_output_size.saturating_sub(buffer.len());
            let chunks = self.transport.read(remaining_time)?;
            if chunks.is_empty() {
                return Err(ConnectionError::ClosedSession);
            }
            if chunks.len() > remaining {
                return Err(plugin_error("", "output too large"));
            }
            add_queue(&mut queue, &chunks, scan_size);
            buffer.extend_from_slice(&chunks);
            if prompt_at_end(&queue, &self.rules.prompt) {
                break;
            }
            if let Some(page) = self.rules.pagination.as_ref()
                && contains_marker(&queue, page)
            {
                pages = pages.saturating_add(1);
                if pages > self.rules.pages_max {
                    return Err(plugin_error("", "too many pages"));
                }
                remove_marker(&mut queue, page);
                self.transport
                    .write(self.rules.pagination_response.as_bytes())?;
            }
        }
        if let Some(o) = &self.observer {
            o.received_entry(buffer.len());
        }
        let mut output = clean_output(&buffer);
        if let Some(p) = output.find('\n')
            && output[..p].trim() == line
        {
            output.drain(..=p);
        }
        if let Some(page) = &self.rules.pagination {
            output = output.replace(page, "");
        }
        remove_last_prompt_line(&mut output, &self.rules.prompt);
        Ok(output)
    }
}

/// Removes the whole last line when it ends with the recognized prompt.
fn remove_last_prompt_line(output: &mut String, prompt: &str) {
    // Same rules as `last_line`: trailing empty lines (for example an ANSI sequence after the prompt, removed by
    // the cleanup) do not hide the prompt line.
    let end = output.trim_end_matches(['\n', '\r']).len();
    let start = output[..end].rfind('\n').map_or(0, |position| position + 1);
    if output[start..end].ends_with(prompt) {
        output.truncate(start);
    }
}

fn plugin_error(plugin: &str, message: &str) -> ConnectionError {
    ConnectionError::PluginCliError {
        plugin: plugin.to_owned(),
        message: message.to_owned(),
    }
}

fn session_denial(reason: &str) -> ConnectionError {
    ConnectionError::DeniedOperation {
        reason: reason.to_owned(),
    }
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn line_valid(line: &str, maximum: usize) -> bool {
    line.len() <= maximum && line.chars().all(|c| !c.is_control() || c == '\t')
}

fn last_line(text: &str) -> Option<&str> {
    text.rsplit('\n').find(|l| !l.is_empty())
}

fn add_queue(queue: &mut Vec<u8>, bytes: &[u8], maximum: usize) {
    let maximum = maximum.max(1);
    if bytes.len() >= maximum {
        queue.clear();
        queue.extend_from_slice(&bytes[bytes.len() - maximum..]);
        return;
    }
    queue.extend_from_slice(bytes);
    if queue.len() > maximum {
        let start = queue.len() - maximum;
        queue.copy_within(start.., 0);
        queue.truncate(maximum);
    }
}

fn prompt_at_end(queue: &[u8], prompt: &str) -> bool {
    if queue.last() == Some(&b'\n') || prompt.is_empty() {
        return false;
    }
    let output = clean_output(queue);
    last_line(&output).is_some_and(|line| line.ends_with(prompt))
}

fn contains_marker(queue: &[u8], marker: &str) -> bool {
    !marker.is_empty()
        && queue
            .windows(marker.len())
            .any(|window| window == marker.as_bytes())
}

fn remove_marker(queue: &mut Vec<u8>, marker: &str) {
    if marker.is_empty() {
        return;
    }
    let size = marker.len();
    let mut start = 0;
    while start + size <= queue.len() {
        if queue[start..start + size] == *marker.as_bytes() {
            queue.drain(start..start + size);
        } else {
            start += 1;
        }
    }
}

fn authorize_output(
    session: &mut SupervisedCliSession,
    lines: &[String],
) -> Result<Vec<String>, ConnectionError> {
    if lines.is_empty() {
        session.return_active = false;
        return Ok(Vec::new());
    }
    session.authorize_rollback(lines.to_vec())?;
    Ok(lines.to_vec())
}

fn call_plugin<T>(
    plugin: &str,
    call: impl FnOnce() -> Result<T, ConnectionError>,
) -> Result<T, ConnectionError> {
    match catch_unwind(AssertUnwindSafe(call)) {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(ConnectionError::CliCommandRefused {
            plugin,
            number_value,
            line,
            response,
        })) => Err(ConnectionError::CliCommandRefused {
            plugin,
            number_value,
            line: mask_line(&line, &[]),
            response: truncate_characters(&mask_line(&response, &[]), 512),
        }),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(plugin_error(plugin, "plugin panic")),
    }
}

fn truncate_characters(text: &str, maximum: usize) -> String {
    text.chars().take(maximum).collect()
}

fn mask_error(error: ConnectionError, patterns: &[String]) -> ConnectionError {
    match error {
        ConnectionError::CliCommandRefused {
            plugin,
            number_value,
            line,
            response,
        } => ConnectionError::CliCommandRefused {
            plugin,
            number_value,
            line: mask_line(&line, patterns),
            response: truncate_characters(&mask_line(&response, patterns), 512),
        },
        ConnectionError::PluginCliError { plugin, message } => ConnectionError::PluginCliError {
            plugin,
            message: truncate_characters(&mask_line(&message, patterns), 512),
        },
        e => e,
    }
}

fn associate_plugin(error: ConnectionError, name: &str) -> ConnectionError {
    match error {
        ConnectionError::CliCommandRefused {
            plugin,
            number_value,
            line,
            response,
        } => ConnectionError::CliCommandRefused {
            plugin: if plugin.is_empty() {
                name.to_owned()
            } else {
                plugin
            },
            number_value,
            line,
            response,
        },
        e => e,
    }
}

/// Cleans terminal output: UTF-8 with replacement, ANSI sequences removed, control
/// characters removed except `\n` and `\t`, `\r` removed. Never panics, whatever the input.
///
/// ```no_run
/// use nos_connect::plugin_cli::clean_output;
/// assert_eq!(clean_output(b"\x1b[31mok\x1b[0m\r\n"), "ok\n");
/// ```
pub fn clean_output(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let mut outcome = String::with_capacity(text.len().min(16 * 1024 * 1024));
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if chars.peek() == Some(&'[') {
                chars.next();
                for x in chars.by_ref() {
                    if ('@'..='~').contains(&x) {
                        break;
                    }
                }
            } else if chars.peek() == Some(&']') {
                chars.next();
                while let Some(x) = chars.next() {
                    if x == '\u{7}' {
                        break;
                    }
                    if x == '\x1b' && chars.peek() == Some(&'\\') {
                        chars.next();
                        break;
                    }
                }
            }
            continue;
        }
        if c == '\r' {
            continue;
        }
        if c == '\n' || c == '\t' || !c.is_control() {
            outcome.push(c);
        }
    }
    outcome
}

/// Default keywords after which a value is secret.
///
/// ```
/// assert!(nos_connect::plugin_cli::DEFAULT_SECRET_WORDS.contains(&"password"));
/// ```
pub const DEFAULT_SECRET_WORDS: [&str; 5] = ["password", "secret", "key", "community", "token"];

/// Cap on the log of exchanges outside the plan.
const LOG_OUT_OF_PLAN_MAX: usize = 20_000;
/// Threshold at which old lines are discarded in batches.
const LOG_OUT_OF_PLAN_TARGET: usize = LOG_OUT_OF_PLAN_MAX / 2;

/// Masks secret values of a command before logging or error: **everything
/// that follows** a keyword (`DEFAULT_SECRET_WORDS` and `additional_patterns`, case-insensitive), **up to the
/// end of the line**, becomes `***` (a secret may count several words: `password 7 0822455D0A16`).
///
/// ```no_run
/// use nos_connect::plugin_cli::mask_line;
/// assert_eq!(mask_line("username admin password 7 0822455D0A16", &[]), "username admin password ***");
/// assert_eq!(mask_line("enable use-vrf x", &["enable".to_owned()]), "enable ***");
/// ```
pub fn mask_line(line: &str, additional_patterns: &[String]) -> String {
    let words = DEFAULT_SECRET_WORDS
        .iter()
        .map(|s| (*s).to_owned())
        .chain(additional_patterns.iter().cloned());
    let mut cut = None;
    for word in words {
        if word.is_empty() {
            continue;
        }
        let word = word.as_bytes();
        for (pos, _) in line.char_indices() {
            let Some(end) = pos.checked_add(word.len()) else {
                continue;
            };
            if end > line.len() || !line.is_char_boundary(end) {
                continue;
            }
            if !line.as_bytes()[pos..end].eq_ignore_ascii_case(word) {
                continue;
            }
            let prior = line[..pos]
                .chars()
                .next_back()
                .is_none_or(char::is_whitespace);
            let after = line[end..]
                .chars()
                .next()
                .is_none_or(|c| c.is_whitespace() || c == '=');
            if prior && after {
                cut = Some(cut.map_or(pos, |c: usize| c.min(pos)));
                break;
            }
        }
    }
    match cut {
        Some(pos) => {
            let mut word_end = pos;
            while let Some(c) = line[word_end..].chars().next() {
                if c.is_whitespace() || c == '=' {
                    break;
                }
                word_end += c.len_utf8();
            }
            format!("{} ***", line[..word_end].trim_end())
        }
        None => line.to_owned(),
    }
}

/// What happened during a successful CLI write.
///
/// ```
/// use nos_connect::plugin_cli::CliApplicationReport;
/// let r = CliApplicationReport::default();
/// assert!(r.plan.commands.is_empty());
/// ```
#[derive(Clone, Default, PartialEq, Eq)]
pub struct CliApplicationReport {
    /// The displayed plan, preamble and validation included.
    pub plan: PlanCli,
    /// Number of lines **actually sent** (counted by the session, not by the plugin).
    pub parts: usize,
}

impl std::fmt::Debug for CliApplicationReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RapportApplicationCli")
            .field("plan", &self.plan)
            .field("parties", &self.parts)
            .finish()
    }
}

/// Builds the displayed plan of a plugin (panic isolation):
/// `enter_config`, commands, `validate`, `exit_config`. Checks each line (no control
/// character, length and count bounded by `rules`).
///
/// # Errors
///
/// [`ConnectionError::PluginCliError`] (panic, forbidden line, too many lines): nothing
/// was sent, effect `Unchanged`.
///
/// ```no_run
/// # fn example(p: &dyn nos_connect::plugin_cli::PluginCli, d: &nos_data::diff::Difference) -> Result<(), nos_connect::errors::ConnectionError> {
/// let rules = nos_connect::plugin_cli::CliSessionRules::by_default("#");
/// let plan = nos_connect::plugin_cli::build_cli_plan(p, d, &rules)?;
/// println!("{} line(s)", plan.lines().len());
/// # Ok(()) }
/// ```
pub fn build_cli_plan(
    plugin: &dyn PluginCli,
    diff: &Difference,
    rules: &CliSessionRules,
) -> Result<PlanCli, ConnectionError> {
    let name = call_plugin("plugin-cli", || Ok(plugin.name().to_owned()))?;
    let capabilities = match catch_unwind(AssertUnwindSafe(|| plugin.capabilities())) {
        Ok(c) => c,
        Err(_) => {
            return Err(plugin_error(&name, "panic while reading capabilities"));
        }
    };
    build_cli_plan_with_capabilities(plugin, diff, rules, &name, capabilities).map_err(|(e, _)| e)
}

fn build_cli_plan_with_capabilities(
    plugin: &dyn PluginCli,
    diff: &Difference,
    rules: &CliSessionRules,
    name: &str,
    capabilities: CliPluginCapabilities,
) -> Result<PlanCli, (ConnectionError, bool)> {
    let commands = match catch_unwind(AssertUnwindSafe(|| plugin.compute_commands(diff))) {
        Ok(Ok(commands)) => commands,
        Ok(Err(error)) => {
            return Err((mask_error(error, &capabilities.secret_patterns), false));
        }
        Err(_) => return Err((plugin_error(name, "plugin panic"), true)),
    };
    let plan = PlanCli {
        enter: capabilities.enter_config,
        commands,
        validate: capabilities.validate,
        exit: capabilities.exit_config,
    };
    if plan.lines().len() > rules.max_lines_per_plan
        || plan.lines().iter().any(|l| !line_valid(l, rules.line_max))
    {
        return Err((
            plugin_error(name, "invalid plan or exceeds session limits"),
            false,
        ));
    }
    Ok(plan)
}

/// Reads the configuration through the plugin, with panic isolation and validation of the rendered tree
/// (`l01`, `l02`, `s02`).
///
/// ```no_run
/// # fn example(p: &dyn nos_connect::plugin_cli::PluginCli, s: &mut nos_connect::plugin_cli::SupervisedCliSession, c: &std::sync::Arc<nos_yang::context::YangContext>) -> Result<(), nos_connect::errors::ConnectionError> {
/// let tree = nos_connect::plugin_cli::read_isolated_config(p, s, c)?;
/// println!("{}", tree.size());
/// # Ok(()) }
/// ```
pub fn read_isolated_config(
    plugin: &dyn PluginCli,
    session: &mut SupervisedCliSession,
    context: &Arc<YangContext>,
) -> Result<DataTree, ConnectionError> {
    if !session.usable {
        return Err(ConnectionError::ClosedSession);
    }
    let name = match call_plugin("plugin-cli", || Ok(plugin.name().to_owned())) {
        Ok(n) => n,
        Err(e) => {
            session.usable = false;
            return Err(e);
        }
    };
    let capabilities = match catch_unwind(AssertUnwindSafe(|| plugin.capabilities())) {
        Ok(c) => c,
        Err(_) => {
            session.usable = false;
            return Err(plugin_error(&name, "panic while reading capabilities"));
        }
    };
    let tree = match catch_unwind(AssertUnwindSafe(|| plugin.read_config(session, context))) {
        Ok(Ok(a)) => a,
        Ok(Err(e)) => {
            return Err(mask_error(e, &capabilities.secret_patterns));
        }
        Err(_) => {
            session.usable = false;
            return Err(plugin_error(&name, "panic while reading"));
        }
    };
    if tree.fingerprint_schema() != context.fingerprint() {
        return Err(ConnectionError::Data(
            nos_data::errors::DataError::SchemaDifferent {
                expected: context.fingerprint(),
                found: tree.fingerprint_schema(),
            },
        ));
    }
    nos_data::validation::validate_complete(&tree, &Default::default())
        .map_err(|e| ConnectionError::Data(nos_data::errors::DataError::Validation(e)))?;
    Ok(tree)
}

/// Applies `diff` through the plugin: cycle described in the module documentation (imposed plan, sending,
/// validation, rollback with the lines actually sent). `device` is used for errors.
///
/// Errors and effects: plan refused before sending: `PluginCliError`
/// (`Unchanged`); failure then successful rollback: `CliApplicationCancelled` (`Unchanged`);
/// failure without rollback or failed rollback: `DeviceDesynchronized`
/// (`Uncertain`). `CliCommandRefused.response` is masked by [`mask_line`] and bounded.
///
/// ```no_run
/// # fn example(p: &dyn nos_connect::plugin_cli::PluginCli, s: &mut nos_connect::plugin_cli::SupervisedCliSession, d: &nos_data::diff::Difference) -> Result<(), nos_connect::errors::ConnectionError> {
/// let report = nos_connect::plugin_cli::apply_with_return(p, s, d, "sw1")?;
/// println!("{} line(s) sent", report.parts);
/// # Ok(()) }
/// ```
pub fn apply_with_return(
    plugin: &dyn PluginCli,
    session: &mut SupervisedCliSession,
    diff: &Difference,
    device: &str,
) -> Result<CliApplicationReport, ConnectionError> {
    if !session.usable {
        return Err(ConnectionError::ClosedSession);
    }
    let name = match call_plugin("plugin-cli", || Ok(plugin.name().to_owned())) {
        Ok(n) => n,
        Err(e) => {
            session.usable = false;
            return Err(e);
        }
    };
    let capabilities = match catch_unwind(AssertUnwindSafe(|| plugin.capabilities())) {
        Ok(c) => c,
        Err(_) => {
            session.usable = false;
            return Err(plugin_error(&name, "panic while reading capabilities"));
        }
    };
    let mut plan = match build_cli_plan_with_capabilities(
        plugin,
        diff,
        &session.rules,
        &name,
        capabilities.clone(),
    ) {
        Ok(plan) => plan,
        Err((error, panic)) => {
            if panic {
                session.usable = false;
            }
            return Err(error);
        }
    };
    if plan.commands.is_empty() {
        return Ok(CliApplicationReport { plan, parts: 0 });
    }
    session.impose_plan(plan.clone())?;
    let log_start = session.log_plan_start;
    let mut outcome: Result<(), ConnectionError> = Ok(());
    for line in &plan.enter {
        if let Err(e) = session.send_line(line) {
            outcome = Err(e);
            break;
        }
    }
    if outcome.is_ok() {
        outcome = match catch_unwind(AssertUnwindSafe(|| plugin.apply(session, &plan.commands))) {
            Ok(r) => r.map_err(|e| mask_error(e, &capabilities.secret_patterns)),
            Err(_) => {
                session.usable = false;
                Err(plugin_error(&name, "panic while applying"))
            }
        };
    }
    let mut validation_native_succeeded = false;
    if outcome.is_ok() && capabilities.rollback == RollbackCapabilities::NativeCommit {
        let before_validation = session.log.len();
        session.validation_native_active = true;
        session.native_validation_lines.clear();
        session.validation_native_max = session.rules.max_lines_per_plan.saturating_sub(
            plan.enter.len() + plan.commands.len() + plan.validate.len() + plan.exit.len(),
        );
        outcome = match catch_unwind(AssertUnwindSafe(|| plugin.validate_native(session))) {
            Ok(r) => {
                validation_native_succeeded = r.is_ok();
                r
            }
            Err(_) => Err(plugin_error(&name, "panic while native validation")),
        };
        session.validation_native_active = false;
        let native_lines = std::mem::take(&mut session.native_validation_lines);
        if !native_lines.is_empty() {
            plan.validate.splice(0..0, native_lines.clone());
            if let Some(plan_imposed) = session.plan_imposed.as_mut() {
                plan_imposed.validate.splice(0..0, native_lines);
            }
        }
        if session.log.len() > before_validation && outcome.is_err() {
            validation_native_succeeded = true;
        }
    }
    if outcome.is_ok() {
        for line in &capabilities.validate {
            if let Err(e) = session.send_line(line) {
                outcome = Err(e);
                break;
            }
        }
    }
    if outcome.is_ok() {
        for line in &plan.exit {
            if let Err(e) = session.send_line(line) {
                outcome = Err(e);
                break;
            }
        }
    }
    if outcome.is_ok() && session.cursor_plan != plan.lines().len() {
        outcome = Err(plugin_error(&name, "incomplete CLI cycle"));
    }
    if outcome.is_ok() {
        let parts = session.log.len().saturating_sub(log_start);
        session.plan_imposed = None;
        return Ok(CliApplicationReport { plan, parts });
    }
    let cause = outcome
        .err()
        .unwrap_or_else(|| plugin_error(&name, "CLI failure"));
    let cause = associate_plugin(cause, &name);
    session.usable = false;
    let write_parts = session.log.len().saturating_sub(log_start);
    if write_parts == 0 {
        session.plan_imposed = None;
        return Err(mask_error(cause, &capabilities.secret_patterns));
    }

    let command_parts = session
        .cursor_plan
        .saturating_sub(plan.enter.len())
        .min(plan.commands.len());
    let lines_parts = plan
        .commands
        .iter()
        .take(command_parts)
        .cloned()
        .collect::<Vec<_>>();
    let validation_line_sent = !plan.validate.is_empty()
        && session.cursor_plan > plan.enter.len().saturating_add(plan.commands.len());
    let after_validation = validation_native_succeeded || validation_line_sent;
    let rollback = match capabilities.rollback {
        RollbackCapabilities::NoneValue => Err(()),
        RollbackCapabilities::NativeCommit => {
            if after_validation || matches!(cause, ConnectionError::TimeoutExceeded { .. }) {
                Err(())
            } else {
                let lines_abandoned =
                    catch_unwind(AssertUnwindSafe(|| plugin.lines_abandoned_native()))
                        .unwrap_or_default();
                if lines_abandoned.is_empty()
                    || session.authorize_rollback(lines_abandoned).is_err()
                {
                    Err(())
                } else {
                    match catch_unwind(AssertUnwindSafe(|| plugin.abandon_native(session))) {
                        Ok(Ok(())) if session.cursor_return == session.return_allowed.len() => {
                            Ok(())
                        }
                        _ => Err(()),
                    }
                }
            }
        }
        RollbackCapabilities::InverseCommands => {
            if lines_parts.is_empty() {
                Err(())
            } else {
                match catch_unwind(AssertUnwindSafe(|| {
                    plugin.paired_inverse_commands(diff, &lines_parts)
                })) {
                    Ok(Ok(pairs))
                        if pairs.len() == lines_parts.len()
                            && !pairs.is_empty()
                            && pairs
                                .iter()
                                .map(|(source, _)| source.as_str())
                                .eq(lines_parts.iter().rev().map(String::as_str)) =>
                    {
                        let lines = pairs
                            .into_iter()
                            .map(|(_, inverse)| inverse)
                            .collect::<Vec<_>>();
                        if session.authorize_rollback(lines.clone()).is_err()
                            || lines
                                .iter()
                                .try_for_each(|l| session.send_line(l).map(|_| ()))
                                .is_err()
                            || session.cursor_return != session.return_allowed.len()
                        {
                            Err(())
                        } else if after_validation {
                            if session.authorize_rollback(plan.validate.clone()).is_err()
                                || plan
                                    .validate
                                    .iter()
                                    .try_for_each(|l| session.send_line(l).map(|_| ()))
                                    .is_err()
                                || session.cursor_return != session.return_allowed.len()
                            {
                                Err(())
                            } else {
                                Ok(())
                            }
                        } else {
                            Ok(())
                        }
                    }
                    _ => Err(()),
                }
            }
        }
    };
    if rollback.is_ok() {
        let output_ok = match authorize_output(session, &plan.exit) {
            Ok(output) => {
                output
                    .iter()
                    .try_for_each(|l| session.send_line(l).map(|_| ()))
                    .is_ok()
                    && session.cursor_return == session.return_allowed.len()
            }
            Err(_) => false,
        };
        if !output_ok || after_validation {
            session.usable = false;
            session.return_active = false;
            session.plan_imposed = None;
            return Err(ConnectionError::DeviceDesynchronized {
                device: device.to_owned(),
                reason: if after_validation {
                    "failure after validation; state uncertain"
                } else {
                    "exit failure after rollback"
                }
                .to_owned(),
            });
        }
        session.usable = false;
        session.return_active = false;
        session.plan_imposed = None;
        Err(ConnectionError::CliApplicationCancelled {
            plugin: name,
            cause: Box::new(mask_error(cause, &capabilities.secret_patterns)),
        })
    } else {
        session.usable = false;
        session.return_active = false;
        Err(ConnectionError::DeviceDesynchronized {
            device: device.to_owned(),
            reason: "CLI failure without confirmed rollback".to_owned(),
        })
    }
}

#[cfg(test)]
mod review_tests {
    use super::*;
    use nos_data::diff::diff;
    use nos_data::path::DataPath;
    use nos_data::tree::DataTree;
    use nos_yang::context::{ContextBuilder, FormatSource};
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    const YANG: &str = r#"module t-cli { yang-version 1.1; namespace "urn:t-cli"; prefix t; container c { leaf host { type string; } } }"#;

    // exigence: BRIEF-TEST-7
    #[test]
    fn t21_prompt_followed_by_empty_lines_removed() {
        // An ANSI sequence after the prompt, removed by the cleanup, leaves an empty line at
        // the end of the output: the prompt line must still be removed (as `last_line` recognizes it).
        let mut output = "set host edge\nsw1#\n".to_owned();
        remove_last_prompt_line(&mut output, "#");
        assert_eq!(output, "set host edge\n");
        let mut output = "sw1#\r\n\n".to_owned();
        remove_last_prompt_line(&mut output, "#");
        assert_eq!(output, "");
        // A real answer without a prompt at the end stays intact.
        let mut output = "% Invalid input\n".to_owned();
        remove_last_prompt_line(&mut output, "#");
        assert_eq!(output, "% Invalid input\n");
        assert_eq!(last_line("set host edge\nsw1#\n"), Some("sw1#"));
    }

    struct Wire {
        writes: Arc<Mutex<Vec<String>>>,
        replies: VecDeque<Vec<u8>>,
        fail_line: Option<String>,
        refused_line: Option<String>,
        split_page: bool,
    }

    impl TransportCli for Wire {
        fn write(&mut self, bytes: &[u8]) -> Result<(), ConnectionError> {
            let line = String::from_utf8_lossy(bytes)
                .trim_end_matches(['\r', '\n'])
                .to_owned();
            self.writes.lock().unwrap().push(line.clone());
            if self.fail_line.as_deref() == Some(&line) {
                return Err(ConnectionError::ClosedSession);
            }
            if self.split_page && line == "show" {
                self.replies.push_back(b"show\r\noutput--Mo".to_vec());
                self.replies.push_back(b"re--still".to_vec());
            } else if self.split_page && bytes == b" " {
                self.replies.push_back(b"continued\r\n#".to_vec());
            } else if self.refused_line.as_deref() == Some(&line) {
                self.replies
                    .push_back(format!("{line}\r\n% rejected\r\n#").into_bytes());
            } else {
                self.replies.push_back(format!("{line}\r\n#").into_bytes());
            }
            Ok(())
        }

        fn read(&mut self, _timeout: Duration) -> Result<Vec<u8>, ConnectionError> {
            self.replies
                .pop_front()
                .ok_or(ConnectionError::ClosedSession)
        }
    }

    #[derive(Clone, Copy)]
    enum ApplyMode {
        Succeeds,
        FailureAfterSend,
    }

    struct PluginTest {
        mode: ApplyMode,
        returned: RollbackCapabilities,
        validate: Vec<String>,
        inverse_empty: bool,
        panic_capacities: bool,
        panic_calculation: bool,
        calculation_error: bool,
        panic_validation: bool,
        commit_validation_failed: bool,
        commit_validation_succeeded: bool,
        read_error: bool,
    }

    impl PluginTest {
        fn new(returned: RollbackCapabilities) -> Self {
            Self {
                mode: ApplyMode::Succeeds,
                returned,
                validate: Vec::new(),
                inverse_empty: false,
                panic_capacities: false,
                panic_calculation: false,
                calculation_error: false,
                panic_validation: false,
                commit_validation_failed: false,
                commit_validation_succeeded: false,
                read_error: false,
            }
        }

        fn capabilities_fixtures(&self) -> CliPluginCapabilities {
            CliPluginCapabilities {
                rollback: self.returned,
                prompt_pagination: Some("--More--".to_owned()),
                command_timeout: Duration::from_secs(1),
                enter_config: vec!["begin".to_owned()],
                validate: self.validate.clone(),
                exit_config: vec!["end".to_owned()],
                secret_patterns: vec!["credential".to_owned()],
            }
        }
    }

    impl PluginCli for PluginTest {
        fn name(&self) -> &str {
            "revue-test"
        }
        fn modules_yang(&self) -> &[ModuleYang] {
            &[]
        }
        fn read_config(
            &self,
            session: &mut dyn SessionCli,
            context: &Arc<YangContext>,
        ) -> Result<DataTree, ConnectionError> {
            session.send_line("show")?;
            if self.read_error {
                return Err(plugin_error("revue-test", "credential=hunter2"));
            }
            Ok(DataTree::new(Arc::clone(context)))
        }
        fn compute_commands(&self, _diff: &Difference) -> Result<Vec<String>, ConnectionError> {
            assert!(!self.panic_calculation, "panic during calculer_commandes");
            if self.calculation_error {
                return Err(plugin_error(
                    "revue-test",
                    &format!("credential={} tail", "x".repeat(800)),
                ));
            }
            Ok(vec!["set host edge".to_owned()])
        }
        fn apply(
            &self,
            session: &mut dyn SessionCli,
            commands: &[String],
        ) -> Result<(), ConnectionError> {
            match self.mode {
                ApplyMode::FailureAfterSend => {
                    session.send_line(&commands[0])?;
                    Err(plugin_error("revue-test", "failure after send"))
                }
                ApplyMode::Succeeds => {
                    for line in commands {
                        session.send_line(line)?;
                    }
                    Ok(())
                }
            }
        }
        fn capabilities(&self) -> CliPluginCapabilities {
            assert!(!self.panic_capacities, "test panic in capacites");
            self.capabilities_fixtures()
        }
        fn inverse_commands(
            &self,
            _diff: &Difference,
            applied_all: &[String],
        ) -> Result<Vec<String>, ConnectionError> {
            if self.inverse_empty {
                Ok(Vec::new())
            } else {
                Ok(applied_all.iter().map(|_| "undo host".to_owned()).collect())
            }
        }
        fn validate_native(&self, session: &mut dyn SessionCli) -> Result<(), ConnectionError> {
            assert!(!self.panic_validation, "test panic in valider_natif");
            if self.commit_validation_failed {
                session.send_line("commit")?;
                return Err(plugin_error("revue-test", "failure after commit"));
            }
            if self.commit_validation_succeeded {
                session.send_line("commit")?;
            }
            Ok(())
        }
        fn abandon_native(&self, session: &mut dyn SessionCli) -> Result<(), ConnectionError> {
            session.send_line("abort")?;
            Ok(())
        }
        fn lines_abandoned_native(&self) -> Vec<String> {
            vec!["abort".to_owned()]
        }
    }

    fn context() -> Arc<YangContext> {
        Arc::new(
            ContextBuilder::new()
                .add_module_text(YANG, FormatSource::Yang)
                .unwrap()
                .compile()
                .unwrap(),
        )
    }

    fn difference_not_empty(ctx: &Arc<YangContext>) -> Difference {
        let path = DataPath::parse("/t-cli:c/host").unwrap();
        let before = DataTree::new(Arc::clone(ctx));
        let mut after = DataTree::new(Arc::clone(ctx));
        after.define_text(&path, "edge").unwrap();
        diff(&before, &after).unwrap()
    }

    fn session(fail_line: Option<&str>) -> (SupervisedCliSession, Arc<Mutex<Vec<String>>>) {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let transport = Wire {
            writes: Arc::clone(&writes),
            replies: VecDeque::new(),
            fail_line: fail_line.map(str::to_owned),
            refused_line: None,
            split_page: false,
        };
        (
            SupervisedCliSession::new_value(Box::new(transport), CliSessionRules::by_default("#")),
            writes,
        )
    }

    struct WirePrompts {
        writes: Arc<Mutex<Vec<String>>>,
        prompts: VecDeque<String>,
        replies: VecDeque<Vec<u8>>,
        refused_line: Option<String>,
    }

    impl TransportCli for WirePrompts {
        fn write(&mut self, bytes: &[u8]) -> Result<(), ConnectionError> {
            let line = String::from_utf8_lossy(bytes)
                .trim_end_matches(['\r', '\n'])
                .to_owned();
            self.writes.lock().unwrap().push(line.clone());
            let prompt = self
                .prompts
                .pop_front()
                .unwrap_or_else(|| "sw1#".to_owned());
            let content = if self.refused_line.as_deref() == Some(&line) {
                "% Invalid input"
            } else {
                ""
            };
            self.replies
                .push_back(format!("{line}\r\n{content}\r\n{prompt}").into_bytes());
            Ok(())
        }

        fn read(&mut self, _timeout: Duration) -> Result<Vec<u8>, ConnectionError> {
            self.replies
                .pop_front()
                .ok_or(ConnectionError::ClosedSession)
        }
    }

    // exigence: BRIEF-PROD-4, BRIEF-TEST-6
    #[test]
    fn t01_failure_after_native_validation_is_uncertain() {
        let ctx = context();
        let diff = difference_not_empty(&ctx);
        let mut plugin = PluginTest::new(RollbackCapabilities::NativeCommit);
        plugin.validate = vec!["commit".to_owned()];
        let (mut session, writes) = session(Some("end"));
        let err = apply_with_return(&plugin, &mut session, &diff, "sw1").unwrap_err();
        assert!(matches!(err, ConnectionError::DeviceDesynchronized { .. }));
        assert_eq!(err.effect_writing(), crate::errors::WriteEffect::Uncertain);
        assert!(!session.is_usable());
        assert!(writes.lock().unwrap().contains(&"commit".to_owned()));
    }

    // exigence: BRIEF-PROD-4, BRIEF-TEST-6
    #[test]
    fn t02_reverse_empty_does_not_prove_return() {
        let ctx = context();
        let diff = difference_not_empty(&ctx);
        let mut plugin = PluginTest::new(RollbackCapabilities::InverseCommands);
        plugin.mode = ApplyMode::FailureAfterSend;
        plugin.inverse_empty = true;
        let (mut session, writes) = session(None);
        let err = apply_with_return(&plugin, &mut session, &diff, "sw1").unwrap_err();
        assert!(matches!(err, ConnectionError::DeviceDesynchronized { .. }));
        assert!(writes.lock().unwrap().contains(&"set host edge".to_owned()));
        assert!(!writes.lock().unwrap().contains(&"end".to_owned()));
        assert!(!session.is_usable());
    }

    // exigence: BRIEF-PROD-4, BRIEF-TEST-6
    #[test]
    fn t03_output_failure_after_reverse_is_signaled() {
        let ctx = context();
        let diff = difference_not_empty(&ctx);
        let plugin = PluginTest::new(RollbackCapabilities::InverseCommands);
        let (mut session, writes) = {
            let writes = Arc::new(Mutex::new(Vec::new()));
            let transport = Wire {
                writes: Arc::clone(&writes),
                replies: VecDeque::new(),
                fail_line: None,
                refused_line: Some("end".to_owned()),
                split_page: false,
            };
            (
                SupervisedCliSession::new_value(
                    Box::new(transport),
                    CliSessionRules::by_default("#"),
                ),
                writes,
            )
        };
        let err = apply_with_return(&plugin, &mut session, &diff, "sw1").unwrap_err();
        assert!(matches!(err, ConnectionError::DeviceDesynchronized { .. }));
        assert!(writes.lock().unwrap().contains(&"undo host".to_owned()));
        assert_eq!(
            writes
                .lock()
                .unwrap()
                .iter()
                .filter(|line| line.as_str() == "end")
                .count(),
            2
        );
        assert!(!session.is_usable());
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn t04_read_error_and_debug_mask_secrets_without_unicode_panic() {
        let unicode = std::panic::catch_unwind(|| mask_line("İİ password éhunter", &[]));
        assert!(unicode.is_ok());
        assert_eq!(mask_line("password=hunter2 token abc", &[]), "password ***");
        let ctx = context();
        let plugin = PluginTest {
            read_error: true,
            ..PluginTest::new(RollbackCapabilities::NoneValue)
        };
        let (mut session, _) = session(None);
        let err = read_isolated_config(&plugin, &mut session, &ctx).unwrap_err();
        assert!(!format!("{err:?}").contains("hunter2"));
        let plan = PlanCli {
            enter: Vec::new(),
            commands: vec!["set credential=hunter2".to_owned()],
            validate: Vec::new(),
            exit: Vec::new(),
        };
        assert!(
            !format!(
                "{:?}",
                CliApplicationReport {
                    plan: plan.clone(),
                    parts: 1
                }
            )
            .contains("hunter2")
        );
        assert_eq!(
            plan.display_masked(&["credential".to_owned()]).commands,
            vec!["set credential ***"]
        );
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn t05_panic_capacities_makes_session_unusable() {
        let ctx = context();
        let diff = difference_not_empty(&ctx);
        let plugin = PluginTest {
            panic_capacities: true,
            ..PluginTest::new(RollbackCapabilities::NoneValue)
        };
        let (mut session, _) = session(None);
        let err = apply_with_return(&plugin, &mut session, &diff, "sw1").unwrap_err();
        assert!(matches!(err, ConnectionError::PluginCliError { .. }));
        assert!(!session.is_usable());
        let read = read_isolated_config(&plugin, &mut session, &ctx);
        assert!(matches!(read, Err(ConnectionError::ClosedSession)));
    }

    // exigence: BRIEF-TEST-7, BRIEF-PROD-4
    #[test]
    fn t06_prompt_complete_and_fragmented_pagination() {
        assert!(!prompt_at_end(b"output\n#\n", "#"));
        assert!(prompt_at_end(b"prefix#", "#"));
        assert!(prompt_at_end(b"sw1#", "#"));
        assert!(prompt_at_end(b"r1(config)#", "#"));
        assert!(prompt_at_end(b"output\n#", "#"));
        let mut queue = b"text--Mo".to_vec();
        add_queue(&mut queue, b"re--still", 32);
        assert!(contains_marker(&queue, "--More--"));
        remove_marker(&mut queue, "--More--");
        assert!(!contains_marker(&queue, "--More--"));
        let writes = Arc::new(Mutex::new(Vec::new()));
        let transport = Wire {
            writes: Arc::clone(&writes),
            replies: VecDeque::new(),
            fail_line: None,
            refused_line: None,
            split_page: true,
        };
        let rules = CliSessionRules {
            pagination: Some("--More--".to_owned()),
            pagination_response: " ".to_owned(),
            ..CliSessionRules::by_default("#")
        };
        let mut supervised = SupervisedCliSession::new_value(Box::new(transport), rules);
        let output = supervised.send_line("show").unwrap();
        assert!(output.contains("continued"), "{output:?}");
        assert_eq!(
            writes
                .lock()
                .unwrap()
                .iter()
                .filter(|l| l.as_str() == " ")
                .count(),
            1
        );
        let (session, _) = session(None);
        assert!(session.is_usable());
        let (session_vide, _) = {
            let writes = Arc::new(Mutex::new(Vec::new()));
            let transport = Wire {
                writes: Arc::clone(&writes),
                replies: VecDeque::new(),
                fail_line: None,
                refused_line: None,
                split_page: false,
            };
            let rules = CliSessionRules {
                pagination: Some(String::new()),
                ..CliSessionRules::by_default("#")
            };
            (
                SupervisedCliSession::new_value(Box::new(transport), rules),
                writes,
            )
        };
        assert!(!session_vide.is_usable());
    }

    // exigence: BRIEF-PROD-4, BRIEF-TEST-6
    #[test]
    fn t07_failure_after_send_textual_validation_is_uncertain() {
        let ctx = context();
        let diff = difference_not_empty(&ctx);
        let mut plugin = PluginTest::new(RollbackCapabilities::InverseCommands);
        plugin.validate = vec!["commit".to_owned()];
        plugin.mode = ApplyMode::Succeeds;
        let (mut session, writes) = session(Some("end"));
        let err = apply_with_return(&plugin, &mut session, &diff, "sw1").unwrap_err();
        assert!(matches!(err, ConnectionError::DeviceDesynchronized { .. }));
        assert_eq!(err.effect_writing(), crate::errors::WriteEffect::Uncertain);
        assert!(writes.lock().unwrap().iter().any(|line| line == "commit"));
        assert_eq!(
            writes
                .lock()
                .unwrap()
                .iter()
                .filter(|line| line.as_str() == "commit")
                .count(),
            2
        );
        assert!(
            writes
                .lock()
                .unwrap()
                .iter()
                .any(|line| line == "undo host")
        );
        assert!(!session.is_usable());
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn t08_masked_password_equal_and_repeated_patterns() {
        assert_eq!(
            mask_line("password=hunter2 second TOKEN=secret-value", &[]),
            "password ***"
        );
        assert_eq!(
            mask_line("credential=a next credential=b", &["credential".to_owned()]),
            "credential ***"
        );
        assert_eq!(
            mask_line("passwordless password x password y", &[]),
            "passwordless password ***"
        );
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn t09_panic_name_and_compute_returns_typed_error() {
        struct PluginNamePanic;
        impl PluginCli for PluginNamePanic {
            fn name(&self) -> &str {
                panic!("secret name")
            }
            fn modules_yang(&self) -> &[ModuleYang] {
                &[]
            }
            fn read_config(
                &self,
                _session: &mut dyn SessionCli,
                _context: &Arc<YangContext>,
            ) -> Result<DataTree, ConnectionError> {
                unreachable!()
            }
            fn compute_commands(&self, _diff: &Difference) -> Result<Vec<String>, ConnectionError> {
                unreachable!()
            }
            fn apply(
                &self,
                _session: &mut dyn SessionCli,
                _commands: &[String],
            ) -> Result<(), ConnectionError> {
                unreachable!()
            }
            fn capabilities(&self) -> CliPluginCapabilities {
                unreachable!()
            }
        }
        let ctx = context();
        let diff = difference_not_empty(&ctx);
        let (mut session, _) = session(None);
        let err = apply_with_return(&PluginNamePanic, &mut session, &diff, "sw1").unwrap_err();
        assert!(matches!(err, ConnectionError::PluginCliError { .. }));
        assert!(!format!("{err:?}").contains("secret"));
        assert!(!session.is_usable());
    }

    // exigence: BRIEF-SIG-1
    #[test]
    fn t10_traversal_plan_at_contract_limit() {
        let lines = (0..10_000)
            .map(|index_value| format!("set value {index_value}"))
            .collect::<Vec<_>>();
        let writes = Arc::new(Mutex::new(Vec::new()));
        let transport = Wire {
            writes: Arc::clone(&writes),
            replies: VecDeque::new(),
            fail_line: None,
            refused_line: None,
            split_page: false,
        };
        let mut session =
            SupervisedCliSession::new_value(Box::new(transport), CliSessionRules::by_default("#"));
        session
            .impose_plan(PlanCli {
                enter: Vec::new(),
                commands: lines.clone(),
                validate: Vec::new(),
                exit: Vec::new(),
            })
            .unwrap();
        let start = Instant::now();
        for line in &lines {
            session.send_line(line).unwrap();
        }
        eprintln!("10,000 supervised lines: {:?}", start.elapsed());
        assert_eq!(writes.lock().unwrap().len(), 10_000);
        assert_eq!(session.cursor_plan, 10_000);
    }

    // exigence: BRIEF-TEST-6
    #[test]
    fn t11_previous_log_does_not_count_as_current_write() {
        let ctx = context();
        let diff = difference_not_empty(&ctx);
        let plugin = PluginTest::new(RollbackCapabilities::NoneValue);
        let (mut session, _) = session(Some("begin"));
        session.log.push("show running".to_owned());
        let err = apply_with_return(&plugin, &mut session, &diff, "sw1").unwrap_err();
        assert!(!matches!(err, ConnectionError::DeviceDesynchronized { .. }));
        assert_eq!(session.log(), &["show running"]);
        assert!(!session.is_usable());
    }

    // exigence: BRIEF-PROD-4, BRIEF-TEST-6
    #[test]
    fn t12_commit_sent_by_native_validation_without_capacity_line_is_uncertain() {
        let ctx = context();
        let diff = difference_not_empty(&ctx);
        let mut plugin = PluginTest::new(RollbackCapabilities::NativeCommit);
        plugin.commit_validation_failed = true;
        let (mut session, writes) = session(None);
        let err = apply_with_return(&plugin, &mut session, &diff, "sw1").unwrap_err();
        assert!(matches!(err, ConnectionError::DeviceDesynchronized { .. }));
        assert_eq!(
            writes
                .lock()
                .unwrap()
                .iter()
                .filter(|line| line.as_str() == "commit")
                .count(),
            1
        );
        assert!(!session.is_usable());
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn t13_panic_compute_commands_unused_session() {
        let ctx = context();
        let diff = difference_not_empty(&ctx);
        let plugin = PluginTest {
            panic_calculation: true,
            ..PluginTest::new(RollbackCapabilities::NoneValue)
        };
        let (mut session, writes) = session(None);
        let err = apply_with_return(&plugin, &mut session, &diff, "sw1").unwrap_err();
        assert!(matches!(err, ConnectionError::PluginCliError { .. }));
        assert!(writes.lock().unwrap().is_empty());
        assert!(!session.is_usable());
        assert!(session.send_line("set host later").is_err());
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn t14_error_compute_commands_is_masked_and_bounded() {
        let ctx = context();
        let diff = difference_not_empty(&ctx);
        let plugin = PluginTest {
            calculation_error: true,
            ..PluginTest::new(RollbackCapabilities::NoneValue)
        };
        let err = build_cli_plan(&plugin, &diff, &CliSessionRules::by_default("#")).unwrap_err();
        let message = match err {
            ConnectionError::PluginCliError { message, .. } => message,
            other => panic!("unexpected error: {other:?}"),
        };
        assert!(message.len() <= 512);
        assert!(!message.contains(&"x".repeat(64)));
        assert_eq!(message, "credential ***");
    }

    // exigence: BRIEF-SIG-1, BRIEF-TEST-6
    #[test]
    fn t15_supervised_application_recognizes_whole_hash_prompts() {
        let ctx = context();
        let diff = difference_not_empty(&ctx);
        let plugin = PluginTest::new(RollbackCapabilities::NoneValue);
        let writes = Arc::new(Mutex::new(Vec::new()));
        let wire = WirePrompts {
            writes: Arc::clone(&writes),
            prompts: VecDeque::from([
                "sw1#".to_owned(),
                "r1(config)#".to_owned(),
                "r1(config)#".to_owned(),
            ]),
            replies: VecDeque::new(),
            refused_line: None,
        };
        let mut session =
            SupervisedCliSession::new_value(Box::new(wire), CliSessionRules::by_default("#"));

        let report = apply_with_return(&plugin, &mut session, &diff, "sw1").unwrap();

        assert_eq!(report.parts, 3);
        assert_eq!(
            writes.lock().unwrap().as_slice(),
            ["begin", "set host edge", "end"]
        );
        assert!(session.is_usable());
    }

    // exigence: BRIEF-PROD-4, BRIEF-TEST-6
    #[test]
    fn t16_device_error_before_prompt_remains_denial() {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let wire = WirePrompts {
            writes,
            prompts: VecDeque::from(["sw1#".to_owned()]),
            replies: VecDeque::new(),
            refused_line: Some("set host edge".to_owned()),
        };
        let mut session =
            SupervisedCliSession::new_value(Box::new(wire), CliSessionRules::by_default("#"));
        session
            .impose_plan(PlanCli {
                enter: Vec::new(),
                commands: vec!["set host edge".to_owned()],
                validate: Vec::new(),
                exit: Vec::new(),
            })
            .unwrap();

        let error = session.send_line("set host edge").unwrap_err();

        assert!(matches!(
            error,
            ConnectionError::CliCommandRefused { ref response, .. }
                if response.contains("% Invalid input")
        ));
    }

    // exigence: BRIEF-TEST-6
    #[test]
    fn t17_ordinary_plan_error_guards_usable_session() {
        let ctx = context();
        let diff = difference_not_empty(&ctx);
        let plugin = PluginTest {
            calculation_error: true,
            ..PluginTest::new(RollbackCapabilities::NoneValue)
        };
        let (mut session, writes) = session(None);

        let error = apply_with_return(&plugin, &mut session, &diff, "sw1").unwrap_err();
        assert_eq!(
            error.effect_writing(),
            crate::errors::WriteEffect::Unchanged
        );
        assert!(session.is_usable());
        assert!(writes.lock().unwrap().is_empty());
        assert!(read_isolated_config(&plugin, &mut session, &ctx).is_ok());
        assert_eq!(writes.lock().unwrap().as_slice(), ["show"]);
    }

    // exigence: BRIEF-PROD-4, BRIEF-SIG-1
    #[test]
    fn t18_native_validation_sends_commit_without_shifting_output() {
        let ctx = context();
        let diff = difference_not_empty(&ctx);
        let mut plugin = PluginTest::new(RollbackCapabilities::NativeCommit);
        plugin.commit_validation_succeeded = true;
        let (mut session, writes) = session(None);

        let report = apply_with_return(&plugin, &mut session, &diff, "sw1").unwrap();

        assert_eq!(report.parts, 4);
        assert_eq!(
            writes.lock().unwrap().as_slice(),
            ["begin", "set host edge", "commit", "end"]
        );
        assert!(session.is_usable());
    }

    // exigence: BRIEF-PROD-4, BRIEF-TEST-6
    #[test]
    fn t19_send_line_denied_after_succeeded_rollback() {
        let ctx = context();
        let diff = difference_not_empty(&ctx);
        let mut plugin = PluginTest::new(RollbackCapabilities::InverseCommands);
        plugin.mode = ApplyMode::FailureAfterSend;
        let (mut session, writes) = session(None);

        let error = apply_with_return(&plugin, &mut session, &diff, "sw1").unwrap_err();

        assert!(matches!(
            error,
            ConnectionError::CliApplicationCancelled { .. }
        ));
        assert!(writes.lock().unwrap().contains(&"undo host".to_owned()));
        assert!(matches!(
            session.send_line("set host later"),
            Err(ConnectionError::DeniedOperation { .. })
        ));
    }

    // exigence: BRIEF-TEST-6
    #[test]
    fn t20_log_out_of_plan_remains_bounded() {
        let (mut session, _) = session(None);
        for index_value in 0..(LOG_OUT_OF_PLAN_MAX + 1) {
            session.send_line(&format!("line {index_value}")).unwrap();
        }
        assert_eq!(session.log().len(), LOG_OUT_OF_PLAN_TARGET + 1);
        assert_eq!(session.log()[0], "line 10000");
    }
}
