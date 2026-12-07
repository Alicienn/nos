//! GRPC bridge to the Python API, in a separate process (contract of WP601, body of WP612).
//!
//! The Python code of the packages runs in a **separate process** connected to the server by gRPC
//! (`BRIEF-PROD-1`): if Python crashes, the server does not crash. The protocol is
//! `crates/nos-compat/proto/python_bridge.proto` (`package nos.bridge.v1;`, 20 RPCs); the compilation by
//! `tonic-build` is wired in by WP612.
//!
//! # Fixed principles
//!
//! - **The Python process is the client.** The server listens on a **Unix socket**
//!   (one per VM, short name `<n>.sock`, in a subdirectory of the state directory at `0700`
//!   created by `DirBuilder` with `mode(0o700)`). **No network port** is opened, and no option opens one.
//! - **A random 256-bit token per VM launch** (read from `/dev/urandom`, written as 64
//!   hexadecimal characters), passed through the environment variable `NOS_PONT_JETON` and
//!   required in the gRPC metadata `nos-token` of **each** call, compared in constant
//!   time. A token is valid only for the launch that produced it. It never
//!   appears in a log, an error, a trace or a `Debug` (`BRIEF-SEC-1`, `BRIEF-SEC-5`).
//! - **Launch command**: **no shell**. The bridge runs `python3 -s -B
//!   -c "import ncs.application as a; a._demarrer_vm()"` directly, after
//!   ` with `Command::env_clear() then **exactly six variables**: `PYTHONPATH`,
//!   `NOS_PONT_ADRESSE`, `NOS_PONT_JETON`, `NOS_VM_NOM`, `LANG` and `PATH` minimal (a `sh -c 'ulimit ...'` is excluded: `dash`
//!   exports `PWD`). `PYTHONPATH` = the [`ConfigBridge::python_bridge_paths`] (the folder of `ncs` from WP602, then
//!   those of `grpcio` and `protobuf`), **then** the package folders ([`DefinitionVm::python_path`]): a
//!   package therefore cannot mask `ncs`. `python3 -s` is **guarded** (no user
//!   folder); the dependencies installed by `pip install --user` are provided through
//!   the **explicit path** in `python_bridge_paths` (WP602 and WP612T find it through
//!   `python3 -c "import site; print(site.getusersitepackages())"`). No `-I`: the isolated mode would ignore `PYTHONPATH`. An entry of
//!   `PYTHONPATH` that contains `:`, a null character, or that is not an
//!   absolute path is refused (`VmStartup`). Current folder: an empty folder in
//!   the bridge's directory; its own process group (`Command::process_group(0)`). Memory limit
//!   (optional): `prlimit --data=<bytes> --` in front of the command, never `RLIMIT_AS` (grpcio
//!   reserves a large amount of virtual address space and fails there);
//!   the minimum accepted value is [`MIN_MEMORY_MIB`], below which: `VmStartup`. [`DefinitionVm::command`]
//!   replaces the command (WP612T tests).
//! - **VM output**: `stdout` and `stderr` are **read** by two bridge tasks (never a
//!   pipe left without a reader, which would block the VM), line by line, each
//!   line bounded to `max_log_line_size` and sanitized, at most `max_log_throughput` lines per second (the
//!   excess is counted and discarded), then written to the server log under
//!   the component `vm:<name>:stdout|stderr`. The **token is masked** (replaced by `***`) in
//!   everything the server logs, including these lines. On the Python side,
//!   `_pont.py` (WP602) **removes** `NOS_PONT_JETON` from `os.environ` after reading it.
//! - **No orphan VM**: the VM exits by itself when its `Rappels` stream closes or
//!   its parent process changes (`os.getppid()` monitored every `period_monitoring_parent`; requirement of WP613
//!   and WP615). At startup, the server deletes stale sockets in the bridge
//!   folder and checks this folder (WP612). See the proposal, § 6.1.
//! - **Bridge folder**: `<state_directory>/`[`BRIDGE_DIRECTORY_NAME`], created at `0700`; refused
//!   (`InvalidBridgeDirectory`) if it exists with other permissions, another owner (compared to the
//!   owner of `/proc/self`), or as a symbolic link.
//! - **Sequence**: `Bonjour` (protocol version, VM name, packages) → `EnregistrerPoint` →
//!   `ComponentState` → bidirectional stream `Rappels`. Through this stream the server
//!   sends `create`, `pre_modification`, `post_modification`, `stop` and receives the replies; the VM's
//!   calls to the server (sessions, transactions, read, write, schema,
//!   template, log) are unary RPCs that cite the **transaction identifier
//!   of the current `create`**: any other identifier is refused.
//! - **Limits**: message 16 MiB at most ([`VERSION_PROTOCOL`] 1); 8 simultaneous callbacks per
//!   VM; log line of 8 KiB; no allocation of the size announced by a message
//!   before having bounded it. Every message is external data: never `panic!`.
//! - **Failure**: exception, `exit`, signal, infinite loop, memory, flooded
//!   output, malformed message, stream cut: the request in progress receives a
//!   typed error (`ExceptionPython`, `VmDead`, `TimeoutExceeded`, `BridgeProtocol`), the VM is restarted with an increasing
//!   wait (1 s doubled, cap 60 s) and goes to [`VmStatus::InFailure`] after 5 startup failures.
//!
//! ```no_run
//! use nos_compat::python_bridge::{ConfigBridge, DefinitionVm, PythonBridge};
//! use nos_compat::meta_package::CallbackModel;
//!
//! # async fn example() -> Result<(), nos_compat::errors::CompatError> {
//! let bridge = PythonBridge::start(ConfigBridge::default()).await?;
//! let vm = DefinitionVm {
//!     name: "l3vpn".to_owned(),
//!     packages: vec!["l3vpn".to_owned()],
//!     python_path: Vec::new(),
//!     callback_model: CallbackModel::Threading,
//!     components: Vec::new(),
//!     command: None,
//! };
//! let id = bridge.launch_vm(vm).await?;
//! println!("{} VM", bridge.vms_state().len());
//! bridge.stop_vm(&id).await?;
//! # Ok(()) }
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::UnixListener;
use tokio::sync::{Semaphore, mpsc, oneshot};
use tonic::transport::Server;
use tonic::{Request, Response, Status};

use nos_services::servicepoint::ExternalServiceCallback;

use crate::errors::CompatError;
use crate::meta_package::CallbackModel;

/// Version of the bridge protocol (`Bonjour`): the integer `1`. Another version is refused
/// (`ProtocolVersion`).
pub const VERSION_PROTOCOL: u32 = 1;

/// Name of the gRPC metadata field that carries the token.
pub const TOKEN_METADATA: &str = "nos-jeton";

/// Maximum size of a gRPC message: 16 MiB (configurable in [`ConfigBridge`]).
pub const MESSAGE_SIZE_MAX: usize = 16 * 1024 * 1024;

/// Maximum length of a VM log line (8 KiB).
pub const LOG_LINE_SIZE_MAX: usize = 8 * 1024;

const DURATION_MAX_CONFIG: Duration = Duration::from_millis(u32::MAX as u64);

/// Maximum length of a Unix socket path (system limit: 108 bytes, terminator included).
pub const SOCKET_LENGTH_MAX: usize = 107;

/// Name of the bridge subdirectory, in the state directory: `bridge`. It contains the sockets (`<n>.sock`)
/// and the empty current folder of the VMs.
pub const BRIDGE_DIRECTORY_NAME: &str = "pont";

/// Minimum memory accepted for `max_memory_mib`: 512 MiB. Below that, `RLIMIT_DATA` makes
/// `grpcio` fail at startup: `launch_vm` returns `VmStartup`.
pub const MIN_MEMORY_MIB: u64 = 512;

/// Maximum length (bytes) of a VM name (`vm-name`): 64.
pub const VM_NAME_LENGTH_MAX: usize = 64;
/// Maximum length (bytes) of a component or package name coming from the VM: 128.
pub const COMPONENT_NAME_LENGTH_MAX: usize = 128;
/// Maximum length (bytes) of a Python class name: 256.
pub const CLASS_LENGTH_MAX: usize = 256;
/// Maximum length (bytes) of the message of an error coming from the VM: 1,024.
pub const ERROR_MESSAGE_LENGTH_MAX: usize = 1024;
/// Maximum length (bytes) of the trace of an error coming from the VM: 8,192.
pub const TRACE_LENGTH_MAX: usize = 8192;
/// Maximum number of components and packages in a VM: 256.
pub const ELEMENTS_VM_MAX: usize = 256;

/// Sanitizes **single-line** text coming from the VM (`ErreurPont.class_name`, `.message`, `Log.component`, `point`, `class_name`,
/// `EtatComposantDemande`...): every control character (Unicode categories Cc and Cf: null, line
/// feed, carriage return, escape, `DEL`, bidirectional marks) is replaced by a
/// space, then the text is truncated to `max` bytes at a whole-character
/// boundary, with `…` appended (counted in `max`) when it is cut. Pure function,
/// no panic, whatever the text; `max` at 0 returns the empty string.
///
/// ```no_run
/// use nos_compat::python_bridge::sanitize_line;
///
/// assert_eq!(sanitize_line("a\u{1b}[31mb\n", 64), "a [31mb ");
/// ```
pub fn sanitize_line(text: &str, max: usize) -> String {
    sanitize(text, max, false)
}

/// Sanitizes a **trace** coming from the VM: like
/// [`sanitize_line`], but the line feed and the tab are kept.
///
/// ```no_run
/// use nos_compat::python_bridge::sanitize_trace;
///
/// assert_eq!(sanitize_trace("a\nb\u{0}", 64), "a\nb ");
/// ```
pub fn sanitize_trace(text: &str, max: usize) -> String {
    sanitize(text, max, true)
}

fn sanitize(text: &str, max: usize, keep_lines: bool) -> String {
    if max == 0 {
        return String::new();
    }
    let mut own = String::new();
    for c in text.chars() {
        let category = c.is_control()
            || matches!(c as u32, 0x00ad | 0x061c | 0x200e..=0x200f | 0x202a..=0x202e | 0x2060..=0x206f | 0xfeff);
        own.push(if category && !(keep_lines && (c == '\n' || c == '\t')) {
            ' '
        } else {
            c
        });
    }
    if own.len() <= max {
        return own;
    }
    let suffix = if max >= '…'.len_utf8() { "…" } else { "" };
    let limit = max.saturating_sub(suffix.len());
    let mut end = limit.min(own.len());
    while !own.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    let mut outcome = own[..end].to_owned();
    outcome.push_str(suffix);
    outcome
}

/// Identifier of a VM: its name (`vm-name`, or the package name). Unique within a bridge.
///
/// ```
/// use nos_compat::python_bridge::IdVm;
///
/// let id = IdVm::new("l3vpn");
/// assert_eq!(id.name(), "l3vpn");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IdVm(String);

impl IdVm {
    /// Builds the identifier of a VM. Function written.
    pub fn new(name: &str) -> IdVm {
        IdVm(name.to_owned())
    }

    /// The VM's name. Function written.
    pub fn name(&self) -> &str {
        &self.0
    }
}

/// A Python component to start in a VM (`NSO-PYAPI-VM-04`).
///
/// ```
/// use nos_compat::python_bridge::PythonComponent;
///
/// let c = PythonComponent {
///     package: "l3vpn".to_owned(),
///     component: "main".to_owned(),
///     class_name: "l3vpn.main.Main".to_owned(),
///     startup_phase: None,
/// };
/// assert_eq!(c.class_name, "l3vpn.main.Main");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PythonComponent {
    /// Package that declares the component.
    pub package: String,
    /// Name of the component in the package (alphabet `A-Z a-z 0-9 _ - .`, 1 to
    /// [`COMPONENT_NAME_LENGTH_MAX`] bytes).
    pub component: String,
    /// Class, in dotted notation (`module.Classe`: Python identifiers separated by dots, 1 to
    /// [`CLASS_LENGTH_MAX`] bytes).
    pub class_name: String,
    /// Startup phase (`start-phase`), if given.
    pub startup_phase: Option<String>,
}

/// Description of a VM to launch: what `Loader::definitions_vm` returns and what the server hands over
/// to [`PythonBridge::launch_vm`]. The loader does not depend on supervision.
///
/// ```
/// use nos_compat::meta_package::CallbackModel;
/// use nos_compat::python_bridge::DefinitionVm;
///
/// let d = DefinitionVm {
///     name: "vm1".to_owned(),
///     packages: vec!["p".to_owned()],
///     python_path: Vec::new(),
///     callback_model: CallbackModel::Threading,
///     components: Vec::new(),
///     command: None,
/// };
/// assert!(d.command.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefinitionVm {
    /// Name of the VM (`vm-name`, or the package name). Alphabet
    /// `A-Z a-z 0-9 _ - .`, 1 to [`VM_NAME_LENGTH_MAX`] bytes, first character a letter or
    /// digit; checked by `read_meta` (`MetaInvalid`, item `vm-name`) and by `launch_vm`
    /// (`VmStartup`). It serves as the socket file name: never `/`.
    pub name: String,
    /// The packages running in this VM, sorted (at most [`ELEMENTS_VM_MAX`]).
    pub packages: Vec<String>,
    /// Module path (`PYTHONPATH`): the `python/` folder of each package in the VM, then
    /// those of the required packages that have one (`NSO-PYAPI-VM-02`). Each entry is
    /// an **absolute** path without `:` or null: an entry that contains
    /// `:` is refused (`VmStartup`), because it would be split in two by `PYTHONPATH`.
    pub python_path: Vec<PathBuf>,
    /// Requested callback model. `Multiprocessing` is accepted, but the VM runs in `Threading`, with
    /// a warning in the log (`NSO-PYAPI-VM-05`).
    pub callback_model: CallbackModel,
    /// Python components to start, in the order the VM must start them: the bridge sorts them by
    /// startup phase, then by package and file order, and returns them in `BonjourReponse`.
    pub components: Vec<PythonComponent>,
    /// Replaces the default launch command (first element: the program). Used for the
    /// WP612T tests; `None` in production.
    pub command: Option<Vec<String>>,
}

/// Bridge settings (timeouts, restart, limits). `Default` gives the contract's values; each test
/// sets its own timeouts.
///
/// Project defaults for connection, session, request and action timeouts. Each value can be
/// configured independently.
///
/// ```
/// use std::time::Duration;
/// use nos_compat::python_bridge::ConfigBridge;
///
/// let c = ConfigBridge::default();
/// assert_eq!(c.stop_timeout, Duration::from_secs(1));
/// assert_eq!(c.max_simultaneous_callbacks, 8);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigBridge {
    /// State directory: the bridge creates its subdirectory `0700` (sockets) and the empty
    /// current folder of the VMs there. It must be writable, otherwise `VmStartup` names it.
    pub state_directory: PathBuf,
    /// Default Python program (`python3`).
    pub program_python: String,
    /// NSO version emulated, exposed to Python (`__nos_compat__`); default `6.1.21`.
    pub emulated_ncs_version: String,
    /// Maximum wait for the `Bonjour` after launch (default 10 s; `new-session`... see below).
    pub connection_timeout: Duration,
    /// `OuvrirSession` timeout (default 30 s): `new-session-timeout` of NSO. See the table in § 6.4.
    pub new_session_timeout: Duration,
    /// Timeout of a read, write or `create` call (default 120 s): `query-timeout`.
    pub request_timeout: Duration,
    /// Action timeout (default 240 s): `action-timeout`. No action in J6.
    pub action_timeout: Duration,
    /// Wait for a VM to end after `stop`, before killing its group (default 1 s,
    /// `NSO-PYAPI-TIMEOUT-04`).
    pub stop_timeout: Duration,
    /// Time allowed to a VM, after launch, to say `Bonjour` and then open the `Rappels` stream
    /// (`Startup` -> `Ready` transition), in total (default 20 s). Beyond that: the VM is killed and restarted,
    /// and counts as a startup failure. `connection_timeout` only measures the first half
    /// (launch -> `Bonjour`); the rest (`Bonjour` -> stream) lasts at most this timeout minus the
    /// time already elapsed.
    pub flow_open_timeout: Duration,
    /// Period of the parent-process monitoring by the VM (`os.getppid()`), given to the VM by
    /// `Bonjour` (default 1 s).
    pub period_monitoring_parent: Duration,
    /// First wait before a restart (default 1 s).
    pub waiting_relaunch_initial: Duration,
    /// Cap on the restart wait, which doubles at each failure (default 60 s).
    pub waiting_relaunch_max: Duration,
    /// Consecutive startup failures before the status `InFailure` (default 5).
    pub failures_before_failed: u32,
    /// Memory limit per VM, in MiB (`None`: none). Default `None`.
    pub max_memory_mib: Option<u64>,
    /// Folders added **at the head** of `PYTHONPATH`: that of the package `ncs` from WP602, then those of
    /// `grpcio` and `protobuf` (including the folder of `pip install --user`, which `python3 -s` does not
    /// check). Absolute paths, without `:`. Default: empty (WP618 fills it).
    pub python_bridge_paths: Vec<PathBuf>,
    /// Simultaneous callbacks at most per VM (default 8).
    pub max_simultaneous_callbacks: u32,
    /// Maximum size of a gRPC message (default [`MESSAGE_SIZE_MAX`]).
    pub max_message_size: usize,
    /// Maximum size of a log line in bytes (default 8 KiB); the rest is truncated and
    /// marked.
    pub max_log_line_size: usize,
    /// VM log lines accepted per second and per VM (default 1,000); the excess is counted and
    /// discarded.
    pub max_log_throughput: u32,
}

impl ConfigBridge {
    /// Bridge folder: `<state_directory>/bridge` ([`BRIDGE_DIRECTORY_NAME`]). The sockets (`<n>.sock`) are there, as
    /// is the empty current folder of the VMs. Name **fixed**: no
    /// other configuration moves it. Function written.
    ///
    /// ```
    /// use nos_compat::python_bridge::ConfigBridge;
    ///
    /// assert!(ConfigBridge::default().directory_bridge().ends_with("pont"));
    /// ```
    pub fn directory_bridge(&self) -> PathBuf {
        self.state_directory.join(BRIDGE_DIRECTORY_NAME)
    }
}

impl Default for ConfigBridge {
    /// Values of the contract (see the type's documentation). Function written.
    fn default() -> ConfigBridge {
        ConfigBridge {
            state_directory: PathBuf::from("nos-etat"),
            program_python: "python3".to_owned(),
            emulated_ncs_version: "6.1.21".to_owned(),
            connection_timeout: Duration::from_secs(10),
            new_session_timeout: Duration::from_secs(30),
            request_timeout: Duration::from_secs(120),
            action_timeout: Duration::from_secs(240),
            stop_timeout: Duration::from_secs(1),
            flow_open_timeout: Duration::from_secs(20),
            period_monitoring_parent: Duration::from_secs(1),
            waiting_relaunch_initial: Duration::from_secs(1),
            waiting_relaunch_max: Duration::from_secs(60),
            failures_before_failed: 5,
            max_memory_mib: None,
            python_bridge_paths: Vec::new(),
            max_simultaneous_callbacks: 8,
            max_message_size: MESSAGE_SIZE_MAX,
            max_log_line_size: LOG_LINE_SIZE_MAX,
            max_log_throughput: 1000,
        }
    }
}

/// Status of a VM (`show python-vm status`, `NSO-PYAPI-VM-08`).
///
/// ```
/// use nos_compat::python_bridge::VmStatus;
///
/// assert_eq!(VmStatus::InFailure.text(), "en-echec");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VmStatus {
    /// Process launched, `Bonjour` not yet received (or restart pending).
    Startup,
    /// `Bonjour` received and `Rappels` stream open.
    Ready,
    /// Stopped on request.
    WasHalted,
    /// Too many consecutive startup failures: no more automatic restart.
    InFailure,
}

impl VmStatus {
    /// Stable text used by `python state`: `startup`, `ready_flag`, `stopped`, `en-failure`.
    /// Function written (pure table).
    ///
    /// ```
    /// assert_eq!(nos_compat::python_bridge::VmStatus::Ready.text(), "prete");
    /// ```
    pub fn text(self) -> &'static str {
        match self {
            VmStatus::Startup => "demarrage",
            VmStatus::Ready => "prete",
            VmStatus::WasHalted => "arretee",
            VmStatus::InFailure => "en-echec",
        }
    }
}

/// Status of a component in a VM (`ComponentState`).
///
/// ```
/// assert_eq!(nos_compat::python_bridge::VmComponentStatus::Starts.text(), "active");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VmComponentStatus {
    /// `setup()` finished without error.
    Starts,
    /// `setup()` raised an exception (`teardown()` was called).
    InFailure,
    /// Stopped (`teardown()` finished).
    Stopped,
}

impl VmComponentStatus {
    /// Stable text: `active`, `error`, `stopped`. Function written.
    pub fn text(self) -> &'static str {
        match self {
            VmComponentStatus::Starts => "active",
            VmComponentStatus::InFailure => "error",
            VmComponentStatus::Stopped => "arrete",
        }
    }
}

/// Last error of a VM or a component: class, message, trace (never a token).
///
/// ```
/// use nos_compat::python_bridge::VmError;
///
/// let e = VmError { class_name: "KeyError".to_owned(), message: "x".to_owned(), trace: String::new() };
/// assert_eq!(e.class_name, "KeyError");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmError {
    /// Class of the exception, or type of bridge incident (`VmDead`, `TimeoutExceeded`).
    pub class_name: String,
    /// Message or detail.
    pub message: String,
    /// Python trace (may be empty).
    pub trace: String,
}

/// State of a component in a VM, as the VM reported it.
///
/// ```
/// use nos_compat::python_bridge::{VmComponentState, VmComponentStatus};
///
/// let e = VmComponentState {
///     package: "l3vpn".to_owned(),
///     component: "main".to_owned(),
///     class_name: "l3vpn.main.Main".to_owned(),
///     status: VmComponentStatus::Starts,
///     error: None,
/// };
/// assert!(e.error.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmComponentState {
    /// Package.
    pub package: String,
    /// Component.
    pub component: String,
    /// Python class.
    pub class_name: String,
    /// Status.
    pub status: VmComponentStatus,
    /// Error of `setup()`, if the component has failed.
    pub error: Option<VmError>,
}

/// State of a VM: everything `python state` displays. **Never** the token or the socket address.
///
/// ```
/// use nos_compat::python_bridge::{VmState, IdVm, VmStatus};
///
/// let e = VmState {
///     id: IdVm::new("vm1"),
///     packages: vec!["p".to_owned()],
///     status: VmStatus::Ready,
///     relaunches: 0,
///     last_error: None,
///     components: Vec::new(),
/// };
/// assert_eq!(e.status, VmStatus::Ready);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmState {
    /// Identifier (name) of the VM.
    pub id: IdVm,
    /// Packages of the VM, sorted.
    pub packages: Vec<String>,
    /// Status.
    pub status: VmStatus,
    /// Number of restarts since `launch_vm`.
    pub relaunches: u32,
    /// Last error of the VM (exception, death, timeout, protocol).
    pub last_error: Option<VmError>,
    /// Components and their status, in the order of `DefinitionVm::components`.
    pub components: Vec<VmComponentState>,
}

/// A service point registered by a VM (`EnregistrerPoint`): what WP618 reads in order to
/// register it in the M7 registry.
///
/// ```
/// use nos_compat::python_bridge::{IdVm, RecordedPoint};
///
/// let p = RecordedPoint {
///     point: "l3vpn-servicepoint".to_owned(),
///     vm: IdVm::new("vm1"),
///     class_name: "l3vpn.main.Vpn".to_owned(),
///     pre_modification: false,
///     post_modification: false,
/// };
/// assert!(!p.pre_modification);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedPoint {
    /// Name of the service point.
    pub point: String,
    /// VM that serves it.
    pub vm: IdVm,
    /// Registered Python class.
    pub class_name: String,
    /// `pre_modification` registered.
    pub pre_modification: bool,
    /// `post_modification` registered.
    pub post_modification: bool,
}

/// An action point registered by a VM (`RecordAction`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedAction {
    /// Name of the action point.
    pub point: String,
    /// VM that serves it.
    pub vm: IdVm,
    /// Registered Python class.
    pub class_name: String,
}

/// A validation point registered by a VM (`RecordValidation`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedValidation {
    /// Name of the validation point.
    pub point: String,
    /// VM that serves it.
    pub vm: IdVm,
    /// Registered Python class.
    pub class_name: String,
}

/// A nano-service state callback registered by a VM (`RecordNanoService`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedNanoService {
    /// Name of the service point.
    pub point: String,
    /// Component type identity (e.g. `ncs:self` or `vn:vm`).
    pub componenttype: String,
    /// State identity (e.g. `ncs:ready` or `vn:vm-requested`).
    pub state: String,
    /// VM that serves it.
    pub vm: IdVm,
    /// Registered Python class.
    pub class_name: String,
    /// Whether `cb_nano_create` is defined.
    pub has_create: bool,
    /// Whether `cb_nano_delete` is defined.
    pub has_delete: bool,
}

/// A CDB subscription point registered by a Python application component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedCdbSubscriber {
    /// XPath subscribed by the handler.
    pub keypath: String,
    /// VM receiving matching changes.
    pub vm: IdVm,
    /// Registered Python handler class.
    pub class_name: String,
    /// Subscription priority, lower values run first.
    pub priority: i32,
    /// Whether the handler subscribes to operational data.
    pub operational: bool,
}

/// One committed CDB change delivered to matching Python subscribers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CdbChange {
    /// Canonical keypath.
    pub keypath: String,
    /// NSO MOP operation number.
    pub operation: i32,
    /// Old canonical value, when available.
    pub old_value: Option<String>,
    /// New canonical value, when available.
    pub new_value: Option<String>,
}

/// One input or output parameter exchanged with a Python `Action` callback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionParam {
    /// Relative YANG path of the leaf or leaf-list inside `input` / `output`.
    pub path: String,
    /// Scalar leaf value (when `is_leaf_list` is `false`).
    pub value: Option<String>,
    /// Leaf-list values (when `is_leaf_list` is `true`).
    pub values: Vec<String>,
    /// `true` when this parameter represents a YANG leaf-list.
    pub is_leaf_list: bool,
}

impl ActionParam {
    /// Builds a scalar leaf action parameter.
    pub fn leaf(path: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            value: Some(value.into()),
            values: Vec::new(),
            is_leaf_list: false,
        }
    }

    /// Builds a leaf-list action parameter.
    pub fn leaf_list(path: impl Into<String>, values: Vec<String>) -> Self {
        Self {
            path: path.into(),
            value: None,
            values,
            is_leaf_list: true,
        }
    }
}

/// Request to invoke a registered Python `ncs.dp.Action`.
pub struct ActionRequest {
    /// Registered actionpoint name.
    pub point: String,
    /// YANG action name.
    pub name: String,
    /// Keypath of the parent node where the action is invoked.
    pub keypath: String,
    /// User name (`uinfo.username`).
    pub username: String,
    /// User session identifier (`uinfo.usid`).
    pub usid: u64,
    /// User session context (`uinfo.context`).
    pub user_context: String,
    /// Input parameters passed to `cb_action`.
    pub inputs: Vec<ActionParam>,
    /// Optional transaction access exposed as `trans` to `cb_action`.
    pub access: Option<Arc<dyn nos_services::servicepoint::ServiceTransactionAccess>>,
    /// Optional W3C `traceparent`.
    pub traceparent: Option<String>,
    /// Optional per-call timeout (capped by `ConfigBridge::action_timeout`).
    pub timeout: Option<Duration>,
}

/// Output produced by a Python `ncs.dp.Action` callback.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ActionResult {
    /// Output parameters written on `output` by `cb_action`.
    pub outputs: Vec<ActionParam>,
}

/// Request to invoke a registered Python `ncs.dp.ValidationPoint`.
pub struct ValidationRequest {
    /// Registered validationpoint name.
    pub point: String,
    /// Keypath of the node being validated.
    pub keypath: String,
    /// String value of the node being validated.
    pub value: String,
    /// Optional transaction access for `validate_with_trans`.
    pub access: Option<Arc<dyn nos_services::servicepoint::ServiceTransactionAccess>>,
    /// Optional W3C `traceparent`.
    pub traceparent: Option<String>,
    /// Optional per-call timeout (capped by `ConfigBridge::request_timeout`).
    pub timeout: Option<Duration>,
}

/// Bridge counters, for the metrics of WP618.
///
/// ```
/// assert_eq!(nos_compat::python_bridge::BridgeCounters::default().relaunches, 0);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BridgeCounters {
    /// Process launches.
    pub launches: u64,
    /// Restarts after a failure.
    pub relaunches: u64,
    /// Callbacks sent to the VMs.
    pub callbacks: u64,
    /// Callbacks finished in error (exception, death, timeout, protocol).
    pub callbacks_in_error: u64,
    /// Timeouts exceeded.
    pub exceeded_timeouts: u64,
    /// Sum of callback durations, in milliseconds.
    pub callbacks_duration_ms: u64,
    /// VM log lines discarded by the rate limit.
    pub dropped_log_lines: u64,
}

/// Restart policy of a VM: increasing wait and number of failures. Everything pure is here,
/// so it can be tested without a process.
///
/// ```
/// use std::time::Duration;
/// use nos_compat::python_bridge::Supervisor;
///
/// let s = Supervisor::new(Duration::from_secs(1), Duration::from_secs(60), 5);
/// assert_eq!(s.max_failures(), 5);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Supervisor {
    initial: Duration,
    cap: Duration,
    max_failures: u32,
}

impl Supervisor {
    /// Builds the policy. Function written.
    pub fn new(initial: Duration, cap: Duration, max_failures: u32) -> Supervisor {
        Supervisor {
            initial,
            cap,
            max_failures,
        }
    }

    /// Number of consecutive failures before `InFailure`. Function written.
    pub fn max_failures(&self) -> u32 {
        self.max_failures
    }

    /// Wait before the restart that follows the `n`-th consecutive failure (`n` from 1): `initial`
    /// doubled at each failure, capped, without overflow.
    ///
    /// ```no_run
    /// # use std::time::Duration;
    /// # fn example(s: &nos_compat::python_bridge::Supervisor) {
    /// assert_eq!(s.waiting_relaunch(1), Duration::from_secs(1));
    /// assert_eq!(s.waiting_relaunch(3), Duration::from_secs(4));
    /// # }
    /// ```
    pub fn waiting_relaunch(&self, failures: u32) -> Duration {
        let mut waiting = self.initial;
        for _ in 1..failures {
            waiting = waiting
                .checked_mul(2)
                .unwrap_or(Duration::MAX)
                .min(self.cap);
            if waiting == self.cap {
                break;
            }
        }
        waiting.min(self.cap)
    }

    /// The status that follows the `n`-th consecutive startup failure: `InFailure` from
    /// `max_failures`, otherwise `Startup` (restart pending).
    ///
    /// ```no_run
    /// # fn example(s: &nos_compat::python_bridge::Supervisor) {
    /// let _statut = s.status_after_failure(5);
    /// # }
    /// ```
    pub fn status_after_failure(&self, failures: u32) -> VmStatus {
        if failures >= self.max_failures {
            VmStatus::InFailure
        } else {
            VmStatus::Startup
        }
    }
}

/// Factory creating a read-only [`nos_services::servicepoint::ServiceTransactionAccess`] snapshot
/// (server tree + projected `/tailf-ncs:devices` inventory + synced device configs) for MAAPI read
/// transactions, action callbacks, and validation callbacks.
pub trait ReadTransactionProvider: Send + Sync {
    /// Opens a read-only transaction snapshot.
    fn open_read_transaction(
        &self,
    ) -> nos_services::servicepoint::FutureCallback<
        '_,
        Result<Arc<dyn nos_services::servicepoint::ServiceTransactionAccess>, CompatError>,
    >;
}

/// One writable transaction on the operational datastore exposed to Python MAAPI.
pub trait OperationalWriteTransaction: Send + Sync {
    /// Access used by the transaction's read and write RPCs.
    fn access(&self) -> Arc<dyn nos_services::servicepoint::ServiceTransactionAccess>;

    /// Atomically applies the write buffer and publishes its operational changes.
    fn apply<'a>(
        &'a self,
    ) -> nos_services::servicepoint::FutureCallback<'a, Result<(), CompatError>>;
}

/// Opens writable Python MAAPI transactions on operational data.
pub trait OperationalWriteProvider: Send + Sync {
    /// Opens a transaction with a private write buffer.
    fn open_operational_write_transaction(
        &self,
    ) -> nos_services::servicepoint::FutureCallback<
        '_,
        Result<Arc<dyn OperationalWriteTransaction>, CompatError>,
    >;
}

/// The bridge: launches, monitors, restarts and stops the Python VMs, and talks to them over gRPC.
///
/// Abandoning the `PythonBridge` (`Drop`) stops all VMs of its process group: no
/// orphan process, no pending request (each one receives `BridgeStopped`). **The `Drop` is written
/// by WP612** (the skeleton does not have it: a missing body would panic there); it kills the
/// process groups **before** waiting for the children, without waiting for `stop_timeout`.
///
/// ```no_run
/// use nos_compat::python_bridge::{ConfigBridge, PythonBridge};
///
/// # async fn example() -> Result<(), nos_compat::errors::CompatError> {
/// let bridge = PythonBridge::start(ConfigBridge::default()).await?;
/// assert!(bridge.vms_state().is_empty());
/// # Ok(()) }
/// ```
pub struct PythonBridge {
    inner: Arc<Internal>,
}

struct Internal {
    config: ConfigBridge,
    stopped: AtomicBool,
    vms: Mutex<BTreeMap<String, Arc<VmInternal>>>,
    points: Mutex<BTreeMap<String, RecordedPoint>>,
    actions: Mutex<BTreeMap<String, RecordedAction>>,
    validations: Mutex<BTreeMap<String, RecordedValidation>>,
    nano_services: Mutex<BTreeMap<(String, String, String), RecordedNanoService>>,
    cdb_subscribers: Mutex<Vec<RecordedCdbSubscriber>>,
    counters: Mutex<BridgeCounters>,
    next: AtomicU64,
    directory: PathBuf,
    read_provider: Mutex<Option<Arc<dyn ReadTransactionProvider>>>,
    operational_write_provider: Mutex<Option<Arc<dyn OperationalWriteProvider>>>,
}

struct VmInternal {
    definition: DefinitionVm,
    state: Mutex<VmState>,
    stopped_voluntarily: AtomicBool,
    cycle_process: tokio::sync::Mutex<()>,
    token: Mutex<String>,
    socket: PathBuf,
    child: Mutex<Option<Child>>,
    server_shutdown: Mutex<Option<oneshot::Sender<()>>>,
    outputs: Mutex<Option<mpsc::Sender<Result<proto::MessageServeur, Status>>>>,
    waiting: Mutex<BTreeMap<u64, oneshot::Sender<proto::ReponseRappel>>>,
    timed_out_requests: Mutex<std::collections::VecDeque<u64>>,
    access: Mutex<BTreeMap<u64, Arc<dyn nos_services::servicepoint::ServiceTransactionAccess>>>,
    maapi_transactions: Mutex<BTreeSet<u64>>,
    operational_transactions: Mutex<BTreeMap<u64, Arc<dyn OperationalWriteTransaction>>>,
    deadlines: Mutex<BTreeMap<u64, tokio::time::Instant>>,
    semaphore: Semaphore,
    version_denied: Mutex<Option<u32>>,
    /// Cause of the current death (protocol fault, timeout), published by the supervisor.
    cause_death: Mutex<Option<VmError>>,
    log_limiter: Arc<Mutex<LogLimiter>>,
}

struct LogLimiter {
    start: std::time::Instant,
    lines: u32,
    dropped_lines: u64,
}

mod proto {
    tonic::include_proto!("nos.pont.v1");
}

/// Decodes `data` as each protobuf message a Python VM can send to the bridge (the `Callbacks`
/// stream message and the unary requests) and checks that every message that decodes survives an
/// encode/decode round trip. Returns how many message types accepted the bytes.
///
/// Decoding is done by `prost`, on bytes coming from a process that runs package code: it must
/// never panic, whatever the bytes. This function exists so that it can be fuzzed.
///
/// # Errors
///
/// A description of the first message whose round trip is not stable.
///
/// ```
/// use nos_compat::python_bridge::decode_vm_messages;
///
/// assert!(decode_vm_messages(&[]).is_ok());
/// assert!(decode_vm_messages(b"\xff\xff\xff").is_ok());
/// ```
pub fn decode_vm_messages(data: &[u8]) -> Result<usize, String> {
    use prost::Message;
    let mut accepted = 0usize;
    macro_rules! probe {
        ($($message:ty),+ $(,)?) => {$(
            if let Ok(first) = <$message>::decode(data) {
                accepted += 1;
                let bytes = first.encode_to_vec();
                match <$message>::decode(bytes.as_slice()) {
                    Ok(second) if second == first => {}
                    _ => return Err(format!("unstable round trip for {}", stringify!($message))),
                }
            }
        )+};
    }
    probe!(
        proto::MessageVm,
        proto::ReponseRappel,
        proto::BonjourDemande,
        proto::EnregistrerPointDemande,
        proto::EnregistrerActionDemande,
        proto::EnregistrerValidationDemande,
        proto::EnregistrerNanoDemande,
        proto::EtatComposantDemande,
        proto::OuvrirSessionDemande,
        proto::OuvrirTransactionDemande,
        proto::LireDemande,
        proto::EcrireDemande,
        proto::CreerDemande,
        proto::SupprimerDemande,
        proto::ExisteDemande,
        proto::ListerClesDemande,
        proto::SchemaDemande,
        proto::AppliquerTemplateDemande,
        proto::ValiderDemande,
        proto::AppliquerDemande,
        proto::AbandonnerDemande,
        proto::JournalDemande,
    );
    Ok(accepted)
}

impl PythonBridge {
    /// Starts the bridge: creates the subdirectory [`BRIDGE_DIRECTORY_NAME`] of the state directory in
    /// `0700` (`DirBuilder`, `mode(0o700)`), deletes the stale sockets `*.sock`
    /// it contains (leftovers of a server killed by `SIGKILL`), checks the configuration (timeouts
    /// non-zero, `max_memory_mib` at least [`MIN_MEMORY_MIB`]) and launches no VM and no socket
    /// (one per VM, at `launch_vm`).
    ///
    /// If the directory already exists, it is **refused** when its permissions are not exactly `0700`,
    /// when its owner is not the owner of the server process (compared with `/proc/self`), or
    /// when it is a symbolic link or anything other than a directory: no silent fix.
    ///
    /// # Errors
    ///
    /// `Io` (state directory absent or not writable: the message names it),
    /// `InvalidBridgeDirectory` (permissions, owner, symbolic link), `BridgeStopped` never.
    ///
    /// ```no_run
    /// use nos_compat::python_bridge::{ConfigBridge, PythonBridge};
    ///
    /// # async fn example() -> Result<(), nos_compat::errors::CompatError> {
    /// let _pont = PythonBridge::start(ConfigBridge::default()).await?;
    /// # Ok(()) }
    /// ```
    pub async fn start(config: ConfigBridge) -> Result<PythonBridge, CompatError> {
        let folder = config.directory_bridge();
        if config.connection_timeout.is_zero()
            || config.new_session_timeout.is_zero()
            || config.request_timeout.is_zero()
            || config.action_timeout.is_zero()
            || config.stop_timeout.is_zero()
            || config.flow_open_timeout.is_zero()
            || config.period_monitoring_parent.is_zero()
            || config.waiting_relaunch_initial.is_zero()
            || config.waiting_relaunch_max < config.waiting_relaunch_initial
            || config.failures_before_failed == 0
            || config.max_simultaneous_callbacks == 0
            || config.max_message_size == 0
        {
            return Err(CompatError::VmStartup {
                vm: "pont".into(),
                reason: "timeouts and limits must be strictly positive".into(),
            });
        }
        if [
            config.connection_timeout,
            config.new_session_timeout,
            config.request_timeout,
            config.action_timeout,
            config.stop_timeout,
            config.flow_open_timeout,
            config.period_monitoring_parent,
            config.waiting_relaunch_initial,
            config.waiting_relaunch_max,
        ]
        .into_iter()
        .any(|d| d > DURATION_MAX_CONFIG)
        {
            return Err(vm_startup(
                "pont",
                "a timeout exceeds the bound representable by the protocol",
            ));
        }
        if config.max_message_size > MESSAGE_SIZE_MAX
            || config.max_log_line_size > LOG_LINE_SIZE_MAX
        {
            return Err(vm_startup(
                "pont",
                "the configured sizes exceed the protocol limits",
            ));
        }
        if config.max_memory_mib.is_some_and(|m| m < MIN_MEMORY_MIB) {
            return Err(CompatError::VmStartup {
                vm: "pont".into(),
                reason: format!("the memory limit must be at least {MIN_MEMORY_MIB} MiB"),
            });
        }
        if !config.state_directory.is_dir() {
            return Err(io_compat(&config.state_directory));
        }
        if folder.exists() {
            let meta = fs::symlink_metadata(&folder)
                .map_err(|_| bridge_dir_error(&folder, "cannot read permissions"))?;
            let owner = fs::metadata("/proc/self")
                .map(|m| m.uid())
                .unwrap_or(meta.uid());
            let default_value = if meta.file_type().is_symlink() {
                Some("the bridge folder must not be a symbolic link")
            } else if !meta.is_dir() {
                Some("the bridge folder exists but is not a folder")
            } else if meta.uid() != owner {
                Some("the bridge folder must belong to the server")
            } else if meta.permissions().mode() & 0o777 != 0o700 {
                Some("the bridge folder must have 0700 permissions")
            } else {
                None
            };
            if let Some(reason) = default_value {
                return Err(bridge_dir_error(&folder, reason));
            }
        } else {
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700);
            builder.create(&folder).map_err(|_| io_compat(&folder))?;
        }
        for entry in fs::read_dir(&folder).map_err(|_| io_compat(&folder))? {
            let entry = entry.map_err(|_| io_compat(&folder))?;
            if entry.path().extension().is_some_and(|e| e == "sock") {
                let _ = fs::remove_file(entry.path());
            }
        }
        Ok(PythonBridge {
            inner: Arc::new(Internal {
                config,
                stopped: AtomicBool::new(false),
                vms: Mutex::new(BTreeMap::new()),
                points: Mutex::new(BTreeMap::new()),
                actions: Mutex::new(BTreeMap::new()),
                validations: Mutex::new(BTreeMap::new()),
                nano_services: Mutex::new(BTreeMap::new()),
                cdb_subscribers: Mutex::new(Vec::new()),
                counters: Mutex::new(BridgeCounters::default()),
                next: AtomicU64::new(1),
                directory: folder,
                read_provider: Mutex::new(None),
                operational_write_provider: Mutex::new(None),
            }),
        })
    }

    /// Attaches a read-only transaction provider used for MAAPI read sessions (`OpenTransaction`
    /// with `MODE_LECTURE`) and as default transaction access for actions and validations when
    /// none is explicitly passed.
    pub fn set_read_provider(&self, provider: Arc<dyn ReadTransactionProvider>) {
        *lock(&self.inner.read_provider) = Some(provider);
    }

    /// Attaches the provider for writable operational MAAPI transactions.
    pub fn set_operational_write_provider(&self, provider: Arc<dyn OperationalWriteProvider>) {
        *lock(&self.inner.operational_write_provider) = Some(provider);
    }

    /// The bridge settings. Function written.
    ///
    /// ```no_run
    /// # fn example(p: &nos_compat::python_bridge::PythonBridge) {
    /// let _stop = p.config().stop_timeout;
    /// # }
    /// ```
    pub fn config(&self) -> &ConfigBridge {
        &self.inner.config
    }

    /// Launches a VM: fresh token, fresh socket, process in its own group, then **waits for the `Bonjour`**
    /// at most `connection_timeout`. Returns the identifier when the VM has said `Bonjour` (it may still
    /// be `Startup`: the `Rappels` stream then opens, at most `flow_open_timeout` after
    /// the launch, otherwise the VM is killed and restarted; `vms_state` says so). The following restarts are
    /// done by the bridge alone. A `create` requested during `Startup` **waits** (within its own
    /// timeout, § 6.4 of the proposal); if the VM goes `InFailure` or `WasHalted` during the wait, it returns
    /// `VmDead`.
    ///
    /// The VM name, the paths of `PYTHONPATH` (no `:`) and `max_memory_mib` (at least
    /// [`MIN_MEMORY_MIB`]) are checked before any launch.
    ///
    /// # Errors
    ///
    /// `VmAlreadyLaunched`, `BridgeStopped`, `VmStartup` (invalid name, entry of `PYTHONPATH` containing `:`,
    /// command not found, unusable state directory, no `Bonjour` within the timeout: the
    /// process is killed and nothing remains), `ProtocolVersion` (announced version different: the
    /// reply of `Bonjour` carries `CODE_ERREUR_VERSION_PROTOCOLE`, VM stopped, no data served).
    ///
    /// ```no_run
    /// # use nos_compat::python_bridge::{DefinitionVm, PythonBridge};
    /// # async fn example(bridge: &PythonBridge, definition: DefinitionVm) -> Result<(), nos_compat::errors::CompatError> {
    /// let _id = bridge.launch_vm(definition).await?;
    /// # Ok(()) }
    /// ```
    pub async fn launch_vm(&self, definition: DefinitionVm) -> Result<IdVm, CompatError> {
        if self.inner.stopped.load(Ordering::SeqCst) {
            return Err(CompatError::BridgeStopped);
        }
        let name = definition.name.clone();
        if !valid_name(&name)
            || definition.packages.len() > ELEMENTS_VM_MAX
            || definition.components.len() > ELEMENTS_VM_MAX
            || definition.python_path.len() > ELEMENTS_VM_MAX
        {
            return Err(vm_startup(&name, "invalid name or number of components"));
        }
        for p in definition
            .python_path
            .iter()
            .chain(self.inner.config.python_bridge_paths.iter())
        {
            let s = p.to_string_lossy();
            if !p.is_absolute() || s.contains(':') || s.contains('\0') {
                return Err(vm_startup(
                    &name,
                    "PYTHONPATH must contain absolute paths without ':' or NUL",
                ));
            }
        }
        if definition.callback_model == CallbackModel::Multiprocessing {
            tracing::warn!(
                target: "nos_compat::python",
                vm = %name,
                "multiprocessing model requested: the VM runs in threading (J6)"
            );
        }
        let socket = self.inner.directory.join(format!("{}.sock", name));
        if socket.as_os_str().as_encoded_bytes().len() > SOCKET_LENGTH_MAX {
            return Err(vm_startup(&name, "Unix socket path too long"));
        }
        let vm = Arc::new(VmInternal {
            definition: definition.clone(),
            state: Mutex::new(VmState {
                id: IdVm::new(&name),
                packages: definition.packages.clone(),
                status: VmStatus::Startup,
                relaunches: 0,
                last_error: None,
                components: Vec::new(),
            }),
            stopped_voluntarily: AtomicBool::new(false),
            cycle_process: tokio::sync::Mutex::new(()),
            token: Mutex::new(token()),
            socket: socket.clone(),
            child: Mutex::new(None),
            server_shutdown: Mutex::new(None),
            outputs: Mutex::new(None),
            waiting: Mutex::new(BTreeMap::new()),
            timed_out_requests: Mutex::new(std::collections::VecDeque::new()),
            access: Mutex::new(BTreeMap::new()),
            maapi_transactions: Mutex::new(BTreeSet::new()),
            operational_transactions: Mutex::new(BTreeMap::new()),
            deadlines: Mutex::new(BTreeMap::new()),
            semaphore: Semaphore::new(self.inner.config.max_simultaneous_callbacks as usize),
            version_denied: Mutex::new(None),
            cause_death: Mutex::new(None),
            log_limiter: Arc::new(Mutex::new(LogLimiter {
                start: std::time::Instant::now(),
                lines: 0,
                dropped_lines: 0,
            })),
        });
        let replaced_old = {
            let mut vms = lock(&self.inner.vms);
            // A VM stopped on purpose (`WasHalted`) or permanently failed (`InFailure`) may be replaced.
            let had_old = if let Some(old) = vms.get(&name) {
                let old_status = lock(&old.state).status;
                if !matches!(old_status, VmStatus::WasHalted | VmStatus::InFailure) {
                    return Err(CompatError::VmAlreadyLaunched { vm: name });
                }
                old.stopped_voluntarily.store(true, Ordering::SeqCst);
                if let Some(tx) = lock(&old.server_shutdown).take() {
                    let _ = tx.send(());
                }
                true
            } else {
                false
            };
            vms.insert(name.clone(), vm.clone());
            had_old
        };
        if replaced_old {
            purge_vm_registrations(&self.inner, &IdVm::new(&name));
        }
        match start_process(&self.inner, &vm).await {
            Ok(()) => {
                launch_supervisor(self.inner.clone(), vm);
                Ok(IdVm::new(&name))
            }
            Err(e @ CompatError::ProtocolVersion { .. }) => {
                let mut state = lock(&vm.state);
                state.status = VmStatus::InFailure;
                state.last_error = Some(VmError {
                    class_name: "VersionProtocole".into(),
                    message: e.to_string(),
                    trace: String::new(),
                });
                Err(e)
            }
            Err(e) => {
                lock(&vm.state).last_error = Some(VmError {
                    class_name: "VmDemarrage".into(),
                    message: e.to_string(),
                    trace: String::new(),
                });
                launch_supervisor(self.inner.clone(), vm);
                Err(e)
            }
        }
    }

    /// Stops a VM: `stop` on the `Rappels` stream, waits for **the voluntary exit** for at
    /// most `stop_timeout`, then stops the **group** of processes (children included) **before** waiting
    /// for the child (`wait`): one never waits for a child without having already killed its group, otherwise
    /// a grandchild that keeps the pipes open would block the wait. Socket deleted. Pending requests
    /// receive `VmDead`.
    ///
    /// # Errors
    ///
    /// `VmUnknown`, `BridgeStopped`.
    ///
    /// ```no_run
    /// # use nos_compat::python_bridge::{IdVm, PythonBridge};
    /// # async fn example(bridge: &PythonBridge, id: IdVm) -> Result<(), nos_compat::errors::CompatError> {
    /// bridge.stop_vm(&id).await?;
    /// # Ok(()) }
    /// ```
    pub async fn stop_vm(&self, id: &IdVm) -> Result<(), CompatError> {
        let vm = lock(&self.inner.vms)
            .get(id.name())
            .cloned()
            .ok_or_else(|| CompatError::VmUnknown {
                vm: id.name().to_owned(),
            })?;
        // Publish the stop before waiting for a restart cycle or killing the process: a background task
        // already woken must be able to abandon its work without restarting the VM.
        vm.stopped_voluntarily.store(true, Ordering::SeqCst);
        let _cycle = vm.cycle_process.lock().await;
        lock(&vm.state).status = VmStatus::WasHalted;
        let output = { lock(&vm.outputs).clone() };
        if let Some(tx) = output {
            let _ = tx
                .send(Ok(proto::MessageServeur {
                    id_demande: 0,
                    body: Some(proto::message_serveur::Body::Stop(proto::DemandeArret {
                        timeout_ms: millis(self.inner.config.stop_timeout),
                    })),
                }))
                .await;
        }
        stop_process(&self.inner, &vm, self.inner.config.stop_timeout).await;
        purge_vm_registrations(&self.inner, id);
        lock(&vm.state).status = VmStatus::WasHalted;
        let _ = fs::remove_file(&vm.socket);
        Ok(())
    }

    /// Stops all VMs gracefully (sending `DemandeArret` so `Application.teardown()` runs within
    /// `stop_timeout`), then stops the bridge; subsequent calls return `BridgeStopped`.
    ///
    /// ```no_run
    /// # async fn example(bridge: &nos_compat::python_bridge::PythonBridge) {
    /// bridge.stop().await;
    /// # }
    /// ```
    pub async fn stop(&self) {
        if self.inner.stopped.swap(true, Ordering::SeqCst) {
            return;
        }
        let vms: Vec<_> = lock(&self.inner.vms).values().cloned().collect();
        let stop_timeout = self.inner.config.stop_timeout;
        let deadline = tokio::time::Instant::now()
            .checked_add(stop_timeout)
            .unwrap_or_else(tokio::time::Instant::now);
        for vm in &vms {
            vm.stopped_voluntarily.store(true, Ordering::SeqCst);
            let output = { lock(&vm.outputs).clone() };
            if let Some(tx) = output {
                let _ = tx
                    .send(Ok(proto::MessageServeur {
                        id_demande: 0,
                        body: Some(proto::message_serveur::Body::Stop(proto::DemandeArret {
                            timeout_ms: millis(stop_timeout),
                        })),
                    }))
                    .await;
            }
        }
        for vm in vms {
            let _cycle = vm.cycle_process.lock().await;
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            stop_process(&self.inner, &vm, remaining).await;
            let vm_id = lock(&vm.state).id.clone();
            purge_vm_registrations(&self.inner, &vm_id);
            lock(&vm.state).status = VmStatus::WasHalted;
        }
    }

    /// Snapshot of the state of all VMs, sorted by name (`NSO-PYAPI-VM-08`). Fast function, without
    /// waiting for a VM.
    ///
    /// ```no_run
    /// # fn example(bridge: &nos_compat::python_bridge::PythonBridge) {
    /// for vm in bridge.vms_state() {
    ///     println!("{} {}", vm.id.name(), vm.status.text());
    /// }
    /// # }
    /// ```
    pub fn vms_state(&self) -> Vec<VmState> {
        let mut states: Vec<_> = lock(&self.inner.vms)
            .values()
            .map(|v| lock(&v.state).clone())
            .collect();
        states.sort_by(|a, b| a.id.cmp(&b.id));
        states
    }

    /// The service points registered by the VMs, sorted by point name.
    ///
    /// ```no_run
    /// # fn example(bridge: &nos_compat::python_bridge::PythonBridge) {
    /// let _points = bridge.points_recorded();
    /// # }
    /// ```
    pub fn points_recorded(&self) -> Vec<RecordedPoint> {
        lock(&self.inner.points).values().cloned().collect()
    }

    /// Action points registered by the VMs, sorted by actionpoint name.
    pub fn actions_recorded(&self) -> Vec<RecordedAction> {
        lock(&self.inner.actions).values().cloned().collect()
    }

    /// Validation points registered by the VMs, sorted by validationpoint name.
    pub fn validations_recorded(&self) -> Vec<RecordedValidation> {
        lock(&self.inner.validations).values().cloned().collect()
    }

    /// Nano-service callbacks registered by the VMs, sorted by `(point, componenttype, state)`.
    pub fn nano_services_recorded(&self) -> Vec<RecordedNanoService> {
        lock(&self.inner.nano_services).values().cloned().collect()
    }

    /// CDB subscribers registered by Python VMs, ordered by priority and path.
    pub fn cdb_subscribers_recorded(&self) -> Vec<RecordedCdbSubscriber> {
        let mut items = lock(&self.inner.cdb_subscribers).clone();
        items.sort_by(|left, right| {
            (left.priority, &left.keypath, &left.vm).cmp(&(
                right.priority,
                &right.keypath,
                &right.vm,
            ))
        });
        items
    }

    /// Sends committed changes to VMs with a matching configuration or operational subscription.
    pub async fn notify_cdb_changes(&self, changes: Vec<CdbChange>, operational: bool) {
        if changes.is_empty() {
            return;
        }
        let registrations = self.cdb_subscribers_recorded();
        let vms = lock(&self.inner.vms).clone();
        let mut deliveries: BTreeMap<String, Vec<proto::ChangementCdb>> = BTreeMap::new();
        for registration in registrations
            .into_iter()
            .filter(|item| item.operational == operational)
        {
            if !vms.contains_key(registration.vm.name()) {
                continue;
            }
            let key = registration.vm.name().to_owned();
            for change in &changes {
                if cdb_paths_intersect(&registration.keypath, &change.keypath) {
                    let batch = deliveries.entry(key.clone()).or_default();
                    if !batch.iter().any(|existing: &proto::ChangementCdb| {
                        existing.keypath == change.keypath && existing.operation == change.operation
                    }) {
                        batch.push(proto::ChangementCdb {
                            keypath: change.keypath.clone(),
                            operation: change.operation,
                            old_value: change.old_value.clone().unwrap_or_default(),
                            new_value: change.new_value.clone().unwrap_or_default(),
                            has_old_value: change.old_value.is_some(),
                            has_new_value: change.new_value.is_some(),
                        });
                    }
                }
            }
        }
        for (vm_name, batch) in deliveries {
            let Some(vm) = vms.get(&vm_name) else {
                continue;
            };
            let Some(sender) = lock(&vm.outputs).clone() else {
                continue;
            };
            let timeout = self.inner.config.request_timeout;
            let start = tokio::time::Instant::now();
            let deadline = start.checked_add(timeout).unwrap_or(start);
            let read_provider = lock(&self.inner.read_provider).clone();
            let access = match read_provider {
                Some(provider) => {
                    match tokio::time::timeout_at(deadline, provider.open_read_transaction()).await
                    {
                        Ok(Ok(access)) => Some(access),
                        Ok(Err(error)) => {
                            tracing::warn!(vm = %vm_name, error = %error, "cannot open read-only CDB subscriber transaction");
                            continue;
                        }
                        Err(_) => {
                            tracing::warn!(vm = %vm_name, "timed out opening CDB subscriber transaction");
                            continue;
                        }
                    }
                }
                None => None,
            };
            let transaction = access
                .as_ref()
                .map(|_| self.inner.next.fetch_add(1, Ordering::Relaxed))
                .unwrap_or(0);
            if let Some(access) = access {
                lock(&vm.access).insert(transaction, access);
                lock(&vm.deadlines).insert(transaction, deadline);
            }
            let id = self.inner.next.fetch_add(1, Ordering::Relaxed);
            let (reply_tx, reply_rx) = oneshot::channel();
            lock(&vm.waiting).insert(id, reply_tx);
            let message = proto::MessageServeur {
                id_demande: id,
                body: Some(proto::message_serveur::Body::CdbChanges(
                    proto::DemandeChangementsCdb {
                        context: Some(proto::Context {
                            vm: vm_name.clone(),
                            transaction,
                            traceparent: String::new(),
                        }),
                        changes: batch,
                        operational,
                    },
                )),
            };
            let delivered = tokio::time::timeout_at(deadline, sender.send(Ok(message))).await;
            if !matches!(delivered, Ok(Ok(()))) {
                lock(&vm.waiting).remove(&id);
                if transaction != 0 {
                    lock(&vm.access).remove(&transaction);
                    lock(&vm.deadlines).remove(&transaction);
                }
                continue;
            }
            let outcome = tokio::time::timeout_at(deadline, reply_rx).await;
            lock(&vm.waiting).remove(&id);
            if transaction != 0 {
                lock(&vm.access).remove(&transaction);
                lock(&vm.deadlines).remove(&transaction);
            }
            match outcome {
                Ok(Ok(_reply)) => {}
                Ok(Err(_)) => {
                    tracing::warn!(vm = %vm_name, "CDB subscriber VM stopped before acknowledging changes")
                }
                Err(_) => {
                    tracing::warn!(vm = %vm_name, timeout_ms = millis(timeout), "CDB subscriber notification timed out")
                }
            }
        }
    }

    /// Returns an [`ExternalNanoCallback`](nos_services::nano::ExternalNanoCallback) that dispatches
    /// `cb_nano_create` and `cb_nano_delete` to the Python VM serving `(point, componenttype, state)`.
    pub fn nano_callback_for(
        &self,
        point: &str,
        componenttype: &str,
        state: &str,
    ) -> Arc<dyn nos_services::nano::ExternalNanoCallback> {
        Arc::new(BridgeNanoCallback {
            inner: self.inner.clone(),
            point: point.to_owned(),
            componenttype: componenttype.to_owned(),
            state: state.to_owned(),
        })
    }

    /// Invokes a registered Python action point (`ncs.dp.Action.cb_action`).
    ///
    /// On timeout, sends `DemandeAbortAction` so `cb_abort(self, uinfo)` runs before returning
    /// `CompatError::TimeoutExceeded`.
    pub async fn invoke_action(&self, req: ActionRequest) -> Result<ActionResult, CompatError> {
        if self.inner.stopped.load(Ordering::SeqCst) {
            return Err(CompatError::BridgeStopped);
        }
        let recorded = lock(&self.inner.actions)
            .get(&req.point)
            .cloned()
            .ok_or_else(|| CompatError::MissingCallback {
                servicepoint: req.point.clone(),
            })?;
        let vm = lock(&self.inner.vms)
            .get(recorded.vm.name())
            .cloned()
            .ok_or_else(|| CompatError::VmDead {
                vm: recorded.vm.name().to_owned(),
                code: None,
                signal: None,
            })?;
        let timeout = req
            .timeout
            .unwrap_or(self.inner.config.action_timeout)
            .min(self.inner.config.action_timeout)
            .min(Duration::from_millis(u32::MAX as u64));
        let start = tokio::time::Instant::now();
        let deadline = start.checked_add(timeout).unwrap_or(start);
        let vm_name = recorded.vm.name().to_owned();
        let sender = wait_stream(&self.inner, &vm, &vm_name, deadline, timeout, "action").await?;
        let permit = tokio::time::timeout_at(deadline, vm.semaphore.acquire())
            .await
            .map_err(|_| {
                let mut counters = lock(&self.inner.counters);
                counters.exceeded_timeouts = counters.exceeded_timeouts.saturating_add(1);
                CompatError::TimeoutExceeded {
                    vm: vm_name.clone(),
                    call: "action".into(),
                    timeout_ms: millis(timeout) as u64,
                }
            })?
            .map_err(|_| CompatError::VmDead {
                vm: vm_name.clone(),
                code: None,
                signal: None,
            })?;
        let traceparent = req
            .traceparent
            .filter(|t| !t.is_empty())
            .map(|t| sanitize_line(&t, 128))
            .or_else(new_traceparent)
            .unwrap_or_default();
        let resolved_access = match req.access {
            Some(acc) => Some(acc),
            None => {
                let provider = lock(&self.inner.read_provider).clone();
                match provider {
                    Some(p) => Some(
                        tokio::time::timeout_at(deadline, p.open_read_transaction())
                            .await
                            .map_err(|_| CompatError::TimeoutExceeded {
                                vm: vm_name.clone(),
                                call: "action".into(),
                                timeout_ms: millis(timeout) as u64,
                            })??,
                    ),
                    None => None,
                }
            }
        };
        let tx = if let Some(acc) = resolved_access {
            let id = self.inner.next.fetch_add(1, Ordering::Relaxed);
            lock(&vm.access).insert(id, acc);
            lock(&vm.deadlines).insert(id, deadline);
            id
        } else {
            0
        };
        let req_id = self.inner.next.fetch_add(1, Ordering::Relaxed);
        let (ot, or) = oneshot::channel();
        lock(&vm.waiting).insert(req_id, ot);
        let inputs = req
            .inputs
            .into_iter()
            .map(|p| proto::ActionParam {
                path: p.path,
                value: p.value.unwrap_or_default(),
                values: p.values,
                is_leaf_list: p.is_leaf_list,
            })
            .collect();
        let msg = proto::MessageServeur {
            id_demande: req_id,
            body: Some(proto::message_serveur::Body::Action(proto::DemandeAction {
                context: Some(proto::Context {
                    vm: vm_name.clone(),
                    transaction: tx,
                    traceparent,
                }),
                point: req.point.clone(),
                name: req.name,
                keypath: req.keypath,
                username: req.username.clone(),
                usid: req.usid,
                user_context: req.user_context.clone(),
                inputs,
                timeout_ms: millis(timeout),
            })),
        };
        let send_res = tokio::time::timeout_at(deadline, sender.send(Ok(msg))).await;
        if !matches!(send_res, Ok(Ok(()))) {
            if tx != 0 {
                lock(&vm.access).remove(&tx);
                lock(&vm.deadlines).remove(&tx);
            }
            lock(&vm.waiting).remove(&req_id);
            drop(permit);
            return Err(match send_res {
                Err(_) => CompatError::TimeoutExceeded {
                    vm: vm_name,
                    call: "action".into(),
                    timeout_ms: millis(timeout) as u64,
                },
                _ => CompatError::VmDead {
                    vm: vm_name,
                    code: None,
                    signal: None,
                },
            });
        }
        // The Python worker also arms its own timer at this deadline. When both the timer's
        // response and the deadline become ready before this task is polled again, the deadline
        // must win: accepting the response would turn an expired action into a false success.
        let result = tokio::select! {
            biased;
            _ = tokio::time::sleep_until(deadline) => None,
            response = or => Some(response),
        };
        if tx != 0 {
            lock(&vm.access).remove(&tx);
            lock(&vm.deadlines).remove(&tx);
        }
        drop(permit);
        match result {
            None => {
                // Notify the VM so `cb_abort(uinfo)` runs before reporting timeout.
                let abort_msg = proto::MessageServeur {
                    id_demande: self.inner.next.fetch_add(1, Ordering::Relaxed),
                    body: Some(proto::message_serveur::Body::AbortAction(
                        proto::DemandeAbortAction {
                            target_id_demande: req_id,
                            point: req.point,
                            username: req.username,
                            usid: req.usid,
                            user_context: req.user_context,
                        },
                    )),
                };
                let _ = sender.send(Ok(abort_msg)).await;
                let grace = self
                    .inner
                    .config
                    .stop_timeout
                    .min(Duration::from_millis(250));
                tokio::time::sleep(grace).await;
                if lock(&vm.waiting).remove(&req_id).is_some() {
                    record_timed_out_request(&vm, req_id);
                }
                let mut counters = lock(&self.inner.counters);
                counters.exceeded_timeouts = counters.exceeded_timeouts.saturating_add(1);
                Err(CompatError::TimeoutExceeded {
                    vm: vm_name,
                    call: "action".into(),
                    timeout_ms: millis(timeout) as u64,
                })
            }
            Some(Err(_)) => Err(CompatError::VmDead {
                vm: vm_name,
                code: None,
                signal: None,
            }),
            Some(Ok(rep)) => match rep.outcome {
                Some(proto::reponse_rappel::Outcome::Success(s)) => Ok(ActionResult {
                    outputs: s
                        .outputs
                        .into_iter()
                        .map(|p| ActionParam {
                            path: p.path,
                            value: (!p.is_leaf_list).then_some(p.value),
                            values: p.values,
                            is_leaf_list: p.is_leaf_list,
                        })
                        .collect(),
                }),
                Some(proto::reponse_rappel::Outcome::Error(e)) => {
                    Err(CompatError::ExceptionPython {
                        vm: vm_name,
                        point: req.point,
                        class_name: sanitize_line(&e.class_name, 256),
                        message: sanitize_line(&e.message, 1024),
                        trace: sanitize_trace(&e.trace, 8192),
                    })
                }
                None => Err(CompatError::BridgeProtocol {
                    vm: vm_name,
                    reason: "action reply without outcome".into(),
                }),
            },
        }
    }

    /// Invokes a registered Python validation point (`ncs.dp.ValidationPoint.cb_validate`).
    pub async fn invoke_validation(&self, req: ValidationRequest) -> Result<(), CompatError> {
        if self.inner.stopped.load(Ordering::SeqCst) {
            return Err(CompatError::BridgeStopped);
        }
        let recorded = lock(&self.inner.validations)
            .get(&req.point)
            .cloned()
            .ok_or_else(|| CompatError::MissingCallback {
                servicepoint: req.point.clone(),
            })?;
        let vm = lock(&self.inner.vms)
            .get(recorded.vm.name())
            .cloned()
            .ok_or_else(|| CompatError::VmDead {
                vm: recorded.vm.name().to_owned(),
                code: None,
                signal: None,
            })?;
        let timeout = req
            .timeout
            .unwrap_or(self.inner.config.request_timeout)
            .min(self.inner.config.request_timeout)
            .min(Duration::from_millis(u32::MAX as u64));
        let start = tokio::time::Instant::now();
        let deadline = start.checked_add(timeout).unwrap_or(start);
        let vm_name = recorded.vm.name().to_owned();
        let sender = wait_stream(&self.inner, &vm, &vm_name, deadline, timeout, "request").await?;
        let permit = tokio::time::timeout_at(deadline, vm.semaphore.acquire())
            .await
            .map_err(|_| CompatError::TimeoutExceeded {
                vm: vm_name.clone(),
                call: "request".into(),
                timeout_ms: millis(timeout) as u64,
            })?
            .map_err(|_| CompatError::VmDead {
                vm: vm_name.clone(),
                code: None,
                signal: None,
            })?;
        let traceparent = req
            .traceparent
            .filter(|t| !t.is_empty())
            .map(|t| sanitize_line(&t, 128))
            .or_else(new_traceparent)
            .unwrap_or_default();
        let resolved_access = match req.access {
            Some(acc) => Some(acc),
            None => {
                let provider = lock(&self.inner.read_provider).clone();
                match provider {
                    Some(p) => Some(
                        tokio::time::timeout_at(deadline, p.open_read_transaction())
                            .await
                            .map_err(|_| CompatError::TimeoutExceeded {
                                vm: vm_name.clone(),
                                call: "request".into(),
                                timeout_ms: millis(timeout) as u64,
                            })??,
                    ),
                    None => None,
                }
            }
        };
        let tx = if let Some(acc) = resolved_access {
            let id = self.inner.next.fetch_add(1, Ordering::Relaxed);
            lock(&vm.access).insert(id, acc);
            lock(&vm.deadlines).insert(id, deadline);
            id
        } else {
            0
        };
        let req_id = self.inner.next.fetch_add(1, Ordering::Relaxed);
        let (ot, or) = oneshot::channel();
        lock(&vm.waiting).insert(req_id, ot);
        let msg = proto::MessageServeur {
            id_demande: req_id,
            body: Some(proto::message_serveur::Body::Validation(
                proto::DemandeValidation {
                    context: Some(proto::Context {
                        vm: vm_name.clone(),
                        transaction: tx,
                        traceparent,
                    }),
                    point: req.point.clone(),
                    keypath: req.keypath,
                    value: req.value,
                    timeout_ms: millis(timeout),
                },
            )),
        };
        let send_res = tokio::time::timeout_at(deadline, sender.send(Ok(msg))).await;
        if !matches!(send_res, Ok(Ok(()))) {
            if tx != 0 {
                lock(&vm.access).remove(&tx);
                lock(&vm.deadlines).remove(&tx);
            }
            lock(&vm.waiting).remove(&req_id);
            drop(permit);
            return Err(CompatError::VmDead {
                vm: vm_name,
                code: None,
                signal: None,
            });
        }
        let result = tokio::time::timeout_at(deadline, or).await;
        if tx != 0 {
            lock(&vm.access).remove(&tx);
            lock(&vm.deadlines).remove(&tx);
        }
        drop(permit);
        match result {
            Err(_) => {
                if lock(&vm.waiting).remove(&req_id).is_some() {
                    record_timed_out_request(&vm, req_id);
                }
                Err(CompatError::TimeoutExceeded {
                    vm: vm_name,
                    call: "request".into(),
                    timeout_ms: millis(timeout) as u64,
                })
            }
            Ok(Err(_)) => Err(CompatError::VmDead {
                vm: vm_name,
                code: None,
                signal: None,
            }),
            Ok(Ok(rep)) => match rep.outcome {
                Some(proto::reponse_rappel::Outcome::Success(s)) if s.validation_code == 0 => {
                    Ok(())
                }
                Some(proto::reponse_rappel::Outcome::Success(s)) => {
                    Err(CompatError::ExceptionPython {
                        vm: vm_name,
                        point: req.point,
                        class_name: "ncs.dp.ValidationError".into(),
                        message: format!("validation returned status {}", s.validation_code),
                        trace: String::new(),
                    })
                }
                Some(proto::reponse_rappel::Outcome::Error(e)) => {
                    Err(CompatError::ExceptionPython {
                        vm: vm_name,
                        point: req.point,
                        class_name: sanitize_line(&e.class_name, 256),
                        message: sanitize_line(&e.message, 1024),
                        trace: sanitize_trace(&e.trace, 8192),
                    })
                }
                None => Err(CompatError::BridgeProtocol {
                    vm: vm_name,
                    reason: "validation reply without outcome".into(),
                }),
            },
        }
    }

    /// The bridge counters (restarts, callbacks, timeouts).
    ///
    /// ```no_run
    /// # fn example(bridge: &nos_compat::python_bridge::PythonBridge) {
    /// let _c = bridge.counters();
    /// # }
    /// ```
    pub fn counters(&self) -> BridgeCounters {
        let mut counters = *lock(&self.inner.counters);
        counters.dropped_log_lines = lock(&self.inner.vms)
            .values()
            .map(|vm| lock(&vm.log_limiter).dropped_lines)
            .fold(0u64, u64::saturating_add);
        counters
    }

    /// The external callback of a service point, usable as `Arc<dyn ExternalServiceCallback>` and
    /// registrable by `ServicePointRegistry::record_external_callback`. Chooses the VM that
    /// registered `point` **on each call** (a restarted VM is served again). For a point
    /// that no VM has registered, the object is returned anyway: its `create` returns
    /// `ExternalCallbackError::Absent` (`MissingCallback`), without sending anything to a VM.
    ///
    /// **Determinism**: a point is served by **only one** VM (a second `EnregistrerPoint` of the same
    /// point by another VM is refused); if the intermediate state of a restart showed two, the
    /// VM with the smallest name wins. The result of `callback_for` thus never depends on an
    /// arrival order.
    ///
    /// A `create`: the bridge allocates a request and transaction identifier, sends the request on
    /// `Rappels` with its timeout and the `traceparent`, relays the VM's calls to
    /// `CallbackContext::access`, then returns the properties or a typed error. Never more than
    /// `max_simultaneous_callbacks` requests in flight per VM; the reply is always attached to **its**
    /// request. One callback too many (the 9th when 8 are in progress) **waits its turn** in a queue
    /// **bounded by its own timeout** (the timeout starts on entry into `create`); if it expires before
    /// leaving, it returns `TimeoutExceeded` with the call `file-callbacks`, and nothing is sent to the VM. Which
    /// timeout prevails (`CallbackContext::timeout` or `request_timeout`), the outcome of a `TimeoutExceeded` (the VM
    /// is killed, restarted, and the other pending requests of this VM fail with `VmDead`): § 6.4
    /// of the proposal.
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use nos_services::servicepoint::{ExternalServiceCallback, ServicePointRegistry};
    /// # fn example(bridge: &nos_compat::python_bridge::PythonBridge, registry: &ServicePointRegistry) -> Result<(), nos_services::errors::ServiceError> {
    /// let callback: Arc<dyn ExternalServiceCallback> = bridge.callback_for("l3vpn-servicepoint");
    /// registry.record_external_callback("l3vpn-servicepoint", callback)?;
    /// # Ok(()) }
    /// ```
    pub fn callback_for(&self, point: &str) -> Arc<dyn ExternalServiceCallback> {
        Arc::new(BridgeCallback {
            inner: self.inner.clone(),
            point: point.to_owned(),
        })
    }
}

impl Drop for PythonBridge {
    fn drop(&mut self) {
        if self.inner.stopped.swap(true, Ordering::SeqCst) {
            return;
        }
        let vms: Vec<_> = lock(&self.inner.vms).values().cloned().collect();
        for vm in vms {
            vm.stopped_voluntarily.store(true, Ordering::SeqCst);
            let child = lock(&vm.child).take();
            if let Some(mut child) = child {
                let pid = child.id();
                kill_group(pid);
                let _ = child.kill();
                for attempt in 0..50 {
                    if child.try_wait().map(|s| s.is_some()).unwrap_or(true) {
                        break;
                    }
                    if attempt == 10 {
                        kill_group(pid);
                        let _ = child.kill();
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                if child.try_wait().map(|s| s.is_none()).unwrap_or(false) {
                    std::thread::spawn(move || {
                        let _ = child.wait();
                    });
                }
            }
            if let Some(tx) = lock(&vm.server_shutdown).take() {
                let _ = tx.send(());
            }
            notify_vm_dead(&vm, "bridge abandoned");
            lock(&vm.state).status = VmStatus::WasHalted;
            let _ = fs::remove_file(&vm.socket);
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn purge_vm_registrations(inner: &Internal, vm_id: &IdVm) {
    lock(&inner.points).retain(|_, p| &p.vm != vm_id);
    lock(&inner.actions).retain(|_, a| &a.vm != vm_id);
    lock(&inner.validations).retain(|_, v| &v.vm != vm_id);
    lock(&inner.nano_services).retain(|_, n| &n.vm != vm_id);
    lock(&inner.cdb_subscribers).retain(|s| &s.vm != vm_id);
}

fn record_timed_out_request(vm: &VmInternal, req_id: u64) {
    let mut queue = lock(&vm.timed_out_requests);
    while queue.len() >= 256 {
        queue.pop_front();
    }
    queue.push_back(req_id);
}

fn take_timed_out_request(vm: &VmInternal, req_id: u64) -> bool {
    let mut queue = lock(&vm.timed_out_requests);
    if let Some(pos) = queue.iter().position(|&id| id == req_id) {
        queue.remove(pos);
        true
    } else {
        false
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedCdbStep {
    module: Option<String>,
    local: String,
    keys: Option<Vec<String>>,
}

fn canonicalize_cdb_module(module: &str) -> String {
    if module == "ncs" {
        "tailf-ncs".to_owned()
    } else {
        module.to_owned()
    }
}

fn parse_cdb_braced_keys(inner: &str) -> Option<Vec<String>> {
    let mut vals = Vec::new();
    let mut chars = inner.chars().peekable();
    loop {
        while chars.peek().is_some_and(|c| c.is_whitespace()) {
            chars.next();
        }
        let Some(&first) = chars.peek() else {
            return Some(vals);
        };
        let mut val = String::new();
        if first == '"' || first == '\'' {
            chars.next();
            loop {
                match chars.next()? {
                    '\\' if first == '"' => match chars.next()? {
                        'n' => val.push('\n'),
                        't' => val.push('\t'),
                        other => val.push(other),
                    },
                    c if c == first => break,
                    c => val.push(c),
                }
            }
        } else {
            while let Some(&c) = chars.peek() {
                if c.is_whitespace() {
                    break;
                }
                val.push(c);
                chars.next();
            }
        }
        vals.push(val);
    }
}

fn parse_cdb_bracket_keys(mut rest: &str) -> Option<Vec<String>> {
    let mut vals = Vec::new();
    while !rest.is_empty() {
        let after_open = rest.strip_prefix('[')?;
        let mut quote = None::<char>;
        let mut escaped = false;
        let mut close_idx = None;
        for (i, c) in after_open.char_indices() {
            if let Some(q) = quote {
                if escaped {
                    escaped = false;
                } else if c == '\\' && q == '"' {
                    escaped = true;
                } else if c == q {
                    quote = None;
                }
            } else if c == '\'' || c == '"' {
                quote = Some(c);
            } else if c == ']' {
                close_idx = Some(i);
                break;
            }
        }
        let close = close_idx?;
        let pred = &after_open[..close];
        rest = after_open[close + 1..].trim_start();
        let (_, raw_val) = pred.split_once('=')?;
        let v = raw_val.trim();
        if let Some(inner) = v.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
            vals.push(inner.to_owned());
        } else if let Some(inner) = v.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
            let mut out = String::with_capacity(inner.len());
            let mut chars = inner.chars();
            while let Some(c) = chars.next() {
                if c == '\\' {
                    match chars.next()? {
                        'n' => out.push('\n'),
                        't' => out.push('\t'),
                        other => out.push(other),
                    }
                } else {
                    out.push(c);
                }
            }
            vals.push(out);
        } else {
            vals.push(v.to_owned());
        }
    }
    Some(vals)
}

fn parse_cdb_path_steps(path: &str) -> Option<Vec<ParsedCdbStep>> {
    let trimmed = path.trim();
    if trimmed == "/" {
        return Some(Vec::new());
    }
    if !trimmed.starts_with('/') {
        return None;
    }
    let mut raw_steps = Vec::new();
    let mut depth = 0usize;
    let mut quote = None::<char>;
    let mut escaped = false;
    let mut start = 1usize;
    for (idx, ch) in trimmed.char_indices().skip(1) {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' && q == '"' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '\'' | '"' => quote = Some(ch),
            '[' | '{' => depth += 1,
            ']' | '}' => depth = depth.saturating_sub(1),
            '/' if depth == 0 => {
                if idx > start {
                    raw_steps.push(&trimmed[start..idx]);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    if quote.is_some() || depth != 0 {
        return None;
    }
    if start < trimmed.len() {
        raw_steps.push(&trimmed[start..]);
    }
    let mut parsed = Vec::with_capacity(raw_steps.len());
    let mut inherited_mod: Option<String> = None;
    for step in raw_steps {
        let name_end = step.find(['[', '{']).unwrap_or(step.len());
        let head = &step[..name_end];
        let tail = step[name_end..].trim();
        let (module, local) = match head.split_once(':') {
            Some((m, l)) => {
                let canon = canonicalize_cdb_module(m);
                inherited_mod = Some(canon.clone());
                (Some(canon), l.to_owned())
            }
            None => (inherited_mod.clone(), head.to_owned()),
        };
        let keys = if tail.is_empty() {
            None
        } else if let Some(inner) = tail.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
            Some(parse_cdb_braced_keys(inner)?)
        } else if tail.starts_with('[') {
            Some(parse_cdb_bracket_keys(tail)?)
        } else {
            return None;
        };
        parsed.push(ParsedCdbStep {
            module,
            local,
            keys,
        });
    }
    Some(parsed)
}

fn cdb_paths_intersect(subscription: &str, changed: &str) -> bool {
    if let (Some(sub_steps), Some(chg_steps)) = (
        parse_cdb_path_steps(subscription),
        parse_cdb_path_steps(changed),
    ) {
        for (a, b) in sub_steps.iter().zip(chg_steps.iter()) {
            if a.local != b.local {
                return false;
            }
            if let (Some(ma), Some(mb)) = (&a.module, &b.module)
                && ma != mb
            {
                return false;
            }
            if let (Some(ka), Some(kb)) = (&a.keys, &b.keys)
                && ka != kb
            {
                return false;
            }
        }
        return true;
    }
    let inside = |parent: &str, child: &str| {
        child == parent
            || child.strip_prefix(parent).is_some_and(|tail| {
                parent == "/"
                    || tail.starts_with('/')
                    || tail.starts_with('{')
                    || tail.starts_with('[')
            })
    };
    inside(subscription, changed) || inside(changed, subscription)
}
fn io_compat(p: &Path) -> CompatError {
    CompatError::Io {
        path: p.to_path_buf(),
        message: "cannot access the bridge directory".into(),
    }
}
fn bridge_dir_error(p: &Path, reason: &str) -> CompatError {
    CompatError::InvalidBridgeDirectory {
        directory: p.to_path_buf(),
        reason: reason.into(),
    }
}
fn vm_startup(vm: &str, reason: &str) -> CompatError {
    CompatError::VmStartup {
        vm: vm.into(),
        reason: reason.into(),
    }
}
fn millis(d: Duration) -> u32 {
    d.as_millis().min(u32::MAX as u128) as u32
}
fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= VM_NAME_LENGTH_MAX
        && n.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        && !n.contains("..")
}
fn token() -> String {
    let mut b = [0u8; 32];
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        use std::io::Read;
        if f.read_exact(&mut b).is_ok() {
            return b.iter().map(|x| format!("{x:02x}")).collect();
        }
    }
    // Launch refused if system randomness is missing; this random value is not used as a secret.
    String::new()
}
fn new_traceparent() -> Option<String> {
    let random = token();
    if random.len() != 64 {
        return None;
    }
    let trace = &random[..32];
    let span = &random[32..48];
    if trace.bytes().all(|b| b == b'0') || span.bytes().all(|b| b == b'0') {
        return None;
    }
    Some(format!("00-{trace}-{span}-01"))
}
fn constant_time(a: &[u8], b: &[u8]) -> bool {
    let mut d = a.len() ^ b.len();
    for i in 0..a.len().max(b.len()) {
        d |= (a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0)) as usize;
    }
    d == 0
}

async fn start_process(i: &Arc<Internal>, vm: &Arc<VmInternal>) -> Result<(), CompatError> {
    *lock(&vm.cause_death) = None;
    let current_token = lock(&vm.token).clone();
    if current_token.len() != 64 {
        return Err(vm_startup(
            vm.state
                .lock()
                .map(|s| s.id.name().to_owned())
                .unwrap_or_default()
                .as_str(),
            "system randomness source unavailable",
        ));
    }
    let _ = fs::remove_file(&vm.socket);
    let listener = UnixListener::bind(&vm.socket).map_err(|e| {
        vm_startup(
            vm.state
                .lock()
                .map(|s| s.id.name().to_owned())
                .unwrap_or_default()
                .as_str(),
            &format!("socket Unix: {e}"),
        )
    })?;
    let mut perms = fs::metadata(&vm.socket)
        .map_err(|_| io_compat(&vm.socket))?
        .permissions();
    perms.set_mode(0o600);
    fs::set_permissions(&vm.socket, perms).map_err(|_| io_compat(&vm.socket))?;
    let name = vm
        .state
        .lock()
        .map(|s| s.id.name().to_owned())
        .unwrap_or_default();
    let mut cmd = if let Some(args) = &vm.definition.command {
        let (program, rest) = args
            .split_first()
            .ok_or_else(|| vm_startup(&name, "empty launch command"))?;
        let mut c = Command::new(program);
        c.args(rest);
        c
    } else {
        let mut c = Command::new(&i.config.program_python);
        c.args([
            "-s",
            "-B",
            "-c",
            "import ncs.application as a; a._start_vm()",
        ]);
        c
    };
    let paths: Vec<String> = i
        .config
        .python_bridge_paths
        .iter()
        .chain(vm.definition.python_path.iter())
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    cmd.env_clear()
        .env("PYTHONPATH", paths.join(":"))
        .env(
            "NOS_PONT_ADRESSE",
            format!("unix://{}", vm.socket.display()),
        )
        .env("NOS_PONT_JETON", &current_token)
        .env("NOS_VM_NOM", &name)
        .env("LANG", "C.UTF-8")
        .env("PATH", "/usr/bin:/bin")
        .current_dir(&i.directory)
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(m) = i.config.max_memory_mib {
        let bytes = m
            .checked_mul(1024 * 1024)
            .ok_or_else(|| vm_startup(&name, "memory limit too large"))?;
        let mut c = Command::new("prlimit");
        c.arg(format!("--data={bytes}")).arg("--");
        if let Some(args) = &vm.definition.command {
            c.args(args);
        } else {
            c.arg(&i.config.program_python).args([
                "-s",
                "-B",
                "-c",
                "import ncs.application as a; a._start_vm()",
            ]);
        }
        c.env_clear()
            .env("PYTHONPATH", paths_join(&i.config, &vm.definition))
            .env(
                "NOS_PONT_ADRESSE",
                format!("unix://{}", vm.socket.display()),
            )
            .env("NOS_PONT_JETON", &current_token)
            .env("NOS_VM_NOM", &name)
            .env("LANG", "C.UTF-8")
            .env("PATH", "/usr/bin:/bin")
            .current_dir(&i.directory)
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd = c;
    }
    let program = cmd.get_program().to_string_lossy().into_owned();
    let mut child = cmd.spawn().map_err(|e| {
        vm_startup(
            &name,
            &format!("launching process {}: {e}", sanitize_line(&program, 512)),
        )
    })?;
    if let Some(out) = child.stdout.take() {
        read_output(
            out,
            format!("vm:{name}:stdout"),
            i.config.max_log_line_size,
            i.config.max_log_throughput,
            &current_token,
            vm.log_limiter.clone(),
        );
    }
    if let Some(err) = child.stderr.take() {
        read_output(
            err,
            format!("vm:{name}:stderr"),
            i.config.max_log_line_size,
            i.config.max_log_throughput,
            &current_token,
            vm.log_limiter.clone(),
        );
    }
    *lock(&vm.child) = Some(child);
    if i.stopped.load(Ordering::SeqCst) {
        stop_process(i, vm, Duration::ZERO).await;
        return Err(CompatError::BridgeStopped);
    }
    if let Some(prev_shutdown) = lock(&vm.server_shutdown).take() {
        let _ = prev_shutdown.send(());
    }
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    *lock(&vm.server_shutdown) = Some(shutdown_tx);
    let i2 = i.clone();
    let vm2 = vm.clone();
    tokio::spawn(async move {
        let incoming = tonic::codegen::tokio_stream::wrappers::UnixListenerStream::new(listener);
        let service = GrpcBridge {
            inner: i2.clone(),
            vm: vm2.clone(),
        };
        let vm3 = vm2.clone();
        if let Err(e) = Server::builder()
            .add_service(
                proto::server_server::ServerServer::new(service)
                    .max_decoding_message_size(i2.config.max_message_size)
                    .max_encoding_message_size(i2.config.max_message_size),
            )
            .serve_with_incoming_shutdown(incoming, async move {
                let _ = shutdown_rx.await;
            })
            .await
        {
            let message = sanitize_line(&e.to_string(), ERROR_MESSAGE_LENGTH_MAX);
            lock(&vm3.state).last_error = Some(VmError {
                class_name: "ServeurGrpc".into(),
                message: message.clone(),
                trace: String::new(),
            });
            tracing::error!(target: "nos_compat::python", error = %e, "Unix gRPC server interrupted");
        }
    });
    let child_pid = lock(&vm.child).as_ref().map(Child::id).unwrap_or_default();
    let timeout = i.config.connection_timeout;
    let opening = i.config.flow_open_timeout;
    let mut connected = false;
    let start = tokio::time::Instant::now();
    loop {
        if let Some(cur_path) = lock(&vm.child).as_mut()
            && cur_path.try_wait().ok().flatten().is_some()
        {
            break;
        }
        let ready_flag = lock(&vm.state).status == VmStatus::Ready;
        let flow_open = lock(&vm.outputs).is_some();
        if ready_flag && flow_open {
            connected = true;
            break;
        }
        let version_denied = *lock(&vm.version_denied);
        if let Some(received_entry) = version_denied {
            kill_group(child_pid);
            stop_process(i, vm, Duration::ZERO).await;
            return Err(CompatError::ProtocolVersion {
                expected_value: VERSION_PROTOCOL,
                received_entry,
            });
        }
        let elapsed = start.elapsed();
        if (lock(&vm.state).status != VmStatus::Ready && elapsed >= timeout) || elapsed >= opening {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    if connected {
        let mut counters = lock(&i.counters);
        counters.launches = counters.launches.saturating_add(1);
        Ok(())
    } else {
        let flow_expected = lock(&vm.state).status == VmStatus::Ready;
        let server_error = lock(&vm.state)
            .last_error
            .as_ref()
            .filter(|e| e.class_name == "ServeurGrpc")
            .map(|e| format!("; gRPC server: {}", e.message))
            .unwrap_or_default();
        kill_group(child_pid);
        stop_process(i, vm, Duration::ZERO).await;
        // The startup failed: the VM is no longer ready (the Hello handshake may have succeeded without the Callbacks stream).
        define_status_if_active(vm, VmStatus::Startup);
        Err(CompatError::VmStartup {
            vm: name,
            reason: format!(
                "{} within the timeout of {} ms{server_error}",
                if flow_expected {
                    "Rappels stream not open"
                } else {
                    "no Bonjour"
                },
                if flow_expected {
                    opening.as_millis()
                } else {
                    timeout.as_millis()
                }
            ),
        })
    }
}
fn paths_join(c: &ConfigBridge, d: &DefinitionVm) -> String {
    c.python_bridge_paths
        .iter()
        .chain(d.python_path.iter())
        .map(|p| p.to_string_lossy())
        .collect::<Vec<_>>()
        .join(":")
}
fn read_output<R: std::io::Read + Send + 'static>(
    r: R,
    target: String,
    max: usize,
    throughput: u32,
    secret: &str,
    limiter: Arc<Mutex<LogLimiter>>,
) {
    let secret = secret.to_owned();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(r);
        let mut line = Vec::new();
        loop {
            match read_bounded_line(&mut reader, &mut line, max) {
                Ok((0, false)) | Err(_) => break,
                Ok((_, truncated_text)) => {
                    if truncated_text && max >= '…'.len_utf8() {
                        let end = max - '…'.len_utf8();
                        line.truncate(end.min(line.len()));
                        line.extend_from_slice("…".as_bytes());
                    }
                    if authorize_log(&limiter, throughput) {
                        let s = String::from_utf8_lossy(&line);
                        let s = s.replace(&secret, "***").replace(['\n', '\r'], " ");
                        tracing::info!(target: "nos_compat::python", component = %target, message = %sanitize_line(&s, max));
                    }
                }
            }
        }
    });
}

fn authorize_log(limiter: &Mutex<LogLimiter>, throughput_max: u32) -> bool {
    let mut limit = lock(limiter);
    if limit.start.elapsed() >= Duration::from_secs(1) {
        limit.start = std::time::Instant::now();
        limit.lines = 0;
    }
    if limit.lines >= throughput_max {
        limit.dropped_lines = limit.dropped_lines.saturating_add(1);
        return false;
    }
    limit.lines = limit.lines.saturating_add(1);
    true
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    line: &mut Vec<u8>,
    max: usize,
) -> std::io::Result<(usize, bool)> {
    line.clear();
    let mut length = 0usize;
    let mut truncated_text = false;
    loop {
        let buffer = reader.fill_buf()?;
        if buffer.is_empty() {
            return Ok((length, truncated_text));
        }
        let line_end = buffer.iter().position(|b| *b == b'\n');
        let consume = line_end.map_or(buffer.len(), |p| p + 1);
        let remaining = max.saturating_sub(line.len());
        let keep = remaining.min(consume);
        line.extend_from_slice(&buffer[..keep]);
        length = length.saturating_add(consume);
        truncated_text |= keep < consume;
        reader.consume(consume);
        if line_end.is_some() {
            return Ok((length, truncated_text));
        }
    }
}
/// Sends SIGKILL to the process group of `pid`. Never blocks the caller (the runtime threads
/// included): the `kill` helper is spawned and reaped by a short-lived thread. Call it only while
/// the child has NOT been reaped yet, otherwise `pid` may already belong to another process.
fn kill_group(pid: u32) {
    if pid == 0 {
        return;
    }
    if let Ok(mut helper) = Command::new("kill")
        .args(["-KILL", "--", &format!("-{pid}")])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        let _ = std::thread::Builder::new()
            .name("nos-kill-group".into())
            .spawn(move || {
                let _ = helper.wait();
            });
    }
}

/// Records the cause of death of a VM killed because a call exceeded its timeout.
fn note_delay(vm: &VmInternal, timeout_ms: u32) {
    note_death_cause(
        vm,
        VmError {
            class_name: "DelaiDepasse".into(),
            message: format!("request call: timeout of {timeout_ms} ms exceeded"),
            trace: String::new(),
        },
    );
}

/// Publishes at once the cause of death of a VM and keeps it for the supervisor (which does not
/// replace it with the process exit code).
fn note_death_cause(vm: &VmInternal, error: VmError) {
    lock(&vm.state).last_error = Some(error.clone());
    *lock(&vm.cause_death) = Some(error);
}

fn kill_blocked_vm(vm: &VmInternal) {
    if let Some(pid) = lock(&vm.child).as_ref().map(Child::id) {
        kill_group(pid);
    }
    notify_vm_dead(vm, "Python process blocked then stopped");
}

fn notify_vm_dead(vm: &VmInternal, message: &str) {
    let pending = std::mem::take(&mut *lock(&vm.waiting));
    for (_, tx) in pending {
        let _ = tx.send(proto::ReponseRappel {
            id_demande: 0,
            outcome: Some(proto::reponse_rappel::Outcome::Error(proto::ErreurPont {
                code: proto::CodeErreur::Internal as i32,
                class_name: "VmMorte".into(),
                message: message.into(),
                trace: String::new(),
            })),
        });
    }
    lock(&vm.timed_out_requests).clear();
    lock(&vm.access).clear();
    lock(&vm.maapi_transactions).clear();
    lock(&vm.operational_transactions).clear();
    lock(&vm.deadlines).clear();
}
async fn stop_process(i: &Arc<Internal>, vm: &Arc<VmInternal>, timeout: Duration) {
    let pid = lock(&vm.child).as_ref().map(Child::id).unwrap_or_default();
    let timeout = timeout.min(Duration::from_millis(u32::MAX as u64));
    let start = tokio::time::Instant::now();
    let deadline = start.checked_add(timeout).unwrap_or(start);
    // Once `try_wait` has reaped the child the pid may be recycled: the group is then never signalled.
    let mut reaped = pid == 0;
    while pid != 0 && tokio::time::Instant::now() < deadline {
        let terminated = lock(&vm.child)
            .as_mut()
            .and_then(|child| child.try_wait().ok().flatten())
            .is_some();
        if terminated {
            reaped = true;
            break;
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        tokio::time::sleep(remaining.min(Duration::from_millis(10))).await;
    }
    if !reaped {
        kill_group(pid);
    }
    let child = { lock(&vm.child).take() };
    if let Some(mut child) = child {
        // Polling wait (never a blocking `wait` on an executor thread); the signal is
        // re-sent while the child is still alive: a lost signal must not block the stop.
        for attempt in 0..500 {
            if child.try_wait().map(|s| s.is_some()).unwrap_or(true) {
                break;
            }
            if attempt % 20 == 0 {
                kill_group(pid);
            }
            let _ = child.kill();
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    if let Some(tx) = lock(&vm.server_shutdown).take() {
        let _ = tx.send(());
    }
    notify_vm_dead(vm, "bridge stopped");
    let _ = fs::remove_file(&vm.socket);
    let _ = i;
}

fn launch_supervisor(i: Arc<Internal>, vm: Arc<VmInternal>) {
    tokio::spawn(async move {
        let mut failures = 0u32;
        let policy = Supervisor::new(
            i.config.waiting_relaunch_initial,
            i.config.waiting_relaunch_max,
            i.config.failures_before_failed,
        );
        loop {
            if i.stopped.load(Ordering::SeqCst)
                || vm.stopped_voluntarily.load(Ordering::SeqCst)
                || lock(&vm.state).status == VmStatus::WasHalted
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
            let output = {
                let mut child = lock(&vm.child);
                match child.as_mut().and_then(|c| c.try_wait().ok().flatten()) {
                    Some(s) => {
                        *child = None;
                        Some(s)
                    }
                    None => None,
                }
            };
            if i.stopped.load(Ordering::SeqCst) || vm.stopped_voluntarily.load(Ordering::SeqCst) {
                break;
            }
            if let Some(status) = output {
                use std::os::unix::process::ExitStatusExt;
                failures = failures.saturating_add(1);
                let name = vm
                    .state
                    .lock()
                    .map(|e| e.id.name().to_owned())
                    .unwrap_or_default();
                let error = VmError {
                    class_name: "VmMorte".into(),
                    message: status
                        .code()
                        .map(|c| format!("code {c}"))
                        .or_else(|| status.signal().map(|s| format!("signal {s}")))
                        .unwrap_or_else(|| "unknown output".into()),
                    trace: String::new(),
                };
                // The cause recorded before death (protocol fault, timeout) takes precedence over the exit code.
                let cause = lock(&vm.cause_death).take();
                lock(&vm.state).last_error = Some(cause.unwrap_or(error));
                notify_vm_dead(&vm, "Python process stopped");
                if let Some(tx) = lock(&vm.server_shutdown).take() {
                    let _ = tx.send(());
                }
                if failures >= policy.max_failures() {
                    define_status_if_active(&vm, VmStatus::InFailure);
                    break;
                }
                if !define_status_if_active(&vm, VmStatus::Startup) {
                    break;
                }
                let waiting = policy.waiting_relaunch(failures);
                let _ = &name;
                tokio::time::sleep(waiting).await;
                let _cycle = vm.cycle_process.lock().await;
                if i.stopped.load(Ordering::SeqCst) || vm.stopped_voluntarily.load(Ordering::SeqCst)
                {
                    break;
                }
                lock(&vm.outputs).take();
                let new_token = token();
                if new_token.is_empty() {
                    define_status_if_active(&vm, VmStatus::InFailure);
                    break;
                }
                *lock(&vm.token) = new_token;
                {
                    let mut state = lock(&vm.state);
                    state.relaunches = state.relaunches.saturating_add(1);
                }
                {
                    let mut counters = lock(&i.counters);
                    counters.relaunches = counters.relaunches.saturating_add(1);
                }
                match start_process(&i, &vm).await {
                    Ok(()) => {
                        failures = 0;
                    }
                    Err(e @ CompatError::ProtocolVersion { .. }) => {
                        lock(&vm.state).last_error = Some(VmError {
                            class_name: "VersionProtocole".into(),
                            message: e.to_string(),
                            trace: String::new(),
                        });
                        define_status_if_active(&vm, VmStatus::InFailure);
                        break;
                    }
                    Err(e) => {
                        lock(&vm.state).last_error = Some(VmError {
                            class_name: "VmDemarrage".into(),
                            message: e.to_string(),
                            trace: String::new(),
                        });
                    }
                }
            } else if lock(&vm.child).is_none() && lock(&vm.state).status == VmStatus::Startup {
                failures = failures.saturating_add(1);
                if failures >= policy.max_failures() {
                    define_status_if_active(&vm, VmStatus::InFailure);
                    break;
                }
                tokio::time::sleep(policy.waiting_relaunch(failures)).await;
                let _cycle = vm.cycle_process.lock().await;
                if i.stopped.load(Ordering::SeqCst) || vm.stopped_voluntarily.load(Ordering::SeqCst)
                {
                    break;
                }
                *lock(&vm.token) = token();
                {
                    let mut state = lock(&vm.state);
                    state.relaunches = state.relaunches.saturating_add(1);
                }
                {
                    let mut counters = lock(&i.counters);
                    counters.relaunches = counters.relaunches.saturating_add(1);
                }
                match start_process(&i, &vm).await {
                    Ok(()) => {
                        failures = 0;
                    }
                    Err(e @ CompatError::ProtocolVersion { .. }) => {
                        lock(&vm.state).last_error = Some(VmError {
                            class_name: "VersionProtocole".into(),
                            message: e.to_string(),
                            trace: String::new(),
                        });
                        define_status_if_active(&vm, VmStatus::InFailure);
                        break;
                    }
                    Err(e) => {
                        lock(&vm.state).last_error = Some(VmError {
                            class_name: "VmDemarrage".into(),
                            message: e.to_string(),
                            trace: String::new(),
                        });
                    }
                }
            }
        }
    });
}

fn define_status_if_active(vm: &VmInternal, status: VmStatus) -> bool {
    let mut state = lock(&vm.state);
    if vm.stopped_voluntarily.load(Ordering::SeqCst) {
        return false;
    }
    state.status = status;
    true
}

struct GrpcBridge {
    inner: Arc<Internal>,
    vm: Arc<VmInternal>,
}
type OutgoingFlow =
    tonic::codegen::tokio_stream::wrappers::ReceiverStream<Result<proto::MessageServeur, Status>>;

struct RpcError {
    code: tonic::Code,
    message: &'static str,
}

impl From<RpcError> for Status {
    fn from(e: RpcError) -> Self {
        match e.code {
            tonic::Code::InvalidArgument => Self::invalid_argument(e.message),
            tonic::Code::Unauthenticated => Self::unauthenticated(e.message),
            tonic::Code::PermissionDenied => Self::permission_denied(e.message),
            tonic::Code::FailedPrecondition => Self::failed_precondition(e.message),
            tonic::Code::ResourceExhausted => Self::resource_exhausted(e.message),
            _ => Self::unknown(e.message),
        }
    }
}

fn auth<T>(r: &Request<T>, vm: &VmInternal) -> Result<(), RpcError> {
    let value = r
        .metadata()
        .get(TOKEN_METADATA)
        .and_then(|m| m.to_str().ok())
        .unwrap_or("");
    if constant_time(value.as_bytes(), lock(&vm.token).as_bytes()) {
        Ok(())
    } else {
        let vm_name = lock(&vm.state).id.name().to_owned();
        tracing::warn!(target: "nos_compat::python", vm = %vm_name, "token refused: call rejected");
        Err(RpcError {
            code: tonic::Code::Unauthenticated,
            message: "token refused",
        })
    }
}
fn identity(vm: &VmInternal, c: Option<&proto::Context>) -> Result<(), RpcError> {
    let c = c.ok_or(RpcError {
        code: tonic::Code::InvalidArgument,
        message: "context missing",
    })?;
    if c.vm
        != vm
            .state
            .lock()
            .map(|e| e.id.name().to_owned())
            .unwrap_or_default()
    {
        return Err(RpcError {
            code: tonic::Code::PermissionDenied,
            message: "VM identity refused",
        });
    }
    if c.transaction != 0 && !lock(&vm.access).contains_key(&c.transaction) {
        return Err(RpcError {
            code: tonic::Code::FailedPrecondition,
            message: "unknown or finished transaction",
        });
    }
    Ok(())
}
fn err(code: proto::CodeErreur, class_name: &str, message: &str) -> Option<proto::ErreurPont> {
    Some(proto::ErreurPont {
        code: code as i32,
        class_name: class_name.into(),
        message: sanitize_line(message, ERROR_MESSAGE_LENGTH_MAX),
        trace: String::new(),
    })
}
fn service_error(e: nos_services::errors::ServiceError) -> proto::ErreurPont {
    use nos_services::resource_manager::ResourceManagerError as RmErr;

    if let nos_services::errors::ServiceError::ResourceManager(rm) = &e {
        let (code, class_name) = match rm.as_ref() {
            RmErr::PoolExhausted { .. } => {
                (proto::CodeErreur::ResourceExhausted, "PoolExhaustedError")
            }
            RmErr::PoolNotFound { .. } => (proto::CodeErreur::Data, "PoolNotFoundError"),
            RmErr::OwnerMismatch { .. }
            | RmErr::RequestedAlreadyAllocated { .. }
            | RmErr::AllocationOwnedByService { .. }
            | RmErr::PoolNotEmptyOnDelete { .. }
            | RmErr::PoolShrinkRejected { .. } => {
                (proto::CodeErreur::Conflict, "AllocationConflictError")
            }
            _ => (proto::CodeErreur::Data, "ResourceError"),
        };
        return proto::ErreurPont {
            code: code as i32,
            class_name: class_name.into(),
            message: sanitize_line(&rm.to_string(), ERROR_MESSAGE_LENGTH_MAX),
            trace: String::new(),
        };
    }
    proto::ErreurPont {
        code: proto::CodeErreur::Data as i32,
        class_name: "ErreurService".into(),
        message: sanitize_line(&e.to_string(), ERROR_MESSAGE_LENGTH_MAX),
        trace: String::new(),
    }
}
fn access(
    vm: &VmInternal,
    c: &proto::Context,
) -> Result<Arc<dyn nos_services::servicepoint::ServiceTransactionAccess>, RpcError> {
    lock(&vm.access)
        .get(&c.transaction)
        .cloned()
        .ok_or(RpcError {
            code: tonic::Code::FailedPrecondition,
            message: "unknown or finished transaction",
        })
}

fn request_timeout(vm: &VmInternal, transaction: u64, maximum: Duration) -> Duration {
    lock(&vm.deadlines)
        .get(&transaction)
        .map(|deadline| {
            maximum.min(deadline.saturating_duration_since(tokio::time::Instant::now()))
        })
        .unwrap_or(maximum)
}

#[tonic::async_trait]
impl proto::server_server::Server for GrpcBridge {
    type CallbacksStream = OutgoingFlow;
    async fn hello(
        &self,
        r: Request<proto::BonjourDemande>,
    ) -> Result<Response<proto::BonjourReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        let name = self
            .vm
            .state
            .lock()
            .map(|e| e.id.name().to_owned())
            .unwrap_or_default();
        if d.vm != name {
            return Err(Status::permission_denied("VM identity refused"));
        }
        if d.packages.len() > ELEMENTS_VM_MAX
            || d.packages
                .iter()
                .any(|p| p.len() > COMPONENT_NAME_LENGTH_MAX)
        {
            return Err(Status::resource_exhausted("Bonjour too large"));
        }
        if d.version_protocole != VERSION_PROTOCOL {
            *lock(&self.vm.version_denied) = Some(d.version_protocole);
            return Ok(Response::new(proto::BonjourReponse {
                version_protocole: VERSION_PROTOCOL,
                emulated_ncs_version: String::new(),
                delai_nouvelle_session_ms: 0,
                delai_requete_ms: 0,
                delai_action_ms: 0,
                delai_arret_ms: 0,
                max_simultaneous_callbacks: 0,
                max_message_size: 0,
                max_log_line_size: 0,
                components: Vec::new(),
                modele_rappel_demande: 0,
                modele_rappel_effectif: 0,
                delai_ouverture_flux_ms: 0,
                periode_surveillance_parent_ms: 0,
                error: err(
                    proto::CodeErreur::ProtocolVersion,
                    "VersionProtocole",
                    "protocol version refused",
                ),
            }));
        }
        let mut state = lock(&self.vm.state);
        if self.vm.stopped_voluntarily.load(Ordering::SeqCst) || state.status == VmStatus::WasHalted
        {
            return Err(Status::failed_precondition("VM stopped"));
        }
        if state.status == VmStatus::Ready {
            return Err(Status::already_exists("Bonjour already received"));
        }
        state.status = VmStatus::Ready;
        state.packages = d.packages;
        drop(state);
        let components = self
            .vm
            .definition
            .components
            .iter()
            .map(|c| proto::ComposantADemarrer {
                package: c.package.clone(),
                component: c.component.clone(),
                class_name: c.class_name.clone(),
                startup_phase: c.startup_phase.clone().unwrap_or_default(),
            })
            .collect();
        Ok(Response::new(proto::BonjourReponse {
            version_protocole: VERSION_PROTOCOL,
            emulated_ncs_version: self.inner.config.emulated_ncs_version.clone(),
            delai_nouvelle_session_ms: millis(self.inner.config.new_session_timeout),
            delai_requete_ms: millis(self.inner.config.request_timeout),
            delai_action_ms: millis(self.inner.config.action_timeout),
            delai_arret_ms: millis(self.inner.config.stop_timeout),
            max_simultaneous_callbacks: self.inner.config.max_simultaneous_callbacks,
            max_message_size: self.inner.config.max_message_size.min(u32::MAX as usize) as u32,
            max_log_line_size: self.inner.config.max_log_line_size.min(u32::MAX as usize) as u32,
            components,
            modele_rappel_demande: if self.vm.definition.callback_model == CallbackModel::Threading
            {
                0
            } else {
                1
            },
            modele_rappel_effectif: 0,
            delai_ouverture_flux_ms: millis(self.inner.config.flow_open_timeout),
            periode_surveillance_parent_ms: millis(self.inner.config.period_monitoring_parent),
            error: None,
        }))
    }
    async fn callbacks(
        &self,
        r: Request<tonic::Streaming<proto::MessageVm>>,
    ) -> Result<Response<Self::CallbacksStream>, Status> {
        auth(&r, &self.vm)?;
        if lock(&self.vm.outputs).is_some() {
            return Err(Status::already_exists("stream already open"));
        }
        let mut input = r.into_inner();
        let opening = tokio::time::timeout(self.inner.config.flow_open_timeout, input.message())
            .await
            .map_err(|_| Status::deadline_exceeded("stream opening expired"))?
            .map_err(|_| Status::unavailable("Rappels stream interrupted"))?
            .ok_or_else(|| Status::invalid_argument("opening message missing"))?;
        let name = lock(&self.vm.state).id.name().to_owned();
        match opening.body {
            Some(proto::message_vm::Body::Opening(o)) if o.vm == name => {}
            _ => return Err(Status::permission_denied("VM identity refused")),
        }
        let (tx, rx) = mpsc::channel(64);
        let stream_pid = lock(&self.vm.child).as_ref().map(Child::id);
        *lock(&self.vm.outputs) = Some(tx.clone());
        let inner = self.inner.clone();
        let vm = self.vm.clone();
        tokio::spawn(async move {
            let mut fault = None;
            while let Ok(Some(msg)) = input.message().await {
                match msg.body {
                    Some(proto::message_vm::Body::Response(rep)) => {
                        if let Some(waiter) = lock(&vm.waiting).remove(&rep.id_demande) {
                            let _ = waiter.send(rep);
                        } else if take_timed_out_request(&vm, rep.id_demande) {
                            tracing::debug!(
                                target: "nos_compat::python",
                                id_demande = rep.id_demande,
                                "ignoring late response for already timed-out request"
                            );
                        } else {
                            fault = Some("reply to an unknown or already received request");
                            break;
                        }
                    }
                    _ => {
                        fault = Some("unexpected message on the Rappels stream");
                        break;
                    }
                }
            }
            let still_current = {
                let mut out = lock(&vm.outputs);
                if out.as_ref().is_some_and(|cur| cur.same_channel(&tx)) {
                    *out = None;
                    true
                } else {
                    false
                }
            };
            if still_current && !inner.stopped.load(Ordering::SeqCst) {
                // A protocol fault is the cause of death; a plain end of stream leaves the
                // supervisor to say why the process exited (code, signal).
                if let Some(reason) = fault {
                    note_death_cause(
                        &vm,
                        VmError {
                            class_name: "ProtocolePont".into(),
                            message: reason.into(),
                            trace: String::new(),
                        },
                    );
                }
                if let Some(pid) = lock(&vm.child).as_ref().map(Child::id)
                    && (stream_pid.is_none() || stream_pid == Some(pid))
                {
                    kill_group(pid);
                }
            }
        });
        Ok(Response::new(
            tonic::codegen::tokio_stream::wrappers::ReceiverStream::new(rx),
        ))
    }
    async fn record_point(
        &self,
        r: Request<proto::EnregistrerPointDemande>,
    ) -> Result<Response<proto::EnregistrerPointReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identity(&self.vm, d.context.as_ref())?;
        if d.point.len() > 128 || d.class_name.len() > 256 {
            return Err(Status::resource_exhausted("field too long"));
        }
        // The contract also requires that the point belongs to the VM's packages, but nothing links a
        // service point name to a package (neither the YANG nor `DefinitionVm`): only the identity (token
        // bound to the VM) and the uniqueness of the point are checked here.
        let name = self
            .vm
            .state
            .lock()
            .map(|e| e.id.clone())
            .unwrap_or_else(|_| IdVm::new("?"));
        let mut points = lock(&self.inner.points);
        if points.get(&d.point).is_some_and(|p| p.vm != name) {
            return Err(Status::already_exists("point already registered"));
        }
        points.insert(
            d.point.clone(),
            RecordedPoint {
                point: d.point,
                vm: name,
                class_name: sanitize_line(&d.class_name, 256),
                pre_modification: d.pre_modification,
                post_modification: d.post_modification,
            },
        );
        Ok(Response::new(proto::EnregistrerPointReponse {
            error: None,
        }))
    }
    async fn record_action(
        &self,
        r: Request<proto::EnregistrerActionDemande>,
    ) -> Result<Response<proto::EnregistrerActionReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identity(&self.vm, d.context.as_ref())?;
        if d.point.len() > 128 || d.class_name.len() > 256 {
            return Err(Status::resource_exhausted("field too long"));
        }
        let name = self
            .vm
            .state
            .lock()
            .map(|e| e.id.clone())
            .unwrap_or_else(|_| IdVm::new("?"));
        let mut actions = lock(&self.inner.actions);
        if actions.get(&d.point).is_some_and(|a| a.vm != name) {
            return Err(Status::already_exists("action already registered"));
        }
        actions.insert(
            d.point.clone(),
            RecordedAction {
                point: d.point,
                vm: name,
                class_name: sanitize_line(&d.class_name, 256),
            },
        );
        Ok(Response::new(proto::EnregistrerActionReponse {
            error: None,
        }))
    }
    async fn record_validation(
        &self,
        r: Request<proto::EnregistrerValidationDemande>,
    ) -> Result<Response<proto::EnregistrerValidationReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identity(&self.vm, d.context.as_ref())?;
        if d.point.len() > 128 || d.class_name.len() > 256 {
            return Err(Status::resource_exhausted("field too long"));
        }
        let name = self
            .vm
            .state
            .lock()
            .map(|e| e.id.clone())
            .unwrap_or_else(|_| IdVm::new("?"));
        let mut validations = lock(&self.inner.validations);
        if validations.get(&d.point).is_some_and(|v| v.vm != name) {
            return Err(Status::already_exists("validation already registered"));
        }
        validations.insert(
            d.point.clone(),
            RecordedValidation {
                point: d.point,
                vm: name,
                class_name: sanitize_line(&d.class_name, 256),
            },
        );
        Ok(Response::new(proto::EnregistrerValidationReponse {
            error: None,
        }))
    }
    async fn record_nano_service(
        &self,
        r: Request<proto::EnregistrerNanoDemande>,
    ) -> Result<Response<proto::EnregistrerNanoReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identity(&self.vm, d.context.as_ref())?;
        if d.point.len() > 128
            || d.componenttype.len() > 256
            || d.state.len() > 256
            || d.class_name.len() > 256
        {
            return Err(Status::resource_exhausted("field too long"));
        }
        let name = self
            .vm
            .state
            .lock()
            .map(|e| e.id.clone())
            .unwrap_or_else(|_| IdVm::new("?"));
        let key = (d.point.clone(), d.componenttype.clone(), d.state.clone());
        let mut nano_services = lock(&self.inner.nano_services);
        if nano_services.get(&key).is_some_and(|n| n.vm != name) {
            return Err(Status::already_exists("nano-service already registered"));
        }
        nano_services.insert(
            key,
            RecordedNanoService {
                point: d.point,
                componenttype: d.componenttype,
                state: d.state,
                vm: name,
                class_name: sanitize_line(&d.class_name, 256),
                has_create: d.has_create,
                has_delete: d.has_delete,
            },
        );
        Ok(Response::new(proto::EnregistrerNanoReponse { error: None }))
    }
    async fn record_cdb_subscriber(
        &self,
        r: Request<proto::DemandeAbonnementCdb>,
    ) -> Result<Response<proto::ReponseAbonnementCdb>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identity(&self.vm, d.context.as_ref())?;
        if d.keypath.len() > 4096 || !d.keypath.starts_with('/') || d.class_name.len() > 256 {
            return Err(Status::resource_exhausted("invalid CDB subscription"));
        }
        let name = self
            .vm
            .state
            .lock()
            .map(|state| state.id.clone())
            .unwrap_or_else(|_| IdVm::new("?"));
        let registration = RecordedCdbSubscriber {
            keypath: sanitize_line(&d.keypath, 4096),
            vm: name,
            class_name: sanitize_line(&d.class_name, 256),
            priority: d.priority,
            operational: d.operational,
        };
        let mut registrations = lock(&self.inner.cdb_subscribers);
        if !registrations.iter().any(|item| item == &registration) {
            if registrations.len() >= 4096 {
                return Err(Status::resource_exhausted("too many CDB subscriptions"));
            }
            registrations.push(registration);
        }
        Ok(Response::new(proto::ReponseAbonnementCdb { error: None }))
    }
    async fn component_state(
        &self,
        r: Request<proto::EtatComposantDemande>,
    ) -> Result<Response<proto::EtatComposantReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identity(&self.vm, d.context.as_ref())?;
        let status = match proto::ComponentStatus::try_from(d.status)
            .unwrap_or(proto::ComponentStatus::Unknown)
        {
            proto::ComponentStatus::Starts => VmComponentStatus::Starts,
            proto::ComponentStatus::Stopped => VmComponentStatus::Stopped,
            _ => VmComponentStatus::InFailure,
        };
        let error = d.last_error.map(|e| VmError {
            class_name: sanitize_line(&e.class_name, 256),
            message: sanitize_line(&e.message, 1024),
            trace: sanitize_trace(&e.trace, 8192),
        });
        let mut and = lock(&self.vm.state);
        if let Some(c) = and
            .components
            .iter_mut()
            .find(|c| c.component == d.component && c.package == d.package)
        {
            c.status = status;
            c.error = error.clone()
        } else {
            and.components.push(VmComponentState {
                package: sanitize_line(&d.package, 128),
                component: sanitize_line(&d.component, 128),
                class_name: sanitize_line(&d.class_name, 256),
                status,
                error,
            })
        }
        Ok(Response::new(proto::EtatComposantReponse { error: None }))
    }
    async fn open_session(
        &self,
        r: Request<proto::OuvrirSessionDemande>,
    ) -> Result<Response<proto::OuvrirSessionReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identity(&self.vm, d.context.as_ref())?;
        Ok(Response::new(proto::OuvrirSessionReponse {
            session: self.inner.next.fetch_add(1, Ordering::Relaxed),
            error: None,
        }))
    }
    async fn close_session(
        &self,
        r: Request<proto::FermerSessionDemande>,
    ) -> Result<Response<proto::FermerSessionReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identity(&self.vm, d.context.as_ref())?;
        Ok(Response::new(proto::FermerSessionReponse { error: None }))
    }
    async fn open_transaction(
        &self,
        r: Request<proto::OuvrirTransactionDemande>,
    ) -> Result<Response<proto::OuvrirTransactionReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identity(&self.vm, d.context.as_ref())?;
        if let Some(proto::ouvrir_transaction_demande::Target::RattacheeA(id)) = d.target {
            if lock(&self.vm.access).contains_key(&id) {
                return Ok(Response::new(proto::OuvrirTransactionReponse {
                    transaction: id,
                    error: None,
                }));
            }
            return Err(Status::failed_precondition("unknown transaction"));
        }
        let operational_write = matches!(
            d.target.as_ref(),
            Some(proto::ouvrir_transaction_demande::Target::Base(base))
                if *base == proto::BaseDonnees::BaseOperational as i32
        ) && d.mode == proto::ModeTransaction::ModeEcriture as i32;
        if operational_write {
            let provider = lock(&self.inner.operational_write_provider).clone();
            if let Some(provider) = provider {
                let timeout = self.inner.config.request_timeout;
                match tokio::time::timeout(timeout, provider.open_operational_write_transaction())
                    .await
                {
                    Ok(Ok(transaction)) => {
                        let id = self.inner.next.fetch_add(1, Ordering::Relaxed);
                        lock(&self.vm.access).insert(id, transaction.access());
                        lock(&self.vm.maapi_transactions).insert(id);
                        lock(&self.vm.operational_transactions).insert(id, transaction);
                        return Ok(Response::new(proto::OuvrirTransactionReponse {
                            transaction: id,
                            error: None,
                        }));
                    }
                    Ok(Err(error)) => {
                        return Ok(Response::new(proto::OuvrirTransactionReponse {
                            transaction: 0,
                            error: err(
                                proto::CodeErreur::Internal,
                                "OperationalTransaction",
                                &error.to_string(),
                            ),
                        }));
                    }
                    Err(_) => {
                        return Ok(Response::new(proto::OuvrirTransactionReponse {
                            transaction: 0,
                            error: err(
                                proto::CodeErreur::Timeout,
                                "DelaiDepasse",
                                "open transaction exceeded its time limit",
                            ),
                        }));
                    }
                }
            }
            return Ok(Response::new(proto::OuvrirTransactionReponse {
                transaction: 0,
                error: err(
                    proto::CodeErreur::NotSupported,
                    "NonSupporte",
                    "operational write transactions are not attached",
                ),
            }));
        }
        let read_provider = if matches!(
            d.target,
            Some(proto::ouvrir_transaction_demande::Target::Base(_))
        ) && d.mode == proto::ModeTransaction::ModeLecture as i32
        {
            lock(&self.inner.read_provider).clone()
        } else {
            None
        };
        if let Some(provider) = read_provider {
            let timeout = self.inner.config.request_timeout;
            match tokio::time::timeout(timeout, provider.open_read_transaction()).await {
                Ok(Ok(acc)) => {
                    let id = self.inner.next.fetch_add(1, Ordering::Relaxed);
                    lock(&self.vm.access).insert(id, acc);
                    lock(&self.vm.maapi_transactions).insert(id);
                    return Ok(Response::new(proto::OuvrirTransactionReponse {
                        transaction: id,
                        error: None,
                    }));
                }
                Ok(Err(e)) => {
                    return Ok(Response::new(proto::OuvrirTransactionReponse {
                        transaction: 0,
                        error: err(proto::CodeErreur::Internal, "ErreurServeur", &e.to_string()),
                    }));
                }
                Err(_) => {
                    return Ok(Response::new(proto::OuvrirTransactionReponse {
                        transaction: 0,
                        error: err(
                            proto::CodeErreur::Timeout,
                            "DelaiDepasse",
                            "open transaction exceeded its time limit",
                        ),
                    }));
                }
            }
        }
        Ok(Response::new(proto::OuvrirTransactionReponse {
            transaction: 0,
            error: err(
                proto::CodeErreur::NotSupported,
                "NonSupporte",
                "OuvrirTransaction outside Rappels is not supported",
            ),
        }))
    }
    async fn close_transaction(
        &self,
        r: Request<proto::FermerTransactionDemande>,
    ) -> Result<Response<proto::FermerTransactionReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identity(&self.vm, d.context.as_ref())?;
        if let Some(c) = d.context.as_ref()
            && lock(&self.vm.maapi_transactions).remove(&c.transaction)
        {
            lock(&self.vm.access).remove(&c.transaction);
            lock(&self.vm.operational_transactions).remove(&c.transaction);
        }
        Ok(Response::new(proto::FermerTransactionReponse {
            error: None,
        }))
    }
    async fn read(
        &self,
        r: Request<proto::LireDemande>,
    ) -> Result<Response<proto::LireReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identity(&self.vm, d.context.as_ref())?;
        let c = d
            .context
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("context missing"))?;
        field(&d.path, 4096)?;
        let a = access(&self.vm, c)?;
        let timeout = request_timeout(&self.vm, c.transaction, self.inner.config.request_timeout);
        let res = tokio::time::timeout(timeout, a.read(&d.path)).await;
        match res {
            Ok(Ok(v)) => Ok(Response::new(proto::LireReponse {
                present: v.is_some(),
                value: v.unwrap_or_default(),
                error: None,
            })),
            Ok(Err(e)) => Ok(Response::new(proto::LireReponse {
                present: false,
                value: String::new(),
                error: Some(service_error(e)),
            })),
            Err(_) => Ok(Response::new(proto::LireReponse {
                present: false,
                value: String::new(),
                error: err(
                    proto::CodeErreur::Timeout,
                    "DelaiDepasse",
                    "request exceeded its time limit",
                ),
            })),
        }
    }
    async fn write(
        &self,
        r: Request<proto::EcrireDemande>,
    ) -> Result<Response<proto::EcrireReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identity(&self.vm, d.context.as_ref())?;
        field(&d.path, 4096)?;
        field(&d.value, 1024 * 1024)?;
        let c = d
            .context
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("context missing"))?;
        let a = access(&self.vm, c)?;
        let timeout = request_timeout(&self.vm, c.transaction, self.inner.config.request_timeout);
        let x = tokio::time::timeout(timeout, a.write(&d.path, &d.value)).await;
        Ok(Response::new(proto::EcrireReponse {
            error: match x {
                Ok(Ok(())) => None,
                Ok(Err(e)) => Some(service_error(e)),
                Err(_) => err(
                    proto::CodeErreur::Timeout,
                    "DelaiDepasse",
                    "request exceeded its time limit",
                ),
            },
        }))
    }
    async fn create(
        &self,
        r: Request<proto::CreerDemande>,
    ) -> Result<Response<proto::CreerReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identity(&self.vm, d.context.as_ref())?;
        field(&d.path, 4096)?;
        let c = d
            .context
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("context missing"))?;
        let a = access(&self.vm, c)?;
        let timeout = request_timeout(&self.vm, c.transaction, self.inner.config.request_timeout);
        let x = tokio::time::timeout(timeout, a.create(&d.path)).await;
        Ok(Response::new(proto::CreerReponse {
            error: match x {
                Ok(Ok(())) => None,
                Ok(Err(e)) => Some(service_error(e)),
                Err(_) => err(
                    proto::CodeErreur::Timeout,
                    "DelaiDepasse",
                    "request exceeded its time limit",
                ),
            },
        }))
    }
    async fn delete(
        &self,
        r: Request<proto::SupprimerDemande>,
    ) -> Result<Response<proto::SupprimerReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identity(&self.vm, d.context.as_ref())?;
        field(&d.path, 4096)?;
        let c = d
            .context
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("context missing"))?;
        let a = access(&self.vm, c)?;
        let timeout = request_timeout(&self.vm, c.transaction, self.inner.config.request_timeout);
        let x = tokio::time::timeout(timeout, a.delete(&d.path)).await;
        Ok(Response::new(proto::SupprimerReponse {
            error: match x {
                Ok(Ok(())) => None,
                Ok(Err(e)) => Some(service_error(e)),
                Err(_) => err(
                    proto::CodeErreur::Timeout,
                    "DelaiDepasse",
                    "request exceeded its time limit",
                ),
            },
        }))
    }
    async fn exists(
        &self,
        r: Request<proto::ExisteDemande>,
    ) -> Result<Response<proto::ExisteReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identity(&self.vm, d.context.as_ref())?;
        field(&d.path, 4096)?;
        let c = d
            .context
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("context missing"))?;
        let a = access(&self.vm, c)?;
        let timeout = request_timeout(&self.vm, c.transaction, self.inner.config.request_timeout);
        let x = tokio::time::timeout(timeout, a.exists(&d.path)).await;
        Ok(Response::new(proto::ExisteReponse {
            exists: x
                .as_ref()
                .ok()
                .and_then(|r| r.as_ref().ok())
                .copied()
                .unwrap_or(false),
            error: match x {
                Ok(Ok(_)) => None,
                Ok(Err(e)) => Some(service_error(e)),
                Err(_) => err(
                    proto::CodeErreur::Timeout,
                    "DelaiDepasse",
                    "request exceeded its time limit",
                ),
            },
        }))
    }
    async fn list_keys(
        &self,
        r: Request<proto::ListerClesDemande>,
    ) -> Result<Response<proto::ListerClesReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identity(&self.vm, d.context.as_ref())?;
        field(&d.path, 4096)?;
        let c = d
            .context
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("context missing"))?;
        let a = access(&self.vm, c)?;
        let since = d.since.map(|k| k.values);
        let timeout = request_timeout(&self.vm, c.transaction, self.inner.config.request_timeout);
        let x = tokio::time::timeout(
            timeout,
            a.list_keys(&d.path, since.as_deref(), d.batch_size.min(1000)),
        )
        .await;
        match x {
            Ok(Ok(l)) => Ok(Response::new(proto::ListerClesReponse {
                keys: l
                    .keys
                    .into_iter()
                    .map(|v| proto::Key { values: v })
                    .collect(),
                sequence: l.resumption.is_some(),
                resumption: l.resumption.map(|v| proto::Key { values: v }),
                error: None,
            })),
            Ok(Err(e)) => Ok(Response::new(proto::ListerClesReponse {
                keys: vec![],
                sequence: false,
                resumption: None,
                error: Some(service_error(e)),
            })),
            Err(_) => Ok(Response::new(proto::ListerClesReponse {
                keys: vec![],
                sequence: false,
                resumption: None,
                error: err(
                    proto::CodeErreur::Timeout,
                    "DelaiDepasse",
                    "request exceeded its time limit",
                ),
            })),
        }
    }
    async fn schema(
        &self,
        r: Request<proto::SchemaDemande>,
    ) -> Result<Response<proto::SchemaReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identity(&self.vm, d.context.as_ref())?;
        field(&d.path, 4096)?;
        let c = d
            .context
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("context missing"))?;
        let a = access(&self.vm, c)?;
        let timeout = request_timeout(&self.vm, c.transaction, self.inner.config.request_timeout);
        match tokio::time::timeout(timeout, a.schema(&d.path)).await {
            Ok(Ok(n)) => {
                let prefixes = tokio::time::timeout(timeout, a.schema_prefixes(&d.path))
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .unwrap_or_default();
                Ok(Response::new(proto::SchemaReponse {
                    node: Some(node_proto(n, prefixes)),
                    error: None,
                }))
            }
            Ok(Err(e)) => Ok(Response::new(proto::SchemaReponse {
                node: None,
                error: Some(service_error(e)),
            })),
            Err(_) => Ok(Response::new(proto::SchemaReponse {
                node: None,
                error: err(
                    proto::CodeErreur::Timeout,
                    "DelaiDepasse",
                    "request exceeded its time limit",
                ),
            })),
        }
    }
    async fn apply_template(
        &self,
        r: Request<proto::AppliquerTemplateDemande>,
    ) -> Result<Response<proto::AppliquerTemplateReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identity(&self.vm, d.context.as_ref())?;
        if d.variables.len() > 1024 {
            return Err(Status::resource_exhausted("too many variables"));
        }
        let c = d
            .context
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("context missing"))?;
        let a = access(&self.vm, c)?;
        let timeout = request_timeout(&self.vm, c.transaction, self.inner.config.request_timeout);
        let p = nos_services::servicepoint::TemplateParameters {
            name: sanitize_line(&d.name, 256),
            variables: d.variables.into_iter().map(|v| (v.name, v.value)).collect(),
            context_path: (!d.context_path.is_empty()).then_some(d.context_path),
            flags: d.flags,
        };
        let x = tokio::time::timeout(timeout, a.apply_template(&p)).await;
        Ok(Response::new(proto::AppliquerTemplateReponse {
            error: match x {
                Ok(Ok(())) => None,
                Ok(Err(e)) => Some(service_error(e)),
                Err(_) => err(
                    proto::CodeErreur::Timeout,
                    "DelaiDepasse",
                    "request exceeded its time limit",
                ),
            },
        }))
    }
    async fn validate(
        &self,
        r: Request<proto::ValiderDemande>,
    ) -> Result<Response<proto::ValiderReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identity(&self.vm, d.context.as_ref())?;
        let c = d
            .context
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("context missing"))?;
        let a = access(&self.vm, c)?;
        let timeout = request_timeout(&self.vm, c.transaction, self.inner.config.request_timeout);
        match tokio::time::timeout(timeout, a.validate()).await {
            Ok(Ok(v)) => Ok(Response::new(proto::ValiderReponse {
                warnings: v,
                error: None,
            })),
            Ok(Err(e)) => Ok(Response::new(proto::ValiderReponse {
                warnings: vec![],
                error: Some(service_error(e)),
            })),
            Err(_) => Ok(Response::new(proto::ValiderReponse {
                warnings: vec![],
                error: err(
                    proto::CodeErreur::Timeout,
                    "DelaiDepasse",
                    "request exceeded its time limit",
                ),
            })),
        }
    }
    async fn apply(
        &self,
        r: Request<proto::AppliquerDemande>,
    ) -> Result<Response<proto::AppliquerReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identity(&self.vm, d.context.as_ref())?;
        let Some(context) = d.context.as_ref() else {
            return Err(Status::invalid_argument("context missing"));
        };
        let transaction = lock(&self.vm.operational_transactions)
            .get(&context.transaction)
            .cloned();
        if let Some(transaction) = transaction {
            if d.parameters
                .as_ref()
                .is_some_and(|parameters| parameters.dry_run)
            {
                return Ok(Response::new(proto::AppliquerReponse {
                    outcome: "dry-run".to_owned(),
                    error: None,
                }));
            }
            let timeout = request_timeout(
                &self.vm,
                context.transaction,
                self.inner.config.request_timeout,
            );
            return match tokio::time::timeout(timeout, transaction.apply()).await {
                Ok(Ok(())) => Ok(Response::new(proto::AppliquerReponse {
                    outcome: "applied".to_owned(),
                    error: None,
                })),
                Ok(Err(error)) => Ok(Response::new(proto::AppliquerReponse {
                    outcome: String::new(),
                    error: err(
                        proto::CodeErreur::Data,
                        "OperationalTransaction",
                        &error.to_string(),
                    ),
                })),
                Err(_) => Ok(Response::new(proto::AppliquerReponse {
                    outcome: String::new(),
                    error: err(
                        proto::CodeErreur::Timeout,
                        "DelaiDepasse",
                        "request exceeded its time limit",
                    ),
                })),
            };
        }
        Ok(Response::new(proto::AppliquerReponse {
            outcome: String::new(),
            error: err(
                proto::CodeErreur::NotSupported,
                "NonSupporte",
                "Appliquer is reserved for the service handler",
            ),
        }))
    }
    async fn abandon(
        &self,
        r: Request<proto::AbandonnerDemande>,
    ) -> Result<Response<proto::AbandonnerReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identity(&self.vm, d.context.as_ref())?;
        if let Some(context) = d.context.as_ref()
            && lock(&self.vm.operational_transactions)
                .remove(&context.transaction)
                .is_some()
        {
            lock(&self.vm.maapi_transactions).remove(&context.transaction);
            lock(&self.vm.access).remove(&context.transaction);
            return Ok(Response::new(proto::AbandonnerReponse { error: None }));
        }
        Ok(Response::new(proto::AbandonnerReponse {
            error: err(
                proto::CodeErreur::NotSupported,
                "NonSupporte",
                "Abandonner is reserved for the service handler",
            ),
        }))
    }
    async fn log(
        &self,
        r: Request<proto::JournalDemande>,
    ) -> Result<Response<proto::JournalReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identity(&self.vm, d.context.as_ref())?;
        field(&d.component, 128)?;
        if authorize_log(&self.vm.log_limiter, self.inner.config.max_log_throughput) {
            let secret = lock(&self.vm.token).clone();
            let raw_component = redact_vm_token(&d.component, &secret);
            let raw_message = redact_vm_token(&d.message, &secret);
            let component = sanitize_line(&raw_component, 128);
            let message = sanitize_line(&raw_message, self.inner.config.max_log_line_size);
            let vm_name = lock(&self.vm.state).id.name().to_owned();
            tracing::info!(target:"nos_compat::python",vm=%vm_name,component=%format!("paquet:{component}"),message=%message);
        }
        Ok(Response::new(proto::JournalReponse {}))
    }
    async fn allocate_id(
        &self,
        r: Request<proto::AllocateIdDemande>,
    ) -> Result<Response<proto::AllocateIdReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identity(&self.vm, d.context.as_ref())?;
        field(&d.pool, 256)?;
        field(&d.allocation_id, 1024)?;
        let c = d
            .context
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("context missing"))?;
        let a = access(&self.vm, c)?;
        let requested = d.has_requested_id.then_some(d.requested_id);
        let timeout = request_timeout(&self.vm, c.transaction, self.inner.config.request_timeout);
        match tokio::time::timeout(timeout, a.allocate_id(&d.pool, &d.allocation_id, requested))
            .await
        {
            Ok(Ok(value)) => Ok(Response::new(proto::AllocateIdReponse {
                value,
                error: None,
            })),
            Ok(Err(e)) => Ok(Response::new(proto::AllocateIdReponse {
                value: 0,
                error: Some(service_error(e)),
            })),
            Err(_) => Ok(Response::new(proto::AllocateIdReponse {
                value: 0,
                error: err(
                    proto::CodeErreur::Timeout,
                    "DelaiDepasse",
                    "request exceeded its time limit",
                ),
            })),
        }
    }
    async fn read_id_allocation(
        &self,
        r: Request<proto::ReadIdAllocationDemande>,
    ) -> Result<Response<proto::ReadIdAllocationReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identity(&self.vm, d.context.as_ref())?;
        field(&d.pool, 256)?;
        field(&d.allocation_id, 1024)?;
        let c = d
            .context
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("context missing"))?;
        let a = access(&self.vm, c)?;
        let timeout = request_timeout(&self.vm, c.transaction, self.inner.config.request_timeout);
        match tokio::time::timeout(timeout, a.read_id_allocation(&d.pool, &d.allocation_id)).await {
            Ok(Ok(value)) => Ok(Response::new(proto::ReadIdAllocationReponse {
                present: value.is_some(),
                value: value.unwrap_or_default(),
                error: None,
            })),
            Ok(Err(e)) => Ok(Response::new(proto::ReadIdAllocationReponse {
                present: false,
                value: 0,
                error: Some(service_error(e)),
            })),
            Err(_) => Ok(Response::new(proto::ReadIdAllocationReponse {
                present: false,
                value: 0,
                error: err(
                    proto::CodeErreur::Timeout,
                    "DelaiDepasse",
                    "request exceeded its time limit",
                ),
            })),
        }
    }
    async fn allocate_ip(
        &self,
        r: Request<proto::AllocateIpDemande>,
    ) -> Result<Response<proto::AllocateIpReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identity(&self.vm, d.context.as_ref())?;
        field(&d.pool, 256)?;
        field(&d.allocation_id, 1024)?;
        field(&d.requested_prefix, 128)?;
        let c = d
            .context
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("context missing"))?;
        let a = access(&self.vm, c)?;
        let Ok(prefix_len) = u8::try_from(d.prefix_len) else {
            return Ok(Response::new(proto::AllocateIpReponse {
                prefix: String::new(),
                error: err(
                    proto::CodeErreur::Data,
                    "ResourceError",
                    &format!("invalid prefix length {}", d.prefix_len),
                ),
            }));
        };
        let requested = (!d.requested_prefix.is_empty()).then_some(d.requested_prefix.as_str());
        let timeout = request_timeout(&self.vm, c.transaction, self.inner.config.request_timeout);
        match tokio::time::timeout(
            timeout,
            a.allocate_ip(&d.pool, &d.allocation_id, prefix_len, requested),
        )
        .await
        {
            Ok(Ok(prefix)) => Ok(Response::new(proto::AllocateIpReponse {
                prefix,
                error: None,
            })),
            Ok(Err(e)) => Ok(Response::new(proto::AllocateIpReponse {
                prefix: String::new(),
                error: Some(service_error(e)),
            })),
            Err(_) => Ok(Response::new(proto::AllocateIpReponse {
                prefix: String::new(),
                error: err(
                    proto::CodeErreur::Timeout,
                    "DelaiDepasse",
                    "request exceeded its time limit",
                ),
            })),
        }
    }
    async fn read_ip_allocation(
        &self,
        r: Request<proto::ReadIpAllocationDemande>,
    ) -> Result<Response<proto::ReadIpAllocationReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identity(&self.vm, d.context.as_ref())?;
        field(&d.pool, 256)?;
        field(&d.allocation_id, 1024)?;
        let c = d
            .context
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("context missing"))?;
        let a = access(&self.vm, c)?;
        let timeout = request_timeout(&self.vm, c.transaction, self.inner.config.request_timeout);
        match tokio::time::timeout(timeout, a.read_ip_allocation(&d.pool, &d.allocation_id)).await {
            Ok(Ok(prefix)) => Ok(Response::new(proto::ReadIpAllocationReponse {
                present: prefix.is_some(),
                prefix: prefix.unwrap_or_default(),
                error: None,
            })),
            Ok(Err(e)) => Ok(Response::new(proto::ReadIpAllocationReponse {
                present: false,
                prefix: String::new(),
                error: Some(service_error(e)),
            })),
            Err(_) => Ok(Response::new(proto::ReadIpAllocationReponse {
                present: false,
                prefix: String::new(),
                error: err(
                    proto::CodeErreur::Timeout,
                    "DelaiDepasse",
                    "request exceeded its time limit",
                ),
            })),
        }
    }
}

fn redact_vm_token(text: &str, secret: &str) -> String {
    if secret.is_empty() {
        text.to_owned()
    } else {
        text.replace(secret, "***")
    }
}

fn field(s: &str, max: usize) -> Result<(), RpcError> {
    if s.len() > max {
        Err(RpcError {
            code: tonic::Code::ResourceExhausted,
            message: "protocol field too long",
        })
    } else {
        Ok(())
    }
}
fn split_unescaped(raw: &str, sep: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut escaped = false;
    let mut start = 0usize;
    for (idx, ch) in raw.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == sep {
            parts.push(&raw[start..idx]);
            start = idx + ch.len_utf8();
        }
    }
    parts.push(&raw[start..]);
    parts
}

fn split_once_unescaped(raw: &str, sep: char) -> Option<(&str, &str)> {
    let mut escaped = false;
    for (idx, ch) in raw.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == sep {
            return Some((&raw[..idx], &raw[idx + ch.len_utf8()..]));
        }
    }
    None
}

fn unescape_yang_type_token(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            } else {
                out.push('\\');
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn node_proto(
    n: nos_services::servicepoint::NodeDescription,
    prefixes: BTreeMap<String, String>,
) -> proto::NodeDescription {
    use nos_services::servicepoint::NodeKind as G;
    let raw_type = n.type_yang.unwrap_or_default();
    let mut enums = Vec::new();
    let mut bits = Vec::new();
    let type_yang = if let Some(rest) = raw_type.strip_prefix("enumeration:") {
        for entry in split_unescaped(rest, ',') {
            if let Some((name, val)) = split_once_unescaped(entry, '=')
                && let Ok(value) = val.parse::<i32>()
            {
                enums.push(proto::EnumItem {
                    name: unescape_yang_type_token(name),
                    value,
                });
            }
        }
        "enumeration".to_owned()
    } else if let Some(rest) = raw_type.strip_prefix("bits:") {
        for entry in split_unescaped(rest, ',') {
            if let Some((name, pos)) = split_once_unescaped(entry, '=')
                && let Ok(position) = pos.parse::<u32>()
            {
                bits.push(proto::BitItem {
                    name: unescape_yang_type_token(name),
                    position,
                });
            }
        }
        "bits".to_owned()
    } else {
        raw_type
    };
    let prefixes = prefixes
        .into_iter()
        .map(|(name, value)| proto::Propriete { name, value })
        .collect();
    proto::NodeDescription {
        name: n.name,
        namespace: n.namespace,
        kind: match n.kind {
            G::Other => 0,
            G::Container => 1,
            G::List => 2,
            G::Leaf => 3,
            G::LeafList => 4,
        },
        type_yang,
        keys: n.keys,
        children: n.children,
        presence: n.presence,
        config: n.config,
        enums,
        bits,
        prefixes,
    }
}

async fn wait_stream(
    i: &Arc<Internal>,
    vm: &Arc<VmInternal>,
    vm_name: &str,
    deadline: tokio::time::Instant,
    timeout: Duration,
    call: &str,
) -> Result<mpsc::Sender<Result<proto::MessageServeur, Status>>, CompatError> {
    loop {
        let status = lock(&vm.state).status;
        if matches!(status, VmStatus::InFailure | VmStatus::WasHalted) {
            return Err(CompatError::VmDead {
                vm: vm_name.to_owned(),
                code: None,
                signal: None,
            });
        }
        if let Some(tx) = lock(&vm.outputs).clone() {
            return Ok(tx);
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            let mut counters = lock(&i.counters);
            counters.exceeded_timeouts = counters.exceeded_timeouts.saturating_add(1);
            return Err(CompatError::TimeoutExceeded {
                vm: vm_name.to_owned(),
                call: call.to_owned(),
                timeout_ms: millis(timeout) as u64,
            });
        }
        tokio::time::sleep(remaining.min(Duration::from_millis(10))).await;
    }
}

struct BridgeCallback {
    inner: Arc<Internal>,
    point: String,
}

struct BridgeNanoCallback {
    inner: Arc<Internal>,
    point: String,
    componenttype: String,
    state: String,
}

impl nos_services::nano::ExternalNanoCallback for BridgeNanoCallback {
    fn nano_create(
        &self,
        context: nos_services::nano::engine::ExternalNanoContext,
    ) -> nos_services::servicepoint::FutureCallback<
        '_,
        Result<
            nos_services::nano::engine::ExternalNanoResult,
            nos_services::servicepoint::ExternalCallbackError,
        >,
    > {
        Box::pin(async move {
            callback_nano(
                &self.inner,
                &self.point,
                &self.componenttype,
                &self.state,
                false,
                context,
            )
            .await
        })
    }

    fn nano_delete(
        &self,
        context: nos_services::nano::engine::ExternalNanoContext,
    ) -> nos_services::servicepoint::FutureCallback<
        '_,
        Result<
            nos_services::nano::engine::ExternalNanoResult,
            nos_services::servicepoint::ExternalCallbackError,
        >,
    > {
        Box::pin(async move {
            callback_nano(
                &self.inner,
                &self.point,
                &self.componenttype,
                &self.state,
                true,
                context,
            )
            .await
        })
    }

    fn has_create(&self) -> bool {
        find_recorded_nano(&self.inner, &self.point, &self.componenttype, &self.state)
            .is_some_and(|n| n.has_create)
    }

    fn has_delete(&self) -> bool {
        find_recorded_nano(&self.inner, &self.point, &self.componenttype, &self.state)
            .is_some_and(|n| n.has_delete)
    }
}

fn identity_local(s: &str) -> &str {
    s.split_once(':').map_or(s, |(_, local)| local)
}

fn find_recorded_nano(
    inner: &Arc<Internal>,
    point: &str,
    componenttype: &str,
    state: &str,
) -> Option<RecordedNanoService> {
    let map = lock(&inner.nano_services);
    if let Some(exact) = map.get(&(point.to_owned(), componenttype.to_owned(), state.to_owned())) {
        return Some(exact.clone());
    }
    let want_ct = identity_local(componenttype);
    let want_st = identity_local(state);
    map.values()
        .find(|n| {
            n.point == point
                && identity_local(&n.componenttype) == want_ct
                && identity_local(&n.state) == want_st
        })
        .cloned()
}

async fn callback_nano(
    i: &Arc<Internal>,
    point: &str,
    componenttype: &str,
    state: &str,
    is_delete: bool,
    c: nos_services::nano::engine::ExternalNanoContext,
) -> Result<
    nos_services::nano::engine::ExternalNanoResult,
    nos_services::servicepoint::ExternalCallbackError,
> {
    let mut measure = CallbackMeasure::new(i.clone());
    let timeout = c
        .timeout
        .unwrap_or(i.config.request_timeout)
        .min(i.config.request_timeout)
        .min(Duration::from_millis(u32::MAX as u64));
    let start = tokio::time::Instant::now();
    let deadline = start.checked_add(timeout).unwrap_or(start);
    let rec = find_recorded_nano(i, point, componenttype, state)
        .ok_or(nos_services::servicepoint::ExternalCallbackError::Absent)?;
    let vm = lock(&i.vms).get(rec.vm.name()).cloned().ok_or_else(|| {
        nos_services::servicepoint::ExternalCallbackError::VmDead {
            vm: rec.vm.name().into(),
        }
    })?;
    loop {
        let status = lock(&vm.state).status;
        if matches!(status, VmStatus::InFailure | VmStatus::WasHalted) {
            return Err(nos_services::servicepoint::ExternalCallbackError::VmDead {
                vm: rec.vm.name().into(),
            });
        }
        if lock(&vm.outputs).is_some() {
            break;
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            let mut counters = lock(&i.counters);
            counters.exceeded_timeouts = counters.exceeded_timeouts.saturating_add(1);
            return Err(
                nos_services::servicepoint::ExternalCallbackError::TimeoutExceeded {
                    timeout_ms: millis(timeout) as u64,
                },
            );
        }
        tokio::time::sleep(remaining.min(Duration::from_millis(10))).await;
    }
    let permit = tokio::time::timeout_at(deadline, vm.semaphore.acquire())
        .await
        .map_err(|_| {
            let mut counters = lock(&i.counters);
            counters.exceeded_timeouts = counters.exceeded_timeouts.saturating_add(1);
            nos_services::servicepoint::ExternalCallbackError::TimeoutExceeded {
                timeout_ms: millis(timeout) as u64,
            }
        })?
        .map_err(
            |_| nos_services::servicepoint::ExternalCallbackError::VmDead {
                vm: rec.vm.name().into(),
            },
        )?;
    let sender = lock(&vm.outputs).clone().ok_or_else(|| {
        nos_services::servicepoint::ExternalCallbackError::VmDead {
            vm: rec.vm.name().into(),
        }
    })?;
    let traceparent = c
        .traceparent
        .filter(|trace| !trace.is_empty())
        .map(|trace| sanitize_line(&trace, 128))
        .or_else(new_traceparent)
        .ok_or_else(
            || nos_services::servicepoint::ExternalCallbackError::Protocol {
                reason: "system randomness source unavailable for the trace".into(),
            },
        )?;
    let tx = i.next.fetch_add(1, Ordering::Relaxed);
    lock(&vm.access).insert(tx, c.access.clone());
    lock(&vm.deadlines).insert(tx, deadline);
    let id = i.next.fetch_add(1, Ordering::Relaxed);
    let (ot, or) = oneshot::channel();
    lock(&vm.waiting).insert(id, ot);
    let props = c
        .proplist
        .iter()
        .map(|(name, value)| proto::Propriete {
            name: name.clone(),
            value: value.clone(),
        })
        .collect();
    let comp_props = c
        .component_proplist
        .iter()
        .map(|(name, value)| proto::Propriete {
            name: name.clone(),
            value: value.clone(),
        })
        .collect();
    let msg = proto::MessageServeur {
        id_demande: id,
        body: Some(proto::message_serveur::Body::Nano(proto::DemandeNano {
            context: Some(proto::Context {
                vm: rec.vm.name().into(),
                transaction: tx,
                traceparent,
            }),
            point: rec.point.clone(),
            componenttype: rec.componenttype.clone(),
            component: c.component_name,
            state: rec.state.clone(),
            service_path: c.service_path,
            is_delete,
            properties: props,
            component_properties: comp_props,
            timeout_ms: millis(timeout),
        })),
    };
    let send = tokio::time::timeout_at(deadline, sender.send(Ok(msg))).await;
    if !matches!(send, Ok(Ok(()))) {
        lock(&vm.access).remove(&tx);
        lock(&vm.deadlines).remove(&tx);
        lock(&vm.waiting).remove(&id);
        drop(permit);
        return Err(match send {
            Err(_) => {
                let mut counters = lock(&i.counters);
                counters.exceeded_timeouts = counters.exceeded_timeouts.saturating_add(1);
                drop(counters);
                note_delay(&vm, millis(timeout));
                kill_blocked_vm(&vm);
                nos_services::servicepoint::ExternalCallbackError::TimeoutExceeded {
                    timeout_ms: millis(timeout) as u64,
                }
            }
            _ => nos_services::servicepoint::ExternalCallbackError::VmDead {
                vm: rec.vm.name().into(),
            },
        });
    }
    let result = tokio::time::timeout_at(deadline, or).await;
    lock(&vm.access).remove(&tx);
    lock(&vm.deadlines).remove(&tx);
    drop(permit);
    match result {
        Err(_) => {
            let mut counters = lock(&i.counters);
            counters.exceeded_timeouts = counters.exceeded_timeouts.saturating_add(1);
            drop(counters);
            note_delay(&vm, millis(timeout));
            kill_blocked_vm(&vm);
            Err(
                nos_services::servicepoint::ExternalCallbackError::TimeoutExceeded {
                    timeout_ms: millis(timeout) as u64,
                },
            )
        }
        Ok(Err(_)) => Err(nos_services::servicepoint::ExternalCallbackError::VmDead {
            vm: rec.vm.name().into(),
        }),
        Ok(Ok(rep)) => match rep.outcome {
            Some(proto::reponse_rappel::Outcome::Success(s)) => {
                measure.success = true;
                Ok(nos_services::nano::engine::ExternalNanoResult {
                    proplist: s
                        .properties
                        .into_iter()
                        .map(|p| (p.name, p.value))
                        .collect(),
                    component_proplist: s
                        .component_properties
                        .into_iter()
                        .map(|p| (p.name, p.value))
                        .collect(),
                })
            }
            Some(proto::reponse_rappel::Outcome::Error(e)) => {
                match proto::CodeErreur::try_from(e.code).ok() {
                    Some(proto::CodeErreur::Exception) => Err(
                        nos_services::servicepoint::ExternalCallbackError::Exception {
                            class_name: sanitize_line(&e.class_name, 256),
                            message: sanitize_line(&e.message, 1024),
                            trace: sanitize_trace(&e.trace, 8192),
                        },
                    ),
                    Some(proto::CodeErreur::Internal) if e.class_name == "VmMorte" => {
                        Err(nos_services::servicepoint::ExternalCallbackError::VmDead {
                            vm: rec.vm.name().into(),
                        })
                    }
                    Some(proto::CodeErreur::Timeout) => Err(
                        nos_services::servicepoint::ExternalCallbackError::TimeoutExceeded {
                            timeout_ms: millis(timeout) as u64,
                        },
                    ),
                    _ => Err(
                        nos_services::servicepoint::ExternalCallbackError::Protocol {
                            reason: sanitize_line(&e.message, 1024),
                        },
                    ),
                }
            }
            None => Err(
                nos_services::servicepoint::ExternalCallbackError::Protocol {
                    reason: "nano callback reply without result".into(),
                },
            ),
        },
    }
}

struct CallbackMeasure {
    inner: Arc<Internal>,
    start: tokio::time::Instant,
    success: bool,
}

impl CallbackMeasure {
    fn new(inner: Arc<Internal>) -> CallbackMeasure {
        let mut counters = lock(&inner.counters);
        counters.callbacks = counters.callbacks.saturating_add(1);
        drop(counters);
        CallbackMeasure {
            inner,
            start: tokio::time::Instant::now(),
            success: false,
        }
    }
}

impl Drop for CallbackMeasure {
    fn drop(&mut self) {
        let mut counters = lock(&self.inner.counters);
        counters.callbacks_duration_ms = counters
            .callbacks_duration_ms
            .saturating_add(self.start.elapsed().as_millis().min(u64::MAX as u128) as u64);
        if !self.success {
            counters.callbacks_in_error = counters.callbacks_in_error.saturating_add(1);
        }
    }
}

impl nos_services::servicepoint::ExternalServiceCallback for BridgeCallback {
    fn create(
        &self,
        c: nos_services::servicepoint::CallbackContext,
    ) -> nos_services::servicepoint::FutureCallback<
        '_,
        Result<
            nos_services::servicepoint::CallbackResult,
            nos_services::servicepoint::ExternalCallbackError,
        >,
    > {
        Box::pin(async move { callback_create(&self.inner, &self.point, c).await })
    }
    fn pre_modification(
        &self,
        c: nos_services::servicepoint::ChangeContext,
    ) -> nos_services::servicepoint::FutureCallback<
        '_,
        Result<(), nos_services::servicepoint::ExternalCallbackError>,
    > {
        Box::pin(async move {
            callback_modification(&self.inner, &self.point, proto::Phase::PreModification, c).await
        })
    }
    fn post_modification(
        &self,
        c: nos_services::servicepoint::ChangeContext,
    ) -> nos_services::servicepoint::FutureCallback<
        '_,
        Result<(), nos_services::servicepoint::ExternalCallbackError>,
    > {
        Box::pin(async move {
            callback_modification(&self.inner, &self.point, proto::Phase::PostModification, c).await
        })
    }
    fn capabilities(&self) -> nos_services::servicepoint::CallbackCapabilities {
        lock(&self.inner.points)
            .get(&self.point)
            .map(|p| nos_services::servicepoint::CallbackCapabilities {
                pre_modification: p.pre_modification,
                post_modification: p.post_modification,
            })
            .unwrap_or_default()
    }
}

async fn callback_modification(
    i: &Arc<Internal>,
    point: &str,
    phase: proto::Phase,
    c: nos_services::servicepoint::ChangeContext,
) -> Result<(), nos_services::servicepoint::ExternalCallbackError> {
    let mut measure = CallbackMeasure::new(i.clone());
    let timeout = c
        .timeout
        .unwrap_or(i.config.request_timeout)
        .min(i.config.request_timeout)
        .min(Duration::from_millis(u32::MAX as u64));
    let start = tokio::time::Instant::now();
    let deadline = start.checked_add(timeout).unwrap_or(start);
    let p = lock(&i.points)
        .get(point)
        .cloned()
        .ok_or(nos_services::servicepoint::ExternalCallbackError::Absent)?;
    let vm = lock(&i.vms).get(p.vm.name()).cloned().ok_or_else(|| {
        nos_services::servicepoint::ExternalCallbackError::VmDead {
            vm: p.vm.name().into(),
        }
    })?;
    loop {
        let status = lock(&vm.state).status;
        if matches!(status, VmStatus::InFailure | VmStatus::WasHalted) {
            return Err(nos_services::servicepoint::ExternalCallbackError::VmDead {
                vm: p.vm.name().into(),
            });
        }
        if lock(&vm.outputs).is_some() {
            break;
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            let mut counters = lock(&i.counters);
            counters.exceeded_timeouts = counters.exceeded_timeouts.saturating_add(1);
            return Err(
                nos_services::servicepoint::ExternalCallbackError::TimeoutExceeded {
                    timeout_ms: millis(timeout) as u64,
                },
            );
        }
        tokio::time::sleep(remaining.min(Duration::from_millis(10))).await;
    }
    let permit = tokio::time::timeout_at(deadline, vm.semaphore.acquire())
        .await
        .map_err(|_| {
            let mut counters = lock(&i.counters);
            counters.exceeded_timeouts = counters.exceeded_timeouts.saturating_add(1);
            nos_services::servicepoint::ExternalCallbackError::TimeoutExceeded {
                timeout_ms: millis(timeout) as u64,
            }
        })?
        .map_err(
            |_| nos_services::servicepoint::ExternalCallbackError::VmDead {
                vm: p.vm.name().into(),
            },
        )?;
    let sender = lock(&vm.outputs).clone().ok_or_else(|| {
        nos_services::servicepoint::ExternalCallbackError::VmDead {
            vm: p.vm.name().into(),
        }
    })?;
    let traceparent = c
        .traceparent
        .filter(|trace| !trace.is_empty())
        .map(|trace| sanitize_line(&trace, 128))
        .or_else(new_traceparent)
        .ok_or_else(
            || nos_services::servicepoint::ExternalCallbackError::Protocol {
                reason: "system randomness source unavailable for the trace".into(),
            },
        )?;
    let tx = i.next.fetch_add(1, Ordering::Relaxed);
    lock(&vm.access).insert(tx, c.access.clone());
    lock(&vm.deadlines).insert(tx, deadline);
    let id = i.next.fetch_add(1, Ordering::Relaxed);
    let (ot, or) = oneshot::channel();
    lock(&vm.waiting).insert(id, ot);
    let operation = match c.operation {
        nos_services::servicepoint::OperationModification::Creation => {
            proto::Operation::Creation as i32
        }
        nos_services::servicepoint::OperationModification::Modification => {
            proto::Operation::Modification as i32
        }
        nos_services::servicepoint::OperationModification::Deletion => {
            proto::Operation::Deletion as i32
        }
    };
    let props = c
        .properties
        .iter()
        .map(|(name, value)| proto::Propriete {
            name: name.clone(),
            value: value.clone(),
        })
        .collect();
    let msg = proto::MessageServeur {
        id_demande: id,
        body: Some(proto::message_serveur::Body::Modification(
            proto::DemandeModification {
                context: Some(proto::Context {
                    vm: p.vm.name().into(),
                    transaction: tx,
                    traceparent,
                }),
                phase: phase as i32,
                operation,
                point: point.into(),
                service_path: c.service_path,
                properties: props,
                timeout_ms: millis(timeout),
            },
        )),
    };
    let send = tokio::time::timeout_at(deadline, sender.send(Ok(msg))).await;
    if !matches!(send, Ok(Ok(()))) {
        lock(&vm.access).remove(&tx);
        lock(&vm.deadlines).remove(&tx);
        lock(&vm.waiting).remove(&id);
        drop(permit);
        return Err(match send {
            Err(_) => {
                let mut counters = lock(&i.counters);
                counters.exceeded_timeouts = counters.exceeded_timeouts.saturating_add(1);
                drop(counters);
                note_delay(&vm, millis(timeout));
                kill_blocked_vm(&vm);
                nos_services::servicepoint::ExternalCallbackError::TimeoutExceeded {
                    timeout_ms: millis(timeout) as u64,
                }
            }
            _ => nos_services::servicepoint::ExternalCallbackError::VmDead {
                vm: p.vm.name().into(),
            },
        });
    }
    let result = tokio::time::timeout_at(deadline, or).await;
    lock(&vm.access).remove(&tx);
    lock(&vm.deadlines).remove(&tx);
    drop(permit);
    match result {
        Err(_) => {
            let mut counters = lock(&i.counters);
            counters.exceeded_timeouts = counters.exceeded_timeouts.saturating_add(1);
            drop(counters);
            note_delay(&vm, millis(timeout));
            kill_blocked_vm(&vm);
            Err(
                nos_services::servicepoint::ExternalCallbackError::TimeoutExceeded {
                    timeout_ms: millis(timeout) as u64,
                },
            )
        }
        Ok(Err(_)) => Err(nos_services::servicepoint::ExternalCallbackError::VmDead {
            vm: p.vm.name().into(),
        }),
        Ok(Ok(rep)) => match rep.outcome {
            Some(proto::reponse_rappel::Outcome::Success(_)) => {
                measure.success = true;
                Ok(())
            }
            Some(proto::reponse_rappel::Outcome::Error(e)) => {
                match proto::CodeErreur::try_from(e.code).ok() {
                    Some(proto::CodeErreur::Exception) => Err(
                        nos_services::servicepoint::ExternalCallbackError::Exception {
                            class_name: sanitize_line(&e.class_name, 256),
                            message: sanitize_line(&e.message, 1024),
                            trace: sanitize_trace(&e.trace, 8192),
                        },
                    ),
                    Some(proto::CodeErreur::Internal) if e.class_name == "VmMorte" => {
                        Err(nos_services::servicepoint::ExternalCallbackError::VmDead {
                            vm: p.vm.name().into(),
                        })
                    }
                    Some(proto::CodeErreur::Timeout) => Err(
                        nos_services::servicepoint::ExternalCallbackError::TimeoutExceeded {
                            timeout_ms: millis(timeout) as u64,
                        },
                    ),
                    _ => Err(
                        nos_services::servicepoint::ExternalCallbackError::Protocol {
                            reason: sanitize_line(&e.message, 1024),
                        },
                    ),
                }
            }
            None => Err(
                nos_services::servicepoint::ExternalCallbackError::Protocol {
                    reason: "reply without result".into(),
                },
            ),
        },
    }
}
async fn callback_create(
    i: &Arc<Internal>,
    point: &str,
    c: nos_services::servicepoint::CallbackContext,
) -> Result<
    nos_services::servicepoint::CallbackResult,
    nos_services::servicepoint::ExternalCallbackError,
> {
    let mut measure = CallbackMeasure::new(i.clone());
    let timeout = c
        .timeout
        .unwrap_or(i.config.request_timeout)
        .min(i.config.request_timeout)
        .min(Duration::from_millis(u32::MAX as u64));
    let start = tokio::time::Instant::now();
    let deadline = start.checked_add(timeout).unwrap_or(start);
    let p = lock(&i.points)
        .get(point)
        .cloned()
        .ok_or(nos_services::servicepoint::ExternalCallbackError::Absent)?;
    let vm = lock(&i.vms).get(p.vm.name()).cloned().ok_or_else(|| {
        nos_services::servicepoint::ExternalCallbackError::VmDead {
            vm: p.vm.name().into(),
        }
    })?;
    loop {
        let status = lock(&vm.state).status;
        if matches!(status, VmStatus::InFailure | VmStatus::WasHalted) {
            return Err(nos_services::servicepoint::ExternalCallbackError::VmDead {
                vm: p.vm.name().into(),
            });
        }
        if lock(&vm.outputs).is_some() {
            break;
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            let mut counters = lock(&i.counters);
            counters.exceeded_timeouts = counters.exceeded_timeouts.saturating_add(1);
            return Err(
                nos_services::servicepoint::ExternalCallbackError::TimeoutExceeded {
                    timeout_ms: millis(timeout) as u64,
                },
            );
        }
        tokio::time::sleep(remaining.min(Duration::from_millis(10))).await;
    }
    let permit = tokio::time::timeout_at(deadline, vm.semaphore.acquire())
        .await
        .map_err(|_| {
            let mut counters = lock(&i.counters);
            counters.exceeded_timeouts = counters.exceeded_timeouts.saturating_add(1);
            nos_services::servicepoint::ExternalCallbackError::TimeoutExceeded {
                timeout_ms: millis(timeout) as u64,
            }
        })?
        .map_err(
            |_| nos_services::servicepoint::ExternalCallbackError::VmDead {
                vm: p.vm.name().into(),
            },
        )?;
    let sender = lock(&vm.outputs).clone().ok_or_else(|| {
        nos_services::servicepoint::ExternalCallbackError::VmDead {
            vm: p.vm.name().into(),
        }
    })?;
    let traceparent = c
        .traceparent
        .filter(|trace| !trace.is_empty())
        .map(|trace| sanitize_line(&trace, 128))
        .or_else(new_traceparent)
        .ok_or_else(
            || nos_services::servicepoint::ExternalCallbackError::Protocol {
                reason: "system randomness source unavailable for the trace".into(),
            },
        )?;
    let tx = i.next.fetch_add(1, Ordering::Relaxed);
    lock(&vm.access).insert(tx, c.access.clone());
    lock(&vm.deadlines).insert(tx, deadline);
    let id = i.next.fetch_add(1, Ordering::Relaxed);
    let (ot, or) = oneshot::channel();
    lock(&vm.waiting).insert(id, ot);
    let props = c
        .properties
        .iter()
        .map(|(name, value)| proto::Propriete {
            name: name.clone(),
            value: value.clone(),
        })
        .collect();
    let msg = proto::MessageServeur {
        id_demande: id,
        body: Some(proto::message_serveur::Body::Create(proto::DemandeCreate {
            context: Some(proto::Context {
                vm: p.vm.name().into(),
                transaction: tx,
                traceparent,
            }),
            point: point.into(),
            service_path: c.service_path,
            properties: props,
            timeout_ms: millis(timeout),
        })),
    };
    let send = tokio::time::timeout_at(deadline, sender.send(Ok(msg))).await;
    match send {
        Ok(Ok(())) => {}
        Ok(Err(_)) => {
            lock(&vm.access).remove(&tx);
            lock(&vm.deadlines).remove(&tx);
            lock(&vm.waiting).remove(&id);
            drop(permit);
            return Err(nos_services::servicepoint::ExternalCallbackError::VmDead {
                vm: p.vm.name().into(),
            });
        }
        Err(_) => {
            lock(&vm.access).remove(&tx);
            lock(&vm.deadlines).remove(&tx);
            lock(&vm.waiting).remove(&id);
            drop(permit);
            let mut counters = lock(&i.counters);
            counters.exceeded_timeouts = counters.exceeded_timeouts.saturating_add(1);
            drop(counters);
            note_delay(&vm, millis(timeout));
            kill_blocked_vm(&vm);
            return Err(
                nos_services::servicepoint::ExternalCallbackError::TimeoutExceeded {
                    timeout_ms: millis(timeout) as u64,
                },
            );
        }
    }
    let result = tokio::time::timeout_at(deadline, or).await;
    lock(&vm.access).remove(&tx);
    lock(&vm.deadlines).remove(&tx);
    drop(permit);
    match result {
        Err(_) => {
            let mut counters = lock(&i.counters);
            counters.exceeded_timeouts = counters.exceeded_timeouts.saturating_add(1);
            drop(counters);
            note_delay(&vm, millis(timeout));
            kill_blocked_vm(&vm);
            Err(
                nos_services::servicepoint::ExternalCallbackError::TimeoutExceeded {
                    timeout_ms: millis(timeout) as u64,
                },
            )
        }
        Ok(Err(_)) => Err(nos_services::servicepoint::ExternalCallbackError::VmDead {
            vm: p.vm.name().into(),
        }),
        Ok(Ok(rep)) => match rep.outcome {
            Some(proto::reponse_rappel::Outcome::Success(s)) => {
                measure.success = true;
                Ok(nos_services::servicepoint::CallbackResult {
                    properties: s
                        .properties
                        .into_iter()
                        .map(|p| (p.name, p.value))
                        .collect(),
                })
            }
            Some(proto::reponse_rappel::Outcome::Error(e)) => {
                match proto::CodeErreur::try_from(e.code).ok() {
                    Some(proto::CodeErreur::Exception) => Err(
                        nos_services::servicepoint::ExternalCallbackError::Exception {
                            class_name: sanitize_line(&e.class_name, 256),
                            message: sanitize_line(&e.message, 1024),
                            trace: sanitize_trace(&e.trace, 8192),
                        },
                    ),
                    Some(proto::CodeErreur::Internal) if e.class_name == "VmMorte" => {
                        Err(nos_services::servicepoint::ExternalCallbackError::VmDead {
                            vm: p.vm.name().into(),
                        })
                    }
                    Some(proto::CodeErreur::Timeout) => Err(
                        nos_services::servicepoint::ExternalCallbackError::TimeoutExceeded {
                            timeout_ms: millis(timeout) as u64,
                        },
                    ),
                    _ => Err(
                        nos_services::servicepoint::ExternalCallbackError::Protocol {
                            reason: sanitize_line(&e.message, 1024),
                        },
                    ),
                }
            }
            None => Err(
                nos_services::servicepoint::ExternalCallbackError::Protocol {
                    reason: "reply without result".into(),
                },
            ),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    #[test]
    fn sanitization_bound_lines_and_control() {
        let s = sanitize_line("abc\nxyz", 5);
        assert!(s.len() <= 5);
        assert!(!s.contains('\n'));
    }
    #[test]
    fn waiting_relaunch_double_and_capped() {
        let s = Supervisor::new(Duration::from_millis(300), Duration::from_secs(2), 5);
        assert_eq!(s.waiting_relaunch(3), Duration::from_millis(1200));
        assert_eq!(s.waiting_relaunch(8), Duration::from_secs(2));
    }

    #[tokio::test]
    async fn hello_late_does_not_resurrect_stopped_vm() {
        let definition = DefinitionVm {
            name: "vm-course".into(),
            packages: vec!["paquet".into()],
            python_path: Vec::new(),
            callback_model: CallbackModel::Threading,
            components: Vec::new(),
            command: None,
        };
        let token = "a".repeat(64);
        let vm = Arc::new(VmInternal {
            definition: definition.clone(),
            state: Mutex::new(VmState {
                id: IdVm::new(&definition.name),
                packages: definition.packages.clone(),
                status: VmStatus::Startup,
                relaunches: 0,
                last_error: None,
                components: Vec::new(),
            }),
            stopped_voluntarily: AtomicBool::new(false),
            cycle_process: tokio::sync::Mutex::new(()),
            token: Mutex::new(token.clone()),
            socket: std::env::temp_dir().join("nos622-vm-course.sock"),
            child: Mutex::new(None),
            server_shutdown: Mutex::new(None),
            outputs: Mutex::new(None),
            waiting: Mutex::new(BTreeMap::new()),
            timed_out_requests: Mutex::new(std::collections::VecDeque::new()),
            access: Mutex::new(BTreeMap::new()),
            maapi_transactions: Mutex::new(BTreeSet::new()),
            operational_transactions: Mutex::new(BTreeMap::new()),
            deadlines: Mutex::new(BTreeMap::new()),
            semaphore: Semaphore::new(8),
            version_denied: Mutex::new(None),
            cause_death: Mutex::new(None),
            log_limiter: Arc::new(Mutex::new(LogLimiter {
                start: std::time::Instant::now(),
                lines: 0,
                dropped_lines: 0,
            })),
        });
        let mut vms = BTreeMap::new();
        vms.insert(definition.name.clone(), vm.clone());
        let inner = Arc::new(Internal {
            config: ConfigBridge::default(),
            stopped: AtomicBool::new(false),
            vms: Mutex::new(vms),
            points: Mutex::new(BTreeMap::new()),
            actions: Mutex::new(BTreeMap::new()),
            validations: Mutex::new(BTreeMap::new()),
            nano_services: Mutex::new(BTreeMap::new()),
            cdb_subscribers: Mutex::new(Vec::new()),
            counters: Mutex::new(BridgeCounters::default()),
            next: AtomicU64::new(0),
            directory: std::env::temp_dir(),
            read_provider: Mutex::new(None),
            operational_write_provider: Mutex::new(None),
        });
        let bridge = PythonBridge {
            inner: inner.clone(),
        };
        let id = IdVm::new(&definition.name);
        let stopping = bridge.stop_vm(&id).await;
        assert!(stopping.is_ok(), "voluntary stop succeeded : {stopping:?}");

        let service = GrpcBridge {
            inner,
            vm: vm.clone(),
        };
        let mut request = Request::new(proto::BonjourDemande {
            vm: definition.name,
            version_protocole: VERSION_PROTOCOL,
            packages: Vec::new(),
        });
        let value_token = tonic::metadata::MetadataValue::try_from(token.as_str());
        assert!(value_token.is_ok(), "token metadata valid");
        if let Ok(value) = value_token {
            request.metadata_mut().insert(TOKEN_METADATA, value);
        }
        let hello = proto::server_server::Server::hello(&service, request).await;
        assert!(matches!(hello, Err(status) if status.code() == tonic::Code::FailedPrecondition));
        assert_eq!(lock(&vm.state).status, VmStatus::WasHalted);
    }
    #[test]
    fn comparison_token_accounts_for_length() {
        assert!(constant_time(b"abc", b"abc"));
        assert!(!constant_time(b"abc", b"ab"));
    }

    #[test]
    fn reading_log_stores_only_bound_and_drains_line() {
        let mut reader = Cursor::new(vec![b'x'; 1024 * 1024]);
        let mut line = Vec::new();
        let outcome = read_bounded_line(&mut reader, &mut line, 32);
        assert!(outcome.is_ok());
        let (length, truncated_text) = match outcome {
            Ok(v) => v,
            Err(e) => panic!("reading the log stream: {e}"),
        };
        assert_eq!(length, 1024 * 1024);
        assert!(truncated_text);
        assert_eq!(line, vec![b'x'; 32]);
        assert_eq!(reader.position(), 1024 * 1024);
    }

    #[test]
    fn shared_log_limiter_counts_discarded_lines() {
        let limiter = Mutex::new(LogLimiter {
            start: std::time::Instant::now(),
            lines: 0,
            dropped_lines: 0,
        });
        assert!(authorize_log(&limiter, 1));
        assert!(!authorize_log(&limiter, 1));
        assert_eq!(lock(&limiter).dropped_lines, 1);
    }

    #[tokio::test]
    async fn start_refuses_protocol_sizes_out_of_bounds() {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let folder = std::env::temp_dir().join(format!(
            "nos612-limites-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let creation = fs::create_dir_all(&folder);
        assert!(
            creation.is_ok(),
            "creating the test state folder: {creation:?}"
        );

        for (message, line, connection) in [
            (
                MESSAGE_SIZE_MAX + 1,
                LOG_LINE_SIZE_MAX,
                Duration::from_secs(10),
            ),
            (
                MESSAGE_SIZE_MAX,
                LOG_LINE_SIZE_MAX + 1,
                Duration::from_secs(10),
            ),
            (MESSAGE_SIZE_MAX, LOG_LINE_SIZE_MAX, Duration::MAX),
        ] {
            let config = ConfigBridge {
                state_directory: folder.clone(),
                max_message_size: message,
                max_log_line_size: line,
                connection_timeout: connection,
                ..ConfigBridge::default()
            };
            let outcome = PythonBridge::start(config).await;
            assert!(matches!(&outcome, Err(CompatError::VmStartup { .. })));
            if let Ok(bridge) = outcome {
                bridge.stop().await;
            }
        }

        let deletion = fs::remove_dir_all(&folder);
        assert!(deletion.is_ok(), "deleting the test folder: {deletion:?}");
    }

    #[test]
    fn cdb_subscription_path_matching_observes_tree_boundaries() {
        assert!(cdb_paths_intersect("/m:root/item", "/m:root/item/leaf"));
        assert!(cdb_paths_intersect("/m:root/item", "/m:root/item{key='a'}"));
        assert!(cdb_paths_intersect("/m:root/item{key='a'}", "/m:root/item"));
        assert!(!cdb_paths_intersect("/m:root/item", "/m:root/items"));
        assert!(!cdb_paths_intersect("/m:root/item", "/m:root/other"));
        // CARB-10: XPath predicates [k='v'] / [k="v"] and ncs/tailf-ncs prefix equivalence.
        assert!(cdb_paths_intersect(
            "/m:root/item{a}",
            "/m:root/item[name='a']/leaf"
        ));
        assert!(!cdb_paths_intersect(
            "/m:root/item{a}",
            "/m:root/item[name='b']/leaf"
        ));
        assert!(cdb_paths_intersect(
            "/ncs:devices/device{pe0}",
            "/tailf-ncs:devices/device[name=\"pe0\"]/config/x"
        ));
    }

    #[test]
    fn enum_escaping_and_token_masking_and_unregistered_nano_create() {
        // CARB-12(2): enumeration names containing `,`, `=`, and `\` round-trip through NodeDescription -> proto::Noeud.
        let desc = nos_services::servicepoint::NodeDescription {
            name: "mode".to_owned(),
            namespace: "urn:test".to_owned(),
            kind: nos_services::servicepoint::NodeKind::Leaf,
            type_yang: Some(r#"enumeration:a\,b=1,c\=d=2,e\\f=3"#.to_owned()),
            keys: Vec::new(),
            children: Vec::new(),
            presence: false,
            config: true,
        };
        let proto_node = node_proto(desc, BTreeMap::new());
        assert_eq!(proto_node.type_yang, "enumeration");
        assert_eq!(proto_node.enums.len(), 3);
        assert_eq!(proto_node.enums[0].name, "a,b");
        assert_eq!(proto_node.enums[0].value, 1);
        assert_eq!(proto_node.enums[1].name, "c=d");
        assert_eq!(proto_node.enums[1].value, 2);
        assert_eq!(proto_node.enums[2].name, r#"e\f"#);
        assert_eq!(proto_node.enums[2].value, 3);

        // CMP-03: VM secret token masked and control chars sanitized.
        let secret = "deadbeef".repeat(8);
        let masked = sanitize_line(
            &redact_vm_token(&format!("comp\nwith-{secret}"), &secret),
            256,
        );
        assert!(!masked.contains(&secret));
        assert!(!masked.contains('\n'));
        assert!(masked.contains("***"));

        // CARB-10: BridgeNanoCallback::has_create returns false when nano triple is absent.
        let inner = Arc::new(Internal {
            config: ConfigBridge::default(),
            stopped: AtomicBool::new(false),
            vms: Mutex::new(BTreeMap::new()),
            points: Mutex::new(BTreeMap::new()),
            actions: Mutex::new(BTreeMap::new()),
            validations: Mutex::new(BTreeMap::new()),
            nano_services: Mutex::new(BTreeMap::new()),
            cdb_subscribers: Mutex::new(Vec::new()),
            counters: Mutex::new(BridgeCounters::default()),
            next: AtomicU64::new(0),
            directory: std::env::temp_dir(),
            read_provider: Mutex::new(None),
            operational_write_provider: Mutex::new(None),
        });
        let cb = BridgeNanoCallback {
            inner,
            point: "sp".to_owned(),
            componenttype: "ct".to_owned(),
            state: "st".to_owned(),
        };
        assert!(
            !nos_services::nano::engine::ExternalNanoCallback::has_create(&cb),
            "unregistered nano triple must report has_create == false"
        );
    }
}
