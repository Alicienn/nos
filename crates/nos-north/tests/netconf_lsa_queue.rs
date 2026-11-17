//! Locked acceptance tests (WP1006T): the `nos-lsa` module in the NETCONF server of `nos-north`
//! (commit queue and cross-stage actions exposed by a lower node, WP1001 §5, J10).
//!
//! The tests go through the real SSH/NETCONF server of `nos-north` on the loopback interface, with the
//! `nos-testkit` client. The core is a **test double** written in this file (`LsaCore`): it records every
//! call (user, listener, session, parameters), assigns queue item identifiers, keeps `(user, label)`
//! idempotence, refuses write access to read-only users and answers with planted data.
//!
//! # Interpretation choices (detail in `agentwork/reports/wp1006t.md`)
//!
//! - The double refuses `source_module("nos-lsa")` and its server schema does not contain `nos-lsa`: the
//!   NETCONF server itself must announce, list and serve the module (as the contract says "any `nos-server`
//!   exposing the module"). Otherwise the `get-schema` test would not be red.
//! - The YANG text is compared after removing trailing whitespace (framing newline), not byte for byte.
//! - The write access is checked through `Core::authorize` with `AccessAction::Write` (contract: "write
//!   required"); the double only refuses `Write` to read-only users, so a server that asks for another kind
//!   of access to the write RPCs is red.
//! - Identifiers (users, labels, devices, item ids) are drawn at random for each run.

use std::collections::{BTreeMap, BTreeSet};
use std::hash::{BuildHasher, Hasher};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use nos_data::codec_json::OperationTree;
use nos_data::tree::DataTree;
use nos_north::errors::{ErrorLabel, ErrorType, NorthError};
use nos_north::netconf_server::operations::OperationsNetconf;
use nos_north::netconf_server::session::{
    ConfigSsh, HostKey, RpcProcessing, SshAlgorithms, SshServer, Subsystem, start_ssh_server,
};
use nos_north::tls::{
    AccessAction, Authenticator, Core, Datastore, FutureCore, Identity, Listener, ListenerLimits,
    ListenersContext, LsaAction, LsaDeviceResult, LsaDeviceStatus, LsaErrorOption, LsaFailedDevice,
    Method, NorthCommitOptions, NorthConfirmationState, NorthPlan, NorthboundCommitResult,
    NorthboundLock, NorthboundModification, NorthboundTarget, QueueItemState, QueueItemStatus,
    QueuedCommitRequest, ReadVersion,
};
use nos_store::engine::DeviceId;
use nos_store::history_log::CommitSummary;
use nos_testkit::client_netconf::{
    ClientNetconf, ConnectionParameters, HostKeyPolicy, Secret, SessionNetconf,
};
use nos_testkit::sim_netconf::VersionBase;
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};
use russh::keys::PrivateKey;
use russh::keys::ssh_key::LineEnding;
use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};

// ---------------------------------------------------------------------------------- constants

const NS_LSA: &str = "urn:nos:params:xml:ns:yang:nos-lsa";
const CAPABILITY_LSA: &str =
    "urn:nos:params:xml:ns:yang:nos-lsa?module=nos-lsa&revision=2026-11-16";
const NS_MONITORING: &str = "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring";
const PASSWORD: &str = "test-secret-wp1006t";

/// The normative YANG text of the module (WP1001 §5).
const LSA_YANG: &str = r#"module nos-lsa {
  yang-version 1.1;
  namespace "urn:nos:params:xml:ns:yang:nos-lsa";
  prefix nos-lsa;

  organization
    "NOS";
  description
    "NETCONF RPC interface exposed by a lower NOS node for Layered Service Architecture (LSA).";

  revision 2026-11-16 {
    description
      "Initial LSA two-stage queue and cross-stage device action contract.";
  }

  typedef item-id {
    type uint64;
    description
      "Monotonic identifier of a commit queue item on the lower node.";
  }

  rpc commit-queued {
    description
      "Validate the session candidate datastore and enqueue it asynchronously on the lower node, even when the queue is disabled by default.";
    input {
      leaf error-option {
        type enumeration {
          enum continue;
          enum rollback;
          enum stop;
        }
        default "continue";
        description
          "Error handling policy for devices touched by this queue item.";
      }
      leaf atomic {
        type boolean;
        default true;
        description
          "Apply all touched devices atomically or independently.";
      }
      leaf label {
        type string;
        description
          "Idempotency label scoped to the calling user: repeating the same label returns the existing item-id.";
      }
      leaf comment {
        type string;
        description
          "Optional operator comment attached to the commit.";
      }
    }
    output {
      leaf item-id {
        type item-id;
        mandatory true;
        description
          "Assigned lower queue item identifier.";
      }
    }
  }

  rpc queue-item-status {
    description
      "Query the current execution state of a lower commit queue item.";
    input {
      leaf item-id {
        type item-id;
        mandatory true;
      }
    }
    output {
      leaf state {
        type enumeration {
          enum waiting;
          enum executing;
          enum locked;
          enum completed;
          enum failed;
        }
        mandatory true;
      }
      leaf-list waiting-for {
        type item-id;
        description
          "Older lower queue items currently blocking this item when state is waiting.";
      }
      list failed-device {
        key "name";
        description
          "Devices that failed during execution of this item.";
        leaf name {
          type string;
        }
        leaf reason {
          type string;
        }
      }
    }
  }

  rpc queue-item-rollback {
    description
      "Enqueue a rollback of a previously completed lower queue item.";
    input {
      leaf item-id {
        type item-id;
        mandatory true;
      }
    }
    output {
      leaf item-id {
        type item-id;
        mandatory true;
        description
          "New lower queue item identifier executing the rollback.";
      }
    }
  }

  rpc lsa-devices-action {
    description
      "Execute check-sync, compare-config, or sync-from on devices managed by the lower node.";
    input {
      leaf action {
        type enumeration {
          enum check-sync;
          enum compare-config;
          enum sync-from;
        }
        mandatory true;
      }
      leaf-list device {
        type string;
        description
          "Target device names; empty means all managed devices on the lower node.";
      }
    }
    output {
      list result {
        key "device";
        leaf device {
          type string;
        }
        leaf status {
          type enumeration {
            enum in-sync;
            enum out-of-sync;
            enum unknown;
            enum locked;
            enum ok;
            enum error;
          }
          mandatory true;
        }
        leaf diff {
          type string;
          description
            "Formatted configuration diff when action is compare-config and status is out-of-sync.";
        }
        leaf reason {
          type string;
          description
            "Sanitized diagnostic message on error, unknown, or locked status.";
        }
      }
    }
  }
}"#;

/// A tiny server module, so that the core double has a schema.
const EXAMPLE_YANG: &str = r#"
module ex-lsa {
  yang-version 1.1;
  namespace "urn:nos:test:ex-lsa";
  prefix exl;
  container top {
    leaf name { type string; }
  }
}
"#;

fn schema() -> Arc<YangContext> {
    static SCHEMA: OnceLock<Arc<YangContext>> = OnceLock::new();
    SCHEMA
        .get_or_init(|| {
            let context = ContextBuilder::new()
                .add_module_text(EXAMPLE_YANG, FormatSource::Yang)
                .and_then(ContextBuilder::compile);
            match context {
                Ok(c) => Arc::new(c),
                Err(e) => panic!("invalid example module: {e}"),
            }
        })
        .clone()
}

// ---------------------------------------------------------------------------------- random values

/// A random 64-bit value (no dependency: std hasher seeds are random per process and per instance).
fn random() -> u64 {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    hasher.write_u64(COUNTER.fetch_add(1, Ordering::SeqCst));
    hasher.finish()
}

fn random_name(prefix: &str) -> String {
    format!("{prefix}-{:x}", random() & 0xffff_ffff_ffff)
}

/// A random item identifier, never zero.
fn random_item_id() -> u64 {
    (random() >> 12) + 1
}

// ---------------------------------------------------------------------------------- core test double

fn protocol_error(label: ErrorLabel, message: &str, app_tag: Option<&str>) -> NorthError {
    NorthError::Protocol {
        error_type: ErrorType::Application,
        label,
        path: None,
        message: message.to_owned(),
        app_tag: app_tag.map(str::to_owned),
        info: Vec::new(),
    }
}

fn not_connected<T: Send + 'static>() -> FutureCore<'static, T> {
    Box::pin(async {
        Err(protocol_error(
            ErrorLabel::OperationNotSupported,
            "double: operation not used by these tests",
            None,
        ))
    })
}

/// A `commit-queued` call received by the core.
#[derive(Debug, Clone)]
struct CommitCall {
    user: String,
    listener: Listener,
    session: Option<u32>,
    request: QueuedCommitRequest,
}

/// A `lsa-devices-action` call received by the core.
#[derive(Debug, Clone)]
struct ActionCall {
    user: String,
    action: LsaAction,
    devices: Vec<String>,
}

#[derive(Default)]
struct Log {
    commits: Vec<CommitCall>,
    statuses: Vec<(String, u64)>,
    rollbacks: Vec<(String, u64)>,
    actions: Vec<ActionCall>,
}

struct LsaCore {
    log: Mutex<Log>,
    /// Users refused for `AccessAction::Write`.
    read_only: Mutex<BTreeSet<String>>,
    /// Queue items by identifier.
    items: Mutex<BTreeMap<u64, QueueItemStatus>>,
    /// `(user, label)` to item identifier.
    labels: Mutex<BTreeMap<(String, String), u64>>,
    next_item: AtomicU64,
    /// Planted results by device name.
    devices: Mutex<BTreeMap<String, LsaDeviceResult>>,
}

impl LsaCore {
    fn new() -> Arc<LsaCore> {
        Arc::new(LsaCore {
            log: Mutex::new(Log::default()),
            read_only: Mutex::new(BTreeSet::new()),
            items: Mutex::new(BTreeMap::new()),
            labels: Mutex::new(BTreeMap::new()),
            next_item: AtomicU64::new(random_item_id()),
            devices: Mutex::new(BTreeMap::new()),
        })
    }

    fn with_log<T>(&self, f: impl FnOnce(&mut Log) -> T) -> T {
        f(&mut self.log.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn commits(&self) -> Vec<CommitCall> {
        self.with_log(|l| l.commits.clone())
    }

    fn statuses(&self) -> Vec<(String, u64)> {
        self.with_log(|l| l.statuses.clone())
    }

    fn rollbacks(&self) -> Vec<(String, u64)> {
        self.with_log(|l| l.rollbacks.clone())
    }

    fn actions(&self) -> Vec<ActionCall> {
        self.with_log(|l| l.actions.clone())
    }

    fn make_read_only(&self, user: &str) {
        self.read_only
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(user.to_owned());
    }

    fn plant_item(&self, id: u64, status: QueueItemStatus) {
        self.items
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id, status);
    }

    fn plant_device(&self, result: LsaDeviceResult) {
        self.devices
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(result.device.clone(), result);
    }
}

impl Core for LsaCore {
    fn schema_server(&self) -> Arc<YangContext> {
        schema()
    }

    fn schema_device(&self, _id: &DeviceId) -> FutureCore<'_, Arc<YangContext>> {
        not_connected()
    }

    fn list_devices(&self) -> FutureCore<'_, Vec<DeviceId>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn read_config(
        &self,
        _identity: &Identity,
        _datastore: Datastore,
        _target: &NorthboundTarget,
        _version: ReadVersion,
    ) -> FutureCore<'_, Option<DataTree>> {
        Box::pin(async { Ok(None) })
    }

    fn read_state(
        &self,
        _identity: &Identity,
        _target: &NorthboundTarget,
    ) -> FutureCore<'_, Option<DataTree>> {
        Box::pin(async { Ok(None) })
    }

    fn prepare_plan(
        &self,
        _identity: &Identity,
        _modifications: Vec<NorthboundModification>,
    ) -> FutureCore<'_, NorthPlan> {
        not_connected()
    }

    fn prepare_candidate_plan(&self, _identity: &Identity) -> FutureCore<'_, NorthPlan> {
        not_connected()
    }

    fn apply_plan(
        &self,
        _identity: &Identity,
        _plan: &NorthPlan,
        _options: &NorthCommitOptions,
    ) -> FutureCore<'_, NorthboundCommitResult> {
        not_connected()
    }

    fn modify_candidate(
        &self,
        _identity: &Identity,
        _modifications: Vec<NorthboundModification>,
    ) -> FutureCore<'_, ()> {
        Box::pin(async { Ok(()) })
    }

    fn validate(&self, _identity: &Identity, _datastore: Datastore) -> FutureCore<'_, ()> {
        Box::pin(async { Ok(()) })
    }

    fn cancel_candidate(&self, _identity: &Identity) -> FutureCore<'_, ()> {
        Box::pin(async { Ok(()) })
    }

    fn set_lock(&self, _identity: &Identity, _datastore: Datastore) -> FutureCore<'_, ()> {
        not_connected()
    }

    fn release_lock(&self, _identity: &Identity, _datastore: Datastore) -> FutureCore<'_, ()> {
        not_connected()
    }

    fn session_terminated(&self, _session: u32) -> FutureCore<'_, ()> {
        Box::pin(async { Ok(()) })
    }

    fn holding_lock(&self, _datastore: Datastore) -> FutureCore<'_, Option<NorthboundLock>> {
        Box::pin(async { Ok(None) })
    }

    fn confirmation_state(&self) -> FutureCore<'_, Option<NorthConfirmationState>> {
        Box::pin(async { Ok(None) })
    }

    fn confirm(&self, _identity: &Identity, _persist_id: Option<&str>) -> FutureCore<'_, ()> {
        not_connected()
    }

    fn cancel_confirmation(
        &self,
        _identity: &Identity,
        _persist_id: Option<&str>,
    ) -> FutureCore<'_, ()> {
        not_connected()
    }

    fn execute_operation(
        &self,
        _identity: &Identity,
        _device: Option<&DeviceId>,
        _entry: OperationTree,
    ) -> FutureCore<'_, Option<OperationTree>> {
        not_connected()
    }

    /// Refuses every module, `nos-lsa` included: the server must serve that one itself.
    fn source_module(&self, _name: &str, _revision: Option<&str>) -> FutureCore<'_, String> {
        not_connected()
    }

    fn history_log(
        &self,
        _identity: &Identity,
        _limit: usize,
    ) -> FutureCore<'_, Vec<CommitSummary>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn authorize(
        &self,
        identity: &Identity,
        action: AccessAction,
        _target: &NorthboundTarget,
    ) -> Result<(), NorthError> {
        let refused = action == AccessAction::Write
            && self
                .read_only
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .contains(&identity.name);
        if refused {
            Err(protocol_error(
                ErrorLabel::AccessDenied,
                "access denied",
                None,
            ))
        } else {
            Ok(())
        }
    }

    fn commit_queued(
        &self,
        identity: &Identity,
        request: QueuedCommitRequest,
    ) -> FutureCore<'_, u64> {
        self.with_log(|l| {
            l.commits.push(CommitCall {
                user: identity.name.clone(),
                listener: identity.listener,
                session: identity.session,
                request: request.clone(),
            });
        });
        let key = request
            .label
            .clone()
            .filter(|l| !l.is_empty())
            .map(|l| (identity.name.clone(), l));
        let mut labels = self.labels.lock().unwrap_or_else(PoisonError::into_inner);
        let existing = key.as_ref().and_then(|k| labels.get(k).copied());
        let id = match existing {
            Some(id) => id,
            None => {
                let id = self.next_item.fetch_add(1, Ordering::SeqCst);
                if let Some(k) = key {
                    labels.insert(k, id);
                }
                self.plant_item(
                    id,
                    QueueItemStatus {
                        state: QueueItemState::Waiting,
                        waiting_for: Vec::new(),
                        failed_devices: Vec::new(),
                    },
                );
                id
            }
        };
        Box::pin(async move { Ok(id) })
    }

    fn queue_item_status(
        &self,
        identity: &Identity,
        item_id: u64,
    ) -> FutureCore<'_, QueueItemStatus> {
        self.with_log(|l| l.statuses.push((identity.name.clone(), item_id)));
        let found = self
            .items
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&item_id)
            .cloned();
        Box::pin(async move {
            found.ok_or_else(|| protocol_error(ErrorLabel::DataMissing, "unknown queue item", None))
        })
    }

    fn queue_item_rollback(&self, identity: &Identity, item_id: u64) -> FutureCore<'_, u64> {
        self.with_log(|l| l.rollbacks.push((identity.name.clone(), item_id)));
        let known = self
            .items
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(&item_id);
        if !known {
            return Box::pin(async {
                Err(protocol_error(
                    ErrorLabel::DataMissing,
                    "unknown queue item",
                    None,
                ))
            });
        }
        let new_id = self.next_item.fetch_add(1, Ordering::SeqCst);
        self.plant_item(
            new_id,
            QueueItemStatus {
                state: QueueItemState::Waiting,
                waiting_for: Vec::new(),
                failed_devices: Vec::new(),
            },
        );
        Box::pin(async move { Ok(new_id) })
    }

    fn lsa_devices_action(
        &self,
        identity: &Identity,
        action: LsaAction,
        devices: Vec<String>,
    ) -> FutureCore<'_, Vec<LsaDeviceResult>> {
        self.with_log(|l| {
            l.actions.push(ActionCall {
                user: identity.name.clone(),
                action,
                devices: devices.clone(),
            });
        });
        let planted = self.devices.lock().unwrap_or_else(PoisonError::into_inner);
        let results: Vec<LsaDeviceResult> = devices
            .iter()
            .map(|name| match action {
                LsaAction::SyncFrom => LsaDeviceResult {
                    device: name.clone(),
                    status: LsaDeviceStatus::Ok,
                    diff: None,
                    reason: None,
                },
                _ => planted.get(name).cloned().unwrap_or(LsaDeviceResult {
                    device: name.clone(),
                    status: LsaDeviceStatus::Unknown,
                    diff: None,
                    reason: None,
                }),
            })
            .collect();
        Box::pin(async move { Ok(results) })
    }
}

// ---------------------------------------------------------------------------------- authentication

struct TestAuthenticator;

impl Authenticator for TestAuthenticator {
    fn verify_password(
        &self,
        name: &str,
        password: &str,
        address: IpAddr,
        listener: Listener,
    ) -> Result<Identity, NorthError> {
        if password == PASSWORD {
            Ok(Identity::new_value(
                name,
                Method::Password,
                address,
                listener,
            ))
        } else {
            Err(NorthError::Authentication {
                reason: "refused".to_owned(),
            })
        }
    }

    fn verify_public_key(
        &self,
        _name: &str,
        _openssh_key: &str,
        _address: IpAddr,
        _listener: Listener,
    ) -> Result<Identity, NorthError> {
        Err(NorthError::Authentication {
            reason: "refused".to_owned(),
        })
    }

    fn identity_from_certificate(
        &self,
        _der: &[u8],
        _address: IpAddr,
        _listener: Listener,
    ) -> Result<Identity, NorthError> {
        Err(NorthError::Authentication {
            reason: "refused".to_owned(),
        })
    }
}

// ---------------------------------------------------------------------------------- SSH testbed

struct SshBench {
    core: Arc<LsaCore>,
    server: SshServer,
    folder: PathBuf,
}

fn write_host_key() -> (PathBuf, PathBuf) {
    let folder =
        std::env::temp_dir().join(format!("nos-wp1006t-{}-{:x}", std::process::id(), random()));
    std::fs::create_dir_all(&folder).unwrap_or_else(|e| panic!("key folder: {e}"));
    let pair = Ed25519Keypair::from_seed(&[9_u8; 32]);
    let key = PrivateKey::new(KeypairData::Ed25519(pair), "wp1006t")
        .unwrap_or_else(|e| panic!("host key: {e}"));
    let text = key
        .to_openssh(LineEnding::LF)
        .unwrap_or_else(|e| panic!("host key OpenSSH format: {e}"));
    let path = folder.join("host_ed25519");
    std::fs::write(&path, text.as_bytes()).unwrap_or_else(|e| panic!("write: {e}"));
    (folder, path)
}

impl SshBench {
    async fn start() -> SshBench {
        let core = LsaCore::new();
        let context = Arc::new(ListenersContext::new(
            Arc::clone(&core) as Arc<dyn Core>,
            Arc::new(TestAuthenticator),
            ListenerLimits::default(),
        ));
        let ops = Arc::new(OperationsNetconf::new_items(Arc::clone(&context)));
        let (folder, path) = write_host_key();
        let mut config = ConfigSsh::new_value(
            ([127, 0, 0, 1], 0).into(),
            vec![HostKey {
                algorithm: "ssh-ed25519".to_owned(),
                path,
            }],
        );
        config.algorithms = SshAlgorithms::by_default()
            .restrict(None, None, Some(&["ssh-ed25519".to_owned()]), None)
            .unwrap_or_else(|e| panic!("algorithms: {e:?}"));
        let processing: Arc<dyn RpcProcessing> = ops as Arc<dyn RpcProcessing>;
        let server = start_ssh_server(
            &config,
            Arc::new(TestAuthenticator),
            Subsystem::Netconf(processing),
            Arc::clone(&context.sessions),
            &context.limits,
        )
        .await
        .unwrap_or_else(|e| panic!("SSH server start: {e:?}"));
        SshBench {
            core,
            server,
            folder,
        }
    }

    async fn connect(&self, user: &str) -> SessionNetconf {
        ClientNetconf::connect(ConnectionParameters {
            host: "127.0.0.1".to_owned(),
            port: self.server.local_address().port(),
            user: user.to_owned(),
            secret: Secret::Password(PASSWORD.to_owned()),
            host_key: HostKeyPolicy::AcceptEverything,
            timeout: Duration::from_secs(10),
            versions: vec![VersionBase::V1_0, VersionBase::V1_1],
        })
        .await
        .unwrap_or_else(|e| panic!("NETCONF connection of {user}: {e:?}"))
    }

    async fn stop(self) {
        self.server.stop().await;
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

/// Sends `content` as an RPC and returns the raw reply.
async fn rpc(s: &mut SessionNetconf, content: &str) -> String {
    s.rpc(content)
        .await
        .unwrap_or_else(|e| panic!("NETCONF exchange: {e:?}"))
        .raw
}

// ---------------------------------------------------------------------------------- reading XML replies

fn decode_entities(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// The inner text of every element whose local name is `local` (prefix and attributes ignored), in
/// document order. A self-closing element gives an empty text.
fn inner_all(xml: &str, local: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut from = 0;
    while let Some(offset) = xml.get(from..).and_then(|rest| rest.find('<')) {
        let start = from + offset + 1;
        let Some(rest) = xml.get(start..) else { break };
        let token_len = rest
            .find(|c: char| c == '>' || c == '/' || c.is_whitespace())
            .unwrap_or(rest.len());
        let token = rest.get(..token_len).unwrap_or("");
        from = start;
        let matches =
            !token.starts_with('/') && (token == local || token.ends_with(&format!(":{local}")));
        if !matches {
            continue;
        }
        let Some(tag_end) = rest.find('>') else { break };
        if rest.get(..tag_end).is_some_and(|t| t.ends_with('/')) {
            found.push(String::new());
            continue;
        }
        let body_start = start + tag_end + 1;
        let closing = format!("</{token}>");
        let Some(body) = xml.get(body_start..) else {
            break;
        };
        let Some(end) = body.find(&closing) else {
            break;
        };
        found.push(decode_entities(body.get(..end).unwrap_or("")));
    }
    found
}

fn first(xml: &str, local: &str) -> Option<String> {
    inner_all(xml, local).into_iter().next()
}

fn error_tags(raw: &str) -> Vec<String> {
    inner_all(raw, "error-tag")
}

fn item_id_of(raw: &str) -> u64 {
    first(raw, "item-id")
        .and_then(|t| t.trim().parse::<u64>().ok())
        .unwrap_or_else(|| panic!("<item-id> expected: {raw}"))
}

fn commit_queued(inner: &str) -> String {
    format!("<commit-queued xmlns=\"{NS_LSA}\">{inner}</commit-queued>")
}

fn status_of(id: u64) -> String {
    format!("<queue-item-status xmlns=\"{NS_LSA}\"><item-id>{id}</item-id></queue-item-status>")
}

fn rollback_of(id: u64) -> String {
    format!("<queue-item-rollback xmlns=\"{NS_LSA}\"><item-id>{id}</item-id></queue-item-rollback>")
}

fn devices_action(action: &str, devices: &[&str]) -> String {
    let list: String = devices
        .iter()
        .map(|d| format!("<device>{d}</device>"))
        .collect();
    format!(
        "<lsa-devices-action xmlns=\"{NS_LSA}\"><action>{action}</action>{list}</lsa-devices-action>"
    )
}

fn item(state: QueueItemState) -> QueueItemStatus {
    QueueItemStatus {
        state,
        waiting_for: Vec::new(),
        failed_devices: Vec::new(),
    }
}

fn result_of(device: &str, status: LsaDeviceStatus) -> LsaDeviceResult {
    LsaDeviceResult {
        device: device.to_owned(),
        status,
        diff: None,
        reason: None,
    }
}

// ---------------------------------------------------------------------------------- tests

// exigence: NSO-HA-LSA-01
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nlq_hello_advertises_the_nos_lsa_capability() {
    let ssh = SshBench::start().await;
    let a = ssh.connect(&random_name("alice")).await;
    let capabilities = a.capabilities_server().to_vec();
    assert!(
        capabilities.iter().any(|c| c == CAPABILITY_LSA),
        "nos-lsa capability missing from the hello: {capabilities:?}"
    );
    ssh.stop().await;
}

// exigence: NSO-HA-LSA-03
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nlq_get_schema_serves_the_nos_lsa_module() {
    let ssh = SshBench::start().await;
    let mut a = ssh.connect(&random_name("alice")).await;
    let raw = rpc(
        &mut a,
        &format!(
            "<get-schema xmlns=\"{NS_MONITORING}\"><identifier>nos-lsa</identifier><version>2026-11-16</version><format>yang</format></get-schema>"
        ),
    )
    .await;
    assert!(error_tags(&raw).is_empty(), "get-schema refused: {raw}");
    let served = first(&raw, "data").unwrap_or_default();
    assert_eq!(
        served.trim_end(),
        LSA_YANG.trim_end(),
        "the module text must be the contract text"
    );
    // The module is also listed in /netconf-state/schemas.
    let raw = rpc(
        &mut a,
        &format!(
            "<get><filter type=\"subtree\"><netconf-state xmlns=\"{NS_MONITORING}\"><schemas/></netconf-state></filter></get>"
        ),
    )
    .await;
    let listed = inner_all(&raw, "schema").into_iter().any(|s| {
        first(&s, "identifier").as_deref() == Some("nos-lsa")
            && first(&s, "version").as_deref() == Some("2026-11-16")
            && first(&s, "format").as_deref() == Some("yang")
    });
    assert!(
        listed,
        "nos-lsa@2026-11-16 (yang) not in the schemas list: {raw}"
    );
    ssh.stop().await;
}

// exigence: NSO-TXN-COMMITQUEUE-06
// exigence: BRIEF-TRACE-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nlq_commit_queued_returns_the_item_id() {
    let ssh = SshBench::start().await;
    let user = random_name("alice");
    let mut a = ssh.connect(&user).await;
    let raw = rpc(&mut a, &commit_queued("")).await;
    assert!(error_tags(&raw).is_empty(), "commit-queued refused: {raw}");
    let id = item_id_of(&raw);
    let commits = ssh.core.commits();
    assert_eq!(commits.len(), 1, "exactly one call to the core");
    let call = &commits[0];
    assert_eq!(call.user, user, "author = the session user");
    assert_eq!(call.listener, Listener::Netconf);
    assert_eq!(call.session, Some(a.id_session()));
    // The defaults of the contract reach the core.
    assert_eq!(call.request, QueuedCommitRequest::default());
    // The identifier is the one the core assigned (known to its queue).
    let status = rpc(&mut a, &status_of(id)).await;
    assert!(
        error_tags(&status).is_empty(),
        "item unknown to the core: {status}"
    );
    ssh.stop().await;
}

// exigence: NSO-TXN-COMMITQUEUE-19
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nlq_commit_queued_passes_error_option_atomic_and_label() {
    let ssh = SshBench::start().await;
    let user = random_name("alice");
    let mut a = ssh.connect(&user).await;
    let label = random_name("label");
    let comment = random_name("comment");
    let body = format!(
        "<error-option>rollback</error-option><atomic>false</atomic><label>{label}</label><comment>{comment}</comment>"
    );
    let first_reply = rpc(&mut a, &commit_queued(&body)).await;
    assert!(
        error_tags(&first_reply).is_empty(),
        "refused: {first_reply}"
    );
    let again = rpc(&mut a, &commit_queued(&body)).await;
    assert_eq!(
        item_id_of(&first_reply),
        item_id_of(&again),
        "the same label gives the same item-id"
    );
    let commits = ssh.core.commits();
    assert_eq!(commits.len(), 2, "both calls reach the core: {commits:?}");
    for call in &commits {
        assert_eq!(call.user, user);
        assert_eq!(call.request.error_option, LsaErrorOption::Rollback);
        assert!(!call.request.atomic);
        assert_eq!(call.request.label.as_deref(), Some(label.as_str()));
        assert_eq!(call.request.comment.as_deref(), Some(comment.as_str()));
    }
    // The other enumeration values are passed as well.
    let raw = rpc(
        &mut a,
        &commit_queued("<error-option>stop</error-option><atomic>true</atomic>"),
    )
    .await;
    assert!(error_tags(&raw).is_empty(), "refused: {raw}");
    let commits = ssh.core.commits();
    let last = commits.last().map(|c| c.request.clone());
    assert_eq!(
        last.map(|r| (r.error_option, r.atomic)),
        Some((LsaErrorOption::Stop, true))
    );
    ssh.stop().await;
}

// exigence: NSO-OPS-NACM-01
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nlq_commit_queued_needs_write_access() {
    let ssh = SshBench::start().await;
    let reader = random_name("reader");
    ssh.core.make_read_only(&reader);
    let mut r = ssh.connect(&reader).await;
    let raw = rpc(&mut r, &commit_queued("")).await;
    assert_eq!(error_tags(&raw), vec!["access-denied".to_owned()], "{raw}");
    assert!(ssh.core.commits().is_empty(), "the core must not be called");
    // A user with write access is not affected.
    let mut w = ssh.connect(&random_name("writer")).await;
    let raw = rpc(&mut w, &commit_queued("")).await;
    assert!(error_tags(&raw).is_empty(), "{raw}");
    assert_eq!(ssh.core.commits().len(), 1);
    ssh.stop().await;
}

// exigence: NSO-TXN-COMMITQUEUE-13
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nlq_queue_item_status_reports_every_state() {
    let ssh = SshBench::start().await;
    let mut a = ssh.connect(&random_name("alice")).await;
    let older = [random_item_id(), random_item_id()];
    let failed_name = random_name("dev");
    let failed_reason = random_name("reason");
    let cases = [
        (QueueItemState::Waiting, "waiting"),
        (QueueItemState::Executing, "executing"),
        (QueueItemState::Locked, "locked"),
        (QueueItemState::Completed, "completed"),
        (QueueItemState::Failed, "failed"),
    ];
    for (state, text) in cases {
        let id = random_item_id();
        let mut status = item(state);
        if state == QueueItemState::Waiting {
            status.waiting_for = older.to_vec();
        }
        if state == QueueItemState::Failed {
            status.failed_devices = vec![LsaFailedDevice {
                name: failed_name.clone(),
                reason: failed_reason.clone(),
            }];
        }
        ssh.core.plant_item(id, status);
        let raw = rpc(&mut a, &status_of(id)).await;
        assert_eq!(first(&raw, "state").as_deref(), Some(text), "{raw}");
        let waiting_for = inner_all(&raw, "waiting-for");
        let expected_waiting: Vec<String> = if state == QueueItemState::Waiting {
            older.iter().map(u64::to_string).collect()
        } else {
            Vec::new()
        };
        assert_eq!(
            waiting_for, expected_waiting,
            "waiting-for for {text}: {raw}"
        );
        let failed = inner_all(&raw, "failed-device");
        if state == QueueItemState::Failed {
            assert_eq!(failed.len(), 1, "{raw}");
            assert_eq!(
                first(&failed[0], "name").as_deref(),
                Some(failed_name.as_str())
            );
            assert_eq!(
                first(&failed[0], "reason").as_deref(),
                Some(failed_reason.as_str())
            );
        } else {
            assert!(failed.is_empty(), "no failed-device for {text}: {raw}");
        }
    }
    ssh.stop().await;
}

// exigence: NSO-TXN-COMMITQUEUE-22
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nlq_queue_item_status_unknown_item_is_an_error() {
    let ssh = SshBench::start().await;
    let mut a = ssh.connect(&random_name("alice")).await;
    let unknown = random_item_id();
    let raw = rpc(&mut a, &status_of(unknown)).await;
    assert_eq!(error_tags(&raw), vec!["data-missing".to_owned()], "{raw}");
    assert!(first(&raw, "state").is_none(), "no invented state: {raw}");
    assert_eq!(
        ssh.core.statuses().len(),
        1,
        "the core was asked about the item"
    );
    ssh.stop().await;
}

// exigence: NSO-TXN-COMMITQUEUE-15
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nlq_queue_item_rollback_returns_a_new_item_id() {
    let ssh = SshBench::start().await;
    let user = random_name("alice");
    let mut a = ssh.connect(&user).await;
    let done = random_item_id();
    ssh.core.plant_item(done, item(QueueItemState::Completed));
    let raw = rpc(&mut a, &rollback_of(done)).await;
    assert!(error_tags(&raw).is_empty(), "rollback refused: {raw}");
    let new_id = item_id_of(&raw);
    assert_ne!(new_id, done, "the rollback is a new queue item");
    assert_eq!(ssh.core.rollbacks(), vec![(user.clone(), done)]);
    // Write access is required.
    let reader = random_name("reader");
    ssh.core.make_read_only(&reader);
    let mut r = ssh.connect(&reader).await;
    let raw = rpc(&mut r, &rollback_of(done)).await;
    assert_eq!(error_tags(&raw), vec!["access-denied".to_owned()], "{raw}");
    assert_eq!(
        ssh.core.rollbacks().len(),
        1,
        "the core must not be called again"
    );
    // An unknown item is an error.
    let raw = rpc(&mut a, &rollback_of(random_item_id())).await;
    assert_eq!(error_tags(&raw), vec!["data-missing".to_owned()], "{raw}");
    ssh.stop().await;
}

// exigence: NSO-DEVICE-CHECKSYNC-03
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nlq_devices_action_check_sync_gives_one_result_per_device() {
    let ssh = SshBench::start().await;
    let user = random_name("alice");
    let mut a = ssh.connect(&user).await;
    let planted = [
        (random_name("dev"), LsaDeviceStatus::InSync, "in-sync"),
        (
            random_name("dev"),
            LsaDeviceStatus::OutOfSync,
            "out-of-sync",
        ),
        (random_name("dev"), LsaDeviceStatus::Locked, "locked"),
        (random_name("dev"), LsaDeviceStatus::Unknown, "unknown"),
    ];
    for (name, status, _) in &planted {
        ssh.core.plant_device(result_of(name, *status));
    }
    let names: Vec<&str> = planted.iter().map(|(n, _, _)| n.as_str()).collect();
    let raw = rpc(&mut a, &devices_action("check-sync", &names)).await;
    assert!(error_tags(&raw).is_empty(), "check-sync refused: {raw}");
    let results = inner_all(&raw, "result");
    assert_eq!(results.len(), planted.len(), "one result per device: {raw}");
    for (name, _, text) in &planted {
        let entry = results
            .iter()
            .find(|r| first(r, "device").as_deref() == Some(name.as_str()))
            .unwrap_or_else(|| panic!("no result for {name}: {raw}"));
        assert_eq!(first(entry, "status").as_deref(), Some(*text), "{entry}");
    }
    let calls = ssh.core.actions();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].user, user);
    assert_eq!(calls[0].action, LsaAction::CheckSync);
    let asked: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
    assert_eq!(calls[0].devices, asked);
    ssh.stop().await;
}

// exigence: NSO-OPS-NACM-06
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nlq_devices_action_sync_from_needs_write_access() {
    let ssh = SshBench::start().await;
    let reader = random_name("reader");
    ssh.core.make_read_only(&reader);
    let device = random_name("dev");
    let mut r = ssh.connect(&reader).await;
    let raw = rpc(&mut r, &devices_action("sync-from", &[&device])).await;
    assert_eq!(error_tags(&raw), vec!["access-denied".to_owned()], "{raw}");
    assert!(
        ssh.core.actions().is_empty(),
        "the core must not be called for a refused sync-from"
    );
    // The same read-only user is allowed to compare: the two actions do not need the same rights.
    let raw = rpc(&mut r, &devices_action("compare-config", &[&device])).await;
    assert!(error_tags(&raw).is_empty(), "compare-config refused: {raw}");
    // A writer can run sync-from.
    let mut w = ssh.connect(&random_name("writer")).await;
    let raw = rpc(&mut w, &devices_action("sync-from", &[&device])).await;
    assert!(error_tags(&raw).is_empty(), "sync-from refused: {raw}");
    let calls = ssh.core.actions();
    assert_eq!(
        calls.iter().map(|c| c.action).collect::<Vec<_>>(),
        vec![LsaAction::CompareConfig, LsaAction::SyncFrom]
    );
    ssh.stop().await;
}

// exigence: NSO-DEVICE-COMPARE-01
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nlq_devices_action_check_sync_is_allowed_read_only() {
    let ssh = SshBench::start().await;
    let reader = random_name("reader");
    ssh.core.make_read_only(&reader);
    let device = random_name("dev");
    let diff = format!("-old {}\n+new {}", random_name("v"), random_name("v"));
    ssh.core.plant_device(LsaDeviceResult {
        device: device.clone(),
        status: LsaDeviceStatus::OutOfSync,
        diff: Some(diff.clone()),
        reason: None,
    });
    let mut r = ssh.connect(&reader).await;
    let raw = rpc(&mut r, &devices_action("check-sync", &[&device])).await;
    assert!(error_tags(&raw).is_empty(), "check-sync refused: {raw}");
    assert_eq!(
        first(&raw, "status").as_deref(),
        Some("out-of-sync"),
        "{raw}"
    );
    let raw = rpc(&mut r, &devices_action("compare-config", &[&device])).await;
    assert!(error_tags(&raw).is_empty(), "compare-config refused: {raw}");
    assert_eq!(first(&raw, "diff").as_deref(), Some(diff.as_str()), "{raw}");
    // Queue item status is a read too.
    let id = random_item_id();
    ssh.core.plant_item(id, item(QueueItemState::Executing));
    let raw = rpc(&mut r, &status_of(id)).await;
    assert_eq!(first(&raw, "state").as_deref(), Some("executing"), "{raw}");
    assert_eq!(ssh.core.actions().len(), 2);
    ssh.stop().await;
}

// exigence: NSO-TXN-PARAM-09
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nlq_invalid_error_option_is_rejected() {
    let ssh = SshBench::start().await;
    let user = random_name("alice");
    let mut a = ssh.connect(&user).await;
    let raw = rpc(
        &mut a,
        &commit_queued("<error-option>explode</error-option>"),
    )
    .await;
    assert_eq!(error_tags(&raw), vec!["invalid-value".to_owned()], "{raw}");
    let raw = rpc(&mut a, &devices_action("explode", &[&random_name("dev")])).await;
    assert_eq!(error_tags(&raw), vec!["invalid-value".to_owned()], "{raw}");
    assert!(
        ssh.core.commits().is_empty(),
        "no call for a bad error-option"
    );
    assert!(ssh.core.actions().is_empty(), "no call for a bad action");
    // The session still works and the author stays the session user.
    let raw = rpc(
        &mut a,
        &commit_queued("<error-option>continue</error-option>"),
    )
    .await;
    assert!(error_tags(&raw).is_empty(), "{raw}");
    let commits = ssh.core.commits();
    assert_eq!(commits.len(), 1);
    assert_eq!(commits[0].user, user);
    ssh.stop().await;
}
