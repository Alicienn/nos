//! Wiring of the layered service architecture (LSA) into the server.
//!
//! The pieces below are written and tested elsewhere (placement map, service dispatch, two-stage
//! commit queue, cross-stage synchronization, `nos-lsa` extension of a lower node). This module is
//! the glue of a **top** node: it reads and checks the `lsa:` section, loads the placement map
//! (and reloads it on SIGHUP, refusing an invalid map), opens NETCONF sessions to the lower nodes
//! through the inventory of the top node, and starts the two-stage queue.
//!
//! A server without `lsa:` never builds anything of this module: its behavior is unchanged.
//! The single channel to a lower node is NETCONF over SSH (contract WP1001, section 8). The
//! credentials come from the inventory (environment variables or encrypted records), never from
//! the configuration, the map, a log or an error.

use std::fmt::Write as _;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use nos_connect::errors::{ConnectionError, RpcLabel, RpcSeverity};
use nos_connect::netconf_client::{
    ClientNetconf, Connector, Filter, NetconfConnector, OptionsEdition,
};
use nos_connect::netconf_transport::SshTarget;
use nos_connect::profile::DeviceProfile;
use nos_data::tree::IdDatastore;
use nos_devices::inventory::Device;
use nos_devices::lsa::{
    LowerNodeEntry, LowerNodeId, LowerNodeMap, MAX_MAP_YAML_BYTES, Placement,
    ReloadableLowerNodeMap, check_cluster_names, validate_top_inventory,
};
use nos_devices::lsa_sync::{
    DeepCheckReport, DeepCompareReport, DeepSyncReport, LowerDeviceActionKind,
    LowerDeviceActionResult, LowerSyncClient, LowerSyncStatus, LowerSyncTarget, LsaSync,
    LsaSyncError, SyncOptions,
};
use nos_services::lsa_dispatch::LsaDispatcher;
use nos_store::engine::{DeviceId, Store};
use nos_txn::commit_queue::{AlarmQueue, AlarmQueueSignal, ErrorOption, IdElement, Mode};
use nos_txn::lsa_queue::{
    LowerClientError, LowerCommitRequest, LowerFailedDevice, LowerItemId, LowerItemState,
    LowerItemStatus, LowerNodePlan, LowerQueueClient, LsaDepositResult, LsaError, LsaFilter,
    LsaOptions, LsaQueue, LsaQueueHandle, LsaSettings, LsaState,
};

use crate::config::{CommitQueueJ8, LsaConfig, LsaRole};

/// Namespace of the `nos-lsa` module (contract WP1001, section 5).
const NOS_LSA_NAMESPACE: &str = "urn:nos:params:xml:ns:yang:nos-lsa";

/// Longest failure text kept from a lower node or a transport (same bound as the queue).
const MAX_REASON_BYTES: usize = 256;

/// What the wiring needs from the server that owns the inventory of the top node. The server
/// implements it, so that this module never reaches into the private state of the assembly.
pub trait LowerTargets: Send + Sync + 'static {
    /// SSH target (credentials read from the environment or decrypted at this moment) and device
    /// profile of the inventory device `device`. The error text never holds a secret.
    ///
    /// # Errors
    ///
    /// A sanitized text when the device is unknown or its credentials cannot be read.
    fn connection(&self, device: &DeviceId) -> Result<(SshTarget, DeviceProfile), String>;

    /// Whole inventory of the top node.
    ///
    /// # Errors
    ///
    /// A sanitized text when the inventory cannot be read.
    fn devices(&self) -> Result<Vec<Device>, String>;
}

// ---------------------------------------------------------------------------------------------
// Startup checks, map loading and queue settings
// ---------------------------------------------------------------------------------------------

/// Checks of the startup of a top node: the inventory holds lower nodes only, and the Raft cluster
/// of the top node is not named like the cluster of a declared lower node. A top node that runs
/// without a Raft cluster has no cluster name to compare: that check is skipped.
///
/// # Errors
///
/// The first violated rule, with the offending device or cluster name.
pub fn check_startup(
    map: &LowerNodeMap,
    inventory: &[Device],
    top_cluster: Option<&str>,
) -> Result<()> {
    validate_top_inventory(inventory)?;
    if let Some(name) = top_cluster {
        check_cluster_names(name, map)?;
    }
    Ok(())
}

/// Reads the text of the map, refusing a file above the documented size before reading it.
fn read_map_text(path: &Path) -> Result<String> {
    let metadata = std::fs::metadata(path)
        .with_context(|| format!("lsa.map: cannot read {}", path.display()))?;
    if metadata.len() > MAX_MAP_YAML_BYTES as u64 {
        bail!(
            "lsa.map: {} exceeds {MAX_MAP_YAML_BYTES} bytes",
            path.display()
        );
    }
    std::fs::read_to_string(path)
        .with_context(|| format!("lsa.map: cannot read {}", path.display()))
}

/// Settings of the two-stage queue: the commit-queue section of the server for the policies, the
/// `lsa:` section for the polling interval.
///
/// # Errors
///
/// A default mode or error option that this module does not know.
pub fn lsa_settings(config: &LsaConfig, queue: &CommitQueueJ8) -> Result<LsaSettings> {
    let queue_settings = commit_queue_settings(queue)?;
    Ok(LsaSettings {
        default_mode: queue_settings.default_mode,
        default_error_option: queue_settings.default_error_option,
        retry_delay: queue_settings.new_attempt_timeout,
        poll_interval: Duration::from_millis(config.poll_interval_ms),
        parallelism: queue_settings.parallelism,
        ..LsaSettings::default()
    })
}

/// Converts the validated server-wide queue configuration to the transaction queue settings.
pub fn commit_queue_settings(
    queue: &CommitQueueJ8,
) -> Result<nos_txn::commit_queue::QueueSettings> {
    let default_mode = match queue.default_mode.as_str() {
        "atomic" => Mode::Atomic,
        "non-atomic" => Mode::NotAtomic,
        _ => bail!("unknown file_commits.default_mode for the two-stage queue"),
    };
    let default_error_option = match queue.default_error_option.as_str() {
        "continue" => ErrorOption::Continue,
        "rollback" => ErrorOption::Rollback,
        "stop" => ErrorOption::Stop,
        _ => bail!("unknown file_commits.default_error_option for the two-stage queue"),
    };
    Ok(nos_txn::commit_queue::QueueSettings {
        activated_by_default: queue.activated_by_default,
        default_mode,
        default_error_option,
        new_attempt_timeout: Duration::from_secs(queue.retry_delay_s),
        parallelism: queue.parallelism,
        ..nos_txn::commit_queue::QueueSettings::default()
    })
}

/// Alarms of the two-stage queue go to the log: the alarm table belongs to the CLI assembly.
struct LogAlarms;

impl AlarmQueueSignal for LogAlarms {
    fn raise(&self, alarm: AlarmQueue, element: IdElement, device: Option<&DeviceId>, text: &str) {
        tracing::warn!(?alarm, %element, device = ?device.map(DeviceId::as_str), text, "alarm of the LSA queue");
    }

    fn erase(&self, alarm: AlarmQueue, element: IdElement, device: Option<&DeviceId>) {
        tracing::info!(?alarm, %element, device = ?device.map(DeviceId::as_str), "alarm of the LSA queue cleared");
    }
}

// ---------------------------------------------------------------------------------------------
// XML of the nos-lsa RPC
// ---------------------------------------------------------------------------------------------

/// Escapes the text content of an element.
fn escape_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(c),
        }
    }
    out
}

/// Reverses [`escape_text`] and the other predefined entities.
fn unescape_text(text: &str) -> String {
    text.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// Inner text of every element whose local name is `name` (prefixes and attributes tolerated).
/// The replies of `nos-lsa` are flat, so a small scanner is enough and no XML dependency is added.
fn elements<'a>(xml: &'a str, name: &str) -> Vec<&'a str> {
    let mut found = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find('<') {
        let tail = &rest[start + 1..];
        let Some(end) = tail.find('>') else { break };
        let tag = &tail[..end];
        rest = &tail[end + 1..];
        if tag.starts_with(['/', '?', '!']) {
            continue;
        }
        let self_closing = tag.ends_with('/');
        let qualified = tag
            .trim_end_matches('/')
            .split_whitespace()
            .next()
            .unwrap_or("");
        let local = qualified.rsplit(':').next().unwrap_or(qualified);
        if local != name {
            continue;
        }
        if self_closing {
            found.push("");
            continue;
        }
        let close = format!("</{qualified}>");
        if let Some(stop) = rest.find(&close) {
            found.push(&rest[..stop]);
            rest = &rest[stop + close.len()..];
        }
    }
    found
}

/// First element `name`, text unescaped and trimmed.
fn first_text(xml: &str, name: &str) -> Option<String> {
    elements(xml, name)
        .first()
        .map(|inner| unescape_text(inner).trim().to_owned())
}

fn commit_queued_rpc(request: &LowerCommitRequest) -> String {
    let error_option = match request.error_option {
        ErrorOption::Continue => "continue",
        ErrorOption::Rollback => "rollback",
        ErrorOption::Stop => "stop",
    };
    // The YANG input has no author leaf: the author of the top commit travels in the comment, so
    // that the lower commit message names the user who asked for the change (BRIEF-TRACE-1).
    let comment = if request.comment.is_empty() {
        format!("by {}", request.author)
    } else {
        format!("by {}: {}", request.author, request.comment)
    };
    let mut body = format!(
        "<commit-queued xmlns=\"{NOS_LSA_NAMESPACE}\"><error-option>{error_option}</error-option><atomic>{}</atomic>",
        request.atomic
    );
    if !request.label.is_empty() {
        let _ = write!(body, "<label>{}</label>", escape_text(&request.label));
    }
    let _ = write!(
        body,
        "<comment>{}</comment></commit-queued>",
        escape_text(&comment)
    );
    body
}

fn item_rpc(name: &str, item: LowerItemId) -> String {
    format!(
        "<{name} xmlns=\"{NOS_LSA_NAMESPACE}\"><item-id>{}</item-id></{name}>",
        item.0
    )
}

fn devices_action_rpc(action: LowerDeviceActionKind, devices: &[String]) -> String {
    let mut body = format!(
        "<lsa-devices-action xmlns=\"{NOS_LSA_NAMESPACE}\"><action>{}</action>",
        action.as_str()
    );
    for device in devices {
        let _ = write!(body, "<device>{}</device>", escape_text(device));
    }
    body.push_str("</lsa-devices-action>");
    body
}

fn parse_item_id(reply: &str) -> Result<LowerItemId, CallFailure> {
    first_text(reply, "item-id")
        .and_then(|text| text.parse::<u64>().ok())
        .map(LowerItemId)
        .ok_or_else(|| CallFailure::Rejected("reply without a valid item-id".to_owned()))
}

fn parse_status(reply: &str, item: LowerItemId) -> Result<LowerItemStatus, CallFailure> {
    let state = match first_text(reply, "state").as_deref() {
        Some("waiting") => LowerItemState::Waiting,
        Some("executing") => LowerItemState::Executing,
        Some("locked") => LowerItemState::Locked,
        Some("completed") => LowerItemState::Completed,
        Some("failed") => LowerItemState::Failed,
        _ => {
            return Err(CallFailure::Rejected(
                "reply without a known state".to_owned(),
            ));
        }
    };
    let waiting_for = elements(reply, "waiting-for")
        .into_iter()
        .filter_map(|text| text.trim().parse::<u64>().ok())
        .map(LowerItemId)
        .collect();
    let failed_devices = elements(reply, "failed-device")
        .into_iter()
        .map(|block| LowerFailedDevice {
            name: first_text(block, "name").unwrap_or_default(),
            reason: sanitize(&first_text(block, "reason").unwrap_or_default()),
        })
        .collect();
    Ok(LowerItemStatus {
        item_id: item,
        state,
        waiting_for,
        failed_devices,
    })
}

fn parse_device_results(reply: &str) -> Vec<LowerDeviceActionResult> {
    elements(reply, "result")
        .into_iter()
        .map(|block| {
            let mut reason = first_text(block, "reason").map(|text| sanitize(&text));
            // `ok` and `error` are the answers of `sync-from`; `unknown` also stands for a device
            // the lower node could not reach.
            let status = match first_text(block, "status").as_deref() {
                Some("in-sync" | "ok") => LowerSyncStatus::InSync,
                Some("out-of-sync") => LowerSyncStatus::OutOfSync,
                Some("locked") => LowerSyncStatus::Locked,
                Some("unknown") => LowerSyncStatus::Unknown,
                _ => {
                    reason.get_or_insert_with(|| "the lower node reported an error".to_owned());
                    LowerSyncStatus::Unknown
                }
            };
            LowerDeviceActionResult {
                device: first_text(block, "device").unwrap_or_default(),
                status,
                diff_text: first_text(block, "diff").filter(|text| !text.is_empty()),
                reason,
            }
        })
        .collect()
}

/// Control characters replaced by spaces and the text cut on a character boundary.
/// A node with nothing to return for a filter answers by repeating the filter: an empty element
/// of each selected root, without its keys. For a list that is not valid data (the decoder refuses
/// an entry without keys), and it means "no entry". When the whole content of `<data>` is such empty
/// elements, the content is dropped; anything else is returned as it came.
fn drop_filter_echo(reply: &[u8]) -> Vec<u8> {
    let Ok(text) = std::str::from_utf8(reply) else {
        return reply.to_vec();
    };
    // The NETCONF client hands over the content of `<data>` without the wrapper: an echo is then the
    // whole reply, and nothing is left once it is dropped.
    if !text.contains("<data") && nos_devices::sync::is_filter_echo(reply) {
        return Vec::new();
    }
    let Some(open_end) = text.find("<data").and_then(|start| {
        text.get(start..)
            .and_then(|rest| rest.find('>'))
            .map(|end| start + end + 1)
    }) else {
        return reply.to_vec();
    };
    let Some(close) = text.rfind("</data>") else {
        return reply.to_vec();
    };
    let Some(inner) = text.get(open_end..close) else {
        return reply.to_vec();
    };
    let only_empty_elements = !inner.trim().is_empty()
        && !inner.contains("</")
        && inner
            .split('>')
            .filter(|piece| !piece.trim().is_empty())
            .all(|piece| piece.trim_start().starts_with('<') && piece.ends_with('/'));
    if !only_empty_elements {
        return reply.to_vec();
    }
    let (head, tail) = (text.get(..open_end), text.get(close..));
    match (head, tail) {
        (Some(head), Some(tail)) => format!("{head}{tail}").into_bytes(),
        _ => reply.to_vec(),
    }
}

fn sanitize(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        let c = if c.is_control() { ' ' } else { c };
        if out.len() + c.len_utf8() > MAX_REASON_BYTES {
            break;
        }
        out.push(c);
    }
    if out.trim().is_empty() {
        "the lower node gave no reason".to_owned()
    } else {
        out
    }
}

// ---------------------------------------------------------------------------------------------
// NETCONF client of the lower nodes
// ---------------------------------------------------------------------------------------------

/// How a call to a lower node failed, before it is mapped to the error type of each trait.
#[derive(Debug, Clone, PartialEq, Eq)]
enum CallFailure {
    /// Transport or timeout: worth retrying.
    Unreachable(String),
    /// Permanent refusal (credentials, host key, `invalid-value`, ...).
    Rejected(String),
    /// `data-missing` on a queue item.
    UnknownItem,
    /// The lower node is a Raft follower; the leader address when it was given.
    NotLeader(Option<String>),
}

impl CallFailure {
    fn text(&self) -> String {
        match self {
            Self::Unreachable(reason) | Self::Rejected(reason) => reason.clone(),
            Self::UnknownItem => "unknown queue item on the lower node".to_owned(),
            Self::NotLeader(Some(leader)) => {
                format!(
                    "the lower node is a follower (leader: {})",
                    sanitize(leader)
                )
            }
            Self::NotLeader(None) => "the lower node is a follower".to_owned(),
        }
    }

    fn into_queue_error(self, item: Option<LowerItemId>) -> LowerClientError {
        match self {
            Self::Unreachable(reason) => LowerClientError::Unreachable { reason },
            Self::Rejected(reason) => LowerClientError::Rejected { reason },
            Self::UnknownItem => match item {
                Some(item_id) => LowerClientError::UnknownItem { item_id },
                None => LowerClientError::Rejected {
                    reason: "unknown queue item on the lower node".to_owned(),
                },
            },
            Self::NotLeader(leader) => LowerClientError::NotLeader { leader },
        }
    }

    fn into_sync_error(self, node: &LowerNodeId) -> LsaSyncError {
        LsaSyncError::Unreachable {
            node: node.clone(),
            reason: sanitize(&self.text()),
        }
    }
}

/// Maps the error of the NETCONF client to the failure classes of the queue. A refusal that a
/// retry cannot cure (credentials, host key, protocol) is `Rejected`; everything else is a
/// transport problem.
fn classify(error: &ConnectionError) -> CallFailure {
    match error.cause() {
        ConnectionError::Rpc { errors, .. } => {
            for rpc_error in errors
                .iter()
                .filter(|rpc_error| rpc_error.severity == RpcSeverity::Error)
            {
                if rpc_error.label == RpcLabel::DataMissing {
                    return CallFailure::UnknownItem;
                }
                if rpc_error.label_app.as_deref() == Some("not-leader") {
                    return CallFailure::NotLeader(
                        rpc_error.info_text("leader").map(str::to_owned),
                    );
                }
            }
            let reason = errors
                .iter()
                .find_map(|rpc_error| rpc_error.message.clone())
                .unwrap_or_else(|| "the lower node refused the request".to_owned());
            CallFailure::Rejected(sanitize(&reason))
        }
        ConnectionError::AuthenticationDenied { .. }
        | ConnectionError::HostKeyRefused { .. }
        | ConnectionError::SecretAbsent { .. }
        | ConnectionError::AbsentCapability { .. }
        | ConnectionError::DeniedOperation { .. }
        | ConnectionError::InvalidProfile { .. }
        | ConnectionError::IncompatibleProfile { .. }
        | ConnectionError::NoProfileRecognized { .. }
        | ConnectionError::AmbiguousProfiles { .. }
        | ConnectionError::XmlInvalid { .. }
        | ConnectionError::InvalidHello { .. }
        | ConnectionError::NoCommonVersion => CallFailure::Rejected(sanitize(&error.to_string())),
        _ => CallFailure::Unreachable(sanitize(&error.to_string())),
    }
}

/// NETCONF/SSH client of the lower nodes: implements the two boundary traits of the queue and of
/// the synchronization above `ClientNetconf`. One session per call; nothing is kept between calls.
pub struct NetconfLowerClient {
    map: Arc<ReloadableLowerNodeMap>,
    targets: Arc<dyn LowerTargets>,
    connect_timeout: Duration,
    request_timeout: Duration,
}

impl NetconfLowerClient {
    /// Builds the client from the shared map, the inventory access and the two timeouts.
    pub fn new(
        map: Arc<ReloadableLowerNodeMap>,
        targets: Arc<dyn LowerTargets>,
        config: &LsaConfig,
    ) -> Self {
        Self {
            map,
            targets,
            connect_timeout: Duration::from_secs(config.connect_timeout_s),
            request_timeout: Duration::from_secs(config.request_timeout_s),
        }
    }

    /// Opens a session to the inventory device of `node`.
    async fn session(&self, node: &LowerNodeId) -> Result<ClientNetconf, CallFailure> {
        let device = self
            .map
            .current()
            .node(node)
            .map(|entry| entry.inventory_device.clone())
            .ok_or_else(|| CallFailure::Rejected("the lower node is not in the map".to_owned()))?;
        let (target, profile) = self
            .targets
            .connection(&device)
            .map_err(|reason| CallFailure::Rejected(sanitize(&reason)))?;
        let connector = NetconfConnector::per_profile(profile);
        match tokio::time::timeout(self.connect_timeout, connector.open(&target, None)).await {
            Ok(Ok(session)) => Ok(session),
            Ok(Err(error)) => Err(classify(&error)),
            Err(_) => Err(CallFailure::Unreachable(
                "timeout while opening the session".to_owned(),
            )),
        }
    }

    /// Runs one NETCONF operation under the request timeout.
    async fn timed<T>(
        &self,
        operation: impl Future<Output = Result<T, ConnectionError>>,
    ) -> Result<T, CallFailure> {
        match tokio::time::timeout(self.request_timeout, operation).await {
            Ok(Ok(value)) => Ok(value),
            Ok(Err(error)) => Err(classify(&error)),
            Err(_) => Err(CallFailure::Unreachable(
                "timeout waiting for the lower node".to_owned(),
            )),
        }
    }

    /// Sends one `nos-lsa` RPC and returns the text of the reply.
    async fn rpc(&self, session: &mut ClientNetconf, body: &str) -> Result<String, CallFailure> {
        let reply = self.timed(session.rpc_raw(body.as_bytes())).await?;
        String::from_utf8(reply)
            .map_err(|_| CallFailure::Rejected("reply that is not UTF-8".to_owned()))
    }

    /// Closes the session; a failure to close is not an error of the operation.
    async fn finish(session: ClientNetconf) {
        let _ = session.close_session().await;
    }

    async fn submit(
        &self,
        node: &LowerNodeId,
        request: &LowerCommitRequest,
    ) -> Result<LowerItemId, CallFailure> {
        let mut session = self.session(node).await?;
        if let Err(err) = self.timed(session.lock(IdDatastore::Candidate)).await {
            Self::finish(session).await;
            return Err(err);
        }
        let outcome = async {
            self.timed(session.edit_config(
                IdDatastore::Candidate,
                request.payload_xml.as_bytes(),
                &OptionsEdition::default(),
            ))
            .await?;
            let reply = self.rpc(&mut session, &commit_queued_rpc(request)).await?;
            parse_item_id(&reply)
        }
        .await;
        if session.is_usable() {
            if outcome.is_err() {
                // Leave no half-written candidate behind: the next submission starts clean.
                let _ = self.timed(session.discard_changes()).await;
            }
            let _ = self.timed(session.unlock(IdDatastore::Candidate)).await;
        }
        Self::finish(session).await;
        outcome
    }

    async fn status(
        &self,
        node: &LowerNodeId,
        item: LowerItemId,
    ) -> Result<LowerItemStatus, CallFailure> {
        let mut session = self.session(node).await?;
        let outcome = async {
            let reply = self
                .rpc(&mut session, &item_rpc("queue-item-status", item))
                .await?;
            parse_status(&reply, item)
        }
        .await;
        Self::finish(session).await;
        outcome
    }

    async fn rollback(
        &self,
        node: &LowerNodeId,
        item: LowerItemId,
    ) -> Result<LowerItemId, CallFailure> {
        let mut session = self.session(node).await?;
        let outcome = async {
            let reply = self
                .rpc(&mut session, &item_rpc("queue-item-rollback", item))
                .await?;
            parse_item_id(&reply)
        }
        .await;
        Self::finish(session).await;
        outcome
    }

    async fn read_service_config(
        &self,
        node: &LowerNodeId,
        filter_xml: &str,
    ) -> Result<Vec<u8>, CallFailure> {
        let mut session = self.session(node).await?;
        let filter = Filter::Subtree(filter_xml.as_bytes().to_vec());
        let outcome = self
            .timed(session.get_config(IdDatastore::Running, Some(&filter)))
            .await
            .map(|reply| drop_filter_echo(&reply));
        Self::finish(session).await;
        outcome
    }

    async fn devices_action(
        &self,
        node: &LowerNodeId,
        action: LowerDeviceActionKind,
        devices: &[String],
    ) -> Result<Vec<LowerDeviceActionResult>, CallFailure> {
        let mut session = self.session(node).await?;
        let outcome = async {
            let reply = self
                .rpc(&mut session, &devices_action_rpc(action, devices))
                .await?;
            Ok(parse_device_results(&reply))
        }
        .await;
        Self::finish(session).await;
        outcome
    }
}

impl LowerQueueClient for NetconfLowerClient {
    fn submit_commit_queued<'a>(
        &'a self,
        node: &'a LowerNodeId,
        request: &'a LowerCommitRequest,
    ) -> Pin<Box<dyn Future<Output = Result<LowerItemId, LowerClientError>> + Send + 'a>> {
        Box::pin(async move {
            self.submit(node, request)
                .await
                .map_err(|failure| failure.into_queue_error(None))
        })
    }

    fn queue_item_status<'a>(
        &'a self,
        node: &'a LowerNodeId,
        item_id: LowerItemId,
    ) -> Pin<Box<dyn Future<Output = Result<LowerItemStatus, LowerClientError>> + Send + 'a>> {
        Box::pin(async move {
            self.status(node, item_id)
                .await
                .map_err(|failure| failure.into_queue_error(Some(item_id)))
        })
    }

    fn queue_item_rollback<'a>(
        &'a self,
        node: &'a LowerNodeId,
        item_id: LowerItemId,
    ) -> Pin<Box<dyn Future<Output = Result<LowerItemId, LowerClientError>> + Send + 'a>> {
        Box::pin(async move {
            self.rollback(node, item_id)
                .await
                .map_err(|failure| failure.into_queue_error(Some(item_id)))
        })
    }
}

impl LowerSyncClient for NetconfLowerClient {
    fn read_lower_service_config<'a>(
        &'a self,
        node: &'a LowerNodeId,
        filter_xml: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, LsaSyncError>> + Send + 'a>> {
        Box::pin(async move {
            self.read_service_config(node, filter_xml)
                .await
                .map_err(|failure| failure.into_sync_error(node))
        })
    }

    fn devices_action<'a>(
        &'a self,
        node: &'a LowerNodeId,
        action: LowerDeviceActionKind,
        devices: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<Vec<LowerDeviceActionResult>, LsaSyncError>> + Send + 'a>>
    {
        Box::pin(async move {
            NetconfLowerClient::devices_action(self, node, action, devices)
                .await
                .map_err(|failure| failure.into_sync_error(node))
        })
    }
}

// ---------------------------------------------------------------------------------------------
// The wiring of a top node
// ---------------------------------------------------------------------------------------------

/// Cross-stage action requested on a lower node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LowerAction {
    /// `sync-from`.
    SyncFrom,
    /// `check-sync`.
    CheckSync,
    /// `compare-config`.
    CompareConfig,
}

/// Text of an action and whether it succeeded (exit code 0 of the CLI command).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionText {
    /// Text shown to the caller.
    pub text: String,
    /// `true` when every lower node answered `in-sync` (always `true` for `compare-config`).
    pub succeeded: bool,
}

/// Everything a server in the role `top` runs: the map, the client of the lower nodes, the
/// synchronization and the two-stage queue.
pub struct TopWiring {
    config: LsaConfig,
    map_path: PathBuf,
    map: Arc<ReloadableLowerNodeMap>,
    top_cluster: Option<String>,
    client: Arc<NetconfLowerClient>,
    /// What the queue talks to: the NETCONF client, unless an embedder or a test supplies another.
    queue_client: Arc<dyn LowerQueueClient>,
    queue: LsaQueue,
    sync: LsaSync,
    handle: tokio::sync::Mutex<Option<LsaQueueHandle>>,
}

impl std::fmt::Debug for TopWiring {
    /// Role and size of the map only: no path, no credential, no queue content.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TopWiring")
            .field("lower_nodes", &self.map.current().nodes().len())
            .finish()
    }
}

impl TopWiring {
    /// Builds the wiring of a top node: reads the map, runs the startup checks, opens the queue.
    /// Nothing is started: the scheduler of the queue starts on the Raft leader only
    /// ([`TopWiring::start_queue`]).
    ///
    /// # Errors
    ///
    /// The role is not `top`, the map is unreadable or invalid, the inventory holds a device that
    /// is not a lower node, the cluster names collide, or the queue cannot be opened.
    pub fn open(
        config: &LsaConfig,
        targets: Arc<dyn LowerTargets>,
        store: Arc<Store>,
        settings: LsaSettings,
        top_cluster: Option<&str>,
    ) -> Result<Arc<Self>> {
        Self::open_with_queue_client(config, targets, store, settings, top_cluster, None)
    }

    /// Like [`TopWiring::open`], with another client for the two-stage queue (submissions, status
    /// polls and rollbacks of the lower items). `None` uses the NETCONF client. The synchronization
    /// and the `device` actions keep using the NETCONF client.
    ///
    /// # Errors
    ///
    /// The errors of [`TopWiring::open`].
    pub fn open_with_queue_client(
        config: &LsaConfig,
        targets: Arc<dyn LowerTargets>,
        store: Arc<Store>,
        settings: LsaSettings,
        top_cluster: Option<&str>,
        queue_client: Option<Arc<dyn LowerQueueClient>>,
    ) -> Result<Arc<Self>> {
        if !config.role.has_top_wiring() {
            bail!("lsa: the lower role has no top wiring");
        }
        let map_path = config
            .map
            .clone()
            .context("lsa.map is required with the top or middle role")?;
        let map = LowerNodeMap::from_yaml(&read_map_text(&map_path)?)
            .with_context(|| format!("lsa.map: invalid map {}", map_path.display()))?;
        let inventory = targets
            .devices()
            .map_err(|reason| anyhow::anyhow!("lsa: unreadable inventory: {reason}"))?;
        check_startup(&map, &inventory, top_cluster)?;
        for entry in map.nodes() {
            if entry.inventory_device.as_str() != entry.id.as_str() {
                // Services are planned under the node name (`LOWER_NODE`), so a service can only
                // reach a node whose inventory device carries the same name.
                tracing::warn!(
                    node = %entry.id,
                    "inventory device differs from the node name: services cannot be placed on it"
                );
            }
            if !inventory
                .iter()
                .any(|device| device.id == entry.inventory_device)
            {
                tracing::warn!(
                    node = %entry.id,
                    "lower node of the map is not in the inventory yet"
                );
            }
        }
        let map = Arc::new(ReloadableLowerNodeMap::new(map));
        let client = Arc::new(NetconfLowerClient::new(Arc::clone(&map), targets, config));
        let queue = LsaQueue::open(Arc::clone(&store), settings, Arc::new(LogAlarms))
            .context("lsa: opening the two-stage queue")?;
        Ok(Arc::new(Self {
            config: config.clone(),
            map_path,
            map,
            top_cluster: top_cluster.map(str::to_owned),
            queue_client: queue_client.unwrap_or_else(|| Arc::clone(&client) as _),
            client,
            queue,
            sync: LsaSync::new(store),
            handle: tokio::sync::Mutex::new(None),
        }))
    }

    /// Configured LSA role of this wiring (`Top` or `Middle`).
    pub fn role(&self) -> LsaRole {
        self.config.role
    }

    /// Snapshot of the active map.
    pub fn map(&self) -> LowerNodeMap {
        self.map.current()
    }

    /// Placement dispatcher over the active map.
    pub fn dispatcher(&self) -> LsaDispatcher {
        LsaDispatcher::new(self.map.current())
    }

    /// Groups devices by lower node; the whole call fails if one device has no unique node.
    ///
    /// # Errors
    ///
    /// A device without lower node or with several.
    pub fn place(
        &self,
        devices: &[DeviceId],
    ) -> Result<Vec<Placement>, nos_devices::lsa::LsaError> {
        self.map.current().group_by_lower_node(devices)
    }

    /// The lower node of the active map that is mounted as inventory device `device`, if any.
    pub fn lower_node_of(&self, device: &DeviceId) -> Option<LowerNodeEntry> {
        self.map
            .current()
            .nodes()
            .iter()
            .find(|entry| &entry.inventory_device == device)
            .cloned()
    }

    /// The two-stage queue.
    pub fn queue(&self) -> &LsaQueue {
        &self.queue
    }

    /// The NETCONF client of the lower nodes.
    pub fn client(&self) -> &NetconfLowerClient {
        &self.client
    }

    /// Forwards an `lsa-devices-action` RPC recursively to child nodes in `lsa.map` (used by
    /// `middle` and `top` nodes in multi-layer LSA hierarchies).
    pub async fn forward_devices_action(
        &self,
        action: LowerDeviceActionKind,
        devices: &[String],
    ) -> Vec<LowerDeviceActionResult> {
        let map = self.map();
        let mut results = Vec::new();
        if devices.is_empty() {
            for entry in map.nodes() {
                match self.client.devices_action(&entry.id, action, &[]).await {
                    Ok(child_results) => results.extend(child_results),
                    Err(failure) => results.push(LowerDeviceActionResult {
                        device: entry.id.as_str().to_owned(),
                        status: LowerSyncStatus::Unknown,
                        diff_text: None,
                        reason: Some(failure.into_sync_error(&entry.id).to_string()),
                    }),
                }
            }
            return results;
        }
        let mut by_node: std::collections::BTreeMap<LowerNodeId, Vec<String>> =
            std::collections::BTreeMap::new();
        for name in devices {
            if let Some(entry) = map
                .nodes()
                .iter()
                .find(|e| e.id.as_str() == name || e.inventory_device.as_str() == name)
            {
                by_node.entry(entry.id.clone()).or_default();
                continue;
            }
            match DeviceId::new(name)
                .ok()
                .and_then(|dev| map.group_by_lower_node(&[dev]).ok())
                .and_then(|mut placements| placements.pop())
            {
                Some(placement) => {
                    by_node
                        .entry(placement.lower_node)
                        .or_default()
                        .push(name.clone());
                }
                None => results.push(LowerDeviceActionResult {
                    device: name.clone(),
                    status: LowerSyncStatus::Unknown,
                    diff_text: None,
                    reason: Some("device not placed in lsa.map".to_owned()),
                }),
            }
        }
        for (node_id, batch) in by_node {
            match self.client.devices_action(&node_id, action, &batch).await {
                Ok(child_results) => results.extend(child_results),
                Err(failure) => results.push(LowerDeviceActionResult {
                    device: node_id.as_str().to_owned(),
                    status: LowerSyncStatus::Unknown,
                    diff_text: None,
                    reason: Some(failure.into_sync_error(&node_id).to_string()),
                }),
            }
        }
        results
    }

    /// `true` when an element of the queue holds the lower node (operator lock or `stop`).
    pub fn is_locked(&self, node: &LowerNodeId) -> bool {
        self.queue
            .list(LsaFilter {
                lower_node: Some(node.clone()),
                limit: None,
            })
            .map(|summaries| {
                summaries
                    .iter()
                    .any(|summary| matches!(summary.state, LsaState::Locked { .. }))
            })
            .unwrap_or(false)
    }

    /// Reloads the map from its file (SIGHUP). The new map is read once, fully validated and
    /// checked against the cluster names before it replaces the old one; on any error the old map
    /// stays active. Returns the number of lower nodes of the new map.
    ///
    /// # Errors
    ///
    /// The file is unreadable, too large, invalid, holds a secret key, or names a cluster like the
    /// top node.
    pub fn reload(&self) -> Result<usize> {
        let text = read_map_text(&self.map_path)?;
        let candidate = LowerNodeMap::from_yaml(&text)
            .with_context(|| format!("lsa.map: invalid map {}", self.map_path.display()))?;
        if let Some(name) = &self.top_cluster {
            check_cluster_names(name, &candidate)?;
        }
        self.map.reload_from_yaml(&text)?;
        Ok(candidate.nodes().len())
    }

    /// Deposits a plan in the two-stage queue.
    ///
    /// # Errors
    ///
    /// The errors of [`LsaQueue::deposit`].
    pub async fn deposit(
        &self,
        plan: LowerNodePlan,
        options: LsaOptions,
    ) -> Result<LsaDepositResult, LsaError> {
        self.queue.deposit(&*self.queue_client, plan, options).await
    }

    /// Like [`TopWiring::deposit`], with annexes of the top store that are written when the element
    /// ends well (the memory and the data of the service instances of a service commit).
    ///
    /// # Errors
    ///
    /// The errors of [`LsaQueue::deposit_with_annexes`].
    pub async fn deposit_with_annexes(
        &self,
        plan: LowerNodePlan,
        options: LsaOptions,
        annexes: Vec<nos_txn::lsa_queue::TopAnnex>,
    ) -> Result<LsaDepositResult, LsaError> {
        self.queue
            .deposit_with_annexes(&*self.queue_client, plan, options, annexes)
            .await
    }

    /// Rolls back a completed element: each lower node that finished it is asked, through the
    /// `queue-item-rollback` of the `nos-lsa` module, to undo its own item. Returns the number of the
    /// new element that records the rollback.
    ///
    /// # Errors
    ///
    /// The errors of [`LsaQueue::rollback_completed`]: unknown element, element still active, or
    /// rollback refused by some lower nodes (all of them are named).
    pub async fn rollback(&self, id: IdElement) -> Result<IdElement, LsaError> {
        self.queue.rollback_completed(&*self.queue_client, id).await
    }

    /// Starts the scheduler of the queue and reconciles the elements left by a previous run. Safe
    /// to call twice. Call it on the Raft leader only (or at startup without a cluster).
    ///
    /// # Errors
    ///
    /// The scheduler cannot start (no runtime).
    pub async fn start_queue(&self) -> Result<()> {
        let mut slot = self.handle.lock().await;
        if slot.is_some() {
            return Ok(());
        }
        let client = Arc::clone(&self.queue_client);
        *slot = Some(
            self.queue
                .start(client)
                .context("lsa: starting the two-stage queue")?,
        );
        drop(slot);
        match self.queue.recover(&*self.queue_client).await {
            Ok(report) => tracing::info!(?report, "LSA queue reconciled after startup"),
            Err(error) => tracing::warn!(%error, "LSA queue reconciliation failed"),
        }
        Ok(())
    }

    /// Stops the scheduler after its in-flight calls; a no-op when it is not running.
    pub async fn stop_queue(&self) {
        let handle = self.handle.lock().await.take();
        if let Some(handle) = handle {
            handle.stop().await;
        }
    }

    /// `true` while the scheduler of the queue runs.
    pub async fn queue_running(&self) -> bool {
        self.handle.lock().await.is_some()
    }

    /// Runs `action` on one lower node and renders the report as text. `deep` of `None` takes
    /// `deep_by_default` of the configuration. The author of the top commit is `author`.
    ///
    /// # Errors
    ///
    /// The errors of [`LsaSync`] (store failure, invalid data of the lower node, locked node).
    pub async fn run_action(
        &self,
        action: LowerAction,
        target: LowerSyncTarget,
        author: &str,
        deep: Option<bool>,
    ) -> Result<ActionText, LsaSyncError> {
        let options = SyncOptions {
            deep: deep.unwrap_or(self.config.deep_by_default),
            dry_run: false,
            author: author.to_owned(),
            timestamp: crate::assembly::now(),
            ..SyncOptions::default()
        };
        let targets = [target];
        let client: &dyn LowerSyncClient = &*self.client;
        match action {
            LowerAction::SyncFrom => {
                let report = self.sync.sync_from(client, &targets, &options).await?;
                Ok(render_sync(&report))
            }
            LowerAction::CheckSync => {
                let report = self.sync.check_sync(client, &targets, &options).await?;
                Ok(render_check(&report))
            }
            LowerAction::CompareConfig => {
                let report = self.sync.compare_config(client, &targets, &options).await?;
                Ok(render_compare(&report))
            }
        }
    }
}

fn status_line(out: &mut String, name: &str, status: LowerSyncStatus, reason: Option<&str>) {
    let _ = write!(out, "{name}: {}", status.as_str());
    if let Some(reason) = reason {
        let _ = write!(out, " ({reason})");
    }
    out.push('\n');
}

fn render_sync(report: &DeepSyncReport) -> ActionText {
    let mut text = String::new();
    for node in &report.nodes {
        let name = node.lower_node.as_str();
        match (&node.reason, node.unchanged, &node.commit) {
            (Some(reason), _, _) => status_line(&mut text, name, node.status, Some(reason)),
            (None, true, _) => status_line(&mut text, name, node.status, Some("unchanged")),
            (None, false, Some(commit)) => status_line(
                &mut text,
                name,
                node.status,
                Some(&format!("commit {}", commit.0)),
            ),
            (None, false, None) => status_line(&mut text, name, node.status, None),
        }
    }
    for device in &report.devices {
        status_line(
            &mut text,
            &device.qualified_name,
            device.status,
            device.reason.as_deref(),
        );
    }
    let succeeded = report
        .nodes
        .iter()
        .all(|node| node.status == LowerSyncStatus::InSync);
    ActionText { text, succeeded }
}

fn render_check(report: &DeepCheckReport) -> ActionText {
    let succeeded = report
        .nodes
        .iter()
        .all(|node| node.status == LowerSyncStatus::InSync)
        && report
            .devices
            .iter()
            .all(|device| device.status == LowerSyncStatus::InSync);
    ActionText {
        text: report.format_lines(),
        succeeded,
    }
}

fn render_compare(report: &DeepCompareReport) -> ActionText {
    ActionText {
        text: report.format_text(),
        succeeded: true,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn lsa_wiring_unwrapped_filter_echo_is_dropped() {
        let echo = b"<vlan-rfs xmlns=\"urn:example:rfs-vlan\"/>";
        assert!(super::drop_filter_echo(echo).is_empty());
        let real = b"<vlan-rfs xmlns=\"urn:example:rfs-vlan\"><name>v1</name></vlan-rfs>";
        assert_eq!(super::drop_filter_echo(real), real);
    }

    #[test]
    fn lsa_wiring_filter_echo_is_dropped_only_when_nothing_else_is_there() {
        let echo = b"<data xmlns=\"urn:x\"><vlan-rfs xmlns=\"urn:example:rfs-vlan\"/></data>";
        assert_eq!(
            super::drop_filter_echo(echo),
            b"<data xmlns=\"urn:x\"></data>"
        );
        let real = b"<data xmlns=\"urn:x\"><vlan-rfs xmlns=\"u\"><name>a</name></vlan-rfs></data>";
        assert_eq!(super::drop_filter_echo(real), real);
        let mixed = b"<data><a/><b><c>1</c></b></data>";
        assert_eq!(super::drop_filter_echo(mixed), mixed);
        let empty = b"<data/>";
        assert_eq!(super::drop_filter_echo(empty), empty);
    }

    use super::*;
    use nos_devices::inventory::CredentialsSource;
    use std::sync::atomic::{AtomicU32, Ordering};

    static COUNTER: AtomicU32 = AtomicU32::new(0);

    const MAP: &str = "lower_nodes:\n  - name: lower-1\n    cluster: lower-cluster-1\n    devices:\n      - exact: pe1\n  - name: lower-2\n    cluster: lower-cluster-2\n    devices:\n      - prefix: \"edge-\"\n";

    struct FakeTargets {
        devices: Vec<Device>,
    }

    impl LowerTargets for FakeTargets {
        fn connection(&self, _device: &DeviceId) -> Result<(SshTarget, DeviceProfile), String> {
            Err("credentials are not available in this test".to_owned())
        }

        fn devices(&self) -> Result<Vec<Device>, String> {
            Ok(self.devices.clone())
        }
    }

    fn device(name: &str, profile: &str) -> Device {
        Device::new(
            name,
            "192.0.2.10",
            profile,
            CredentialsSource::Environment {
                user: "NOS_TEST_USER".to_owned(),
                password: "NOS_TEST_PASSWORD".to_owned(),
            },
            "SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ",
        )
        .expect("test device")
    }

    fn lower_inventory() -> Vec<Device> {
        vec![
            device("lower-1", "nos-lower"),
            device("lower-2", "nos-lower"),
        ]
    }

    fn map_file(text: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "lsa_wiring_{}_{}.yaml",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::write(&path, text).expect("write the test map");
        path
    }

    fn top_config(map: &Path) -> LsaConfig {
        LsaConfig {
            role: LsaRole::Top,
            map: Some(map.to_path_buf()),
            connect_timeout_s: 1,
            request_timeout_s: 1,
            poll_interval_ms: 50,
            deep_by_default: false,
        }
    }

    fn open_top(
        map: &Path,
        inventory: Vec<Device>,
        cluster: Option<&str>,
    ) -> Result<Arc<TopWiring>> {
        TopWiring::open(
            &top_config(map),
            Arc::new(FakeTargets { devices: inventory }),
            Arc::new(Store::in_memory().expect("store")),
            LsaSettings::default(),
            cluster,
        )
    }

    // exigence: NSO-HA-LSA-01
    #[test]
    fn lsa_wiring_scanner_reads_flat_replies() {
        let reply = "<state xmlns=\"urn:x\">failed</state><waiting-for>3</waiting-for><waiting-for>4</waiting-for>\
            <failed-device><name>pe1</name><reason>a &lt;b&gt; &amp; c</reason></failed-device><x:item-id xmlns:x=\"urn:x\">9</x:item-id><empty/>";
        assert_eq!(first_text(reply, "state").as_deref(), Some("failed"));
        assert_eq!(elements(reply, "waiting-for"), vec!["3", "4"]);
        assert_eq!(first_text(reply, "item-id").as_deref(), Some("9"));
        assert_eq!(elements(reply, "empty"), vec![""]);
        let status = parse_status(reply, LowerItemId(7)).expect("status");
        assert_eq!(status.state, LowerItemState::Failed);
        assert_eq!(status.waiting_for, vec![LowerItemId(3), LowerItemId(4)]);
        assert_eq!(status.failed_devices.len(), 1);
        assert_eq!(status.failed_devices[0].name, "pe1");
        assert_eq!(status.failed_devices[0].reason, "a <b> & c");
        assert!(parse_status("<state>weird</state>", LowerItemId(1)).is_err());
        assert!(parse_item_id("<item-id>abc</item-id>").is_err());
        assert_eq!(parse_item_id(reply), Ok(LowerItemId(9)));
    }

    // exigence: NSO-HA-LSA-03
    #[test]
    fn lsa_wiring_commit_queued_rpc_escapes_and_carries_the_author() {
        let request = LowerCommitRequest {
            payload_xml: "<x/>".to_owned(),
            error_option: ErrorOption::Rollback,
            atomic: false,
            label: "top-12/lower-1".to_owned(),
            comment: "a < b".to_owned(),
            author: "alice".to_owned(),
        };
        let rpc = commit_queued_rpc(&request);
        assert!(rpc.contains(NOS_LSA_NAMESPACE));
        assert!(rpc.contains("<error-option>rollback</error-option>"));
        assert!(rpc.contains("<atomic>false</atomic>"));
        assert!(rpc.contains("<label>top-12/lower-1</label>"));
        assert!(rpc.contains("<comment>by alice: a &lt; b</comment>"));
        let silent = LowerCommitRequest {
            comment: String::new(),
            label: String::new(),
            ..request
        };
        let rpc = commit_queued_rpc(&silent);
        assert!(!rpc.contains("<label>"));
        assert!(rpc.contains("<comment>by alice</comment>"));
    }

    // exigence: NSO-DEVICE-CHECKSYNC-03
    #[test]
    fn lsa_wiring_devices_action_rpc_and_reply() {
        let rpc = devices_action_rpc(
            LowerDeviceActionKind::CompareConfig,
            &["pe1".to_owned(), "pe&2".to_owned()],
        );
        assert!(rpc.contains("<action>compare-config</action>"));
        assert!(rpc.contains("<device>pe1</device><device>pe&amp;2</device>"));
        let reply = "<result><device>pe1</device><status>out-of-sync</status><diff>-a\n+b</diff></result>\
            <result><device>pe2</device><status>ok</status></result>\
            <result><device>pe3</device><status>error</status><reason>refused</reason></result>\
            <result><device>pe4</device><status>locked</status></result>";
        let results = parse_device_results(reply);
        assert_eq!(results.len(), 4);
        assert_eq!(results[0].status, LowerSyncStatus::OutOfSync);
        assert_eq!(results[0].diff_text.as_deref(), Some("-a\n+b"));
        assert_eq!(results[1].status, LowerSyncStatus::InSync);
        assert_eq!(results[2].status, LowerSyncStatus::Unknown);
        assert_eq!(results[2].reason.as_deref(), Some("refused"));
        assert_eq!(results[3].status, LowerSyncStatus::Locked);
    }

    // exigence: NSO-HA-LSA-05
    #[test]
    fn lsa_wiring_transport_errors_are_classified() {
        let network = ConnectionError::Network {
            host: "h:830".to_owned(),
            message: "refused".to_owned(),
        };
        assert!(matches!(classify(&network), CallFailure::Unreachable(_)));
        let denied = ConnectionError::AuthenticationDenied {
            host: "h:830".to_owned(),
            user: "svc".to_owned(),
        };
        let failure = classify(&denied);
        assert!(matches!(failure, CallFailure::Rejected(_)));
        assert!(!failure.text().contains("password"));
        assert!(matches!(
            classify(&ConnectionError::ClosedSession),
            CallFailure::Unreachable(_)
        ));
        assert!(matches!(
            classify(&ConnectionError::SecretAbsent {
                variable: "NOS_X".to_owned()
            }),
            CallFailure::Rejected(_)
        ));
    }

    // exigence: NSO-HA-LSA-05
    #[test]
    fn lsa_wiring_failures_map_to_the_queue_errors() {
        assert!(matches!(
            CallFailure::UnknownItem.into_queue_error(Some(LowerItemId(4))),
            LowerClientError::UnknownItem {
                item_id: LowerItemId(4)
            }
        ));
        assert!(matches!(
            CallFailure::NotLeader(Some("10.0.0.2:830".to_owned())).into_queue_error(None),
            LowerClientError::NotLeader { leader: Some(_) }
        ));
        assert!(matches!(
            CallFailure::Unreachable("down".to_owned()).into_queue_error(None),
            LowerClientError::Unreachable { .. }
        ));
        let node = LowerNodeId::new("lower-1").expect("node id");
        let error = CallFailure::Rejected("no".to_owned()).into_sync_error(&node);
        assert!(matches!(error, LsaSyncError::Unreachable { .. }));
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn lsa_wiring_reason_is_bounded_single_line_and_never_empty() {
        let long = "e\n".repeat(MAX_REASON_BYTES);
        let text = sanitize(&long);
        assert!(text.len() <= MAX_REASON_BYTES);
        assert!(!text.contains('\n'));
        assert!(!sanitize("   ").is_empty());
    }

    // exigence: NSO-HA-LSA-01
    #[test]
    fn lsa_wiring_open_loads_the_map_and_lists_lower_nodes() {
        let path = map_file(MAP);
        let top = open_top(&path, lower_inventory(), Some("top-cluster")).expect("wiring");
        assert_eq!(top.map().nodes().len(), 2);
        let found = top
            .lower_node_of(&DeviceId::new("lower-2").expect("id"))
            .expect("lower-2 is a lower node");
        assert_eq!(found.id.as_str(), "lower-2");
        assert!(
            top.lower_node_of(&DeviceId::new("pe1").expect("id"))
                .is_none()
        );
        let placements = top
            .place(&[
                DeviceId::new("pe1").expect("id"),
                DeviceId::new("edge-9").expect("id"),
            ])
            .expect("placement");
        assert_eq!(placements.len(), 2);
        assert!(top.place(&[DeviceId::new("unknown").expect("id")]).is_err());
        let _ = std::fs::remove_file(path);
    }

    // exigence: NSO-HA-LSA-02
    #[test]
    fn lsa_wiring_startup_refuses_a_direct_device_in_the_top_inventory() {
        let path = map_file(MAP);
        let mut inventory = lower_inventory();
        inventory.push(device("pe1", "nokia-sros"));
        let error = open_top(&path, inventory, None).expect_err("refused");
        assert!(format!("{error:#}").contains("pe1"));
        let _ = std::fs::remove_file(path);
    }

    // exigence: NSO-HA-LSA-06
    #[test]
    fn lsa_wiring_startup_refuses_a_cluster_name_shared_with_a_lower_node() {
        let path = map_file(MAP);
        let error =
            open_top(&path, lower_inventory(), Some("lower-cluster-2")).expect_err("refused");
        assert!(format!("{error:#}").contains("lower-cluster-2"));
        // A top node without a Raft cluster has no name to compare.
        assert!(open_top(&path, lower_inventory(), None).is_ok());
        let _ = std::fs::remove_file(path);
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn lsa_wiring_map_with_a_secret_is_refused_without_echoing_it() {
        let key = ["pass", "word"].concat();
        let path = map_file(&format!("{MAP}    {key}: hunter2-value\n"));
        let error = open_top(&path, lower_inventory(), None).expect_err("refused");
        let text = format!("{error:#}");
        assert!(!text.contains("hunter2"));
        let _ = std::fs::remove_file(path);
    }

    // exigence: NSO-HA-LSA-01
    #[test]
    fn lsa_wiring_invalid_reload_keeps_the_old_map() {
        let path = map_file(MAP);
        let top = open_top(&path, lower_inventory(), Some("top-cluster")).expect("wiring");
        std::fs::write(&path, "lower_nodes: [unclosed").expect("write");
        assert!(top.reload().is_err());
        assert_eq!(top.map().nodes().len(), 2);
        // A valid map that names the cluster of the top node is refused too.
        std::fs::write(
            &path,
            "lower_nodes:\n  - name: lower-9\n    cluster: top-cluster\n    devices: []\n",
        )
        .expect("write");
        assert!(top.reload().is_err());
        assert_eq!(top.map().nodes().len(), 2);
        // A valid map replaces the old one.
        std::fs::write(
            &path,
            "lower_nodes:\n  - name: lower-3\n    cluster: lower-cluster-3\n    devices:\n      - exact: pe9\n",
        )
        .expect("write");
        assert_eq!(top.reload().expect("valid reload"), 1);
        assert_eq!(top.map().nodes()[0].id.as_str(), "lower-3");
        let _ = std::fs::remove_file(path);
    }

    // exigence: NSO-HA-LSA-04
    #[test]
    fn lsa_wiring_the_lower_role_has_no_top_wiring() {
        let path = map_file(MAP);
        let config = LsaConfig {
            role: LsaRole::Lower,
            map: None,
            ..top_config(&path)
        };
        let outcome = TopWiring::open(
            &config,
            Arc::new(FakeTargets {
                devices: Vec::new(),
            }),
            Arc::new(Store::in_memory().expect("store")),
            LsaSettings::default(),
            None,
        );
        assert!(outcome.is_err());
        let _ = std::fs::remove_file(path);
    }

    // exigence: NSO-TXN-COMMITQUEUE-06
    #[test]
    fn lsa_wiring_queue_settings_follow_the_commit_queue_section() {
        let path = map_file(MAP);
        let queue = CommitQueueJ8 {
            default_mode: "non-atomic".to_owned(),
            default_error_option: "stop".to_owned(),
            retry_delay_s: 7,
            parallelism: 3,
            ..CommitQueueJ8::default()
        };
        let settings = lsa_settings(&top_config(&path), &queue).expect("settings");
        assert_eq!(settings.default_mode, Mode::NotAtomic);
        assert_eq!(settings.default_error_option, ErrorOption::Stop);
        assert_eq!(settings.retry_delay, Duration::from_secs(7));
        assert_eq!(settings.poll_interval, Duration::from_millis(50));
        assert_eq!(settings.parallelism, 3);
        let bad = CommitQueueJ8 {
            default_mode: "other".to_owned(),
            ..CommitQueueJ8::default()
        };
        assert!(lsa_settings(&top_config(&path), &bad).is_err());
        let _ = std::fs::remove_file(path);
    }

    // exigence: NSO-HA-LSA-06
    #[tokio::test]
    async fn lsa_wiring_queue_starts_once_and_stops_cleanly() {
        let path = map_file(MAP);
        let top = open_top(&path, lower_inventory(), None).expect("wiring");
        assert!(!top.queue_running().await);
        top.start_queue().await.expect("start");
        assert!(top.queue_running().await);
        top.start_queue().await.expect("second start is a no-op");
        top.stop_queue().await;
        assert!(!top.queue_running().await);
        top.stop_queue().await;
        // The scheduler can start again after a stop (leader change).
        top.start_queue().await.expect("restart");
        top.stop_queue().await;
        let _ = std::fs::remove_file(path);
    }

    // exigence: NSO-HA-LSA-05
    #[tokio::test]
    async fn lsa_wiring_client_without_credentials_fails_without_a_secret() {
        let path = map_file(MAP);
        let top = open_top(&path, lower_inventory(), None).expect("wiring");
        let node = LowerNodeId::new("lower-1").expect("node");
        let request = LowerCommitRequest {
            payload_xml: "<x/>".to_owned(),
            error_option: ErrorOption::Continue,
            atomic: true,
            label: "l".to_owned(),
            comment: String::new(),
            author: "alice".to_owned(),
        };
        let error = top
            .client()
            .submit_commit_queued(&node, &request)
            .await
            .expect_err("no credentials");
        assert!(matches!(error, LowerClientError::Rejected { .. }));
        let unknown = LowerNodeId::new("lower-9").expect("node");
        let error = top
            .client()
            .read_lower_service_config(&unknown, "<f/>")
            .await
            .expect_err("not in the map");
        assert!(matches!(error, LsaSyncError::Unreachable { .. }));
        let _ = std::fs::remove_file(path);
    }
}
