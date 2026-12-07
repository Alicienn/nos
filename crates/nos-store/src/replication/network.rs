//! Encrypted gRPC transport between Raft nodes.

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use tokio::{sync::oneshot, task::JoinHandle};
use tonic::{
    Request, Response, Status,
    transport::{
        Certificate, Channel, ClientTlsConfig, Endpoint, Identity, Server, ServerTlsConfig,
        server::TcpIncoming,
    },
};

use crate::{
    errors::StorageError,
    replication::{
        Cluster, RaftTimeouts,
        log::{
            TypeConfigNos, decode_log_id_v2, decode_openraft_entry, decode_vote_v2,
            encode_log_id_v2, encode_openraft_entry, encode_vote_v2,
        },
    },
};

/// First supported protocol version.
pub const PROTOCOL_MIN: u16 = 1;
/// Last protocol version of this server version.
pub const PROTOCOL_MAX: u16 = 1;
/// Maximum size of a Raft message, checked on the received bytes before deserialization.
pub const NETWORK_MESSAGE_SIZE_MAX: usize = 16 * 1024 * 1024;
/// Maximum number of entries in an append message, checked before creating the entry objects.
pub const APPEND_ENTRIES_MAX: usize = 10_000;
/// Maximum size of a single snapshot chunk sent over gRPC.
pub const SNAPSHOT_CHUNK_SIZE_MAX: usize = 8 * 1024 * 1024;

/// gRPC types generated from `proto/raft.proto`.
/// Generated module of tonic-build: its RPCs impose `tonic::Status` as the error.
#[allow(clippy::result_large_err)]
#[allow(missing_docs)]
pub mod raft_v1 {
    tonic::include_proto!("nos.store.raft.v1");
}
use raft_v1 as proto;

/// Authority certificate, server certificate and local private key.
#[derive(Clone)]
pub struct NodeCertificates {
    authority: Vec<u8>,
    certificate: Vec<u8>,
    key: Vec<u8>,
}

impl std::fmt::Debug for NodeCertificates {
    /// Displays the public certificates without revealing the private key.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertificatsNoeud")
            .field("autorite_octets", &self.authority.len())
            .field("certificat_octets", &self.certificate.len())
            .field("cle_octets", &self.key.len())
            .field("cle", &"[masked]")
            .finish()
    }
}

impl NodeCertificates {
    /// Parses PEM contents and refuses an empty or malformed authority, certificate or key.
    pub fn from_pem(
        authority: &[u8],
        certificate: &[u8],
        key: &[u8],
    ) -> Result<Self, StorageError> {
        let authority = verify_pem(authority, "CERTIFICATE", "authority")?;
        let certificate = verify_pem(certificate, "CERTIFICATE", "node certificate")?;
        let key_is_valid = contains_marker(key, concat!("-----BEGIN ", "PRIVATE KEY-----"))
            || contains_marker(key, concat!("-----BEGIN ", "RSA PRIVATE KEY-----"))
            || contains_marker(key, concat!("-----BEGIN ", "EC PRIVATE KEY-----"));
        if !key_is_valid || !contains_marker(key, "-----END ") {
            return Err(pem_error("private key", "PEM block missing or incomplete"));
        }
        Ok(Self {
            authority,
            certificate,
            key: key.to_vec(),
        })
    }

    fn identity_tls(&self) -> Identity {
        Identity::from_pem(self.certificate.clone(), self.key.clone())
    }

    fn tls_authority(&self) -> Certificate {
        Certificate::from_pem(self.authority.clone())
    }
}

fn contains_marker(data: &[u8], marker: &str) -> bool {
    if marker.is_empty() {
        return false;
    }
    data.windows(marker.len())
        .any(|window| window == marker.as_bytes())
}

fn verify_pem(data: &[u8], type_pem: &str, field: &str) -> Result<Vec<u8>, StorageError> {
    let start = format!("-----BEGIN {type_pem}-----");
    let end = format!("-----END {type_pem}-----");
    if data.is_empty() || !contains_marker(data, &start) || !contains_marker(data, &end) {
        return Err(pem_error(field, "PEM block missing or incomplete"));
    }
    Ok(data.to_vec())
}

fn pem_error(field: &str, reason: &str) -> StorageError {
    StorageError::Engine {
        message: format!("{field} invalid PEM: {reason}"),
    }
}

/// Extracts and validates the TLS server name (DNS hostname or IP literal) from `host:port` or `[ipv6]:port`.
pub fn extract_tls_domain(address: &str) -> Result<String, StorageError> {
    let trimmed = address.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(StorageError::Engine {
            message: "empty or invalid Raft peer address".to_owned(),
        });
    }
    let (host, port_str) = if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((ipv6, after)) = rest.split_once(']') else {
            return Err(StorageError::Engine {
                message: "unclosed IPv6 bracket in Raft peer address".to_owned(),
            });
        };
        let Some(port) = after.strip_prefix(':') else {
            return Err(StorageError::Engine {
                message: "missing port after IPv6 address".to_owned(),
            });
        };
        (ipv6, port)
    } else {
        let Some((h, p)) = trimmed.rsplit_once(':') else {
            return Err(StorageError::Engine {
                message: "missing port in Raft peer address".to_owned(),
            });
        };
        if h.contains(':') {
            return Err(StorageError::Engine {
                message: "unbracketed IPv6 address in Raft peer address".to_owned(),
            });
        }
        (h, p)
    };
    let port = port_str.parse::<u16>().map_err(|_| StorageError::Engine {
        message: "invalid port in Raft peer address".to_owned(),
    })?;
    if host.is_empty() || port == 0 {
        return Err(StorageError::Engine {
            message: "empty host or zero port in Raft peer address".to_owned(),
        });
    }
    Ok(host.to_owned())
}

/// Validates an incoming or peer `Hello` handshake and returns the negotiated protocol version.
#[allow(clippy::result_large_err)]
pub fn validate_hello_handshake(
    local_cluster: &str,
    local_node_id: u64,
    remote_cluster: &str,
    remote_node_id: u64,
    remote_min: u32,
    remote_max: u32,
) -> Result<u16, Status> {
    if remote_cluster != local_cluster || remote_node_id == local_node_id || remote_node_id == 0 {
        return Err(Status::permission_denied(
            "cluster or peer identity refused",
        ));
    }
    let min_u16 = u16::try_from(remote_min).unwrap_or(u16::MAX);
    let max_u16 = u16::try_from(remote_max).unwrap_or(u16::MAX);
    if min_u16 > max_u16 {
        return Err(Status::failed_precondition("no common protocol version"));
    }
    let version = negotiate_protocol(PROTOCOL_MAX, max_u16)
        .map_err(|_| Status::failed_precondition("no common protocol version"))?;
    if version < min_u16 {
        return Err(Status::failed_precondition("no common protocol version"));
    }
    Ok(version)
}

/// Encodes a serializable Raft RPC payload with version, byte length and CRC-32 checksum.
pub fn encode_rpc_frame<T: serde::Serialize>(payload: &T) -> Result<Vec<u8>, StorageError> {
    let body = serde_json::to_vec(payload).map_err(|e| StorageError::Engine {
        message: format!("RPC serialization failed: {e}"),
    })?;
    wrap_binary_frame(&body)
}

/// Decodes a CRC-32 framed Raft RPC payload after enforcing [`NETWORK_MESSAGE_SIZE_MAX`].
pub fn decode_rpc_frame<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, StorageError> {
    let body = unwrap_binary_frame(bytes)?;
    serde_json::from_slice(body).map_err(|e| StorageError::Corrupted {
        table: "raft_rpc".to_owned(),
        key: "payload".to_owned(),
        reason: format!("invalid RPC payload JSON: {e}"),
    })
}

fn wrap_binary_frame(body: &[u8]) -> Result<Vec<u8>, StorageError> {
    if body.len().saturating_add(10) > NETWORK_MESSAGE_SIZE_MAX {
        return Err(StorageError::InsufficientSpace {
            message: "Raft network message exceeds 16 MiB".to_owned(),
        });
    }
    let size = u32::try_from(body.len()).map_err(|_| StorageError::InsufficientSpace {
        message: "Raft network message too large".to_owned(),
    })?;
    let mut out = Vec::with_capacity(body.len().saturating_add(10));
    out.extend_from_slice(&crate::format::VERSION_FORMAT.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(body);
    let crc = crate::format::checksum_control(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    Ok(out)
}

fn unwrap_binary_frame(bytes: &[u8]) -> Result<&[u8], StorageError> {
    if bytes.len() > NETWORK_MESSAGE_SIZE_MAX {
        return Err(StorageError::InsufficientSpace {
            message: "Raft network message exceeds 16 MiB".to_owned(),
        });
    }
    if bytes.len() < 10 {
        return Err(StorageError::Corrupted {
            table: "raft_rpc".to_owned(),
            key: "frame".to_owned(),
            reason: "RPC frame too short".to_owned(),
        });
    }
    let version = u16::from_le_bytes([bytes[0], bytes[1]]);
    if version != crate::format::VERSION_FORMAT {
        return Err(StorageError::UnknownFormat {
            found_entry: version,
            expected_value: crate::format::VERSION_FORMAT,
        });
    }
    let len = u32::from_le_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]) as usize;
    if len != bytes.len().saturating_sub(10) {
        return Err(StorageError::Corrupted {
            table: "raft_rpc".to_owned(),
            key: "frame".to_owned(),
            reason: "RPC frame length mismatch".to_owned(),
        });
    }
    let crc_pos = bytes.len() - 4;
    let crc = u32::from_le_bytes([
        bytes[crc_pos],
        bytes[crc_pos + 1],
        bytes[crc_pos + 2],
        bytes[crc_pos + 3],
    ]);
    if crc != crate::format::checksum_control(&bytes[..crc_pos]) {
        return Err(StorageError::Corrupted {
            table: "raft_rpc".to_owned(),
            key: "frame".to_owned(),
            reason: "RPC frame checksum mismatch".to_owned(),
        });
    }
    Ok(&bytes[6..crc_pos])
}

/// Encodes an `AppendEntriesRequest<TypeConfigNos>` in binary form with pre-checked entry count.
pub fn encode_append_entries_rpc(
    request: &openraft::raft::AppendEntriesRequest<TypeConfigNos>,
) -> Result<Vec<u8>, StorageError> {
    if request.entries.len() > APPEND_ENTRIES_MAX {
        return Err(StorageError::InsufficientSpace {
            message: "AppendEntries exceeds 10,000 entries".to_owned(),
        });
    }
    let mut body = Vec::new();
    body.extend_from_slice(&encode_vote_v2(&request.vote));
    match request.prev_log_id {
        Some(id) => {
            body.push(1);
            body.extend_from_slice(&encode_log_id_v2(&id));
        }
        None => body.push(0),
    }
    match request.leader_commit {
        Some(id) => {
            body.push(1);
            body.extend_from_slice(&encode_log_id_v2(&id));
        }
        None => body.push(0),
    }
    let count =
        u32::try_from(request.entries.len()).map_err(|_| StorageError::InsufficientSpace {
            message: "too many entries in AppendEntries".to_owned(),
        })?;
    body.extend_from_slice(&count.to_le_bytes());
    for entry in &request.entries {
        let encoded = encode_openraft_entry(entry)?;
        let len = u32::try_from(encoded.len()).map_err(|_| StorageError::InsufficientSpace {
            message: "entry too large in AppendEntries".to_owned(),
        })?;
        body.extend_from_slice(&len.to_le_bytes());
        body.extend_from_slice(&encoded);
    }
    wrap_binary_frame(&body)
}

/// Decodes an `AppendEntriesRequest<TypeConfigNos>`, checking [`APPEND_ENTRIES_MAX`] before allocating entries.
pub fn decode_append_entries_rpc(
    bytes: &[u8],
) -> Result<openraft::raft::AppendEntriesRequest<TypeConfigNos>, StorageError> {
    let body = unwrap_binary_frame(bytes)?;
    let bad = |reason: &str| StorageError::Corrupted {
        table: "raft_rpc".to_owned(),
        key: "append_entries".to_owned(),
        reason: reason.to_owned(),
    };
    if body.len() < 29 {
        return Err(bad("AppendEntries body too short"));
    }
    let vote = decode_vote_v2(&body[..23])?;
    let mut cursor = &body[23..];
    let (&prev_flag, rest) = cursor
        .split_first()
        .ok_or_else(|| bad("missing prev flag"))?;
    cursor = rest;
    let prev_log_id = match prev_flag {
        0 => None,
        1 => {
            if cursor.len() < 30 {
                return Err(bad("truncated prev_log_id"));
            }
            let id = decode_log_id_v2("prev_log_id", &cursor[..30])?;
            cursor = &cursor[30..];
            Some(id)
        }
        _ => return Err(bad("invalid prev_log_id flag")),
    };
    let (&commit_flag, rest) = cursor
        .split_first()
        .ok_or_else(|| bad("missing commit flag"))?;
    cursor = rest;
    let leader_commit = match commit_flag {
        0 => None,
        1 => {
            if cursor.len() < 30 {
                return Err(bad("truncated leader_commit"));
            }
            let id = decode_log_id_v2("leader_commit", &cursor[..30])?;
            cursor = &cursor[30..];
            Some(id)
        }
        _ => return Err(bad("invalid leader_commit flag")),
    };
    if cursor.len() < 4 {
        return Err(bad("truncated entry count"));
    }
    let count = u32::from_le_bytes([cursor[0], cursor[1], cursor[2], cursor[3]]) as usize;
    cursor = &cursor[4..];
    if count > APPEND_ENTRIES_MAX || count > cursor.len() / 4 {
        return Err(bad("AppendEntries count exceeds bound or remaining bytes"));
    }
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        if cursor.len() < 4 {
            return Err(bad("truncated entry length"));
        }
        let len = u32::from_le_bytes([cursor[0], cursor[1], cursor[2], cursor[3]]) as usize;
        cursor = &cursor[4..];
        if len > cursor.len() {
            return Err(bad("truncated entry bytes"));
        }
        let entry = decode_openraft_entry(&cursor[..len])?;
        cursor = &cursor[len..];
        entries.push(entry);
    }
    if !cursor.is_empty() {
        return Err(bad("trailing bytes in AppendEntries"));
    }
    Ok(openraft::raft::AppendEntriesRequest {
        vote,
        prev_log_id,
        entries,
        leader_commit,
    })
}

/// Validates that an incoming snapshot chunk does not exceed [`SNAPSHOT_CHUNK_SIZE_MAX`].
pub fn validate_snapshot_chunk_size(len: usize) -> Result<(), StorageError> {
    if len > SNAPSHOT_CHUNK_SIZE_MAX {
        return Err(StorageError::SnapshotInvalid {
            reason: "snapshot chunk exceeds 8 MiB".to_owned(),
        });
    }
    Ok(())
}

/// Server-side handler for incoming Raft consensus RPCs over mutual TLS.
#[tonic::async_trait]
pub trait RaftRpcHandler: Send + Sync + 'static {
    /// Processes an incoming `AppendEntries` RPC.
    async fn handle_append_entries(
        &self,
        request: openraft::raft::AppendEntriesRequest<TypeConfigNos>,
    ) -> Result<openraft::raft::AppendEntriesResponse<u64>, StorageError>;

    /// Processes an incoming `Vote` RPC.
    async fn handle_vote(
        &self,
        request: openraft::raft::VoteRequest<u64>,
    ) -> Result<openraft::raft::VoteResponse<u64>, StorageError>;

    /// Processes an incoming `InstallSnapshotChunk` RPC.
    async fn handle_install_snapshot(
        &self,
        request: openraft::raft::InstallSnapshotRequest<TypeConfigNos>,
    ) -> Result<openraft::raft::InstallSnapshotResponse<u64>, StorageError>;

    /// Processes an incoming leadership transfer request (`TimeoutNow` / quiet-peer coordination).
    async fn handle_transfer_leadership(
        &self,
        from_node_id: u64,
        term: u64,
        target_node_id: u64,
    ) -> Result<bool, StorageError>;
}

type CachedClient = proto::transport_raft_client::TransportRaftClient<Channel>;

/// TLS clients to the known members, with calls bounded by the configured timeouts.
#[derive(Clone)]
pub struct RaftNetwork {
    certificates: NodeCertificates,
    cluster_name: String,
    node_id: u64,
    timeouts: RaftTimeouts,
    clients: Arc<tokio::sync::Mutex<HashMap<String, CachedClient>>>,
    peer_contacts: Arc<Mutex<HashMap<u64, (Instant, bool)>>>,
}

impl std::fmt::Debug for RaftNetwork {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RaftNetwork")
            .field("cluster_name", &self.cluster_name)
            .field("node_id", &self.node_id)
            .field("timeouts", &self.timeouts)
            .finish()
    }
}

impl RaftNetwork {
    /// Prepares the secure transport of the node without disabling TLS verification.
    pub fn new(certificates: NodeCertificates, node_id: u64, timeouts: RaftTimeouts) -> Self {
        Self {
            certificates,
            cluster_name: String::new(),
            node_id,
            timeouts,
            clients: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            peer_contacts: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Sets the expected cluster name verified during the mutual TLS `Hello` handshake.
    pub fn with_cluster_name(mut self, cluster_name: impl Into<String>) -> Self {
        self.cluster_name = cluster_name.into();
        self
    }

    /// Returns the last observed reachability state `(last_ok, currently_reachable)` for `peer_id`.
    pub fn peer_reachability(&self, peer_id: u64) -> Option<(Instant, bool)> {
        self.peer_contacts
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&peer_id)
            .copied()
    }

    fn mark_peer(&self, peer_id: u64, ok: bool) {
        if peer_id == 0 {
            return;
        }
        let mut map = self.peer_contacts.lock().unwrap_or_else(|p| p.into_inner());
        match map.get_mut(&peer_id) {
            Some(entry) => {
                if ok {
                    entry.0 = Instant::now();
                }
                entry.1 = ok;
            }
            None => {
                map.insert(peer_id, (Instant::now(), ok));
            }
        }
    }

    async fn evict_client(&self, target_address: &str) {
        self.clients.lock().await.remove(target_address);
    }

    async fn connect_and_handshake(
        &self,
        target_id: u64,
        target_address: &str,
    ) -> Result<CachedClient, StorageError> {
        {
            let guard = self.clients.lock().await;
            if let Some(existing) = guard.get(target_address) {
                return Ok(existing.clone());
            }
        }
        let domain = extract_tls_domain(target_address)?;
        let tls = ClientTlsConfig::new()
            .ca_certificate(self.certificates.tls_authority())
            .identity(self.certificates.identity_tls())
            .domain_name(domain);
        let uri = format!("https://{target_address}");
        let endpoint = Endpoint::from_shared(uri)
            .map_err(|e| StorageError::PairRefused {
                pair: target_address.to_owned(),
                reason: format!("invalid endpoint URI: {e}"),
            })?
            .tls_config(tls)
            .map_err(|e| StorageError::PairRefused {
                pair: target_address.to_owned(),
                reason: format!("TLS client configuration failed: {e}"),
            })?
            .connect_timeout(self.timeouts.network_timeout)
            .timeout(self.timeouts.network_timeout)
            .tcp_nodelay(true);

        let channel = tokio::time::timeout(self.timeouts.network_timeout, endpoint.connect())
            .await
            .map_err(|_| StorageError::PairRefused {
                pair: target_address.to_owned(),
                reason: "connection timed out".to_owned(),
            })?
            .map_err(|e| StorageError::PairRefused {
                pair: target_address.to_owned(),
                reason: format!("TLS connection refused: {e}"),
            })?;

        let mut client = proto::transport_raft_client::TransportRaftClient::new(channel)
            .max_decoding_message_size(NETWORK_MESSAGE_SIZE_MAX)
            .max_encoding_message_size(NETWORK_MESSAGE_SIZE_MAX);

        if !self.cluster_name.is_empty() {
            let hello_req = proto::BonjourRequest {
                cluster_name: self.cluster_name.clone(),
                node_id: self.node_id,
                version_min: u32::from(PROTOCOL_MIN),
                version_max: u32::from(PROTOCOL_MAX),
            };
            let resp = tokio::time::timeout(
                self.timeouts.network_timeout,
                client.hello(Request::new(hello_req)),
            )
            .await
            .map_err(|_| StorageError::PairRefused {
                pair: target_address.to_owned(),
                reason: "Hello handshake timed out".to_owned(),
            })?
            .map_err(|status| StorageError::PairRefused {
                pair: target_address.to_owned(),
                reason: format!("Hello handshake refused: {}", status.message()),
            })?
            .into_inner();

            validate_hello_handshake(
                &self.cluster_name,
                self.node_id,
                &resp.cluster_name,
                resp.node_id,
                resp.version_min,
                resp.version_max,
            )
            .map_err(|s| StorageError::PairRefused {
                pair: target_address.to_owned(),
                reason: s.message().to_owned(),
            })?;

            if target_id != 0 && resp.node_id != target_id {
                return Err(StorageError::PairRefused {
                    pair: target_address.to_owned(),
                    reason: format!(
                        "peer node_id mismatch: expected {target_id}, received {}",
                        resp.node_id
                    ),
                });
            }
        }

        self.clients
            .lock()
            .await
            .insert(target_address.to_owned(), client.clone());
        Ok(client)
    }

    /// Performs an explicit mutual TLS `Hello` handshake against `target_address`.
    pub async fn hello(&self, target_id: u64, target_address: &str) -> Result<u16, StorageError> {
        let mut client = self
            .connect_and_handshake(target_id, target_address)
            .await?;
        let resp = tokio::time::timeout(
            self.timeouts.network_timeout,
            client.hello(Request::new(proto::BonjourRequest {
                cluster_name: self.cluster_name.clone(),
                node_id: self.node_id,
                version_min: u32::from(PROTOCOL_MIN),
                version_max: u32::from(PROTOCOL_MAX),
            })),
        )
        .await
        .map_err(|_| {
            self.mark_peer(target_id, false);
            StorageError::PairRefused {
                pair: target_address.to_owned(),
                reason: "Hello timed out".to_owned(),
            }
        })?
        .map_err(|status| {
            self.mark_peer(target_id, false);
            StorageError::PairRefused {
                pair: target_address.to_owned(),
                reason: status.message().to_owned(),
            }
        })?
        .into_inner();
        let version = validate_hello_handshake(
            &self.cluster_name,
            self.node_id,
            &resp.cluster_name,
            resp.node_id,
            resp.version_min,
            resp.version_max,
        )
        .map_err(|status| StorageError::PairRefused {
            pair: target_address.to_owned(),
            reason: status.message().to_owned(),
        })?;
        self.mark_peer(target_id, true);
        Ok(version)
    }

    /// Sends an `AppendEntries` RPC over mutual TLS.
    pub async fn send_append_entries(
        &self,
        target_id: u64,
        target_address: &str,
        request: &openraft::raft::AppendEntriesRequest<TypeConfigNos>,
    ) -> Result<openraft::raft::AppendEntriesResponse<u64>, StorageError> {
        let payload = encode_append_entries_rpc(request)?;
        let mut client = match self.connect_and_handshake(target_id, target_address).await {
            Ok(c) => c,
            Err(e) => {
                self.mark_peer(target_id, false);
                return Err(e);
            }
        };
        let call = tokio::time::timeout(
            self.timeouts.network_timeout,
            client.append_entries(Request::new(proto::AppendEntriesRequest {
                donnees: payload,
            })),
        )
        .await;
        match call {
            Ok(Ok(resp)) => {
                self.mark_peer(target_id, true);
                decode_rpc_frame(&resp.into_inner().donnees)
            }
            Ok(Err(status)) => {
                self.mark_peer(target_id, false);
                self.evict_client(target_address).await;
                Err(StorageError::PairRefused {
                    pair: target_address.to_owned(),
                    reason: format!("AppendEntries RPC failed: {}", status.message()),
                })
            }
            Err(_) => {
                self.mark_peer(target_id, false);
                self.evict_client(target_address).await;
                Err(StorageError::PairRefused {
                    pair: target_address.to_owned(),
                    reason: "AppendEntries RPC timed out".to_owned(),
                })
            }
        }
    }

    /// Sends a `Vote` RPC over mutual TLS.
    pub async fn send_vote(
        &self,
        target_id: u64,
        target_address: &str,
        request: &openraft::raft::VoteRequest<u64>,
    ) -> Result<openraft::raft::VoteResponse<u64>, StorageError> {
        let payload = encode_rpc_frame(request)?;
        let mut client = match self.connect_and_handshake(target_id, target_address).await {
            Ok(c) => c,
            Err(e) => {
                self.mark_peer(target_id, false);
                return Err(e);
            }
        };
        let call = tokio::time::timeout(
            self.timeouts.network_timeout,
            client.vote(Request::new(proto::VoteRequest { donnees: payload })),
        )
        .await;
        match call {
            Ok(Ok(resp)) => {
                self.mark_peer(target_id, true);
                decode_rpc_frame(&resp.into_inner().donnees)
            }
            Ok(Err(status)) => {
                self.mark_peer(target_id, false);
                self.evict_client(target_address).await;
                Err(StorageError::PairRefused {
                    pair: target_address.to_owned(),
                    reason: format!("Vote RPC failed: {}", status.message()),
                })
            }
            Err(_) => {
                self.mark_peer(target_id, false);
                self.evict_client(target_address).await;
                Err(StorageError::PairRefused {
                    pair: target_address.to_owned(),
                    reason: "Vote RPC timed out".to_owned(),
                })
            }
        }
    }

    /// Sends an `InstallSnapshotChunk` RPC over mutual TLS.
    pub async fn send_install_snapshot(
        &self,
        target_id: u64,
        target_address: &str,
        request: &openraft::raft::InstallSnapshotRequest<TypeConfigNos>,
    ) -> Result<openraft::raft::InstallSnapshotResponse<u64>, StorageError> {
        validate_snapshot_chunk_size(request.data.len())?;
        let payload = encode_rpc_frame(request)?;
        let mut client = match self.connect_and_handshake(target_id, target_address).await {
            Ok(c) => c,
            Err(e) => {
                self.mark_peer(target_id, false);
                return Err(e);
            }
        };
        let call = tokio::time::timeout(
            self.timeouts.network_timeout,
            client.install_snapshot_chunk(Request::new(proto::InstallSnapshotChunkRequest {
                donnees: payload,
            })),
        )
        .await;
        match call {
            Ok(Ok(resp)) => {
                self.mark_peer(target_id, true);
                decode_rpc_frame(&resp.into_inner().donnees)
            }
            Ok(Err(status)) => {
                self.mark_peer(target_id, false);
                self.evict_client(target_address).await;
                Err(StorageError::PairRefused {
                    pair: target_address.to_owned(),
                    reason: format!("InstallSnapshot RPC failed: {}", status.message()),
                })
            }
            Err(_) => {
                self.mark_peer(target_id, false);
                self.evict_client(target_address).await;
                Err(StorageError::PairRefused {
                    pair: target_address.to_owned(),
                    reason: "InstallSnapshot RPC timed out".to_owned(),
                })
            }
        }
    }

    /// Sends a `TransferLeadership` RPC coordinating a leadership handoff toward `designated_leader`.
    pub async fn send_transfer_leadership(
        &self,
        target_id: u64,
        target_address: &str,
        term: u64,
        designated_leader: u64,
    ) -> Result<bool, StorageError> {
        let mut client = match self.connect_and_handshake(target_id, target_address).await {
            Ok(c) => c,
            Err(e) => {
                self.mark_peer(target_id, false);
                return Err(e);
            }
        };
        let call = tokio::time::timeout(
            self.timeouts.network_timeout,
            client.transfer_leadership(Request::new(proto::TransferLeadershipRequest {
                from_node_id: self.node_id,
                term,
                target_node_id: designated_leader,
            })),
        )
        .await;
        match call {
            Ok(Ok(resp)) => {
                self.mark_peer(target_id, true);
                Ok(resp.into_inner().accepted)
            }
            Ok(Err(status)) => {
                self.mark_peer(target_id, false);
                self.evict_client(target_address).await;
                Err(StorageError::PairRefused {
                    pair: target_address.to_owned(),
                    reason: format!("TransferLeadership RPC failed: {}", status.message()),
                })
            }
            Err(_) => {
                self.mark_peer(target_id, false);
                self.evict_client(target_address).await;
                Err(StorageError::PairRefused {
                    pair: target_address.to_owned(),
                    reason: "TransferLeadership RPC timed out".to_owned(),
                })
            }
        }
    }
}

/// `openraft::network::RaftNetworkFactory` backed by mutual TLS gRPC channels.
#[derive(Debug, Clone)]
pub struct NosNetworkFactory {
    network: RaftNetwork,
}

impl NosNetworkFactory {
    /// Creates a network factory sharing the given [`RaftNetwork`] pool.
    pub fn new(network: RaftNetwork) -> Self {
        Self { network }
    }

    /// Returns a reference to the underlying [`RaftNetwork`].
    pub fn network(&self) -> &RaftNetwork {
        &self.network
    }
}

/// Per-peer `openraft::network::RaftNetwork` client handle.
#[derive(Debug, Clone)]
pub struct NosNetworkClient {
    network: RaftNetwork,
    target_id: u64,
    target_addr: String,
}

impl openraft::network::RaftNetworkFactory<TypeConfigNos> for NosNetworkFactory {
    type Network = NosNetworkClient;

    async fn new_client(&mut self, target: u64, node: &openraft::BasicNode) -> Self::Network {
        NosNetworkClient {
            network: self.network.clone(),
            target_id: target,
            target_addr: node.addr.clone(),
        }
    }
}

fn to_rpc_unreachable<E: std::error::Error>(
    err: StorageError,
) -> openraft::error::RPCError<u64, openraft::BasicNode, openraft::error::RaftError<u64, E>> {
    openraft::error::RPCError::Unreachable(openraft::error::Unreachable::new(&err))
}

impl openraft::network::RaftNetwork<TypeConfigNos> for NosNetworkClient {
    async fn append_entries(
        &mut self,
        rpc: openraft::raft::AppendEntriesRequest<TypeConfigNos>,
        _option: openraft::network::RPCOption,
    ) -> Result<
        openraft::raft::AppendEntriesResponse<u64>,
        openraft::error::RPCError<u64, openraft::BasicNode, openraft::error::RaftError<u64>>,
    > {
        self.network
            .send_append_entries(self.target_id, &self.target_addr, &rpc)
            .await
            .map_err(to_rpc_unreachable)
    }

    async fn install_snapshot(
        &mut self,
        rpc: openraft::raft::InstallSnapshotRequest<TypeConfigNos>,
        _option: openraft::network::RPCOption,
    ) -> Result<
        openraft::raft::InstallSnapshotResponse<u64>,
        openraft::error::RPCError<
            u64,
            openraft::BasicNode,
            openraft::error::RaftError<u64, openraft::error::InstallSnapshotError>,
        >,
    > {
        self.network
            .send_install_snapshot(self.target_id, &self.target_addr, &rpc)
            .await
            .map_err(to_rpc_unreachable)
    }

    async fn vote(
        &mut self,
        rpc: openraft::raft::VoteRequest<u64>,
        _option: openraft::network::RPCOption,
    ) -> Result<
        openraft::raft::VoteResponse<u64>,
        openraft::error::RPCError<u64, openraft::BasicNode, openraft::error::RaftError<u64>>,
    > {
        self.network
            .send_vote(self.target_id, &self.target_addr, &rpc)
            .await
            .map_err(to_rpc_unreachable)
    }

    fn backoff(&self) -> openraft::network::Backoff {
        let interval = (self.network.timeouts.heartbeat / 2)
            .clamp(Duration::from_millis(25), Duration::from_millis(250));
        openraft::network::Backoff::new(std::iter::repeat(interval))
    }
}

/// Mutual TLS gRPC Raft server.
#[derive(Debug)]
pub struct RaftServer {
    local_addr: SocketAddr,
    stopping: Option<oneshot::Sender<()>>,
    task: JoinHandle<Result<(), tonic::transport::Error>>,
}

#[derive(Clone)]
struct ServiceRaft {
    cluster_name: String,
    node_id: u64,
    handler: Option<Arc<dyn RaftRpcHandler>>,
}

fn storage_error_to_status(error: StorageError) -> Status {
    match error {
        StorageError::Corrupted { reason, .. } | StorageError::SnapshotInvalid { reason } => {
            Status::invalid_argument(reason)
        }
        StorageError::UnknownFormat { .. } => Status::invalid_argument(error.to_string()),
        StorageError::InsufficientSpace { message } => Status::resource_exhausted(message),
        other => Status::internal(other.to_string()),
    }
}

#[tonic::async_trait]
impl proto::transport_raft_server::TransportRaft for ServiceRaft {
    async fn hello(
        &self,
        request: Request<proto::BonjourRequest>,
    ) -> Result<Response<proto::BonjourResponse>, Status> {
        let request = request.into_inner();
        let version = validate_hello_handshake(
            &self.cluster_name,
            self.node_id,
            &request.cluster_name,
            request.node_id,
            request.version_min,
            request.version_max,
        )?;
        Ok(Response::new(proto::BonjourResponse {
            cluster_name: self.cluster_name.clone(),
            node_id: self.node_id,
            version_min: u32::from(version),
            version_max: u32::from(version),
        }))
    }

    async fn append_entries(
        &self,
        request: Request<proto::AppendEntriesRequest>,
    ) -> Result<Response<proto::AppendEntriesResponse>, Status> {
        let Some(handler) = &self.handler else {
            return Err(Status::unimplemented("Raft processing unavailable"));
        };
        let raw = request.into_inner().donnees;
        let decoded = decode_append_entries_rpc(&raw).map_err(storage_error_to_status)?;
        let resp = handler
            .handle_append_entries(decoded)
            .await
            .map_err(storage_error_to_status)?;
        let donnees = encode_rpc_frame(&resp).map_err(storage_error_to_status)?;
        Ok(Response::new(proto::AppendEntriesResponse { donnees }))
    }

    async fn vote(
        &self,
        request: Request<proto::VoteRequest>,
    ) -> Result<Response<proto::VoteResponse>, Status> {
        let Some(handler) = &self.handler else {
            return Err(Status::unimplemented("Raft processing unavailable"));
        };
        let raw = request.into_inner().donnees;
        let decoded: openraft::raft::VoteRequest<u64> =
            decode_rpc_frame(&raw).map_err(storage_error_to_status)?;
        let resp = handler
            .handle_vote(decoded)
            .await
            .map_err(storage_error_to_status)?;
        let donnees = encode_rpc_frame(&resp).map_err(storage_error_to_status)?;
        Ok(Response::new(proto::VoteResponse { donnees }))
    }

    async fn install_snapshot_chunk(
        &self,
        request: Request<proto::InstallSnapshotChunkRequest>,
    ) -> Result<Response<proto::InstallSnapshotChunkResponse>, Status> {
        let Some(handler) = &self.handler else {
            return Err(Status::unimplemented("Raft processing unavailable"));
        };
        let raw = request.into_inner().donnees;
        let decoded: openraft::raft::InstallSnapshotRequest<TypeConfigNos> =
            decode_rpc_frame(&raw).map_err(storage_error_to_status)?;
        validate_snapshot_chunk_size(decoded.data.len()).map_err(storage_error_to_status)?;
        let resp = handler
            .handle_install_snapshot(decoded)
            .await
            .map_err(storage_error_to_status)?;
        let donnees = encode_rpc_frame(&resp).map_err(storage_error_to_status)?;
        Ok(Response::new(proto::InstallSnapshotChunkResponse {
            donnees,
        }))
    }

    async fn transfer_leadership(
        &self,
        request: Request<proto::TransferLeadershipRequest>,
    ) -> Result<Response<proto::TransferLeadershipResponse>, Status> {
        let Some(handler) = &self.handler else {
            return Err(Status::unimplemented("Raft processing unavailable"));
        };
        let req = request.into_inner();
        if req.from_node_id == 0 || req.from_node_id == self.node_id {
            return Err(Status::permission_denied("invalid transfer origin"));
        }
        let target = if req.target_node_id == 0 {
            self.node_id
        } else {
            req.target_node_id
        };
        let accepted = handler
            .handle_transfer_leadership(req.from_node_id, req.term, target)
            .await
            .map_err(storage_error_to_status)?;
        Ok(Response::new(proto::TransferLeadershipResponse {
            accepted,
        }))
    }
}

impl RaftServer {
    /// Starts mutual TLS listening at the configured address for a [`Cluster`] instance.
    pub async fn start(
        address: &str,
        certificates: NodeCertificates,
        node_id: u64,
        cluster_name: String,
        raft: Arc<Cluster>,
    ) -> Result<Self, StorageError> {
        let handler = raft.rpc_handler();
        Self::start_with_handler(address, certificates, node_id, cluster_name, handler).await
    }

    /// Starts mutual TLS listening at `address` with an explicit [`RaftRpcHandler`].
    pub async fn start_with_handler(
        address: &str,
        certificates: NodeCertificates,
        node_id: u64,
        cluster_name: String,
        handler: Option<Arc<dyn RaftRpcHandler>>,
    ) -> Result<Self, StorageError> {
        let parsed = address
            .parse::<SocketAddr>()
            .map_err(|error| StorageError::Engine {
                message: format!("invalid Raft transport address: {error}"),
            })?;
        let listener = tokio::net::TcpListener::bind(parsed)
            .await
            .map_err(|error| StorageError::Engine {
                message: format!("cannot bind Raft transport on {parsed}: {error}"),
            })?;
        let local_addr = listener
            .local_addr()
            .map_err(|error| StorageError::Engine {
                message: format!("cannot read Raft local address: {error}"),
            })?;
        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let service = ServiceRaft {
            cluster_name,
            node_id,
            handler,
        };
        let tls = ServerTlsConfig::new()
            .identity(certificates.identity_tls())
            .client_ca_root(certificates.tls_authority());
        let (stopping, reception) = oneshot::channel();
        let task = tokio::spawn(async move {
            Server::builder()
                .tls_config(tls)?
                .add_service(
                    proto::transport_raft_server::TransportRaftServer::new(service)
                        .max_decoding_message_size(NETWORK_MESSAGE_SIZE_MAX)
                        .max_encoding_message_size(NETWORK_MESSAGE_SIZE_MAX),
                )
                .serve_with_incoming_shutdown(incoming, async move {
                    let _ = reception.await;
                })
                .await
        });
        Ok(Self {
            local_addr,
            stopping: Some(stopping),
            task,
        })
    }

    /// Returns the bound local socket address of this Raft server.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Stops the server and waits for the end of its network tasks.
    pub async fn stop(mut self) -> Result<(), StorageError> {
        if let Some(stopping) = self.stopping.take() {
            let _ = stopping.send(());
        }
        match self.task.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => Err(StorageError::Engine {
                message: format!("Raft server shutdown failed: {error}"),
            }),
            Err(_) => Err(StorageError::Engine {
                message: "the Raft server task stopped abnormally".to_owned(),
            }),
        }
    }
}

/// Negotiates the highest common version, or refuses if it is too old.
pub fn negotiate_protocol(local_max: u16, remote_max: u16) -> Result<u16, StorageError> {
    let version = local_max.min(remote_max);
    if version < PROTOCOL_MIN {
        return Err(StorageError::ProtocolVersion {
            local: local_max,
            remote: remote_max,
        });
    }
    Ok(version)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negotiates_highest_common_version() {
        assert_eq!(negotiate_protocol(4, 3).ok(), Some(3));
        assert_eq!(negotiate_protocol(1, 1).ok(), Some(1));
    }

    #[test]
    fn refuse_version_below_minimum() {
        assert!(negotiate_protocol(0, 0).is_err());
        assert!(negotiate_protocol(0, 5).is_err());
    }

    #[test]
    fn refuse_empty_pem_certificates() {
        assert!(NodeCertificates::from_pem(b"", b"", b"").is_err());
        assert!(contains_marker(b"abc", "b"));
        assert!(!contains_marker(b"abc", ""));
    }

    #[test]
    fn extract_tls_domain_validates_ipv4_ipv6_and_dns_boundaries() {
        assert_eq!(
            extract_tls_domain("127.0.0.1:4570").ok().as_deref(),
            Some("127.0.0.1")
        );
        assert_eq!(
            extract_tls_domain("nos-1.local:4570").ok().as_deref(),
            Some("nos-1.local")
        );
        assert_eq!(
            extract_tls_domain("[::1]:4570").ok().as_deref(),
            Some("::1")
        );
        assert!(extract_tls_domain("").is_err());
        assert!(extract_tls_domain("nos-1").is_err());
        assert!(extract_tls_domain(":4570").is_err());
        assert!(extract_tls_domain("127.0.0.1:0").is_err());
        assert!(extract_tls_domain("127.0.0.1:99999").is_err());
        assert!(extract_tls_domain("[::1").is_err());
        assert!(extract_tls_domain("[::1]4570").is_err());
        assert!(extract_tls_domain("[]:4570").is_err());
        assert!(extract_tls_domain("::1:4570").is_err());
        assert!(extract_tls_domain("nos 1:4570").is_err());
    }

    #[test]
    fn rpc_frame_and_append_entries_codecs_enforce_crc_and_limits()
    -> Result<(), Box<dyn std::error::Error>> {
        let vote_req = openraft::raft::VoteRequest::new(
            openraft::Vote::new(3, 2),
            Some(openraft::LogId::new(
                openraft::CommittedLeaderId::new(2, 1),
                10,
            )),
        );
        let framed = encode_rpc_frame(&vote_req)?;
        let decoded: openraft::raft::VoteRequest<u64> = decode_rpc_frame(&framed)?;
        assert_eq!(decoded, vote_req);

        assert!(decode_rpc_frame::<openraft::raft::VoteRequest<u64>>(&framed[..9]).is_err());
        let mut bad_crc = framed.clone();
        let last = bad_crc.len() - 1;
        bad_crc[last] ^= 1;
        assert!(decode_rpc_frame::<openraft::raft::VoteRequest<u64>>(&bad_crc).is_err());
        let mut bad_ver = framed;
        bad_ver[0] ^= 1;
        assert!(matches!(
            decode_rpc_frame::<openraft::raft::VoteRequest<u64>>(&bad_ver),
            Err(StorageError::UnknownFormat { .. })
        ));

        let ae = openraft::raft::AppendEntriesRequest::<TypeConfigNos> {
            vote: openraft::Vote::new_committed(4, 1),
            prev_log_id: Some(openraft::LogId::new(
                openraft::CommittedLeaderId::new(3, 1),
                5,
            )),
            entries: vec![openraft::Entry {
                log_id: openraft::LogId::new(openraft::CommittedLeaderId::new(4, 1), 6),
                payload: openraft::EntryPayload::Normal(vec![1, 2, 3]),
            }],
            leader_commit: Some(openraft::LogId::new(
                openraft::CommittedLeaderId::new(4, 1),
                5,
            )),
        };
        let ae_bytes = encode_append_entries_rpc(&ae)?;
        let ae_dec = decode_append_entries_rpc(&ae_bytes)?;
        assert_eq!(ae_dec.vote, ae.vote);
        assert_eq!(ae_dec.prev_log_id, ae.prev_log_id);
        assert_eq!(ae_dec.leader_commit, ae.leader_commit);
        assert_eq!(ae_dec.entries, ae.entries);

        // Forge count > APPEND_ENTRIES_MAX and verify rejection before entry allocation.
        let empty_ae = openraft::raft::AppendEntriesRequest::<TypeConfigNos> {
            vote: openraft::Vote::new(1, 1),
            prev_log_id: None,
            entries: Vec::new(),
            leader_commit: None,
        };
        let mut forged = encode_append_entries_rpc(&empty_ae)?;
        let crc_pos = forged.len() - 4;
        let over = (APPEND_ENTRIES_MAX as u32) + 1;
        forged[crc_pos - 4..crc_pos].copy_from_slice(&over.to_le_bytes());
        let new_crc = crate::format::checksum_control(&forged[..crc_pos]);
        forged[crc_pos..].copy_from_slice(&new_crc.to_le_bytes());
        assert!(decode_append_entries_rpc(&forged).is_err());

        assert!(validate_snapshot_chunk_size(SNAPSHOT_CHUNK_SIZE_MAX).is_ok());
        assert!(validate_snapshot_chunk_size(SNAPSHOT_CHUNK_SIZE_MAX + 1).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn core33d_hello_checks_remote_version_min() -> Result<(), Box<dyn std::error::Error>> {
        use proto::transport_raft_server::TransportRaft;

        let svc = ServiceRaft {
            cluster_name: "c1".to_owned(),
            node_id: 1,
            handler: None,
        };
        // Peer requiring version_min = 2 > PROTOCOL_MAX (1) must be rejected.
        let too_high = svc
            .hello(Request::new(proto::BonjourRequest {
                cluster_name: "c1".to_owned(),
                node_id: 2,
                version_min: 2,
                version_max: 2,
            }))
            .await;
        assert!(
            too_high
                .as_ref()
                .is_err_and(|s| s.code() == tonic::Code::FailedPrecondition)
        );

        // Inverted range version_min > version_max must be rejected.
        let inverted = svc
            .hello(Request::new(proto::BonjourRequest {
                cluster_name: "c1".to_owned(),
                node_id: 2,
                version_min: 3,
                version_max: 1,
            }))
            .await;
        assert!(
            inverted
                .as_ref()
                .is_err_and(|s| s.code() == tonic::Code::FailedPrecondition)
        );

        // Same node_id or zero node_id or wrong cluster_name must be denied.
        assert!(
            svc.hello(Request::new(proto::BonjourRequest {
                cluster_name: "c1".to_owned(),
                node_id: 1,
                version_min: 1,
                version_max: 1,
            }))
            .await
            .is_err_and(|s| s.code() == tonic::Code::PermissionDenied)
        );
        assert!(
            svc.hello(Request::new(proto::BonjourRequest {
                cluster_name: "c1".to_owned(),
                node_id: 0,
                version_min: 1,
                version_max: 1,
            }))
            .await
            .is_err_and(|s| s.code() == tonic::Code::PermissionDenied)
        );
        assert!(
            svc.hello(Request::new(proto::BonjourRequest {
                cluster_name: "wrong".to_owned(),
                node_id: 2,
                version_min: 1,
                version_max: 1,
            }))
            .await
            .is_err_and(|s| s.code() == tonic::Code::PermissionDenied)
        );

        // Overlapping range [1, 3] negotiates 1.
        let ok_resp = svc
            .hello(Request::new(proto::BonjourRequest {
                cluster_name: "c1".to_owned(),
                node_id: 2,
                version_min: 1,
                version_max: 3,
            }))
            .await?
            .into_inner();
        assert_eq!(ok_resp.version_min, 1);
        assert_eq!(ok_resp.version_max, 1);
        Ok(())
    }

    struct CaptureTransferHandler {
        recorded: Mutex<Vec<(u64, u64, u64)>>,
        accept: bool,
    }

    #[tonic::async_trait]
    impl RaftRpcHandler for CaptureTransferHandler {
        async fn handle_append_entries(
            &self,
            _request: openraft::raft::AppendEntriesRequest<TypeConfigNos>,
        ) -> Result<openraft::raft::AppendEntriesResponse<u64>, StorageError> {
            Err(StorageError::ReadOnly)
        }

        async fn handle_vote(
            &self,
            _request: openraft::raft::VoteRequest<u64>,
        ) -> Result<openraft::raft::VoteResponse<u64>, StorageError> {
            Err(StorageError::ReadOnly)
        }

        async fn handle_install_snapshot(
            &self,
            _request: openraft::raft::InstallSnapshotRequest<TypeConfigNos>,
        ) -> Result<openraft::raft::InstallSnapshotResponse<u64>, StorageError> {
            Err(StorageError::ReadOnly)
        }

        async fn handle_transfer_leadership(
            &self,
            from_node_id: u64,
            term: u64,
            target_node_id: u64,
        ) -> Result<bool, StorageError> {
            self.recorded
                .lock()
                .unwrap()
                .push((from_node_id, term, target_node_id));
            Ok(self.accept)
        }
    }

    #[tokio::test]
    async fn transfer_leadership_rpc_validates_origin_and_forwards_target()
    -> Result<(), Box<dyn std::error::Error>> {
        use proto::transport_raft_server::TransportRaft;

        let no_handler = ServiceRaft {
            cluster_name: "c1".to_owned(),
            node_id: 2,
            handler: None,
        };
        assert!(
            no_handler
                .transfer_leadership(Request::new(proto::TransferLeadershipRequest {
                    from_node_id: 1,
                    term: 3,
                    target_node_id: 2,
                }))
                .await
                .is_err_and(|s| s.code() == tonic::Code::Unimplemented)
        );

        let handler = Arc::new(CaptureTransferHandler {
            recorded: Mutex::new(Vec::new()),
            accept: true,
        });
        let svc = ServiceRaft {
            cluster_name: "c1".to_owned(),
            node_id: 2,
            handler: Some(handler.clone()),
        };

        for bad_origin in [0_u64, 2_u64] {
            assert!(
                svc.transfer_leadership(Request::new(proto::TransferLeadershipRequest {
                    from_node_id: bad_origin,
                    term: 5,
                    target_node_id: 2,
                }))
                .await
                .is_err_and(|s| s.code() == tonic::Code::PermissionDenied)
            );
        }

        // Legacy target_node_id == 0 defaults to local node_id (2); explicit target is preserved.
        let r1 = svc
            .transfer_leadership(Request::new(proto::TransferLeadershipRequest {
                from_node_id: 1,
                term: 5,
                target_node_id: 0,
            }))
            .await?
            .into_inner();
        assert!(r1.accepted);

        let r2 = svc
            .transfer_leadership(Request::new(proto::TransferLeadershipRequest {
                from_node_id: 1,
                term: 6,
                target_node_id: 4,
            }))
            .await?
            .into_inner();
        assert!(r2.accepted);

        assert_eq!(
            *handler.recorded.lock().unwrap(),
            vec![(1, 5, 2), (1, 6, 4)]
        );
        Ok(())
    }
}
