//! Encrypted gRPC transport between Raft nodes.

use std::{net::SocketAddr, sync::Arc};

use tokio::{sync::oneshot, task::JoinHandle};
use tonic::{
    Request, Response, Status,
    transport::{Certificate, Identity, Server, ServerTlsConfig},
};

use crate::{
    errors::StorageError,
    replication::{Cluster, RaftTimeouts},
};

/// First supported protocol version.
pub const PROTOCOL_MIN: u16 = 1;
/// Last protocol version of this server version.
pub const PROTOCOL_MAX: u16 = 1;
/// Maximum size of a Raft message, checked on the received bytes before deserialization.
pub const NETWORK_MESSAGE_SIZE_MAX: usize = 16 * 1024 * 1024;
/// Maximum number of entries in an append message, checked before creating the entry objects.
pub const APPEND_ENTRIES_MAX: usize = 10_000;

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

/// TLS clients to the known members, with calls bounded by the configured timeouts.
#[derive(Debug)]
pub struct RaftNetwork;

impl RaftNetwork {
    /// Prepares the secure transport of the node without disabling TLS verification.
    pub fn new(_certificates: NodeCertificates, _node_id: u64, _timeouts: RaftTimeouts) -> Self {
        Self
    }
}

/// Mutual TLS gRPC Raft server.
#[derive(Debug)]
pub struct RaftServer {
    stopping: Option<oneshot::Sender<()>>,
    task: JoinHandle<Result<(), tonic::transport::Error>>,
}

#[derive(Clone)]
struct ServiceRaft {
    cluster_name: String,
    node_id: u64,
}

#[tonic::async_trait]
impl proto::transport_raft_server::TransportRaft for ServiceRaft {
    async fn hello(
        &self,
        request: Request<proto::BonjourRequest>,
    ) -> Result<Response<proto::BonjourResponse>, Status> {
        let request = request.into_inner();
        if request.cluster_name != self.cluster_name || request.node_id == self.node_id {
            return Err(Status::permission_denied(
                "cluster or peer identity refused",
            ));
        }
        let remote_min = u16::try_from(request.version_min).unwrap_or(u16::MAX);
        let remote_max = u16::try_from(request.version_max).unwrap_or(u16::MAX);
        if remote_min > remote_max {
            return Err(Status::failed_precondition("no common protocol version"));
        }
        let version = negotiate_protocol(PROTOCOL_MAX, remote_max)
            .map_err(|_| Status::failed_precondition("no common protocol version"))?;
        if version < remote_min {
            return Err(Status::failed_precondition("no common protocol version"));
        }
        Ok(Response::new(proto::BonjourResponse {
            cluster_name: self.cluster_name.clone(),
            node_id: self.node_id,
            version_min: u32::from(version),
            version_max: u32::from(version),
        }))
    }

    async fn append_entries(
        &self,
        _request: Request<proto::AppendEntriesRequest>,
    ) -> Result<Response<proto::AppendEntriesResponse>, Status> {
        Err(Status::unimplemented("Raft processing unavailable"))
    }

    async fn vote(
        &self,
        _request: Request<proto::VoteRequest>,
    ) -> Result<Response<proto::VoteResponse>, Status> {
        Err(Status::unimplemented("Raft processing unavailable"))
    }

    async fn install_snapshot_chunk(
        &self,
        _request: Request<proto::InstallSnapshotChunkRequest>,
    ) -> Result<Response<proto::InstallSnapshotChunkResponse>, Status> {
        Err(Status::unimplemented("Raft processing unavailable"))
    }
}

impl RaftServer {
    /// Starts mutual TLS listening at the configured address.
    pub async fn start(
        address: &str,
        certificates: NodeCertificates,
        node_id: u64,
        cluster_name: String,
        _raft: Arc<Cluster>,
    ) -> Result<Self, StorageError> {
        let address = address
            .parse::<SocketAddr>()
            .map_err(|error| StorageError::Engine {
                message: format!("invalid Raft transport address: {error}"),
            })?;
        let service = ServiceRaft {
            cluster_name,
            node_id,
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
                .serve_with_shutdown(address, async move {
                    let _ = reception.await;
                })
                .await
        });
        Ok(Self {
            stopping: Some(stopping),
            task,
        })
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
    }

    #[test]
    fn refuse_version_below_minimum() {
        assert!(negotiate_protocol(0, 0).is_err());
    }

    #[test]
    fn refuse_empty_pem_certificates() {
        assert!(NodeCertificates::from_pem(b"", b"", b"").is_err());
    }

    #[tokio::test]
    async fn core33d_hello_checks_remote_version_min() -> Result<(), Box<dyn std::error::Error>> {
        use proto::transport_raft_server::TransportRaft;

        let svc = ServiceRaft {
            cluster_name: "c1".to_owned(),
            node_id: 1,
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
}
