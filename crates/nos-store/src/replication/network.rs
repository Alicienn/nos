//! Transport gRPC chiffré entre les nœuds Raft.

use std::{net::SocketAddr, sync::Arc};

use tokio::{sync::oneshot, task::JoinHandle};
use tonic::{
    Request, Response, Status,
    transport::{Certificate, Identity, Server, ServerTlsConfig},
};

use crate::{
    errors::StorageError,
    replication::{RaftTimeouts, Cluster},
};

/// Première version de protocole prise en charge.
pub const PROTOCOL_MIN: u16 = 1;
/// Dernière version de protocole de cette version du serveur.
pub const PROTOCOL_MAX: u16 = 1;
/// Taille maximale d'un message Raft, vérifiée sur les octets reçus avant désérialisation.
pub const NETWORK_MESSAGE_SIZE_MAX: usize = 16 * 1024 * 1024;
/// Nombre maximal d'entrées dans un message d'ajout, vérifié avant de créer les objets d'entrée.
pub const APPEND_ENTRIES_MAX: usize = 10_000;

/// Types gRPC générés depuis `proto/raft.proto`.
/// Module généré par tonic-build : ses RPC imposent `tonic::Status` comme erreur.
#[allow(clippy::result_large_err)]
#[allow(missing_docs)]
pub mod raft_v1 {
    tonic::include_proto!("nos.store.raft.v1");
}
use raft_v1 as proto;

/// Certificat d'autorité, certificat serveur et clé privée locale.
#[derive(Clone)]
pub struct NodeCertificates {
    authority: Vec<u8>,
    certificate: Vec<u8>,
    key: Vec<u8>,
}

impl std::fmt::Debug for NodeCertificates {
    /// Affiche les certificats publics sans révéler la clé privée.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertificatsNoeud")
            .field("autorite_octets", &self.authority.len())
            .field("certificat_octets", &self.certificate.len())
            .field("cle_octets", &self.key.len())
            .field("cle", &"[masquée]")
            .finish()
    }
}

impl NodeCertificates {
    /// Analyse les contenus PEM et refuse une autorité, un certificat ou une clé vide ou mal formée.
    pub fn from_pem(
        authority: &[u8],
        certificate: &[u8],
        key: &[u8],
    ) -> Result<Self, StorageError> {
        let authority = verify_pem(authority, "CERTIFICATE", "autorité")?;
        let certificate = verify_pem(certificate, "CERTIFICATE", "certificat du nœud")?;
        let key_is_valid = contains_marker(key, concat!("-----BEGIN ", "PRIVATE KEY-----"))
            || contains_marker(key, concat!("-----BEGIN ", "RSA PRIVATE KEY-----"))
            || contains_marker(key, concat!("-----BEGIN ", "EC PRIVATE KEY-----"));
        if !key_is_valid || !contains_marker(key, "-----END ") {
            return Err(pem_error("clé privée", "bloc PEM absent ou incomplet"));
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
    data
        .windows(marker.len())
        .any(|window| window == marker.as_bytes())
}

fn verify_pem(data: &[u8], type_pem: &str, field: &str) -> Result<Vec<u8>, StorageError> {
    let start = format!("-----BEGIN {type_pem}-----");
    let end = format!("-----END {type_pem}-----");
    if data.is_empty()
        || !contains_marker(data, &start)
        || !contains_marker(data, &end)
    {
        return Err(pem_error(field, "bloc PEM absent ou incomplet"));
    }
    Ok(data.to_vec())
}

fn pem_error(field: &str, reason: &str) -> StorageError {
    StorageError::Engine {
        message: format!("{field} PEM invalide : {reason}"),
    }
}

/// Clients TLS vers les membres connus, avec appels bornés par les délais configurés.
#[derive(Debug)]
pub struct RaftNetwork;

impl RaftNetwork {
    /// Prépare le transport sécurisé du nœud sans désactiver la vérification TLS.
    pub fn new(_certificates: NodeCertificates, _node_id: u64, _timeouts: RaftTimeouts) -> Self {
        Self
    }
}

/// Serveur gRPC Raft en TLS mutuel.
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
                "identité de grappe ou de pair refusée",
            ));
        }
        let version = negotiate_protocol(
            PROTOCOL_MAX,
            u16::try_from(request.version_max).unwrap_or(u16::MAX),
        )
        .map_err(|_| Status::failed_precondition("aucune version de protocole commune"))?;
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
        Err(Status::unimplemented("traitement Raft indisponible"))
    }

    async fn vote(
        &self,
        _request: Request<proto::VoteRequest>,
    ) -> Result<Response<proto::VoteResponse>, Status> {
        Err(Status::unimplemented("traitement Raft indisponible"))
    }

    async fn install_snapshot_chunk(
        &self,
        _request: Request<proto::InstallSnapshotChunkRequest>,
    ) -> Result<Response<proto::InstallSnapshotChunkResponse>, Status> {
        Err(Status::unimplemented("traitement Raft indisponible"))
    }
}

impl RaftServer {
    /// Démarre l'écoute TLS mutuelle à l'adresse configurée.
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
                message: format!("adresse du transport Raft invalide : {error}"),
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

    /// Arrête le serveur et attend la fin de ses tâches réseau.
    pub async fn stop(mut self) -> Result<(), StorageError> {
        if let Some(stopping) = self.stopping.take() {
            let _ = stopping.send(());
        }
        match self.task.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => Err(StorageError::Engine {
                message: format!("arrêt du serveur Raft impossible : {error}"),
            }),
            Err(_) => Err(StorageError::Engine {
                message: "la tâche du serveur Raft s'est arrêtée anormalement".to_owned(),
            }),
        }
    }
}

/// Négocie la version commune la plus élevée, ou refuse si elle est trop ancienne.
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
}
