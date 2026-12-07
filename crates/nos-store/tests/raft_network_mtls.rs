//! Integration tests for mutual TLS gRPC Raft transport (`WP-F5-1`).

use std::{
    error::Error,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use nos_store::{
    errors::StorageError,
    replication::{
        RaftTimeouts,
        log::TypeConfigNos,
        network::{
            NodeCertificates, RaftNetwork, RaftRpcHandler, RaftServer, SNAPSHOT_CHUNK_SIZE_MAX,
        },
    },
};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};

struct EchoRpcHandler {
    appends: AtomicU64,
    votes: AtomicU64,
    snapshots: AtomicU64,
    transfers: AtomicU64,
}

impl Default for EchoRpcHandler {
    fn default() -> Self {
        Self {
            appends: AtomicU64::new(0),
            votes: AtomicU64::new(0),
            snapshots: AtomicU64::new(0),
            transfers: AtomicU64::new(0),
        }
    }
}

#[tonic::async_trait]
impl RaftRpcHandler for EchoRpcHandler {
    async fn handle_append_entries(
        &self,
        request: openraft::raft::AppendEntriesRequest<TypeConfigNos>,
    ) -> Result<openraft::raft::AppendEntriesResponse<u64>, StorageError> {
        self.appends
            .fetch_add(request.entries.len() as u64 + 1, Ordering::Relaxed);
        Ok(openraft::raft::AppendEntriesResponse::Success)
    }

    async fn handle_vote(
        &self,
        request: openraft::raft::VoteRequest<u64>,
    ) -> Result<openraft::raft::VoteResponse<u64>, StorageError> {
        self.votes.fetch_add(1, Ordering::Relaxed);
        Ok(openraft::raft::VoteResponse::new(request.vote, None, true))
    }

    async fn handle_install_snapshot(
        &self,
        request: openraft::raft::InstallSnapshotRequest<TypeConfigNos>,
    ) -> Result<openraft::raft::InstallSnapshotResponse<u64>, StorageError> {
        self.snapshots
            .fetch_add(request.data.len() as u64, Ordering::Relaxed);
        Ok(openraft::raft::InstallSnapshotResponse { vote: request.vote })
    }

    async fn handle_transfer_leadership(
        &self,
        _from_node_id: u64,
        _term: u64,
        target_node_id: u64,
    ) -> Result<bool, StorageError> {
        self.transfers.fetch_add(target_node_id, Ordering::Relaxed);
        Ok(true)
    }
}

fn generate_ca() -> Result<(CertificateParams, KeyPair, String), Box<dyn Error>> {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let key = KeyPair::generate()?;
    let cert = params.self_signed(&key)?;
    Ok((params, key, cert.pem()))
}

fn sign_node_cert(
    ca_params: &CertificateParams,
    ca_key: &KeyPair,
    ca_pem: &str,
    sans: Vec<String>,
) -> Result<NodeCertificates, Box<dyn Error>> {
    let issuer = Issuer::from_params(ca_params, ca_key);
    let node_key = KeyPair::generate()?;
    let cert = CertificateParams::new(sans)?.signed_by(&node_key, &issuer)?;
    Ok(NodeCertificates::from_pem(
        ca_pem.as_bytes(),
        cert.pem().as_bytes(),
        node_key.serialize_pem().as_bytes(),
    )?)
}

fn fast_timeouts() -> RaftTimeouts {
    RaftTimeouts {
        heartbeat: Duration::from_millis(50),
        election_min: Duration::from_millis(150),
        election_max: Duration::from_millis(300),
        write_timeout: Duration::from_secs(2),
        network_timeout: Duration::from_secs(2),
    }
}

#[tokio::test]
async fn mtls_full_rpc_roundtrip_over_ip_san() -> Result<(), Box<dyn Error>> {
    let (ca_params, ca_key, ca_pem) = generate_ca()?;
    let server_certs = sign_node_cert(
        &ca_params,
        &ca_key,
        &ca_pem,
        vec!["127.0.0.1".to_owned(), "localhost".to_owned()],
    )?;
    let client_certs = sign_node_cert(
        &ca_params,
        &ca_key,
        &ca_pem,
        vec!["127.0.0.1".to_owned(), "localhost".to_owned()],
    )?;

    let handler = Arc::new(EchoRpcHandler::default());
    let server = RaftServer::start_with_handler(
        "127.0.0.1:0",
        server_certs,
        2,
        "ha-cluster".to_owned(),
        Some(Arc::clone(&handler) as Arc<dyn RaftRpcHandler>),
    )
    .await?;
    let addr = server.local_addr().to_string();

    let net = RaftNetwork::new(client_certs, 1, fast_timeouts()).with_cluster_name("ha-cluster");

    let proto_ver = net.hello(2, &addr).await?;
    assert_eq!(proto_ver, 1);

    let vote_resp = net
        .send_vote(
            2,
            &addr,
            &openraft::raft::VoteRequest::new(openraft::Vote::new(1, 1), None),
        )
        .await?;
    assert!(vote_resp.vote_granted);

    let ae_resp = net
        .send_append_entries(
            2,
            &addr,
            &openraft::raft::AppendEntriesRequest {
                vote: openraft::Vote::new_committed(1, 1),
                prev_log_id: None,
                entries: vec![openraft::Entry {
                    log_id: openraft::LogId::new(openraft::CommittedLeaderId::new(1, 1), 0),
                    payload: openraft::EntryPayload::Normal(b"hello-raft".to_vec()),
                }],
                leader_commit: None,
            },
        )
        .await?;
    assert_eq!(ae_resp, openraft::raft::AppendEntriesResponse::Success);

    let snap_resp = net
        .send_install_snapshot(
            2,
            &addr,
            &openraft::raft::InstallSnapshotRequest {
                vote: openraft::Vote::new_committed(1, 1),
                meta: openraft::SnapshotMeta::default(),
                offset: 0,
                data: vec![7u8; 4096],
                done: true,
            },
        )
        .await?;
    assert_eq!(snap_resp.vote, openraft::Vote::new_committed(1, 1));

    let accepted = net.send_transfer_leadership(2, &addr, 1, 2).await?;
    assert!(accepted);
    assert!(net.peer_reachability(2).is_some_and(|(_, ok)| ok));

    assert_eq!(handler.votes.load(Ordering::Relaxed), 1);
    assert_eq!(handler.appends.load(Ordering::Relaxed), 2);
    assert_eq!(handler.snapshots.load(Ordering::Relaxed), 4096);
    assert_eq!(handler.transfers.load(Ordering::Relaxed), 2);

    // Oversized snapshot chunk rejected locally before network send.
    let huge_err = net
        .send_install_snapshot(
            2,
            &addr,
            &openraft::raft::InstallSnapshotRequest {
                vote: openraft::Vote::new_committed(1, 1),
                meta: openraft::SnapshotMeta::default(),
                offset: 0,
                data: vec![0u8; SNAPSHOT_CHUNK_SIZE_MAX + 1],
                done: true,
            },
        )
        .await;
    assert!(matches!(
        huge_err,
        Err(StorageError::SnapshotInvalid { .. })
    ));

    server.stop().await?;
    Ok(())
}

#[tokio::test]
async fn mtls_rejects_foreign_ca_wrong_san_and_cluster_mismatch() -> Result<(), Box<dyn Error>> {
    let (ca_params, ca_key, ca_pem) = generate_ca()?;
    let (foreign_params, foreign_key, foreign_pem) = generate_ca()?;

    let server_certs = sign_node_cert(&ca_params, &ca_key, &ca_pem, vec!["127.0.0.1".to_owned()])?;
    let handler = Arc::new(EchoRpcHandler::default());
    let server = RaftServer::start_with_handler(
        "127.0.0.1:0",
        server_certs,
        2,
        "prod-cluster".to_owned(),
        Some(handler),
    )
    .await?;
    let addr = server.local_addr().to_string();

    // 1. Client certificate signed by a foreign CA must be rejected at TLS handshake.
    let rogue_certs = sign_node_cert(
        &foreign_params,
        &foreign_key,
        &foreign_pem,
        vec!["127.0.0.1".to_owned()],
    )?;
    let rogue_net =
        RaftNetwork::new(rogue_certs, 1, fast_timeouts()).with_cluster_name("prod-cluster");
    assert!(matches!(
        rogue_net.hello(2, &addr).await,
        Err(StorageError::PairRefused { .. })
    ));

    // 2. Server certificate whose SAN does not cover 127.0.0.1 must be rejected by the client.
    let wrong_san_server_certs = sign_node_cert(
        &ca_params,
        &ca_key,
        &ca_pem,
        vec!["only-dns.internal".to_owned()],
    )?;
    let bad_san_server = RaftServer::start_with_handler(
        "127.0.0.1:0",
        wrong_san_server_certs,
        3,
        "prod-cluster".to_owned(),
        Some(Arc::new(EchoRpcHandler::default())),
    )
    .await?;
    let bad_san_addr = bad_san_server.local_addr().to_string();

    let valid_client_certs =
        sign_node_cert(&ca_params, &ca_key, &ca_pem, vec!["127.0.0.1".to_owned()])?;
    let valid_net = RaftNetwork::new(valid_client_certs.clone(), 1, fast_timeouts())
        .with_cluster_name("prod-cluster");
    assert!(matches!(
        valid_net.hello(3, &bad_san_addr).await,
        Err(StorageError::PairRefused { .. })
    ));

    // 3. Wrong cluster_name or mismatched target_id must be rejected at Hello handshake.
    let wrong_cluster_net = RaftNetwork::new(valid_client_certs.clone(), 1, fast_timeouts())
        .with_cluster_name("other-cluster");
    assert!(matches!(
        wrong_cluster_net.hello(2, &addr).await,
        Err(StorageError::PairRefused { .. })
    ));

    let wrong_id_net =
        RaftNetwork::new(valid_client_certs, 1, fast_timeouts()).with_cluster_name("prod-cluster");
    assert!(matches!(
        wrong_id_net.hello(99, &addr).await,
        Err(StorageError::PairRefused { .. })
    ));

    bad_san_server.stop().await?;
    server.stop().await?;
    Ok(())
}
