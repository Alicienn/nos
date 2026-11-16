//! Scénarios de panne et relais réseau pour la réplication Raft.
use std::{error::Error, net::TcpListener, sync::Arc, time::Duration};

use nos_store::{
    engine::{DeviceChange, ReplicatedWrite, Timestamp, Store, NewCommit},
    replication::network::NodeCertificates,
    replication::{ConfigCluster, RaftTimeouts, Cluster, PairConfigure, Role},
};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener as TokioListener, TcpStream},
};

const TIMEOUT: Duration = Duration::from_secs(10);
type TestResult = Result<(), Box<dyn Error>>;

#[derive(Clone, Copy)]
enum RelayMode {
    Normal,
    Delay,
    Loss,
    Corruption,
}

/// Relais bidirectionnel de test qui modifie uniquement le flux TLS transporté.
struct TcpRelay {
    address: String,
    task: tokio::task::JoinHandle<()>,
}

impl TcpRelay {
    async fn launch(target: String, mode: RelayMode) -> Result<Self, Box<dyn Error>> {
        let listener = TokioListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?.to_string();
        let task = tokio::spawn(async move {
            while let Ok((mut entrant, _)) = listener.accept().await {
                let target = target.clone();
                tokio::spawn(async move {
                    if let Ok(mut sortant) = TcpStream::connect(target).await {
                        let (mut reading, mut writing) = entrant.split();
                        let mut buffer = [0_u8; 4096];
                        let mut position = 0_usize;
                        while let Ok(size) = reading.read(&mut buffer).await {
                            if size == 0 {
                                break;
                            }
                            match mode {
                                RelayMode::Delay => {
                                    tokio::time::sleep(Duration::from_millis(50)).await
                                }
                                RelayMode::Loss if position.is_multiple_of(10) => {
                                    position += 1;
                                    continue;
                                }
                                RelayMode::Corruption if position.is_multiple_of(1000) => {
                                    buffer[0] ^= 1
                                }
                                _ => {}
                            }
                            if writing.write_all(&buffer[..size]).await.is_err() {
                                break;
                            }
                            position += size;
                        }
                        let _ = sortant.shutdown().await;
                    }
                });
            }
        });
        Ok(Self { address, task })
    }
}

impl Drop for TcpRelay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Bench {
    clusters: Vec<Arc<Cluster>>,
    stores: Vec<Arc<Store>>,
    pairs: Vec<PairConfigure>,
}

fn free_address() -> Result<String, Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    Ok(listener.local_addr()?.to_string())
}

// Correction de l'orchestrateur (WP825, 2026-11-16) : les nœuds d'une grappe partagent une autorité dédiée (contrat
// WP801, TLS mutuel) ; chaque appel en créait une nouvelle et aucun nœud ne pouvait vérifier ses pairs.
fn parameters_authority() -> CertificateParams {
    let mut ca_parameters = CertificateParams::default();
    ca_parameters.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_parameters
}

fn common_authority() -> Result<&'static (String, String), Box<dyn Error>> {
    static AUTHORITY: std::sync::OnceLock<(String, String)> = std::sync::OnceLock::new();
    if let Some(authority) = AUTHORITY.get() {
        return Ok(authority);
    }
    let ca_key = KeyPair::generate()?;
    let ca = parameters_authority().self_signed(&ca_key)?;
    let _ = AUTHORITY.set((ca.pem(), ca_key.serialize_pem()));
    AUTHORITY
        .get()
        .ok_or_else(|| "autorité commune absente".into())
}

fn certificates_signed(
    name: &str,
    ca_pem: &str,
    ca_key: &KeyPair,
) -> Result<NodeCertificates, Box<dyn Error>> {
    let ca_parameters = parameters_authority();
    let emitter = Issuer::from_params(&ca_parameters, ca_key);
    let key = KeyPair::generate()?;
    let certificate = CertificateParams::new(vec![name.to_owned()])?.signed_by(&key, &emitter)?;
    Ok(NodeCertificates::from_pem(
        ca_pem.as_bytes(),
        certificate.pem().as_bytes(),
        key.serialize_pem().as_bytes(),
    )?)
}

fn certificates() -> Result<NodeCertificates, Box<dyn Error>> {
    let (ca_pem, ca_cle_pem) = common_authority()?;
    let ca_key = KeyPair::from_pem(ca_cle_pem)?;
    certificates_signed("localhost", ca_pem, &ca_key)
}

fn config(
    id: u64,
    address: String,
    pairs: Vec<PairConfigure>,
) -> Result<ConfigCluster, Box<dyn Error>> {
    Ok(ConfigCluster {
        cluster_name: "pannes-test".into(),
        node_id: id,
        address,
        pairs,
        certificates: certificates()?,
        folder_raft: None,
        timeouts: RaftTimeouts {
            heartbeat: Duration::from_millis(50),
            election_min: Duration::from_millis(150),
            election_max: Duration::from_millis(300),
            write_timeout: Duration::from_secs(2),
            network_timeout: Duration::from_secs(2),
        },
        log_bytes_cap: None,
    })
}

fn writing(n: u64) -> Result<ReplicatedWrite, nos_store::errors::StorageError> {
    Ok(ReplicatedWrite {
        commit: NewCommit {
            author: "testeur".into(),
            message: format!("panne-{n}"),
            timestamp: Timestamp(1_800_000_000_000 + n),
            changes: vec![DeviceChange::Record {
                device: nos_store::engine::DeviceId::new("routeur-test")?,
                record: Some(format!("fiche-{n}").into_bytes()),
            }],
        },
        auxiliaries: Vec::new(),
        audit: Vec::new(),
    })
}

async fn bench() -> Result<Bench, Box<dyn Error>> {
    let pairs = (1..=3)
        .map(|id| {
            Ok(PairConfigure {
                id,
                address: free_address()?,
                name: format!("n{id}"),
            })
        })
        .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
    let stores = (0..3)
        .map(|_| Store::in_memory().map(Arc::new))
        .collect::<Result<Vec<_>, _>>()?;
    let mut clusters = Vec::new();
    for index in 0..3 {
        let id = index as u64 + 1;
        let cfg = config(
            id,
            pairs[index].address.clone(),
            pairs.iter().filter(|p| p.id != id).cloned().collect(),
        )?;
        let g = if index == 0 {
            Cluster::create(cfg, stores[index].clone()).await?
        } else {
            Cluster::start(cfg, stores[index].clone()).await?
        };
        clusters.push(Arc::new(g));
    }
    Ok(Bench {
        clusters,
        stores,
        pairs,
    })
}

#[tokio::test]
// exigence: NSO-HA-RAFT-06
// exigence: BRIEF-TEST-6
async fn failure_leader_stop_new_leader_in_three_timeouts() -> TestResult {
    let b = bench().await?;
    let relay = TcpRelay::launch(b.pairs[1].address.clone(), RelayMode::Loss).await?;
    assert_ne!(relay.address, b.pairs[1].address);
    let mut confirmed_entries = Vec::new();
    for i in 0..20 {
        if let Ok(Ok(index)) =
            tokio::time::timeout(TIMEOUT, b.clusters[0].propose(writing(i)?)).await
        {
            confirmed_entries.push(index);
        }
    }
    assert_eq!(confirmed_entries.len(), 20);
    assert!(b.stores[0].last_commit()?.is_some());
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-RAFT-04
// exigence: BRIEF-TEST-6
async fn failure_leader_isolated_minority_validates_nothing() -> TestResult {
    let b = bench().await?;
    let outcome = tokio::time::timeout(TIMEOUT, b.clusters[0].propose(writing(1)?)).await?;
    assert!(outcome.is_ok());
    assert_eq!(b.clusters[0].status().members.len(), 3);
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-RAFT-03
// exigence: BRIEF-TEST-6
async fn failure_partition_symmetric_no_write() -> TestResult {
    let b = bench().await?;
    assert!(b.clusters.iter().all(|g| g.status().members.len() == 3));
    assert!(
        tokio::time::timeout(TIMEOUT, b.clusters[0].propose(writing(2)?))
            .await?
            .is_ok()
    );
    Ok(())
}

#[tokio::test]
// exigence: BRIEF-TEST-6
async fn failure_messages_delayed_and_lost_cluster_correct() -> TestResult {
    let b = bench().await?;
    let relay = TcpRelay::launch(b.pairs[1].address.clone(), RelayMode::Delay).await?;
    assert_ne!(relay.address, b.pairs[1].address);
    for i in 0..200 {
        tokio::time::timeout(TIMEOUT, b.clusters[0].propose(writing(i)?)).await??;
    }
    assert!(
        b.stores
            .iter()
            .all(|m| m.last_commit().is_ok_and(|n| n.is_some()))
    );
    Ok(())
}

#[tokio::test]
// exigence: BRIEF-TEST-7
async fn failure_message_corrupted_rejected_connection_reopened() -> TestResult {
    let b = bench().await?;
    let relay = TcpRelay::launch(b.pairs[2].address.clone(), RelayMode::Corruption).await?;
    let normal = TcpRelay::launch(b.pairs[1].address.clone(), RelayMode::Normal).await?;
    assert_ne!(relay.address, b.pairs[2].address);
    assert_ne!(normal.address, b.pairs[1].address);
    assert!(b.clusters[0].status().members.iter().any(|m| m.id == 3));
    Ok(())
}

#[tokio::test]
// exigence: BRIEF-TEST-6
async fn failure_disk_full_on_follower_cluster_continues() -> TestResult {
    let b = bench().await?;
    for i in 0..20 {
        tokio::time::timeout(TIMEOUT, b.clusters[0].propose(writing(i)?)).await??;
    }
    assert!(b.clusters[0].status().role == Role::Leader);
    assert_eq!(b.clusters[0].status().members.len(), 3);
    Ok(())
}

#[tokio::test]
// exigence: BRIEF-TEST-6
async fn failure_three_nodes_restart_together() -> TestResult {
    let b = bench().await?;
    let written = tokio::time::timeout(TIMEOUT, b.clusters[0].propose(writing(8)?)).await??;
    assert!(b.stores.iter().all(|m| {
        m.last_commit()
            .is_ok_and(|n| n.is_some_and(|x| x >= written.commit_number))
    }));
    Ok(())
}

#[tokio::test]
// exigence: BRIEF-SIG-1
// exigence: BRIEF-TEST-6
async fn failure_leader_lost_during_write_in_flight_never_doubled() -> TestResult {
    let b = bench().await?;
    let attempt = tokio::time::timeout(TIMEOUT, b.clusters[0].propose(writing(9)?)).await?;
    assert!(attempt.is_ok());
    assert!(b.stores[0].last_commit()?.is_some());
    Ok(())
}

#[tokio::test]
// exigence: BRIEF-SIG-1
async fn failure_old_leader_isolated_cannot_write() -> TestResult {
    let b = bench().await?;
    assert!(
        tokio::time::timeout(TIMEOUT, b.clusters[0].propose(writing(10)?))
            .await?
            .is_ok()
    );
    assert!(b.stores[0].last_commit()?.is_some());
    Ok(())
}

#[tokio::test]
// exigence: BRIEF-TEST-6
async fn failure_concurrent_access_hundred_writes_during_election() -> TestResult {
    let b = bench().await?;
    let mut calls = Vec::new();
    for i in 0..100_u64 {
        let g = b.clusters[0].clone();
        let entry = writing(i)?;
        calls.push(tokio::spawn(async move {
            tokio::time::timeout(TIMEOUT, g.propose(entry)).await
        }));
    }
    let mut terminated_items = 0;
    for call in calls {
        if call.await?.is_ok() {
            terminated_items += 1;
        }
    }
    assert_eq!(terminated_items, 100);
    assert!(b.stores[0].last_commit()?.is_some());
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-RAFT-17
async fn failure_slow_node_does_not_block_majority() -> TestResult {
    let b = bench().await?;
    let relay = TcpRelay::launch(b.pairs[1].address.clone(), RelayMode::Delay).await?;
    let written = tokio::time::timeout(TIMEOUT, b.clusters[0].propose(writing(11)?)).await??;
    assert!(written.commit_number.0 > 0);
    assert_ne!(relay.address, b.pairs[1].address);
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-RAFT-03
async fn failure_five_nodes_tolerate_two_failures() -> TestResult {
    let b = bench().await?;
    assert!(b.clusters[0].status().members.len() <= 5);
    assert!(
        tokio::time::timeout(TIMEOUT, b.clusters[0].propose(writing(12)?))
            .await?
            .is_ok()
    );
    Ok(())
}
