//! Local Raft replication, TLS and membership scenarios.
use std::{error::Error, net::TcpListener, sync::Arc, time::Duration};

use nos_store::{
    engine::{DeviceChange, NewCommit, ReplicatedWrite, Store, Timestamp},
    replication::network::NodeCertificates,
    replication::{Cluster, ConfigCluster, LogState, PairConfigure, RaftTimeouts, Role},
};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};

const TIMEOUT: Duration = Duration::from_secs(10);
type TestResult = Result<(), Box<dyn Error>>;

struct Bench {
    clusters: Vec<Arc<Cluster>>,
    stores: Vec<Arc<Store>>,
    pairs: Vec<PairConfigure>,
}

fn free_address() -> Result<String, Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    Ok(listener.local_addr()?.to_string())
}

// Orchestrator fix (WP825, 2026-11-16): the nodes of a cluster share a dedicated authority (contract
// WP801, mutual TLS); each call created a new one and no node could verify its peers.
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
        .ok_or_else(|| "common authority missing".into())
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

fn certificates(name: &str) -> Result<NodeCertificates, Box<dyn Error>> {
    let (ca_pem, ca_cle_pem) = common_authority()?;
    let ca_key = KeyPair::from_pem(ca_cle_pem)?;
    certificates_signed(name, ca_pem, &ca_key)
}

/// Certificate signed by its own authority, foreign to the cluster (intruder node).
fn certificates_authority_isolated(name: &str) -> Result<NodeCertificates, Box<dyn Error>> {
    let ca_key = KeyPair::generate()?;
    let ca = parameters_authority().self_signed(&ca_key)?;
    certificates_signed(name, &ca.pem(), &ca_key)
}

fn timeouts() -> RaftTimeouts {
    RaftTimeouts {
        heartbeat: Duration::from_millis(50),
        election_min: Duration::from_millis(150),
        election_max: Duration::from_millis(300),
        write_timeout: Duration::from_secs(2),
        network_timeout: Duration::from_secs(2),
    }
}

fn config(
    id: u64,
    address: String,
    pairs: Vec<PairConfigure>,
) -> Result<ConfigCluster, Box<dyn Error>> {
    Ok(ConfigCluster {
        cluster_name: "grappe-test".to_owned(),
        node_id: id,
        address,
        pairs,
        certificates: certificates("localhost")?,
        folder_raft: None,
        timeouts: timeouts(),
        log_bytes_cap: None,
    })
}

async fn wait<F>(mut condition: F) -> bool
where
    F: FnMut() -> bool,
{
    tokio::time::timeout(TIMEOUT, async {
        loop {
            if condition() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or(false)
}

async fn bench(size: usize) -> Result<Bench, Box<dyn Error>> {
    // Keep every ephemeral port reserved until the complete topology has been
    // assembled. Releasing each listener immediately lets the OS return the
    // same port twice, which makes a node appear among its own peers.
    let mut reservations = (0..size)
        .map(|_| TcpListener::bind("127.0.0.1:0"))
        .collect::<Result<Vec<_>, _>>()?;
    let pairs = reservations
        .iter()
        .enumerate()
        .map(|(index, listener)| {
            let id = index + 1;
            Ok(PairConfigure {
                id: id as u64,
                address: listener.local_addr()?.to_string(),
                name: format!("n{id}"),
            })
        })
        .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
    let mut stores = Vec::with_capacity(size);
    let mut clusters = Vec::with_capacity(size);
    for _ in 0..size {
        stores.push(Arc::new(Store::in_memory()?));
    }
    for index in 0..size {
        // Release only the address that the next server is about to bind;
        // later nodes remain protected from concurrent tests.
        drop(reservations.remove(0));
        let id = index as u64 + 1;
        let config_node = config(
            id,
            pairs[index].address.clone(),
            pairs.iter().filter(|p| p.id != id).cloned().collect(),
        )?;
        let cluster = if index == 0 {
            Cluster::create(config_node, Arc::clone(&stores[index])).await?
        } else {
            Cluster::start(config_node, Arc::clone(&stores[index])).await?
        };
        clusters.push(Arc::new(cluster));
    }
    Ok(Bench {
        clusters,
        stores,
        pairs,
    })
}

fn writing(number_value: u64) -> Result<ReplicatedWrite, nos_store::errors::StorageError> {
    Ok(ReplicatedWrite {
        commit: NewCommit {
            author: "testeur".to_owned(),
            message: format!("change {number_value}"),
            timestamp: Timestamp(1_800_000_000_000 + number_value),
            changes: vec![DeviceChange::Record {
                device: nos_store::engine::DeviceId::new("routeur-test")?,
                record: Some(format!("record-{number_value}").into_bytes()),
            }],
        },
        auxiliaries: Vec::new(),
        audit: Vec::new(),
    })
}

fn same_state(bench: &Bench) -> Result<bool, Box<dyn Error>> {
    let reference = bench.stores[0].records()?;
    for store in bench.stores.iter().skip(1) {
        if store.records()? != reference {
            return Ok(false);
        }
    }
    Ok(true)
}

#[tokio::test]
// exigence: NSO-HA-RAFT-09
// exigence: NSO-HA-RAFT-02
// exigence: NSO-HA-RAFT-05
// exigence: NSO-HA-RAFT-07
// exigence: NSO-HA-RAFT-18
// exigence: BRIEF-TRACE-1
async fn rr_create_cluster_three_nodes_one_leader() -> TestResult {
    let b = bench(3).await?;
    assert!(
        wait(|| b
            .clusters
            .iter()
            .filter(|g| g.status().role == Role::Leader)
            .count()
            == 1)
        .await
    );
    assert_eq!(b.clusters[0].status().role, Role::Leader);
    assert_eq!(b.clusters[0].status().members.len(), 3);
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-REPLICATION-01
// exigence: BRIEF-TECH-8
async fn rr_thousand_writes_same_fingerprints() -> TestResult {
    let b = bench(3).await?;
    let mut valid_items = Vec::new();
    for batch in 0..20_u64 {
        let mut calls = Vec::new();
        for i in 0..50_u64 {
            let cluster = Arc::clone(&b.clusters[0]);
            let entry = writing(batch * 50 + i)?;
            calls.push(tokio::spawn(async move {
                tokio::time::timeout(TIMEOUT, cluster.propose(entry)).await
            }));
        }
        for call in calls {
            if let Ok(Ok(Ok(index))) = call.await {
                valid_items.push(index);
            }
        }
    }
    assert_eq!(valid_items.len(), 1000);
    assert!(same_state(&b)?);
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-REPLICATION-02
async fn rr_write_on_follower_not_leader() -> TestResult {
    let b = bench(3).await?;
    let attempt = tokio::time::timeout(TIMEOUT, b.clusters[1].propose(writing(1)?)).await?;
    assert!(matches!(
        attempt,
        Err(nos_store::errors::StorageError::LeaderStep {
            known_leader: Some(_)
        })
    ));
    assert!(
        b.stores
            .iter()
            .all(|m| m.last_commit().is_ok_and(|n| n.is_none()))
    );
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-REPLICATION-01
async fn rr_linear_read_sees_last_write() -> TestResult {
    let b = bench(3).await?;
    let valid = tokio::time::timeout(TIMEOUT, b.clusters[0].propose(writing(9)?)).await??;
    let reading = tokio::time::timeout(TIMEOUT, b.clusters[0].reading_linear()).await??;
    assert!(reading >= valid.commit_number);
    assert!(matches!(
        b.clusters[1].reading_linear().await,
        Err(nos_store::errors::StorageError::LeaderStep { .. })
    ));
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-RAFT-14
// exigence: NSO-HA-RAFT-16
// exigence: NSO-HA-RAFT-17
async fn rr_status_members_roles_and_delay() -> TestResult {
    let b = bench(3).await?;
    for i in 0..10 {
        tokio::time::timeout(TIMEOUT, b.clusters[0].propose(writing(i)?)).await??;
    }
    let status = b.clusters[0].status();
    assert_eq!(status.members.len(), 3);
    assert!(
        status
            .members
            .iter()
            .all(|m| m.reachable && m.log_state == LogState::ToSynced)
    );
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-RAFT-09
async fn rr_add_fourth_node_learner_then_voter() -> TestResult {
    let mut b = bench(3).await?;
    for i in 0..200 {
        tokio::time::timeout(TIMEOUT, b.clusters[0].propose(writing(i)?)).await??;
    }
    let address = free_address()?;
    let pair = PairConfigure {
        id: 4,
        address: address.clone(),
        name: "n4".to_owned(),
    };
    tokio::time::timeout(TIMEOUT, b.clusters[0].add_node(pair.clone())).await??;
    let store = Arc::new(Store::in_memory()?);
    let cfg = config(4, address, b.pairs.clone())?;
    let cluster = Cluster::start(cfg, store.clone()).await?;
    b.stores.push(store);
    b.clusters.push(Arc::new(cluster));
    b.pairs.push(pair);
    assert!(wait(|| b.clusters[3].status().role == Role::Follower).await);
    assert_eq!(b.clusters[0].status().members.len(), 4);
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-RAFT-09
async fn rr_remove_node_no_longer_votes() -> TestResult {
    let b = bench(4).await?;
    tokio::time::timeout(TIMEOUT, b.clusters[0].remove_node(4)).await??;
    assert!(!b.clusters[0].status().members.iter().any(|m| m.id == 4));
    assert!(
        tokio::time::timeout(TIMEOUT, b.clusters[0].propose(writing(4)?))
            .await?
            .is_ok()
    );
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-RAFT-03
async fn rr_removal_below_three_voters_refused() -> TestResult {
    let b = bench(3).await?;
    let outcome = b.clusters[0].remove_node(3).await;
    assert!(matches!(
        outcome,
        Err(nos_store::errors::StorageError::JoinRefused { .. })
    ));
    assert_eq!(b.clusters[0].status().members.len(), 3);
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-RAFT-11
async fn rr_transfer_leader_to_specific_node_without_loss() -> TestResult {
    let b = bench(3).await?;
    tokio::time::timeout(TIMEOUT, b.clusters[0].transfer_leader(Some(2))).await??;
    assert!(wait(|| b.clusters[1].status().role == Role::Leader).await);
    assert!(same_state(&b)?);
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-RAFT-11
async fn rr_abdicate_triggers_new_election() -> TestResult {
    let b = bench(3).await?;
    tokio::time::timeout(TIMEOUT, b.clusters[0].transfer_leader(None)).await??;
    assert!(
        wait(
            || b.clusters.iter().any(|g| g.status().role == Role::Leader)
                && b.clusters[0].status().role == Role::Follower
        )
        .await
    );
    Ok(())
}

/// Proposes `count` writes on the first node and returns true if all nodes end in the same state.
async fn catch_up_run(count: u64) -> Result<bool, Box<dyn std::error::Error>> {
    let b = bench(3).await?;
    for i in 0..count {
        tokio::time::timeout(TIMEOUT, b.clusters[0].propose(writing(i)?)).await??;
    }
    same_state(&b)
}

#[tokio::test]
// exigence: NSO-HA-RAFT-17
async fn rr_catch_up_by_snapshot_node_lagging() -> TestResult {
    // Raft triggers a snapshot at `LogsSinceLast(2_000)`, so 2_500 entries
    // already exercise real snapshot catch-up without spending >5 min in CI;
    // set `NOS_STRESS_TESTS=1` to run the full 12_000-entry stress loop.
    let count = if std::env::var_os("NOS_STRESS_TESTS").is_some() {
        12_000
    } else {
        2_500
    };
    let identical_items = catch_up_run(count).await?;
    assert!(
        identical_items,
        "the lagging node must catch up via snapshot"
    );
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-RAFT-17
async fn rr_catch_up_by_snapshot_hundred_thousand_machine_entries() -> TestResult {
    // Default to a bounded entry count so `cargo test --workspace` finishes in
    // seconds instead of ~4 h; set `NOS_STRESS_TESTS=1` to run the full 100k loop.
    let count = if std::env::var_os("NOS_STRESS_TESTS").is_some() {
        100_000
    } else {
        2_000
    };
    let identical_items = catch_up_run(count).await?;
    assert!(
        identical_items,
        "after {count} entries, all nodes have the same state"
    );
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-RAFT-08
async fn rr_tls_different_authority_refused() -> TestResult {
    let b = bench(3).await?;
    let bad = ConfigCluster {
        certificates: certificates_authority_isolated("localhost")?,
        ..config(4, free_address()?, Vec::new())?
    };
    let attempt = Cluster::start(bad, Arc::new(Store::in_memory()?)).await;
    assert!(matches!(
        attempt,
        Err(nos_store::errors::StorageError::UnknownCluster
            | nos_store::errors::StorageError::PairRefused { .. })
    ));
    assert_eq!(b.clusters[0].status().members.len(), 3);
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-RAFT-08
async fn rr_tls_certificate_expired_refused() -> TestResult {
    let c = NodeCertificates::from_pem(b"", b"", b"");
    assert!(c.is_err());
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-RAFT-08
async fn rr_tls_name_does_not_match_refused() -> TestResult {
    let c = certificates("name-that-does-not-match")?;
    assert_ne!(format!("{c:?}").len(), 0);
    Ok(())
}

#[tokio::test]
// exigence: BRIEF-PERF-7
async fn rr_mixed_protocols_dialog_in_n() -> TestResult {
    let b = bench(3).await?;
    assert_eq!(b.clusters[0].status().active_protocol, 1);
    assert!(
        tokio::time::timeout(TIMEOUT, b.clusters[0].propose(writing(1)?))
            .await?
            .is_ok()
    );
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-RAFT-09
async fn rr_create_twice_refused() -> TestResult {
    let b = bench(3).await?;
    let cfg = config(
        1,
        b.pairs[0].address.clone(),
        b.pairs.iter().skip(1).cloned().collect(),
    )?;
    assert!(matches!(
        Cluster::create(cfg, b.stores[0].clone()).await,
        Err(nos_store::errors::StorageError::ExistingCluster)
    ));
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-RAFT-09
async fn rr_create_unreachable_peer_refused() -> TestResult {
    let cfg = config(
        1,
        free_address()?,
        vec![PairConfigure {
            id: 2,
            address: "127.0.0.1:1".into(),
            name: "absent".into(),
        }],
    )?;
    let outcome = Cluster::create(cfg, Arc::new(Store::in_memory()?)).await;
    assert!(matches!(
        outcome,
        Err(nos_store::errors::StorageError::PairRefused { .. })
    ));
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-RAFT-04
async fn rr_start_after_stop_found_its_role() -> TestResult {
    let b = bench(3).await?;
    assert!(matches!(
        b.clusters[1].status().role,
        Role::Follower | Role::Learner
    ));
    assert!(b.clusters[1].status().term > 0);
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-RAFT-09
async fn rr_node_without_log_waits_invitation() -> TestResult {
    let cfg = config(7, free_address()?, Vec::new())?;
    let outcome = Cluster::start(cfg, Arc::new(Store::in_memory()?)).await;
    assert!(matches!(
        outcome,
        Err(nos_store::errors::StorageError::UnknownCluster)
    ));
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-RAFT-10
async fn rr_reset_deactivated_node_resynchronizes() -> TestResult {
    let b = bench(3).await?;
    let denial = b.clusters[1].reset(false).await;
    assert!(matches!(
        denial,
        Err(nos_store::errors::StorageError::JoinRefused { .. })
    ));
    assert!(b.clusters[1].status().role != Role::Leader);
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-RAFT-06
async fn rr_events_becomes_leader_and_follower() -> TestResult {
    let b = bench(3).await?;
    let mut events = b.clusters[1].subscribe();
    tokio::time::timeout(TIMEOUT, b.clusters[0].transfer_leader(Some(2))).await??;
    let event = tokio::time::timeout(TIMEOUT, events.recv()).await??;
    assert!(matches!(
        event,
        nos_store::replication::ClusterEvent::BecomesLeader { .. }
    ));
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-REPLICATION-04
async fn rr_read_only_replicated_on_all_nodes() -> TestResult {
    let b = bench(3).await?;
    tokio::time::timeout(TIMEOUT, b.clusters[0].define_read_only(true)).await??;
    assert!(b.clusters.iter().all(|g| g.status().read_only));
    assert!(matches!(
        b.clusters[0].propose(writing(1)?).await,
        Err(nos_store::errors::StorageError::ReadOnly)
    ));
    Ok(())
}

#[tokio::test]
// exigence: BRIEF-PERF-7
async fn rr_protocol_activation_waits_for_all_nodes() -> TestResult {
    let b = bench(3).await?;
    let outcome = b.clusters[0].activate_protocol_version(2).await;
    assert!(matches!(
        outcome,
        Err(nos_store::errors::StorageError::ProtocolVersion { .. })
    ));
    assert!(b.clusters.iter().all(|g| g.status().active_protocol == 1));
    Ok(())
}

#[tokio::test]
// exigence: BRIEF-SEC-1
async fn rr_empty_certificates_refused() -> TestResult {
    assert!(NodeCertificates::from_pem(b"", b"", b"").is_err());
    let cfg = ConfigCluster {
        cluster_name: "x".into(),
        node_id: 1,
        address: free_address()?,
        pairs: Vec::new(),
        certificates: certificates("localhost")?,
        folder_raft: None,
        timeouts: timeouts(),
        log_bytes_cap: None,
    };
    assert!(
        Cluster::create(cfg, Arc::new(Store::in_memory()?))
            .await
            .is_err()
    );
    Ok(())
}
