//! Locked tests of the commit_queue, cluster and upgrade commands of J8.

use std::cell::Cell;
use std::io::{self, Write};
use std::time::{Duration, Instant};

use nos_north::commands::{
    CliQueueOptions, ClusterEngine, CommandJ8, CommitQueueEngine, ElementDetail, ExitCode,
    ItemState, QueueFilter, SummaryState, UpdateSummary, execute_j8, parse_arguments_j8,
};
use nos_north::errors::NorthError;
use nos_store::engine::{DeviceId, Timestamp};
use nos_store::errors::StorageError;
use nos_store::replication::{ClusterStatus, LogState, NodeStatus, PairConfigure, Role};
use nos_txn::commit_queue::{
    Deposition, ErrorOption, IdElement, ItemSummary, Mode, TerminatedItem, TransientError,
    WaitResult,
};
use nos_txn::errors::CommitQueueError;

fn a(args: &[&str]) -> Vec<String> {
    args.iter().map(|x| (*x).to_owned()).collect()
}

#[derive(Default)]
struct TestEngine;

// Orchestrator correction (WP827, 2026-11-16): the WP820T spec describes an engine that rejects the
// second `reset` and the second `cancel` (`JoinRefused`), and a follower engine that returns `LeaderStep`; the test double kept
// no state and always answered `Ok`. Each test has its own thread, hence its own state.
thread_local! {
    static RESETS: Cell<u32> = const { Cell::new(0) };
    static CANCELLATIONS: Cell<u32> = const { Cell::new(0) };
    static REFUS_SUIVEUR: Cell<bool> = const { Cell::new(false) };
}

fn count_items(c: &'static std::thread::LocalKey<Cell<u32>>) -> u32 {
    c.with(|n| {
        n.set(n.get() + 1);
        n.get()
    })
}

fn cluster_denial(reason: &str) -> NorthError {
    NorthError::Storage(Box::new(StorageError::JoinRefused {
        reason: reason.to_owned(),
    }))
}

fn device(name: &str) -> Result<DeviceId, NorthError> {
    DeviceId::new(name).map_err(|e| NorthError::Storage(Box::new(e)))
}

fn unknown_element_error(id: IdElement) -> NorthError {
    NorthError::CommitQueue(Box::new(CommitQueueError::UnknownItem { id }))
}

fn element_terminated(id: u64) -> Result<TerminatedItem, NorthError> {
    Ok(TerminatedItem {
        id: IdElement(id),
        when: Timestamp(1_700_000_000_000),
        succeeded_all: vec![device("r1")?, device("r2")?],
        failed_items: vec![(device("r3")?, "connection refused".to_owned())],
        services: Vec::new(),
    })
}

impl CommitQueueEngine for TestEngine {
    fn queue_list(&self, filter: &QueueFilter) -> Result<Vec<ItemSummary>, NorthError> {
        if filter
            .device
            .as_ref()
            .is_some_and(|id| id.to_string() == "empty")
        {
            return Ok(Vec::new());
        }
        Ok(vec![
            ItemSummary {
                id: IdElement(12),
                age: Duration::from_secs(42),
                state: ItemState::InProgress,
                devices: vec![device("r1")?, device("r2")?],
                wait: Vec::new(),
                transient_errors: Vec::new(),
                atomic: true,
                user: "alice".to_owned(),
                services: vec!["/ncs:services/demo:svc[id='x']".to_owned()],
            },
            ItemSummary {
                id: IdElement(13),
                age: Duration::ZERO,
                state: ItemState::Waiting {
                    wait: vec![IdElement(12)],
                },
                devices: vec![device("r3")?],
                wait: vec![IdElement(12)],
                transient_errors: Vec::new(),
                atomic: false,
                user: "bob".to_owned(),
                services: Vec::new(),
            },
        ])
    }

    fn queue_detail(&self, id: IdElement) -> Result<ElementDetail, NorthError> {
        if id.0 != 12 {
            return Err(unknown_element_error(id));
        }
        Ok(ElementDetail {
            summary: ItemSummary {
                id,
                age: Duration::from_secs(42),
                state: ItemState::InProgress,
                devices: vec![device("r1")?],
                wait: Vec::new(),
                transient_errors: Vec::new(),
                atomic: true,
                user: "alice".to_owned(),
                services: vec!["/ncs:services/demo:svc[id='x']".to_owned()],
            },
            option_error: ErrorOption::Continue,
            changes: vec![(device("r1")?, 3)],
            errors: vec![TransientError {
                device: device("r2")?,
                reason: "connection refused".to_owned(),
                since: Timestamp(1_699_999_988_000),
            }],
            configuration_content: "interface de test: MOT-DE-PASSE-SECRET".to_owned(),
            internal_path: Some("/etc/nos/cle.pem ; -----BEGIN CERTIFICATE-----".to_owned()),
        })
    }

    fn queue_terminated(&self, limit: usize) -> Result<Vec<TerminatedItem>, NorthError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        Ok(vec![element_terminated(11)?])
    }

    fn queue_delete(&self, id: IdElement) -> Result<(), NorthError> {
        match id.0 {
            12 => Ok(()),
            13 => Err(NorthError::CommitQueue(Box::new(
                CommitQueueError::InProgressItem { id },
            ))),
            _ => Err(unknown_element_error(id)),
        }
    }
    fn queue_lock(&self, id: IdElement) -> Result<(), NorthError> {
        if id.0 == 13 {
            Err(NorthError::CommitQueue(Box::new(
                CommitQueueError::InProgressItem { id },
            )))
        } else {
            Ok(())
        }
    }
    fn queue_unlock(&self, id: IdElement) -> Result<(), NorthError> {
        if id.0 == 12 {
            Ok(())
        } else {
            Err(unknown_element_error(id))
        }
    }
    fn queue_purge(&self, _: &[DeviceId]) -> Result<usize, NorthError> {
        Ok(2)
    }
    fn queue_clear(&self) -> Result<usize, NorthError> {
        Ok(3)
    }
    fn queue_retry(&self, id: IdElement) -> Result<(), NorthError> {
        if id.0 == 12 {
            Ok(())
        } else {
            Err(unknown_element_error(id))
        }
    }
    fn queue_define_atomic(&self, id: IdElement, _: Mode) -> Result<(), NorthError> {
        if id.0 == 12 {
            Ok(())
        } else {
            Err(unknown_element_error(id))
        }
    }
    fn queue_add_lock(&self, _: &[DeviceId], _: bool) -> Result<IdElement, NorthError> {
        Ok(IdElement(15))
    }
    fn queue_wait(
        &self,
        id: Option<IdElement>,
        timeout: Option<Duration>,
    ) -> Result<WaitResult, NorthError> {
        if timeout.is_some() {
            return Ok(WaitResult::Timeout);
        }
        Ok(WaitResult::Finished(element_terminated(
            id.map_or(0, |element| element.0),
        )?))
    }
    fn queue_rollback(&self, id: IdElement) -> Result<IdElement, NorthError> {
        match id.0 {
            11 => Ok(IdElement(14)),
            12 => Err(NorthError::CommitQueue(Box::new(
                CommitQueueError::QueueRollbackFailed {
                    id,
                    devices: vec![device("r1")?],
                },
            ))),
            _ => Err(unknown_element_error(id)),
        }
    }
    fn apply_queue(
        &self,
        _: &[String],
        options: &CliQueueOptions,
    ) -> Result<Deposition, NorthError> {
        if REFUS_SUIVEUR.with(Cell::get) {
            return Err(NorthError::Storage(Box::new(StorageError::LeaderStep {
                known_leader: Some("a.example:4570".to_owned()),
            })));
        }
        if options.send == Some(nos_txn::commit_queue::Dispatch::Synchronous) {
            Ok(Deposition::Finished(element_terminated(13)?))
        } else {
            Ok(Deposition::Identifier(IdElement(13)))
        }
    }
}

impl ClusterEngine for TestEngine {
    fn cluster_status(&self) -> Result<ClusterStatus, NorthError> {
        Ok(ClusterStatus {
            node_id: 2,
            role: Role::Follower,
            leader: Some(PairConfigure {
                id: 1,
                address: "a.example:4570".to_owned(),
                name: "a".to_owned(),
            }),
            term: 7,
            members: vec![
                NodeStatus {
                    id: 1,
                    address: "a.example:4570".to_owned(),
                    role: Role::Leader,
                    log_state: LogState::ToSynced,
                    delay: 0,
                    reachable: true,
                },
                NodeStatus {
                    id: 2,
                    address: "b.example:4570".to_owned(),
                    role: Role::Follower,
                    log_state: LogState::ToSynced,
                    delay: 0,
                    reachable: true,
                },
                NodeStatus {
                    id: 3,
                    address: "c.example:4570".to_owned(),
                    role: Role::Follower,
                    log_state: LogState::Unreachable,
                    delay: 0,
                    reachable: false,
                },
            ],
            connected: vec![1, 2],
            last_applied: nos_store::engine::CommitNumber(7),
            active_protocol: 1,
            read_only: false,
        })
    }
    fn cluster_add(&self, _: u64, _: &str) -> Result<(), NorthError> {
        Ok(())
    }
    fn cluster_remove(&self, id: u64) -> Result<(), NorthError> {
        if id == 9 {
            Err(NorthError::Storage(Box::new(StorageError::NodeUnknown {
                id,
            })))
        } else {
            Ok(())
        }
    }
    fn cluster_transfer(&self, to: Option<u64>) -> Result<(), NorthError> {
        if to == Some(3) {
            Err(NorthError::Storage(Box::new(StorageError::JoinRefused {
                reason: "transfer refused: node 3 is not up to date".to_owned(),
            })))
        } else {
            Ok(())
        }
    }
    fn cluster_reset(&self, _: bool) -> Result<(), NorthError> {
        if count_items(&RESETS) > 1 {
            return Err(cluster_denial("the node is already reset"));
        }
        Ok(())
    }
    fn cluster_read_only(&self, _: bool) -> Result<(), NorthError> {
        Ok(())
    }
    fn launch_update(&self, _: u16) -> Result<(), NorthError> {
        Ok(())
    }
    fn update_status(&self) -> Result<UpdateSummary, NorthError> {
        Ok(UpdateSummary {
            state: SummaryState::Waiting,
            node: None,
            step: None,
        })
    }
    fn cancel_update(&self) -> Result<(), NorthError> {
        if count_items(&CANCELLATIONS) > 1 {
            return Err(cluster_denial("version 2 is already activated"));
        }
        Ok(())
    }
}

fn execute(args: &[&str]) -> (ExitCode, Vec<u8>, Vec<u8>) {
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = execute_j8(&a(args), &TestEngine, &mut out, &mut err);
    (code, out, err)
}

// exigence: NSO-TXN-COMMITQUEUE-13
#[test]
fn cmd8_parse_queue_list_filters() {
    assert!(matches!(
        parse_arguments_j8(&a(&[
            "queue",
            "list",
            "--device",
            "r1",
            "--state",
            "in-progress"
        ])),
        Ok(CommandJ8::QueueList(QueueFilter {
            device: Some(_),
            state: Some(ItemState::InProgress),
            ..
        }))
    ));
    assert!(matches!(
        parse_arguments_j8(&a(&["queue", "list"])),
        Ok(CommandJ8::QueueList(QueueFilter {
            device: None,
            state: None,
            ..
        }))
    ));
}

#[test]
fn cmd8_nso_commit_queue_command_aliases() {
    assert!(matches!(
        parse_arguments_j8(&a(&["show", "devices", "commit-queue"])),
        Ok(CommandJ8::QueueList(_))
    ));
    assert!(matches!(
        parse_arguments_j8(&a(&[
            "devices",
            "commit-queue",
            "queue-item",
            "12",
            "wait-until-completed"
        ])),
        Ok(CommandJ8::QueueWait(Some(IdElement(12)), None))
    ));
    assert!(matches!(
        parse_arguments_j8(&a(&[
            "devices",
            "commit-queue",
            "queue-item",
            "12",
            "prune",
            "r1"
        ])),
        Ok(CommandJ8::QueuePrune(IdElement(12), devices)) if devices.len() == 1
    ));
}

// exigence: NSO-TXN-COMMITQUEUE-15
#[test]
fn cmd8_parse_queue_actions_number_and_devices() {
    assert!(matches!(
        parse_arguments_j8(&a(&["queue", "atomic", "12", "no"])),
        Ok(CommandJ8::QueueAtomic(IdElement(12), Mode::NotAtomic))
    ));
    assert!(
        matches!(parse_arguments_j8(&a(&["queue", "purge", "r2", "r1", "r2"])), Ok(CommandJ8::QueuePurge(ids)) if ids.len() == 2)
    );
}

// exigence: NSO-HA-RAFT-11
#[test]
fn cmd8_parse_cluster_actions() {
    assert!(matches!(
        parse_arguments_j8(&a(&["cluster", "transfer"])),
        Ok(CommandJ8::ClusterTransfer(None))
    ));
    assert!(matches!(
        parse_arguments_j8(&a(&["cluster", "reset", "--force"])),
        Ok(CommandJ8::ClusterReset(true))
    ));
}

// exigence: NSO-HA-MAJ-01
#[test]
fn cmd8_parse_update() {
    assert!(matches!(
        parse_arguments_j8(&a(&["update", "start", "--version", "2"])),
        Ok(CommandJ8::LaunchUpdate(2))
    ));
    assert!(parse_arguments_j8(&a(&["update", "start"])).is_err());
}

// exigence: NSO-TXN-COMMITQUEUE-28
// exigence: NSO-CLI-CONFIG-17
#[test]
fn cmd8_parse_queue_options_on_apply() {
    let parsed = parse_arguments_j8(&a(&[
        "apply",
        "--set",
        "/ex:conf/x=y",
        "--queue",
        "asynchronous",
        "--atomic",
        "no",
        "--error-option",
        "rollback",
        "--lock",
        "--block-the-others",
    ]));
    assert!(matches!(
        parsed,
        Ok(CommandJ8::Apply {
            options: CliQueueOptions {
                send: Some(nos_txn::commit_queue::Dispatch::Asynchronous),
                mode: Some(Mode::NotAtomic),
                option_error: Some(ErrorOption::Rollback),
                lock: true,
                block_the_others: true
            },
            ..
        })
    ));
    assert!(
        parse_arguments_j8(&a(&[
            "apply",
            "--set",
            "/ex:conf/x=y",
            "--queue",
            "asynchronous",
            "--queue",
            "synchronous"
        ]))
        .is_err()
    );
}

// exigence: NSO-TXN-COMMITQUEUE-15
#[test]
fn cmd8_parse_usage_errors_code_2() {
    assert!(parse_arguments_j8(&a(&["queue", "delete", "abc"])).is_err());
    assert!(parse_arguments_j8(&a(&["queue", "list", "--unknown"])).is_err());
    assert!(parse_arguments_j8(&a(&["cluster", "add", "0", "x:1"])).is_err());
    assert!(parse_arguments_j8(&a(&["queue", "wait", "12", "--timeout", "-1"])).is_err());
    assert!(parse_arguments_j8(&a(&["queue"])).is_err());
    let (code, stdout, stderr) = execute(&["queue"]);
    assert_eq!(code, ExitCode::Usage);
    assert!(stdout.is_empty() && !stderr.is_empty());
    assert!(String::from_utf8_lossy(&stderr).contains("queue"));
}

// exigence: NSO-TXN-COMMITQUEUE-13
#[test]
fn cmd8_queue_list_output_exact() {
    assert_eq!(execute(&["queue", "list"]).1, "number\tage\tstate\tdevices\twaits\tatomic\tuser\n12\t42s\tin-progress\tr1,r2\t-\tyes\talice\n13\t0s\twaiting\tr3\t12\tno\tbob\n".as_bytes());
}

// exigence: NSO-TXN-COMMITQUEUE-13
#[test]
fn cmd8_queue_list_empty() {
    assert_eq!(
        execute(&["queue", "list", "--device", "empty"]).1,
        "the queue is empty\n".as_bytes()
    );
}

// exigence: NSO-TXN-COMMITQUEUE-13
// exigence: BRIEF-SEC-5
#[test]
fn cmd8_queue_detail_output_exact() {
    let (_, out, _) = execute(&["queue", "detail", "12"]);
    assert_eq!(out, "item 12\nstate: in-progress\nsubmitted by: alice (42 s ago)\nmode: atomique\nerror option: continuer\nwaits: -\ndevices:\n  r1: 3 change(s)\ntransient errors:\n  r2: connection refused (for 12 s)\n".as_bytes());
}

// exigence: NSO-TXN-COMMITQUEUE-22
#[test]
fn cmd8_queue_terminated_output_exact() {
    assert!(
        String::from_utf8_lossy(&execute(&["queue", "completed"]).1)
            .contains("11\t2023-11-14T22:13:20Z\tr1,r2\tr3 (connection refused)")
    );
}

// exigence: NSO-TXN-COMMITQUEUE-17
#[test]
fn cmd8_queue_delete_ok_and_unknown() {
    let (ok, stdout, _) = execute(&["queue", "delete", "12"]);
    assert_eq!(ok, ExitCode::Success);
    assert_eq!(stdout, "item 12 removed\n".as_bytes());
    let (absent, _, err) = execute(&["queue", "delete", "99"]);
    assert_eq!(absent, ExitCode::QueueItem);
    assert_eq!(err, "error: item 99 unknown\n".as_bytes());
    let (active, _, err) = execute(&["queue", "delete", "13"]);
    assert_eq!(active, ExitCode::QueueItem);
    assert_eq!(
        err,
        "error: item 13 in progress: action impossible\n".as_bytes()
    );
}

// exigence: NSO-TXN-COMMITQUEUE-15
#[test]
fn cmd8_queue_lock_unlock() {
    assert_eq!(
        execute(&["queue", "lock", "12"]).1,
        "item 12 locked\n".as_bytes()
    );
    assert_eq!(
        execute(&["queue", "unlock", "12"]).1,
        "item 12 unlocked\n".as_bytes()
    );
    assert_eq!(execute(&["queue", "lock", "13"]).0, ExitCode::QueueItem);
}

// exigence: NSO-TXN-COMMITQUEUE-17
// exigence: NSO-TXN-COMMITQUEUE-16
#[test]
fn cmd8_queue_purge_clear_counts() {
    assert_eq!(
        execute(&["queue", "purge", "r1", "r2"]).1,
        "2 item(s) modified\n".as_bytes()
    );
    assert_eq!(
        execute(&["queue", "clear"]).1,
        "3 item(s) removed\n".as_bytes()
    );
    assert_eq!(
        execute(&["queue", "atomic", "12", "no"]).1,
        "item 12: mode non atomique\n".as_bytes()
    );
    assert_eq!(
        execute(&["queue", "add-lock", "r1", "--blocking"]).1,
        "lock queued: item 15\n".as_bytes()
    );
}

// exigence: NSO-TXN-COMMITQUEUE-18
#[test]
fn cmd8_queue_wait_timeout_code_23() {
    let (code, _, stderr) = execute(&["queue", "wait", "12", "--timeout", "5"]);
    assert_eq!(code, ExitCode::TimeoutExceeded);
    assert_eq!(
        stderr,
        "error: timeout (5 s) waiting for item 12\n".as_bytes()
    );
    assert_eq!(
        execute(&["queue", "wait", "12"]).1,
        "item 12 done\n".as_bytes()
    );
    assert_eq!(
        execute(&["queue", "wait"]).1,
        "the queue is empty\n".as_bytes()
    );
}

// exigence: NSO-TXN-COMMITQUEUE-22
#[test]
fn cmd8_queue_rollback_output() {
    assert_eq!(
        execute(&["queue", "rollback", "11"]).1,
        "rollback queued: item 14\n".as_bytes()
    );
    assert_eq!(execute(&["queue", "rollback", "99"]).0, ExitCode::QueueItem);
    assert_eq!(execute(&["queue", "rollback", "12"]).0, ExitCode::QueueItem);
}

// exigence: NSO-TXN-COMMITQUEUE-28
#[test]
fn cmd8_apply_with_queue_returns_identifier() {
    let start = Instant::now();
    assert_eq!(
        execute(&["apply", "--set", "/ex:conf/x=y", "--queue", "asynchronous"]).1,
        "queue item 13\n".as_bytes()
    );
    assert!(start.elapsed() < Duration::from_millis(50));
    assert_eq!(
        execute(&["apply", "--set", "/ex:conf/x=y", "--queue", "synchronous"]).1,
        "queue item 13 done\n".as_bytes()
    );
}

// exigence: NSO-HA-RAFT-16
// exigence: NSO-HA-RAFT-17
#[test]
fn cmd8_cluster_status_output_exact() {
    assert_eq!(execute(&["cluster", "status"]).1, "local node: 2\nrole: follower\nleader: 1 (a.example:4570)\nterm: 7\nprotocol: 1\nread only: no\nmembers:\nnode\taddress\trole\tlog\tlag\treachable\n1\ta.example:4570\tleader\tup-to-date\t0\tyes\n2\tb.example:4570\tfollower\tup-to-date\t0\tyes\n3\tc.example:4570\tfollower\tunreachable\t-\tno\n".as_bytes());
}

// exigence: NSO-HA-RAFT-17
#[test]
fn cmd8_cluster_status_absent_node_signaled() {
    let result = execute(&["cluster", "status"]);
    let text = String::from_utf8_lossy(&result.1);
    assert!(text.contains("unreachable\t-\tno"));
}

// exigence: NSO-HA-RAFT-11
#[test]
fn cmd8_cluster_transfer_refused_if_node_delayed() {
    let (code, out, err) = execute(&["cluster", "transfer", "3"]);
    assert_eq!(code, ExitCode::UnavailableCluster);
    assert!(out.is_empty() && String::from_utf8_lossy(&err).contains("is not up to date"));
}

// exigence: NSO-HA-RAFT-09
#[test]
fn cmd8_cluster_add_and_remove() {
    assert_eq!(
        execute(&["cluster", "add", "4", "d.example:4570"]).1,
        "node 4 added (d.example:4570)\n".as_bytes()
    );
    assert_eq!(
        execute(&["cluster", "remove", "4"]).1,
        "nœud 4 retiré\n".as_bytes()
    );
    assert_eq!(
        execute(&["cluster", "remove", "9"]).0,
        ExitCode::UnavailableCluster
    );
}

// exigence: NSO-HA-RAFT-10
// exigence: NSO-HA-REPLICATION-04
#[test]
fn cmd8_cluster_read_only_and_reset() {
    assert_eq!(
        execute(&["cluster", "read-only", "yes"]).1,
        "read only: yes\n".as_bytes()
    );
    assert_eq!(
        execute(&["cluster", "reset"]).1,
        "nœud réinitialisé\n".as_bytes()
    );
    assert_eq!(
        execute(&["cluster", "reset"]).0,
        ExitCode::UnavailableCluster
    );
}

// exigence: NSO-HA-MAJ-01
// exigence: BRIEF-PERF-7
#[test]
fn cmd8_update_start_status_cancel() {
    assert_eq!(
        execute(&["update", "start", "--version", "2"]).1,
        "mise à jour lancée vers le protocole 2\n".as_bytes()
    );
    assert_eq!(
        execute(&["update", "status"]).1,
        "state: waiting\n".as_bytes()
    );
    assert_eq!(
        execute(&["update", "cancel"]).1,
        "mise à jour annulée\n".as_bytes()
    );
    let (code, _, err) = execute(&["update", "cancel"]);
    assert_eq!(code, ExitCode::UnavailableCluster);
    assert_eq!(err, "error: version 2 is already activated\n".as_bytes());
}

// exigence: NSO-HA-REPLICATION-02
#[test]
fn cmd8_write_on_follower_code_20_with_address() {
    REFUS_SUIVEUR.with(|c| c.set(true));
    let (code, out, err) = execute(&["apply", "--set", "/ex:conf/x=y", "--queue", "asynchronous"]);
    assert_eq!(code, ExitCode::LeaderStep);
    assert!(out.is_empty() && String::from_utf8_lossy(&err).contains("meneur : a.example:4570"));
}

// exigence: BRIEF-SEC-5
#[test]
fn cmd8_no_secret_nor_path_in_outputs() {
    let detail = TestEngine.queue_detail(IdElement(12));
    assert!(
        matches!(detail, Ok(ref value) if !format!("{value:?}").contains("MOT-DE-PASSE-SECRET") && !format!("{value:?}").contains("/etc/nos/cle.pem") && !format!("{value:?}").contains("BEGIN"))
    );
    let (code, out, err) = execute(&["queue", "detail", "12"]);
    let all = [out, err].concat();
    assert!(
        code != ExitCode::Usage
            && !String::from_utf8_lossy(&all).contains("MOT-DE-PASSE-SECRET")
            && !String::from_utf8_lossy(&all).contains(".pem")
            && !String::from_utf8_lossy(&all).contains("BEGIN")
    );
}

// exigence: NSO-TXN-COMMITQUEUE-13
#[test]
fn cmd8_output_stable_two_identical_calls() {
    let first_one = execute(&["queue", "list"]).1;
    let second = execute(&["queue", "list"]).1;
    assert!(!first_one.is_empty());
    assert_eq!(first_one, second);
    for reading in [
        vec!["queue", "completed"],
        vec!["queue", "detail", "12"],
        vec!["cluster", "status"],
        vec!["update", "status"],
    ] {
        let item = execute(&reading).1;
        let two = execute(&reading).1;
        assert!(!item.is_empty());
        assert_eq!(item, two);
    }
}

// exigence: NSO-TXN-COMMITQUEUE-15
#[test]
fn cmd8_help_list_commands_j8() {
    let result = execute(&["help"]);
    let text = String::from_utf8_lossy(&result.1);
    assert!(
        text.contains("queue list")
            && text.contains("cluster status")
            && text.contains("update start")
    );
}

// exigence: BRIEF-TRACE-1
#[test]
fn cmd8_write_error_on_output_without_panic() {
    struct FailedOutput {
        called: Cell<bool>,
    }
    impl Write for FailedOutput {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            self.called.set(true);
            Err(io::Error::other("output closed"))
        }
        fn flush(&mut self) -> io::Result<()> {
            self.called.set(true);
            Err(io::Error::other("output closed"))
        }
    }
    let mut output = FailedOutput {
        called: Cell::new(false),
    };
    let code = execute_j8(
        &a(&["queue", "list"]),
        &TestEngine,
        &mut output,
        &mut Vec::new(),
    );
    assert_ne!(code, ExitCode::Success);
    assert!(output.called.get());
}
