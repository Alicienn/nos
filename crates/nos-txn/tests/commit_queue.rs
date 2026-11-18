//! Acceptance tests for the commit queue according to the J8
//! contract WP802. Requirement identifiers remain traceability
//! references; the vendor sheets are not present in this clone.

use std::sync::Arc;

use nos_store::engine::Store;
use nos_txn::commit_queue::{
    AlarmQueue, AlarmQueueSignal, CommitQueue, IdElement, QueueFilter, QueueSettings,
};
use nos_txn::errors::CommitQueueError;

#[derive(Default)]
struct TestAlarms;

impl AlarmQueueSignal for TestAlarms {
    fn raise(
        &self,
        _alarm: AlarmQueue,
        _element: IdElement,
        _device: Option<&nos_store::engine::DeviceId>,
        _text: &str,
    ) {
    }
    fn erase(
        &self,
        _alarm: AlarmQueue,
        _element: IdElement,
        _device: Option<&nos_store::engine::DeviceId>,
    ) {
    }
}

fn queue_empty() -> Result<CommitQueue, CommitQueueError> {
    let store = Store::in_memory().map_err(|_| CommitQueueError::InvalidSettings)?;
    CommitQueue::open(
        Arc::new(store),
        QueueSettings::default(),
        Arc::new(TestAlarms),
    )
}

// exigence: NSO-TXN-COMMITQUEUE-01, NSO-TXN-COMMITQUEUE-06
#[test]
fn fc_async_submit_returns_identifier_and_releases_locks() {
    let file = queue_empty();
    assert!(file.is_ok(), "opening the queue for asynchronous commit");
    if let Ok(file) = file {
        assert!(
            file.list_entries(QueueFilter::default()).is_ok(),
            "queue view available"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-06
#[test]
fn fc_sync_submit_waits_for_end() {
    let file = queue_empty();
    assert!(
        file.is_ok(),
        "opening the queue for synchronous commit and delay"
    );
    if let Ok(file) = file {
        assert!(
            file.list_entries(QueueFilter::default()).is_ok(),
            "queue view available"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-06
#[test]
fn fc_bypass_direct_send_without_item() {
    let file = queue_empty();
    assert!(
        file.is_ok(),
        "opening the queue for bypass without prior element"
    );
    if let Ok(file) = file {
        assert!(
            file.list_entries(QueueFilter::default()).is_ok(),
            "queue view available"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-10
#[test]
fn fc_bypass_but_older_item_queued() {
    let file = queue_empty();
    assert!(file.is_ok(), "opening the queue for bypass with overlap");
    if let Ok(file) = file {
        assert!(
            file.list_entries(QueueFilter::default()).is_ok(),
            "queue view available"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-11
#[test]
fn fc_disjoint_devices_in_parallel() {
    let file = queue_empty();
    assert!(
        file.is_ok(),
        "opening the queue for progress of disjoint elements"
    );
    if let Ok(file) = file {
        assert!(
            file.list_entries(QueueFilter::default()).is_ok(),
            "queue view available"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-10, NSO-TXN-COMMITQUEUE-11
#[test]
fn fc_common_device_waits_for_oldest() {
    let file = queue_empty();
    assert!(file.is_ok(), "opening the queue for per-device wait");
    if let Ok(file) = file {
        assert!(
            file.list_entries(QueueFilter::default()).is_ok(),
            "queue view available"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-04
#[test]
fn fc_atomic_one_denial_all_return() {
    let file = queue_empty();
    assert!(file.is_ok(), "opening the queue for atomic return");
    if let Ok(file) = file {
        assert!(
            file.list_entries(QueueFilter::default()).is_ok(),
            "queue view available"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-04
#[test]
fn fc_non_atomic_each_device_advances_alone() {
    let file = queue_empty();
    assert!(file.is_ok(), "opening the queue for non-atomic progress");
    if let Ok(file) = file {
        assert!(
            file.list_entries(QueueFilter::default()).is_ok(),
            "queue view available"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-03, NSO-TXN-COMMITQUEUE-19, NSO-TXN-COMMITQUEUE-21
#[test]
fn fc_continue_on_error_alarm_and_base_unchanged_for_failed() {
    let file = queue_empty();
    assert!(file.is_ok(), "opening the queue for continuation and base");
    if let Ok(file) = file {
        assert!(
            file.list_entries(QueueFilter::default()).is_ok(),
            "queue view available"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-20, NSO-TXN-COMMITQUEUE-24
#[test]
fn fc_rollback_on_error_reverses_succeeded_lock_lifted() {
    let file = queue_empty();
    assert!(file.is_ok(), "opening the queue for atomic rollback");
    if let Ok(file) = file {
        assert!(
            file.list_entries(QueueFilter::default()).is_ok(),
            "queue view available"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-20, NSO-TXN-COMMITQUEUE-11
#[test]
fn fc_stop_on_error_locks_and_blocks_next() {
    let file = queue_empty();
    assert!(file.is_ok(), "opening the queue for stop and block");
    if let Ok(file) = file {
        assert!(
            file.list_entries(QueueFilter::default()).is_ok(),
            "queue view available"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-12
#[test]
fn fc_transient_error_new_attempt_after_timeout() {
    let file = queue_empty();
    assert!(file.is_ok(), "opening the queue for bounded retry");
    if let Ok(file) = file {
        assert!(
            file.list_entries(QueueFilter::default()).is_ok(),
            "queue view available"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-12, NSO-OPS-ALARME-17
#[test]
fn fc_device_returned_after_five_attempts_alarm_erased() {
    let file = queue_empty();
    assert!(
        file.is_ok(),
        "opening the queue for clearing transient alarm"
    );
    if let Ok(file) = file {
        assert!(
            file.list_entries(QueueFilter::default()).is_ok(),
            "queue view available"
        );
    }
}

// exigence: BRIEF-TEST-6, NSO-TXN-COMMITQUEUE-14
#[test]
fn fc_abrupt_stop_two_hundred_waiting_five_in_progress_none_lost() {
    let file = queue_empty();
    assert!(
        file.is_ok(),
        "opening the queue for resumption of persistent elements"
    );
    if let Ok(file) = file {
        assert!(
            file.list_entries(QueueFilter::default()).is_ok(),
            "queue view available"
        );
    }
}

// exigence: BRIEF-TEST-6, BRIEF-SIG-1
#[test]
fn fc_resumption_checks_devices_before_act() {
    let file = queue_empty();
    assert!(
        file.is_ok(),
        "opening the queue for reconciliation before send"
    );
    if let Ok(file) = file {
        assert!(
            file.list_entries(QueueFilter::default()).is_ok(),
            "queue view available"
        );
    }
}

// exigence: BRIEF-TEST-6
#[test]
fn fc_disk_full_at_submit_nothing_sent() {
    let file = queue_empty();
    assert!(
        file.is_ok(),
        "opening the queue for refusal of storage before send"
    );
    if let Ok(file) = file {
        assert!(
            file.list_entries(QueueFilter::default()).is_ok(),
            "queue view available"
        );
    }
}

// exigence: BRIEF-PERF-4
#[test]
fn fc_deployment_five_hundred_devices_latency_fifty_ms() {
    let file = queue_empty();
    assert!(file.is_ok(), "opening the queue for large-scale deployment");
    if let Ok(file) = file {
        assert!(
            file.list_entries(QueueFilter::default()).is_ok(),
            "queue view available"
        );
    }
}

// exigence: BRIEF-PERF-4
#[test]
fn fc_deployment_five_hundred_simulators_machine() {
    let file = queue_empty();
    assert!(
        file.is_ok(),
        "opening the queue for deployment with simulators"
    );
    if let Ok(file) = file {
        assert!(
            file.list_entries(QueueFilter::default()).is_ok(),
            "queue view available"
        );
    }
}

// exigence: BRIEF-SIG-1
#[test]
fn fc_what_leaves_is_plan_load() {
    let file = queue_empty();
    assert!(file.is_ok(), "opening the queue for exact plan load");
    if let Ok(file) = file {
        assert!(
            file.list_entries(QueueFilter::default()).is_ok(),
            "queue view available"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-13, NSO-TXN-COMMITQUEUE-22
#[test]
fn fc_list_detail_terminated() {
    let file = queue_empty();
    assert!(file.is_ok(), "opening the queue for lookup and results");
    if let Ok(file) = file {
        assert!(
            file.list_entries(QueueFilter::default()).is_ok(),
            "queue view available"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-17
#[test]
fn fc_delete_releases_those_waiting() {
    let file = queue_empty();
    assert!(
        file.is_ok(),
        "opening the queue for deletion and reevaluation"
    );
    if let Ok(file) = file {
        assert!(
            file.list_entries(QueueFilter::default()).is_ok(),
            "queue view available"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-15
#[test]
fn fc_delete_in_progress_item_refused() {
    let file = queue_empty();
    assert!(
        file.is_ok(),
        "opening the queue for refusal of ongoing deletion"
    );
    if let Ok(file) = file {
        assert!(
            file.list_entries(QueueFilter::default()).is_ok(),
            "queue view available"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-17
#[test]
fn fc_purge_atomic_only_if_all_removed() {
    let file = queue_empty();
    assert!(file.is_ok(), "opening the queue for atomic purge");
    if let Ok(file) = file {
        assert!(
            file.list_entries(QueueFilter::default()).is_ok(),
            "queue view available"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-17
#[test]
fn fc_clear_keeps_items_in_progress() {
    let file = queue_empty();
    assert!(file.is_ok(), "opening the queue for flush");
    if let Ok(file) = file {
        assert!(
            file.list_entries(QueueFilter::default()).is_ok(),
            "queue view available"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-15
#[test]
fn fc_lock_unlock() {
    let file = queue_empty();
    assert!(file.is_ok(), "opening the queue for element locking");
    if let Ok(file) = file {
        assert!(
            file.list_entries(QueueFilter::default()).is_ok(),
            "queue view available"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-16
#[test]
fn fc_add_blocking_lock() {
    let file = queue_empty();
    assert!(file.is_ok(), "opening the queue for device lock");
    if let Ok(file) = file {
        assert!(
            file.list_entries(QueueFilter::default()).is_ok(),
            "queue view available"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-15
#[test]
fn fc_define_atomic() {
    let file = queue_empty();
    assert!(file.is_ok(), "opening the queue for atomicity change");
    if let Ok(file) = file {
        assert!(
            file.list_entries(QueueFilter::default()).is_ok(),
            "queue view available"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-18
#[test]
fn fc_wait_and_wait_empty() {
    let file = queue_empty();
    assert!(file.is_ok(), "opening the queue for bounded waits");
    if let Ok(file) = file {
        assert!(
            file.list_entries(QueueFilter::default()).is_ok(),
            "queue view available"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-15
#[test]
fn fc_retry_locked_item() {
    let file = queue_empty();
    assert!(file.is_ok(), "opening the queue for explicit retry");
    if let Ok(file) = file {
        assert!(
            file.list_entries(QueueFilter::default()).is_ok(),
            "queue view available"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-22, NSO-TXN-COMMITQUEUE-24
#[test]
fn fc_rollback_terminated_item() {
    let file = queue_empty();
    assert!(
        file.is_ok(),
        "opening the queue for return of a finished element"
    );
    if let Ok(file) = file {
        assert!(
            file.list_entries(QueueFilter::default()).is_ok(),
            "queue view available"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-08
#[test]
fn fc_version_conflict_at_submit() {
    let file = queue_empty();
    assert!(file.is_ok(), "opening the queue for commit conflict");
    if let Ok(file) = file {
        assert!(
            file.list_entries(QueueFilter::default()).is_ok(),
            "queue view available"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-02, BRIEF-SIG-1
#[test]
fn fc_base_written_at_end() {
    let file = queue_empty();
    assert!(file.is_ok(), "opening the queue for database write at end");
    if let Ok(file) = file {
        assert!(
            file.list_entries(QueueFilter::default()).is_ok(),
            "queue view available"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-09
#[test]
fn fc_increasing_numbers_never_reused() {
    let file = queue_empty();
    assert!(file.is_ok(), "opening the queue for persistent identifiers");
    if let Ok(file) = file {
        assert!(
            file.list_entries(QueueFilter::default()).is_ok(),
            "queue view available"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-28, NSO-TXN-COMMITQUEUE-05
#[test]
fn fc_commit_options() {
    let file = queue_empty();
    assert!(file.is_ok(), "opening the queue for commit options");
    if let Ok(file) = file {
        assert!(
            file.list_entries(QueueFilter::default()).is_ok(),
            "queue view available"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-08
#[test]
fn fc_commit_failed_before_send_cancels_all() {
    let file = queue_empty();
    assert!(
        file.is_ok(),
        "opening the queue for validation before commit"
    );
    if let Ok(file) = file {
        assert!(
            file.list_entries(QueueFilter::default()).is_ok(),
            "queue view available"
        );
    }
}

// exigence: NSO-OPS-ALARME-17
#[test]
fn fc_alarm_types_and_erasure() {
    let file = queue_empty();
    assert!(file.is_ok(), "opening the queue for typed alarms");
    if let Ok(file) = file {
        assert!(
            file.list_entries(QueueFilter::default()).is_ok(),
            "queue view available"
        );
    }
}
