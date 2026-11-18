//! A store whose process is killed while it writes must open again and keep what was committed.
//!
//! D15 of the J10 bench: after a `docker restart` followed by `docker rm -f` (SIGKILL), the store
//! of the top node could not be opened: `base redb invalide ou corrompue : Database repair
//! aborted`. The read-only check made before the real open refused a file that was only flagged
//! "not shut down cleanly", and so never let redb repair it.
//!
//! The test starts itself again as a child process (same test binary, selected by an environment
//! variable) that commits in a loop and reports each commit it got. The parent kills the child
//! with SIGKILL in the middle of the loop, then opens the same file.

#![cfg(unix)]

use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Command, Stdio};

use nos_store::engine::{NewCommit, Store, StoreOptions, Timestamp};

const CHILD_FILE: &str = "NOS_STORE_CRASH_CHILD_FILE";

fn commit(store: &Store, n: u64) -> u64 {
    store
        .validate_commit(NewCommit {
            author: "crash-test".to_owned(),
            message: format!("commit {n} {}", "x".repeat(2048)),
            timestamp: Timestamp(n),
            changes: Vec::new(),
        })
        .unwrap_or_else(|e| panic!("commit {n}: {e}"))
        .0
}

/// Body of the child process: commit forever, print the number of each commit once it returns.
fn child(path: &Path) -> ! {
    let store = Store::open(path, StoreOptions::default()).unwrap_or_else(|e| panic!("open: {e}"));
    println!("ready");
    for n in 1..=u64::MAX {
        let number = commit(&store, n);
        println!("committed {number}");
    }
    unreachable!()
}

/// Starts the child, waits until it reported `wanted` commits, kills it (SIGKILL) and returns the
/// number of the last commit it reported.
fn run_and_kill(path: &Path, wanted: u64) -> u64 {
    let exe = std::env::current_exe().unwrap_or_else(|e| panic!("current_exe: {e}"));
    let mut process = Command::new(exe)
        .args([
            "--exact",
            "a_killed_writer_leaves_a_store_that_opens_and_keeps_its_commits",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD_FILE, path)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap_or_else(|e| panic!("spawn: {e}"));
    let out = process.stdout.take().unwrap_or_else(|| panic!("no stdout"));
    let mut last = 0;
    for line in BufReader::new(out).lines() {
        let line = line.unwrap_or_else(|e| panic!("read: {e}"));
        if let Some(number) = line.strip_prefix("committed ") {
            last = number.parse().unwrap_or(0);
            if last >= wanted {
                break;
            }
        }
    }
    process.kill().unwrap_or_else(|e| panic!("kill: {e}"));
    let status = process.wait().unwrap_or_else(|e| panic!("wait: {e}"));
    assert!(!status.success(), "the child was killed: {status:?}");
    last
}

#[test]
fn a_killed_writer_leaves_a_store_that_opens_and_keeps_its_commits() {
    if let Ok(path) = std::env::var(CHILD_FILE) {
        child(Path::new(&path));
    }
    let folder = std::env::temp_dir().join(format!("nos-store-crash-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap_or_else(|e| panic!("folder: {e}"));
    let path = folder.join("store.redb");

    // Three kills in a row, each followed by an open that must work and a commit that must work.
    let mut acknowledged = 0;
    for round in 0..3 {
        let last = run_and_kill(&path, acknowledged + 15);
        assert!(
            last > acknowledged,
            "round {round}: the child made progress"
        );
        let store = Store::open(&path, StoreOptions::default())
            .unwrap_or_else(|e| panic!("round {round}: open after SIGKILL: {e}"));
        let top = store
            .last_commit()
            .unwrap_or_else(|e| panic!("last_commit: {e}"))
            .unwrap_or_else(|| panic!("no commit"))
            .0;
        // Everything the child reported is there (a commit may exist that it did not report).
        assert!(top >= last, "round {round}: {top} < {last}");
        let next = commit(&store, 1_000_000);
        assert_eq!(
            next,
            top + 1,
            "round {round}: the store accepts new commits"
        );
        acknowledged = next;
        drop(store);
    }
    let _ = std::fs::remove_dir_all(&folder);
}

#[test]
fn a_base_that_cannot_be_repaired_says_what_to_do() {
    let folder = std::env::temp_dir().join(format!("nos-store-garbage-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap_or_else(|e| panic!("folder: {e}"));
    let path = folder.join("store.redb");
    std::fs::write(&path, vec![0x5Au8; 8192]).unwrap_or_else(|e| panic!("write: {e}"));
    let error = Store::open(&path, StoreOptions::default())
        .err()
        .unwrap_or_else(|| panic!("garbage must not open"));
    let text = error.to_string();
    assert!(
        text.contains("redb database") && text.contains("restore"),
        "{text}"
    );
    let _ = std::fs::remove_dir_all(&folder);
}
