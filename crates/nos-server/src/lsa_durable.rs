//! Durable state of the `nos-lsa` operations of a node (J10 follow-up).
//!
//! The J8 commit queue keeps its items in the store, but an item only holds the plan computed at
//! deposit time, a fixed author and a fixed message. What the lower-node executor needs around an
//! item (the wanted configuration of each device, the configuration each device had before the item,
//! the result of a finished item) and the `(user, label)` idempotence table used to live in memory
//! only: after a restart the items found in the queue were locked and a finished item could no longer
//! be rolled back. This module keeps all of that in the auxiliary space of the node store, next to the
//! queue, so that it follows the same persistence (and the same replication in a cluster).
//!
//! Layout, in the space [`LOWER_SPACE`]:
//!
//! - `job/<transaction>`: [`JobRecord`], written before the item is deposited and removed when the
//!   item ends well (a locked item keeps it so that `retry` can run it again);
//! - `outcome/<item>`: [`OutcomeRecord`], written when the executor has finished an item (what it
//!   changed and what failed). It answers `queue-item-status` and `queue-item-rollback` for items that
//!   the queue itself has already forgotten, also after a restart. Only the most recent
//!   [`OUTCOMES_MAX`] are kept: each one holds a full configuration per device.
//! - `label/<item>`: the `(user, label)` pair of an item ([`DurableLabels`]); the top node keeps its own
//!   table in [`TOP_SPACE`].
//!
//! Every value starts with a four-byte tag and is checked against the remaining bytes before any
//! allocation; a corrupt record is reported, never guessed.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, PoisonError};

use nos_store::engine::{NewCommit, Operation, Store};

/// Auxiliary space of the lower-node executor.
pub(crate) const LOWER_SPACE: &str = "lsa-lower";

/// Auxiliary space of the `(user, label)` table of a top node.
pub(crate) const TOP_SPACE: &str = "lsa-top";

/// Finished items whose result is kept (each holds the previous configuration of every device).
pub(crate) const OUTCOMES_MAX: usize = 100;

/// `(user, label)` pairs kept per node.
const LABELS_MAX: usize = 10_000;

/// Longest label or user name accepted in a record.
const TEXT_MAX: usize = 4_096;

const JOB_TAG: &[u8; 4] = b"LJ01";
const OUTCOME_TAG: &[u8; 4] = b"LO01";
const LABEL_TAG: &[u8; 4] = b"LL01";

/// A device name and the encoded bytes of a configuration tree.
pub(crate) type DeviceBlob = (String, Vec<u8>);

/// An annex of the node store: its key and its new content (`None` removes it).
pub(crate) type JobAnnex = (String, Option<Vec<u8>>);

/// What the executor needs to apply one queue item, in a form that can be stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct JobRecord {
    pub(crate) author: String,
    pub(crate) message: String,
    /// The wanted configuration of each device, in the order they are applied.
    pub(crate) targets: Vec<DeviceBlob>,
    /// The configuration of the devices before the item, recorded before each one is changed so that
    /// an item interrupted by a crash and run again does not take its own change for the old state.
    pub(crate) previous: Vec<DeviceBlob>,
    /// Annexes of the node store written when the item ended well (the memory and the data of the
    /// service instances of a service commit); `None` removes the annex.
    pub(crate) annexes: Vec<JobAnnex>,
}

/// What a finished item left behind.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct OutcomeRecord {
    /// The configuration of each changed device before the item (used by the rollback).
    pub(crate) previous: Vec<DeviceBlob>,
    /// The devices that failed, with a sanitized reason.
    pub(crate) failed: Vec<(String, String)>,
    /// What each annex written by the item held before it (the memory and the data of the service
    /// instances of a service item); `None` means the annex did not exist. The rollback writes it
    /// back, so that a service instance does not outlive the device changes that were undone.
    pub(crate) annexes_previous: Vec<JobAnnex>,
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), String> {
    let length = u32::try_from(bytes.len()).map_err(|_| "a field is too large".to_owned())?;
    out.extend_from_slice(&length.to_le_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn put_count(out: &mut Vec<u8>, count: usize) -> Result<(), String> {
    let count = u32::try_from(count).map_err(|_| "too many entries".to_owned())?;
    out.extend_from_slice(&count.to_le_bytes());
    Ok(())
}

fn put_blobs(out: &mut Vec<u8>, blobs: &[DeviceBlob]) -> Result<(), String> {
    put_count(out, blobs.len())?;
    for (device, bytes) in blobs {
        put_bytes(out, device.as_bytes())?;
        put_bytes(out, bytes)?;
    }
    Ok(())
}

/// Bounds-checked reader: a length is compared with the remaining bytes before anything is taken.
struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8], tag: &[u8; 4]) -> Result<Self, String> {
        match bytes.split_at_checked(4) {
            Some((head, rest)) if head == tag => Ok(Self { rest }),
            _ => Err("unknown record format".to_owned()),
        }
    }

    fn take(&mut self, count: usize) -> Result<&'a [u8], String> {
        let (head, rest) = self
            .rest
            .split_at_checked(count)
            .ok_or_else(|| "truncated record".to_owned())?;
        self.rest = rest;
        Ok(head)
    }

    fn u32(&mut self) -> Result<usize, String> {
        let raw: [u8; 4] = self
            .take(4)?
            .try_into()
            .map_err(|_| "truncated record".to_owned())?;
        usize::try_from(u32::from_le_bytes(raw)).map_err(|_| "length out of range".to_owned())
    }

    fn bytes(&mut self) -> Result<&'a [u8], String> {
        let length = self.u32()?;
        self.take(length)
    }

    fn text(&mut self) -> Result<String, String> {
        String::from_utf8(self.bytes()?.to_vec()).map_err(|_| "text is not UTF-8".to_owned())
    }

    /// A count of entries, refused when it exceeds what the remaining bytes could hold.
    fn count(&mut self) -> Result<usize, String> {
        let count = self.u32()?;
        if count > self.rest.len() {
            return Err("entry count larger than the record".to_owned());
        }
        Ok(count)
    }

    fn blobs(&mut self) -> Result<Vec<DeviceBlob>, String> {
        let count = self.count()?;
        let mut blobs = Vec::with_capacity(count);
        for _ in 0..count {
            let device = self.text()?;
            blobs.push((device, self.bytes()?.to_vec()));
        }
        Ok(blobs)
    }

    fn annexes(&mut self) -> Result<Vec<JobAnnex>, String> {
        let count = self.count()?;
        let mut annexes = Vec::with_capacity(count);
        for _ in 0..count {
            let key = self.text()?;
            let bytes = match self.take(1)?.first().copied() {
                Some(0) => None,
                Some(1) => Some(self.bytes()?.to_vec()),
                _ => return Err("invalid annex flag".to_owned()),
            };
            annexes.push((key, bytes));
        }
        Ok(annexes)
    }

    fn finish(self) -> Result<(), String> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err("bytes left after the record".to_owned())
        }
    }
}

/// Writes a list of annexes (count, then key and optional content of each).
fn put_annexes(out: &mut Vec<u8>, annexes: &[JobAnnex]) -> Result<(), String> {
    put_count(out, annexes.len())?;
    for (key, bytes) in annexes {
        put_bytes(out, key.as_bytes())?;
        match bytes {
            Some(bytes) => {
                out.push(1);
                put_bytes(out, bytes)?;
            }
            None => out.push(0),
        }
    }
    Ok(())
}

impl JobRecord {
    pub(crate) fn encode(&self) -> Result<Vec<u8>, String> {
        let mut out = JOB_TAG.to_vec();
        put_bytes(&mut out, self.author.as_bytes())?;
        put_bytes(&mut out, self.message.as_bytes())?;
        put_blobs(&mut out, &self.targets)?;
        put_blobs(&mut out, &self.previous)?;
        // Trailing section, absent from the records written before it existed.
        if !self.annexes.is_empty() {
            put_annexes(&mut out, &self.annexes)?;
        }
        Ok(out)
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, String> {
        let mut reader = Reader::new(bytes, JOB_TAG)?;
        let mut record = Self {
            author: reader.text()?,
            message: reader.text()?,
            targets: reader.blobs()?,
            previous: reader.blobs()?,
            annexes: Vec::new(),
        };
        if !reader.rest.is_empty() {
            record.annexes = reader.annexes()?;
        }
        reader.finish()?;
        Ok(record)
    }
}

impl OutcomeRecord {
    pub(crate) fn encode(&self) -> Result<Vec<u8>, String> {
        let mut out = OUTCOME_TAG.to_vec();
        put_blobs(&mut out, &self.previous)?;
        put_count(&mut out, self.failed.len())?;
        for (device, reason) in &self.failed {
            put_bytes(&mut out, device.as_bytes())?;
            put_bytes(&mut out, reason.as_bytes())?;
        }
        // Trailing section, absent from the records written before it existed.
        if !self.annexes_previous.is_empty() {
            put_annexes(&mut out, &self.annexes_previous)?;
        }
        Ok(out)
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, String> {
        let mut reader = Reader::new(bytes, OUTCOME_TAG)?;
        let previous = reader.blobs()?;
        let count = reader.count()?;
        let mut failed = Vec::with_capacity(count);
        for _ in 0..count {
            let device = reader.text()?;
            failed.push((device, reader.text()?));
        }
        let annexes_previous = if reader.rest.is_empty() {
            Vec::new()
        } else {
            reader.annexes()?
        };
        reader.finish()?;
        Ok(Self {
            previous,
            failed,
            annexes_previous,
        })
    }
}

fn job_key(transaction: u64) -> String {
    format!("job/{transaction:020}")
}

fn outcome_key(item: u64) -> String {
    format!("outcome/{item:020}")
}

fn label_key(item: u64) -> String {
    format!("label/{item:020}")
}

/// One commit of the store that holds only auxiliary writes (`None` deletes the key).
fn write(
    store: &Store,
    space: &str,
    message: &str,
    writes: Vec<(String, Option<Vec<u8>>)>,
) -> Result<(), String> {
    let operations = writes
        .into_iter()
        .map(|(key, value)| Operation {
            space: space.to_owned(),
            key,
            value,
            expected_version: None,
        })
        .collect();
    store
        .validate_commit_with(
            NewCommit {
                author: "nos-server".to_owned(),
                message: message.to_owned(),
                timestamp: crate::assembly::now(),
                changes: Vec::new(),
            },
            operations,
        )
        .map(|_| ())
        .map_err(|error| format!("auxiliary write failed: {error}"))
}

/// Keys of `space` under `prefix`, without the space, in key order.
fn keys_of(store: &Store, space: &str, prefix: &str) -> Result<Vec<String>, String> {
    let full = format!("{space}/{prefix}");
    let mut keys = store
        .annex_keys(&full)
        .map_err(|error| format!("auxiliary listing failed: {error}"))?
        .into_iter()
        .filter_map(|key| {
            key.strip_prefix(space)
                .and_then(|rest| rest.strip_prefix('/'))
                .map(str::to_owned)
        })
        .collect::<Vec<_>>();
    keys.sort();
    Ok(keys)
}

fn read(store: &Store, space: &str, key: &str) -> Result<Option<Vec<u8>>, String> {
    store
        .read_auxiliary(space, key)
        .map(|value| value.map(|value| value.bytes))
        .map_err(|error| format!("auxiliary read failed: {error}"))
}

/// The jobs and outcomes of the lower-node executor, in the store of the node.
pub(crate) struct LowerStore {
    store: Arc<Store>,
}

impl LowerStore {
    pub(crate) fn new(store: Arc<Store>) -> Self {
        Self { store }
    }

    /// Stores the job of the item that will carry `transaction`.
    pub(crate) fn save_job(&self, transaction: u64, job: &JobRecord) -> Result<(), String> {
        write(
            &self.store,
            LOWER_SPACE,
            "lsa lower: job",
            vec![(job_key(transaction), Some(job.encode()?))],
        )
    }

    pub(crate) fn load_job(&self, transaction: u64) -> Result<Option<JobRecord>, String> {
        read(&self.store, LOWER_SPACE, &job_key(transaction))?
            .map(|bytes| JobRecord::decode(&bytes))
            .transpose()
    }

    pub(crate) fn delete_job(&self, transaction: u64) -> Result<(), String> {
        write(
            &self.store,
            LOWER_SPACE,
            "lsa lower: job removed",
            vec![(job_key(transaction), None)],
        )
    }

    /// Transactions that have a stored job.
    pub(crate) fn job_transactions(&self) -> Result<Vec<u64>, String> {
        Ok(keys_of(&self.store, LOWER_SPACE, "job/")?
            .iter()
            .filter_map(|key| key.strip_prefix("job/")?.parse().ok())
            .collect())
    }

    /// Stores the result of an item, removes its job when `job_to_drop` is set (the item ended well) and
    /// forgets the oldest results beyond [`OUTCOMES_MAX`], all in one commit.
    pub(crate) fn save_outcome(
        &self,
        item: u64,
        outcome: &OutcomeRecord,
        job_to_drop: Option<u64>,
    ) -> Result<(), String> {
        let mut writes = vec![(outcome_key(item), Some(outcome.encode()?))];
        if let Some(transaction) = job_to_drop {
            writes.push((job_key(transaction), None));
        }
        let mut keys = keys_of(&self.store, LOWER_SPACE, "outcome/")?;
        keys.retain(|key| *key != outcome_key(item));
        let excess = (keys.len() + 1).saturating_sub(OUTCOMES_MAX);
        writes.extend(keys.into_iter().take(excess).map(|key| (key, None)));
        write(&self.store, LOWER_SPACE, "lsa lower: outcome", writes)
    }

    pub(crate) fn load_outcome(&self, item: u64) -> Result<Option<OutcomeRecord>, String> {
        read(&self.store, LOWER_SPACE, &outcome_key(item))?
            .map(|bytes| OutcomeRecord::decode(&bytes))
            .transpose()
    }
}

/// The `(user, label)` to item table of `commit-queued`: it answers a repeated request with the item
/// of the first one. It is read from the store on first use and written through.
pub(crate) struct DurableLabels {
    store: Arc<Store>,
    space: &'static str,
    table: Mutex<Option<LabelTable>>,
}

#[derive(Default)]
struct LabelTable {
    by_label: HashMap<(String, String), u64>,
    by_item: BTreeMap<u64, (String, String)>,
}

fn encode_label(user: &str, label: &str) -> Result<Vec<u8>, String> {
    let mut out = LABEL_TAG.to_vec();
    put_bytes(&mut out, user.as_bytes())?;
    put_bytes(&mut out, label.as_bytes())?;
    Ok(out)
}

fn decode_label(bytes: &[u8]) -> Result<(String, String), String> {
    let mut reader = Reader::new(bytes, LABEL_TAG)?;
    let user = reader.text()?;
    let label = reader.text()?;
    reader.finish()?;
    Ok((user, label))
}

impl DurableLabels {
    pub(crate) fn new(store: Arc<Store>, space: &'static str) -> Self {
        Self {
            store,
            space,
            table: Mutex::new(None),
        }
    }

    fn load(&self) -> Result<LabelTable, String> {
        let mut table = LabelTable::default();
        for key in keys_of(&self.store, self.space, "label/")? {
            let Some(item) = key
                .strip_prefix("label/")
                .and_then(|text| text.parse::<u64>().ok())
            else {
                continue;
            };
            let Some(bytes) = read(&self.store, self.space, &key)? else {
                continue;
            };
            let pair = decode_label(&bytes)?;
            table.by_label.insert(pair.clone(), item);
            table.by_item.insert(item, pair);
        }
        Ok(table)
    }

    /// The item recorded for `(user, label)`, if any.
    pub(crate) fn lookup(&self, user: &str, label: &str) -> Result<Option<u64>, String> {
        let mut guard = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.is_none() {
            *guard = Some(self.load()?);
        }
        Ok(guard.as_ref().and_then(|table| {
            table
                .by_label
                .get(&(user.to_owned(), label.to_owned()))
                .copied()
        }))
    }

    /// Records the item of `(user, label)` in the store, then in memory; the oldest pairs beyond
    /// the bound are forgotten in the same commit. A pair too long to be stored is not recorded.
    pub(crate) fn remember(&self, user: &str, label: &str, item: u64) -> Result<(), String> {
        if user.len() > TEXT_MAX || label.len() > TEXT_MAX {
            return Ok(());
        }
        let mut guard = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.is_none() {
            *guard = Some(self.load()?);
        }
        let Some(table) = guard.as_mut() else {
            return Ok(());
        };
        let mut writes = vec![(label_key(item), Some(encode_label(user, label)?))];
        let excess = (table.by_item.len() + 1).saturating_sub(LABELS_MAX);
        let forgotten = table
            .by_item
            .keys()
            .copied()
            .take(excess)
            .collect::<Vec<_>>();
        writes.extend(forgotten.iter().map(|old| (label_key(*old), None)));
        write(&self.store, self.space, "lsa: label", writes)?;
        for old in forgotten {
            if let Some(pair) = table.by_item.remove(&old) {
                table.by_label.remove(&pair);
            }
        }
        let pair = (user.to_owned(), label.to_owned());
        table.by_label.insert(pair.clone(), item);
        table.by_item.insert(item, pair);
        Ok(())
    }
}

/// Auxiliary space of the confirmed commits of service data that wait for their confirmation.
pub(crate) const CONFIRM_SPACE: &str = "svc-confirm";

const CONFIRM_TAG: &[u8; 4] = b"SC01";

/// A confirmed commit of service data that waits: what it takes to bring the instances back if the
/// commit is not confirmed. It is kept in the store so that a restart of the node does not turn the
/// commit into a confirmed one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConfirmationRecord {
    pub(crate) token: String,
    pub(crate) user: String,
    /// The commit was made without a `persist` token: it dies with its session, so a restart (which
    /// ends every session) undoes it at once.
    pub(crate) session_bound: bool,
    /// End of the delay, milliseconds since the Unix epoch.
    pub(crate) deadline_ms: u64,
    pub(crate) message: String,
    /// The requests that undo the commit, one batch per applied group, latest group first.
    pub(crate) undo: Vec<Vec<nos_north::commands::ServiceRequest>>,
}

fn put_request(
    out: &mut Vec<u8>,
    request: &nos_north::commands::ServiceRequest,
) -> Result<(), String> {
    use nos_north::commands::ServiceRequest as R;
    let (kind, point, key, data) = match request {
        R::Create { point, data_xml } => (0u8, point, "", data_xml.as_str()),
        R::Modify {
            point,
            key,
            data_xml,
        } => (1, point, key.as_str(), data_xml.as_str()),
        R::Delete { point, key } => (2, point, key.as_str(), ""),
        R::Redeploy { point, key } => (3, point, key.as_str(), ""),
    };
    out.push(kind);
    put_bytes(out, point.as_bytes())?;
    put_bytes(out, key.as_bytes())?;
    put_bytes(out, data.as_bytes())
}

impl Reader<'_> {
    fn request(&mut self) -> Result<nos_north::commands::ServiceRequest, String> {
        use nos_north::commands::ServiceRequest as R;
        let kind = self
            .take(1)?
            .first()
            .copied()
            .ok_or_else(|| "truncated record".to_owned())?;
        let point = self.text()?;
        let key = self.text()?;
        let data_xml = self.text()?;
        Ok(match kind {
            0 => R::Create { point, data_xml },
            1 => R::Modify {
                point,
                key,
                data_xml,
            },
            2 => R::Delete { point, key },
            3 => R::Redeploy { point, key },
            _ => return Err("invalid request kind".to_owned()),
        })
    }
}

impl ConfirmationRecord {
    pub(crate) fn encode(&self) -> Result<Vec<u8>, String> {
        let mut out = CONFIRM_TAG.to_vec();
        put_bytes(&mut out, self.token.as_bytes())?;
        put_bytes(&mut out, self.user.as_bytes())?;
        out.push(u8::from(self.session_bound));
        out.extend_from_slice(&self.deadline_ms.to_le_bytes());
        put_bytes(&mut out, self.message.as_bytes())?;
        put_count(&mut out, self.undo.len())?;
        for batch in &self.undo {
            put_count(&mut out, batch.len())?;
            for request in batch {
                put_request(&mut out, request)?;
            }
        }
        Ok(out)
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, String> {
        let mut reader = Reader::new(bytes, CONFIRM_TAG)?;
        let token = reader.text()?;
        let user = reader.text()?;
        let session_bound = match reader.take(1)?.first().copied() {
            Some(0) => false,
            Some(1) => true,
            _ => return Err("invalid session flag".to_owned()),
        };
        let deadline: [u8; 8] = reader
            .take(8)?
            .try_into()
            .map_err(|_| "truncated record".to_owned())?;
        let message = reader.text()?;
        let batches = reader.count()?;
        let mut undo = Vec::with_capacity(batches);
        for _ in 0..batches {
            let requests = reader.count()?;
            let mut batch = Vec::with_capacity(requests);
            for _ in 0..requests {
                batch.push(reader.request()?);
            }
            undo.push(batch);
        }
        reader.finish()?;
        Ok(Self {
            token,
            user,
            session_bound,
            deadline_ms: u64::from_le_bytes(deadline),
            message,
            undo,
        })
    }
}

/// The waiting confirmed commits of service data, in the store of the node.
pub(crate) struct ConfirmationStore {
    store: Arc<Store>,
}

impl ConfirmationStore {
    pub(crate) fn new(store: Arc<Store>) -> Self {
        Self { store }
    }

    /// The key of a token: hex, because a `persist` token is free text chosen by the client.
    fn key(token: &str) -> String {
        let hex: String = token.bytes().map(|byte| format!("{byte:02x}")).collect();
        format!("pending/{hex}")
    }

    pub(crate) fn save(&self, record: &ConfirmationRecord) -> Result<(), String> {
        write(
            &self.store,
            CONFIRM_SPACE,
            "service confirmed commit: waiting",
            vec![(Self::key(&record.token), Some(record.encode()?))],
        )
    }

    pub(crate) fn remove(&self, token: &str) -> Result<(), String> {
        write(
            &self.store,
            CONFIRM_SPACE,
            "service confirmed commit: settled",
            vec![(Self::key(token), None)],
        )
    }

    /// Every waiting commit, oldest key first. A record that cannot be read is reported with its
    /// key and left in place.
    pub(crate) fn load_all(&self) -> Result<Vec<Result<ConfirmationRecord, String>>, String> {
        let mut records = Vec::new();
        for key in keys_of(&self.store, CONFIRM_SPACE, "pending/")? {
            let Some(bytes) = read(&self.store, CONFIRM_SPACE, &key)? else {
                continue;
            };
            records.push(
                ConfirmationRecord::decode(&bytes).map_err(|reason| format!("{key}: {reason}")),
            );
        }
        Ok(records)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lsa_durable_confirmation_record_round_trips_and_is_listed() {
        use nos_north::commands::ServiceRequest as R;
        let record = ConfirmationRecord {
            token: "tok/é 1".to_owned(),
            user: "alice".to_owned(),
            session_bound: false,
            deadline_ms: 1_700_000_000_123,
            message: "commit".to_owned(),
            undo: vec![
                vec![
                    R::Delete {
                        point: "p".to_owned(),
                        key: "k".to_owned(),
                    },
                    R::Create {
                        point: "p".to_owned(),
                        data_xml: "<a/>".to_owned(),
                    },
                ],
                vec![R::Modify {
                    point: "q".to_owned(),
                    key: "k2".to_owned(),
                    data_xml: "<b/>".to_owned(),
                }],
            ],
        };
        let bytes = record.encode().expect("encode");
        assert_eq!(ConfirmationRecord::decode(&bytes).expect("decode"), record);
        assert!(ConfirmationRecord::decode(&bytes[..bytes.len() - 1]).is_err());
        let store = ConfirmationStore::new(store());
        store.save(&record).expect("save");
        let all = store.load_all().expect("list");
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].as_ref().expect("record"), &record);
        store.remove(&record.token).expect("remove");
        assert!(store.load_all().expect("list").is_empty());
    }

    fn store() -> Arc<Store> {
        Arc::new(Store::in_memory().expect("in-memory store"))
    }

    #[test]
    fn lsa_durable_job_record_round_trips() {
        let job = JobRecord {
            author: "alice".to_owned(),
            message: "commit-queued label x".to_owned(),
            targets: vec![
                ("r1".to_owned(), vec![1, 2, 3]),
                ("r2".to_owned(), Vec::new()),
            ],
            previous: vec![("r1".to_owned(), vec![9])],
            annexes: vec![
                ("service/memory/a".to_owned(), Some(vec![4, 5])),
                ("service/data/a".to_owned(), None),
            ],
        };
        let bytes = job.encode().expect("encode");
        assert_eq!(JobRecord::decode(&bytes).expect("decode"), job);
    }

    #[test]
    fn lsa_durable_corrupt_records_are_refused() {
        let outcome = OutcomeRecord {
            previous: vec![("r1".to_owned(), vec![1, 2, 3])],
            failed: vec![("r2".to_owned(), "refused".to_owned())],
            annexes_previous: vec![
                ("service/memory/a".to_owned(), Some(vec![7])),
                ("service/data/a".to_owned(), None),
            ],
        };
        let bytes = outcome.encode().expect("encode");
        assert_eq!(OutcomeRecord::decode(&bytes).expect("decode"), outcome);
        assert!(OutcomeRecord::decode(&bytes[..bytes.len() - 1]).is_err());
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(OutcomeRecord::decode(&longer).is_err());
        // A count larger than the bytes that follow is refused before any allocation.
        let mut huge = OUTCOME_TAG.to_vec();
        huge.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(OutcomeRecord::decode(&huge).is_err());
        assert!(JobRecord::decode(&bytes).is_err(), "another tag");
    }

    #[test]
    fn lsa_durable_outcomes_are_bounded_and_the_job_goes_with_the_outcome() {
        let lower = LowerStore::new(store());
        let job = JobRecord {
            author: "a".to_owned(),
            message: "m".to_owned(),
            targets: Vec::new(),
            previous: Vec::new(),
            annexes: Vec::new(),
        };
        lower.save_job(7, &job).expect("save job");
        assert_eq!(lower.job_transactions().expect("jobs"), vec![7]);
        for item in 1..=u64::try_from(OUTCOMES_MAX).expect("bound") + 5 {
            let drop_job = (item == 1).then_some(7);
            lower
                .save_outcome(item, &OutcomeRecord::default(), drop_job)
                .expect("save outcome");
        }
        assert!(lower.load_job(7).expect("load job").is_none());
        assert!(lower.load_outcome(1).expect("old outcome").is_none());
        assert!(lower.load_outcome(6).expect("kept outcome").is_some());
    }

    #[test]
    fn lsa_durable_labels_survive_a_new_table_on_the_same_store() {
        let store = store();
        let first = DurableLabels::new(Arc::clone(&store), LOWER_SPACE);
        assert_eq!(first.lookup("alice", "l1").expect("lookup"), None);
        first.remember("alice", "l1", 4).expect("remember");
        assert_eq!(first.lookup("alice", "l1").expect("lookup"), Some(4));
        assert_eq!(first.lookup("bob", "l1").expect("lookup"), None);
        let second = DurableLabels::new(store, LOWER_SPACE);
        assert_eq!(second.lookup("alice", "l1").expect("lookup"), Some(4));
    }
}
