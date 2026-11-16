//! Journal durable des entrées Raft et machine d'états du magasin.

use std::{
    collections::BTreeMap,
    path::Path,
    sync::{Arc, Mutex},
};

use nos_yang::context::SchemaFingerprint;
use redb::{ReadableDatabase, ReadableTable};

const MEMORY_CAP_J8: usize = 570_425_344;
const EXTENSION_CAP: usize = 4_194_304;

use crate::{
    errors::StorageError,
    format::SchemasProvider,
    engine::{
        DeviceChange, ReplicatedWrite, Store, NewCommit, CommitNumber,
        Operation, ApplicationResult,
    },
    replication::PairConfigure,
};

openraft::declare_raft_types!(
    /// Configuration des types utilisés par le journal `openraft`.
    pub TypeConfigNos:
        D = Vec<u8>,
        R = Vec<u8>,
        NodeId = u64,
        Node = openraft::BasicNode,
        SnapshotData = std::io::Cursor<Vec<u8>>,
);

/// Entrée déterministe appliquée par tous les membres dans le même ordre.
#[derive(Debug, Clone)]
pub enum ReplicatedEntry {
    /// Entrée sans changement métier, mais qui avance le journal appliqué.
    Empty,
    /// Configuration de la liste des membres de la grappe.
    Join {
        /// Ensemble ordonné des membres configurés.
        members: Vec<PairConfigure>,
    },
    /// Commit du magasin et opérations auxiliaires atomiques.
    Write(ReplicatedWrite),
    /// Activation d'une version de protocole.
    ProtocolActivation(u16),
    /// Activation ou désactivation de la lecture seule.
    ReadOnly(bool),
    /// Extension réservée aux versions ultérieures.
    Scope {
        /// Version minimale nécessaire pour décoder la charge utile.
        version_min: u16,
        /// Données opaques bornées de l'extension.
        data: Vec<u8>,
    },
}

fn convert_changes(
    changes: Vec<crate::format::RecordedChange>,
) -> Vec<DeviceChange> {
    changes
        .into_iter()
        .map(|c| match c {
            crate::format::RecordedChange::Record { device, record } => {
                DeviceChange::Record { device, record }
            }
            crate::format::RecordedChange::Config {
                device,
                base,
                difference,
                ..
            } => DeviceChange::Config {
                device,
                base,
                difference,
            },
        })
        .collect()
}

/// Encode une entrée avec version, longueur et CRC-32 déterministes.
pub fn encode_replicated_entry(entry: &ReplicatedEntry) -> Result<Vec<u8>, StorageError> {
    let mut body = Vec::new();
    match entry {
        ReplicatedEntry::Empty => body.push(0),
        ReplicatedEntry::Join { members } => {
            if members.len() > 5 {
                return Err(StorageError::InsufficientSpace {
                    message: "une adhésion Raft dépasse cinq membres".to_owned(),
                });
            }
            body.push(1);
            write_u32(&mut body, members.len())?;
            for p in members {
                write_u64(&mut body, p.id);
                write_text(&mut body, &p.address)?;
                write_text(&mut body, &p.name)?;
            }
        }
        ReplicatedEntry::Write(e) => {
            if e.audit.len() > crate::audit::BATCH_MAX {
                return Err(StorageError::InsufficientSpace {
                    message: "lot d'audit répliqué supérieur à LOT_MAX".to_owned(),
                });
            }
            body.push(2);
            let entry = crate::format::LogEntry {
                index: 1,
                term: 0,
                commit: crate::format::RecordedCommit::from_commit(&e.commit),
            };
            let annexes = e
                .auxiliaries
                .iter()
                .map(|op| crate::format::RecordedAnnex {
                    key: format!("{}/{}", op.space, op.key),
                    bytes: op.value.clone(),
                })
                .collect::<Vec<_>>();
            let log = crate::format::encode_entry_with_annexes(&entry, &annexes)?;
            write_bytes(&mut body, &log)?;
            write_u32(&mut body, e.auxiliaries.len())?;
            for op in &e.auxiliaries {
                write_text(&mut body, &op.space)?;
                write_text(&mut body, &op.key)?;
                write_option_u64(&mut body, op.expected_version);
            }
            write_u32(&mut body, e.audit.len())?;
            let mut total_audit = 0usize;
            for audit_entry in &e.audit {
                let raw = crate::engine::encode_audit_entry(audit_entry)?;
                total_audit = total_audit.checked_add(raw.len()).ok_or_else(|| {
                    StorageError::InsufficientSpace {
                        message: "taille totale de l'audit répliqué débordée".to_owned(),
                    }
                })?;
                if total_audit > crate::audit::AUDIT_BATCH_MAX_BYTES {
                    return Err(StorageError::InsufficientSpace {
                        message: "audit répliqué supérieur à LOT_AUDIT_MAX_OCTETS".to_owned(),
                    });
                }
                write_bytes(&mut body, &raw)?;
            }
        }
        ReplicatedEntry::ProtocolActivation(v) => {
            body.push(3);
            body.extend_from_slice(&v.to_le_bytes());
        }
        ReplicatedEntry::ReadOnly(b) => {
            body.push(4);
            body.push(u8::from(*b));
        }
        ReplicatedEntry::Scope {
            version_min,
            data,
        } => {
            if data.len() > EXTENSION_CAP {
                return Err(StorageError::InsufficientSpace {
                    message: "extension Raft supérieure à 4 Mio".to_owned(),
                });
            }
            body.push(5);
            body.extend_from_slice(&version_min.to_le_bytes());
            write_bytes(&mut body, data)?;
        }
    }
    let size = u32::try_from(body.len()).map_err(|_| StorageError::InsufficientSpace {
        message: "charge Raft trop volumineuse".to_owned(),
    })?;
    if body.len() > MEMORY_CAP_J8 {
        return Err(StorageError::InsufficientSpace {
            message: "entrée Raft supérieure au plafond mémoire J8".to_owned(),
        });
    }
    let mut outcome = Vec::with_capacity(body.len().saturating_add(10));
    outcome.extend_from_slice(&crate::format::VERSION_FORMAT.to_le_bytes());
    outcome.extend_from_slice(&size.to_le_bytes());
    outcome.extend_from_slice(&body);
    let crc = crate::format::checksum_control(&outcome);
    outcome.extend_from_slice(&crc.to_le_bytes());
    Ok(outcome)
}

/// Décode une entrée après contrôle des longueurs, du format et du schéma requis.
pub fn decode_replicated_entry(
    bytes: &[u8],
    schemas: &dyn SchemasProvider,
) -> Result<ReplicatedEntry, StorageError> {
    if bytes.len() > MEMORY_CAP_J8 {
        return Err(StorageError::InsufficientSpace {
            message: "entrée Raft supérieure au plafond mémoire J8".to_owned(),
        });
    }
    if bytes.len() < 10 {
        return Err(corrupted("enregistrement trop court"));
    }
    let version = u16::from_le_bytes([bytes[0], bytes[1]]);
    if version != crate::format::VERSION_FORMAT {
        return Err(StorageError::UnknownFormat {
            found_entry: version,
            expected_value: crate::format::VERSION_FORMAT,
        });
    }
    let length = u32::from_le_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]) as usize;
    if length != bytes.len().saturating_sub(10) {
        return Err(corrupted("longueur annoncée incohérente"));
    }
    let crc_pos = bytes.len() - 4;
    let crc = u32::from_le_bytes(
        bytes[crc_pos..]
            .try_into()
            .map_err(|_| corrupted("CRC tronqué"))?,
    );
    if crc != crate::format::checksum_control(&bytes[..crc_pos]) {
        return Err(corrupted("somme de contrôle invalide"));
    }
    let mut l = Reader {
        data: &bytes[6..crc_pos],
        pos: 0,
    };
    let tag = l.u8()?;
    let value = match tag {
        0 => ReplicatedEntry::Empty,
        1 => {
            let n = l.u32()? as usize;
            if n > 5 || n > l.remaining() / 12 {
                return Err(corrupted("nombre de membres supérieur aux octets restants"));
            }
            let mut members = Vec::with_capacity(n);
            for _ in 0..n {
                members.push(PairConfigure {
                    id: l.u64()?,
                    address: l.text()?,
                    name: l.text()?,
                });
            }
            ReplicatedEntry::Join { members }
        }
        2 => {
            let encoded = l.bytes()?;
            let (j, annexes) = crate::format::decode_entry_with_annexes(encoded, schemas)?;
            let n = l.u32()? as usize;
            if n > l.remaining() / 8 {
                return Err(corrupted(
                    "nombre d'opérations auxiliaires supérieur aux octets restants",
                ));
            }
            let mut auxiliaries = Vec::with_capacity(n);
            for _ in 0..n {
                auxiliaries.push(Operation {
                    space: l.text()?,
                    key: l.text()?,
                    value: None,
                    expected_version: l.option_u64()?,
                });
            }
            if auxiliaries.len() != annexes.len() {
                return Err(corrupted("nombre d'annexes auxiliaires incohérent"));
            }
            for (op, annex) in auxiliaries.iter_mut().zip(annexes) {
                let Some((space, key)) = annex.key.split_once('/') else {
                    return Err(corrupted("clé auxiliaire invalide"));
                };
                if op.space != space || op.key != key {
                    return Err(corrupted("clé auxiliaire incohérente avec l'annexe"));
                }
                op.value = annex.bytes;
            }
            let audit_count = l.u32()? as usize;
            if audit_count > crate::audit::BATCH_MAX || audit_count > l.remaining() / 4 {
                return Err(corrupted(
                    "nombre d'entrées d'audit supérieur aux octets restants",
                ));
            }
            let mut audit = Vec::with_capacity(audit_count);
            let mut total_audit = 0usize;
            for _ in 0..audit_count {
                let raw = l.bytes()?;
                let audit_entry = crate::engine::decode_audit_entry(raw)?;
                if crate::engine::encode_audit_entry(&audit_entry)? != raw {
                    return Err(corrupted("encodage d'audit non canonique"));
                }
                total_audit = total_audit
                    .checked_add(raw.len())
                    .ok_or_else(|| corrupted("taille totale de l'audit débordée"))?;
                if total_audit > crate::audit::AUDIT_BATCH_MAX_BYTES {
                    return Err(corrupted("audit supérieur à LOT_AUDIT_MAX_OCTETS"));
                }
                audit.push(audit_entry);
            }
            let changes = convert_changes(j.commit.changes);
            ReplicatedEntry::Write(ReplicatedWrite {
                commit: NewCommit {
                    author: j.commit.author,
                    message: j.commit.message,
                    timestamp: j.commit.timestamp,
                    changes,
                },
                auxiliaries,
                audit,
            })
        }
        3 => ReplicatedEntry::ProtocolActivation(l.u16()?),
        4 => ReplicatedEntry::ReadOnly(match l.u8()? {
            0 => false,
            1 => true,
            _ => return Err(corrupted("valeur booléenne invalide")),
        }),
        5 => ReplicatedEntry::Scope {
            version_min: l.u16()?,
            data: l.bytes()?.to_vec(),
        },
        _ => return Err(corrupted("type d'entrée Raft inconnu")),
    };
    if l.remaining() != 0 {
        return Err(corrupted("octets superflus après l'entrée"));
    }
    Ok(value)
}

/// Réglages du journal Raft séparé du journal historique du magasin.
#[derive(Debug, Clone, Default)]
pub struct LogOptions {
    /// Limite totale d'octets; dépassement refusé avant écriture.
    pub bytes_cap: Option<u64>,
}

/// Journal Raft persistant, distinct de la base historique du magasin.
#[derive(Debug)]
pub struct RaftLog {
    data: Mutex<LogState>,
    disk: Option<Arc<redb::Database>>,
    cap: Option<u64>,
}

#[derive(Debug, Default)]
struct LogState {
    entries: BTreeMap<u64, RaftLogEntry>,
    purge: Option<u64>,
    vote: Option<PersistentVote>,
}

const RAFT_LOG_TABLE: redb::TableDefinition<u64, &[u8]> =
    redb::TableDefinition::new("raft_journal");
const TABLE_RAFT_VOTE: redb::TableDefinition<&str, &[u8]> = redb::TableDefinition::new("raft_vote");
const TABLE_RAFT_META: redb::TableDefinition<&str, &[u8]> = redb::TableDefinition::new("raft_meta");

/// Entrée stockée avec son index et son terme Raft.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RaftLogEntry {
    /// Index Raft, à partir de 1 dans le journal persistant.
    pub index: u64,
    /// Terme de l'entrée.
    pub term: u64,
    /// Charge utile encodée et vérifiée avant décodage.
    pub load: Vec<u8>,
}

/// Vote et terme durablement enregistrés pour un membre.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PersistentVote {
    /// Terme du vote.
    pub term: u64,
    /// Identifiant du candidat, s'il y en a un.
    pub candidate: Option<u64>,
}

impl RaftLog {
    /// Ouvre ou initialise le fichier de journal Raft.
    pub fn open(path: &Path, options: LogOptions) -> Result<Self, StorageError> {
        let db = redb::Database::create(path).map_err(|e| StorageError::Io {
            path: path.to_path_buf(),
            message: e.to_string(),
        })?;
        {
            let tx = db.begin_write().map_err(|e| err_engine(e.to_string()))?;
            let _ = tx
                .open_table(RAFT_LOG_TABLE)
                .map_err(|e| err_engine(e.to_string()))?;
            let _ = tx
                .open_table(TABLE_RAFT_VOTE)
                .map_err(|e| err_engine(e.to_string()))?;
            let _ = tx
                .open_table(TABLE_RAFT_META)
                .map_err(|e| err_engine(e.to_string()))?;
            tx.commit().map_err(|e| err_engine(e.to_string()))?;
        }
        let mut state = LogState::default();
        let mut load_bytes = 0u64;
        {
            let tx = db.begin_read().map_err(|e| err_engine(e.to_string()))?;
            let table = tx
                .open_table(RAFT_LOG_TABLE)
                .map_err(|e| err_engine(e.to_string()))?;
            for row in table.iter().map_err(|e| err_engine(e.to_string()))? {
                let (k, v) = row.map_err(|e| err_engine(e.to_string()))?;
                let bytes = v.value();
                load_bytes = load_bytes
                    .checked_add(bytes.len() as u64)
                    .ok_or_else(|| corrupted("taille totale du journal débordée"))?;
                if load_bytes > MEMORY_CAP_J8 as u64
                    || options
                        .bytes_cap
                        .is_some_and(|cap| load_bytes > cap)
                {
                    return Err(StorageError::InsufficientSpace {
                        message: "journal Raft existant supérieur au plafond configuré".to_owned(),
                    });
                }
                if bytes.len() < 8 {
                    return Err(corrupted("entrée persistée trop courte"));
                }
                let term = u64::from_le_bytes(
                    bytes[..8]
                        .try_into()
                        .map_err(|_| corrupted("terme tronqué"))?,
                );
                state.entries.insert(
                    k.value(),
                    RaftLogEntry {
                        index: k.value(),
                        term: term,
                        load: bytes[8..].to_vec(),
                    },
                );
            }
            let mt = tx
                .open_table(TABLE_RAFT_META)
                .map_err(|e| err_engine(e.to_string()))?;
            if let Some(v) = mt.get("purge").map_err(|e| err_engine(e.to_string()))? {
                let b = v.value();
                if b.len() == 8 {
                    state.purge = Some(u64::from_le_bytes(
                        b.try_into()
                            .map_err(|_| corrupted("métadonnée purge invalide"))?,
                    ));
                }
            }
            let vt = tx
                .open_table(TABLE_RAFT_VOTE)
                .map_err(|e| err_engine(e.to_string()))?;
            if let Some(v) = vt.get("vote").map_err(|e| err_engine(e.to_string()))? {
                let b = v.value();
                if b.len() == 17 {
                    let term = u64::from_le_bytes(
                        b[..8].try_into().map_err(|_| corrupted("vote invalide"))?,
                    );
                    let candidate_short = u64::from_le_bytes(
                        b[9..17].try_into().map_err(|_| corrupted("vote invalide"))?,
                    );
                    state.vote = Some(PersistentVote {
                        term: term,
                        candidate: if b[8] == 1 { Some(candidate_short) } else { None },
                    });
                }
            }
        }
        Ok(Self {
            data: Mutex::new(state),
            disk: Some(Arc::new(db)),
            cap: options.bytes_cap,
        })
    }
    /// Crée un journal Raft sans durabilité, principalement pour les tests.
    pub fn in_memory(_options: LogOptions) -> Self {
        Self {
            data: Mutex::new(LogState::default()),
            disk: None,
            cap: _options.bytes_cap,
        }
    }

    /// Ajoute atomiquement une entrée contiguë; l'index attendu est dernier + 1 (premier = 1).
    pub fn add(&self, entries: &[RaftLogEntry]) -> Result<(), StorageError> {
        if entries.len() > 10_000 {
            return Err(StorageError::InsufficientSpace {
                message: "ajout Raft supérieur à 10 000 entrées".to_owned(),
            });
        }
        let mut state = self.data.lock().unwrap_or_else(|p| p.into_inner());
        let mut expected = state
            .entries
            .last_key_value()
            .map_or(state.purge.unwrap_or(0).saturating_add(1), |(i, _)| {
                i.saturating_add(1)
            });
        for e in entries {
            if e.load.len() > u32::MAX as usize || e.load.len() > MEMORY_CAP_J8 {
                return Err(StorageError::InsufficientSpace {
                    message: "charge d'entrée Raft supérieure à la limite".to_owned(),
                });
            }
            if e.index != expected {
                return Err(corrupted("index Raft non contigu"));
            }
            expected = expected.saturating_add(1);
        }
        let total = state
            .entries
            .values()
            .fold(0u64, |a, e| a.saturating_add(e.load.len() as u64 + 16))
            .saturating_add(
                entries
                    .iter()
                    .fold(0u64, |a, e| a.saturating_add(e.load.len() as u64 + 16)),
            );
        if self.cap.is_some_and(|p| total > p) {
            return Err(StorageError::InsufficientSpace {
                message: "plafond du journal Raft atteint".to_owned(),
            });
        }
        if let Some(db) = &self.disk {
            let tx = db.begin_write().map_err(|e| err_engine(e.to_string()))?;
            {
                let mut table = tx
                    .open_table(RAFT_LOG_TABLE)
                    .map_err(|e| err_engine(e.to_string()))?;
                for e in entries {
                    let mut b = e.term.to_le_bytes().to_vec();
                    b.extend_from_slice(&e.load);
                    table
                        .insert(e.index, b.as_slice())
                        .map_err(|e| err_engine(e.to_string()))?;
                }
            }
            tx.commit().map_err(|e| err_engine(e.to_string()))?;
        }
        for e in entries {
            state.entries.insert(e.index, e.clone());
        }
        Ok(())
    }
    /// Lit l'intervalle semi-ouvert `[start, end)` dans l'ordre croissant.
    pub fn read(&self, start: u64, end: u64) -> Result<Vec<RaftLogEntry>, StorageError> {
        let s = self.data.lock().unwrap_or_else(|p| p.into_inner());
        Ok(s.entries
            .range(start..end)
            .map(|(_, e)| e.clone())
            .collect())
    }
    /// Supprime atomiquement les entrées strictement après `index`.
    pub fn truncate_after(&self, index: u64) -> Result<(), StorageError> {
        let mut s = self.data.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(db) = &self.disk {
            let tx = db.begin_write().map_err(|e| err_engine(e.to_string()))?;
            {
                let mut t = tx
                    .open_table(RAFT_LOG_TABLE)
                    .map_err(|e| err_engine(e.to_string()))?;
                let keys = t
                    .iter()
                    .map_err(|e| err_engine(e.to_string()))?
                    .map(|r| {
                        r.map(|(k, _)| k.value())
                            .map_err(|e| err_engine(e.to_string()))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                for k in keys.into_iter().filter(|k| *k > index) {
                    t.remove(k).map_err(|e| err_engine(e.to_string()))?;
                }
            }
            tx.commit().map_err(|e| err_engine(e.to_string()))?;
        }
        s.entries.retain(|i, _| *i <= index);
        Ok(())
    }
    /// Purge les entrées jusqu'à `index` inclus et conserve durablement le dernier index purgé.
    pub fn purge_until(&self, index: u64) -> Result<(), StorageError> {
        let mut s = self.data.lock().unwrap_or_else(|p| p.into_inner());
        let purge = s.purge.unwrap_or(0).max(index);
        if let Some(db) = &self.disk {
            let tx = db.begin_write().map_err(|e| err_engine(e.to_string()))?;
            {
                let mut t = tx
                    .open_table(RAFT_LOG_TABLE)
                    .map_err(|e| err_engine(e.to_string()))?;
                let keys = t
                    .iter()
                    .map_err(|e| err_engine(e.to_string()))?
                    .map(|r| {
                        r.map(|(k, _)| k.value())
                            .map_err(|e| err_engine(e.to_string()))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                for k in keys.into_iter().filter(|k| *k <= purge) {
                    t.remove(k).map_err(|e| err_engine(e.to_string()))?;
                }
            }
            {
                let mut t = tx
                    .open_table(TABLE_RAFT_META)
                    .map_err(|e| err_engine(e.to_string()))?;
                t.insert("purge", purge.to_le_bytes().as_slice())
                    .map_err(|e| err_engine(e.to_string()))?;
            }
            tx.commit().map_err(|e| err_engine(e.to_string()))?;
        }
        s.entries.retain(|i, _| *i > purge);
        s.purge = Some(purge);
        Ok(())
    }
    /// Enregistre atomiquement le vote et son terme avant de répondre au candidat.
    pub fn record_vote(&self, vote: PersistentVote) -> Result<(), StorageError> {
        let mut s = self.data.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(old) = s.vote
            && (vote.term < old.term
                || (vote.term == old.term
                    && old.candidate.is_some()
                    && old.candidate != vote.candidate))
        {
            return Err(corrupted(
                "vote qui recule ou candidat différent dans le même terme",
            ));
        }
        if let Some(db) = &self.disk {
            let tx = db.begin_write().map_err(|e| err_engine(e.to_string()))?;
            {
                let mut t = tx
                    .open_table(TABLE_RAFT_VOTE)
                    .map_err(|e| err_engine(e.to_string()))?;
                let mut b = vote.term.to_le_bytes().to_vec();
                b.push(u8::from(vote.candidate.is_some()));
                b.extend_from_slice(&vote.candidate.unwrap_or(0).to_le_bytes());
                t.insert("vote", b.as_slice())
                    .map_err(|e| err_engine(e.to_string()))?;
            }
            tx.commit().map_err(|e| err_engine(e.to_string()))?;
        }
        s.vote = Some(vote);
        Ok(())
    }
    /// Relit le vote et le terme persistants, ou `None` si aucun vote n'a été fait.
    pub fn read_vote(&self) -> Result<Option<PersistentVote>, StorageError> {
        Ok(self.data.lock().unwrap_or_else(|p| p.into_inner()).vote)
    }
    /// Rend le dernier index présent, y compris l'index purgé s'il est supérieur.
    pub fn last_index(&self) -> Result<Option<u64>, StorageError> {
        let s = self.data.lock().unwrap_or_else(|p| p.into_inner());
        Ok(s.entries.last_key_value().map(|(i, _)| *i).or(s.purge))
    }
    /// Rend l'index inclus purgé le plus récent.
    pub fn last_index_purge(&self) -> Result<Option<u64>, StorageError> {
        Ok(self.data.lock().unwrap_or_else(|p| p.into_inner()).purge)
    }
}

fn corrupted(reason: &str) -> StorageError {
    StorageError::Corrupted {
        table: "raft_journal".to_owned(),
        key: "entrée".to_owned(),
        reason: reason.to_owned(),
    }
}
fn entry_kind(entry: &ReplicatedEntry) -> &'static str {
    match entry {
        ReplicatedEntry::Empty => "vide",
        ReplicatedEntry::Join { .. } => "adhesion",
        ReplicatedEntry::Write(_) => "ecriture",
        ReplicatedEntry::ProtocolActivation(_) => "activation-protocole",
        ReplicatedEntry::ReadOnly(_) => "lecture-seule",
        ReplicatedEntry::Scope { .. } => "etendue",
    }
}
fn err_engine(message: String) -> StorageError {
    StorageError::Engine { message }
}
fn write_u32(b: &mut Vec<u8>, n: usize) -> Result<(), StorageError> {
    let n = u32::try_from(n).map_err(|_| StorageError::InsufficientSpace {
        message: "liste Raft trop longue".to_owned(),
    })?;
    b.extend_from_slice(&n.to_le_bytes());
    Ok(())
}
fn write_u64(b: &mut Vec<u8>, n: u64) {
    b.extend_from_slice(&n.to_le_bytes());
}
fn write_text(b: &mut Vec<u8>, s: &str) -> Result<(), StorageError> {
    write_bytes(b, s.as_bytes())
}
fn write_bytes(b: &mut Vec<u8>, s: &[u8]) -> Result<(), StorageError> {
    write_u32(b, s.len())?;
    b.extend_from_slice(s);
    Ok(())
}
fn write_option_u64(b: &mut Vec<u8>, n: Option<u64>) {
    b.push(u8::from(n.is_some()));
    write_u64(b, n.unwrap_or(0));
}
struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}
impl Reader<'_> {
    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }
    fn reads(&mut self, n: usize) -> Result<&[u8], StorageError> {
        if n > self.remaining() {
            return Err(corrupted("champ tronqué"));
        }
        let start = self.pos;
        self.pos += n;
        Ok(&self.data[start..self.pos])
    }
    fn u8(&mut self) -> Result<u8, StorageError> {
        Ok(self.reads(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, StorageError> {
        Ok(u16::from_le_bytes(
            self.reads(2)?
                .try_into()
                .map_err(|_| corrupted("u16 tronqué"))?,
        ))
    }
    fn u32(&mut self) -> Result<u32, StorageError> {
        Ok(u32::from_le_bytes(
            self.reads(4)?
                .try_into()
                .map_err(|_| corrupted("u32 tronqué"))?,
        ))
    }
    fn u64(&mut self) -> Result<u64, StorageError> {
        Ok(u64::from_le_bytes(
            self.reads(8)?
                .try_into()
                .map_err(|_| corrupted("u64 tronqué"))?,
        ))
    }
    fn bytes(&mut self) -> Result<&[u8], StorageError> {
        let n = self.u32()? as usize;
        self.reads(n)
    }
    fn text(&mut self) -> Result<String, StorageError> {
        String::from_utf8(self.bytes()?.to_vec()).map_err(|_| corrupted("texte non UTF-8"))
    }
    fn option_u64(&mut self) -> Result<Option<u64>, StorageError> {
        let present = self.u8()?;
        let value = self.u64()?;
        match present {
            0 => Ok(None),
            1 => Ok(Some(value)),
            _ => Err(corrupted("option u64 invalide")),
        }
    }
}

/// Machine qui traduit chaque index Raft en exactement un commit du magasin.
pub struct StateMachine {
    store: Arc<Store>,
    schemas: Arc<dyn SchemasProvider>,
    offset: u64,
    protocole: Mutex<u16>,
}

impl StateMachine {
    /// Construit une machine d'états pour le magasin et son fournisseur de schémas.
    pub fn new_value(store: Arc<Store>, schemas: Arc<dyn SchemasProvider>) -> Self {
        Self {
            store,
            schemas,
            offset: 0,
            protocole: Mutex::new(1),
        }
    }
    /// Reprend avec le décalage relu dans les métadonnées persistantes du journal Raft.
    pub fn new_with_offset(
        store: Arc<Store>,
        schemas: Arc<dyn SchemasProvider>,
        offset: u64,
    ) -> Self {
        Self {
            store,
            schemas,
            offset,
            protocole: Mutex::new(1),
        }
    }
    /// Applique l'entrée une fois; un index déjà appliqué est idempotent.
    pub fn apply(
        &self,
        index_raft: u64,
        entry: &ReplicatedEntry,
    ) -> Result<ApplicationResult, StorageError> {
        let number_value = index_raft
            .checked_add(self.offset)
            .and_then(|n| n.checked_add(1))
            .ok_or_else(|| corrupted("débordement de l'index appliqué"))?;
        let last = self.store.last_commit()?.map_or(0, |n| n.0);
        if last >= number_value {
            return Ok(ApplicationResult::AlreadyApplicable);
        }
        let expected = if last == 0 {
            self.offset.saturating_add(1)
        } else {
            last.saturating_add(1)
        };
        if number_value != expected {
            return Err(StorageError::Engine {
                message: format!(
                    "trou dans les index appliqués : attendu {expected}, reçu {number_value}"
                ),
            });
        }
        if let ReplicatedEntry::Scope { version_min, .. } = entry {
            let active = *self.protocole.lock().unwrap_or_else(|p| p.into_inner());
            if *version_min > active {
                return Err(StorageError::ProtocolVersion {
                    local: active,
                    remote: *version_min,
                });
            }
        }
        if let ReplicatedEntry::ProtocolActivation(v) = entry {
            let active = *self.protocole.lock().unwrap_or_else(|p| p.into_inner());
            if *v < active {
                return Err(StorageError::ProtocolVersion {
                    local: active,
                    remote: *v,
                });
            }
        }
        let writing = match entry {
            ReplicatedEntry::Write(e) => e.clone(),
            other => ReplicatedWrite {
                commit: NewCommit {
                    author: "raft".to_owned(),
                    message: format!("raft : {}", entry_kind(other)),
                    timestamp: crate::engine::Timestamp(0),
                    changes: Vec::new(),
                },
                auxiliaries: Vec::new(),
                audit: Vec::new(),
            },
        };
        self.store
            .apply_replicated_entry(CommitNumber(number_value), &writing)?;
        if let ReplicatedEntry::ProtocolActivation(v) = entry {
            let mut active = self.protocole.lock().unwrap_or_else(|p| p.into_inner());
            *active = *v;
        }
        if let ReplicatedEntry::ReadOnly(v) = entry {
            self.store.define_read_only(*v);
        }
        Ok(ApplicationResult::WasApplied)
    }
    /// Installe un flux complet seulement s'il prolonge le préfixe local, en une transaction atomique.
    pub fn install_snapshot(&self, flow: SnapshotFlow) -> Result<(), StorageError> {
        if flow.version_format != crate::format::VERSION_FORMAT {
            return Err(StorageError::SnapshotInvalid {
                reason: "version de format inconnue".to_owned(),
            });
        }
        if flow.last_applied.0 < flow.offset {
            return Err(StorageError::SnapshotInvalid {
                reason: "décalage incohérent avec dernier_applique".to_owned(),
            });
        }
        let mut records = Vec::new();
        let mut flow_bytes = 0usize;
        for chunk in &flow.chunks {
            if chunk.len() > 8 * 1024 * 1024 {
                return Err(StorageError::SnapshotInvalid {
                    reason: "morceau supérieur à 8 Mio".to_owned(),
                });
            }
            let mut pos = 0usize;
            while pos < chunk.len() {
                if chunk.len() - pos < 4 {
                    return Err(StorageError::SnapshotInvalid {
                        reason: "longueur tronquée".to_owned(),
                    });
                }
                let n = u32::from_le_bytes(
                    chunk[pos..pos + 4]
                        .try_into()
                        .map_err(|_| corrupted("longueur tronquée"))?,
                ) as usize;
                pos += 4;
                if n > chunk.len() - pos {
                    return Err(StorageError::SnapshotInvalid {
                        reason: "entrée tronquée".to_owned(),
                    });
                }
                flow_bytes = flow_bytes.checked_add(n).ok_or_else(|| {
                    StorageError::SnapshotInvalid {
                        reason: "taille totale du flux débordée".to_owned(),
                    }
                })?;
                if flow_bytes > MEMORY_CAP_J8 {
                    return Err(StorageError::SnapshotInvalid {
                        reason: "flux supérieur au plafond mémoire J8".to_owned(),
                    });
                }
                records.push(chunk[pos..pos + n].to_vec());
                pos += n;
                if records.len() > 1_000_000 {
                    return Err(StorageError::SnapshotInvalid {
                        reason: "instantané trop grand".to_owned(),
                    });
                }
            }
        }
        if flow.last_applied.0 != records.len() as u64 {
            return Err(StorageError::SnapshotInvalid {
                reason: "index final incohérent".to_owned(),
            });
        }
        let mut decoded_items = Vec::with_capacity(records.len());
        for (i, bytes) in records.iter().enumerate() {
            let (entry, annexes) =
                crate::format::decode_entry_with_annexes(bytes, self.schemas.as_ref()).map_err(
                    |e| StorageError::SnapshotInvalid {
                        reason: e.to_string(),
                    },
                )?;
            if entry.index != i as u64 + 1 {
                return Err(StorageError::SnapshotInvalid {
                    reason: "trou dans les index du flux".to_owned(),
                });
            }
            let mut auxiliaries = Vec::with_capacity(annexes.len());
            for a in annexes {
                let Some((space, key)) = a.key.split_once('/') else {
                    return Err(StorageError::SnapshotInvalid {
                        reason: "clé auxiliaire sans espace".to_owned(),
                    });
                };
                auxiliaries.push(Operation {
                    space: space.to_owned(),
                    key: key.to_owned(),
                    value: a.bytes,
                    expected_version: None,
                });
            }
            decoded_items.push(ReplicatedWrite {
                commit: NewCommit {
                    author: entry.commit.author,
                    message: entry.commit.message,
                    timestamp: entry.commit.timestamp,
                    changes: convert_changes(entry.commit.changes),
                },
                auxiliaries,
                audit: Vec::new(),
            });
        }
        let local = self.store.read_raw_log()?;
        if local.len() > records.len()
            || local
                .iter()
                .enumerate()
                .any(|(i, (_, bytes))| records.get(i) != Some(bytes))
        {
            return Err(StorageError::SnapshotInvalid {
                reason: "le magasin local diverge du préfixe".to_owned(),
            });
        }
        if local.len() < decoded_items.len() {
            self.store.apply_replicated_batch(
                CommitNumber(local.len() as u64 + 1),
                &decoded_items[local.len()..],
            )?;
        }
        Ok(())
    }
}

/// Flux borné d'entrées historiques utilisé comme instantané Raft.
#[derive(Debug, Clone)]
pub struct SnapshotFlow {
    /// Version d'encodage du flux.
    pub version_format: u16,
    /// Décalage entre index Raft et numéro de commit.
    pub offset: u64,
    /// Dernier numéro de commit présent dans le flux.
    pub last_applied: CommitNumber,
    /// Morceaux déterministes, chacun limité à 8 Mio.
    pub chunks: Vec<Vec<u8>>,
}

/// Fabrique un instantané à partir du journal appliqué du magasin.
#[derive(Debug)]
pub struct SnapshotBuilder {
    store: Arc<Store>,
    offset: u64,
}

impl SnapshotBuilder {
    /// Associe le journal métier et le décalage persistant à sérialiser dans le flux.
    pub fn new(store: Arc<Store>, offset: u64) -> Self {
        Self { store, offset }
    }
    /// Construit le flux jusqu'au dernier commit appliqué sans trou.
    pub fn build(&self) -> Result<SnapshotFlow, StorageError> {
        let mut chunks = Vec::new();
        let mut current = Vec::new();
        let mut counter = 0usize;
        for (_, bytes) in self.store.read_raw_log()? {
            let size = bytes.len().saturating_add(4);
            if !current.is_empty()
                && (counter >= 1000 || current.len().saturating_add(size) > 8 * 1024 * 1024)
            {
                chunks.push(std::mem::take(&mut current));
                counter = 0;
            }
            let n = u32::try_from(bytes.len()).map_err(|_| StorageError::InsufficientSpace {
                message: "entrée trop grande pour un instantané".to_owned(),
            })?;
            current.extend_from_slice(&n.to_le_bytes());
            current.extend_from_slice(&bytes);
            counter += 1;
        }
        if !current.is_empty() {
            chunks.push(current);
        }
        let last = self.store.last_commit()?.map_or(0, |n| n.0);
        Ok(SnapshotFlow {
            version_format: crate::format::VERSION_FORMAT,
            offset: self.offset,
            last_applied: CommitNumber(last),
            chunks,
        })
    }
}

/// Empreintes présentes dans une entrée pour la validation de décodage.
#[derive(Debug, Clone)]
pub struct EntryFingerprints {
    /// Schéma utilisé par la configuration écrite.
    pub schema: SchemaFingerprint,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context() -> Arc<nos_yang::context::YangContext> {
        Arc::new(
            nos_yang::context::ContextBuilder::new()
                .compile()
                .expect("contexte de test"),
        )
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn codec_encodes_join_auxiliary_and_config() {
        let member = PairConfigure {
            id: 9,
            address: "node:7000".to_owned(),
            name: "node".to_owned(),
        };
        let join = ReplicatedEntry::Join {
            members: vec![member.clone()],
        };
        let bytes = encode_replicated_entry(&join).expect("encoder adhésion");
        let decoded = decode_replicated_entry(&bytes, &context()).expect("décoder adhésion");
        assert!(
            matches!(decoded, ReplicatedEntry::Join { members } if members == vec![member])
        );

        let schema = context();
        let writing = ReplicatedEntry::Write(ReplicatedWrite {
            commit: NewCommit {
                author: "test".to_owned(),
                message: "codec".to_owned(),
                timestamp: crate::engine::Timestamp(2),
                changes: vec![DeviceChange::Config {
                    device: crate::engine::DeviceId::new("codec").expect("identifiant"),
                    base: None,
                    difference: nos_data::diff::Difference::empty(Arc::clone(&schema)),
                }],
            },
            auxiliaries: vec![Operation {
                space: "file".to_owned(),
                key: "42".to_owned(),
                value: Some(vec![4, 2]),
                expected_version: Some(3),
            }],
            audit: Vec::new(),
        });
        let bytes = encode_replicated_entry(&writing).expect("encoder écriture");
        let decoded = decode_replicated_entry(&bytes, &schema).expect("décoder écriture");
        assert_eq!(
            std::mem::discriminant(&decoded),
            std::mem::discriminant(&writing)
        );
        let ReplicatedEntry::Write(e) = decoded else {
            return;
        };
        assert_eq!(e.auxiliaries[0].space, "file");
        assert_eq!(e.auxiliaries[0].key, "42");
        assert_eq!(e.auxiliaries[0].expected_version, Some(3));
        assert_eq!(
            encode_replicated_entry(&ReplicatedEntry::Write(e)).expect("réencoder"),
            bytes
        );
    }

    // exigence: NSO-HA-REPLICATION-01
    #[test]
    fn log_in_memory_truncated_and_refuses_inconsistent_vote() {
        let log = RaftLog::in_memory(LogOptions::default());
        let load = encode_replicated_entry(&ReplicatedEntry::Empty).expect("charge vide");
        let entries = (1..=4)
            .map(|index| RaftLogEntry {
                index,
                term: 1,
                load: load.clone(),
            })
            .collect::<Vec<_>>();
        assert!(log.add(&entries).is_ok());
        assert!(log.truncate_after(2).is_ok());
        assert_eq!(log.last_index().expect("dernier index"), Some(2));
        assert!(
            log
                .add(&[RaftLogEntry {
                    index: 4,
                    term: 2,
                    load
                }])
                .is_err()
        );
        assert!(
            log
                .record_vote(PersistentVote {
                    term: 3,
                    candidate: Some(1)
                })
                .is_ok()
        );
        assert!(
            log
                .record_vote(PersistentVote {
                    term: 3,
                    candidate: Some(2)
                })
                .is_err()
        );
        assert_eq!(log.last_index_purge().expect("index purgé"), None);
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn decode_refuses_crc_and_boolean_out_of_domain() {
        let mut bytes = encode_replicated_entry(&ReplicatedEntry::Empty).expect("entrée vide");
        bytes[6] = 77;
        let end = bytes.len() - 4;
        let crc = crate::format::checksum_control(&bytes[..end]);
        bytes[end..].copy_from_slice(&crc.to_le_bytes());
        assert!(matches!(
            decode_replicated_entry(&bytes, &context()),
            Err(StorageError::Corrupted { .. })
        ));

        let mut bool_invalid = encode_replicated_entry(&ReplicatedEntry::ReadOnly(true))
            .expect("entrée lecture seule");
        bool_invalid[7] = 2;
        let end = bool_invalid.len() - 4;
        let crc = crate::format::checksum_control(&bool_invalid[..end]);
        bool_invalid[end..].copy_from_slice(&crc.to_le_bytes());
        assert!(matches!(
            decode_replicated_entry(&bool_invalid, &context()),
            Err(StorageError::Corrupted { .. })
        ));
    }

    fn create_audit_entry(
        index: u64,
        previous_entry: crate::audit::Fingerprint,
        user: &str,
        commit: Option<CommitNumber>,
    ) -> crate::audit::AuditEntry {
        let actor = crate::audit::ActorIdentity::new_value(
            user,
            crate::audit::EntryListener::Restconf,
        )
        .expect("acteur")
        .with_address("192.0.2.10".parse().ok())
        .with_session("sess-9")
        .expect("session");
        let mut evnt = crate::audit::AuditEvent::new(
            crate::engine::Timestamp(42),
            actor,
            crate::audit::EventKind::Commit,
        );
        evnt.transaction = Some("tx-7".to_owned());
        evnt.trace = Some("0123456789abcdef0123456789abcdef".to_owned());
        evnt.commit = commit;
        evnt.paths.push(crate::audit::TouchPath {
            device: Some(crate::engine::DeviceId::new("pe1").expect("id")),
            path: "/interfaces/interface[name='eth0']".to_owned(),
            operation: crate::audit::OperationPath::Modify,
            value: Some("up".to_owned()),
        });
        evnt.outcome = crate::audit::Outcome::Success;
        evnt.details.push("détail".to_owned());
        let mut entry = crate::audit::AuditEntry {
            index,
            event: evnt,
            fingerprint_previous: previous_entry,
            fingerprint: crate::audit::Fingerprint::ZERO,
        };
        entry.fingerprint = entry
            .fingerprint_expected(&previous_entry)
            .expect("empreinte audit");
        entry
    }

    // exigence: BRIEF-SIG-1
    #[test]
    fn codec_entry_write_with_audit_and_limits() {
        let schema = context();
        let a1 = create_audit_entry(
            1,
            crate::audit::Fingerprint::ZERO,
            "alice",
            Some(CommitNumber(1)),
        );
        let writing = ReplicatedEntry::Write(ReplicatedWrite {
            commit: NewCommit {
                author: "alice".to_owned(),
                message: "audit+aux".to_owned(),
                timestamp: crate::engine::Timestamp(42),
                changes: vec![DeviceChange::Record {
                    device: crate::engine::DeviceId::new("pe1").expect("id"),
                    record: Some(b"ok".to_vec()),
                }],
            },
            auxiliaries: vec![Operation {
                space: "file".to_owned(),
                key: "1".to_owned(),
                value: Some(b"abc".to_vec()),
                expected_version: None,
            }],
            audit: vec![a1.clone()],
        });
        let bytes = encode_replicated_entry(&writing).expect("encoder");
        let decoded = decode_replicated_entry(&bytes, &schema).expect("décoder");
        assert!(matches!(&decoded, ReplicatedEntry::Write(_)));
        let ReplicatedEntry::Write(e) = decoded else {
            return;
        };
        assert_eq!(e.audit, vec![a1]);
        assert_eq!(
            encode_replicated_entry(&ReplicatedEntry::Write(e)).expect("réencoder"),
            bytes
        );

        let corrupted_bytes = &bytes;
        let crc_pos = corrupted_bytes.len() - 4;
        // Corrompt l'octet `listener` ou une longueur dans la section audit (juste avant l'octet final des empreintes),
        // et ajoute des octets en trop après recalcul du CRC pour vérifier le rejet structurel.
        let pos_body_end = crc_pos;
        let mut invalid_body = Vec::with_capacity(corrupted_bytes.len() + 2);
        invalid_body.extend_from_slice(&corrupted_bytes[..pos_body_end]);
        invalid_body.push(0xAA);
        let new_size = (invalid_body.len() - 6) as u32;
        invalid_body[2..6].copy_from_slice(&new_size.to_le_bytes());
        let crc = crate::format::checksum_control(&invalid_body);
        invalid_body.extend_from_slice(&crc.to_le_bytes());
        assert!(matches!(
            decode_replicated_entry(&invalid_body, &schema),
            Err(StorageError::Corrupted { .. })
        ));
        // Remplace le nombre d'audits sur une écriture minimale sans allocation.
        let empty = encode_replicated_entry(&ReplicatedEntry::Write(ReplicatedWrite {
            commit: NewCommit {
                author: "a".to_owned(),
                message: "m".to_owned(),
                timestamp: crate::engine::Timestamp(1),
                changes: Vec::new(),
            },
            auxiliaries: Vec::new(),
            audit: Vec::new(),
        }))
        .expect("encoder minimal");
        let mut audit_huge = empty;
        let crc_pos = audit_huge.len() - 4;
        audit_huge[crc_pos - 4..crc_pos].copy_from_slice(&u32::MAX.to_le_bytes());
        let crc = crate::format::checksum_control(&audit_huge[..crc_pos]);
        audit_huge[crc_pos..].copy_from_slice(&crc.to_le_bytes());
        assert!(matches!(
            decode_replicated_entry(&audit_huge, &schema),
            Err(StorageError::Corrupted { .. })
        ));
    }

    // exigence: NSO-HA-REPLICATION-01
    #[test]
    fn machine_applies_audit_atomically_and_refuses_broken_chain() {
        let store = Arc::new(Store::in_memory().expect("magasin"));
        store.define_read_only(true);
        let machine = StateMachine::new_value(
            Arc::clone(&store),
            Arc::new(context()) as Arc<dyn SchemasProvider>,
        );

        let a1 = create_audit_entry(
            1,
            crate::audit::Fingerprint::ZERO,
            "alice",
            Some(CommitNumber(1)),
        );
        let a2 = create_audit_entry(2, a1.fingerprint, "bob", Some(CommitNumber(1)));
        let valid = ReplicatedEntry::Write(ReplicatedWrite {
            commit: NewCommit {
                author: "alice".to_owned(),
                message: "c1".to_owned(),
                timestamp: crate::engine::Timestamp(42),
                changes: vec![DeviceChange::Record {
                    device: crate::engine::DeviceId::new("a1").expect("id"),
                    record: Some(b"ok".to_vec()),
                }],
            },
            auxiliaries: vec![Operation {
                space: "file".to_owned(),
                key: "k".to_owned(),
                value: Some(vec![1]),
                expected_version: None,
            }],
            audit: vec![a1.clone(), a2.clone()],
        });

        assert_eq!(
            machine.apply(0, &valid).expect("application 0"),
            ApplicationResult::WasApplied
        );
        assert!(store.is_read_only());
        let audit_log = crate::audit::AuditLog::open(
            Arc::clone(&store),
            crate::audit::ConfigAudit::default(),
        )
        .expect("ouvrir audit");
        let proof = audit_log.verify_chain(None).expect("verify");
        assert_eq!(proof.last_index, 2);
        assert_eq!(proof.fingerprint_head, a2.fingerprint);

        let bad_chaining = create_audit_entry(
            3,
            crate::audit::Fingerprint::ZERO,
            "bob",
            Some(CommitNumber(2)),
        );
        let invalid = ReplicatedEntry::Write(ReplicatedWrite {
            commit: NewCommit {
                author: "bob".to_owned(),
                message: "c2".to_owned(),
                timestamp: crate::engine::Timestamp(43),
                changes: vec![DeviceChange::Record {
                    device: crate::engine::DeviceId::new("rollback-audit").expect("id"),
                    record: Some(b"ko".to_vec()),
                }],
            },
            auxiliaries: vec![Operation {
                space: "file".to_owned(),
                key: "k".to_owned(),
                value: Some(vec![2]),
                expected_version: Some(1),
            }],
            audit: vec![bad_chaining],
        });
        assert!(matches!(
            machine.apply(1, &invalid),
            Err(StorageError::Corrupted { .. })
        ));
        assert_eq!(
            store.last_commit().expect("dernier"),
            Some(CommitNumber(1))
        );
        assert_eq!(
            store
                .read_auxiliary("file", "k")
                .expect("aux")
                .map(|v| v.bytes),
            Some(vec![1])
        );
        assert!(
            store
                .read_record(&crate::engine::DeviceId::new("rollback-audit").expect("id"))
                .expect("fiche")
                .is_none()
        );
    }

    // exigence: NSO-HA-RAFT-17
    #[test]
    fn snapshot_atomic_failure_in_middle_leaves_no_prefix() {
        let target = Arc::new(Store::in_memory().expect("cible"));
        let schema = context();

        let r1 = crate::format::encode_entry_with_annexes(
            &crate::format::LogEntry {
                index: 1,
                term: 0,
                commit: crate::format::RecordedCommit::from_commit(&NewCommit {
                    author: "alice".to_owned(),
                    message: "c1".to_owned(),
                    timestamp: crate::engine::Timestamp(1),
                    changes: vec![DeviceChange::Record {
                        device: crate::engine::DeviceId::new("snap-ok").expect("id"),
                        record: Some(b"v1".to_vec()),
                    }],
                }),
            },
            &[],
        )
        .expect("r1");
        let r2 = crate::format::encode_entry_with_annexes(
            &crate::format::LogEntry {
                index: 2,
                term: 0,
                commit: crate::format::RecordedCommit::from_commit(&NewCommit {
                    author: "alice".to_owned(),
                    message: "c2".to_owned(),
                    timestamp: crate::engine::Timestamp(2),
                    changes: vec![DeviceChange::Config {
                        device: crate::engine::DeviceId::new("inconnu").expect("id"),
                        base: None,
                        difference: nos_data::diff::Difference::empty(Arc::clone(&schema)),
                    }],
                }),
            },
            &[],
        )
        .expect("r2");

        let mut chunk = Vec::new();
        for rec in [&r1, &r2] {
            chunk.extend_from_slice(&(rec.len() as u32).to_le_bytes());
            chunk.extend_from_slice(rec);
        }
        let flow = SnapshotFlow {
            version_format: crate::format::VERSION_FORMAT,
            offset: 0,
            last_applied: CommitNumber(2),
            chunks: vec![chunk],
        };

        let outcome = StateMachine::new_value(
            Arc::clone(&target),
            Arc::new(schema) as Arc<dyn SchemasProvider>,
        )
        .install_snapshot(flow);
        assert!(matches!(
            outcome,
            Err(StorageError::UnknownDevice { .. })
        ));
        assert_eq!(target.last_commit().expect("dernier"), None);
        assert!(target.records().expect("fiches").is_empty());
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn snapshot_offset_inconsistent_and_overflow_apply() {
        let store = Arc::new(Store::in_memory().expect("magasin"));
        let machine = StateMachine::new_with_offset(
            Arc::clone(&store),
            Arc::new(context()) as Arc<dyn SchemasProvider>,
            5,
        );
        assert!(matches!(
            machine.apply(u64::MAX, &ReplicatedEntry::Empty),
            Err(StorageError::Corrupted { .. })
        ));
        let flow_invalid = SnapshotFlow {
            version_format: crate::format::VERSION_FORMAT,
            offset: 5,
            last_applied: CommitNumber(2),
            chunks: Vec::new(),
        };
        assert!(matches!(
            machine.install_snapshot(flow_invalid),
            Err(StorageError::SnapshotInvalid { .. })
        ));
    }
}
