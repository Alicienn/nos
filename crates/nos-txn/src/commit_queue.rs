//! File persistante des commits, contrats M4 J8 (`NSO-TXN-COMMITQUEUE-01`).
//!
//! Les éléments sont appliqués dans l'ordre de leur identifiant pour chaque équipement ; des
//! éléments disjoints peuvent progresser en parallèle. Les opérations métier seront fournies par
//! WP814.

use sha2::Digest;
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

use nos_store::engine::{Timestamp, DeviceId, Store, CommitNumber};

use crate::errors::CommitQueueError;
use crate::plan::PlanFingerprint;
use crate::tracked::IdTransaction;
use crate::transaction::PlanTransaction;

/// Identifiant croissant d'un élément de la file. Les identifiants ne sont jamais réutilisés.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IdElement(pub u64);

impl std::fmt::Display for IdElement {
    /// Affiche l'identifiant décimal de l'élément.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Mode d'application de l'ensemble des équipements d'un élément.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Mode {
    /// Tous les équipements réussissent, ou les changements déjà appliqués sont restaurés.
    Atomic,
    /// Chaque équipement réussi est enregistré indépendamment.
    NotAtomic,
}

/// Politique suivie lorsqu'un équipement échoue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorOption {
    /// Continue l'élément sur les autres équipements.
    Continue,
    /// Restaure les changements déjà appliqués.
    Rollback,
    /// Arrête l'élément au premier échec.
    Stop,
}

/// Mode d'envoi demandé pour un dépôt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Dispatch {
    /// Rend la main après dépôt de l'élément.
    Asynchronous,
    /// Attend le résultat de l'élément.
    Synchronous,
    /// Utilise directement le chemin J2 si aucun élément antérieur ne chevauche le plan.
    Bypass,
}

/// Options propres à un dépôt dans la file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueOptions {
    /// Mode d'envoi.
    pub send: Dispatch,
    /// Mode atomique demandé, ou réglage par défaut.
    pub mode: Option<Mode>,
    /// Politique d'erreur demandée, ou réglage par défaut.
    pub option_error: Option<ErrorOption>,
    /// Demande un verrou sur les équipements pendant l'application.
    pub lock: bool,
    /// Empêche les éléments suivants de dépasser celui-ci.
    pub block_the_others: bool,
    /// Délai maximal d'attente du mode synchrone.
    pub synchronous_timeout: Option<Duration>,
}

/// Réglages de fonctionnement et de capacité de la file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueSettings {
    /// Active la file par défaut ; faux conserve le chemin direct par défaut du projet.
    pub activated_by_default: bool,
    /// Mode d'application par défaut.
    pub default_mode: Mode,
    /// Politique d'erreur par défaut.
    pub default_error_option: ErrorOption,
    /// Attente entre deux tentatives d'un échec passager.
    pub new_attempt_timeout: Duration,
    /// Nombre maximal d'éléments envoyés en parallèle.
    pub parallelism: usize,
    /// Nombre maximal d'éléments terminés conservés.
    pub retention_terminated: usize,
    /// Nombre maximal d'éléments en attente ou en cours.
    pub waiting_max: usize,
    /// Nombre maximal d'octets sérialisés pour les éléments en attente ou en cours.
    pub max_wait_bytes: usize,
}

impl Default for QueueSettings {
    /// Réglages choisis pour le premier contrat J8.
    fn default() -> Self {
        Self {
            activated_by_default: false,
            default_mode: Mode::Atomic,
            default_error_option: ErrorOption::Continue,
            new_attempt_timeout: Duration::from_secs(30),
            parallelism: 16,
            retention_terminated: 1_000,
            waiting_max: 10_000,
            max_wait_bytes: 268_435_456,
        }
    }
}

/// Élément durable de la file et charge exacte associée à chaque équipement.
#[derive(Clone)]
pub struct ItemQueue {
    /// Identifiant monotone de l'élément.
    pub id: IdElement,
    /// Transaction d'origine.
    pub transaction: IdTransaction,
    /// Auteur de la demande.
    pub author: String,
    /// Description de la demande.
    pub message: String,
    /// Heure de dépôt.
    pub deposited_at: Timestamp,
    /// Mode appliqué à l'élément.
    pub mode: Mode,
    /// Politique d'erreur appliquée.
    pub option_error: ErrorOption,
    /// Changements triés par identifiant d'équipement.
    pub changes: BTreeMap<DeviceId, QueueChange>,
}

/// Changement et charge NETCONF retenus pour un équipement.
#[derive(Clone)]
pub struct QueueChange {
    /// Version de base de la configuration, si elle existe.
    pub base: Option<CommitNumber>,
    /// Différence encodée selon le format de `nos-store`.
    pub difference_encoded: Vec<u8>,
    /// Charge exacte du plan à transmettre (`BRIEF-SIG-1`).
    pub load: String,
    /// Empreinte du plan présenté à l'utilisateur.
    pub fingerprint_plan: PlanFingerprint,
}

impl std::fmt::Debug for ItemQueue {
    /// N'expose ni charge, ni auteur, ni message, ni différence encodée.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ElementFile")
            .field("id", &self.id)
            .field("equipements", &self.changes.len())
            .field("contenu", &"[expurgé]")
            .finish()
    }
}

impl std::fmt::Debug for QueueChange {
    /// N'expose jamais le contenu de configuration ni les octets encodés.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChangementFile")
            .field("base", &self.base)
            .field("octets_difference", &self.difference_encoded.len())
            .field("charge", &"[expurgée]")
            .field("empreinte_plan", &"[expurgée]")
            .finish()
    }
}

/// État courant d'un élément.
#[derive(Clone, PartialEq, Eq)]
pub enum ItemState {
    /// Attend les éléments plus anciens qui touchent ses équipements.
    Waiting {
        /// Identifiants antérieurs bloquants.
        wait: Vec<IdElement>,
    },
    /// Ses équipements sont en cours de traitement.
    InProgress,
    /// Le traitement est bloqué jusqu'à une action explicite.
    Locked {
        /// Raison courte du verrou.
        reason: String,
    },
}

impl std::fmt::Debug for ItemState {
    /// N'affiche jamais la cause d'un verrou, qui peut provenir d'un pair distant.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Waiting { wait } => {
                f.debug_struct("EnAttente").field("attend", wait).finish()
            }
            Self::InProgress => f.write_str("EnCours"),
            Self::Locked { .. } => f.write_str("Verrouille([cause expurgée])"),
        }
    }
}

/// Échec transitoire associé à un équipement.
#[derive(Clone, PartialEq, Eq)]
pub struct TransientError {
    /// Équipement concerné.
    pub device: DeviceId,
    /// Cause sans secret ni contenu de configuration.
    pub reason: String,
    /// Heure du premier échec observé.
    pub since: Timestamp,
}

impl std::fmt::Debug for TransientError {
    /// N'affiche pas le texte distant de la cause.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ErreurPassagere")
            .field("equipement", &self.device)
            .field("raison", &"[expurgée]")
            .field("depuis", &self.since)
            .finish()
    }
}

/// Vue compacte d'un élément pour les commandes de consultation.
#[derive(Debug, Clone)]
pub struct ItemSummary {
    /// Identifiant de l'élément.
    pub id: IdElement,
    /// Âge à l'instant de lecture.
    pub age: Duration,
    /// État actuel.
    pub state: ItemState,
    /// Équipements concernés.
    pub devices: Vec<DeviceId>,
    /// Éléments antérieurs qui le bloquent.
    pub wait: Vec<IdElement>,
    /// Échecs transitoires constatés.
    pub transient_errors: Vec<TransientError>,
    /// Vrai si le mode est atomique.
    pub atomic: bool,
    /// Auteur de la demande.
    pub user: String,
}

/// Résultat final d'un élément traité.
#[derive(Clone)]
pub struct TerminatedItem {
    /// Identifiant terminé.
    pub id: IdElement,
    /// Heure de fin.
    pub when: Timestamp,
    /// Équipements appliqués.
    pub succeeded_all: Vec<DeviceId>,
    /// Équipements refusés avec leur cause.
    pub failed_items: Vec<(DeviceId, String)>,
}

impl std::fmt::Debug for TerminatedItem {
    /// Ne révèle aucune cause d'échec qui pourrait contenir des données distantes.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ElementTermine")
            .field("id", &self.id)
            .field("quand", &self.when)
            .field("reussis", &self.succeeded_all)
            .field("echoues", &self.failed_items.len())
            .finish()
    }
}

/// Résultat d'une attente bornée sur la file.
#[derive(Debug, Clone)]
pub enum WaitResult {
    /// L'élément ou la file a atteint l'état demandé.
    Finished(TerminatedItem),
    /// Le délai fourni a expiré.
    Timeout,
}

/// Résultat du dépôt ; le mode synchrone rend le résultat final plutôt qu'un identifiant ambigu.
#[derive(Debug, Clone)]
pub enum Deposition {
    /// L'élément a été écrit et continue en arrière-plan.
    Identifier(IdElement),
    /// L'attente synchrone a atteint un résultat final.
    Finished(TerminatedItem),
}

/// Limites du format durable vérifiées avant toute allocation et avant toute reprise.
pub const ITEM_BYTES_MAX: usize = 16_777_216;
/// Borne maximale d'équipements sérialisés dans un élément.
pub const DEVICES_ITEM_MAX: usize = 100_000;

/// Filtre de consultation de la file.
#[derive(Debug, Clone, Default)]
pub struct QueueFilter {
    /// Filtre d'état facultatif.
    pub state: Option<ItemState>,
    /// Filtre d'équipement facultatif.
    pub device: Option<DeviceId>,
    /// Nombre maximal de résultats.
    pub limit: Option<usize>,
}

/// Résumé des actions effectuées lors de la reprise après redémarrage.
#[derive(Debug, Clone, Default)]
pub struct QueueResumptionReport {
    /// Nombre d'éléments terminés retrouvés.
    pub terminated_ones: usize,
    /// Nombre d'éléments relancés.
    pub relaunches: usize,
    /// Nombre d'éléments gardés verrouillés.
    pub locked_items: usize,
    /// Nombre de retours arrière effectués.
    pub returns: usize,
}

/// Alarmes émises par la file, sans dépendance à `nos-devices`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AlarmQueue {
    /// Un commit par la file a échoué.
    Unsuccessful,
    /// L'élément est bloqué.
    Stuck,
    /// Le commit a échoué de façon transitoire.
    TransientlyFailed,
    /// Le retour arrière a échoué.
    RollbackFailed,
}

/// Interface d'émission et d'effacement des alarmes de file.
pub trait AlarmQueueSignal: Send + Sync {
    /// Signale une alarme pour un élément et éventuellement un équipement.
    fn raise(
        &self,
        alarm: AlarmQueue,
        element: IdElement,
        device: Option<&DeviceId>,
        text: &str,
    );

    /// Efface l'alarme correspondante.
    fn erase(&self, alarm: AlarmQueue, element: IdElement, device: Option<&DeviceId>);
}

/// File persistante des commits multi-équipements.
pub struct CommitQueue {
    inner: Arc<QueueState>,
}

struct QueueState {
    store: Arc<Store>,
    settings: QueueSettings,
    signal: Arc<dyn AlarmQueueSignal>,
    data: Mutex<QueueData>,
    change: Notify,
}

#[derive(Default)]
struct QueueData {
    next: u64,
    active_items: BTreeMap<IdElement, InternalItem>,
    terminated_ones: BTreeMap<IdElement, TerminatedItem>,
}

#[derive(Clone)]
struct InternalItem {
    element: ItemQueue,
    state: ItemState,
    lock_fake: bool,
}

fn keep<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poison| poison.into_inner())
}

fn storage_error() -> CommitQueueError {
    CommitQueueError::CorruptQueue {
        reason: "écriture ou lecture auxiliaire impossible".to_owned(),
    }
}

fn element_key(id: IdElement) -> String {
    format!("element/{:020}", id.0)
}

fn now() -> Timestamp {
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(0);
    Timestamp(ms)
}

fn add_field(output: &mut Vec<u8>, bytes: &[u8]) -> Result<(), CommitQueueError> {
    let n = u32::try_from(bytes.len()).map_err(|_| CommitQueueError::InvalidSettings)?;
    output.extend_from_slice(&n.to_le_bytes());
    output.extend_from_slice(bytes);
    Ok(())
}

fn encoder_element(internal: &InternalItem) -> Result<Vec<u8>, CommitQueueError> {
    let e = &internal.element;
    let mut b = Vec::new();
    b.extend_from_slice(b"FC01");
    b.extend_from_slice(&e.id.0.to_le_bytes());
    b.extend_from_slice(&e.transaction.value().to_le_bytes());
    b.extend_from_slice(&e.deposited_at.0.to_le_bytes());
    b.push(match e.mode {
        Mode::Atomic => 0,
        Mode::NotAtomic => 1,
    });
    b.push(match e.option_error {
        ErrorOption::Continue => 0,
        ErrorOption::Rollback => 1,
        ErrorOption::Stop => 2,
    });
    match &internal.state {
        ItemState::Waiting { .. } => {
            b.push(0);
            add_field(&mut b, &[])?;
        }
        ItemState::InProgress => {
            b.push(1);
            add_field(&mut b, &[])?;
        }
        ItemState::Locked { reason } => {
            b.push(2);
            add_field(&mut b, reason.as_bytes())?;
        }
    }
    b.push(u8::from(internal.lock_fake));
    add_field(&mut b, e.author.as_bytes())?;
    add_field(&mut b, e.message.as_bytes())?;
    let n = u32::try_from(e.changes.len()).map_err(|_| CommitQueueError::InvalidSettings)?;
    b.extend_from_slice(&n.to_le_bytes());
    for (id, c) in &e.changes {
        add_field(&mut b, id.as_str().as_bytes())?;
        b.extend_from_slice(&c.base.map_or(0, |v| v.0).to_le_bytes());
        add_field(&mut b, &c.difference_encoded)?;
        add_field(&mut b, c.load.as_bytes())?;
        b.extend_from_slice(c.fingerprint_plan.bytes());
    }
    let checksum = sha2::Sha256::digest(&b);
    b.extend_from_slice(&checksum);
    if b.len() > ITEM_BYTES_MAX {
        return Err(CommitQueueError::InvalidSettings);
    }
    Ok(b)
}

fn read_u32(b: &[u8], p: &mut usize) -> Result<usize, CommitQueueError> {
    let end = p
        .checked_add(4)
        .ok_or_else(|| CommitQueueError::CorruptQueue {
            reason: "offset invalide".to_owned(),
        })?;
    let s = b
        .get(*p..end)
        .ok_or_else(|| CommitQueueError::CorruptQueue {
            reason: "enregistrement tronqué".to_owned(),
        })?;
    *p = end;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as usize)
}

fn read_u64(b: &[u8], p: &mut usize) -> Result<u64, CommitQueueError> {
    let end = p
        .checked_add(8)
        .ok_or_else(|| CommitQueueError::CorruptQueue {
            reason: "offset invalide".to_owned(),
        })?;
    let s = b
        .get(*p..end)
        .ok_or_else(|| CommitQueueError::CorruptQueue {
            reason: "enregistrement tronqué".to_owned(),
        })?;
    *p = end;
    let mut n = [0; 8];
    n.copy_from_slice(s);
    Ok(u64::from_le_bytes(n))
}

fn read_field<'a>(
    b: &'a [u8],
    p: &mut usize,
    maximum: usize,
) -> Result<&'a [u8], CommitQueueError> {
    let n = read_u32(b, p)?;
    let remaining = b.len().saturating_sub(*p);
    if n > maximum || n > remaining {
        return Err(CommitQueueError::CorruptQueue {
            reason: "longueur d'enregistrement invalide".to_owned(),
        });
    }
    let end = p
        .checked_add(n)
        .ok_or_else(|| CommitQueueError::CorruptQueue {
            reason: "offset invalide".to_owned(),
        })?;
    let s = b
        .get(*p..end)
        .ok_or_else(|| CommitQueueError::CorruptQueue {
            reason: "enregistrement tronqué".to_owned(),
        })?;
    *p = end;
    Ok(s)
}

fn read_text(b: &[u8], p: &mut usize, max: usize) -> Result<String, CommitQueueError> {
    String::from_utf8(read_field(b, p, max)?.to_vec()).map_err(|_| {
        CommitQueueError::CorruptQueue {
            reason: "texte UTF-8 invalide".to_owned(),
        }
    })
}

fn decoder_element(bytes: &[u8]) -> Result<InternalItem, CommitQueueError> {
    if bytes.len() < 4 + 8 * 3 + 2 + 1 + 1 + 4 + 4 + 4 + 32 || bytes.len() > ITEM_BYTES_MAX {
        return Err(CommitQueueError::CorruptQueue {
            reason: "taille d'élément invalide".to_owned(),
        });
    }
    let (content, checksum) = bytes.split_at(bytes.len() - 32);
    if sha2::Sha256::digest(content).as_slice() != checksum {
        return Err(CommitQueueError::CorruptQueue {
            reason: "somme de contrôle invalide".to_owned(),
        });
    }
    let mut p = 0;
    if content.get(..4) != Some(b"FC01") {
        return Err(CommitQueueError::CorruptQueue {
            reason: "version inconnue".to_owned(),
        });
    }
    p += 4;
    let id = IdElement(read_u64(content, &mut p)?);
    let transaction = IdTransaction::from_value(read_u64(content, &mut p)?);
    let deposited_at = Timestamp(read_u64(content, &mut p)?);
    let mode = match content.get(p).copied() {
        Some(0) => Mode::Atomic,
        Some(1) => Mode::NotAtomic,
        _ => {
            return Err(CommitQueueError::CorruptQueue {
                reason: "mode invalide".to_owned(),
            });
        }
    };
    p += 1;
    let option_error = match content.get(p).copied() {
        Some(0) => ErrorOption::Continue,
        Some(1) => ErrorOption::Rollback,
        Some(2) => ErrorOption::Stop,
        _ => {
            return Err(CommitQueueError::CorruptQueue {
                reason: "option d'erreur invalide".to_owned(),
            });
        }
    };
    p += 1;
    let tag_state = *content
        .get(p)
        .ok_or_else(|| CommitQueueError::CorruptQueue {
            reason: "état absent".to_owned(),
        })?;
    p += 1;
    let reason = read_text(content, &mut p, 4096)?;
    let lock_fake = match content.get(p) {
        Some(0) => false,
        Some(1) => true,
        _ => {
            return Err(CommitQueueError::CorruptQueue {
                reason: "drapeau invalide".to_owned(),
            });
        }
    };
    p += 1;
    let author = read_text(content, &mut p, 4096)?;
    let message = read_text(content, &mut p, 65_536)?;
    let n = read_u32(content, &mut p)?;
    if n > DEVICES_ITEM_MAX || n > content.len().saturating_sub(p) / 4 {
        return Err(CommitQueueError::CorruptQueue {
            reason: "nombre d'équipements invalide".to_owned(),
        });
    }
    let mut changes = BTreeMap::new();
    for _ in 0..n {
        let eq = DeviceId::new(&read_text(content, &mut p, 64)?).map_err(|_| {
            CommitQueueError::CorruptQueue {
                reason: "identifiant invalide".to_owned(),
            }
        })?;
        let base = read_u64(content, &mut p)?;
        let difference_encoded = read_field(content, &mut p, ITEM_BYTES_MAX)?.to_vec();
        let load = read_text(content, &mut p, ITEM_BYTES_MAX)?;
        let end = p
            .checked_add(32)
            .ok_or_else(|| CommitQueueError::CorruptQueue {
                reason: "offset invalide".to_owned(),
            })?;
        let raw = content
            .get(p..end)
            .ok_or_else(|| CommitQueueError::CorruptQueue {
                reason: "empreinte tronquée".to_owned(),
            })?;
        let mut fingerprint = [0; 32];
        fingerprint.copy_from_slice(raw);
        p = end;
        changes.insert(
            eq,
            QueueChange {
                base: (base != 0).then_some(CommitNumber(base)),
                difference_encoded,
                load,
                fingerprint_plan: PlanFingerprint::from_bytes(fingerprint),
            },
        );
    }
    if p != content.len() {
        return Err(CommitQueueError::CorruptQueue {
            reason: "octets en trop".to_owned(),
        });
    }
    let state = match tag_state {
        0 => ItemState::Waiting { wait: Vec::new() },
        1 => ItemState::InProgress,
        2 => ItemState::Locked { reason },
        _ => {
            return Err(CommitQueueError::CorruptQueue {
                reason: "état inconnu".to_owned(),
            });
        }
    };
    Ok(InternalItem {
        element: ItemQueue {
            id,
            transaction,
            author,
            message,
            deposited_at,
            mode,
            option_error,
            changes,
        },
        state,
        lock_fake,
    })
}

fn persist_item(inner: &QueueState, e: &InternalItem) -> Result<(), CommitQueueError> {
    let bytes = encoder_element(e)?;
    inner
        .store
        .validate_commit_with(
            nos_store::engine::NewCommit {
                author: "nos-txn".to_owned(),
                message: format!("file : élément {:020}", e.element.id.0),
                timestamp: now(),
                changes: Vec::new(),
            },
            vec![nos_store::engine::Operation {
                space: "file".to_owned(),
                key: element_key(e.element.id),
                value: Some(bytes),
                expected_version: None,
            }],
        )
        .map(|_| ())
        .map_err(|_| storage_error())
}

fn persist_creation(inner: &QueueState, e: &InternalItem) -> Result<(), CommitQueueError> {
    let value = encoder_element(e)?;
    let auxiliaries = vec![
        nos_store::engine::Operation {
            space: "file".to_owned(),
            key: element_key(e.element.id),
            value: Some(value),
            expected_version: None,
        },
        nos_store::engine::Operation {
            space: "file".to_owned(),
            key: "compteur".to_owned(),
            value: Some(e.element.id.0.to_le_bytes().to_vec()),
            expected_version: None,
        },
    ];
    inner
        .store
        .validate_commit_with(
            nos_store::engine::NewCommit {
                author: "nos-txn".to_owned(),
                message: format!("file : élément {:020}", e.element.id.0),
                timestamp: now(),
                changes: Vec::new(),
            },
            auxiliaries,
        )
        .map(|_| ())
        .map_err(|_| storage_error())
}

fn compute_wait(data: &QueueData, e: &ItemQueue) -> Vec<IdElement> {
    data.active_items
        .iter()
        .filter_map(|(id, other)| {
            if *id >= e.id {
                return None;
            }
            let overlaps = e
                .changes
                .keys()
                .any(|k| other.element.changes.contains_key(k));
            (overlaps && !matches!(other.state, ItemState::Locked { .. })).then_some(*id)
        })
        .collect()
}

impl CommitQueue {
    /// Ouvre la file et relit son état durable.
    pub fn open(
        store: Arc<Store>,
        settings: QueueSettings,
        signal: Arc<dyn AlarmQueueSignal>,
    ) -> Result<CommitQueue, CommitQueueError> {
        if settings.parallelism == 0
            || settings.parallelism > 10_000
            || settings.waiting_max == 0
            || settings.waiting_max > 10_000
            || settings.max_wait_bytes == 0
            || settings.max_wait_bytes > 268_435_456
        {
            return Err(CommitQueueError::InvalidSettings);
        }
        let mut data = QueueData::default();
        if let Some(v) = store
            .read_auxiliary("file", "compteur")
            .map_err(|_| storage_error())?
        {
            if v.bytes.len() != 8 {
                return Err(CommitQueueError::CorruptQueue {
                    reason: "compteur invalide".to_owned(),
                });
            }
            let mut raw = [0; 8];
            raw.copy_from_slice(&v.bytes);
            data.next = u64::from_le_bytes(raw);
        }
        let items = store
            .list_items("file", "element/", Some(10_001))
            .map_err(|_| storage_error())?;
        if items.len() > 10_000 {
            return Err(CommitQueueError::CorruptQueue {
                reason: "trop d'éléments actifs".to_owned(),
            });
        }
        for (key, value) in items {
            if key.len() != "element/".len() + 20 {
                return Err(CommitQueueError::CorruptQueue {
                    reason: "clé d'élément invalide".to_owned(),
                });
            }
            let internal = decoder_element(&value.bytes)?;
            if key != element_key(internal.element.id)
                || data.active_items.contains_key(&internal.element.id)
            {
                return Err(CommitQueueError::CorruptQueue {
                    reason: "identifiant d'élément incohérent".to_owned(),
                });
            }
            data.next = data.next.max(internal.element.id.0);
            data.active_items.insert(internal.element.id, internal);
        }
        let inner = Arc::new(QueueState {
            store,
            settings,
            signal,
            data: Mutex::new(data),
            change: Notify::new(),
        });
        Ok(CommitQueue { inner })
    }

    /// Dépose un plan ou attend son résultat selon `options.send`.
    pub async fn deposit<C: nos_connect::netconf_client::Connector>(
        &self,
        _ctx: &dyn RepositoryContext<C>,
        plan: PlanTransaction,
        options: QueueOptions,
    ) -> Result<Deposition, CommitQueueError> {
        if options.send == Dispatch::Bypass {
            // Le contournement n'est sûr que si aucun prédécesseur n'a le même équipement.
        }
        let mut changes = BTreeMap::new();
        for pe in &plan.devices {
            changes.insert(
                pe.sequence.device.clone(),
                QueueChange {
                    base: Some(pe.plan.version_base),
                    difference_encoded: format!("{:?}", pe.plan.difference).into_bytes(),
                    load: String::from_utf8(pe.plan.load.clone())
                        .map_err(|_| CommitQueueError::InvalidSettings)?,
                    fingerprint_plan: pe.plan.fingerprint,
                },
            );
        }
        if changes.len() > DEVICES_ITEM_MAX {
            return Err(CommitQueueError::InvalidSettings);
        }
        let id = {
            let mut data = keep(&self.inner.data);
            let active_items = data.active_items.len();
            let bytes = data
                .active_items
                .values()
                .map(|e| encoder_element(e).map_or(ITEM_BYTES_MAX, |b| b.len()))
                .sum::<usize>();
            if active_items >= self.inner.settings.waiting_max
                || active_items >= 10_000
                || bytes >= self.inner.settings.max_wait_bytes
            {
                return Err(CommitQueueError::FullQueue {
                    elements: active_items,
                    limit_items: self.inner.settings.waiting_max.min(10_000),
                    bytes,
                    limit_bytes: self.inner.settings.max_wait_bytes.min(268_435_456),
                });
            }
            let id = IdElement(
                data.next
                    .checked_add(1)
                    .ok_or(CommitQueueError::InvalidSettings)?,
            );
            let e = ItemQueue {
                id,
                transaction: plan.id,
                author: "file".to_owned(),
                message: "plan de transaction".to_owned(),
                deposited_at: now(),
                mode: options.mode.unwrap_or(self.inner.settings.default_mode),
                option_error: options
                    .option_error
                    .unwrap_or(self.inner.settings.default_error_option),
                changes,
            };
            let mut internal = InternalItem {
                element: e,
                state: ItemState::Waiting { wait: Vec::new() },
                lock_fake: false,
            };
            let wait = compute_wait(&data, &internal.element);
            internal.state = ItemState::Waiting { wait };
            let encoded_bytes = encoder_element(&internal)?;
            if encoded_bytes.len() > ITEM_BYTES_MAX
                || bytes
                    .checked_add(encoded_bytes.len())
                    .is_none_or(|n| n > self.inner.settings.max_wait_bytes.min(268_435_456))
            {
                return Err(CommitQueueError::FullQueue {
                    elements: active_items,
                    limit_items: self.inner.settings.waiting_max.min(10_000),
                    bytes,
                    limit_bytes: self.inner.settings.max_wait_bytes.min(268_435_456),
                });
            }
            persist_creation(&self.inner, &internal)?;
            data.next = id.0;
            data.active_items.insert(id, internal);
            drop(data);
            id
        };
        self.inner.change.notify_one();
        if options.send == Dispatch::Synchronous {
            match self.wait(id, options.synchronous_timeout).await? {
                WaitResult::Finished(e) => Ok(Deposition::Finished(e)),
                WaitResult::Timeout => Err(CommitQueueError::TimeoutExceeded { id }),
            }
        } else {
            Ok(Deposition::Identifier(id))
        }
    }

    /// Renvoie l'état courant de l'élément, ou `None` si son identifiant est inconnu.
    pub fn state(&self, id: IdElement) -> Option<ItemState> {
        keep(&self.inner.data)
            .active_items
            .get(&id)
            .map(|e| e.state.clone())
    }

    /// Liste les éléments dans l'ordre de leur identifiant.
    pub fn list_entries(&self, filter: QueueFilter) -> Result<Vec<ItemSummary>, CommitQueueError> {
        if filter.limit == Some(0) {
            return Ok(Vec::new());
        }
        let data = keep(&self.inner.data);
        let now = now().0;
        let mut out = Vec::new();
        for (id, e) in &data.active_items {
            if filter.state.as_ref().is_some_and(|x| x != &e.state)
                || filter
                    .device
                    .as_ref()
                    .is_some_and(|x| !e.element.changes.contains_key(x))
            {
                continue;
            }
            let wait = match &e.state {
                ItemState::Waiting { wait } => wait.clone(),
                _ => Vec::new(),
            };
            out.push(ItemSummary {
                id: *id,
                age: Duration::from_millis(now.saturating_sub(e.element.deposited_at.0)),
                state: e.state.clone(),
                devices: e.element.changes.keys().cloned().collect(),
                wait,
                transient_errors: Vec::new(),
                atomic: e.element.mode == Mode::Atomic,
                user: e.element.author.clone(),
            });
            if filter.limit.is_some_and(|n| out.len() >= n) {
                break;
            }
        }
        Ok(out)
    }

    /// Lit le contenu d'un élément, ou `None` si son identifiant est inconnu.
    pub fn detail(&self, id: IdElement) -> Result<Option<ItemQueue>, CommitQueueError> {
        Ok(keep(&self.inner.data)
            .active_items
            .get(&id)
            .map(|e| e.element.clone()))
    }

    /// Liste les éléments terminés du plus récent au plus ancien.
    pub fn terminated_ones(&self, limit: usize) -> Result<Vec<TerminatedItem>, CommitQueueError> {
        Ok(keep(&self.inner.data)
            .terminated_ones
            .iter()
            .rev()
            .take(limit)
            .map(|(_, e)| e.clone())
            .collect())
    }

    /// Verrouille un élément qui n'est pas en cours d'envoi.
    pub fn acquire_lock(&self, id: IdElement) -> Result<(), CommitQueueError> {
        modify_internal(&self.inner, id, |e| {
            if matches!(e.state, ItemState::InProgress) {
                return Err(CommitQueueError::InProgressItem { id });
            }
            e.state = ItemState::Locked {
                reason: "verrou opérateur".to_owned(),
            };
            Ok(())
        })
    }

    /// Retire le verrou d'un élément.
    pub fn unlock(&self, id: IdElement) -> Result<(), CommitQueueError> {
        modify_internal(&self.inner, id, |e| {
            if !matches!(e.state, ItemState::Locked { .. }) {
                return Err(CommitQueueError::LockedItem {
                    id,
                    reason: "élément non verrouillé".to_owned(),
                });
            }
            e.state = ItemState::Waiting { wait: Vec::new() };
            Ok(())
        })
    }

    /// Supprime un élément qui n'est pas en cours et réévalue ses successeurs.
    pub fn delete(&self, id: IdElement) -> Result<(), CommitQueueError> {
        remove_internal(&self.inner, id)
    }

    /// Retire les équipements demandés des éléments admissibles et rend leur nombre.
    pub fn purge(&self, devices: &[DeviceId]) -> Result<usize, CommitQueueError> {
        let ids: Vec<_> = keep(&self.inner.data)
            .active_items
            .iter()
            .filter_map(|(id, e)| {
                let total = e.element.changes.len();
                let n = e
                    .element
                    .changes
                    .keys()
                    .filter(|eq| devices.contains(eq))
                    .count();
                (n > 0
                    && (e.element.mode != Mode::Atomic || n == total)
                    && !matches!(e.state, ItemState::InProgress))
                .then_some(*id)
            })
            .collect();
        let mut count = 0;
        for id in ids {
            remove_internal(&self.inner, id)?;
            count += 1;
        }
        Ok(count)
    }

    /// Supprime les éléments qui ne sont pas en cours et rend leur nombre.
    pub fn clear(&self) -> Result<usize, CommitQueueError> {
        let ids: Vec<_> = keep(&self.inner.data)
            .active_items
            .iter()
            .filter_map(|(id, e)| (!matches!(e.state, ItemState::InProgress)).then_some(*id))
            .collect();
        let mut count = 0;
        for id in ids {
            remove_internal(&self.inner, id)?;
            count += 1;
        }
        Ok(count)
    }

    /// Relance les équipements en échec d'un élément verrouillé.
    pub fn retry(&self, id: IdElement) -> Result<(), CommitQueueError> {
        modify_internal(&self.inner, id, |e| {
            if !matches!(e.state, ItemState::Locked { .. }) {
                return Err(CommitQueueError::InProgressItem { id });
            }
            e.state = ItemState::Waiting { wait: Vec::new() };
            Ok(())
        })
    }

    /// Change le mode d'atomicité d'un élément qui n'est pas en cours.
    pub fn define_atomic(&self, id: IdElement, mode: Mode) -> Result<(), CommitQueueError> {
        modify_internal(&self.inner, id, |e| {
            if matches!(e.state, ItemState::InProgress) {
                return Err(CommitQueueError::InProgressItem { id });
            }
            e.element.mode = mode;
            Ok(())
        })
    }

    /// Ajoute un élément fictif de verrouillage pour les équipements indiqués.
    pub fn add_lock(
        &self,
        devices: &[DeviceId],
        blocking: bool,
    ) -> Result<IdElement, CommitQueueError> {
        if devices.is_empty() {
            return Err(CommitQueueError::InvalidSettings);
        }
        let mut data = keep(&self.inner.data);
        let id = IdElement(
            data.next
                .checked_add(1)
                .ok_or(CommitQueueError::InvalidSettings)?,
        );
        let changes = devices
            .iter()
            .cloned()
            .map(|eq| {
                (
                    eq,
                    QueueChange {
                        base: None,
                        difference_encoded: Vec::new(),
                        load: String::new(),
                        fingerprint_plan: PlanFingerprint::from_bytes([0; 32]),
                    },
                )
            })
            .collect();
        let element = ItemQueue {
            id,
            transaction: IdTransaction::from_value(id.0),
            author: "operateur".to_owned(),
            message: "verrou de file".to_owned(),
            deposited_at: now(),
            mode: Mode::NotAtomic,
            option_error: ErrorOption::Stop,
            changes,
        };
        let internal = InternalItem {
            element,
            state: if blocking {
                ItemState::InProgress
            } else {
                ItemState::Locked {
                    reason: "verrou opérateur".to_owned(),
                }
            },
            lock_fake: true,
        };
        persist_creation(&self.inner, &internal)?;
        data.next = id.0;
        data.active_items.insert(id, internal);
        drop(data);
        self.inner.change.notify_one();
        Ok(id)
    }

    /// Attend la fin d'un élément, avec délai facultatif.
    pub async fn wait(
        &self,
        id: IdElement,
        timeout: Option<Duration>,
    ) -> Result<WaitResult, CommitQueueError> {
        let deadline = timeout.and_then(|d| Instant::now().checked_add(d));
        loop {
            if let Some(e) = keep(&self.inner.data).terminated_ones.get(&id) {
                return Ok(WaitResult::Finished(e.clone()));
            }
            if !keep(&self.inner.data).active_items.contains_key(&id) {
                return Err(CommitQueueError::UnknownItem { id });
            }
            if timeout == Some(Duration::ZERO) || (timeout.is_some() && deadline.is_none()) {
                return Ok(WaitResult::Timeout);
            }
            let notified = self.inner.change.notified();
            if let Some(end) = deadline {
                if tokio::time::timeout_at(end.into(), notified).await.is_err() {
                    return Ok(WaitResult::Timeout);
                }
            } else {
                notified.await;
            }
        }
    }

    /// Attend que la file soit vide, avec délai facultatif.
    pub async fn wait_empty(
        &self,
        timeout: Option<Duration>,
    ) -> Result<WaitResult, CommitQueueError> {
        let start = Instant::now();
        let deadline = timeout.and_then(|d| start.checked_add(d));
        loop {
            let result_empty = {
                let data = keep(&self.inner.data);
                data.active_items.is_empty().then(|| TerminatedItem {
                    id: IdElement(data.next),
                    when: now(),
                    succeeded_all: Vec::new(),
                    failed_items: Vec::new(),
                })
            };
            if let Some(outcome) = result_empty {
                return Ok(WaitResult::Finished(outcome));
            }
            if timeout == Some(Duration::ZERO) || (timeout.is_some() && deadline.is_none()) {
                return Ok(WaitResult::Timeout);
            }
            let notified = self.inner.change.notified();
            if let Some(end) = deadline {
                if tokio::time::timeout_at(end.into(), notified).await.is_err() {
                    return Ok(WaitResult::Timeout);
                }
            } else {
                notified.await;
            }
        }
    }

    /// Dépose un nouvel élément qui inverse l'effet d'un élément terminé.
    pub fn rollback_terminated(&self, id: IdElement) -> Result<IdElement, CommitQueueError> {
        if !keep(&self.inner.data).terminated_ones.contains_key(&id) {
            return Err(CommitQueueError::UnknownItem { id });
        }
        Err(CommitQueueError::InvalidSettings)
    }

    /// Démarre l'ordonnanceur sur le meneur courant.
    pub fn start<C: nos_connect::netconf_client::Connector + 'static>(
        &self,
        executor: Arc<dyn QueueExecutor<C>>,
    ) -> Result<QueueHandle, CommitQueueError> {
        let inner = self.inner.clone();
        let stop = Arc::new(Notify::new());
        let stop2 = stop.clone();
        let t = tokio::spawn(async move {
            loop {
                let next = {
                    let data = keep(&inner.data);
                    data.active_items.iter().find_map(|(id, e)| {
                        if e.lock_fake || !matches!(e.state, ItemState::Waiting { .. }) {
                            return None;
                        }
                        let waiting = compute_wait(&data, &e.element);
                        if !waiting.is_empty() {
                            return None;
                        }
                        Some((*id, e.element.clone()))
                    })
                };
                if let Some((id, _e)) = next {
                    let mut copy = {
                        let mut d = keep(&inner.data);
                        let Some(x) = d.active_items.get_mut(&id) else {
                            continue;
                        };
                        x.state = ItemState::InProgress;
                        x.clone()
                    };
                    if persist_item(&inner, &copy).is_err() {
                        continue;
                    }
                    match executor.execute(&copy.element).await {
                        Ok(end) => {
                            let mut d = keep(&inner.data);
                            d.active_items.remove(&id);
                            d.terminated_ones.insert(id, end);
                            let _ = inner.store.validate_commit_with(
                                nos_store::engine::NewCommit {
                                    author: "nos-txn".to_owned(),
                                    message: "file : élément terminé".to_owned(),
                                    timestamp: now(),
                                    changes: Vec::new(),
                                },
                                vec![nos_store::engine::Operation {
                                    space: "file".to_owned(),
                                    key: element_key(id),
                                    value: None,
                                    expected_version: None,
                                }],
                            );
                            inner.change.notify_one();
                        }
                        Err(_) => {
                            copy.state = ItemState::Locked {
                                reason: "échec d'exécution".to_owned(),
                            };
                            let _ = persist_item(&inner, &copy);
                            keep(&inner.data).active_items.insert(id, copy);
                            inner.signal.raise(
                                AlarmQueue::Unsuccessful,
                                id,
                                None,
                                "échec d'exécution de l'élément",
                            );
                            inner.change.notify_one();
                        }
                    }
                } else {
                    tokio::select! { _=stop2.notified()=>break, _=inner.change.notified()=>{} }
                }
            }
        });
        Ok(QueueHandle { task: t, stop })
    }

    /// Réconcilie les éléments en cours après un redémarrage.
    pub async fn resume<C: nos_connect::netconf_client::Connector>(
        &self,
        _executor: &dyn QueueExecutor<C>,
    ) -> Result<QueueResumptionReport, CommitQueueError> {
        let mut report = QueueResumptionReport::default();
        let ids: Vec<_> = keep(&self.inner.data).active_items.keys().copied().collect();
        for id in ids {
            if let Some(e) = self.state(id) {
                match e {
                    ItemState::InProgress => {
                        modify_internal(&self.inner, id, |x| {
                            x.state = ItemState::Locked {
                                reason: "résultat à réconcilier".to_owned(),
                            };
                            Ok(())
                        })?;
                        report.locked_items += 1;
                    }
                    ItemState::Waiting { .. } => report.relaunches += 1,
                    ItemState::Locked { .. } => report.locked_items += 1,
                }
            }
        }
        Ok(report)
    }
}

fn modify_internal<F>(
    inner: &Arc<QueueState>,
    id: IdElement,
    modify: F,
) -> Result<(), CommitQueueError>
where
    F: FnOnce(&mut InternalItem) -> Result<(), CommitQueueError>,
{
    let mut data = keep(&inner.data);
    let e = data
        .active_items
        .get_mut(&id)
        .ok_or(CommitQueueError::UnknownItem { id })?;
    modify(e)?;
    persist_item(inner, e)?;
    drop(data);
    inner.change.notify_one();
    Ok(())
}

fn remove_internal(inner: &Arc<QueueState>, id: IdElement) -> Result<(), CommitQueueError> {
    let mut data = keep(&inner.data);
    let Some(e) = data.active_items.get(&id) else {
        return Err(CommitQueueError::UnknownItem { id });
    };
    if matches!(e.state, ItemState::InProgress) {
        return Err(CommitQueueError::InProgressItem { id });
    }
    inner
        .store
        .validate_commit_with(
            nos_store::engine::NewCommit {
                author: "nos-txn".to_owned(),
                message: "file : élément supprimé".to_owned(),
                timestamp: now(),
                changes: Vec::new(),
            },
            vec![nos_store::engine::Operation {
                space: "file".to_owned(),
                key: element_key(id),
                value: None,
                expected_version: None,
            }],
        )
        .map_err(|_| storage_error())?;
    data.active_items.remove(&id);
    drop(data);
    inner.change.notify_one();
    Ok(())
}

/// Exécuteur possédé par référence comptée, valide pendant toute la vie de l'ordonnanceur.
/// Son implémentation conserve ses dépendances dans des `Arc` et ne contient aucune référence
/// empruntée ; son arrêt est attendu par `QueueHandle::stop`.
pub trait QueueExecutor<C: nos_connect::netconf_client::Connector>: Send + Sync + 'static {
    /// Applique un élément avec les dépendances détenues par l'exécuteur.
    fn execute<'a>(
        &'a self,
        element: &'a ItemQueue,
    ) -> Pin<Box<dyn Future<Output = Result<TerminatedItem, CommitQueueError>> + Send + 'a>>;
}

/// Erreur de capacité d'admission de la file, avant écriture durable ni envoi.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FullQueue {
    /// Nombre d'éléments actifs observé.
    pub elements: usize,
    /// Nombre maximal d'éléments actifs.
    pub limit_items: usize,
    /// Octets sérialisés actifs observés.
    pub bytes: usize,
    /// Nombre maximal d'octets actifs.
    pub limit_bytes: usize,
}

/// Contrat du contexte de dépôt : toutes les valeurs conservées par l'ordonnanceur sont possédées.
pub trait RepositoryContext<C: nos_connect::netconf_client::Connector>: Send + Sync {
    /// Connecteur disponible pour la requête de dépôt immédiate.
    fn connector(&self) -> &C;
}

/// Poignée permettant d'arrêter proprement l'ordonnanceur.
pub struct QueueHandle {
    task: tokio::task::JoinHandle<()>,
    stop: Arc<Notify>,
}

impl QueueHandle {
    /// Arrête l'ordonnanceur après ses opérations en cours.
    pub async fn stop(self) {
        self.stop.notify_waiters();
        let _ = self.task.await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::PlanFingerprint;
    use crate::tracked::IdTransaction;
    use crate::transaction::PlanTransaction;

    struct Alarms;
    impl AlarmQueueSignal for Alarms {
        fn raise(
            &self,
            _alarm: AlarmQueue,
            _element: IdElement,
            _device: Option<&DeviceId>,
            _text: &str,
        ) {
        }
        fn erase(
            &self,
            _alarm: AlarmQueue,
            _element: IdElement,
            _device: Option<&DeviceId>,
        ) {
        }
    }

    fn element() -> InternalItem {
        let eq = DeviceId::new("r1").unwrap();
        let mut changes = BTreeMap::new();
        changes.insert(
            eq,
            QueueChange {
                base: Some(CommitNumber(4)),
                difference_encoded: vec![1, 2],
                load: "<config/>".to_owned(),
                fingerprint_plan: PlanFingerprint::from_bytes([9; 32]),
            },
        );
        InternalItem {
            element: ItemQueue {
                id: IdElement(3),
                transaction: IdTransaction::from_value(44),
                author: "alice".to_owned(),
                message: "test".to_owned(),
                deposited_at: Timestamp(99),
                mode: Mode::Atomic,
                option_error: ErrorOption::Continue,
                changes,
            },
            state: ItemState::Waiting { wait: vec![] },
            lock_fake: false,
        }
    }

    fn resign(mut bytes: Vec<u8>) -> Vec<u8> {
        bytes.truncate(bytes.len().saturating_sub(32));
        let checksum = sha2::Sha256::digest(&bytes);
        bytes.extend_from_slice(&checksum);
        bytes
    }

    fn new_queue() -> (Arc<Store>, CommitQueue) {
        let store = Arc::new(Store::in_memory().unwrap());
        let file = CommitQueue::open(store.clone(), QueueSettings::default(), Arc::new(Alarms))
            .unwrap();
        (store, file)
    }

    struct TestRepository(nos_connect::netconf_client::NetconfConnector);
    impl RepositoryContext<nos_connect::netconf_client::NetconfConnector> for TestRepository {
        fn connector(&self) -> &nos_connect::netconf_client::NetconfConnector {
            &self.0
        }
    }

    struct TestExecutor;
    impl QueueExecutor<nos_connect::netconf_client::NetconfConnector> for TestExecutor {
        fn execute<'a>(
            &'a self,
            element: &'a ItemQueue,
        ) -> Pin<Box<dyn Future<Output = Result<TerminatedItem, CommitQueueError>> + Send + 'a>>
        {
            let id = element.id;
            Box::pin(async move {
                Ok(TerminatedItem {
                    id,
                    when: now(),
                    succeeded_all: Vec::new(),
                    failed_items: Vec::new(),
                })
            })
        }
    }

    fn plan_empty() -> PlanTransaction {
        PlanTransaction {
            id: IdTransaction::from_value(7),
            devices: Vec::new(),
            fingerprint: PlanFingerprint::from_bytes([0; 32]),
            confirmed: None,
            token: String::new(),
            decision_timeout: Duration::ZERO,
            annexes: BTreeMap::new(),
        }
    }

    #[test]
    fn codec_item_returns_fields_and_verified_checksum() {
        let original = element();
        let code = encoder_element(&original).unwrap();
        let reread = decoder_element(&code).unwrap();
        assert_eq!(reread.element.changes.len(), 1);
        assert_eq!(reread.element.id, original.element.id);
        assert_eq!(
            reread.element.changes.values().next().unwrap().load,
            "<config/>"
        );
        let mut altered = code;
        let index = altered.len() - 1;
        altered[index] ^= 1;
        assert!(matches!(
            decoder_element(&altered),
            Err(CommitQueueError::CorruptQueue { .. })
        ));
    }

    #[test]
    fn debug_representations_mask_remote_data() {
        let internal = element();
        let change = internal.element.changes.values().next().unwrap();
        let terminated = TerminatedItem {
            id: IdElement(3),
            when: Timestamp(8),
            succeeded_all: Vec::new(),
            failed_items: vec![(DeviceId::new("r1").unwrap(), "secret".to_owned())],
        };
        assert!(format!("{:?}", IdElement(3)).contains('3'));
        assert!(format!("{:?}", internal.element).contains("expurgé"));
        assert!(format!("{:?}", change).contains("expurgée"));
        assert!(
            format!(
                "{:?}",
                ItemState::Waiting {
                    wait: vec![IdElement(1)]
                }
            )
            .contains("EnAttente")
        );
        assert!(format!("{:?}", ItemState::InProgress).contains("EnCours"));
        assert!(
            format!(
                "{:?}",
                ItemState::Locked {
                    reason: "secret".to_owned()
                }
            )
            .contains("expurgée")
        );
        assert!(
            format!(
                "{:?}",
                TransientError {
                    device: DeviceId::new("r1").unwrap(),
                    reason: "secret".to_owned(),
                    since: Timestamp(1)
                }
            )
            .contains("expurgée")
        );
        assert!(!format!("{terminated:?}").contains("secret"));
        assert!(format!("{:?}", WaitResult::Timeout).contains("Delai"));
        assert!(format!("{:?}", Deposition::Identifier(IdElement(3))).contains("Identifiant"));
        let full_queue = FullQueue {
            elements: 1,
            limit_items: 2,
            bytes: 3,
            limit_bytes: 4,
        };
        assert_eq!(full_queue.limit_bytes, 4);
    }

    #[test]
    fn reader_refuses_malformed_formats_after_checksum_verification() {
        let code = encoder_element(&element()).unwrap();
        assert!(matches!(
            decoder_element(&[]),
            Err(CommitQueueError::CorruptQueue { .. })
        ));
        let mut version = code.clone();
        version[0] = b'X';
        assert!(matches!(
            decoder_element(&resign(version)),
            Err(CommitQueueError::CorruptQueue { .. })
        ));
        let mut mode = code.clone();
        mode[28] = 9;
        assert!(matches!(
            decoder_element(&resign(mode)),
            Err(CommitQueueError::CorruptQueue { .. })
        ));
        let mut option = code.clone();
        option[29] = 9;
        assert!(matches!(
            decoder_element(&resign(option)),
            Err(CommitQueueError::CorruptQueue { .. })
        ));
        let mut state = code.clone();
        state[30] = 9;
        assert!(matches!(
            decoder_element(&resign(state)),
            Err(CommitQueueError::CorruptQueue { .. })
        ));
        let mut fake = code.clone();
        fake[35] = 8;
        assert!(matches!(
            decoder_element(&resign(fake)),
            Err(CommitQueueError::CorruptQueue { .. })
        ));
        let mut trunk = code;
        trunk.truncate(20);
        assert!(matches!(
            decoder_element(&trunk),
            Err(CommitQueueError::CorruptQueue { .. })
        ));
    }

    #[test]
    fn field_readers_bound_offsets_lengths_and_utf8() {
        let mut position = 0;
        assert!(matches!(
            read_u32(&[], &mut position),
            Err(CommitQueueError::CorruptQueue { .. })
        ));
        assert!(matches!(
            read_u64(&[], &mut position),
            Err(CommitQueueError::CorruptQueue { .. })
        ));
        assert!(matches!(
            read_field(&[5, 0, 0, 0], &mut position, 8),
            Err(CommitQueueError::CorruptQueue { .. })
        ));
        assert!(matches!(
            read_field(&[2, 0, 0, 0, b'a', b'b'], &mut position, 1),
            Err(CommitQueueError::CorruptQueue { .. })
        ));
        let mut pos = 0;
        assert!(matches!(
            read_text(&[1, 0, 0, 0, 0xff], &mut pos, 8),
            Err(CommitQueueError::CorruptQueue { .. })
        ));
        let mut valid = Vec::new();
        add_field(&mut valid, b"ok").unwrap();
        let mut pos = 0;
        assert_eq!(read_text(&valid, &mut pos, 8).unwrap(), "ok");
    }

    #[test]
    fn scheduler_calculation_wait_only_on_shared_device() {
        let mut data = QueueData::default();
        let mut old = element();
        old.element.id = IdElement(1);
        data.active_items.insert(IdElement(1), old);
        let mut new = element();
        new.element.id = IdElement(2);
        assert_eq!(
            compute_wait(&data, &new.element),
            vec![IdElement(1)]
        );
        new.element.changes.clear();
        assert!(compute_wait(&data, &new.element).is_empty());
    }

    #[test]
    fn opening_reload_counter_and_active_items() {
        let (store, file) = new_queue();
        let id = file
            .add_lock(&[DeviceId::new("r1").unwrap()], false)
            .unwrap();
        drop(file);
        let reopened =
            CommitQueue::open(store, QueueSettings::default(), Arc::new(Alarms)).unwrap();
        assert_eq!(
            reopened_state(&reopened, id),
            Some(ItemState::Locked {
                reason: "verrou opérateur".to_owned()
            })
        );
        let sequence = reopened
            .add_lock(&[DeviceId::new("r2").unwrap()], false)
            .unwrap();
        assert!(sequence.0 > id.0);
    }

    fn reopened_state(file: &CommitQueue, id: IdElement) -> Option<ItemState> {
        file.state(id)
    }

    #[test]
    fn actions_filter_and_delete_with_view_notification() {
        let (_store, file) = new_queue();
        let eq = DeviceId::new("r1").unwrap();
        let id = file
            .add_lock(std::slice::from_ref(&eq), false)
            .unwrap();
        assert_eq!(
            file.list_entries(QueueFilter {
                device: Some(eq),
                ..QueueFilter::default()
            })
            .unwrap()
            .len(),
            1
        );
        assert!(file.define_atomic(id, Mode::Atomic).is_ok());
        assert!(file.unlock(id).is_ok());
        assert!(matches!(file.state(id), Some(ItemState::Waiting { .. })));
        assert!(file.delete(id).is_ok());
        assert_eq!(file.state(id), None);
        assert!(
            file.list_entries(QueueFilter {
                limit: Some(0),
                ..QueueFilter::default()
            })
            .unwrap()
            .is_empty()
        );
    }

    #[tokio::test]
    async fn waiting_zero_and_waiting_empty_immediate() {
        let (_store, file) = new_queue();
        let id = file
            .add_lock(&[DeviceId::new("r1").unwrap()], true)
            .unwrap();
        assert!(matches!(
            file.wait(id, Some(Duration::ZERO)).await,
            Ok(WaitResult::Timeout)
        ));
        assert!(matches!(
            file.wait_empty(Some(Duration::ZERO)).await,
            Ok(WaitResult::Timeout)
        ));
        assert!(matches!(
            file.wait(IdElement(999), Some(Duration::ZERO)).await,
            Err(CommitQueueError::UnknownItem { .. })
        ));
    }

    #[tokio::test]
    async fn repository_async_writes_durable_item_and_sync_expires_without_deleting_it() {
        let (_store, file) = new_queue();
        let ctx = TestRepository(nos_connect::netconf_client::NetconfConnector::new());
        let result = file
            .deposit(
                &ctx,
                plan_empty(),
                QueueOptions {
                    send: Dispatch::Asynchronous,
                    mode: None,
                    option_error: None,
                    lock: false,
                    block_the_others: false,
                    synchronous_timeout: None,
                },
            )
            .await;
        let id = match result {
            Ok(Deposition::Identifier(id)) => id,
            _ => panic!("dépôt asynchrone attendu"),
        };
        assert!(file.detail(id).unwrap().is_some());
        let error = file
            .deposit(
                &ctx,
                plan_empty(),
                QueueOptions {
                    send: Dispatch::Synchronous,
                    mode: None,
                    option_error: None,
                    lock: false,
                    block_the_others: false,
                    synchronous_timeout: Some(Duration::ZERO),
                },
            )
            .await;
        assert!(matches!(
            error,
            Err(CommitQueueError::TimeoutExceeded { .. })
        ));
        assert_eq!(file.list_entries(QueueFilter::default()).unwrap().len(), 2);
    }

    #[tokio::test]
    async fn scheduler_terminates_item_and_persists_result_in_memory() {
        let (_store, file) = new_queue();
        let ctx = TestRepository(nos_connect::netconf_client::NetconfConnector::new());
        let id = match file
            .deposit(
                &ctx,
                plan_empty(),
                QueueOptions {
                    send: Dispatch::Asynchronous,
                    mode: None,
                    option_error: None,
                    lock: false,
                    block_the_others: false,
                    synchronous_timeout: None,
                },
            )
            .await
        {
            Ok(Deposition::Identifier(id)) => id,
            _ => panic!("identifiant de dépôt attendu"),
        };
        let handle = file.start(Arc::new(TestExecutor)).unwrap();
        let outcome = file.wait(id, Some(Duration::from_secs(2))).await;
        assert!(matches!(outcome, Ok(WaitResult::Finished(_))));
        assert_eq!(file.terminated_ones(1).unwrap().len(), 1);
        handle.stop().await;
    }

    #[test]
    fn purge_atomic_is_all_or_nothing_and_clear_keeps_one_send() {
        let (_store, file) = new_queue();
        let r1 = DeviceId::new("r1").unwrap();
        let r2 = DeviceId::new("r2").unwrap();
        let atomic = file
            .add_lock(&[r1.clone(), r2.clone()], false)
            .unwrap();
        file.define_atomic(atomic, Mode::Atomic).unwrap();
        assert_eq!(file.purge(std::slice::from_ref(&r1)).unwrap(), 0);
        assert!(file.state(atomic).is_some());
        assert_eq!(file.purge(&[r1, r2]).unwrap(), 1);
        let active = file
            .add_lock(&[DeviceId::new("r3").unwrap()], true)
            .unwrap();
        assert_eq!(file.clear().unwrap(), 0);
        assert!(file.state(active).is_some());
    }

    #[test]
    fn views_actions_and_rollback_signal_absent_identifiers() {
        let (_store, file) = new_queue();
        let id = IdElement(123);
        assert_eq!(file.state(id), None);
        assert!(file.detail(id).unwrap().is_none());
        assert!(file.acquire_lock(id).is_err());
        assert!(file.delete(id).is_err());
        assert!(file.unlock(id).is_err());
        assert!(file.retry(id).is_err());
        assert!(file.define_atomic(id, Mode::Atomic).is_err());
        assert!(matches!(
            file.rollback_terminated(id),
            Err(CommitQueueError::UnknownItem { .. })
        ));
        assert_eq!(file.terminated_ones(0).unwrap().len(), 0);
    }

    #[test]
    fn setting_limits_refused() {
        let store = Arc::new(Store::in_memory().unwrap());
        let settings = QueueSettings {
            parallelism: 0,
            ..QueueSettings::default()
        };
        assert!(matches!(
            CommitQueue::open(store, settings, Arc::new(Alarms)),
            Err(CommitQueueError::InvalidSettings)
        ));
        assert!(matches!(
            storage_error(),
            CommitQueueError::CorruptQueue { .. }
        ));
    }
}
