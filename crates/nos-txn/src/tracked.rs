//! Suivi de bout en bout d'une transaction (contrat de WP106, `BRIEF-SIG-4`).
//!
//! Chaque transaction porte un [`IdTransaction`] et laisse deux traces :
//!
//! - des **étendues** `tracing` : une étendue racine [`TRANSACTION_SCOPE`] (champs
//!   [`FIELD_TRANSACTION_ID`], [`FIELD_DEVICE`], [`FIELD_PLAN_FINGERPRINT`]) et, dedans, **une étendue
//!   enfant par étape réellement exécutée**, nommée par l'une des constantes `ETENDUE_*` ci-dessous,
//!   ouverte et fermée dans l'ordre d'exécution ;
//! - une [`Chronology`] rendue dans le [`crate::application::ApplicationReport`] :
//!   la même suite d'étapes, avec début, durée et résultat.
//!
//! # Étendues
//!
//! | Constante | Nom | Quand |
//! |---|---|---|
//! | [`TRANSACTION_SCOPE`] | `transaction` | racine, de la première vérification à la fin |
//! | [`PLAN_CONTROL_SCOPE`] | `controle_plan` | empreinte attendue, plan et équipement concordants, copie à la version de base, plan vide ou non |
//! | [`CONNECTION_SCOPE`] | `connection` | ouverture de la session (SSH, `<hello>`) |
//! | [`LOCK_SCOPE`] | `lock` | étape `LockAction` |
//! | [`SYNC_CONTROL_SCOPE`] | `sync_control` | étape `CheckSync` (`get-config` de contrôle, comparé à la copie) |
//! | [`SEND_SCOPE`] | `send` | étape `Edit` (`edit-config`) |
//! | [`VALIDATION_SCOPE`] | `validation` | étape `Validate` (`validate`) |
//! | [`COMMIT_SCOPE`] | `commit` | étape `ValidateCandidate` (`commit`) |
//! | [`UNLOCK_SCOPE`] | `deverrouillage` | étape `Unlock`, ou `unlock` de nettoyage après un échec |
//! | [`SCOPE_ABANDON`] | `abandon` | `discard-changes` de nettoyage après un échec (ajout du contrat WP106) |
//! | [`REREAD_SCOPE`] | `rereading` | `get-config` de vérification |
//! | [`RECORDING_SCOPE`] | `recording` | commit du magasin (M3), et marqueurs de début et de clôture |
//!
//! Le calcul du plan ([`crate::plan::compute_plan`]) est pur : il n'ouvre aucune étendue.
//! La fermeture de la session (`close-session`) se fait dans l'étendue racine, sans étendue propre ;
//! elle apparaît dans [`ApplicationReport::sent`](crate::application::RapportApplication::envoye).
//!
//! # Échec
//!
//! Une étape qui échoue émet un événement de niveau `ERROR`, **dans l'étendue de l'étape**, avec les
//! champs [`FIELD_DEVICE`], [`FIELD_STEP`] (le nom de l'étendue), [`FIELD_EFFECT`] (voir
//! [`EffectOnDevice::label`](crate::erreurs::EffetSurEquipement::etiquette)) et
//! [`FIELD_ERROR_TAG`] quand une `<rpc-error>` existe (`error-tag` de la première `<rpc-error>`
//! de sévérité `error`). Un nettoyage qui échoue (`discard-changes`, `unlock`) émet un événement
//! `WARN` de mêmes champs ; il ne remplace jamais l'erreur d'origine. À la fin, l'étendue racine
//! reçoit le champ [`FIELD_RESULT`] : [`RESULT_APPLIED`], [`RESULT_NOTHING_TO_DO`] ou
//! [`RESULT_FAILURE`].
//!
//! # Aucun secret
//!
//! Aucun champ ni message `tracing` ne contient de mot de passe, de nom d'utilisateur, d'octets de
//! configuration ni d'octets d'un message NETCONF : seulement des identifiants, des noms d'étape, des
//! tailles (en octets), des empreintes et des étiquettes d'erreur. `BRIEF-SEC-1`.
//!
//! # Identifiant dans l'historique
//!
//! Le magasin (M3) n'a pas de champ « identifiant de transaction » : [`commit_message`] l'écrit
//! en dernière ligne du message du commit (`transaction <16 digits hexadécimaux>`), et
//! [`IdTransaction::from_message`] le relit. C'est ce qui relie une version de l'historique à ses
//! étendues `tracing` (`BRIEF-SIG-3`, `BRIEF-SIG-4`).
//!
//! # Marqueur d'intention
//!
//! Avant d'ouvrir la connexion, `apply_plan` écrit un commit **sans changement** dont le message
//! est [`start_message`] ; sur chaque échec il écrit au mieux un commit de fin ([`failure_message`]) ;
//! le commit final de succès ([`commit_message`]) clôt aussi. Une transaction est **à résoudre**
//! (voir [`unfinished_transactions`]) dans trois cas : son début n'a aucune fin (arrêt brutal, futur
//! abandonné) ; elle a échoué avec un effet `uncertain` ; elle a échoué avec un effet `modified`.
//! Une transaction à résoudre bloque `apply_plan` (`UnfinishedTransaction`) et est signalée par
//! `check-sync`. Les marqueurs ne portent aucun changement de config.
//!
//! La résolution est **explicite**, jamais devinée d'après un texte : [`close_transactions_unfinished`]
//! écrit un commit [`closure_message`] par transaction à résoudre. Elle est appelée par la commande
//! `sync-from` de WP125 après un `sync_from` réussi, **y compris « inchangé »**, et par la
//! commande d'acquittement manuel `device <id> acknowledge`. `check-sync` combiné à
//! `unfinished_transactions` se fait dans `nos-north` (WP125), pas dans `nos-devices`. Dans
//! `history_log`, les commits-marqueurs (début, échec, clôture) sont masqués sans `--device`, sauf
//! option ; aucun test ne suppose que la version suivante est `n + 1`.
//!
//! ```
//! use nos_txn::tracked::{commit_message, IdTransaction};
//!
//! let id = IdTransaction::from_value(0x1a2b);
//! assert_eq!(id.to_string(), "0000000000001a2b");
//! let message = commit_message("ajoute lo1", id);
//! assert_eq!(message, "ajoute lo1\n\ntransaction 0000000000001a2b");
//! assert_eq!(IdTransaction::from_message(&message), Some(id));
//! ```

use std::fmt;
use std::str::FromStr;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nos_store::engine::{Timestamp, DeviceId, Store, CommitNumber};

use crate::errors::{EffectOnDevice, TxnError};
use crate::plan::PlanFingerprint;

/// Nom de l'étendue racine d'une transaction.
pub const TRANSACTION_SCOPE: &str = "transaction";
/// Étendue du contrôle du plan avant toute connexion.
pub const PLAN_CONTROL_SCOPE: &str = "controle_plan";
/// Étendue de l'ouverture de la session.
pub const CONNECTION_SCOPE: &str = "connexion";
/// Étendue de l'étape `LockAction` (`lock`).
pub const LOCK_SCOPE: &str = "verrou";
/// Étendue de l'étape `CheckSync` : `get-config` de contrôle avant l'envoi.
pub const SYNC_CONTROL_SCOPE: &str = "controle_synchro";
/// Étendue de l'étape `Edit` (`edit-config`).
pub const SEND_SCOPE: &str = "envoi";
/// Étendue de l'étape `Validate` (`validate`).
pub const VALIDATION_SCOPE: &str = "validation";
/// Étendue de l'étape `ValidateCandidate` (`commit`).
pub const COMMIT_SCOPE: &str = "commit";
/// Étendue de l'étape `Unlock` (`unlock`), y compris le nettoyage après un échec.
pub const UNLOCK_SCOPE: &str = "deverrouillage";
/// Étendue du `discard-changes` de nettoyage après un échec. Ajout du contrat WP106 : sans elle, un
/// nettoyage serait invisible dans le suivi.
pub const SCOPE_ABANDON: &str = "abandon";
/// Étendue de la relecture de vérification (`get-config`).
pub const REREAD_SCOPE: &str = "relecture";
/// Étendue de l'enregistrement de la nouvelle config dans le magasin.
pub const RECORDING_SCOPE: &str = "enregistrement";

/// Champ de l'étendue racine : identifiant de la transaction (16 chiffres hexadécimaux).
pub const FIELD_TRANSACTION_ID: &str = "transaction_id";
/// Champ de l'étendue racine et des événements : nom de l'équipement.
pub const FIELD_DEVICE: &str = "equipement";
/// Champ de l'étendue racine : empreinte du plan (64 chiffres hexadécimaux).
pub const FIELD_PLAN_FINGERPRINT: &str = "empreinte_plan";
/// Champ des événements d'échec : nom de l'étape (celui de son étendue).
pub const FIELD_STEP: &str = "etape";
/// Champ des événements d'échec : `error-tag` de la première `<rpc-error>` de sévérité `error`.
pub const FIELD_ERROR_TAG: &str = "error_tag";
/// Champ des événements d'échec : effet sur l'équipement (`unchanged`, `uncertain`, `modified`).
pub const FIELD_EFFECT: &str = "effet";
/// Champ de l'étendue racine, rempli à la fin : issue de la transaction.
pub const FIELD_RESULT: &str = "resultat";
/// Valeur de [`FIELD_RESULT`] : le plan a été appliqué et la copie enregistrée.
pub const RESULT_APPLIED: &str = "applique";
/// Valeur de [`FIELD_RESULT`] : plan vide, rien n'a été envoyé ni enregistré.
pub const RESULT_NOTHING_TO_DO: &str = "rien à faire";
/// Valeur de [`FIELD_RESULT`] : la transaction a échoué (voir l'événement `ERROR`).
pub const RESULT_FAILURE: &str = "echec";

/// Identifiant d'une transaction : un `u64` unique dans le processus.
///
/// `Display` : 16 chiffres hexadécimaux minuscules, complétés par des zéros à gauche.
/// [`IdTransaction::new`] rend des identifiants **strictement croissants** dans un processus ;
/// la valeur est `(32 bits mélangeant les nanosecondes Unix de la première demande et le numéro du
/// processus) × 2^32 + compteur`. L'unicité **garantie** est celle du processus (compteur) ; entre
/// deux commandes lancées dans la même seconde, les nanosecondes et le pid les distinguent (collision
/// possible seulement si les 32 bits mélangés coïncident, environ une chance sur 4 milliards).
/// L'identifiant se retrouve dans l'historique du magasin, voir [`commit_message`].
///
/// ```
/// use nos_txn::tracked::IdTransaction;
///
/// let a = IdTransaction::new();
/// let b = IdTransaction::new();
/// assert!(b > a);
/// assert_eq!(a.to_string().len(), 16);
/// assert_eq!(a.to_string().parse::<IdTransaction>().ok(), Some(a));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IdTransaction(u64);

impl IdTransaction {
    /// Nouvel identifiant, strictement supérieur à tous ceux déjà rendus dans ce processus (sûr
    /// entre fils). Seule fonction non pure de la création d'un plan (un compteur atomique) :
    /// `compute_plan` reste déterministe sur `load`, `steps` et `fingerprint`, pas sur `id`.
    ///
    /// ```
    /// use nos_txn::tracked::IdTransaction;
    ///
    /// assert_ne!(IdTransaction::new(), IdTransaction::new());
    /// ```
    pub fn new() -> IdTransaction {
        static BASE: OnceLock<u64> = OnceLock::new();
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let base = *BASE.get_or_init(|| {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0);
            let pid = u64::from(std::process::id());
            let high = (nanos ^ pid.wrapping_mul(0x9E37_79B1)) & 0xFFFF_FFFF;
            high << 32
        });
        IdTransaction(base.wrapping_add(COUNTER.fetch_add(1, Ordering::Relaxed)))
    }

    /// Construit un identifiant à partir de sa valeur (tests, relecture de l'historique).
    ///
    /// ```
    /// use nos_txn::tracked::IdTransaction;
    ///
    /// assert_eq!(IdTransaction::from_value(255).value(), 255);
    /// ```
    pub fn from_value(value: u64) -> IdTransaction {
        IdTransaction(value)
    }

    /// La valeur numérique.
    ///
    /// ```
    /// use nos_txn::tracked::IdTransaction;
    ///
    /// assert_eq!(IdTransaction::from_value(7).value(), 7);
    /// ```
    pub fn value(&self) -> u64 {
        self.0
    }

    /// Relit l'identifiant écrit par [`commit_message`] (commit de succès) : la **dernière** ligne
    /// du message, sans les sauts de ligne finaux, doit être exactement `transaction ` suivi de 16
    /// chiffres hexadécimaux (minuscules ou majuscules) ; sinon `None`. Aucune autre ligne n'est
    /// regardée. Ne reconnaît pas les marqueurs de début et d'échec : voir [`parse_message`].
    ///
    /// ```
    /// use nos_txn::tracked::IdTransaction;
    ///
    /// assert_eq!(
    ///     IdTransaction::from_message("sync-from r1\n\ntransaction 00000000000000ff\n"),
    ///     Some(IdTransaction::from_value(255))
    /// );
    /// assert_eq!(IdTransaction::from_message("sans identifiant"), None);
    /// ```
    pub fn from_message(message: &str) -> Option<IdTransaction> {
        match parse_message(message)? {
            TransactionMark {
                id,
                kind: BrandKind::Success,
            } => Some(id),
            _ => None,
        }
    }
}

impl fmt::Display for IdTransaction {
    /// 16 chiffres hexadécimaux minuscules (`{:016x}`).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:016x}", self.0)
    }
}

impl FromStr for IdTransaction {
    type Err = TxnError;

    /// Lit exactement 16 chiffres hexadécimaux (minuscules ou majuscules), sans préfixe ni blanc ;
    /// aller-retour avec `Display`.
    ///
    /// # Erreurs
    ///
    /// [`TxnError::InvalidIdentifier`] avec le texte reçu.
    fn from_str(text: &str) -> Result<IdTransaction, TxnError> {
        if text.len() != 16 || !text.bytes().all(|o| o.is_ascii_hexdigit()) {
            return Err(TxnError::InvalidIdentifier {
                text: text.to_owned(),
                reason: "16 chiffres hexadécimaux attendus".to_owned(),
            });
        }
        u64::from_str_radix(text, 16)
            .map(IdTransaction)
            .map_err(|e| TxnError::InvalidIdentifier {
                text: text.to_owned(),
                reason: e.to_string(),
            })
    }
}

/// Message du commit du magasin pour une transaction : `message` (celui de l'utilisateur), une ligne
/// vide, puis `transaction <id>`. Si `message` est vide : `transaction <id>` seul. Le message de
/// l'utilisateur est recopié tel quel (aucune troncature). C'est la seule façon de retrouver
/// l'identifiant de transaction d'une version de l'historique (`BRIEF-SIG-3`).
///
/// ```
/// use nos_txn::tracked::{commit_message, IdTransaction};
///
/// let id = IdTransaction::from_value(1);
/// assert_eq!(commit_message("", id), "transaction 0000000000000001");
/// assert_eq!(commit_message("j1", id), "j1\n\ntransaction 0000000000000001");
/// ```
pub fn commit_message(message: &str, id: IdTransaction) -> String {
    if message.is_empty() {
        format!("transaction {id}")
    } else {
        format!("{message}\n\ntransaction {id}")
    }
}

/// Message du commit de **début** (marqueur d'intention) :
/// `transaction <id> : début (équipement <équipement>, fingerprint <64 digits hexadécimaux>)`, une
/// seule ligne. Écrit avant l'ouverture de la connexion, dans un commit sans changement.
///
/// ```
/// use nos_store::engine::DeviceId;
/// use nos_txn::plan::PlanFingerprint;
/// use nos_txn::tracked::{start_message, IdTransaction};
///
/// # fn exemple() -> Result<(), nos_store::errors::StorageError> {
/// let m = start_message(
///     IdTransaction::from_value(1),
///     &DeviceId::new("r1")?,
///     &PlanFingerprint::from_bytes([0; 32]),
/// );
/// assert!(m.starts_with("transaction 0000000000000001 : début (équipement r1, empreinte 00"));
/// # Ok(()) }
/// ```
pub fn start_message(
    id: IdTransaction,
    device: &DeviceId,
    fingerprint: &PlanFingerprint,
) -> String {
    format!("transaction {id} : début (équipement {device}, empreinte {fingerprint})")
}

/// Message du commit de **clôture sur échec** : `transaction <id> : échec (effect <étiquette>)`, où
/// l'étiquette est celle de [`EffectOnDevice::label`]. Écrit au mieux (une erreur d'écriture
/// est un `WARN`, jamais un remplacement de l'erreur d'origine).
///
/// ```
/// use nos_txn::errors::EffectOnDevice;
/// use nos_txn::tracked::{failure_message, IdTransaction};
///
/// assert_eq!(
///     failure_message(IdTransaction::from_value(1), EffectOnDevice::Uncertain),
///     "transaction 0000000000000001 : échec (effet incertain)"
/// );
/// ```
pub fn failure_message(id: IdTransaction, effect: EffectOnDevice) -> String {
    format!("transaction {id} : échec (effet {})", effect.label())
}

/// Message du commit de **clôture explicite** : `transaction <id> : clusterôture (<reason>)`. `reason`
/// tient sur une ligne (les sauts de ligne sont remplacés par une espace). Voir
/// [`close_transactions_unfinished`].
///
/// ```
/// use nos_txn::tracked::{closure_message, IdTransaction};
///
/// assert_eq!(
///     closure_message(IdTransaction::from_value(1), "sync-from r1"),
///     "transaction 0000000000000001 : clôture (sync-from r1)"
/// );
/// ```
pub fn closure_message(id: IdTransaction, reason: &str) -> String {
    format!(
        "transaction {id} : clôture ({})",
        reason.replace(['\n', '\r'], " ")
    )
}

/// Nature d'un message de commit relié à une transaction.
///
/// ```
/// use nos_txn::tracked::BrandKind;
///
/// assert_ne!(BrandKind::Success, BrandKind::Failure { effect: "inchange".to_owned() });
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrandKind {
    /// Marqueur de début ([`start_message`]).
    Begin {
        /// Équipement visé (texte, tel qu'écrit).
        device: String,
        /// Empreinte du plan (64 chiffres hexadécimaux, telle qu'écrite).
        fingerprint: String,
    },
    /// Clôture sur échec ([`failure_message`]).
    Failure {
        /// Étiquette de l'effet (`unchanged`, `uncertain`, `modified`).
        effect: String,
    },
    /// Commit de succès ([`commit_message`]).
    Success,
    /// Clôture explicite ([`closure_message`]).
    Closure {
        /// Raison écrite par l'appelant.
        reason: String,
    },
}

/// Une transaction reconnue dans le message d'un commit.
///
/// ```
/// use nos_txn::tracked::{parse_message, BrandKind, IdTransaction};
///
/// let m = parse_message("transaction 0000000000000002 : échec (effet modifie)");
/// assert_eq!(
///     m.map(|m| (m.id, m.kind)),
///     Some((IdTransaction::from_value(2), BrandKind::Failure { effect: "modifie".to_owned() }))
/// );
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionMark {
    /// Identifiant de transaction.
    pub id: IdTransaction,
    /// Début, échec ou succès.
    pub kind: BrandKind,
}

/// Reconnaît, dans la **dernière ligne** d'un message de commit (sauts de ligne finaux ignorés), un
/// des quatre formats : `transaction <id>` (succès), `transaction <id> : début (équipement <eq>,
/// empreinte <hex>)`, `transaction <id> : échec (effet <effet>)`, `transaction <id> : clôture
/// (<raison>)`. All other text : `None`.
///
/// ```
/// use nos_txn::tracked::{parse_message, BrandKind};
///
/// assert!(parse_message("rien").is_none());
/// let m = parse_message("j1\n\ntransaction 0000000000000003");
/// assert_eq!(m.map(|m| m.kind), Some(BrandKind::Success));
/// ```
pub fn parse_message(message: &str) -> Option<TransactionMark> {
    let line = message.trim_end_matches(['\n', '\r']).rsplit('\n').next()?;
    let remains = line.strip_prefix("transaction ")?;
    if remains.len() < 16 || !remains.is_char_boundary(16) {
        return None;
    }
    let (hex, sequence) = remains.split_at(16);
    let id = hex.parse::<IdTransaction>().ok()?;
    let kind = if sequence.is_empty() {
        BrandKind::Success
    } else if let Some(body) = sequence
        .strip_prefix(" : début (équipement ")
        .and_then(|s| s.strip_suffix(')'))
    {
        let (device, fingerprint) = body.split_once(", empreinte ")?;
        BrandKind::Begin {
            device: device.to_owned(),
            fingerprint: fingerprint.to_owned(),
        }
    } else if let Some(reason) = sequence
        .strip_prefix(" : clôture (")
        .and_then(|s| s.strip_suffix(')'))
    {
        BrandKind::Closure {
            reason: reason.to_owned(),
        }
    } else {
        let effect = sequence
            .strip_prefix(" : échec (effet ")
            .and_then(|s| s.strip_suffix(')'))?;
        BrandKind::Failure {
            effect: effect.to_owned(),
        }
    };
    Some(TransactionMark { id, kind })
}

/// Où en est une transaction à résoudre.
///
/// ```
/// use nos_txn::tracked::TransactionState;
///
/// assert_ne!(TransactionState::Opened, TransactionState::ModifiedFailure);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransactionState {
    /// Début sans fin : arrêt brutal ou futur abandonné.
    Opened,
    /// Échec avec un effet `uncertain` sur l'équipement.
    UncertainFailure,
    /// Échec avec un effet `modified` sur l'équipement.
    ModifiedFailure,
}

/// Une transaction à résoudre (début sans fin, ou échec `uncertain` / `modified`, sans clôture).
///
/// ```no_run
/// # fn exemple(t: nos_txn::tracked::UnfinishedTransaction) {
/// println!("{} sur {} depuis le commit {} : {:?}", t.id, t.device, t.commit, t.state);
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnfinishedTransaction {
    /// Identifiant de la transaction.
    pub id: IdTransaction,
    /// Équipement visé.
    pub device: DeviceId,
    /// Empreinte du plan annoncée au début.
    pub fingerprint: PlanFingerprint,
    /// Commit du marqueur de début.
    pub commit: CommitNumber,
    /// Auteur du marqueur de début.
    pub author: String,
    /// Heure du marqueur de début.
    pub timestamp: Timestamp,
    /// Pourquoi elle est à résoudre.
    pub state: TransactionState,
}

/// Les transactions à résoudre, du plus récent au plus ancien, éventuellement limitées à un
/// équipement. Lit le journal (`Store::log`, du plus récent au plus ancien) ; ne modifie rien.
///
/// Parcours du plus récent au plus ancien, sur les messages reconnus par [`parse_message`] : un
/// succès, une clôture, ou un échec d'effet `unchanged` d'une transaction la **termine** ; un échec
/// d'effet `uncertain` ou `modified` la marque `UncertainFailure` / `ModifiedFailure` (sauf si une
/// clôture, plus récente, l'a déjà terminée) ; son marqueur de début (qui donne l'équipement et
/// l'empreinte) est rendu si elle n'est pas terminée. Un début sans aucune fin est `Opened`. Aucune
/// autre cause ne clôt (pas de lecture du texte `sync-from`). Un message illisible est ignoré.
/// `check-sync` signale la **première** entrée d'état `UncertainFailure` ou `ModifiedFailure` (la dernière
/// transaction à effet) et toutes les `Opened`. Complexité `O(count de commits)` en J1 (point
/// ouvert : index).
///
/// # Erreurs
///
/// [`TxnError::Storage`] (lecture du journal).
///
/// ```no_run
/// use nos_store::engine::Store;
/// use nos_txn::tracked::unfinished_transactions;
///
/// # fn exemple(store: &Store) -> Result<(), nos_txn::errors::TxnError> {
/// for t in unfinished_transactions(store, None)? {
///     println!("transaction {} à résoudre sur {} ({:?})", t.id, t.device, t.state);
/// }
/// # Ok(()) }
/// ```
pub fn unfinished_transactions(
    store: &Store,
    device: Option<&DeviceId>,
) -> Result<Vec<UnfinishedTransaction>, TxnError> {
    let mut transactions = crate::transaction::multiple_unfinished_transactions(store)?;
    if let Some(device) = device {
        transactions.retain(|transaction| &transaction.device == device);
    }
    Ok(transactions)
}

/// Clôture **explicitement** toutes les transactions à résoudre de `device` : un commit sans
/// changement `transaction <id> : clusterôture (<reason>)` ([`closure_message`]) par transaction rendue
/// par [`unfinished_transactions`] pour cet équipement. Rend les numéros des commits écrits (liste
/// vide s'il n'y avait rien : aucun commit). Les commits ont pour auteur `author` (non vide) et pour
/// heure `timestamp`.
///
/// Appelée par la commande `sync-from` de WP125 après un `sync_from` réussi (y compris
/// « inchangé »), et par la commande `device <id> acknowledge`. Idempotente : un second appel ne
/// trouve plus rien. N'écrit aucun changement de config.
///
/// # Erreurs
///
/// [`TxnError::Storage`] (lecture ou écriture ; les commits déjà écrits restent écrits).
///
/// ```no_run
/// use nos_store::engine::{Timestamp, DeviceId, Store};
/// use nos_txn::tracked::close_transactions_unfinished;
///
/// # fn exemple(store: &Store, r1: &DeviceId) -> Result<(), nos_txn::errors::TxnError> {
/// let commits = close_transactions_unfinished(store, r1, "alice", Timestamp(1), "sync-from r1")?;
/// println!("{} transaction(s) close(s)", commits.len());
/// # Ok(()) }
/// ```
pub fn close_transactions_unfinished(
    store: &Store,
    device: &DeviceId,
    author: &str,
    timestamp: Timestamp,
    reason: &str,
) -> Result<Vec<CommitNumber>, TxnError> {
    let unfinished = unfinished_transactions(store, Some(device))?;
    if unfinished.is_empty() {
        return Ok(Vec::new());
    }

    let mut number_list = Vec::with_capacity(unfinished.len());
    let log = store
        .log(&nos_store::history_log::LogFilter::default())
        .map_err(TxnError::Storage)?;
    for t in unfinished {
        let is_j2 = log.iter().any(|c| {
            c.message.starts_with("cible ")
                && parse_message(&c.message).is_some_and(|m| m.id == t.id)
        });
        let msg = if is_j2 {
            crate::transaction::closure_device_message(t.id, device, reason)
        } else {
            closure_message(t.id, reason)
        };
        let commit = nos_store::engine::NewCommit {
            author: author.to_owned(),
            message: msg,
            timestamp,
            changes: Vec::new(),
        };
        let number = store
            .validate_commit(commit)
            .map_err(TxnError::Storage)?;
        number_list.push(number);
    }

    Ok(number_list)
}

/// Une étape de la chronologie.
///
/// `step` est le nom de l'étendue (`connection`, `send`…). `start` se compte depuis le début de la
/// transaction (de la première vérification de `apply_plan`). `outcome` vaut `Ok(())` ou le
/// texte de l'erreur (sans contenu de configuration).
///
/// ```
/// use std::time::Duration;
/// use nos_txn::tracked::TrackedEvent;
///
/// let e = TrackedEvent {
///     step: "envoi",
///     start: Duration::from_millis(3),
///     duration: Duration::from_millis(12),
///     outcome: Ok(()),
/// };
/// assert!(e.outcome.is_ok());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackedEvent {
    /// Nom de l'étape (l'une des constantes `ETENDUE_*`, sauf la racine).
    pub step: &'static str,
    /// Instant de début, depuis le début de la transaction.
    pub start: Duration,
    /// Durée de l'étape.
    pub duration: Duration,
    /// Issue de l'étape : `Ok(())` ou le texte de l'erreur.
    pub outcome: Result<(), String>,
}

/// Les étapes d'une transaction, dans l'ordre où elles ont **commencé**.
///
/// Ne contient que les étapes réellement exécutées. Les nettoyages (`abandon`, `deverrouillage`
/// après un échec) y figurent aussi ; sur un échec la chronologie n'est pas rendue (l'erreur est
/// rendue seule) : elle se lit alors dans les étendues `tracing`.
///
/// ```
/// use nos_txn::tracked::Chronology;
///
/// let c = Chronology::default();
/// assert!(c.0.is_empty());
/// assert!(c.steps().is_empty());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Chronology(pub Vec<TrackedEvent>);

impl Chronology {
    /// Les noms des étapes, dans l'ordre.
    ///
    /// ```
    /// use std::time::Duration;
    /// use nos_txn::tracked::{Chronology, TrackedEvent};
    ///
    /// let c = Chronology(vec![TrackedEvent {
    ///     step: "connexion",
    ///     start: Duration::ZERO,
    ///     duration: Duration::from_millis(1),
    ///     outcome: Ok(()),
    /// }]);
    /// assert_eq!(c.steps(), vec!["connection"]);
    /// ```
    pub fn steps(&self) -> Vec<&'static str> {
        self.0.iter().map(|e| e.step).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_store::engine::NewCommit;

    // exigence: BRIEF-SIG-4
    #[test]
    fn uniqueness_ten_thousand_draws() {
        use std::collections::HashSet;
        let mut seen_items = HashSet::with_capacity(10_000);
        for _ in 0..10_000 {
            let id = IdTransaction::new();
            assert!(seen_items.insert(id));
        }
        assert_eq!(seen_items.len(), 10_000);
    }

    // exigence: NSO-TXN-ATOMIQUE-02, NSO-TXN-PROGRESSION-03
    #[test]
    fn tracked_unfinished_transactions_states_and_order() {
        let store = Store::in_memory().unwrap();
        let r1 = DeviceId::new("r1").unwrap();
        let fp = PlanFingerprint::from_bytes([0u8; 32]);

        // 1. Transaction 1: Debut + Echec(Incertain)
        let id1 = IdTransaction::new();
        store
            .validate_commit(NewCommit {
                author: "alice".to_owned(),
                message: start_message(id1, &r1, &fp),
                timestamp: Timestamp(1),
                changes: Vec::new(),
            })
            .unwrap();
        store
            .validate_commit(NewCommit {
                author: "alice".to_owned(),
                message: failure_message(id1, EffectOnDevice::Uncertain),
                timestamp: Timestamp(2),
                changes: Vec::new(),
            })
            .unwrap();

        // 2. Transaction 2: Debut seul (Ouverte)
        let id2 = IdTransaction::new();
        store
            .validate_commit(NewCommit {
                author: "bob".to_owned(),
                message: start_message(id2, &r1, &fp),
                timestamp: Timestamp(3),
                changes: Vec::new(),
            })
            .unwrap();

        // 3. Transaction 3: Debut + Echec(Modifie)
        let id3 = IdTransaction::new();
        store
            .validate_commit(NewCommit {
                author: "charlie".to_owned(),
                message: start_message(id3, &r1, &fp),
                timestamp: Timestamp(4),
                changes: Vec::new(),
            })
            .unwrap();
        store
            .validate_commit(NewCommit {
                author: "charlie".to_owned(),
                message: failure_message(id3, EffectOnDevice::Modified),
                timestamp: Timestamp(5),
                changes: Vec::new(),
            })
            .unwrap();

        // 4. Transaction 4: Debut + Echec(Inchange) -> Terminée
        let id4 = IdTransaction::new();
        store
            .validate_commit(NewCommit {
                author: "dave".to_owned(),
                message: start_message(id4, &r1, &fp),
                timestamp: Timestamp(6),
                changes: Vec::new(),
            })
            .unwrap();
        store
            .validate_commit(NewCommit {
                author: "dave".to_owned(),
                message: failure_message(id4, EffectOnDevice::Unchanged),
                timestamp: Timestamp(7),
                changes: Vec::new(),
            })
            .unwrap();

        // 5. Transaction 5: Debut + Succes -> Terminée
        let id5 = IdTransaction::new();
        store
            .validate_commit(NewCommit {
                author: "eve".to_owned(),
                message: start_message(id5, &r1, &fp),
                timestamp: Timestamp(8),
                changes: Vec::new(),
            })
            .unwrap();
        store
            .validate_commit(NewCommit {
                author: "eve".to_owned(),
                message: commit_message("ok", id5),
                timestamp: Timestamp(9),
                changes: Vec::new(),
            })
            .unwrap();

        let unfinished = unfinished_transactions(&store, Some(&r1)).unwrap();
        // Doit contenir id3 (EchecModifie), id2 (Ouverte), id1 (EchecIncertain) dans cet ordre
        assert_eq!(unfinished.len(), 3);
        assert_eq!(unfinished[0].id, id3);
        assert_eq!(unfinished[0].state, TransactionState::ModifiedFailure);
        assert_eq!(unfinished[1].id, id2);
        assert_eq!(unfinished[1].state, TransactionState::Opened);
        assert_eq!(unfinished[2].id, id1);
        assert_eq!(unfinished[2].state, TransactionState::UncertainFailure);

        // Clôture des transactions
        let closed = close_transactions_unfinished(
            &store,
            &r1,
            "admin",
            Timestamp(10),
            "cloture test",
        )
        .unwrap();
        assert_eq!(closed.len(), 3);

        // Deuxième appel idempotent
        let clos2 = close_transactions_unfinished(
            &store,
            &r1,
            "admin",
            Timestamp(11),
            "cloture test",
        )
        .unwrap();
        assert!(clos2.is_empty());
        assert!(
            unfinished_transactions(&store, Some(&r1))
                .unwrap()
                .is_empty()
        );
    }

    // exigence: NSO-TXN-ATOMIQUE-01
    #[test]
    fn tracked_unfinished_transaction_covers_all_devices() {
        let store = Store::in_memory().unwrap();
        let r1 = DeviceId::new("r1").unwrap();
        let r2 = DeviceId::new("r2").unwrap();
        let id = IdTransaction::new();
        let fingerprint = PlanFingerprint::from_bytes([7; 32]);
        for (index, device) in [(&r1, 1), (&r2, 2)] {
            store
                .validate_commit(NewCommit {
                    author: "alice".to_owned(),
                    message: start_message(id, index, &fingerprint),
                    timestamp: Timestamp(device),
                    changes: Vec::new(),
                })
                .unwrap();
        }

        let unfinished = unfinished_transactions(&store, None).unwrap();
        assert_eq!(unfinished.len(), 2);
        assert!(
            unfinished
                .iter()
                .all(|t| t.id == id && t.state == TransactionState::Opened)
        );
        assert!(unfinished.iter().any(|t| t.device == r1));
        assert!(unfinished.iter().any(|t| t.device == r2));
    }

    // exigence: NSO-TXN-ATOMIQUE-01, NSO-TXN-HORSBANDE-01
    #[test]
    fn tracked_filters_j2_markers_per_device_and_guards_effective_failures() {
        let store = Store::in_memory().unwrap();
        let r1 = DeviceId::new("r1").unwrap();
        let r2 = DeviceId::new("r2").unwrap();
        let id = IdTransaction::from_value(216);
        let fingerprint = PlanFingerprint::from_bytes([8; 32]);
        for (device, timestamp) in [(&r1, 1), (&r2, 2)] {
            store
                .validate_commit(NewCommit {
                    author: "alice".into(),
                    message: crate::transaction::start_target_message(
                        id, device, &fingerprint, &fingerprint,
                    ),
                    timestamp: Timestamp(timestamp),
                    changes: Vec::new(),
                })
                .unwrap();
        }
        store
            .validate_commit(NewCommit {
                author: "alice".into(),
                message: crate::transaction::device_failure_message(
                    id,
                    &r1,
                    crate::errors::EffectOnDevice::Modified,
                ),
                timestamp: Timestamp(3),
                changes: Vec::new(),
            })
            .unwrap();

        let r1_unfinished = unfinished_transactions(&store, Some(&r1)).unwrap();
        assert_eq!(r1_unfinished.len(), 1);
        assert_eq!(r1_unfinished[0].state, TransactionState::ModifiedFailure);
        assert!(
            unfinished_transactions(&store, Some(&r2)).unwrap()[0].state
                == TransactionState::Opened
        );
    }

    // exigence: NSO-TXN-ATOMIQUE-01
    #[test]
    fn final_success_wins_over_newer_device_failure() {
        let store = Store::in_memory().unwrap();
        let r1 = DeviceId::new("r1").unwrap();
        let id = IdTransaction::from_value(217);
        let fingerprint = PlanFingerprint::from_bytes([9; 32]);
        store
            .validate_commit(NewCommit {
                author: "alice".into(),
                message: crate::transaction::start_target_message(id, &r1, &fingerprint, &fingerprint),
                timestamp: Timestamp(1),
                changes: Vec::new(),
            })
            .unwrap();
        store
            .validate_commit(NewCommit {
                author: "alice".into(),
                message: crate::tracked::commit_message("ok", id),
                timestamp: Timestamp(2),
                changes: Vec::new(),
            })
            .unwrap();
        store
            .validate_commit(NewCommit {
                author: "alice".into(),
                message: crate::transaction::device_failure_message(
                    id,
                    &r1,
                    crate::errors::EffectOnDevice::Uncertain,
                ),
                timestamp: Timestamp(3),
                changes: Vec::new(),
            })
            .unwrap();
        assert!(
            unfinished_transactions(&store, Some(&r1))
                .unwrap()
                .is_empty()
        );
    }

    // exigence: BRIEF-SIG-3, BRIEF-SIG-4
    #[test]
    fn test_transaction_id_methods_and_messages() {
        use std::str::FromStr;

        let id = IdTransaction::from_value(42);
        assert_eq!(id.value(), 42);
        assert_eq!(id.to_string(), "000000000000002a");

        let id_str = IdTransaction::from_str("000000000000002a").unwrap();
        assert_eq!(id_str, id);
        assert!(IdTransaction::from_str("invalide").is_err());

        let r1 = DeviceId::new("r1").unwrap();
        let fp = PlanFingerprint::from_bytes([1u8; 32]);

        let msg_start = start_message(id, &r1, &fp);
        assert_eq!(IdTransaction::from_message(&msg_start), None);

        let msg_com = commit_message("ok", id);
        assert_eq!(IdTransaction::from_message(&msg_com), Some(id));

        let msg_comment_empty = commit_message("", id);
        assert_eq!(msg_comment_empty, "transaction 000000000000002a");
        assert_eq!(IdTransaction::from_message(&msg_comment_empty), Some(id));

        let msg_failure = failure_message(id, EffectOnDevice::Unchanged);
        assert_eq!(IdTransaction::from_message(&msg_failure), None);

        let msg_closed = closure_message(id, "resolu");
        assert_eq!(IdTransaction::from_message(&msg_closed), None);

        assert_eq!(IdTransaction::from_message("message quelconque"), None);
    }

    // exigence: NSO-TXN-PROGRESSION-03
    #[test]
    fn chronology_preserves_order_and_outcome_without_returning_message_detail() {
        let chronology = Chronology(vec![
            TrackedEvent {
                step: "connexion",
                start: Duration::ZERO,
                duration: Duration::from_millis(2),
                outcome: Ok(()),
            },
            TrackedEvent {
                step: "envoi",
                start: Duration::from_millis(2),
                duration: Duration::from_millis(5),
                outcome: Err("edit-config refusé".into()),
            },
        ]);
        assert_eq!(chronology.steps(), vec!["connexion", "envoi"]);
        assert!(matches!(chronology.0[0].outcome, Ok(())));
        assert_eq!(chronology.0[1].duration, Duration::from_millis(5));
        assert!(
            chronology.0[1]
                .outcome
                .as_ref()
                .unwrap_err()
                .contains("refusé")
        );
    }
}
