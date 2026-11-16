//! Commit confirmé demandé par l'utilisateur et retour automatique (contrat J2 de WP203, corps de
//! WP217).
//!
//! `transaction apply --confirmed <s>` envoie à chaque équipement un commit confirmé avec un jeton
//! `persist` ; le **retour automatique est celui des équipements** (`RFC6241-8.4.1-MUST-1`,
//! `-MUST-5`) : la CLI exécute une commande puis sort, aucun minuteur ne reste en vie côté serveur.
//! Le magasin ne reçoit le commit de config qu'à la confirmation ; avant, il n'a que des marqueurs.
//! Les commandes suivantes (`confirm`, `cancel`, `state`, `resume`) constatent et closent.
//!
//! # Marqueur d'attente
//!
//! Commit **sans changement**, écrit après la relecture de la config provisoire. Message (la dernière
//! ligne est le marqueur ; ce qui la précède est le message de l'utilisateur, éventuellement sur
//! plusieurs lignes) :
//!
//! ```text
//! <message de l'utilisateur>
//!
//! transaction <id> : attente (jusqu'à <ms>, jeton <jeton>, équipements <r1,r2>)
//! ```
//!
//! `<ms>` : millisecondes Unix UTC. `<token>` : `[A-Za-z0-9._-]{1,64}`. Équipements triés, séparés by
//! item virgule without space. Message empty : le marker only. [`crate::tracked::parse_message`]
//! de J1 **ne reconnaît step** cette line (J1 inchangé) : le début de chaque équipement remains donc
//! « is_open » purpose J1 (donc `apply_plan` refused). L'author est celui du commit.
//!
//! ```
//! use nos_store::moteur::Horodatage;
//! use nos_txn::confirme::{analyser_message_attente, message_attente, MarqueAttente};
//! use nos_txn::suivi::IdTransaction;
//!
//! # fn exemple() -> Result<(), nos_store::erreurs::ErreurStockage> {
//! let marque = MarqueAttente {
//!     id: IdTransaction::depuis_valeur(7),
//!     jusqu_a: Horodatage(1_700_000_090_000),
//!     jeton: "nos-0000000000000007".to_owned(),
//!     equipements: vec![nos_store::engine::DeviceId::new("r1")?],
//!     message: "deploy 7".to_owned(),
//! };
//! let texte = message_attente(&marque);
//! assert_eq!(analyser_message_attente(&texte), Some(marque));
//! # Ok(()) }
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use nos_connect::netconf_client::{Connector, DeviceSession};
use nos_data::diff::diff;
use nos_store::audit::{
    TouchPath, AuditEvent, EventKind, ActorIdentity, OperationPath, EntryListener,
};
use nos_store::history_log::LogFilter;
use nos_store::engine::{
    DeviceChange, Timestamp, DeviceId, Store, NewCommit, CommitNumber,
};

use crate::errors::TxnError;
use crate::tracked::IdTransaction;
use crate::tracked::{BrandKind, parse_message, commit_message};
use crate::transaction::{TransactionContext, TransactionResult};

fn commit_confirmed_event(
    author: &str,
    timestamp: Timestamp,
    id: IdTransaction,
    changes: &[DeviceChange],
) -> Result<AuditEvent, nos_store::errors::AuditError> {
    use nos_data::diff::ChangeKind;
    let actor = ActorIdentity::new_value(author, EntryListener::Internal)?;
    let mut event_item = AuditEvent::new(timestamp, actor, EventKind::Commit);
    event_item.transaction = Some(id.to_string());
    for change in changes {
        if let DeviceChange::Config {
            device,
            difference,
            ..
        } = change
        {
            for line in difference.changes() {
                if event_item.paths.len() >= 10_000 {
                    return Err(nos_store::errors::AuditError::LimitExceeded {
                        field: "chemins".to_owned(),
                        maximum: 10_000,
                    });
                }
                let operation = match line.kind {
                    ChangeKind::Created { .. } => OperationPath::Create,
                    ChangeKind::Deleted { .. } => OperationPath::Delete,
                    _ => OperationPath::Modify,
                };
                event_item.paths.push(TouchPath {
                    device: Some(device.clone()),
                    path: line.path.to_string(),
                    operation,
                    value: None,
                });
            }
        }
    }
    Ok(event_item)
}

/// Contenu d'un marqueur d'attente.
///
/// ```
/// # fn exemple(m: &nos_txn::confirmed::MarkWait) {
/// assert!(!m.token.is_empty());
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MarkWait {
    /// Transaction en attente.
    pub id: IdTransaction,
    /// Échéance, millisecondes Unix UTC.
    pub until: Timestamp,
    /// Jeton `persist` (`persist-id` des confirmations).
    pub token: String,
    /// Équipements en attente, triés.
    pub devices: Vec<DeviceId>,
    /// Message de l'utilisateur (vide possible ; plusieurs lignes possibles).
    pub message: String,
}

/// Texte du message de commit d'un marqueur d'attente (format du module). `message` d'abord (s'il
/// n'est pas vide), une ligne vide, puis la ligne `transaction <id> : waiting (...)`.
///
/// ```no_run
/// # fn exemple(m: &nos_txn::confirmed::MarkWait) {
/// let text = nos_txn::confirmed::wait_message(m);
/// assert!(text.lines().last().is_some_and(|l| l.contains(" : attente (")));
/// # }
/// ```
pub fn wait_message(brand: &MarkWait) -> String {
    let path_prefix = if brand.message.is_empty() {
        String::new()
    } else {
        format!("{}\n\n", brand.message)
    };
    let devices = brand
        .devices
        .iter()
        .map(DeviceId::as_str)
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "{path_prefix}transaction {} : attente (jusqu'à {}, jeton {}, équipements {})",
        brand.id, brand.until.0, brand.token, devices
    )
}

/// Relit un marqueur d'attente : exactement l'inverse de [`wait_message`]. `None` pour tout autre
/// texte (les quatre formats de J1 compris), sans jamais paniquer.
///
/// ```no_run
/// assert!(nos_txn::confirmed::parse_wait_message("transaction 0000000000000001").is_none());
/// ```
pub fn parse_wait_message(message: &str) -> Option<MarkWait> {
    let line = message.trim_end_matches(['\n', '\r']).rsplit('\n').next()?;
    let remains = line.strip_prefix("transaction ")?;
    let (id, body) = remains.split_once(" : attente (jusqu'à ")?;
    let id = id.parse::<IdTransaction>().ok()?;
    let (deadline, remains) = body.split_once(", jeton ")?;
    let until = Timestamp(deadline.parse().ok()?);
    let (token, devices) = remains.split_once(", équipements ")?;
    let devices = devices.strip_suffix(')')?;
    if !valid_token(token) || devices.is_empty() {
        return None;
    }
    let mut ids = Vec::new();
    for text in devices.split(',') {
        ids.push(DeviceId::new(text).ok()?);
    }
    if ids.windows(2).any(|pair| pair[0] >= pair[1]) {
        return None;
    }
    let prior = message
        .trim_end_matches(['\n', '\r'])
        .rsplit_once('\n')
        .map_or("", |(path_prefix, _)| path_prefix);
    let origin = prior.strip_suffix('\n').unwrap_or(prior).to_owned();
    Some(MarkWait {
        id,
        until,
        token: token.to_owned(),
        devices: ids,
        message: origin,
    })
}

/// Où en est une confirmation.
///
/// ```
/// use nos_txn::confirmed::ConfirmationState;
///
/// assert_ne!(ConfirmationState::Waiting, ConfirmationState::Expired);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfirmationState {
    /// L'échéance n'est pas passée : `confirm` et `cancel` sont possibles.
    Waiting,
    /// L'échéance est passée, la clôture n'est pas écrite : `resume` constate et clôt.
    Expired,
    /// Le marqueur « confirmation en cours » est écrit : `confirm` a commencé à confirmer les équipements
    /// et n'a pas fini (arrêt brutal). Ce n'est **plus** une attente : `resume` la traite comme une
    /// transaction interrompue (retour à la copie), et `confirm` peut être **rejoué**.
    InConfirmation,
}

/// Marqueur « confirmation en cours », écrit (commit sans changement) **avant** la première confirmation
/// d'un équipement par `confirm` :
///
/// ```text
/// transaction <id> : confirmation en cours (jeton <jeton>)
/// ```
///
/// `parse_message` de J1 ne le reconnaît step. Rejouer `confirm` est permitted : one équipement déjà
/// confirmé (step de commit en waiting) est accepté **si** sa rereading a le hash `target` du marker de
/// début.
///
/// ```no_run
/// # fn exemple(id: nos_txn::suivi::IdTransaction) {
/// let m = nos_txn::confirme::message_confirmation_en_cours(id, "nos-0000000000000001");
/// assert!(nos_txn::confirme::analyser_message_confirmation_en_cours(&m).is_some());
/// # }
/// ```
pub fn confirmation_in_progress_message(id: IdTransaction, token: &str) -> String {
    format!("transaction {id} : confirmation en cours (jeton {token})")
}

/// Relit le marqueur « confirmation en cours » : rend l'identifiant et le jeton ; `None` pour tout autre
/// texte.
///
/// ```no_run
/// assert!(nos_txn::confirmed::parse_confirmation_message_in_progress("rien").is_none());
/// ```
pub fn parse_confirmation_message_in_progress(_message: &str) -> Option<(IdTransaction, String)> {
    let line = _message
        .trim_end_matches(['\n', '\r'])
        .rsplit('\n')
        .next()?;
    let remains = line.strip_prefix("transaction ")?;
    let (id, token) = remains.split_once(" : confirmation en cours (jeton ")?;
    let token = token
        .strip_suffix(')')
        .filter(|token| valid_token(token))?;
    Some((id.parse().ok()?, token.to_owned()))
}

/// Une confirmation qui n'est pas terminée.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmationInProgress {
    /// Contenu du marqueur d'attente (la plus récente par transaction : une prolongation écrit un
    /// nouveau marqueur).
    pub brand: MarkWait,
    /// Auteur du lancement (du marqueur d'attente).
    pub author: String,
    /// Commit du marqueur d'attente.
    pub commit: CommitNumber,
    /// État à l'instant demandé.
    pub state: ConfirmationState,
}

/// Les confirmations non terminées, **triées de la plus proche à la plus lointaine échéance**
/// (égalité : identifiant croissant). Lecture seule du journal, **aucune connexion**. `now`
/// décide de `Waiting` ou `Expired` (`until <= now` : expirée). Une confirmation est
/// terminée par le commit final (succès) ou par la clôture de **tous** ses équipements (annulée,
/// expirée, reprise).
///
/// # Erreurs
///
/// [`TxnError::Storage`].
///
/// ```no_run
/// # fn exemple(m: &nos_store::engine::Store) -> Result<(), nos_txn::errors::TxnError> {
/// for c in nos_txn::confirmed::confirmations_state(m, nos_store::engine::Timestamp(1_700_000_000_000))? {
///     println!("{} : {:?}", c.brand.id, c.state);
/// }
/// # Ok(()) }
/// ```
pub fn confirmations_state(
    store: &Store,
    now: Timestamp,
) -> Result<Vec<ConfirmationInProgress>, TxnError> {
    let mut log = store
        .log(&LogFilter::default())
        .map_err(TxnError::Storage)?;
    log.sort_by_key(|c| c.number_value);
    let mut active_items: BTreeMap<IdTransaction, ConfirmationInProgress> = BTreeMap::new();
    let mut closures: BTreeMap<IdTransaction, BTreeSet<DeviceId>> = BTreeMap::new();
    for entry in log {
        if let Some(brand) = parse_wait_message(&entry.message) {
            active_items.insert(
                brand.id,
                ConfirmationInProgress {
                    brand,
                    author: entry.author,
                    commit: entry.number_value,
                    state: ConfirmationState::Waiting,
                },
            );
            continue;
        }
        if let Some((id, token)) = parse_confirmation_message_in_progress(&entry.message) {
            if let Some(active) = active_items.get_mut(&id)
                && active.brand.token == token
            {
                active.state = ConfirmationState::InConfirmation;
            }
            continue;
        }
        if let Some(m) = parse_message(&entry.message) {
            match m.kind {
                BrandKind::Success => {
                    active_items.remove(&m.id);
                }
                BrandKind::Closure { .. } => {
                    // Clôture globale du format J1. Les clôtures J2 par équipement sont
                    // traitées par le marqueur dédié parsé ci-dessous.
                    active_items.remove(&m.id);
                    closures.remove(&m.id);
                }
                _ => {}
            }
        }
        if let Some(m) = crate::transaction::parse_device_message(&entry.message)
            && matches!(
                m.kind,
                crate::transaction::DeviceBrandKind::Closure { .. }
            )
        {
            closures.entry(m.id).or_default().insert(m.device);
            if active_items.get(&m.id).is_some_and(|a| {
                closures
                    .get(&m.id)
                    .is_some_and(|e| e.len() >= a.brand.devices.len())
            }) {
                active_items.remove(&m.id);
            }
        }
    }
    let mut outcome: Vec<_> = active_items
        .into_values()
        .map(|mut c| {
            if c.state != ConfirmationState::InConfirmation {
                c.state = if c.brand.until <= now {
                    ConfirmationState::Expired
                } else {
                    ConfirmationState::Waiting
                };
            }
            c
        })
        .collect();
    outcome.sort_by(|a, b| {
        a.brand
            .until
            .cmp(&b.brand.until)
            .then(a.brand.id.cmp(&b.brand.id))
    });
    Ok(outcome)
}

/// Paramètres de [`confirm`], [`cancel`] et [`extend`].
///
/// ```
/// use nos_txn::confirmed::OptionsConfirmation;
///
/// let o = OptionsConfirmation::new_items("alice");
/// assert!(o.message.is_none() && o.persist_id.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionsConfirmation {
    /// Auteur de l'écriture (commit final ou clôtures) ; non vide.
    pub author: String,
    /// Message du commit final ; `None` : celui du lancement. Ignoré par `cancel` et `extend`.
    pub message: Option<String>,
    /// Jeton donné par l'utilisateur (`--persist-id`) ; `None` : celui du marqueur. Différent de celui du
    /// marqueur : `InvalidToken`, rien n'est envoyé.
    pub persist_id: Option<String>,
    /// `cancel` seulement : écraser un changement manuel détecté (`--overwrite`, voir `resume_transactions`).
    pub overwrite: bool,
}

impl OptionsConfirmation {
    /// Options avec auteur seul.
    ///
    /// ```
    /// assert_eq!(nos_txn::confirmed::OptionsConfirmation::new_items("a").author, "a");
    /// ```
    pub fn new_items(author: &str) -> OptionsConfirmation {
        OptionsConfirmation {
            author: author.to_owned(),
            message: None,
            persist_id: None,
            overwrite: false,
        }
    }
}

/// Rapport d'une confirmation ou d'une annulation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmationReport {
    /// Transaction.
    pub id: IdTransaction,
    /// `WasApplied { version }` pour `confirm` ; `Waiting` pour `extend` ; `NothingToDo` pour
    /// `cancel`.
    pub outcome: TransactionResult,
    /// Équipements touchés, triés.
    pub devices: Vec<DeviceId>,
    /// Commits de clôture écrits par `cancel` (vide pour `confirm` : le commit final clôt tout).
    pub closures: Vec<CommitNumber>,
}

/// Confirme une transaction en attente : contrôles sans connexion, verrous fins, **marqueur « confirmation
/// en cours »** (écrit avant la première confirmation), puis par équipement : connexion, `lock`, confirmation
/// (`commit` avec `persist-id`), relecture, **vérification de ce qui est confirmé** (le hachage de la
/// relecture, `empreinte_configuration`, doit égaler le hachage `target` du marqueur de début ; sinon retour à
/// la copie de **tous** les équipements et `VerificationFailed`), déverrouillage ; puis **un** commit final
/// du magasin (message de lancement ou `options.message`, auteur de la **confirmation**). Mêmes règles
/// d'abandon que `Transaction::apply` (retour à la copie, `IncompleteAbandon`). **Rejouable** après un
/// arrêt : un équipement déjà confirmé est accepté si sa relecture a le bon hachage.
///
/// `id` absent : la seule confirmation en attente (`AmbiguousConfirmation` s'il y en a plusieurs,
/// `UnknownConfirmation` s'il n'y en a aucune).
///
/// # Erreurs
///
/// `UnknownConfirmation`, `AmbiguousConfirmation`, `ConfirmationExpired` (rien n'est envoyé),
/// `InvalidToken` (rien n'est envoyé, l'attente reste valable), `LockNotObtained`,
/// `DeviceFailure`, `VerificationFailed`, `UnrecordedCopy`, `IncompleteAbandon`.
///
/// ```no_run
/// # async fn exemple<C: nos_connect::netconf_client::Connector>(ctx: &nos_txn::transaction::TransactionContext<'_, C>) -> Result<(), nos_txn::errors::TxnError> {
/// use nos_txn::confirmed::{confirm, OptionsConfirmation};
/// let report = confirm(ctx, None, &OptionsConfirmation::new_items("alice")).await?;
/// println!("{:?}", report.outcome);
/// # Ok(()) }
/// ```
pub async fn confirm<C: Connector>(
    ctx: &TransactionContext<'_, C>,
    id: Option<IdTransaction>,
    options: &OptionsConfirmation,
) -> Result<ConfirmationReport, TxnError> {
    if options.author.is_empty() {
        return Err(author_empty());
    }
    let mut waiting = select(ctx.store, ctx.clock.now(), id)?;
    if waiting.state == ConfirmationState::Expired {
        return Err(TxnError::ConfirmationExpired {
            transaction: waiting.brand.id,
            until: waiting.brand.until,
        });
    }
    verify_token(
        waiting.brand.id,
        options
            .persist_id
            .as_deref()
            .unwrap_or(&waiting.brand.token),
        &waiting.brand.token,
    )?;
    let guard = ctx
        .locks
        .acquire(
            &waiting.brand.devices.iter().cloned().collect(),
            waiting.brand.id,
            ctx.settings.lock_timeout,
        )
        .await?;
    // Le verrou peut avoir attendu une opération concurrente ; relire l'état terminal après lui.
    waiting = select(
        ctx.store,
        ctx.clock.now(),
        Some(waiting.brand.id),
    )?;
    if waiting.state == ConfirmationState::Expired {
        return Err(TxnError::ConfirmationExpired {
            transaction: waiting.brand.id,
            until: waiting.brand.until,
        });
    }
    let token = options
        .persist_id
        .as_deref()
        .unwrap_or(&waiting.brand.token);
    verify_token(waiting.brand.id, token, &waiting.brand.token)?;
    let in_progress = NewCommit {
        author: options.author.clone(),
        message: confirmation_in_progress_message(waiting.brand.id, token),
        timestamp: ctx.clock.now(),
        changes: Vec::new(),
    };
    ctx.store
        .validate_commit(in_progress)
        .map_err(TxnError::Storage)?;
    let log = ctx
        .store
        .log(&LogFilter::default())
        .map_err(TxnError::Storage)?;
    let mut changes = Vec::new();
    let mut touched = Vec::new();
    for id_device in &waiting.brand.devices {
        let device = ctx
            .inventory
            .obtain(id_device)
            .map_err(|e| TxnError::Device(Box::new(e)))?
            .ok_or_else(|| TxnError::UnknownDevice {
                device: id_device.clone(),
            })?;
        let schema = ctx.provider.schema(&device)?;
        let settings = ctx.provider.settings(&device)?;
        let copy = ctx
            .store
            .read_config(id_device, &schema)
            .map_err(TxnError::Storage)?
            .ok_or_else(|| TxnError::DeviceNotSynchronized {
                device: id_device.clone(),
            })?;
        let target = nos_devices::inventory::Inventory::ssh_target(&device)
            .map_err(|e| TxnError::Device(Box::new(e)))?;
        let h_target = hash_target_start(&log, waiting.brand.id, id_device);
        let params = crate::application::ResumptionParameters {
            device: &device,
            target: &target,
            copy: &copy,
            schema: &schema,
            settings: &settings,
            token,
            mode: crate::transaction::mode_protection(&device, &settings),
            hash_target: h_target,
            overwrite: false,
            timeout: ctx.settings.prepare_timeout,
        };
        // Le commit confirmé a appliqué `running`, mais `candidate` peut encore porter
        // l'édition préparée ; le vider avant de reprendre ses verrous.
        let _ = clear_candidate(ctx, &device).await;
        match crate::application::confirm_by_token(ctx.connector, &params).await {
            Ok(reread_entry) => {
                let h = crate::application::fingerprint_local_configuration(
                    &reread_entry,
                    settings.defaults_mode,
                );
                if !h_target.is_some_and(|cible_attendue| h == cible_attendue) {
                    let err = TxnError::VerificationFailed {
                        device: id_device.clone(),
                        difference: diff(&copy.tree, &reread_entry).map_err(TxnError::Data)?,
                    };
                    let failed_items =
                        rollback_confirmation(ctx, &waiting, token, &log, &options.author)
                            .await;
                    if !failed_items.is_empty() {
                        return Err(TxnError::IncompleteAbandon {
                            transaction: waiting.brand.id,
                            devices: failed_items,
                            cause: Box::new(err),
                        });
                    }
                    return Err(err);
                }
                add_change_confirmation(
                    &mut changes,
                    id_device,
                    copy.version,
                    &copy.tree,
                    &reread_entry,
                )?;
                touched.push(id_device.clone());
            }
            Err(e) => {
                let cancellation_succeeded =
                    cancel_pending_commit(ctx.connector, &target, token).await;
                let reread_entry = if cancellation_succeeded {
                    None
                } else {
                    reread_after_confirmation::<C>(ctx, &device, &schema).await
                };
                let hash_matches = reread_entry.as_ref().is_some_and(|reread_entry| {
                    h_target.is_some_and(|expected_value| {
                        crate::application::fingerprint_local_configuration(
                            reread_entry,
                            settings.defaults_mode,
                        ) == expected_value
                    })
                });
                if confirmation_applied_after_error(cancellation_succeeded, hash_matches)
                    && let Some(reread_entry) = reread_entry
                {
                    add_change_confirmation(
                        &mut changes,
                        id_device,
                        copy.version,
                        &copy.tree,
                        &reread_entry,
                    )?;
                    touched.push(id_device.clone());
                    continue;
                }
                let failed_items =
                    rollback_confirmation(ctx, &waiting, token, &log, &options.author).await;
                if !failed_items.is_empty() {
                    return Err(TxnError::IncompleteAbandon {
                        transaction: waiting.brand.id,
                        devices: failed_items,
                        cause: Box::new(e),
                    });
                }
                return Err(e);
            }
        }
    }
    let message = commit_message(
        options
            .message
            .as_deref()
            .unwrap_or(&waiting.brand.message),
        waiting.brand.id,
    );
    let base_change = changes.iter().find_map(|change| match change {
        DeviceChange::Config {
            device,
            base: Some(base),
            ..
        } => Some((device.clone(), *base)),
        _ => None,
    });
    let timestamp = ctx.clock.now();
    let new_commit = NewCommit {
        author: options.author.clone(),
        message,
        timestamp,
        changes,
    };
    let commit = if let Some(audit) = ctx.audit {
        let event = commit_confirmed_event(
            &options.author,
            timestamp,
            waiting.brand.id,
            &new_commit.changes,
        )
        .map_err(|e| TxnError::Audit(Box::new(e)))?;
        match audit.validate_commit_audited(new_commit, &[event]) {
            Ok((number_value, _)) => Ok(number_value),
            Err(e) => return Err(TxnError::Audit(Box::new(e))),
        }
    } else {
        ctx.store.validate_commit(new_commit)
    };
    let version = match commit {
        Ok(version) => version,
        Err(source)
            if matches!(
                &source,
                nos_store::errors::StorageError::BaseObsolete { .. }
            ) =>
        {
            let failed_items =
                rollback_confirmation(ctx, &waiting, token, &log, &options.author).await;
            if !failed_items.is_empty() {
                return Err(TxnError::IncompleteAbandon {
                    transaction: waiting.brand.id,
                    devices: failed_items,
                    cause: Box::new(TxnError::Storage(source)),
                });
            }
            return Err(TxnError::Storage(source));
        }
        Err(source) => {
            let Some((device, base)) = base_change else {
                return Err(TxnError::Storage(source));
            };
            return Err(TxnError::UnrecordedCopy {
                device,
                base,
                source: Box::new(source),
            });
        }
    };
    drop(guard);
    Ok(ConfirmationReport {
        id: waiting.brand.id,
        outcome: TransactionResult::WasApplied { version },
        devices: touched,
        closures: Vec::new(),
    })
}

fn add_change_confirmation(
    changes: &mut Vec<DeviceChange>,
    device: &DeviceId,
    version: CommitNumber,
    copy: &nos_data::tree::DataTree,
    reread_entry: &nos_data::tree::DataTree,
) -> Result<(), TxnError> {
    let difference = diff(copy, reread_entry).map_err(TxnError::Data)?;
    if !difference.is_empty() {
        changes.push(DeviceChange::Config {
            device: device.clone(),
            base: Some(version),
            difference,
        });
    }
    Ok(())
}

async fn reread_after_confirmation<C: Connector>(
    ctx: &TransactionContext<'_, C>,
    device: &nos_devices::inventory::Device,
    schema: &std::sync::Arc<nos_yang::context::YangContext>,
) -> Option<nos_data::tree::DataTree> {
    let target = nos_devices::inventory::Inventory::ssh_target(device).ok()?;
    let mut session = ctx.connector.open(&target, None).await.ok()?;
    let bytes = session
        .read_config(nos_data::tree::IdDatastore::Running, None)
        .await
        .ok()?;
    let tree = if bytes.is_empty() {
        nos_data::tree::DataTree::new(std::sync::Arc::clone(schema))
    } else {
        nos_data::codec_xml::decoder_xml(
            schema,
            &bytes,
            &nos_data::codec_xml::DecodingOptions::default(),
        )
        .ok()?
    };
    let _ = session.close().await;
    Some(tree)
}

/// `true` si `cancel-commit` a confirmé qu'une attente portant ce jeton existe encore.
fn confirmation_applied_after_error(cancellation_succeeded: bool, hash_matches: bool) -> bool {
    !cancellation_succeeded && hash_matches
}

async fn cancel_pending_commit<C: Connector>(
    connector: &C,
    target: &nos_connect::netconf_transport::SshTarget,
    token: &str,
) -> bool {
    let Ok(mut session) = connector.open(target, None).await else {
        return false;
    };
    let outcome = session.cancel_commit(Some(token)).await.is_ok();
    let _ = session.close().await;
    outcome
}

/// Annule une transaction en attente : pour chaque équipement `cancel-commit` avec `persist-id`,
/// relecture (la copie est retrouvée, sinon restauration), clôture `clusterôture (annulée)` par équipement.
/// Aucun commit de config. Mêmes erreurs que [`confirm`] ; un équipement injoignable donne
/// `IncompleteAbandon` (son marqueur reste ouvert).
///
/// ```no_run
/// # async fn exemple<C: nos_connect::netconf_client::Connector>(ctx: &nos_txn::transaction::TransactionContext<'_, C>) -> Result<(), nos_txn::errors::TxnError> {
/// use nos_txn::confirmed::{cancel, OptionsConfirmation};
/// let report = cancel(ctx, None, &OptionsConfirmation::new_items("alice")).await?;
/// println!("{} équipement(s) revenu(s)", report.devices.len());
/// # Ok(()) }
/// ```
pub async fn cancel<C: Connector>(
    ctx: &TransactionContext<'_, C>,
    id: Option<IdTransaction>,
    options: &OptionsConfirmation,
) -> Result<ConfirmationReport, TxnError> {
    if options.author.is_empty() {
        return Err(author_empty());
    }
    let mut waiting = select(ctx.store, ctx.clock.now(), id)?;
    if waiting.state == ConfirmationState::Expired {
        return Err(TxnError::ConfirmationExpired {
            transaction: waiting.brand.id,
            until: waiting.brand.until,
        });
    }
    verify_token(
        waiting.brand.id,
        options
            .persist_id
            .as_deref()
            .unwrap_or(&waiting.brand.token),
        &waiting.brand.token,
    )?;
    let guard = ctx
        .locks
        .acquire(
            &waiting.brand.devices.iter().cloned().collect(),
            waiting.brand.id,
            ctx.settings.lock_timeout,
        )
        .await?;
    waiting = select(
        ctx.store,
        ctx.clock.now(),
        Some(waiting.brand.id),
    )?;
    if waiting.state == ConfirmationState::Expired {
        return Err(TxnError::ConfirmationExpired {
            transaction: waiting.brand.id,
            until: waiting.brand.until,
        });
    }
    let token = options
        .persist_id
        .as_deref()
        .unwrap_or(&waiting.brand.token);
    verify_token(waiting.brand.id, token, &waiting.brand.token)?;
    let log = ctx
        .store
        .log(&LogFilter::default())
        .map_err(TxnError::Storage)?;
    let mut closures = Vec::new();
    let mut resolved_items = Vec::new();
    let mut problems = Vec::new();
    for id_device in &waiting.brand.devices {
        let outcome = async {
            let device = ctx
                .inventory
                .obtain(id_device)
                .map_err(|e| TxnError::Device(Box::new(e)))?
                .ok_or_else(|| TxnError::UnknownDevice {
                    device: id_device.clone(),
                })?;
            let schema = ctx.provider.schema(&device)?;
            let settings = ctx.provider.settings(&device)?;
            let copy = ctx
                .store
                .read_config(id_device, &schema)
                .map_err(TxnError::Storage)?
                .ok_or_else(|| TxnError::DeviceNotSynchronized {
                    device: id_device.clone(),
                })?;
            let target = nos_devices::inventory::Inventory::ssh_target(&device)
                .map_err(|e| TxnError::Device(Box::new(e)))?;
            let params = crate::application::ResumptionParameters {
                device: &device,
                target: &target,
                copy: &copy,
                schema: &schema,
                settings: &settings,
                token,
                mode: crate::transaction::mode_protection(&device, &settings),
                hash_target: hash_target_start(&log, waiting.brand.id, id_device),
                overwrite: options.overwrite,
                timeout: ctx.settings.prepare_timeout,
            };
            crate::application::return_to_copy(ctx.connector, &params).await
        }
        .await;
        match outcome {
            Ok(_) => {
                let no = ctx
                    .store
                    .validate_commit(NewCommit {
                        author: options.author.clone(),
                        message: crate::transaction::closure_device_message(
                            waiting.brand.id,
                            id_device,
                            "annulée",
                        ),
                        timestamp: ctx.clock.now(),
                        changes: Vec::new(),
                    })
                    .map_err(TxnError::Storage)?;
                closures.push(no);
                resolved_items.push(id_device.clone());
            }
            Err(e) => problems.push((id_device.clone(), e)),
        }
    }
    drop(guard);
    if !problems.is_empty() {
        let mut problems = problems.into_iter();
        if let Some((first, cause)) = problems.next() {
            return Err(TxnError::IncompleteAbandon {
                transaction: waiting.brand.id,
                devices: std::iter::once(first)
                    .chain(problems.map(|(e, _)| e))
                    .collect(),
                cause: Box::new(cause),
            });
        }
    }
    Ok(ConfirmationReport {
        id: waiting.brand.id,
        outcome: TransactionResult::NothingToDo,
        devices: resolved_items,
        closures,
    })
}

/// Prolonge une attente : un **nouveau commit confirmé** avec `persist-id` et `persist` (même jeton
/// inchangé) et le délai `timeout` est envoyé à chaque équipement (demande à M6 :
/// `commit_confirmed_extended`), puis un nouveau marqueur d'attente (même jeton) est écrit. « Maintenant » est relevé **une fois, avant le
/// premier nouveau commit confirmé** ; la nouvelle échéance est ce `now + timeout` (borne basse de
/// l'échéance réelle de chaque équipement, comme au lancement).
/// Si un équipement échoue : `DeviceFailure`, **aucun** nouveau marqueur n'est écrit ; le marqueur
/// reste celui de l'ancienne échéance (borne basse sûre : les équipements déjà prolongés reviennent
/// plus tard que prévu, jamais plus tôt) ; `cancel` ou `resume` ramènent tout à la copie.
///
/// # Erreurs
///
/// Celles de [`confirm`] (sauf `VerificationFailed`, `UnrecordedCopy`).
///
/// ```no_run
/// # async fn exemple<C: nos_connect::netconf_client::Connector>(ctx: &nos_txn::transaction::TransactionContext<'_, C>) -> Result<(), nos_txn::errors::TxnError> {
/// use std::time::Duration;
/// use nos_txn::confirmed::{extend, OptionsConfirmation};
/// let _ = extend(ctx, None, Duration::from_secs(120), &OptionsConfirmation::new_items("alice")).await?;
/// # Ok(()) }
/// ```
pub async fn extend<C: Connector>(
    ctx: &TransactionContext<'_, C>,
    id: Option<IdTransaction>,
    timeout: Duration,
    options: &OptionsConfirmation,
) -> Result<ConfirmationReport, TxnError> {
    if options.author.is_empty() {
        return Err(author_empty());
    }
    if timeout < Duration::from_secs(1) || timeout > Duration::from_secs(24 * 60 * 60) {
        return Err(TxnError::InvalidToken {
            transaction: id,
            reason: "délai de prolongation hors limites".into(),
        });
    }
    let mut waiting = select(ctx.store, ctx.clock.now(), id)?;
    if waiting.state == ConfirmationState::Expired {
        return Err(TxnError::ConfirmationExpired {
            transaction: waiting.brand.id,
            until: waiting.brand.until,
        });
    }
    verify_token(
        waiting.brand.id,
        options
            .persist_id
            .as_deref()
            .unwrap_or(&waiting.brand.token),
        &waiting.brand.token,
    )?;
    let guard = ctx
        .locks
        .acquire(
            &waiting.brand.devices.iter().cloned().collect(),
            waiting.brand.id,
            ctx.settings.lock_timeout,
        )
        .await?;
    waiting = select(
        ctx.store,
        ctx.clock.now(),
        Some(waiting.brand.id),
    )?;
    if waiting.state == ConfirmationState::Expired {
        return Err(TxnError::ConfirmationExpired {
            transaction: waiting.brand.id,
            until: waiting.brand.until,
        });
    }
    let token = options
        .persist_id
        .as_deref()
        .unwrap_or(&waiting.brand.token);
    verify_token(waiting.brand.id, token, &waiting.brand.token)?;
    let now = ctx.clock.now();
    let until = Timestamp(
        now
            .0
            .saturating_add(timeout.as_millis().min(u64::MAX as u128) as u64),
    );
    for id_device in &waiting.brand.devices {
        let device = ctx
            .inventory
            .obtain(id_device)
            .map_err(|e| TxnError::Device(Box::new(e)))?
            .ok_or_else(|| TxnError::UnknownDevice {
                device: id_device.clone(),
            })?;
        let target = nos_devices::inventory::Inventory::ssh_target(&device)
            .map_err(|e| TxnError::Device(Box::new(e)))?;
        let mut session =
            ctx.connector
                .open(&target, None)
                .await
                .map_err(|e| TxnError::DeviceFailure {
                    device: id_device.clone(),
                    step: "connexion".into(),
                    effect: crate::errors::EffectOnDevice::Unchanged,
                    source: Box::new(e),
                })?;
        session
            .commit_confirmed_extended(timeout, token, Some(token))
            .await
            .map_err(|e| TxnError::DeviceFailure {
                device: id_device.clone(),
                step: "commit".into(),
                effect: crate::errors::EffectOnDevice::Uncertain,
                source: Box::new(e),
            })?;
        let _ = session.close().await;
    }
    let brand = MarkWait {
        id: waiting.brand.id,
        until,
        token: token.to_owned(),
        devices: waiting.brand.devices.clone(),
        message: waiting.brand.message.clone(),
    };
    ctx.store
        .validate_commit(NewCommit {
            author: waiting.author,
            message: wait_message(&brand),
            timestamp: now,
            changes: Vec::new(),
        })
        .map_err(TxnError::Storage)?;
    drop(guard);
    Ok(ConfirmationReport {
        id: brand.id,
        outcome: TransactionResult::Waiting {
            until,
            persist_id: token.to_owned(),
        },
        devices: brand.devices,
        closures: Vec::new(),
    })
}

fn valid_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 64
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn author_empty() -> TxnError {
    TxnError::Storage(nos_store::errors::StorageError::InvalidIdentifier {
        value: String::new(),
        reason: "l'auteur ne doit pas être vide".to_owned(),
    })
}

fn verify_token(id: IdTransaction, token: &str, expected: &str) -> Result<(), TxnError> {
    if !valid_token(token) || token != expected {
        return Err(TxnError::InvalidToken {
            transaction: Some(id),
            reason: "le jeton est invalide ou ne correspond pas à l'attente".into(),
        });
    }
    Ok(())
}

fn select(
    store: &Store,
    now: Timestamp,
    id: Option<IdTransaction>,
) -> Result<ConfirmationInProgress, TxnError> {
    let states = confirmations_state(store, now)?;
    if let Some(id) = id {
        return states.into_iter().find(|c| c.brand.id == id).ok_or(
            TxnError::UnknownConfirmation {
                transaction: Some(id),
            },
        );
    }
    match states.len() {
        0 => Err(TxnError::UnknownConfirmation { transaction: None }),
        1 => states
            .into_iter()
            .next()
            .ok_or(TxnError::UnknownConfirmation { transaction: None }),
        _ => Err(TxnError::AmbiguousConfirmation {
            waiting: states.into_iter().map(|c| c.brand.id).collect(),
        }),
    }
}

fn hash_target_start(
    log: &[nos_store::history_log::CommitSummary],
    id: IdTransaction,
    device: &DeviceId,
) -> Option<crate::plan::PlanFingerprint> {
    log.iter().find(|c| parse_message(&c.message).is_some_and(|m| m.id == id && matches!(m.kind, BrandKind::Begin { device: ref eq, .. } if eq == device.as_str()))).and_then(|c| crate::transaction::message_target(&c.message))
}

async fn rollback_confirmation<C: Connector>(
    ctx: &TransactionContext<'_, C>,
    waiting: &ConfirmationInProgress,
    token: &str,
    log: &[nos_store::history_log::CommitSummary],
    author: &str,
) -> Vec<DeviceId> {
    let mut failed_items = Vec::new();
    for id_device in &waiting.brand.devices {
        let Ok(Some(device)) = ctx.inventory.obtain(id_device) else {
            failed_items.push(id_device.clone());
            continue;
        };
        let (Ok(schema), Ok(settings)) = (
            ctx.provider.schema(&device),
            ctx.provider.settings(&device),
        ) else {
            failed_items.push(id_device.clone());
            continue;
        };
        let Ok(Some(copy)) = ctx.store.read_config(id_device, &schema) else {
            failed_items.push(id_device.clone());
            continue;
        };
        let Ok(target) = nos_devices::inventory::Inventory::ssh_target(&device) else {
            failed_items.push(id_device.clone());
            continue;
        };
        let params = crate::application::ResumptionParameters {
            device: &device,
            target: &target,
            copy: &copy,
            schema: &schema,
            settings: &settings,
            token,
            mode: crate::transaction::mode_protection(&device, &settings),
            hash_target: hash_target_start(log, waiting.brand.id, id_device),
            overwrite: true,
            timeout: ctx.settings.prepare_timeout,
        };
        if !matches!(params.mode, crate::transaction::ModeProtection::RunningOnly)
            && !clear_candidate(ctx, &device).await
        {
            failed_items.push(id_device.clone());
            continue;
        }
        if crate::application::return_to_copy(ctx.connector, &params)
            .await
            .is_err()
        {
            failed_items.push(id_device.clone());
            continue;
        }
        if ctx
            .store
            .validate_commit(NewCommit {
                author: author.to_owned(),
                message: crate::transaction::closure_device_message(
                    waiting.brand.id,
                    id_device,
                    "confirmation échouée : retour à la copie",
                ),
                timestamp: ctx.clock.now(),
                changes: Vec::new(),
            })
            .is_err()
        {
            failed_items.push(id_device.clone());
        }
    }
    failed_items
}

pub(crate) async fn clear_candidate<C: Connector>(
    ctx: &TransactionContext<'_, C>,
    device: &nos_devices::inventory::Device,
) -> bool {
    let Ok(target) = nos_devices::inventory::Inventory::ssh_target(device) else {
        return false;
    };
    let Ok(mut session) = ctx.connector.open(&target, None).await else {
        return false;
    };
    let outcome = session.abandon().await.is_ok();
    let _ = session.close().await;
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_connect::netconf_client::{Connector, DeviceSession};
    use nos_connect::netconf_transport::{Authentication, SshTarget, Secret, HostVerification};
    use nos_testkit::sim_netconf::{Authentication as AuthSim, ConfigSimulator, Simulator};
    use std::sync::Arc;

    struct UnusedProvider;

    impl crate::transaction::DeviceProvider for UnusedProvider {
        fn schema(
            &self,
            _device: &nos_devices::inventory::Device,
        ) -> Result<Arc<nos_yang::context::YangContext>, TxnError> {
            Err(TxnError::InvalidSettings {
                field: "schema-test".to_owned(),
                reason: "non utilisé".to_owned(),
            })
        }

        fn settings(
            &self,
            _device: &nos_devices::inventory::Device,
        ) -> Result<nos_connect::profile::EffectiveSettings, TxnError> {
            Err(TxnError::InvalidSettings {
                field: "réglages-test".to_owned(),
                reason: "non utilisé".to_owned(),
            })
        }
    }

    // exigence: NSO-TXN-CONFIRME-05
    #[tokio::test]
    async fn extend_accepts_minimal_timeout_of_one_second() {
        let store = Store::in_memory().expect("magasin mémoire");
        let connector = nos_connect::netconf_client::NetconfConnector::new();
        let locks = crate::locks::LockManager::new();
        let provider = UnusedProvider;
        let clock = crate::transaction::SystemClock;
        let context =
            TransactionContext::new(&store, &connector, &locks, &provider, &clock);

        assert!(matches!(
            extend(
                &context,
                None,
                Duration::from_secs(1),
                &OptionsConfirmation::new_items("alice")
            )
            .await,
            Err(TxnError::UnknownConfirmation { transaction: None })
        ));
    }

    // exigence: RFC6241-8.4.1-MUST-3
    #[test]
    fn reread_target_not_enough_if_cancel_commit_succeeds() {
        // Une cible encore en running n'est pas confirmée tant que le jeton est annulable.
        assert!(!confirmation_applied_after_error(true, true));
        assert!(confirmation_applied_after_error(false, true));
        assert!(!confirmation_applied_after_error(false, false));
    }

    // exigence: BRIEF-TRACE-1
    #[test]
    fn confirmation_state_closes_after_device_closure() {
        let store = Store::in_memory().expect("magasin mémoire");
        let id = IdTransaction::from_value(217);
        let device = DeviceId::new("r1").expect("id valide");
        let brand = MarkWait {
            id,
            until: Timestamp(1_700_000_090_000),
            token: "persist-217".to_owned(),
            devices: vec![device.clone()],
            message: String::new(),
        };
        store
            .validate_commit(NewCommit {
                author: "alice".to_owned(),
                message: wait_message(&brand),
                timestamp: Timestamp(1_700_000_000_000),
                changes: Vec::new(),
            })
            .expect("marqueur d'attente écrit");
        assert_eq!(
            confirmations_state(&store, Timestamp(1_700_000_000_001))
                .expect("état")
                .len(),
            1
        );

        store
            .validate_commit(NewCommit {
                author: "alice".to_owned(),
                message: crate::transaction::closure_device_message(id, &device, "annulée"),
                timestamp: Timestamp(1_700_000_000_002),
                changes: Vec::new(),
            })
            .expect("clôture écrite");
        assert!(
            confirmations_state(&store, Timestamp(1_700_000_000_003))
                .expect("état")
                .is_empty()
        );
    }

    // exigence: BRIEF-TEST-6
    #[test]
    fn selection_after_lock_observed_confirmation_already_terminated() {
        let store = Store::in_memory().expect("magasin mémoire");
        let id = IdTransaction::from_value(218);
        let brand = MarkWait {
            id,
            until: Timestamp(1_700_000_090_000),
            token: "persist-218".to_owned(),
            devices: vec![DeviceId::new("r1").expect("id valide")],
            message: String::new(),
        };
        store
            .validate_commit(NewCommit {
                author: "alice".to_owned(),
                message: wait_message(&brand),
                timestamp: Timestamp(1_700_000_000_000),
                changes: Vec::new(),
            })
            .expect("attente écrite");
        assert!(select(&store, Timestamp(1_700_000_000_001), Some(id)).is_ok());
        store
            .validate_commit(NewCommit {
                author: "alice".to_owned(),
                message: commit_message("confirmée", id),
                timestamp: Timestamp(1_700_000_000_002),
                changes: Vec::new(),
            })
            .expect("confirmation concurrente écrite");
        assert!(matches!(
            select(&store, Timestamp(1_700_000_000_003), Some(id)),
            Err(TxnError::UnknownConfirmation { .. })
        ));
    }

    // exigence: BRIEF-TEST-2
    #[test]
    fn denial_of_obsolete_base_is_certain_store_failure() {
        let error = TxnError::Storage(nos_store::errors::StorageError::BaseObsolete {
            device: DeviceId::new("r1").expect("id valide"),
            expected_value: Some(CommitNumber(1)),
            present: Some(CommitNumber(2)),
        });
        assert!(error.copy_certainly_unchanged());
    }

    // exigence: RFC6241-8.4.1-MUST-3
    #[tokio::test]
    async fn simulator_cancelable_wait_prevents_replayed_confirmation() {
        let user = "wp217-r1";
        let password = "mot-de-passe-test";
        let config = ConfigSimulator::new_j2(
            "sim-wp217-r1",
            AuthSim::Password {
                user: user.to_owned(),
                password: password.to_owned(),
            },
        );
        let sim = Simulator::start(config)
            .await
            .expect("simulateur démarré");
        let mut target = SshTarget::new_value(
            "127.0.0.1",
            user,
            Authentication::Password(Secret::new(password.to_owned())),
            HostVerification::Fingerprint(sim.fingerprint_host_key()),
        );
        target.port = sim.address().port();
        let connector = nos_connect::netconf_client::NetconfConnector::new();
        let mut session = connector
            .open(&target, None)
            .await
            .expect("session ouverte");
        session
            .confirmed_commit(Duration::from_secs(30), Some("persist-r1"))
            .await
            .expect("commit confirmé en attente");
        session.close().await.expect("session fermée");

        assert!(cancel_pending_commit(&connector, &target, "persist-r1").await);

        let mut session = connector
            .open(&target, None)
            .await
            .expect("session rouverte");
        session
            .confirmed_commit(Duration::from_secs(30), Some("persist-r1-confirmed"))
            .await
            .expect("seconde attente confirmée");
        session.close().await.expect("session fermée");
        let mut session = connector
            .open(&target, None)
            .await
            .expect("session rouverte");
        session
            .confirm_commit(Some("persist-r1-confirmed"))
            .await
            .expect("confirmation du commit");
        session.close().await.expect("session fermée");
        assert!(!cancel_pending_commit(&connector, &target, "persist-r1-confirmed").await);
        let mut absent_target = SshTarget::new_value(
            "127.0.0.1",
            user,
            Authentication::Password(Secret::new(password.to_owned())),
            HostVerification::Fingerprint(sim.fingerprint_host_key()),
        );
        absent_target.port = 1;
        assert!(!cancel_pending_commit(&connector, &absent_target, "persist-r1").await);
    }

    // exigence: BRIEF-TRACE-1
    #[test]
    fn marker_wait_keeps_multiline_message() {
        let brand = MarkWait {
            id: IdTransaction::from_value(0x2a),
            until: Timestamp(1_700_000_090_000),
            token: "jeton-42_a".to_owned(),
            devices: vec![
                DeviceId::new("r1").expect("id valide"),
                DeviceId::new("r2").expect("id valide"),
            ],
            message: "ligne 1\nligne 2".to_owned(),
        };
        let text = wait_message(&brand);
        assert_eq!(parse_wait_message(&text), Some(brand));
        assert!(parse_message(&text).is_none());
    }

    // exigence: BRIEF-TRACE-1
    #[test]
    fn marker_wait_refuses_ambiguous_fields() {
        assert!(
            parse_wait_message(
                "transaction 0000000000000001 : attente (jusqu'à 3, jeton x,y, équipements r1)"
            )
            .is_none()
        );
        assert!(
            parse_wait_message(
                "transaction 0000000000000001 : attente (jusqu'à 3, jeton x, équipements r1,r1)"
            )
            .is_none()
        );
    }

    // exigence: BRIEF-TRACE-1
    #[test]
    fn marker_confirmation_in_progress_is_separated_from_j1() {
        let text =
            confirmation_in_progress_message(IdTransaction::from_value(7), "nos-0000000000000007");
        assert_eq!(
            parse_confirmation_message_in_progress(&text),
            Some((
                IdTransaction::from_value(7),
                "nos-0000000000000007".to_owned()
            ))
        );
        assert!(parse_message(&text).is_none());
    }

    // exigence: BRIEF-TRACE-1
    #[test]
    fn parsers_markers_reject_invalid_formats() {
        for text in [
            "",
            "sans préfixe",
            "transaction 0000000000000001 sans marqueur",
            "transaction id-invalide : attente (jusqu'à 3, jeton t, équipements r1)",
            "transaction 0000000000000001 : attente (jusqu'à x, jeton t, équipements r1)",
            "transaction 0000000000000001 : attente (jusqu'à 3, jeton t)",
            "transaction 0000000000000001 : attente (jusqu'à 3, jeton t, équipements)",
            "transaction 0000000000000001 : attente (jusqu'à 3, jeton t, équipements r1",
            "transaction 0000000000000001 : attente (jusqu'à 3, jeton , équipements r1)",
            "transaction 0000000000000001 : attente (jusqu'à 3, jeton t, équipements )",
            "transaction 0000000000000001 : attente (jusqu'à 3, jeton t, équipements mauvais id)",
            "transaction 0000000000000001 : attente (jusqu'à 3, jeton t, équipements r2,r1)",
        ] {
            assert!(
                parse_wait_message(text).is_none(),
                "accepté: {text}"
            );
        }

        for text in [
            "",
            "sans préfixe",
            "transaction 0000000000000001 sans marqueur",
            "transaction id-invalide : confirmation en cours (jeton t)",
            "transaction 0000000000000001 : confirmation en cours (jeton t",
            "transaction 0000000000000001 : confirmation en cours (jeton )",
            "transaction 0000000000000001 : confirmation en cours (jeton t!)",
        ] {
            assert!(
                parse_confirmation_message_in_progress(text).is_none(),
                "accepté: {text}"
            );
        }
    }

    // exigence: BRIEF-TRACE-1
    #[test]
    fn confirmation_state_recognizes_in_progress_marker_and_global_closure() {
        let store = Store::in_memory().expect("magasin mémoire");
        let id = IdTransaction::from_value(219);
        let brand = MarkWait {
            id,
            until: Timestamp(1_700_000_090_000),
            token: "persist-219".to_owned(),
            devices: vec![DeviceId::new("r1").expect("id valide")],
            message: String::new(),
        };
        let timestamp = Timestamp(1_700_000_000_000);
        store
            .validate_commit(NewCommit {
                author: "alice".to_owned(),
                message: wait_message(&brand),
                timestamp,
                changes: Vec::new(),
            })
            .expect("attente écrite");
        store
            .validate_commit(NewCommit {
                author: "alice".to_owned(),
                message: confirmation_in_progress_message(id, "mauvais-jeton"),
                timestamp,
                changes: Vec::new(),
            })
            .expect("marqueur étranger écrit");
        assert_eq!(
            confirmations_state(&store, timestamp).expect("état")[0].state,
            ConfirmationState::Waiting
        );
        store
            .validate_commit(NewCommit {
                author: "alice".to_owned(),
                message: confirmation_in_progress_message(id, "persist-219"),
                timestamp,
                changes: Vec::new(),
            })
            .expect("confirmation en cours écrite");
        assert_eq!(
            confirmations_state(&store, timestamp).expect("état")[0].state,
            ConfirmationState::InConfirmation
        );
        store
            .validate_commit(NewCommit {
                author: "alice".to_owned(),
                message: crate::tracked::closure_message(id, "annulée"),
                timestamp,
                changes: Vec::new(),
            })
            .expect("clôture globale écrite");
        assert!(
            confirmations_state(&store, timestamp)
                .expect("état")
                .is_empty()
        );
    }

    // exigence: BRIEF-PRUD-1
    #[test]
    fn author_empty_converted_to_typed_storage_error() {
        assert!(matches!(
            author_empty(),
            TxnError::Storage(nos_store::errors::StorageError::InvalidIdentifier {
                value,
                ..
            }) if value.is_empty()
        ));
    }
}
