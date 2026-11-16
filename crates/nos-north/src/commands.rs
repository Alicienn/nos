//! Commandes de l'interface en ligne de commande simple (J1) : contrat de WP107, corps de WP125.
//!
//! Les commandes sont des sous-commandes du binaire `nos-server`. En J1 elles s'exécutent dans le
//! processus (pas de démon) : [`execute`] est le point d'entrée unique (analyse, exécution par un
//! [`Engine`], formatage). La grammaire exacte, un exemple de sortie par commande et la table des codes
//! de sortie sont dans la proposition `agentwork/proposals/contrats/WP107-contrat-commands-j1.md`.
//!
//! # Grammaire
//!
//! Options globales **avant** la commande (`--config`, `--data`, `--cache-schemas`, `--profiles`,
//! chacune une fois, valeur dans l'argument suivant) :
//!
//! ```text
//! nos-server [globals] aide | --help | -h
//! nos-server [globals] equipements                  (synonyme : equipement lister)
//! nos-server [globals] equipement <id> ajouter --hote <adresse> [--port <n>] --profil <nom>
//!                       --empreinte-hote <sha256> --var-utilisateur <VARIABLE> --var-mot-de-passe <VARIABLE>
//! nos-server [globals] equipement <id> retirer
//! nos-server [globals] equipement <id> charger-modeles
//! nos-server [globals] equipement <id> sync-from
//! nos-server [globals] equipement <id> check-sync
//! nos-server [globals] equipement <id> acquitter [--raison <texte>] [--confirm] [--auteur <nom>]
//! nos-server [globals] equipement <id> compare-config
//! nos-server [globals] equipement <id> show-config [<path>]
//! nos-server [globals] equipement <id> plan <modification>... [--format texte|xml]
//! nos-server [globals] equipement <id> appliquer <modification>... [--empreinte <hex>]
//!                       [--message <texte>] [--auteur <nom>]
//! nos-server [globals] historique [--equipement <id>] [--limite <n>] [--markers]
//! nos-server [globals] historique <numero> [--equipement <id>]
//!
//! <modification> := --set <chemin>=<valeur> | --delete <chemin> | --fichier <edition.xml>
//! ```
//!
//! # Règles communes
//!
//! - La value d'item option est **always l'argument next**, what qu'il contienne (`--opt=value`
//!   n'exists step). Single option donnée two times (sauf `--set`, `--delete`, `--file`) est item error
//!   d'utilisation. Single option unknown_entry purpose current command, item value manquante, one argument en too_much :
//!   error d'utilisation (code 2) who named current command and l'option.
//! - **NoneEntry option ne takes one secret** (`BRIEF-SEC-1`) : `add` reçoit des **names** de variables
//!   d'environment. Les values ne sont read_items que by `nos-devices`, à current connection.
//! - Output : text stable, without color, en UTF-8. Les résultats vont on current output standard, les
//!   errors and les warnings on current output d'error (`error : <text>`).
//! - Le code de output est celui de [`ExitCode`] ; item error donne celui de
//!   [`NorthError::exit_code`](crate::errors::NorthError::exit_code).
//!
//! # Exemple
//!
//! ```no_run
//! use nos_north::commandes::{executer, Moteur};
//!
//! # async fn exemple<M: Moteur>(moteur: &M) {
//! let args: Vec<String> = ["--donnees", "./nos-donnees", "equipements"].map(String::from).to_vec();
//! let (mut sortie, mut erreurs) = (std::io::stdout(), std::io::stderr());
//! let code = executer(&args, moteur, &mut sortie, &mut erreurs).await;
//! std::process::exit(i32::from(code.valeur()));
//! # }
//! ```

use std::future::Future;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use nos_data::tree::DataTree;
use nos_data::path::DataPath;
use nos_data::codec_xml::{DecodingOptions, EncodingOptions, decoder_edition_xml, encoder_xml};
use nos_data::errors::DataError;
use nos_data::merge::{Edition, OperationKind};
use nos_devices::drifts::{SyncState, DriftReport};
use nos_devices::inventory::Device;
use nos_devices::sync::SyncReport;
use nos_store::errors::StorageError;
use nos_store::format::RecordedChange;
use nos_store::history_log::{DetailCommit, CommitSummary};
use nos_store::engine::{Timestamp, DeviceId, CommitNumber};
use nos_txn::application::{ApplicationReport, ApplicationResult};
use nos_txn::errors::{CommitQueueError, TxnError};
use nos_txn::plan::{ModificationTarget, PlanFingerprint, Plan};
use nos_txn::tracked::{TransactionState, BrandKind, UnfinishedTransaction};
use nos_yang::context::YangContext;

use crate::errors::NorthError;

#[cfg(any(target_os = "linux", target_os = "android"))]
const OPENING_NOT_BLOCKING: i32 = 0o4000;
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(any(
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "powerpc",
        target_arch = "powerpc64"
    ))
))]
const OPENING_WITHOUT_LINK: i32 = 0o400000;
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "powerpc",
        target_arch = "powerpc64"
    )
))]
const OPENING_WITHOUT_LINK: i32 = 0o100000;
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const OPENING_NOT_BLOCKING: i32 = 0x4;
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const OPENING_WITHOUT_LINK: i32 = 0x100;

/// Code de sortie d'une commande. Les valeurs numériques sont **imposées** (`value`).
///
/// | Code | Variante | Sens |
/// |---|---|---|
/// | 0 | `Success` | succès, ou en phase |
/// | 1 | `Drift` | écart détecté (`check-sync`, `compare-config`), jamais synchronisé, ou `OutOfSync` |
/// | 2 | `Usage` | erreur d'utilisation |
/// | 3 | `Device` | erreur de connexion ou de l'équipement, `running` inchangé |
/// | 4 | `VerificationFailed` | vérification échouée après application : l'équipement a été modifié |
/// | 5 | `ExpiredPlan` | plan périmé, empreinte différente, ou transaction à résoudre |
/// | 6 | `Storage` | erreur de stockage |
/// | 7 | `ValidationDenied` | validation refusée (données) |
/// | 8 | `Models` | erreur de modèles YANG |
/// | 9 | `UnknownDevice` | équipement inconnu, doublon, profil inconnu, copie absente, confirmation inconnue |
/// | 10 | `UnknownEffect` | effet inconnu sur l'équipement : lancer `check-sync` |
/// | 11 | `Packages` | **J6** : erreur de paquets ou de VM Python (chargement, rechargement refusé, VM) |
///
/// ```
/// use nos_north::commands::ExitCode;
///
/// assert_eq!(ExitCode::Success.value(), 0);
/// assert_eq!(ExitCode::UnknownEffect.value(), 10);
/// assert_eq!(u8::from(ExitCode::Drift), 1);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ExitCode {
    /// 0 : succès, ou en phase.
    Success = 0,
    /// 1 : écart détecté.
    Drift = 1,
    /// 2 : erreur d'utilisation.
    Usage = 2,
    /// 3 : erreur de connexion ou de l'équipement (`running` inchangé).
    Device = 3,
    /// 4 : vérification échouée ou non faite après application (équipement modifié).
    VerificationFailed = 4,
    /// 5 : plan périmé, empreinte différente, transaction à résoudre.
    ExpiredPlan = 5,
    /// 6 : erreur de stockage.
    Storage = 6,
    /// 7 : validation refusée.
    ValidationDenied = 7,
    /// 8 : erreur de modèles YANG.
    Models = 8,
    /// 9 : équipement inconnu, doublon, profil inconnu, équipement sans copie, confirmation inconnue.
    UnknownDevice = 9,
    /// 10 : effet sur l'équipement inconnu (`commit` sans réponse) : lancer `check-sync`.
    UnknownEffect = 10,
    /// 11 : **J6** (WP601), premier code libre après J2 à J5 : erreur de paquets ou de VM Python.
    Packages = 11,
    /// 20 : écriture refusée sur un suiveur.
    LeaderStep = 20,
    /// 21 : grappe indisponible ou action refusée.
    UnavailableCluster = 21,
    /// 22 : erreur d'action sur un élément de file.
    QueueItem = 22,
    /// 23 : délai d'attente d'un élément dépassé.
    TimeoutExceeded = 23,
}

impl ExitCode {
    /// La valeur numérique du code, celle que le processus rend.
    ///
    /// ```
    /// assert_eq!(nos_north::commands::ExitCode::Storage.value(), 6);
    /// ```
    pub fn value(self) -> u8 {
        self as u8
    }
}

// Types et ports réservés aux commandes d'échelle J8 (WP820).
pub use nos_txn::commit_queue::{ItemState, QueueFilter};

/// Options transmises par `apply` à la file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliQueueOptions {
    /// Mode de dépôt dans la file.
    pub send: Option<nos_txn::commit_queue::Dispatch>,
    /// Mode atomique demandé.
    pub mode: Option<nos_txn::commit_queue::Mode>,
    /// Politique appliquée en cas d'erreur.
    pub option_error: Option<nos_txn::commit_queue::ErrorOption>,
    /// Demande le verrouillage des équipements.
    pub lock: bool,
    /// Bloque les éléments suivants.
    pub block_the_others: bool,
}

/// Résumé local de l'état d'une mise à jour de protocole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SummaryState {
    /// Mise à jour pas encore commencée.
    Waiting,
    /// Mise à jour active sur un membre.
    NodeInProgress,
    /// Le protocole cible est actif.
    ActiveProtocol,
    /// Mise à jour annulée.
    WasCancelled,
    /// Mise à jour échouée.
    Failure,
}

/// État de la procédure de mise à jour exposé par la CLI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateSummary {
    /// État agrégé.
    pub state: SummaryState,
    /// Nœud concerné, si une étape est en cours.
    pub node: Option<u64>,
    /// Étape lisible, sans donnée sensible.
    pub step: Option<String>,
}

/// Commandes de la file, de la grappe et de mise à jour de J8.
#[derive(Debug, Clone)]
pub enum CommandJ8 {
    /// Affiche les éléments filtrés de la file.
    QueueList(QueueFilter),
    /// Affiche le détail d'un élément.
    QueueDetail(IdElement),
    /// Affiche les éléments terminés.
    QueueTerminated(usize),
    /// Supprime un élément.
    QueueDelete(IdElement),
    /// Verrouille un élément.
    QueueLock(IdElement),
    /// Déverrouille un élément.
    QueueUnlock(IdElement),
    /// Purge les éléments des équipements.
    QueuePurge(Vec<DeviceId>),
    /// Vide la file.
    QueueClear,
    /// Relance un élément.
    QueueRetry(IdElement),
    /// Modifie le mode atomique.
    QueueAtomic(IdElement, Mode),
    /// Dépose un élément de verrouillage.
    QueueAddLock(Vec<DeviceId>, bool),
    /// Attend un élément ou la file.
    QueueWait(Option<IdElement>, Option<Duration>),
    /// Dépose le retour arrière d'un élément.
    QueueRollback(IdElement),
    /// Affiche le statut de grappe.
    ClusterStatus,
    /// Ajoute un membre.
    ClusterAdd(u64, String),
    /// Retire un membre.
    ClusterRemove(u64),
    /// Transfère ou abandonne le leadership.
    ClusterTransfer(Option<u64>),
    /// Réinitialise le nœud local.
    ClusterReset(bool),
    /// Modifie l'état de lecture seule.
    ClusterReadOnly(bool),
    /// Lance la mise à jour de protocole.
    LaunchUpdate(u16),
    /// Affiche la progression de mise à jour.
    UpdateStatus,
    /// Annule la mise à jour.
    CancelUpdate,
    /// Applique les changements en utilisant les options de file.
    Apply {
        /// Arguments de modification.
        arguments: Vec<String>,
        /// Options de dépôt.
        options: CliQueueOptions,
    },
    /// Affiche l'aide générale.
    Help,
}

/// Port des opérations de file sollicitées par les commandes J8.
pub trait CommitQueueEngine {
    /// Liste les éléments selon le filtre demandé.
    fn queue_list(&self, _filter: &QueueFilter) -> Result<Vec<ItemSummary>, NorthError> {
        Err(error_j8())
    }
    /// Lit un élément de la file.
    fn queue_detail(&self, _id: IdElement) -> Result<ElementDetail, NorthError> {
        Err(error_j8())
    }
    /// Liste les éléments terminés.
    fn queue_terminated(&self, _limit: usize) -> Result<Vec<TerminatedItem>, NorthError> {
        Err(error_j8())
    }
    /// Supprime un élément.
    fn queue_delete(&self, _id: IdElement) -> Result<(), NorthError> {
        Err(error_j8())
    }
    /// Verrouille un élément.
    fn queue_lock(&self, _id: IdElement) -> Result<(), NorthError> {
        Err(error_j8())
    }
    /// Déverrouille un élément.
    fn queue_unlock(&self, _id: IdElement) -> Result<(), NorthError> {
        Err(error_j8())
    }
    /// Purge les éléments des équipements donnés.
    fn queue_purge(&self, _devices: &[DeviceId]) -> Result<usize, NorthError> {
        Err(error_j8())
    }
    /// Vide la file.
    fn queue_clear(&self) -> Result<usize, NorthError> {
        Err(error_j8())
    }
    /// Relance un élément.
    fn queue_retry(&self, _id: IdElement) -> Result<(), NorthError> {
        Err(error_j8())
    }
    /// Définit le mode atomique d'un élément.
    fn queue_define_atomic(&self, _id: IdElement, _mode: Mode) -> Result<(), NorthError> {
        Err(error_j8())
    }
    /// Ajoute un élément de verrouillage.
    fn queue_add_lock(
        &self,
        _devices: &[DeviceId],
        _blocking: bool,
    ) -> Result<IdElement, NorthError> {
        Err(error_j8())
    }
    /// Attend un élément ou la file, avec délai facultatif.
    fn queue_wait(
        &self,
        _id: Option<IdElement>,
        _timeout: Option<Duration>,
    ) -> Result<WaitResult, NorthError> {
        Err(error_j8())
    }
    /// Dépose un retour arrière dans la file.
    fn queue_rollback(&self, _id: IdElement) -> Result<IdElement, NorthError> {
        Err(error_j8())
    }
    /// Dépose une application dans la file (extension J8 du moteur transactions).
    fn apply_queue(
        &self,
        _arguments: &[String],
        _options: &CliQueueOptions,
    ) -> Result<Deposition, NorthError> {
        Err(error_j8())
    }
}

/// Détail non sensible d'un élément de file.
#[derive(Clone)]
pub struct ElementDetail {
    /// Résumé non sensible de l'élément.
    pub summary: ItemSummary,
    /// Politique d'erreur associée.
    pub option_error: ErrorOption,
    /// Nombre de changements par équipement.
    pub changes: Vec<(DeviceId, usize)>,
    /// Erreurs passagères observées.
    pub errors: Vec<TransientError>,
    /// Configuration interne conservée pour les opérations métier, jamais affichée.
    pub configuration_content: String,
    /// Emplacement interne éventuel, jamais affiché.
    pub internal_path: Option<String>,
}

impl std::fmt::Debug for ElementDetail {
    /// N'expose ni configuration, ni chemin interne.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ElementDetail")
            .field("resume", &self.summary)
            .field("option_erreur", &self.option_error)
            .field("changements", &self.changes)
            .field("erreurs", &self.errors.len())
            .field("contenu", &"[expurgé]")
            .field(
                "chemin_interne",
                &self.internal_path.as_ref().map(|_| "[expurgé]"),
            )
            .finish()
    }
}

/// Port des actions de grappe et de mise à jour J8.
pub trait ClusterEngine {
    /// Lit l'état des membres.
    fn cluster_status(&self) -> Result<ClusterStatus, NorthError> {
        Err(error_j8())
    }
    /// Ajoute un membre.
    fn cluster_add(&self, _id: u64, _address: &str) -> Result<(), NorthError> {
        Err(error_j8())
    }
    /// Retire un membre.
    fn cluster_remove(&self, _id: u64) -> Result<(), NorthError> {
        Err(error_j8())
    }
    /// Transfère le leadership.
    fn cluster_transfer(&self, _to: Option<u64>) -> Result<(), NorthError> {
        Err(error_j8())
    }
    /// Réinitialise un nœud.
    fn cluster_reset(&self, _force: bool) -> Result<(), NorthError> {
        Err(error_j8())
    }
    /// Active ou désactive le mode lecture seule.
    fn cluster_read_only(&self, _active: bool) -> Result<(), NorthError> {
        Err(error_j8())
    }
    /// Lance une mise à jour de protocole.
    fn launch_update(&self, _version: u16) -> Result<(), NorthError> {
        Err(error_j8())
    }
    /// Lit la progression de mise à jour.
    fn update_status(&self) -> Result<UpdateSummary, NorthError> {
        Err(error_j8())
    }
    /// Annule la mise à jour.
    fn cancel_update(&self) -> Result<(), NorthError> {
        Err(error_j8())
    }
}

/// Analyse les arguments des commandes d'échelle J8.
pub fn parse_arguments_j8(args: &[String]) -> Result<CommandJ8, NorthError> {
    let usage = || NorthError::Usage {
        message: format!(
            "arguments invalides pour {}",
            args.first().map_or("commande J8", String::as_str)
        ),
    };
    let parse_id = |s: &str| s.parse::<u64>().map(IdElement).map_err(|_| usage());
    let parse_node = |s: &str| s.parse::<u64>().ok().filter(|n| *n > 0).ok_or_else(usage);
    let parse_device = |s: &str| DeviceId::new(s).map_err(|_| usage());
    let Some(root) = args.first().map(String::as_str) else {
        return Err(usage());
    };
    match root {
        "aide" | "--help" | "-h" if args.len() == 1 => Ok(CommandJ8::Help),
        "file" => {
            let Some(action) = args.get(1).map(String::as_str) else {
                return Err(usage());
            };
            let rest = &args[2..];
            match action {
                "lister" => {
                    let mut filter = QueueFilter {
                        device: None,
                        state: None,
                        limit: None,
                    };
                    let mut i = 0;
                    while i < rest.len() {
                        let val = rest.get(i + 1).ok_or_else(usage)?;
                        match rest[i].as_str() {
                            "--equipement" if filter.device.is_none() => {
                                filter.device = Some(parse_device(val)?)
                            }
                            "--etat" if filter.state.is_none() => {
                                filter.state = Some(match val.as_str() {
                                    "en-attente" => ItemState::Waiting { wait: Vec::new() },
                                    "en-cours" => ItemState::InProgress,
                                    "verrouille" => ItemState::Locked {
                                        reason: String::new(),
                                    },
                                    _ => return Err(usage()),
                                })
                            }
                            _ => return Err(usage()),
                        }
                        i += 2;
                    }
                    Ok(CommandJ8::QueueList(filter))
                }
                "detail" if rest.len() == 1 => Ok(CommandJ8::QueueDetail(parse_id(&rest[0])?)),
                "termines" => {
                    let limit = if rest.is_empty() {
                        100
                    } else if rest.len() == 2 && rest[0] == "--limite" {
                        rest[1].parse().map_err(|_| usage())?
                    } else {
                        return Err(usage());
                    };
                    if limit > 1000 {
                        return Err(usage());
                    }
                    Ok(CommandJ8::QueueTerminated(limit))
                }
                "delete" | "verrouiller" | "deverrouiller" | "reessayer" | "retour-arriere"
                    if rest.len() == 1 =>
                {
                    let id = parse_id(&rest[0])?;
                    Ok(match action {
                        "delete" => CommandJ8::QueueDelete(id),
                        "verrouiller" => CommandJ8::QueueLock(id),
                        "deverrouiller" => CommandJ8::QueueUnlock(id),
                        "reessayer" => CommandJ8::QueueRetry(id),
                        _ => CommandJ8::QueueRollback(id),
                    })
                }
                "vider" if rest.is_empty() => Ok(CommandJ8::QueueClear),
                "purger" if !rest.is_empty() => {
                    let mut ids = Vec::new();
                    for name in rest {
                        let id = parse_device(name)?;
                        if !ids.contains(&id) {
                            ids.push(id);
                        }
                    }
                    Ok(CommandJ8::QueuePurge(ids))
                }
                "atomique" if rest.len() == 2 => Ok(CommandJ8::QueueAtomic(
                    parse_id(&rest[0])?,
                    match rest[1].as_str() {
                        "oui" => Mode::Atomic,
                        "non" => Mode::NotAtomic,
                        _ => return Err(usage()),
                    },
                )),
                "ajouter-verrou" => {
                    let blocked = rest.last().is_some_and(|v| v == "--bloquant");
                    let names = if blocked {
                        &rest[..rest.len() - 1]
                    } else {
                        rest
                    };
                    if names.is_empty() {
                        return Err(usage());
                    }
                    Ok(CommandJ8::QueueAddLock(
                        names.iter()
                            .map(|n| parse_device(n))
                            .collect::<Result<Vec<_>, _>>()?,
                        blocked,
                    ))
                }
                "wait" => {
                    let mut id = None;
                    let mut timeout = None;
                    let mut i = 0;
                    while i < rest.len() {
                        if rest[i] == "--delai" && timeout.is_none() {
                            let secs = rest
                                .get(i + 1)
                                .ok_or_else(usage)?
                                .parse::<u64>()
                                .map_err(|_| usage())?;
                            timeout = Some(Duration::from_secs(secs));
                            i += 2;
                        } else if id.is_none() && !rest[i].starts_with('-') {
                            id = Some(parse_id(&rest[i])?);
                            i += 1;
                        } else {
                            return Err(usage());
                        }
                    }
                    Ok(CommandJ8::QueueWait(id, timeout))
                }
                _ => Err(usage()),
            }
        }
        "grappe" => {
            let action = args.get(1).map(String::as_str).ok_or_else(usage)?;
            let r = &args[2..];
            match action {
                "statut" if r.is_empty() => Ok(CommandJ8::ClusterStatus),
                "ajouter" if r.len() == 2 => {
                    Ok(CommandJ8::ClusterAdd(parse_node(&r[0])?, r[1].clone()))
                }
                "retirer" if r.len() == 1 => Ok(CommandJ8::ClusterRemove(parse_node(&r[0])?)),
                "transferer" if r.len() <= 1 => Ok(CommandJ8::ClusterTransfer(
                    r.first().map(|s| parse_node(s)).transpose()?,
                )),
                "reset" if r.is_empty() || r == ["--force"] => {
                    Ok(CommandJ8::ClusterReset(!r.is_empty()))
                }
                "lecture-seule" if r.len() == 1 => {
                    Ok(CommandJ8::ClusterReadOnly(match r[0].as_str() {
                        "oui" => true,
                        "non" => false,
                        _ => return Err(usage()),
                    }))
                }
                _ => Err(usage()),
            }
        }
        "mise-a-jour" => match args.get(1).map(String::as_str) {
            Some("lancer") if args.len() == 4 && args[2] == "--version" => {
                Ok(CommandJ8::LaunchUpdate(
                    args[3].parse().ok().filter(|v| *v > 0).ok_or_else(usage)?,
                ))
            }
            Some("statut") if args.len() == 2 => Ok(CommandJ8::UpdateStatus),
            Some("annuler") if args.len() == 2 => Ok(CommandJ8::CancelUpdate),
            _ => Err(usage()),
        },
        "appliquer" => {
            let mut options = CliQueueOptions {
                send: None,
                mode: None,
                option_error: None,
                lock: false,
                block_the_others: false,
            };
            let mut arguments = Vec::new();
            let mut i = 1;
            while i < args.len() {
                let name = args[i].as_str();
                if name == "--verrou" || name == "--bloquer-les-autres" {
                    let slot = if name == "--verrou" {
                        &mut options.lock
                    } else {
                        &mut options.block_the_others
                    };
                    if *slot {
                        return Err(usage());
                    }
                    *slot = true;
                    i += 1;
                    continue;
                }
                if ["--file", "--atomique", "--option-erreur"].contains(&name) {
                    let value = args.get(i + 1).ok_or_else(usage)?;
                    match name {
                        "--file" if options.send.is_none() => {
                            options.send = Some(match value.as_str() {
                                "asynchrone" => nos_txn::commit_queue::Dispatch::Asynchronous,
                                "synchrone" => nos_txn::commit_queue::Dispatch::Synchronous,
                                _ => return Err(usage()),
                            })
                        }
                        "--atomique" if options.mode.is_none() => {
                            options.mode = Some(match value.as_str() {
                                "oui" => Mode::Atomic,
                                "non" => Mode::NotAtomic,
                                _ => return Err(usage()),
                            })
                        }
                        "--option-erreur" if options.option_error.is_none() => {
                            options.option_error = Some(match value.as_str() {
                                "continuer" => ErrorOption::Continue,
                                "retour" => ErrorOption::Rollback,
                                "arret" => ErrorOption::Stop,
                                _ => return Err(usage()),
                            })
                        }
                        _ => return Err(usage()),
                    }
                    i += 2;
                } else {
                    arguments.push(args[i].clone());
                    i += 1;
                }
            }
            if arguments.is_empty() {
                return Err(usage());
            }
            Ok(CommandJ8::Apply { arguments, options })
        }
        _ => Err(usage()),
    }
}

fn error_j8() -> NorthError {
    NorthError::Usage {
        message: "commande J8 non disponible".to_owned(),
    }
}

/// Exécute une commande J8 et rend son code de sortie.
pub fn execute_j8(
    args: &[String],
    engine: &(impl CommitQueueEngine + ClusterEngine),
    output: &mut dyn Write,
    errors: &mut dyn Write,
) -> ExitCode {
    let command = match parse_arguments_j8(args) {
        Ok(c) => c,
        Err(e) => return write_error(errors, &e, args),
    };
    let result: Result<String, NorthError> = (|| {
        use std::fmt::Write as FmtWrite;
        let mut s = String::new();
        match command {
            CommandJ8::Help => s.push_str(&help_j8()),
            CommandJ8::QueueList(f) => {
                let rows = engine.queue_list(&f)?;
                if rows.is_empty() {
                    s.push_str("la file est vide\n")
                } else {
                    s.push_str("numero\tage\tetat\tequipements\tattend\tatomique\tutilisateur\n");
                    for e in rows {
                        let device_ref = e
                            .devices
                            .iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join(",");
                        let wait = if e.wait.is_empty() {
                            "-".to_owned()
                        } else {
                            e.wait
                                .iter()
                                .map(ToString::to_string)
                                .collect::<Vec<_>>()
                                .join(",")
                        };
                        let _ = writeln!(
                            s,
                            "{}\t{}s\t{}\t{}\t{}\t{}\t{}",
                            e.id.0,
                            e.age.as_secs(),
                            text_state(&e.state),
                            device_ref,
                            wait,
                            yes_no(e.atomic),
                            e.user
                        );
                    }
                }
            }
            CommandJ8::QueueDetail(id) => {
                let d = engine.queue_detail(id)?;
                let r = &d.summary;
                let _ = writeln!(
                    s,
                    "élément {}\nétat : {}\ndéposé par : {} (il y a {} s)\nmode : {}\noption d'erreur : {}\nattend : {}\néquipements :",
                    id.0,
                    text_state(&r.state),
                    r.user,
                    r.age.as_secs(),
                    if r.atomic {
                        "atomique"
                    } else {
                        "non atomique"
                    },
                    option_text(&d.option_error),
                    if r.wait.is_empty() {
                        "-".to_owned()
                    } else {
                        r.wait
                            .iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join(",")
                    }
                );
                for (eq, n) in d.changes {
                    let _ = writeln!(s, "  {eq} : {n} changement(s)");
                }
                s.push_str("erreurs passagères :\n");
                for e in d.errors {
                    let _ = writeln!(
                        s,
                        "  {} : {} (depuis {} s)",
                        e.device,
                        e.reason,
                        timestamp_age(e.since)
                    );
                }
            }
            CommandJ8::QueueTerminated(n) => {
                let v = engine.queue_terminated(n)?;
                if v.is_empty() {
                    s.push_str("aucun élément terminé\n")
                } else {
                    for e in v {
                        let ok = e
                            .succeeded_all
                            .iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join(",");
                        let nok = e
                            .failed_items
                            .iter()
                            .map(|(id, r)| format!("{id} ({r})"))
                            .collect::<Vec<_>>()
                            .join(",");
                        let _ = writeln!(
                            s,
                            "{}\t{}\t{}\t{}",
                            e.id.0,
                            format_timestamp(e.when),
                            ok,
                            nok
                        );
                    }
                }
            }
            CommandJ8::QueueDelete(id) => {
                engine.queue_delete(id)?;
                let _ = writeln!(s, "élément {id} supprimé");
            }
            CommandJ8::QueueLock(id) => {
                engine.queue_lock(id)?;
                let _ = writeln!(s, "élément {id} verrouillé");
            }
            CommandJ8::QueueUnlock(id) => {
                engine.queue_unlock(id)?;
                let _ = writeln!(s, "élément {id} déverrouillé");
            }
            CommandJ8::QueuePurge(ids) => {
                let n = engine.queue_purge(&ids)?;
                let _ = writeln!(s, "{n} élément(s) modifié(s)");
            }
            CommandJ8::QueueClear => {
                let n = engine.queue_clear()?;
                let _ = writeln!(s, "{n} élément(s) supprimé(s)");
            }
            CommandJ8::QueueRetry(id) => {
                engine.queue_retry(id)?;
                let _ = writeln!(s, "élément {id} relancé");
            }
            CommandJ8::QueueAtomic(id, m) => {
                engine.queue_define_atomic(id, m)?;
                let _ = writeln!(
                    s,
                    "élément {id} : mode {}",
                    if m == Mode::Atomic {
                        "atomique"
                    } else {
                        "non atomique"
                    }
                );
            }
            CommandJ8::QueueAddLock(ids, b) => {
                let id = engine.queue_add_lock(&ids, b)?;
                let _ = writeln!(s, "verrou déposé : élément {id}");
            }
            CommandJ8::QueueWait(id, d) => match engine.queue_wait(id, d)? {
                WaitResult::Timeout => {
                    return Err(NorthError::CommitQueue(Box::new(
                        CommitQueueError::TimeoutExceeded {
                            id: id.unwrap_or(IdElement(0)),
                        },
                    )));
                }
                WaitResult::Finished(e) => {
                    if id.is_none() && e.id.0 == 0 {
                        s.push_str("la file est vide\n")
                    } else {
                        let _ = writeln!(s, "élément {} terminé", e.id.0);
                    }
                }
            },
            CommandJ8::QueueRollback(id) => {
                let new = engine.queue_rollback(id)?;
                let _ = writeln!(s, "retour en arrière déposé : élément {new}");
            }
            CommandJ8::ClusterStatus => {
                let st = engine.cluster_status()?;
                let role = role_text(st.role);
                let leader = st
                    .leader
                    .as_ref()
                    .map_or("-".to_owned(), |p| format!("{} ({})", p.id, p.address));
                let _ = writeln!(
                    s,
                    "nœud local : {}\nrôle : {}\nmeneur : {}\nterme : {}\nprotocole : {}\nlecture seule : {}\nmembres :\nnœud\tadresse\trôle\tjournal\tretard\tjoignable",
                    st.node_id,
                    role,
                    leader,
                    st.term,
                    st.active_protocol,
                    yes_no(st.read_only)
                );
                for n in st.members {
                    let delay = if n.reachable {
                        n.delay.to_string()
                    } else {
                        "-".to_owned()
                    };
                    let _ = writeln!(
                        s,
                        "{}\t{}\t{}\t{}\t{}\t{}",
                        n.id,
                        n.address,
                        role_text(n.role),
                        log_text(n.log_state),
                        delay,
                        yes_no(n.reachable)
                    );
                }
            }
            CommandJ8::ClusterAdd(id, a) => {
                engine.cluster_add(id, &a)?;
                let _ = writeln!(s, "nœud {id} ajouté ({a})");
            }
            CommandJ8::ClusterRemove(id) => {
                engine.cluster_remove(id)?;
                let _ = writeln!(s, "nœud {id} retiré");
            }
            CommandJ8::ClusterTransfer(id) => {
                engine.cluster_transfer(id)?;
                s.push_str("transfert de meneur demandé\n");
            }
            CommandJ8::ClusterReset(f) => {
                engine.cluster_reset(f)?;
                s.push_str("nœud réinitialisé\n");
            }
            CommandJ8::ClusterReadOnly(v) => {
                engine.cluster_read_only(v)?;
                let _ = writeln!(s, "lecture seule : {}", yes_no(v));
            }
            CommandJ8::LaunchUpdate(v) => {
                engine.launch_update(v)?;
                let _ = writeln!(s, "mise à jour lancée vers le protocole {v}");
            }
            CommandJ8::UpdateStatus => {
                let r = engine.update_status()?;
                let _ = writeln!(s, "état : {}", summary_text(&r));
            }
            CommandJ8::CancelUpdate => {
                engine.cancel_update()?;
                s.push_str("mise à jour annulée\n");
            }
            CommandJ8::Apply { arguments, options } => {
                match engine.apply_queue(&arguments, &options)? {
                    Deposition::Identifier(id) => {
                        let _ = writeln!(s, "élément de file {id}");
                    }
                    Deposition::Finished(e) => {
                        let _ = writeln!(s, "élément de file {} terminé", e.id.0);
                    }
                }
            }
        }
        Ok(s)
    })();
    match result {
        Ok(s) => {
            if output.write_all(s.as_bytes()).is_err() {
                return ExitCode::Storage;
            }
            ExitCode::Success
        }
        Err(e) => write_error(errors, &e, args),
    }
}

fn write_error(w: &mut dyn Write, e: &NorthError, args: &[String]) -> ExitCode {
    let text = match e {
        NorthError::Storage(source) => match source.as_ref() {
            StorageError::LeaderStep { known_leader } => match known_leader {
                Some(address) => {
                    format!("écriture refusée : ce nœud n'est pas le meneur (meneur : {address})")
                }
                None => "écriture refusée : ce nœud n'est pas le meneur".to_owned(),
            },
            StorageError::JoinRefused { reason } => reason.clone(),
            other => other.to_string(),
        },
        NorthError::CommitQueue(source) => match source.as_ref() {
            CommitQueueError::UnknownItem { id } => format!("élément {id} inconnu"),
            CommitQueueError::InProgressItem { id } => {
                format!("élément {id} en cours : action impossible")
            }
            CommitQueueError::LockedItem { id, .. } => {
                format!("élément {id} verrouillé : action impossible")
            }
            CommitQueueError::TimeoutExceeded { id } => {
                let timeout = args
                    .windows(2)
                    .find(|pair| pair[0] == "--delai")
                    .and_then(|pair| pair[1].parse::<u64>().ok())
                    .unwrap_or(0);
                format!("délai dépassé ({timeout} s) en attendant l'élément {id}")
            }
            other => other.to_string(),
        },
        _ => e.to_string(),
    };
    let _ = writeln!(w, "erreur : {text}");
    e.exit_code()
}
fn yes_no(v: bool) -> &'static str {
    if v { "oui" } else { "non" }
}
fn text_state(e: &ItemState) -> &'static str {
    match e {
        ItemState::Waiting { .. } => "en-attente",
        ItemState::InProgress => "en-cours",
        ItemState::Locked { .. } => "verrouille",
    }
}
fn role_text(r: nos_store::replication::Role) -> &'static str {
    match r {
        nos_store::replication::Role::Leader => "meneur",
        nos_store::replication::Role::Follower => "suiveur",
        nos_store::replication::Role::Candidate => "candidat",
        nos_store::replication::Role::Learner => "apprenant",
        nos_store::replication::Role::Deactivated => "désactivé",
    }
}
fn log_text(e: nos_store::replication::LogState) -> &'static str {
    match e {
        nos_store::replication::LogState::ToSynced => "a-jour",
        nos_store::replication::LogState::Late => "en-retard",
        nos_store::replication::LogState::Unreachable => "injoignable",
        nos_store::replication::LogState::SnapshotRequired => "instantané-requis",
    }
}
fn option_text(e: &ErrorOption) -> &'static str {
    match e {
        ErrorOption::Continue => "continuer",
        ErrorOption::Rollback => "retour arrière",
        ErrorOption::Stop => "arrêter",
    }
}
fn summary_text(e: &UpdateSummary) -> String {
    let base = match e.state {
        SummaryState::Waiting => "en attente",
        SummaryState::NodeInProgress => "nœud en cours",
        SummaryState::ActiveProtocol => "protocole actif",
        SummaryState::WasCancelled => "annulée",
        SummaryState::Failure => "échec",
    };
    match (e.node.as_ref(), e.step.as_ref()) {
        (Some(n), Some(and)) => format!("{base} (nœud {n}, {and})"),
        (Some(n), None) => format!("{base} (nœud {n})"),
        (None, _) => base.to_owned(),
    }
}
fn timestamp_age(h: Timestamp) -> u64 {
    1_700_000_000_000u64.saturating_sub(h.0) / 1000
}
/// Grammaire des commandes J8.
pub fn help_j8() -> String {
    "Commandes J8 :\n  file lister|detail|termines|delete|verrouiller|deverrouiller|purger|vider|reessayer|atomique|ajouter-verrou|wait|retour-arriere\n  grappe statut|ajouter|retirer|transferer|reset|lecture-seule\n  mise-a-jour lancer|statut|annuler\n  appliquer <modifications> [--file synchrone|asynchrone] [--atomique oui|non] [--option-erreur continuer|retour] [--verrou] [--bloquer-les-autres]\n".to_owned()
}

use nos_store::replication::ClusterStatus;
use nos_txn::commit_queue::{
    Deposition, TerminatedItem, TransientError, IdElement, Mode, ErrorOption, WaitResult,
    ItemSummary,
};

impl From<ExitCode> for u8 {
    /// Même valeur que [`ExitCode::value`].
    fn from(code: ExitCode) -> u8 {
        code.value()
    }
}

/// Format de sortie de `plan` (`NSO-TXN-DRYRUN-02`).
///
/// `Text` : le texte de `Plan::display`. `Xml` : seulement le natif, les octets exacts de
/// `Plan::load`, sans rien ajouter (pas même un saut de ligne).
///
/// ```
/// use nos_north::commands::OutputFormat;
///
/// assert_ne!(OutputFormat::Text, OutputFormat::Xml);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    /// Texte lisible (défaut).
    Text,
    /// Natif seul, octets exacts.
    Xml,
}

/// Une modification demandée à `plan` ou `apply`, dans l'ordre de la ligne de commande.
///
/// - `--set <path>=<value>` : le chemin s'arrête au premier `=` situé hors d'un prédicat `[...]`
///   et hors d'un littéral entre apostrophes ou guillemets ; le reste est la valeur (peut être vide,
///   peut contenir `=`). Sans `=` : erreur d'utilisation. La valeur est analysée avec le type de la
///   feuille (`DataTree::define_text`).
/// - `--delete <path>` : opération `delete` (le nœud doit exister).
/// - `--file <edition.xml>` : édition XML au format `edit-config`, lue par `decoder_edition_xml`.
///
/// Le chemin est analysé dès l'analyse des arguments (`DataPath::parse`).
///
/// `Debug` est **manuel** : il n'écrit que le genre et le chemin (ou le nom du fichier), jamais la
/// valeur de `--set` (elle peut être un secret de configuration).
///
/// ```
/// use nos_data::path::DataPath;
/// use nos_north::commands::Modification;
///
/// # fn exemple() -> Result<(), nos_data::errors::DataError> {
/// let m = Modification::Define {
///     path: DataPath::parse("/ex-conf:conf/description")?,
///     value: "coeur".to_owned(),
/// };
/// assert!(matches!(m, Modification::Define { .. }));
/// # Ok(()) }
/// ```
#[derive(Clone, PartialEq, Eq)]
pub enum Modification {
    /// `--set <path>=<value>`.
    Define {
        /// Chemin de la feuille.
        path: DataPath,
        /// Valeur en texte, à analyser avec le type de la feuille.
        value: String,
    },
    /// `--delete <path>`.
    Delete {
        /// Chemin du nœud à supprimer.
        path: DataPath,
    },
    /// `--file <edition.xml>`.
    File(PathBuf),
}

impl std::fmt::Debug for Modification {
    /// Genre et chemin seulement ; jamais la valeur.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Modification::Define { path, .. } => f
                .debug_struct("Definir")
                .field("chemin", path)
                .field("valeur", &"***")
                .finish(),
            Modification::Delete { path } => {
                f.debug_struct("Supprimer").field("chemin", path).finish()
            }
            Modification::File(path) => f.debug_tuple("Fichier").field(path).finish(),
        }
    }
}

/// Options globales, placées avant la commande. Aucune n'est un secret.
///
/// Leur **lecture** (défauts, variables d'environnement, fichier `--config`) est faite par `nos-server`
/// (WP127, assemblage) ; `nos-north` ne fait que les reconnaître et les ignorer dans [`parse_arguments`].
///
/// ```
/// use nos_north::commands::GlobalOptions;
///
/// assert!(GlobalOptions::default().data.is_none());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GlobalOptions {
    /// `--config <file>`.
    pub config: Option<PathBuf>,
    /// `--data <folder>`.
    pub data: Option<PathBuf>,
    /// `--cache-schemas <folder>`.
    pub cache_schemas: Option<PathBuf>,
    /// `--profiles <folder>`.
    pub profiles: Option<PathBuf>,
}

/// Une commande analysée : une variante par ligne de la grammaire.
///
/// `Debug` est **manuel** (`BRIEF-SEC-1`) : jamais la valeur d'un `--set`, jamais le texte de
/// `--reason`, `--message` ou `--author` (seule leur présence), et `***` à la place des noms de
/// variables d'environnement de `Add`.
///
/// ```
/// use nos_north::commands::Command;
///
/// assert_eq!(Command::Help, Command::Help);
/// ```
#[derive(Clone, PartialEq, Eq)]
pub enum Command {
    /// `help`, `--help`, `-h`.
    Help,
    /// `devices` (ou `device list_entries`).
    Devices,
    /// `device <id> add ...`. Aucun secret : seulement les noms des variables.
    Add {
        /// Nom unique de l'équipement.
        id: DeviceId,
        /// Adresse IP ou nom d'hôte.
        host: String,
        /// Port ; `None` : 830.
        port: Option<u16>,
        /// Nom du profil `nos-connect`.
        profile: String,
        /// Empreinte attendue de la clé d'hôte SSH (`SHA256:...`).
        fingerprint_host: String,
        /// Nom de la variable d'environnement qui porte l'utilisateur.
        var_user: String,
        /// Nom de la variable d'environnement qui porte le mot de passe.
        var_password: String,
    },
    /// `device <id> remove`.
    Remove {
        /// Équipement.
        id: DeviceId,
    },
    /// `device <id> do_load-models`.
    LoadModels {
        /// Équipement.
        id: DeviceId,
    },
    /// `device <id> sync-from`.
    SyncFrom {
        /// Équipement.
        id: DeviceId,
    },
    /// `device <id> check-sync`.
    CheckSync {
        /// Équipement.
        id: DeviceId,
    },
    /// `device <id> acknowledge [--reason <text>] [--confirm] [--author <name>]`.
    ///
    /// `--reason` est obligatoire et non vide **avec** `--confirm` ; sans `--confirm`, la commande
    /// ne fait que lister (aperçu) et `--reason` est facultative.
    Acknowledge {
        /// Équipement.
        id: DeviceId,
        /// Raison de l'acquittement (`None` si absente).
        reason: Option<String>,
        /// Confirmation explicite : sans elle, rien n'est clos.
        confirm: bool,
        /// Auteur de la clôture ; `None` : `Engine::author_by_default`.
        author: Option<String>,
    },
    /// `device <id> compare-config`.
    CompareConfig {
        /// Équipement.
        id: DeviceId,
    },
    /// `device <id> show-config [<path>]`.
    ShowConfig {
        /// Équipement.
        id: DeviceId,
        /// Sous-arbre à montrer ; `None` : toute la copie.
        path: Option<DataPath>,
    },
    /// `device <id> plan <modification>... [--format text|xml]`.
    Plan {
        /// Équipement.
        id: DeviceId,
        /// Au moins une modification, dans l'ordre de la ligne.
        modifications: Vec<Modification>,
        /// Format de sortie ; `Text` par défaut.
        format: OutputFormat,
    },
    /// `device <id> apply <modification>... [--fingerprint <hex>] [--message <text>] [--author <name>]`.
    Apply {
        /// Équipement.
        id: DeviceId,
        /// Au moins une modification, dans l'ordre de la ligne.
        modifications: Vec<Modification>,
        /// Empreinte vue par l'utilisateur (`BRIEF-SIG-1`).
        fingerprint: Option<PlanFingerprint>,
        /// Message du commit ; `None` : message vide.
        message: Option<String>,
        /// Auteur du commit ; `None` : `Engine::author_by_default`.
        author: Option<String>,
    },
    /// `history_log [--device <id>] [--limit <n>] [--markers]`.
    History {
        /// Ne garde que les commits qui touchent cet équipement ; montre alors aussi les marqueurs.
        device: Option<DeviceId>,
        /// Nombre maximal de lignes (≥ 1), **après** le masquage des marqueurs.
        limit: Option<usize>,
        /// Montre les commits-marqueurs de transaction.
        markers: bool,
    },
    /// `history_log <number_value> [--device <id>]`.
    CommitHistory {
        /// Numéro de commit (≥ 1).
        number_value: CommitNumber,
        /// Restreint les changements à cet équipement et montre sa config après ce commit.
        device: Option<DeviceId>,
    },
}

impl std::fmt::Debug for Command {
    /// Sans valeur de `--set`, sans texte libre (`--reason`, `--message`, `--author` : présence
    /// seulement), `***` pour les variables d'`Add`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Command::Help => f.write_str("Aide"),
            Command::Devices => f.write_str("Equipements"),
            Command::Add {
                id,
                host,
                port,
                profile,
                fingerprint_host,
                ..
            } => f
                .debug_struct("Ajouter")
                .field("id", id)
                .field("hote", host)
                .field("port", port)
                .field("profil", profile)
                .field("empreinte_hote", fingerprint_host)
                .field("var_utilisateur", &"***")
                .field("var_mot_de_passe", &"***")
                .finish(),
            Command::Remove { id } => f.debug_struct("Retirer").field("id", id).finish(),
            Command::LoadModels { id } => {
                f.debug_struct("ChargerModeles").field("id", id).finish()
            }
            Command::SyncFrom { id } => f.debug_struct("SyncFrom").field("id", id).finish(),
            Command::CheckSync { id } => f.debug_struct("CheckSync").field("id", id).finish(),
            Command::Acknowledge {
                id,
                reason,
                confirm,
                author,
            } => f
                .debug_struct("Acquitter")
                .field("id", id)
                .field("raison", &reason.is_some())
                .field("confirmer", confirm)
                .field("auteur", &author.is_some())
                .finish(),
            Command::CompareConfig { id } => {
                f.debug_struct("CompareConfig").field("id", id).finish()
            }
            Command::ShowConfig { id, path } => f
                .debug_struct("ShowConfig")
                .field("id", id)
                .field("chemin", path)
                .finish(),
            Command::Plan {
                id,
                modifications,
                format,
            } => f
                .debug_struct("Plan")
                .field("id", id)
                .field("modifications", modifications)
                .field("format", format)
                .finish(),
            Command::Apply {
                id,
                modifications,
                fingerprint,
                message,
                author,
            } => f
                .debug_struct("Appliquer")
                .field("id", id)
                .field("modifications", modifications)
                .field("empreinte", fingerprint)
                .field("message", &message.is_some())
                .field("auteur", &author.is_some())
                .finish(),
            Command::History {
                device,
                limit,
                markers,
            } => f
                .debug_struct("Historique")
                .field("equipement", device)
                .field("limite", limit)
                .field("marqueurs", markers)
                .finish(),
            Command::CommitHistory { number_value, device } => f
                .debug_struct("HistoriqueCommit")
                .field("numero", number_value)
                .field("equipement", device)
                .finish(),
        }
    }
}

/// Le moteur appelé par [`execute`] : une méthode par opération, qui rend les types des contrats M1
/// à M6 et **convertit explicitement** leurs erreurs en [`NorthError`] (jamais de `?` implicite).
/// Implémenté par `nos-server` (WP127, assemblage) ; remplacé par une doublure dans les tests de WP125.
///
/// Règles communes à toutes les méthodes :
///
/// - les futures sont `Send` ; aucune méthode ne bloque le fil plus qu'un appel court au magasin ;
/// - le moteur fournit l'horloge (`Timestamp`) ; l'auteur des écritures est passé par l'appelant ;
/// - aucun secret dans les erreurs rendues (noms de variables seulement) ;
/// - **aucune logique de présentation** : le formatage est dans [`execute`].
///
/// ```no_run
/// use nos_north::commands::Engine;
///
/// # async fn exemple<M: Engine>(engine: &M) -> Result<(), nos_north::errors::NorthError> {
/// for e in engine.list_devices().await? {
///     println!("{}", e.id);
/// }
/// # Ok(()) }
/// ```
pub trait Engine {
    /// Auteur par défaut des écritures : la variable d'environnement `USER` si elle est définie et
    /// non vide, sinon `unknown`.
    fn author_by_default(&self) -> String;

    /// Les équipements de l'inventaire, triés par identifiant (`Inventory::list_entries`).
    fn list_devices(
        &self,
    ) -> impl Future<Output = Result<Vec<Device>, NorthError>> + Send;

    /// Ajoute un équipement (`Inventory::add`, profils connus du registre, horloge du moteur) ;
    /// rend le numéro du commit. Erreurs : `Device(Duplicate | UnknownProfile | InventoryInvalid)`.
    fn add_device(
        &self,
        device: Device,
        author: &str,
    ) -> impl Future<Output = Result<CommitNumber, NorthError>> + Send;

    /// Retire un équipement (`Inventory::remove`) ; rend le numéro du commit.
    fn remove_device(
        &self,
        id: &DeviceId,
        author: &str,
    ) -> impl Future<Output = Result<CommitNumber, NorthError>> + Send;

    /// `do_load-models` : ouvre une session, charge et compile les modèles de l'équipement
    /// (`load_models`, le cache évite les `get-schema`), mémorise les capacités du `<hello>`
    /// (`Inventory::memorize_capabilities`), ferme la session. Rend le contexte compilé.
    fn load_models(
        &self,
        id: &DeviceId,
        author: &str,
    ) -> impl Future<Output = Result<Arc<YangContext>, NorthError>> + Send;

    /// Contexte des modèles **déjà chargés** (cache), **sans connexion** : sert à construire les
    /// modifications de `plan` et `apply`. Si les modèles ne sont pas disponibles :
    /// `Models` ou `Device(IncompatibleProfile)` dont le texte dit de lancer `sync-from` ou
    /// `do_load-models`.
    fn models(
        &self,
        id: &DeviceId,
    ) -> impl Future<Output = Result<Arc<YangContext>, NorthError>> + Send;

    /// `sync_from` (une connexion ; charge les modèles au premier contact). **Ne clôt pas**
    /// les transactions à résoudre : c'est `execute` qui appelle ensuite
    /// [`Engine::close_transactions`].
    fn sync_from(
        &self,
        id: &DeviceId,
        author: &str,
    ) -> impl Future<Output = Result<SyncReport, NorthError>> + Send;

    /// `close_transactions_unfinished(store, id, author, timestamp du engine, reason)` : rend les
    /// numéros des commits de clôture écrits (vide : rien à clore). Aucune connexion.
    fn close_transactions(
        &self,
        id: &DeviceId,
        author: &str,
        reason: &str,
    ) -> impl Future<Output = Result<Vec<CommitNumber>, NorthError>> + Send;

    /// `unfinished_transactions(store, Some(id))` : du plus récent au plus ancien. Aucune connexion.
    fn transactions_to_resolve(
        &self,
        id: &DeviceId,
    ) -> impl Future<Output = Result<Vec<UnfinishedTransaction>, NorthError>> + Send;

    /// `verify_drifts` : une connexion (aucune si l'équipement n'a jamais été synchronisé). Sert à
    /// `check-sync` et à `compare-config`. Ne modifie rien.
    fn verify_drifts(
        &self,
        id: &DeviceId,
    ) -> impl Future<Output = Result<DriftReport, NorthError>> + Send;

    /// La copie gardée de l'équipement (`version: None`) ou sa config juste après le commit `version`
    /// (`Store::read_version`). `Ok(None)` : pas de config (jamais synchronisé, ou pas encore à
    /// cette version). Aucune connexion.
    fn read_config(
        &self,
        id: &DeviceId,
        version: Option<CommitNumber>,
    ) -> impl Future<Output = Result<Option<DataTree>, NorthError>> + Send;

    /// `prepare_plan` avec les réglages hors ligne. **Aucune connexion.** Erreurs de `nos-txn`
    /// rangées dans `NorthError::Transaction`.
    fn compute_plan(
        &self,
        id: &DeviceId,
        target: ModificationTarget,
    ) -> impl Future<Output = Result<Plan, NorthError>> + Send;

    /// `apply_plan` : options construites par le moteur (auteur, message, empreinte attendue,
    /// horloge, modèles, réglages). Les erreurs sont rangées **sans changement de variante** dans
    /// `NorthError::Transaction` (l'effet `Uncertain` doit rester visible).
    fn apply_plan(
        &self,
        plan: &Plan,
        fingerprint: Option<PlanFingerprint>,
        message: &str,
        author: &str,
    ) -> impl Future<Output = Result<ApplicationReport, NorthError>> + Send;

    /// `Store::log` : du plus récent au plus ancien, **sans limite** (la limite est appliquée
    /// par `execute`, après le masquage des marqueurs).
    fn log(
        &self,
        device: Option<&DeviceId>,
    ) -> impl Future<Output = Result<Vec<CommitSummary>, NorthError>> + Send;

    /// `Store::detail_commit` ; `Ok(None)` si le numéro n'existe pas.
    fn detail_commit(
        &self,
        number_value: CommitNumber,
    ) -> impl Future<Output = Result<Option<DetailCommit>, NorthError>> + Send;
}

/// Sépare les options globales de la commande : lit, au début de `args`, `--config`, `--data`,
/// `--cache-schemas`, `--profiles` (chacune au plus une fois, avec sa valeur) et rend le reste
/// (qui commence par la commande). Fonction pure, utilisable par `nos-server` pour sa configuration.
///
/// # Erreurs
///
/// `NorthError::Usage` : valeur manquante (« l'option --donnees attend une valeur »), option globale
/// donnée deux fois.
///
/// ```no_run
/// use nos_north::commands::separate_globals;
///
/// # fn exemple() -> Result<(), nos_north::errors::NorthError> {
/// let args: Vec<String> = ["--donnees", "d", "equipements"].map(String::from).to_vec();
/// let (globals, remains) = separate_globals(&args)?;
/// assert_eq!(globals.data.as_deref(), Some(std::path::Path::new("d")));
/// assert_eq!(remains, ["devices".to_owned()]);
/// # Ok(()) }
/// ```
pub fn separate_globals(args: &[String]) -> Result<(GlobalOptions, &[String]), NorthError> {
    let mut globals = GlobalOptions::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--config" => read_opt_path(args, &mut i, "--config", &mut globals.config)?,
            "--donnees" => read_opt_path(args, &mut i, "--donnees", &mut globals.data)?,
            "--cache-schemas" => {
                read_opt_path(args, &mut i, "--cache-schemas", &mut globals.cache_schemas)?
            }
            "--profils" => read_opt_path(args, &mut i, "--profils", &mut globals.profiles)?,
            _ => break,
        }
    }
    Ok((globals, &args[i..]))
}

fn read_opt_path(
    args: &[String],
    i: &mut usize,
    opt_name: &str,
    target: &mut Option<PathBuf>,
) -> Result<(), NorthError> {
    if target.is_some() {
        return Err(NorthError::Usage {
            message: format!("l'option {opt_name} est donnée deux fois"),
        });
    }
    if *i + 1 >= args.len() {
        return Err(NorthError::Usage {
            message: format!("l'option {opt_name} attend une valeur"),
        });
    }
    *target = Some(PathBuf::from(&args[*i + 1]));
    *i += 2;
    Ok(())
}

/// Extrait le nom seul d'une option (coupe au premier `=`), évitant de divulguer une valeur saisie
/// sous forme `--option=value`.
fn option_name(opt: &str) -> &str {
    opt.split('=').next().unwrap_or(opt)
}

/// Découpe un argument `--set path=value` au premier `=` hors de crochets et de guillemets.
fn split_set(arg: &str) -> Result<(&str, &str), NorthError> {
    let mut in_brackets: usize = 0;
    let mut quote: Option<char> = None;

    for (idx, cur_path) in arg.char_indices() {
        if let Some(g) = quote {
            if cur_path == g {
                quote = None;
            }
        } else if cur_path == '\'' || cur_path == '"' {
            quote = Some(cur_path);
        } else if cur_path == '[' {
            in_brackets += 1;
        } else if cur_path == ']' && in_brackets > 0 {
            in_brackets -= 1;
        } else if cur_path == '=' && in_brackets == 0 {
            return Ok((&arg[..idx], &arg[idx + 1..]));
        }
    }

    Err(NorthError::Usage {
        message:
            "l'argument de --set ne contient pas de signe « = » séparant le chemin et la valeur"
                .to_owned(),
    })
}

/// Lit la valeur d'une option en vérifiant qu'elle n'est pas déjà définie et qu'une valeur est fournie.
fn read_value_option(
    args: &[String],
    i: &mut usize,
    opt_name: &str,
    target: &mut Option<String>,
) -> Result<(), NorthError> {
    if target.is_some() {
        return Err(NorthError::Usage {
            message: format!("l'option {opt_name} est donnée deux fois"),
        });
    }
    if *i + 1 >= args.len() {
        return Err(NorthError::Usage {
            message: format!("l'option {opt_name} attend une valeur"),
        });
    }
    *target = Some(args[*i + 1].clone());
    *i += 2;
    Ok(())
}

/// Analyse les modifications (`--set`, `--delete`, `--file`), partagé entre `plan` et `apply`.
fn parse_modifications(
    args: &[String],
    i: &mut usize,
    modifications: &mut Vec<Modification>,
) -> Result<bool, NorthError> {
    match args[*i].as_str() {
        "--set" => {
            if *i + 1 >= args.len() {
                return Err(NorthError::Usage {
                    message: "l'option --set attend une valeur".to_owned(),
                });
            }
            let (chemin_str, val_str) = split_set(&args[*i + 1])?;
            let path = DataPath::parse(chemin_str).map_err(|e| NorthError::Usage {
                message: format!("chemin invalide « {chemin_str} » : {e}"),
            })?;
            modifications.push(Modification::Define {
                path,
                value: val_str.to_owned(),
            });
            *i += 2;
            Ok(true)
        }
        "--delete" => {
            if *i + 1 >= args.len() {
                return Err(NorthError::Usage {
                    message: "l'option --delete attend une valeur".to_owned(),
                });
            }
            let path = DataPath::parse(&args[*i + 1]).map_err(|e| NorthError::Usage {
                message: format!("chemin invalide « {} » : {e}", args[*i + 1]),
            })?;
            modifications.push(Modification::Delete { path });
            *i += 2;
            Ok(true)
        }
        "--fichier" => {
            if *i + 1 >= args.len() {
                return Err(NorthError::Usage {
                    message: "l'option --fichier attend une valeur".to_owned(),
                });
            }
            modifications.push(Modification::File(PathBuf::from(&args[*i + 1])));
            *i += 2;
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// Vérifie qu'aucun argument inattendu n'est fourni pour une sous-commande simple.
fn verify_no_argument(sub_args: &[String], command: &str) -> Result<(), NorthError> {
    if let Some(a) = sub_args.first() {
        if a.starts_with("--") {
            return Err(NorthError::Usage {
                message: format!(
                    "option inconnue « {} » pour la commande {command}",
                    option_name(a)
                ),
            });
        }
        return Err(NorthError::Usage {
            message: format!("argument inattendu pour la commande {command}"),
        });
    }
    Ok(())
}

fn parse_cmd_add(id: DeviceId, sub_args: &[String]) -> Result<Command, NorthError> {
    let mut host = None;
    let mut port = None;
    let mut profile = None;
    let mut fingerprint_host = None;
    let mut var_user = None;
    let mut var_password = None;
    let mut i = 0;
    while i < sub_args.len() {
        match sub_args[i].as_str() {
            "--hote" => read_value_option(sub_args, &mut i, "--hote", &mut host)?,
            "--port" => {
                if port.is_some() {
                    return Err(NorthError::Usage {
                        message: "l'option --port est donnée deux fois".to_owned(),
                    });
                }
                let mut val = None;
                read_value_option(sub_args, &mut i, "--port", &mut val)?;
                if let Some(v) = val {
                    let p: u16 = v.parse().map_err(|_| NorthError::Usage {
                        message: "l'option --port attend un entier de 1 à 65535".to_owned(),
                    })?;
                    if p == 0 {
                        return Err(NorthError::Usage {
                            message: "l'option --port attend un entier de 1 à 65535".to_owned(),
                        });
                    }
                    port = Some(p);
                }
            }
            "--profil" => read_value_option(sub_args, &mut i, "--profil", &mut profile)?,
            "--empreinte-hote" => {
                read_value_option(sub_args, &mut i, "--empreinte-hote", &mut fingerprint_host)?
            }
            "--var-utilisateur" => {
                read_value_option(sub_args, &mut i, "--var-utilisateur", &mut var_user)?
            }
            "--var-mot-de-passe" => read_value_option(
                sub_args,
                &mut i,
                "--var-mot-de-passe",
                &mut var_password,
            )?,
            opt if opt.starts_with("--") => {
                return Err(NorthError::Usage {
                    message: format!(
                        "option inconnue « {} » pour la commande ajouter",
                        option_name(opt)
                    ),
                });
            }
            _ => {
                return Err(NorthError::Usage {
                    message: "argument inattendu pour la commande ajouter".to_owned(),
                });
            }
        }
    }
    let host = host.ok_or_else(|| NorthError::Usage {
        message: "l'option obligatoire --hote est manquante pour la commande ajouter".to_owned(),
    })?;
    let profile = profile.ok_or_else(|| NorthError::Usage {
        message: "l'option obligatoire --profil est manquante pour la commande ajouter".to_owned(),
    })?;
    let fingerprint_host = fingerprint_host.ok_or_else(|| NorthError::Usage {
        message: "l'option obligatoire --empreinte-hote est manquante pour la commande ajouter"
            .to_owned(),
    })?;
    let var_user = var_user.ok_or_else(|| NorthError::Usage {
        message: "l'option obligatoire --var-utilisateur est manquante pour la commande ajouter"
            .to_owned(),
    })?;
    let var_password = var_password.ok_or_else(|| NorthError::Usage {
        message: "l'option obligatoire --var-mot-de-passe est manquante pour la commande ajouter"
            .to_owned(),
    })?;
    Ok(Command::Add {
        id,
        host,
        port,
        profile,
        fingerprint_host,
        var_user,
        var_password,
    })
}

fn parse_cmd_acknowledge(id: DeviceId, sub_args: &[String]) -> Result<Command, NorthError> {
    let mut reason = None;
    let mut confirm = false;
    let mut author = None;
    let mut i = 0;
    while i < sub_args.len() {
        match sub_args[i].as_str() {
            "--raison" => read_value_option(sub_args, &mut i, "--raison", &mut reason)?,
            "--confirmer" => {
                if confirm {
                    return Err(NorthError::Usage {
                        message: "l'option --confirmer est donnée deux fois".to_owned(),
                    });
                }
                confirm = true;
                i += 1;
            }
            "--auteur" => read_value_option(sub_args, &mut i, "--auteur", &mut author)?,
            opt if opt.starts_with("--") => {
                return Err(NorthError::Usage {
                    message: format!(
                        "option inconnue « {} » pour la commande acquitter",
                        option_name(opt)
                    ),
                });
            }
            _ => {
                return Err(NorthError::Usage {
                    message: "argument inattendu pour la commande acquitter".to_owned(),
                });
            }
        }
    }
    if confirm {
        match &reason {
            Some(r) if !r.trim().is_empty() => {}
            _ => {
                return Err(NorthError::Usage {
                    message:
                        "l'option --raison (non vide) est obligatoire avec --confirmer pour la commande acquitter"
                            .to_owned(),
                });
            }
        }
    }
    Ok(Command::Acknowledge {
        id,
        reason,
        confirm,
        author,
    })
}

fn parse_cmd_show_config(id: DeviceId, sub_args: &[String]) -> Result<Command, NorthError> {
    let mut path = None;
    for a in sub_args {
        if a.starts_with("--") {
            return Err(NorthError::Usage {
                message: format!(
                    "option inconnue « {} » pour la commande show-config",
                    option_name(a)
                ),
            });
        }
        if path.is_some() {
            return Err(NorthError::Usage {
                message: "argument inattendu pour la commande show-config".to_owned(),
            });
        }
        let c = DataPath::parse(a).map_err(|e| NorthError::Usage {
            message: format!("chemin invalide « {a} » : {e}"),
        })?;
        path = Some(c);
    }
    Ok(Command::ShowConfig { id, path })
}

fn parse_cmd_plan(id: DeviceId, sub_args: &[String]) -> Result<Command, NorthError> {
    let mut modifications = Vec::new();
    let mut format = OutputFormat::Text;
    let mut format_defined = false;
    let mut i = 0;
    while i < sub_args.len() {
        if parse_modifications(sub_args, &mut i, &mut modifications)? {
            continue;
        }
        match sub_args[i].as_str() {
            "--format" => {
                if format_defined {
                    return Err(NorthError::Usage {
                        message: "l'option --format est donnée deux fois".to_owned(),
                    });
                }
                let mut val = None;
                read_value_option(sub_args, &mut i, "--format", &mut val)?;
                if let Some(v) = val {
                    match v.as_str() {
                        "texte" => format = OutputFormat::Text,
                        "xml" => format = OutputFormat::Xml,
                        _ => {
                            return Err(NorthError::Usage {
                                message: "la valeur de l'option --format doit être texte ou xml"
                                    .to_owned(),
                            });
                        }
                    }
                    format_defined = true;
                }
            }
            opt if opt.starts_with("--") => {
                return Err(NorthError::Usage {
                    message: format!(
                        "option inconnue « {} » pour la commande plan",
                        option_name(opt)
                    ),
                });
            }
            _ => {
                return Err(NorthError::Usage {
                    message: "argument inattendu pour la commande plan".to_owned(),
                });
            }
        }
    }
    if modifications.is_empty() {
        return Err(NorthError::Usage {
            message:
                "plan : au moins une modification est nécessaire (--set, --delete ou --fichier)"
                    .to_owned(),
        });
    }
    Ok(Command::Plan {
        id,
        modifications,
        format,
    })
}

fn parse_cmd_apply(id: DeviceId, sub_args: &[String]) -> Result<Command, NorthError> {
    let mut modifications = Vec::new();
    let mut fingerprint = None;
    let mut message = None;
    let mut author = None;
    let mut i = 0;
    while i < sub_args.len() {
        if parse_modifications(sub_args, &mut i, &mut modifications)? {
            continue;
        }
        match sub_args[i].as_str() {
            "--empreinte" => {
                if fingerprint.is_some() {
                    return Err(NorthError::Usage {
                        message: "l'option --empreinte est donnée deux fois".to_owned(),
                    });
                }
                let mut val = None;
                read_value_option(sub_args, &mut i, "--empreinte", &mut val)?;
                if let Some(v) = val {
                    let fp = v
                        .parse::<PlanFingerprint>()
                        .map_err(|e| NorthError::Transaction(Box::new(e)))?;
                    fingerprint = Some(fp);
                }
            }
            "--message" => read_value_option(sub_args, &mut i, "--message", &mut message)?,
            "--auteur" => read_value_option(sub_args, &mut i, "--auteur", &mut author)?,
            opt if opt.starts_with("--") => {
                return Err(NorthError::Usage {
                    message: format!(
                        "option inconnue « {} » pour la commande appliquer",
                        option_name(opt)
                    ),
                });
            }
            _ => {
                return Err(NorthError::Usage {
                    message: "argument inattendu pour la commande appliquer".to_owned(),
                });
            }
        }
    }
    if modifications.is_empty() {
        return Err(NorthError::Usage {
            message:
                "appliquer : au moins une modification est nécessaire (--set, --delete ou --fichier)"
                    .to_owned(),
        });
    }
    Ok(Command::Apply {
        id,
        modifications,
        fingerprint,
        message,
        author,
    })
}

fn parse_cmd_history(sub_args: &[String]) -> Result<Command, NorthError> {
    let mut number_value = None;
    let mut device = None;
    let mut limit = None;
    let mut markers = false;
    let mut i = 0;
    while i < sub_args.len() {
        match sub_args[i].as_str() {
            "--equipement" => {
                if device.is_some() {
                    return Err(NorthError::Usage {
                        message: "l'option --equipement est donnée deux fois".to_owned(),
                    });
                }
                let mut val = None;
                read_value_option(sub_args, &mut i, "--equipement", &mut val)?;
                if let Some(v) = val {
                    let eq = DeviceId::new(&v).map_err(|e| NorthError::Usage {
                        message: format!("l'argument <id> est invalide : {e}"),
                    })?;
                    device = Some(eq);
                }
            }
            "--limite" => {
                if limit.is_some() {
                    return Err(NorthError::Usage {
                        message: "l'option --limite est donnée deux fois".to_owned(),
                    });
                }
                let mut val = None;
                read_value_option(sub_args, &mut i, "--limite", &mut val)?;
                if let Some(v) = val {
                    let n: usize = v.parse().map_err(|_| NorthError::Usage {
                        message: "l'option --limite attend un entier positif (≥ 1)".to_owned(),
                    })?;
                    if n == 0 {
                        return Err(NorthError::Usage {
                            message: "l'option --limite attend un entier positif (≥ 1)".to_owned(),
                        });
                    }
                    limit = Some(n);
                }
            }
            "--marqueurs" => {
                if markers {
                    return Err(NorthError::Usage {
                        message: "l'option --marqueurs est donnée deux fois".to_owned(),
                    });
                }
                markers = true;
                i += 1;
            }
            opt if opt.starts_with("--") => {
                return Err(NorthError::Usage {
                    message: format!(
                        "option inconnue « {} » pour la commande historique",
                        option_name(opt)
                    ),
                });
            }
            arg => {
                if number_value.is_some() {
                    return Err(NorthError::Usage {
                        message: "argument inattendu pour la commande historique".to_owned(),
                    });
                }
                let n: u64 = arg.parse().map_err(|_| NorthError::Usage {
                    message: "le numéro de commit doit être un entier positif (≥ 1)".to_owned(),
                })?;
                if n == 0 {
                    return Err(NorthError::Usage {
                        message: "le numéro de commit doit être un entier positif (≥ 1)".to_owned(),
                    });
                }
                number_value = Some(CommitNumber(n));
                i += 1;
            }
        }
    }
    if let Some(n) = number_value {
        if limit.is_some() || markers {
            return Err(NorthError::Usage {
                message:
                    "les options --limite et --marqueurs ne sont pas autorisées avec un numéro de commit"
                        .to_owned(),
            });
        }
        Ok(Command::CommitHistory {
            number_value: n,
            device,
        })
    } else {
        Ok(Command::History {
            device,
            limit,
            markers,
        })
    }
}

/// Analyse les arguments (sans le nom du programme) : fonction **pure**, aucune entrée-sortie, aucune
/// lecture de l'environnement. Ignore les options globales ([`separate_globals`]).
///
/// Règles : voir la documentation du module et la proposition WP107. Cas tranchés :
///
/// - aucun argument après les globales : `Usage` « commande manquante » ;
/// - `help`, `--help`, `-h` : `Help` ; `device list_entries` (exactement) : `Devices` ; pour tout
///   autre `device <id> ...`, `<id>` est un nom d'équipement (même `list_entries`) ;
/// - commande inconnue : `Usage` dont le message nomme la commande (`command unknown_entry « bidule »`) ;
/// - identifiant absent ou invalide (`DeviceId::new`) : `Usage` qui nomme l'argument `<id>` ;
/// - option inconnue, répétée, sans valeur, argument en trop : `Usage` qui nomme l'option et la
///   commande ; option obligatoire absente (`add` : `--host`, `--profile`, `--fingerprint-host`,
///   `--var-user`, `--var-word-de-password`) : `Usage` qui la nomme ;
/// - `--port` : entier de 1 à 65535 ; `--limit` : entier ≥ 1 ; numéro d'historique : entier ≥ 1 ;
///   `--format` : `text` ou `xml` ; sinon `Usage` ;
/// - `--set` sans `=`, chemin mal écrit (`DataPath::parse`) : `Usage` qui cite le chemin ;
/// - `plan` / `apply` sans aucune modification : `Usage` ;
/// - `--fingerprint` mal formée : `NorthError::Transaction(TxnError::InvalidFingerprint)` (code 2) ;
/// - `acknowledge --confirm` sans `--reason` non vide : `Usage` ;
/// - `history_log` : un seul argument positionnel possible, le numéro ; avec un numéro, `--limit` et
///   `--markers` sont refusées.
///
/// Un argument qui ressemble à un mot de passe n'est jamais recopié dans un message d'erreur d'option
/// inconnue : seul le **nom** de l'option est cité.
///
/// ```no_run
/// use nos_north::commands::{parse_arguments, Command};
///
/// # fn exemple() -> Result<(), nos_north::errors::NorthError> {
/// let args: Vec<String> = ["equipement", "r1", "sync-from"].map(String::from).to_vec();
/// assert!(matches!(parse_arguments(&args)?, Command::SyncFrom { .. }));
/// # Ok(()) }
/// ```
pub fn parse_arguments(args: &[String]) -> Result<Command, NorthError> {
    let (_, remains) = separate_globals(args)?;
    if remains.is_empty() {
        return Err(NorthError::Usage {
            message: "commande manquante".to_owned(),
        });
    }

    match remains[0].as_str() {
        "aide" | "--help" | "-h" => {
            if remains.len() > 1 {
                return Err(NorthError::Usage {
                    message: "argument inattendu pour la commande aide".to_owned(),
                });
            }
            Ok(Command::Help)
        }
        "equipements" => {
            if remains.len() > 1 {
                return Err(NorthError::Usage {
                    message: "argument inattendu pour la commande equipements".to_owned(),
                });
            }
            Ok(Command::Devices)
        }
        "equipement" => {
            if remains.len() == 1 {
                return Err(NorthError::Usage {
                    message: "l'argument <id> (nom de l'équipement) est manquant pour equipement"
                        .to_owned(),
                });
            }
            if remains.len() == 2 && remains[1] == "lister" {
                return Ok(Command::Devices);
            }
            let id = DeviceId::new(&remains[1]).map_err(|e| NorthError::Usage {
                message: format!("l'argument <id> est invalide : {e}"),
            })?;
            if remains.len() == 2 {
                return Err(NorthError::Usage {
                    message: format!("sous-commande manquante pour l'équipement {id}"),
                });
            }
            let sub = &remains[2];
            let sub_args = &remains[3..];
            match sub.as_str() {
                "ajouter" => parse_cmd_add(id, sub_args),
                "retirer" => {
                    verify_no_argument(sub_args, "retirer")?;
                    Ok(Command::Remove { id })
                }
                "charger-modeles" => {
                    verify_no_argument(sub_args, "charger-modeles")?;
                    Ok(Command::LoadModels { id })
                }
                "sync-from" => {
                    verify_no_argument(sub_args, "sync-from")?;
                    Ok(Command::SyncFrom { id })
                }
                "check-sync" => {
                    verify_no_argument(sub_args, "check-sync")?;
                    Ok(Command::CheckSync { id })
                }
                "acquitter" => parse_cmd_acknowledge(id, sub_args),
                "compare-config" => {
                    verify_no_argument(sub_args, "compare-config")?;
                    Ok(Command::CompareConfig { id })
                }
                "show-config" => parse_cmd_show_config(id, sub_args),
                "plan" => parse_cmd_plan(id, sub_args),
                "appliquer" => parse_cmd_apply(id, sub_args),
                other => {
                    let name = if other.starts_with("--") {
                        option_name(other)
                    } else {
                        other
                    };
                    Err(NorthError::Usage {
                        message: format!("commande inconnue « {name} »"),
                    })
                }
            }
        }
        "historique" => parse_cmd_history(&remains[1..]),
        other => {
            let name = if other.starts_with("--") {
                option_name(other)
            } else {
                other
            };
            Err(NorthError::Usage {
                message: format!("commande inconnue « {name} »"),
            })
        }
    }
}

/// Texte de l'aide : la grammaire complète (toutes les commandes, les options globales), un exemple
/// par famille. Contient le mot `device`. Texte fixe, décrit dans la proposition WP107. Écrit par
/// `execute` sur la sortie standard pour `Command::Help` (code 0).
///
/// ```no_run
/// assert!(nos_north::commands::help().contains("equipement"));
/// ```
pub fn help() -> String {
    r#"nos-server : gestion de configuration d'équipements réseau

Usage : nos-server [options globales] <commande> [arguments]

Options globales (avant la commande) :
  --config <fichier>          Fichier de configuration du serveur
  --donnees <dossier>         Dossier des données (magasin)
  --cache-schemas <dossier>   Dossier de cache des schémas YANG
  --profils <dossier>         Dossier des profils d'équipements

Commandes :
  nos-server [globales] aide | --help | -h
  nos-server [globales] equipements
  nos-server [globales] equipement <id> ajouter --hote <adresse> [--port <n>] --profil <nom> --empreinte-hote <sha256> --var-utilisateur <VARIABLE> --var-mot-de-passe <VARIABLE>
  nos-server [globales] equipement <id> retirer
  nos-server [globales] equipement <id> charger-modeles
  nos-server [globales] equipement <id> sync-from
  nos-server [globales] equipement <id> check-sync
  nos-server [globales] equipement <id> acquitter [--raison <texte>] [--confirmer] [--auteur <nom>]
  nos-server [globales] equipement <id> compare-config
  nos-server [globales] equipement <id> show-config [<chemin>]
  nos-server [globales] equipement <id> plan <modification>... [--format texte|xml]
  nos-server [globales] equipement <id> appliquer <modification>... [--empreinte <hex>] [--message <texte>] [--auteur <nom>]
  nos-server [globales] historique [--equipement <id>] [--limite <n>] [--marqueurs]
  nos-server [globales] historique <numero> [--equipement <id>]

<modification> := --set <chemin>=<valeur> | --delete <chemin> | --fichier <edition.xml>

Exemples :
  nos-server equipements
  nos-server equipement r1 sync-from
  nos-server equipement r1 check-sync
  nos-server equipement r1 compare-config
  nos-server equipement r1 show-config
  nos-server equipement r1 plan --set "/ex-conf:conf/description=nouvelle"
  nos-server equipement r1 appliquer --set "/ex-conf:conf/description=nouvelle"
  nos-server equipement r1 acquitter --confirmer --raison "vérification manuelle"
  nos-server historique --equipement r1
"#
    .to_owned()
}

fn build_edition(
    schema: &Arc<YangContext>,
    modifications: &[Modification],
) -> Result<Edition, NorthError> {
    let mut edition = Edition::new_value(Arc::clone(schema));
    let mut file_roots: Vec<DataPath> = Vec::new();

    for m in modifications {
        match m {
            Modification::Define { path, value } => {
                if let Some(r) = file_roots
                    .iter()
                    .find(|r| path.steps().starts_with(r.steps()))
                {
                    return Err(NorthError::Data(Box::new(
                        DataError::DuplicatedItem { path: r.clone() },
                    )));
                }

                let mut tree_tmp = DataTree::new(Arc::clone(schema));
                tree_tmp
                    .define_text(path, value)
                    .map_err(|e| NorthError::Data(Box::new(e)))?;
                let val = match tree_tmp.obtain(path).and_then(|v| v.value().cloned()) {
                    Some(v) => Some(v),
                    None => {
                        return Err(NorthError::Data(Box::new(
                            DataError::IncompatibleKind {
                                path: path.clone(),
                                reason: "le nœud n'est pas une feuille portant une valeur"
                                    .to_owned(),
                            },
                        )));
                    }
                };

                edition
                    .add(path, None, val, None)
                    .map_err(|e| NorthError::Data(Box::new(e)))?;
            }
            Modification::Delete { path } => {
                if let Some(r) = file_roots
                    .iter()
                    .find(|r| path.steps().starts_with(r.steps()))
                {
                    return Err(NorthError::Data(Box::new(
                        DataError::DuplicatedItem { path: r.clone() },
                    )));
                }
                edition
                    .add(path, Some(OperationKind::Erasure), None, None)
                    .map_err(|e| NorthError::Data(Box::new(e)))?;
            }
            Modification::File(file) => {
                let content = std::fs::read(file).map_err(|err| NorthError::Io {
                    path: file.clone(),
                    message: err.to_string(),
                })?;
                let ed_f = decoder_edition_xml(schema, &content[..], &DecodingOptions::default())
                    .map_err(|e| NorthError::Data(Box::new(e)))?;

                for root in ed_f.roots {
                    if edition.roots.iter().any(|r| r.path == root.path) {
                        return Err(NorthError::Data(Box::new(
                            DataError::DuplicatedItem {
                                path: root.path,
                            },
                        )));
                    }
                    file_roots.push(root.path.clone());
                    edition.roots.push(root);
                }
            }
        }
    }

    Ok(edition)
}

fn format_commit_detail(
    detail: &DetailCommit,
    filtered_device: Option<&DeviceId>,
    config_post: Option<Option<&DataTree>>,
) -> String {
    let mut out = String::new();
    out.push_str(&format!("commit {}\n", detail.summary.number_value));
    out.push_str(&format!(
        "date : {}\n",
        format_timestamp(detail.summary.timestamp)
    ));
    out.push_str(&format!("auteur : {}\n", detail.summary.author));
    let dev_str = if detail.summary.devices.is_empty() {
        "-".to_owned()
    } else {
        detail
            .summary
            .devices
            .iter()
            .map(|e| e.to_string())
            .collect::<Vec<_>>()
            .join(",")
    };
    out.push_str(&format!("équipements : {dev_str}\n"));
    out.push_str("message :\n");
    for l in detail.summary.message.lines() {
        if l.is_empty() {
            out.push('\n');
        } else {
            out.push_str(&format!("  {l}\n"));
        }
    }
    out.push_str("changements :\n");
    for c in &detail.changes {
        if let Some(target) = filtered_device
            && c.device() != target
        {
            continue;
        }
        match c {
            RecordedChange::Config {
                device,
                base,
                difference,
                ..
            } => {
                let base_str = match base {
                    Some(b) => format!("base {b}"),
                    None => "sans base".to_owned(),
                };
                let r = difference.summary();
                out.push_str(&format!(
                    "  {device} ({base_str}) : {} créé(s), {} supprimé(s), {} modifié(s), {} déplacé(s)\n",
                    r.created_items, r.deleted_items, r.modifies, r.moved
                ));
                let rep = DriftReport {
                    state: nos_devices::drifts::SyncState::Drift,
                    difference: difference.clone(),
                    version_reference: None,
                };
                for l in rep.text().lines() {
                    if !l.is_empty() {
                        out.push_str(&format!("  {l}\n"));
                    }
                }
            }
            RecordedChange::Record { device, record } => {
                if record.is_some() {
                    out.push_str(&format!("  {device} : fiche enregistrée\n"));
                } else {
                    out.push_str(&format!("  {device} : fiche retirée\n"));
                }
            }
        }
    }
    if let Some(target) = filtered_device {
        out.push_str(&format!(
            "configuration de {target} après le commit {} :",
            detail.summary.number_value
        ));
        match config_post {
            Some(Some(tree)) if !tree.is_empty() => {
                out.push('\n');
                let xml = encoder_xml(
                    tree,
                    &EncodingOptions {
                        indentation: Some(2),
                        ..EncodingOptions::default()
                    },
                );
                out.push_str(&xml);
                out.push('\n');
            }
            _ => {
                out.push_str(" aucune\n");
            }
        }
    }
    out
}

/// Écrit l'erreur sur le flux d'erreur avec le préfixe standard et rend le code de sortie associé.
fn failure<W: Write + ?Sized>(errors: &mut W, e: NorthError) -> ExitCode {
    let _ = writeln!(errors, "erreur : {}", error_text(&e, &[]));
    e.exit_code()
}

fn transaction_j2_failure<W: Write + ?Sized>(errors: &mut W, e: NorthError) -> ExitCode {
    if let NorthError::Transaction(ref boxed) = e {
        match boxed.as_ref() {
            TxnError::IncompleteAbandon { devices, .. } => {
                let _ = writeln!(errors, "erreur : {}", error_text(&e, &[]));
                for id in devices {
                    let _ = writeln!(
                        errors,
                        "{id} : à résoudre (lancer equipement {id} sync-from ou transaction reprendre)"
                    );
                }
                return e.exit_code();
            }
            TxnError::UnrecordedCopy { .. } => {
                let _ = writeln!(errors, "erreur : {}", error_text(&e, &[]));
                let _ = writeln!(errors, "remède : transaction reprendre");
                return e.exit_code();
            }
            _ => {}
        }
    }
    failure(errors, e)
}

fn service_failure<W: Write + ?Sized>(errors: &mut W, e: NorthError) -> ExitCode {
    match e {
        NorthError::Service(service) => match *service {
            nos_services::errors::ServiceError::Transaction(transaction) => {
                transaction_j2_failure(errors, NorthError::Transaction(transaction))
            }
            other => failure(errors, NorthError::Service(Box::new(other))),
        },
        other => failure(errors, other),
    }
}

fn output_write_error(source: std::io::Error) -> NorthError {
    NorthError::Io {
        path: PathBuf::from("<sortie standard>"),
        message: source.to_string(),
    }
}

fn read_service_file(path: &std::path::Path) -> Result<String, NorthError> {
    const BYTES_LIMIT: u64 = 16 * 1024 * 1024;
    let io_error = |source: std::io::Error| NorthError::Io {
        path: path.to_path_buf(),
        message: source.to_string(),
    };
    let file = std::fs::File::open(path).map_err(io_error)?;
    let mut bytes = Vec::new();
    file
        .take(BYTES_LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(io_error)?;
    if bytes.len() as u64 > BYTES_LIMIT {
        return Err(NorthError::Io {
            path: path.to_path_buf(),
            message: "fichier supérieur à la limite de 16 Mio".to_owned(),
        });
    }
    String::from_utf8(bytes)
        .map_err(|source| io_error(std::io::Error::new(std::io::ErrorKind::InvalidData, source)))
}

fn escape_controls(text: &str) -> String {
    text.chars().flat_map(char::escape_default).collect()
}

/// Écrit l'erreur sur le flux d'erreur en consultant la liste des transactions à résoudre.
fn failure_with_resolve<W: Write + ?Sized>(
    errors: &mut W,
    e: NorthError,
    to_resolve: &[UnfinishedTransaction],
) -> ExitCode {
    let _ = writeln!(errors, "erreur : {}", error_text(&e, to_resolve));
    e.exit_code()
}

fn exec_help<S: Write + ?Sized>(output: &mut S) -> ExitCode {
    let _ = write!(output, "{}", help());
    ExitCode::Success
}

async fn exec_devices<M: Engine, S: Write + ?Sized, E: Write + ?Sized>(
    engine: &M,
    output: &mut S,
    errors: &mut E,
) -> ExitCode {
    match engine.list_devices().await {
        Ok(list) => {
            for eq in &list {
                let host = if eq.host.contains(':') {
                    format!("[{}]", eq.host)
                } else {
                    eq.host.clone()
                };
                let _ = writeln!(output, "{}  {}:{}  {}", eq.id, host, eq.port, eq.profile);
            }
            ExitCode::Success
        }
        Err(e) => failure(errors, e),
    }
}

async fn exec_add<M: Engine, S: Write + ?Sized, E: Write + ?Sized>(
    engine: &M,
    output: &mut S,
    errors: &mut E,
    cmd: Command,
) -> ExitCode {
    let Command::Add {
        id,
        host,
        port,
        profile,
        fingerprint_host,
        var_user,
        var_password,
    } = cmd
    else {
        return ExitCode::Usage;
    };
    let device = Device {
        id: id.clone(),
        host,
        port: port.unwrap_or(830),
        profile,
        identifiers: nos_devices::inventory::CredentialsSource::Environment {
            user: var_user,
            password: var_password,
        },
        fingerprint_host,
        capabilities: Vec::new(),
    };
    let author = engine.author_by_default();
    match engine.add_device(device, &author).await {
        Ok(commit) => {
            let _ = writeln!(output, "{id} : ajouté (commit {commit})");
            ExitCode::Success
        }
        Err(e) => failure(errors, e),
    }
}

async fn exec_remove<M: Engine, S: Write + ?Sized, E: Write + ?Sized>(
    engine: &M,
    output: &mut S,
    errors: &mut E,
    id: DeviceId,
) -> ExitCode {
    let author = engine.author_by_default();
    match engine.remove_device(&id, &author).await {
        Ok(commit) => {
            let _ = writeln!(output, "{id} : retiré (commit {commit})");
            ExitCode::Success
        }
        Err(e) => failure(errors, e),
    }
}

async fn exec_load_models<M: Engine, S: Write + ?Sized, E: Write + ?Sized>(
    engine: &M,
    output: &mut S,
    errors: &mut E,
    id: DeviceId,
) -> ExitCode {
    let author = engine.author_by_default();
    match engine.load_models(&id, &author).await {
        Ok(ctx) => {
            let mut total_count = 0;
            let mut impl_count = 0;
            for m in ctx.modules() {
                total_count += 1;
                if m.implemented {
                    impl_count += 1;
                }
            }
            let _ = writeln!(
                output,
                "{id} : modèles chargés ({impl_count} module(s) implémenté(s) sur {total_count})"
            );
            ExitCode::Success
        }
        Err(e) => failure(errors, e),
    }
}

async fn exec_sync_from<M: Engine, S: Write + ?Sized, E: Write + ?Sized>(
    engine: &M,
    output: &mut S,
    errors: &mut E,
    id: DeviceId,
) -> ExitCode {
    let author = engine.author_by_default();
    let report = match engine.sync_from(&id, &author).await {
        Ok(r) => r,
        Err(e) => return failure(errors, e),
    };

    if !report.unchanged {
        let v = report.version.map(|v| v.to_string()).unwrap_or_default();
        let chg = &report.changes;
        let _ = writeln!(
            output,
            "{id} : synchronisé (version {v} : {} créé(s), {} supprimé(s), {} modifié(s), {} déplacé(s) ; {} nœud(s))",
            chg.created_items, chg.deleted_items, chg.modifies, chg.moved, report.size
        );
    } else if let Some(v) = report.version {
        let _ = writeln!(
            output,
            "{id} : inchangé ({} nœud(s) ; capacités mises à jour, version {v})",
            report.size
        );
    } else {
        let _ = writeln!(output, "{id} : inchangé ({} nœud(s))", report.size);
    }

    match engine
        .close_transactions(&id, &author, &format!("sync-from {id}"))
        .await
    {
        Ok(commits) => {
            if !commits.is_empty() {
                let commits_str = if commits.len() == 1 {
                    format!("commit {}", commits[0])
                } else {
                    format!(
                        "commits {}",
                        commits
                            .iter()
                            .map(|c| c.to_string())
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                };
                let _ = writeln!(
                    output,
                    "{id} : {} transaction(s) close(s) ({commits_str})",
                    commits.len()
                );
            }
            ExitCode::Success
        }
        Err(e) => {
            let _ = writeln!(errors, "erreur : {}", error_text(&e, &[]));
            let _ = writeln!(
                errors,
                "erreur : {id} : la transaction reste à résoudre (relancer sync-from)"
            );
            e.exit_code()
        }
    }
}

async fn exec_check_sync<M: Engine, S: Write + ?Sized, E: Write + ?Sized>(
    engine: &M,
    output: &mut S,
    errors: &mut E,
    id: DeviceId,
) -> ExitCode {
    let to_resolve = match engine.transactions_to_resolve(&id).await {
        Ok(t) => t,
        Err(e) => return failure(errors, e),
    };
    let mut to_signal = Vec::new();
    let mut first_effect = false;
    for t in &to_resolve {
        match t.state {
            TransactionState::Opened => {
                to_signal.push(t);
            }
            TransactionState::UncertainFailure | TransactionState::ModifiedFailure => {
                if !first_effect {
                    to_signal.push(t);
                    first_effect = true;
                }
            }
        }
    }
    for t in &to_signal {
        let _ = writeln!(
            errors,
            "{id} : transaction {} à résoudre (commit {}) : {}",
            t.id,
            t.commit,
            state_as_text(t.state)
        );
    }
    if !to_signal.is_empty() {
        let _ = writeln!(
            errors,
            "{id} : remède : equipement {id} sync-from (ou equipement {id} acquitter --raison <texte> --confirmer)"
        );
    }

    let report = match engine.verify_drifts(&id).await {
        Ok(r) => r,
        Err(e) => return failure(errors, e),
    };

    match report.state {
        SyncState::InPhase => {
            let _ = writeln!(output, "{id} : en phase");
            if to_resolve.is_empty() {
                ExitCode::Success
            } else {
                ExitCode::Drift
            }
        }
        SyncState::Drift => {
            let r = report.difference.summary();
            let count = r.created_items + r.deleted_items + r.modifies + r.moved;
            let _ = writeln!(
                output,
                "{id} : écart avec la copie ({count} changement(s) ; voir compare-config)"
            );
            ExitCode::Drift
        }
        SyncState::NeverSynced => {
            let _ = writeln!(output, "{id} : jamais synchronisé (lancer sync-from)");
            ExitCode::Drift
        }
    }
}

async fn exec_acknowledge<M: Engine, S: Write + ?Sized, E: Write + ?Sized>(
    engine: &M,
    output: &mut S,
    errors: &mut E,
    id: DeviceId,
    reason: Option<String>,
    confirm: bool,
    author: Option<String>,
) -> ExitCode {
    if !confirm {
        match engine.transactions_to_resolve(&id).await {
            Ok(to_resolve) => {
                if to_resolve.is_empty() {
                    let _ = writeln!(output, "{id} : aucune transaction à résoudre");
                    ExitCode::Success
                } else {
                    let _ = writeln!(
                        output,
                        "{id} : {} transaction(s) à résoudre :",
                        to_resolve.len()
                    );
                    for t in &to_resolve {
                        let _ = writeln!(output, "{}", line_transaction(t));
                    }
                    let _ = writeln!(
                        errors,
                        "erreur : rien n'a été clos : relancer avec --raison <texte> --confirmer pour les clore"
                    );
                    ExitCode::Usage
                }
            }
            Err(e) => failure(errors, e),
        }
    } else {
        let default_value = engine.author_by_default();
        let aut = author.as_deref().unwrap_or(&default_value);
        let r = reason.as_deref().unwrap_or("");
        match engine
            .close_transactions(&id, aut, &format!("acquittement manuel : {r}"))
            .await
        {
            Ok(commits) => {
                if commits.is_empty() {
                    let _ = writeln!(output, "{id} : aucune transaction à résoudre");
                } else {
                    let commits_str = if commits.len() == 1 {
                        format!("commit {}", commits[0])
                    } else {
                        format!(
                            "commits {}",
                            commits
                                .iter()
                                .map(|c| c.to_string())
                                .collect::<Vec<_>>()
                                .join(", ")
                        )
                    };
                    let _ = writeln!(
                        output,
                        "{id} : {} transaction(s) close(s) ({commits_str})",
                        commits.len()
                    );
                }
                ExitCode::Success
            }
            Err(e) => failure(errors, e),
        }
    }
}

async fn exec_compare_config<M: Engine, S: Write + ?Sized, E: Write + ?Sized>(
    engine: &M,
    output: &mut S,
    errors: &mut E,
    id: DeviceId,
) -> ExitCode {
    match engine.verify_drifts(&id).await {
        Ok(report) => match report.state {
            SyncState::NeverSynced => {
                let _ = writeln!(
                    errors,
                    "erreur : équipement {id} : jamais synchronisé, lancer sync-from"
                );
                ExitCode::Drift
            }
            SyncState::InPhase => {
                let _ = write!(output, "{}", report.text());
                ExitCode::Success
            }
            SyncState::Drift => {
                let _ = write!(output, "{}", report.text());
                ExitCode::Drift
            }
        },
        Err(e) => failure(errors, e),
    }
}

async fn exec_show_config<M: Engine, S: Write + ?Sized, E: Write + ?Sized>(
    engine: &M,
    output: &mut S,
    errors: &mut E,
    id: DeviceId,
    path: Option<DataPath>,
) -> ExitCode {
    match engine.read_config(&id, None).await {
        Ok(Some(tree)) => {
            let tree_to_display = if let Some(cur_path) = &path {
                if tree.obtain(cur_path).is_none() {
                    let err = NorthError::Usage {
                        message: format!("le chemin {cur_path} n'existe pas dans la copie de {id}"),
                    };
                    return failure(errors, err);
                }
                tree.extract(std::slice::from_ref(cur_path))
            } else {
                tree
            };
            let xml = encoder_xml(
                &tree_to_display,
                &EncodingOptions {
                    indentation: Some(2),
                    ..EncodingOptions::default()
                },
            );
            let _ = writeln!(output, "{xml}");
            ExitCode::Success
        }
        Ok(None) => {
            let err = NorthError::Transaction(Box::new(TxnError::DeviceNotSynchronized {
                device: id,
            }));
            failure(errors, err)
        }
        Err(e) => failure(errors, e),
    }
}

async fn exec_plan<M: Engine, S: Write + ?Sized, E: Write + ?Sized>(
    engine: &M,
    output: &mut S,
    errors: &mut E,
    id: DeviceId,
    modifications: Vec<Modification>,
    format: OutputFormat,
) -> ExitCode {
    let schema = match engine.models(&id).await {
        Ok(s) => s,
        Err(e) => return failure(errors, e),
    };
    let edition = match build_edition(&schema, &modifications) {
        Ok(ed) => ed,
        Err(e) => return failure(errors, e),
    };
    match engine
        .compute_plan(&id, ModificationTarget::Edition(edition))
        .await
    {
        Ok(plan) => match format {
            OutputFormat::Text => {
                let _ = write!(output, "{}", plan.display());
                ExitCode::Success
            }
            OutputFormat::Xml => {
                if plan.is_empty() {
                    let _ = writeln!(errors, "aucun changement");
                    ExitCode::Success
                } else {
                    let _ = output.write_all(plan.native());
                    ExitCode::Success
                }
            }
        },
        Err(e) => {
            let to_resolve = engine
                .transactions_to_resolve(&id)
                .await
                .unwrap_or_default();
            failure_with_resolve(errors, e, &to_resolve)
        }
    }
}

async fn exec_apply<M: Engine, S: Write + ?Sized, E: Write + ?Sized>(
    engine: &M,
    output: &mut S,
    errors: &mut E,
    cmd: Command,
) -> ExitCode {
    let Command::Apply {
        id,
        modifications,
        fingerprint,
        message,
        author,
    } = cmd
    else {
        return ExitCode::Usage;
    };
    let schema = match engine.models(&id).await {
        Ok(s) => s,
        Err(e) => return failure(errors, e),
    };
    let edition = match build_edition(&schema, &modifications) {
        Ok(ed) => ed,
        Err(e) => return failure(errors, e),
    };
    let plan = match engine
        .compute_plan(&id, ModificationTarget::Edition(edition))
        .await
    {
        Ok(p) => p,
        Err(e) => {
            let to_resolve = engine
                .transactions_to_resolve(&id)
                .await
                .unwrap_or_default();
            return failure_with_resolve(errors, e, &to_resolve);
        }
    };

    let _ = write!(output, "{}", plan.display());

    let author_default = engine.author_by_default();
    let author_str = author.as_deref().unwrap_or(&author_default);
    let msg_str = message.as_deref().unwrap_or("");

    match engine
        .apply_plan(&plan, fingerprint, msg_str, author_str)
        .await
    {
        Ok(report) => {
            for warn in &report.warnings {
                let _ = writeln!(errors, "avertissement : {warn}");
            }
            match report.outcome {
                ApplicationResult::Applied(version) => {
                    let _ = writeln!(output);
                    let _ = writeln!(
                        output,
                        "appliqué : équipement {id}, version {version}, transaction {}",
                        report.id
                    );
                    ExitCode::Success
                }
                ApplicationResult::NothingToDo => {
                    let _ = writeln!(output);
                    let _ = writeln!(output, "aucun changement : rien n'a été envoyé");
                    ExitCode::Success
                }
            }
        }
        Err(e) => {
            let to_resolve = engine
                .transactions_to_resolve(&id)
                .await
                .unwrap_or_default();
            failure_with_resolve(errors, e, &to_resolve)
        }
    }
}

async fn exec_history<M: Engine, S: Write + ?Sized, E: Write + ?Sized>(
    engine: &M,
    output: &mut S,
    errors: &mut E,
    device: Option<DeviceId>,
    limit: Option<usize>,
    markers: bool,
) -> ExitCode {
    match engine.log(None).await {
        Ok(mut commits) => {
            let mut tx_devices = std::collections::HashMap::new();

            for c in &commits {
                if let Some(brand) = nos_txn::tracked::parse_message(&c.message) {
                    match brand.kind {
                        BrandKind::Begin { ref device, .. } => {
                            if let Ok(eq_id) = DeviceId::new(device) {
                                tx_devices.entry(brand.id).or_insert(eq_id);
                            }
                        }
                        BrandKind::Closure { ref reason } => {
                            if let Some(sequence) = reason.strip_prefix("sync-from ") {
                                let name = sequence.trim();
                                if let Ok(eq_id) = DeviceId::new(name) {
                                    tx_devices.entry(brand.id).or_insert(eq_id);
                                }
                            }
                        }
                        _ => {
                            if let Some(eq) = c.devices.first() {
                                tx_devices
                                    .entry(brand.id)
                                    .or_insert_with(|| eq.clone());
                            }
                        }
                    }
                }
            }

            for c in &mut commits {
                if c.devices.is_empty()
                    && let Some(brand) = nos_txn::tracked::parse_message(&c.message)
                    && let Some(eq) = tx_devices.get(&brand.id)
                {
                    c.devices = vec![eq.clone()];
                }
            }

            let filter = commits.into_iter().filter(|c| {
                if let Some(ref eq) = device {
                    c.devices.contains(eq)
                } else if markers {
                    true
                } else {
                    !is_commit_marker(&c.message)
                }
            });
            let lines: Vec<CommitSummary> = if let Some(n) = limit {
                filter.take(n).collect()
            } else {
                filter.collect()
            };
            for c in &lines {
                let _ = writeln!(output, "{}", line_history(c));
            }
            ExitCode::Success
        }
        Err(e) => failure(errors, e),
    }
}

async fn exec_history_commit<M: Engine, S: Write + ?Sized, E: Write + ?Sized>(
    engine: &M,
    output: &mut S,
    errors: &mut E,
    number_value: CommitNumber,
    device: Option<DeviceId>,
) -> ExitCode {
    let detail = match engine.detail_commit(number_value).await {
        Ok(Some(d)) => d,
        Ok(None) => {
            let err = NorthError::Usage {
                message: format!("commit {number_value} inconnu"),
            };
            return failure(errors, err);
        }
        Err(e) => return failure(errors, e),
    };

    let config_post = if let Some(ref eq) = device {
        match engine.read_config(eq, Some(number_value)).await {
            Ok(opt) => Some(opt),
            Err(e) => return failure(errors, e),
        }
    } else {
        None
    };

    let text = format_commit_detail(
        &detail,
        device.as_ref(),
        config_post.as_ref().map(|o| o.as_ref()),
    );
    let _ = write!(output, "{text}");
    ExitCode::Success
}

/// Le point d'entrée unique : analyse `args` (sans le nom du programme, globales comprises), exécute
/// la commande par `engine`, écrit les résultats sur `output` et les erreurs sur `errors`, rend le
/// code de sortie.
///
/// Comportement fixé par commande (textes exacts dans la proposition WP107) :
///
/// - **`sync-from`** : `engine.sync_from`, affiche le résultat, **puis**, après chaque
///   synchronisation réussie (y compris « inchangé »), `moteur.cloturer_transactions(id, auteur,
///   "sync-from <id>")` ; si des clôtures sont écrites, une ligne les annonce. Une clôture en échec
///   après une synchronisation réussie : erreur (code de l'erreur), le résultat de la synchronisation
///   reste affiché.
/// - **`check-sync`** : d'abord (sans connexion) les transactions à résoudre sur `errors` (toutes les
///   `Opened`, et la première des `UncertainFailure` / `ModifiedFailure`), puis la connexion et l'état
///   (`en phase`, `écart`, `never synchronisé`) sur `output`. Code 0 seulement si en phase **et**
///   sans transaction à résoudre, sinon 1 ; si la connexion échoue, l'erreur et son code (les
///   transactions ont déjà été signalées).
/// - **`compare-config`** : `DriftReport::text` sur la sortie standard (vide si en phase), code 0 ;
///   écart : code 1 ; jamais synchronisé : message sur `errors`, code 1.
/// - **`plan`** : `engine.models`, construction de la cible (une seule `ModificationTarget::Edition` :
///   voir la proposition), `engine.compute_plan`, affichage. **N'appelle jamais** `apply_plan`
///   ni aucune méthode qui se connecte.
/// - **`apply`** : même calcul, affichage du plan, puis `engine.apply_plan` avec l'empreinte
///   donnée (vérifiée avant toute connexion par `nos-txn`).
/// - **`acknowledge`** : sans `--confirm`, liste (sortie standard) et ne clôt rien, code 2 (message sur
///   `errors`) ; avec `--confirm`, `moteur.cloturer_transactions(id, auteur, "acquittement manuel :
///   <raison>")`, aucune connexion.
/// - **`history_log`** : sans `--device`, masque les commits-marqueurs (`is_commit_marker`) sauf
///   avec `--markers` ; avec `--device`, les montre ; `--limit` après masquage.
///
/// Erreurs : texte de [`error_text`] sur `errors`, code de `NorthError::exit_code`. Une erreur
/// d'écriture sur `output` ou `errors` est ignorée (tube fermé). Jamais de `panic!` sur un argument.
/// Aucun secret sur aucune des deux sorties (`BRIEF-SEC-1`).
///
/// ```no_run
/// use nos_north::commands::{execute, ExitCode, Engine};
///
/// # async fn exemple<M: Engine>(engine: &M) {
/// let args: Vec<String> = ["devices"].map(String::from).to_vec();
/// let (mut output, mut errors) = (std::io::stdout(), std::io::stderr());
/// let code = execute(&args, engine, &mut output, &mut errors).await;
/// assert_eq!(code, ExitCode::Success);
/// # }
/// ```
pub async fn execute<M: Engine, S: Write + ?Sized, E: Write + ?Sized>(
    args: &[String],
    engine: &M,
    output: &mut S,
    errors: &mut E,
) -> ExitCode {
    let command = match parse_arguments(args) {
        Ok(c) => c,
        Err(e) => return failure(errors, e),
    };

    match command {
        Command::Help => exec_help(output),
        Command::Devices => exec_devices(engine, output, errors).await,
        cmd @ Command::Add { .. } => exec_add(engine, output, errors, cmd).await,
        Command::Remove { id } => exec_remove(engine, output, errors, id).await,
        Command::LoadModels { id } => exec_load_models(engine, output, errors, id).await,
        Command::SyncFrom { id } => exec_sync_from(engine, output, errors, id).await,
        Command::CheckSync { id } => exec_check_sync(engine, output, errors, id).await,
        Command::Acknowledge {
            id,
            reason,
            confirm,
            author,
        } => exec_acknowledge(engine, output, errors, id, reason, confirm, author).await,
        Command::CompareConfig { id } => exec_compare_config(engine, output, errors, id).await,
        Command::ShowConfig { id, path } => {
            exec_show_config(engine, output, errors, id, path).await
        }
        Command::Plan {
            id,
            modifications,
            format,
        } => exec_plan(engine, output, errors, id, modifications, format).await,
        cmd @ Command::Apply { .. } => exec_apply(engine, output, errors, cmd).await,
        Command::History {
            device,
            limit,
            markers,
        } => exec_history(engine, output, errors, device, limit, markers).await,
        Command::CommitHistory { number_value, device } => {
            exec_history_commit(engine, output, errors, number_value, device).await
        }
    }
}

/// Texte d'une erreur pour la sortie d'erreur (sans le préfixe `error : `) : le `Display` de
/// l'erreur, complété pour deux cas qui ont besoin de plus que leur `Display` :
///
/// - `Transaction(OutOfSync)` et `Transaction(VerificationFailed)` : après le texte, les lignes de
///   différence (`DriftReport::text` sur la différence : chemin, `-` / `+`) ;
/// - `Transaction(UnfinishedTransaction)` : le texte dit l'équipement, l'**état** de la transaction
///   (`arrêt brutal`, `effect uncertain`, `effect modifié`, pris dans `to_resolve` à l'identifiant de
///   l'erreur ; `état unknown` si elle n'y est plus), son identifiant, son commit, que rien n'a été
///   envoyé, et le remède : `check-sync`, puis `sync-from`, ou `equipement <id> acquitter --raison
///   <texte> --confirmer`.
///
/// Un `DeviceFailure` d'effet `Uncertain` ou `Modified` dit déjà de lancer `check-sync` (texte de
/// `nos-txn`). Pour les erreurs d'utilisation (hors commit inconnu), une ligne finale `voir : nos-server help`.
///
/// ```no_run
/// use nos_north::commands::error_text;
/// use nos_north::errors::NorthError;
///
/// let e = NorthError::Usage { message: "commande inconnue « bidule »".to_owned() };
/// assert!(error_text(&e, &[]).contains("bidule"));
/// ```
pub fn error_text(error: &NorthError, to_resolve: &[UnfinishedTransaction]) -> String {
    match error {
        NorthError::Transaction(boxed) => match boxed.as_ref() {
            TxnError::UnfinishedTransaction {
                device,
                transaction,
                commit,
            } => {
                let state_str = to_resolve
                    .iter()
                    .find(|t| t.id == *transaction)
                    .map(|t| state_as_text(t.state))
                    .unwrap_or("état inconnu");
                format!(
                    "équipement {device} : la transaction {transaction} (commit {commit}) n'est pas close : {state_str} ; rien n'a été envoyé ; lancer « equipement {device} check-sync », puis « equipement {device} sync-from », ou « equipement {device} acquitter --raison <texte> --confirmer »"
                )
            }
            TxnError::OutOfSync { difference, .. }
            | TxnError::VerificationFailed { difference, .. } => {
                let report = DriftReport {
                    state: nos_devices::drifts::SyncState::Drift,
                    difference: difference.clone(),
                    version_reference: None,
                };
                let diff_txt = report.text();
                let diff_trim = diff_txt.trim_end_matches('\n');
                if diff_trim.is_empty() {
                    error.to_string()
                } else {
                    format!("{error}\n{diff_trim}")
                }
            }
            _ => error.to_string(),
        },
        NorthError::Usage { message } => {
            if message.starts_with("commit ") && message.ends_with(" inconnu") {
                message.clone()
            } else {
                format!("{message}\nvoir : nos-server aide")
            }
        }
        _ => error.to_string(),
    }
}

/// Mot pour l'état d'une transaction à résoudre : `arrêt brutal` (`Opened`), `effect uncertain`
/// (`UncertainFailure`), `effect modifié` (`ModifiedFailure`).
///
/// ```
/// use nos_north::commands::state_as_text;
/// use nos_txn::tracked::TransactionState;
///
/// assert_eq!(state_as_text(TransactionState::Opened), "arrêt brutal");
/// assert_eq!(state_as_text(TransactionState::UncertainFailure), "effet incertain");
/// assert_eq!(state_as_text(TransactionState::ModifiedFailure), "effet modifié");
/// ```
pub fn state_as_text(state: TransactionState) -> &'static str {
    match state {
        TransactionState::Opened => "arrêt brutal",
        TransactionState::UncertainFailure => "effet incertain",
        TransactionState::ModifiedFailure => "effet modifié",
    }
}

fn days_to_ymd(days: u64) -> (u32, u32, u32) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y as u32, m as u32, d as u32)
}

/// Horodatage en UTC au format `AAAA-MM-JJTHH:MM:SSZ` (les millisecondes sont tronquées).
///
/// ```no_run
/// use nos_north::commands::format_timestamp;
/// use nos_store::engine::Timestamp;
///
/// assert_eq!(format_timestamp(Timestamp(1_700_000_000_000)), "2023-11-14T22:13:20Z");
/// ```
pub fn format_timestamp(timestamp: Timestamp) -> String {
    let total_sec = timestamp.0 / 1000;
    let sec = total_sec % 60;
    let total_min = total_sec / 60;
    let min = total_min % 60;
    let total_hours = total_min / 60;
    let hour = total_hours % 24;
    let days = total_hours / 24;
    let (y, m, d) = days_to_ymd(days);
    format!("{y:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

/// `true` si le message est celui d'un commit-marqueur de transaction : début, échec ou clôture
/// (`parse_message` reconnaît un de ces trois genres). Un commit de succès (`<message>\n\ntransaction
/// <id>`), one `sync-from` ou une fiche ne sont **pas** des marqueurs.
///
/// ```no_run
/// use nos_north::commands::is_commit_marker;
///
/// assert!(is_commit_marker("transaction 0000000000000002 : échec (effet modifie)"));
/// assert!(!is_commit_marker("creer lo1\n\ntransaction 0000000000000003"));
/// ```
pub fn is_commit_marker(message: &str) -> bool {
    if let Some(brand) = nos_txn::tracked::parse_message(message) {
        matches!(
            brand.kind,
            BrandKind::Begin { .. } | BrandKind::Closure { .. } | BrandKind::Failure { .. }
        )
    } else {
        false
    }
}

/// Une ligne de `history_log` (sans saut de ligne final) :
/// `<numberéro>  <timestamp>  <author>  <équipements>  <message>`, séparateurs de deux espaces ;
/// `<équipements>` : identifiants séparés par `,`, ou `-` s'il n'y en a pas ; `<message>` : la
/// **première ligne** du message ; si le message a d'autres lignes : ` [transaction <id>]` quand la
/// dernière est un commit de succès reconnu (`parse_message`), sinon ` (+<n> line(s))`.
///
/// ```no_run
/// use nos_north::commands::line_history;
///
/// # fn exemple(r: &nos_store::history_log::CommitSummary) {
/// // 14  2023-11-14T22:13:20Z  alice  r1  create lo1 [transaction 0000000067a1c2d3]
/// println!("{}", line_history(r));
/// # }
/// ```
pub fn line_history(summary: &CommitSummary) -> String {
    let dev_str = if summary.devices.is_empty() {
        "-".to_owned()
    } else {
        summary
            .devices
            .iter()
            .map(|e| e.to_string())
            .collect::<Vec<_>>()
            .join(",")
    };

    let mut lines = summary.message.lines();
    let first_one = lines.next().unwrap_or("");
    let remaining_count = lines.count();

    let formatted_message = if remaining_count > 0 {
        if let Some(brand) = nos_txn::tracked::parse_message(&summary.message)
            && matches!(brand.kind, BrandKind::Success)
        {
            format!("{} [transaction {}]", first_one, brand.id)
        } else {
            format!("{} (+{} ligne(s))", first_one, remaining_count)
        }
    } else {
        first_one.to_owned()
    };

    format!(
        "{}  {}  {}  {}  {}",
        summary.number_value,
        format_timestamp(summary.timestamp),
        summary.author,
        dev_str,
        formatted_message
    )
}

/// Ligne d'une transaction à résoudre (sans saut de ligne final) :
/// `<id>  commit <n>  <état>  <author>  <timestamp>` (séparateurs de deux espaces ; état de
/// [`state_as_text`] ; auteur et heure du marqueur de début).
///
/// ```no_run
/// use nos_north::commands::line_transaction;
///
/// # fn exemple(t: &nos_txn::tracked::UnfinishedTransaction) {
/// // 0000000067a1c2d3  commit 12  effect uncertain  alice  2023-11-14T22:13:20Z
/// println!("{}", line_transaction(t));
/// # }
/// ```
pub fn line_transaction(transaction: &UnfinishedTransaction) -> String {
    format!(
        "{}  commit {}  {}  {}  {}",
        transaction.id,
        transaction.commit,
        state_as_text(transaction.state),
        transaction.author,
        format_timestamp(transaction.timestamp)
    )
}

// ================================================================================================
// Commandes J2 (contrat WP203, corps de WP219) : transactions sur plusieurs équipements, commit
// confirmé, inventaire modifiable, historique dans le temps, retour. J1 (`Command`, `Engine`,
// `execute`, `parse_arguments`, `help`, `separate_globals`) ne change pas.
// ================================================================================================
//
// Grammaire J2 (texte exact de `help_j2`, voir la proposition §7) :
//
// ```text
// nos-server [globals] transaction plan <bloc>... [--format texte|xml]
// nos-server [globals] transaction appliquer <bloc>... [--empreinte <hex>] [--message <texte>] [--auteur <nom>] [--confirme [<seconds>]] [--persist <jeton>]
// nos-server [globals] transaction confirmer [<id>] [--persist-id <jeton>] [--message <texte>] [--auteur <nom>]
// nos-server [globals] transaction annuler [<id>] [--persist-id <jeton>] [--auteur <nom>]
// nos-server [globals] transaction etat [<id>]
// nos-server [globals] transaction reprendre [--auteur <nom>] [--overwrite]
// nos-server [globals] equipement <id> modifier [--hote <a>] [--port <n>] [--profil <p>] [--empreinte-hote <e>] [--auteur <nom>]
// nos-server [globals] equipement <id> identifiants --var-utilisateur <VAR> --var-mot-de-passe <VAR> [--auteur <nom>]
// nos-server [globals] equipement <id> show-config [<path>] [--a <instant>] [--version <n>]
// nos-server [globals] historique [--equipement <id>] [--depuis <instant>] [--jusqu-a <instant>] [--auteur <nom>] [--chemin <chemin>] [--limite <n>] [--markers]
// nos-server [globals] retour <numero> [--equipement <id>]... [--plan] [--message <texte>] [--auteur <nom>]
// <bloc> := --equipement <id> <modification>...        <instant> := ISO 8601 avec fuseau (ou Z)
// [globales J2] --delai-preparation <s> --delai-decision <s> --delai-confirmation <s> --parallelisme <n> --delai-verrou <s> --metriques-fichier <chemin>
// ```

/// Un bloc `--device <id> <modification>...` d'une transaction : les modifications d'**un**
/// équipement, dans l'ordre de la ligne. Un nouveau `--device` ouvre un nouveau bloc ; une
/// modification avant tout `--device` est une erreur d'utilisation ; un bloc sans modification
/// aussi ; le même équipement dans deux blocs : `Transaction::modify` le refuse
/// (`DeviceAlreadyModified`).
///
/// ```
/// use nos_north::commands::DeviceBlock;
///
/// # fn exemple(b: &DeviceBlock) {
/// assert!(!b.modifications.is_empty());
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceBlock {
    /// Équipement visé.
    pub id: DeviceId,
    /// Au moins une modification (`--set`, `--delete`, `--file`), dans l'ordre de la ligne.
    pub modifications: Vec<Modification>,
}

/// Valeur de `--confirmed [<seconds>]`.
///
/// ```
/// use nos_north::commands::ConfirmedTimeout;
///
/// assert_ne!(ConfirmedTimeout::DefaultValue, ConfirmedTimeout::Seconds(90));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfirmedTimeout {
    /// `--confirmed` seul : `TransactionSettings::confirmation_timeout` (600 s).
    DefaultValue,
    /// `--confirmed <n>` : `n` secondes, entier ≥ 1 (0 : erreur d'utilisation).
    Seconds(u64),
}

/// Options globales de J2 : celles de J1 plus les réglages de transaction. Aucune n'est un secret.
/// Lues par [`separate_globals_j2`], avant la commande, chacune au plus une fois, valeur dans
/// l'argument suivant. `--otlp` et `--metrics` n'existent pas en J2 (export OTLP repoussé à J7 ;
/// aucun processus ne reste en vie pour exposer des métriques) ; `--metrics-file` reste.
///
/// ```
/// use nos_north::commands::GlobalOptionsJ2;
///
/// assert!(GlobalOptionsJ2::default().prepare_timeout.is_none());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GlobalOptionsJ2 {
    /// Options de J1 (`--config`, `--data`, `--cache-schemas`, `--profiles`).
    pub base: GlobalOptions,
    /// `--timeout-preparation <s>` (entier ≥ 1, secondes).
    pub prepare_timeout: Option<std::time::Duration>,
    /// `--timeout-decision <s>`.
    pub decision_timeout: Option<std::time::Duration>,
    /// `--timeout-confirmation <s>`.
    pub confirmation_timeout: Option<std::time::Duration>,
    /// `--parallelism <n>` (1 à 1024).
    pub parallelism: Option<usize>,
    /// `--timeout-lock <s>` (`0` : un seul essai, sans attente).
    pub lock_timeout: Option<std::time::Duration>,
    /// `--metrics-file <path>` : fichier où les métriques sont écrites à la fin de la commande.
    pub file_metrics: Option<PathBuf>,
}

/// Filtre de `history_log` (J2). Tous les champs sont des conjonctions ; bornes **incluses**.
/// `path` exige `device` (sinon `Usage`).
///
/// ```
/// use nos_north::commands::HistoryFilter;
///
/// assert!(HistoryFilter::default().since.is_none());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HistoryFilter {
    /// `--since <instant>`.
    pub since: Option<Timestamp>,
    /// `--jusqu-a <instant>`.
    pub until: Option<Timestamp>,
    /// `--device <id>`.
    pub device: Option<DeviceId>,
    /// `--author <name>`.
    pub author: Option<String>,
    /// `--path <path>` : seulement les commits où ce sous-arbre a changé.
    pub path: Option<DataPath>,
    /// `--limit <n>` (≥ 1), appliquée **après** le masquage des marqueurs.
    pub limit: Option<usize>,
    /// `--markers` : montre les commits-marqueurs de transaction.
    pub markers: bool,
}

/// Une commande de J2 analysée. `Debug` est **manuel** (nom de la variante seulement : jamais un
/// message, un auteur, une valeur de `--set` ni un nom de variable).
#[derive(Clone, PartialEq, Eq)]
pub enum CommandJ2 {
    /// Une commande de J1 (grammaire de J1 seule, sans option J2), exécutée comme par `execute`.
    J1(Command),
    /// `transaction plan <block>... [--format text|xml]` : aucune connexion.
    TransactionPlan {
        /// Blocs par équipement (au moins un).
        blocks: Vec<DeviceBlock>,
        /// `Text` (défaut) ou `Xml` (voir §7.2 : un bloc XML par équipement, séparés par un saut de ligne).
        format: OutputFormat,
    },
    /// `transaction apply <block>... [options]`.
    TransactionApply {
        /// Blocs par équipement (au moins un).
        blocks: Vec<DeviceBlock>,
        /// `--fingerprint` : empreinte du plan de transaction vue par l'utilisateur.
        fingerprint: Option<PlanFingerprint>,
        /// `--message`.
        message: Option<String>,
        /// `--author`.
        author: Option<String>,
        /// `--confirmed [<seconds>]`.
        confirmed: Option<ConfirmedTimeout>,
        /// `--persist <token>`.
        persist: Option<String>,
    },
    /// `transaction confirm [<id>] [--persist-id <token>] [--message <text>] [--author <name>]`.
    TransactionConfirm {
        /// Identifiant ; `None` : la seule en attente.
        id: Option<nos_txn::tracked::IdTransaction>,
        /// `--persist-id`.
        persist_id: Option<String>,
        /// `--message`.
        message: Option<String>,
        /// `--author`.
        author: Option<String>,
    },
    /// `transaction cancel [<id>] [--persist-id <token>] [--author <name>]`.
    TransactionCancel {
        /// Identifiant ; `None` : la seule en attente.
        id: Option<nos_txn::tracked::IdTransaction>,
        /// `--persist-id`.
        persist_id: Option<String>,
        /// `--author`.
        author: Option<String>,
    },
    /// `transaction state [<id>]` : aucune connexion.
    TransactionState {
        /// Filtre sur une transaction.
        id: Option<nos_txn::tracked::IdTransaction>,
    },
    /// `transaction resume [--author <name>] [--overwrite]`.
    TransactionResume {
        /// `--author`.
        author: Option<String>,
        /// `--overwrite` : revenir à la copie même si un changement manuel est détecté.
        overwrite: bool,
    },
    /// `device <id> modify [...]` : au moins une option.
    ModifyDevice {
        /// Équipement.
        id: DeviceId,
        /// `--host`.
        host: Option<String>,
        /// `--port` (1 à 65535).
        port: Option<u16>,
        /// `--profile`.
        profile: Option<String>,
        /// `--fingerprint-host`.
        fingerprint_host: Option<String>,
        /// `--author`.
        author: Option<String>,
    },
    /// `device <id> identifiers --var-user <VAR> --var-word-de-password <VAR>` : lit les
    /// variables **au moment de la commande**, chiffre, enregistre. Aucun secret en argument.
    DeviceCredentials {
        /// Équipement.
        id: DeviceId,
        /// Nom de la variable qui porte l'utilisateur.
        var_user: String,
        /// Nom de la variable qui porte le mot de passe.
        var_password: String,
        /// `--author`.
        author: Option<String>,
    },
    /// `device <id> show-config [<path>] [--a <instant>] [--version <n>]` (au moins `--a` ou
    /// `--version`, pas les deux) : aucune connexion.
    ShowConfigJ2 {
        /// Équipement.
        id: DeviceId,
        /// Sous-arbre.
        path: Option<DataPath>,
        /// `--a <instant>` : version active à cet instant.
        a: Option<Timestamp>,
        /// `--version <n>`.
        version: Option<CommitNumber>,
    },
    /// `history_log` avec au moins une option J2 (`--since`, `--jusqu-a`, `--author`, `--path`).
    HistoryJ2 {
        /// Filtre.
        filter: HistoryFilter,
    },
    /// `returned <number_value> [--device <id>]... [--plan] [--message <text>] [--author <name>]`.
    Back {
        /// Version visée (≥ 1).
        number_value: CommitNumber,
        /// Équipements visés ; vide : tous ceux qui avaient une config à cette version.
        devices: Vec<DeviceId>,
        /// `--plan` : n'applique rien.
        plan: bool,
        /// `--message` ; défaut `returned to current version <n>`.
        message: Option<String>,
        /// `--author`.
        author: Option<String>,
    },
}

impl std::fmt::Debug for CommandJ2 {
    /// Le nom de la variante seulement.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = match self {
            CommandJ2::J1(_) => "J1",
            CommandJ2::TransactionPlan { .. } => "TransactionPlan",
            CommandJ2::TransactionApply { .. } => "TransactionAppliquer",
            CommandJ2::TransactionConfirm { .. } => "TransactionConfirmer",
            CommandJ2::TransactionCancel { .. } => "TransactionAnnuler",
            CommandJ2::TransactionState { .. } => "TransactionEtat",
            CommandJ2::TransactionResume { .. } => "TransactionReprendre",
            CommandJ2::ModifyDevice { .. } => "EquipementModifier",
            CommandJ2::DeviceCredentials { .. } => "EquipementIdentifiants",
            CommandJ2::ShowConfigJ2 { .. } => "ShowConfigJ2",
            CommandJ2::HistoryJ2 { .. } => "HistoriqueJ2",
            CommandJ2::Back { .. } => "Retour",
        };
        f.write_str(name)
    }
}

/// Nature d'un changement d'un chemin dans l'historique (`history_log --path`).
///
/// ```
/// use nos_north::commands::ChangeNature;
///
/// assert_ne!(ChangeNature::Creation, ChangeNature::Deletion);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeNature {
    /// Le sous-arbre n'existait pas avant le commit.
    Creation,
    /// Le sous-arbre existait avant et après, avec un contenu différent.
    Modification,
    /// Le sous-arbre n'existe plus après le commit.
    Deletion,
}

/// Une ligne de `history_log --path` : un commit et ce qui est arrivé au sous-arbre.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinePath {
    /// Le commit.
    pub commit: CommitSummary,
    /// Ce qui est arrivé au sous-arbre.
    pub nature: ChangeNature,
}

/// Retour préparé par le moteur (lecture seule, aucune connexion) : pour chaque équipement qui avait
/// une config à la version visée, cette config ; les autres sont **ignorés et listés**, jamais effacés.
#[derive(Debug, Clone)]
pub struct PreparedRollback {
    /// Version visée.
    pub target: CommitNumber,
    /// Config à la version visée et version vue, par équipement (triés) : entre dans
    /// `Transaction::modify_rollback` ; `apply` vérifie la fraîcheur sous les verrous (WP202).
    pub blocks: Vec<nos_txn::transaction::ReturnTarget>,
    /// Équipements ignorés avec la raison (`step de configuration à current version <n>`).
    pub ignored_fields: Vec<(DeviceId, String)>,
}

/// Ce que `execute_j2` demande en plus de [`Engine`]. **Supertrait** : tout moteur de J1 reste un
/// moteur de J1 ; seuls les moteurs de J2 implémentent ces méthodes. Mêmes règles que `Engine` :
/// futures `Send`, le moteur possède l'horloge, erreurs rangées explicitement dans `NorthError`
/// (`Transaction`, `Device`, `Storage`), aucun secret dans les erreurs.
pub trait TransactionsEngine: Engine {
    /// `Transaction::schedule` pour les blocs (construits par `execute_j2` en `CibleModification::
    /// Edition` with les modèles de `modeles(id)`, or `Voulue` purpose `retour`). **Aucune connexion.**
    /// `confirmed` et `persist` sont lus par la planification.
    fn schedule_transaction(
        &self,
        targets: Vec<(DeviceId, ModificationTarget)>,
        confirmed: Option<std::time::Duration>,
        persist: Option<String>,
    ) -> impl Future<Output = Result<nos_txn::transaction::PlanTransaction, NorthError>> + Send;

    /// `Transaction::apply` avec le plan donné (le même que celui affiché). Les erreurs de
    /// `nos-txn` sont rangées **sans changement de variante** dans `NorthError::Transaction`.
    fn apply_transaction(
        &self,
        plan: &nos_txn::transaction::PlanTransaction,
        fingerprint: Option<PlanFingerprint>,
        message: &str,
        author: &str,
    ) -> impl Future<Output = Result<nos_txn::transaction::TransactionReport, NorthError>> + Send;

    /// `confirmed::confirm`.
    fn confirm_transaction(
        &self,
        id: Option<nos_txn::tracked::IdTransaction>,
        persist_id: Option<&str>,
        message: Option<&str>,
        author: &str,
    ) -> impl Future<Output = Result<nos_txn::confirmed::ConfirmationReport, NorthError>> + Send;

    /// `confirmed::cancel`.
    fn cancel_transaction(
        &self,
        id: Option<nos_txn::tracked::IdTransaction>,
        persist_id: Option<&str>,
        author: &str,
    ) -> impl Future<Output = Result<nos_txn::confirmed::ConfirmationReport, NorthError>> + Send;

    /// `confirmed::confirmations_state` à l'heure du moteur : **aucune connexion**.
    fn transaction_states(
        &self,
    ) -> impl Future<Output = Result<Vec<nos_txn::confirmed::ConfirmationInProgress>, NorthError>> + Send;

    /// `resume_transactions` (`overwrite` : `--overwrite`).
    fn resume_transactions(
        &self,
        author: &str,
        overwrite: bool,
    ) -> impl Future<Output = Result<nos_txn::transaction::ResumptionReport, NorthError>> + Send;

    /// `Inventory::modify` (profils connus du registre, horloge du moteur) ; `Ok(None)` : rien
    /// changé, aucun commit.
    fn modify_device(
        &self,
        id: &DeviceId,
        modification: nos_devices::inventory::DeviceModification,
        author: &str,
    ) -> impl Future<Output = Result<Option<CommitNumber>, NorthError>> + Send;

    /// Lit `var_user` et `var_password` dans l'environnement **au moment de l'appel**, lit la
    /// clé maîtresse (`MasterKey::from_environment`), chiffre, enregistre par
    /// `Inventory::modify`. Rend le numéro du commit. Rien n'est écrit si une variable ou la clé
    /// manque (`AbsentCredentials` nomme la variable ; `AbsentMasterKey` nomme `NOS_CLE_MAITRESSE`).
    fn record_credentials(
        &self,
        id: &DeviceId,
        var_user: &str,
        var_password: &str,
        author: &str,
    ) -> impl Future<Output = Result<CommitNumber, NorthError>> + Send;

    /// Version active d'un équipement à un instant (`version_for` puis `read_version`) : `Ok(None)`
    /// si l'équipement n'avait pas de config à cet instant. Aucune connexion.
    fn read_config_a(
        &self,
        id: &DeviceId,
        instant: Timestamp,
    ) -> impl Future<Output = Result<Option<DataTree>, NorthError>> + Send;

    /// `versions_between` : commits filtrés (instant, équipement, auteur), du plus récent au plus ancien,
    /// **sans limite** ni masquage (appliqués par `execute_j2`).
    fn log_filter(
        &self,
        filter: &HistoryFilter,
    ) -> impl Future<Output = Result<Vec<CommitSummary>, NorthError>> + Send;

    /// `history_path` : les commits où le sous-arbre du filtre a changé (exige `device` et
    /// `path`).
    fn history_of_path(
        &self,
        filter: &HistoryFilter,
    ) -> impl Future<Output = Result<Vec<LinePath>, NorthError>> + Send;

    /// `prepare_return` : lecture seule. `devices` vide : tous.
    fn prepare_return(
        &self,
        target: CommitNumber,
        devices: &[DeviceId],
    ) -> impl Future<Output = Result<PreparedRollback, NorthError>> + Send;
}

fn usage(message: impl Into<String>) -> NorthError {
    NorthError::Usage {
        message: message.into(),
    }
}

fn id_arg(value: &str) -> Result<DeviceId, NorthError> {
    DeviceId::new(value).map_err(|e| usage(format!("l'argument <id> est invalide : {e}")))
}

fn read_j2<'a>(args: &'a [String], i: &mut usize, opt: &str) -> Result<&'a str, NorthError> {
    let v = args
        .get(*i + 1)
        .ok_or_else(|| usage(format!("l'option {opt} attend une valeur")))?;
    if v.starts_with("--") {
        return Err(usage(format!("l'option {opt} attend une valeur")));
    }
    *i += 2;
    Ok(v)
}

fn singleton<'a>(slot: &mut Option<&'a str>, value: &'a str, opt: &str) -> Result<(), NorthError> {
    if slot.replace(value).is_some() {
        Err(usage(format!("l'option {opt} est donnée deux fois")))
    } else {
        Ok(())
    }
}

fn timeout_j2(value: &str, opt: &str) -> Result<u64, NorthError> {
    let n = value
        .parse::<u64>()
        .map_err(|_| usage(format!("l'option {opt} attend un entier ≥ 1")))?;
    if n == 0 {
        Err(usage(format!("l'option {opt} attend un entier ≥ 1")))
    } else {
        Ok(n)
    }
}

fn parse_blocks(
    args: &[String],
    i: &mut usize,
    option_format: bool,
) -> Result<(Vec<DeviceBlock>, OutputFormat), NorthError> {
    let mut blocks: Vec<DeviceBlock> = Vec::new();
    let mut format = OutputFormat::Text;
    while *i < args.len() {
        match args[*i].as_str() {
            "--equipement" => {
                let name = read_j2(args, i, "--equipement")?;
                blocks.push(DeviceBlock {
                    id: id_arg(name)?,
                    modifications: Vec::new(),
                });
            }
            "--set" | "--delete" | "--fichier" => {
                if blocks.is_empty() {
                    return Err(usage("une modification doit suivre --equipement"));
                }
                let opt = args[*i].clone();
                let val = read_j2(args, i, &opt)?.to_owned();
                let modification = match opt.as_str() {
                    "--set" => {
                        let split = position_equal_outside_predicate(&val)
                            .ok_or_else(|| usage("--set attend <chemin>=<valeur>"))?;
                        let path = DataPath::parse(&val[..split])
                            .map_err(|e| usage(format!("chemin de --set invalide : {e}")))?;
                        Modification::Define {
                            path,
                            value: val[split + 1..].to_owned(),
                        }
                    }
                    "--delete" => Modification::Delete {
                        path: DataPath::parse(&val)
                            .map_err(|e| usage(format!("chemin de --delete invalide : {e}")))?,
                    },
                    _ => Modification::File(PathBuf::from(val)),
                };
                if let Some(b) = blocks.last_mut() {
                    b.modifications.push(modification);
                }
            }
            "--format" if option_format => {
                let val = read_j2(args, i, "--format")?;
                format = match val {
                    "texte" => OutputFormat::Text,
                    "xml" => OutputFormat::Xml,
                    _ => return Err(usage("--format attend texte ou xml")),
                };
            }
            opt if opt.starts_with("--") => {
                return Err(usage(format!("option inconnue « {} »", option_name(opt))));
            }
            _ => return Err(usage("argument inattendu dans les blocs de transaction")),
        }
    }
    if blocks.is_empty() {
        return Err(usage("au moins un bloc --equipement est nécessaire"));
    }
    if blocks.iter().any(|b| b.modifications.is_empty()) {
        return Err(usage(
            "chaque bloc --equipement doit contenir une modification",
        ));
    }
    Ok((blocks, format))
}

fn position_equal_outside_predicate(s: &str) -> Option<usize> {
    let (mut brackets, mut quote) = (0usize, None);
    for (i, c) in s.char_indices() {
        if let Some(q) = quote {
            if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '\'' | '"' if brackets > 0 => quote = Some(c),
            '[' => brackets += 1,
            ']' => brackets = brackets.saturating_sub(1),
            '=' if brackets == 0 => return Some(i),
            _ => {}
        }
    }
    None
}

fn parse_modify_j2(id: DeviceId, args: &[String]) -> Result<CommandJ2, NorthError> {
    let (mut host, mut port, mut profile, mut fingerprint, mut author) =
        (None, None, None, None, None);
    let mut i = 0;
    while i < args.len() {
        let opt = args[i].as_str();
        let v = read_j2(args, &mut i, opt)?;
        match opt {
            "--hote" => singleton(&mut host, v, opt)?,
            "--profil" => singleton(&mut profile, v, opt)?,
            "--empreinte-hote" => singleton(&mut fingerprint, v, opt)?,
            "--auteur" => singleton(&mut author, v, opt)?,
            "--port" => {
                if port.is_some() {
                    return Err(usage("--port est donnée deux fois"));
                }
                let n = v
                    .parse::<u16>()
                    .map_err(|_| usage("--port attend un entier de 1 à 65535"))?;
                if n == 0 {
                    return Err(usage("--port attend un entier de 1 à 65535"));
                }
                port = Some(n);
            }
            _ => return Err(usage(format!("option inconnue « {} »", option_name(opt)))),
        }
    }
    if host.is_none() && port.is_none() && profile.is_none() && fingerprint.is_none() {
        return Err(usage("equipement modifier attend au moins une option"));
    }
    Ok(CommandJ2::ModifyDevice {
        id,
        host: host.map(str::to_owned),
        port,
        profile: profile.map(str::to_owned),
        fingerprint_host: fingerprint.map(str::to_owned),
        author: author.map(str::to_owned),
    })
}

fn parse_credentials_j2(id: DeviceId, args: &[String]) -> Result<CommandJ2, NorthError> {
    let (mut user, mut password, mut author) = (None, None, None);
    let mut i = 0;
    while i < args.len() {
        let opt = args[i].as_str();
        let v = read_j2(args, &mut i, opt)?;
        match opt {
            "--var-utilisateur" => singleton(&mut user, v, opt)?,
            "--var-mot-de-passe" => singleton(&mut password, v, opt)?,
            "--auteur" => singleton(&mut author, v, opt)?,
            _ => return Err(usage(format!("option inconnue « {} »", option_name(opt)))),
        }
    }
    let var_user = user
        .ok_or_else(|| usage("l'option --var-utilisateur est obligatoire"))?
        .to_owned();
    let var_password = password
        .ok_or_else(|| usage("l'option --var-mot-de-passe est obligatoire"))?
        .to_owned();
    Ok(CommandJ2::DeviceCredentials {
        id,
        var_user,
        var_password,
        author: author.map(str::to_owned),
    })
}

fn parse_show_j2(id: DeviceId, args: &[String]) -> Result<CommandJ2, NorthError> {
    let (mut path, mut a, mut version) = (None, None, None);
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--a" => {
                let v = read_j2(args, &mut i, "--a")?;
                if a.is_some() {
                    return Err(usage("--a est donnée deux fois"));
                }
                a = Some(parse_instant(v)?);
            }
            "--version" => {
                let v = read_j2(args, &mut i, "--version")?;
                if version.is_some() {
                    return Err(usage("--version est donnée deux fois"));
                }
                let n = v
                    .parse::<u64>()
                    .ok()
                    .filter(|n| *n > 0)
                    .ok_or_else(|| usage("--version attend un entier positif"))?;
                version = Some(CommitNumber(n));
            }
            v if v.starts_with("--") => {
                return Err(usage(format!("option inconnue « {} »", option_name(v))));
            }
            v => {
                if path.is_some() {
                    return Err(usage("show-config accepte un seul chemin"));
                }
                path = Some(
                    DataPath::parse(v)
                        .map_err(|e| usage(format!("chemin invalide : {e}")))?,
                );
                i += 1;
            }
        }
    }
    if a.is_some() && version.is_some() {
        return Err(usage(
            "--a et --version ne peuvent pas être utilisés ensemble",
        ));
    }
    Ok(CommandJ2::ShowConfigJ2 {
        id,
        path,
        a,
        version,
    })
}

fn parse_history_j2(args: &[String]) -> Result<CommandJ2, NorthError> {
    let (mut since, mut until, mut device, mut author, mut path, mut limit) =
        (None, None, None, None, None, None);
    let mut markers = false;
    let mut i = 0;
    while i < args.len() {
        let opt = args[i].as_str();
        if opt == "--marqueurs" {
            if markers {
                return Err(usage("--marqueurs est donné deux fois"));
            }
            markers = true;
            i += 1;
            continue;
        }
        let v = read_j2(args, &mut i, opt)?;
        match opt {
            "--depuis" => {
                if since.is_some() {
                    return Err(usage("--depuis est donné deux fois"));
                }
                since = Some(parse_instant(v)?);
            }
            "--jusqu-a" => {
                if until.is_some() {
                    return Err(usage("--jusqu-a est donné deux fois"));
                }
                until = Some(parse_instant(v)?);
            }
            "--equipement" => {
                if device.is_some() {
                    return Err(usage("--equipement est donné deux fois"));
                }
                device = Some(id_arg(v)?);
            }
            "--auteur" => singleton(&mut author, v, opt)?,
            "--chemin" => {
                if path.is_some() {
                    return Err(usage("--chemin est donné deux fois"));
                }
                path = Some(
                    DataPath::parse(v)
                        .map_err(|e| usage(format!("chemin invalide : {e}")))?,
                );
            }
            "--limite" => {
                if limit.is_some() {
                    return Err(usage("--limite est donné deux fois"));
                }
                let n = v
                    .parse::<usize>()
                    .ok()
                    .filter(|n| *n > 0)
                    .ok_or_else(|| usage("--limite attend un entier ≥ 1"))?;
                limit = Some(n);
            }
            _ => return Err(usage(format!("option inconnue « {} »", option_name(opt)))),
        }
    }
    if path.is_some() && device.is_none() {
        return Err(usage("--chemin exige --equipement"));
    }
    Ok(CommandJ2::HistoryJ2 {
        filter: HistoryFilter {
            since,
            until,
            device,
            author: author.map(str::to_owned),
            path,
            limit,
            markers,
        },
    })
}

fn parse_return_j2(args: &[String]) -> Result<CommandJ2, NorthError> {
    let raw = args
        .first()
        .ok_or_else(|| usage("retour exige un numéro de version"))?;
    let n = raw
        .parse::<u64>()
        .ok()
        .filter(|n| *n > 0)
        .ok_or_else(|| usage("retour attend un numéro entier positif"))?;
    let (mut devices, mut plan, mut message, mut author) = (Vec::new(), false, None, None);
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--equipement" => {
                let v = read_j2(args, &mut i, "--equipement")?;
                devices.push(id_arg(v)?);
            }
            "--plan" => {
                if plan {
                    return Err(usage("--plan est donné deux fois"));
                }
                plan = true;
                i += 1;
            }
            "--message" => {
                let v = read_j2(args, &mut i, "--message")?;
                singleton(&mut message, v, "--message")?;
            }
            "--auteur" => {
                let v = read_j2(args, &mut i, "--auteur")?;
                singleton(&mut author, v, "--auteur")?;
            }
            x => return Err(usage(format!("option inconnue « {} »", option_name(x)))),
        }
    }
    Ok(CommandJ2::Back {
        number_value: CommitNumber(n),
        devices,
        plan,
        message: message.map(str::to_owned),
        author: author.map(str::to_owned),
    })
}

fn parse_transaction_j2(args: &[String]) -> Result<CommandJ2, NorthError> {
    let sub = args
        .first()
        .ok_or_else(|| usage("transaction attend une sous-commande"))?
        .as_str();
    let rest = &args[1..];
    match sub {
        "plan" => {
            let mut i = 0;
            let (blocks, format) = parse_blocks(rest, &mut i, true)?;
            Ok(CommandJ2::TransactionPlan { blocks, format })
        }
        "appliquer" => {
            let mut blocks = Vec::new();
            let mut fingerprint = None;
            let mut message = None;
            let mut author = None;
            let mut confirmed = None;
            let mut persist = None;
            let mut i = 0;
            while i < rest.len() {
                let option = rest[i].clone();
                match option.as_str() {
                    "--equipement" => {
                        let name = read_j2(rest, &mut i, "--equipement")?;
                        blocks.push(DeviceBlock {
                            id: id_arg(name)?,
                            modifications: Vec::new(),
                        });
                    }
                    "--set" | "--delete" | "--fichier" => {
                        if blocks.is_empty() {
                            return Err(usage("une modification doit suivre --equipement"));
                        }
                        let opt = rest[i].clone();
                        let value = read_j2(rest, &mut i, &opt)?.to_owned();
                        let modification = match opt.as_str() {
                            "--set" => {
                                let p = position_equal_outside_predicate(&value)
                                    .ok_or_else(|| usage("--set attend <chemin>=<valeur>"))?;
                                let path = DataPath::parse(&value[..p]).map_err(|e| {
                                    usage(format!("chemin de --set invalide : {e}"))
                                })?;
                                Modification::Define {
                                    path,
                                    value: value[p + 1..].to_owned(),
                                }
                            }
                            "--delete" => Modification::Delete {
                                path: DataPath::parse(&value).map_err(|e| {
                                    usage(format!("chemin de --delete invalide : {e}"))
                                })?,
                            },
                            _ => Modification::File(PathBuf::from(value)),
                        };
                        if let Some(block) = blocks.last_mut() {
                            block.modifications.push(modification);
                        }
                    }
                    "--empreinte" => {
                        let v = read_j2(rest, &mut i, "--empreinte")?;
                        if fingerprint.is_some() {
                            return Err(usage("--empreinte est donnée deux fois"));
                        }
                        fingerprint = Some(
                            v.parse::<PlanFingerprint>()
                                .map_err(|e| NorthError::Transaction(Box::new(e)))?,
                        );
                    }
                    "--message" => {
                        let v = read_j2(rest, &mut i, "--message")?;
                        if message.replace(v.to_owned()).is_some() {
                            return Err(usage("--message est donnée deux fois"));
                        }
                    }
                    "--auteur" => {
                        let v = read_j2(rest, &mut i, "--auteur")?;
                        if author.replace(v.to_owned()).is_some() {
                            return Err(usage("--auteur est donnée deux fois"));
                        }
                    }
                    "--persist" => {
                        let v = read_j2(rest, &mut i, "--persist")?.to_owned();
                        if persist.is_some() {
                            return Err(usage("--persist est donnée deux fois"));
                        }
                        if v.len() > 64
                            || v.is_empty()
                            || !v
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                        {
                            return Err(usage(
                                "--persist attend 1 à 64 caractères alphanumériques, point, tiret ou souligné",
                            ));
                        }
                        persist = Some(v);
                    }
                    "--confirme" => {
                        if confirmed.is_some() {
                            return Err(usage("--confirme est donnée deux fois"));
                        }
                        i += 1;
                        if rest.get(i).is_some_and(|v| !v.starts_with("--")) {
                            confirmed =
                                Some(ConfirmedTimeout::Seconds(timeout_j2(&rest[i], "--confirme")?));
                            i += 1;
                        } else {
                            confirmed = Some(ConfirmedTimeout::DefaultValue);
                        }
                    }
                    _ => {
                        return Err(usage(format!(
                            "option inconnue « {} »",
                            option_name(&option)
                        )));
                    }
                }
            }
            if blocks.is_empty() {
                return Err(usage("au moins un bloc --equipement est nécessaire"));
            }
            if blocks.iter().any(|b| b.modifications.is_empty()) {
                return Err(usage(
                    "chaque bloc --equipement doit contenir une modification",
                ));
            }
            Ok(CommandJ2::TransactionApply {
                blocks,
                fingerprint,
                message,
                author,
                confirmed,
                persist,
            })
        }
        "confirmer" | "annuler" => {
            let mut id = None;
            let (mut persist_id, mut message, mut author) = (None, None, None);
            let mut i = 0;
            while i < rest.len() {
                let arg = rest[i].as_str();
                if arg == "--persist-id" || arg == "--message" || arg == "--auteur" {
                    i += 1;
                    let v = rest
                        .get(i)
                        .ok_or_else(|| usage(format!("l'option {arg} attend une valeur")))?;
                    if v.starts_with("--") {
                        return Err(usage(format!("l'option {arg} attend une valeur")));
                    }
                    let slot = match arg {
                        "--persist-id" => &mut persist_id,
                        "--message" => &mut message,
                        _ => &mut author,
                    };
                    if slot.replace(v.clone()).is_some() {
                        return Err(usage(format!("l'option {arg} est donnée deux fois")));
                    }
                    i += 1;
                } else if arg.starts_with("--") {
                    return Err(usage(format!("option inconnue « {} »", option_name(arg))));
                } else if id.is_none() {
                    id = Some(
                        arg.parse()
                            .map_err(|_| usage("identifiant de transaction invalide"))?,
                    );
                    i += 1;
                } else {
                    return Err(usage("argument inattendu pour transaction"));
                }
            }
            if sub == "annuler" && message.is_some() {
                return Err(usage("--message n'est pas autorisée avec annuler"));
            }
            if sub == "confirmer" {
                Ok(CommandJ2::TransactionConfirm {
                    id,
                    persist_id,
                    message,
                    author,
                })
            } else {
                Ok(CommandJ2::TransactionCancel {
                    id,
                    persist_id,
                    author,
                })
            }
        }
        "etat" => {
            if rest.len() > 1 {
                return Err(usage("transaction etat accepte au plus un identifiant"));
            }
            Ok(CommandJ2::TransactionState {
                id: rest
                    .first()
                    .map(|s| {
                        s.parse()
                            .map_err(|_| usage("identifiant de transaction invalide"))
                    })
                    .transpose()?,
            })
        }
        "reprendre" => {
            let (mut author, mut overwrite) = (None, false);
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--auteur" => {
                        if author.is_some() {
                            return Err(usage("--auteur est donnée deux fois"));
                        }
                        author = Some(read_j2(rest, &mut i, "--auteur")?.to_owned());
                    }
                    "--ecraser" => {
                        if overwrite {
                            return Err(usage("--ecraser est donné deux fois"));
                        }
                        overwrite = true;
                        i += 1;
                    }
                    x => return Err(usage(format!("option inconnue « {} »", option_name(x)))),
                }
            }
            Ok(CommandJ2::TransactionResume { author, overwrite })
        }
        _ => Err(usage(format!(
            "sous-commande transaction inconnue « {} »",
            option_name(sub)
        ))),
    }
}

/// Lit les options globales de J2 au début de `args` (celles de J1 aussi) et rend le reste.
///
/// # Erreurs
///
/// `NorthError::Usage` : valeur manquante ou mal écrite (entier ≥ 1), option donnée deux fois,
/// `--parallelism` hors de 1 à 1024. Le message nomme l'option, jamais la valeur.
///
/// ```no_run
/// use nos_north::commands::separate_globals_j2;
///
/// # fn exemple() -> Result<(), nos_north::errors::NorthError> {
/// let args: Vec<String> = ["--delai-decision", "60", "transaction", "etat"].map(String::from).to_vec();
/// let (globals, remains) = separate_globals_j2(&args)?;
/// assert_eq!(globals.decision_timeout.map(|d| d.as_secs()), Some(60));
/// assert_eq!(remains.len(), 2);
/// # Ok(()) }
/// ```
pub fn separate_globals_j2(args: &[String]) -> Result<(GlobalOptionsJ2, &[String]), NorthError> {
    let mut out = GlobalOptionsJ2::default();
    let mut i = 0;
    while i < args.len() {
        let opt = args[i].as_str();
        let slot = match opt {
            "--delai-preparation" => Some(&mut out.prepare_timeout),
            "--delai-decision" => Some(&mut out.decision_timeout),
            "--delai-confirmation" => Some(&mut out.confirmation_timeout),
            "--delai-verrou" => Some(&mut out.lock_timeout),
            _ => None,
        };
        if let Some(slot) = slot {
            if slot.is_some() {
                return Err(usage(format!("l'option {opt} est donnée deux fois")));
            }
            let value = args
                .get(i + 1)
                .ok_or_else(|| usage(format!("l'option {opt} attend une valeur")))?;
            let n = value
                .parse::<u64>()
                .map_err(|_| usage(format!("l'option {opt} attend un entier ≥ 1")))?;
            if n == 0 && opt != "--delai-verrou" {
                return Err(usage(format!("l'option {opt} attend un entier ≥ 1")));
            }
            *slot = Some(std::time::Duration::from_secs(n));
            i += 2;
            continue;
        }
        if opt == "--parallelisme" {
            if out.parallelism.is_some() {
                return Err(usage("l'option --parallelisme est donnée deux fois"));
            }
            let value = args
                .get(i + 1)
                .ok_or_else(|| usage("l'option --parallelisme attend une valeur"))?;
            let n = value
                .parse::<usize>()
                .map_err(|_| usage("l'option --parallelisme attend un entier de 1 à 1024"))?;
            if !(1..=1024).contains(&n) {
                return Err(usage(
                    "l'option --parallelisme attend un entier de 1 à 1024",
                ));
            }
            out.parallelism = Some(n);
            i += 2;
            continue;
        }
        if opt == "--metriques-fichier" {
            read_opt_path(args, &mut i, opt, &mut out.file_metrics)?;
            continue;
        }
        let (base, remains) = separate_globals(&args[i..])?;
        out.base = base;
        return Ok((out, &args[i + args[i..].len() - remains.len()..]));
    }
    Ok((out, &args[i..]))
}

/// Analyse une ligne **sans** les options globales : la grammaire de J2 (ci-dessus) d'abord ; une
/// commande de J1 sans option J2 est analysée par [`parse_arguments`] et rendue dans
/// `CommandJ2::J1`. Fonction pure.
///
/// # Erreurs
///
/// `NorthError::Usage` pour : bloc sans modification, modification avant tout `--device`,
/// `--confirmed` suivi d'une valeur qui n'est pas un entier ≥ 1, option inconnue (citée par son nom),
/// valeur manquante, `returned` sans numéro ou avec `0`, `history_log --path` sans `--device`,
/// `transaction` seul, instant mal écrit (le message cite la forme attendue), `--persist` hors de
/// `[A-Za-z0-9._-]{1,64}`. Aucune erreur ne recopie la valeur d'une option.
///
/// ```no_run
/// use nos_north::commands::{parse_arguments_j2, CommandJ2};
///
/// # fn exemple() -> Result<(), nos_north::errors::NorthError> {
/// let args: Vec<String> = ["transaction", "etat"].map(String::from).to_vec();
/// assert!(matches!(parse_arguments_j2(&args)?, CommandJ2::TransactionState { id: None }));
/// # Ok(()) }
/// ```
pub fn parse_arguments_j2(args: &[String]) -> Result<CommandJ2, NorthError> {
    if args.is_empty() {
        return Err(usage("commande manquante"));
    }
    if args[0] == "transaction" {
        return parse_transaction_j2(&args[1..]);
    }
    if args[0] == "retour" {
        return parse_return_j2(&args[1..]);
    }
    if args[0] == "equipement" && args.len() >= 3 {
        let id = id_arg(&args[1])?;
        match args[2].as_str() {
            "modifier" => return parse_modify_j2(id, &args[3..]),
            "identifiants" => return parse_credentials_j2(id, &args[3..]),
            "show-config" => return parse_show_j2(id, &args[3..]),
            _ => {}
        }
    }
    if args[0] == "historique"
        && args[1..].iter().any(|s| {
            matches!(
                s.as_str(),
                "--depuis" | "--jusqu-a" | "--auteur" | "--chemin"
            )
        })
    {
        return parse_history_j2(&args[1..]);
    }
    parse_arguments(args).map(CommandJ2::J1)
}

/// Lit un instant ISO 8601 **avec fuseau** : `2023-11-14T22:13:20Z`, `2023-11-14T23:13:20+01:00`,
/// `2023-11-14T22:13:20.250Z` (fraction de seconde facultative, au plus 3 chiffres retenus). Rend des
/// millisecondes Unix UTC. Refuse : date seule, forme `14/11/2023`, mois ou jour hors bornes,
/// chaîne vide, fuseau absent.
///
/// # Erreurs
///
/// `NorthError::Usage` : « instant invalide : attendu AAAA-MM-JJThh:mm:ss[.fff]Z ou ±hh:mm ».
///
/// ```no_run
/// use nos_north::commands::parse_instant;
/// use nos_store::engine::Timestamp;
///
/// assert_eq!(parse_instant("2023-11-14T22:13:20Z").ok(), Some(Timestamp(1_700_000_000_000)));
/// ```
pub fn parse_instant(text: &str) -> Result<Timestamp, NorthError> {
    let invalid = || usage("instant invalide : attendu AAAA-MM-JJThh:mm:ss[.fff]Z ou ±hh:mm");
    let (date, heure_tz) = text.split_once('T').ok_or_else(invalid)?;
    if date.len() != 10 {
        return Err(invalid());
    }
    let y = date[0..4].parse::<i64>().map_err(|_| invalid())?;
    let m = date[5..7].parse::<u32>().map_err(|_| invalid())?;
    let d = date[8..10].parse::<u32>().map_err(|_| invalid())?;
    if date.as_bytes().get(4) != Some(&b'-')
        || date.as_bytes().get(7) != Some(&b'-')
        || !(1..=12).contains(&m)
    {
        return Err(invalid());
    }
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let days = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if d == 0 || d > days[(m - 1) as usize] {
        return Err(invalid());
    }
    let (time, zone) = if let Some(h) = heure_tz.strip_suffix('Z') {
        (h, "Z")
    } else {
        let pos = heure_tz
            .char_indices()
            .skip(1)
            .find(|(_, c)| *c == '+' || *c == '-')
            .map(|(i, _)| i)
            .ok_or_else(invalid)?;
        (&heure_tz[..pos], &heure_tz[pos..])
    };
    let (hms, ms) = if let Some((h, f)) = time.split_once('.') {
        if f.is_empty() || f.len() > 3 || !f.bytes().all(|b| b.is_ascii_digit()) {
            return Err(invalid());
        }
        let mut f = f.to_owned();
        while f.len() < 3 {
            f.push('0');
        }
        (h, f.parse::<i64>().map_err(|_| invalid())?)
    } else {
        (time, 0)
    };
    let mut it = hms.split(':');
    let hh = it
        .next()
        .ok_or_else(invalid)?
        .parse::<i64>()
        .map_err(|_| invalid())?;
    let mm = it
        .next()
        .ok_or_else(invalid)?
        .parse::<i64>()
        .map_err(|_| invalid())?;
    let ss = it
        .next()
        .ok_or_else(invalid)?
        .parse::<i64>()
        .map_err(|_| invalid())?;
    if it.next().is_some() || hh > 23 || mm > 59 || ss > 59 {
        return Err(invalid());
    }
    let offset = if zone == "Z" {
        0
    } else {
        if zone.len() != 6 || zone.as_bytes()[3] != b':' {
            return Err(invalid());
        }
        let zh = zone[1..3].parse::<i64>().map_err(|_| invalid())?;
        let zm = zone[4..6].parse::<i64>().map_err(|_| invalid())?;
        if zh > 23 || zm > 59 {
            return Err(invalid());
        }
        let sign = if zone.starts_with('+') {
            1
        } else if zone.starts_with('-') {
            -1
        } else {
            return Err(invalid());
        };
        sign * (zh * 3600 + zm * 60)
    };
    let days = days_since_1970(y, m, d);
    let seconds = days
        .checked_mul(86400)
        .and_then(|v| v.checked_add(hh * 3600 + mm * 60 + ss - offset))
        .ok_or_else(invalid)?;
    let value = seconds
        .checked_mul(1000)
        .and_then(|v| v.checked_add(ms))
        .ok_or_else(invalid)?;
    u64::try_from(value).map(Timestamp).map_err(|_| invalid())
}

fn days_since_1970(y: i64, m: u32, d: u32) -> i64 {
    let y = y - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = i64::from(m) + if m > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// Texte de l'aide de J2 : celui de [`help`] suivi des lignes de grammaire J2 **telles qu'écrites**
/// dans la proposition (§7.1) et d'un exemple par famille.
///
/// ```no_run
/// assert!(nos_north::commands::help_j2().contains("transaction appliquer"));
/// ```
pub fn help_j2() -> String {
    let mut s = help();
    s.push_str("\nCommandes J2 :\n");
    s.push_str("nos-server [globales] transaction plan <bloc>... [--format texte|xml]\nnos-server [globales] transaction appliquer <bloc>... [--empreinte <hex>] [--message <texte>] [--auteur <nom>] [--confirme [<secondes>]] [--persist <jeton>]\nnos-server [globales] transaction confirmer [<id>] [--persist-id <jeton>] [--message <texte>] [--auteur <nom>]\nnos-server [globales] transaction annuler [<id>] [--persist-id <jeton>] [--auteur <nom>]\nnos-server [globales] transaction etat [<id>]\nnos-server [globales] transaction reprendre [--auteur <nom>] [--ecraser]\nnos-server [globales] equipement <id> modifier [--hote <a>] [--port <n>] [--profil <p>] [--empreinte-hote <e>] [--auteur <nom>]\nnos-server [globales] equipement <id> identifiants --var-utilisateur <VAR> --var-mot-de-passe <VAR> [--auteur <nom>]\nnos-server [globales] equipement <id> show-config [<chemin>] [--a <instant>] [--version <n>]\nnos-server [globales] historique [--equipement <id>] [--depuis <instant>] [--jusqu-a <instant>] [--auteur <nom>] [--chemin <chemin>] [--limite <n>] [--marqueurs]\nnos-server [globales] retour <numero> [--equipement <id>]... [--plan] [--message <texte>] [--auteur <nom>]\n<bloc> := --equipement <id> <modification>...        <instant> := ISO 8601 avec fuseau (ou Z)\n[globales de J2, lues avant la commande] --delai-preparation <s> --delai-decision <s> --delai-confirmation <s> --parallelisme <n> --delai-verrou <s> --metriques-fichier <chemin>\n\nExemples :\n  nos-server transaction plan --equipement r1 --set /ex-conf:conf/description=nouvelle\n  nos-server transaction appliquer --equipement r1 --set /ex-conf:conf/description=nouvelle\n  nos-server retour 12 --plan\n");
    s
}

/// Ligne de `transaction state` : `<id>  en waiting  jusqu'à <instant>  r1,r2` ou
/// `<id>  expirée  jusqu'à <instant>  r1,r2` (deux espaces entre colonnes, instant par
/// [`format_timestamp`]).
///
/// ```no_run
/// # fn exemple(c: &nos_txn::confirmed::ConfirmationInProgress) {
/// println!("{}", nos_north::commands::line_confirmation(c));
/// # }
/// ```
pub fn line_confirmation(_confirmation: &nos_txn::confirmed::ConfirmationInProgress) -> String {
    let c = _confirmation;
    let state = match c.state {
        nos_txn::confirmed::ConfirmationState::Expired => "expirée",
        _ => "en attente",
    };
    let eq = c
        .brand
        .devices
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "{}  {}  jusqu'à {}  {}",
        c.brand.id,
        state,
        format_timestamp(c.brand.until),
        eq
    )
}

/// Point d'entrée de J2 : comme [`execute`] (mêmes règles de sortie : résultats sur `output`, erreurs
/// et avertissements sur `errors` préfixés `error : ` / `warning : `, code de
/// [`NorthError::exit_code`]), pour la grammaire J2. Les commandes de J1 passent par
/// `CommandJ2::J1` et donnent **exactement** les mêmes sorties et codes que `execute`. Sorties
/// exactes de chaque commande : proposition §7.2 à §7.12.
///
/// ```no_run
/// use nos_north::commands::{execute_j2, TransactionsEngine};
///
/// # async fn exemple<M: TransactionsEngine>(engine: &M) {
/// let args: Vec<String> = ["transaction", "etat"].map(String::from).to_vec();
/// let (mut output, mut errors) = (std::io::stdout(), std::io::stderr());
/// let code = execute_j2(&args, engine, &mut output, &mut errors).await;
/// std::process::exit(i32::from(code.value()));
/// # }
/// ```
pub async fn execute_j2<M: TransactionsEngine, S: Write + ?Sized, E: Write + ?Sized>(
    args: &[String],
    engine: &M,
    output: &mut S,
    errors: &mut E,
) -> ExitCode {
    let (globals, remains) = match separate_globals_j2(args) {
        Ok(v) => v,
        Err(e) => return failure(errors, e),
    };
    let command = match parse_arguments_j2(remains) {
        Ok(c) => c,
        Err(e) => return failure(errors, e),
    };
    if matches!(command, CommandJ2::J1(_)) {
        return execute(remains, engine, output, errors).await;
    }
    let author_default = engine.author_by_default();
    match command {
        CommandJ2::J1(_) => ExitCode::Usage,
        CommandJ2::TransactionPlan { blocks, format } => {
            let mut targets = Vec::new();
            for b in blocks {
                let schema = match engine.models(&b.id).await {
                    Ok(s) => s,
                    Err(e) => return failure(errors, e),
                };
                let edition = match build_edition(&schema, &b.modifications) {
                    Ok(v) => v,
                    Err(e) => return failure(errors, e),
                };
                targets.push((b.id, ModificationTarget::Edition(edition)));
            }
            match engine.schedule_transaction(targets, None, None).await {
                Err(e) => transaction_j2_failure(errors, e),
                Ok(plan) => {
                    if plan.is_empty() {
                        let _ = writeln!(errors, "aucun changement");
                        return ExitCode::Success;
                    }
                    match format {
                        OutputFormat::Text => {
                            let _ = write!(output, "{}", plan.display());
                        }
                        OutputFormat::Xml => {
                            for eq in &plan.devices {
                                if !eq.plan.is_empty() {
                                    let _ = writeln!(
                                        output,
                                        "{}\t{}",
                                        eq.sequence.device,
                                        String::from_utf8_lossy(eq.plan.native())
                                    );
                                }
                            }
                        }
                    }
                    ExitCode::Success
                }
            }
        }
        CommandJ2::TransactionApply {
            blocks,
            fingerprint,
            message,
            author,
            confirmed,
            persist,
        } => {
            let mut targets = Vec::new();
            for b in blocks {
                let schema = match engine.models(&b.id).await {
                    Ok(s) => s,
                    Err(e) => return failure(errors, e),
                };
                let ed = match build_edition(&schema, &b.modifications) {
                    Ok(v) => v,
                    Err(e) => return failure(errors, e),
                };
                targets.push((b.id, ModificationTarget::Edition(ed)));
            }
            let duration = confirmed.map(|d| match d {
                ConfirmedTimeout::DefaultValue => globals
                    .confirmation_timeout
                    .unwrap_or(std::time::Duration::from_secs(600)),
                ConfirmedTimeout::Seconds(n) => std::time::Duration::from_secs(n),
            });
            let plan = match engine.schedule_transaction(targets, duration, persist).await {
                Ok(p) => p,
                Err(e) => return failure(errors, e),
            };
            if plan.is_empty() {
                let _ = writeln!(output, "aucun changement : rien n'a été envoyé");
                return ExitCode::Success;
            }
            let _ = write!(output, "{}", plan.display());
            match engine
                .apply_transaction(
                    &plan,
                    fingerprint,
                    message.as_deref().unwrap_or(""),
                    author.as_deref().unwrap_or(&author_default),
                )
                .await
            {
                Err(e) => transaction_j2_failure(errors, e),
                Ok(r) => display_transaction_report(output, r),
            }
        }
        CommandJ2::TransactionConfirm {
            id,
            persist_id,
            message,
            author,
        } => {
            match engine
                .confirm_transaction(
                    id,
                    persist_id.as_deref(),
                    message.as_deref(),
                    author.as_deref().unwrap_or(&author_default),
                )
                .await
            {
                Err(e) => failure(errors, e),
                Ok(r) => {
                    match r.outcome {
                        nos_txn::transaction::TransactionResult::WasApplied { version } => {
                            let _ = writeln!(
                                output,
                                "transaction {} : confirmée (version {})",
                                r.id, version
                            );
                        }
                        _ => {
                            let _ = writeln!(
                                output,
                                "transaction {} : aucune confirmation en attente",
                                r.id
                            );
                        }
                    }
                    ExitCode::Success
                }
            }
        }
        CommandJ2::TransactionCancel {
            id,
            persist_id,
            author,
        } => match engine
            .cancel_transaction(
                id,
                persist_id.as_deref(),
                author.as_deref().unwrap_or(&author_default),
            )
            .await
        {
            Err(e) => failure(errors, e),
            Ok(r) => {
                let _ = writeln!(output, "transaction {} : annulée", r.id);
                ExitCode::Success
            }
        },
        CommandJ2::TransactionState { id } => match engine.transaction_states().await {
            Err(e) => failure(errors, e),
            Ok(mut c) => {
                if let Some(id) = id {
                    c.retain(|v| v.brand.id == id);
                }
                if c.is_empty()
                    && let Some(id) = id
                {
                    return failure(
                        errors,
                        NorthError::Transaction(Box::new(TxnError::UnknownConfirmation {
                            transaction: Some(id),
                        })),
                    );
                }
                c.sort_by_key(|v| (v.brand.until, v.brand.id));
                if c.is_empty() {
                    let _ = writeln!(output, "aucune confirmation en attente");
                } else {
                    for v in &c {
                        let _ = writeln!(output, "{}", line_confirmation(v));
                    }
                }
                ExitCode::Success
            }
        },
        CommandJ2::TransactionResume { author, overwrite } => match engine
            .resume_transactions(author.as_deref().unwrap_or(&author_default), overwrite)
            .await
        {
            Err(e) => failure(errors, e),
            Ok(r) => {
                if let Some((_, device, difference)) = r.manual_changes.first() {
                    return failure(
                        errors,
                        NorthError::Transaction(Box::new(TxnError::ManualChangeDetected {
                            device: device.clone(),
                            difference: difference.clone(),
                        })),
                    );
                }
                if r.transactions.iter().any(|t| {
                    t.devices
                        .iter()
                        .any(|(_, issue)| *issue == nos_txn::transaction::IssueResumption::ToResolve)
                }) {
                    let _ = writeln!(
                        errors,
                        "avertissement : une transaction reste à résoudre ; lancer transaction reprendre"
                    );
                    return ExitCode::UnknownEffect;
                }
                if r.transactions.is_empty() {
                    let _ = writeln!(output, "aucune transaction à reprendre");
                }
                for t in r.transactions {
                    let _ = writeln!(
                        output,
                        "transaction {} : reprise (retour à la copie : {})",
                        t.id,
                        t.devices
                            .iter()
                            .map(|x| x.0.to_string())
                            .collect::<Vec<_>>()
                            .join(", ")
                    );
                }
                ExitCode::Success
            }
        },
        CommandJ2::ModifyDevice {
            id,
            host,
            port,
            profile,
            fingerprint_host,
            author,
        } => {
            let modification = nos_devices::inventory::DeviceModification {
                host,
                port,
                profile,
                fingerprint_host,
                identifiers: None,
            };
            match engine
                .modify_device(
                    &id,
                    modification,
                    author.as_deref().unwrap_or(&author_default),
                )
                .await
            {
                Err(e) => failure(errors, e),
                Ok(Some(n)) => {
                    let _ = writeln!(output, "{id} : modifié (commit {n})");
                    ExitCode::Success
                }
                Ok(None) => {
                    let _ = writeln!(output, "{id} : inchangé");
                    ExitCode::Success
                }
            }
        }
        CommandJ2::DeviceCredentials {
            id,
            var_user,
            var_password,
            author,
        } => match engine
            .record_credentials(
                &id,
                &var_user,
                &var_password,
                author.as_deref().unwrap_or(&author_default),
            )
            .await
        {
            Err(e) => failure(errors, e),
            Ok(_) => {
                let _ = writeln!(output, "{id} : identifiants enregistrés (chiffrés)");
                ExitCode::Success
            }
        },
        CommandJ2::ShowConfigJ2 {
            id,
            path,
            a,
            version,
        } => {
            let tree = if let Some(t) = a {
                match engine.read_config_a(&id, t).await {
                    Ok(Some(x)) => Some(x),
                    Ok(None) => {
                        let _ = writeln!(
                            errors,
                            "erreur : équipement {id} : aucune configuration à l'instant {}",
                            format_timestamp(t)
                        );
                        return ExitCode::UnknownDevice;
                    }
                    Err(e) => return failure(errors, e),
                }
            } else {
                match engine.read_config(&id, version).await {
                    Ok(x) => x,
                    Err(NorthError::Storage(boxed)) if version.is_some() => {
                        if let StorageError::UnknownCommit { number_value } = boxed.as_ref() {
                            return failure(errors, usage(format!("version {number_value} inconnue")));
                        }
                        return failure(errors, NorthError::Storage(boxed));
                    }
                    Err(e) => return failure(errors, e),
                }
            };
            match tree {
                None => failure(
                    errors,
                    usage(format!(
                        "version {} inconnue",
                        version.unwrap_or(CommitNumber(0))
                    )),
                ),
                Some(tree) => {
                    let tree = if let Some(cur_path) = path {
                        if tree.obtain(&cur_path).is_none() {
                            return failure(errors, usage(format!("chemin {cur_path} inconnu pour {id}")));
                        }
                        tree.extract(&[cur_path])
                    } else {
                        tree
                    };
                    let xml = encoder_xml(
                        &tree,
                        &EncodingOptions {
                            indentation: Some(2),
                            ..EncodingOptions::default()
                        },
                    );
                    let _ = writeln!(output, "{xml}");
                    ExitCode::Success
                }
            }
        }
        CommandJ2::HistoryJ2 { filter } => {
            exec_history_j2(engine, output, errors, filter).await
        }
        CommandJ2::Back {
            number_value,
            devices,
            plan,
            message,
            author,
        } => {
            let prep = match engine.prepare_return(number_value, &devices).await {
                Ok(p) => p,
                Err(NorthError::Storage(e)) if !devices.is_empty() => {
                    if let StorageError::RollbackImpossible { device, .. } = e.as_ref() {
                        return failure(
                            errors,
                            usage(format!(
                                "équipement {device} ne peut pas être retourné à la version {number_value}"
                            )),
                        );
                    }
                    return failure(errors, NorthError::Storage(e));
                }
                Err(e) => return failure(errors, e),
            };
            if prep.blocks.is_empty() {
                return failure(
                    errors,
                    usage(format!("aucune configuration à la version {number_value}")),
                );
            }
            let targets = prep
                .blocks
                .iter()
                .map(|c| {
                    (
                        c.device.clone(),
                        ModificationTarget::Wanted(c.target.clone()),
                    )
                })
                .collect();
            let p = match engine.schedule_transaction(targets, None, None).await {
                Ok(p) => p,
                Err(e) => return failure(errors, e),
            };
            let _ = write!(output, "{}", p.display());
            for (eq, reason) in &prep.ignored_fields {
                let _ = writeln!(output, "{eq} : ignoré ({reason})");
            }
            if plan {
                return ExitCode::Success;
            }
            match engine
                .apply_transaction(
                    &p,
                    None,
                    message
                        .as_deref()
                        .unwrap_or(&format!("retour vers la version {number_value}")),
                    author.as_deref().unwrap_or(&author_default),
                )
                .await
            {
                Err(e) => failure(errors, e),
                Ok(r) => display_transaction_report(output, r),
            }
        }
    }
}

fn display_transaction_report<W: Write + ?Sized>(
    output: &mut W,
    r: nos_txn::transaction::TransactionReport,
) -> ExitCode {
    use nos_txn::transaction::TransactionResult;
    match r.outcome {
        TransactionResult::NothingToDo => {
            let _ = writeln!(output, "aucun changement : rien n'a été envoyé");
        }
        TransactionResult::WasApplied { version } => {
            let _ = writeln!(
                output,
                "transaction {} : appliquée (version {} ; {} équipement(s))",
                r.id,
                version,
                r.devices.len()
            );
            for e in r.devices {
                let _ = writeln!(output, "{e} : appliqué");
            }
        }
        TransactionResult::Waiting {
            until,
            persist_id,
        } => {
            let _ = writeln!(
                output,
                "transaction {} : en attente de confirmation jusqu'à {} (jeton {} ; {} équipement(s))",
                r.id,
                format_timestamp(until),
                persist_id,
                r.devices.len()
            );
        }
    }
    ExitCode::Success
}

async fn exec_history_j2<M: TransactionsEngine, S: Write + ?Sized, E: Write + ?Sized>(
    engine: &M,
    output: &mut S,
    errors: &mut E,
    filter: HistoryFilter,
) -> ExitCode {
    if filter.path.is_some() {
        let lines = match engine.history_of_path(&filter).await {
            Ok(v) => v,
            Err(e) => return failure(errors, e),
        };
        for l in lines {
            let nature = match l.nature {
                ChangeNature::Creation => "création",
                ChangeNature::Modification => "modification",
                ChangeNature::Deletion => "suppression",
            };
            let _ = writeln!(
                output,
                "commit {}  {}  {}  {}",
                l.commit.number_value,
                nature,
                l.commit.author,
                format_timestamp(l.commit.timestamp)
            );
        }
        return ExitCode::Success;
    }
    let mut search = filter.clone();
    search.device = None;
    let mut commits = match engine.log_filter(&search).await {
        Ok(v) => v,
        Err(e) => return failure(errors, e),
    };
    if filter.device.is_none() && !filter.markers {
        commits.retain(|c| !is_commit_marker(&c.message));
    }
    if let Some(n) = filter.limit {
        commits.truncate(n);
    }
    for c in commits {
        let _ = writeln!(output, "{}", line_history(&c));
    }
    ExitCode::Success
}

// ---------------------------------------------------------------------------------------------
// J3 (WP302) : commandes de service, implémentées dans ce paquet.
// Sorties exactes : proposition WP302 §9.
// ---------------------------------------------------------------------------------------------

/// Ce que demande une commande de service qui calcule ou applique. Le moteur (WP323) lit le XML des
/// données d'instance, trouve la clé, construit l'`IdInstance` et l'opération (`Create`, `Modify`,
/// `Delete`), la vue de données et les configs gardées, puis appelle `CycleServices`.
///
/// `Debug` est **manuel** : jamais le contenu du XML (il peut contenir des valeurs de config).
///
/// ```
/// use nos_north::commands::ServiceRequest;
///
/// let d = ServiceRequest::Delete { point: "vpn-p1".to_owned(), key: "v1".to_owned() };
/// assert!(matches!(d, ServiceRequest::Delete { .. }));
/// ```
#[derive(Clone, PartialEq, Eq)]
pub enum ServiceRequest {
    /// `service create` : `data_xml` est le XML d'**une** entrée de la liste du point de service.
    Create {
        /// Point de service.
        point: String,
        /// XML des données de l'instance (contenu du fichier `--file`).
        data_xml: String,
    },
    /// `service modify` : `data_xml` **remplace** les données de l'instance (sa clé doit être `key`).
    Modify {
        /// Point de service.
        point: String,
        /// Valeur de la clé de l'instance.
        key: String,
        /// XML des nouvelles données de l'instance.
        data_xml: String,
    },
    /// `service delete`.
    Delete {
        /// Point de service.
        point: String,
        /// Valeur de la clé de l'instance.
        key: String,
    },
    /// `service re-deploy`.
    Redeploy {
        /// Point de service.
        point: String,
        /// Valeur de la clé de l'instance.
        key: String,
    },
}

impl std::fmt::Debug for ServiceRequest {
    /// Genre, point et clé seulement.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ServiceRequest::Create { point, data_xml } => {
                write!(f, "Creer({point}, {} octets)", data_xml.len())
            }
            ServiceRequest::Modify {
                point,
                key,
                data_xml,
            } => write!(f, "Modifier({point}, {key}, {} octets)", data_xml.len()),
            ServiceRequest::Delete { point, key } => write!(f, "Supprimer({point}, {key})"),
            ServiceRequest::Redeploy { point, key } => write!(f, "Redeployer({point}, {key})"),
        }
    }
}

/// Un point de service et ses instances, pour `service list_entries`.
///
/// ```
/// use nos_north::commands::ServicePointList;
///
/// let p = ServicePointList { point: "vpn-p1".to_owned(), instances: vec!["v1".to_owned()] };
/// assert_eq!(p.instances.len(), 1);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServicePointList {
    /// Nom du point.
    pub point: String,
    /// Valeurs de clé des instances (la commande les trie).
    pub instances: Vec<String>,
}

/// État d'un paquet chargé au démarrage, pour `service list_entries` (WP323).
///
/// ```
/// use nos_north::commands::PackageState;
///
/// let p = PackageState { name: "l3vpn".to_owned(), error: None };
/// assert!(p.error.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageState {
    /// Nom du paquet.
    pub name: String,
    /// `None` : chargé ; `Some(reason)` : en erreur.
    pub error: Option<String>,
}

/// Réponse de `list_services`.
///
/// ```
/// use nos_north::commands::ServiceList;
///
/// assert!(ServiceList::default().points.is_empty());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ServiceList {
    /// Points de service enregistrés.
    pub points: Vec<ServicePointList>,
    /// Paquets connus.
    pub packages: Vec<PackageState>,
}

/// Résultat d'un calcul de service (aucune application).
///
/// `text` est la prévisualisation déjà mise en forme par le moteur (`make_preview`, dans le format
/// demandé) ; la commande l'écrit **telle quelle**. `fingerprint` : celle du `PlanTransaction`
/// (`None` quand aucun équipement n'a de différence). `empty` : aucun équipement n'a de différence.
/// `memory_modified` : la mémoire de service changerait malgré un plan vide.
///
/// ```
/// use nos_north::commands::ServiceProject;
///
/// let p = ServiceProject { text: "aucun changement\n".to_owned(), fingerprint: None, empty: true, memory_modified: false };
/// assert!(p.empty);
/// ```
#[derive(Clone)]
pub struct ServiceProject {
    /// Texte de la prévisualisation.
    pub text: String,
    /// Empreinte du plan de transaction.
    pub fingerprint: Option<PlanFingerprint>,
    /// Plan sans équipement touché.
    pub empty: bool,
    /// La mémoire changerait.
    pub memory_modified: bool,
}

impl std::fmt::Debug for ServiceProject {
    /// Tailles et drapeaux seulement (le texte peut contenir de la config).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProjetService")
            .field("texte", &self.text.len())
            .field("empreinte", &self.fingerprint.is_some())
            .field("vide", &self.empty)
            .field("memoire_modifiee", &self.memory_modified)
            .finish()
    }
}

/// Résultat d'une application de service.
///
/// `version` : numéro du commit final du magasin (`None` : rien n'a été écrit).
///
/// ```
/// use nos_north::commands::ServiceReport;
///
/// let r = ServiceReport { version: None, devices: vec![] };
/// assert!(r.devices.is_empty());
/// ```
#[derive(Debug, Clone)]
pub struct ServiceReport {
    /// Commit final.
    pub version: Option<CommitNumber>,
    /// Équipements touchés, triés.
    pub devices: Vec<DeviceId>,
}

/// Une commande `service ...`.
///
/// `plan` / `format` / `meta_data` : `plan` vrai = calcul seul ; `format` vaut `Native` par défaut
/// (aussi sans `--plan`) ; `--format` sans `--plan` est refusé à l'analyse.
///
/// ```
/// use nos_north::commands::ServiceCommand;
///
/// assert!(matches!(ServiceCommand::Enumerate, ServiceCommand::Enumerate));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceCommand {
    /// `service list_entries`.
    Enumerate,
    /// `service create <point> --file <f> ...`.
    Create {
        /// Point de service.
        point: String,
        /// Fichier XML des données de l'instance.
        file: PathBuf,
        /// Calcul seul.
        plan: bool,
        /// Format de la prévisualisation.
        format: nos_services::preview::PreviewFormat,
        /// Compteurs et pointeurs arrière.
        meta_data: bool,
        /// Empreinte vue par l'utilisateur.
        fingerprint: Option<PlanFingerprint>,
        /// Message du commit.
        message: Option<String>,
        /// Auteur ; `None` : `Engine::author_by_default`.
        author: Option<String>,
    },
    /// `service modify <point> <key> --file <f> ...`.
    Modify {
        /// Point de service.
        point: String,
        /// Clé de l'instance.
        key: String,
        /// Fichier XML des nouvelles données.
        file: PathBuf,
        /// Calcul seul.
        plan: bool,
        /// Format de la prévisualisation.
        format: nos_services::preview::PreviewFormat,
        /// Compteurs et pointeurs arrière.
        meta_data: bool,
        /// Empreinte vue par l'utilisateur.
        fingerprint: Option<PlanFingerprint>,
        /// Message du commit.
        message: Option<String>,
        /// Auteur.
        author: Option<String>,
    },
    /// `service delete <point> <key> ...`.
    Delete {
        /// Point de service.
        point: String,
        /// Clé de l'instance.
        key: String,
        /// Calcul seul.
        plan: bool,
        /// Format de la prévisualisation.
        format: nos_services::preview::PreviewFormat,
        /// Compteurs et pointeurs arrière.
        meta_data: bool,
        /// Empreinte vue par l'utilisateur.
        fingerprint: Option<PlanFingerprint>,
        /// Message du commit.
        message: Option<String>,
        /// Auteur.
        author: Option<String>,
    },
    /// `service re-deploy <point> <key> ...` (pas d'`--fingerprint`).
    Redeploy {
        /// Point de service.
        point: String,
        /// Clé de l'instance.
        key: String,
        /// Calcul seul.
        plan: bool,
        /// Format de la prévisualisation.
        format: nos_services::preview::PreviewFormat,
        /// Compteurs et pointeurs arrière.
        meta_data: bool,
        /// Message du commit.
        message: Option<String>,
        /// Auteur.
        author: Option<String>,
    },
    /// `service check-sync <point> <key>` (contrôle profond : relit les équipements).
    VerifySync {
        /// Point de service.
        point: String,
        /// Clé de l'instance.
        key: String,
    },
    /// `service get-modifications <point> <key> [--inverse] [--format cli|xml]`.
    Modifications {
        /// Point de service.
        point: String,
        /// Clé de l'instance.
        key: String,
        /// Vue inverse.
        inverse: bool,
        /// `cli` (défaut) ou `xml`.
        format: nos_services::preview::FormatModifications,
    },
}

struct OptionsExecutionService {
    plan: bool,
    format: nos_services::preview::PreviewFormat,
    meta_data: bool,
    fingerprint: Option<PlanFingerprint>,
    message: Option<String>,
    author: Option<String>,
    displayed_key: Option<String>,
}

/// Ce que les commandes `service ...` demandent en plus de [`Engine`] (supertrait : tout moteur de J1
/// reste un moteur de J1). Mêmes règles que `Engine` : futures `Send`, le moteur possède l'horloge,
/// aucun secret dans les erreurs, erreurs rangées explicitement dans `NorthError` (`Service`,
/// `Transaction`, `Io`…). Rien d'autre n'est ajouté par WP322.
///
/// ```no_run
/// use nos_north::commands::ServicesEngine;
///
/// # async fn exemple<M: ServicesEngine>(m: &M) -> Result<(), nos_north::errors::NorthError> {
/// for p in m.list_services().await?.points {
///     println!("{}", p.point);
/// }
/// # Ok(()) }
/// ```
pub trait ServicesEngine: Engine {
    /// Points de service, instances (valeurs de clé) et paquets.
    fn list_services(&self) -> impl Future<Output = Result<ServiceList, NorthError>> + Send;

    /// Calcule la demande (`CycleServices::compute`, `schedule`, `make_preview` dans `format`).
    /// **Aucune connexion, aucune écriture.** Le plan de `Redeploy` vide est une réussite.
    fn compute_service(
        &self,
        request: &ServiceRequest,
        format: nos_services::preview::PreviewFormat,
        meta_data: bool,
    ) -> impl Future<Output = Result<ServiceProject, NorthError>> + Send;

    /// Recalcule la même demande puis l'applique avec `fingerprint` comme empreinte attendue
    /// (`CycleServices::apply`) ; la mémoire de service est remplacée par celle du résultat.
    fn apply_service(
        &self,
        request: &ServiceRequest,
        fingerprint: Option<PlanFingerprint>,
        message: &str,
        author: &str,
    ) -> impl Future<Output = Result<ServiceReport, NorthError>> + Send;

    /// `verify_sync` avec les configs **relues** des équipements de l'instance (lecture seule).
    fn verify_service_sync(
        &self,
        point: &str,
        key: &str,
    ) -> impl Future<Output = Result<nos_services::redeployment::ServiceSyncState, NorthError>> + Send;

    /// `ServiceMemory::modifications` (ou `inverse_modifications`) mises en forme par
    /// `render_changes`.
    fn modifications_service(
        &self,
        point: &str,
        key: &str,
        inverse: bool,
        format: nos_services::preview::FormatModifications,
    ) -> impl Future<Output = Result<String, NorthError>> + Send;
}

/// `true` si, après les options globales de J2, la première commande est `service`, **ou** `help`,
/// `--help`, `-h` (l'aide de J3 est un sur-ensemble de celle de J2 : `help_services`). Sert au
/// branchement de `nos-server` (vrai → [`execute_services`], le reste → `execute_j2`).
/// Fonction écrite.
///
/// ```
/// use nos_north::commands::is_service_command;
///
/// let args: Vec<String> = ["service", "lister"].map(String::from).to_vec();
/// assert!(is_service_command(&args));
/// let help: Vec<String> = ["help"].map(String::from).to_vec();
/// assert!(is_service_command(&help));
/// ```
pub fn is_service_command(args: &[String]) -> bool {
    match separate_globals_j2(args) {
        Ok((_, remains)) => matches!(
            remains.first().map(String::as_str),
            Some("service" | "aide" | "--help" | "-h")
        ),
        Err(_) => false,
    }
}

/// Texte de l'aide de J3 : celui de [`help_j2`] suivi des sept lignes de grammaire `service ...`
/// **telles qu'écrites** dans la proposition (§9.1).
///
/// ```no_run
/// assert!(nos_north::commands::help_services().contains("service re-deploy"));
/// ```
pub fn help_services() -> String {
    format!(
        "{}Commandes J3 :\n{}\n",
        help_j2(),
        [
            "nos-server [globales] service lister",
            "nos-server [globales] service creer <point> --fichier <donnees.xml> [--plan [--format natif|xml|diff]] [--meta-donnees] [--empreinte <hex>] [--message <texte>] [--auteur <nom>]",
            "nos-server [globales] service modifier <point> <cle> --fichier <donnees.xml> [--plan [--format natif|xml|diff]] [--meta-donnees] [--empreinte <hex>] [--message <texte>] [--auteur <nom>]",
            "nos-server [globales] service delete <point> <cle> [--plan [--format natif|xml|diff]] [--meta-donnees] [--empreinte <hex>] [--message <texte>] [--auteur <nom>]",
            "nos-server [globales] service re-deploy <point> <cle> [--plan [--format natif|xml|diff]] [--meta-donnees] [--message <texte>] [--auteur <nom>]",
            "nos-server [globales] service check-sync <point> <cle>",
            "nos-server [globales] service get-modifications <point> <cle> [--inverse] [--format cli|xml]",
        ]
        .join("\n")
    )
}

/// Analyse une ligne `service ...` **sans** les options globales. Fonction pure. Règles : proposition
/// §9.2 (celles de J1 : valeur d'option = argument suivant, option inconnue nommée sans sa valeur,
/// option répétée, valeur manquante, argument en trop).
///
/// # Erreurs
///
/// `NorthError::Usage` ; `--fingerprint` mal formée : `NorthError::Transaction(InvalidFingerprint)` (comme
/// J1). Aucune erreur ne recopie la valeur d'une option.
///
/// ```no_run
/// use nos_north::commands::{parse_arguments_services, ServiceCommand};
///
/// # fn exemple() -> Result<(), nos_north::errors::NorthError> {
/// let args: Vec<String> = ["service", "lister"].map(String::from).to_vec();
/// assert_eq!(parse_arguments_services(&args)?, ServiceCommand::Enumerate);
/// # Ok(()) }
/// ```
pub fn parse_arguments_services(args: &[String]) -> Result<ServiceCommand, NorthError> {
    use nos_services::preview::{FormatModifications, PreviewFormat};

    let remains = if args.first().is_some_and(|a| a == "service") {
        &args[1..]
    } else {
        args
    };
    let Some(sous_commande) = remains.first().map(String::as_str) else {
        return Err(usage("sous-commande manquante après service"));
    };
    let positional = match sous_commande {
        "lister" => 0,
        "creer" => 1,
        "modifier" | "delete" | "re-deploy" | "check-sync" | "get-modifications" => 2,
        other => {
            return Err(usage(format!(
                "sous-commande inconnue « {} »",
                option_name(other)
            )));
        }
    };
    if remains.len() < 1 + positional {
        let name = match (sous_commande, remains.len().saturating_sub(1)) {
            ("creer", _) => "<point>",
            (_, 0) => "<point>",
            _ => "<cle>",
        };
        return Err(usage(format!(
            "l'argument {name} est manquant pour service {sous_commande}"
        )));
    }
    for (offset, name) in (1..=positional).zip(["<point>", "<cle>"]) {
        if remains[offset].starts_with('-') {
            return Err(usage(format!(
                "l'argument {name} est manquant pour service {sous_commande}"
            )));
        }
    }
    let point = (positional > 0).then(|| remains[1].clone());
    let key = (positional > 1).then(|| remains[2].clone());
    let mut file: Option<PathBuf> = None;
    let mut plan = false;
    let mut format_preview = PreviewFormat::Native;
    let mut meta_data = false;
    let mut fingerprint = None;
    let mut message = None;
    let mut author = None;
    let mut inverse = false;
    let mut format_modifications = FormatModifications::Cli;
    let mut seen_items = std::collections::HashSet::new();
    let command_has_plan = matches!(
        sous_commande,
        "creer" | "modifier" | "delete" | "re-deploy"
    );
    let mut i = 1 + positional;
    while i < remains.len() {
        let option = remains[i].as_str();
        if !option.starts_with('-') {
            return Err(usage(format!(
                "argument inattendu pour la commande service {sous_commande}"
            )));
        }
        let known_entry = match option {
            "--fichier" => matches!(sous_commande, "creer" | "modifier"),
            "--plan" | "--meta-donnees" => command_has_plan,
            "--format" => command_has_plan || sous_commande == "get-modifications",
            "--empreinte" => matches!(sous_commande, "creer" | "modifier" | "delete"),
            "--message" | "--auteur" => command_has_plan,
            "--inverse" => sous_commande == "get-modifications",
            _ => false,
        };
        if !known_entry {
            return Err(usage(format!(
                "option inconnue « {} » pour la commande service {sous_commande}",
                option_name(option)
            )));
        }
        if option == "--meta-donnees" || option == "--plan" || option == "--inverse" {
            if !seen_items.insert(option.to_owned()) {
                return Err(usage(format!("l'option {option} est donnée deux fois")));
            }
            match option {
                "--meta-donnees" => meta_data = true,
                "--plan" => plan = true,
                "--inverse" => inverse = true,
                _ => {}
            }
            i += 1;
            continue;
        }
        if !seen_items.insert(option.to_owned()) {
            return Err(usage(format!("l'option {option} est donnée deux fois")));
        }
        let value = remains
            .get(i + 1)
            .ok_or_else(|| usage(format!("l'option {option} attend une valeur")))?;
        match option {
            "--fichier" => file = Some(PathBuf::from(value)),
            "--message" => message = Some(value.clone()),
            "--auteur" => author = Some(value.clone()),
            "--empreinte" => {
                fingerprint = Some(value.parse::<PlanFingerprint>().map_err(|_| {
                    NorthError::Transaction(Box::new(TxnError::InvalidFingerprint {
                        text: "valeur masquée".to_owned(),
                        reason: "format hexadecimal invalide".to_owned(),
                    }))
                })?);
            }
            "--format" if sous_commande == "get-modifications" => {
                format_modifications = match value.as_str() {
                    "cli" => FormatModifications::Cli,
                    "xml" => FormatModifications::Xml,
                    _ => {
                        return Err(usage(
                            "format de get-modifications invalide ; choix : cli, xml",
                        ));
                    }
                };
            }
            "--format" => {
                format_preview = match value.as_str() {
                    "natif" => PreviewFormat::Native,
                    "xml" => PreviewFormat::Xml,
                    "diff" => PreviewFormat::Diff,
                    _ => {
                        return Err(usage(
                            "format de prévisualisation invalide ; choix : natif, xml, diff",
                        ));
                    }
                };
            }
            _ => {}
        }
        i += 2;
    }
    if matches!(sous_commande, "creer" | "modifier") && file.is_none() {
        return Err(usage(format!(
            "l'option --fichier est obligatoire pour service {sous_commande}"
        )));
    }
    if seen_items.contains("--format") && command_has_plan && !plan {
        return Err(usage("--format demande --plan"));
    }
    if plan && fingerprint.is_some() {
        return Err(usage("--empreinte est incompatible avec --plan"));
    }
    let (point, key) = (point.unwrap_or_default(), key.unwrap_or_default());
    Ok(match sous_commande {
        "lister" => ServiceCommand::Enumerate,
        "creer" => ServiceCommand::Create {
            point,
            file: file.unwrap_or_default(),
            plan,
            format: format_preview,
            meta_data,
            fingerprint,
            message,
            author,
        },
        "modifier" => ServiceCommand::Modify {
            point,
            key,
            file: file.unwrap_or_default(),
            plan,
            format: format_preview,
            meta_data,
            fingerprint,
            message,
            author,
        },
        "delete" => ServiceCommand::Delete {
            point,
            key,
            plan,
            format: format_preview,
            meta_data,
            fingerprint,
            message,
            author,
        },
        "re-deploy" => ServiceCommand::Redeploy {
            point,
            key,
            plan,
            format: format_preview,
            meta_data,
            message,
            author,
        },
        "check-sync" => ServiceCommand::VerifySync { point, key },
        "get-modifications" => ServiceCommand::Modifications {
            point,
            key,
            inverse,
            format: format_modifications,
        },
        _ => Err(usage(format!("sous-commande inconnue « {sous_commande} »")))?,
    })
}

/// Point d'entrée de J3 : comme [`execute_j2`] pour les commandes `service ...` (résultats sur
/// `output`, erreurs préfixées `error : ` sur `errors`, code de `NorthError::exit_code`). Les
/// commandes qui ne sont pas des commandes de service sont déléguées à [`execute`] (J1), sauf `help`
/// qui rend [`help_services`]. Avec `--plan`, **uniquement** le calcul ; sans `--plan`, calcul,
/// affichage du plan, puis application avec l'empreinte du plan affiché (ou `--fingerprint`).
/// Sorties exactes : proposition §9.3.
///
/// ```no_run
/// use nos_north::commands::{execute_services, ServicesEngine};
///
/// # async fn exemple<M: ServicesEngine>(engine: &M) {
/// let args: Vec<String> = ["service", "lister"].map(String::from).to_vec();
/// let (mut output, mut errors) = (std::io::stdout(), std::io::stderr());
/// let code = execute_services(&args, engine, &mut output, &mut errors).await;
/// std::process::exit(i32::from(code.value()));
/// # }
/// ```
pub async fn execute_services<M: ServicesEngine, S: Write + ?Sized, E: Write + ?Sized>(
    args: &[String],
    engine: &M,
    output: &mut S,
    errors: &mut E,
) -> ExitCode {
    let (globals, remains) = match separate_globals_j2(args) {
        Ok(outcome) => outcome,
        Err(error) => return failure(errors, error),
    };
    if matches!(
        remains.first().map(String::as_str),
        Some("aide" | "--help" | "-h")
    ) {
        let _ = write!(output, "{}", help_services());
        return ExitCode::Success;
    }
    if remains.first().map(String::as_str) != Some("service") {
        return execute(remains, engine, output, errors).await;
    }
    if globals.prepare_timeout.is_some()
        || globals.decision_timeout.is_some()
        || globals.confirmation_timeout.is_some()
        || globals.lock_timeout.is_some()
        || globals.parallelism.is_some()
        || globals.file_metrics.is_some()
    {
        return failure(
            errors,
            usage(
                "les options globales J2 (--delai-*, --parallelisme, --metriques-fichier) ne sont pas prises en charge par les commandes service",
            ),
        );
    }
    let command = match parse_arguments_services(remains) {
        Ok(command) => command,
        Err(error) => return failure(errors, error),
    };
    match command {
        ServiceCommand::Enumerate => match engine.list_services().await {
            Err(error) => service_failure(errors, error),
            Ok(mut list) => {
                list.points.sort_by(|a, b| a.point.cmp(&b.point));
                for mut point in list.points {
                    point.instances.sort();
                    let _ = writeln!(output, "point {}", point.point);
                    for key in point.instances {
                        let _ = writeln!(output, "  {key}");
                    }
                }
                list.packages.sort_by(|a, b| a.name.cmp(&b.name));
                for package in list.packages {
                    match package.error {
                        Some(reason) => {
                            let _ = writeln!(output, "paquet {} : erreur : {reason}", package.name);
                        }
                        None => {
                            let _ = writeln!(output, "paquet {} : ok", package.name);
                        }
                    }
                }
                ExitCode::Success
            }
        },
        ServiceCommand::VerifySync { point, key } => match engine
            .verify_service_sync(&point, &key)
            .await
        {
            Err(error) => service_failure(errors, error),
            Ok(nos_services::redeployment::ServiceSyncState::Synced) => {
                let _ = writeln!(output, "synchronise");
                ExitCode::Success
            }
            Ok(nos_services::redeployment::ServiceSyncState::NotSynced { mut drifts }) => {
                drifts.sort_by(|a, b| {
                    a.device
                        .cmp(&b.device)
                        .then_with(|| a.path.to_string().cmp(&b.path.to_string()))
                });
                let _ = writeln!(output, "ecart");
                for drift in drifts {
                    let expected = escape_controls(drift.expected.as_deref().unwrap_or("absent"));
                    let found = escape_controls(drift.found.as_deref().unwrap_or("absent"));
                    let _ = writeln!(
                        output,
                        "{}  {}  attendu {}  trouvé {}",
                        drift.device, drift.path, expected, found
                    );
                }
                ExitCode::Drift
            }
        },
        ServiceCommand::Modifications {
            point,
            key,
            inverse,
            format,
        } => match engine
            .modifications_service(&point, &key, inverse, format)
            .await
        {
            Ok(text) => {
                let _ = write!(output, "{text}");
                ExitCode::Success
            }
            Err(error) => service_failure(errors, error),
        },
        command => {
            let options = match &command {
                ServiceCommand::Create {
                    plan,
                    format,
                    meta_data,
                    fingerprint,
                    message,
                    author,
                    ..
                }
                | ServiceCommand::Modify {
                    plan,
                    format,
                    meta_data,
                    fingerprint,
                    message,
                    author,
                    ..
                }
                | ServiceCommand::Delete {
                    plan,
                    format,
                    meta_data,
                    fingerprint,
                    message,
                    author,
                    ..
                } => OptionsExecutionService {
                    plan: *plan,
                    format: *format,
                    meta_data: *meta_data,
                    fingerprint: *fingerprint,
                    message: message.clone(),
                    author: author.clone(),
                    displayed_key: match &command {
                        ServiceCommand::Modify { key, .. }
                        | ServiceCommand::Delete { key, .. } => Some(key.clone()),
                        _ => None,
                    },
                },
                ServiceCommand::Redeploy {
                    plan,
                    format,
                    meta_data,
                    message,
                    author,
                    key,
                    ..
                } => OptionsExecutionService {
                    plan: *plan,
                    format: *format,
                    meta_data: *meta_data,
                    fingerprint: None,
                    message: message.clone(),
                    author: author.clone(),
                    displayed_key: Some(key.clone()),
                },
                _ => return failure(errors, usage("commande service invalide")),
            };
            let request = match command {
                ServiceCommand::Create { point, file, .. } => {
                    let data_xml = match read_service_file(&file) {
                        Ok(content) => content,
                        Err(error) => return failure(errors, error),
                    };
                    ServiceRequest::Create { point, data_xml }
                }
                ServiceCommand::Modify {
                    point,
                    key,
                    file,
                    ..
                } => {
                    let data_xml = match read_service_file(&file) {
                        Ok(content) => content,
                        Err(error) => return failure(errors, error),
                    };
                    ServiceRequest::Modify {
                        point,
                        key,
                        data_xml,
                    }
                }
                ServiceCommand::Delete { point, key, .. } => {
                    ServiceRequest::Delete { point, key }
                }
                ServiceCommand::Redeploy { point, key, .. } => {
                    ServiceRequest::Redeploy { point, key }
                }
                _ => return failure(errors, usage("commande service invalide")),
            };
            let project = match engine
                .compute_service(&request, options.format, options.meta_data)
                .await
            {
                Ok(project) => project,
                Err(error) => return service_failure(errors, error),
            };
            if project.empty && !project.memory_modified {
                let _ = writeln!(output, "aucun changement : rien n'a été envoyé");
                return ExitCode::Success;
            }
            if let Err(source) = output.write_all(project.text.as_bytes()) {
                return failure(errors, output_write_error(source));
            }
            if options.plan {
                return ExitCode::Success;
            }
            let author = options.author.unwrap_or_else(|| engine.author_by_default());
            let report = match engine
                .apply_service(
                    &request,
                    options.fingerprint.or(project.fingerprint),
                    options.message.as_deref().unwrap_or(""),
                    &author,
                )
                .await
            {
                Ok(report) => report,
                Err(error) => return service_failure(errors, error),
            };
            let point = match &request {
                ServiceRequest::Create { point, .. }
                | ServiceRequest::Modify { point, .. }
                | ServiceRequest::Delete { point, .. }
                | ServiceRequest::Redeploy { point, .. } => point,
            };
            let key = options.displayed_key.or_else(|| match &request {
                ServiceRequest::Modify { key, .. }
                | ServiceRequest::Delete { key, .. }
                | ServiceRequest::Redeploy { key, .. } => Some(key.clone()),
                ServiceRequest::Create { .. } => None,
            });
            let version = report
                .version
                .map(|v| format!("version {v}"))
                .unwrap_or_else(|| "aucune version".to_owned());
            let key_text = key.map(|c| format!(" {c}")).unwrap_or_default();
            let _ = writeln!(
                output,
                "appliqué : service {point}{key_text} ({version} ; {} équipement(s))",
                report.devices.len()
            );
            let mut devices = report.devices;
            devices.sort();
            for device in devices {
                let _ = writeln!(output, "{device} : appliqué");
            }
            ExitCode::Success
        }
    }
}

// ---------------------------------------------------------------------------------------------
// J4 (WP402) : commandes `user ...`. Mêmes règles que J3 : enum séparée, supertrait de
// `ServicesEngine`, branchement par `is_user_command`. Les corps sont écrits par WP425.
// ---------------------------------------------------------------------------------------------

/// D'où vient le mot de passe d'une commande `user`. **Jamais en argument** : un argument se
/// voit dans la liste des processus (`BRIEF-SEC-5`).
///
/// ```
/// use nos_north::commands::PasswordSource;
///
/// assert_eq!(PasswordSource::Stdin, PasswordSource::Stdin);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasswordSource {
    /// `--word-de-password-stdin` : première ligne de l'entrée standard (sans la fin de ligne).
    Stdin,
    /// `--word-de-password-file <f>` : première ligne du fichier (droits `0600` exigés).
    File(PathBuf),
}

/// Une commande `user ...`. Ne contient aucun mot de passe : seulement sa source.
///
/// ```
/// use nos_north::commands::UserCommand;
///
/// assert_eq!(UserCommand::Enumerate, UserCommand::Enumerate);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserCommand {
    /// `user list_entries` : un nom par ligne, triés.
    Enumerate,
    /// `user add <name> (--word-de-password-stdin | --word-de-password-file <f>)`.
    Add {
        /// Nom du nouvel utilisateur.
        name: String,
        /// Source du mot de passe.
        source: PasswordSource,
    },
    /// `user delete <name>`.
    Delete {
        /// Nom à supprimer.
        name: String,
    },
    /// `user word-de-password <name> (--word-de-password-stdin | --word-de-password-file <f>)`.
    Password {
        /// Nom de l'utilisateur.
        name: String,
        /// Source du nouveau mot de passe.
        source: PasswordSource,
    },
    /// `user add-key <name> --file <f>` : le fichier contient une ligne
    /// `authorized_keys` (clé **publique**).
    AddKey {
        /// Nom de l'utilisateur.
        name: String,
        /// Fichier de la clé publique.
        file: PathBuf,
    },
    /// `user delete-key <name> --fingerprint <SHA256:...>`.
    DeleteKey {
        /// Nom de l'utilisateur.
        name: String,
        /// Empreinte de la clé à retirer (comme `ssh-keygen -l`).
        fingerprint: String,
    },
    /// `user list_entries-keys <name>` : une empreinte par ligne, triées.
    EnumerateKeys {
        /// Nom de l'utilisateur.
        name: String,
    },
}

/// Ce que les commandes `user ...` demandent en plus de [`ServicesEngine`] (supertrait : tout
/// moteur de J3 reste un moteur de J3). Mêmes règles que `Engine` : futures `Send`, aucun secret dans
/// les erreurs, erreurs rangées dans `NorthError` (`UnknownUser`, `ExistingUser`,
/// `InvalidUserName`, `Io`). Le moteur invalide le cache de l'authentificateur après chaque
/// changement.
///
/// ```no_run
/// use nos_north::commands::UsersEngine;
///
/// # async fn exemple<M: UsersEngine>(m: &M) -> Result<(), nos_north::errors::NorthError> {
/// for name in m.list_users().await? {
///     println!("{nom}");
/// }
/// # Ok(()) }
/// ```
pub trait UsersEngine: ServicesEngine {
    /// Noms des utilisateurs, triés.
    fn list_users(&self) -> impl Future<Output = Result<Vec<String>, NorthError>> + Send;

    /// Crée un utilisateur (`UserBase::create`).
    fn add_user(
        &self,
        name: &str,
        password: &str,
    ) -> impl Future<Output = Result<(), NorthError>> + Send;

    /// Supprime un utilisateur (`UserBase::delete`).
    fn delete_user(
        &self,
        name: &str,
    ) -> impl Future<Output = Result<(), NorthError>> + Send;

    /// Change le mot de passe (`UserBase::change_password`).
    fn change_user_password(
        &self,
        name: &str,
        password: &str,
    ) -> impl Future<Output = Result<(), NorthError>> + Send;

    /// Ajoute une clé publique (`UserBase::add_public_key`) ; `openssh_key` est la
    /// ligne lue dans le fichier.
    fn add_user_key(
        &self,
        name: &str,
        openssh_key: &str,
    ) -> impl Future<Output = Result<(), NorthError>> + Send;

    /// Retire une clé publique par son empreinte (`UserBase::delete_public_key`).
    fn delete_user_key(
        &self,
        name: &str,
        fingerprint: &str,
    ) -> impl Future<Output = Result<(), NorthError>> + Send;

    /// Empreintes des clés publiques de l'utilisateur, triées (`UserBase::public_keys`).
    fn list_user_keys(
        &self,
        name: &str,
    ) -> impl Future<Output = Result<Vec<String>, NorthError>> + Send;
}

/// `true` si, après les options globales de J2, la première commande est `user`, **ou** `help`,
/// `--help`, `-h` (l'aide de J4 est un sur-ensemble de celle de J3 : [`help_users`]). Vrai →
/// [`execute_users`], le reste → `execute_services`. Fonction écrite.
///
/// ```
/// use nos_north::commands::is_user_command;
///
/// let args: Vec<String> = ["utilisateur", "lister"].map(String::from).to_vec();
/// assert!(is_user_command(&args));
/// ```
pub fn is_user_command(args: &[String]) -> bool {
    match separate_globals_j2(args) {
        Ok((_, remains)) => matches!(
            remains.first().map(String::as_str),
            Some("utilisateur" | "aide" | "--help" | "-h")
        ),
        Err(_) => false,
    }
}

/// Texte de l'aide de J4 : celui de [`help_services`] suivi des lignes de grammaire `user ...`.
/// Fonction écrite.
///
/// ```
/// assert!(nos_north::commands::help_users().contains("utilisateur ajouter"));
/// ```
pub fn help_users() -> String {
    format!(
        "{}Commandes J4 :\n{}\n",
        help_services(),
        [
            "nos-server [globales] utilisateur lister",
            "nos-server [globales] utilisateur ajouter <nom> (--mot-de-passe-stdin | --mot-de-passe-fichier <fichier>)",
            "nos-server [globales] utilisateur delete <nom>",
            "nos-server [globales] utilisateur mot-de-passe <nom> (--mot-de-passe-stdin | --mot-de-passe-fichier <fichier>)",
            "nos-server [globales] utilisateur ajouter-cle <nom> --fichier <cle-publique>",
            "nos-server [globales] utilisateur delete-cle <nom> --empreinte <SHA256:...>",
            "nos-server [globales] utilisateur lister-cles <nom>",
        ]
        .join("\n")
    )
}

/// Analyse une ligne `user ...` **sans** les options globales. Fonction pure. Règles : celles de
/// J1 (valeur d'option = argument suivant, option inconnue nommée sans sa valeur, option répétée,
/// valeur manquante, argument en trop) ; exactement une source de mot de passe pour `add` et
/// `word-de-password`, aucune pour `list_entries`, `delete` et les commandes de clés ; `--file` pour
/// `add-key`, `--fingerprint` pour `delete-key`. La validité du nom est vérifiée à l'exécution
/// (`validate_name`). Corps : WP425.
///
/// # Erreurs
///
/// `NorthError::Usage`. Aucune erreur ne recopie la valeur d'une option.
///
/// ```no_run
/// use nos_north::commands::{parse_arguments_users, UserCommand};
///
/// # fn exemple() -> Result<(), nos_north::errors::NorthError> {
/// let args: Vec<String> = ["utilisateur", "lister"].map(String::from).to_vec();
/// assert_eq!(parse_arguments_users(&args)?, UserCommand::Enumerate);
/// # Ok(()) }
/// ```
pub fn parse_arguments_users(args: &[String]) -> Result<UserCommand, NorthError> {
    let Some(sub) = args.get(1).map(String::as_str) else {
        return Err(usage_user("utilisateur attend une sous-commande"));
    };
    let name = args.get(2).cloned();
    match sub {
        "lister" if args.len() == 2 => Ok(UserCommand::Enumerate),
        "delete" if args.len() == 3 => Ok(UserCommand::Delete {
            name: name.unwrap_or_default(),
        }),
        "ajouter" | "mot-de-passe" if args.len() >= 3 => {
            let name = name.unwrap_or_default();
            let mut source = None;
            let mut i = 3;
            while i < args.len() {
                match args[i].as_str() {
                    "--mot-de-passe-stdin" => {
                        if source.is_some() {
                            return Err(usage_user(
                                "une seule source de mot de passe est permise",
                            ));
                        }
                        source = Some(PasswordSource::Stdin);
                        i += 1;
                    }
                    "--mot-de-passe-fichier" => {
                        if source.is_some() {
                            return Err(usage_user(
                                "une seule source de mot de passe est permise",
                            ));
                        }
                        let Some(v) = args.get(i + 1) else {
                            return Err(usage_user(
                                "--mot-de-passe-fichier attend un fichier",
                            ));
                        };
                        if v.starts_with('-') {
                            return Err(usage_user(
                                "--mot-de-passe-fichier attend un fichier",
                            ));
                        }
                        source = Some(PasswordSource::File(PathBuf::from(v)));
                        i += 2;
                    }
                    opt => return Err(usage_option_user(opt)),
                }
            }
            let source = source
                .ok_or_else(|| usage_user("une source de mot de passe est requise"))?;
            if sub == "ajouter" {
                Ok(UserCommand::Add { name, source })
            } else {
                Ok(UserCommand::Password { name, source })
            }
        }
        "ajouter-cle" if args.len() == 5 && args[3] == "--fichier" => {
            Ok(UserCommand::AddKey {
                name: name.unwrap_or_default(),
                file: PathBuf::from(&args[4]),
            })
        }
        "ajouter-cle" if args.len() >= 4 => {
            if args.get(3).is_some_and(|v| v != "--fichier") {
                Err(usage_option_user(&args[3]))
            } else {
                Err(usage_user("--fichier attend un chemin"))
            }
        }
        "delete-cle" if args.len() == 5 && args[3] == "--empreinte" => {
            Ok(UserCommand::DeleteKey {
                name: name.unwrap_or_default(),
                fingerprint: args[4].clone(),
            })
        }
        "delete-cle" if args.len() >= 4 => {
            if args.get(3).is_some_and(|v| v != "--empreinte") {
                Err(usage_option_user(&args[3]))
            } else {
                Err(usage_user("--empreinte attend une valeur"))
            }
        }
        "lister-cles" if args.len() == 3 => Ok(UserCommand::EnumerateKeys {
            name: name.unwrap_or_default(),
        }),
        "lister" | "delete" | "ajouter" | "mot-de-passe" | "ajouter-cle" | "delete-cle"
        | "lister-cles" => Err(usage_user("nombre d'arguments invalide")),
        _ => Err(usage_user("sous-commande utilisateur inconnue")),
    }
}

fn usage_user(message: &str) -> NorthError {
    NorthError::Usage {
        message: message.to_owned(),
    }
}
fn usage_option_user(option: &str) -> NorthError {
    NorthError::Usage {
        message: format!("option inconnue : {}", option_name(option)),
    }
}

/// Exécute les commandes J4 de gestion des comptes sans exposer leurs secrets.
pub async fn execute_users<
    M: UsersEngine,
    I: Read + ?Sized,
    S: Write + ?Sized,
    E: Write + ?Sized,
>(
    args: &[String],
    engine: &M,
    entry: &mut I,
    output: &mut S,
    errors: &mut E,
) -> ExitCode {
    let command_args = match separate_globals_j2(args) {
        Ok((_, r)) => r,
        Err(e) => {
            write_user_error(errors, &e);
            return e.exit_code();
        }
    };
    if matches!(
        command_args.first().map(String::as_str),
        Some("aide" | "--help" | "-h")
    ) {
        let _ = output.write_all(help_users().as_bytes());
        return ExitCode::Success;
    }
    if command_args.first().is_none_or(|s| s != "utilisateur") {
        return execute_services(args, engine, output, errors).await;
    }
    let command = match parse_arguments_users(command_args) {
        Ok(c) => c,
        Err(e) => {
            write_user_error(errors, &e);
            return e.exit_code();
        }
    };
    let outcome: Result<String, NorthError> = async {
        match command {
            UserCommand::Enumerate => {
                let names = engine.list_users().await?;
                Ok(if names.is_empty() {
                    String::new()
                } else {
                    format!("{}\n", names.join("\n"))
                })
            }
            UserCommand::Add { name, source } => {
                let password = read_password(source, entry)?;
                engine.add_user(&name, &password).await?;
                Ok(format!("{name} : ajouté\n"))
            }
            UserCommand::Delete { name } => {
                engine.delete_user(&name).await?;
                Ok(format!("{name} : supprimé\n"))
            }
            UserCommand::Password { name, source } => {
                let password = read_password(source, entry)?;
                engine.change_user_password(&name, &password).await?;
                Ok(format!("{name} : mot de passe changé\n"))
            }
            UserCommand::AddKey { name, file } => {
                let key = read_bounded_file(&file, 8192, false)?;
                let line = first_line(&key);
                engine.add_user_key(&name, line).await?;
                Ok(String::new())
            }
            UserCommand::DeleteKey { name, fingerprint } => {
                engine.delete_user_key(&name, &fingerprint).await?;
                Ok(String::new())
            }
            UserCommand::EnumerateKeys { name } => {
                let v = engine.list_user_keys(&name).await?;
                Ok(if v.is_empty() {
                    String::new()
                } else {
                    format!("{}\n", v.join("\n"))
                })
            }
        }
    }
    .await;
    match outcome {
        Ok(text) => {
            if output.write_all(text.as_bytes()).is_err() {
                return ExitCode::Usage;
            }
            ExitCode::Success
        }
        Err(e) => {
            write_user_error(errors, &e);
            e.exit_code()
        }
    }
}

fn write_user_error<E: Write + ?Sized>(output: &mut E, e: &NorthError) {
    let _ = writeln!(output, "erreur : {e}");
}
fn read_password<I: Read + ?Sized>(
    source: PasswordSource,
    entry: &mut I,
) -> Result<String, NorthError> {
    let mut bytes = match source {
        PasswordSource::Stdin => {
            let mut b = Vec::new();
            let mut byte = [0u8; 1];
            while b.len() <= crate::users::PASSWORD_MAX + 1 {
                match entry.read(&mut byte) {
                    Ok(0) => break,
                    Ok(_) => {
                        if byte[0] == b'\n' {
                            break;
                        }
                        b.push(byte[0]);
                    }
                    Err(e) => {
                        return Err(NorthError::Io {
                            path: PathBuf::from("entrée standard"),
                            message: e.to_string(),
                        });
                    }
                }
            }
            if b.len() > crate::users::PASSWORD_MAX {
                return Err(NorthError::InvalidUserName {
                    reason: "mot de passe de plus de 1 024 octets".to_owned(),
                });
            }
            b
        }
        PasswordSource::File(path) => {
            read_bounded_file(&path, crate::users::PASSWORD_MAX + 2, true)?
        }
    };
    let end = bytes
        .iter()
        .position(|b| *b == b'\n')
        .unwrap_or(bytes.len());
    bytes.truncate(end);
    if bytes.last() == Some(&b'\r') {
        bytes.pop();
    }
    let text = String::from_utf8(bytes).map_err(|_| NorthError::InvalidUserName {
        reason: "mot de passe non UTF-8".to_owned(),
    })?;
    crate::users::validate_password(&text)?;
    Ok(text)
}
fn read_bounded_file(path: &Path, max: usize, require_private: bool) -> Result<Vec<u8>, NorthError> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(OPENING_NOT_BLOCKING | OPENING_WITHOUT_LINK);
    }
    let f = options.open(path).map_err(|e| NorthError::Io {
        path: path.to_path_buf(),
        message: e.to_string(),
    })?;
    let meta = f.metadata().map_err(|e| NorthError::Io {
        path: path.to_path_buf(),
        message: e.to_string(),
    })?;
    if !meta.is_file() {
        return Err(NorthError::Io {
            path: path.to_path_buf(),
            message: "fichier régulier requis".to_owned(),
        });
    }
    #[cfg(unix)]
    if require_private {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(NorthError::Io {
                path: path.to_path_buf(),
                message: "droits du fichier trop ouverts (0600 requis)".to_owned(),
            });
        }
    }
    if meta.len() > max as u64 {
        return Err(NorthError::Io {
            path: path.to_path_buf(),
            message: "fichier supérieur à la limite autorisée".to_owned(),
        });
    }
    let mut b = Vec::new();
    f.take(max as u64 + 1)
        .read_to_end(&mut b)
        .map_err(|e| NorthError::Io {
            path: path.to_path_buf(),
            message: e.to_string(),
        })?;
    if b.len() > max {
        return Err(NorthError::Io {
            path: path.to_path_buf(),
            message: "fichier supérieur à la limite autorisée".to_owned(),
        });
    }
    Ok(b)
}
fn first_line(bytes: &[u8]) -> &str {
    let end = bytes
        .iter()
        .position(|b| *b == b'\n')
        .unwrap_or(bytes.len());
    let line = bytes.get(..end).unwrap_or_default();
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    std::str::from_utf8(line).unwrap_or("")
}

// ---------------------------------------------------------------------------------------------
// J6 (WP601) : commandes `packages ...` et `python state`. Mêmes règles que J3 et J4 : enum séparée,
// supertrait de `UsersEngine`, branchement par `is_packages_command`. `nos-north` ne dépend
// pas de `nos-compat` : le moteur n'échange que des résumés en
// texte et en nombres, définis ici ; `nos-server` (WP618) fait l'adaptation.
//
// Sorties exactes : proposition WP601, § 4.
// ---------------------------------------------------------------------------------------------

/// Une commande J6.
///
/// Grammaire exacte : `nos-server [globals] packages list_entries`, `packages reload [--force]`,
/// `python state [--components]`. Mêmes règles d'options que J1 (la valeur d'une option est
/// l'argument suivant ; une option inconnue, répétée ou en trop est une erreur d'utilisation, code 2).
///
/// ```
/// use nos_north::commands::PackageCommand;
///
/// let c = PackageCommand::ReloadPackages { force: true };
/// assert!(matches!(c, PackageCommand::ReloadPackages { force: true }));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackageCommand {
    /// `packages list_entries` : une ligne par paquet, ses composants dessous (équivalent de
    /// `show packages`, `NSO-PKG-META-08`, `NSO-DEVICE-NEDID-02`).
    ListPackages,
    /// `packages reload [--force]` (équivalent de `packages reload`, `NSO-PKG-CHARGEMENT-03`,
    /// `-04`). `--force` passe outre le refus de retrait d'un paquet qui a des instances
    /// (`NSO-PKG-CHARGEMENT-06`).
    ReloadPackages {
        /// `--force`.
        force: bool,
    },
    /// `python state [--components]` (équivalent de `show python-vm status`, `NSO-PYAPI-VM-08`).
    PythonState {
        /// `--components` : une ligne par composant sous chaque VM.
        components: bool,
    },
}

/// Un composant d'un paquet, pour `packages list_entries`. Tout en texte : `nos-north` ne connaît pas les
/// types de `nos-compat`.
///
/// ```
/// use nos_north::commands::ComponentSummary;
///
/// let c = ComponentSummary {
///     name: "main".to_owned(),
///     kind: "application-python".to_owned(),
///     class_name: Some("l3vpn.main.Main".to_owned()),
///     status: "actif".to_owned(),
/// };
/// assert_eq!(c.status, "actif");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComponentSummary {
    /// Nom du composant.
    pub name: String,
    /// Genre : `application-python`, `ned-netconf`, `upgrade`, `non-supported`.
    pub kind: String,
    /// Classe Python, ou nom du `ned-id` pour un NED NETCONF ; `None` s'écrit `-`.
    pub class_name: Option<String>,
    /// Statut : `active`, `error`, `non-supported`, `ned-without-profile`.
    pub status: String,
}

/// Un paquet, pour `packages list_entries`.
///
/// ```
/// use nos_north::commands::PackageSummary;
///
/// let p = PackageSummary {
///     name: "l3vpn".to_owned(),
///     version: "1.0".to_owned(),
///     active: true,
///     error: None,
///     warnings: Vec::new(),
///     components: Vec::new(),
/// };
/// assert!(p.active);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageSummary {
    /// Nom du paquet.
    pub name: String,
    /// Version (`package-version`) ; vide si illisible.
    pub version: String,
    /// `true` : `active` ; `false` : `error`.
    pub active: bool,
    /// Raison de l'erreur, quand `active` est faux (jamais de jeton ni de chemin secret).
    pub error: Option<String>,
    /// Avertissements, un texte chacun.
    pub warnings: Vec<String>,
    /// Composants.
    pub components: Vec<ComponentSummary>,
}

/// Résultat d'un paquet dans `packages reload` : une ligne `<name> : true|false`.
///
/// ```
/// use nos_north::commands::PackageReloadResult;
///
/// let r = PackageReloadResult { name: "p".to_owned(), ok: false, error: Some("x".to_owned()) };
/// assert!(!r.ok);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageReloadResult {
    /// Nom du paquet.
    pub name: String,
    /// Vrai : chargé.
    pub ok: bool,
    /// Raison, quand `ok` est faux.
    pub error: Option<String>,
}

/// Rapport de `reload_packages`.
///
/// ```
/// use nos_north::commands::PackagesReport;
///
/// assert_eq!(PackagesReport::default().added_items, 0);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PackagesReport {
    /// Un résultat par paquet, trié par nom par la commande.
    pub results: Vec<PackageReloadResult>,
    /// Nombre de paquets ajoutés.
    pub added_items: u32,
    /// Nombre de paquets retirés.
    pub removed_entries: u32,
    /// Nombre de paquets modifiés.
    pub modifies: u32,
    /// Avertissements (retrait forcé...), un texte chacun.
    pub warnings: Vec<String>,
}

/// Un composant d'une VM Python, pour `python state --components`.
///
/// ```
/// use nos_north::commands::VmComponentSummary;
///
/// let c = VmComponentSummary { package: "p".to_owned(), class_name: "p.Main".to_owned(), status: "actif".to_owned() };
/// assert_eq!(c.class_name, "p.Main");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmComponentSummary {
    /// Paquet.
    pub package: String,
    /// Classe Python.
    pub class_name: String,
    /// Statut : `active`, `error`, `stopped`.
    pub status: String,
}

/// Une VM Python, pour `python state`. **Jamais** le jeton ni l'adresse de la socket (`BRIEF-SEC-5`).
///
/// ```
/// use nos_north::commands::VmSummary;
///
/// let v = VmSummary {
///     name: "vm1".to_owned(),
///     status: "prete".to_owned(),
///     relaunches: 0,
///     packages: vec!["p".to_owned()],
///     last_error: None,
///     components: Vec::new(),
/// };
/// assert_eq!(v.relaunches, 0);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmSummary {
    /// Nom de la VM.
    pub name: String,
    /// Statut : `startup`, `ready_flag`, `stopped`, `en-failure`.
    pub status: String,
    /// Nombre de relances.
    pub relaunches: u32,
    /// Paquets de la VM.
    pub packages: Vec<String>,
    /// `<class_name or type> (<détail>)`, déjà mis en forme, sans trace.
    pub last_error: Option<String>,
    /// Composants.
    pub components: Vec<VmComponentSummary>,
}

/// Ce que les commandes J6 demandent en plus de [`UsersEngine`] (supertrait : tout moteur de J4
/// reste un moteur de J4). Mêmes règles que `Engine` : futures `Send`, aucun secret dans les erreurs,
/// erreurs **toujours** rangées dans `NorthError::Packages { reason }` (le moteur convertit les erreurs
/// de `nos-compat` ; un rechargement refusé est une erreur, pas un rapport). `nos-server` (WP618)
/// l'implémente.
///
/// Un moteur sans démon (processus isolé) répond `packages reload` et `python state` par
/// `NorthError::Packages { reason: "server non démarré" }` (question « mode d'exécution » de la
/// proposition WP601).
///
/// ```no_run
/// use nos_north::commands::PackagesEngine;
///
/// # async fn exemple<M: PackagesEngine>(m: &M) -> Result<(), nos_north::errors::NorthError> {
/// for p in m.list_packages().await? {
///     println!("{}", p.name);
/// }
/// # Ok(()) }
/// ```
pub trait PackagesEngine: UsersEngine {
    /// Les paquets et leurs composants (`Loader::state`). Fonctionne hors ligne (lit le disque).
    fn list_packages(&self) -> impl Future<Output = Result<Vec<PackageSummary>, NorthError>> + Send;

    /// Recharge les paquets (`Loader::reload`) ; `force` passe outre le refus de retrait d'un
    /// paquet qui a des instances. Un rechargement refusé (schéma modifié, retrait avec instances
    /// sans `force`) est une erreur `NorthError::Packages`.
    fn reload_packages(
        &self,
        force: bool,
    ) -> impl Future<Output = Result<PackagesReport, NorthError>> + Send;

    /// L'état des VM Python (`PythonBridge::vms_state`).
    fn vms_state(&self) -> impl Future<Output = Result<Vec<VmSummary>, NorthError>> + Send;
}

/// `true` si, après les options globales de J2, la première commande est `packages` ou `python`, **ou**
/// `help`, `--help`, `-h` (l'aide de J6 est un sur-ensemble de celle de J4 : [`help_packages`]). Vrai →
/// [`execute_packages`], le reste → `execute_users`. Fonction écrite.
///
/// ```
/// use nos_north::commands::is_packages_command;
///
/// let args: Vec<String> = ["paquets", "lister"].map(String::from).to_vec();
/// assert!(is_packages_command(&args));
/// let other: Vec<String> = ["devices"].map(String::from).to_vec();
/// assert!(!is_packages_command(&other));
/// ```
pub fn is_packages_command(args: &[String]) -> bool {
    match separate_globals_j2(args) {
        Ok((_, remains)) => matches!(
            remains.first().map(String::as_str),
            Some("paquets" | "python" | "aide" | "--help" | "-h")
        ),
        Err(_) => false,
    }
}

/// Texte de l'aide de J6 : celui de `help_users` suivi des trois lignes de grammaire
/// `packages ...` et `python ...`, **telles qu'écrites** dans la proposition WP601 (§ 4).
///
/// ```no_run
/// assert!(nos_north::commands::help_packages().contains("paquets recharger"));
/// ```
pub fn help_packages() -> String {
    format!(
        "{}Commandes J6 :\n{}\n",
        help_users(),
        [
            "nos-server [globales] paquets lister",
            "nos-server [globales] paquets recharger [--forcer]",
            "nos-server [globales] python etat [--composants]",
        ]
        .join("\n")
    )
}

/// Analyse une ligne `packages ...` ou `python ...` **sans** les options globales. Fonction pure.
/// Règles : proposition WP601, § 4 (celles de J1).
///
/// # Erreurs
///
/// `NorthError::Usage` : sous-commande manquante ou inconnue, option inconnue (nommée sans sa
/// valeur), option répétée, argument en trop. Aucune erreur ne recopie la valeur d'une option.
///
/// ```no_run
/// use nos_north::commands::{parse_arguments_packages, PackageCommand};
///
/// # fn exemple() -> Result<(), nos_north::errors::NorthError> {
/// let args: Vec<String> = ["paquets", "recharger", "--forcer"].map(String::from).to_vec();
/// assert_eq!(
///     parse_arguments_packages(&args)?,
///     PackageCommand::ReloadPackages { force: true }
/// );
/// # Ok(()) }
/// ```
pub fn parse_arguments_packages(args: &[String]) -> Result<PackageCommand, NorthError> {
    let Some(command) = args.first().map(String::as_str) else {
        return Err(usage_packages("commande manquante (paquets ou python)"));
    };
    match (command, args.get(1).map(String::as_str)) {
        ("paquets", Some("lister")) if args.len() == 2 => Ok(PackageCommand::ListPackages),
        ("paquets", Some("lister")) => match args.get(2) {
            Some(option) if option.starts_with('-') => {
                Err(option_unknown_packages("paquets lister", option))
            }
            _ => Err(usage_packages(
                "argument inattendu pour la commande paquets lister",
            )),
        },
        ("paquets", Some("recharger")) => {
            let mut force = false;
            for option in args.iter().skip(2) {
                if option == "--forcer" {
                    if force {
                        return Err(usage_packages("l'option --forcer est donnée deux fois"));
                    }
                    force = true;
                } else {
                    return Err(option_unknown_packages("paquets recharger", option));
                }
            }
            Ok(PackageCommand::ReloadPackages { force })
        }
        ("python", Some("etat")) => {
            let mut components = false;
            for option in args.iter().skip(2) {
                if option == "--composants" {
                    if components {
                        return Err(usage_packages("l'option --composants est donnée deux fois"));
                    }
                    components = true;
                } else {
                    return Err(option_unknown_packages("python etat", option));
                }
            }
            Ok(PackageCommand::PythonState { components })
        }
        ("paquets", None) => Err(usage_packages("paquets attend une sous-commande")),
        ("python", None) => Err(usage_packages("python attend une sous-commande")),
        ("paquets", Some(sub)) => Err(usage_packages(&format!(
            "sous-commande inconnue « {sub} » pour paquets"
        ))),
        ("python", Some(sub)) => Err(usage_packages(&format!(
            "sous-commande inconnue « {sub} » pour python"
        ))),
        (other, _) => Err(usage_packages(&format!("commande inconnue « {other} »"))),
    }
}

fn usage_packages(message: &str) -> NorthError {
    NorthError::Usage {
        message: message.to_owned(),
    }
}

fn option_unknown_packages(command: &str, option: &str) -> NorthError {
    NorthError::Usage {
        message: format!(
            "option inconnue « {} » pour la commande {command}",
            option_name(option)
        ),
    }
}

/// Longueur maximale (en caractères) d'un texte venu d'un paquet ou d'une VM dans une sortie J6
/// (nom, classe, raison d'erreur, avertissement, détail de la dernière erreur) : 200.
pub const OUTPUT_TEXT_LENGTH_MAX: usize = 200;

/// Exécute les commandes J6 ; toute autre commande est passée à `execute_users`. Sorties
/// exactes et codes : proposition WP601, § 4 et § 8. Les résultats vont sur la sortie standard ; les
/// erreurs et avertissements sur la sortie d'erreur, préfixés `error : ` ou `warning : `.
///
/// **Textes venus d'un paquet ou d'une VM** : chaque texte écrit (nom, version, classe, raison,
/// avertissement, détail) est **assaini à l'affichage**, quelle que soit sa provenance : tout caractère
/// de contrôle (dont saut de ligne et échappement) est remplacé par une espace, et le texte est tronqué
/// à [`OUTPUT_TEXT_LENGTH_MAX`] caractères, `…` en fin s'il est coupé. Une ligne de sortie reste donc
/// une ligne : un paquet ne peut ni fabriquer une fausse ligne `component ...`, ni injecter des séquences
/// de contrôle du terminal. Les **raisons** sont aussi bornées côté moteur (même règle) : c'est une
/// double garde.
///
/// ```no_run
/// use nos_north::commands::{execute_packages, PackagesEngine};
///
/// # async fn exemple<M: PackagesEngine>(engine: &M) {
/// let args: Vec<String> = ["paquets", "lister"].map(String::from).to_vec();
/// let (mut entry, mut output, mut errors) = (std::io::stdin(), std::io::stdout(), std::io::stderr());
/// let code = execute_packages(&args, engine, &mut entry, &mut output, &mut errors).await;
/// std::process::exit(i32::from(code.value()));
/// # }
/// ```
pub async fn execute_packages<
    M: PackagesEngine,
    I: Read + ?Sized,
    S: Write + ?Sized,
    E: Write + ?Sized,
>(
    args: &[String],
    engine: &M,
    entry: &mut I,
    output: &mut S,
    errors: &mut E,
) -> ExitCode {
    let command_args = match separate_globals_j2(args) {
        Ok((_, remains)) => remains,
        Err(e) => {
            write_user_error(errors, &e);
            return e.exit_code();
        }
    };
    if matches!(
        command_args.first().map(String::as_str),
        Some("aide" | "--help" | "-h")
    ) {
        let _ = output.write_all(help_packages().as_bytes());
        return ExitCode::Success;
    }
    if !matches!(
        command_args.first().map(String::as_str),
        Some("paquets" | "python")
    ) {
        return execute_users(args, engine, entry, output, errors).await;
    }
    let command = match parse_arguments_packages(command_args) {
        Ok(command) => command,
        Err(e) => {
            write_user_error(errors, &e);
            return e.exit_code();
        }
    };
    let mut code_final = ExitCode::Success;
    let outcome: Result<String, NorthError> = async {
        match command {
            PackageCommand::ListPackages => {
                let mut packages = engine.list_packages().await?;
                packages.sort_by(|a, b| a.name.cmp(&b.name));
                Ok(format_package_list(&packages))
            }
            PackageCommand::ReloadPackages { force } => {
                let report = engine.reload_packages(force).await?;
                if report.results.iter().any(|outcome| !outcome.ok) {
                    code_final = ExitCode::Packages;
                }
                Ok(format_reload_report(report, errors))
            }
            PackageCommand::PythonState { components } => {
                let mut vms = engine.vms_state().await?;
                vms.sort_by(|a, b| a.name.cmp(&b.name));
                Ok(format_vms_state(&vms, components))
            }
        }
    }
    .await;
    match outcome {
        Ok(text) => {
            if output.write_all(text.as_bytes()).is_err() {
                return ExitCode::Usage;
            }
            code_final
        }
        Err(e) => {
            write_user_error(errors, &e);
            e.exit_code()
        }
    }
}

fn sanitize_text_j6(text: &str) -> String {
    let mut cleaned = String::new();
    let mut cut = false;
    for (count, character) in text.chars().enumerate() {
        if count == OUTPUT_TEXT_LENGTH_MAX {
            cut = true;
            break;
        }
        cleaned.push(if character.is_control() {
            ' '
        } else {
            character
        });
    }
    if cut {
        cleaned.push('…');
    }
    cleaned
}

fn format_package_list(packages: &[PackageSummary]) -> String {
    let mut lines = Vec::new();
    for package in packages {
        let name = sanitize_text_j6(&package.name);
        let version = sanitize_text_j6(&package.version);
        lines.push(format!(
            "{name}  {version}  {}",
            if package.active { "actif" } else { "erreur" }
        ));
        for component in &package.components {
            let class_name = component
                .class_name
                .as_deref()
                .map(sanitize_text_j6)
                .unwrap_or_else(|| "-".to_owned());
            lines.push(format!(
                "  composant {}  {}  {}  {}",
                sanitize_text_j6(&component.name),
                sanitize_text_j6(&component.kind),
                class_name,
                sanitize_text_j6(&component.status)
            ));
        }
        if let Some(error) = &package.error {
            lines.push(format!("  erreur : {}", sanitize_text_j6(error)));
        }
        for warning in &package.warnings {
            lines.push(format!(
                "  avertissement : {}",
                sanitize_text_j6(warning)
            ));
        }
    }
    if lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", lines.join("\n"))
    }
}

fn format_reload_report<E: Write + ?Sized>(
    mut report: PackagesReport,
    errors: &mut E,
) -> String {
    report.results.sort_by(|a, b| a.name.cmp(&b.name));
    let mut lines = Vec::new();
    for outcome in report.results {
        lines.push(format!(
            "{} : {}",
            sanitize_text_j6(&outcome.name),
            outcome.ok
        ));
        if !outcome.ok
            && let Some(reason) = outcome.error
        {
            lines.push(format!("  erreur : {}", sanitize_text_j6(&reason)));
        }
    }
    lines.push(format!(
        "rechargement : {} ajouté(s), {} retiré(s), {} modifié(s)",
        report.added_items, report.removed_entries, report.modifies
    ));
    for warning in report.warnings {
        let _ = writeln!(
            errors,
            "avertissement : {}",
            sanitize_text_j6(&warning)
        );
    }
    format!("{}\n", lines.join("\n"))
}

fn format_vms_state(vms: &[VmSummary], include_components: bool) -> String {
    let mut lines = Vec::new();
    for vm in vms {
        let packages = vm
            .packages
            .iter()
            .map(|package| sanitize_text_j6(package))
            .collect::<Vec<_>>()
            .join(",");
        lines.push(format!(
            "{}  {}  relances {}  paquets {}",
            sanitize_text_j6(&vm.name),
            sanitize_text_j6(&vm.status),
            vm.relaunches,
            packages
        ));
        if let Some(error) = &vm.last_error {
            lines.push(format!("  derniere erreur : {}", sanitize_text_j6(error)));
        }
        if include_components {
            for component in &vm.components {
                lines.push(format!(
                    "  composant {}/{}  {}",
                    sanitize_text_j6(&component.package),
                    sanitize_text_j6(&component.class_name),
                    sanitize_text_j6(&component.status)
                ));
            }
        }
    }
    if lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", lines.join("\n"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_data::path::DataPath;
    use nos_data::diff::Difference;
    use nos_store::errors::StorageError;
    use nos_store::engine::{Timestamp, DeviceId, CommitNumber};
    use nos_txn::errors::{EffectOnDevice, TxnError};
    use nos_txn::plan::PlanFingerprint;
    use nos_txn::tracked::{TransactionState, IdTransaction, UnfinishedTransaction};

    fn a(args: &[&str]) -> Vec<String> {
        args.iter().map(|s| (*s).to_owned()).collect()
    }

    fn assert_usage(res: Result<Command, NorthError>, expected: &str) {
        match res {
            Err(NorthError::Usage { message }) => {
                assert!(
                    message.contains(expected),
                    "attendu « {expected} » dans « {message} »"
                );
            }
            other => panic!("attendu ErreurNord::Usage contenant « {expected} », obtenu {other:?}"),
        }
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn test_format_timestamp() {
        assert_eq!(
            format_timestamp(Timestamp(1_700_000_000_000)),
            "2023-11-14T22:13:20Z"
        );
        assert_eq!(format_timestamp(Timestamp(0)), "1970-01-01T00:00:00Z");
        assert_eq!(
            format_timestamp(Timestamp(1_700_000_000_999)),
            "2023-11-14T22:13:20Z"
        );
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn test_is_commit_marker() {
        assert!(is_commit_marker(
            "transaction 0000000000000002 : échec (effet modifie)"
        ));
        assert!(is_commit_marker(
            "transaction 0000000000000002 : début (équipement r1, empreinte 0000000000000000000000000000000000000000000000000000000000000000)"
        ));
        assert!(is_commit_marker(
            "transaction 0000000000000002 : clôture (sync-from r1)"
        ));
        assert!(!is_commit_marker(
            "creer lo1\n\ntransaction 0000000000000003"
        ));
        assert!(!is_commit_marker("sync-from r1 : 14 créé(s)"));
        assert!(!is_commit_marker("autre message quelconque"));
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn test_history_line() {
        let id_r1 = DeviceId::new("r1").expect("id valide");
        let simple_summary = CommitSummary {
            number_value: CommitNumber(14),
            author: "alice".to_owned(),
            timestamp: Timestamp(1_700_000_000_000),
            message: "message court".to_owned(),
            devices: vec![id_r1.clone()],
        };
        assert_eq!(
            line_history(&simple_summary),
            "14  2023-11-14T22:13:20Z  alice  r1  message court"
        );

        let multiline_summary_without_success = CommitSummary {
            number_value: CommitNumber(15),
            author: "bob".to_owned(),
            timestamp: Timestamp(1_700_000_000_000),
            message: "ligne 1\nligne 2\nligne 3".to_owned(),
            devices: vec![],
        };
        assert_eq!(
            line_history(&multiline_summary_without_success),
            "15  2023-11-14T22:13:20Z  bob  -  ligne 1 (+2 ligne(s))"
        );

        let multiline_summary_success = CommitSummary {
            number_value: CommitNumber(16),
            author: "alice".to_owned(),
            timestamp: Timestamp(1_700_000_000_000),
            message: "creer lo1\n\ntransaction 0000000067a1c2d3".to_owned(),
            devices: vec![id_r1],
        };
        assert_eq!(
            line_history(&multiline_summary_success),
            "16  2023-11-14T22:13:20Z  alice  r1  creer lo1 [transaction 0000000067a1c2d3]"
        );
    }

    // exigence: NSO-DEVICE-CHECKSYNC-03
    #[test]
    fn test_transaction_line() {
        let t = UnfinishedTransaction {
            id: IdTransaction::from_value(0x67a1c2d3),
            device: DeviceId::new("r1").expect("id valide"),
            fingerprint: "0000000000000000000000000000000000000000000000000000000000000000"
                .parse()
                .expect("empreinte"),
            commit: CommitNumber(12),
            author: "alice".to_owned(),
            timestamp: Timestamp(1_700_000_000_000),
            state: TransactionState::UncertainFailure,
        };
        assert_eq!(
            line_transaction(&t),
            "0000000067a1c2d3  commit 12  effet incertain  alice  2023-11-14T22:13:20Z"
        );
    }

    // exigence: NSO-DEVICE-COMPARE-02
    #[test]
    fn test_text_error_diff_and_device() {
        let id = DeviceId::new("r1").expect("id valide");
        let ctx = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .compile()
                .expect("ctx"),
        );

        // HorsSynchro et VerificationEchouee avec diff
        let err_hs = NorthError::Transaction(Box::new(TxnError::OutOfSync {
            device: id.clone(),
            difference: Difference::empty(Arc::clone(&ctx)),
        }));
        let txt_hs = error_text(&err_hs, &[]);
        assert!(txt_hs.contains("hors synchro"));
        assert!(txt_hs.contains("diffère de la copie"));

        let err_verify = NorthError::Transaction(Box::new(TxnError::VerificationFailed {
            device: id.clone(),
            difference: Difference::empty(Arc::clone(&ctx)),
        }));
        let txt_verify = error_text(&err_verify, &[]);
        assert!(txt_verify.contains("vérification échouée"));
        assert!(txt_verify.contains("la relecture diffère de la config voulue"));

        // EchecEquipement avec étape
        let conn_err = Box::new(nos_connect::errors::ConnectionError::Network {
            host: "127.0.0.1:830".to_owned(),
            message: "délai dépassé".to_owned(),
        });
        let err_dev = NorthError::Transaction(Box::new(TxnError::DeviceFailure {
            device: id,
            step: "commit".to_owned(),
            effect: EffectOnDevice::Uncertain,
            source: conn_err,
        }));
        let txt_device = error_text(&err_dev, &[]);
        assert!(txt_device.contains("commit"));
        assert!(txt_device.contains("check-sync"));
    }

    // exigence: NSO-DEVICE-CHECKSYNC-03
    #[test]
    fn test_text_error_unfinished_transaction() {
        let id = DeviceId::new("r1").expect("id valide");
        let id_tx = IdTransaction::from_value(0x67a1c2d3);
        let err = NorthError::Transaction(Box::new(TxnError::UnfinishedTransaction {
            device: id.clone(),
            transaction: id_tx,
            commit: CommitNumber(12),
        }));

        let t_open = UnfinishedTransaction {
            id: id_tx,
            device: id.clone(),
            fingerprint: "0000000000000000000000000000000000000000000000000000000000000000"
                .parse()
                .expect("emp"),
            commit: CommitNumber(12),
            author: "alice".to_owned(),
            timestamp: Timestamp(1_700_000_000_000),
            state: TransactionState::Opened,
        };
        let txt_open = error_text(&err, std::slice::from_ref(&t_open));
        assert!(txt_open.contains("arrêt brutal"));
        assert!(txt_open.contains("sync-from"));
        assert!(txt_open.contains("acquitter"));

        let mut t_uncertain = t_open.clone();
        t_uncertain.state = TransactionState::UncertainFailure;
        let txt_uncertain = error_text(&err, &[t_uncertain]);
        assert!(txt_uncertain.contains("effet incertain"));

        let mut t_modified = t_open;
        t_modified.state = TransactionState::ModifiedFailure;
        let txt_modified = error_text(&err, &[t_modified]);
        assert!(txt_modified.contains("effet modifié"));

        let txt_unknown = error_text(&err, &[]);
        assert!(txt_unknown.contains("état inconnu"));
    }

    // exigence: NSO-CLI-COMMANDE-14
    #[test]
    fn test_text_error_usage() {
        let e = NorthError::Usage {
            message: "commande inconnue « bidule »".to_owned(),
        };
        let txt = error_text(&e, &[]);
        assert!(txt.contains("bidule"));
        assert!(txt.ends_with("voir : nos-server aide"));
    }

    // exigence: NSO-CLI-CONFIG-03
    #[test]
    fn test_split_set() {
        assert_eq!(
            split_set("/ex-conf:conf/description=nouvelle").expect("valide"),
            ("/ex-conf:conf/description", "nouvelle")
        );
        assert_eq!(
            split_set("/ex-conf:conf/interface[nom='eth0=test']/mtu=1500").expect("valide"),
            ("/ex-conf:conf/interface[nom='eth0=test']/mtu", "1500")
        );
        assert_eq!(
            split_set(r#"/ex-conf:conf/interface[nom="a=b"]/description=val=1"#)
                .expect("valide"),
            (r#"/ex-conf:conf/interface[nom="a=b"]/description"#, "val=1")
        );
        assert_eq!(
            split_set("/ex-conf:conf/description=").expect("valide"),
            ("/ex-conf:conf/description", "")
        );
        match split_set("/ex-conf:conf/description") {
            Err(NorthError::Usage { message }) => {
                assert!(message.contains("ne contient pas de signe « = »"));
            }
            other => panic!("attendu ErreurNord::Usage, obtenu {other:?}"),
        }
    }

    // exigence: NSO-CLI-COMMANDE-14
    #[test]
    fn test_parse_arguments_globals() {
        let a = |args: &[&str]| -> Vec<String> { args.iter().map(|s| (*s).to_owned()).collect() };
        let args = a(&["--donnees", "mon-dossier", "aide"]);
        let (glob, remains) = separate_globals(&args).expect("globales valides");
        assert_eq!(
            glob.data.as_deref(),
            Some(std::path::Path::new("mon-dossier"))
        );
        assert_eq!(remains, ["aide"]);

        let args_duplicate = a(&["--donnees", "d1", "--donnees", "d2", "aide"]);
        match separate_globals(&args_duplicate) {
            Err(NorthError::Usage { message }) => assert!(message.contains("donnée deux fois")),
            other => panic!("attendu erreur doublon, obtenu {other:?}"),
        }

        let args_missing = a(&["--donnees"]);
        match separate_globals(&args_missing) {
            Err(NorthError::Usage { message }) => assert!(message.contains("attend une valeur")),
            other => panic!("attendu erreur valeur manquante, obtenu {other:?}"),
        }
    }

    // exigence: NSO-CLI-COMMANDE-14
    #[test]
    fn test_parse_command_arguments() {
        let a = |args: &[&str]| -> Vec<String> { args.iter().map(|s| (*s).to_owned()).collect() };

        assert_eq!(
            parse_arguments(&a(&["aide"])).expect("aide"),
            Command::Help
        );
        assert_eq!(
            parse_arguments(&a(&["--help"])).expect("help"),
            Command::Help
        );
        assert_eq!(parse_arguments(&a(&["-h"])).expect("-h"), Command::Help);
        assert_eq!(
            parse_arguments(&a(&["equipements"])).expect("equipements"),
            Command::Devices
        );
        assert_eq!(
            parse_arguments(&a(&["equipement", "lister"])).expect("equipement lister"),
            Command::Devices
        );

        let c_sync = parse_arguments(&a(&["equipement", "r1", "sync-from"])).expect("sync-from");
        assert!(matches!(c_sync, Command::SyncFrom { .. }));

        let c_check =
            parse_arguments(&a(&["equipement", "r1", "check-sync"])).expect("check-sync");
        assert!(matches!(c_check, Command::CheckSync { .. }));

        let c_cmp = parse_arguments(&a(&["equipement", "r1", "compare-config"]))
            .expect("compare-config");
        assert!(matches!(c_cmp, Command::CompareConfig { .. }));

        let c_show =
            parse_arguments(&a(&["equipement", "r1", "show-config"])).expect("show-config");
        assert!(matches!(c_show, Command::ShowConfig { path: None, .. }));

        let c_plan = parse_arguments(&a(&[
            "equipement",
            "r1",
            "plan",
            "--set",
            "/ex-conf:conf/description=nouvelle",
        ]))
        .expect("plan");
        assert!(matches!(c_plan, Command::Plan { .. }));

        assert_usage(
            parse_arguments(&a(&["equipement", "r1", "plan"])),
            "au moins une modification",
        );

        let c_acq = parse_arguments(&a(&["equipement", "r1", "acquitter"])).expect("acquitter");
        assert!(matches!(
            c_acq,
            Command::Acknowledge {
                confirm: false,
                ..
            }
        ));

        assert_usage(
            parse_arguments(&a(&["equipement", "r1", "acquitter", "--confirmer"])),
            "--raison",
        );

        let c_history = parse_arguments(&a(&["historique"])).expect("historique");
        assert!(matches!(c_history, Command::History { .. }));

        let c_h_number = parse_arguments(&a(&["historique", "14"])).expect("historique 14");
        assert!(matches!(
            c_h_number,
            Command::CommitHistory {
                number_value: CommitNumber(14),
                ..
            }
        ));

        assert_usage(
            parse_arguments(&a(&["historique", "14", "--limite", "5"])),
            "--limite",
        );
        assert_usage(
            parse_arguments(&a(&["bidule"])),
            "commande inconnue « bidule »",
        );
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn test_format_debug_commands_and_modifications() {
        let cur_path = DataPath::parse("/ex-conf:conf/description").expect("chemin");
        let m1 = Modification::Define {
            path: cur_path.clone(),
            value: "secret_value".to_owned(),
        };
        let m2 = Modification::Delete { path: cur_path };
        let m3 = Modification::File(PathBuf::from("edition.xml"));
        let dbg1 = format!("{m1:?}");
        assert!(!dbg1.contains("secret_value"));
        assert!(dbg1.contains("***"));
        assert!(format!("{m2:?}").contains("Supprimer"));
        assert!(format!("{m3:?}").contains("edition.xml"));

        let id = DeviceId::new("r1").expect("id");
        let cmds = vec![
            Command::Help,
            Command::Devices,
            Command::Add {
                id: id.clone(),
                host: "1.2.3.4".to_owned(),
                port: Some(830),
                profile: "p".to_owned(),
                fingerprint_host: "sha".to_owned(),
                var_user: "SECRET_U".to_owned(),
                var_password: "SECRET_P".to_owned(),
            },
            Command::Remove { id: id.clone() },
            Command::LoadModels { id: id.clone() },
            Command::SyncFrom { id: id.clone() },
            Command::CheckSync { id: id.clone() },
            Command::Acknowledge {
                id: id.clone(),
                reason: Some("raison_secrete".to_owned()),
                confirm: true,
                author: Some("auteur_secret".to_owned()),
            },
            Command::CompareConfig { id: id.clone() },
            Command::ShowConfig {
                id: id.clone(),
                path: None,
            },
            Command::Plan {
                id: id.clone(),
                modifications: vec![m1.clone()],
                format: OutputFormat::Text,
            },
            Command::Apply {
                id: id.clone(),
                modifications: vec![m1],
                fingerprint: None,
                message: Some("message_secret".to_owned()),
                author: Some("auteur_secret".to_owned()),
            },
            Command::History {
                device: Some(id.clone()),
                limit: Some(5),
                markers: true,
            },
            Command::CommitHistory {
                number_value: CommitNumber(1),
                device: Some(id),
            },
        ];
        for c in cmds {
            let s = format!("{c:?}");
            assert!(!s.contains("secret_value"), "secret dans debug : {s}");
            assert!(!s.contains("SECRET_U"), "nom var u dans debug : {s}");
            assert!(!s.contains("SECRET_P"), "nom var p dans debug : {s}");
            assert!(!s.contains("raison_secrete"), "raison dans debug : {s}");
            assert!(!s.contains("message_secret"), "message dans debug : {s}");
            assert!(!s.contains("auteur_secret"), "auteur dans debug : {s}");
            if let Command::Plan { .. } | Command::Apply { .. } = c {
                assert!(s.contains("***"), "masquage attendu dans {s}");
            }
        }
    }

    // exigence: NSO-CLI-COMMANDE-14
    #[test]
    fn test_codes_and_formats() {
        assert_eq!(u8::from(ExitCode::Success), 0);
        assert_eq!(u8::from(ExitCode::Drift), 1);
        assert_eq!(u8::from(ExitCode::Usage), 2);
        assert_eq!(u8::from(ExitCode::Device), 3);
        assert_eq!(u8::from(ExitCode::VerificationFailed), 4);
        assert_eq!(u8::from(ExitCode::ExpiredPlan), 5);
        assert_eq!(u8::from(ExitCode::Storage), 6);
        assert_eq!(u8::from(ExitCode::ValidationDenied), 7);
        assert_eq!(u8::from(ExitCode::Models), 8);
        assert_eq!(u8::from(ExitCode::UnknownDevice), 9);
        assert_eq!(u8::from(ExitCode::UnknownEffect), 10);
        assert_ne!(OutputFormat::Text, OutputFormat::Xml);
        assert_eq!(
            GlobalOptions::default(),
            GlobalOptions {
                config: None,
                data: None,
                cache_schemas: None,
                profiles: None,
            }
        );
    }

    // exigence: NSO-CLI-COMMANDE-14
    #[test]
    fn test_help_and_separate_globals() {
        let text = help();
        assert!(text.contains("nos-server"));
        assert!(text.contains("equipement"));
        assert!(text.contains("--set"));

        let a = |args: &[&str]| -> Vec<String> { args.iter().map(|s| (*s).to_owned()).collect() };
        let binding = a(&[
            "--config",
            "cfg.yaml",
            "--cache-schemas",
            "cache",
            "--profils",
            "prof",
            "aide",
        ]);
        let (glob, remains) = separate_globals(&binding).expect("globales");
        assert_eq!(
            glob.config.as_deref(),
            Some(std::path::Path::new("cfg.yaml"))
        );
        assert_eq!(
            glob.cache_schemas.as_deref(),
            Some(std::path::Path::new("cache"))
        );
        assert_eq!(glob.profiles.as_deref(), Some(std::path::Path::new("prof")));
        assert_eq!(remains, ["aide"]);

        assert_usage(
            separate_globals(&a(&["--config"])).map(|_| Command::Help),
            "attend une valeur",
        );
        assert_usage(
            separate_globals(&a(&["--cache-schemas"])).map(|_| Command::Help),
            "attend une valeur",
        );
        assert_usage(
            separate_globals(&a(&["--profils"])).map(|_| Command::Help),
            "attend une valeur",
        );
        assert_usage(
            separate_globals(&a(&["--config", "c1", "--config", "c2", "aide"]))
                .map(|_| Command::Help),
            "donnée deux fois",
        );
        assert_usage(
            separate_globals(&a(&[
                "--cache-schemas",
                "c1",
                "--cache-schemas",
                "c2",
                "aide",
            ]))
            .map(|_| Command::Help),
            "donnée deux fois",
        );
        assert_usage(
            separate_globals(&a(&["--profils", "p1", "--profils", "p2", "aide"]))
                .map(|_| Command::Help),
            "donnée deux fois",
        );
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn test_parse_arguments_errors_add() {
        let a = |args: &[&str]| -> Vec<String> { args.iter().map(|s| (*s).to_owned()).collect() };
        assert_usage(
            parse_arguments(&a(&[
                "equipement",
                "r1",
                "ajouter",
                "--profil",
                "p",
                "--empreinte-hote",
                "s",
                "--var-utilisateur",
                "U",
                "--var-mot-de-passe",
                "P",
            ])),
            "obligatoire --hote",
        );
        assert_usage(
            parse_arguments(&a(&[
                "equipement",
                "r1",
                "ajouter",
                "--hote",
                "h",
                "--empreinte-hote",
                "s",
                "--var-utilisateur",
                "U",
                "--var-mot-de-passe",
                "P",
            ])),
            "obligatoire --profil",
        );
        assert_usage(
            parse_arguments(&a(&[
                "equipement",
                "r1",
                "ajouter",
                "--hote",
                "h",
                "--profil",
                "p",
                "--var-utilisateur",
                "U",
                "--var-mot-de-passe",
                "P",
            ])),
            "obligatoire --empreinte-hote",
        );
        assert_usage(
            parse_arguments(&a(&[
                "equipement",
                "r1",
                "ajouter",
                "--hote",
                "h",
                "--profil",
                "p",
                "--empreinte-hote",
                "s",
                "--var-mot-de-passe",
                "P",
            ])),
            "obligatoire --var-utilisateur",
        );
        assert_usage(
            parse_arguments(&a(&[
                "equipement",
                "r1",
                "ajouter",
                "--hote",
                "h",
                "--profil",
                "p",
                "--empreinte-hote",
                "s",
                "--var-utilisateur",
                "U",
            ])),
            "obligatoire --var-mot-de-passe",
        );
        assert_usage(
            parse_arguments(&a(&[
                "equipement",
                "r1",
                "ajouter",
                "--hote",
                "h",
                "--port",
                "0",
                "--profil",
                "p",
                "--empreinte-hote",
                "s",
                "--var-utilisateur",
                "U",
                "--var-mot-de-passe",
                "P",
            ])),
            "attend un entier de 1 à 65535",
        );
        assert_usage(
            parse_arguments(&a(&[
                "equipement",
                "r1",
                "ajouter",
                "--hote",
                "h",
                "--port",
                "abc",
                "--profil",
                "p",
                "--empreinte-hote",
                "s",
                "--var-utilisateur",
                "U",
                "--var-mot-de-passe",
                "P",
            ])),
            "attend un entier de 1 à 65535",
        );
        assert_usage(
            parse_arguments(&a(&[
                "equipement",
                "r1",
                "ajouter",
                "--hote",
                "h",
                "--port",
            ])),
            "attend une valeur",
        );
        assert_usage(
            parse_arguments(&a(&["equipement", "r1", "ajouter", "--inconnu"])),
            "option inconnue « --inconnu »",
        );
        assert_usage(
            parse_arguments(&a(&["equipement", "r1", "ajouter", "inattendu"])),
            "argument inattendu",
        );
        assert_usage(
            parse_arguments(&a(&["equipement", "r1", "ajouter", "--hote"])),
            "attend une valeur",
        );
        assert_usage(
            parse_arguments(&a(&["equipement", "r1", "ajouter", "--profil"])),
            "attend une valeur",
        );

        let base = &[
            "equipement",
            "r1",
            "ajouter",
            "--hote",
            "h",
            "--profil",
            "p",
            "--empreinte-hote",
            "s",
            "--var-utilisateur",
            "U",
            "--var-mot-de-passe",
            "P",
        ];
        let with = |extra: &[&str]| -> Vec<String> {
            let mut v = a(base);
            v.extend(a(extra));
            v
        };
        assert_usage(
            parse_arguments(&with(&["--hote", "h2"])),
            "donnée deux fois",
        );
        assert_usage(
            parse_arguments(&with(&["--profil", "p2"])),
            "donnée deux fois",
        );
        assert_usage(
            parse_arguments(&with(&["--empreinte-hote", "s2"])),
            "donnée deux fois",
        );
        assert_usage(
            parse_arguments(&with(&["--var-utilisateur", "U2"])),
            "donnée deux fois",
        );
        assert_usage(
            parse_arguments(&with(&["--var-mot-de-passe", "P2"])),
            "donnée deux fois",
        );
        assert_usage(
            parse_arguments(&with(&["--port", "830", "--port", "831"])),
            "donnée deux fois",
        );
    }

    // exigence: NSO-CLI-COMMANDE-14
    #[test]
    fn test_parse_arguments_errors_other_commands() {
        let a = |args: &[&str]| -> Vec<String> { args.iter().map(|s| (*s).to_owned()).collect() };
        assert_usage(parse_arguments(&a(&["equipement"])), "argument <id>");
        assert_usage(
            parse_arguments(&a(&["equipement", "r1"])),
            "sous-commande manquante",
        );

        assert_usage(
            parse_arguments(&a(&["equipement", "r1", "retirer", "--extra"])),
            "option inconnue « --extra »",
        );
        assert_usage(
            parse_arguments(&a(&["equipement", "r1", "retirer", "extra"])),
            "argument inattendu",
        );
        assert_usage(
            parse_arguments(&a(&["equipement", "r1", "charger-modeles", "--extra"])),
            "option inconnue « --extra »",
        );
        assert_usage(
            parse_arguments(&a(&["equipement", "r1", "charger-modeles", "extra"])),
            "argument inattendu",
        );
        assert_usage(
            parse_arguments(&a(&["equipement", "r1", "sync-from", "--extra"])),
            "option inconnue « --extra »",
        );
        assert_usage(
            parse_arguments(&a(&["equipement", "r1", "sync-from", "extra"])),
            "argument inattendu",
        );
        assert_usage(
            parse_arguments(&a(&["equipement", "r1", "check-sync", "--extra"])),
            "option inconnue « --extra »",
        );
        assert_usage(
            parse_arguments(&a(&["equipement", "r1", "check-sync", "extra"])),
            "argument inattendu",
        );
        assert_usage(
            parse_arguments(&a(&["equipement", "r1", "compare-config", "--extra"])),
            "option inconnue « --extra »",
        );
        assert_usage(
            parse_arguments(&a(&["equipement", "r1", "compare-config", "extra"])),
            "argument inattendu",
        );

        assert_usage(
            parse_arguments(&a(&["equipement", "r1", "show-config", "--extra"])),
            "option inconnue « --extra »",
        );
        assert_usage(
            parse_arguments(&a(&[
                "equipement",
                "r1",
                "show-config",
                "/mod:c1",
                "/mod:c2",
            ])),
            "argument inattendu",
        );
        assert_usage(
            parse_arguments(&a(&["equipement", "r1", "show-config", "chemin invalide"])),
            "chemin invalide",
        );

        assert_usage(
            parse_arguments(&a(&["equipement", "r1", "acquitter", "--raison"])),
            "attend une valeur",
        );
        assert_usage(
            parse_arguments(&a(&[
                "equipement",
                "r1",
                "acquitter",
                "--raison",
                "r1",
                "--raison",
                "r2",
            ])),
            "donnée deux fois",
        );
        assert_usage(
            parse_arguments(&a(&[
                "equipement",
                "r1",
                "acquitter",
                "--confirmer",
                "--confirmer",
            ])),
            "donnée deux fois",
        );
        assert_usage(
            parse_arguments(&a(&["equipement", "r1", "acquitter", "--auteur"])),
            "attend une valeur",
        );
        assert_usage(
            parse_arguments(&a(&[
                "equipement",
                "r1",
                "acquitter",
                "--auteur",
                "a1",
                "--auteur",
                "a2",
            ])),
            "donnée deux fois",
        );
        assert_usage(
            parse_arguments(&a(&["equipement", "r1", "acquitter", "--inconnu"])),
            "option inconnue « --inconnu »",
        );
        assert_usage(
            parse_arguments(&a(&["equipement", "r1", "acquitter", "inattendu"])),
            "argument inattendu",
        );

        assert_usage(
            parse_arguments(&a(&["equipement", "r1", "plan", "--format"])),
            "attend une valeur",
        );
        assert_usage(
            parse_arguments(&a(&["equipement", "r1", "plan", "--format", "invalide"])),
            "doit être texte ou xml",
        );
        assert_usage(
            parse_arguments(&a(&[
                "equipement",
                "r1",
                "plan",
                "--format",
                "texte",
                "--format",
                "xml",
            ])),
            "donnée deux fois",
        );
        assert_usage(
            parse_arguments(&a(&["equipement", "r1", "plan", "--set"])),
            "attend une valeur",
        );
        assert_usage(
            parse_arguments(&a(&["equipement", "r1", "plan", "--delete"])),
            "attend une valeur",
        );
        assert_usage(
            parse_arguments(&a(&["equipement", "r1", "plan", "--fichier"])),
            "attend une valeur",
        );
        assert_usage(
            parse_arguments(&a(&["equipement", "r1", "plan", "--inconnu"])),
            "option inconnue « --inconnu »",
        );
        assert_usage(
            parse_arguments(&a(&["equipement", "r1", "plan", "inattendu"])),
            "argument inattendu",
        );

        assert_usage(
            parse_arguments(&a(&["equipement", "r1", "appliquer"])),
            "au moins une modification",
        );
        assert_usage(
            parse_arguments(&a(&[
                "equipement",
                "r1",
                "appliquer",
                "--set",
                "/mod:c=1",
                "--empreinte",
            ])),
            "attend une valeur",
        );
        match parse_arguments(&a(&[
            "equipement",
            "r1",
            "appliquer",
            "--set",
            "/mod:c=1",
            "--empreinte",
            "abc",
        ])) {
            Err(NorthError::Transaction(e)) => match *e {
                TxnError::InvalidFingerprint { .. } => {}
                other => panic!("attendu EmpreinteInvalide, obtenu {other:?}"),
            },
            other => panic!("attendu ErreurNord::Transaction, obtenu {other:?}"),
        }
        assert_usage(
            parse_arguments(&a(&[
                "equipement",
                "r1",
                "appliquer",
                "--set",
                "/mod:c=1",
                "--message",
            ])),
            "attend une valeur",
        );
        assert_usage(
            parse_arguments(&a(&[
                "equipement",
                "r1",
                "appliquer",
                "--set",
                "/mod:c=1",
                "--auteur",
            ])),
            "attend une valeur",
        );
        assert_usage(
            parse_arguments(&a(&[
                "equipement",
                "r1",
                "appliquer",
                "--set",
                "/mod:c=1",
                "--inconnu",
            ])),
            "option inconnue « --inconnu »",
        );
        assert_usage(
            parse_arguments(&a(&[
                "equipement",
                "r1",
                "appliquer",
                "--set",
                "/mod:c=1",
                "inattendu",
            ])),
            "argument inattendu",
        );

        assert_usage(
            parse_arguments(&a(&["historique", "--equipement"])),
            "attend une valeur",
        );
        assert_usage(
            parse_arguments(&a(&[
                "historique",
                "--equipement",
                "r1",
                "--equipement",
                "r2",
            ])),
            "donnée deux fois",
        );
        assert_usage(
            parse_arguments(&a(&["historique", "--limite"])),
            "attend une valeur",
        );
        assert_usage(
            parse_arguments(&a(&["historique", "--limite", "0"])),
            "positif (≥ 1)",
        );
        assert_usage(
            parse_arguments(&a(&["historique", "--limite", "abc"])),
            "positif (≥ 1)",
        );
        assert_usage(
            parse_arguments(&a(&["historique", "--limite", "5", "--limite", "6"])),
            "donnée deux fois",
        );
        assert_usage(
            parse_arguments(&a(&["historique", "--marqueurs", "--marqueurs"])),
            "donnée deux fois",
        );
        assert_usage(
            parse_arguments(&a(&["historique", "--inconnu"])),
            "option inconnue « --inconnu »",
        );
        assert_usage(
            parse_arguments(&a(&["historique", "0"])),
            "positif (≥ 1)",
        );
        assert_usage(
            parse_arguments(&a(&["historique", "abc"])),
            "positif (≥ 1)",
        );
        assert_usage(
            parse_arguments(&a(&["historique", "1", "2"])),
            "argument inattendu",
        );

        assert_usage(
            parse_arguments(&a(&["aide", "--donnees", "d"])),
            "argument inattendu",
        );
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn test_variant_error_exit_code_via_failure() {
        use nos_data::errors::{DataError, ValidationReport};
        use nos_devices::errors::DeviceError;

        let id = DeviceId::new("r1").expect("id valide");
        let id_tx = IdTransaction::from_value(1);
        let fp = "0000000000000000000000000000000000000000000000000000000000000000"
            .parse::<PlanFingerprint>()
            .expect("emp");
        let ctx = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .compile()
                .expect("ctx"),
        );

        let verify = |err_txn: TxnError, expected: ExitCode| {
            let mut buf = Vec::new();
            let code = failure(&mut buf, NorthError::Transaction(Box::new(err_txn)));
            assert_eq!(code, expected);
            assert!(!buf.is_empty());
        };

        // 1. ValidationRefusee -> 7
        verify(
            TxnError::ValidationDenied(ValidationReport {
                errors: Vec::new(),
            }),
            ExitCode::ValidationDenied,
        );
        // 2. Donnees -> 7
        verify(
            TxnError::Data(DataError::ImmutableKey {
                path: DataPath::root(),
            }),
            ExitCode::ValidationDenied,
        );
        // 3. EmpreinteDifferente -> 5
        verify(
            TxnError::DifferentFingerprint {
                expected_value: fp,
                computed: fp,
            },
            ExitCode::ExpiredPlan,
        );
        // 4. PlanPerime -> 5
        verify(
            TxnError::ExpiredPlan {
                device: id.clone(),
                base: CommitNumber(1),
                present: Some(CommitNumber(2)),
            },
            ExitCode::ExpiredPlan,
        );
        // 5. TransactionInachevee -> 5
        verify(
            TxnError::UnfinishedTransaction {
                device: id.clone(),
                transaction: id_tx,
                commit: CommitNumber(10),
            },
            ExitCode::ExpiredPlan,
        );
        // 6. VerificationEchouee -> 4
        verify(
            TxnError::VerificationFailed {
                device: id.clone(),
                difference: Difference::empty(Arc::clone(&ctx)),
            },
            ExitCode::VerificationFailed,
        );
        // 7. ApplicationNonVerifiee -> 4
        verify(
            TxnError::UnverifiedApplication {
                device: id.clone(),
                source: Box::new(DeviceError::UnknownCapabilities {
                    device: id.clone(),
                }),
            },
            ExitCode::VerificationFailed,
        );
        // 8. HorsSynchro -> 1
        verify(
            TxnError::OutOfSync {
                device: id.clone(),
                difference: Difference::empty(Arc::clone(&ctx)),
            },
            ExitCode::Drift,
        );
        // 9. EchecEquipement Inchange -> 3
        let conn_err = Box::new(nos_connect::errors::ConnectionError::Network {
            host: "127.0.0.1:830".to_owned(),
            message: "panne".to_owned(),
        });
        verify(
            TxnError::DeviceFailure {
                device: id.clone(),
                step: "commit".to_owned(),
                effect: EffectOnDevice::Unchanged,
                source: conn_err.clone(),
            },
            ExitCode::Device,
        );
        // 10. EchecEquipement Incertain -> 10
        verify(
            TxnError::DeviceFailure {
                device: id.clone(),
                step: "commit".to_owned(),
                effect: EffectOnDevice::Uncertain,
                source: conn_err.clone(),
            },
            ExitCode::UnknownEffect,
        );
        // 11. EchecEquipement Modifie -> 4
        verify(
            TxnError::DeviceFailure {
                device: id.clone(),
                step: "commit".to_owned(),
                effect: EffectOnDevice::Modified,
                source: conn_err,
            },
            ExitCode::VerificationFailed,
        );
        // 12. Equipement -> 3
        verify(
            TxnError::Device(Box::new(DeviceError::UnknownCapabilities {
                device: id.clone(),
            })),
            ExitCode::Device,
        );
        // 13. Stockage -> 6
        verify(
            TxnError::Storage(StorageError::BaseObsolete {
                device: id.clone(),
                expected_value: Some(CommitNumber(1)),
                present: Some(CommitNumber(2)),
            }),
            ExitCode::Storage,
        );
        // 14. CopieNonEnregistree -> 6
        verify(
            TxnError::UnrecordedCopy {
                device: id.clone(),
                base: CommitNumber(1),
                source: Box::new(StorageError::BaseObsolete {
                    device: id.clone(),
                    expected_value: Some(CommitNumber(1)),
                    present: Some(CommitNumber(2)),
                }),
            },
            ExitCode::Storage,
        );
        // 15. EquipementInconnu -> 9
        verify(
            TxnError::UnknownDevice {
                device: id.clone(),
            },
            ExitCode::UnknownDevice,
        );
        // 16. EquipementNonSynchronise -> 9
        verify(
            TxnError::DeviceNotSynchronized {
                device: id.clone(),
            },
            ExitCode::UnknownDevice,
        );
        // 17. EquipementDifferent -> 2
        verify(
            TxnError::DifferentDevice {
                plan: id.clone(),
                provided: DeviceId::new("r2").expect("id"),
            },
            ExitCode::Usage,
        );
        // EmpreinteInvalide -> 2
        verify(
            TxnError::InvalidFingerprint {
                text: "abc".to_owned(),
                reason: "trop court".to_owned(),
            },
            ExitCode::Usage,
        );
        // IdentifiantInvalide -> 2
        verify(
            TxnError::InvalidIdentifier {
                text: "bad id".to_owned(),
                reason: "invalide".to_owned(),
            },
            ExitCode::Usage,
        );
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn test_security_arguments_option_two_positions() {
        let res1 = parse_arguments(&a(&["equipement", "r1", "--mot-de-passe=secret_interdit"]));
        match res1 {
            Err(NorthError::Usage { message }) => {
                assert!(
                    message.contains("commande inconnue « --mot-de-passe »"),
                    "{message}"
                );
                assert!(
                    !message.contains("secret_interdit"),
                    "secret divulgué : {message}"
                );
            }
            other => panic!("attendu ErreurNord::Usage, obtenu {other:?}"),
        }

        let res2 = parse_arguments(&a(&["--mot-de-passe=secret_interdit", "equipements"]));
        match res2 {
            Err(NorthError::Usage { message }) => {
                assert!(
                    message.contains("commande inconnue « --mot-de-passe »"),
                    "{message}"
                );
                assert!(
                    !message.contains("secret_interdit"),
                    "secret divulgué : {message}"
                );
            }
            other => panic!("attendu ErreurNord::Usage, obtenu {other:?}"),
        }
    }

    // exigence: NSO-CLI-COMMANDE-14
    #[test]
    fn test_text_error_unknown_commit_without_help() {
        let e = NorthError::Usage {
            message: "commit 99999 inconnu".to_owned(),
        };
        let txt = error_text(&e, &[]);
        assert_eq!(txt, "commit 99999 inconnu");
        assert!(!txt.contains("voir : nos-server aide"));
    }

    // exigence: NSO-CLI-COMMANDE-14
    #[tokio::test]
    async fn test_execute_dyn_write() {
        let ctx = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .compile()
                .expect("ctx"),
        );
        let engine = TestEngine::new(ctx);
        let mut output: Box<dyn std::io::Write> = Box::new(Vec::new());
        let mut errors: Box<dyn std::io::Write> = Box::new(Vec::new());
        let code = execute(&a(&["aide"]), &engine, output.as_mut(), errors.as_mut()).await;
        assert_eq!(code, ExitCode::Success);
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn test_format_commit_detail() {
        let id = DeviceId::new("r1").expect("id");
        let ctx = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .compile()
                .expect("ctx"),
        );
        let tree = DataTree::new(ctx);
        let detail = DetailCommit {
            summary: CommitSummary {
                number_value: CommitNumber(14),
                author: "alice".to_owned(),
                timestamp: Timestamp(1_700_000_000_000),
                message: "ligne1\n\nligne2".to_owned(),
                devices: vec![id.clone()],
            },
            changes: vec![
                RecordedChange::Record {
                    device: id.clone(),
                    record: Some(b"fiche".to_vec()),
                },
                RecordedChange::Record {
                    device: id.clone(),
                    record: None,
                },
            ],
        };
        let s1 = format_commit_detail(&detail, Some(&id), Some(Some(&tree)));
        assert!(s1.contains("fiche enregistrée"));
        assert!(s1.contains("fiche retirée"));
        assert!(s1.contains("configuration de r1"));

        let s2 = format_commit_detail(&detail, None, None);
        assert!(s2.contains("commit 14"));
    }

    // exigence: NSO-CLI-CONFIG-03
    #[test]
    fn test_build_edition_missing_value_refused() {
        let ctx = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .compile()
                .expect("ctx"),
        );
        let cur_path = DataPath::parse("/inconnu:feuille").expect("chemin");
        let mods = vec![Modification::Define {
            path: cur_path,
            value: "123".to_owned(),
        }];
        let res = build_edition(&ctx, &mods);
        assert!(matches!(res, Err(NorthError::Data(_))));
    }

    #[derive(Default)]
    struct TestStateEngine {
        transactions_to_resolve_res: Option<Result<Vec<UnfinishedTransaction>, NorthError>>,
        close_transactions_res: Option<Result<Vec<CommitNumber>, NorthError>>,
        close_transactions_calls: Vec<(DeviceId, String, String)>,
        sync_from_result: Option<Result<SyncReport, NorthError>>,
        compute_plan_result: Option<Result<Plan, NorthError>>,
        apply_plan_result: Option<Result<ApplicationReport, NorthError>>,
        apply_plan_calls: Vec<(Option<PlanFingerprint>, String, String)>,
    }

    struct TestEngine {
        ctx: Arc<YangContext>,
        state: std::sync::Mutex<TestStateEngine>,
    }

    impl TestEngine {
        fn new(ctx: Arc<YangContext>) -> Self {
            Self {
                ctx,
                state: std::sync::Mutex::new(TestStateEngine::default()),
            }
        }
    }

    impl Engine for TestEngine {
        fn author_by_default(&self) -> String {
            "testeur".to_owned()
        }
        async fn list_devices(&self) -> Result<Vec<Device>, NorthError> {
            let eq = Device::new(
                "r1",
                "127.0.0.1",
                "nokia-sros",
                nos_devices::inventory::CredentialsSource::Environment {
                    user: "U".to_owned(),
                    password: "P".to_owned(),
                },
                "sha",
            )
            .expect("eq");
            Ok(vec![eq])
        }
        async fn add_device(
            &self,
            _dev: Device,
            _author: &str,
        ) -> Result<CommitNumber, NorthError> {
            Ok(CommitNumber(1))
        }
        async fn remove_device(
            &self,
            _id: &DeviceId,
            _author: &str,
        ) -> Result<CommitNumber, NorthError> {
            Ok(CommitNumber(2))
        }
        async fn load_models(
            &self,
            _id: &DeviceId,
            _author: &str,
        ) -> Result<Arc<YangContext>, NorthError> {
            Ok(Arc::clone(&self.ctx))
        }
        async fn models(&self, _id: &DeviceId) -> Result<Arc<YangContext>, NorthError> {
            Ok(Arc::clone(&self.ctx))
        }
        async fn sync_from(
            &self,
            _id: &DeviceId,
            _author: &str,
        ) -> Result<SyncReport, NorthError> {
            let mut st = self.state.lock().expect("lock");
            if let Some(res) = st.sync_from_result.take() {
                res
            } else {
                Ok(SyncReport {
                    version: Some(CommitNumber(3)),
                    unchanged: true,
                    size: 10,
                    changes: nos_data::diff::DiffSummary::default(),
                    capabilities: Vec::new(),
                    duration: std::time::Duration::ZERO,
                })
            }
        }
        async fn close_transactions(
            &self,
            id: &DeviceId,
            author: &str,
            reason: &str,
        ) -> Result<Vec<CommitNumber>, NorthError> {
            let mut st = self.state.lock().expect("lock");
            st.close_transactions_calls.push((
                id.clone(),
                author.to_owned(),
                reason.to_owned(),
            ));
            if let Some(res) = st.close_transactions_res.take() {
                res
            } else {
                Ok(vec![CommitNumber(4)])
            }
        }
        async fn transactions_to_resolve(
            &self,
            _id: &DeviceId,
        ) -> Result<Vec<UnfinishedTransaction>, NorthError> {
            let mut st = self.state.lock().expect("lock");
            if let Some(res) = st.transactions_to_resolve_res.take() {
                res
            } else {
                Ok(Vec::new())
            }
        }
        async fn verify_drifts(&self, _id: &DeviceId) -> Result<DriftReport, NorthError> {
            Ok(DriftReport {
                state: SyncState::NeverSynced,
                difference: Difference::empty(Arc::clone(&self.ctx)),
                version_reference: None,
            })
        }
        async fn read_config(
            &self,
            _id: &DeviceId,
            _v: Option<CommitNumber>,
        ) -> Result<Option<DataTree>, NorthError> {
            Ok(Some(DataTree::new(Arc::clone(&self.ctx))))
        }
        async fn compute_plan(
            &self,
            _id: &DeviceId,
            _c: ModificationTarget,
        ) -> Result<Plan, NorthError> {
            let mut st = self.state.lock().expect("lock");
            if let Some(res) = st.compute_plan_result.take() {
                res
            } else {
                Err(NorthError::Usage {
                    message: "non supporté en test simple".to_owned(),
                })
            }
        }
        async fn apply_plan(
            &self,
            _p: &Plan,
            fp: Option<PlanFingerprint>,
            msg: &str,
            aut: &str,
        ) -> Result<ApplicationReport, NorthError> {
            let mut st = self.state.lock().expect("lock");
            st.apply_plan_calls
                .push((fp, msg.to_owned(), aut.to_owned()));
            if let Some(res) = st.apply_plan_result.take() {
                res
            } else {
                Err(NorthError::Usage {
                    message: "non supporté en test simple".to_owned(),
                })
            }
        }
        async fn log(
            &self,
            _dev: Option<&DeviceId>,
        ) -> Result<Vec<CommitSummary>, NorthError> {
            Ok(Vec::new())
        }
        async fn detail_commit(
            &self,
            _n: CommitNumber,
        ) -> Result<Option<DetailCommit>, NorthError> {
            Ok(None)
        }
    }

    // exigence: NSO-CLI-COMMANDE-14
    #[tokio::test]
    async fn test_execute_various_branches() {
        let ctx = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .compile()
                .expect("ctx"),
        );
        let engine = TestEngine::new(ctx);
        let a = |args: &[&str]| -> Vec<String> { args.iter().map(|s| (*s).to_owned()).collect() };

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            execute(&a(&["aide"]), &engine, &mut out, &mut err).await,
            ExitCode::Success
        );
        assert_eq!(
            execute(&a(&["equipements"]), &engine, &mut out, &mut err).await,
            ExitCode::Success
        );
        assert_eq!(
            execute(
                &a(&["equipement", "r1", "retirer"]),
                &engine,
                &mut out,
                &mut err
            )
            .await,
            ExitCode::Success
        );
        assert_eq!(
            execute(
                &a(&["equipement", "r1", "charger-modeles"]),
                &engine,
                &mut out,
                &mut err
            )
            .await,
            ExitCode::Success
        );
        assert_eq!(
            execute(
                &a(&["equipement", "r1", "sync-from"]),
                &engine,
                &mut out,
                &mut err
            )
            .await,
            ExitCode::Success
        );
        assert_eq!(
            execute(
                &a(&["equipement", "r1", "compare-config"]),
                &engine,
                &mut out,
                &mut err
            )
            .await,
            ExitCode::Drift
        );
        assert_eq!(
            execute(
                &a(&["equipement", "r1", "show-config"]),
                &engine,
                &mut out,
                &mut err
            )
            .await,
            ExitCode::Success
        );
        assert_eq!(
            execute(&a(&["historique", "99"]), &engine, &mut out, &mut err).await,
            ExitCode::Usage
        );
        assert_eq!(
            execute(
                &a(&["historique", "--limite", "5"]),
                &engine,
                &mut out,
                &mut err
            )
            .await,
            ExitCode::Success
        );
    }

    // exigence: NSO-CLI-CONFIG-04
    // exigence: BRIEF-SIG-1
    #[tokio::test]
    async fn test_point_1_apply_empty_plan_with_false_fingerprint_refused() {
        let ctx = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .add_module_text(
                    r#"module ex-conf {
  yang-version 1.1;
  namespace "urn:example:conf";
  prefix ex;
  revision 2024-01-01;
  container conf {
    leaf description { type string; }
    list interface {
      key "nom";
      leaf nom { type string; }
      leaf description { type string; }
      leaf mtu { type uint16; }
    }
  }
}
"#,
                    nos_yang::context::FormatSource::Yang,
                )
                .expect("module")
                .compile()
                .expect("ctx"),
        );
        let engine = TestEngine::new(Arc::clone(&ctx));
        let id = DeviceId::new("r1").expect("id");
        let fp_fake: PlanFingerprint =
            "1111111111111111111111111111111111111111111111111111111111111111"
                .parse()
                .expect("emp");
        let fp_empty: PlanFingerprint =
            "0000000000000000000000000000000000000000000000000000000000000000"
                .parse()
                .expect("emp");

        let plan_empty = Plan {
            id: IdTransaction::new(),
            device: id.clone(),
            version_base: CommitNumber(1),
            target: nos_data::tree::IdDatastore::Running,
            difference: Difference::empty(Arc::clone(&ctx)),
            desired: DataTree::new(Arc::clone(&ctx)),
            revision_sent: Edition::new_value(Arc::clone(&ctx)),
            load: Vec::new(),
            steps: Vec::new(),
            fingerprint: fp_empty,
            default_operation: nos_data::merge::DefaultOperation::Merge,
            fingerprint_schema: ctx.fingerprint(),
            defaults_mode: nos_data::defaults::DefaultMode::Explicit,
        };

        {
            let mut st = engine.state.lock().expect("lock");
            st.compute_plan_result = Some(Ok(plan_empty));
            st.apply_plan_result = Some(Err(NorthError::Transaction(Box::new(
                TxnError::DifferentFingerprint {
                    expected_value: fp_fake,
                    computed: fp_empty,
                },
            ))));
        }

        let a = |args: &[&str]| -> Vec<String> { args.iter().map(|s| (*s).to_owned()).collect() };
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = execute(
            &a(&[
                "equipement",
                "r1",
                "appliquer",
                "--delete",
                "/ex-conf:conf/interface[nom='eth0']",
                "--empreinte",
                "1111111111111111111111111111111111111111111111111111111111111111",
            ]),
            &engine,
            &mut out,
            &mut err,
        )
        .await;

        assert_eq!(code, ExitCode::ExpiredPlan);
        let err_str = String::from_utf8_lossy(&err);
        assert!(err_str.contains("empreinte"));
        assert_eq!(
            engine
                .state
                .lock()
                .expect("lock")
                .apply_plan_calls
                .len(),
            1
        );
    }

    // exigence: NSO-DEVICE-CHECKSYNC-03
    #[tokio::test]
    async fn test_point_2_check_sync_storage_error_signaled() {
        let ctx = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .compile()
                .expect("ctx"),
        );
        let engine = TestEngine::new(ctx);
        {
            let mut st = engine.state.lock().expect("lock");
            st.transactions_to_resolve_res = Some(Err(NorthError::Storage(Box::new(
                StorageError::BaseObsolete {
                    device: DeviceId::new("r1").expect("id"),
                    expected_value: Some(CommitNumber(1)),
                    present: Some(CommitNumber(2)),
                },
            ))));
        }

        let a = |args: &[&str]| -> Vec<String> { args.iter().map(|s| (*s).to_owned()).collect() };
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = execute(
            &a(&["equipement", "r1", "check-sync"]),
            &engine,
            &mut out,
            &mut err,
        )
        .await;

        assert_eq!(code, ExitCode::Storage);
        let err_str = String::from_utf8_lossy(&err);
        assert!(err_str.contains("erreur :"));
        assert!(err_str.contains("stockage"));
    }

    // exigence: NSO-DEVICE-SYNCFROM-03
    // exigence: NSO-CLI-COMMANDE-14
    #[tokio::test]
    async fn test_point_3_sync_from_failure_closure_displayed_remedy() {
        let ctx = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .compile()
                .expect("ctx"),
        );
        let engine = TestEngine::new(ctx);
        {
            let mut st = engine.state.lock().expect("lock");
            st.close_transactions_res = Some(Err(NorthError::Storage(Box::new(
                StorageError::BaseObsolete {
                    device: DeviceId::new("r1").expect("id"),
                    expected_value: Some(CommitNumber(1)),
                    present: Some(CommitNumber(2)),
                },
            ))));
        }

        let a = |args: &[&str]| -> Vec<String> { args.iter().map(|s| (*s).to_owned()).collect() };
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = execute(
            &a(&["equipement", "r1", "sync-from"]),
            &engine,
            &mut out,
            &mut err,
        )
        .await;

        assert_eq!(code, ExitCode::Storage);
        let out_str = String::from_utf8_lossy(&out);
        assert!(
            out_str.contains("inchangé"),
            "sortie synchro attendue : {out_str}"
        );
        let err_str = String::from_utf8_lossy(&err);
        assert!(
            err_str.contains("la transaction reste à résoudre"),
            "erreur : {err_str}"
        );
        assert!(err_str.contains("relancer sync-from"), "erreur : {err_str}");
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn test_point_4_secrets_not_disclosed_in_errors() {
        let a = |args: &[&str]| -> Vec<String> { args.iter().map(|s| (*s).to_owned()).collect() };

        let res = parse_arguments(&a(&[
            "equipement",
            "r1",
            "ajouter",
            "--mot-de-passe=supersecret123",
        ]));
        match res {
            Err(NorthError::Usage { message }) => {
                assert!(
                    message.contains("option inconnue « --mot-de-passe »"),
                    "{message}"
                );
                assert!(
                    !message.contains("supersecret123"),
                    "secret divulgué : {message}"
                );
            }
            other => panic!("attendu ErreurNord::Usage, obtenu {other:?}"),
        }

        let res_set = split_set("mot-de-passe-ultra-secret");
        match res_set {
            Err(NorthError::Usage { message }) => {
                assert!(
                    !message.contains("mot-de-passe-ultra-secret"),
                    "secret divulgué : {message}"
                );
            }
            other => panic!("attendu ErreurNord::Usage, obtenu {other:?}"),
        }
    }

    // exigence: NSO-TXN-HORSBANDE-01
    #[tokio::test]
    async fn test_acknowledge_behavior_and_closure() {
        let a = |args: &[&str]| -> Vec<String> { args.iter().map(|s| (*s).to_owned()).collect() };

        assert_usage(
            parse_arguments(&a(&["equipement", "r1", "acquitter", "--confirmer"])),
            "--raison",
        );
        assert_usage(
            parse_arguments(&a(&[
                "equipement",
                "r1",
                "acquitter",
                "--confirmer",
                "--raison",
                "   ",
            ])),
            "--raison",
        );

        let ctx = Arc::new(
            nos_yang::context::ContextBuilder::new()
                .compile()
                .expect("ctx"),
        );
        let engine = TestEngine::new(ctx);
        let id = DeviceId::new("r1").expect("id");
        let t = UnfinishedTransaction {
            id: IdTransaction::from_value(0x67a1c2d3),
            device: id.clone(),
            fingerprint: "0000000000000000000000000000000000000000000000000000000000000000"
                .parse()
                .expect("emp"),
            commit: CommitNumber(12),
            author: "alice".to_owned(),
            timestamp: Timestamp(1_700_000_000_000),
            state: TransactionState::UncertainFailure,
        };
        {
            let mut st = engine.state.lock().expect("lock");
            st.transactions_to_resolve_res = Some(Ok(vec![t]));
        }

        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = execute(
            &a(&["equipement", "r1", "acquitter"]),
            &engine,
            &mut out,
            &mut err,
        )
        .await;
        assert_eq!(code, ExitCode::Usage);
        assert!(String::from_utf8_lossy(&out).contains("1 transaction(s) à résoudre"));
        assert!(String::from_utf8_lossy(&err).contains("rien n'a été clos"));
        assert!(
            engine
                .state
                .lock()
                .expect("lock")
                .close_transactions_calls
                .is_empty()
        );

        out.clear();
        err.clear();
        let code_ok = execute(
            &a(&[
                "equipement",
                "r1",
                "acquitter",
                "--confirmer",
                "--raison",
                "verification manuelle",
                "--auteur",
                "bob",
            ]),
            &engine,
            &mut out,
            &mut err,
        )
        .await;
        assert_eq!(code_ok, ExitCode::Success);
        assert!(String::from_utf8_lossy(&out).contains("1 transaction(s) close(s)"));
        let calls = engine
            .state
            .lock()
            .expect("lock")
            .close_transactions_calls
            .clone();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, id);
        assert_eq!(calls[0].1, "bob");
        assert_eq!(calls[0].2, "acquittement manuel : verification manuelle");
    }

    #[test]
    fn j2_instant_with_offset_is_normalized_to_utc() {
        let utc = parse_instant("2023-11-14T22:13:20Z").expect("instant valide");
        let shifted = parse_instant("2023-11-14T23:13:20+01:00").expect("instant valide");
        assert_eq!(utc, shifted);
    }

    #[test]
    fn j3_parse_extra_argument_and_invalid_option() {
        // exigence: NSO-CLI-COMMANDE-10
        let arguments = a(&["service", "delete", "p1", "c1", "extra"]);
        let error = parse_arguments_services(&arguments);
        assert!(
            matches!(error, Err(NorthError::Usage { message }) if message.contains("argument inattendu"))
        );

        let arguments = a(&["service", "check-sync", "p1", "c1", "--plan"]);
        let error = parse_arguments_services(&arguments);
        assert!(matches!(error, Err(NorthError::Usage { message }) if message.contains("--plan")));
    }

    #[test]
    fn j3_refuses_values_in_unknown_names_optional_keys_and_fingerprint_with_plan() {
        let error =
            parse_arguments_services(&a(&["service", "lister", "--message=mot-de-passe"]))
                .expect_err("option inconnue attendue");
        let text = error.to_string();
        assert!(text.contains("--message"));
        assert!(!text.contains("mot-de-passe"));

        let error = parse_arguments_services(&a(&["service", "--message=mot-de-passe"]))
            .expect_err("sous-commande inconnue attendue");
        let text = error.to_string();
        assert!(text.contains("--message"));
        assert!(!text.contains("mot-de-passe"));

        let error = parse_arguments_services(&a(&["service", "delete", "vpn", "--plan"]))
            .expect_err("clé manquante attendue");
        assert!(matches!(error, NorthError::Usage { message } if message.contains("<cle>")));

        let fingerprint = "0".repeat(64);
        let error = parse_arguments_services(&a(&[
            "service",
            "delete",
            "vpn",
            "instance",
            "--plan",
            "--empreinte",
            &fingerprint,
        ]))
        .expect_err("combinaison plan/empreinte refusée");
        assert!(
            matches!(error, NorthError::Usage { message } if message.contains("incompatible"))
        );
    }

    #[test]
    fn j3_error_transaction_service_keeps_j2_remedy() {
        let device = DeviceId::new("r1").expect("identifiant valide");
        let error =
            NorthError::Service(Box::new(nos_services::errors::ServiceError::Transaction(
                Box::new(TxnError::UnrecordedCopy {
                    device: device.clone(),
                    base: CommitNumber(1),
                    source: Box::new(StorageError::BaseObsolete {
                        device,
                        expected_value: Some(CommitNumber(1)),
                        present: Some(CommitNumber(2)),
                    }),
                }),
            )));
        let mut output = Vec::new();
        let code = service_failure(&mut output, error);
        let text = String::from_utf8(output).expect("texte UTF-8");
        assert_eq!(code, ExitCode::Storage);
        assert!(text.contains("remède : transaction reprendre"));
    }

    #[test]
    fn j3_check_sync_escapes_controls_in_values() {
        assert_eq!(
            escape_controls("ligne\n\u{1b}[31m"),
            "ligne\\n\\u{1b}[31m"
        );
    }

    #[test]
    fn j3_read_service_file_bounded_to_16_mib() {
        const LIMIT: usize = 16 * 1024 * 1024;
        let path = PathBuf::from(format!(
            "target/wp322-fichier-limite-{}.xml",
            std::process::id()
        ));
        std::fs::create_dir_all("target").expect("dossier de build présent");
        let mut file = std::fs::File::create(&path).expect("fichier de mesure créé");
        file
            .write_all(&vec![b'x'; LIMIT])
            .expect("fixture de 16 Mio écrite");
        drop(file);

        let start = std::time::Instant::now();
        let content = read_service_file(&path).expect("limite acceptée");
        let duration = start.elapsed();
        eprintln!("WP322 lecture de 16 Mio en release : {duration:?}");
        assert_eq!(content.len(), LIMIT);

        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .expect("fichier rouvert");
        file.write_all(b"x").expect("octet surnuméraire écrit");
        drop(file);
        let error =
            read_service_file(&path).expect_err("fichier au-delà de la limite refusé");
        assert!(error.to_string().contains("16 Mio"));
        std::fs::remove_file(path).expect("fichier de test supprimé");
    }

    #[test]
    fn parse_user_refused_secret_in_argument() {
        let outcome = parse_arguments_users(&a(&[
            "utilisateur",
            "ajouter",
            "alice",
            "--mot-de-passe",
            "secret",
        ]));
        assert!(matches!(outcome, Err(NorthError::Usage { .. })));
    }

    #[test]
    fn j6_sanitize_and_bound_texts_on_display() {
        // exigence: NSO-PKG-META-08
        let text = format!("{}\nfin", "x".repeat(OUTPUT_TEXT_LENGTH_MAX));
        let outcome = sanitize_text_j6(&text);
        assert_eq!(outcome.chars().count(), OUTPUT_TEXT_LENGTH_MAX + 1);
        assert!(outcome.ends_with('…'));
        assert!(!outcome.chars().any(char::is_control));
    }

    #[test]
    fn j6_repeated_options_are_refused() {
        // exigence: BRIEF-TEST-7
        let force =
            parse_arguments_packages(&a(&["paquets", "recharger", "--forcer", "--forcer"]));
        let components =
            parse_arguments_packages(&a(&["python", "etat", "--composants", "--composants"]));
        assert!(matches!(force, Err(NorthError::Usage { .. })));
        assert!(matches!(components, Err(NorthError::Usage { .. })));
    }

    #[test]
    fn j6_sort_packages_by_name() {
        // exigence: NSO-PKG-META-08
        let packages = vec![
            PackageSummary {
                name: "zeta".to_owned(),
                version: "1".to_owned(),
                active: true,
                error: None,
                warnings: Vec::new(),
                components: Vec::new(),
            },
            PackageSummary {
                name: "alpha".to_owned(),
                version: "1".to_owned(),
                active: true,
                error: None,
                warnings: Vec::new(),
                components: Vec::new(),
            },
        ];
        let text = format_package_list(&{
            let mut sorted_entries = packages;
            sorted_entries.sort_by(|a, b| a.name.cmp(&b.name));
            sorted_entries
        });
        assert!(text.starts_with("alpha  1  actif\nzeta  1  actif\n"));
    }

    #[test]
    fn j6_sort_vms_by_name_and_masks_unexposed_fields() {
        // exigence: NSO-PYAPI-VM-08
        let vms = vec![
            VmSummary {
                name: "vm-z".to_owned(),
                status: "prete".to_owned(),
                relaunches: 0,
                packages: vec!["p".to_owned()],
                last_error: None,
                components: Vec::new(),
            },
            VmSummary {
                name: "vm-a".to_owned(),
                status: "arretee".to_owned(),
                relaunches: 1,
                packages: vec!["q".to_owned()],
                last_error: None,
                components: Vec::new(),
            },
        ];
        let mut sorted_entries = vms;
        sorted_entries.sort_by(|a, b| a.name.cmp(&b.name));
        let text = format_vms_state(&sorted_entries, false);
        assert!(text.starts_with("vm-a  arretee  relances 1  paquets q\n"));
        assert!(!text.contains("jeton"));
        assert!(!text.contains("socket"));
    }
}

/// Commandes d'exploitation disponibles au jalon J7.
#[derive(Clone, PartialEq, Eq)]
pub enum CommandJ7 {
    /// Liste les alarmes après filtrage NACM.
    AlarmsList {
        /// Filtres structurés et pagination validés avant délégation.
        filter: AlarmFilterJ7,
        /// Demande une sortie JSON stable.
        json: bool,
    },
    /// Acquitte une alarme avec une justification bornée.
    AlarmAcknowledge {
        /// Clé opaque de l'alarme.
        key: String,
        /// Justification, jamais recopiée dans un journal non masqué.
        reason: String,
    },
    /// Ferme une alarme déjà traitée.
    AlarmClose {
        /// Clé opaque de l'alarme.
        key: String,
    },
    /// Purge les alarmes fermées antérieures à l'instant fourni.
    AlarmPurge {
        /// Date RFC 3339 analysée avant exécution.
        prior: String,
    },
    /// Compacte les alarmes redondantes.
    AlarmsCompress,
    /// Liste une page filtrée du journal d'audit.
    AuditList {
        /// Filtres structurés et pagination validés avant délégation.
        filter: AuditFilterJ7,
    },
    /// Vérifie la chaîne d'intégrité du journal d'audit.
    AuditVerify,
    /// Lance un déploiement par vagues.
    WaveLaunch {
        /// Identifiant de proposition approuvée.
        proposal: String,
    },
    /// Affiche l'état courant d'une vague.
    WaveStatus {
        /// Identifiant du déploiement.
        identifier: String,
    },
    /// Met en pause un déploiement par vagues.
    WavePause {
        /// Identifiant du déploiement.
        identifier: String,
    },
    /// Reprend un déploiement par vagues.
    WaveResume {
        /// Identifiant du déploiement.
        identifier: String,
    },
    /// Annule un déploiement et délègue le retour à `nos-txn`.
    WaveCancel {
        /// Identifiant du déploiement.
        identifier: String,
    },
    /// Identifie l'auteur de la dernière modification d'un chemin.
    HistoryWho {
        /// Chemin YANG à rechercher.
        path: String,
        /// Instant maximal RFC 3339.
        a: String,
    },
    /// Crée un brouillon de proposition.
    ProposalCreate {
        /// Fichier de modifications validé par le parseur.
        file: String,
    },
    /// Calcule et affiche le plan d'une proposition.
    ProposalPlan {
        /// Identifiant de proposition.
        identifier: String,
    },
    /// Ajoute un commentaire à une proposition.
    ProposalComment {
        /// Identifiant de proposition.
        identifier: String,
        /// Numéro de ligne ou absence pour un commentaire général.
        line: Option<usize>,
        /// Texte de commentaire borné.
        text: String,
    },
    /// Soumet une proposition à la revue.
    ProposalSubmit {
        /// Identifiant de proposition.
        identifier: String,
    },
    /// Approuve une proposition en respectant la règle des quatre yeux.
    ProposalApprove {
        /// Identifiant de proposition.
        identifier: String,
    },
    /// Rejette une proposition avec un motif.
    ProposalReject {
        /// Identifiant de proposition.
        identifier: String,
        /// Motif borné du rejet.
        pattern: String,
    },
    /// Déploie une proposition déjà approuvée.
    ProposalDeploy {
        /// Identifiant de proposition.
        identifier: String,
    },
    /// Affiche une proposition sans ses secrets éventuels.
    ProposalDisplay {
        /// Identifiant de proposition.
        identifier: String,
    },
    /// Liste les règles de sécurité de déploiement.
    ListRules,
    /// Évalue un plan hors ligne sans le déployer.
    TestRules {
        /// Fichier de plan validé et limité avant lecture.
        file: String,
    },
}

impl std::fmt::Debug for CommandJ7 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CommandeJ7([arguments expurgés])")
    }
}

/// Résultat stable d'une commande J7.
#[derive(Clone, PartialEq, Eq)]
pub struct CommandOutput {
    /// Texte UTF-8 destiné à stdout.
    pub text: String,
    /// Représentation JSON optionnelle destinée aux scripts.
    pub json: Option<String>,
}

/// Pagination commune aux commandes de liste; les limites sont contrôlées avant l'accès au moteur.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PaginationJ7 {
    /// Décalage non signé dans le résultat filtré.
    pub start: usize,
    /// Nombre d'éléments demandé, entre 1 et 1 000.
    pub limit: usize,
}

/// Filtre structuré des alarmes pour les handlers J7.
#[derive(Clone, PartialEq, Eq)]
pub struct AlarmFilterJ7 {
    /// Inclure seulement les alarmes actives si vrai.
    pub active_set: Option<bool>,
    /// Gravité textuelle bornée.
    pub severity: Option<String>,
    /// Identifiant opaque d'équipement.
    pub device: Option<String>,
    /// Type d'alarme.
    pub alarm_type: Option<String>,
    /// Page à rendre.
    pub page: PaginationJ7,
}

impl std::fmt::Debug for AlarmFilterJ7 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FiltreAlarmesJ7([valeurs expurgées])")
    }
}

/// Filtre structuré du journal d'audit pour les handlers J7.
#[derive(Clone, PartialEq, Eq)]
pub struct AuditFilterJ7 {
    /// Bornes RFC 3339.
    pub since: Option<String>,
    /// Borne RFC 3339 supérieure.
    pub up_to: Option<String>,
    /// Utilisateur ciblé.
    pub user: Option<String>,
    /// Équipement ciblé.
    pub device: Option<String>,
    /// Porte nord ciblée.
    pub listener: Option<String>,
    /// Page demandée.
    pub page: PaginationJ7,
}

impl std::fmt::Debug for AuditFilterJ7 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FiltreAuditJ7([valeurs expurgées])")
    }
}

/// Points de délégation métier distincts pour les commandes J7.
pub trait CommandsDelegateJ7 {
    /// Handler des alarmes.
    fn alarms(
        &self,
        command: &CommandJ7,
    ) -> Result<CommandOutput, crate::errors::CommandErrorJ7>;
    /// Handler du journal d'audit.
    fn audit(
        &self,
        command: &CommandJ7,
    ) -> Result<CommandOutput, crate::errors::CommandErrorJ7>;
    /// Handler d'historique.
    fn history_log(
        &self,
        command: &CommandJ7,
    ) -> Result<CommandOutput, crate::errors::CommandErrorJ7>;
    /// Handler des vagues de déploiement.
    fn waves(
        &self,
        command: &CommandJ7,
    ) -> Result<CommandOutput, crate::errors::CommandErrorJ7>;
    /// Handler du cycle de vie des propositions.
    fn proposals(
        &self,
        command: &CommandJ7,
    ) -> Result<CommandOutput, crate::errors::CommandErrorJ7>;
    /// Handler des règles de sécurité.
    fn rules(
        &self,
        command: &CommandJ7,
    ) -> Result<CommandOutput, crate::errors::CommandErrorJ7>;
}

impl std::fmt::Debug for CommandOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SortieCommande")
            .field("texte", &"[expurgé]")
            .field("json", &self.json.as_ref().map(|_| "[expurgé]"))
            .finish()
    }
}

/// Contexte authentifié d'exécution d'une commande J7.
pub struct CommandContext<'a> {
    /// Identité et permissions NACM figées pour la commande.
    pub session: &'a crate::nacm::SessionNacm,
    /// Moteur raccordé à l'instantané NACM de début de commande.
    pub nacm: &'a crate::nacm::NacmEngine,
}

/// Façade des commandes d'exploitation J7.
pub struct CommandsJ7;

const ARGUMENT_J7_MAX: usize = 16 * 1024;
const ARGUMENTS_COUNT_DAY7_MAX: usize = 64;
/// Plafond strict d'éléments rendus par page J7.
pub const PAGE_J7_MAX: usize = 1_000;
/// Décalage maximal dans une liste J7, vérifié avant la requête au délégataire.
pub const PAGE_J7_OFFSET_MAX: usize = 1_000_000;
/// Plafond strict de sortie texte ou JSON d'une commande J7.
pub const OUTPUT_J7_MAX: usize = 1024 * 1024;

/// Normalise les alias CLI en forme canonique avant contrôle NACM; aucun argument n'est journalisé.
pub fn normalize_alias_j7(
    arguments: &[String],
) -> Result<Vec<String>, crate::errors::CommandErrorJ7> {
    if arguments.len() > ARGUMENTS_COUNT_DAY7_MAX
        || arguments
            .iter()
            .try_fold(0usize, |total, argument| total.checked_add(argument.len()))
            .is_none_or(|total| total > ARGUMENT_J7_MAX)
    {
        return Err(crate::errors::CommandErrorJ7::InvalidArgument);
    }
    if arguments.len() == 3
        && arguments[0] == "show"
        && arguments[1] == "alarms"
        && arguments[2] == "alarm-list"
    {
        return Ok(vec!["alarmes".to_owned(), "lister".to_owned()]);
    }
    Ok(arguments.to_vec())
}

impl CommandsJ7 {
    /// Autorise la commande par NACM et décrit la demande normalisée acceptée.
    pub fn execute(
        command: CommandJ7,
        context: &CommandContext<'_>,
    ) -> Result<CommandOutput, crate::errors::CommandErrorJ7> {
        authorize_command_j7(&command, context)?;
        let parameters = parameters_command_j7(&command);
        let category = category_command_j7(&command);
        let json_request = serde_json::json!({
            "statut": "acceptee",
            "categorie": category,
            "commande": command_name_j7(&command),
            "parametres": parameters,
        });
        let json_request = serde_json::to_string(&json_request)
            .map_err(|_| crate::errors::CommandErrorJ7::Execution)?;
        let text = format!(
            "Demande acceptée\nCatégorie : {category}\nCommande : {}\nParamètres : {}",
            command_name_j7(&command),
            serde_json::to_string(&parameters)
                .map_err(|_| crate::errors::CommandErrorJ7::Execution)?
        );
        let json = matches!(command, CommandJ7::AlarmsList { json: true, .. })
            .then_some(json_request);
        let size = text
            .len()
            .checked_add(json.as_ref().map_or(0, String::len));
        if size.is_none_or(|size| size > OUTPUT_J7_MAX) {
            return Err(crate::errors::CommandErrorJ7::InvalidArgument);
        }
        Ok(CommandOutput { text, json })
    }

    /// Autorise puis délègue une commande J7 au moteur métier fourni par l'assembleur.
    pub fn execute_with_delegated(
        command: CommandJ7,
        context: &CommandContext<'_>,
        delegated: &dyn CommandsDelegateJ7,
    ) -> Result<CommandOutput, crate::errors::CommandErrorJ7> {
        authorize_command_j7(&command, context)?;
        let outcome = match &command {
            CommandJ7::AlarmsList { .. }
            | CommandJ7::AlarmAcknowledge { .. }
            | CommandJ7::AlarmClose { .. }
            | CommandJ7::AlarmPurge { .. }
            | CommandJ7::AlarmsCompress => delegated.alarms(&command),
            CommandJ7::AuditList { .. } | CommandJ7::AuditVerify => delegated.audit(&command),
            CommandJ7::HistoryWho { .. } => delegated.history_log(&command),
            CommandJ7::WaveLaunch { .. }
            | CommandJ7::WaveStatus { .. }
            | CommandJ7::WavePause { .. }
            | CommandJ7::WaveResume { .. }
            | CommandJ7::WaveCancel { .. } => delegated.waves(&command),
            CommandJ7::ProposalCreate { .. }
            | CommandJ7::ProposalPlan { .. }
            | CommandJ7::ProposalComment { .. }
            | CommandJ7::ProposalSubmit { .. }
            | CommandJ7::ProposalApprove { .. }
            | CommandJ7::ProposalReject { .. }
            | CommandJ7::ProposalDeploy { .. }
            | CommandJ7::ProposalDisplay { .. } => delegated.proposals(&command),
            CommandJ7::ListRules | CommandJ7::TestRules { .. } => delegated.rules(&command),
        }?;
        let size = outcome
            .text
            .len()
            .checked_add(outcome.json.as_ref().map_or(0, String::len));
        if size.is_none_or(|size| size > OUTPUT_J7_MAX) {
            return Err(crate::errors::CommandErrorJ7::Execution);
        }
        Ok(outcome)
    }
}

fn category_command_j7(command: &CommandJ7) -> &'static str {
    match command {
        CommandJ7::AlarmsList { .. }
        | CommandJ7::AlarmAcknowledge { .. }
        | CommandJ7::AlarmClose { .. }
        | CommandJ7::AlarmPurge { .. }
        | CommandJ7::AlarmsCompress => "alarmes",
        CommandJ7::AuditList { .. } | CommandJ7::AuditVerify => "audit",
        CommandJ7::HistoryWho { .. } => "historique",
        CommandJ7::WaveLaunch { .. }
        | CommandJ7::WaveStatus { .. }
        | CommandJ7::WavePause { .. }
        | CommandJ7::WaveResume { .. }
        | CommandJ7::WaveCancel { .. } => "deploiement",
        CommandJ7::ProposalCreate { .. }
        | CommandJ7::ProposalPlan { .. }
        | CommandJ7::ProposalComment { .. }
        | CommandJ7::ProposalSubmit { .. }
        | CommandJ7::ProposalApprove { .. }
        | CommandJ7::ProposalReject { .. }
        | CommandJ7::ProposalDeploy { .. }
        | CommandJ7::ProposalDisplay { .. } => "proposition",
        CommandJ7::ListRules | CommandJ7::TestRules { .. } => "regles",
    }
}

fn parameters_command_j7(command: &CommandJ7) -> serde_json::Value {
    use serde_json::json;

    match command {
        CommandJ7::AlarmsList {
            filter,
            json: sortie_json,
        } => json!({
            "actives": filter.active_set,
            "gravite": filter.severity,
            "equipement": filter.device,
            "type_alarme": filter.alarm_type,
            "page": { "debut": filter.page.start, "limite": filter.page.limit },
            "json": sortie_json,
        }),
        CommandJ7::AlarmAcknowledge { key, reason } => json!({ "cle": key, "raison": reason }),
        CommandJ7::AlarmClose { key } => json!({ "cle": key }),
        CommandJ7::AlarmPurge { prior } => json!({ "avant": prior }),
        CommandJ7::AlarmsCompress | CommandJ7::AuditVerify | CommandJ7::ListRules => {
            json!({})
        }
        CommandJ7::AuditList { filter } => json!({
            "depuis": filter.since,
            "jusqua": filter.up_to,
            "utilisateur": filter.user,
            "equipement": filter.device,
            "porte": filter.listener,
            "page": { "debut": filter.page.start, "limite": filter.page.limit },
        }),
        CommandJ7::WaveLaunch { proposal } => json!({ "proposition": proposal }),
        CommandJ7::WaveStatus { identifier }
        | CommandJ7::WavePause { identifier }
        | CommandJ7::WaveResume { identifier }
        | CommandJ7::WaveCancel { identifier }
        | CommandJ7::ProposalPlan { identifier }
        | CommandJ7::ProposalSubmit { identifier }
        | CommandJ7::ProposalApprove { identifier }
        | CommandJ7::ProposalDeploy { identifier }
        | CommandJ7::ProposalDisplay { identifier } => json!({ "identifiant": identifier }),
        CommandJ7::HistoryWho { path, a } => json!({ "chemin": path, "a": a }),
        CommandJ7::ProposalCreate { file } | CommandJ7::TestRules { file } => {
            json!({ "fichier": file })
        }
        CommandJ7::ProposalComment {
            identifier,
            line,
            text,
        } => json!({ "identifiant": identifier, "ligne": line, "texte": text }),
        CommandJ7::ProposalReject { identifier, pattern } => {
            json!({ "identifiant": identifier, "motif": pattern })
        }
    }
}

fn authorize_command_j7(
    command: &CommandJ7,
    context: &CommandContext<'_>,
) -> Result<(), crate::errors::CommandErrorJ7> {
    if !arguments_j7_valid(command) {
        return Err(crate::errors::CommandErrorJ7::InvalidArgument);
    }
    let request = crate::nacm::NacmRequest {
        module: "nos-north".to_owned(),
        path_or_operation: command_name_j7(command).to_owned(),
        access: crate::nacm::AccessType::Exec,
        default_deny_all: false,
        command_tokenized: None,
        rule_type: Some(crate::nacm::NacmRuleType::ProtocolOperation),
        default_deny_write: false,
        close_session: false,
        protected_operation: false,
        module_announcement: true,
    };
    match context
        .nacm
        .authorize_operation(context.session, &request)
    {
        Ok(crate::nacm::DecisionNacm::Permitted) => Ok(()),
        Ok(crate::nacm::DecisionNacm::Refused) | Err(_) => {
            Err(crate::errors::CommandErrorJ7::AccessDenied)
        }
    }
}

fn arguments_j7_valid(command: &CommandJ7) -> bool {
    let texts: &[&str] = match command {
        CommandJ7::AlarmsList { filter, .. } => {
            return filter.page.start <= PAGE_J7_OFFSET_MAX
                && (1..=PAGE_J7_MAX).contains(&filter.page.limit)
                && [
                    filter.severity.as_deref(),
                    filter.device.as_deref(),
                    filter.alarm_type.as_deref(),
                ]
                .into_iter()
                .flatten()
                .all(|value| value.len() <= ARGUMENT_J7_MAX);
        }
        CommandJ7::AlarmAcknowledge { key, reason } => &[key, reason],
        CommandJ7::AlarmClose { key } => &[key],
        CommandJ7::AlarmPurge { prior } => &[prior],
        CommandJ7::AlarmsCompress | CommandJ7::AuditVerify | CommandJ7::ListRules => &[],
        CommandJ7::AuditList { filter } => {
            let dates_valid = match (filter.since.as_deref(), filter.up_to.as_deref()) {
                (Some(since), Some(up_to)) => {
                    matches!(
                        (parse_instant(since), parse_instant(up_to)),
                        (Ok(start), Ok(end)) if end >= start
                    )
                }
                (Some(since), None) => parse_instant(since).is_ok(),
                (None, Some(up_to)) => parse_instant(up_to).is_ok(),
                (None, None) => true,
            };
            return dates_valid
                && filter.page.start <= PAGE_J7_OFFSET_MAX
                && (1..=PAGE_J7_MAX).contains(&filter.page.limit)
                && [
                    filter.since.as_deref(),
                    filter.up_to.as_deref(),
                    filter.user.as_deref(),
                    filter.device.as_deref(),
                    filter.listener.as_deref(),
                ]
                .into_iter()
                .flatten()
                .all(|value| value.len() <= ARGUMENT_J7_MAX);
        }
        CommandJ7::WaveLaunch { proposal } => &[proposal],
        CommandJ7::WaveStatus { identifier }
        | CommandJ7::WavePause { identifier }
        | CommandJ7::WaveResume { identifier }
        | CommandJ7::WaveCancel { identifier }
        | CommandJ7::ProposalPlan { identifier }
        | CommandJ7::ProposalSubmit { identifier }
        | CommandJ7::ProposalApprove { identifier }
        | CommandJ7::ProposalDeploy { identifier }
        | CommandJ7::ProposalDisplay { identifier } => &[identifier],
        CommandJ7::HistoryWho { path, a } => {
            if path.is_empty() || parse_instant(a).is_err() {
                return false;
            }
            &[path, a]
        }
        CommandJ7::ProposalCreate { file } | CommandJ7::TestRules { file } => {
            &[file]
        }
        CommandJ7::ProposalComment {
            identifier, text, ..
        } => &[identifier, text],
        CommandJ7::ProposalReject { identifier, pattern } => &[identifier, pattern],
    };
    texts
        .iter()
        .all(|text| !text.is_empty() && text.len() <= ARGUMENT_J7_MAX)
}

fn command_name_j7(command: &CommandJ7) -> &'static str {
    match command {
        CommandJ7::AlarmsList { .. } => "alarmes lister",
        CommandJ7::AlarmAcknowledge { .. } => "alarmes acquitter",
        CommandJ7::AlarmClose { .. } => "alarmes fermer",
        CommandJ7::AlarmPurge { .. } => "alarmes purger",
        CommandJ7::AlarmsCompress => "alarmes compresser",
        CommandJ7::AuditList { .. } => "audit lister",
        CommandJ7::AuditVerify => "audit verify",
        CommandJ7::WaveLaunch { .. } => "deploiement lancer",
        CommandJ7::WaveStatus { .. } => "deploiement statut",
        CommandJ7::WavePause { .. } => "deploiement pause",
        CommandJ7::WaveResume { .. } => "deploiement reprendre",
        CommandJ7::WaveCancel { .. } => "deploiement annuler",
        CommandJ7::HistoryWho { .. } => "historique qui",
        CommandJ7::ProposalCreate { .. } => "proposition creer",
        CommandJ7::ProposalPlan { .. } => "proposition plan",
        CommandJ7::ProposalComment { .. } => "proposition commenter",
        CommandJ7::ProposalSubmit { .. } => "proposition soumettre",
        CommandJ7::ProposalApprove { .. } => "proposition approuver",
        CommandJ7::ProposalReject { .. } => "proposition rejeter",
        CommandJ7::ProposalDeploy { .. } => "proposition deployer",
        CommandJ7::ProposalDisplay { .. } => "proposition afficher",
        CommandJ7::ListRules => "regles lister",
        CommandJ7::TestRules { .. } => "regles tester",
    }
}

#[cfg(test)]
mod tests_j7 {
    use super::{
        CommandJ7, CommandsJ7, CommandContext, CommandsDelegateJ7, AuditFilterJ7, PaginationJ7,
        CommandOutput, command_name_j7, normalize_alias_j7,
    };
    use crate::errors::CommandErrorJ7;
    use crate::nacm::{DecisionNacm, NacmEngine, RulesInForce, SessionNacm};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct DelegateTest(AtomicUsize);

    impl CommandsDelegateJ7 for DelegateTest {
        fn alarms(&self, _: &CommandJ7) -> Result<CommandOutput, CommandErrorJ7> {
            self.response()
        }
        fn audit(&self, _: &CommandJ7) -> Result<CommandOutput, CommandErrorJ7> {
            self.response()
        }
        fn history_log(&self, _: &CommandJ7) -> Result<CommandOutput, CommandErrorJ7> {
            self.response()
        }
        fn waves(&self, _: &CommandJ7) -> Result<CommandOutput, CommandErrorJ7> {
            self.response()
        }
        fn proposals(&self, _: &CommandJ7) -> Result<CommandOutput, CommandErrorJ7> {
            self.response()
        }
        fn rules(&self, _: &CommandJ7) -> Result<CommandOutput, CommandErrorJ7> {
            self.response()
        }
    }

    impl DelegateTest {
        fn response(&self) -> Result<CommandOutput, CommandErrorJ7> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(CommandOutput {
                text: "résultat délégué".to_owned(),
                json: None,
            })
        }
    }

    fn context(exec_default: DecisionNacm) -> (SessionNacm, NacmEngine) {
        let session = SessionNacm::authenticated("operateur-test".to_owned(), Vec::new());
        let engine = NacmEngine::do_load(
            RulesInForce {
                generation: 1,
                active: true,
                operational_configuration: true,
                active_external_groups: false,
                exec_default,
                reading_default: DecisionNacm::Refused,
                default_write: DecisionNacm::Refused,
                lists: Vec::new(),
            },
            None,
        )
        .unwrap_or_else(|_| unreachable!("configuration statique de test"));
        (session, engine)
    }

    #[test]
    fn each_command_j7_has_stable_control_name() {
        assert_eq!(
            command_name_j7(&CommandJ7::AuditVerify),
            "audit verify"
        );
    }

    #[test]
    fn authorization_precedes_delegation_and_returns_output() {
        let (session, engine) = context(DecisionNacm::Permitted);
        let context = CommandContext {
            session: &session,
            nacm: &engine,
        };
        let delegated = DelegateTest(AtomicUsize::new(0));
        let outcome =
            CommandsJ7::execute_with_delegated(CommandJ7::AuditVerify, &context, &delegated);
        assert_eq!(
            outcome.map(|output| output.text),
            Ok("résultat délégué".to_owned())
        );
        assert_eq!(delegated.0.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn nacm_denial_does_not_launch_delegate() {
        let (session, engine) = context(DecisionNacm::Refused);
        let context = CommandContext {
            session: &session,
            nacm: &engine,
        };
        let delegated = DelegateTest(AtomicUsize::new(0));
        let outcome =
            CommandsJ7::execute_with_delegated(CommandJ7::AuditVerify, &context, &delegated);
        assert_eq!(outcome, Err(CommandErrorJ7::AccessDenied));
        assert_eq!(delegated.0.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn alias_alarm_list_is_normalized_and_arguments_are_bounded() {
        let alias = vec![
            "show".to_owned(),
            "alarms".to_owned(),
            "alarm-list".to_owned(),
        ];
        assert_eq!(
            normalize_alias_j7(&alias),
            Ok(vec!["alarmes".to_owned(), "lister".to_owned()])
        );

        let too_long = vec!["x".repeat(16 * 1024 + 1)];
        assert_eq!(
            normalize_alias_j7(&too_long),
            Err(CommandErrorJ7::InvalidArgument)
        );
    }

    #[test]
    fn filter_audit_refuses_invalid_dates_before_nacm() {
        let (session, engine) = context(DecisionNacm::Permitted);
        let context = CommandContext {
            session: &session,
            nacm: &engine,
        };
        let command = CommandJ7::AuditList {
            filter: AuditFilterJ7 {
                since: Some("date invalide".to_owned()),
                up_to: None,
                user: None,
                device: None,
                listener: None,
                page: PaginationJ7 {
                    start: 0,
                    limit: 10,
                },
            },
        };
        assert_eq!(
            CommandsJ7::execute(command, &context),
            Err(CommandErrorJ7::InvalidArgument)
        );
    }

    #[test]
    fn execution_authorized_returns_canonical_request_without_business_result() {
        let (session, engine) = context(DecisionNacm::Permitted);
        let context = CommandContext {
            session: &session,
            nacm: &engine,
        };
        let outcome = CommandsJ7::execute(
            CommandJ7::AlarmsList {
                filter: super::AlarmFilterJ7 {
                    active_set: Some(true),
                    severity: Some("majeure".to_owned()),
                    device: Some("routeur-7".to_owned()),
                    alarm_type: Some("lien".to_owned()),
                    page: PaginationJ7 {
                        start: 4,
                        limit: 25,
                    },
                },
                json: true,
            },
            &context,
        );
        let Ok(output) = outcome else {
            panic!("la demande autorisée doit être acceptée");
        };
        assert!(output.text.contains("Catégorie : alarmes"));
        assert!(output.text.contains("alarmes lister"));
        assert!(output.text.contains("routeur-7"));
        assert!(!output.text.contains("fausse alarme"));
        let Some(json) = output.json else {
            panic!("--json doit rendre la demande structurée");
        };
        let value: serde_json::Value = serde_json::from_str(&json)
            .unwrap_or_else(|_| panic!("le JSON de demande doit être valide"));
        assert_eq!(value["statut"], "acceptee");
        assert_eq!(value["commande"], "alarmes lister");
        assert_eq!(value["parametres"]["page"]["debut"], 4);
        assert_eq!(value["parametres"]["equipement"], "routeur-7");
    }
}

#[cfg(test)]
mod tests_j8 {
    use super::ExitCode;

    #[test]
    fn codes_j8_occupy_reserved_range() {
        assert_eq!(ExitCode::LeaderStep.value(), 20);
        assert_eq!(ExitCode::TimeoutExceeded.value(), 23);
    }
}
