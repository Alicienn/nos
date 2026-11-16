//! Application d'un plan à un équipement (contrat de WP106, réalisation WP124).
//!
//! [`apply_plan`] contrôle l'équipement, envoie **exactement** les octets du plan, vérifie par
//! relecture, puis enregistre la nouvelle config. La copie de config n'est écrite qu'**après** la
//! confirmation de l'équipement : le magasin ne contient jamais un état que l'équipement n'a pas
//! accepté (`NSO-TXN-ATOMIQUE-02`). Un marqueur d'intention écrit avant la connexion permet de
//! retrouver une transaction interrompue.
//!
//! # Ordre exact
//!
//! Sans connexion (étendue `controle_plan`), dans cet ordre :
//!
//! 1. `plan.device == eq.id`, sinon [`TxnError::DifferentDevice`] ;
//! 2. `options.author` non vide (sinon `Storage(InvalidIdentifier)`, la même erreur que le magasin
//!    donnerait à la fin, mais avant tout envoi) ; `options.schema.fingerprint()` égale à
//!    `plan.fingerprint_schema` (sinon `Data(SchemaDifferent)`) ;
//! 3. `fingerprint_expected` (si donnée) égale à `plan.fingerprint`, sinon `DifferentFingerprint` ;
//! 4. `store.read_config(&plan.device, &options.schema)` : copie absente ou version
//!    différente de `plan.version_base` → `ExpiredPlan` ; erreur du magasin → `Storage` ; la copie lue
//!    (A) est gardée pour le contrôle de synchro et le commit final ;
//! 5. plan vide → `ApplicationReport { outcome: NothingToDo, .. }` ; aucune connexion, aucun commit ;
//! 6. `unfinished_transactions(store, Some(&eq.id))` non vide (début sans fin, ou échec
//!    `uncertain` / `modified` non clos) → `UnfinishedTransaction` ;
//! 7. `Inventory::ssh_target(eq)` (variable d'identifiants absente → `Device`) : local, sans
//!    étendue propre, dans `controle_plan` ;
//! 8. **marqueur de début** : commit du magasin **sans changement**, message
//!    [`crate::tracked::start_message`], auteur et horodatage des options. Échec →
//!    `Storage` (effet `Unchanged`, rien n'a été envoyé) ;
//!
//! puis, avec connexion :
//!
//! 9. `connector.open(&target, Some(observer))`, **un seul** span `connection` par application ;
//!    échec → `EchecEquipement { etape:
//!    "connexion", effet: Inchange }` ;
//! 10. les `steps` du plan, une à une, dans l'ordre :
//!     - `CheckSync` : `lire_config_equipement(&plan.equipement, &mut session,
//!       &options.reglages, &options.schema)` (même décodage que M5, racines du profil), puis
//!       `compare(&copy A, &read_data, plan.defaults_mode)` (WP105). Différence non vide → `OutOfSync`.
//!       Erreur de lecture : `Connection { source }` → `EchecEquipement { etape: "controle_synchro",
//!       effet: Inchange }` ; `Donnees { source }` → `EchecEquipement` avec
//!       `ConnectionError::Data(source)` ; autre → `Device` ; toujours `Unchanged` ;
//!     - `Edit` envoie `plan.load` tel quel avec `OptionsEdition { operation_defaut:
//!       Some(plan.operation_defaut), test: None, erreur: None }` ;
//! 11. **relecture** juste après l'étape du point d'effet ([`crate::plan::effect_point_index`]) et **avant** tout
//!     `Unlock` du plan : `read_device_config` (mêmes arguments), puis
//!     `compare(&plan.desired, &read_data, plan.defaults_mode)`. Les étapes restantes (`Unlock`)
//!     suivent. Une erreur de la relecture, **y compris `DataError`**, devient
//!     `UnverifiedApplication { source: DeviceError }` (une `DataError` est rangée dans
//!     `DeviceError::Data`) ; jamais une variante « avant contact » ;
//! 12. fermeture de la session (`close-session`, une seule fois, sur tous les chemins ; une erreur de
//!     fermeture est un `WARN` sans effet) ;
//! 13. différence de la comparaison non vide → `VerificationFailed { difference }` (de la config
//!     voulue vers la relecture) ;
//! 14. différence vide → commit du magasin : `NouveauCommit { auteur, message:
//!     message_de_commit(&options.message, plan.id), horodatage, changements: [Config { equipement,
//!     base: Some(plan.version_base), difference: diff(A, lue) }] }`. Copie et version sont écrites
//!     ensemble par le magasin (M1). Succès → `Applied(number_value)` ; ce commit clôt aussi le marqueur.
//!     Échec → `UnrecordedCopy`.
//!
//! Sur **chaque** échec après l'étape 8, un commit de clôture ([`crate::tracked::failure_message`],
//! sans changement) est écrit **au mieux** (une erreur d'écriture est un `WARN`, elle ne remplace
//! pas l'erreur d'origine). Un échec rendu à l'appelant est donc toujours enregistré avec son effet ;
//! une transaction dont le début n'a aucune fin est inachevée (arrêt brutal ou futur abandonné). Une
//! transaction inachevée, ou terminée par un échec `uncertain` / `modified`, reste à résoudre jusqu'à
//! une clôture **explicite** (`close_transactions_unfinished`, appelée par `sync-from` et par
//! `device <id> acknowledge`).
//!
//! Le commit final se fait avec `diff(A, read_data)` et **non** `plan.difference` : cette dernière est
//! calculée entre formes normalisées (sans valeurs par défaut) et ne s'applique pas toujours,
//! strictement, à une copie qui contient des valeurs par défaut ; `diff(A, read_data)` s'applique par
//! construction. Conséquence (invariant P7) : après `Applied`, la copie est **égale à la relecture**,
//! c'est-à-dire à ce que `sync_from` aurait écrit, et `check-sync` répond `InPhase`.
//!
//! # Séquences par type de datastore
//!
//! Cible `candidate` (toujours avec verrou), avec `validate` (messages de `nos-connect` §2.3) :
//!
//! ```text
//! (hello)  lock(candidate)  get-config(running)  edit-config(candidate, charge)  validate(candidate)
//!          commit  get-config(running)  unlock(candidate)  close-session
//! ```
//!
//! Target `running` without lock : `(hello) get-config edit-config(running, load) get-config
//! close-session`. Avec lock : `lock(running)` prior le first `get-config`, `unlock(running)`
//! après current rereading.
//!
//! # Point d'effect and cleanup
//!
//! Le **point d'effect** est l'send de `commit` (target `candidate`) or de `edit-config` (target
//! `running`) : [`crate::plan::effect_point_index`]. Before lui, one échec laisse `running` intact ; après lui,
//! more nothing n'est annulé.
//!
//! - échec **prior** le point d'effect : [`cleanup_after_failure`] (`discard-changes` si `candidate`
//!   a été touché, puis `unlock`), solely si `session.is_usable()` ; otherwise current closing rend
//!   le lock and, `candidate` étant always verrouillé, les changes non validés sont abandonnés
//!   (RFC 6241 §8.3.5.2) ;
//! - échec **du** point d'effect : voir [`crate::errors::EffectOnDevice::on_failure`] : `<rpc-error>` on
//!   `commit` → `running` inchangé (`RFC6241-8.3.4.1-MUST-1`), cleanup ; otherwise `Uncertain`,
//!   none cleanup possible (session unusable), session fermée ;
//! - échec d'one `unlock` du plan **après** current rereading, or d'one `unlock` / `discard-changes` de
//!   cleanup : warning (`WARN`, [`ApplicationReport::warnings`] on one succès) ; current
//!   closing de current session rend le lock ;
//! - never de new_value attempt automatique d'item étape who modified l'équipement.
//!
//! Dans all les case d'échec current copy de config est **inchangée** and l'error rendue dit si
//! l'équipement l'est ([`TxnError::effect_on_device`]).
//!
//! # Pannes
//!
//! | Failure | Équipement | Copie | Issue | Remède |
//! |---|---|---|---|---|
//! | marker de début refusé by le store | inchangé (nothing d'envoyé) | inchangée | `Storage` | reopen le store |
//! | connection impossible, clé d'hôte, authentication | inchangé | inchangée | `DeviceFailure(connection)`, `Unchanged` | corriger, relancer |
//! | délai or denial on `lock` | inchangé | inchangée | `DeviceFailure(lock)`, `Unchanged` ; session fermée (délai) or `<rpc-error>` without cleanup de lock | relancer |
//! | reading de contrôle différente de current copy | inchangé | inchangée | `OutOfSync` ; `unlock` | `sync-from`, new plan |
//! | reading de contrôle unreadable (outage, XML, out schéma) | inchangé | inchangée | `DeviceFailure(sync_control)`, `Unchanged` | relancer |
//! | `<rpc-error>` à `edit-config` or `validate` | inchangé | inchangée | `DeviceFailure`, `Unchanged` ; `discard-changes` puis `unlock` | corriger |
//! | outage or délai à `edit-config` or `validate` | inchangé (lock rendered à current closing, `candidate` abandonné) | inchangée | `DeviceFailure`, `Unchanged` | relancer |
//! | `discard-changes` de cleanup échoue | inchangé | inchangée | l'error d'origin ; `WARN` ; `unlock` tenté puis closing (le lock rendered abandonne `candidate`) | relancer |
//! | `unlock` de cleanup échoue | inchangé | inchangée | l'error d'origin ; `WARN` ; closing | relancer |
//! | `commit` refusé (`<rpc-error>`) | inchangé | inchangée | `DeviceFailure(commit)`, `Unchanged` | corriger |
//! | `commit` without réponse exploitable (délai, outage) | **peut-être modifié** | inchangée | `DeviceFailure(commit)`, `Uncertain` ; clôture « effect uncertain » | `check-sync`, puis `sync-from` si écart |
//! | `commit` confirmé, rereading impossible | modifié | inchangée | `UnverifiedApplication` | `sync-from` |
//! | `commit` confirmé, rereading décodable mais `DataError` | modifié | inchangée | `UnverifiedApplication` (`DeviceError::Data`) | `sync-from` |
//! | rereading différente de current config desired | modifié | inchangée | `VerificationFailed` | `compare-config`, `sync-from` |
//! | `unlock` du plan échoue après current rereading | modifié and vérifié | écrite | succès with warning | none |
//! | store : `BaseObsolete`, `Data`, `SchemaIncompatible` | modifié, vérifié | **certainement** inchangée | `UnrecordedCopy` | `sync-from` |
//! | store : disk full, `Engine` « à reopen », `Io` | modifié, vérifié | **à relire** après réouverture (former or new_value, never intermédiaire) | `UnrecordedCopy` | reopen, `check-sync` |
//! | arrêt brutal between current confirmation and le commit final | modifié | inchangée | nothing d'envoyé à l'appelant ; marker de début without end | `unfinished_transactions`, `check-sync`, `sync-from` (who clôt) ; `apply_plan` refused (`UnfinishedTransaction`) |
//! | two `apply_plan` simultanés on le même équipement | le second : `lock` refusé (`LockDenied`) | inchangée by le second | `DeviceFailure(lock)` ; or, inside current fenêtre prior le marker, `UnfinishedTransaction` purpose le second ; or `UnrecordedCopy(BaseObsolete)` si le lock n'a step joué (target `running` without lock) | relancer |
//!
//! `NSO-TXN-ATOMIQUE-03` (« réponse d'error and absence de réponse traitées de current même façon ») n'est
//! is_held que **partiellement** : current copy de config n'est never écrite inside les two case, and l'error est
//! typée ; le returned en arrière **de l'équipement** on silence n'exists step en J1 (il request le commit
//! confirmé, J2, WP217) : l'error le dit (`Uncertain`) at place de le taire.
//!
//! # Annulation du future
//!
//! Dès le point d'effect, `apply_plan` arme item **guard `Drop`** : si le future est abandonné prior
//! current end de current rereading, current guard émet one événement `ERROR` (`effect = uncertain`, `step` = étape
//! en cours, `device`) and n'écrit **step** de clôture (le marker de début remains without clôture :
//! current transaction est inachevée, visible by `unfinished_transactions`). La session est détruite (le
//! transport se closed, le lock est rendered). Le commit du store est one call blocking without point
//! d'waiting : item cancellation ne peut step le do_cut en two. NoneEntry tâche détachée n'est lancée.
//!
//! # Réutilisation and délais
//!
//! Single connection by application (J1). NoneValue délai global : chaque opération a le délai `response` du
//! profile (`TimeoutExceeded`).
//!
//! ```no_run
//! use nos_connect::netconf_client::Connecteur;
//! use nos_devices::inventaire::Equipement;
//! use nos_store::moteur::Magasin;
//! use nos_txn::application::{appliquer_plan, OptionsApplication, ResultatApplication};
//! use nos_txn::plan::Plan;
//!
//! # async fn exemple<C: Connecteur>(plan: Plan, c: &C, eq: Equipement, magasin: Magasin, options: OptionsApplication)
//! #     -> Result<(), nos_txn::erreurs::ErreurTxn> {
//! let rapport = appliquer_plan(&plan, c, &eq, &magasin, &options).await?;
//! match rapport.resultat {
//!     ResultatApplication::Applique(version) => println!("version {version}"),
//!     ResultatApplication::RienAFaire => println!("rien à faire"),
//! }
//! # Ok(()) }
//! ```

use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use nos_connect::errors::ConnectionError;
use nos_connect::netconf_client::{
    Connector, ExchangeObserver, OptionsEdition, DeviceSession,
};
use nos_connect::profile::EffectiveSettings;
use nos_data::tree::{DataTree, IdDatastore};
use nos_data::diff::diff;
use nos_data::errors::DataError;
use nos_devices::drifts::compare;
use nos_devices::errors::DeviceError;
use nos_devices::inventory::{Device, Inventory};
use nos_devices::sync::read_device_config;
use nos_store::errors::StorageError;
use nos_store::engine::{
    DeviceChange, Timestamp, DeviceId, Store, NewCommit, CommitNumber,
};
use nos_yang::context::YangContext;
use tracing::Instrument;

use crate::errors::{EffectOnDevice, TxnError};
use crate::plan::{PlanFingerprint, PlanStep, Plan, effect_point_index};
use crate::tracked::{
    FIELD_RESULT, Chronology, SCOPE_ABANDON, COMMIT_SCOPE, CONNECTION_SCOPE,
    PLAN_CONTROL_SCOPE, SYNC_CONTROL_SCOPE, UNLOCK_SCOPE,
    RECORDING_SCOPE, SEND_SCOPE, REREAD_SCOPE, VALIDATION_SCOPE, LOCK_SCOPE,
    TrackedEvent, IdTransaction, RESULT_APPLIED, RESULT_FAILURE, RESULT_NOTHING_TO_DO,
    commit_message, start_message, failure_message, unfinished_transactions,
};

/// Paramètres d'une application.
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_connect::profile::EffectiveSettings;
/// use nos_store::engine::Timestamp;
/// use nos_txn::application::OptionsApplication;
/// use nos_yang::context::YangContext;
///
/// # fn exemple(schema: Arc<YangContext>, settings: EffectiveSettings) {
/// let options = OptionsApplication::new_items(
///     "alice",
///     "ajoute lo1",
///     Timestamp(1_700_000_000_000),
///     schema,
///     settings,
/// );
/// assert!(options.fingerprint_expected.is_none());
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct OptionsApplication {
    /// Empreinte que l'utilisateur a vue ; si elle est donnée et diffère de celle du plan,
    /// `DifferentFingerprint` sans connexion (« j'applique ce que j'ai vu »).
    pub fingerprint_expected: Option<PlanFingerprint>,
    /// Heure du commit du magasin (fournie par l'appelant, jamais lue dans l'horloge ici).
    pub timestamp: Timestamp,
    /// Auteur du commit ; non vide.
    pub author: String,
    /// Message du commit ; l'identifiant de transaction y est ajouté (`commit_message`).
    pub message: String,
    /// Modèles de l'équipement : lecture de la copie, décodage de la relecture.
    pub schema: Arc<YangContext>,
    /// Réglages effectifs : `read_filters` et `defaults_mode` de la relecture et de la comparaison.
    /// L'envoi, lui, ne dépend que du plan.
    pub settings: EffectiveSettings,
}

impl OptionsApplication {
    /// Options sans empreinte attendue.
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use nos_connect::profile::EffectiveSettings;
    /// # use nos_store::engine::Timestamp;
    /// # use nos_txn::application::OptionsApplication;
    /// # use nos_yang::context::YangContext;
    /// # fn exemple(schema: Arc<YangContext>, settings: EffectiveSettings) {
    /// let o = OptionsApplication::new_items("bob", "", Timestamp(1), schema, settings);
    /// assert_eq!(o.author, "bob");
    /// # }
    /// ```
    pub fn new_items(
        author: &str,
        message: &str,
        timestamp: Timestamp,
        schema: Arc<YangContext>,
        settings: EffectiveSettings,
    ) -> OptionsApplication {
        OptionsApplication {
            fingerprint_expected: None,
            timestamp,
            author: author.to_owned(),
            message: message.to_owned(),
            schema,
            settings,
        }
    }
}

/// Issue d'une application réussie.
///
/// ```
/// use nos_store::engine::CommitNumber;
/// use nos_txn::application::ApplicationResult;
///
/// assert_ne!(ApplicationResult::Applied(CommitNumber(4)), ApplicationResult::NothingToDo);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplicationResult {
    /// Appliqué, vérifié et enregistré : numéro du commit du magasin.
    Applied(CommitNumber),
    /// Plan vide : rien envoyé, rien enregistré.
    NothingToDo,
}

/// Un message envoyé à l'équipement, tel que passé au client (avant découpage), capturé par un
/// `ExchangeObserver`.
///
/// ```
/// use nos_txn::application::SentMessage;
///
/// let m = SentMessage { step: None, bytes: b"<hello/>".to_vec() };
/// assert!(m.step.is_none());
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct SentMessage {
    /// Étape du plan qui a produit ce message (`CheckSync` compris) ; `None` pour le `<hello>`,
    /// la relecture finale et `close-session`.
    pub step: Option<PlanStep>,
    /// Message complet (enveloppe `<rpc>` comprise). Contient la configuration envoyée : ne jamais
    /// le journaliser.
    pub bytes: Vec<u8>,
}

impl std::fmt::Debug for SentMessage {
    /// L'étape et la **taille** seulement : les octets contiennent la configuration et ne sont jamais
    /// affichés.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MessageEnvoye")
            .field("etape", &self.step)
            .field("octets", &self.bytes.len())
            .finish()
    }
}

/// Rapport d'une application réussie ou sans objet. Un échec est une [`TxnError`], sans rapport (sa
/// chronologie se lit dans les étendues `tracing`).
///
/// Sur `Applied`, `sent` est, dans l'ordre : le `<hello>` (`None`), un message par étape du plan
/// (`Some(étape)`), avec la relecture (`None`) insérée juste après l'étape du point d'effet et avant
/// les `Unlock`, puis `close-session` (`None`). Sur `NothingToDo` : vide.
///
/// ```no_run
/// # fn exemple(report: nos_txn::application::ApplicationReport) {
/// println!("transaction {} : {} message(s)", report.id, report.sent.len());
/// for e in &report.chronology.0 {
///     println!("{} {:?}", e.step, e.duration);
/// }
/// # }
/// ```
#[derive(Clone)]
pub struct ApplicationReport {
    /// Identifiant de la transaction (celui du plan).
    pub id: IdTransaction,
    /// Issue.
    pub outcome: ApplicationResult,
    /// Messages envoyés (voir ci-dessus).
    pub sent: Vec<SentMessage>,
    /// Étapes exécutées, avec durées.
    pub chronology: Chronology,
    /// Avertissements sans conséquence sur le résultat (par exemple un `unlock` refusé après un
    /// `commit` réussi). Textes sans contenu de configuration. Ajout du contrat WP106.
    pub warnings: Vec<String>,
}

impl std::fmt::Debug for ApplicationReport {
    /// Identifiant, résultat et **tailles** (nombre et total d'octets des messages, nombre
    /// d'événements et d'avertissements) : jamais le contenu des messages.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RapportApplication")
            .field("id", &self.id)
            .field("resultat", &self.outcome)
            .field("messages", &self.sent.len())
            .field(
                "octets_envoyes",
                &self.sent.iter().map(|m| m.bytes.len()).sum::<usize>(),
            )
            .field("etapes_suivies", &self.chronology.0.len())
            .field("avertissements", &self.warnings.len())
            .finish()
    }
}

/// Une opération de nettoyage après un échec.
///
/// ```
/// use nos_data::tree::IdDatastore;
/// use nos_txn::application::Cleanup;
///
/// assert_ne!(Cleanup::Abandon, Cleanup::Unlock(IdDatastore::Candidate));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cleanup {
    /// `discard-changes` (étendue `abandon`).
    Abandon,
    /// `unlock` du datastore (étendue `deverrouillage`).
    Unlock(IdDatastore),
}

/// Nettoyage à tenter quand l'étape d'indice `failure` de `steps` a échoué **avant** le point d'effet
/// (fonction pure ; l'application ne l'exécute que si la session est encore utilisable) :
///
/// - `[Abandon]` d'abord si une étape `Edit(Candidate)` figure à l'indice `failure` ou avant
///   (l'`edit-config` en échec a pu laisser `candidate` à moitié modifié) ;
/// - puis `Unlock(d)` pour chaque `LockAction(d)` d'indice **strictement inférieur** à `failure`
///   (le verrou dont le `lock` a échoué n'a pas été pris), dans l'ordre inverse des verrous ;
/// - rien si `failure` est hors de `steps`.
///
/// ```no_run
/// use nos_data::tree::IdDatastore::Candidate;
/// use nos_txn::application::{cleanup_after_failure, Cleanup};
/// use nos_txn::plan::PlanStep::*;
///
/// let steps = [LockAction(Candidate), Edit(Candidate), Validate(Candidate), ValidateCandidate, Unlock(Candidate)];
/// assert_eq!(
///     cleanup_after_failure(&steps, 2),
///     vec![Cleanup::Abandon, Cleanup::Unlock(Candidate)]
/// );
/// assert!(cleanup_after_failure(&steps, 0).is_empty());
/// ```
pub fn cleanup_after_failure(steps: &[PlanStep], failure: usize) -> Vec<Cleanup> {
    if failure >= steps.len() {
        return Vec::new();
    }
    let mut cleanups = Vec::new();
    let edit_candidate = steps[..=failure]
        .iter()
        .any(|e| matches!(e, PlanStep::Edit(IdDatastore::Candidate)));
    if edit_candidate {
        cleanups.push(Cleanup::Abandon);
    }
    for step in steps[..failure].iter().rev() {
        if let PlanStep::LockAction(ds) = step {
            cleanups.push(Cleanup::Unlock(*ds));
        }
    }
    cleanups
}

/// Extrait l'erreur sous-jacente si l'erreur est enveloppée dans `ConnectionError::Operation`.
fn extract_connection_cause(e: ConnectionError) -> ConnectionError {
    match e {
        ConnectionError::Operation { source, .. } => extract_connection_cause(*source),
        other => other,
    }
}

/// Crée un span d'étape enfant du span racine `transaction`.
fn create_step_span(parent: &tracing::Span, name: &'static str) -> tracing::Span {
    match name {
        PLAN_CONTROL_SCOPE => tracing::info_span!(parent: parent, "controle_plan"),
        RECORDING_SCOPE => tracing::info_span!(parent: parent, "enregistrement"),
        CONNECTION_SCOPE => tracing::info_span!(parent: parent, "connexion"),
        LOCK_SCOPE => tracing::info_span!(parent: parent, "verrou"),
        SYNC_CONTROL_SCOPE => tracing::info_span!(parent: parent, "controle_synchro"),
        SEND_SCOPE => tracing::info_span!(parent: parent, "envoi"),
        VALIDATION_SCOPE => tracing::info_span!(parent: parent, "validation"),
        COMMIT_SCOPE => tracing::info_span!(parent: parent, "commit"),
        REREAD_SCOPE => tracing::info_span!(parent: parent, "relecture"),
        UNLOCK_SCOPE => tracing::info_span!(parent: parent, "deverrouillage"),
        SCOPE_ABANDON => tracing::info_span!(parent: parent, "abandon"),
        _ => tracing::info_span!(parent: parent, "autre"),
    }
}

/// Émet un événement `ERROR` de suivi au niveau de l'étape.
fn emit_error_tracked(
    device: &DeviceId,
    step: &'static str,
    effect: EffectOnDevice,
    tag: Option<&str>,
) {
    if let Some(t) = tag {
        tracing::error!(
            device = %device,
            step = %step,
            effect = %effect.label(),
            error_tag = %t,
            "échec de l'étape {step}"
        );
    } else {
        tracing::error!(
            device = %device,
            step = %step,
            effect = %effect.label(),
            "échec de l'étape {step}"
        );
    }
}

/// Écrit au mieux un commit de clôture d'échec dans le magasin.
fn write_closure_failure(
    store: &Store,
    id: IdTransaction,
    effect: EffectOnDevice,
    options: &OptionsApplication,
) {
    let commit = NewCommit {
        author: options.author.clone(),
        message: failure_message(id, effect),
        timestamp: options.timestamp,
        changes: Vec::new(),
    };
    if let Err(e) = store.validate_commit(commit) {
        tracing::warn!("impossible d'enregistrer le marqueur d'échec : {e}");
    }
}

/// Observateur de session capturant les messages échangés.
struct TxnObserver {
    current_step: std::sync::Mutex<Option<PlanStep>>,
    messages: std::sync::Mutex<Vec<SentMessage>>,
}

impl TxnObserver {
    fn new() -> Self {
        Self {
            current_step: std::sync::Mutex::new(None),
            messages: std::sync::Mutex::new(Vec::new()),
        }
    }

    fn define_step(&self, step: Option<PlanStep>) {
        if let Ok(mut g) = self.current_step.lock() {
            *g = step;
        }
    }

    fn recover_messages(&self) -> Vec<SentMessage> {
        self.messages.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl ExchangeObserver for TxnObserver {
    fn sent(&self, message: &[u8]) {
        let step = self.current_step.lock().ok().and_then(|g| *g);
        if let Ok(mut g) = self.messages.lock() {
            g.push(SentMessage {
                step,
                bytes: message.to_vec(),
            });
        }
    }

    fn received(&self, _message: &[u8]) {}
}

/// Garde `Drop` armée dès le point d'effet.
struct DropGuard {
    armed: bool,
    device: String,
    step: &'static str,
}

impl DropGuard {
    fn new_value(device: String) -> Self {
        Self {
            armed: false,
            device,
            step: COMMIT_SCOPE,
        }
    }

    fn arm(&mut self, step: &'static str) {
        self.armed = true;
        self.step = step;
    }

    fn deactivate(&mut self) {
        self.armed = false;
    }
}

impl Drop for DropGuard {
    fn drop(&mut self) {
        if self.armed {
            tracing::error!(
                device = %self.device,
                step = %self.step,
                effect = "incertain",
                "futur abandonné après le point d'effet"
            );
        }
    }
}

/// Exécute les nettoyages prescrits si la session est utilisable.
async fn execute_cleanup<S: DeviceSession>(
    session: &mut S,
    observer: &TxnObserver,
    span_parent: &tracing::Span,
    cleanups: &[Cleanup],
    t_start: Instant,
    chronology: &mut Vec<TrackedEvent>,
) {
    if !session.is_usable() {
        return;
    }
    observer.define_step(None);
    for op in cleanups {
        let step_name = match op {
            Cleanup::Abandon => SCOPE_ABANDON,
            Cleanup::Unlock(_) => UNLOCK_SCOPE,
        };
        let span = create_step_span(span_parent, step_name);
        let t0 = Instant::now();
        let start = t0.duration_since(t_start);

        let res = async {
            match op {
                Cleanup::Abandon => session.abandon().await,
                Cleanup::Unlock(ds) => session.unlock(*ds).await,
            }
        }
        .instrument(span.clone())
        .await;

        let duration = t0.elapsed();
        let tracked_result = match res {
            Ok(()) => Ok(()),
            Err(e) => {
                span.in_scope(|| {
                    tracing::warn!("échec de l'étape de nettoyage {step_name} : {e}");
                });
                Err(e.to_string())
            }
        };

        chronology.push(TrackedEvent {
            step: step_name,
            start,
            duration,
            outcome: tracked_result,
        });

        if !session.is_usable() {
            break;
        }
    }
}

/// Applique `plan` à l'équipement `eq` : l'ordre exact, les nettoyages, les pannes et les garanties
/// sont décrits dans la documentation du module. Résumé :
///
/// - contrôles sans connexion (équipement, options, empreinte, version de base, plan vide) ;
/// - marqueur de début, puis ouverture de la session avec un `ExchangeObserver` ; exécution des
///   `steps` (contrôle de synchro avant l'envoi) ; relecture avant les `unlock` ; fermeture ;
///   comparaison ; commit du magasin **en dernier** ;
/// - la copie de config ne change que si le résultat est `Applied` ; les commits de marqueur
///   (début, clôture) ne portent aucun changement de config.
///
/// # Erreurs
///
/// Toutes les variantes de [`TxnError`] d'application ; chacune dit quel équipement, quelle étape
/// et pourquoi, et [`TxnError::effect_on_device`] dit ce que l'équipement est devenu.
///
/// # Suivi
///
/// Étendue racine `transaction` (`transaction_id`, `device`, `fingerprint_plan`) et une étendue par
/// étape exécutée (module `tracked`) ; événement `ERROR` à l'échec ; aucun secret ni contenu de config.
///
/// ```no_run
/// use nos_connect::netconf_client::Connector;
/// use nos_devices::inventory::Device;
/// use nos_store::engine::Store;
/// use nos_txn::application::{apply_plan, OptionsApplication};
/// use nos_txn::errors::TxnError;
/// use nos_txn::plan::Plan;
///
/// # async fn exemple<C: Connector>(plan: Plan, c: &C, eq: Device, store: Store, options: OptionsApplication) {
/// match apply_plan(&plan, c, &eq, &store, &options).await {
///     Ok(report) => println!("{:?}", report.outcome),
///     Err(e @ TxnError::VerificationFailed { .. }) => eprintln!("{e} (effet : {:?})", e.effect_on_device()),
///     Err(e) => eprintln!("{e}"),
/// }
/// # }
/// ```
pub async fn apply_plan<C: Connector>(
    plan: &Plan,
    connector: &C,
    eq: &Device,
    store: &Store,
    options: &OptionsApplication,
) -> Result<ApplicationReport, TxnError> {
    let span_root = tracing::info_span!(
        "transaction",
        transaction_id = %plan.id,
        device = %plan.device,
        fingerprint_plan = %plan.fingerprint,
        outcome = tracing::field::Empty
    );
    apply_plan_internal(
        plan,
        connector,
        eq,
        store,
        options,
        None,
        span_root.clone(),
    )
    .instrument(span_root)
    .await
}

/// Applique et vérifie un plan en liant atomiquement le commit de copie à son entrée d'audit.
pub async fn apply_plan_audited<C: Connector>(
    plan: &Plan,
    connector: &C,
    eq: &Device,
    store: &Store,
    options: &OptionsApplication,
    audit: &nos_store::audit::AuditLog,
) -> Result<ApplicationReport, TxnError> {
    let span = tracing::info_span!("transaction",transaction_id=%plan.id,device=%plan.device,fingerprint_plan=%plan.fingerprint,outcome=tracing::field::Empty);
    apply_plan_internal(
        plan,
        connector,
        eq,
        store,
        options,
        Some(audit),
        span.clone(),
    )
    .instrument(span)
    .await
}

async fn apply_plan_internal<C: Connector>(
    plan: &Plan,
    connector: &C,
    eq: &Device,
    store: &Store,
    options: &OptionsApplication,
    audit: Option<&nos_store::audit::AuditLog>,
    span_root: tracing::Span,
) -> Result<ApplicationReport, TxnError> {
    let t_start = Instant::now();
    let mut chronology = Vec::new();
    let mut warnings = Vec::new();

    // 1 à 7 : controle_plan
    let (target, copy_to) = {
        let span_ctrl = create_step_span(&span_root, PLAN_CONTROL_SCOPE);
        let _enter_ctrl = span_ctrl.enter();
        let t0_ctrl = Instant::now();
        let start_ctrl = t0_ctrl.duration_since(t_start);

        // 1. plan.equipement == eq.id
        if plan.device != eq.id {
            let err = TxnError::DifferentDevice {
                plan: plan.device.clone(),
                provided: eq.id.clone(),
            };
            emit_error_tracked(
                &plan.device,
                PLAN_CONTROL_SCOPE,
                EffectOnDevice::Unchanged,
                None,
            );
            drop(_enter_ctrl);
            drop(span_ctrl);
            span_root.record(FIELD_RESULT, RESULT_FAILURE);
            return Err(err);
        }

        // 2a. options.auteur non vide
        if options.author.is_empty() {
            let err = TxnError::Storage(StorageError::InvalidIdentifier {
                value: String::new(),
                reason: "l'auteur ne doit pas être vide".to_owned(),
            });
            emit_error_tracked(
                &plan.device,
                PLAN_CONTROL_SCOPE,
                EffectOnDevice::Unchanged,
                None,
            );
            drop(_enter_ctrl);
            drop(span_ctrl);
            span_root.record(FIELD_RESULT, RESULT_FAILURE);
            return Err(err);
        }

        // 2b. options.schema.empreinte() == plan.empreinte_schema
        let fingerprint_schema = options.schema.fingerprint();
        if fingerprint_schema != plan.fingerprint_schema {
            let err = TxnError::Data(DataError::SchemaDifferent {
                expected: plan.fingerprint_schema,
                found: fingerprint_schema,
            });
            emit_error_tracked(
                &plan.device,
                PLAN_CONTROL_SCOPE,
                EffectOnDevice::Unchanged,
                None,
            );
            drop(_enter_ctrl);
            drop(span_ctrl);
            span_root.record(FIELD_RESULT, RESULT_FAILURE);
            return Err(err);
        }

        // 3. empreinte_attendue (si donnée) == plan.empreinte
        if let Some(expected_value) = options.fingerprint_expected
            && expected_value != plan.fingerprint
        {
            let err = TxnError::DifferentFingerprint {
                expected_value,
                computed: plan.fingerprint,
            };
            emit_error_tracked(
                &plan.device,
                PLAN_CONTROL_SCOPE,
                EffectOnDevice::Unchanged,
                None,
            );
            drop(_enter_ctrl);
            drop(span_ctrl);
            span_root.record(FIELD_RESULT, RESULT_FAILURE);
            return Err(err);
        }

        // 4. magasin.lire_config
        let copy_opt = store
            .read_config(&plan.device, &options.schema)
            .map_err(TxnError::Storage);
        let copy = match copy_opt {
            Ok(Some(c)) => c,
            Ok(None) => {
                let err = TxnError::ExpiredPlan {
                    device: plan.device.clone(),
                    base: plan.version_base,
                    present: None,
                };
                emit_error_tracked(
                    &plan.device,
                    PLAN_CONTROL_SCOPE,
                    EffectOnDevice::Unchanged,
                    None,
                );
                drop(_enter_ctrl);
                drop(span_ctrl);
                span_root.record(FIELD_RESULT, RESULT_FAILURE);
                return Err(err);
            }
            Err(e) => {
                emit_error_tracked(
                    &plan.device,
                    PLAN_CONTROL_SCOPE,
                    EffectOnDevice::Unchanged,
                    None,
                );
                drop(_enter_ctrl);
                drop(span_ctrl);
                span_root.record(FIELD_RESULT, RESULT_FAILURE);
                return Err(e);
            }
        };

        if copy.version != plan.version_base {
            let err = TxnError::ExpiredPlan {
                device: plan.device.clone(),
                base: plan.version_base,
                present: Some(copy.version),
            };
            emit_error_tracked(
                &plan.device,
                PLAN_CONTROL_SCOPE,
                EffectOnDevice::Unchanged,
                None,
            );
            drop(_enter_ctrl);
            drop(span_ctrl);
            span_root.record(FIELD_RESULT, RESULT_FAILURE);
            return Err(err);
        }

        // 5. plan vide
        if plan.is_empty() {
            let duration_ctrl = t0_ctrl.elapsed();
            drop(_enter_ctrl);
            drop(span_ctrl);
            chronology.push(TrackedEvent {
                step: PLAN_CONTROL_SCOPE,
                start: start_ctrl,
                duration: duration_ctrl,
                outcome: Ok(()),
            });
            span_root.record(FIELD_RESULT, RESULT_NOTHING_TO_DO);
            return Ok(ApplicationReport {
                id: plan.id,
                outcome: ApplicationResult::NothingToDo,
                sent: Vec::new(),
                chronology: Chronology(chronology),
                warnings,
            });
        }

        // 6. transactions inachevees
        let unfinished = match unfinished_transactions(store, Some(&plan.device)) {
            Ok(inach) => inach,
            Err(e) => {
                emit_error_tracked(
                    &plan.device,
                    PLAN_CONTROL_SCOPE,
                    EffectOnDevice::Unchanged,
                    None,
                );
                drop(_enter_ctrl);
                drop(span_ctrl);
                span_root.record(FIELD_RESULT, RESULT_FAILURE);
                return Err(e);
            }
        };
        if let Some(t) = unfinished.first() {
            let err = TxnError::UnfinishedTransaction {
                device: plan.device.clone(),
                transaction: t.id,
                commit: t.commit,
            };
            emit_error_tracked(
                &plan.device,
                PLAN_CONTROL_SCOPE,
                EffectOnDevice::Unchanged,
                None,
            );
            drop(_enter_ctrl);
            drop(span_ctrl);
            span_root.record(FIELD_RESULT, RESULT_FAILURE);
            return Err(err);
        }

        // 7. Inventaire::cible_ssh(eq)
        let target = match Inventory::ssh_target(eq) {
            Ok(c) => c,
            Err(e) => {
                let err = TxnError::Device(Box::new(e));
                emit_error_tracked(
                    &plan.device,
                    PLAN_CONTROL_SCOPE,
                    EffectOnDevice::Unchanged,
                    None,
                );
                drop(_enter_ctrl);
                drop(span_ctrl);
                span_root.record(FIELD_RESULT, RESULT_FAILURE);
                return Err(err);
            }
        };

        let duration_ctrl = t0_ctrl.elapsed();
        drop(_enter_ctrl);
        drop(span_ctrl);
        chronology.push(TrackedEvent {
            step: PLAN_CONTROL_SCOPE,
            start: start_ctrl,
            duration: duration_ctrl,
            outcome: Ok(()),
        });

        (target, copy)
    };

    // 8. Marqueur de début
    {
        let span_recording = create_step_span(&span_root, RECORDING_SCOPE);
        let _whole_recording = span_recording.enter();
        let t0_recording = Instant::now();
        let recording_start = t0_recording.duration_since(t_start);

        let msg_begin = start_message(plan.id, &plan.device, &plan.fingerprint);
        let commit_start = NewCommit {
            author: options.author.clone(),
            message: msg_begin,
            timestamp: options.timestamp,
            changes: Vec::new(),
        };

        match store.validate_commit(commit_start) {
            Ok(_) => {
                let duration_recording = t0_recording.elapsed();
                drop(_whole_recording);
                drop(span_recording);
                chronology.push(TrackedEvent {
                    step: RECORDING_SCOPE,
                    start: recording_start,
                    duration: duration_recording,
                    outcome: Ok(()),
                });
            }
            Err(e) => {
                emit_error_tracked(
                    &plan.device,
                    RECORDING_SCOPE,
                    EffectOnDevice::Unchanged,
                    None,
                );
                let duration_recording = t0_recording.elapsed();
                drop(_whole_recording);
                drop(span_recording);
                chronology.push(TrackedEvent {
                    step: RECORDING_SCOPE,
                    start: recording_start,
                    duration: duration_recording,
                    outcome: Err(e.to_string()),
                });
                span_root.record(FIELD_RESULT, RESULT_FAILURE);
                return Err(TxnError::Storage(e));
            }
        }
    }

    // 9. Connexion
    let observer = Arc::new(TxnObserver::new());
    let mut session = {
        let span_conn = create_step_span(&span_root, CONNECTION_SCOPE);
        let t0_conn = Instant::now();
        let start_conn = t0_conn.duration_since(t_start);

        let observation_trait: Arc<dyn ExchangeObserver> =
            Arc::clone(&observer) as Arc<dyn ExchangeObserver>;
        let res_conn = async { connector.open(&target, Some(observation_trait)).await }
            .instrument(span_conn.clone())
            .await;

        match res_conn {
            Ok(s) => {
                let duration_conn = t0_conn.elapsed();
                drop(span_conn);
                chronology.push(TrackedEvent {
                    step: CONNECTION_SCOPE,
                    start: start_conn,
                    duration: duration_conn,
                    outcome: Ok(()),
                });
                s
            }
            Err(e) => {
                let cause = extract_connection_cause(e);
                let err_txn = TxnError::DeviceFailure {
                    device: plan.device.clone(),
                    step: CONNECTION_SCOPE.to_string(),
                    source: Box::new(cause),
                    effect: EffectOnDevice::Unchanged,
                };
                span_conn.in_scope(|| {
                    emit_error_tracked(
                        &plan.device,
                        CONNECTION_SCOPE,
                        EffectOnDevice::Unchanged,
                        err_txn.rpc_label(),
                    );
                });
                let duration_conn = t0_conn.elapsed();
                chronology.push(TrackedEvent {
                    step: CONNECTION_SCOPE,
                    start: start_conn,
                    duration: duration_conn,
                    outcome: Err(err_txn.to_string()),
                });
                write_closure_failure(store, plan.id, EffectOnDevice::Unchanged, options);
                span_root.record(FIELD_RESULT, RESULT_FAILURE);
                return Err(err_txn);
            }
        }
    };

    // 10 & 11 : Étapes et relecture
    let point_effect = effect_point_index(&plan.steps);
    let mut guard = DropGuard::new_value(plan.device.to_string());
    let mut rereading_read: Option<DataTree> = None;

    for (i, step) in plan.steps.iter().enumerate() {
        if let Some(point) = point_effect
            && i > point
        {
            // Étape postérieure au point d'effet et à la relecture (Deverrouiller)
            observer.define_step(Some(*step));
            let step_name = step.scope();
            let span = create_step_span(&span_root, step_name);
            let t0 = Instant::now();
            let start = t0.duration_since(t_start);

            let res = async {
                match step {
                    PlanStep::Unlock(ds) => session.unlock(*ds).await,
                    _ => Ok(()),
                }
            }
            .instrument(span.clone())
            .await;
            let duration = t0.elapsed();

            match res {
                Ok(()) => {
                    chronology.push(TrackedEvent {
                        step: step_name,
                        start,
                        duration,
                        outcome: Ok(()),
                    });
                }
                Err(e) => {
                    span.in_scope(|| {
                        tracing::warn!("échec du déverrouillage après relecture : {e}");
                    });
                    warnings.push(format!("déverrouillage impossible : {e}"));
                    chronology.push(TrackedEvent {
                        step: step_name,
                        start,
                        duration,
                        outcome: Err(e.to_string()),
                    });
                }
            }
            drop(span);
            continue;
        }

        // Étapes avant ou au point d'effet
        observer.define_step(Some(*step));
        let is_effect_point = point_effect == Some(i);
        if is_effect_point {
            guard.arm(step.scope());
        }

        let step_name = step.scope();
        let span = create_step_span(&span_root, step_name);
        let t0 = Instant::now();
        let start = t0.duration_since(t_start);

        let step_result: Result<(), TxnError> = async {
            match step {
                PlanStep::LockAction(ds) => session.acquire_lock(*ds).await.map_err(|e| {
                    let effect = EffectOnDevice::on_failure(&plan.steps, i, &e);
                    let cause = extract_connection_cause(e);
                    TxnError::DeviceFailure {
                        device: plan.device.clone(),
                        step: step_name.to_string(),
                        source: Box::new(cause),
                        effect,
                    }
                }),
                PlanStep::CheckSync => {
                    match read_device_config(
                        &plan.device,
                        &mut session,
                        &options.settings,
                        &options.schema,
                    )
                    .await
                    {
                        Ok(read_data) => match compare(&copy_to.tree, &read_data, plan.defaults_mode) {
                            Ok(diff) => {
                                if diff.is_empty() {
                                    Ok(())
                                } else {
                                    Err(TxnError::OutOfSync {
                                        device: plan.device.clone(),
                                        difference: diff,
                                    })
                                }
                            }
                            Err(e) => Err(TxnError::DeviceFailure {
                                device: plan.device.clone(),
                                step: step_name.to_string(),
                                source: Box::new(ConnectionError::Data(e)),
                                effect: EffectOnDevice::Unchanged,
                            }),
                        },
                        Err(DeviceError::Connection { source, .. }) => {
                            let cause = extract_connection_cause(source);
                            Err(TxnError::DeviceFailure {
                                device: plan.device.clone(),
                                step: step_name.to_string(),
                                source: Box::new(cause),
                                effect: EffectOnDevice::Unchanged,
                            })
                        }
                        Err(DeviceError::Data { source, .. }) => {
                            Err(TxnError::DeviceFailure {
                                device: plan.device.clone(),
                                step: step_name.to_string(),
                                source: Box::new(ConnectionError::Data(source)),
                                effect: EffectOnDevice::Unchanged,
                            })
                        }
                        Err(other) => Err(TxnError::Device(Box::new(other))),
                    }
                }
                PlanStep::Edit(ds) => session
                    .edit(
                        *ds,
                        &plan.load,
                        &OptionsEdition {
                            default_operation: Some(plan.default_operation),
                            test: None,
                            error: None,
                        },
                    )
                    .await
                    .map_err(|e| {
                        let effect = EffectOnDevice::on_failure(&plan.steps, i, &e);
                        let cause = extract_connection_cause(e);
                        TxnError::DeviceFailure {
                            device: plan.device.clone(),
                            step: step_name.to_string(),
                            source: Box::new(cause),
                            effect,
                        }
                    }),
                PlanStep::Validate(ds) => session.validate(*ds).await.map_err(|e| {
                    let effect = EffectOnDevice::on_failure(&plan.steps, i, &e);
                    let cause = extract_connection_cause(e);
                    TxnError::DeviceFailure {
                        device: plan.device.clone(),
                        step: step_name.to_string(),
                        source: Box::new(cause),
                        effect,
                    }
                }),
                PlanStep::ValidateCandidate => session.validate_candidate().await.map_err(|e| {
                    let effect = EffectOnDevice::on_failure(&plan.steps, i, &e);
                    let cause = extract_connection_cause(e);
                    TxnError::DeviceFailure {
                        device: plan.device.clone(),
                        step: step_name.to_string(),
                        source: Box::new(cause),
                        effect,
                    }
                }),
                PlanStep::Unlock(ds) => session.unlock(*ds).await.map_err(|e| {
                    let effect = EffectOnDevice::on_failure(&plan.steps, i, &e);
                    let cause = extract_connection_cause(e);
                    TxnError::DeviceFailure {
                        device: plan.device.clone(),
                        step: step_name.to_string(),
                        source: Box::new(cause),
                        effect,
                    }
                }),
            }
        }
        .instrument(span.clone())
        .await;

        let duration = t0.elapsed();

        if let Err(err_txn) = step_result {
            let effect = err_txn.effect_on_device();
            span.in_scope(|| {
                emit_error_tracked(&plan.device, step_name, effect, err_txn.rpc_label());
            });
            chronology.push(TrackedEvent {
                step: step_name,
                start,
                duration,
                outcome: Err(err_txn.to_string()),
            });

            // Nettoyage éventuel
            let cleanups = cleanup_after_failure(&plan.steps, i);
            execute_cleanup(
                &mut session,
                &observer,
                &span_root,
                &cleanups,
                t_start,
                &mut chronology,
            )
            .await;

            let _ = session.close().await;
            guard.deactivate();
            write_closure_failure(store, plan.id, effect, options);
            span_root.record(FIELD_RESULT, RESULT_FAILURE);
            return Err(err_txn);
        }

        // Étape réussie
        drop(span);
        chronology.push(TrackedEvent {
            step: step_name,
            start,
            duration,
            outcome: Ok(()),
        });

        // Relecture immédiate si point d'effet
        if is_effect_point {
            guard.arm(REREAD_SCOPE);
            observer.define_step(None);
            let span_rel = create_step_span(&span_root, REREAD_SCOPE);
            let t0_rel = Instant::now();
            let start_rel = t0_rel.duration_since(t_start);

            let reread_result = async {
                read_device_config(
                    &plan.device,
                    &mut session,
                    &options.settings,
                    &options.schema,
                )
                .await
            }
            .instrument(span_rel.clone())
            .await;

            let relative_duration = t0_rel.elapsed();

            match reread_result {
                Ok(read_data) => {
                    drop(span_rel);
                    chronology.push(TrackedEvent {
                        step: REREAD_SCOPE,
                        start: start_rel,
                        duration: relative_duration,
                        outcome: Ok(()),
                    });
                    guard.deactivate();
                    rereading_read = Some(read_data);
                }
                Err(err_dev) => {
                    let err_txn = TxnError::UnverifiedApplication {
                        device: plan.device.clone(),
                        source: Box::new(err_dev),
                    };
                    span_rel.in_scope(|| {
                        emit_error_tracked(
                            &plan.device,
                            REREAD_SCOPE,
                            EffectOnDevice::Modified,
                            err_txn.rpc_label(),
                        );
                    });
                    chronology.push(TrackedEvent {
                        step: REREAD_SCOPE,
                        start: start_rel,
                        duration: relative_duration,
                        outcome: Err(err_txn.to_string()),
                    });
                    guard.deactivate();
                    let _ = session.close().await;
                    write_closure_failure(store, plan.id, EffectOnDevice::Modified, options);
                    span_root.record(FIELD_RESULT, RESULT_FAILURE);
                    return Err(err_txn);
                }
            }
        }
    }

    // 12. Fermeture session
    observer.define_step(None);
    if let Err(e) = session.close().await {
        tracing::warn!("impossible de fermer la session NETCONF : {e}");
    }

    // 13. Comparaison avec la config voulue
    let read_data = match rereading_read {
        Some(l) => l,
        None => {
            let err_txn = TxnError::UnverifiedApplication {
                device: plan.device.clone(),
                source: Box::new(DeviceError::InventoryInvalid {
                    reason: format!(
                        "équipement {} : relecture manquante après le point d'effet",
                        plan.device
                    ),
                }),
            };
            write_closure_failure(store, plan.id, EffectOnDevice::Modified, options);
            span_root.record(FIELD_RESULT, RESULT_FAILURE);
            return Err(err_txn);
        }
    };

    let diff_verify = match compare(&plan.desired, &read_data, plan.defaults_mode) {
        Ok(d) => d,
        Err(e) => {
            let err_txn = TxnError::UnverifiedApplication {
                device: plan.device.clone(),
                source: Box::new(DeviceError::Data {
                    device: plan.device.clone(),
                    source: e,
                }),
            };
            emit_error_tracked(
                &plan.device,
                REREAD_SCOPE,
                EffectOnDevice::Modified,
                err_txn.rpc_label(),
            );
            write_closure_failure(store, plan.id, EffectOnDevice::Modified, options);
            span_root.record(FIELD_RESULT, RESULT_FAILURE);
            return Err(err_txn);
        }
    };

    if !diff_verify.is_empty() {
        let err_txn = TxnError::VerificationFailed {
            device: plan.device.clone(),
            difference: diff_verify,
        };
        emit_error_tracked(
            &plan.device,
            REREAD_SCOPE,
            EffectOnDevice::Modified,
            err_txn.rpc_label(),
        );
        write_closure_failure(store, plan.id, EffectOnDevice::Modified, options);
        span_root.record(FIELD_RESULT, RESULT_FAILURE);
        return Err(err_txn);
    }

    // 14. Commit final dans le magasin
    let span_recording = create_step_span(&span_root, RECORDING_SCOPE);
    let t0_recording = Instant::now();
    let recording_start = t0_recording.duration_since(t_start);

    let diff_read_a = match diff(&copy_to.tree, &read_data) {
        Ok(d) => d,
        Err(e) => {
            let duration_recording = t0_recording.elapsed();
            let err_txn = TxnError::UnrecordedCopy {
                device: plan.device.clone(),
                base: plan.version_base,
                source: Box::new(StorageError::Data(e)),
            };
            span_recording.in_scope(|| {
                emit_error_tracked(
                    &plan.device,
                    RECORDING_SCOPE,
                    EffectOnDevice::Modified,
                    err_txn.rpc_label(),
                );
            });
            write_closure_failure(store, plan.id, EffectOnDevice::Modified, options);
            chronology.push(TrackedEvent {
                step: RECORDING_SCOPE,
                start: recording_start,
                duration: duration_recording,
                outcome: Err(err_txn.to_string()),
            });
            span_root.record(FIELD_RESULT, RESULT_FAILURE);
            return Err(err_txn);
        }
    };

    let new_commit = NewCommit {
        author: options.author.clone(),
        message: commit_message(&options.message, plan.id),
        timestamp: options.timestamp,
        changes: vec![DeviceChange::Config {
            device: plan.device.clone(),
            base: Some(plan.version_base),
            difference: diff_read_a,
        }],
    };

    let res_commit = if let Some(audit) = audit {
        use nos_store::audit::{
            TouchPath, AuditEvent, EventKind, ActorIdentity, OperationPath,
            EntryListener,
        };
        let actor = ActorIdentity::new_value(&options.author, EntryListener::Internal)
            .map_err(|e| TxnError::Audit(Box::new(e)))?;
        let mut event =
            AuditEvent::new(options.timestamp, actor, EventKind::Commit);
        event.transaction = Some(plan.id.to_string());
        for change in plan.difference.changes() {
            if event.paths.len() >= 10_000 {
                return Err(TxnError::Audit(Box::new(
                    nos_store::errors::AuditError::LimitExceeded {
                        field: "chemins".to_owned(),
                        maximum: 10_000,
                    },
                )));
            }
            let operation = match change.kind {
                nos_data::diff::ChangeKind::Created { .. } => OperationPath::Create,
                nos_data::diff::ChangeKind::Deleted { .. } => OperationPath::Delete,
                _ => OperationPath::Modify,
            };
            event.paths.push(TouchPath {
                device: Some(plan.device.clone()),
                path: change.path.to_string(),
                operation,
                value: None,
            });
        }
        audit
            .validate_commit_audited(new_commit, &[event])
            .map(|(number_value, _)| number_value)
            .map_err(|e| TxnError::Audit(Box::new(e)))
    } else {
        store
            .validate_commit(new_commit)
            .map_err(TxnError::Storage)
    };
    let duration_recording = t0_recording.elapsed();

    match res_commit {
        Ok(number) => {
            chronology.push(TrackedEvent {
                step: RECORDING_SCOPE,
                start: recording_start,
                duration: duration_recording,
                outcome: Ok(()),
            });
            span_root.record(FIELD_RESULT, RESULT_APPLIED);
            Ok(ApplicationReport {
                id: plan.id,
                outcome: ApplicationResult::Applied(number),
                sent: observer.recover_messages(),
                chronology: Chronology(chronology),
                warnings,
            })
        }
        Err(TxnError::Storage(e)) => {
            let err_txn = TxnError::UnrecordedCopy {
                device: plan.device.clone(),
                base: plan.version_base,
                source: Box::new(e),
            };
            span_recording.in_scope(|| {
                emit_error_tracked(
                    &plan.device,
                    RECORDING_SCOPE,
                    EffectOnDevice::Modified,
                    err_txn.rpc_label(),
                );
            });
            chronology.push(TrackedEvent {
                step: RECORDING_SCOPE,
                start: recording_start,
                duration: duration_recording,
                outcome: Err(err_txn.to_string()),
            });
            write_closure_failure(store, plan.id, EffectOnDevice::Modified, options);
            span_root.record(FIELD_RESULT, RESULT_FAILURE);
            Err(err_txn)
        }
        Err(e) => {
            let duration_recording = t0_recording.elapsed();
            span_recording.in_scope(|| {
                emit_error_tracked(
                    &plan.device,
                    RECORDING_SCOPE,
                    EffectOnDevice::Modified,
                    e.rpc_label(),
                )
            });
            chronology.push(TrackedEvent {
                step: RECORDING_SCOPE,
                start: recording_start,
                duration: duration_recording,
                outcome: Err(e.to_string()),
            });
            write_closure_failure(store, plan.id, EffectOnDevice::Modified, options);
            span_root.record(FIELD_RESULT, RESULT_FAILURE);
            Err(e)
        }
    }
}

// ================================================================================================
// Extensions J2 (contrat WP203, corps de WP216 et WP217) : une opération par équipement, appelées
// par `transaction.rs` et `confirmed.rs`. `apply_plan` de J1 ne change pas.
// ================================================================================================

/// Jusqu'où un équipement est allé dans la transaction : décide de ce qu'il faut défaire.
///
/// ```
/// use nos_txn::application::DeviceState;
///
/// assert_ne!(DeviceState::Intact, DeviceState::ProvisionalCommit);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DeviceState {
    /// Rien d'envoyé qui modifie quoi que ce soit (connexion, verrou, lecture de contrôle).
    Intact,
    /// `candidate` modifiée (`edit-config` envoyé), `running` intact : `discard-changes` suffit.
    EditedCandidate,
    /// Commit confirmé provisoire fait : `running` a la nouvelle config, retour par `cancel-commit`
    /// (ou par le minuteur de l'équipement).
    ProvisionalCommit,
    /// `commit` simple ou `edit-config` sur `running` fait : retour par `restore_copy` seulement.
    Applied,
    /// Confirmé : retour par `restore_copy` seulement.
    Confirmed,
}

/// Ce dont une opération d'équipement a besoin. Toutes les références vivent le temps de la
/// transaction.
pub struct DeviceParameters<'a> {
    /// Fiche de l'équipement.
    pub device: &'a nos_devices::inventory::Device,
    /// Cible SSH déjà construite (`ssh_target` ou `ssh_target_with`, avant tout marqueur).
    pub target: &'a nos_connect::netconf_transport::SshTarget,
    /// Plan de J1 de cet équipement (charge, voulue, mode des défauts).
    pub plan: &'a Plan,
    /// Séquence J2 de cet équipement.
    pub sequence: &'a crate::transaction::DeviceSequence,
    /// Copie A lue sous verrou (version = `plan.version_base`). Pour la **restauration** après un refus
    /// `BaseObsolete` du commit final, l'appelant fournit la copie **courante** du magasin (relue : elle contient
    /// l'écriture concurrente), pas la copie A.
    pub copy: &'a nos_store::engine::ConfigStored,
    /// Modèles de l'équipement.
    pub schema: &'a Arc<YangContext>,
    /// Réglages effectifs (filtres de lecture, `rollback-on-error`…).
    pub settings: &'a EffectiveSettings,
    /// Jeton `persist` / `persist-id`.
    pub token: &'a str,
    /// Délai maximal de la préparation de cet équipement (connexion jusqu'à « prêt »).
    pub prepare_timeout: std::time::Duration,
    /// Synchronise la fin des contrôles de synchro entre les équipements de la transaction.
    pub sync_control: Option<Arc<TransactionSyncControl>>,
}

/// Barrière qui empêche toute édition tant que chaque équipement n'a pas passé son contrôle de synchro.
pub struct TransactionSyncControl {
    expected_all: usize,
    semaphore: Arc<tokio::sync::Semaphore>,
    arrived: std::sync::atomic::AtomicUsize,
    cancelled: std::sync::atomic::AtomicBool,
    is_open: std::sync::atomic::AtomicBool,
    notification: tokio::sync::Notify,
}

impl TransactionSyncControl {
    /// Crée une barrière pour le nombre d'équipements préparés.
    pub fn new_value(expected_all: usize) -> Self {
        Self::with_parallelism(expected_all, expected_all.max(1))
    }

    pub(crate) fn with_parallelism(expected_all: usize, parallelism: usize) -> Self {
        Self {
            expected_all,
            semaphore: Arc::new(tokio::sync::Semaphore::new(parallelism)),
            arrived: std::sync::atomic::AtomicUsize::new(0),
            cancelled: std::sync::atomic::AtomicBool::new(false),
            is_open: std::sync::atomic::AtomicBool::new(false),
            notification: tokio::sync::Notify::new(),
        }
    }

    /// Réveille tous les équipements si un contrôle préalable échoue.
    pub fn fail(&self) {
        self.cancelled.store(true, std::sync::atomic::Ordering::SeqCst);
        self.notification.notify_waiters();
    }

    async fn wait(&self) -> bool {
        let arrived = self
            .arrived
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            + 1;
        if arrived >= self.expected_all {
            self.is_open.store(true, std::sync::atomic::Ordering::SeqCst);
            self.notification.notify_waiters();
        }
        loop {
            if self.cancelled.load(std::sync::atomic::Ordering::SeqCst) {
                return false;
            }
            if self.is_open.load(std::sync::atomic::Ordering::SeqCst) {
                return true;
            }
            self.notification.notified().await;
        }
    }
}

/// Un équipement préparé : la session reste **ouverte** jusqu'à la décision (verrou NETCONF tenu).
pub struct DeviceReady<S> {
    /// Équipement.
    pub device: DeviceId,
    /// Session ouverte (utilisable tant que `is_usable()`).
    pub session: S,
    /// Où en est l'équipement.
    pub state: DeviceState,
    /// Config relue (quand la séquence l'a déjà relue), pour le commit final du magasin.
    pub reread_entry: Option<DataTree>,
    /// Messages envoyés (`<hello>` compris).
    pub sent: Vec<SentMessage>,
    /// Étapes exécutées.
    pub chronology: Vec<TrackedEvent>,
}

/// Échec d'une opération d'équipement, avec la session si elle existe encore (pour l'abandon).
pub struct DeviceOperationFailure<S> {
    /// Erreur (typée, avec l'effet).
    pub error: TxnError,
    /// Où en était l'équipement.
    pub state: DeviceState,
    /// La session, si elle est encore utilisable (sinon `None` : l'abandon reconnecte).
    pub session: Option<S>,
    /// Messages envoyés avant l'échec.
    pub sent: Vec<SentMessage>,
    /// Vrai si l'équipement a été arrêté à la barrière après le contrôle d'un autre équipement.
    pub cancelled_by_control: bool,
}

/// **Préparation** d'un équipement (temps 5 du déroulé) : ouvre la session (un seul span `connection`),
/// exécute `sequence.preparation` dans l'ordre (verrou NETCONF, contrôle de synchro → `OutOfSync`,
/// `edit-config` avec **exactement** `plan.load`, `validate`, commit confirmé provisoire, relecture),
/// le tout sous `prepare_timeout`. Aucun marqueur n'est écrit ici (c'est `transaction.rs`).
///
/// # Erreurs
///
/// `DeviceFailure` (étape et effet), `OutOfSync`, `VerificationFailed` (relecture ≠ voulue),
/// `UnverifiedApplication`. L'échec rend la session pour que l'appelant abandonne.
///
/// ```no_run
/// # async fn exemple<C: nos_connect::netconf_client::Connector>(c: &C, p: &nos_txn::application::DeviceParameters<'_>) {
/// match nos_txn::application::prepare_device(c, p).await {
///     Ok(ready) => println!("{} prêt ({:?})", ready.device, ready.state),
///     Err(failure) => eprintln!("{}", failure.error),
/// }
/// # }
/// ```
pub async fn prepare_device<C: Connector>(
    connector: &C,
    parameters: &DeviceParameters<'_>,
) -> Result<DeviceReady<C::Session>, Box<DeviceOperationFailure<C::Session>>> {
    use crate::transaction::{TransactionStep as ET, ModeProtection};
    use nos_connect::netconf_client::{
        ExchangeObserver, ErrorOption, OptionTest, OptionsEdition,
    };
    use nos_devices::sync::read_device_config;
    let observer = Arc::new(TxnObserver::new());
    let observation: Arc<dyn ExchangeObserver> = observer.clone();
    let mut permitted = if let Some(barrier) = &parameters.sync_control {
        match barrier.semaphore.acquire().await {
            Ok(permitted) => Some(permitted),
            Err(_) => {
                return Err(Box::new(DeviceOperationFailure {
                    error: TxnError::InvalidSettings {
                        field: "parallelisme".into(),
                        reason: "sémaphore de préparation fermé".into(),
                    },
                    state: DeviceState::Intact,
                    session: None,
                    sent: Vec::new(),
                    cancelled_by_control: false,
                }));
            }
        }
    } else {
        None
    };
    let mut session = match tokio::time::timeout(
        parameters.prepare_timeout,
        connector.open(parameters.target, Some(observation)),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            if let Some(barrier) = &parameters.sync_control {
                barrier.fail();
            }
            return Err(Box::new(DeviceOperationFailure {
                error: TxnError::DeviceFailure {
                    device: parameters.plan.device.clone(),
                    step: "connexion".into(),
                    source: Box::new(extract_connection_cause(e)),
                    effect: EffectOnDevice::Unchanged,
                },
                state: DeviceState::Intact,
                session: None,
                sent: observer.recover_messages(),
                cancelled_by_control: false,
            }));
        }
        Err(_) => {
            if let Some(barrier) = &parameters.sync_control {
                barrier.fail();
            }
            return Err(Box::new(DeviceOperationFailure {
                error: TxnError::DeviceFailure {
                    device: parameters.plan.device.clone(),
                    step: "connexion".into(),
                    effect: EffectOnDevice::Unchanged,
                    source: Box::new(ConnectionError::TimeoutExceeded {
                        operation: "connexion".into(),
                        duration: parameters.prepare_timeout,
                    }),
                },
                state: DeviceState::Intact,
                session: None,
                sent: Vec::new(),
                cancelled_by_control: false,
            }));
        }
    };
    let mut state = DeviceState::Intact;
    let mut reread_entry = None;
    let steps = &parameters.sequence.preparation;
    for step in steps {
        let operation = match *step {
            ET::LockAction(_) => "verrou",
            ET::Abandon => "abandon",
            ET::CheckSync => "get-config",
            ET::Edit(_) => "edit-config",
            ET::Validate(_) => "validate",
            ET::CommitConfirmed { .. } => "commit",
            ET::Reread => "get-config",
            _ => "préparation",
        };
        let action = match tokio::time::timeout(parameters.prepare_timeout, async {
            match *step {
                ET::LockAction(ds) => {
                    session
                        .acquire_lock(ds)
                        .await
                        .map_err(|e| TxnError::DeviceFailure {
                            device: parameters.plan.device.clone(),
                            step: "verrou".into(),
                            effect: EffectOnDevice::Unchanged,
                            source: Box::new(e),
                        })
                }
                ET::Abandon => {
                    session
                        .abandon()
                        .await
                        .map_err(|e| TxnError::DeviceFailure {
                            device: parameters.plan.device.clone(),
                            step: "abandon".into(),
                            effect: EffectOnDevice::Unchanged,
                            source: Box::new(e),
                        })
                }
                ET::CheckSync => match read_device_config(
                    &parameters.plan.device,
                    &mut session,
                    parameters.settings,
                    parameters.schema,
                )
                .await
                {
                    Ok(a) => match nos_devices::drifts::compare(
                        &parameters.copy.tree,
                        &a,
                        parameters.plan.defaults_mode,
                    ) {
                        Ok(d) if d.is_empty() => Ok(()),
                        Ok(d) => Err(TxnError::OutOfSync {
                            device: parameters.plan.device.clone(),
                            difference: d,
                        }),
                        Err(e) => Err(TxnError::Data(e)),
                    },
                    Err(e) => Err(TxnError::Device(Box::new(e))),
                },
                ET::Edit(ds) => {
                    if ds == nos_data::tree::IdDatastore::Candidate {
                        state = DeviceState::EditedCandidate;
                    } else {
                        state = DeviceState::Applied;
                    }
                    let options = OptionsEdition {
                        default_operation: Some(parameters.plan.default_operation),
                        test: if session.capabilities().validate {
                            Some(OptionTest::TestThenSet)
                        } else {
                            None
                        },
                        error: if session.capabilities().rollback_on_error {
                            Some(ErrorOption::RollbackOnError)
                        } else {
                            None
                        },
                    };
                    match session.edit(ds, &parameters.plan.load, &options).await {
                        Ok(()) => Ok(()),
                        Err(e) => Err(TxnError::DeviceFailure {
                            device: parameters.plan.device.clone(),
                            step: "envoi".into(),
                            effect: if ds == nos_data::tree::IdDatastore::Running {
                                ET::Edit(ds)
                                    .effect_after_failure(&e, session.capabilities().rollback_on_error)
                            } else {
                                EffectOnDevice::Unchanged
                            },
                            source: Box::new(e),
                        }),
                    }
                }
                ET::Validate(ds) => {
                    session
                        .validate(ds)
                        .await
                        .map_err(|e| TxnError::DeviceFailure {
                            device: parameters.plan.device.clone(),
                            step: "validation".into(),
                            effect: EffectOnDevice::Unchanged,
                            source: Box::new(e),
                        })
                }
                ET::CommitConfirmed {
                    timeout,
                    with_persist,
                } => {
                    let token = if with_persist {
                        Some(parameters.token)
                    } else {
                        None
                    };
                    match session
                        .confirmed_commit(timeout.max(Duration::from_secs(1)), token)
                        .await
                    {
                        Ok(()) => {
                            state = DeviceState::ProvisionalCommit;
                            Ok(())
                        }
                        Err(e) => Err(TxnError::DeviceFailure {
                            device: parameters.plan.device.clone(),
                            step: "commit".into(),
                            effect: ET::CommitConfirmed {
                                timeout,
                                with_persist,
                            }
                            .effect_after_failure(&e, false),
                            source: Box::new(e),
                        }),
                    }
                }
                ET::Reread => match reread_device(&mut session, parameters).await {
                    Ok(a) => match nos_devices::drifts::compare(
                        &parameters.plan.desired,
                        &a,
                        parameters.plan.defaults_mode,
                    ) {
                        Ok(d) if d.is_empty() => {
                            reread_entry = Some(a);
                            Ok(())
                        }
                        Ok(d) => Err(TxnError::VerificationFailed {
                            device: parameters.plan.device.clone(),
                            difference: d,
                        }),
                        Err(e) => Err(TxnError::Data(e)),
                    },
                    Err(e) => Err(e),
                },
                _ => Ok(()),
            }
        })
        .await
        {
            Ok(action) => action,
            Err(_) => Err(TxnError::DeviceFailure {
                device: parameters.plan.device.clone(),
                step: match *step {
                    ET::LockAction(_) => "verrou",
                    ET::Edit(_) => "envoi",
                    ET::Validate(_) => "validation",
                    ET::CommitConfirmed { .. } => "commit",
                    ET::Reread | ET::CheckSync => "controle_synchro",
                    _ => "abandon",
                }
                .into(),
                effect: match *step {
                    ET::Edit(ds) => ET::Edit(ds).effect_after_failure(
                        &ConnectionError::TimeoutExceeded {
                            operation: operation.into(),
                            duration: parameters.prepare_timeout,
                        },
                        session.capabilities().rollback_on_error,
                    ),
                    ET::CommitConfirmed {
                        timeout,
                        with_persist,
                    } => ET::CommitConfirmed {
                        timeout,
                        with_persist,
                    }
                    .effect_after_failure(
                        &ConnectionError::TimeoutExceeded {
                            operation: operation.into(),
                            duration: parameters.prepare_timeout,
                        },
                        false,
                    ),
                    _ => EffectOnDevice::Unchanged,
                },
                source: Box::new(ConnectionError::TimeoutExceeded {
                    operation: operation.into(),
                    duration: parameters.prepare_timeout,
                }),
            }),
        };
        if let Err(error) = action {
            if let Some(barrier) = &parameters.sync_control {
                barrier.fail();
            }
            return Err(Box::new(DeviceOperationFailure {
                error,
                state,
                session: Some(session),
                sent: observer.recover_messages(),
                cancelled_by_control: false,
            }));
        }
        if *step == ET::CheckSync
            && let Some(barrier) = &parameters.sync_control
        {
            drop(permitted.take());
            if !barrier.wait().await {
                return Err(Box::new(DeviceOperationFailure {
                    error: TxnError::DeviceFailure {
                        device: parameters.plan.device.clone(),
                        step: "controle_synchro".into(),
                        effect: EffectOnDevice::Unchanged,
                        source: Box::new(ConnectionError::ClosedSession),
                    },
                    state,
                    session: Some(session),
                    sent: observer.recover_messages(),
                    cancelled_by_control: true,
                }));
            }
            permitted = match barrier.semaphore.acquire().await {
                Ok(permitted) => Some(permitted),
                Err(_) => {
                    return Err(Box::new(DeviceOperationFailure {
                        error: TxnError::InvalidSettings {
                            field: "parallelisme".into(),
                            reason: "sémaphore de préparation fermé".into(),
                        },
                        state,
                        session: Some(session),
                        sent: observer.recover_messages(),
                        cancelled_by_control: false,
                    }));
                }
            };
        }
    }
    if matches!(parameters.sequence.mode, ModeProtection::RunningOnly) {
        state = DeviceState::Applied;
    }
    Ok(DeviceReady {
        device: parameters.plan.device.clone(),
        session,
        state,
        reread_entry,
        sent: observer.recover_messages(),
        chronology: Vec::new(),
    })
}

/// **Décision** d'un équipement prêt (temps 7) : exécute `sequence.decision` (`CommitSimple` puis
/// relecture, ou confirmation avec `persist-id`), met `state` à `Applied` ou `Confirmed`, renseigne
/// `reread_entry`. Pas de déverrouillage (c'est `sequence.end`, exécutée par `transaction.rs` après le commit
/// final).
///
/// # Erreurs
///
/// `DeviceFailure` (avec effet), `VerificationFailed`, `UnverifiedApplication`.
///
/// ```no_run
/// # async fn exemple<S: nos_connect::netconf_client::DeviceSession>(ready: &mut nos_txn::application::DeviceReady<S>, p: &nos_txn::application::DeviceParameters<'_>) -> Result<(), nos_txn::errors::TxnError> {
/// nos_txn::application::confirm_device(ready, p).await?;
/// # Ok(()) }
/// ```
pub async fn confirm_device<S: DeviceSession>(
    ready: &mut DeviceReady<S>,
    parameters: &DeviceParameters<'_>,
) -> Result<(), TxnError> {
    use crate::transaction::TransactionStep as ET;
    for step in &parameters.sequence.decision {
        match *step {
            ET::CommitSimple => {
                ready.session
                    .validate_candidate()
                    .await
                    .map_err(|e| TxnError::DeviceFailure {
                        device: ready.device.clone(),
                        step: "commit".to_owned(),
                        effect: ET::CommitSimple.effect_after_failure(&e, false),
                        source: Box::new(e),
                    })?;
                ready.state = DeviceState::Applied;
            }
            ET::Confirm { with_persist } => {
                ready.session
                    .confirm_commit(if with_persist {
                        Some(parameters.token)
                    } else {
                        None
                    })
                    .await
                    .map_err(|e| TxnError::DeviceFailure {
                        device: ready.device.clone(),
                        step: "commit".to_owned(),
                        effect: ET::Confirm { with_persist }.effect_after_failure(&e, false),
                        source: Box::new(e),
                    })?;
                ready.state = DeviceState::Confirmed;
            }
            ET::Reread => {
                let a = reread_device(&mut ready.session, parameters).await?;
                let d = nos_devices::drifts::compare(
                    &parameters.plan.desired,
                    &a,
                    parameters.plan.defaults_mode,
                )
                .map_err(TxnError::Data)?;
                if !d.is_empty() {
                    return Err(TxnError::VerificationFailed {
                        device: ready.device.clone(),
                        difference: d,
                    });
                }
                ready.reread_entry = Some(a);
            }
            _ => {}
        }
    }
    Ok(())
}

/// **Annulation** d'un équipement selon `state` (fonction par table, proposition §2.6) : `Intact` : rien ;
/// `EditedCandidate` : `discard-changes` ; `ProvisionalCommit` : **1.1** : `cancel-commit` avec `persist-id`,
/// puis relecture de vérification ; **1.0 (repli)** : **fermeture de la session** (retour immédiat de
/// l'équipement, `RFC6241-8.4.1-MUST-4`), réouverture, relecture, [`restore_copy`] si `running` ≠ copie
/// (**jamais** de `cancel-commit` vers un équipement sans `1.1` : M6 le refuse par `AbsentCapability`) ;
/// `Applied` ou `Confirmed` : relecture puis [`restore_copy`]. Termine par `unlock` (`running` puis
/// `candidate`) si les verrous sont tenus. Met `state` à `Intact` si le retour est vérifié.
///
/// # Erreurs
///
/// `DeviceFailure` (l'équipement n'a pas pu être ramené : l'appelant le déclare `IncompleteAbandon`).
///
/// ```no_run
/// # async fn exemple<S: nos_connect::netconf_client::DeviceSession>(ready: &mut nos_txn::application::DeviceReady<S>, p: &nos_txn::application::DeviceParameters<'_>) -> Result<(), nos_txn::errors::TxnError> {
/// nos_txn::application::cancel_device(ready, p).await?;
/// # Ok(()) }
/// ```
pub async fn cancel_device<S: DeviceSession>(
    ready: &mut DeviceReady<S>,
    parameters: &DeviceParameters<'_>,
) -> Result<(), TxnError> {
    use crate::transaction::TransactionStep as ET;
    match ready.state {
        DeviceState::Intact => {}
        DeviceState::EditedCandidate => {
            ready.session
                .abandon()
                .await
                .map_err(|e| TxnError::DeviceFailure {
                    device: ready.device.clone(),
                    step: "abandon".into(),
                    effect: EffectOnDevice::Unchanged,
                    source: Box::new(e),
                })?;
        }
        DeviceState::ProvisionalCommit
            if matches!(
                parameters.sequence.mode,
                crate::transaction::ModeProtection::ConfirmedCandidate { with_persist: true }
            ) =>
        {
            ready.session
                .cancel_commit(Some(parameters.token))
                .await
                .map_err(|e| TxnError::DeviceFailure {
                    device: ready.device.clone(),
                    step: "abandon".into(),
                    effect: EffectOnDevice::Uncertain,
                    source: Box::new(e),
                })?;
            let read_data = reread_device(&mut ready.session, parameters).await?;
            let difference = nos_devices::drifts::compare(
                &parameters.copy.tree,
                &read_data,
                parameters.plan.defaults_mode,
            )
            .map_err(TxnError::Data)?;
            if !difference.is_empty() {
                return Err(TxnError::VerificationFailed {
                    device: ready.device.clone(),
                    difference,
                });
            }
        }
        _ => {
            restore_copy(&mut ready.session, parameters).await?;
        }
    }
    for step in &parameters.sequence.end {
        if let ET::Unlock(ds) = step {
            let _ = ready.session.unlock(*ds).await;
        }
    }
    ready.state = DeviceState::Intact;
    Ok(())
}

/// **Restauration de la copie** (`NSO-TXN-CONFIRME-04`) : lit `running` (`reread_device`), calcule
/// `diff(reread_entry, copy)` (la copie A de `parameters`), l'envoie par `edit-config` (cible du profil,
/// avec commit si `candidate`) puis relit et compare à la copie. Rend `Ok(())` seulement si, après,
/// `compare(copy, reread_entry, plan.defaults_mode)` est vide. Aucune différence au départ : aucun envoi.
///
/// # Erreurs
///
/// `DeviceFailure`, `VerificationFailed` (la restauration n'a pas suffi), `UnverifiedApplication`.
///
/// ```no_run
/// # async fn exemple<S: nos_connect::netconf_client::DeviceSession>(s: &mut S, p: &nos_txn::application::DeviceParameters<'_>) -> Result<(), nos_txn::errors::TxnError> {
/// nos_txn::application::restore_copy(s, p).await?;
/// # Ok(()) }
/// ```
pub async fn restore_copy<S: DeviceSession>(
    session: &mut S,
    parameters: &DeviceParameters<'_>,
) -> Result<(), TxnError> {
    let current_entry = reread_device(session, parameters).await?;
    let d = nos_devices::drifts::compare(
        &parameters.copy.tree,
        &current_entry,
        parameters.plan.defaults_mode,
    )
    .map_err(TxnError::Data)?;
    if d.is_empty() {
        return Ok(());
    }
    let inverse =
        nos_data::diff::diff(&current_entry, &parameters.copy.tree).map_err(TxnError::Data)?;
    let edition = inverse.in_revision(nos_data::merge::Deletion::Delete);
    let xml = nos_data::codec_xml::encoder_edition_xml(
        &edition,
        &nos_data::codec_xml::EncodingOptions::default(),
    )
    .map_err(TxnError::Data)?;
    session
        .edit(
            parameters.plan.target,
            xml.as_bytes(),
            &nos_connect::netconf_client::OptionsEdition {
                default_operation: Some(parameters.plan.default_operation),
                ..Default::default()
            },
        )
        .await
        .map_err(|e| TxnError::DeviceFailure {
            device: parameters.plan.device.clone(),
            step: "abandon".into(),
            effect: EffectOnDevice::Uncertain,
            source: Box::new(e),
        })?;
    if parameters.plan.target == nos_data::tree::IdDatastore::Candidate {
        session
            .validate_candidate()
            .await
            .map_err(|e| TxnError::DeviceFailure {
                device: parameters.plan.device.clone(),
                step: "commit".into(),
                effect: EffectOnDevice::Uncertain,
                source: Box::new(e),
            })?;
    }
    let check = reread_device(session, parameters).await?;
    let d = nos_devices::drifts::compare(
        &parameters.copy.tree,
        &check,
        parameters.plan.defaults_mode,
    )
    .map_err(TxnError::Data)?;
    if !d.is_empty() {
        return Err(TxnError::VerificationFailed {
            device: parameters.plan.device.clone(),
            difference: d,
        });
    }
    Ok(())
}

/// **Relecture** : `read_device_config` (racines du profil) décodée avec `schema`. Une erreur,
/// `DataError` comprise, devient `UnverifiedApplication` (effet `Modified` : jamais une variante
/// « avant contact »).
///
/// ```no_run
/// # async fn exemple<S: nos_connect::netconf_client::DeviceSession>(s: &mut S, p: &nos_txn::application::DeviceParameters<'_>) -> Result<(), nos_txn::errors::TxnError> {
/// let _relue = nos_txn::application::reread_device(s, p).await?;
/// # Ok(()) }
/// ```
pub async fn reread_device<S: DeviceSession>(
    session: &mut S,
    parameters: &DeviceParameters<'_>,
) -> Result<DataTree, TxnError> {
    nos_devices::sync::read_device_config(
        &parameters.plan.device,
        session,
        parameters.settings,
        parameters.schema,
    )
    .await
    .map_err(|e| TxnError::UnverifiedApplication {
        device: parameters.plan.device.clone(),
        source: Box::new(e),
    })
}

/// Ce dont les opérations « hors transaction » (reprise, confirmation, annulation, prolongation
/// dans un nouveau processus) ont besoin : pas de plan, la copie suffit.
pub struct ResumptionParameters<'a> {
    /// Fiche de l'équipement.
    pub device: &'a nos_devices::inventory::Device,
    /// Cible SSH.
    pub target: &'a nos_connect::netconf_transport::SshTarget,
    /// Copie gardée **actuelle** (la copie A de la transaction : elle n'a pas changé).
    pub copy: &'a nos_store::engine::ConfigStored,
    /// Modèles.
    pub schema: &'a Arc<YangContext>,
    /// Réglages effectifs.
    pub settings: &'a EffectiveSettings,
    /// Jeton `persist-id` de la transaction (`nos-<id>` ou celui de l'utilisateur).
    pub token: &'a str,
    /// Mode de protection de l'équipement (`transaction::mode_protection`) : décide si `cancel-commit` est
    /// permis (**seulement** avec `with_persist`, jamais vers un équipement sans `1.1`).
    pub mode: crate::transaction::ModeProtection,
    /// Hachage `target` du marqueur de début (`transaction::message_target`) ; `None` pour un début de J1 :
    /// aucune détection de changement manuel possible, seule la comparaison à la copie compte.
    pub hash_target: Option<PlanFingerprint>,
    /// `--overwrite` : revenir à la copie même si la config relue diffère de la copie **et** de la cible.
    pub overwrite: bool,
    /// Délai maximal de l'opération entière (connexion comprise).
    pub timeout: std::time::Duration,
}

/// Résultat d'une opération hors transaction sur un équipement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssueDevice {
    /// `running` était déjà égal à la copie.
    AlreadyCopied,
    /// `cancel-commit` avec `persist-id` a ramené l'équipement à la copie.
    WasCancelled,
    /// Plan inverse envoyé et vérifié.
    Restored,
    /// Confirmation envoyée (`commit` avec `persist-id`) et vérifiée par relecture.
    Committed,
    /// Nouveau commit confirmé envoyé (prolongation).
    Extended,
}

/// **Retour à la copie** par un nouveau processus : connexion, `lock candidate` puis `lock running` (échec :
/// `DeviceFailure`), `cancel-commit` avec `persist-id` (erreur « aucune opération en attente » ignorée)
/// **seulement si `mode.guard_after_session()`** (équipement `1.0` ou sans commit confirmé : rien à
/// annuler, une session fermée l'a déjà fait), `discard-changes` si `candidate`, relecture, puis :
/// égale à la copie → `AlreadyCopied` ou `WasCancelled` ; égale à la cible (hachage `target`) →
/// [`restore_copy`] ; **ni l'une ni l'autre** (changement manuel) → `ManualChangeDetected` avec la
/// différence, **sauf** `overwrite` (alors restauration) ; puis `unlock`, fermeture. Idempotente. Sert à
/// `cancel`, à `resume` et à l'abandon après reconnexion.
///
/// # Erreurs
///
/// `DeviceFailure`, `UnverifiedApplication`, `VerificationFailed`, `ManualChangeDetected`.
///
///
/// ```no_run
/// # async fn exemple<C: nos_connect::netconf_client::Connector>(c: &C, p: &nos_txn::application::ResumptionParameters<'_>) -> Result<(), nos_txn::errors::TxnError> {
/// let issue = nos_txn::application::return_to_copy(c, p).await?;
/// println!("{issue:?}");
/// # Ok(()) }
/// ```
pub async fn return_to_copy<C: Connector>(
    connector: &C,
    parameters: &ResumptionParameters<'_>,
) -> Result<IssueDevice, TxnError> {
    let target = nos_devices::inventory::Inventory::ssh_target(parameters.device)
        .map_err(|e| TxnError::Device(Box::new(e)))?;
    return_to_copy_with_target(connector, parameters, &target).await
}

async fn call_with_timeout<T>(
    timeout: std::time::Duration,
    operation: &str,
    future: impl std::future::Future<Output = Result<T, ConnectionError>>,
) -> Result<T, ConnectionError> {
    match tokio::time::timeout(timeout, future).await {
        Ok(outcome) => outcome,
        Err(_) => Err(ConnectionError::TimeoutExceeded {
            operation: operation.to_owned(),
            duration: timeout,
        }),
    }
}

async fn open_and_lock_resumption<C: Connector>(
    connector: &C,
    parameters: &ResumptionParameters<'_>,
    target: &nos_connect::netconf_transport::SshTarget,
) -> Result<(C::Session, Vec<nos_data::tree::IdDatastore>), TxnError> {
    use crate::transaction::ModeProtection;
    let mut session = match call_with_timeout(
        parameters.timeout,
        "connexion",
        connector.open(target, None),
    )
    .await
    {
        Ok(session) => session,
        Err(source) => {
            return Err(TxnError::DeviceFailure {
                device: parameters.device.id.clone(),
                step: "connexion".into(),
                effect: EffectOnDevice::Unchanged,
                source: Box::new(extract_connection_cause(source)),
            });
        }
    };
    let datastores = if matches!(parameters.mode, ModeProtection::RunningOnly) {
        vec![nos_data::tree::IdDatastore::Running]
    } else {
        vec![
            nos_data::tree::IdDatastore::Candidate,
            nos_data::tree::IdDatastore::Running,
        ]
    };
    let mut locked_items = Vec::new();
    for datastore in &datastores {
        if let Err(source) =
            call_with_timeout(parameters.timeout, "lock", session.acquire_lock(*datastore)).await
        {
            for locked in locked_items.iter().rev() {
                let _ = call_with_timeout(
                    parameters.timeout,
                    "unlock",
                    session.unlock(*locked),
                )
                .await;
            }
            let _ = call_with_timeout(parameters.timeout, "close-session", session.close()).await;
            return Err(TxnError::DeviceFailure {
                device: parameters.device.id.clone(),
                step: "verrou".into(),
                effect: EffectOnDevice::Unchanged,
                source: Box::new(source),
            });
        }
        locked_items.push(*datastore);
    }
    Ok((session, locked_items))
}

async fn unlock_and_close_resumption<S: DeviceSession>(
    mut session: S,
    locked_items: &[nos_data::tree::IdDatastore],
    timeout: std::time::Duration,
) {
    for datastore in locked_items.iter().rev() {
        let _ = call_with_timeout(timeout, "unlock", session.unlock(*datastore)).await;
    }
    let _ = tokio::time::timeout(timeout, session.close()).await;
}

fn plan_and_resume_sequence(
    parameters: &ResumptionParameters<'_>,
) -> (Plan, crate::transaction::DeviceSequence) {
    let plan = Plan {
        id: IdTransaction::new(),
        device: parameters.device.id.clone(),
        version_base: parameters.copy.version,
        target: parameters.settings.target,
        difference: nos_data::diff::Difference::empty(Arc::clone(parameters.schema)),
        desired: parameters.copy.tree.clone(),
        revision_sent: nos_data::merge::Edition::new_value(Arc::clone(parameters.schema)),
        load: Vec::new(),
        steps: Vec::new(),
        fingerprint: PlanFingerprint::from_bytes([0; 32]),
        default_operation: parameters.settings.default_operation,
        fingerprint_schema: parameters.copy.fingerprint_schema,
        defaults_mode: parameters.settings.defaults_mode,
    };
    let sequence = crate::transaction::DeviceSequence {
        device: parameters.device.id.clone(),
        mode: parameters.mode,
        preparation: Vec::new(),
        decision: Vec::new(),
        end: Vec::new(),
    };
    (plan, sequence)
}

async fn return_to_copy_with_target<C: Connector>(
    connector: &C,
    parameters: &ResumptionParameters<'_>,
    target: &nos_connect::netconf_transport::SshTarget,
) -> Result<IssueDevice, TxnError> {
    use crate::transaction::ModeProtection;
    let (mut session, locked_items) =
        open_and_lock_resumption(connector, parameters, target).await?;
    let cancelled = if parameters.mode.guard_after_session() {
        call_with_timeout(
            parameters.timeout,
            "cancel-commit",
            session.cancel_commit(Some(parameters.token)),
        )
        .await
        .is_ok()
    } else {
        false
    };
    if !matches!(parameters.mode, ModeProtection::RunningOnly) {
        let _ = call_with_timeout(parameters.timeout, "discard-changes", session.abandon()).await;
    }
    let (plan, sequence) = plan_and_resume_sequence(parameters);
    let copy = parameters.copy;
    let params = DeviceParameters {
        device: parameters.device,
        target,
        plan: &plan,
        sequence: &sequence,
        copy,
        schema: parameters.schema,
        settings: parameters.settings,
        token: parameters.token,
        prepare_timeout: parameters.timeout,
        sync_control: None,
    };
    let reread_entry = match tokio::time::timeout(
        parameters.timeout,
        reread_device(&mut session, &params),
    )
    .await
    {
        Ok(Ok(tree)) => tree,
        Ok(Err(e)) => {
            unlock_and_close_resumption(session, &locked_items, parameters.timeout).await;
            return Err(e);
        }
        Err(_) => {
            unlock_and_close_resumption(session, &locked_items, parameters.timeout).await;
            return Err(TxnError::DeviceFailure {
                device: parameters.device.id.clone(),
                step: "relecture".into(),
                effect: EffectOnDevice::Uncertain,
                source: Box::new(ConnectionError::TimeoutExceeded {
                    operation: "get-config".into(),
                    duration: parameters.timeout,
                }),
            });
        }
    };
    let diff = match nos_devices::drifts::compare(
        &parameters.copy.tree,
        &reread_entry,
        parameters.settings.defaults_mode,
    ) {
        Ok(diff) => diff,
        Err(e) => {
            unlock_and_close_resumption(session, &locked_items, parameters.timeout).await;
            return Err(TxnError::Data(e));
        }
    };
    let issue = if diff.is_empty() {
        if cancelled {
            IssueDevice::WasCancelled
        } else {
            IssueDevice::AlreadyCopied
        }
    } else {
        let is_target = parameters.hash_target.is_some_and(|h| {
            fingerprint_local_configuration(&reread_entry, parameters.settings.defaults_mode) == h
        });
        if !is_target && !parameters.overwrite {
            unlock_and_close_resumption(session, &locked_items, parameters.timeout).await;
            return Err(TxnError::ManualChangeDetected {
                device: parameters.device.id.clone(),
                difference: diff,
            });
        }
        match tokio::time::timeout(parameters.timeout, restore_copy(&mut session, &params)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                unlock_and_close_resumption(session, &locked_items, parameters.timeout).await;
                return Err(e);
            }
            Err(_) => {
                unlock_and_close_resumption(session, &locked_items, parameters.timeout).await;
                return Err(TxnError::DeviceFailure {
                    device: parameters.device.id.clone(),
                    step: "restauration".into(),
                    effect: EffectOnDevice::Uncertain,
                    source: Box::new(ConnectionError::TimeoutExceeded {
                        operation: "restauration".into(),
                        duration: parameters.timeout,
                    }),
                });
            }
        }
        IssueDevice::Restored
    };
    unlock_and_close_resumption(session, &locked_items, parameters.timeout).await;
    Ok(issue)
}

/// **Confirmation** par un nouveau processus : connexion, `lock candidate` puis `lock running`, `commit`
/// avec `persist-id` (équipement déjà confirmé : « aucune opération en attente » accepté **si** la
/// relecture a le hachage `target`), relecture (rendue pour le commit final, qui vérifie le hachage),
/// `unlock`, fermeture. Équipement qui a oublié le commit (redémarré,
/// expiré) : l'erreur `<rpc-error>` du `commit` ou la relecture ≠ voulue (`VerificationFailed`) le
/// disent.
///
/// # Erreurs
///
/// `DeviceFailure`, `UnverifiedApplication`.
///
/// ```no_run
/// # async fn exemple<C: nos_connect::netconf_client::Connector>(c: &C, p: &nos_txn::application::ResumptionParameters<'_>) -> Result<(), nos_txn::errors::TxnError> {
/// let _relue = nos_txn::application::confirm_by_token(c, p).await?;
/// # Ok(()) }
/// ```
pub async fn confirm_by_token<C: Connector>(
    connector: &C,
    parameters: &ResumptionParameters<'_>,
) -> Result<DataTree, TxnError> {
    let target = nos_devices::inventory::Inventory::ssh_target(parameters.device)
        .map_err(|e| TxnError::Device(Box::new(e)))?;
    confirm_by_token_with_target(connector, parameters, &target).await
}

async fn confirm_by_token_with_target<C: Connector>(
    connector: &C,
    parameters: &ResumptionParameters<'_>,
    target: &nos_connect::netconf_transport::SshTarget,
) -> Result<DataTree, TxnError> {
    let (mut session, locked_items) =
        open_and_lock_resumption(connector, parameters, target).await?;
    let (plan, sequence) = plan_and_resume_sequence(parameters);
    let params = DeviceParameters {
        device: parameters.device,
        target,
        plan: &plan,
        sequence: &sequence,
        copy: parameters.copy,
        schema: parameters.schema,
        settings: parameters.settings,
        token: parameters.token,
        prepare_timeout: parameters.timeout,
        sync_control: None,
    };
    let confirmation = call_with_timeout(
        parameters.timeout,
        "commit",
        session.confirm_commit(Some(parameters.token)),
    )
    .await;
    let catch_up_permitted = matches!(
        parameters.mode,
        crate::transaction::ModeProtection::ConfirmedCandidate { with_persist: true }
    );
    let nothing_pending = catch_up_permitted
        && confirmation
            .as_ref()
            .is_err_and(rpc_no_operation_pending_on_apply);
    let tree = if confirmation.is_ok() || nothing_pending {
        match tokio::time::timeout(parameters.timeout, reread_device(&mut session, &params)).await
        {
            Ok(Ok(tree)) => {
                if nothing_pending
                    && !parameters.hash_target.is_some_and(|fingerprint| {
                        fingerprint_local_configuration(&tree, parameters.settings.defaults_mode)
                            == fingerprint
                    })
                {
                    Err(TxnError::UnverifiedApplication {
                        device: parameters.device.id.clone(),
                        source: Box::new(DeviceError::InventoryInvalid {
                            reason:
                                "confirmation déjà effectuée mais la cible relue ne correspond pas"
                                    .into(),
                        }),
                    })
                } else {
                    Ok(tree)
                }
            }
            Ok(Err(e)) => Err(e),
            Err(_) => Err(TxnError::DeviceFailure {
                device: parameters.device.id.clone(),
                step: "relecture".into(),
                effect: EffectOnDevice::Modified,
                source: Box::new(ConnectionError::TimeoutExceeded {
                    operation: "get-config".into(),
                    duration: parameters.timeout,
                }),
            }),
        }
    } else {
        let source = match confirmation {
            Err(error) => error,
            Ok(()) => ConnectionError::ClosedSession,
        };
        Err(TxnError::DeviceFailure {
            device: parameters.device.id.clone(),
            step: "commit".into(),
            effect: EffectOnDevice::Uncertain,
            source: Box::new(source),
        })
    };
    unlock_and_close_resumption(session, &locked_items, parameters.timeout).await;
    tree
}

/// **Prolongation** par un nouveau processus : connexion, `lock`, nouveau commit confirmé avec
/// `persist-id` et le délai (demande à M6), `unlock`, fermeture.
///
/// # Erreurs
///
/// `DeviceFailure`.
///
/// ```no_run
/// # async fn exemple<C: nos_connect::netconf_client::Connector>(c: &C, p: &nos_txn::application::ResumptionParameters<'_>) -> Result<(), nos_txn::errors::TxnError> {
/// nos_txn::application::extend_by_token(c, p, std::time::Duration::from_secs(120)).await?;
/// # Ok(()) }
/// ```
pub async fn extend_by_token<C: Connector>(
    connector: &C,
    parameters: &ResumptionParameters<'_>,
    timeout: std::time::Duration,
) -> Result<(), TxnError> {
    let target = nos_devices::inventory::Inventory::ssh_target(parameters.device)
        .map_err(|e| TxnError::Device(Box::new(e)))?;
    extend_by_token_with_target(connector, parameters, timeout, &target).await
}

async fn extend_by_token_with_target<C: Connector>(
    connector: &C,
    parameters: &ResumptionParameters<'_>,
    timeout: std::time::Duration,
    target: &nos_connect::netconf_transport::SshTarget,
) -> Result<(), TxnError> {
    let (mut session, locked_items) =
        open_and_lock_resumption(connector, parameters, target).await?;
    let outcome = call_with_timeout(
        parameters.timeout,
        "commit",
        session.commit_confirmed_extended(timeout, parameters.token, None),
    )
    .await
    .map_err(|e| TxnError::DeviceFailure {
        device: parameters.device.id.clone(),
        step: "commit".into(),
        effect: EffectOnDevice::Uncertain,
        source: Box::new(e),
    });
    unlock_and_close_resumption(session, &locked_items, parameters.timeout).await;
    outcome
}

fn rpc_no_operation_pending_on_apply(error: &ConnectionError) -> bool {
    let ConnectionError::Rpc { errors, .. } = error.cause() else {
        return false;
    };
    errors.iter().any(|rpc| {
        rpc.message.as_deref().is_some_and(|message| {
            let message = message.to_ascii_lowercase();
            message.contains("aucune opération en attente")
                || message.contains("aucun commit confirmé n'est en attente")
                || message.contains("persist-id fourni sans confirmation en attente")
                || message.contains("no confirmed commit pending")
                || message.contains("no confirmed commit in progress")
        })
    })
}

pub(crate) fn fingerprint_local_configuration(
    tree: &DataTree,
    mode: nos_data::defaults::DefaultMode,
) -> PlanFingerprint {
    use sha2::Digest;
    let normalized = if mode == nos_data::defaults::DefaultMode::Explicit {
        nos_data::defaults::explicit_form(tree)
    } else {
        nos_data::defaults::reduced_form(tree)
    };
    let xml = nos_data::codec_xml::encoder_xml(
        &normalized,
        &nos_data::codec_xml::EncodingOptions::default(),
    );
    let mut h = sha2::Sha256::new();
    h.update(b"nos-txn-cible-v1");
    h.update(xml.as_bytes());
    PlanFingerprint::from_bytes(h.finalize().into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::PlanStep::*;
    use crate::tracked::close_transactions_unfinished;
    use nos_data::tree::IdDatastore::{Candidate, Running};
    use nos_devices::inventory::CredentialsSource;
    use nos_yang::context::{ContextBuilder, FormatSource};

    // exigence: NSO-TXN-ATOMIQUE-01
    #[test]
    fn fingerprint_target_is_common_and_stable() {
        let schema = Arc::new(ContextBuilder::new().compile().unwrap());
        let tree = DataTree::new(Arc::clone(&schema));
        let fingerprint =
            fingerprint_local_configuration(&tree, nos_data::defaults::DefaultMode::Explicit);
        let id = IdTransaction::from_value(218);
        let device = DeviceId::new("r1").unwrap();
        let plan = PlanFingerprint::from_bytes([4; 32]);
        let marker = crate::transaction::start_target_message(id, &device, &plan, &fingerprint);
        assert_eq!(
            crate::transaction::message_target(&marker),
            Some(fingerprint)
        );
    }

    use nos_connect::netconf_client::NetconfConnector;
    use nos_connect::profile::DeviceProfile;

    #[derive(Clone, Default)]
    struct SessionStub {
        capabilities: nos_connect::netconf_client::Capabilities,
        config: Vec<u8>,
        config_after_edition: Option<Vec<u8>>,
        fail_on: Option<&'static str>,
        operations: Vec<&'static str>,
    }

    impl SessionStub {
        fn record(&mut self, operation: &'static str) -> Result<(), ConnectionError> {
            self.operations.push(operation);
            if self.fail_on == Some(operation) {
                Err(ConnectionError::ClosedSession)
            } else {
                Ok(())
            }
        }
    }

    struct StubConnector {
        session: SessionStub,
    }

    impl StubConnector {
        fn with_session(session: SessionStub) -> Self {
            Self { session }
        }
    }

    impl Connector for StubConnector {
        type Session = SessionStub;

        async fn open(
            &self,
            _target: &nos_connect::netconf_transport::SshTarget,
            _observer: Option<Arc<dyn ExchangeObserver>>,
        ) -> Result<Self::Session, ConnectionError> {
            Ok(self.session.clone())
        }
    }

    impl DeviceSession for SessionStub {
        fn capabilities(&self) -> &nos_connect::netconf_client::Capabilities {
            &self.capabilities
        }

        fn is_usable(&self) -> bool {
            true
        }

        fn settings(&self) -> Option<&EffectiveSettings> {
            None
        }

        async fn read_config(
            &mut self,
            _source: IdDatastore,
            _filter: Option<&nos_connect::netconf_client::Filter>,
        ) -> Result<Vec<u8>, ConnectionError> {
            self.record("lire_config")?;
            Ok(self.config.clone())
        }

        async fn read_state(
            &mut self,
            _filter: Option<&nos_connect::netconf_client::Filter>,
        ) -> Result<Vec<u8>, ConnectionError> {
            self.record("lire_etat")?;
            Ok(Vec::new())
        }

        async fn obtain_schema(
            &mut self,
            _identifier: &str,
            _version: Option<&str>,
            _format: &str,
        ) -> Result<String, ConnectionError> {
            self.record("obtenir_schema")?;
            Ok(String::new())
        }

        async fn edit(
            &mut self,
            _target: IdDatastore,
            _config: &[u8],
            _options: &OptionsEdition,
        ) -> Result<(), ConnectionError> {
            self.record("editer")?;
            if let Some(config) = self.config_after_edition.take() {
                self.config = config;
            }
            Ok(())
        }

        async fn acquire_lock(&mut self, _target: IdDatastore) -> Result<(), ConnectionError> {
            self.record("verrouiller")
        }

        async fn unlock(&mut self, _target: IdDatastore) -> Result<(), ConnectionError> {
            self.record("deverrouiller")
        }

        async fn validate(&mut self, _source: IdDatastore) -> Result<(), ConnectionError> {
            self.record("valider")
        }

        async fn validate_candidate(&mut self) -> Result<(), ConnectionError> {
            self.record("valider_candidat")
        }

        async fn confirmed_commit(
            &mut self,
            _timeout: Duration,
            _persist: Option<&str>,
        ) -> Result<(), ConnectionError> {
            self.record("commit_confirme")
        }

        async fn confirm_commit(
            &mut self,
            _persist_id: Option<&str>,
        ) -> Result<(), ConnectionError> {
            self.record("confirmer_commit")
        }

        async fn cancel_commit(
            &mut self,
            _persist_id: Option<&str>,
        ) -> Result<(), ConnectionError> {
            self.record("annuler_commit")
        }

        async fn commit_confirmed_extended(
            &mut self,
            _timeout: Duration,
            _persist_id: &str,
            _new_token: Option<&str>,
        ) -> Result<(), ConnectionError> {
            self.record("commit_confirme_prolonge")
        }

        async fn abandon(&mut self) -> Result<(), ConnectionError> {
            self.record("abandonner")
        }

        async fn close(self) -> Result<(), ConnectionError> {
            Ok(())
        }
    }

    fn test_connector() -> NetconfConnector {
        let yaml = "name: test\nbrand: test\nmodel: test\nfamily: test\nsupport_level: simulateur\n\
                    recognition:\n  - \"urn:ietf:params:netconf:base:1.0\"\n\
                    modules:\n  source: get-schema\n  departure: [\"m\"]\n\
                    target_datastore: running\nacquire_lock: false\nvalidate_before_commit: false\n\
                    read_filters:\n  - '<conf xmlns=\"urn:test\"/>'\ntimeouts:\n  connection_s: 1\n  response_s: 1\n";
        let profile = DeviceProfile::from_yaml(yaml).unwrap();
        NetconfConnector::per_profile(profile)
    }

    fn test_settings() -> EffectiveSettings {
        EffectiveSettings {
            target: IdDatastore::Running,
            acquire_lock: false,
            validate: false,
            deletion: nos_data::merge::Deletion::Delete,
            default_operation: nos_data::merge::DefaultOperation::Merge,
            defaults_mode: nos_data::defaults::DefaultMode::Explicit,
            read_filters: vec![],
        }
    }

    fn plan_template(schema: Arc<YangContext>) -> Plan {
        let r1 = DeviceId::new("r1").unwrap();
        let diff = nos_data::diff::Difference::from_changes(schema.clone(), vec![]).unwrap();
        let edition = diff.in_revision(nos_data::merge::Deletion::Delete);
        Plan {
            id: IdTransaction::new(),
            device: r1,
            version_base: CommitNumber(1),
            target: IdDatastore::Running,
            difference: diff,
            desired: DataTree::new(schema.clone()),
            revision_sent: edition,
            load: vec![1, 2, 3],
            steps: vec![PlanStep::Edit(IdDatastore::Running)],
            fingerprint: PlanFingerprint::from_bytes([1u8; 32]),
            default_operation: nos_data::merge::DefaultOperation::Merge,
            fingerprint_schema: schema.fingerprint(),
            defaults_mode: nos_data::defaults::DefaultMode::Explicit,
        }
    }

    fn device_template() -> Device {
        Device::new(
            "r1",
            "127.0.0.1",
            "profil",
            CredentialsSource::Environment {
                user: "U".into(),
                password: "P".into(),
            },
            "SHA256:abc",
        )
        .unwrap()
    }

    fn parameters_device_test<'a>(
        device: &'a Device,
        plan: &'a Plan,
        sequence: &'a crate::transaction::DeviceSequence,
        copy: &'a nos_store::engine::ConfigStored,
        schema: &'a Arc<YangContext>,
        settings: &'a EffectiveSettings,
        target: &'a nos_connect::netconf_transport::SshTarget,
    ) -> DeviceParameters<'a> {
        DeviceParameters {
            device,
            target,
            plan,
            sequence,
            copy,
            schema,
            settings,
            token: "nos-test",
            prepare_timeout: Duration::from_secs(1),
            sync_control: None,
        }
    }

    fn stub_target() -> nos_connect::netconf_transport::SshTarget {
        use nos_connect::netconf_transport::{
            Authentication, SshTarget, Secret, HostVerification,
        };
        SshTarget::new_value(
            "127.0.0.1",
            "test",
            Authentication::Password(Secret::new("test-only".into())),
            HostVerification::Fingerprint("SHA256:test".into()),
        )
    }

    fn empty_copy(schema: &Arc<YangContext>) -> nos_store::engine::ConfigStored {
        nos_store::engine::ConfigStored {
            tree: DataTree::new(schema.clone()),
            version: CommitNumber(1),
            fingerprint_schema: schema.fingerprint(),
        }
    }

    // exigence: NSO-TXN-CONFIRME-02, NSO-TXN-VERROU-05
    #[tokio::test]
    async fn resumption_locks_datastores_by_mode() {
        use crate::transaction::ModeProtection;
        let schema = Arc::new(ContextBuilder::new().compile().unwrap());
        let device = device_template();
        let target = stub_target();
        let copy = empty_copy(&schema);
        let settings = test_settings();
        let connector = StubConnector::with_session(SessionStub::default());
        let params = ResumptionParameters {
            device: &device,
            target: &target,
            copy: &copy,
            schema: &schema,
            settings: &settings,
            token: "nos-test",
            mode: ModeProtection::ConfirmedCandidate { with_persist: true },
            hash_target: None,
            overwrite: false,
            timeout: Duration::from_secs(1),
        };
        let (session, locked_items) = open_and_lock_resumption(&connector, &params, &target)
            .await
            .unwrap();
        assert_eq!(locked_items, vec![Candidate, Running]);
        unlock_and_close_resumption(session, &locked_items, Duration::from_secs(1)).await;

        let running_only = ResumptionParameters {
            mode: ModeProtection::RunningOnly,
            ..params
        };
        let (session, locked_items) =
            open_and_lock_resumption(&connector, &running_only, &target)
                .await
                .unwrap();
        assert_eq!(locked_items, vec![Running]);
        unlock_and_close_resumption(session, &locked_items, Duration::from_secs(1)).await;
    }

    // exigence: NSO-TXN-CONFIRME-02, NSO-TXN-ATOMIQUE-05
    #[tokio::test]
    async fn application_multi_prepare_confirmation_and_cancel_confirmed() {
        use crate::transaction::{TransactionStep as ET, ModeProtection, DeviceSequence};

        let schema = Arc::new(ContextBuilder::new().compile().unwrap());
        let mut plan = plan_template(schema.clone());
        plan.target = Candidate;
        plan.desired = DataTree::new(schema.clone());
        let device = device_template();
        let copy = empty_copy(&schema);
        let sequence = DeviceSequence {
            device: plan.device.clone(),
            mode: ModeProtection::ConfirmedCandidate { with_persist: true },
            preparation: vec![
                ET::LockAction(Candidate),
                ET::CheckSync,
                ET::Edit(Candidate),
                ET::Validate(Candidate),
                ET::CommitConfirmed {
                    timeout: Duration::ZERO,
                    with_persist: true,
                },
                ET::Reread,
            ],
            decision: vec![ET::Confirm { with_persist: true }],
            end: vec![ET::Unlock(Candidate)],
        };
        let target = stub_target();
        let mut settings = test_settings();
        settings.read_filters = vec!["<conf xmlns=\"urn:test\"/>".into()];
        let params = parameters_device_test(
            &device,
            &plan,
            &sequence,
            &copy,
            &schema,
            &settings,
            &target,
        );
        let connector = StubConnector::with_session(SessionStub {
            capabilities: nos_connect::netconf_client::Capabilities {
                candidate: true,
                validate: true,
                confirmed_commit: true,
                ..Default::default()
            },
            ..Default::default()
        });
        let mut ready = prepare_device(&connector, &params)
            .await
            .unwrap_or_else(|e| panic!("la préparation candidate doit réussir: {}", e.error));
        assert_eq!(ready.state, DeviceState::ProvisionalCommit);
        confirm_device(&mut ready, &params).await.unwrap();
        assert_eq!(ready.state, DeviceState::Confirmed);
        cancel_device(&mut ready, &params).await.unwrap();
        assert_eq!(ready.state, DeviceState::Intact);
        let mut ready_provisional = DeviceReady {
            device: plan.device.clone(),
            session: SessionStub {
                capabilities: nos_connect::netconf_client::Capabilities {
                    candidate: true,
                    ..Default::default()
                },
                ..Default::default()
            },
            state: DeviceState::ProvisionalCommit,
            reread_entry: None,
            sent: Vec::new(),
            chronology: Vec::new(),
        };
        cancel_device(&mut ready_provisional, &params)
            .await
            .unwrap();
        assert!(
            ready_provisional
                .session
                .operations
                .contains(&"annuler_commit")
        );
        assert!(ready.session.operations.contains(&"confirmer_commit"));
        let mut ready_candidate = DeviceReady {
            device: plan.device.clone(),
            session: SessionStub::default(),
            state: DeviceState::EditedCandidate,
            reread_entry: None,
            sent: Vec::new(),
            chronology: Vec::new(),
        };
        cancel_device(&mut ready_candidate, &params)
            .await
            .unwrap();
        assert!(ready_candidate.session.operations.contains(&"abandonner"));
    }

    // exigence: NSO-TXN-CONFIRME-04, RFC6241-7.5-MUST-1
    #[tokio::test]
    async fn application_restore_copy_sends_inverse_diff_and_verified_commit_candidate() {
        use crate::transaction::{TransactionStep as ET, ModeProtection, DeviceSequence};

        let schema = Arc::new(
            ContextBuilder::new()
                .add_module_text(
                    "module test-restore { yang-version 1.1; namespace \"urn:test\"; prefix t; container conf { leaf nom { type string; } } }",
                    FormatSource::Yang,
                )
                .unwrap()
                .compile()
                .unwrap(),
        );
        let device = device_template();
        let mut plan = plan_template(schema.clone());
        plan.target = Candidate;
        let sequence = DeviceSequence {
            device: plan.device.clone(),
            mode: ModeProtection::CandidateSimple,
            preparation: Vec::new(),
            decision: vec![ET::CommitSimple, ET::Reread],
            end: vec![ET::Unlock(Candidate)],
        };
        let copy = empty_copy(&schema);
        let target = stub_target();
        let mut settings = test_settings();
        settings.read_filters = vec!["<conf xmlns=\"urn:test\"/>".into()];
        let params = parameters_device_test(
            &device,
            &plan,
            &sequence,
            &copy,
            &schema,
            &settings,
            &target,
        );
        let mut session = SessionStub {
            config: b"<conf xmlns=\"urn:test\"><nom>routeur</nom></conf>".to_vec(),
            config_after_edition: Some(Vec::new()),
            ..Default::default()
        };

        restore_copy(&mut session, &params).await.unwrap();
        assert!(session.operations.contains(&"editer"));
        assert!(session.operations.contains(&"valider_candidat"));
        assert!(session.config.is_empty());

        let mut ready = DeviceReady {
            device: plan.device.clone(),
            session: SessionStub::default(),
            state: DeviceState::EditedCandidate,
            reread_entry: None,
            sent: Vec::new(),
            chronology: Vec::new(),
        };
        confirm_device(&mut ready, &params).await.unwrap();
        assert_eq!(ready.state, DeviceState::Applied);
        assert!(ready.reread_entry.is_some());
        cancel_device(&mut ready, &params).await.unwrap();
        assert_eq!(ready.state, DeviceState::Intact);
        assert!(ready.session.operations.contains(&"valider_candidat"));
        assert!(ready.session.operations.contains(&"deverrouiller"));

        let mut revision_denied = SessionStub {
            config: b"<conf xmlns=\"urn:test\"><nom>routeur</nom></conf>".to_vec(),
            fail_on: Some("editer"),
            ..Default::default()
        };
        assert!(matches!(
            restore_copy(&mut revision_denied, &params).await,
            Err(TxnError::DeviceFailure { step, .. }) if step == "abandon"
        ));

        let mut commit_refused = SessionStub {
            config: b"<conf xmlns=\"urn:test\"><nom>routeur</nom></conf>".to_vec(),
            fail_on: Some("valider_candidat"),
            ..Default::default()
        };
        assert!(matches!(
            restore_copy(&mut commit_refused, &params).await,
            Err(TxnError::DeviceFailure { step, .. }) if step == "commit"
        ));

        let mut unverifiable_restoration = SessionStub {
            config: b"<conf xmlns=\"urn:test\"><nom>routeur</nom></conf>".to_vec(),
            config_after_edition: Some(
                b"<conf xmlns=\"urn:test\"><nom>routeur</nom></conf>".to_vec(),
            ),
            ..Default::default()
        };
        assert!(matches!(
            restore_copy(&mut unverifiable_restoration, &params).await,
            Err(TxnError::VerificationFailed { .. })
        ));
    }

    // exigence: NSO-TXN-ATOMIQUE-06, RFC6241-7.5-MUST-1
    #[tokio::test]
    async fn application_device_operation_errors_typed() {
        use crate::transaction::{TransactionStep as ET, ModeProtection, DeviceSequence};

        let schema = Arc::new(ContextBuilder::new().compile().unwrap());
        let device = device_template();
        let plan = plan_template(schema.clone());
        let copy = empty_copy(&schema);
        let target = stub_target();
        let mut settings = test_settings();
        settings.read_filters = vec!["<conf xmlns=\"urn:test\"/>".into()];
        let sequence = DeviceSequence {
            device: plan.device.clone(),
            mode: ModeProtection::ConfirmedCandidate { with_persist: true },
            preparation: Vec::new(),
            decision: vec![ET::CommitSimple],
            end: vec![ET::Unlock(Candidate)],
        };
        let params = parameters_device_test(
            &device,
            &plan,
            &sequence,
            &copy,
            &schema,
            &settings,
            &target,
        );
        let sequence_without_persist = DeviceSequence {
            device: plan.device.clone(),
            mode: ModeProtection::ConfirmedCandidate {
                with_persist: false,
            },
            preparation: Vec::new(),
            decision: vec![
                ET::Confirm {
                    with_persist: false,
                },
                ET::Reread,
            ],
            end: Vec::new(),
        };
        let params_without_persist = parameters_device_test(
            &device,
            &plan,
            &sequence_without_persist,
            &copy,
            &schema,
            &settings,
            &target,
        );
        let mut ready_confirmed = DeviceReady {
            device: plan.device.clone(),
            session: SessionStub::default(),
            state: DeviceState::ProvisionalCommit,
            reread_entry: None,
            sent: Vec::new(),
            chronology: Vec::new(),
        };
        confirm_device(&mut ready_confirmed, &params_without_persist)
            .await
            .unwrap();
        assert_eq!(ready_confirmed.state, DeviceState::Confirmed);
        assert!(ready_confirmed.reread_entry.is_some());

        let mut ready = DeviceReady {
            device: plan.device.clone(),
            session: SessionStub {
                fail_on: Some("valider_candidat"),
                ..Default::default()
            },
            state: DeviceState::EditedCandidate,
            reread_entry: None,
            sent: Vec::new(),
            chronology: Vec::new(),
        };
        assert!(matches!(
            confirm_device(&mut ready, &params).await,
            Err(TxnError::DeviceFailure { step, .. }) if step == "commit"
        ));
        assert_eq!(ready.state, DeviceState::EditedCandidate);

        let mut ready = DeviceReady {
            device: plan.device.clone(),
            session: SessionStub {
                fail_on: Some("abandonner"),
                ..Default::default()
            },
            state: DeviceState::EditedCandidate,
            reread_entry: None,
            sent: Vec::new(),
            chronology: Vec::new(),
        };
        assert!(matches!(
            cancel_device(&mut ready, &params).await,
            Err(TxnError::DeviceFailure { step, .. }) if step == "abandon"
        ));

        let mut ready = DeviceReady {
            device: plan.device.clone(),
            session: SessionStub {
                fail_on: Some("annuler_commit"),
                ..Default::default()
            },
            state: DeviceState::ProvisionalCommit,
            reread_entry: None,
            sent: Vec::new(),
            chronology: Vec::new(),
        };
        assert!(matches!(
            cancel_device(&mut ready, &params).await,
            Err(TxnError::DeviceFailure { step, .. }) if step == "abandon"
        ));

        let mut session = SessionStub {
            fail_on: Some("lire_config"),
            ..Default::default()
        };
        assert!(matches!(
            restore_copy(&mut session, &params).await,
            Err(TxnError::UnverifiedApplication { .. })
        ));
        assert!(session.is_usable());
        assert!(session.settings().is_none());
        assert!(session.read_state(None).await.unwrap().is_empty());
        assert!(
            session
                .obtain_schema("m", None, "yang")
                .await
                .unwrap()
                .is_empty()
        );
    }

    // exigence: NSO-TXN-CONFIRME-02, NSO-TXN-CONFIRME-04
    #[tokio::test]
    async fn application_operations_out_of_transaction_with_token() {
        use crate::transaction::ModeProtection;

        let schema = Arc::new(ContextBuilder::new().compile().unwrap());
        let device = device_template();
        let copy = empty_copy(&schema);
        let mut settings = test_settings();
        settings.read_filters = vec!["<conf xmlns=\"urn:test\"/>".into()];
        let target = stub_target();
        let params = ResumptionParameters {
            device: &device,
            target: &target,
            copy: &copy,
            schema: &schema,
            settings: &settings,
            token: "nos-test",
            mode: ModeProtection::RunningOnly,
            hash_target: None,
            overwrite: false,
            timeout: Duration::from_secs(1),
        };
        let connector = StubConnector::with_session(SessionStub::default());

        assert_eq!(
            return_to_copy_with_target(&connector, &params, &target)
                .await
                .unwrap(),
            IssueDevice::AlreadyCopied
        );
        let reread_entry = confirm_by_token_with_target(&connector, &params, &target)
            .await
            .unwrap();
        assert_eq!(reread_entry.size(), 0);
        extend_by_token_with_target(&connector, &params, Duration::from_secs(30), &target)
            .await
            .unwrap();
    }

    // exigence: NSO-TXN-ATOMIQUE-01, RFC6241-7.6-MUST-1
    #[tokio::test]
    async fn application_plan_malformed_returns_error_reread_unverified() {
        const NAME: &str =
            "application::tests::application_plan_malforme_rend_une_erreur_de_relecture_nverifiee";
        const USER: &str = "NOS_WP216_APP_TEST_USER";
        const PASSWORD: &str = "NOS_WP216_APP_TEST_PASSWORD";
        if std::env::var("NOS_WP216_APP_TEST_CHILD").as_deref() != Ok(NAME) {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([NAME, "--exact", "--nocapture", "--test-threads=1"])
                .env("NOS_WP216_APP_TEST_CHILD", NAME)
                .env(USER, "test-user")
                .env(PASSWORD, "test-password")
                .output()
                .unwrap();
            let text = format!(
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(
                output.status.success(),
                "le scénario enfant échoue : {text}"
            );
            return;
        }

        let schema = Arc::new(ContextBuilder::new().compile().unwrap());
        let other_schema = Arc::new(
            ContextBuilder::new()
                .add_module_text(
                    "module autre { yang-version 1.1; namespace \"urn:autre\"; prefix a; leaf x { type string; } }",
                    FormatSource::Yang,
                )
                .unwrap()
                .compile()
                .unwrap(),
        );
        let mut device = device_template();
        device.identifiers = CredentialsSource::Environment {
            user: USER.into(),
            password: PASSWORD.into(),
        };
        let store = Store::in_memory().unwrap();
        initialize_device_store(&store, &device.id, schema.clone());
        let mut settings = test_settings();
        settings.read_filters = vec!["<conf xmlns=\"urn:test\"/>".into()];
        let options =
            OptionsApplication::new_items("alice", "test", Timestamp(2), schema.clone(), settings);
        let connector = StubConnector::with_session(SessionStub::default());

        let mut without_point_effect = plan_template(schema.clone());
        without_point_effect.id = IdTransaction::from_value(10);
        without_point_effect.steps = vec![PlanStep::CheckSync];
        let error = apply_plan(
            &without_point_effect,
            &connector,
            &device,
            &store,
            &options,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&error, TxnError::UnverifiedApplication { .. }),
            "erreur inattendue pour le plan sans relecture: {error}"
        );

        let mut schema_incoherent = plan_template(schema.clone());
        schema_incoherent.id = IdTransaction::from_value(11);
        schema_incoherent.desired = DataTree::new(other_schema.clone());
        let store_inconsistent = Store::in_memory().unwrap();
        initialize_device_store(&store_inconsistent, &device.id, schema.clone());
        let error = apply_plan(
            &schema_incoherent,
            &connector,
            &device,
            &store_inconsistent,
            &options,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&error, TxnError::UnverifiedApplication { .. }),
            "erreur inattendue pour le schéma incohérent: {error}"
        );

        let store_old_schema = Store::in_memory().unwrap();
        initialize_device_store(&store_old_schema, &device.id, schema.clone());
        let plan_schema_incompatible = plan_template(other_schema.clone());
        let options_schema_incompatible = OptionsApplication::new_items(
            "alice",
            "schema incompatible",
            Timestamp(2),
            other_schema,
            test_settings(),
        );
        assert!(matches!(
            apply_plan(
                &plan_schema_incompatible,
                &connector,
                &device,
                &store_old_schema,
                &options_schema_incompatible,
            )
            .await,
            Err(TxnError::Storage(_))
        ));

        let copy = empty_copy(&schema);
        let target = stub_target();
        let params_resumption = ResumptionParameters {
            device: &device,
            target: &target,
            copy: &copy,
            schema: &schema,
            settings: &options.settings,
            token: "nos-test",
            mode: crate::transaction::ModeProtection::RunningOnly,
            hash_target: None,
            overwrite: false,
            timeout: Duration::from_secs(1),
        };
        assert_eq!(
            return_to_copy(&connector, &params_resumption)
                .await
                .unwrap(),
            IssueDevice::AlreadyCopied
        );
        assert_eq!(
            confirm_by_token(&connector, &params_resumption)
                .await
                .unwrap()
                .size(),
            0
        );
        extend_by_token(&connector, &params_resumption, Duration::from_secs(30))
            .await
            .unwrap();
    }

    // exigence: RFC6241-7.5-MUST-1, RFC6241-7.6-MUST-1
    #[test]
    fn cleanup_after_failure_combinations_table() {
        use Cleanup::{Abandon, Unlock as Rendre};

        // 1. Candidate avec lock et validate
        let candidate_steps = [
            LockAction(Candidate),
            CheckSync,
            Edit(Candidate),
            Validate(Candidate),
            ValidateCandidate,
            Unlock(Candidate),
        ];
        assert_eq!(cleanup_after_failure(&candidate_steps, 0), vec![]);
        assert_eq!(
            cleanup_after_failure(&candidate_steps, 1),
            vec![Rendre(Candidate)]
        );
        assert_eq!(
            cleanup_after_failure(&candidate_steps, 2),
            vec![Abandon, Rendre(Candidate)]
        );
        assert_eq!(
            cleanup_after_failure(&candidate_steps, 3),
            vec![Abandon, Rendre(Candidate)]
        );
        assert_eq!(
            cleanup_after_failure(&candidate_steps, 4),
            vec![Abandon, Rendre(Candidate)]
        );
        assert_eq!(cleanup_after_failure(&candidate_steps, 6), vec![]);

        // 2. Candidate avec lock sans validate
        let steps_without_value = [
            LockAction(Candidate),
            CheckSync,
            Edit(Candidate),
            ValidateCandidate,
            Unlock(Candidate),
        ];
        assert_eq!(
            cleanup_after_failure(&steps_without_value, 1),
            vec![Rendre(Candidate)]
        );
        assert_eq!(
            cleanup_after_failure(&steps_without_value, 2),
            vec![Abandon, Rendre(Candidate)]
        );
        assert_eq!(
            cleanup_after_failure(&steps_without_value, 3),
            vec![Abandon, Rendre(Candidate)]
        );

        // 3. Running avec lock
        let running_steps_lock = [
            LockAction(Running),
            CheckSync,
            Edit(Running),
            Unlock(Running),
        ];
        assert_eq!(cleanup_after_failure(&running_steps_lock, 0), vec![]);
        assert_eq!(
            cleanup_after_failure(&running_steps_lock, 1),
            vec![Rendre(Running)]
        );
        assert_eq!(
            cleanup_after_failure(&running_steps_lock, 2),
            vec![Rendre(Running)]
        );
        assert_eq!(cleanup_after_failure(&running_steps_lock, 4), vec![]);

        // 4. Running sans lock
        let running_steps_without_lock = [CheckSync, Edit(Running)];
        for i in 0..3 {
            assert_eq!(
                cleanup_after_failure(&running_steps_without_lock, i),
                vec![]
            );
        }
    }

    // exigence: NSO-TXN-ATOMIQUE-02, NSO-TXN-PROGRESSION-03
    #[test]
    fn close_transactions_unfinished_behavior() {
        let store = Store::in_memory().unwrap();
        let r1 = DeviceId::new("r1").unwrap();

        // Appel sur magasin vide : aucun commit
        let closed = close_transactions_unfinished(&store, &r1, "alice", Timestamp(1), "test")
            .unwrap();
        assert!(closed.is_empty());

        // Inscription d'une transaction inachevée (marqueur de début sans fin)
        let id = IdTransaction::new();
        let fp = PlanFingerprint::from_bytes([0x42; 32]);
        store
            .validate_commit(NewCommit {
                author: "alice".to_owned(),
                message: start_message(id, &r1, &fp),
                timestamp: Timestamp(2),
                changes: Vec::new(),
            })
            .unwrap();

        // Clôture explicite : 1 commit créé
        let closed =
            close_transactions_unfinished(&store, &r1, "alice", Timestamp(3), "nettoyage")
                .unwrap();
        assert_eq!(closed.len(), 1);

        // Appel suivant : idempotent, 0 commit
        let clos2 =
            close_transactions_unfinished(&store, &r1, "alice", Timestamp(4), "re-nettoyage")
                .unwrap();
        assert!(clos2.is_empty());
    }

    // exigence: BRIEF-SIG-1
    #[test]
    fn plan_bytes_verbatim_spaces_and_line_breaks() {
        let load = b"  <conf xmlns=\"urn:test\">\n    <nom>foo</nom>\r\n  </conf>\n";
        let observation = TxnObserver::new();
        let step_edit = PlanStep::Edit(nos_data::tree::IdDatastore::Candidate);
        observation.define_step(Some(step_edit));

        // Enveloppe NETCONF telle que construite lors d'un edit-config
        let mut msg_vec = Vec::new();
        msg_vec.extend_from_slice(b"<rpc message-id=\"101\" xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><edit-config><target><candidate/></target><config>");
        msg_vec.extend_from_slice(load);
        msg_vec.extend_from_slice(b"</config></edit-config></rpc>");

        // L'observateur de production capture le message envoyé
        observation.sent(&msg_vec);

        let captures = observation.recover_messages();
        assert_eq!(captures.len(), 1);
        let m = &captures[0];
        assert_eq!(m.step, Some(step_edit));

        // Extraction et vérification de la charge verbatim avec espaces et retours à la ligne exacts
        let tag_start = b"<config>";
        let tag_end = b"</config>";
        let pos_start = m
            .bytes
            .windows(tag_start.len())
            .position(|w| w == tag_start)
            .unwrap()
            + tag_start.len();
        let pos_end = m
            .bytes
            .windows(tag_end.len())
            .position(|w| w == tag_end)
            .unwrap();
        assert_eq!(&m.bytes[pos_start..pos_end], load);
        assert_eq!(&m.bytes[pos_start..pos_start + 2], b"  ");
        assert!(m.bytes[pos_start..pos_end].contains(&b'\r'));
        assert!(m.bytes[pos_start..pos_end].contains(&b'\n'));
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn formatters_debug() {
        let secret = "SECRET_PASSWORD_12345";
        let msg = SentMessage {
            step: Some(PlanStep::Edit(nos_data::tree::IdDatastore::Candidate)),
            bytes: format!("<rpc><config>{secret}</config></rpc>").into_bytes(),
        };
        let debug_msg = format!("{msg:?}");
        assert!(debug_msg.contains("MessageEnvoye"));
        assert!(debug_msg.contains("Candidate"));
        assert!(
            !debug_msg.contains(secret),
            "le contenu de la config ne doit pas être affiché dans Debug"
        );

        let rep = ApplicationReport {
            id: IdTransaction::from_value(1),
            outcome: ApplicationResult::NothingToDo,
            sent: vec![msg],
            chronology: Chronology(vec![]),
            warnings: vec!["attention".to_owned()],
        };
        let debug_report = format!("{rep:?}");
        assert!(debug_report.contains("RapportApplication"));
        assert!(debug_report.contains("RienAFaire"));
        assert!(
            !debug_report.contains(secret),
            "le contenu de la config ne doit pas être affiché dans Debug du rapport"
        );
    }

    // exigence: BRIEF-SIG-3
    // Vérification faite à la compilation (pas un `#[test]` : rien à affirmer à l'exécution) :
    // le futur rendu par `apply_plan` est `Send` pour tout connecteur. S'il cesse de l'être,
    // le module de tests ne compile plus. (Nom en `_` : jamais appelée, sans avertissement.)
    fn _application_future_is_send<C: Connector>(
        plan: &Plan,
        connector: &C,
        eq: &Device,
        store: &Store,
        options: &OptionsApplication,
    ) {
        fn requires_send<T: Send>(_: &T) {}
        let fut = apply_plan(plan, connector, eq, store, options);
        requires_send(&fut);
    }

    // exigence: BRIEF-SIG-1, NSO-TXN-ATOMIQUE-02
    #[tokio::test]
    async fn application_error_empty_author() {
        let schema = Arc::new(ContextBuilder::new().compile().unwrap());
        let plan = plan_template(schema.clone());
        let eq = device_template();
        let store = Store::in_memory().unwrap();
        let options = OptionsApplication::new_items(
            "", // auteur vide
            "msg",
            Timestamp(1),
            schema,
            test_settings(),
        );
        let res = apply_plan(&plan, &test_connector(), &eq, &store, &options).await;
        assert!(matches!(
            res,
            Err(TxnError::Storage(
                StorageError::InvalidIdentifier { .. }
            ))
        ));
    }

    // exigence: BRIEF-SIG-1, NSO-TXN-ATOMIQUE-02
    #[tokio::test]
    async fn application_error_schema_different() {
        let schema = Arc::new(ContextBuilder::new().compile().unwrap());
        let mut plan = plan_template(schema.clone());
        plan.fingerprint_schema = nos_yang::context::SchemaFingerprint::from_bytes([9u8; 32]);
        let eq = device_template();
        let store = Store::in_memory().unwrap();
        let options =
            OptionsApplication::new_items("alice", "msg", Timestamp(1), schema, test_settings());
        let res = apply_plan(&plan, &test_connector(), &eq, &store, &options).await;
        assert!(matches!(
            res,
            Err(TxnError::Data(DataError::SchemaDifferent { .. }))
        ));
    }

    // exigence: BRIEF-SIG-1, NSO-TXN-ATOMIQUE-02
    #[tokio::test]
    async fn application_error_fingerprint_expected_different() {
        let schema = Arc::new(ContextBuilder::new().compile().unwrap());
        let plan = plan_template(schema.clone());
        let eq = device_template();
        let store = Store::in_memory().unwrap();
        let mut options =
            OptionsApplication::new_items("alice", "msg", Timestamp(1), schema, test_settings());
        options.fingerprint_expected = Some(PlanFingerprint::from_bytes([99u8; 32]));
        let res = apply_plan(&plan, &test_connector(), &eq, &store, &options).await;
        assert!(matches!(res, Err(TxnError::DifferentFingerprint { .. })));
    }

    // exigence: BRIEF-SIG-1, NSO-TXN-ATOMIQUE-02
    #[tokio::test]
    async fn application_error_device_different() {
        let schema = Arc::new(ContextBuilder::new().compile().unwrap());
        let plan = plan_template(schema.clone());
        let mut eq = device_template();
        eq.id = DeviceId::new("r2").unwrap();
        let store = Store::in_memory().unwrap();
        let options =
            OptionsApplication::new_items("alice", "msg", Timestamp(1), schema, test_settings());
        let res = apply_plan(&plan, &test_connector(), &eq, &store, &options).await;
        assert!(matches!(res, Err(TxnError::DifferentDevice { .. })));
    }

    // exigence: BRIEF-SIG-1, NSO-TXN-ATOMIQUE-02
    #[tokio::test]
    async fn application_error_plan_expired_base_absent() {
        let schema = Arc::new(ContextBuilder::new().compile().unwrap());
        let plan = plan_template(schema.clone());
        let eq = device_template();
        let store = Store::in_memory().unwrap();
        let options =
            OptionsApplication::new_items("alice", "msg", Timestamp(1), schema, test_settings());
        let res = apply_plan(&plan, &test_connector(), &eq, &store, &options).await;
        assert!(matches!(
            res,
            Err(TxnError::ExpiredPlan { present: None, .. })
        ));
    }

    // exigence: NSO-TXN-ATOMIQUE-02
    #[test]
    fn application_guard_drop_test() {
        let mut guard = DropGuard::new_value("r1".to_string());
        assert!(!guard.armed);
        guard.arm("relecture");
        assert!(guard.armed);
        assert_eq!(guard.step, "relecture");
        guard.deactivate();
        assert!(!guard.armed);

        let mut garde2 = DropGuard::new_value("r2".to_string());
        garde2.arm("commit");
        drop(garde2);
    }

    // exigence: NSO-TXN-ATOMIQUE-02, BRIEF-SIG-3
    #[test]
    fn application_error_diff_product_copy_not_recorded() {
        let schema1 = Arc::new(ContextBuilder::new().compile().unwrap());
        let a = DataTree::new(schema1);

        let yang_source = "module test-mod { yang-version 1.1; namespace \"urn:test\"; prefix t; leaf l { type string; } }";
        let schema2 = Arc::new(
            ContextBuilder::new()
                .add_module_text(yang_source, FormatSource::Yang)
                .unwrap()
                .compile()
                .unwrap(),
        );
        let b = DataTree::new(schema2);

        let err_diff = diff(&a, &b).unwrap_err();
        let r1 = DeviceId::new("r1").unwrap();
        let err_storage = StorageError::Data(err_diff);
        let err_txn = TxnError::UnrecordedCopy {
            device: r1.clone(),
            base: CommitNumber(1),
            source: Box::new(err_storage),
        };

        assert_eq!(err_txn.effect_on_device(), EffectOnDevice::Modified);
        assert!(err_txn.copy_certainly_unchanged());
        assert_eq!(err_txn.rpc_label(), None);
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn debug_sent_multiple_messages() {
        let m1 = SentMessage {
            step: None,
            bytes: vec![1, 2, 3],
        };
        let m2 = SentMessage {
            step: Some(PlanStep::CheckSync),
            bytes: vec![4, 5],
        };
        let rep = ApplicationReport {
            id: IdTransaction::from_value(100),
            outcome: ApplicationResult::Applied(CommitNumber(42)),
            sent: vec![m1, m2],
            chronology: Chronology(vec![]),
            warnings: vec![],
        };
        let d = format!("{rep:?}");
        assert!(d.contains("messages: 2"));
        assert!(d.contains("octets_envoyes: 5"));
    }

    fn initialize_device_store(
        store: &Store,
        eq: &DeviceId,
        schema: Arc<YangContext>,
    ) {
        store
            .validate_commit(NewCommit {
                author: "init".into(),
                message: "creation équipement".into(),
                timestamp: Timestamp(1),
                changes: vec![
                    DeviceChange::Record {
                        device: eq.clone(),
                        record: Some(b"fiche".to_vec()),
                    },
                    DeviceChange::Config {
                        device: eq.clone(),
                        base: None,
                        difference: nos_data::diff::Difference::from_changes(schema, vec![])
                            .unwrap(),
                    },
                ],
            })
            .unwrap();
    }

    // exigence: NSO-TXN-DRYRUN-01
    #[tokio::test]
    async fn application_plan_empty_direct() {
        let schema = Arc::new(ContextBuilder::new().compile().unwrap());
        let mut plan = plan_template(schema.clone());
        plan.load = Vec::new();
        plan.steps = Vec::new();
        let eq = device_template();
        let store = Store::in_memory().unwrap();
        initialize_device_store(&store, &plan.device, schema.clone());
        let options =
            OptionsApplication::new_items("alice", "msg", Timestamp(2), schema, test_settings());
        let res = apply_plan(&plan, &test_connector(), &eq, &store, &options)
            .await
            .unwrap();
        assert_eq!(res.outcome, ApplicationResult::NothingToDo);
    }

    // exigence: NSO-TXN-ATOMIQUE-02
    #[tokio::test]
    async fn application_error_transaction_unfinished_already_present() {
        let schema = Arc::new(ContextBuilder::new().compile().unwrap());
        let plan = plan_template(schema.clone());
        let eq = device_template();
        let store = Store::in_memory().unwrap();
        initialize_device_store(&store, &plan.device, schema.clone());
        let id_unfinished = IdTransaction::new();
        store
            .validate_commit(NewCommit {
                author: "bob".into(),
                message: start_message(id_unfinished, &plan.device, &plan.fingerprint),
                timestamp: Timestamp(2),
                changes: vec![],
            })
            .unwrap();

        let options =
            OptionsApplication::new_items("alice", "msg", Timestamp(3), schema, test_settings());
        let res = apply_plan(&plan, &test_connector(), &eq, &store, &options).await;
        assert!(matches!(res, Err(TxnError::UnfinishedTransaction { .. })));
    }

    // exigence: BRIEF-SIG-1
    #[tokio::test]
    async fn application_error_ssh_target_without_env_variables() {
        let schema = Arc::new(ContextBuilder::new().compile().unwrap());
        let plan = plan_template(schema.clone());
        let mut eq = device_template();
        eq.identifiers = CredentialsSource::Environment {
            user: "VAR_INEXISTANTE_UTILISATEUR_12345".into(),
            password: "VAR_INEXISTANTE_MDP_12345".into(),
        };
        let store = Store::in_memory().unwrap();
        initialize_device_store(&store, &plan.device, schema.clone());

        let options =
            OptionsApplication::new_items("alice", "msg", Timestamp(2), schema, test_settings());
        let res = apply_plan(&plan, &test_connector(), &eq, &store, &options).await;
        assert!(matches!(res, Err(TxnError::Device(_))));
    }

    // exigence: RFC6241-7.6-MUST-1
    #[test]
    fn cause_wrapped_connection_is_extracted_and_unknown_span_is_named_other() {
        let cause = ConnectionError::TimeoutExceeded {
            operation: "get-config".into(),
            duration: std::time::Duration::from_secs(2),
        };
        let wrapped = ConnectionError::Operation {
            device: "r1".into(),
            operation: "get-config".into(),
            source: Box::new(cause.clone()),
        };
        assert_eq!(extract_connection_cause(wrapped), cause);

        let span = create_step_span(&tracing::Span::none(), "etape-inconnue");
        assert!(
            span.is_disabled(),
            "sans abonné, un span créé reste désactivé"
        );
    }

    // exigence: NSO-TXN-ATOMIQUE-05
    #[tokio::test]
    async fn sync_control_opens_after_all_arrivals_and_wakes_on_failure() {
        let barrier = Arc::new(TransactionSyncControl::new_value(2));
        let first_one = {
            let barrier = Arc::clone(&barrier);
            tokio::spawn(async move { barrier.wait().await })
        };
        tokio::task::yield_now().await;
        assert!(
            !first_one.is_finished(),
            "la première arrivée attend la seconde"
        );
        assert!(barrier.wait().await);
        assert!(first_one.await.unwrap());

        let failed = TransactionSyncControl::new_value(2);
        failed.fail();
        assert!(
            !failed.wait().await,
            "un échec libère la barrière sans l'ouvrir"
        );
    }
}
