//! Erreurs typées de `nos-txn` (contrat de WP106 ; en J7, `RuleError`, `WavesError` et
//! `ProposalError` ajoutées par WP701).
//!
//! Toute fonction faillible de M4 rend une [`TxnError`]. Chaque variante dit **quel équipement**,
//! **quelle étape** et **pourquoi**, et [`TxnError::effect_on_device`] dit **ce que
//! l'équipement a pu devenir** : c'est ce qui empêche la copie gardée et l'équipement de diverger
//! sans que l'appelant le sache (`NSO-TXN-ATOMIQUE-02`, `NSO-TXN-ATOMIQUE-03`).
//!
//! | Variante | Rendue quand | Effet sur l'équipement |
//! |---|---|---|
//! | `ValidationDenied` | la config voulue viole le modèle ; aucun plan | inchangé |
//! | `Data` | `nos-data` échoue (schémas différents, encodage, édition inapplicable) | inchangé |
//! | `DifferentFingerprint` | l'empreinte attendue n'est pas celle du plan ; aucune connexion | inchangé |
//! | `ExpiredPlan` | la copie n'est plus à la version de base ; aucune connexion | inchangé |
//! | `DifferentDevice` | le plan n'est pas celui de l'équipement fourni ; aucune connexion | inchangé |
//! | `OutOfSync` | l'équipement ne correspond plus à la copie (étape `CheckSync`) ; rien n'est envoyé | inchangé |
//! | `UnfinishedTransaction` | une transaction précédente sur cet équipement est à résoudre (non close) ; aucune connexion | inchangé |
//! | `DeviceFailure` | une étape a échoué (connexion, verrou, contrôle, envoi, validation, commit) | selon le champ `effect` |
//! | `VerificationFailed` | la relecture diffère de la config voulue | **modifié** |
//! | `UnverifiedApplication` | l'équipement a confirmé, la relecture a échoué | **modifié** |
//! | `UnrecordedCopy` | l'équipement est modifié et vérifié, le magasin a refusé | **modifié** |
//! | `Storage` | le magasin échoue avant tout contact avec l'équipement | inchangé |
//! | `Device` | `nos-devices` échoue avant tout contact (identifiants, profil) | inchangé |
//! | `UnknownDevice`, `DeviceNotSynchronized` | inventaire ou copie absents | inchangé |
//! | `InvalidFingerprint`, `InvalidIdentifier` | texte mal formé | inchangé |
//!
//! Quand l'effet n'est pas « inchangé », le remède est le même : `check-sync` (WP122) pour voir l'écart,
//! puis `sync-from` (WP121) pour que la copie reprenne l'état de l'équipement. Le `Display` d'un effet
//! `Uncertain` ou `Modified` le dit.
//!
//! Aucune conversion automatique (`From`) n'existe pour `DataError`, `DeviceError` ni
//! `StorageError` : après le point d'effet, une erreur de ces types ne doit **jamais** devenir une
//! variante « avant contact ». `apply_plan` range une `DataError` de la relecture dans
//! `UnverifiedApplication` (via `DeviceError::Data`).
//!
//! ```
//! use nos_txn::errors::{EffectOnDevice, TxnError};
//! use nos_store::engine::DeviceId;
//!
//! # fn exemple() -> Result<(), nos_store::errors::StorageError> {
//! let e = TxnError::DeviceNotSynchronized { device: DeviceId::new("r1")? };
//! assert_eq!(e.effect_on_device(), EffectOnDevice::Unchanged);
//! # Ok(()) }
//! ```

use std::time::Duration;

use nos_connect::errors::ConnectionError;
use nos_data::path::DataPath;
use nos_data::diff::Difference;
use nos_data::errors::{DataError, ValidationReport};
use nos_devices::errors::DeviceError;
use nos_store::errors::{AuditError, GitError, StorageError};
use nos_store::engine::{Timestamp, DeviceId, CommitNumber};
use thiserror::Error;

use crate::plan::{PlanFingerprint, PlanStep};
use crate::tracked::IdTransaction;

/// Ce que l'équipement a pu devenir quand une transaction échoue.
///
/// ```
/// use nos_txn::errors::EffectOnDevice;
///
/// assert_eq!(EffectOnDevice::Uncertain.label(), "incertain");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EffectOnDevice {
    /// La configuration en service (`running`) est certainement celle d'avant.
    Unchanged,
    /// Une requête qui modifie `running` a été envoyée sans réponse exploitable (délai, coupure,
    /// réponse illisible) ou, en cible `running`, avec une `<rpc-error>` (application partielle
    /// possible en J1 car `error-option` n'est pas écrite) : `running` a pu changer ou non.
    Uncertain,
    /// L'équipement a confirmé la modification (ou la relecture la montre) : `running` a changé.
    Modified,
}

impl EffectOnDevice {
    /// Valeur du champ de suivi `effect` : `unchanged`, `uncertain` ou `modified`.
    ///
    /// ```
    /// use nos_txn::errors::EffectOnDevice;
    ///
    /// assert_eq!(EffectOnDevice::Modified.label(), "modifie");
    /// ```
    pub fn label(&self) -> &'static str {
        match self {
            EffectOnDevice::Unchanged => "inchange",
            EffectOnDevice::Uncertain => "incertain",
            EffectOnDevice::Modified => "modifie",
        }
    }

    /// Effet d'un échec de l'étape d'indice `index_value` de `steps` avec l'erreur `source` (fonction
    /// pure). Le **point d'effet** est [`crate::plan::effect_point_index`] (`ValidateCandidate`, ou `Edit` sur
    /// `running`). Règle, dans cet ordre :
    ///
    /// 1. pas de point d'effet, ou `index_value` hors de `steps` : `Unchanged` ;
    /// 2. `index_value` **après** le point d'effet : `Modified`, quelle que soit la cause (un `unlock` qui
    ///    suit un `commit` réussi n'est jamais « inchangé ») ;
    /// 3. `index_value` **avant** le point d'effet : `Unchanged` (`running` n'est pas touché ; `candidate`
    ///    est nettoyé) ;
    /// 4. **au** point d'effet : `Unchanged` si rien n'est parti (`AbsentCapability`, `DeniedOperation`,
    ///    `ClosedSession` comme cause) ou, pour `ValidateCandidate`, si la cause est une `<rpc-error>`
    ///    (`RFC6241-8.3.4.1-MUST-1` : `running` reste inchangé) ; sinon `Uncertain` (délai, coupure,
    ///    réponse illisible ; `Edit` sur `running` avec `<rpc-error>`, application partielle
    ///    possible).
    ///
    /// ```no_run
    /// use nos_connect::errors::ConnectionError;
    /// use nos_data::tree::IdDatastore::Candidate;
    /// use nos_txn::errors::EffectOnDevice;
    /// use nos_txn::plan::PlanStep::*;
    ///
    /// let steps = [LockAction(Candidate), CheckSync, Edit(Candidate), ValidateCandidate, Unlock(Candidate)];
    /// // commit refusé by item <rpc-error> : running inchangé
    /// let rpc = ConnectionError::Rpc { device: "r1".to_owned(), errors: Vec::new() };
    /// assert_eq!(EffectOnDevice::on_failure(&steps, 3, &rpc), EffectOnDevice::Unchanged);
    /// // unlock après le commit : modifié
    /// assert_eq!(EffectOnDevice::on_failure(&steps, 4, &rpc), EffectOnDevice::Modified);
    /// ```
    pub fn on_failure(
        steps: &[PlanStep],
        index_value: usize,
        source: &ConnectionError,
    ) -> EffectOnDevice {
        let Some(point_effect) = crate::plan::effect_point_index(steps) else {
            return EffectOnDevice::Unchanged;
        };
        if index_value >= steps.len() {
            return EffectOnDevice::Unchanged;
        }
        if index_value > point_effect {
            return EffectOnDevice::Modified;
        }
        if index_value < point_effect {
            return EffectOnDevice::Unchanged;
        }
        match source.cause() {
            ConnectionError::AbsentCapability { .. }
            | ConnectionError::DeniedOperation { .. }
            | ConnectionError::ClosedSession => EffectOnDevice::Unchanged,
            ConnectionError::Rpc { .. } if steps[point_effect] == PlanStep::ValidateCandidate => {
                EffectOnDevice::Unchanged
            }
            _ => EffectOnDevice::Uncertain,
        }
    }
}

/// Erreur du module M4 (`nos-txn`). Son `Debug` est **manuel** : les variantes qui portent une
/// différence (`OutOfSync`, `VerificationFailed`) n'affichent que le **nombre** de changements,
/// jamais les valeurs de configuration. Les appelants reconnaissent les variantes avec `matches!`.
///
/// ```
/// use nos_txn::errors::TxnError;
///
/// let e = TxnError::InvalidFingerprint { text: "zz".to_owned(), reason: "64 chiffres attendus".to_owned() };
/// assert!(e.to_string().contains("zz"));
/// ```
#[derive(Error)]
pub enum TxnError {
    /// La config voulue viole le modèle (`validate`, portée `Config`) ; aucun plan n'est produit.
    /// Le rapport donne tous les chemins fautifs.
    #[error("configuration voulue refusée : {0}")]
    ValidationDenied(ValidationReport),

    /// Le plan réel viole une règle de sécurité ; aucun message n'a été envoyé.
    #[error("plan bloqué par les règles de sécurité : {}", .rules.join(", "))]
    BlockedPlan {
        /// Identifiants des règles bloquantes (sans valeur de configuration).
        rules: Vec<String>,
    },

    /// Le contrôle de sécurité n'a pas pu évaluer le plan.
    #[error("évaluation des règles impossible : {0}")]
    Rules(#[source] RuleError),

    /// Le journal d'audit a refusé le commit ; aucun commit de configuration n'est écrit.
    #[error("audit du commit impossible : {0}")]
    Audit(#[source] Box<AuditError>),

    /// Erreur de `nos-data` **avant tout contact avec l'équipement** (pas de `From` : après le point
    /// d'effet, voir `UnverifiedApplication`) : schémas différents (`SchemaDifferent`), édition inapplicable
    /// (`apply_edition`), encodage impossible de `edit-config` (`InvalidAttribute`, car
    /// `encoder_edition_xml` rend un `Result`), différence inapplicable.
    #[error("données : {0}")]
    Data(DataError),

    /// `fingerprint_expected` (celle que l'utilisateur a vue) n'est pas celle du plan. Aucune connexion.
    #[error("empreinte du plan : attendue {expected_value}, calculée {computed}")]
    DifferentFingerprint {
        /// Empreinte annoncée à l'utilisateur.
        expected_value: PlanFingerprint,
        /// Empreinte du plan présenté à l'application.
        computed: PlanFingerprint,
    },

    /// La copie gardée n'est plus à la version sur laquelle le plan a été calculé (nouvelle
    /// synchronisation, autre transaction). Aucune connexion. `NSO-TXN-HORSBANDE-01`.
    #[error(
        "équipement {device} : plan périmé (calculé sur la version {base}, la copie est à la version {})",
        version_text(.present)
    )]
    ExpiredPlan {
        /// Équipement du plan.
        device: DeviceId,
        /// Version de base du plan.
        base: CommitNumber,
        /// Version actuelle de la copie ; `None` si la copie n'existe plus.
        present: Option<CommitNumber>,
    },

    /// Une étape a échoué sur l'équipement. `step` est le nom de l'étendue de suivi (constantes
    /// `ETENDUE_*` : `connection`, `lock`, `sync_control`, `send`, `validation`, `commit`) ;
    /// `source` garde les `<rpc-error>` ; `effect` dit si `running` a pu changer. La copie de config
    /// est **inchangée** dans tous les cas. `apply_plan` ne produit jamais `Modified` ici (les
    /// échecs après le point d'effet sont des avertissements ou `UnverifiedApplication`).
    ///
    /// Le texte dit, selon l'effet, `l'équipement est inchangé`, ou `l'état de l'équipement est
    /// inconnu : lancer check-sync`, or `l'équipement a été modifié : lancer check-sync`.
    #[error("équipement {device} : échec à l'étape {step} : {source} ; {}", advice_effect(.effect))]
    DeviceFailure {
        /// Équipement concerné.
        device: DeviceId,
        /// Étape en échec (nom de l'étendue de suivi).
        step: String,
        /// Erreur de `nos-connect`.
        source: Box<ConnectionError>,
        /// Effet possible sur `running` ([`EffectOnDevice::on_failure`]).
        effect: EffectOnDevice,
    },

    /// Les étapes ont réussi mais la relecture diffère de la config voulue. L'équipement **est
    /// modifié** ; la copie et l'historique sont inchangés. `difference` va de la config voulue vers
    /// la relecture (`+` : sur l'équipement seulement).
    #[error("équipement {device} : vérification échouée, la relecture diffère de la config voulue ({} changement(s)) ; l'équipement a été modifié, la copie est inchangée", .difference.changes().len())]
    VerificationFailed {
        /// Équipement concerné.
        device: DeviceId,
        /// Écart entre la config voulue et la relecture.
        difference: Difference,
    },

    /// Erreur du magasin avant tout contact avec l'équipement (lecture de la copie, auteur vide,
    /// schéma incompatible).
    #[error("stockage : {0}")]
    Storage(#[source] StorageError),

    /// Erreur de `nos-devices` avant tout contact avec l'équipement (identifiants absents, profil
    /// incompatible, inventaire illisible). Pas de `From` : construire avec `Box::new`.
    #[error("{0}")]
    Device(Box<DeviceError>),

    /// Ajout du contrat WP106 (étape `CheckSync`) : la lecture de l'équipement avant l'envoi
    /// diffère de la copie gardée (modification faite hors de l'outil, `NSO-TXN-HORSBANDE-01`). Rien
    /// n'a été envoyé ; le nettoyage habituel (`unlock`) a eu lieu. `difference` va de la copie vers
    /// l'équipement (`+` : sur l'équipement seulement). Remède : `sync-from`, puis recalculer le plan.
    #[error("équipement {device} : hors synchro, l'équipement diffère de la copie ({} changement(s)) ; rien n'a été envoyé, lancer sync-from puis recalculer le plan", .difference.changes().len())]
    OutOfSync {
        /// Équipement concerné.
        device: DeviceId,
        /// Écart entre la copie et la lecture de l'équipement.
        difference: Difference,
    },

    /// Ajout du contrat WP106 (marqueur d'intention) : une transaction précédente sur cet équipement
    /// est à résoudre (début sans fin, ou échec `uncertain` / `modified` : voir
    /// `unfinished_transactions`). Aucune connexion. Remède : `check-sync`, puis `sync-from` (qui la
    /// clôt explicitement) ou `device <id> acknowledge`.
    #[error(
        "équipement {device} : la transaction {transaction} (commit {commit}) n'est pas close ; lancer check-sync puis sync-from"
    )]
    UnfinishedTransaction {
        /// Équipement concerné.
        device: DeviceId,
        /// Transaction non close.
        transaction: IdTransaction,
        /// Commit de son marqueur de début.
        commit: CommitNumber,
    },

    /// L'équipement n'est pas dans l'inventaire.
    #[error("équipement {device} : inconnu de l'inventaire")]
    UnknownDevice {
        /// Nom demandé.
        device: DeviceId,
    },

    /// L'équipement n'a pas de copie gardée : faire d'abord `sync-from`.
    #[error("équipement {device} : aucune copie de configuration, synchroniser d'abord")]
    DeviceNotSynchronized {
        /// Équipement concerné.
        device: DeviceId,
    },

    /// Ajout du contrat WP106 : le plan est celui d'un autre équipement que `eq`. Aucune connexion.
    #[error("le plan est celui de l'équipement {plan}, pas de {provided}")]
    DifferentDevice {
        /// Équipement du plan.
        plan: DeviceId,
        /// Équipement fourni à `apply_plan`.
        provided: DeviceId,
    },

    /// Ajout du contrat WP106 : l'équipement a confirmé les étapes (au moins `commit`, ou
    /// `edit-config` en cible `running`) mais la relecture a échoué (connexion coupée, XML illisible,
    /// élément hors schéma). L'équipement **est modifié**, non vérifié ; la copie est inchangée.
    #[error("équipement {device} : modification appliquée mais non vérifiée : {source}")]
    UnverifiedApplication {
        /// Équipement concerné.
        device: DeviceId,
        /// Erreur de la relecture.
        source: Box<DeviceError>,
    },

    /// Ajout du contrat WP106 : l'équipement est modifié **et** vérifié, mais le magasin a refusé le
    /// commit (`BaseObsolete` si une autre écriture est passée, `Engine` « à rouvrir », disque plein…).
    /// La copie n'a pas pris le changement (voir [`TxnError::copy_certainly_unchanged`]).
    #[error(
        "équipement {device} : modification appliquée et vérifiée sur l'équipement, mais la copie n'a pas été enregistrée (base {base}) : {source}"
    )]
    UnrecordedCopy {
        /// Équipement concerné.
        device: DeviceId,
        /// Version de base du plan.
        base: CommitNumber,
        /// Erreur du magasin.
        source: Box<StorageError>,
    },

    /// Ajout du contrat WP106 : texte d'empreinte mal formé (`FromStr` de `PlanFingerprint`).
    #[error("empreinte {text:?} invalide : {reason}")]
    InvalidFingerprint {
        /// Texte reçu.
        text: String,
        /// Règle non respectée.
        reason: String,
    },

    /// Ajout du contrat WP106 : texte d'identifiant de transaction mal formé.
    #[error("identifiant de transaction {text:?} invalide : {reason}")]
    InvalidIdentifier {
        /// Texte reçu.
        text: String,
        /// Règle non respectée.
        reason: String,
    },

    // ------------------------------------------------------------------------------------------
    // Variantes ajoutées par le contrat J2 (WP203) : transactions sur plusieurs équipements,
    // verrous fins, commit confirmé. Elles sont à la **fin** de l'énumération (J1 intact).
    // ------------------------------------------------------------------------------------------
    /// J2 : le verrou fin d'un équipement n'a pas été obtenu dans le délai
    /// (`LockManager::acquire`). Nomme l'équipement qui bloque, la transaction qui le
    /// **détient** (s'il est tenu) et la transaction **devant** dans la file d'attente (si la demande
    /// attend derrière une autre). Aucune connexion, aucun commit : `Unchanged`. Remède : relancer plus
    /// tard.
    #[error(
        "équipement {device} : verrou non obtenu en {} ms (détenteur : {}, devant dans la file : {}) ; rien n'a été envoyé, relancer plus tard",
        .timeout.as_millis(),
        transaction_text(.holder),
        transaction_text(.ahead)
    )]
    LockNotObtained {
        /// Équipement dont le verrou est refusé (le premier, dans l'ordre des noms, qui bloque).
        device: DeviceId,
        /// Transaction qui tient ce verrou, s'il est tenu.
        holder: Option<IdTransaction>,
        /// Première transaction en attente devant cette demande pour ce verrou, s'il y en a une.
        ahead: Option<IdTransaction>,
        /// Délai attendu avant l'abandon (zéro : essai immédiat).
        timeout: Duration,
    },

    /// J2 : le propriétaire demande un verrou qu'il tient déjà. Les verrous ne sont pas ré-entrants
    /// (une attente de soi-même serait un interblocage) : refus **immédiat**. Erreur de programmation
    /// de l'appelant ; `Unchanged`.
    #[error(
        "équipement {device} : la transaction {owner} tient déjà ce verrou (les verrous ne sont pas ré-entrants)"
    )]
    LockAlreadyHeld {
        /// Équipement dont le verrou est déjà tenu par le même propriétaire.
        device: DeviceId,
        /// Propriétaire (la transaction qui redemande).
        owner: IdTransaction,
    },

    /// J2 : la version de la copie d'un équipement n'est plus celle sur laquelle le plan a été
    /// calculé (une autre transaction a écrit entre-temps). Détecté **sous verrou, avant tout envoi**
    /// (`NSO-TXN-CONCURRENCE-02`). `branches` nomme les chemins qui ont changé entre `base` et
    /// `present` (`branches_different` de M3, WP202) ; vide si la différence n'a pas pu être
    /// calculée. Pas de nouvel essai automatique en J2. `Unchanged`.
    #[error(
        "équipement {device} : conflit, la copie est passée de la version {base} à la version {} ({} branche(s) changée(s)) ; rien n'a été envoyé, recalculer le plan",
        version_text(.present),
        .branches.len()
    )]
    TransactionConflict {
        /// Équipement en conflit (le premier dans l'ordre des noms).
        device: DeviceId,
        /// Version de base du plan.
        base: CommitNumber,
        /// Version actuelle de la copie ; `None` si la copie n'existe plus.
        present: Option<CommitNumber>,
        /// Chemins qui ont changé entre les deux versions, triés.
        branches: Vec<DataPath>,
    },

    /// J2 : la transaction a échoué **et** le retour à l'état d'avant n'a pas pu être vérifié pour
    /// certains équipements (reconnexion impossible, `cancel-commit` sans réponse, restauration
    /// refusée). Seule exception à « tout ou rien » : ces équipements restent « à résoudre »
    /// (marqueur de début ouvert) jusqu'à `transaction resume`, `device <id> sync-from` ou
    /// `device <id> acknowledge`. `cause` est l'erreur qui a déclenché l'abandon. Effet :
    /// `Uncertain`.
    #[error(
        "transaction {transaction} abandonnée, mais l'état de {} n'est pas sûr : lancer transaction reprendre ou equipement <id> sync-from (cause de l'abandon : {cause})",
        devices_text(.devices)
    )]
    IncompleteAbandon {
        /// Transaction abandonnée.
        transaction: IdTransaction,
        /// Équipements dont l'état n'est pas sûr, triés.
        devices: Vec<DeviceId>,
        /// Erreur qui a provoqué l'abandon.
        cause: Box<TxnError>,
    },

    /// J2 : `--confirmed` demandé pour des équipements qui ne savent pas garder un commit confirmé
    /// **après la fin de la session** (`:confirmed-commit:1.1`, donc `persist`, absent : pas de
    /// `candidate`, ou seulement `1.0`). Refusé **avant toute connexion**. `Unchanged`.
    #[error(
        "équipement(s) {} : commit confirmé persistant (:confirmed-commit:1.1) non annoncé ; rien n'a été envoyé",
        devices_text(.devices)
    )]
    UnsupportedConfirmation {
        /// Équipements incapables, triés.
        devices: Vec<DeviceId>,
    },

    /// J2 : aucune confirmation en attente ne porte cet identifiant (inconnue, déjà confirmée,
    /// annulée ou déjà constatée expirée), ou aucune n'existe (`transaction` absent). Rien n'est
    /// envoyé.
    #[error("{}", unknown_confirmation_text(.transaction))]
    UnknownConfirmation {
        /// Identifiant demandé, s'il a été donné.
        transaction: Option<IdTransaction>,
    },

    /// J2 : plusieurs confirmations sont en attente et aucun identifiant n'a été donné. Rien n'est
    /// envoyé.
    #[error(
        "plusieurs confirmations en attente ({}) : donner l'identifiant de la transaction",
        transactions_text(.waiting)
    )]
    AmbiguousConfirmation {
        /// Les transactions en attente, de la plus proche à la plus lointaine échéance.
        waiting: Vec<IdTransaction>,
    },

    /// J2 : l'échéance de la confirmation est passée ; les équipements sont revenus (ou vont
    /// revenir) seuls (`RFC6241-8.4.1-MUST-1`). Rien n'est envoyé : lancer `transaction resume`
    /// pour le constater et clore.
    #[error(
        "transaction {transaction} : la confirmation a expiré (échéance {until} ms UTC) ; lancer transaction reprendre"
    )]
    ConfirmationExpired {
        /// Transaction concernée.
        transaction: IdTransaction,
        /// Échéance enregistrée, en millisecondes Unix UTC.
        until: Timestamp,
    },

    /// J2 : le jeton `persist` / `persist-id` est refusé : forme invalide (hors `[A-Za-z0-9._-]`, vide
    /// ou de plus de 64 caractères) ou différent de celui de la transaction en attente. Le jeton n'est
    /// **pas recopié** dans le message. Rien n'est envoyé ; l'attente reste valable.
    #[error("jeton de confirmation refusé : {reason}")]
    InvalidToken {
        /// Transaction visée, si elle est connue.
        transaction: Option<IdTransaction>,
        /// Règle non respectée, sans la valeur du jeton.
        reason: String,
    },

    /// J2 : la même transaction contient deux modifications pour le même équipement
    /// (`Transaction::modify`). Rien n'est calculé.
    #[error(
        "équipement {device} : déjà modifié dans cette transaction (une seule modification par équipement)"
    )]
    DeviceAlreadyModified {
        /// Équipement donné deux fois.
        device: DeviceId,
    },

    /// J2 : la transaction ne contient aucune modification. Rien n'est calculé ni écrit.
    #[error("transaction vide : aucune modification d'équipement")]
    EmptyTransaction,

    /// J2 : réglages de transaction incohérents (`TransactionSettings::verify`). Rien n'est envoyé.
    #[error("réglages de transaction invalides : {field} : {reason}")]
    InvalidSettings {
        /// Champ fautif.
        field: String,
        /// Règle non respectée.
        reason: String,
    },

    /// J2 : la config voulue d'**un équipement d'une transaction** viole le modèle (`validate_complete`,
    /// temps 1 de `schedule`). Contrairement à `ValidationDenied` de J1 (variante à un champ, que des tests
    /// verrouillés de J1 construisent et qu'on ne change donc pas), celle-ci **nomme l'équipement**.
    /// Aucune connexion, aucun commit. Effet `Unchanged` ; code 7.
    #[error("équipement {device} : configuration voulue refusée : {report}")]
    DeviceValidationDenied {
        /// Équipement dont la config voulue est refusée (le premier dans l'ordre des noms).
        device: DeviceId,
        /// Toutes les violations de cet équipement.
        report: ValidationReport,
    },

    /// J2 (reprise) : après le retour automatique, la config relue de l'équipement diffère **à la fois**
    /// de la copie et de la cible de la transaction (hachage `target` du marqueur de début) : un changement
    /// **manuel** a eu lieu après l'arrêt. La reprise **refuse de l'écraser** sauf option explicite
    /// (`--overwrite`). `difference` va de la copie vers la relecture ; le marqueur reste ouvert. Effet :
    /// `Uncertain`.
    #[error(
        "équipement {device} : changement manuel détecté après l'arrêt ({} changement(s) par rapport à la copie) ; rien n'a été écrasé, relancer transaction reprendre --ecraser pour revenir à la copie",
        .difference.changes().len()
    )]
    ManualChangeDetected {
        /// Équipement concerné.
        device: DeviceId,
        /// Écart entre la copie et la relecture.
        difference: Difference,
    },
}

/// Erreurs propres aux opérations de file J8. Elles restent séparées de [`TxnError`] afin que
/// l'ajout de commandes de file ne casse pas les `match` exhaustifs des consommateurs de M4.
/// Les erreurs issues du chemin transactionnel existant sont conservées dans [`Self::Transaction`].
#[derive(Error)]
pub enum CommitQueueError {
    /// Un numéro de file ne désigne aucun élément.
    #[error("élément de file {id} inconnu")]
    UnknownItem {
        /// Identifiant recherché.
        id: crate::commit_queue::IdElement,
    },
    /// L'élément est verrouillé et ne peut pas être repris.
    #[error("élément de file {id} verrouillé")]
    LockedItem {
        /// Identifiant de l'élément.
        id: crate::commit_queue::IdElement,
        /// Cause du verrou.
        reason: String,
    },
    /// L'élément ne peut pas être modifié pendant son envoi.
    #[error("élément de file {id} en cours d'envoi")]
    InProgressItem {
        /// Identifiant de l'élément.
        id: crate::commit_queue::IdElement,
    },
    /// Un envoi a échoué pour l'équipement indiqué.
    #[error("élément de file : envoi vers {device} échoué")]
    SendFailed {
        /// Équipement ciblé.
        device: DeviceId,
        /// Étape et cause, sans donnée de configuration.
        reason: String,
    },
    /// Le retour d'un élément terminé n'a pas pu être préparé.
    #[error("élément de file {id} : retour arrière impossible pour {} équipement(s)", .devices.len())]
    QueueRollbackFailed {
        /// Identifiant à inverser.
        id: crate::commit_queue::IdElement,
        /// Équipements en échec.
        devices: Vec<DeviceId>,
    },
    /// Le délai d'attente est expiré ; l'élément peut continuer en arrière-plan.
    #[error("élément de file {id} : délai d'attente dépassé")]
    TimeoutExceeded {
        /// Identifiant attendu.
        id: crate::commit_queue::IdElement,
    },
    /// L'état persistant de la file est incohérent ou illisible.
    #[error("file des commits corrompue")]
    CorruptQueue {
        /// Cause courte, sans données sensibles.
        reason: String,
    },
    /// Erreur du chemin transactionnel M4 existant.
    #[error("transaction : échec du traitement")]
    Transaction(#[source] Box<TxnError>),
    /// Capacité active dépassée ; aucun octet n'a été écrit et aucun envoi n'a commencé.
    #[error("file des commits pleine : capacité d'admission dépassée")]
    FullQueue {
        /// Éléments actifs observés.
        elements: usize,
        /// Limite d'éléments actifs.
        limit_items: usize,
        /// Octets actifs observés.
        bytes: usize,
        /// Limite d'octets actifs.
        limit_bytes: usize,
    },
    /// Réglage nul ou échéance non représentable par l'horloge.
    #[error("réglages de la file invalides")]
    InvalidSettings,
}

impl std::fmt::Debug for CommitQueueError {
    /// Rend uniquement les variantes et identifiants, jamais une cause distante ou une charge.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownItem { id } => f.debug_tuple("ElementInconnu").field(id).finish(),
            Self::LockedItem { id, .. } => {
                f.debug_tuple("ElementVerrouille").field(id).finish()
            }
            Self::InProgressItem { id } => f.debug_tuple("ElementEnCours").field(id).finish(),
            Self::SendFailed { device, .. } => {
                f.debug_tuple("EnvoiEchoue").field(device).finish()
            }
            Self::QueueRollbackFailed { id, devices } => f
                .debug_struct("RetourFileEchoue")
                .field("id", id)
                .field("equipements", devices)
                .finish(),
            Self::TimeoutExceeded { id } => f.debug_tuple("DelaiDepasse").field(id).finish(),
            Self::CorruptQueue { .. } => f.write_str("FileCorrompue([cause expurgée])"),
            Self::Transaction(_) => f.write_str("Transaction([détails expurgés])"),
            Self::FullQueue {
                elements,
                limit_items,
                bytes,
                limit_bytes,
            } => f
                .debug_struct("FilePleine")
                .field("elements", elements)
                .field("limite_elements", limit_items)
                .field("octets", bytes)
                .field("limite_octets", limit_bytes)
                .finish(),
            Self::InvalidSettings => f.write_str("ReglagesInvalides"),
        }
    }
}

impl std::fmt::Debug for TxnError {
    /// Comme un `Debug` dérivé, sauf `OutOfSync` et `VerificationFailed` : `changes` (un
    /// nombre) à la place de la différence, qui contient des valeurs de configuration.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TxnError::ValidationDenied(r) => f.debug_tuple("ValidationRefusee").field(r).finish(),
            TxnError::BlockedPlan { rules } => f
                .debug_struct("PlanBloque")
                .field("regles", rules)
                .finish(),
            TxnError::Rules(e) => f.debug_tuple("Regles").field(e).finish(),
            TxnError::Audit(e) => f.debug_tuple("Audit").field(e).finish(),
            TxnError::Data(e) => f.debug_tuple("Donnees").field(e).finish(),
            TxnError::DifferentFingerprint { expected_value, computed } => f
                .debug_struct("EmpreinteDifferente")
                .field("attendue", expected_value)
                .field("calculee", computed)
                .finish(),
            TxnError::ExpiredPlan {
                device,
                base,
                present,
            } => f
                .debug_struct("PlanPerime")
                .field("equipement", device)
                .field("base", base)
                .field("actuelle", present)
                .finish(),
            TxnError::DeviceFailure {
                device,
                step,
                source,
                effect,
            } => f
                .debug_struct("EchecEquipement")
                .field("equipement", device)
                .field("etape", step)
                .field("source", source)
                .field("effet", effect)
                .finish(),
            TxnError::VerificationFailed {
                device,
                difference,
            } => f
                .debug_struct("VerificationEchouee")
                .field("equipement", device)
                .field("changements", &difference.changes().len())
                .finish(),
            TxnError::Storage(e) => f.debug_tuple("Stockage").field(e).finish(),
            TxnError::Device(e) => f.debug_tuple("Equipement").field(e).finish(),
            TxnError::UnknownDevice { device } => f
                .debug_struct("EquipementInconnu")
                .field("equipement", device)
                .finish(),
            TxnError::DeviceNotSynchronized { device } => f
                .debug_struct("EquipementNonSynchronise")
                .field("equipement", device)
                .finish(),
            TxnError::OutOfSync {
                device,
                difference,
            } => f
                .debug_struct("HorsSynchro")
                .field("equipement", device)
                .field("changements", &difference.changes().len())
                .finish(),
            TxnError::UnfinishedTransaction {
                device,
                transaction,
                commit,
            } => f
                .debug_struct("TransactionInachevee")
                .field("equipement", device)
                .field("transaction", transaction)
                .field("commit", commit)
                .finish(),
            TxnError::DifferentDevice { plan, provided } => f
                .debug_struct("EquipementDifferent")
                .field("plan", plan)
                .field("fourni", provided)
                .finish(),
            TxnError::UnverifiedApplication { device, source } => f
                .debug_struct("ApplicationNonVerifiee")
                .field("equipement", device)
                .field("source", source)
                .finish(),
            TxnError::UnrecordedCopy {
                device,
                base,
                source,
            } => f
                .debug_struct("CopieNonEnregistree")
                .field("equipement", device)
                .field("base", base)
                .field("source", source)
                .finish(),
            TxnError::InvalidFingerprint { text, reason } => f
                .debug_struct("EmpreinteInvalide")
                .field("texte", text)
                .field("raison", reason)
                .finish(),
            TxnError::InvalidIdentifier { text, reason } => f
                .debug_struct("IdentifiantInvalide")
                .field("texte", text)
                .field("raison", reason)
                .finish(),
            TxnError::LockNotObtained {
                device,
                holder,
                ahead,
                timeout,
            } => f
                .debug_struct("VerrouNonObtenu")
                .field("equipement", device)
                .field("detenteur", holder)
                .field("devant", ahead)
                .field("delai", timeout)
                .finish(),
            TxnError::LockAlreadyHeld {
                device,
                owner,
            } => f
                .debug_struct("VerrouDejaTenu")
                .field("equipement", device)
                .field("proprietaire", owner)
                .finish(),
            TxnError::TransactionConflict {
                device,
                base,
                present,
                branches,
            } => f
                .debug_struct("ConflitTransaction")
                .field("equipement", device)
                .field("base", base)
                .field("actuelle", present)
                .field("branches", &branches.len())
                .finish(),
            TxnError::IncompleteAbandon {
                transaction,
                devices,
                cause,
            } => f
                .debug_struct("AbandonIncomplet")
                .field("transaction", transaction)
                .field("equipements", devices)
                .field("cause", cause)
                .finish(),
            TxnError::UnsupportedConfirmation { devices } => f
                .debug_struct("ConfirmationNonSupportee")
                .field("equipements", devices)
                .finish(),
            TxnError::UnknownConfirmation { transaction } => f
                .debug_struct("ConfirmationInconnue")
                .field("transaction", transaction)
                .finish(),
            TxnError::AmbiguousConfirmation { waiting } => f
                .debug_struct("ConfirmationAmbigue")
                .field("en_attente", waiting)
                .finish(),
            TxnError::ConfirmationExpired {
                transaction,
                until,
            } => f
                .debug_struct("ConfirmationExpiree")
                .field("transaction", transaction)
                .field("jusqu_a", until)
                .finish(),
            // Le jeton n'est jamais écrit : seulement la transaction et la règle.
            TxnError::InvalidToken {
                transaction,
                reason,
            } => f
                .debug_struct("JetonInvalide")
                .field("transaction", transaction)
                .field("raison", reason)
                .finish(),
            TxnError::DeviceAlreadyModified { device } => f
                .debug_struct("EquipementDejaModifie")
                .field("equipement", device)
                .finish(),
            TxnError::EmptyTransaction => f.write_str("TransactionVide"),
            TxnError::InvalidSettings { field, reason } => f
                .debug_struct("ReglagesInvalides")
                .field("champ", field)
                .field("raison", reason)
                .finish(),
            TxnError::DeviceValidationDenied {
                device,
                report,
            } => f
                .debug_struct("ValidationRefuseeEquipement")
                .field("equipement", device)
                .field("rapport", report)
                .finish(),
            TxnError::ManualChangeDetected {
                device,
                difference,
            } => f
                .debug_struct("ChangementManuelDetecte")
                .field("equipement", device)
                .field("changements", &difference.changes().len())
                .finish(),
        }
    }
}

fn advice_effect(effect: &EffectOnDevice) -> &'static str {
    match effect {
        EffectOnDevice::Unchanged => "l'équipement est inchangé",
        EffectOnDevice::Uncertain => "l'état de l'équipement est inconnu : lancer check-sync",
        EffectOnDevice::Modified => "l'équipement a été modifié : lancer check-sync",
    }
}

fn version_text(v: &Option<CommitNumber>) -> String {
    match v {
        Some(n) => n.to_string(),
        None => "aucune".to_owned(),
    }
}

fn transaction_text(t: &Option<IdTransaction>) -> String {
    match t {
        Some(id) => id.to_string(),
        None => "aucun".to_owned(),
    }
}

fn transactions_text(ts: &[IdTransaction]) -> String {
    ts.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

fn devices_text(es: &[DeviceId]) -> String {
    es.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

fn unknown_confirmation_text(t: &Option<IdTransaction>) -> String {
    match t {
        Some(id) => format!("transaction {id} : aucune confirmation en attente de cet identifiant"),
        None => "aucune confirmation en attente".to_owned(),
    }
}

impl TxnError {
    /// Ce que l'équipement a pu devenir (colonne « Effet » du tableau du module) : `Unchanged` pour
    /// toutes les variantes d'avant contact (dont `OutOfSync` et `UnfinishedTransaction`) ; le champ
    /// `effect` pour `DeviceFailure` ; `Modified` pour
    /// `VerificationFailed`, `UnverifiedApplication` et `UnrecordedCopy`.
    ///
    /// ```
    /// use nos_txn::errors::{EffectOnDevice, TxnError};
    /// use nos_store::engine::{DeviceId, CommitNumber};
    ///
    /// # fn exemple() -> Result<(), nos_store::errors::StorageError> {
    /// let e = TxnError::ExpiredPlan {
    ///     device: DeviceId::new("r1")?,
    ///     base: CommitNumber(3),
    ///     present: Some(CommitNumber(4)),
    /// };
    /// assert_eq!(e.effect_on_device(), EffectOnDevice::Unchanged);
    /// # Ok(()) }
    /// ```
    pub fn effect_on_device(&self) -> EffectOnDevice {
        match self {
            TxnError::ValidationDenied(_)
            | TxnError::BlockedPlan { .. }
            | TxnError::Rules(_)
            | TxnError::Data(_)
            | TxnError::DifferentFingerprint { .. }
            | TxnError::ExpiredPlan { .. }
            | TxnError::Storage(_)
            | TxnError::Device(_)
            | TxnError::OutOfSync { .. }
            | TxnError::UnfinishedTransaction { .. }
            | TxnError::UnknownDevice { .. }
            | TxnError::DeviceNotSynchronized { .. }
            | TxnError::DifferentDevice { .. }
            | TxnError::InvalidFingerprint { .. }
            | TxnError::InvalidIdentifier { .. }
            | TxnError::LockNotObtained { .. }
            | TxnError::LockAlreadyHeld { .. }
            | TxnError::TransactionConflict { .. }
            | TxnError::UnsupportedConfirmation { .. }
            | TxnError::UnknownConfirmation { .. }
            | TxnError::AmbiguousConfirmation { .. }
            | TxnError::ConfirmationExpired { .. }
            | TxnError::InvalidToken { .. }
            | TxnError::DeviceAlreadyModified { .. }
            | TxnError::EmptyTransaction
            | TxnError::DeviceValidationDenied { .. }
            | TxnError::InvalidSettings { .. } => EffectOnDevice::Unchanged,
            TxnError::IncompleteAbandon { .. } | TxnError::ManualChangeDetected { .. } => {
                EffectOnDevice::Uncertain
            }
            TxnError::DeviceFailure { effect, .. } => *effect,
            TxnError::VerificationFailed { .. }
            | TxnError::UnverifiedApplication { .. }
            | TxnError::UnrecordedCopy { .. }
            | TxnError::Audit(_) => EffectOnDevice::Modified,
        }
    }

    /// `true` si la copie gardée est **certainement** celle d'avant la transaction : toutes les
    /// variantes sauf `UnrecordedCopy` dont la cause est `Io`, `Engine`, `Corrupted` ou
    /// `InsufficientSpace` (le commit a pu devenir durable juste avant l'erreur ; après réouverture
    /// du magasin, la copie est soit l'ancienne soit la nouvelle, jamais un état intermédiaire).
    /// `BaseObsolete`, `UnknownDevice`, `Data`, `SchemaIncompatible`, `InvalidIdentifier` et
    /// les autres refus avant écriture donnent `true`.
    ///
    /// ```
    /// use nos_txn::errors::TxnError;
    ///
    /// # fn exemple(e: &TxnError) {
    /// if !e.copy_certainly_unchanged() {
    ///     println!("rouvrir le magasin puis relire la copie");
    /// }
    /// # }
    /// ```
    pub fn copy_certainly_unchanged(&self) -> bool {
        match self {
            TxnError::UnrecordedCopy { source, .. } => !matches!(
                source.as_ref(),
                StorageError::Io { .. }
                    | StorageError::Engine { .. }
                    | StorageError::Corrupted { .. }
                    | StorageError::InsufficientSpace { .. }
            ),
            _ => true,
        }
    }

    /// `error-tag` de la première `<rpc-error>` de sévérité `error` portée par l'erreur (cause d'un
    /// `DeviceFailure`, `Rpc` sous l'enveloppe `Operation` comprise) ; `None` sinon. C'est la valeur
    /// du champ de suivi `error_tag`.
    ///
    /// ```
    /// use nos_txn::errors::TxnError;
    ///
    /// # fn exemple(e: &TxnError) {
    /// assert!(e.rpc_label().is_none() || e.to_string().contains("rpc"));
    /// # }
    /// ```
    pub fn rpc_label(&self) -> Option<&str> {
        match self {
            TxnError::DeviceFailure { source, .. } => match source.cause() {
                ConnectionError::Rpc { errors, .. } => errors
                    .iter()
                    .find(|e| e.severity == nos_connect::errors::RpcSeverity::Error)
                    .map(|e| e.label.as_text()),
                _ => None,
            },
            _ => None,
        }
    }
}

/// Erreur du moteur de règles de sécurité (J7, contrat WP701 §4.6 ; corps WP717).
///
/// Aucun message ne contient une valeur de configuration (seulement des noms de règles et de
/// chemins).
///
/// ```
/// use nos_txn::errors::RuleError;
///
/// let e = RuleError::DuplicateRule { rule: "aaa-protege".to_owned() };
/// assert_eq!(e.to_string(), "règle aaa-protege définie deux fois");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RuleError {
    /// Motif ou définition invalide ; le jeu n'est pas chargé.
    #[error("règle {rule} : expression invalide ({reason})")]
    InvalidExpression {
        /// Règle fautive.
        rule: String,
        /// Ce qui ne va pas.
        reason: String,
    },
    /// Un équipement du plan n'a pas de contexte.
    #[error("équipement {device} : contexte de règles absent")]
    AbsentContext {
        /// Équipement sans contexte.
        device: DeviceId,
    },
    /// Deux règles portent le même nom.
    #[error("règle {rule} définie deux fois")]
    DuplicateRule {
        /// Nom en double.
        rule: String,
    },
    /// Règle citée (dérogation) mais absente du jeu.
    #[error("règle {rule} inconnue")]
    UnknownRule {
        /// Nom cité.
        rule: String,
    },
    /// Justification de dérogation vide, trop longue ou avec un caractère interdit.
    #[error("dérogation : justification absente ou invalide")]
    JustificationAbsent,
    /// L'auteur du plan tente de lever lui-même son blocage.
    #[error("l'auteur du plan ne peut pas déroger à son propre blocage")]
    ForbiddenWaiverPlanAuthor,
    /// L'acteur n'a pas le droit demandé.
    #[error("utilisateur {user} : droit {permission} absent")]
    InsufficientPermissions {
        /// Utilisateur.
        user: String,
        /// Droit demandé.
        permission: String,
    },
    /// Dérogation qui ne vise pas ce plan (empreinte) ou incohérente.
    #[error("dérogation à {rule} invalide : {reason}")]
    InvalidWaiver {
        /// Règle visée.
        rule: String,
        /// Ce qui ne va pas.
        reason: String,
    },
    /// Trop de règles dans le jeu.
    #[error("{count} règles : au plus {max}")]
    TooManyRules {
        /// Nombre donné.
        count: usize,
        /// Maximum.
        max: usize,
    },
}

/// Erreur d'un déploiement par vagues (J7, contrat WP701 §5.5 ; corps WP718).
///
/// Ne dérive que `Debug` (elle porte des erreurs de M3 et M4).
///
/// ```
/// use nos_txn::errors::WavesError;
///
/// let e = WavesError::Cancelled { wave: 2 };
/// assert_eq!(e.to_string(), "déploiement annulé pendant la vague 2");
/// ```
#[derive(Debug, Error)]
pub enum WavesError {
    /// Stratégie ou option hors bornes ; rien n'est envoyé.
    #[error("stratégie de vagues invalide : {field} : {reason}")]
    InvalidStrategy {
        /// Champ fautif.
        field: String,
        /// Règle non respectée.
        reason: String,
    },
    /// Équipement d'un groupe absent de la cible.
    #[error("équipement {device} : absent de la cible du déploiement")]
    UnknownTarget {
        /// Équipement inconnu.
        device: DeviceId,
    },
    /// L'application d'une vague échoue (après retour selon la politique).
    #[error("vague {wave} : application impossible : {source}")]
    Application {
        /// Numéro de vague.
        wave: usize,
        /// Erreur de M4.
        #[source]
        source: Box<TxnError>,
    },
    /// Contrôle de santé négatif ; le retour a réussi.
    #[error(
        "vague {wave} : contrôle de santé négatif ({}) ; retour effectué",
        devices_text(.devices)
    )]
    HealthFailure {
        /// Numéro de vague.
        wave: usize,
        /// Équipements malades, triés.
        devices: Vec<DeviceId>,
    },
    /// Le retour d'une vague a échoué sur M4.
    #[error("vague {wave} : retour arrière impossible : {source}")]
    Rollback {
        /// Numéro de vague.
        wave: usize,
        /// Erreur de M4.
        #[source]
        source: Box<TxnError>,
    },
    /// Erreur critique : des équipements n'ont pas pu être ramenés à l'état initial.
    #[error(
        "ALERTE : retour arrière échoué sur {} ; intervention requise",
        devices_text(.devices)
    )]
    RollbackFailed {
        /// Équipements dans un état inconnu, triés.
        devices: Vec<DeviceId>,
    },
    /// Le plan inverse encodé dépasse le plafond contractuel ; aucun message réseau n'a été envoyé.
    #[error("plan inverse trop grand ({bytes_size} octets, maximum {maximum})")]
    InversePlanTooBig {
        /// Taille totale calculée sans allocation de copie.
        bytes_size: usize,
        /// Plafond par vague.
        maximum: usize,
    },
    /// L'état du déploiement n'a pas pu être persisté ; rien n'est envoyé pour cette étape.
    #[error("persistance de l'état du déploiement impossible : {0}")]
    Persistence(#[source] Box<StorageError>),
    /// Une règle de sécurité bloque le plan d'une vague.
    #[error("vague {wave} : plan bloqué par les règles {}", .rules.join(", "))]
    Rule {
        /// Numéro de vague.
        wave: usize,
        /// Règles en cause.
        rules: Vec<String>,
    },
    /// L'opérateur a annulé le déploiement.
    #[error("déploiement annulé pendant la vague {wave}")]
    Cancelled {
        /// Vague en cours.
        wave: usize,
    },
    /// Le moteur de règles a échoué (contexte absent…).
    #[error("règles : {0}")]
    Rules(#[source] RuleError),
    /// L'audit n'a pas pu être écrit (échec fermé).
    #[error("audit impossible : {0}")]
    Audit(#[source] Box<AuditError>),
    /// Le rejeu du plan inverse après arrêt n'a restauré qu'une partie des équipements.
    #[error("reprise partielle du déploiement ; état à examiner pour {} équipements", .devices.len())]
    PartialResumption {
        /// Équipements qui n'ont pas été restaurés avec certitude.
        devices: Vec<DeviceId>,
    },
}

/// Erreur du parcours de propositions (J7, contrat WP701 §6.3 ; corps WP720).
///
/// ```
/// use nos_txn::errors::ProposalError;
///
/// let e = ProposalError::SelfApprovalForbidden;
/// assert_eq!(e.to_string(), "l'auteur d'une proposition ne peut pas l'approuver");
/// ```
#[derive(Debug, Error)]
pub enum ProposalError {
    /// Contenu vide ou incohérent.
    #[error("proposition invalide : {reason}")]
    InvalidPlan {
        /// Ce qui ne va pas.
        reason: String,
    },
    /// Aucun acteur identifié.
    #[error("acteur absent")]
    AbsentActor,
    /// Proposition inconnue.
    #[error("proposition {id} introuvable")]
    Absent {
        /// Identifiant cherché.
        id: String,
    },
    /// Transition interdite depuis l'état actuel.
    #[error("transition interdite : état attendu {expected}, état actuel {current}")]
    InvalidState {
        /// État(s) attendu(s), en clair.
        expected: String,
        /// État actuel.
        current: String,
    },
    /// L'empreinte présentée par le réviseur diffère du plan courant ; aucune approbation n'est créée.
    #[error("empreinte du plan montré différente de l'empreinte courante")]
    DifferentViewFingerprint {
        /// Empreinte que le réviseur a vue et confirmée.
        view: PlanFingerprint,
        /// Empreinte du plan actuellement conservé.
        current_entry: PlanFingerprint,
    },
    /// Règle des quatre yeux.
    #[error("l'auteur d'une proposition ne peut pas l'approuver")]
    SelfApprovalForbidden,
    /// Droit NACM absent.
    #[error("utilisateur {user} : droit {permission} absent")]
    InsufficientPermissions {
        /// Utilisateur.
        user: String,
        /// Droit demandé.
        permission: String,
    },
    /// Déploiement d'une proposition non approuvée.
    #[error("proposition non approuvée (état {current})")]
    NotApproved {
        /// État actuel.
        current: String,
    },
    /// L'application a échoué.
    #[error("déploiement impossible : {0}")]
    Application(#[source] Box<TxnError>),
    /// Le plan recalculé diffère du plan approuvé ; la proposition est périmée.
    #[error(
        "plan changé depuis l'approbation (approuvé {approved_one}, recalculé {recalculated}) : proposition périmée"
    )]
    PlanChange {
        /// Empreinte de contenu approuvée.
        approved_one: PlanFingerprint,
        /// Empreinte de contenu recalculée.
        recalculated: PlanFingerprint,
    },
    /// Un verdict `Blocked` non dérogé interdit l'approbation.
    #[error("bloquée par les règles {}", .rules.join(", "))]
    BlockedByRule {
        /// Règles en cause.
        rules: Vec<String>,
    },
    /// Commentaire sur une ligne qui n'existe pas dans le plan.
    #[error("ligne de plan inconnue")]
    UnknownLine,
    /// Fichier d'une branche hors de `devices/` et `services/`.
    #[error("fichier hors arborescence : {path}")]
    FileOutOfTree {
        /// Chemin relatif.
        path: String,
    },
    /// Un fichier de service existe sur la branche, mais le format de proposition J7 ne porte
    /// que des modifications par équipement.
    #[error("fichier de service non pris en charge par les propositions : {path}")]
    ServiceNotTakenOver {
        /// Chemin relatif du fichier ; aucune valeur de configuration.
        path: String,
    },
    /// Écritures concurrentes répétées pendant le déploiement ; la proposition reste approuvée.
    #[error("déploiement abandonné : la configuration change sans cesse (réessayer)")]
    Concurrency,
    /// Le moteur de règles a échoué.
    #[error("règles : {0}")]
    Rules(#[source] RuleError),
    /// L'audit n'a pas pu être écrit (échec fermé).
    #[error("audit impossible : {0}")]
    Audit(#[source] Box<AuditError>),
    /// Erreur du magasin.
    #[error("stockage : {0}")]
    Storage(#[source] Box<StorageError>),
    /// Erreur du dépôt Git.
    #[error("Git : {0}")]
    Git(#[source] GitError),
    /// Erreur du déploiement par vagues.
    #[error("vagues : {0}")]
    Waves(#[source] Box<WavesError>),
    /// Texte refusé (titre, commentaire, motif).
    #[error("{field} invalide : {reason}")]
    InvalidText {
        /// Champ.
        field: String,
        /// Règle non respectée.
        reason: String,
    },
    /// Limite de pagination invalide ; vérifiée avant toute réservation/allocation.
    #[error("limite dépassée pour {field} (maximum {maximum})")]
    LimitExceeded {
        /// Collection concernée.
        field: String,
        /// Maximum contractuel.
        maximum: usize,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::PlanStep::*;
    use nos_connect::errors::{RpcError, RpcLabel, RpcSeverity, RpcErrorType};
    use nos_data::tree::IdDatastore::{Candidate, Running};
    use std::time::Duration;

    // exigence: NSO-TXN-CONFIRME-01
    #[test]
    fn confirmation_unknown_shows_exactly_the_absent_target() {
        let without_target = TxnError::UnknownConfirmation { transaction: None };
        assert_eq!(without_target.to_string(), "aucune confirmation en attente");

        let id = IdTransaction::from_value(42);
        let with_target = TxnError::UnknownConfirmation {
            transaction: Some(id),
        };
        assert_eq!(
            with_target.to_string(),
            format!("transaction {id} : aucune confirmation en attente de cet identifiant")
        );
    }

    // exigence: NSO-TXN-ATOMIQUE-02, RFC6241-8.3.4.1-MUST-1
    #[test]
    fn on_failure_table_complete() {
        let rpc = ConnectionError::Rpc {
            device: "r1".to_owned(),
            errors: vec![RpcError {
                error_type: RpcErrorType::Protocol,
                label: RpcLabel::InvalidValue,
                severity: RpcSeverity::Error,
                label_app: None,
                path: None,
                message: Some("erreur".to_owned()),
                info: Vec::new(),
            }],
        };
        let candidate = [
            LockAction(Candidate),
            CheckSync,
            Edit(Candidate),
            Validate(Candidate),
            ValidateCandidate,
            Unlock(Candidate),
        ];
        let on_running = [LockAction(Running), CheckSync, Edit(Running)];
        let without_effect = [CheckSync];
        let timeout = ConnectionError::TimeoutExceeded {
            operation: "commit".to_owned(),
            duration: Duration::from_secs(2),
        };
        let outage = ConnectionError::Network {
            host: "r1".to_owned(),
            message: "coupure".to_owned(),
        };
        let capability = ConnectionError::AbsentCapability {
            capability: "candidate".to_owned(),
        };
        let denied = ConnectionError::DeniedOperation {
            reason: "refusee".to_owned(),
        };
        let is_closed = ConnectionError::ClosedSession;

        // 1. indice hors plan ou pas de point d'effet
        assert_eq!(
            EffectOnDevice::on_failure(&candidate, 99, &rpc),
            EffectOnDevice::Unchanged
        );
        assert_eq!(
            EffectOnDevice::on_failure(&without_effect, 0, &outage),
            EffectOnDevice::Unchanged
        );

        // 2. avant le point d'effet
        for i in 0..4 {
            assert_eq!(
                EffectOnDevice::on_failure(&candidate, i, &rpc),
                EffectOnDevice::Unchanged
            );
        }

        // 3. au point d'effet : rien n'est parti
        for cause in [&capability, &denied, &is_closed] {
            assert_eq!(
                EffectOnDevice::on_failure(&candidate, 4, cause),
                EffectOnDevice::Unchanged
            );
        }

        // 4. au point d'effet : commit avec rpc-error
        assert_eq!(
            EffectOnDevice::on_failure(&candidate, 4, &rpc),
            EffectOnDevice::Unchanged
        );

        // 5. au point d'effet : délai/coupure
        assert_eq!(
            EffectOnDevice::on_failure(&candidate, 4, &timeout),
            EffectOnDevice::Uncertain
        );

        // 6. edit-config sur running au point d'effet
        assert_eq!(
            EffectOnDevice::on_failure(&on_running, 2, &rpc),
            EffectOnDevice::Uncertain
        );

        // 7. après le point d'effet
        assert_eq!(
            EffectOnDevice::on_failure(&candidate, 5, &rpc),
            EffectOnDevice::Modified
        );
    }

    // exigence: NSO-TXN-ATOMIQUE-02
    #[test]
    fn effect_on_device_variants() {
        let r1 = DeviceId::new("r1").unwrap();
        let e1 = TxnError::UnknownDevice {
            device: r1.clone(),
        };
        assert_eq!(e1.effect_on_device(), EffectOnDevice::Unchanged);

        let e2 = TxnError::DeviceFailure {
            device: r1.clone(),
            step: "commit".to_owned(),
            source: Box::new(ConnectionError::ClosedSession),
            effect: EffectOnDevice::Uncertain,
        };
        assert_eq!(e2.effect_on_device(), EffectOnDevice::Uncertain);

        let e3 = TxnError::UnrecordedCopy {
            device: r1,
            base: CommitNumber(1),
            source: Box::new(StorageError::InvalidIdentifier {
                value: "".to_owned(),
                reason: "".to_owned(),
            }),
        };
        assert_eq!(e3.effect_on_device(), EffectOnDevice::Modified);
    }

    // exigence: NSO-TXN-ATOMIQUE-02
    #[test]
    fn copy_certainly_unchanged_variants() {
        let r1 = DeviceId::new("r1").unwrap();
        let e_base_observation = TxnError::UnrecordedCopy {
            device: r1.clone(),
            base: CommitNumber(1),
            source: Box::new(StorageError::BaseObsolete {
                device: r1.clone(),
                expected_value: Some(CommitNumber(1)),
                present: Some(CommitNumber(2)),
            }),
        };
        assert!(e_base_observation.copy_certainly_unchanged());

        let e_engine = TxnError::UnrecordedCopy {
            device: r1.clone(),
            base: CommitNumber(1),
            source: Box::new(StorageError::Engine {
                message: "erreur".to_owned(),
            }),
        };
        assert!(!e_engine.copy_certainly_unchanged());

        let e_other = TxnError::UnknownDevice { device: r1 };
        assert!(e_other.copy_certainly_unchanged());
    }

    // exigence: BRIEF-SIG-4
    #[test]
    fn rpc_extraction_label() {
        let r1 = DeviceId::new("r1").unwrap();
        let err_rpc = ConnectionError::Rpc {
            device: "r1".to_owned(),
            errors: vec![
                RpcError {
                    error_type: RpcErrorType::Protocol,
                    label: RpcLabel::InUse,
                    severity: RpcSeverity::Warning,
                    label_app: None,
                    path: None,
                    message: None,
                    info: Vec::new(),
                },
                RpcError {
                    error_type: RpcErrorType::Protocol,
                    label: RpcLabel::LockDenied,
                    severity: RpcSeverity::Error,
                    label_app: None,
                    path: None,
                    message: None,
                    info: Vec::new(),
                },
            ],
        };
        let e = TxnError::DeviceFailure {
            device: r1,
            step: "verrou".to_owned(),
            source: Box::new(err_rpc),
            effect: EffectOnDevice::Unchanged,
        };
        assert_eq!(e.rpc_label(), Some("lock-denied"));
    }
}
