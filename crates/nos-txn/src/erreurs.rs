//! Erreurs typées de `nos-txn` (contrat de WP106 ; en J7, `ErreurRegle`, `ErreurVagues` et
//! `ErreurProposition` ajoutées par WP701).
//!
//! Toute fonction faillible de M4 rend une [`ErreurTxn`]. Chaque variante dit **quel équipement**,
//! **quelle étape** et **pourquoi**, et [`ErreurTxn::effet_sur_equipement`] dit **ce que
//! l'équipement a pu devenir** : c'est ce qui empêche la copie gardée et l'équipement de diverger
//! sans que l'appelant le sache (`NSO-TXN-ATOMIQUE-02`, `NSO-TXN-ATOMIQUE-03`).
//!
//! | Variante | Rendue quand | Effet sur l'équipement |
//! |---|---|---|
//! | `ValidationRefusee` | la config voulue viole le modèle ; aucun plan | inchangé |
//! | `Donnees` | `nos-data` échoue (schémas différents, encodage, édition inapplicable) | inchangé |
//! | `EmpreinteDifferente` | l'empreinte attendue n'est pas celle du plan ; aucune connexion | inchangé |
//! | `PlanPerime` | la copie n'est plus à la version de base ; aucune connexion | inchangé |
//! | `EquipementDifferent` | le plan n'est pas celui de l'équipement fourni ; aucune connexion | inchangé |
//! | `HorsSynchro` | l'équipement ne correspond plus à la copie (étape `ControlerSynchro`) ; rien n'est envoyé | inchangé |
//! | `TransactionInachevee` | une transaction précédente sur cet équipement est à résoudre (non close) ; aucune connexion | inchangé |
//! | `EchecEquipement` | une étape a échoué (connexion, verrou, contrôle, envoi, validation, commit) | selon le champ `effet` |
//! | `VerificationEchouee` | la relecture diffère de la config voulue | **modifié** |
//! | `ApplicationNonVerifiee` | l'équipement a confirmé, la relecture a échoué | **modifié** |
//! | `CopieNonEnregistree` | l'équipement est modifié et vérifié, le magasin a refusé | **modifié** |
//! | `Stockage` | le magasin échoue avant tout contact avec l'équipement | inchangé |
//! | `Equipement` | `nos-devices` échoue avant tout contact (identifiants, profil) | inchangé |
//! | `EquipementInconnu`, `EquipementNonSynchronise` | inventaire ou copie absents | inchangé |
//! | `EmpreinteInvalide`, `IdentifiantInvalide` | texte mal formé | inchangé |
//!
//! Quand l'effet n'est pas « inchangé », le remède est le même : `check-sync` (WP122) pour voir l'écart,
//! puis `sync-from` (WP121) pour que la copie reprenne l'état de l'équipement. Le `Display` d'un effet
//! `Incertain` ou `Modifie` le dit.
//!
//! Aucune conversion automatique (`From`) n'existe pour `ErreurDonnees`, `ErreurEquipement` ni
//! `ErreurStockage` : après le point d'effet, une erreur de ces types ne doit **jamais** devenir une
//! variante « avant contact ». `appliquer_plan` range une `ErreurDonnees` de la relecture dans
//! `ApplicationNonVerifiee` (via `ErreurEquipement::Donnees`).
//!
//! ```
//! use nos_txn::erreurs::{EffetSurEquipement, ErreurTxn};
//! use nos_store::moteur::IdEquipement;
//!
//! # fn exemple() -> Result<(), nos_store::erreurs::ErreurStockage> {
//! let e = ErreurTxn::EquipementNonSynchronise { equipement: IdEquipement::nouveau("r1")? };
//! assert_eq!(e.effet_sur_equipement(), EffetSurEquipement::Inchange);
//! # Ok(()) }
//! ```

use std::time::Duration;

use nos_connect::erreurs::ErreurConnexion;
use nos_data::chemin::CheminDonnees;
use nos_data::diff::Difference;
use nos_data::erreurs::{ErreurDonnees, RapportValidation};
use nos_devices::erreurs::ErreurEquipement;
use nos_store::erreurs::{ErreurAudit, ErreurGit, ErreurStockage};
use nos_store::moteur::{Horodatage, IdEquipement, NumeroCommit};
use thiserror::Error;

use crate::plan::{EmpreintePlan, EtapePlan};
use crate::suivi::IdTransaction;

/// Ce que l'équipement a pu devenir quand une transaction échoue.
///
/// ```
/// use nos_txn::erreurs::EffetSurEquipement;
///
/// assert_eq!(EffetSurEquipement::Incertain.etiquette(), "incertain");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EffetSurEquipement {
    /// La configuration en service (`running`) est certainement celle d'avant.
    Inchange,
    /// Une requête qui modifie `running` a été envoyée sans réponse exploitable (délai, coupure,
    /// réponse illisible) ou, en cible `running`, avec une `<rpc-error>` (application partielle
    /// possible en J1 car `error-option` n'est pas écrite) : `running` a pu changer ou non.
    Incertain,
    /// L'équipement a confirmé la modification (ou la relecture la montre) : `running` a changé.
    Modifie,
}

impl EffetSurEquipement {
    /// Valeur du champ de suivi `effet` : `inchange`, `incertain` ou `modifie`.
    ///
    /// ```
    /// use nos_txn::erreurs::EffetSurEquipement;
    ///
    /// assert_eq!(EffetSurEquipement::Modifie.etiquette(), "modifie");
    /// ```
    pub fn etiquette(&self) -> &'static str {
        match self {
            EffetSurEquipement::Inchange => "inchange",
            EffetSurEquipement::Incertain => "incertain",
            EffetSurEquipement::Modifie => "modifie",
        }
    }

    /// Effet d'un échec de l'étape d'indice `indice` de `etapes` avec l'erreur `source` (fonction
    /// pure). Le **point d'effet** est [`crate::plan::indice_point_effet`] (`ValiderCandidat`, ou `Editer` sur
    /// `running`). Règle, dans cet ordre :
    ///
    /// 1. pas de point d'effet, ou `indice` hors de `etapes` : `Inchange` ;
    /// 2. `indice` **après** le point d'effet : `Modifie`, quelle que soit la cause (un `unlock` qui
    ///    suit un `commit` réussi n'est jamais « inchangé ») ;
    /// 3. `indice` **avant** le point d'effet : `Inchange` (`running` n'est pas touché ; `candidate`
    ///    est nettoyé) ;
    /// 4. **au** point d'effet : `Inchange` si rien n'est parti (`CapaciteAbsente`, `OperationRefusee`,
    ///    `SessionFermee` comme cause) ou, pour `ValiderCandidat`, si la cause est une `<rpc-error>`
    ///    (`RFC6241-8.3.4.1-MUST-1` : `running` reste inchangé) ; sinon `Incertain` (délai, coupure,
    ///    réponse illisible ; `Editer` sur `running` avec `<rpc-error>`, application partielle
    ///    possible).
    ///
    /// ```no_run
    /// use nos_connect::erreurs::ErreurConnexion;
    /// use nos_data::arbre::IdDatastore::Candidate;
    /// use nos_txn::erreurs::EffetSurEquipement;
    /// use nos_txn::plan::EtapePlan::*;
    ///
    /// let etapes = [Verrouiller(Candidate), ControlerSynchro, Editer(Candidate), ValiderCandidat, Deverrouiller(Candidate)];
    /// // commit refusé par une <rpc-error> : running inchangé
    /// let rpc = ErreurConnexion::Rpc { equipement: "r1".to_owned(), erreurs: Vec::new() };
    /// assert_eq!(EffetSurEquipement::pour_echec(&etapes, 3, &rpc), EffetSurEquipement::Inchange);
    /// // unlock après le commit : modifié
    /// assert_eq!(EffetSurEquipement::pour_echec(&etapes, 4, &rpc), EffetSurEquipement::Modifie);
    /// ```
    pub fn pour_echec(
        etapes: &[EtapePlan],
        indice: usize,
        source: &ErreurConnexion,
    ) -> EffetSurEquipement {
        let Some(point_effet) = crate::plan::indice_point_effet(etapes) else {
            return EffetSurEquipement::Inchange;
        };
        if indice >= etapes.len() {
            return EffetSurEquipement::Inchange;
        }
        if indice > point_effet {
            return EffetSurEquipement::Modifie;
        }
        if indice < point_effet {
            return EffetSurEquipement::Inchange;
        }
        match source.cause() {
            ErreurConnexion::CapaciteAbsente { .. }
            | ErreurConnexion::OperationRefusee { .. }
            | ErreurConnexion::SessionFermee => EffetSurEquipement::Inchange,
            ErreurConnexion::Rpc { .. } if etapes[point_effet] == EtapePlan::ValiderCandidat => {
                EffetSurEquipement::Inchange
            }
            _ => EffetSurEquipement::Incertain,
        }
    }
}

/// Erreur du module M4 (`nos-txn`). Son `Debug` est **manuel** : les variantes qui portent une
/// différence (`HorsSynchro`, `VerificationEchouee`) n'affichent que le **nombre** de changements,
/// jamais les valeurs de configuration. Les appelants reconnaissent les variantes avec `matches!`.
///
/// ```
/// use nos_txn::erreurs::ErreurTxn;
///
/// let e = ErreurTxn::EmpreinteInvalide { texte: "zz".to_owned(), raison: "64 chiffres attendus".to_owned() };
/// assert!(e.to_string().contains("zz"));
/// ```
#[derive(Error)]
pub enum ErreurTxn {
    /// La config voulue viole le modèle (`valider`, portée `Config`) ; aucun plan n'est produit.
    /// Le rapport donne tous les chemins fautifs.
    #[error("configuration voulue refusée : {0}")]
    ValidationRefusee(RapportValidation),

    /// Le plan réel viole une règle de sécurité ; aucun message n'a été envoyé.
    #[error("plan bloqué par les règles de sécurité : {}", .regles.join(", "))]
    PlanBloque {
        /// Identifiants des règles bloquantes (sans valeur de configuration).
        regles: Vec<String>,
    },

    /// Le contrôle de sécurité n'a pas pu évaluer le plan.
    #[error("évaluation des règles impossible : {0}")]
    Regles(#[source] ErreurRegle),

    /// Le journal d'audit a refusé le commit ; aucun commit de configuration n'est écrit.
    #[error("audit du commit impossible : {0}")]
    Audit(#[source] Box<ErreurAudit>),

    /// Erreur de `nos-data` **avant tout contact avec l'équipement** (pas de `From` : après le point
    /// d'effet, voir `ApplicationNonVerifiee`) : schémas différents (`SchemaDifferent`), édition inapplicable
    /// (`appliquer_edition`), encodage impossible de `edit-config` (`AttributInvalide`, car
    /// `encoder_edition_xml` rend un `Result`), différence inapplicable.
    #[error("données : {0}")]
    Donnees(ErreurDonnees),

    /// `empreinte_attendue` (celle que l'utilisateur a vue) n'est pas celle du plan. Aucune connexion.
    #[error("empreinte du plan : attendue {attendue}, calculée {calculee}")]
    EmpreinteDifferente {
        /// Empreinte annoncée à l'utilisateur.
        attendue: EmpreintePlan,
        /// Empreinte du plan présenté à l'application.
        calculee: EmpreintePlan,
    },

    /// La copie gardée n'est plus à la version sur laquelle le plan a été calculé (nouvelle
    /// synchronisation, autre transaction). Aucune connexion. `NSO-TXN-HORSBANDE-01`.
    #[error(
        "équipement {equipement} : plan périmé (calculé sur la version {base}, la copie est à la version {})",
        texte_version(.actuelle)
    )]
    PlanPerime {
        /// Équipement du plan.
        equipement: IdEquipement,
        /// Version de base du plan.
        base: NumeroCommit,
        /// Version actuelle de la copie ; `None` si la copie n'existe plus.
        actuelle: Option<NumeroCommit>,
    },

    /// Une étape a échoué sur l'équipement. `etape` est le nom de l'étendue de suivi (constantes
    /// `ETENDUE_*` : `connexion`, `verrou`, `controle_synchro`, `envoi`, `validation`, `commit`) ;
    /// `source` garde les `<rpc-error>` ; `effet` dit si `running` a pu changer. La copie de config
    /// est **inchangée** dans tous les cas. `appliquer_plan` ne produit jamais `Modifie` ici (les
    /// échecs après le point d'effet sont des avertissements ou `ApplicationNonVerifiee`).
    ///
    /// Le texte dit, selon l'effet, `l'équipement est inchangé`, ou `l'état de l'équipement est
    /// inconnu : lancer check-sync`, ou `l'équipement a été modifié : lancer check-sync`.
    #[error("équipement {equipement} : échec à l'étape {etape} : {source} ; {}", conseil_effet(.effet))]
    EchecEquipement {
        /// Équipement concerné.
        equipement: IdEquipement,
        /// Étape en échec (nom de l'étendue de suivi).
        etape: String,
        /// Erreur de `nos-connect`.
        source: Box<ErreurConnexion>,
        /// Effet possible sur `running` ([`EffetSurEquipement::pour_echec`]).
        effet: EffetSurEquipement,
    },

    /// Les étapes ont réussi mais la relecture diffère de la config voulue. L'équipement **est
    /// modifié** ; la copie et l'historique sont inchangés. `difference` va de la config voulue vers
    /// la relecture (`+` : sur l'équipement seulement).
    #[error("équipement {equipement} : vérification échouée, la relecture diffère de la config voulue ({} changement(s)) ; l'équipement a été modifié, la copie est inchangée", .difference.changements().len())]
    VerificationEchouee {
        /// Équipement concerné.
        equipement: IdEquipement,
        /// Écart entre la config voulue et la relecture.
        difference: Difference,
    },

    /// Erreur du magasin avant tout contact avec l'équipement (lecture de la copie, auteur vide,
    /// schéma incompatible).
    #[error("stockage : {0}")]
    Stockage(#[source] ErreurStockage),

    /// Erreur de `nos-devices` avant tout contact avec l'équipement (identifiants absents, profil
    /// incompatible, inventaire illisible). Pas de `From` : construire avec `Box::new`.
    #[error("{0}")]
    Equipement(Box<ErreurEquipement>),

    /// Ajout du contrat WP106 (étape `ControlerSynchro`) : la lecture de l'équipement avant l'envoi
    /// diffère de la copie gardée (modification faite hors de l'outil, `NSO-TXN-HORSBANDE-01`). Rien
    /// n'a été envoyé ; le nettoyage habituel (`unlock`) a eu lieu. `difference` va de la copie vers
    /// l'équipement (`+` : sur l'équipement seulement). Remède : `sync-from`, puis recalculer le plan.
    #[error("équipement {equipement} : hors synchro, l'équipement diffère de la copie ({} changement(s)) ; rien n'a été envoyé, lancer sync-from puis recalculer le plan", .difference.changements().len())]
    HorsSynchro {
        /// Équipement concerné.
        equipement: IdEquipement,
        /// Écart entre la copie et la lecture de l'équipement.
        difference: Difference,
    },

    /// Ajout du contrat WP106 (marqueur d'intention) : une transaction précédente sur cet équipement
    /// est à résoudre (début sans fin, ou échec `incertain` / `modifie` : voir
    /// `transactions_inachevees`). Aucune connexion. Remède : `check-sync`, puis `sync-from` (qui la
    /// clôt explicitement) ou `equipement <id> acquitter`.
    #[error(
        "équipement {equipement} : la transaction {transaction} (commit {commit}) n'est pas close ; lancer check-sync puis sync-from"
    )]
    TransactionInachevee {
        /// Équipement concerné.
        equipement: IdEquipement,
        /// Transaction non close.
        transaction: IdTransaction,
        /// Commit de son marqueur de début.
        commit: NumeroCommit,
    },

    /// L'équipement n'est pas dans l'inventaire.
    #[error("équipement {equipement} : inconnu de l'inventaire")]
    EquipementInconnu {
        /// Nom demandé.
        equipement: IdEquipement,
    },

    /// L'équipement n'a pas de copie gardée : faire d'abord `sync-from`.
    #[error("équipement {equipement} : aucune copie de configuration, synchroniser d'abord")]
    EquipementNonSynchronise {
        /// Équipement concerné.
        equipement: IdEquipement,
    },

    /// Ajout du contrat WP106 : le plan est celui d'un autre équipement que `eq`. Aucune connexion.
    #[error("le plan est celui de l'équipement {plan}, pas de {fourni}")]
    EquipementDifferent {
        /// Équipement du plan.
        plan: IdEquipement,
        /// Équipement fourni à `appliquer_plan`.
        fourni: IdEquipement,
    },

    /// Ajout du contrat WP106 : l'équipement a confirmé les étapes (au moins `commit`, ou
    /// `edit-config` en cible `running`) mais la relecture a échoué (connexion coupée, XML illisible,
    /// élément hors schéma). L'équipement **est modifié**, non vérifié ; la copie est inchangée.
    #[error("équipement {equipement} : modification appliquée mais non vérifiée : {source}")]
    ApplicationNonVerifiee {
        /// Équipement concerné.
        equipement: IdEquipement,
        /// Erreur de la relecture.
        source: Box<ErreurEquipement>,
    },

    /// Ajout du contrat WP106 : l'équipement est modifié **et** vérifié, mais le magasin a refusé le
    /// commit (`BaseObsolete` si une autre écriture est passée, `Moteur` « à rouvrir », disque plein…).
    /// La copie n'a pas pris le changement (voir [`ErreurTxn::copie_certainement_inchangee`]).
    #[error(
        "équipement {equipement} : modification appliquée et vérifiée sur l'équipement, mais la copie n'a pas été enregistrée (base {base}) : {source}"
    )]
    CopieNonEnregistree {
        /// Équipement concerné.
        equipement: IdEquipement,
        /// Version de base du plan.
        base: NumeroCommit,
        /// Erreur du magasin.
        source: Box<ErreurStockage>,
    },

    /// Ajout du contrat WP106 : texte d'empreinte mal formé (`FromStr` de `EmpreintePlan`).
    #[error("empreinte {texte:?} invalide : {raison}")]
    EmpreinteInvalide {
        /// Texte reçu.
        texte: String,
        /// Règle non respectée.
        raison: String,
    },

    /// Ajout du contrat WP106 : texte d'identifiant de transaction mal formé.
    #[error("identifiant de transaction {texte:?} invalide : {raison}")]
    IdentifiantInvalide {
        /// Texte reçu.
        texte: String,
        /// Règle non respectée.
        raison: String,
    },

    // ------------------------------------------------------------------------------------------
    // Variantes ajoutées par le contrat J2 (WP203) : transactions sur plusieurs équipements,
    // verrous fins, commit confirmé. Elles sont à la **fin** de l'énumération (J1 intact).
    // ------------------------------------------------------------------------------------------
    /// J2 : le verrou fin d'un équipement n'a pas été obtenu dans le délai
    /// (`GestionnaireVerrous::acquerir`). Nomme l'équipement qui bloque, la transaction qui le
    /// **détient** (s'il est tenu) et la transaction **devant** dans la file d'attente (si la demande
    /// attend derrière une autre). Aucune connexion, aucun commit : `Inchange`. Remède : relancer plus
    /// tard.
    #[error(
        "équipement {equipement} : verrou non obtenu en {} ms (détenteur : {}, devant dans la file : {}) ; rien n'a été envoyé, relancer plus tard",
        .delai.as_millis(),
        texte_transaction(.detenteur),
        texte_transaction(.devant)
    )]
    VerrouNonObtenu {
        /// Équipement dont le verrou est refusé (le premier, dans l'ordre des noms, qui bloque).
        equipement: IdEquipement,
        /// Transaction qui tient ce verrou, s'il est tenu.
        detenteur: Option<IdTransaction>,
        /// Première transaction en attente devant cette demande pour ce verrou, s'il y en a une.
        devant: Option<IdTransaction>,
        /// Délai attendu avant l'abandon (zéro : essai immédiat).
        delai: Duration,
    },

    /// J2 : le propriétaire demande un verrou qu'il tient déjà. Les verrous ne sont pas ré-entrants
    /// (une attente de soi-même serait un interblocage) : refus **immédiat**. Erreur de programmation
    /// de l'appelant ; `Inchange`.
    #[error(
        "équipement {equipement} : la transaction {proprietaire} tient déjà ce verrou (les verrous ne sont pas ré-entrants)"
    )]
    VerrouDejaTenu {
        /// Équipement dont le verrou est déjà tenu par le même propriétaire.
        equipement: IdEquipement,
        /// Propriétaire (la transaction qui redemande).
        proprietaire: IdTransaction,
    },

    /// J2 : la version de la copie d'un équipement n'est plus celle sur laquelle le plan a été
    /// calculé (une autre transaction a écrit entre-temps). Détecté **sous verrou, avant tout envoi**
    /// (`NSO-TXN-CONCURRENCE-02`). `branches` nomme les chemins qui ont changé entre `base` et
    /// `actuelle` (`branches_differentes` de M3, WP202) ; vide si la différence n'a pas pu être
    /// calculée. Pas de nouvel essai automatique en J2. `Inchange`.
    #[error(
        "équipement {equipement} : conflit, la copie est passée de la version {base} à la version {} ({} branche(s) changée(s)) ; rien n'a été envoyé, recalculer le plan",
        texte_version(.actuelle),
        .branches.len()
    )]
    ConflitTransaction {
        /// Équipement en conflit (le premier dans l'ordre des noms).
        equipement: IdEquipement,
        /// Version de base du plan.
        base: NumeroCommit,
        /// Version actuelle de la copie ; `None` si la copie n'existe plus.
        actuelle: Option<NumeroCommit>,
        /// Chemins qui ont changé entre les deux versions, triés.
        branches: Vec<CheminDonnees>,
    },

    /// J2 : la transaction a échoué **et** le retour à l'état d'avant n'a pas pu être vérifié pour
    /// certains équipements (reconnexion impossible, `cancel-commit` sans réponse, restauration
    /// refusée). Seule exception à « tout ou rien » : ces équipements restent « à résoudre »
    /// (marqueur de début ouvert) jusqu'à `transaction reprendre`, `equipement <id> sync-from` ou
    /// `equipement <id> acquitter`. `cause` est l'erreur qui a déclenché l'abandon. Effet :
    /// `Incertain`.
    #[error(
        "transaction {transaction} abandonnée, mais l'état de {} n'est pas sûr : lancer transaction reprendre ou equipement <id> sync-from (cause de l'abandon : {cause})",
        texte_equipements(.equipements)
    )]
    AbandonIncomplet {
        /// Transaction abandonnée.
        transaction: IdTransaction,
        /// Équipements dont l'état n'est pas sûr, triés.
        equipements: Vec<IdEquipement>,
        /// Erreur qui a provoqué l'abandon.
        cause: Box<ErreurTxn>,
    },

    /// J2 : `--confirme` demandé pour des équipements qui ne savent pas garder un commit confirmé
    /// **après la fin de la session** (`:confirmed-commit:1.1`, donc `persist`, absent : pas de
    /// `candidate`, ou seulement `1.0`). Refusé **avant toute connexion**. `Inchange`.
    #[error(
        "équipement(s) {} : commit confirmé persistant (:confirmed-commit:1.1) non annoncé ; rien n'a été envoyé",
        texte_equipements(.equipements)
    )]
    ConfirmationNonSupportee {
        /// Équipements incapables, triés.
        equipements: Vec<IdEquipement>,
    },

    /// J2 : aucune confirmation en attente ne porte cet identifiant (inconnue, déjà confirmée,
    /// annulée ou déjà constatée expirée), ou aucune n'existe (`transaction` absent). Rien n'est
    /// envoyé.
    #[error("{}", texte_confirmation_inconnue(.transaction))]
    ConfirmationInconnue {
        /// Identifiant demandé, s'il a été donné.
        transaction: Option<IdTransaction>,
    },

    /// J2 : plusieurs confirmations sont en attente et aucun identifiant n'a été donné. Rien n'est
    /// envoyé.
    #[error(
        "plusieurs confirmations en attente ({}) : donner l'identifiant de la transaction",
        texte_transactions(.en_attente)
    )]
    ConfirmationAmbigue {
        /// Les transactions en attente, de la plus proche à la plus lointaine échéance.
        en_attente: Vec<IdTransaction>,
    },

    /// J2 : l'échéance de la confirmation est passée ; les équipements sont revenus (ou vont
    /// revenir) seuls (`RFC6241-8.4.1-MUST-1`). Rien n'est envoyé : lancer `transaction reprendre`
    /// pour le constater et clore.
    #[error(
        "transaction {transaction} : la confirmation a expiré (échéance {jusqu_a} ms UTC) ; lancer transaction reprendre"
    )]
    ConfirmationExpiree {
        /// Transaction concernée.
        transaction: IdTransaction,
        /// Échéance enregistrée, en millisecondes Unix UTC.
        jusqu_a: Horodatage,
    },

    /// J2 : le jeton `persist` / `persist-id` est refusé : forme invalide (hors `[A-Za-z0-9._-]`, vide
    /// ou de plus de 64 caractères) ou différent de celui de la transaction en attente. Le jeton n'est
    /// **pas recopié** dans le message. Rien n'est envoyé ; l'attente reste valable.
    #[error("jeton de confirmation refusé : {raison}")]
    JetonInvalide {
        /// Transaction visée, si elle est connue.
        transaction: Option<IdTransaction>,
        /// Règle non respectée, sans la valeur du jeton.
        raison: String,
    },

    /// J2 : la même transaction contient deux modifications pour le même équipement
    /// (`Transaction::modifier`). Rien n'est calculé.
    #[error(
        "équipement {equipement} : déjà modifié dans cette transaction (une seule modification par équipement)"
    )]
    EquipementDejaModifie {
        /// Équipement donné deux fois.
        equipement: IdEquipement,
    },

    /// J2 : la transaction ne contient aucune modification. Rien n'est calculé ni écrit.
    #[error("transaction vide : aucune modification d'équipement")]
    TransactionVide,

    /// J2 : réglages de transaction incohérents (`ReglagesTransaction::verifier`). Rien n'est envoyé.
    #[error("réglages de transaction invalides : {champ} : {raison}")]
    ReglagesInvalides {
        /// Champ fautif.
        champ: String,
        /// Règle non respectée.
        raison: String,
    },

    /// J2 : la config voulue d'**un équipement d'une transaction** viole le modèle (`valider_complet`,
    /// temps 1 de `planifier`). Contrairement à `ValidationRefusee` de J1 (variante à un champ, que des tests
    /// verrouillés de J1 construisent et qu'on ne change donc pas), celle-ci **nomme l'équipement**.
    /// Aucune connexion, aucun commit. Effet `Inchange` ; code 7.
    #[error("équipement {equipement} : configuration voulue refusée : {rapport}")]
    ValidationRefuseeEquipement {
        /// Équipement dont la config voulue est refusée (le premier dans l'ordre des noms).
        equipement: IdEquipement,
        /// Toutes les violations de cet équipement.
        rapport: RapportValidation,
    },

    /// J2 (reprise) : après le retour automatique, la config relue de l'équipement diffère **à la fois**
    /// de la copie et de la cible de la transaction (hachage `cible` du marqueur de début) : un changement
    /// **manuel** a eu lieu après l'arrêt. La reprise **refuse de l'écraser** sauf option explicite
    /// (`--ecraser`). `difference` va de la copie vers la relecture ; le marqueur reste ouvert. Effet :
    /// `Incertain`.
    #[error(
        "équipement {equipement} : changement manuel détecté après l'arrêt ({} changement(s) par rapport à la copie) ; rien n'a été écrasé, relancer transaction reprendre --ecraser pour revenir à la copie",
        .difference.changements().len()
    )]
    ChangementManuelDetecte {
        /// Équipement concerné.
        equipement: IdEquipement,
        /// Écart entre la copie et la relecture.
        difference: Difference,
    },
}

/// Erreurs propres aux opérations de file J8. Elles restent séparées de [`ErreurTxn`] afin que
/// l'ajout de commandes de file ne casse pas les `match` exhaustifs des consommateurs de M4.
/// Les erreurs issues du chemin transactionnel existant sont conservées dans [`Self::Transaction`].
#[derive(Error)]
pub enum ErreurFileCommits {
    /// Un numéro de file ne désigne aucun élément.
    #[error("élément de file {id} inconnu")]
    ElementInconnu {
        /// Identifiant recherché.
        id: crate::file_commits::IdElement,
    },
    /// L'élément est verrouillé et ne peut pas être repris.
    #[error("élément de file {id} verrouillé")]
    ElementVerrouille {
        /// Identifiant de l'élément.
        id: crate::file_commits::IdElement,
        /// Cause du verrou.
        raison: String,
    },
    /// L'élément ne peut pas être modifié pendant son envoi.
    #[error("élément de file {id} en cours d'envoi")]
    ElementEnCours {
        /// Identifiant de l'élément.
        id: crate::file_commits::IdElement,
    },
    /// Un envoi a échoué pour l'équipement indiqué.
    #[error("élément de file : envoi vers {equipement} échoué")]
    EnvoiEchoue {
        /// Équipement ciblé.
        equipement: IdEquipement,
        /// Étape et cause, sans donnée de configuration.
        raison: String,
    },
    /// Le retour d'un élément terminé n'a pas pu être préparé.
    #[error("élément de file {id} : retour arrière impossible pour {} équipement(s)", .equipements.len())]
    RetourFileEchoue {
        /// Identifiant à inverser.
        id: crate::file_commits::IdElement,
        /// Équipements en échec.
        equipements: Vec<IdEquipement>,
    },
    /// Le délai d'attente est expiré ; l'élément peut continuer en arrière-plan.
    #[error("élément de file {id} : délai d'attente dépassé")]
    DelaiDepasse {
        /// Identifiant attendu.
        id: crate::file_commits::IdElement,
    },
    /// L'état persistant de la file est incohérent ou illisible.
    #[error("file des commits corrompue")]
    FileCorrompue {
        /// Cause courte, sans données sensibles.
        raison: String,
    },
    /// Erreur du chemin transactionnel M4 existant.
    #[error("transaction : échec du traitement")]
    Transaction(#[source] Box<ErreurTxn>),
    /// Capacité active dépassée ; aucun octet n'a été écrit et aucun envoi n'a commencé.
    #[error("file des commits pleine : capacité d'admission dépassée")]
    FilePleine {
        /// Éléments actifs observés.
        elements: usize,
        /// Limite d'éléments actifs.
        limite_elements: usize,
        /// Octets actifs observés.
        octets: usize,
        /// Limite d'octets actifs.
        limite_octets: usize,
    },
    /// Réglage nul ou échéance non représentable par l'horloge.
    #[error("réglages de la file invalides")]
    ReglagesInvalides,
}

impl std::fmt::Debug for ErreurFileCommits {
    /// Rend uniquement les variantes et identifiants, jamais une cause distante ou une charge.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ElementInconnu { id } => f.debug_tuple("ElementInconnu").field(id).finish(),
            Self::ElementVerrouille { id, .. } => {
                f.debug_tuple("ElementVerrouille").field(id).finish()
            }
            Self::ElementEnCours { id } => f.debug_tuple("ElementEnCours").field(id).finish(),
            Self::EnvoiEchoue { equipement, .. } => {
                f.debug_tuple("EnvoiEchoue").field(equipement).finish()
            }
            Self::RetourFileEchoue { id, equipements } => f
                .debug_struct("RetourFileEchoue")
                .field("id", id)
                .field("equipements", equipements)
                .finish(),
            Self::DelaiDepasse { id } => f.debug_tuple("DelaiDepasse").field(id).finish(),
            Self::FileCorrompue { .. } => f.write_str("FileCorrompue([cause expurgée])"),
            Self::Transaction(_) => f.write_str("Transaction([détails expurgés])"),
            Self::FilePleine {
                elements,
                limite_elements,
                octets,
                limite_octets,
            } => f
                .debug_struct("FilePleine")
                .field("elements", elements)
                .field("limite_elements", limite_elements)
                .field("octets", octets)
                .field("limite_octets", limite_octets)
                .finish(),
            Self::ReglagesInvalides => f.write_str("ReglagesInvalides"),
        }
    }
}

impl std::fmt::Debug for ErreurTxn {
    /// Comme un `Debug` dérivé, sauf `HorsSynchro` et `VerificationEchouee` : `changements` (un
    /// nombre) à la place de la différence, qui contient des valeurs de configuration.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ErreurTxn::ValidationRefusee(r) => f.debug_tuple("ValidationRefusee").field(r).finish(),
            ErreurTxn::PlanBloque { regles } => f
                .debug_struct("PlanBloque")
                .field("regles", regles)
                .finish(),
            ErreurTxn::Regles(e) => f.debug_tuple("Regles").field(e).finish(),
            ErreurTxn::Audit(e) => f.debug_tuple("Audit").field(e).finish(),
            ErreurTxn::Donnees(e) => f.debug_tuple("Donnees").field(e).finish(),
            ErreurTxn::EmpreinteDifferente { attendue, calculee } => f
                .debug_struct("EmpreinteDifferente")
                .field("attendue", attendue)
                .field("calculee", calculee)
                .finish(),
            ErreurTxn::PlanPerime {
                equipement,
                base,
                actuelle,
            } => f
                .debug_struct("PlanPerime")
                .field("equipement", equipement)
                .field("base", base)
                .field("actuelle", actuelle)
                .finish(),
            ErreurTxn::EchecEquipement {
                equipement,
                etape,
                source,
                effet,
            } => f
                .debug_struct("EchecEquipement")
                .field("equipement", equipement)
                .field("etape", etape)
                .field("source", source)
                .field("effet", effet)
                .finish(),
            ErreurTxn::VerificationEchouee {
                equipement,
                difference,
            } => f
                .debug_struct("VerificationEchouee")
                .field("equipement", equipement)
                .field("changements", &difference.changements().len())
                .finish(),
            ErreurTxn::Stockage(e) => f.debug_tuple("Stockage").field(e).finish(),
            ErreurTxn::Equipement(e) => f.debug_tuple("Equipement").field(e).finish(),
            ErreurTxn::EquipementInconnu { equipement } => f
                .debug_struct("EquipementInconnu")
                .field("equipement", equipement)
                .finish(),
            ErreurTxn::EquipementNonSynchronise { equipement } => f
                .debug_struct("EquipementNonSynchronise")
                .field("equipement", equipement)
                .finish(),
            ErreurTxn::HorsSynchro {
                equipement,
                difference,
            } => f
                .debug_struct("HorsSynchro")
                .field("equipement", equipement)
                .field("changements", &difference.changements().len())
                .finish(),
            ErreurTxn::TransactionInachevee {
                equipement,
                transaction,
                commit,
            } => f
                .debug_struct("TransactionInachevee")
                .field("equipement", equipement)
                .field("transaction", transaction)
                .field("commit", commit)
                .finish(),
            ErreurTxn::EquipementDifferent { plan, fourni } => f
                .debug_struct("EquipementDifferent")
                .field("plan", plan)
                .field("fourni", fourni)
                .finish(),
            ErreurTxn::ApplicationNonVerifiee { equipement, source } => f
                .debug_struct("ApplicationNonVerifiee")
                .field("equipement", equipement)
                .field("source", source)
                .finish(),
            ErreurTxn::CopieNonEnregistree {
                equipement,
                base,
                source,
            } => f
                .debug_struct("CopieNonEnregistree")
                .field("equipement", equipement)
                .field("base", base)
                .field("source", source)
                .finish(),
            ErreurTxn::EmpreinteInvalide { texte, raison } => f
                .debug_struct("EmpreinteInvalide")
                .field("texte", texte)
                .field("raison", raison)
                .finish(),
            ErreurTxn::IdentifiantInvalide { texte, raison } => f
                .debug_struct("IdentifiantInvalide")
                .field("texte", texte)
                .field("raison", raison)
                .finish(),
            ErreurTxn::VerrouNonObtenu {
                equipement,
                detenteur,
                devant,
                delai,
            } => f
                .debug_struct("VerrouNonObtenu")
                .field("equipement", equipement)
                .field("detenteur", detenteur)
                .field("devant", devant)
                .field("delai", delai)
                .finish(),
            ErreurTxn::VerrouDejaTenu {
                equipement,
                proprietaire,
            } => f
                .debug_struct("VerrouDejaTenu")
                .field("equipement", equipement)
                .field("proprietaire", proprietaire)
                .finish(),
            ErreurTxn::ConflitTransaction {
                equipement,
                base,
                actuelle,
                branches,
            } => f
                .debug_struct("ConflitTransaction")
                .field("equipement", equipement)
                .field("base", base)
                .field("actuelle", actuelle)
                .field("branches", &branches.len())
                .finish(),
            ErreurTxn::AbandonIncomplet {
                transaction,
                equipements,
                cause,
            } => f
                .debug_struct("AbandonIncomplet")
                .field("transaction", transaction)
                .field("equipements", equipements)
                .field("cause", cause)
                .finish(),
            ErreurTxn::ConfirmationNonSupportee { equipements } => f
                .debug_struct("ConfirmationNonSupportee")
                .field("equipements", equipements)
                .finish(),
            ErreurTxn::ConfirmationInconnue { transaction } => f
                .debug_struct("ConfirmationInconnue")
                .field("transaction", transaction)
                .finish(),
            ErreurTxn::ConfirmationAmbigue { en_attente } => f
                .debug_struct("ConfirmationAmbigue")
                .field("en_attente", en_attente)
                .finish(),
            ErreurTxn::ConfirmationExpiree {
                transaction,
                jusqu_a,
            } => f
                .debug_struct("ConfirmationExpiree")
                .field("transaction", transaction)
                .field("jusqu_a", jusqu_a)
                .finish(),
            // Le jeton n'est jamais écrit : seulement la transaction et la règle.
            ErreurTxn::JetonInvalide {
                transaction,
                raison,
            } => f
                .debug_struct("JetonInvalide")
                .field("transaction", transaction)
                .field("raison", raison)
                .finish(),
            ErreurTxn::EquipementDejaModifie { equipement } => f
                .debug_struct("EquipementDejaModifie")
                .field("equipement", equipement)
                .finish(),
            ErreurTxn::TransactionVide => f.write_str("TransactionVide"),
            ErreurTxn::ReglagesInvalides { champ, raison } => f
                .debug_struct("ReglagesInvalides")
                .field("champ", champ)
                .field("raison", raison)
                .finish(),
            ErreurTxn::ValidationRefuseeEquipement {
                equipement,
                rapport,
            } => f
                .debug_struct("ValidationRefuseeEquipement")
                .field("equipement", equipement)
                .field("rapport", rapport)
                .finish(),
            ErreurTxn::ChangementManuelDetecte {
                equipement,
                difference,
            } => f
                .debug_struct("ChangementManuelDetecte")
                .field("equipement", equipement)
                .field("changements", &difference.changements().len())
                .finish(),
        }
    }
}

fn conseil_effet(effet: &EffetSurEquipement) -> &'static str {
    match effet {
        EffetSurEquipement::Inchange => "l'équipement est inchangé",
        EffetSurEquipement::Incertain => "l'état de l'équipement est inconnu : lancer check-sync",
        EffetSurEquipement::Modifie => "l'équipement a été modifié : lancer check-sync",
    }
}

fn texte_version(v: &Option<NumeroCommit>) -> String {
    match v {
        Some(n) => n.to_string(),
        None => "aucune".to_owned(),
    }
}

fn texte_transaction(t: &Option<IdTransaction>) -> String {
    match t {
        Some(id) => id.to_string(),
        None => "aucun".to_owned(),
    }
}

fn texte_transactions(ts: &[IdTransaction]) -> String {
    ts.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

fn texte_equipements(es: &[IdEquipement]) -> String {
    es.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

fn texte_confirmation_inconnue(t: &Option<IdTransaction>) -> String {
    match t {
        Some(id) => format!("transaction {id} : aucune confirmation en attente de cet identifiant"),
        None => "aucune confirmation en attente".to_owned(),
    }
}

impl ErreurTxn {
    /// Ce que l'équipement a pu devenir (colonne « Effet » du tableau du module) : `Inchange` pour
    /// toutes les variantes d'avant contact (dont `HorsSynchro` et `TransactionInachevee`) ; le champ
    /// `effet` pour `EchecEquipement` ; `Modifie` pour
    /// `VerificationEchouee`, `ApplicationNonVerifiee` et `CopieNonEnregistree`.
    ///
    /// ```
    /// use nos_txn::erreurs::{EffetSurEquipement, ErreurTxn};
    /// use nos_store::moteur::{IdEquipement, NumeroCommit};
    ///
    /// # fn exemple() -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let e = ErreurTxn::PlanPerime {
    ///     equipement: IdEquipement::nouveau("r1")?,
    ///     base: NumeroCommit(3),
    ///     actuelle: Some(NumeroCommit(4)),
    /// };
    /// assert_eq!(e.effet_sur_equipement(), EffetSurEquipement::Inchange);
    /// # Ok(()) }
    /// ```
    pub fn effet_sur_equipement(&self) -> EffetSurEquipement {
        match self {
            ErreurTxn::ValidationRefusee(_)
            | ErreurTxn::PlanBloque { .. }
            | ErreurTxn::Regles(_)
            | ErreurTxn::Donnees(_)
            | ErreurTxn::EmpreinteDifferente { .. }
            | ErreurTxn::PlanPerime { .. }
            | ErreurTxn::Stockage(_)
            | ErreurTxn::Equipement(_)
            | ErreurTxn::HorsSynchro { .. }
            | ErreurTxn::TransactionInachevee { .. }
            | ErreurTxn::EquipementInconnu { .. }
            | ErreurTxn::EquipementNonSynchronise { .. }
            | ErreurTxn::EquipementDifferent { .. }
            | ErreurTxn::EmpreinteInvalide { .. }
            | ErreurTxn::IdentifiantInvalide { .. }
            | ErreurTxn::VerrouNonObtenu { .. }
            | ErreurTxn::VerrouDejaTenu { .. }
            | ErreurTxn::ConflitTransaction { .. }
            | ErreurTxn::ConfirmationNonSupportee { .. }
            | ErreurTxn::ConfirmationInconnue { .. }
            | ErreurTxn::ConfirmationAmbigue { .. }
            | ErreurTxn::ConfirmationExpiree { .. }
            | ErreurTxn::JetonInvalide { .. }
            | ErreurTxn::EquipementDejaModifie { .. }
            | ErreurTxn::TransactionVide
            | ErreurTxn::ValidationRefuseeEquipement { .. }
            | ErreurTxn::ReglagesInvalides { .. } => EffetSurEquipement::Inchange,
            ErreurTxn::AbandonIncomplet { .. } | ErreurTxn::ChangementManuelDetecte { .. } => {
                EffetSurEquipement::Incertain
            }
            ErreurTxn::EchecEquipement { effet, .. } => *effet,
            ErreurTxn::VerificationEchouee { .. }
            | ErreurTxn::ApplicationNonVerifiee { .. }
            | ErreurTxn::CopieNonEnregistree { .. }
            | ErreurTxn::Audit(_) => EffetSurEquipement::Modifie,
        }
    }

    /// `true` si la copie gardée est **certainement** celle d'avant la transaction : toutes les
    /// variantes sauf `CopieNonEnregistree` dont la cause est `Io`, `Moteur`, `Corrompu` ou
    /// `EspaceInsuffisant` (le commit a pu devenir durable juste avant l'erreur ; après réouverture
    /// du magasin, la copie est soit l'ancienne soit la nouvelle, jamais un état intermédiaire).
    /// `BaseObsolete`, `EquipementInconnu`, `Donnees`, `SchemaIncompatible`, `IdentifiantInvalide` et
    /// les autres refus avant écriture donnent `true`.
    ///
    /// ```
    /// use nos_txn::erreurs::ErreurTxn;
    ///
    /// # fn exemple(e: &ErreurTxn) {
    /// if !e.copie_certainement_inchangee() {
    ///     println!("rouvrir le magasin puis relire la copie");
    /// }
    /// # }
    /// ```
    pub fn copie_certainement_inchangee(&self) -> bool {
        match self {
            ErreurTxn::CopieNonEnregistree { source, .. } => !matches!(
                source.as_ref(),
                ErreurStockage::Io { .. }
                    | ErreurStockage::Moteur { .. }
                    | ErreurStockage::Corrompu { .. }
                    | ErreurStockage::EspaceInsuffisant { .. }
            ),
            _ => true,
        }
    }

    /// `error-tag` de la première `<rpc-error>` de sévérité `error` portée par l'erreur (cause d'un
    /// `EchecEquipement`, `Rpc` sous l'enveloppe `Operation` comprise) ; `None` sinon. C'est la valeur
    /// du champ de suivi `error_tag`.
    ///
    /// ```
    /// use nos_txn::erreurs::ErreurTxn;
    ///
    /// # fn exemple(e: &ErreurTxn) {
    /// assert!(e.etiquette_rpc().is_none() || e.to_string().contains("rpc"));
    /// # }
    /// ```
    pub fn etiquette_rpc(&self) -> Option<&str> {
        match self {
            ErreurTxn::EchecEquipement { source, .. } => match source.cause() {
                ErreurConnexion::Rpc { erreurs, .. } => erreurs
                    .iter()
                    .find(|e| e.severite == nos_connect::erreurs::SeveriteRpc::Error)
                    .map(|e| e.etiquette.comme_texte()),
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
/// use nos_txn::erreurs::ErreurRegle;
///
/// let e = ErreurRegle::RegleDupliquee { regle: "aaa-protege".to_owned() };
/// assert_eq!(e.to_string(), "règle aaa-protege définie deux fois");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ErreurRegle {
    /// Motif ou définition invalide ; le jeu n'est pas chargé.
    #[error("règle {regle} : expression invalide ({raison})")]
    ExpressionInvalide {
        /// Règle fautive.
        regle: String,
        /// Ce qui ne va pas.
        raison: String,
    },
    /// Un équipement du plan n'a pas de contexte.
    #[error("équipement {equipement} : contexte de règles absent")]
    ContexteAbsent {
        /// Équipement sans contexte.
        equipement: IdEquipement,
    },
    /// Deux règles portent le même nom.
    #[error("règle {regle} définie deux fois")]
    RegleDupliquee {
        /// Nom en double.
        regle: String,
    },
    /// Règle citée (dérogation) mais absente du jeu.
    #[error("règle {regle} inconnue")]
    RegleInconnue {
        /// Nom cité.
        regle: String,
    },
    /// Justification de dérogation vide, trop longue ou avec un caractère interdit.
    #[error("dérogation : justification absente ou invalide")]
    JustificationAbsente,
    /// L'auteur du plan tente de lever lui-même son blocage.
    #[error("l'auteur du plan ne peut pas déroger à son propre blocage")]
    AuteurPlanDerogationInterdite,
    /// L'acteur n'a pas le droit demandé.
    #[error("utilisateur {utilisateur} : droit {droit} absent")]
    DroitsInsuffisants {
        /// Utilisateur.
        utilisateur: String,
        /// Droit demandé.
        droit: String,
    },
    /// Dérogation qui ne vise pas ce plan (empreinte) ou incohérente.
    #[error("dérogation à {regle} invalide : {raison}")]
    DerogationInvalide {
        /// Règle visée.
        regle: String,
        /// Ce qui ne va pas.
        raison: String,
    },
    /// Trop de règles dans le jeu.
    #[error("{nombre} règles : au plus {max}")]
    TropDeRegles {
        /// Nombre donné.
        nombre: usize,
        /// Maximum.
        max: usize,
    },
}

/// Erreur d'un déploiement par vagues (J7, contrat WP701 §5.5 ; corps WP718).
///
/// Ne dérive que `Debug` (elle porte des erreurs de M3 et M4).
///
/// ```
/// use nos_txn::erreurs::ErreurVagues;
///
/// let e = ErreurVagues::Annule { vague: 2 };
/// assert_eq!(e.to_string(), "déploiement annulé pendant la vague 2");
/// ```
#[derive(Debug, Error)]
pub enum ErreurVagues {
    /// Stratégie ou option hors bornes ; rien n'est envoyé.
    #[error("stratégie de vagues invalide : {champ} : {raison}")]
    StrategieInvalide {
        /// Champ fautif.
        champ: String,
        /// Règle non respectée.
        raison: String,
    },
    /// Équipement d'un groupe absent de la cible.
    #[error("équipement {equipement} : absent de la cible du déploiement")]
    CibleInconnue {
        /// Équipement inconnu.
        equipement: IdEquipement,
    },
    /// L'application d'une vague échoue (après retour selon la politique).
    #[error("vague {vague} : application impossible : {source}")]
    Application {
        /// Numéro de vague.
        vague: usize,
        /// Erreur de M4.
        #[source]
        source: Box<ErreurTxn>,
    },
    /// Contrôle de santé négatif ; le retour a réussi.
    #[error(
        "vague {vague} : contrôle de santé négatif ({}) ; retour effectué",
        texte_equipements(.equipements)
    )]
    SanteEchec {
        /// Numéro de vague.
        vague: usize,
        /// Équipements malades, triés.
        equipements: Vec<IdEquipement>,
    },
    /// Le retour d'une vague a échoué sur M4.
    #[error("vague {vague} : retour arrière impossible : {source}")]
    RetourArriere {
        /// Numéro de vague.
        vague: usize,
        /// Erreur de M4.
        #[source]
        source: Box<ErreurTxn>,
    },
    /// Erreur critique : des équipements n'ont pas pu être ramenés à l'état initial.
    #[error(
        "ALERTE : retour arrière échoué sur {} ; intervention requise",
        texte_equipements(.equipements)
    )]
    RetourEchoue {
        /// Équipements dans un état inconnu, triés.
        equipements: Vec<IdEquipement>,
    },
    /// Le plan inverse encodé dépasse le plafond contractuel ; aucun message réseau n'a été envoyé.
    #[error("plan inverse trop grand ({taille_octets} octets, maximum {maximum})")]
    PlanInverseTropGrand {
        /// Taille totale calculée sans allocation de copie.
        taille_octets: usize,
        /// Plafond par vague.
        maximum: usize,
    },
    /// L'état du déploiement n'a pas pu être persisté ; rien n'est envoyé pour cette étape.
    #[error("persistance de l'état du déploiement impossible : {0}")]
    Persistance(#[source] Box<ErreurStockage>),
    /// Une règle de sécurité bloque le plan d'une vague.
    #[error("vague {vague} : plan bloqué par les règles {}", .regles.join(", "))]
    Regle {
        /// Numéro de vague.
        vague: usize,
        /// Règles en cause.
        regles: Vec<String>,
    },
    /// L'opérateur a annulé le déploiement.
    #[error("déploiement annulé pendant la vague {vague}")]
    Annule {
        /// Vague en cours.
        vague: usize,
    },
    /// Le moteur de règles a échoué (contexte absent…).
    #[error("règles : {0}")]
    Regles(#[source] ErreurRegle),
    /// L'audit n'a pas pu être écrit (échec fermé).
    #[error("audit impossible : {0}")]
    Audit(#[source] Box<ErreurAudit>),
    /// Le rejeu du plan inverse après arrêt n'a restauré qu'une partie des équipements.
    #[error("reprise partielle du déploiement ; état à examiner pour {} équipements", .equipements.len())]
    ReprisePartielle {
        /// Équipements qui n'ont pas été restaurés avec certitude.
        equipements: Vec<IdEquipement>,
    },
}

/// Erreur du parcours de propositions (J7, contrat WP701 §6.3 ; corps WP720).
///
/// ```
/// use nos_txn::erreurs::ErreurProposition;
///
/// let e = ErreurProposition::AutoApprobationInterdite;
/// assert_eq!(e.to_string(), "l'auteur d'une proposition ne peut pas l'approuver");
/// ```
#[derive(Debug, Error)]
pub enum ErreurProposition {
    /// Contenu vide ou incohérent.
    #[error("proposition invalide : {raison}")]
    PlanInvalide {
        /// Ce qui ne va pas.
        raison: String,
    },
    /// Aucun acteur identifié.
    #[error("acteur absent")]
    ActeurAbsent,
    /// Proposition inconnue.
    #[error("proposition {id} introuvable")]
    Absente {
        /// Identifiant cherché.
        id: String,
    },
    /// Transition interdite depuis l'état actuel.
    #[error("transition interdite : état attendu {attendu}, état actuel {actuel}")]
    EtatInvalide {
        /// État(s) attendu(s), en clair.
        attendu: String,
        /// État actuel.
        actuel: String,
    },
    /// L'empreinte présentée par le réviseur diffère du plan courant ; aucune approbation n'est créée.
    #[error("empreinte du plan montré différente de l'empreinte courante")]
    EmpreinteVueDifferente {
        /// Empreinte que le réviseur a vue et confirmée.
        vue: EmpreintePlan,
        /// Empreinte du plan actuellement conservé.
        courante: EmpreintePlan,
    },
    /// Règle des quatre yeux.
    #[error("l'auteur d'une proposition ne peut pas l'approuver")]
    AutoApprobationInterdite,
    /// Droit NACM absent.
    #[error("utilisateur {utilisateur} : droit {droit} absent")]
    DroitsInsuffisants {
        /// Utilisateur.
        utilisateur: String,
        /// Droit demandé.
        droit: String,
    },
    /// Déploiement d'une proposition non approuvée.
    #[error("proposition non approuvée (état {actuel})")]
    NonApprouvee {
        /// État actuel.
        actuel: String,
    },
    /// L'application a échoué.
    #[error("déploiement impossible : {0}")]
    Application(#[source] Box<ErreurTxn>),
    /// Le plan recalculé diffère du plan approuvé ; la proposition est périmée.
    #[error(
        "plan changé depuis l'approbation (approuvé {approuvee}, recalculé {recalculee}) : proposition périmée"
    )]
    PlanChange {
        /// Empreinte de contenu approuvée.
        approuvee: EmpreintePlan,
        /// Empreinte de contenu recalculée.
        recalculee: EmpreintePlan,
    },
    /// Un verdict `Bloque` non dérogé interdit l'approbation.
    #[error("bloquée par les règles {}", .regles.join(", "))]
    BloqueeParRegle {
        /// Règles en cause.
        regles: Vec<String>,
    },
    /// Commentaire sur une ligne qui n'existe pas dans le plan.
    #[error("ligne de plan inconnue")]
    LigneInconnue,
    /// Fichier d'une branche hors de `equipements/` et `services/`.
    #[error("fichier hors arborescence : {chemin}")]
    FichierHorsArborescence {
        /// Chemin relatif.
        chemin: String,
    },
    /// Un fichier de service existe sur la branche, mais le format de proposition J7 ne porte
    /// que des modifications par équipement.
    #[error("fichier de service non pris en charge par les propositions : {chemin}")]
    ServiceNonPrisEnCharge {
        /// Chemin relatif du fichier ; aucune valeur de configuration.
        chemin: String,
    },
    /// Écritures concurrentes répétées pendant le déploiement ; la proposition reste approuvée.
    #[error("déploiement abandonné : la configuration change sans cesse (réessayer)")]
    Concurrence,
    /// Le moteur de règles a échoué.
    #[error("règles : {0}")]
    Regles(#[source] ErreurRegle),
    /// L'audit n'a pas pu être écrit (échec fermé).
    #[error("audit impossible : {0}")]
    Audit(#[source] Box<ErreurAudit>),
    /// Erreur du magasin.
    #[error("stockage : {0}")]
    Stockage(#[source] Box<ErreurStockage>),
    /// Erreur du dépôt Git.
    #[error("Git : {0}")]
    Git(#[source] ErreurGit),
    /// Erreur du déploiement par vagues.
    #[error("vagues : {0}")]
    Vagues(#[source] Box<ErreurVagues>),
    /// Texte refusé (titre, commentaire, motif).
    #[error("{champ} invalide : {raison}")]
    TexteInvalide {
        /// Champ.
        champ: String,
        /// Règle non respectée.
        raison: String,
    },
    /// Limite de pagination invalide ; vérifiée avant toute réservation/allocation.
    #[error("limite dépassée pour {champ} (maximum {maximum})")]
    LimiteDepassee {
        /// Collection concernée.
        champ: String,
        /// Maximum contractuel.
        maximum: usize,
    },
}

/// Typed errors for external transaction participants (J11, WP1101).
///
/// Kept separate from [`ErreurTxn`] so exhaustive `match` arms on `ErreurTxn` in `nos-north`
/// remain intact; [`ExternalTxnError::into_txn_error`] converts into [`ErreurTxn`] for
/// transaction callers.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ExternalTxnError {
    /// External participant failed during `prepare`.
    #[error("device {device}: external prepare failed: {reason}")]
    ExternalPrepareFailed {
        /// Target device identifier.
        device: IdEquipement,
        /// Sanitized failure reason.
        reason: String,
    },

    /// External participant failed during `commit`.
    #[error("device {device}: external commit failed: {reason}")]
    ExternalCommitFailed {
        /// Target device identifier.
        device: IdEquipement,
        /// Sanitized failure reason.
        reason: String,
        /// Effect on device configuration.
        effect: EffetSurEquipement,
    },

    /// External participant failed during `revert`.
    #[error("device {device}: external revert failed: {reason}")]
    ExternalRevertFailed {
        /// Target device identifier.
        device: IdEquipement,
        /// Sanitized failure reason.
        reason: String,
        /// Effect on device configuration.
        effect: EffetSurEquipement,
    },

    /// Participant offers only `BestEffort` guarantee and transaction does not allow it.
    #[error(
        "device {device}: best-effort guarantee ({guarantee}) refused unless allow_best_effort is set"
    )]
    BestEffortRefused {
        /// Target device identifier.
        device: IdEquipement,
        /// Guarantee label.
        guarantee: String,
    },

    /// External device is out of sync with the stored copy.
    #[error("device {device}: external device is out of sync: {reason}")]
    ExternalOutOfSync {
        /// Target device identifier.
        device: IdEquipement,
        /// Sanitized mismatch summary.
        reason: String,
    },

    /// Revert requested on a `BestEffort` participant that does not support rollback.
    #[error("device {device}: revert is not supported by this participant")]
    RevertUnsupported {
        /// Target device identifier.
        device: IdEquipement,
    },
}

impl ExternalTxnError {
    /// Returns the effect of this external participant failure on the device configuration.
    ///
    /// ```
    /// use nos_store::moteur::IdEquipement;
    /// use nos_txn::erreurs::{EffetSurEquipement, ExternalTxnError};
    ///
    /// # fn example() -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let e = ExternalTxnError::BestEffortRefused {
    ///     device: IdEquipement::nouveau("r1")?,
    ///     guarantee: "best-effort".to_owned(),
    /// };
    /// assert_eq!(e.effect_on_device(), EffetSurEquipement::Inchange);
    /// # Ok(()) }
    /// ```
    pub fn effect_on_device(&self) -> EffetSurEquipement {
        match self {
            Self::ExternalPrepareFailed { .. }
            | Self::BestEffortRefused { .. }
            | Self::ExternalOutOfSync { .. }
            | Self::RevertUnsupported { .. } => EffetSurEquipement::Inchange,
            Self::ExternalCommitFailed { effect, .. }
            | Self::ExternalRevertFailed { effect, .. } => *effect,
        }
    }

    /// Maps an [`ExternalTxnError`] into [`ErreurTxn`] without changing existing variants.
    pub fn into_txn_error(self) -> ErreurTxn {
        let effect = self.effect_on_device();
        match self {
            Self::ExternalPrepareFailed { device, reason } => ErreurTxn::EchecEquipement {
                equipement: device,
                etape: "prepare".to_owned(),
                source: Box::new(ErreurConnexion::OperationRefusee { raison: reason }),
                effet: effect,
            },
            Self::ExternalCommitFailed {
                device,
                reason,
                effect,
            } => ErreurTxn::EchecEquipement {
                equipement: device,
                etape: "commit".to_owned(),
                source: Box::new(ErreurConnexion::OperationRefusee { raison: reason }),
                effet: effect,
            },
            Self::ExternalRevertFailed {
                device,
                reason,
                effect,
            } => ErreurTxn::EchecEquipement {
                equipement: device,
                etape: "revert".to_owned(),
                source: Box::new(ErreurConnexion::OperationRefusee { raison: reason }),
                effet: effect,
            },
            Self::BestEffortRefused { device, guarantee } => ErreurTxn::ReglagesInvalides {
                champ: "allow_best_effort".to_owned(),
                raison: format!("équipement {device} : garantie {guarantee} refusée"),
            },
            Self::ExternalOutOfSync { device, reason } => ErreurTxn::EchecEquipement {
                equipement: device,
                etape: "controle_synchro".to_owned(),
                source: Box::new(ErreurConnexion::OperationRefusee { raison: reason }),
                effet: EffetSurEquipement::Inchange,
            },
            Self::RevertUnsupported { device } => ErreurTxn::EchecEquipement {
                equipement: device,
                etape: "revert".to_owned(),
                source: Box::new(ErreurConnexion::OperationRefusee {
                    raison: "retour arrière non supporté".to_owned(),
                }),
                effet: EffetSurEquipement::Inchange,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::EtapePlan::*;
    use nos_connect::erreurs::{ErreurRpc, EtiquetteRpc, SeveriteRpc, TypeErreurRpc};
    use nos_data::arbre::IdDatastore::{Candidate, Running};
    use std::time::Duration;

    // exigence: NSO-TXN-CONFIRME-01
    #[test]
    fn confirmation_inconnue_affiche_exactement_la_cible_absente() {
        let sans_cible = ErreurTxn::ConfirmationInconnue { transaction: None };
        assert_eq!(sans_cible.to_string(), "aucune confirmation en attente");

        let id = IdTransaction::depuis_valeur(42);
        let avec_cible = ErreurTxn::ConfirmationInconnue {
            transaction: Some(id),
        };
        assert_eq!(
            avec_cible.to_string(),
            format!("transaction {id} : aucune confirmation en attente de cet identifiant")
        );
    }

    // exigence: NSO-TXN-ATOMIQUE-02, RFC6241-8.3.4.1-MUST-1
    #[test]
    fn pour_echec_table_complete() {
        let rpc = ErreurConnexion::Rpc {
            equipement: "r1".to_owned(),
            erreurs: vec![ErreurRpc {
                type_erreur: TypeErreurRpc::Protocol,
                etiquette: EtiquetteRpc::InvalidValue,
                severite: SeveriteRpc::Error,
                etiquette_app: None,
                chemin: None,
                message: Some("erreur".to_owned()),
                info: Vec::new(),
            }],
        };
        let candidat = [
            Verrouiller(Candidate),
            ControlerSynchro,
            Editer(Candidate),
            Valider(Candidate),
            ValiderCandidat,
            Deverrouiller(Candidate),
        ];
        let sur_running = [Verrouiller(Running), ControlerSynchro, Editer(Running)];
        let sans_effet = [ControlerSynchro];
        let delai = ErreurConnexion::DelaiDepasse {
            operation: "commit".to_owned(),
            duree: Duration::from_secs(2),
        };
        let coupure = ErreurConnexion::Reseau {
            hote: "r1".to_owned(),
            message: "coupure".to_owned(),
        };
        let capacite = ErreurConnexion::CapaciteAbsente {
            capacite: "candidate".to_owned(),
        };
        let refusee = ErreurConnexion::OperationRefusee {
            raison: "refusee".to_owned(),
        };
        let fermee = ErreurConnexion::SessionFermee;

        // 1. indice hors plan ou pas de point d'effet
        assert_eq!(
            EffetSurEquipement::pour_echec(&candidat, 99, &rpc),
            EffetSurEquipement::Inchange
        );
        assert_eq!(
            EffetSurEquipement::pour_echec(&sans_effet, 0, &coupure),
            EffetSurEquipement::Inchange
        );

        // 2. avant le point d'effet
        for i in 0..4 {
            assert_eq!(
                EffetSurEquipement::pour_echec(&candidat, i, &rpc),
                EffetSurEquipement::Inchange
            );
        }

        // 3. au point d'effet : rien n'est parti
        for cause in [&capacite, &refusee, &fermee] {
            assert_eq!(
                EffetSurEquipement::pour_echec(&candidat, 4, cause),
                EffetSurEquipement::Inchange
            );
        }

        // 4. au point d'effet : commit avec rpc-error
        assert_eq!(
            EffetSurEquipement::pour_echec(&candidat, 4, &rpc),
            EffetSurEquipement::Inchange
        );

        // 5. au point d'effet : délai/coupure
        assert_eq!(
            EffetSurEquipement::pour_echec(&candidat, 4, &delai),
            EffetSurEquipement::Incertain
        );

        // 6. edit-config sur running au point d'effet
        assert_eq!(
            EffetSurEquipement::pour_echec(&sur_running, 2, &rpc),
            EffetSurEquipement::Incertain
        );

        // 7. après le point d'effet
        assert_eq!(
            EffetSurEquipement::pour_echec(&candidat, 5, &rpc),
            EffetSurEquipement::Modifie
        );
    }

    // exigence: NSO-TXN-ATOMIQUE-02
    #[test]
    fn effet_sur_equipement_variantes() {
        let r1 = IdEquipement::nouveau("r1").unwrap();
        let e1 = ErreurTxn::EquipementInconnu {
            equipement: r1.clone(),
        };
        assert_eq!(e1.effet_sur_equipement(), EffetSurEquipement::Inchange);

        let e2 = ErreurTxn::EchecEquipement {
            equipement: r1.clone(),
            etape: "commit".to_owned(),
            source: Box::new(ErreurConnexion::SessionFermee),
            effet: EffetSurEquipement::Incertain,
        };
        assert_eq!(e2.effet_sur_equipement(), EffetSurEquipement::Incertain);

        let e3 = ErreurTxn::CopieNonEnregistree {
            equipement: r1,
            base: NumeroCommit(1),
            source: Box::new(ErreurStockage::IdentifiantInvalide {
                valeur: "".to_owned(),
                raison: "".to_owned(),
            }),
        };
        assert_eq!(e3.effet_sur_equipement(), EffetSurEquipement::Modifie);
    }

    // exigence: NSO-TXN-ATOMIQUE-02
    #[test]
    fn copie_certainement_inchangee_variantes() {
        let r1 = IdEquipement::nouveau("r1").unwrap();
        let e_base_obs = ErreurTxn::CopieNonEnregistree {
            equipement: r1.clone(),
            base: NumeroCommit(1),
            source: Box::new(ErreurStockage::BaseObsolete {
                equipement: r1.clone(),
                attendue: Some(NumeroCommit(1)),
                actuelle: Some(NumeroCommit(2)),
            }),
        };
        assert!(e_base_obs.copie_certainement_inchangee());

        let e_moteur = ErreurTxn::CopieNonEnregistree {
            equipement: r1.clone(),
            base: NumeroCommit(1),
            source: Box::new(ErreurStockage::Moteur {
                message: "erreur".to_owned(),
            }),
        };
        assert!(!e_moteur.copie_certainement_inchangee());

        let e_autre = ErreurTxn::EquipementInconnu { equipement: r1 };
        assert!(e_autre.copie_certainement_inchangee());
    }

    // exigence: BRIEF-SIG-4
    #[test]
    fn etiquette_rpc_extraction() {
        let r1 = IdEquipement::nouveau("r1").unwrap();
        let err_rpc = ErreurConnexion::Rpc {
            equipement: "r1".to_owned(),
            erreurs: vec![
                ErreurRpc {
                    type_erreur: TypeErreurRpc::Protocol,
                    etiquette: EtiquetteRpc::InUse,
                    severite: SeveriteRpc::Warning,
                    etiquette_app: None,
                    chemin: None,
                    message: None,
                    info: Vec::new(),
                },
                ErreurRpc {
                    type_erreur: TypeErreurRpc::Protocol,
                    etiquette: EtiquetteRpc::LockDenied,
                    severite: SeveriteRpc::Error,
                    etiquette_app: None,
                    chemin: None,
                    message: None,
                    info: Vec::new(),
                },
            ],
        };
        let e = ErreurTxn::EchecEquipement {
            equipement: r1,
            etape: "verrou".to_owned(),
            source: Box::new(err_rpc),
            effet: EffetSurEquipement::Inchange,
        };
        assert_eq!(e.etiquette_rpc(), Some("lock-denied"));
    }
}
