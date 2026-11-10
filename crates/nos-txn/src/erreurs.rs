//! Erreurs typées de `nos-txn` (contrat de WP106).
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

use nos_connect::erreurs::ErreurConnexion;
use nos_data::diff::Difference;
use nos_data::erreurs::{ErreurDonnees, RapportValidation};
use nos_devices::erreurs::ErreurEquipement;
use nos_store::erreurs::ErreurStockage;
use nos_store::moteur::{IdEquipement, NumeroCommit};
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
    /// pure). Le **point d'effet** est [`indice_point_effet`](crate::plan::indice_point_effet) (`ValiderCandidat`, ou `Editer` sur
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
        _etapes: &[EtapePlan],
        _indice: usize,
        _source: &ErreurConnexion,
    ) -> EffetSurEquipement {
        unimplemented!("WP124")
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
}

impl std::fmt::Debug for ErreurTxn {
    /// Comme un `Debug` dérivé, sauf `HorsSynchro` et `VerificationEchouee` : `changements` (un
    /// nombre) à la place de la différence, qui contient des valeurs de configuration.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ErreurTxn::ValidationRefusee(r) => f.debug_tuple("ValidationRefusee").field(r).finish(),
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
        unimplemented!("WP124")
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
        unimplemented!("WP124")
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
        unimplemented!("WP124")
    }
}
