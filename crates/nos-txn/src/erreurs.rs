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
//! | `EchecEquipement` | une étape a échoué (connexion, verrou, envoi, validation, commit) | selon le champ `effet` |
//! | `VerificationEchouee` | la relecture diffère de la config voulue | **modifié** |
//! | `ApplicationNonVerifiee` | l'équipement a confirmé, la relecture a échoué | **modifié** |
//! | `CopieNonEnregistree` | l'équipement est modifié et vérifié, le magasin a refusé | **modifié** |
//! | `Stockage` | le magasin échoue avant tout contact avec l'équipement | inchangé |
//! | `Equipement` | `nos-devices` échoue avant tout contact (identifiants, profil) | inchangé |
//! | `EquipementInconnu`, `EquipementNonSynchronise` | inventaire ou copie absents | inchangé |
//! | `EmpreinteInvalide`, `IdentifiantInvalide` | texte mal formé | inchangé |
//!
//! Quand l'effet n'est pas « inchangé », le remède est le même : `check-sync` (WP122) pour voir l'écart,
//! puis `sync-from` (WP121) pour que la copie reprenne l'état de l'équipement.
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

    /// Effet d'un échec de `etape` avec l'erreur `source` (fonction pure, table du contrat §4.3) :
    ///
    /// - rien n'a été envoyé (`CapaciteAbsente`, `OperationRefusee`, `SessionFermee` comme cause) :
    ///   `Inchange` ;
    /// - `Verrouiller`, `Valider`, `Deverrouiller`, et `Editer` sur `candidate` : `Inchange`
    ///   (`running` n'est pas touché ; `candidate` est nettoyé) ;
    /// - `ValiderCandidat` : `Inchange` si la cause est une `<rpc-error>` (`RFC6241-8.3.4.1-MUST-1` :
    ///   `running` reste inchangé), sinon `Incertain` ;
    /// - `Editer` sur `running` : `Incertain` (application partielle possible).
    ///
    /// ```no_run
    /// use nos_connect::erreurs::ErreurConnexion;
    /// use nos_data::arbre::IdDatastore;
    /// use nos_txn::erreurs::EffetSurEquipement;
    /// use nos_txn::plan::EtapePlan;
    ///
    /// let e = EffetSurEquipement::pour_echec(&EtapePlan::ValiderCandidat, &ErreurConnexion::SessionFermee);
    /// assert_eq!(e, EffetSurEquipement::Inchange);
    /// let e = EffetSurEquipement::pour_echec(
    ///     &EtapePlan::Editer(IdDatastore::Running),
    ///     &ErreurConnexion::Rpc { equipement: "r1".to_owned(), erreurs: Vec::new() },
    /// );
    /// assert_eq!(e, EffetSurEquipement::Incertain);
    /// ```
    pub fn pour_echec(_etape: &EtapePlan, _source: &ErreurConnexion) -> EffetSurEquipement {
        unimplemented!("WP124")
    }
}

/// Erreur du module M4 (`nos-txn`). Dérive seulement `Debug` (comme `ErreurEquipement` et
/// `ErreurStockage`) : les appelants reconnaissent les variantes avec `matches!`.
///
/// ```
/// use nos_txn::erreurs::ErreurTxn;
///
/// let e = ErreurTxn::EmpreinteInvalide { texte: "zz".to_owned(), raison: "64 chiffres attendus".to_owned() };
/// assert!(e.to_string().contains("zz"));
/// ```
#[derive(Debug, Error)]
pub enum ErreurTxn {
    /// La config voulue viole le modèle (`valider`, portée `Config`) ; aucun plan n'est produit.
    /// Le rapport donne tous les chemins fautifs.
    #[error("configuration voulue refusée : {0}")]
    ValidationRefusee(RapportValidation),

    /// Erreur de `nos-data` : schémas différents (`SchemaDifferent`), édition inapplicable
    /// (`appliquer_edition`), encodage impossible de `edit-config` (`AttributInvalide`, car
    /// `encoder_edition_xml` rend un `Result`), différence inapplicable.
    #[error("données : {0}")]
    Donnees(#[from] ErreurDonnees),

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

    /// Une étape a échoué sur l'équipement. `etape` est le nom de l'étendue de suivi (`connexion`,
    /// `verrou`, `envoi`, `validation`, `commit`) ; `source` garde les `<rpc-error>` ; `effet` dit
    /// si `running` a pu changer. La copie et l'historique sont **inchangés** dans tous les cas.
    #[error("équipement {equipement} : échec à l'étape {etape} ({}) : {source}", .effet.etiquette())]
    EchecEquipement {
        /// Équipement concerné.
        equipement: IdEquipement,
        /// Étape en échec (nom de l'étendue de suivi).
        etape: String,
        /// Erreur de `nos-connect`.
        source: Box<ErreurConnexion>,
        /// Effet possible sur `running` ([`EffetSurEquipement::pour_echec`]). Jamais `Modifie`.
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
    /// incompatible, inventaire illisible).
    #[error("{0}")]
    Equipement(Box<ErreurEquipement>),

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

impl From<ErreurEquipement> for ErreurTxn {
    /// Range l'erreur dans [`ErreurTxn::Equipement`].
    fn from(e: ErreurEquipement) -> ErreurTxn {
        ErreurTxn::Equipement(Box::new(e))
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
    /// toutes les variantes d'avant contact ; le champ `effet` pour `EchecEquipement` ; `Modifie` pour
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
