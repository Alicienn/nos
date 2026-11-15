//! Propositions de plans soumises à validation (J7 ; contrat WP701 §6, corps WP720).
//!
//! Parcours « proposition → plan commenté → validation → déploiement » (`BRIEF-SIG-3`) :
//!
//! ```text
//! Brouillon --calculer_plan--> PlanCalcule --commenter/soumettre--> EnRevue
//! PlanCalcule|EnRevue --valider--> Approuvee --deployer--> EnDeploiement --> Deployee | Echouee
//! PlanCalcule|EnRevue --rejeter--> Rejetee
//! Approuvee --deployer, plan changé--> Perimee
//! ```
//!
//! `Rejetee`, `Deployee`, `Echouee` et `Perimee` sont finales. L'auteur ne peut jamais approuver
//! sa proposition (quatre yeux). L'approbation porte sur l'**empreinte de contenu** du plan
//! ([`empreinte_contenu`], sans `version_base`) que le réviseur fournit depuis le plan montré ; une
//! empreinte différente de celle qui est courante est refusée. Au déploiement, le plan est recalculé sous les
//! verrous ; s'il diffère, la proposition devient `Perimee` et rien n'est envoyé
//! (`BRIEF-SIG-1`). Chaque transition est écrite avec son entrée d'audit dans un seul commit.
//!
//! ```
//! use nos_txn::propositions::StatutProposition;
//!
//! assert!(StatutProposition::Deployee.est_final());
//! assert!(!StatutProposition::Approuvee.est_final());
//! assert_eq!(StatutProposition::EnRevue.to_string(), "en-revue");
//! ```

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

use nos_connect::netconf_client::Connecteur;
use nos_store::audit::{IdentiteActeur, JournalAudit};
use nos_store::git_export::ExportGit;
use nos_store::moteur::{Horodatage, IdEquipement, Magasin, NumeroCommit};

use crate::erreurs::ErreurProposition;
use crate::plan::{CibleModification, EmpreintePlan};
use crate::regles::{ControleDroits, Derogation, JeuRegles, VerdictRegle};
use crate::transaction::{ContexteTransaction, FournisseurEquipement, PlanTransaction};
use crate::vagues::{RapportVagues, StrategieVagues};

/// Droit NACM demandé pour approuver une proposition.
pub const DROIT_VALIDATION: &str = "nos:valider-proposition";
/// Préfixe des annexes de propositions.
pub const PREFIXE_ANNEXE_PROPOSITIONS: &str = "propositions/";
/// Étiquette de domaine de l'empreinte de contenu.
pub const ETIQUETTE_CONTENU: &str = "nos-proposition-v1";
/// Taille maximale d'un titre (octets).
pub const TITRE_MAX: usize = 256;
/// Taille maximale d'un commentaire (octets).
pub const COMMENTAIRE_MAX: usize = 16 * 1024;
/// Nombre maximal de commentaires par proposition.
pub const COMMENTAIRES_MAX: usize = 10_000;
/// Nombre maximal de propositions rendues par page.
pub const PROPOSITIONS_PAGE_MAX: usize = 1000;
/// Nombre maximal d'essais de déploiement quand la base bouge entre recalcul et verrous.
pub const ESSAIS_DEPLOIEMENT: usize = 3;

/// Identifiant : `p-` suivi de 16 chiffres hexadécimaux minuscules.
///
/// ```
/// use nos_txn::propositions::IdentifiantProposition;
/// let id = IdentifiantProposition::depuis_valeur(255);
/// assert_eq!(id.to_string(), "p-00000000000000ff");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IdentifiantProposition(u64);

impl IdentifiantProposition {
    /// Identifiant depuis sa valeur (relecture, tests).
    pub fn depuis_valeur(valeur: u64) -> IdentifiantProposition {
        IdentifiantProposition(valeur)
    }

    /// Identifiant neuf (même source que `IdTransaction::nouveau`).
    pub fn nouveau() -> IdentifiantProposition {
        unimplemented!("WP720")
    }

    /// La valeur.
    pub fn valeur(&self) -> u64 {
        self.0
    }
}

impl fmt::Display for IdentifiantProposition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "p-{:016x}", self.0)
    }
}

impl FromStr for IdentifiantProposition {
    type Err = ErreurProposition;

    /// Strict : `p-` puis exactement 16 chiffres hexadécimaux minuscules.
    fn from_str(_texte: &str) -> Result<IdentifiantProposition, ErreurProposition> {
        unimplemented!("WP720")
    }
}

/// État d'une proposition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StatutProposition {
    /// Créée, plan pas encore calculé.
    Brouillon,
    /// Plan calculé.
    PlanCalcule,
    /// En revue (commentée ou soumise).
    EnRevue,
    /// Approuvée par un validateur habilité, autre que l'auteur.
    Approuvee,
    /// Rejetée (finale).
    Rejetee,
    /// Déploiement en cours.
    EnDeploiement,
    /// Déployée (finale).
    Deployee,
    /// Déploiement échoué (finale).
    Echouee,
    /// Plan changé depuis l'approbation (finale).
    Perimee,
}

impl StatutProposition {
    /// `true` pour `Rejetee`, `Deployee`, `Echouee`, `Perimee`.
    pub fn est_final(&self) -> bool {
        matches!(
            self,
            StatutProposition::Rejetee
                | StatutProposition::Deployee
                | StatutProposition::Echouee
                | StatutProposition::Perimee
        )
    }
}

impl fmt::Display for StatutProposition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            StatutProposition::Brouillon => "brouillon",
            StatutProposition::PlanCalcule => "plan-calcule",
            StatutProposition::EnRevue => "en-revue",
            StatutProposition::Approuvee => "approuvee",
            StatutProposition::Rejetee => "rejetee",
            StatutProposition::EnDeploiement => "en-deploiement",
            StatutProposition::Deployee => "deployee",
            StatutProposition::Echouee => "echouee",
            StatutProposition::Perimee => "perimee",
        })
    }
}

/// Ce que propose l'auteur.
#[derive(Clone)]
pub struct ContenuProposition {
    /// Modifications par équipement (non vide).
    pub modifications: BTreeMap<IdEquipement, CibleModification>,
    /// Déploiement par vagues (`None` : commit direct).
    pub strategie: Option<StrategieVagues>,
}

impl fmt::Debug for ContenuProposition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContenuProposition")
            .field("nombre_modifications", &self.modifications.len())
            .field("strategie_presente", &self.strategie.is_some())
            .finish()
    }
}

/// Ligne visée par un commentaire.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RefLigne {
    /// Équipement.
    pub equipement: IdEquipement,
    /// Indice de la ligne du plan (changement de la différence).
    pub indice: usize,
}

/// Un commentaire de revue.
#[derive(Clone, PartialEq, Eq)]
pub struct CommentairePlan {
    /// Auteur.
    pub auteur: IdentiteActeur,
    /// Quand.
    pub horodatage: Horodatage,
    /// Ligne visée (`None` : la proposition entière).
    pub ligne: Option<RefLigne>,
    /// Vrai si un recalcul a changé l'empreinte du plan auquel cette ligne se référait.
    /// Les commentaires généraux (`ligne == None`) ne deviennent pas obsolètes.
    pub obsolete: bool,
    /// Texte masqué avec les mêmes règles que l'audit avant persistance, audit ou restitution.
    /// Le texte clair n'est jamais conservé.
    pub texte: String,
}

impl fmt::Debug for CommentairePlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommentairePlan")
            .field("auteur", &"[EXPURGE]")
            .field("horodatage", &self.horodatage)
            .field("ligne_presente", &self.ligne.is_some())
            .field("texte_octets", &self.texte.len())
            .field("obsolete", &self.obsolete)
            .finish()
    }
}

/// Une décision (approbation ou rejet).
#[derive(Clone, PartialEq, Eq)]
pub struct Avis {
    /// Qui.
    pub acteur: IdentiteActeur,
    /// Quand.
    pub horodatage: Horodatage,
    /// `true` : approbation ; `false` : rejet.
    pub approuve: bool,
    /// Motif (obligatoire pour un rejet).
    pub motif: Option<String>,
    /// Empreinte de contenu approuvée.
    pub empreinte: Option<EmpreintePlan>,
}

impl fmt::Debug for Avis {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Avis")
            .field("acteur", &"[EXPURGE]")
            .field("horodatage", &self.horodatage)
            .field("approuve", &self.approuve)
            .field("motif_present", &self.motif.is_some())
            .field("empreinte", &self.empreinte)
            .finish()
    }
}

/// Une proposition. `Debug` : tailles et identifiants seulement.
#[derive(Clone)]
pub struct Proposition {
    /// Identifiant.
    pub id: IdentifiantProposition,
    /// Titre.
    pub titre: String,
    /// Auteur.
    pub auteur: IdentiteActeur,
    /// Création.
    pub cree_le: Horodatage,
    /// État.
    pub statut: StatutProposition,
    /// Contenu.
    pub contenu: ContenuProposition,
    /// Plan calculé (absent en `Brouillon`).
    pub plan: Option<PlanTransaction>,
    /// Empreinte de contenu du plan calculé.
    pub empreinte_contenu: Option<EmpreintePlan>,
    /// Verdicts des règles sur le plan calculé.
    pub verdicts: Vec<VerdictRegle>,
    /// Dérogations jointes.
    pub derogations: Vec<Derogation>,
    /// Commentaires, dans l'ordre.
    pub commentaires: Vec<CommentairePlan>,
    /// Avis, dans l'ordre.
    pub avis: Vec<Avis>,
    /// Commit du magasin du déploiement, s'il a eu lieu.
    pub commit_deploiement: Option<NumeroCommit>,
}

impl fmt::Debug for Proposition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Proposition")
            .field("id", &self.id)
            .field("auteur", &self.auteur.utilisateur)
            .field("statut", &self.statut)
            .field("equipements", &self.contenu.modifications.len())
            .field("commentaires", &self.commentaires.len())
            .finish_non_exhaustive()
    }
}

/// Rapport d'un déploiement de proposition.
#[derive(Debug, Clone)]
pub enum RapportDeploiement {
    /// Commit direct : numéro du commit final du magasin (`None` : rien à faire).
    Direct {
        /// Commit final.
        commit: Option<NumeroCommit>,
    },
    /// Par vagues.
    Vagues(RapportVagues),
}

/// Empreinte de contenu : SHA-256 de [`ETIQUETTE_CONTENU`] puis, par équipement trié, `lp(nom) |
/// lp(charge) | lp(cible) | lp(operation_defaut) | empreinte_schema | lp(mode_defauts)`. Ne couvre
/// pas `version_base` ni les identifiants. Pure.
pub fn empreinte_contenu(_plan: &PlanTransaction) -> EmpreintePlan {
    unimplemented!("WP720")
}

/// Le gestionnaire de propositions. Les propositions sont des annexes
/// `propositions/<id>` du magasin ; chaque transition est auditée dans le même commit.
pub struct WorkflowProposition {
    /// Magasin.
    pub magasin: Arc<Magasin>,
    /// Journal d'audit (obligatoire : échec fermé).
    pub audit: Arc<JournalAudit>,
    /// Règles.
    pub regles: Arc<JeuRegles>,
    /// Droits.
    pub droits: Arc<dyn ControleDroits>,
}

impl fmt::Debug for WorkflowProposition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkflowProposition")
            .finish_non_exhaustive()
    }
}

impl WorkflowProposition {
    /// Crée un brouillon.
    ///
    /// # Erreurs
    ///
    /// `PlanInvalide` (contenu vide), `TexteInvalide` (titre), `Audit`, `Stockage`.
    pub fn creer(
        &self,
        _contenu: ContenuProposition,
        _auteur: IdentiteActeur,
        _titre: &str,
        _maintenant: Horodatage,
    ) -> Result<Proposition, ErreurProposition> {
        unimplemented!("WP720")
    }

    /// Crée un brouillon depuis une branche locale du dépôt d'export. `.nos-export` est validé puis
    /// ignoré. Les fichiers d'équipement sont décodés avec leur schéma ; les fichiers de service
    /// sont refusés avec `ServiceNonPrisEnCharge`, car `ContenuProposition` ne les représente pas.
    ///
    /// # Erreurs
    ///
    /// `FichierHorsArborescence`, `ServiceNonPrisEnCharge`, `Git`, `PlanInvalide`, `TexteInvalide`,
    /// `Audit`, `Stockage`.
    pub fn creer_depuis_branche(
        &self,
        _export: &ExportGit,
        _branche: &str,
        _schemas: &dyn FournisseurEquipement,
        _auteur: IdentiteActeur,
        _titre: &str,
        _maintenant: Horodatage,
    ) -> Result<Proposition, ErreurProposition> {
        unimplemented!("WP720")
    }

    /// Lit une proposition.
    ///
    /// # Erreurs
    ///
    /// `Absente`, `Stockage`.
    pub fn lire(&self, _id: IdentifiantProposition) -> Result<Proposition, ErreurProposition> {
        unimplemented!("WP720")
    }

    /// Page de propositions triées par identifiant, filtrées par état. `apres` est un curseur
    /// exclusif ; `limite` est comprise entre 1 et [`PROPOSITIONS_PAGE_MAX`]. Le plafond est
    /// vérifié avant réservation ou construction du résultat.
    ///
    /// # Erreurs
    ///
    /// `Stockage`, `LimiteDepassee` si la limite est hors bornes.
    pub fn lister(
        &self,
        _statut: Option<StatutProposition>,
        _apres: Option<IdentifiantProposition>,
        _limite: usize,
    ) -> Result<Vec<Proposition>, ErreurProposition> {
        unimplemented!("WP720")
    }

    /// Calcule (ou recalcule) le plan sans connexion, son empreinte de contenu et les verdicts.
    ///
    /// # Erreurs
    ///
    /// `EtatInvalide`, `Application` (planification refusée), `Regles`, `Audit`, `Stockage`.
    pub fn calculer_plan<C: Connecteur>(
        &self,
        _ctx: &ContexteTransaction<'_, C>,
        _id: IdentifiantProposition,
        _acteur: IdentiteActeur,
    ) -> Result<Proposition, ErreurProposition> {
        unimplemented!("WP720")
    }

    /// Passe en revue (`PlanCalcule` → `EnRevue`).
    ///
    /// # Erreurs
    ///
    /// `Absente`, `EtatInvalide`, `Audit`, `Stockage`.
    pub fn soumettre(
        &self,
        _id: IdentifiantProposition,
        _acteur: IdentiteActeur,
    ) -> Result<Proposition, ErreurProposition> {
        unimplemented!("WP720")
    }

    /// Ajoute un commentaire (sur la proposition ou une ligne du plan) ; `PlanCalcule` → `EnRevue`.
    /// Après validation des bornes, masque d'abord le texte avec
    /// [`nos_store::audit::masquer_texte`] et les règles de
    /// `self.audit.config().masquage`. Seul le texte masqué est persisté, audité et restitué.
    ///
    /// # Erreurs
    ///
    /// `Absente`, `EtatInvalide`, `ActeurAbsent`, `LigneInconnue`, `TexteInvalide`, `Audit`,
    /// `Stockage`.
    pub fn commenter(
        &self,
        _id: IdentifiantProposition,
        _auteur: IdentiteActeur,
        _ligne: Option<RefLigne>,
        _texte: String,
    ) -> Result<(), ErreurProposition> {
        unimplemented!("WP720")
    }

    /// Joint une dérogation (vérifiée par le moteur de règles).
    ///
    /// # Erreurs
    ///
    /// `Absente`, `EtatInvalide`, `Regles`, `Audit`, `Stockage`.
    pub fn deroger(
        &self,
        _id: IdentifiantProposition,
        _derogation: Derogation,
    ) -> Result<Proposition, ErreurProposition> {
        unimplemented!("WP720")
    }

    /// Approuve le plan dont le réviseur a vu `empreinte_vue` : état `PlanCalcule` ou `EnRevue`,
    /// empreinte égale à l'empreinte courante (`EmpreinteVueDifferente` sinon), validateur ≠ auteur,
    /// droit [`DROIT_VALIDATION`], aucun `Bloque` non dérogé.
    ///
    /// # Erreurs
    ///
    /// `Absente`, `EtatInvalide`, `AutoApprobationInterdite`, `DroitsInsuffisants`,
    /// `BloqueeParRegle`, `EmpreinteVueDifferente`, `Audit`, `Stockage`.
    pub fn valider(
        &self,
        _id: IdentifiantProposition,
        _validateur: IdentiteActeur,
        _empreinte_vue: EmpreintePlan,
    ) -> Result<Proposition, ErreurProposition> {
        unimplemented!("WP720")
    }

    /// Rejette avec un motif non vide.
    ///
    /// # Erreurs
    ///
    /// `Absente`, `EtatInvalide`, `TexteInvalide`, `Audit`, `Stockage`.
    pub fn rejeter(
        &self,
        _id: IdentifiantProposition,
        _acteur: IdentiteActeur,
        _motif: &str,
    ) -> Result<Proposition, ErreurProposition> {
        unimplemented!("WP720")
    }

    /// Déploie une proposition approuvée : recalcul sous les verrous, comparaison d'empreinte de
    /// contenu (différente : `Perimee`, `PlanChange`, rien n'est envoyé), puis application du plan
    /// recalculé, directe ou par vagues.
    ///
    /// # Erreurs
    ///
    /// `Absente`, `NonApprouvee`, `PlanChange`, `Concurrence`, `Application`, `Vagues`, `Audit`,
    /// `Stockage`.
    pub async fn deployer<C: Connecteur>(
        &self,
        _ctx: &ContexteTransaction<'_, C>,
        _id: IdentifiantProposition,
        _acteur: IdentiteActeur,
    ) -> Result<RapportDeploiement, ErreurProposition> {
        unimplemented!("WP720")
    }
}
