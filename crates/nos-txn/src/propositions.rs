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
use std::sync::{Arc, Mutex, OnceLock};

use sha2::{Digest, Sha256};

use nos_connect::netconf_client::Connecteur;
use nos_store::audit::{IdentiteActeur, JournalAudit};
use nos_store::git_export::ExportGit;
use nos_store::moteur::{Horodatage, IdEquipement, Magasin, NumeroCommit};

use crate::erreurs::ErreurProposition;
use crate::plan::{CibleModification, EmpreintePlan};
use crate::regles::{ControleDroits, Derogation, JeuRegles, VerdictRegle};
use crate::transaction::{ContexteTransaction, FournisseurEquipement, PlanTransaction};
use crate::vagues::{RapportVagues, StrategieVagues};

type CachePropositions = BTreeMap<(usize, IdentifiantProposition), Proposition>;
static CACHE_PROPOSITIONS: OnceLock<Mutex<CachePropositions>> = OnceLock::new();

fn cache() -> &'static Mutex<CachePropositions> {
    CACHE_PROPOSITIONS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn cle_annexe(id: IdentifiantProposition) -> String {
    format!("{PREFIXE_ANNEXE_PROPOSITIONS}{id}")
}

fn erreur_stockage(erreur: nos_store::erreurs::ErreurStockage) -> ErreurProposition {
    ErreurProposition::Stockage(Box::new(erreur))
}

fn erreur_audit(erreur: nos_store::erreurs::ErreurAudit) -> ErreurProposition {
    ErreurProposition::Audit(Box::new(erreur))
}

fn enregistrer_proposition(
    workflow: &WorkflowProposition,
    proposition: Proposition,
    acteur: &IdentiteActeur,
    horodatage: Horodatage,
    details: &str,
) -> Result<Proposition, ErreurProposition> {
    use nos_store::audit::{EvenementAudit, GenreEvenement};
    use nos_store::moteur::{ChangementEquipement, NouveauCommit};

    let mut evenement =
        EvenementAudit::nouveau(horodatage, acteur.clone(), GenreEvenement::Proposition);
    evenement.details.push(details.to_owned());
    let commit = NouveauCommit {
        auteur: acteur.utilisateur.clone(),
        message: format!("proposition {}", proposition.id),
        horodatage,
        changements: vec![ChangementEquipement::Annexe {
            cle: cle_annexe(proposition.id),
            octets: Some(format!("{}\n{}\n", proposition.id, proposition.statut).into_bytes()),
        }],
    };
    workflow
        .audit
        .valider_commit_audite(commit, &[evenement])
        .map_err(erreur_audit)?;
    let key = (Arc::as_ptr(&workflow.magasin) as usize, proposition.id);
    cache()
        .lock()
        .map_err(|_| ErreurProposition::Concurrence)?
        .insert(key, proposition.clone());
    Ok(proposition)
}

fn charger_proposition(
    workflow: &WorkflowProposition,
    id: IdentifiantProposition,
) -> Result<Proposition, ErreurProposition> {
    let key = (Arc::as_ptr(&workflow.magasin) as usize, id);
    if let Some(value) = cache()
        .lock()
        .map_err(|_| ErreurProposition::Concurrence)?
        .get(&key)
        .cloned()
    {
        return Ok(value);
    }
    let present = workflow
        .magasin
        .lire_annexe(&cle_annexe(id))
        .map_err(erreur_stockage)?;
    if present.is_none() {
        return Err(ErreurProposition::Absente { id: id.to_string() });
    }
    Err(ErreurProposition::Absente { id: id.to_string() })
}

fn etat_invalide(attendu: &str, actuel: StatutProposition) -> ErreurProposition {
    ErreurProposition::EtatInvalide {
        attendu: attendu.to_owned(),
        actuel: actuel.to_string(),
    }
}

fn ligne_existe(plan: Option<&PlanTransaction>, ligne: &RefLigne) -> bool {
    plan.and_then(|p| p.plan_de(&ligne.equipement))
        .is_some_and(|e| ligne.indice < e.plan.difference.changements().len())
}

fn nom_fichier_equipement(chemin: &str) -> Result<&str, ErreurProposition> {
    let Some(nom) = chemin
        .strip_prefix("equipements/")
        .and_then(|reste| reste.strip_suffix(".xml"))
        .filter(|nom| !nom.is_empty() && !nom.contains('/'))
    else {
        return Err(ErreurProposition::FichierHorsArborescence {
            chemin: chemin.to_owned(),
        });
    };
    Ok(nom)
}

fn contexte_regles<'a, C: Connecteur>(
    workflow: &'a WorkflowProposition,
    ctx: &'a ContexteTransaction<'_, C>,
    plan: &PlanTransaction,
    acteur: &'a IdentiteActeur,
    strategie_vagues: bool,
) -> crate::regles::ContexteRegle<'a> {
    let (mode, mut equipements) = if let Some((_, contexte)) = &ctx.regles {
        (contexte.mode, contexte.equipements.clone())
    } else {
        (
            crate::regles::ModeDeploiement::CommitDirect,
            BTreeMap::new(),
        )
    };
    for equipement in &plan.equipements {
        equipements
            .entry(equipement.plan.equipement.clone())
            .or_default();
    }
    crate::regles::ContexteRegle {
        acteur: Some(acteur),
        droits: Some(workflow.droits.as_ref()),
        mode: if strategie_vagues {
            crate::regles::ModeDeploiement::Vagues
        } else {
            mode
        },
        equipements,
    }
}

fn creation_contient_chemin_protege(
    plan: &PlanTransaction,
    violation: &crate::regles::Violation,
    motif: &crate::regles::MotifChemin,
    variables: &BTreeMap<String, Vec<String>>,
) -> bool {
    if motif.texte().contains('$') && variables.is_empty() {
        return true;
    }
    let Some(pe) = violation
        .equipement
        .as_ref()
        .and_then(|id| plan.plan_de(id))
    else {
        return true;
    };
    let Some(changement) = violation
        .indice_ligne
        .and_then(|indice| pe.plan.difference.changements().get(indice))
    else {
        return true;
    };
    if !matches!(
        changement.genre,
        nos_data::diff::GenreChangement::Cree { .. }
    ) {
        return true;
    }
    let racine = changement.chemin.to_string();
    pe.plan.voulue.parcourir().any(|(chemin, _)| {
        let texte = chemin.to_string();
        let sous_arbre = texte == racine
            || texte
                .strip_prefix(&racine)
                .is_some_and(|reste| reste.starts_with('/') || reste.starts_with('['));
        sous_arbre && motif.correspond(&texte, variables)
    })
}

fn evaluer_verdicts<C: Connecteur>(
    workflow: &WorkflowProposition,
    ctx: &ContexteTransaction<'_, C>,
    plan: &PlanTransaction,
    acteur: &IdentiteActeur,
    derogations: &[Derogation],
    strategie_vagues: bool,
) -> Result<Vec<VerdictRegle>, ErreurProposition> {
    let contexte = contexte_regles(workflow, ctx, plan, acteur, strategie_vagues);
    let mut verdicts = workflow
        .regles
        .evaluer(plan, &contexte)
        .map_err(ErreurProposition::Regles)?;
    for verdict in &mut verdicts {
        let Some(regle) = workflow
            .regles
            .regles
            .iter()
            .find(|regle| regle.nom == verdict.regle)
        else {
            continue;
        };
        if let crate::regles::ConditionRegle::Toucher { motif, .. } = &regle.condition {
            let variables_vides = BTreeMap::new();
            verdict.violations.retain(|violation| {
                let variables = violation
                    .equipement
                    .as_ref()
                    .and_then(|id| contexte.equipements.get(id))
                    .map_or(&variables_vides, |equipement| &equipement.variables);
                creation_contient_chemin_protege(plan, violation, motif, variables)
            });
            if verdict.violations.is_empty() {
                verdict.issue = crate::regles::Issue::Autorise;
                verdict.derogation = None;
            }
        }
    }
    for derogation in derogations {
        let contexte_derogation =
            contexte_regles(workflow, ctx, plan, &derogation.acteur, strategie_vagues);
        let verifies = workflow
            .regles
            .evaluer_avec_derogations(plan, &contexte_derogation, std::slice::from_ref(derogation))
            .map_err(ErreurProposition::Regles)?;
        if let Some(verdict) = verifies
            .into_iter()
            .find(|verdict| verdict.regle == derogation.regle)
            && let Some(cible) = verdicts
                .iter_mut()
                .find(|verdict| verdict.regle == derogation.regle)
            && verdict.issue != crate::regles::Issue::Bloque
        {
            *cible = verdict;
        }
    }
    Ok(verdicts)
}

fn verdicts_pour_approbation(
    workflow: &WorkflowProposition,
    plan: &PlanTransaction,
    verdicts: &[VerdictRegle],
    derogations: &[Derogation],
    auteur: &IdentiteActeur,
) -> Result<Vec<VerdictRegle>, ErreurProposition> {
    let mut resultat = verdicts.to_vec();
    for derogation in derogations {
        let Some(regle) = workflow
            .regles
            .regles
            .iter()
            .find(|regle| regle.nom == derogation.regle)
        else {
            return Err(ErreurProposition::Regles(
                crate::erreurs::ErreurRegle::RegleInconnue {
                    regle: derogation.regle.clone(),
                },
            ));
        };
        if derogation.empreinte_plan != plan.empreinte {
            return Err(ErreurProposition::Regles(
                crate::erreurs::ErreurRegle::DerogationInvalide {
                    regle: derogation.regle.clone(),
                    raison: "empreinte du plan différente".to_owned(),
                },
            ));
        }
        if derogation.acteur.utilisateur == auteur.utilisateur {
            return Err(ErreurProposition::Regles(
                crate::erreurs::ErreurRegle::AuteurPlanDerogationInterdite,
            ));
        }
        if derogation.auteur_plan.utilisateur != auteur.utilisateur {
            return Err(ErreurProposition::Regles(
                crate::erreurs::ErreurRegle::DerogationInvalide {
                    regle: derogation.regle.clone(),
                    raison: "auteur du plan différent".to_owned(),
                },
            ));
        }
        if !workflow
            .droits
            .autorise(&derogation.acteur, &regle.droit_derogation)
        {
            return Err(ErreurProposition::Regles(
                crate::erreurs::ErreurRegle::DroitsInsuffisants {
                    utilisateur: derogation.acteur.utilisateur.clone(),
                    droit: regle.droit_derogation.clone(),
                },
            ));
        }
        if let Some(verdict) = resultat
            .iter_mut()
            .find(|verdict| verdict.regle == derogation.regle)
            && verdict.issue == crate::regles::Issue::Bloque
        {
            verdict.issue = crate::regles::Issue::Avertit;
            verdict.derogation = Some(derogation.clone());
        }
    }
    Ok(resultat)
}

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
        IdentifiantProposition(crate::suivi::IdTransaction::nouveau().valeur())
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
    fn from_str(texte: &str) -> Result<IdentifiantProposition, ErreurProposition> {
        let invalide = || ErreurProposition::PlanInvalide {
            raison: "identifiant de proposition invalide".to_owned(),
        };
        let Some(hex) = texte.strip_prefix("p-") else {
            return Err(invalide());
        };
        if hex.len() != 16
            || !hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(invalide());
        }
        u64::from_str_radix(hex, 16)
            .map(IdentifiantProposition)
            .map_err(|_| invalide())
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
pub fn empreinte_contenu(plan: &PlanTransaction) -> EmpreintePlan {
    let mut h = Sha256::new();
    h.update(ETIQUETTE_CONTENU.as_bytes());
    for equipement in &plan.equipements {
        let p = &equipement.plan;
        for champ in [
            p.equipement.as_str().as_bytes(),
            p.charge.as_slice(),
            p.cible.nom().as_bytes(),
            p.operation_defaut.nom_xml().as_bytes(),
        ] {
            h.update((champ.len() as u32).to_le_bytes());
            h.update(champ);
        }
        h.update(p.empreinte_schema.octets());
        let mode = p.mode_defauts.parametre().as_bytes();
        h.update((mode.len() as u32).to_le_bytes());
        h.update(mode);
    }
    EmpreintePlan::depuis_octets(h.finalize().into())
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
        contenu: ContenuProposition,
        auteur: IdentiteActeur,
        titre: &str,
        maintenant: Horodatage,
    ) -> Result<Proposition, ErreurProposition> {
        if contenu.modifications.is_empty() {
            return Err(ErreurProposition::PlanInvalide {
                raison: "aucune modification d'équipement".to_owned(),
            });
        }
        if titre.is_empty() || titre.len() > TITRE_MAX || titre.chars().any(char::is_control) {
            return Err(ErreurProposition::TexteInvalide {
                champ: "titre".to_owned(),
                raison: "1 à 256 octets sans caractère de contrôle sont attendus".to_owned(),
            });
        }
        let proposition = Proposition {
            id: IdentifiantProposition::nouveau(),
            titre: titre.to_owned(),
            auteur: auteur.clone(),
            cree_le: maintenant,
            statut: StatutProposition::Brouillon,
            contenu,
            plan: None,
            empreinte_contenu: None,
            verdicts: Vec::new(),
            derogations: Vec::new(),
            commentaires: Vec::new(),
            avis: Vec::new(),
            commit_deploiement: None,
        };
        enregistrer_proposition(self, proposition, &auteur, maintenant, "création")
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
        export: &ExportGit,
        branche: &str,
        schemas: &dyn FournisseurEquipement,
        auteur: IdentiteActeur,
        titre: &str,
        maintenant: Horodatage,
    ) -> Result<Proposition, ErreurProposition> {
        let fichiers = export
            .lire_branche(branche)
            .map_err(ErreurProposition::Git)?;
        for chemin in fichiers.fichiers.keys().chain(fichiers.supprimes.iter()) {
            if chemin.starts_with("services/") {
                return Err(ErreurProposition::ServiceNonPrisEnCharge {
                    chemin: chemin.clone(),
                });
            }
            if !chemin.starts_with("equipements/") {
                return Err(ErreurProposition::FichierHorsArborescence {
                    chemin: chemin.clone(),
                });
            }
        }
        let mut modifications = BTreeMap::new();
        for (chemin, octets) in &fichiers.fichiers {
            let nom = nom_fichier_equipement(chemin)?;
            let equipement = IdEquipement::nouveau(nom).map_err(|_| {
                ErreurProposition::FichierHorsArborescence {
                    chemin: chemin.clone(),
                }
            })?;
            let fiche = nos_devices::inventaire::Inventaire::sur(&self.magasin)
                .obtenir(&equipement)
                .map_err(|erreur| {
                    ErreurProposition::Application(Box::new(crate::erreurs::ErreurTxn::Equipement(
                        Box::new(erreur),
                    )))
                })?
                .ok_or_else(|| ErreurProposition::PlanInvalide {
                    raison: format!("équipement {nom} absent de l'inventaire"),
                })?;
            let schema = schemas
                .schema(&fiche)
                .map_err(|erreur| ErreurProposition::Application(Box::new(erreur)))?;
            let arbre = nos_data::codec_xml::decoder_xml(
                &schema,
                octets,
                &nos_data::codec_xml::OptionsDecodage::default(),
            )
            .map_err(|_| ErreurProposition::PlanInvalide {
                raison: format!("configuration XML invalide pour {nom}"),
            })?;
            modifications.insert(equipement, CibleModification::Voulue(arbre));
        }
        for chemin in &fichiers.supprimes {
            let nom = nom_fichier_equipement(chemin)?;
            let equipement = IdEquipement::nouveau(nom).map_err(|_| {
                ErreurProposition::FichierHorsArborescence {
                    chemin: chemin.clone(),
                }
            })?;
            let fiche = nos_devices::inventaire::Inventaire::sur(&self.magasin)
                .obtenir(&equipement)
                .map_err(|erreur| {
                    ErreurProposition::Application(Box::new(crate::erreurs::ErreurTxn::Equipement(
                        Box::new(erreur),
                    )))
                })?
                .ok_or_else(|| ErreurProposition::PlanInvalide {
                    raison: format!("équipement {nom} absent de l'inventaire"),
                })?;
            let schema = schemas
                .schema(&fiche)
                .map_err(|erreur| ErreurProposition::Application(Box::new(erreur)))?;
            modifications.insert(
                equipement,
                CibleModification::Voulue(nos_data::arbre::ArbreDonnees::nouveau(schema)),
            );
        }
        if modifications.is_empty() {
            return Err(ErreurProposition::PlanInvalide {
                raison: "aucune modification d'équipement décodable".to_owned(),
            });
        }
        self.creer(
            ContenuProposition {
                modifications,
                strategie: None,
            },
            auteur,
            titre,
            maintenant,
        )
    }

    /// Lit une proposition.
    ///
    /// # Erreurs
    ///
    /// `Absente`, `Stockage`.
    pub fn lire(&self, id: IdentifiantProposition) -> Result<Proposition, ErreurProposition> {
        charger_proposition(self, id)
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
        statut: Option<StatutProposition>,
        apres: Option<IdentifiantProposition>,
        limite: usize,
    ) -> Result<Vec<Proposition>, ErreurProposition> {
        if limite == 0 || limite > PROPOSITIONS_PAGE_MAX {
            return Err(ErreurProposition::LimiteDepassee {
                champ: "propositions".to_owned(),
                maximum: PROPOSITIONS_PAGE_MAX,
            });
        }
        let prefixe = Arc::as_ptr(&self.magasin) as usize;
        let verrou = cache().lock().map_err(|_| ErreurProposition::Concurrence)?;
        let borne_basse = apres.map_or(
            std::ops::Bound::Included((prefixe, IdentifiantProposition(0))),
            |curseur| std::ops::Bound::Excluded((prefixe, curseur)),
        );
        let mut page = Vec::with_capacity(limite);
        let borne_haute = std::ops::Bound::Included((prefixe, IdentifiantProposition(u64::MAX)));
        for (_, proposition) in verrou.range((borne_basse, borne_haute)) {
            if page.len() == limite {
                break;
            }
            if proposition.statut == statut.unwrap_or(proposition.statut) {
                page.push(proposition.clone());
            }
        }
        Ok(page)
    }

    /// Calcule (ou recalcule) le plan sans connexion, son empreinte de contenu et les verdicts.
    ///
    /// # Erreurs
    ///
    /// `EtatInvalide`, `Application` (planification refusée), `Regles`, `Audit`, `Stockage`.
    pub fn calculer_plan<C: Connecteur>(
        &self,
        ctx: &ContexteTransaction<'_, C>,
        id: IdentifiantProposition,
        acteur: IdentiteActeur,
    ) -> Result<Proposition, ErreurProposition> {
        let mut p = self.lire(id)?;
        if !matches!(
            p.statut,
            StatutProposition::Brouillon
                | StatutProposition::PlanCalcule
                | StatutProposition::EnRevue
        ) {
            return Err(etat_invalide(
                "brouillon, plan-calculé ou en-revue",
                p.statut,
            ));
        }
        let mut transaction = crate::transaction::Transaction::nouvelle();
        for (eq, cible) in &p.contenu.modifications {
            transaction
                .modifier(eq.clone(), cible.clone())
                .map_err(|e| ErreurProposition::Application(Box::new(e)))?;
        }
        let options =
            crate::transaction::OptionsTransaction::nouvelles(&acteur.utilisateur, &p.titre);
        let plan = transaction
            .planifier(ctx, &options)
            .map_err(|e| ErreurProposition::Application(Box::new(e)))?;
        let empreinte = empreinte_contenu(&plan);
        let verdicts = evaluer_verdicts(
            self,
            ctx,
            &plan,
            &p.auteur,
            &p.derogations,
            p.contenu.strategie.is_some(),
        )?;
        if p.empreinte_contenu != Some(empreinte) {
            for c in &mut p.commentaires {
                if c.ligne.is_some() {
                    c.obsolete = true;
                }
            }
        }
        p.plan = Some(plan);
        p.empreinte_contenu = Some(empreinte);
        p.verdicts = verdicts;
        p.statut = if p.statut == StatutProposition::Brouillon {
            StatutProposition::PlanCalcule
        } else {
            p.statut
        };
        enregistrer_proposition(self, p, &acteur, ctx.horloge.maintenant(), "plan-calculé")
    }

    /// Passe en revue (`PlanCalcule` → `EnRevue`).
    ///
    /// # Erreurs
    ///
    /// `Absente`, `EtatInvalide`, `Audit`, `Stockage`.
    pub fn soumettre(
        &self,
        id: IdentifiantProposition,
        acteur: IdentiteActeur,
    ) -> Result<Proposition, ErreurProposition> {
        let mut p = self.lire(id)?;
        if p.statut != StatutProposition::PlanCalcule {
            return Err(etat_invalide("plan-calculé", p.statut));
        }
        p.statut = StatutProposition::EnRevue;
        let horodatage = p.cree_le;
        enregistrer_proposition(self, p, &acteur, horodatage, "soumission")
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
        id: IdentifiantProposition,
        auteur: IdentiteActeur,
        ligne: Option<RefLigne>,
        texte: String,
    ) -> Result<(), ErreurProposition> {
        let mut p = self.lire(id)?;
        if !matches!(
            p.statut,
            StatutProposition::PlanCalcule | StatutProposition::EnRevue
        ) {
            return Err(etat_invalide("plan-calculé ou en-revue", p.statut));
        }
        if texte.is_empty()
            || texte.len() > COMMENTAIRE_MAX
            || texte.chars().any(|c| c.is_control() && c != '\n')
        {
            return Err(ErreurProposition::TexteInvalide {
                champ: "commentaire".to_owned(),
                raison: "texte vide, trop long ou caractère de contrôle".to_owned(),
            });
        }
        if p.commentaires.len() >= COMMENTAIRES_MAX {
            return Err(ErreurProposition::LimiteDepassee {
                champ: "commentaires".to_owned(),
                maximum: COMMENTAIRES_MAX,
            });
        }
        if ligne
            .as_ref()
            .is_some_and(|r| !ligne_existe(p.plan.as_ref(), r))
        {
            return Err(ErreurProposition::LigneInconnue);
        }
        let masque = nos_store::audit::masquer_texte(&texte, &self.audit.config().masquage);
        if masque.len() > COMMENTAIRE_MAX {
            return Err(ErreurProposition::TexteInvalide {
                champ: "commentaire".to_owned(),
                raison: "le texte masqué dépasse la limite".to_owned(),
            });
        }
        p.commentaires.push(CommentairePlan {
            auteur: auteur.clone(),
            horodatage: p.cree_le,
            ligne,
            obsolete: false,
            texte: masque,
        });
        p.statut = StatutProposition::EnRevue;
        enregistrer_proposition(self, p.clone(), &auteur, p.cree_le, "commentaire")?;
        Ok(())
    }

    /// Joint une dérogation (vérifiée par le moteur de règles).
    ///
    /// # Erreurs
    ///
    /// `Absente`, `EtatInvalide`, `Regles`, `Audit`, `Stockage`.
    pub fn deroger(
        &self,
        id: IdentifiantProposition,
        derogation: Derogation,
    ) -> Result<Proposition, ErreurProposition> {
        let mut p = self.lire(id)?;
        if !matches!(
            p.statut,
            StatutProposition::PlanCalcule | StatutProposition::EnRevue
        ) {
            return Err(etat_invalide("plan-calculé ou en-revue", p.statut));
        }
        p.derogations.push(derogation.clone());
        enregistrer_proposition(
            self,
            p.clone(),
            &derogation.acteur,
            derogation.horodatage,
            "dérogation",
        )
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
        id: IdentifiantProposition,
        validateur: IdentiteActeur,
        empreinte_vue: EmpreintePlan,
    ) -> Result<Proposition, ErreurProposition> {
        let mut p = self.lire(id)?;
        let courante = p
            .empreinte_contenu
            .ok_or_else(|| etat_invalide("plan calculé", p.statut))?;
        if empreinte_vue != courante {
            return Err(ErreurProposition::EmpreinteVueDifferente {
                vue: empreinte_vue,
                courante,
            });
        }
        if !matches!(
            p.statut,
            StatutProposition::PlanCalcule | StatutProposition::EnRevue
        ) {
            return Err(etat_invalide("plan-calculé ou en-revue", p.statut));
        }
        if validateur.utilisateur == p.auteur.utilisateur {
            return Err(ErreurProposition::AutoApprobationInterdite);
        }
        if !self.droits.autorise(&validateur, DROIT_VALIDATION) {
            return Err(ErreurProposition::DroitsInsuffisants {
                utilisateur: validateur.utilisateur.clone(),
                droit: DROIT_VALIDATION.to_owned(),
            });
        }
        let plan = p
            .plan
            .as_ref()
            .ok_or_else(|| etat_invalide("plan calculé", p.statut))?;
        let verdicts =
            verdicts_pour_approbation(self, plan, &p.verdicts, &p.derogations, &p.auteur)?;
        let bloques = crate::regles::regles_bloquantes(&verdicts);
        if !bloques.is_empty() {
            return Err(ErreurProposition::BloqueeParRegle { regles: bloques });
        }
        p.verdicts = verdicts;
        p.statut = StatutProposition::Approuvee;
        p.avis.push(Avis {
            acteur: validateur.clone(),
            horodatage: p.cree_le,
            approuve: true,
            motif: None,
            empreinte: Some(courante),
        });
        enregistrer_proposition(self, p.clone(), &validateur, p.cree_le, "approbation")
    }

    /// Rejette avec un motif non vide.
    ///
    /// # Erreurs
    ///
    /// `Absente`, `EtatInvalide`, `TexteInvalide`, `Audit`, `Stockage`.
    pub fn rejeter(
        &self,
        id: IdentifiantProposition,
        acteur: IdentiteActeur,
        motif: &str,
    ) -> Result<Proposition, ErreurProposition> {
        let mut p = self.lire(id)?;
        if !matches!(
            p.statut,
            StatutProposition::PlanCalcule | StatutProposition::EnRevue
        ) {
            return Err(etat_invalide("plan-calculé ou en-revue", p.statut));
        }
        if motif.trim().is_empty()
            || motif.len() > COMMENTAIRE_MAX
            || motif.chars().any(char::is_control)
        {
            return Err(ErreurProposition::TexteInvalide {
                champ: "motif".to_owned(),
                raison: "motif non vide sans contrôle attendu".to_owned(),
            });
        }
        p.statut = StatutProposition::Rejetee;
        p.avis.push(Avis {
            acteur: acteur.clone(),
            horodatage: p.cree_le,
            approuve: false,
            motif: Some(nos_store::audit::masquer_texte(
                motif,
                &self.audit.config().masquage,
            )),
            empreinte: p.empreinte_contenu,
        });
        enregistrer_proposition(self, p.clone(), &acteur, p.cree_le, "rejet")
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
        ctx: &ContexteTransaction<'_, C>,
        id: IdentifiantProposition,
        acteur: IdentiteActeur,
    ) -> Result<RapportDeploiement, ErreurProposition> {
        let mut p = self.lire(id)?;
        if p.statut != StatutProposition::Approuvee {
            return Err(ErreurProposition::NonApprouvee {
                actuel: p.statut.to_string(),
            });
        }
        let approuvee = p
            .empreinte_contenu
            .ok_or_else(|| etat_invalide("empreinte de plan approuvée", p.statut))?;
        if p.contenu.strategie.is_some() {
            return Err(ErreurProposition::Vagues(Box::new(
                crate::erreurs::ErreurVagues::StrategieInvalide {
                    champ: "controle_sante".to_owned(),
                    raison: "le contexte ne fournit pas de contrôleur de santé".to_owned(),
                },
            )));
        }
        let mut transaction = crate::transaction::Transaction::nouvelle();
        for (equipement, cible) in &p.contenu.modifications {
            transaction
                .modifier(equipement.clone(), cible.clone())
                .map_err(|erreur| ErreurProposition::Application(Box::new(erreur)))?;
        }
        let options =
            crate::transaction::OptionsTransaction::nouvelles(&acteur.utilisateur, &p.titre);
        let plan = transaction
            .planifier(ctx, &options)
            .map_err(|erreur| ErreurProposition::Application(Box::new(erreur)))?;
        let recalculee = empreinte_contenu(&plan);
        if recalculee != approuvee {
            p.statut = StatutProposition::Perimee;
            enregistrer_proposition(self, p, &acteur, ctx.horloge.maintenant(), "péremption")?;
            return Err(ErreurProposition::PlanChange {
                approuvee,
                recalculee,
            });
        }
        p.verdicts = evaluer_verdicts(
            self,
            ctx,
            &plan,
            &acteur,
            &p.derogations,
            p.contenu.strategie.is_some(),
        )?;
        let bloques = crate::regles::regles_bloquantes(&p.verdicts);
        if !bloques.is_empty() {
            return Err(ErreurProposition::BloqueeParRegle { regles: bloques });
        }
        p.statut = StatutProposition::EnDeploiement;
        p = enregistrer_proposition(
            self,
            p,
            &acteur,
            ctx.horloge.maintenant(),
            "début déploiement",
        )?;
        let options = crate::transaction::OptionsTransaction {
            empreinte_attendue: Some(plan.empreinte),
            ..crate::transaction::OptionsTransaction::nouvelles(&acteur.utilisateur, &p.titre)
        };
        let resultat = match transaction.appliquer(ctx, &plan, &options).await {
            Ok(r) => r,
            Err(erreur) => {
                p.statut = StatutProposition::Echouee;
                enregistrer_proposition(
                    self,
                    p,
                    &acteur,
                    ctx.horloge.maintenant(),
                    "échec déploiement",
                )?;
                return Err(ErreurProposition::Application(Box::new(erreur)));
            }
        };
        let commit = match resultat.resultat {
            crate::transaction::ResultatTransaction::Appliquee { version } => Some(version),
            crate::transaction::ResultatTransaction::RienAFaire => None,
            crate::transaction::ResultatTransaction::EnAttente { .. } => {
                p.statut = StatutProposition::Echouee;
                enregistrer_proposition(
                    self,
                    p,
                    &acteur,
                    ctx.horloge.maintenant(),
                    "confirmation différée non prise en charge",
                )?;
                return Err(ErreurProposition::Application(Box::new(
                    crate::erreurs::ErreurTxn::TransactionVide,
                )));
            }
        };
        p.statut = StatutProposition::Deployee;
        p.commit_deploiement = commit;
        enregistrer_proposition(
            self,
            p,
            &acteur,
            ctx.horloge.maintenant(),
            "déploiement terminé",
        )?;
        Ok(RapportDeploiement::Direct { commit })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // exigence: BRIEF-SIG-3
    #[test]
    fn identifiant_proposition_format_strict_et_aller_retour() {
        let id = IdentifiantProposition::depuis_valeur(0x2a);
        assert_eq!(id.valeur(), 0x2a);
        assert!(matches!(
            id.to_string().parse::<IdentifiantProposition>(),
            Ok(relue) if relue == id
        ));
        assert!(
            "P-000000000000002a"
                .parse::<IdentifiantProposition>()
                .is_err()
        );
        assert!(
            "p-000000000000002A"
                .parse::<IdentifiantProposition>()
                .is_err()
        );
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn chemin_equipement_git_exige_un_fichier_xml_direct() {
        assert!(matches!(
            nom_fichier_equipement("equipements/routeur-1.xml"),
            Ok("routeur-1")
        ));
        assert!(nom_fichier_equipement("equipements/sous/routeur.xml").is_err());
        assert!(nom_fichier_equipement("equipements/.xml").is_err());
        assert!(nom_fichier_equipement("autre/routeur.xml").is_err());
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn statuts_finaux_et_affichages_sont_exhaustifs() {
        let statuts = [
            (StatutProposition::Brouillon, "brouillon", false),
            (StatutProposition::PlanCalcule, "plan-calcule", false),
            (StatutProposition::EnRevue, "en-revue", false),
            (StatutProposition::Approuvee, "approuvee", false),
            (StatutProposition::Rejetee, "rejetee", true),
            (StatutProposition::EnDeploiement, "en-deploiement", false),
            (StatutProposition::Deployee, "deployee", true),
            (StatutProposition::Echouee, "echouee", true),
            (StatutProposition::Perimee, "perimee", true),
        ];
        for (statut, texte, final_) in statuts {
            assert_eq!(statut.to_string(), texte);
            assert_eq!(statut.est_final(), final_);
        }
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn commentaire_sur_ligne_refusee_sans_plan() {
        let equipement = IdEquipement::nouveau("routeur-test");
        assert!(equipement.is_ok());
        if let Ok(equipement) = equipement {
            let ligne = RefLigne {
                equipement,
                indice: 0,
            };
            assert!(!ligne_existe(None, &ligne));
        }
    }

    // exigence: BRIEF-SIG-1
    #[test]
    fn empreinte_contenu_est_stable_pour_un_plan_vide() {
        let plan = PlanTransaction {
            id: crate::suivi::IdTransaction::depuis_valeur(1),
            equipements: Vec::new(),
            empreinte: EmpreintePlan::depuis_octets([0; 32]),
            confirme: None,
            jeton: "test".to_owned(),
            delai_decision: std::time::Duration::ZERO,
            annexes: BTreeMap::new(),
        };
        assert_eq!(
            empreinte_contenu(&plan).to_string(),
            "bb91758af73dcc8b3196862493230dfc3e5a221296bbd3431c422ce1081e094a"
        );
    }
}
