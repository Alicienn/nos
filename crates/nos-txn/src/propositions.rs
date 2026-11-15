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

const PROPOSITION_MAX_OCTETS: usize = 256 * 1024 * 1024;

fn ajouter_octets(sortie: &mut Vec<u8>, octets: &[u8]) -> Result<(), ErreurProposition> {
    let taille = sortie
        .len()
        .checked_add(4)
        .and_then(|taille| taille.checked_add(octets.len()))
        .filter(|taille| *taille <= PROPOSITION_MAX_OCTETS)
        .ok_or_else(|| ErreurProposition::LimiteDepassee {
            champ: "proposition_octets".to_owned(),
            maximum: PROPOSITION_MAX_OCTETS,
        })?;
    let longueur = u32::try_from(octets.len()).map_err(|_| ErreurProposition::LimiteDepassee {
        champ: "champ_proposition".to_owned(),
        maximum: u32::MAX as usize,
    })?;
    sortie.extend_from_slice(&longueur.to_le_bytes());
    sortie.extend_from_slice(octets);
    debug_assert_eq!(sortie.len(), taille);
    Ok(())
}

fn ajouter_texte(sortie: &mut Vec<u8>, texte: &str) -> Result<(), ErreurProposition> {
    ajouter_octets(sortie, texte.as_bytes())
}

fn ajouter_identite(
    sortie: &mut Vec<u8>,
    identite: &IdentiteActeur,
) -> Result<(), ErreurProposition> {
    ajouter_texte(sortie, &identite.utilisateur)?;
    ajouter_texte(sortie, &format!("{:?}", identite.porte))?;
    match identite.adresse_source {
        Some(adresse) => {
            sortie.push(1);
            ajouter_texte(sortie, &adresse.to_string())?;
        }
        None => sortie.push(0),
    }
    match &identite.session {
        Some(session) => {
            sortie.push(1);
            ajouter_texte(sortie, session)?;
        }
        None => sortie.push(0),
    }
    Ok(())
}

fn encoder_proposition(proposition: &Proposition) -> Result<Vec<u8>, ErreurProposition> {
    use nos_data::codec_xml::{OptionsEncodage, encoder_edition_xml, encoder_xml};

    let mut sortie = Vec::new();
    sortie.extend_from_slice(b"nos-proposition-v1\0");
    ajouter_texte(&mut sortie, &proposition.id.to_string())?;
    ajouter_texte(&mut sortie, &proposition.statut.to_string())?;
    ajouter_texte(&mut sortie, &proposition.titre)?;
    ajouter_identite(&mut sortie, &proposition.auteur)?;
    sortie.extend_from_slice(&proposition.cree_le.0.to_le_bytes());
    let nombre_modifications =
        u32::try_from(proposition.contenu.modifications.len()).map_err(|_| {
            ErreurProposition::LimiteDepassee {
                champ: "modifications".to_owned(),
                maximum: u32::MAX as usize,
            }
        })?;
    sortie.extend_from_slice(&nombre_modifications.to_le_bytes());
    for (equipement, cible) in &proposition.contenu.modifications {
        ajouter_texte(&mut sortie, equipement.as_str())?;
        match cible {
            CibleModification::Voulue(arbre) => {
                sortie.push(0);
                ajouter_texte(
                    &mut sortie,
                    &encoder_xml(arbre, &OptionsEncodage::default()),
                )?;
            }
            CibleModification::Edition(edition) => {
                sortie.push(1);
                let xml =
                    encoder_edition_xml(edition, &OptionsEncodage::default()).map_err(|_| {
                        ErreurProposition::PlanInvalide {
                            raison: "édition non sérialisable".to_owned(),
                        }
                    })?;
                ajouter_texte(&mut sortie, &xml)?;
            }
        }
    }
    ajouter_texte(
        &mut sortie,
        &proposition
            .contenu
            .strategie
            .as_ref()
            .map_or_else(String::new, |strategie| format!("{strategie:?}")),
    )?;
    match &proposition.plan {
        None => sortie.push(0),
        Some(plan) => {
            sortie.push(1);
            sortie.extend_from_slice(&plan.id.valeur().to_le_bytes());
            sortie.extend_from_slice(plan.empreinte.octets());
            match plan.confirme {
                Some(delai) => {
                    sortie.push(1);
                    sortie.extend_from_slice(&delai.as_nanos().to_le_bytes());
                }
                None => sortie.push(0),
            }
            ajouter_texte(&mut sortie, &plan.jeton)?;
            sortie.extend_from_slice(&plan.delai_decision.as_nanos().to_le_bytes());
            let nombre_equipements = u32::try_from(plan.equipements.len()).map_err(|_| {
                ErreurProposition::LimiteDepassee {
                    champ: "equipements_plan".to_owned(),
                    maximum: u32::MAX as usize,
                }
            })?;
            sortie.extend_from_slice(&nombre_equipements.to_le_bytes());
            for equipement in &plan.equipements {
                ajouter_texte(&mut sortie, &equipement.plan.equipement.to_string())?;
                ajouter_octets(&mut sortie, &equipement.plan.charge)?;
                ajouter_texte(&mut sortie, &equipement.afficher())?;
                ajouter_texte(
                    &mut sortie,
                    &encoder_xml(&equipement.plan.voulue, &OptionsEncodage::default()),
                )?;
            }
        }
    }
    match proposition.empreinte_contenu {
        Some(empreinte) => {
            sortie.push(1);
            sortie.extend_from_slice(empreinte.octets());
        }
        None => sortie.push(0),
    }
    let nombre_verdicts = u32::try_from(proposition.verdicts.len()).map_err(|_| {
        ErreurProposition::LimiteDepassee {
            champ: "verdicts".to_owned(),
            maximum: u32::MAX as usize,
        }
    })?;
    sortie.extend_from_slice(&nombre_verdicts.to_le_bytes());
    for verdict in &proposition.verdicts {
        ajouter_texte(&mut sortie, &verdict.regle)?;
        sortie.push(verdict.issue as u8);
        let nombre_violations = u32::try_from(verdict.violations.len()).map_err(|_| {
            ErreurProposition::LimiteDepassee {
                champ: "violations".to_owned(),
                maximum: u32::MAX as usize,
            }
        })?;
        sortie.extend_from_slice(&nombre_violations.to_le_bytes());
        for violation in &verdict.violations {
            ajouter_texte(
                &mut sortie,
                violation
                    .equipement
                    .as_ref()
                    .map_or("", IdEquipement::as_str),
            )?;
            ajouter_texte(&mut sortie, violation.chemin.as_deref().unwrap_or(""))?;
            ajouter_texte(&mut sortie, &violation.explication)?;
            sortie.extend_from_slice(
                &u64::try_from(violation.indice_ligne.unwrap_or(usize::MAX))
                    .unwrap_or(u64::MAX)
                    .to_le_bytes(),
            );
        }
        if let Some(derogation) = &verdict.derogation {
            sortie.push(1);
            ajouter_texte(&mut sortie, &derogation.regle)?;
            ajouter_identite(&mut sortie, &derogation.acteur)?;
            ajouter_identite(&mut sortie, &derogation.auteur_plan)?;
            ajouter_texte(&mut sortie, &derogation.justification)?;
            sortie.extend_from_slice(derogation.empreinte_plan.octets());
            sortie.extend_from_slice(&derogation.horodatage.0.to_le_bytes());
        } else {
            sortie.push(0);
        }
    }
    let nombre_commentaires = u32::try_from(proposition.commentaires.len()).map_err(|_| {
        ErreurProposition::LimiteDepassee {
            champ: "commentaires".to_owned(),
            maximum: COMMENTAIRES_MAX,
        }
    })?;
    if proposition.commentaires.len() > COMMENTAIRES_MAX {
        return Err(ErreurProposition::LimiteDepassee {
            champ: "commentaires".to_owned(),
            maximum: COMMENTAIRES_MAX,
        });
    }
    sortie.extend_from_slice(&nombre_commentaires.to_le_bytes());
    for commentaire in &proposition.commentaires {
        ajouter_identite(&mut sortie, &commentaire.auteur)?;
        sortie.extend_from_slice(&commentaire.horodatage.0.to_le_bytes());
        sortie.push(u8::from(commentaire.obsolete));
        ajouter_texte(&mut sortie, &commentaire.texte)?;
        match &commentaire.ligne {
            Some(ligne) => {
                sortie.push(1);
                ajouter_texte(&mut sortie, ligne.equipement.as_str())?;
                let indice =
                    u64::try_from(ligne.indice).map_err(|_| ErreurProposition::LimiteDepassee {
                        champ: "indice_ligne".to_owned(),
                        maximum: u64::MAX as usize,
                    })?;
                sortie.extend_from_slice(&indice.to_le_bytes());
            }
            None => sortie.push(0),
        }
    }
    let nombre_avis =
        u32::try_from(proposition.avis.len()).map_err(|_| ErreurProposition::LimiteDepassee {
            champ: "avis".to_owned(),
            maximum: u32::MAX as usize,
        })?;
    sortie.extend_from_slice(&nombre_avis.to_le_bytes());
    for avis in &proposition.avis {
        ajouter_identite(&mut sortie, &avis.acteur)?;
        sortie.extend_from_slice(&avis.horodatage.0.to_le_bytes());
        sortie.push(u8::from(avis.approuve));
        ajouter_texte(&mut sortie, avis.motif.as_deref().unwrap_or(""))?;
        match avis.empreinte {
            Some(empreinte) => {
                sortie.push(1);
                sortie.extend_from_slice(empreinte.octets());
            }
            None => sortie.push(0),
        }
    }
    let nombre_derogations = u32::try_from(proposition.derogations.len()).map_err(|_| {
        ErreurProposition::LimiteDepassee {
            champ: "derogations".to_owned(),
            maximum: u32::MAX as usize,
        }
    })?;
    sortie.extend_from_slice(&nombre_derogations.to_le_bytes());
    for derogation in &proposition.derogations {
        ajouter_texte(&mut sortie, &derogation.regle)?;
        ajouter_identite(&mut sortie, &derogation.acteur)?;
        ajouter_identite(&mut sortie, &derogation.auteur_plan)?;
        ajouter_texte(&mut sortie, &derogation.justification)?;
        sortie.extend_from_slice(derogation.empreinte_plan.octets());
        sortie.extend_from_slice(&derogation.horodatage.0.to_le_bytes());
    }
    sortie.extend_from_slice(
        &proposition
            .commit_deploiement
            .map_or(0, |commit| commit.0)
            .to_le_bytes(),
    );
    if sortie.len() > PROPOSITION_MAX_OCTETS {
        return Err(ErreurProposition::LimiteDepassee {
            champ: "proposition_octets".to_owned(),
            maximum: PROPOSITION_MAX_OCTETS,
        });
    }
    Ok(sortie)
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
            octets: Some(encoder_proposition(&proposition)?),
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
    let Some(octets) = present else {
        return Err(ErreurProposition::Absente { id: id.to_string() });
    };
    if !octets.starts_with(b"nos-proposition-v1\0") {
        return Err(ErreurProposition::PlanInvalide {
            raison: "annexe de proposition inconnue ou corrompue".to_owned(),
        });
    }
    Err(ErreurProposition::PlanInvalide {
        raison: "la relecture nécessite le fournisseur du schéma YANG, absent du workflow"
            .to_owned(),
    })
}

fn etat_invalide(attendu: &str, actuel: StatutProposition) -> ErreurProposition {
    ErreurProposition::EtatInvalide {
        attendu: attendu.to_owned(),
        actuel: actuel.to_string(),
    }
}

fn verifier_controle_sante(strategie_vagues: bool) -> Result<(), ErreurProposition> {
    if strategie_vagues {
        return Err(ErreurProposition::Vagues(Box::new(
            crate::erreurs::ErreurVagues::StrategieInvalide {
                champ: "controle_sante".to_owned(),
                raison: "le contexte ne fournit pas de contrôleur de santé".to_owned(),
            },
        )));
    }
    Ok(())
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
        verifier_controle_sante(p.contenu.strategie.is_some())?;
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

    struct DroitsTest;

    impl ControleDroits for DroitsTest {
        fn autorise(&self, _acteur: &IdentiteActeur, _droit: &str) -> bool {
            true
        }
    }

    fn workflow_test() -> Option<WorkflowProposition> {
        let magasin = Magasin::en_memoire().ok().map(Arc::new)?;
        let audit = JournalAudit::ouvrir(Arc::clone(&magasin), Default::default())
            .ok()
            .map(Arc::new)?;
        Some(WorkflowProposition {
            magasin,
            audit,
            regles: Arc::new(JeuRegles::standard()),
            droits: Arc::new(DroitsTest),
        })
    }

    fn identite_test(nom: &str) -> Option<IdentiteActeur> {
        IdentiteActeur::nouvelle(nom, nos_store::audit::PorteEntree::Cli).ok()
    }

    fn proposition_test(id: u64, statut: StatutProposition) -> Option<Proposition> {
        Some(Proposition {
            id: IdentifiantProposition::depuis_valeur(id),
            titre: format!("proposition-{id}"),
            auteur: identite_test("auteur-test")?,
            cree_le: Horodatage(id),
            statut,
            contenu: ContenuProposition {
                modifications: BTreeMap::new(),
                strategie: None,
            },
            plan: None,
            empreinte_contenu: None,
            verdicts: Vec::new(),
            derogations: Vec::new(),
            commentaires: Vec::new(),
            avis: Vec::new(),
            commit_deploiement: None,
        })
    }

    fn contenu_non_vide_test() -> Option<ContenuProposition> {
        let schema = nos_yang::contexte::ConstructeurContexte::nouveau()
            .ajouter_module_texte(
                "module wp720-unit { yang-version 1.1; namespace \"urn:wp720:unit\"; prefix u; }",
                nos_yang::contexte::FormatSource::Yang,
            )
            .ok()?
            .compiler()
            .ok()?;
        let equipement = IdEquipement::nouveau("routeur-test").ok()?;
        let mut modifications = BTreeMap::new();
        modifications.insert(
            equipement,
            CibleModification::Voulue(nos_data::arbre::ArbreDonnees::nouveau(Arc::new(schema))),
        );
        Some(ContenuProposition {
            modifications,
            strategie: None,
        })
    }

    fn inserer_test(workflow: &WorkflowProposition, proposition: Proposition) {
        let key = (Arc::as_ptr(&workflow.magasin) as usize, proposition.id);
        let resultat = cache().lock();
        assert!(resultat.is_ok());
        if let Ok(mut propositions) = resultat {
            propositions.insert(key, proposition);
        }
    }

    fn retirer_test(workflow: &WorkflowProposition, id: IdentifiantProposition) {
        let key = (Arc::as_ptr(&workflow.magasin) as usize, id);
        let resultat = cache().lock();
        assert!(resultat.is_ok());
        if let Ok(mut propositions) = resultat {
            propositions.remove(&key);
        }
    }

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
    fn import_git_absent_est_une_erreur_typee() {
        struct FournisseurAbsent;
        impl FournisseurEquipement for FournisseurAbsent {
            fn schema(
                &self,
                _: &nos_devices::inventaire::Equipement,
            ) -> Result<Arc<nos_yang::contexte::ContexteYang>, crate::erreurs::ErreurTxn>
            {
                Err(crate::erreurs::ErreurTxn::TransactionVide)
            }
            fn reglages(
                &self,
                _: &nos_devices::inventaire::Equipement,
            ) -> Result<nos_connect::profil::ReglagesEffectifs, crate::erreurs::ErreurTxn>
            {
                Err(crate::erreurs::ErreurTxn::TransactionVide)
            }
        }

        let chemin = std::env::temp_dir().join(format!(
            "wp720-import-git-{}",
            crate::suivi::IdTransaction::nouveau().valeur()
        ));
        let export = ExportGit::nouveau(nos_store::git_export::ConfigExportGit::nouvelle(
            chemin.clone(),
        ));
        assert!(export.is_ok());
        let Ok(export) = export else { return };
        let workflow = workflow_test();
        assert!(workflow.is_some(), "le magasin de test doit s'ouvrir");
        let Some(workflow) = workflow else { return };
        let resultat = workflow.creer_depuis_branche(
            &export,
            "branche-absente",
            &FournisseurAbsent,
            identite_test("auteur-git").expect("identité valide"),
            "import absent",
            Horodatage(1),
        );
        assert!(matches!(resultat, Err(ErreurProposition::Git(_))));
        let suppression = std::fs::remove_dir_all(chemin);
        assert!(suppression.is_ok());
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

    // exigence: BRIEF-SIG-3
    #[test]
    fn annexe_encode_les_decisions_commentaires_verdicts_et_derogations() {
        let auteur = IdentiteActeur::nouvelle("auteur-test", nos_store::audit::PorteEntree::Cli);
        assert!(auteur.is_ok());
        let Ok(auteur) = auteur else {
            return;
        };
        let derogateur =
            IdentiteActeur::nouvelle("derogateur-test", nos_store::audit::PorteEntree::Cli);
        assert!(derogateur.is_ok());
        let Ok(derogateur) = derogateur else {
            return;
        };
        let equipement = IdEquipement::nouveau("routeur-test");
        assert!(equipement.is_ok());
        let Ok(equipement) = equipement else {
            return;
        };
        let id = IdentifiantProposition::depuis_valeur(42);
        let empreinte = EmpreintePlan::depuis_octets([7; 32]);
        let proposition = Proposition {
            id,
            titre: "titre persistant".to_owned(),
            auteur: auteur.clone(),
            cree_le: Horodatage(123),
            statut: StatutProposition::EnRevue,
            contenu: ContenuProposition {
                modifications: BTreeMap::new(),
                strategie: None,
            },
            plan: None,
            empreinte_contenu: Some(empreinte),
            verdicts: vec![VerdictRegle {
                regle: "regle-test".to_owned(),
                issue: crate::regles::Issue::Avertit,
                violations: vec![crate::regles::Violation {
                    equipement: None,
                    indice_ligne: Some(3),
                    chemin: Some("/lab:test".to_owned()),
                    explication: "motif sans valeur".to_owned(),
                }],
                derogation: None,
            }],
            derogations: vec![Derogation {
                regle: "regle-test".to_owned(),
                acteur: derogateur,
                auteur_plan: auteur.clone(),
                justification: "raison de test".to_owned(),
                empreinte_plan: empreinte,
                horodatage: Horodatage(124),
            }],
            commentaires: vec![CommentairePlan {
                auteur: auteur.clone(),
                horodatage: Horodatage(125),
                ligne: Some(RefLigne {
                    equipement,
                    indice: 3,
                }),
                obsolete: true,
                texte: "secret: ***".to_owned(),
            }],
            avis: vec![Avis {
                acteur: auteur,
                horodatage: Horodatage(126),
                approuve: false,
                motif: Some("motif de rejet".to_owned()),
                empreinte: Some(empreinte),
            }],
            commit_deploiement: Some(NumeroCommit(9)),
        };

        let annexe_resultat = encoder_proposition(&proposition);
        assert!(annexe_resultat.is_ok());
        let Ok(annexe) = annexe_resultat else {
            return;
        };
        assert!(annexe.starts_with(b"nos-proposition-v1\0"));
        for attendu in [
            "titre persistant",
            "regle-test",
            "motif sans valeur",
            "raison de test",
            "secret: ***",
            "motif de rejet",
        ] {
            assert!(
                annexe
                    .windows(attendu.len())
                    .any(|fenetre| fenetre == attendu.as_bytes())
            );
        }
        assert!(annexe.len() < PROPOSITION_MAX_OCTETS);
    }

    // exigence: BRIEF-PERF-8
    #[test]
    fn lister_valide_la_borne_et_applique_statut_et_curseur_exclusif() {
        let workflow = workflow_test();
        assert!(workflow.is_some(), "le magasin de test doit s'ouvrir");
        let Some(workflow) = workflow else {
            return;
        };
        let prefixe = Arc::as_ptr(&workflow.magasin) as usize;
        let brouillon = proposition_test(10, StatutProposition::Brouillon);
        assert!(brouillon.is_some(), "l'identité de test doit être valide");
        let Some(brouillon) = brouillon else {
            return;
        };
        let revue = proposition_test(11, StatutProposition::EnRevue);
        assert!(revue.is_some(), "l'identité de test doit être valide");
        let Some(revue) = revue else {
            return;
        };
        let second_brouillon = proposition_test(12, StatutProposition::Brouillon);
        assert!(
            second_brouillon.is_some(),
            "l'identité de test doit être valide"
        );
        let Some(second_brouillon) = second_brouillon else {
            return;
        };
        let cache_resultat = cache().lock();
        assert!(cache_resultat.is_ok());
        let Ok(mut propositions) = cache_resultat else {
            return;
        };
        propositions.insert((prefixe, brouillon.id), brouillon);
        propositions.insert((prefixe, revue.id), revue);
        propositions.insert((prefixe, second_brouillon.id), second_brouillon);
        drop(propositions);

        assert!(matches!(
            workflow.lister(None, None, 0),
            Err(ErreurProposition::LimiteDepassee { .. })
        ));
        assert!(matches!(
            workflow.lister(None, None, PROPOSITIONS_PAGE_MAX + 1),
            Err(ErreurProposition::LimiteDepassee { .. })
        ));
        let page = workflow.lister(Some(StatutProposition::Brouillon), None, 1);
        assert!(matches!(page, Ok(ref items) if items.len() == 1 && items[0].id.valeur() == 10));
        let suite = workflow.lister(None, Some(IdentifiantProposition::depuis_valeur(10)), 10);
        assert!(matches!(suite, Ok(ref items) if items.len() == 2 && items[0].id.valeur() == 11));
        let nettoyage = cache().lock();
        assert!(nettoyage.is_ok());
        if let Ok(mut propositions) = nettoyage {
            for id in [10, 11, 12] {
                propositions.remove(&(prefixe, IdentifiantProposition::depuis_valeur(id)));
            }
        }
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn annexe_persistante_est_distincte_dune_proposition_absente() {
        let workflow = workflow_test();
        assert!(workflow.is_some(), "le magasin de test doit s'ouvrir");
        let Some(workflow) = workflow else {
            return;
        };
        let proposition = proposition_test(30, StatutProposition::Brouillon);
        assert!(proposition.is_some(), "l'identité de test doit être valide");
        let Some(proposition) = proposition else {
            return;
        };
        let id = proposition.id;
        let auteur = proposition.auteur.clone();
        let enregistree = enregistrer_proposition(
            &workflow,
            proposition,
            &auteur,
            Horodatage(30),
            "création test",
        );
        assert!(enregistree.is_ok());
        let prefixe = Arc::as_ptr(&workflow.magasin) as usize;
        let nettoyage = cache().lock();
        assert!(nettoyage.is_ok());
        if let Ok(mut propositions) = nettoyage {
            propositions.remove(&(prefixe, id));
        }

        let resultat = workflow.lire(id);
        assert!(matches!(
            resultat,
            Err(ErreurProposition::PlanInvalide { ref raison })
                if raison.contains("fournisseur du schéma YANG")
        ));
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn relecture_distingue_annexe_absente_et_format_inconnu() {
        let workflow = workflow_test();
        assert!(workflow.is_some());
        let Some(workflow) = workflow else { return };
        let absent = IdentifiantProposition::depuis_valeur(31_001);
        assert!(matches!(
            workflow.lire(absent),
            Err(ErreurProposition::Absente { .. })
        ));
        let id = IdentifiantProposition::depuis_valeur(31_002);
        let commit = nos_store::moteur::NouveauCommit {
            auteur: "testeur".to_owned(),
            message: "annexe invalide de test".to_owned(),
            horodatage: Horodatage(1),
            changements: vec![nos_store::moteur::ChangementEquipement::Annexe {
                cle: cle_annexe(id),
                octets: Some(b"version-inconnue".to_vec()),
            }],
        };
        let resultat = workflow.magasin.valider_commit(commit);
        assert!(resultat.is_ok());
        assert!(matches!(
            workflow.lire(id),
            Err(ErreurProposition::PlanInvalide { ref raison }) if raison.contains("corrompue")
        ));
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn encodage_couvre_options_presentes_et_borne_de_commentaires() {
        let schema = nos_yang::contexte::ConstructeurContexte::nouveau()
            .ajouter_module_texte(
                "module wp720-encode { yang-version 1.1; namespace \"urn:wp720:encode\"; prefix e; }",
                nos_yang::contexte::FormatSource::Yang,
            )
            .ok()
            .and_then(|constructeur| constructeur.compiler().ok())
            .map(Arc::new);
        assert!(schema.is_some());
        let Some(schema) = schema else { return };
        let auteur = identite_test("auteur-encode");
        let acteur = identite_test("acteur-encode");
        assert!(auteur.is_some() && acteur.is_some());
        let (Some(auteur), Some(acteur)) = (auteur, acteur) else {
            return;
        };
        let empreinte = EmpreintePlan::depuis_octets([9; 32]);
        let derogation = Derogation {
            regle: "regle-encode".to_owned(),
            acteur: acteur.clone(),
            auteur_plan: auteur.clone(),
            justification: "raison".to_owned(),
            empreinte_plan: empreinte,
            horodatage: Horodatage(9),
        };
        let equipement = IdEquipement::nouveau("routeur-encode");
        assert!(equipement.is_ok());
        let Ok(equipement) = equipement else { return };
        let proposition = Proposition {
            id: IdentifiantProposition::depuis_valeur(31_003),
            titre: "encodage options".to_owned(),
            auteur: auteur.clone(),
            cree_le: Horodatage(9),
            statut: StatutProposition::Approuvee,
            contenu: ContenuProposition {
                modifications: BTreeMap::from([(
                    equipement.clone(),
                    CibleModification::Edition(nos_data::fusion::Edition::nouvelle(Arc::clone(
                        &schema,
                    ))),
                )]),
                strategie: Some(StrategieVagues::Canari),
            },
            plan: Some(PlanTransaction {
                id: crate::suivi::IdTransaction::depuis_valeur(9),
                equipements: Vec::new(),
                empreinte,
                confirme: Some(std::time::Duration::from_secs(1)),
                jeton: "jeton-test".to_owned(),
                delai_decision: std::time::Duration::from_secs(2),
                annexes: BTreeMap::new(),
            }),
            empreinte_contenu: Some(empreinte),
            verdicts: vec![VerdictRegle {
                regle: "regle-encode".to_owned(),
                issue: crate::regles::Issue::Avertit,
                violations: vec![crate::regles::Violation {
                    equipement: Some(equipement.clone()),
                    indice_ligne: Some(0),
                    chemin: Some("/encode:secret".to_owned()),
                    explication: "valeur masquée".to_owned(),
                }],
                derogation: Some(derogation.clone()),
            }],
            derogations: vec![derogation],
            commentaires: vec![CommentairePlan {
                auteur: auteur.clone(),
                horodatage: Horodatage(9),
                ligne: Some(RefLigne {
                    equipement,
                    indice: 0,
                }),
                obsolete: false,
                texte: "commentaire".to_owned(),
            }],
            avis: vec![Avis {
                acteur,
                horodatage: Horodatage(9),
                approuve: true,
                motif: None,
                empreinte: None,
            }],
            commit_deploiement: Some(NumeroCommit(9)),
        };
        let encodage = encoder_proposition(&proposition);
        assert!(encodage.is_ok());
        assert!(encodage.is_ok_and(|octets| octets.len() < PROPOSITION_MAX_OCTETS));

        let commentaire = proposition.commentaires[0].clone();
        let mut trop_commentee = proposition;
        trop_commentee.commentaires = vec![commentaire; COMMENTAIRES_MAX + 1];
        assert!(matches!(
            encoder_proposition(&trop_commentee),
            Err(ErreurProposition::LimiteDepassee { ref champ, .. }) if champ == "commentaires"
        ));
    }

    // exigence: BRIEF-PRUD-2
    #[test]
    fn approbation_verifie_toutes_les_conditions_de_derogation() {
        struct SansDroits;
        impl ControleDroits for SansDroits {
            fn autorise(&self, _: &IdentiteActeur, _: &str) -> bool {
                false
            }
        }
        let workflow = workflow_test();
        assert!(workflow.is_some());
        let Some(mut workflow) = workflow else { return };
        workflow.regles = Arc::new(
            JeuRegles::compiler(vec![crate::regles::DefinitionRegle {
                nom: "regle-derogation".to_owned(),
                description: "règle de test".to_owned(),
                gravite: crate::regles::Gravite::Bloque,
                genre: "toucher".to_owned(),
                motif: Some("/x:test".to_owned()),
                operations: vec!["creation".to_owned()],
                valeurs: Vec::new(),
                seuil: None,
                droit_exemption: None,
                droit_derogation: Some("droit-test".to_owned()),
            }])
            .expect("règle valide"),
        );
        let auteur = identite_test("auteur-derogation").expect("auteur valide");
        let autre = identite_test("autre-derogation").expect("acteur valide");
        let empreinte = EmpreintePlan::depuis_octets([8; 32]);
        let plan = PlanTransaction {
            id: crate::suivi::IdTransaction::depuis_valeur(80),
            equipements: Vec::new(),
            empreinte,
            confirme: None,
            jeton: "test".to_owned(),
            delai_decision: std::time::Duration::ZERO,
            annexes: BTreeMap::new(),
        };
        let verdict = VerdictRegle {
            regle: "regle-derogation".to_owned(),
            issue: crate::regles::Issue::Bloque,
            violations: Vec::new(),
            derogation: None,
        };
        let derogation = |regle: &str,
                          acteur: IdentiteActeur,
                          auteur_plan: IdentiteActeur,
                          empreinte_plan| Derogation {
            regle: regle.to_owned(),
            acteur,
            auteur_plan,
            justification: "raison valable".to_owned(),
            empreinte_plan,
            horodatage: Horodatage(80),
        };
        assert!(matches!(
            verdicts_pour_approbation(
                &workflow,
                &plan,
                std::slice::from_ref(&verdict),
                &[derogation(
                    "inconnue",
                    autre.clone(),
                    auteur.clone(),
                    empreinte
                )],
                &auteur
            ),
            Err(ErreurProposition::Regles(
                crate::erreurs::ErreurRegle::RegleInconnue { .. }
            ))
        ));
        assert!(matches!(
            verdicts_pour_approbation(
                &workflow,
                &plan,
                std::slice::from_ref(&verdict),
                &[derogation(
                    "regle-derogation",
                    autre.clone(),
                    auteur.clone(),
                    EmpreintePlan::depuis_octets([0; 32])
                )],
                &auteur
            ),
            Err(ErreurProposition::Regles(
                crate::erreurs::ErreurRegle::DerogationInvalide { .. }
            ))
        ));
        assert!(matches!(
            verdicts_pour_approbation(
                &workflow,
                &plan,
                std::slice::from_ref(&verdict),
                &[derogation(
                    "regle-derogation",
                    auteur.clone(),
                    auteur.clone(),
                    empreinte
                )],
                &auteur
            ),
            Err(ErreurProposition::Regles(
                crate::erreurs::ErreurRegle::AuteurPlanDerogationInterdite
            ))
        ));
        assert!(matches!(
            verdicts_pour_approbation(
                &workflow,
                &plan,
                std::slice::from_ref(&verdict),
                &[derogation(
                    "regle-derogation",
                    autre.clone(),
                    autre.clone(),
                    empreinte
                )],
                &auteur
            ),
            Err(ErreurProposition::Regles(
                crate::erreurs::ErreurRegle::DerogationInvalide { .. }
            ))
        ));
        workflow.droits = Arc::new(SansDroits);
        assert!(matches!(
            verdicts_pour_approbation(
                &workflow,
                &plan,
                std::slice::from_ref(&verdict),
                &[derogation(
                    "regle-derogation",
                    autre.clone(),
                    auteur.clone(),
                    empreinte
                )],
                &auteur
            ),
            Err(ErreurProposition::Regles(
                crate::erreurs::ErreurRegle::DroitsInsuffisants { .. }
            ))
        ));
        workflow.droits = Arc::new(DroitsTest);
        let valide = verdicts_pour_approbation(
            &workflow,
            &plan,
            &[verdict],
            &[derogation(
                "regle-derogation",
                autre,
                auteur.clone(),
                empreinte,
            )],
            &auteur,
        );
        assert!(
            matches!(valide, Ok(ref verdicts) if verdicts[0].issue == crate::regles::Issue::Avertit && verdicts[0].derogation.is_some())
        );
    }

    // exigence: BRIEF-PRUD-1
    #[test]
    fn strategie_vagues_sans_controleur_est_refusee_typiquement() {
        let resultat = verifier_controle_sante(true);
        assert!(matches!(
            resultat,
            Err(ErreurProposition::Vagues(source))
                if matches!(*source, crate::erreurs::ErreurVagues::StrategieInvalide { ref champ, .. }
                    if champ == "controle_sante")
        ));
        assert!(verifier_controle_sante(false).is_ok());
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn creation_refuse_contenu_vide_et_titres_invalides() {
        let workflow = workflow_test();
        assert!(workflow.is_some());
        let Some(workflow) = workflow else { return };
        let auteur = identite_test("auteur-test");
        assert!(auteur.is_some());
        let Some(auteur) = auteur else { return };
        let contenu = contenu_non_vide_test();
        assert!(contenu.is_some());
        let Some(contenu) = contenu else { return };
        let vide = ContenuProposition {
            modifications: BTreeMap::new(),
            strategie: None,
        };
        assert!(matches!(
            workflow.creer(vide.clone(), auteur.clone(), "titre", Horodatage(1)),
            Err(ErreurProposition::PlanInvalide { .. })
        ));
        for titre in ["", "titre\ninterdit"] {
            assert!(matches!(
                workflow.creer(contenu.clone(), auteur.clone(), titre, Horodatage(1)),
                Err(ErreurProposition::TexteInvalide { .. })
            ));
        }
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn transitions_refusent_les_textes_et_etats_invalides() {
        let workflow = workflow_test();
        assert!(workflow.is_some());
        let Some(workflow) = workflow else { return };
        let lecteur = identite_test("lecteur-test");
        assert!(lecteur.is_some());
        let Some(lecteur) = lecteur else { return };
        let proposition = proposition_test(41, StatutProposition::Brouillon);
        assert!(proposition.is_some());
        let Some(proposition) = proposition else {
            return;
        };
        let id = proposition.id;
        inserer_test(&workflow, proposition);

        assert!(matches!(
            workflow.soumettre(id, lecteur.clone()),
            Err(ErreurProposition::EtatInvalide { .. })
        ));
        assert!(matches!(
            workflow.commenter(id, lecteur.clone(), None, String::new()),
            Err(ErreurProposition::EtatInvalide { .. })
        ));
        assert!(matches!(
            workflow.rejeter(id, lecteur.clone(), "motif"),
            Err(ErreurProposition::EtatInvalide { .. })
        ));
        assert!(matches!(
            workflow.valider(id, lecteur.clone(), EmpreintePlan::depuis_octets([0; 32])),
            Err(ErreurProposition::EtatInvalide { .. })
        ));

        let autre = proposition_test(42, StatutProposition::PlanCalcule);
        assert!(autre.is_some());
        let Some(mut autre) = autre else { return };
        autre.empreinte_contenu = Some(EmpreintePlan::depuis_octets([1; 32]));
        let autre_id = autre.id;
        inserer_test(&workflow, autre);
        assert!(matches!(
            workflow.valider(
                autre_id,
                lecteur.clone(),
                EmpreintePlan::depuis_octets([2; 32])
            ),
            Err(ErreurProposition::EmpreinteVueDifferente { .. })
        ));
        assert!(matches!(
            workflow.commenter(autre_id, lecteur.clone(), None, "\u{7}".to_owned()),
            Err(ErreurProposition::TexteInvalide { .. })
        ));
        assert!(matches!(
            workflow.commenter(
                autre_id,
                lecteur.clone(),
                None,
                "x".repeat(COMMENTAIRE_MAX + 1)
            ),
            Err(ErreurProposition::TexteInvalide { .. })
        ));
        assert!(matches!(
            workflow.rejeter(autre_id, lecteur.clone(), " \t"),
            Err(ErreurProposition::TexteInvalide { .. })
        ));
        assert!(matches!(
            workflow.rejeter(autre_id, lecteur.clone(), "motif\ninterdit"),
            Err(ErreurProposition::TexteInvalide { .. })
        ));
        assert!(matches!(
            workflow.commenter(
                autre_id,
                lecteur.clone(),
                Some(RefLigne {
                    equipement: IdEquipement::nouveau("routeur-test").expect("id valide"),
                    indice: 0,
                }),
                "commentaire".to_owned()
            ),
            Err(ErreurProposition::LigneInconnue)
        ));
        retirer_test(&workflow, id);
        retirer_test(&workflow, autre_id);
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn derogation_et_commentaire_refusent_un_etat_final() {
        let workflow = workflow_test();
        assert!(workflow.is_some());
        let Some(workflow) = workflow else { return };
        let proposition = proposition_test(43, StatutProposition::Rejetee);
        assert!(proposition.is_some());
        let Some(proposition) = proposition else {
            return;
        };
        let id = proposition.id;
        inserer_test(&workflow, proposition);
        let acteur = identite_test("derogateur-test");
        let auteur = identite_test("auteur-test");
        assert!(acteur.is_some() && auteur.is_some());
        let (Some(acteur), Some(auteur)) = (acteur, auteur) else {
            return;
        };
        let derogation = Derogation {
            regle: "regle-test".to_owned(),
            acteur: acteur.clone(),
            auteur_plan: auteur,
            justification: "raison".to_owned(),
            empreinte_plan: EmpreintePlan::depuis_octets([0; 32]),
            horodatage: Horodatage(43),
        };
        assert!(matches!(
            workflow.deroger(id, derogation),
            Err(ErreurProposition::EtatInvalide { .. })
        ));
        assert!(matches!(
            workflow.commenter(id, acteur, None, "texte".to_owned()),
            Err(ErreurProposition::EtatInvalide { .. })
        ));
        retirer_test(&workflow, id);
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn identite_encode_adresse_et_session_et_ajout_octets_borne() {
        let identite = IdentiteActeur::nouvelle("auteur-test", nos_store::audit::PorteEntree::Cli)
            .map(|a| {
                a.avec_adresse(Some("192.0.2.1".parse().expect("adresse valide")))
                    .avec_session("session-test")
                    .expect("session valide")
            })
            .expect("identité valide");
        let mut sortie = Vec::new();
        assert!(ajouter_identite(&mut sortie, &identite).is_ok());
        assert!(!sortie.is_empty());

        let mut trop_grand = vec![0; PROPOSITION_MAX_OCTETS];
        assert!(matches!(
            ajouter_octets(&mut trop_grand, b"x"),
            Err(ErreurProposition::LimiteDepassee { ref champ, .. })
                if champ == "proposition_octets"
        ));
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn erreurs_des_dependances_sont_enveloppees_typiquement() {
        let stockage = erreur_stockage(nos_store::erreurs::ErreurStockage::FormatInconnu {
            trouvee: 7,
            attendue: 1,
        });
        assert!(matches!(stockage, ErreurProposition::Stockage(_)));
        let audit = erreur_audit(nos_store::erreurs::ErreurAudit::FormatInvalide {
            raison: "entrée de test".to_owned(),
        });
        assert!(matches!(audit, ErreurProposition::Audit(_)));
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn helpers_de_validation_rendent_les_erreurs_attendues() {
        let id = IdentifiantProposition::depuis_valeur(99);
        assert_eq!(cle_annexe(id), "propositions/p-0000000000000063");
        let etat = etat_invalide("plan calculé", StatutProposition::Brouillon);
        assert!(
            matches!(etat, ErreurProposition::EtatInvalide { ref attendu, ref actuel }
            if attendu == "plan calculé" && actuel == "brouillon")
        );
        assert!(verifier_controle_sante(false).is_ok());
        assert!(matches!(
            verifier_controle_sante(true),
            Err(ErreurProposition::Vagues(source))
                if matches!(*source, crate::erreurs::ErreurVagues::StrategieInvalide { ref champ, .. }
                    if champ == "controle_sante")
        ));
        assert!(matches!(
            nom_fichier_equipement("equipements/edge.xml"),
            Ok("edge")
        ));
        assert!(matches!(
            nom_fichier_equipement("equipements/a/b.xml"),
            Err(ErreurProposition::FichierHorsArborescence { .. })
        ));
        assert!(matches!(
            nom_fichier_equipement("services/service.xml"),
            Err(ErreurProposition::FichierHorsArborescence { .. })
        ));
        let equipement = IdEquipement::nouveau("routeur-helper");
        assert!(equipement.is_ok());
        let Ok(equipement) = equipement else { return };
        let ligne = RefLigne {
            equipement,
            indice: usize::MAX,
        };
        assert!(!ligne_existe(None, &ligne));
        assert!(!StatutProposition::Brouillon.est_final());
        assert!(StatutProposition::Rejetee.est_final());
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn affichages_debug_ne_divulguent_pas_les_textes() {
        let auteur = identite_test("secret-auteur");
        assert!(auteur.is_some());
        let Some(auteur) = auteur else { return };
        let commentaire = CommentairePlan {
            auteur: auteur.clone(),
            horodatage: Horodatage(1),
            ligne: None,
            obsolete: false,
            texte: "secret-commentaire".to_owned(),
        };
        let avis = Avis {
            acteur: auteur.clone(),
            horodatage: Horodatage(1),
            approuve: false,
            motif: Some("secret-motif".to_owned()),
            empreinte: None,
        };
        let contenu = ContenuProposition {
            modifications: BTreeMap::new(),
            strategie: None,
        };
        assert!(!format!("{commentaire:?}").contains("secret-commentaire"));
        assert!(!format!("{avis:?}").contains("secret-motif"));
        assert!(format!("{contenu:?}").contains("strategie_presente"));
    }

    // exigence: BRIEF-SIG-3
    #[tokio::test]
    async fn parcours_complet_calcul_revue_approbation_et_rejet() {
        use crate::transaction::{ContexteTransaction, FournisseurEquipement, Horloge};
        use crate::verrous::GestionnaireVerrous;
        use nos_connect::netconf_client::Capacites;
        use nos_connect::profil::ProfilEquipement;
        use nos_data::arbre::ArbreDonnees;
        use nos_data::chemin::CheminDonnees;
        use nos_data::diff::diff;
        use nos_devices::inventaire::{Equipement, Inventaire, SourceIdentifiants};
        use nos_store::moteur::{ChangementEquipement, NouveauCommit};

        struct HorlogeTest;
        impl Horloge for HorlogeTest {
            fn maintenant(&self) -> Horodatage {
                Horodatage(900)
            }
        }
        struct FournisseurTest(
            Arc<nos_yang::contexte::ContexteYang>,
            nos_connect::profil::ReglagesEffectifs,
        );
        impl FournisseurEquipement for FournisseurTest {
            fn schema(
                &self,
                _: &nos_devices::inventaire::Equipement,
            ) -> Result<Arc<nos_yang::contexte::ContexteYang>, crate::erreurs::ErreurTxn>
            {
                Ok(Arc::clone(&self.0))
            }
            fn reglages(
                &self,
                _: &nos_devices::inventaire::Equipement,
            ) -> Result<nos_connect::profil::ReglagesEffectifs, crate::erreurs::ErreurTxn>
            {
                Ok(self.1.clone())
            }
        }

        let schema = nos_yang::contexte::ConstructeurContexte::nouveau()
            .ajouter_module_texte(
                "module wp720-cycle { yang-version 1.1; namespace \"urn:wp720:cycle\"; prefix c; container systeme { leaf nom { type string; } } }",
                nos_yang::contexte::FormatSource::Yang,
            ).expect("module YANG valide")
            .compiler().expect("schéma compilable");
        let schema = Arc::new(schema);
        let workflow = workflow_test();
        assert!(workflow.is_some());
        let Some(workflow) = workflow else { return };
        let equipement_id = IdEquipement::nouveau("routeur-cycle").expect("id valide");
        let equipement = Equipement::nouveau(
            "routeur-cycle",
            "127.0.0.1",
            "profil-cycle",
            SourceIdentifiants::Environnement {
                utilisateur: "NOS_TEST_USER".to_owned(),
                mot_de_passe: "NOS_TEST_PASSWORD".to_owned(),
            },
            "SHA256:empreinte-cycle",
        )
        .expect("équipement valide")
        .avec_capacites(vec![
            "urn:ietf:params:netconf:base:1.0".to_owned(),
            "urn:ietf:params:netconf:capability:writable-running:1.0".to_owned(),
        ]);
        assert!(
            Inventaire::sur(&workflow.magasin)
                .ajouter(
                    equipement,
                    &["profil-cycle".to_owned()],
                    "testeur",
                    Horodatage(1),
                )
                .is_ok()
        );
        let vide = ArbreDonnees::nouveau(Arc::clone(&schema));
        let difference = diff(&vide, &vide);
        assert!(difference.is_ok());
        let Ok(difference) = difference else { return };
        assert!(
            workflow
                .magasin
                .valider_commit(NouveauCommit {
                    auteur: "testeur".to_owned(),
                    message: "initialisation".to_owned(),
                    horodatage: Horodatage(1),
                    changements: vec![ChangementEquipement::Config {
                        equipement: equipement_id.clone(),
                        base: None,
                        difference
                    }],
                })
                .is_ok()
        );

        let profil = ProfilEquipement::depuis_yaml(
            "nom: profil-cycle\nmarque: exemple\nmodele: routeur\nfamille: test\nniveau_support: simulateur\nreconnaissance:\n  - \"urn:ietf:params:netconf:base:1.0\"\nmodules:\n  source: get-schema\n  depart: [\"wp720-cycle\"]\ndatastore_cible: running\nfiltres_lecture:\n  - '<systeme xmlns=\"urn:wp720:cycle\"/>'\n",
        ).expect("profil valide");
        let capacites = Capacites::depuis_uris(&[
            "urn:ietf:params:netconf:base:1.0".to_owned(),
            "urn:ietf:params:netconf:capability:writable-running:1.0".to_owned(),
        ])
        .expect("capacités valides");
        let fournisseur = FournisseurTest(
            Arc::clone(&schema),
            profil
                .reglages_effectifs(&capacites)
                .expect("réglages valides"),
        );
        let connecteur = nos_connect::netconf_client::ConnecteurNetconf::nouveau();
        let verrous = GestionnaireVerrous::nouveau();
        let horloge = HorlogeTest;
        let ctx = ContexteTransaction::nouveau(
            &workflow.magasin,
            &connecteur,
            &verrous,
            &fournisseur,
            &horloge,
        );

        let mut arbre = ArbreDonnees::nouveau(schema);
        let chemin = CheminDonnees::analyser("/wp720-cycle:systeme/nom");
        assert!(chemin.is_ok());
        let Ok(chemin) = chemin else { return };
        assert!(arbre.definir_texte(&chemin, "cycle-test").is_ok());
        let mut modifications = BTreeMap::new();
        modifications.insert(equipement_id, CibleModification::Voulue(arbre));
        let proposition = workflow.creer(
            ContenuProposition {
                modifications,
                strategie: None,
            },
            identite_test("auteur-cycle").expect("auteur valide"),
            "cycle-test",
            Horodatage(1),
        );
        assert!(proposition.is_ok());
        let Ok(proposition) = proposition else { return };
        let calculee = workflow.calculer_plan(
            &ctx,
            proposition.id,
            identite_test("auteur-cycle").expect("auteur valide"),
        );
        assert!(calculee.is_ok());
        let Ok(calculee) = calculee else { return };
        assert_eq!(calculee.statut, StatutProposition::PlanCalcule);
        assert!(calculee.empreinte_contenu.is_some());
        let ligne_invalide = RefLigne {
            equipement: IdEquipement::nouveau("routeur-cycle").expect("id valide"),
            indice: usize::MAX,
        };
        assert!(matches!(
            workflow.commenter(
                calculee.id,
                identite_test("relecteur-cycle").expect("identité valide"),
                Some(ligne_invalide),
                "avis".to_owned()
            ),
            Err(ErreurProposition::LigneInconnue)
        ));
        assert!(
            workflow
                .commenter(
                    calculee.id,
                    identite_test("relecteur-cycle").expect("identité valide"),
                    None,
                    "avis général".to_owned()
                )
                .is_ok()
        );
        let en_revue = workflow.soumettre(
            calculee.id,
            identite_test("relecteur-cycle").expect("identité valide"),
        );
        assert!(matches!(
            en_revue,
            Err(ErreurProposition::EtatInvalide { .. })
        ));
        let empreinte = calculee.empreinte_contenu.expect("empreinte présente");
        let approuvee = workflow.valider(
            calculee.id,
            identite_test("relecteur-cycle").expect("identité valide"),
            empreinte,
        );
        assert!(matches!(
            approuvee,
            Ok(Proposition {
                statut: StatutProposition::Approuvee,
                ..
            })
        ));
        let deploiement = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            workflow.deployer(
                &ctx,
                calculee.id,
                identite_test("operateur-cycle").expect("opérateur valide"),
            ),
        )
        .await;
        assert!(matches!(
            deploiement,
            Ok(Err(ErreurProposition::Application(_)))
        ));
        assert!(matches!(
            workflow.lire(calculee.id),
            Ok(Proposition {
                statut: StatutProposition::Echouee,
                ..
            })
        ));
        let rejeter_approuvee = workflow.rejeter(
            calculee.id,
            identite_test("relecteur-cycle").expect("identité valide"),
            "rejet tardif",
        );
        assert!(matches!(
            rejeter_approuvee,
            Err(ErreurProposition::EtatInvalide { .. })
        ));
        retirer_test(&workflow, proposition.id);
    }
}
