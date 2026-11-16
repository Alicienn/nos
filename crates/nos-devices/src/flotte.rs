//! Exécution bornée de tâches sur une flotte d'équipements (J8).
//!
//! L'inventaire est chargé sans ouvrir de connexion. Les tâches réservent leur mémoire et leur
//! connexion avant d'agir ; les rapports sont remis au fil de l'eau.

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nos_connect::erreurs::{ErreurConnexion, ErreurRpc};
use nos_connect::netconf_client::{
    Capacites, Connecteur, Filtre, OptionsEdition, SessionEquipement,
};
use nos_connect::profil::ReglagesEffectifs;
use nos_data::arbre::IdDatastore;
use nos_data::diff::Difference;
use nos_store::moteur::{Horodatage, IdEquipement, Magasin};
use nos_yang::contexte::ContexteYang;

use crate::ecarts::EtatSynchro;
use crate::erreurs::{ErreurEquipement, ErreurFlotte};
use crate::inventaire::{Equipement, Inventaire, decoder_fiche};

/// Nombre maximal d'équipements indexés par une flotte.
pub const EQUIPEMENTS_FLOTTE_MAX: usize = 100_000;
/// Longueur maximale d'un préfixe et d'une cause textuelle non sensible.
pub const TEXTE_FLOTTE_MAX_OCTETS: usize = 256;
/// Taille maximale initiale estimée d'une réponse de configuration.
pub const ESTIMATION_LECTURE_INITIALE_OCTETS: u64 = 1_048_576;

/// Budget partagé de mémoire, de connexions et de tâches concurrentes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetRessources {
    /// Plafond de mémoire comptée, en octets.
    pub memoire_max: u64,
    /// Nombre maximal de sessions ouvertes.
    pub connexions_max: usize,
    /// Nombre maximal d'équipements traités en même temps.
    pub parallelisme_max: usize,
    /// Délai maximal accordé à une opération de session, à la tâche personnalisée incluse.
    pub delai_operation: Duration,
}

impl Default for BudgetRessources {
    /// Budget initial : 512 Mio, 256 connexions et 64 tâches simultanées.
    fn default() -> Self {
        Self {
            memoire_max: 536_870_912,
            connexions_max: 256,
            parallelisme_max: 64,
            delai_operation: Duration::from_secs(30),
        }
    }
}

/// Opération à exécuter sur chaque équipement sélectionné.
#[derive(Clone)]
pub enum Tache {
    /// Relit la configuration et calcule les écarts avec la copie.
    VerifierEcarts,
    /// Lit la configuration de l'équipement et met à jour la copie gardée.
    SynchroniserDepuis,
    /// Exécute une tâche fournie par l'appelant.
    Personnalisee(Arc<dyn TacheEquipement>),
}

/// Ensemble d'équipements à traiter.
#[derive(Debug, Clone)]
pub enum SelectionEquipements {
    /// Tous les équipements de l'inventaire. J1 ne définit aucun état de verrouillage d'inventaire.
    Tous,
    /// Identifiants explicitement choisis.
    Liste(Vec<IdEquipement>),
    /// Tous les identifiants commençant par ce texte.
    Prefixe(String),
    /// Tous les équipements dans l'état demandé.
    Etat(EtatSynchro),
}

/// Fournit les réglages effectifs et le schéma d'un équipement.
pub trait SourceContexte: Send + Sync {
    /// Rend les réglages calculés pour l'équipement.
    fn reglages(&self, eq: &Equipement) -> Result<ReglagesEffectifs, ErreurEquipement>;

    /// Rend le contexte YANG compilé de l'équipement.
    fn schema(&self, eq: &Equipement) -> Result<Arc<ContexteYang>, ErreurEquipement>;
}

/// Vue objet-sûre des opérations autorisées à une tâche personnalisée.
///
/// Les méthodes asynchrones de `SessionEquipement` utilisent des types de retour opaques et ne sont
/// pas directement appelables par objet dynamique ; seuls la lecture, l'édition de configuration et
/// la fermeture sont exposées. Chaque appel reçoit une échéance finie ; l'expiration annule le futur,
/// ferme la session et libère la connexion. La tâche entière a également le même délai maximal.
pub trait SessionTache: Send {
    /// Lit la configuration demandée depuis l'équipement.
    fn lire_config<'a>(
        &'a mut self,
        echeance: std::time::Instant,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, ErreurEquipement>> + Send + 'a>>;

    /// Envoie la charge de configuration exacte au connecteur.
    fn editer<'a>(
        &'a mut self,
        charge: &'a [u8],
        echeance: std::time::Instant,
    ) -> Pin<Box<dyn Future<Output = Result<(), ErreurEquipement>> + Send + 'a>>;

    /// Ferme explicitement la session après succès, échec ou annulation.
    fn fermer<'a>(
        &'a mut self,
        echeance: std::time::Instant,
    ) -> Pin<Box<dyn Future<Output = Result<(), ErreurEquipement>> + Send + 'a>>;
}

/// Résultat normalisé de la tâche effectuée sur un équipement.
#[derive(Clone, PartialEq, Eq)]
pub enum ResultatEquipement {
    /// La configuration gardée et lue sont identiques.
    EnPhase,
    /// La configuration lue diffère de la copie gardée.
    Ecart,
    /// La copie gardée a été remplacée par la lecture de l'équipement.
    Synchronise,
    /// Résultat propre à une tâche personnalisée, sous forme de message borné.
    Personnalise(String),
}

impl std::fmt::Debug for ResultatEquipement {
    /// Expurge le texte fourni par une tâche personnalisée.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EnPhase => f.write_str("EnPhase"),
            Self::Ecart => f.write_str("Ecart"),
            Self::Synchronise => f.write_str("Synchronise"),
            Self::Personnalise(_) => f.write_str("Personnalise([détails expurgés])"),
        }
    }
}

/// Sortie d'une tâche personnalisée, avec sa différence facultative.
#[derive(Clone)]
pub struct SortieTache {
    /// Résultat remis dans le rapport de flotte.
    pub resultat: ResultatEquipement,
    /// Différence calculée, si l'opération en produit une.
    pub difference: Option<Difference>,
}

impl std::fmt::Debug for SortieTache {
    /// Ne révèle pas les valeurs éventuelles contenues dans une différence de configuration.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SortieTache")
            .field("resultat", &self.resultat)
            .field(
                "difference",
                &self.difference.as_ref().map(|_| "[expurgée]"),
            )
            .finish()
    }
}

/// Fonction personnalisée appliquée à un équipement et une session bornée.
pub trait TacheEquipement: Send + Sync {
    /// Exécute une opération et rend son résultat sans conserver la session.
    fn executer<'a>(
        &'a self,
        eq: &'a Equipement,
        session: &'a mut dyn SessionTache,
    ) -> Pin<Box<dyn Future<Output = Result<SortieTache, ErreurEquipement>> + Send + 'a>>;
}

/// Récepteur synchrone des résultats individuels ; la flotte ne garde pas ces rapports.
pub trait RecepteurResultats: Send + Sync {
    /// Reçoit le résultat d'un équipement avant que sa mémoire de travail soit libérée.
    fn recevoir(&self, r: &RapportEquipement);
}

/// Résultat détaillé pour un équipement.
pub struct RapportEquipement {
    /// Équipement traité.
    pub equipement: IdEquipement,
    /// Résultat ou échec de l'opération.
    pub resultat: Result<ResultatEquipement, ErreurFlotte>,
    /// Temps total de la tâche pour cet équipement.
    pub duree: Duration,
    /// Temps propre à l'outil, hors attente réseau.
    pub duree_propre_outil: Duration,
    /// Temps cumulé d'attente des réponses réseau pour cet équipement.
    pub duree_attente_equipement: Duration,
}

/// Rapport agrégé d'une tâche exécutée sur une flotte.
#[derive(Debug, Clone)]
pub struct RapportFlotte {
    /// Heure de début de la tâche.
    pub debut: Horodatage,
    /// Durée totale de la tâche.
    pub duree_totale: Duration,
    /// Nombre d'équipements sélectionnés.
    pub total: u64,
    /// Nombre d'équipements encore en phase de travail à la clôture.
    pub en_phase: u64,
    /// Nombre d'équipements hors phase.
    pub hors_phase: u64,
    /// Nombre d'équipements synchronisés.
    pub synchronises: u64,
    /// Nombre d'échecs.
    pub echecs: u64,
    /// Premiers échecs, limités à 1 000 entrées.
    pub premiers_echecs: Vec<(IdEquipement, String)>,
    /// Durée médiane par équipement.
    pub duree_p50: Duration,
    /// 99e percentile de durée par équipement.
    pub duree_p99: Duration,
    /// Part du temps total imputable à l'outil (`BRIEF-PERF-2`).
    pub taux_surcout_outil: f64,
    /// Pic de mémoire comptée pendant la tâche.
    pub pic_memoire_comptee: u64,
}

impl std::fmt::Debug for RapportEquipement {
    /// N'affiche jamais le texte fourni par une tâche ou une erreur distante.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RapportEquipement")
            .field("equipement", &self.equipement)
            .field("resultat", &self.resultat.as_ref().map(|_| "[résultat]"))
            .field("duree", &self.duree)
            .field("duree_propre_outil", &self.duree_propre_outil)
            .field("duree_attente_equipement", &self.duree_attente_equipement)
            .finish()
    }
}

/// Instantané des compteurs de la flotte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EtatFlotte {
    /// Nombre d'équipements chargés.
    pub nombre: usize,
    /// Sessions actuellement ouvertes.
    pub connexions_ouvertes: usize,
    /// Tâches actuellement actives.
    pub taches_en_cours: usize,
    /// Mémoire comptée actuellement réservée.
    pub memoire_comptee: u64,
    /// Pic de mémoire comptée depuis le démarrage.
    pub pic_memoire_comptee: u64,
}

/// Suivi d'une tâche démarrée sur la flotte.
pub struct SuiviTache {
    resultat: tokio::sync::oneshot::Receiver<Result<RapportFlotte, ErreurFlotte>>,
    progression: Arc<AtomicU64>,
    total: u64,
    annulation: Arc<AtomicBool>,
    changement: tokio::sync::watch::Sender<u64>,
}

impl SuiviTache {
    /// Attend la fin et rend le rapport agrégé.
    pub async fn attendre(self) -> Result<RapportFlotte, ErreurFlotte> {
        match self.resultat.await {
            Ok(res) => res,
            Err(_) => Err(ErreurFlotte::ReglagesInvalides),
        }
    }

    /// Rend le nombre terminé et le nombre total.
    pub fn progression(&self) -> (u64, u64) {
        (self.progression.load(Ordering::Relaxed), self.total)
    }

    /// Demande l'arrêt de la tâche.
    pub fn annuler(&self) {
        self.annulation.store(true, Ordering::SeqCst);
        self.changement.send_modify(|v| *v = v.wrapping_add(1));
    }
}

/// Entrée compacte de l'index de flotte (<= 120 octets, invariant F3).
#[derive(Clone)]
struct EntreeIndex {
    id: IdEquipement,
    estimation_octets: u64,
}

fn selectionner(
    inventaire: &[EntreeIndex],
    selection: &SelectionEquipements,
    etats: &Mutex<HashMap<IdEquipement, EtatSynchro>>,
) -> Result<Vec<EntreeIndex>, ErreurFlotte> {
    let resultat = match selection {
        SelectionEquipements::Tous => inventaire.to_vec(),
        SelectionEquipements::Prefixe(prefixe) => {
            if prefixe.chars().count() > 64 {
                return Err(ErreurFlotte::SelectionInvalide {
                    raison: "préfixe supérieur à 64 caractères".to_owned(),
                });
            }
            if prefixe.is_empty() {
                inventaire.to_vec()
            } else {
                inventaire
                    .iter()
                    .filter(|e| e.id.as_str().starts_with(prefixe))
                    .cloned()
                    .collect()
            }
        }
        SelectionEquipements::Liste(ids) => {
            if ids.len() > EQUIPEMENTS_FLOTTE_MAX {
                return Err(ErreurFlotte::SelectionInvalide {
                    raison: "liste supérieure à la limite".to_owned(),
                });
            }
            let mut vus = HashSet::with_capacity(ids.len());
            let mut resultat = Vec::with_capacity(ids.len());
            for id in ids {
                if !vus.insert(id) {
                    return Err(ErreurFlotte::SelectionInvalide {
                        raison: "identifiant en double".to_owned(),
                    });
                }
                match inventaire.binary_search_by(|e| e.id.cmp(id)) {
                    Ok(pos) => resultat.push(inventaire[pos].clone()),
                    Err(_) => {
                        return Err(ErreurFlotte::SelectionInvalide {
                            raison: format!("équipement {id} inconnu"),
                        });
                    }
                }
            }
            resultat
        }
        SelectionEquipements::Etat(etat) => {
            let index = etats.lock().map_err(|_| ErreurFlotte::ReglagesInvalides)?;
            inventaire
                .iter()
                .filter(|eq| {
                    index
                        .get(&eq.id)
                        .copied()
                        .unwrap_or(EtatSynchro::JamaisSynchronise)
                        == *etat
                })
                .cloned()
                .collect()
        }
    };
    if resultat.len() > EQUIPEMENTS_FLOTTE_MAX {
        return Err(ErreurFlotte::SelectionInvalide {
            raison: "sélection supérieure à la limite".to_owned(),
        });
    }
    Ok(resultat)
}

struct AgrStats {
    en_phase: u64,
    hors_phase: u64,
    synchronises: u64,
    echecs: u64,
    erreurs: Vec<(IdEquipement, String)>,
    bins: [u64; 64],
    duree: Duration,
    attente: Duration,
    debordement_duree: bool,
}

impl AgrStats {
    fn nouveau() -> Self {
        Self {
            en_phase: 0,
            hors_phase: 0,
            synchronises: 0,
            echecs: 0,
            erreurs: Vec::new(),
            bins: [0; 64],
            duree: Duration::ZERO,
            attente: Duration::ZERO,
            debordement_duree: false,
        }
    }

    fn ajouter(&mut self, rapport: &RapportEquipement) {
        match &rapport.resultat {
            Ok(ResultatEquipement::EnPhase) => self.en_phase += 1,
            Ok(ResultatEquipement::Ecart) => self.hors_phase += 1,
            Ok(ResultatEquipement::Synchronise) => self.synchronises += 1,
            Ok(ResultatEquipement::Personnalise(_)) => self.en_phase += 1,
            Err(e) => {
                self.echecs += 1;
                if self.erreurs.len() < 1_000 {
                    self.erreurs
                        .push((rapport.equipement.clone(), texte_borne(&e.to_string())));
                }
            }
        }
        let nanos = rapport.duree.as_nanos();
        let bin = if nanos == 0 {
            0
        } else {
            (127 - nanos.leading_zeros() as usize).min(63)
        };
        self.bins[bin] += 1;
        match self.duree.checked_add(rapport.duree) {
            Some(d) => self.duree = d,
            None => self.debordement_duree = true,
        }
        match self.attente.checked_add(rapport.duree_attente_equipement) {
            Some(a) => self.attente = a,
            None => self.debordement_duree = true,
        }
    }

    fn total_traite(&self) -> u64 {
        self.en_phase
            .saturating_add(self.hors_phase)
            .saturating_add(self.synchronises)
            .saturating_add(self.echecs)
    }

    fn percentile(&self, p: u64) -> Duration {
        let total = self.total_traite();
        if total == 0 {
            return Duration::ZERO;
        }
        let cible = total.saturating_mul(p).saturating_add(99) / 100;
        let mut cumul = 0u64;
        for (i, n) in self.bins.iter().enumerate() {
            cumul = cumul.saturating_add(*n);
            if cumul >= cible {
                return Duration::from_nanos(if i == 0 {
                    0
                } else {
                    1u64.checked_shl(i as u32).unwrap_or(u64::MAX)
                });
            }
        }
        Duration::MAX
    }

    fn terminer(
        self,
        debut: Horodatage,
        duree_totale: Duration,
        pic: u64,
    ) -> Result<RapportFlotte, ErreurFlotte> {
        if self.debordement_duree {
            return Err(ErreurFlotte::ReglagesInvalides);
        }
        let taux = if self.duree.is_zero() {
            0.0
        } else {
            self.duree.saturating_sub(self.attente).as_secs_f64() / self.duree.as_secs_f64()
        };
        let p50 = self.percentile(50);
        let p99 = self.percentile(99);
        let total = self.total_traite();
        Ok(RapportFlotte {
            debut,
            duree_totale,
            total,
            en_phase: self.en_phase,
            hors_phase: self.hors_phase,
            synchronises: self.synchronises,
            echecs: self.echecs,
            premiers_echecs: self.erreurs,
            duree_p50: p50,
            duree_p99: p99,
            taux_surcout_outil: taux.clamp(0.0, 1.0),
            pic_memoire_comptee: pic,
        })
    }
}

fn texte_borne(texte: &str) -> String {
    let mut fin = texte.len().min(TEXTE_FLOTTE_MAX_OCTETS);
    while !texte.is_char_boundary(fin) {
        fin -= 1;
    }
    texte[..fin].to_owned()
}

fn calcul_reservation(estimation_octets: u64) -> Result<u64, ErreurFlotte> {
    let marge = estimation_octets
        .checked_mul(4)
        .ok_or(ErreurFlotte::ReglagesInvalides)?;
    Ok(marge.max(ESTIMATION_LECTURE_INITIALE_OCTETS))
}

struct EtatOrdonnanceur {
    taches_actives: usize,
    connexions_en_cours: usize,
    memoire_reservee: u64,
    prochain_lot: u64,
    file_lots: VecDeque<u64>,
}

struct Ordonnanceur {
    etat: Mutex<EtatOrdonnanceur>,
    changement: tokio::sync::watch::Sender<u64>,
    connexions_ouvertes: AtomicUsize,
    pic_memoire: AtomicU64,
    taches_planifiees: AtomicUsize,
}

impl Ordonnanceur {
    fn nouveau() -> Self {
        let (changement, _) = tokio::sync::watch::channel(0u64);
        Self {
            etat: Mutex::new(EtatOrdonnanceur {
                taches_actives: 0,
                connexions_en_cours: 0,
                memoire_reservee: 0,
                prochain_lot: 1,
                file_lots: VecDeque::new(),
            }),
            changement,
            connexions_ouvertes: AtomicUsize::new(0),
            pic_memoire: AtomicU64::new(0),
            taches_planifiees: AtomicUsize::new(0),
        }
    }

    fn notifier_changement(&self) {
        self.changement.send_modify(|v| *v = v.wrapping_add(1));
    }

    fn enregistrer_lot(&self) -> Result<u64, ErreurFlotte> {
        let mut etat = self
            .etat
            .lock()
            .map_err(|_| ErreurFlotte::ReglagesInvalides)?;
        let id = etat.prochain_lot;
        etat.prochain_lot = id.checked_add(1).ok_or(ErreurFlotte::ReglagesInvalides)?;
        etat.file_lots.push_back(id);
        Ok(id)
    }

    fn retirer_lot(&self, lot_id: u64) {
        let mut etat = self
            .etat
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if let Some(pos) = etat.file_lots.iter().position(|&id| id == lot_id) {
            etat.file_lots.remove(pos);
        }
        drop(etat);
        self.notifier_changement();
    }
}

struct LotGarde {
    ordonnanceur: Arc<Ordonnanceur>,
    lot_id: u64,
    retire: bool,
}

impl LotGarde {
    fn nouveau(ordonnanceur: Arc<Ordonnanceur>, lot_id: u64) -> Self {
        Self {
            ordonnanceur,
            lot_id,
            retire: false,
        }
    }

    fn retirer(&mut self) {
        if !self.retire {
            self.retire = true;
            self.ordonnanceur.retirer_lot(self.lot_id);
        }
    }
}

impl Drop for LotGarde {
    fn drop(&mut self) {
        self.retirer();
    }
}

struct TachePlanifieeGarde {
    ordonnanceur: Arc<Ordonnanceur>,
}

impl Drop for TachePlanifieeGarde {
    fn drop(&mut self) {
        self.ordonnanceur
            .taches_planifiees
            .fetch_sub(1, Ordering::SeqCst);
    }
}

struct PermisExecution {
    ordonnanceur: Arc<Ordonnanceur>,
    reservation: u64,
    connexion_reservee: bool,
    session_ouverte: bool,
}

impl PermisExecution {
    fn marquer_session_ouverte(&mut self) {
        if !self.session_ouverte {
            self.session_ouverte = true;
            self.ordonnanceur
                .connexions_ouvertes
                .fetch_add(1, Ordering::SeqCst);
        }
    }

    fn liberer_connexion(&mut self) {
        if self.session_ouverte {
            self.session_ouverte = false;
            self.ordonnanceur
                .connexions_ouvertes
                .fetch_sub(1, Ordering::SeqCst);
        }
        if self.connexion_reservee {
            self.connexion_reservee = false;
            let mut etat = self
                .ordonnanceur
                .etat
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            etat.connexions_en_cours = etat.connexions_en_cours.saturating_sub(1);
            drop(etat);
            self.ordonnanceur.notifier_changement();
        }
    }
}

impl Drop for PermisExecution {
    fn drop(&mut self) {
        if self.session_ouverte {
            self.session_ouverte = false;
            self.ordonnanceur
                .connexions_ouvertes
                .fetch_sub(1, Ordering::SeqCst);
        }
        let mut etat = self
            .ordonnanceur
            .etat
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        etat.taches_actives = etat.taches_actives.saturating_sub(1);
        etat.memoire_reservee = etat.memoire_reservee.saturating_sub(self.reservation);
        if self.connexion_reservee {
            self.connexion_reservee = false;
            etat.connexions_en_cours = etat.connexions_en_cours.saturating_sub(1);
        }
        drop(etat);
        self.ordonnanceur.notifier_changement();
    }
}

enum AcquiertPermis {
    Permis(PermisExecution, BudgetRessources),
    RefusImmediat(ErreurFlotte),
    Annule,
}

async fn acquerir_permis(
    ordonnanceur: &Arc<Ordonnanceur>,
    budgets: &Arc<Mutex<BudgetRessources>>,
    lot_garde: &mut LotGarde,
    est_dernier_du_lot: bool,
    equipement: &IdEquipement,
    estimation_octets: u64,
    annulation: &AtomicBool,
) -> AcquiertPermis {
    let reservation = match calcul_reservation(estimation_octets) {
        Ok(r) => r,
        Err(e) => {
            if est_dernier_du_lot {
                lot_garde.retirer();
            }
            return AcquiertPermis::RefusImmediat(e);
        }
    };

    let mut rx = ordonnanceur.changement.subscribe();
    loop {
        let _ = rx.borrow_and_update();
        if annulation.load(Ordering::SeqCst) {
            lot_garde.retirer();
            return AcquiertPermis::Annule;
        }
        let reglage = match budgets.lock() {
            Ok(b) => *b,
            Err(_) => {
                if est_dernier_du_lot {
                    lot_garde.retirer();
                }
                return AcquiertPermis::RefusImmediat(ErreurFlotte::ReglagesInvalides);
            }
        };
        if reglage.delai_operation.is_zero()
            || Instant::now()
                .checked_add(reglage.delai_operation)
                .is_none()
        {
            if est_dernier_du_lot {
                lot_garde.retirer();
            }
            return AcquiertPermis::RefusImmediat(ErreurFlotte::ReglagesInvalides);
        }

        let mut peut_acquerir = false;
        {
            let mut etat = match ordonnanceur.etat.lock() {
                Ok(e) => e,
                Err(_) => {
                    if est_dernier_du_lot {
                        lot_garde.retirer();
                    }
                    return AcquiertPermis::RefusImmediat(ErreurFlotte::ReglagesInvalides);
                }
            };
            if etat.file_lots.front() == Some(&lot_garde.lot_id) {
                if reservation > reglage.memoire_max {
                    drop(etat);
                    if est_dernier_du_lot {
                        lot_garde.retirer();
                    }
                    return AcquiertPermis::RefusImmediat(ErreurFlotte::BudgetDepasse {
                        equipement: equipement.clone(),
                        besoin: reservation,
                        budget: reglage.memoire_max,
                    });
                }
                if etat.taches_actives < reglage.parallelisme_max
                    && etat.connexions_en_cours < reglage.connexions_max
                    && etat
                        .memoire_reservee
                        .checked_add(reservation)
                        .is_some_and(|total| total <= reglage.memoire_max)
                {
                    etat.taches_actives += 1;
                    etat.connexions_en_cours += 1;
                    etat.memoire_reservee += reservation;
                    ordonnanceur
                        .pic_memoire
                        .fetch_max(etat.memoire_reservee, Ordering::Relaxed);
                    peut_acquerir = true;
                }
            }
        }

        if peut_acquerir {
            if est_dernier_du_lot {
                lot_garde.retirer();
            }
            return AcquiertPermis::Permis(
                PermisExecution {
                    ordonnanceur: Arc::clone(ordonnanceur),
                    reservation,
                    connexion_reservee: true,
                    session_ouverte: false,
                },
                reglage,
            );
        }

        if rx.changed().await.is_err() {
            lot_garde.retirer();
            return AcquiertPermis::Annule;
        }
    }
}

struct SessionChrono<S: SessionEquipement> {
    interne: S,
    attente_nanos: Arc<AtomicU64>,
    taille_lue_max: Arc<AtomicU64>,
}

impl<S: SessionEquipement> SessionChrono<S> {
    fn ajouter_attente(&self, debut: Instant) {
        let dt = debut.elapsed();
        let ns = u64::try_from(dt.as_nanos()).unwrap_or(u64::MAX);
        self.attente_nanos.fetch_add(ns, Ordering::Relaxed);
    }
}

impl<S: SessionEquipement> SessionEquipement for SessionChrono<S> {
    fn capacites(&self) -> &Capacites {
        self.interne.capacites()
    }

    fn est_utilisable(&self) -> bool {
        self.interne.est_utilisable()
    }

    fn reglages(&self) -> Option<&ReglagesEffectifs> {
        self.interne.reglages()
    }

    fn derniers_avertissements(&self) -> &[ErreurRpc] {
        self.interne.derniers_avertissements()
    }

    async fn lire_config(
        &mut self,
        source: IdDatastore,
        filtre: Option<&Filtre>,
    ) -> Result<Vec<u8>, ErreurConnexion> {
        let t0 = Instant::now();
        let res = self.interne.lire_config(source, filtre).await;
        self.ajouter_attente(t0);
        if let Ok(ref octets) = res {
            self.taille_lue_max
                .fetch_max(octets.len() as u64, Ordering::Relaxed);
        }
        res
    }

    async fn lire_etat(&mut self, filtre: Option<&Filtre>) -> Result<Vec<u8>, ErreurConnexion> {
        let t0 = Instant::now();
        let res = self.interne.lire_etat(filtre).await;
        self.ajouter_attente(t0);
        res
    }

    async fn obtenir_schema(
        &mut self,
        identifiant: &str,
        version: Option<&str>,
        format: &str,
    ) -> Result<String, ErreurConnexion> {
        let t0 = Instant::now();
        let res = self
            .interne
            .obtenir_schema(identifiant, version, format)
            .await;
        self.ajouter_attente(t0);
        res
    }

    async fn editer(
        &mut self,
        cible: IdDatastore,
        config: &[u8],
        options: &OptionsEdition,
    ) -> Result<(), ErreurConnexion> {
        let t0 = Instant::now();
        let res = self.interne.editer(cible, config, options).await;
        self.ajouter_attente(t0);
        res
    }

    async fn verrouiller(&mut self, cible: IdDatastore) -> Result<(), ErreurConnexion> {
        let t0 = Instant::now();
        let res = self.interne.verrouiller(cible).await;
        self.ajouter_attente(t0);
        res
    }

    async fn deverrouiller(&mut self, cible: IdDatastore) -> Result<(), ErreurConnexion> {
        let t0 = Instant::now();
        let res = self.interne.deverrouiller(cible).await;
        self.ajouter_attente(t0);
        res
    }

    async fn valider(&mut self, source: IdDatastore) -> Result<(), ErreurConnexion> {
        let t0 = Instant::now();
        let res = self.interne.valider(source).await;
        self.ajouter_attente(t0);
        res
    }

    async fn valider_candidat(&mut self) -> Result<(), ErreurConnexion> {
        let t0 = Instant::now();
        let res = self.interne.valider_candidat().await;
        self.ajouter_attente(t0);
        res
    }

    async fn commit_confirme(
        &mut self,
        delai: Duration,
        persist: Option<&str>,
    ) -> Result<(), ErreurConnexion> {
        let t0 = Instant::now();
        let res = self.interne.commit_confirme(delai, persist).await;
        self.ajouter_attente(t0);
        res
    }

    async fn confirmer_commit(&mut self, persist_id: Option<&str>) -> Result<(), ErreurConnexion> {
        let t0 = Instant::now();
        let res = self.interne.confirmer_commit(persist_id).await;
        self.ajouter_attente(t0);
        res
    }

    async fn annuler_commit(&mut self, persist_id: Option<&str>) -> Result<(), ErreurConnexion> {
        let t0 = Instant::now();
        let res = self.interne.annuler_commit(persist_id).await;
        self.ajouter_attente(t0);
        res
    }

    async fn commit_confirme_prolonge(
        &mut self,
        delai: Duration,
        persist_id: &str,
        nouveau_jeton: Option<&str>,
    ) -> Result<(), ErreurConnexion> {
        let t0 = Instant::now();
        let res = self
            .interne
            .commit_confirme_prolonge(delai, persist_id, nouveau_jeton)
            .await;
        self.ajouter_attente(t0);
        res
    }

    async fn abandonner(&mut self) -> Result<(), ErreurConnexion> {
        let t0 = Instant::now();
        let res = self.interne.abandonner().await;
        self.ajouter_attente(t0);
        res
    }

    async fn fermer(self) -> Result<(), ErreurConnexion> {
        let t0 = Instant::now();
        let attente_nanos = Arc::clone(&self.attente_nanos);
        let res = self.interne.fermer().await;
        let dt = t0.elapsed();
        let ns = u64::try_from(dt.as_nanos()).unwrap_or(u64::MAX);
        attente_nanos.fetch_add(ns, Ordering::Relaxed);
        res
    }
}

struct ExecutionDeps<C: Connecteur> {
    connecteur: Arc<C>,
    magasin: Arc<Magasin>,
    contexte: Arc<dyn SourceContexte>,
    horodatage: Horodatage,
}

fn lire_equipement_magasin(
    magasin: &Magasin,
    id: &IdEquipement,
) -> Result<Equipement, ErreurFlotte> {
    let octets = magasin
        .lire_fiche(id)
        .map_err(|e| {
            ErreurFlotte::Equipement(Box::new(ErreurEquipement::Stockage {
                equipement: id.clone(),
                source: e,
            }))
        })?
        .ok_or_else(|| {
            ErreurFlotte::Equipement(Box::new(ErreurEquipement::EquipementInconnu {
                id: id.clone(),
            }))
        })?;
    decoder_fiche(id, &octets).map_err(|e| ErreurFlotte::Equipement(Box::new(e)))
}

async fn executer_equipement<C: Connecteur>(
    deps: ExecutionDeps<C>,
    id: IdEquipement,
    tache: Tache,
    reglage: BudgetRessources,
    mut permis: PermisExecution,
) -> (RapportEquipement, Option<EtatSynchro>, u64) {
    let debut = Instant::now();
    let attente_nanos = Arc::new(AtomicU64::new(0));
    let taille_lue_max = Arc::new(AtomicU64::new(0));

    let resultat = match lire_equipement_magasin(&deps.magasin, &id) {
        Err(e) => Err(e),
        Ok(eq) => match Inventaire::cible_ssh(&eq) {
            Err(e) => Err(ErreurFlotte::Equipement(Box::new(e))),
            Ok(cible) => {
                let t0_ouverture = Instant::now();
                let ouverture = tokio::time::timeout(
                    reglage.delai_operation,
                    deps.connecteur.ouvrir(&cible, None),
                )
                .await;
                let ns_ouverture =
                    u64::try_from(t0_ouverture.elapsed().as_nanos()).unwrap_or(u64::MAX);
                attente_nanos.fetch_add(ns_ouverture, Ordering::Relaxed);

                match ouverture {
                    Err(_) => Err(ErreurFlotte::DelaiTache {
                        equipement: id.clone(),
                        delai: reglage.delai_operation,
                    }),
                    Ok(Err(e)) => Err(ErreurFlotte::Equipement(Box::new(
                        ErreurEquipement::depuis_connexion(id.clone(), e),
                    ))),
                    Ok(Ok(session_brute)) => {
                        permis.marquer_session_ouverte();
                        let mut session_opt = Some(SessionChrono {
                            interne: session_brute,
                            attente_nanos: Arc::clone(&attente_nanos),
                            taille_lue_max: Arc::clone(&taille_lue_max),
                        });

                        let op = tokio::time::timeout(reglage.delai_operation, async {
                            match tache {
                                Tache::VerifierEcarts => {
                                    let schema = deps
                                        .contexte
                                        .schema(&eq)
                                        .map_err(|e| ErreurFlotte::Equipement(Box::new(e)))?;
                                    let reglages = deps
                                        .contexte
                                        .reglages(&eq)
                                        .map_err(|e| ErreurFlotte::Equipement(Box::new(e)))?;
                                    let Some(session) = session_opt.as_mut() else {
                                        return Err(ErreurFlotte::Equipement(Box::new(
                                            ErreurEquipement::depuis_connexion(
                                                eq.id.clone(),
                                                ErreurConnexion::SessionFermee,
                                            ),
                                        )));
                                    };
                                    let rapport = crate::ecarts::verifier_ecarts_sur_session(
                                        session,
                                        &eq,
                                        Some(&reglages),
                                        &schema,
                                        &deps.magasin,
                                    )
                                    .await
                                    .map_err(|e| ErreurFlotte::Equipement(Box::new(e)))?;
                                    Ok((
                                        if rapport.en_phase() {
                                            ResultatEquipement::EnPhase
                                        } else {
                                            ResultatEquipement::Ecart
                                        },
                                        Some(rapport.etat),
                                    ))
                                }
                                Tache::SynchroniserDepuis => {
                                    let schema = deps
                                        .contexte
                                        .schema(&eq)
                                        .map_err(|e| ErreurFlotte::Equipement(Box::new(e)))?;
                                    let reglages = deps
                                        .contexte
                                        .reglages(&eq)
                                        .map_err(|e| ErreurFlotte::Equipement(Box::new(e)))?;
                                    let Some(session) = session_opt.as_mut() else {
                                        return Err(ErreurFlotte::Equipement(Box::new(
                                            ErreurEquipement::depuis_connexion(
                                                eq.id.clone(),
                                                ErreurConnexion::SessionFermee,
                                            ),
                                        )));
                                    };
                                    crate::synchro::synchroniser_sur_session(
                                        session,
                                        &eq,
                                        Some(&reglages),
                                        &schema,
                                        &deps.magasin,
                                        "flotte",
                                        deps.horodatage,
                                    )
                                    .await
                                    .map_err(|e| ErreurFlotte::Equipement(Box::new(e)))?;
                                    Ok((
                                        ResultatEquipement::Synchronise,
                                        Some(EtatSynchro::EnPhase),
                                    ))
                                }
                                Tache::Personnalisee(t) => {
                                    let mut adaptateur = AdaptateurSession {
                                        session: &mut session_opt,
                                        id: eq.id.clone(),
                                    };
                                    let sortie = t
                                        .executer(&eq, &mut adaptateur)
                                        .await
                                        .map_err(|e| ErreurFlotte::Equipement(Box::new(e)))?;
                                    let res = match sortie.resultat {
                                        ResultatEquipement::Personnalise(s) => {
                                            ResultatEquipement::Personnalise(texte_borne(&s))
                                        }
                                        x => x,
                                    };
                                    Ok((res, None))
                                }
                            }
                        })
                        .await;

                        let fermeture = if let Some(session) = session_opt.take() {
                            Some(
                                tokio::time::timeout(reglage.delai_operation, session.fermer())
                                    .await,
                            )
                        } else {
                            None
                        };
                        permis.liberer_connexion();

                        match op {
                            Err(_) => Err(ErreurFlotte::DelaiTache {
                                equipement: id.clone(),
                                delai: reglage.delai_operation,
                            }),
                            Ok(Err(e)) => Err(e),
                            Ok(Ok(v)) => match fermeture {
                                None | Some(Ok(Ok(()))) => Ok(v),
                                Some(Ok(Err(e))) => Err(ErreurFlotte::Equipement(Box::new(
                                    ErreurEquipement::depuis_connexion(id.clone(), e),
                                ))),
                                Some(Err(_)) => Err(ErreurFlotte::DelaiTache {
                                    equipement: id.clone(),
                                    delai: reglage.delai_operation,
                                }),
                            },
                        }
                    }
                }
            }
        },
    };

    drop(permis);
    let (valeur, etat) = match resultat {
        Ok((r, s)) => (Ok(r), s),
        Err(e) => (Err(e), None),
    };
    let duree = debut.elapsed();
    let attente = Duration::from_nanos(attente_nanos.load(Ordering::Relaxed)).min(duree);
    let propre = duree.saturating_sub(attente);
    let rapport = RapportEquipement {
        equipement: id,
        resultat: valeur,
        duree,
        duree_propre_outil: propre,
        duree_attente_equipement: attente,
    };
    (rapport, etat, taille_lue_max.load(Ordering::Relaxed))
}

struct AdaptateurSession<'a, S: SessionEquipement> {
    session: &'a mut Option<SessionChrono<S>>,
    id: IdEquipement,
}

impl<S: SessionEquipement> SessionTache for AdaptateurSession<'_, S> {
    fn lire_config<'a>(
        &'a mut self,
        echeance: std::time::Instant,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, ErreurEquipement>> + Send + 'a>> {
        Box::pin(async move {
            let Some(session) = self.session.as_mut() else {
                return Err(ErreurEquipement::depuis_connexion(
                    self.id.clone(),
                    ErreurConnexion::SessionFermee,
                ));
            };
            let maintenant = Instant::now();
            if echeance <= maintenant {
                return Err(ErreurEquipement::depuis_connexion(
                    self.id.clone(),
                    ErreurConnexion::DelaiDepasse {
                        operation: "get-config".to_owned(),
                        duree: Duration::ZERO,
                    },
                ));
            }
            let reste = echeance.saturating_duration_since(maintenant);
            match tokio::time::timeout(reste, session.lire_config(IdDatastore::Running, None)).await
            {
                Ok(res) => res.map_err(|e| ErreurEquipement::depuis_connexion(self.id.clone(), e)),
                Err(_) => Err(ErreurEquipement::depuis_connexion(
                    self.id.clone(),
                    ErreurConnexion::DelaiDepasse {
                        operation: "get-config".to_owned(),
                        duree: reste,
                    },
                )),
            }
        })
    }

    fn editer<'a>(
        &'a mut self,
        charge: &'a [u8],
        echeance: std::time::Instant,
    ) -> Pin<Box<dyn Future<Output = Result<(), ErreurEquipement>> + Send + 'a>> {
        Box::pin(async move {
            let Some(session) = self.session.as_mut() else {
                return Err(ErreurEquipement::depuis_connexion(
                    self.id.clone(),
                    ErreurConnexion::SessionFermee,
                ));
            };
            let maintenant = Instant::now();
            if echeance <= maintenant {
                return Err(ErreurEquipement::depuis_connexion(
                    self.id.clone(),
                    ErreurConnexion::DelaiDepasse {
                        operation: "edit-config".to_owned(),
                        duree: Duration::ZERO,
                    },
                ));
            }
            let reste = echeance.saturating_duration_since(maintenant);
            let options = OptionsEdition::default();
            match tokio::time::timeout(
                reste,
                session.editer(IdDatastore::Running, charge, &options),
            )
            .await
            {
                Ok(res) => res.map_err(|e| ErreurEquipement::depuis_connexion(self.id.clone(), e)),
                Err(_) => Err(ErreurEquipement::depuis_connexion(
                    self.id.clone(),
                    ErreurConnexion::DelaiDepasse {
                        operation: "edit-config".to_owned(),
                        duree: reste,
                    },
                )),
            }
        })
    }

    fn fermer<'a>(
        &'a mut self,
        echeance: std::time::Instant,
    ) -> Pin<Box<dyn Future<Output = Result<(), ErreurEquipement>> + Send + 'a>> {
        Box::pin(async move {
            let Some(session) = self.session.take() else {
                return Ok(());
            };
            let maintenant = Instant::now();
            if echeance <= maintenant {
                return Err(ErreurEquipement::depuis_connexion(
                    self.id.clone(),
                    ErreurConnexion::DelaiDepasse {
                        operation: "close-session".to_owned(),
                        duree: Duration::ZERO,
                    },
                ));
            }
            let reste = echeance.saturating_duration_since(maintenant);
            match tokio::time::timeout(reste, session.fermer()).await {
                Ok(res) => res.map_err(|e| ErreurEquipement::depuis_connexion(self.id.clone(), e)),
                Err(_) => Err(ErreurEquipement::depuis_connexion(
                    self.id.clone(),
                    ErreurConnexion::DelaiDepasse {
                        operation: "close-session".to_owned(),
                        duree: reste,
                    },
                )),
            }
        })
    }
}

/// Gestionnaire de tâches sur un inventaire, avec budget partagé.
pub struct Flotte<'m, C: Connecteur> {
    connecteur: Arc<C>,
    inventaire: Arc<Inventaire<'m>>,
    magasin: Arc<Magasin>,
    contexte: Arc<dyn SourceContexte>,
    budget: Arc<Mutex<BudgetRessources>>,
    equipements: Arc<Mutex<Vec<EntreeIndex>>>,
    etats: Arc<Mutex<HashMap<IdEquipement, EtatSynchro>>>,
    ordonnanceur: Arc<Ordonnanceur>,
}

impl<'m, C: Connecteur> Flotte<'m, C> {
    /// Construit la flotte sans lire l'inventaire ni ouvrir de connexion.
    pub fn nouvelle(
        connecteur: Arc<C>,
        inventaire: Arc<Inventaire<'m>>,
        magasin: Arc<Magasin>,
        contexte: Arc<dyn SourceContexte>,
        budget: BudgetRessources,
    ) -> Flotte<'m, C> {
        Flotte {
            connecteur,
            inventaire,
            magasin,
            contexte,
            budget: Arc::new(Mutex::new(budget)),
            equipements: Arc::new(Mutex::new(Vec::new())),
            etats: Arc::new(Mutex::new(HashMap::new())),
            ordonnanceur: Arc::new(Ordonnanceur::nouveau()),
        }
    }

    /// Charge l'inventaire en mémoire avec un coût fixe par équipement, sans connexion.
    pub async fn charger_inventaire(&self) -> Result<usize, ErreurFlotte> {
        let fiches = self.inventaire.magasin().fiches().map_err(|e| {
            ErreurFlotte::Equipement(Box::new(ErreurEquipement::StockageInventaire { source: e }))
        })?;
        if fiches.len() > EQUIPEMENTS_FLOTTE_MAX {
            return Err(ErreurFlotte::InventaireTropGrand {
                nombre: EQUIPEMENTS_FLOTTE_MAX.saturating_add(1),
                maximum: EQUIPEMENTS_FLOTTE_MAX,
            });
        }
        let mut liste = Vec::with_capacity(fiches.len());
        for (id, octets) in fiches {
            let _ =
                decoder_fiche(&id, &octets).map_err(|e| ErreurFlotte::Equipement(Box::new(e)))?;
            liste.push(EntreeIndex {
                id,
                estimation_octets: 0,
            });
        }
        liste.sort_by(|a, b| a.id.cmp(&b.id));
        let nombre = liste.len();
        if let Ok(mut garde) = self.equipements.lock() {
            *garde = liste;
        }
        Ok(nombre)
    }

    /// Planifie une tâche et remet son résultat via le suivi ou le récepteur.
    pub async fn planifier(
        &self,
        tache: Tache,
        selection: SelectionEquipements,
        recepteur: Option<Arc<dyn RecepteurResultats>>,
    ) -> Result<SuiviTache, ErreurFlotte>
    where
        C: 'static,
    {
        let budget = *self
            .budget
            .lock()
            .map_err(|_| ErreurFlotte::ReglagesInvalides)?;
        if budget.parallelisme_max == 0
            || budget.connexions_max == 0
            || budget.memoire_max == 0
            || budget.delai_operation.is_zero()
        {
            return Err(ErreurFlotte::FlotteOccupee);
        }
        if Instant::now().checked_add(budget.delai_operation).is_none() {
            return Err(ErreurFlotte::ReglagesInvalides);
        }
        let selectionnes = {
            let garde = self
                .equipements
                .lock()
                .map_err(|_| ErreurFlotte::ReglagesInvalides)?;
            selectionner(&garde, &selection, &self.etats)?
        };
        let total =
            u64::try_from(selectionnes.len()).map_err(|_| ErreurFlotte::ReglagesInvalides)?;
        let (tx, rx) = tokio::sync::oneshot::channel();
        let progression = Arc::new(AtomicU64::new(0));
        let annulation = Arc::new(AtomicBool::new(false));
        let suivi = SuiviTache {
            resultat: rx,
            progression: Arc::clone(&progression),
            total,
            annulation: Arc::clone(&annulation),
            changement: self.ordonnanceur.changement.clone(),
        };

        if selectionnes.is_empty() {
            let horodatage = Horodatage(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
                    .unwrap_or_default(),
            );
            let rapport = AgrStats::nouveau().terminer(
                horodatage,
                Duration::ZERO,
                self.ordonnanceur.pic_memoire.load(Ordering::Relaxed),
            );
            let _ = tx.send(rapport);
            return Ok(suivi);
        }

        let lot_id = self.ordonnanceur.enregistrer_lot()?;
        let connecteur = Arc::clone(&self.connecteur);
        let magasin = Arc::clone(&self.magasin);
        let contexte = Arc::clone(&self.contexte);
        let budgets = Arc::clone(&self.budget);
        let equipements_index = Arc::clone(&self.equipements);
        let etats = Arc::clone(&self.etats);
        let ordonnanceur = Arc::clone(&self.ordonnanceur);
        ordonnanceur
            .taches_planifiees
            .fetch_add(1, Ordering::SeqCst);
        let tache_garde = TachePlanifieeGarde {
            ordonnanceur: Arc::clone(&ordonnanceur),
        };

        tokio::spawn(async move {
            let _tache_garde = tache_garde;
            let mut lot_garde = LotGarde::nouveau(Arc::clone(&ordonnanceur), lot_id);
            let debut = Instant::now();
            let horodatage = Horodatage(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
                    .unwrap_or_default(),
            );
            let mut agr = AgrStats::nouveau();
            let mut actifs = tokio::task::JoinSet::new();
            let nombre = selectionnes.len();
            let mut collecteur = CollecteurFin {
                etats: &etats,
                equipements_index: &equipements_index,
                agr: &mut agr,
                recepteur: &recepteur,
                progression: &progression,
            };

            for (index, entree) in selectionnes.into_iter().enumerate() {
                if annulation.load(Ordering::SeqCst) {
                    lot_garde.retirer();
                    break;
                }
                let est_dernier = index + 1 == nombre;
                loop {
                    tokio::select! {
                        biased;
                        terminee = actifs.join_next(), if !actifs.is_empty() => {
                            if let Some(Ok((rapport, etat, taille_lue))) = terminee {
                                traiter_fin_equipement(
                                    &rapport,
                                    etat,
                                    taille_lue,
                                    &mut collecteur,
                                );
                            }
                        }
                        acquiert = acquerir_permis(
                            &ordonnanceur,
                            &budgets,
                            &mut lot_garde,
                            est_dernier,
                            &entree.id,
                            entree.estimation_octets,
                            &annulation,
                        ) => {
                            match acquiert {
                                AcquiertPermis::Permis(permis, reglage) => {
                                    let task = tache.clone();
                                    let deps = ExecutionDeps {
                                        connecteur: Arc::clone(&connecteur),
                                        magasin: Arc::clone(&magasin),
                                        contexte: Arc::clone(&contexte),
                                        horodatage,
                                    };
                                    let id = entree.id;
                                    actifs.spawn(async move {
                                        executer_equipement(deps, id, task, reglage, permis).await
                                    });
                                }
                                AcquiertPermis::RefusImmediat(e) => {
                                    let rapport = RapportEquipement {
                                        equipement: entree.id,
                                        resultat: Err(e),
                                        duree: Duration::ZERO,
                                        duree_propre_outil: Duration::ZERO,
                                        duree_attente_equipement: Duration::ZERO,
                                    };
                                    traiter_fin_equipement(
                                        &rapport,
                                        None,
                                        0,
                                        &mut collecteur,
                                    );
                                }
                                AcquiertPermis::Annule => {}
                            }
                            break;
                        }
                    }
                }
                if annulation.load(Ordering::SeqCst) {
                    lot_garde.retirer();
                    break;
                }
            }

            lot_garde.retirer();
            while let Some(res) = actifs.join_next().await {
                if let Ok((rapport, etat, taille_lue)) = res {
                    traiter_fin_equipement(&rapport, etat, taille_lue, &mut collecteur);
                }
            }

            let rapport = agr.terminer(
                horodatage,
                debut.elapsed(),
                ordonnanceur.pic_memoire.load(Ordering::Relaxed),
            );
            let _ = tx.send(rapport);
        });

        Ok(suivi)
    }

    /// Rend un instantané des compteurs et des budgets consommés.
    pub fn etat(&self) -> EtatFlotte {
        let memoire_comptee = self
            .ordonnanceur
            .etat
            .lock()
            .map(|e| e.memoire_reservee)
            .unwrap_or(0);
        EtatFlotte {
            nombre: self.equipements.lock().map(|e| e.len()).unwrap_or(0),
            connexions_ouvertes: self
                .ordonnanceur
                .connexions_ouvertes
                .load(Ordering::Relaxed),
            taches_en_cours: self.ordonnanceur.taches_planifiees.load(Ordering::Relaxed),
            memoire_comptee,
            pic_memoire_comptee: self.ordonnanceur.pic_memoire.load(Ordering::Relaxed),
        }
    }

    /// Remplace le budget et applique les nouvelles limites immédiatement.
    pub fn definir_budget(&self, budget: BudgetRessources) {
        if let Ok(mut courant) = self.budget.lock() {
            *courant = budget;
        }
        self.ordonnanceur.notifier_changement();
    }
}

struct CollecteurFin<'a> {
    etats: &'a Mutex<HashMap<IdEquipement, EtatSynchro>>,
    equipements_index: &'a Mutex<Vec<EntreeIndex>>,
    agr: &'a mut AgrStats,
    recepteur: &'a Option<Arc<dyn RecepteurResultats>>,
    progression: &'a AtomicU64,
}

fn traiter_fin_equipement(
    rapport: &RapportEquipement,
    etat: Option<EtatSynchro>,
    taille_lue: u64,
    collecteur: &mut CollecteurFin<'_>,
) {
    if let (Ok(mut e), Some(s)) = (collecteur.etats.lock(), etat) {
        e.insert(rapport.equipement.clone(), s);
    }
    if taille_lue > 0
        && let Ok(mut index) = collecteur.equipements_index.lock()
        && let Ok(pos) = index.binary_search_by(|e| e.id.cmp(&rapport.equipement))
    {
        index[pos].estimation_octets = index[pos].estimation_octets.max(taille_lue);
    }
    collecteur.agr.ajouter(rapport);
    if let Some(r) = collecteur.recepteur {
        r.recevoir(rapport);
    }
    collecteur.progression.fetch_add(1, Ordering::Relaxed);
}

#[cfg(test)]
mod tests {
    use super::{
        AgrStats, EQUIPEMENTS_FLOTTE_MAX, ESTIMATION_LECTURE_INITIALE_OCTETS, EntreeIndex,
        ErreurFlotte, EtatSynchro, ExecutionDeps, Ordonnanceur, PermisExecution, RapportEquipement,
        ResultatEquipement, SelectionEquipements, SessionTache, SortieTache, TacheEquipement,
        calcul_reservation, executer_equipement, selectionner, texte_borne,
    };
    use crate::erreurs::ErreurEquipement;
    use crate::flotte::{BudgetRessources, Flotte, SourceContexte, Tache};
    use crate::inventaire::{Equipement, Inventaire, SourceIdentifiants, encoder_fiche};
    use nos_connect::erreurs::ErreurConnexion;
    use nos_connect::netconf_client::{
        Capacites, ClientNetconf, Connecteur, Filtre, ObservateurEchanges, OptionsEdition,
        SessionEquipement,
    };
    use nos_connect::netconf_transport::CibleSsh;
    use nos_connect::profil::ReglagesEffectifs;
    use nos_data::arbre::IdDatastore;
    use nos_store::moteur::{ChangementEquipement, Horodatage, IdEquipement, Magasin};
    use nos_yang::contexte::ContexteYang;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    struct ConnecteurInutilise;
    impl Connecteur for ConnecteurInutilise {
        type Session = ClientNetconf;

        async fn ouvrir(
            &self,
            _cible: &nos_connect::netconf_transport::CibleSsh,
            _observateur: Option<Arc<dyn nos_connect::netconf_client::ObservateurEchanges>>,
        ) -> Result<Self::Session, ErreurConnexion> {
            Err(ErreurConnexion::SessionFermee)
        }
    }

    struct ContexteInutilise;
    impl SourceContexte for ContexteInutilise {
        fn reglages(&self, eq: &Equipement) -> Result<ReglagesEffectifs, ErreurEquipement> {
            Err(ErreurEquipement::CapacitesInconnues {
                equipement: eq.id.clone(),
            })
        }

        fn schema(&self, eq: &Equipement) -> Result<Arc<ContexteYang>, ErreurEquipement> {
            Err(ErreurEquipement::CapacitesInconnues {
                equipement: eq.id.clone(),
            })
        }
    }

    struct SessionDoublure {
        capacites: Capacites,
        charge: Vec<u8>,
        delai_lecture: Duration,
        erreur_fermeture: bool,
    }

    impl SessionEquipement for SessionDoublure {
        fn capacites(&self) -> &Capacites {
            &self.capacites
        }

        fn est_utilisable(&self) -> bool {
            true
        }

        fn reglages(&self) -> Option<&ReglagesEffectifs> {
            None
        }

        async fn lire_config(
            &mut self,
            _source: IdDatastore,
            _filtre: Option<&Filtre>,
        ) -> Result<Vec<u8>, ErreurConnexion> {
            if !self.delai_lecture.is_zero() {
                tokio::time::sleep(self.delai_lecture).await;
            }
            Ok(self.charge.clone())
        }

        async fn lire_etat(
            &mut self,
            _filtre: Option<&Filtre>,
        ) -> Result<Vec<u8>, ErreurConnexion> {
            Err(ErreurConnexion::SessionFermee)
        }

        async fn obtenir_schema(
            &mut self,
            _identifiant: &str,
            _version: Option<&str>,
            _format: &str,
        ) -> Result<String, ErreurConnexion> {
            Err(ErreurConnexion::SessionFermee)
        }

        async fn editer(
            &mut self,
            _cible: IdDatastore,
            _config: &[u8],
            _options: &OptionsEdition,
        ) -> Result<(), ErreurConnexion> {
            Ok(())
        }

        async fn verrouiller(&mut self, _cible: IdDatastore) -> Result<(), ErreurConnexion> {
            Ok(())
        }

        async fn deverrouiller(&mut self, _cible: IdDatastore) -> Result<(), ErreurConnexion> {
            Ok(())
        }

        async fn valider(&mut self, _source: IdDatastore) -> Result<(), ErreurConnexion> {
            Ok(())
        }

        async fn valider_candidat(&mut self) -> Result<(), ErreurConnexion> {
            Ok(())
        }

        async fn abandonner(&mut self) -> Result<(), ErreurConnexion> {
            Ok(())
        }

        async fn fermer(self) -> Result<(), ErreurConnexion> {
            if self.erreur_fermeture {
                Err(ErreurConnexion::SessionFermee)
            } else {
                Ok(())
            }
        }
    }

    struct ConnecteurDoublureTest {
        charge: Vec<u8>,
        delai_lecture: Duration,
        erreur_fermeture: bool,
        journal_ordre: Arc<Mutex<Vec<String>>>,
        actives: AtomicUsize,
        max_actives: AtomicUsize,
    }

    impl ConnecteurDoublureTest {
        fn nouveau(charge: Vec<u8>, delai_lecture: Duration) -> Self {
            Self {
                charge,
                delai_lecture,
                erreur_fermeture: false,
                journal_ordre: Arc::new(Mutex::new(Vec::new())),
                actives: AtomicUsize::new(0),
                max_actives: AtomicUsize::new(0),
            }
        }
    }

    impl Connecteur for ConnecteurDoublureTest {
        type Session = SessionDoublure;

        async fn ouvrir(
            &self,
            cible: &CibleSsh,
            _observateur: Option<Arc<dyn ObservateurEchanges>>,
        ) -> Result<Self::Session, ErreurConnexion> {
            let n = self.actives.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_actives.fetch_max(n, Ordering::SeqCst);
            if let Ok(mut j) = self.journal_ordre.lock() {
                j.push(cible.hote.clone());
            }
            self.actives.fetch_sub(1, Ordering::SeqCst);
            Ok(SessionDoublure {
                capacites: Capacites::default(),
                charge: self.charge.clone(),
                delai_lecture: self.delai_lecture,
                erreur_fermeture: self.erreur_fermeture,
            })
        }
    }

    struct TacheCalculSansReseau {
        marqueur: &'static str,
        calcul: Duration,
        fermer_session: bool,
    }

    impl TacheEquipement for TacheCalculSansReseau {
        fn executer<'a>(
            &'a self,
            _eq: &'a Equipement,
            session: &'a mut dyn SessionTache,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<SortieTache, ErreurEquipement>> + Send + 'a,
            >,
        > {
            Box::pin(async move {
                if !self.calcul.is_zero() {
                    tokio::time::sleep(self.calcul).await;
                }
                if self.fermer_session {
                    session
                        .fermer(Instant::now() + Duration::from_secs(1))
                        .await?;
                }
                Ok(SortieTache {
                    resultat: ResultatEquipement::Personnalise(self.marqueur.to_owned()),
                    difference: None,
                })
            })
        }
    }

    struct TacheLectureReseau;

    impl TacheEquipement for TacheLectureReseau {
        fn executer<'a>(
            &'a self,
            _eq: &'a Equipement,
            session: &'a mut dyn SessionTache,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<SortieTache, ErreurEquipement>> + Send + 'a,
            >,
        > {
            Box::pin(async move {
                let _ = session
                    .lire_config(Instant::now() + Duration::from_secs(5))
                    .await?;
                Ok(SortieTache {
                    resultat: ResultatEquipement::EnPhase,
                    difference: None,
                })
            })
        }
    }

    fn creer_magasin_avec_equipements(n: usize, hote_prefixe: &str) -> Arc<Magasin> {
        let magasin = Arc::new(Magasin::en_memoire().expect("magasin en mémoire"));
        let mut tx = magasin.ecriture().expect("transaction");
        for i in 1..=n {
            let nom = format!("eq{i:04}");
            let hote = format!("{hote_prefixe}-{i}");
            let eq = Equipement::nouveau(
                &nom,
                &hote,
                "p",
                SourceIdentifiants::Environnement {
                    utilisateur: "PATH".to_owned(),
                    mot_de_passe: "PATH".to_owned(),
                },
                "empreinte",
            )
            .expect("équipement valide");
            tx.ajouter(ChangementEquipement::Fiche {
                equipement: eq.id.clone(),
                fiche: Some(encoder_fiche(&eq)),
            })
            .expect("ajout fiche");
        }
        tx.valider("test".to_owned(), "init".to_owned(), Horodatage(1))
            .expect("validation");
        magasin
    }

    #[test]
    fn reservation_initiale_est_bornee_et_verifiee() {
        assert_eq!(ESTIMATION_LECTURE_INITIALE_OCTETS, 1_048_576);
        assert_eq!(EQUIPEMENTS_FLOTTE_MAX, 100_000);
        assert_eq!(calcul_reservation(0).ok(), Some(1_048_576));
        assert_eq!(calcul_reservation(100_000).ok(), Some(1_048_576));
        assert_eq!(calcul_reservation(2_000_000).ok(), Some(8_000_000));
        assert!(matches!(
            calcul_reservation(u64::MAX),
            Err(ErreurFlotte::ReglagesInvalides)
        ));
        assert!(std::mem::size_of::<EntreeIndex>() <= 120);
    }

    #[test]
    fn histogramme_rend_des_percentiles_ordonnes() {
        let mut stats = AgrStats::nouveau();
        stats.bins[10] = 1;
        stats.bins[12] = 1;
        stats.en_phase = 2;
        let p50 = stats.percentile(50);
        let p99 = stats.percentile(99);
        assert!(p50 <= p99);
        assert_eq!(p50, Duration::from_nanos(1 << 10));
        assert_eq!(p99, Duration::from_nanos(1 << 12));
    }

    #[test]
    fn agregation_detecte_debordement_duree() {
        let id = IdEquipement::nouveau("r1").expect("id valide");
        let mut stats = AgrStats::nouveau();
        stats.ajouter(&RapportEquipement {
            equipement: id.clone(),
            resultat: Ok(ResultatEquipement::EnPhase),
            duree: Duration::MAX,
            duree_propre_outil: Duration::ZERO,
            duree_attente_equipement: Duration::ZERO,
        });
        stats.ajouter(&RapportEquipement {
            equipement: id,
            resultat: Ok(ResultatEquipement::EnPhase),
            duree: Duration::from_secs(1),
            duree_propre_outil: Duration::ZERO,
            duree_attente_equipement: Duration::ZERO,
        });
        assert!(matches!(
            stats.terminer(Horodatage(1), Duration::from_secs(1), 0),
            Err(ErreurFlotte::ReglagesInvalides)
        ));
    }

    #[test]
    fn selection_par_prefixe_liste_etat_et_limites() {
        let id = IdEquipement::nouveau("r1").expect("id valide");
        let equipements = vec![EntreeIndex {
            id: id.clone(),
            estimation_octets: 0,
        }];
        let etats = std::sync::Mutex::new(std::collections::HashMap::new());
        assert!(matches!(
            selectionner(&equipements, &SelectionEquipements::Prefixe("r".to_owned()), &etats),
            Ok(v) if v.len() == 1
        ));
        assert!(matches!(
            selectionner(&equipements, &SelectionEquipements::Prefixe(String::new()), &etats),
            Ok(v) if v.len() == 1
        ));
        let inconnu = IdEquipement::nouveau("absent").expect("id");
        assert!(matches!(
            selectionner(
                &equipements,
                &SelectionEquipements::Liste(vec![inconnu.clone(), inconnu]),
                &etats
            ),
            Err(ErreurFlotte::SelectionInvalide { .. })
        ));
        assert!(matches!(
            selectionner(
                &equipements,
                &SelectionEquipements::Prefixe("x".repeat(65)),
                &etats
            ),
            Err(ErreurFlotte::SelectionInvalide { .. })
        ));
        let liste_trop_grande = vec![id.clone(); EQUIPEMENTS_FLOTTE_MAX + 1];
        assert!(matches!(
            selectionner(
                &equipements,
                &SelectionEquipements::Liste(liste_trop_grande),
                &etats
            ),
            Err(ErreurFlotte::SelectionInvalide { .. })
        ));
        assert!(matches!(
            selectionner(&equipements, &SelectionEquipements::Liste(vec![id]), &etats),
            Ok(v) if v.len() == 1
        ));
        let absent2 = IdEquipement::nouveau("absent2").expect("id");
        assert!(matches!(
            selectionner(
                &equipements,
                &SelectionEquipements::Liste(vec![absent2]),
                &etats
            ),
            Err(ErreurFlotte::SelectionInvalide { .. })
        ));
        assert!(matches!(
            selectionner(
                &equipements,
                &SelectionEquipements::Etat(EtatSynchro::JamaisSynchronise),
                &etats
            ),
            Ok(v) if v.len() == 1
        ));
    }

    #[test]
    fn agregation_compte_succes_et_echec_et_borne_le_texte() {
        let id = IdEquipement::nouveau("r1").expect("id");
        let mut stats = AgrStats::nouveau();
        stats.ajouter(&RapportEquipement {
            equipement: id.clone(),
            resultat: Ok(ResultatEquipement::Ecart),
            duree: Duration::from_millis(2),
            duree_propre_outil: Duration::from_millis(1),
            duree_attente_equipement: Duration::from_millis(1),
        });
        stats.ajouter(&RapportEquipement {
            equipement: id.clone(),
            resultat: Err(ErreurFlotte::Equipement(Box::new(
                ErreurEquipement::EquipementInconnu { id },
            ))),
            duree: Duration::from_millis(4),
            duree_propre_outil: Duration::ZERO,
            duree_attente_equipement: Duration::from_millis(4),
        });
        let rapport = stats
            .terminer(Horodatage(1), Duration::from_millis(4), 8)
            .expect("rapport");
        assert_eq!(rapport.hors_phase, 1);
        assert_eq!(rapport.echecs, 1);
        assert_eq!(rapport.premiers_echecs.len(), 1);
        assert_eq!(rapport.taux_surcout_outil, 1.0 / 6.0);
        assert_eq!(rapport.pic_memoire_comptee, 8);
        assert_eq!(texte_borne(&"a".repeat(300)).len(), 256);
        let vide = AgrStats::nouveau();
        assert_eq!(vide.percentile(50), Duration::ZERO);
    }

    #[test]
    fn debug_des_resultats_et_rapports_ne_revele_pas_les_details() {
        assert_eq!(format!("{:?}", ResultatEquipement::EnPhase), "EnPhase");
        assert_eq!(format!("{:?}", ResultatEquipement::Ecart), "Ecart");
        assert_eq!(
            format!("{:?}", ResultatEquipement::Synchronise),
            "Synchronise"
        );
        assert!(
            !format!(
                "{:?}",
                ResultatEquipement::Personnalise("secret".to_owned())
            )
            .contains("secret")
        );
        let sortie = SortieTache {
            resultat: ResultatEquipement::EnPhase,
            difference: None,
        };
        assert!(format!("{sortie:?}").contains("resultat"));
        let id = IdEquipement::nouveau("r1").expect("id");
        let rapport = RapportEquipement {
            equipement: id,
            resultat: Ok(ResultatEquipement::EnPhase),
            duree: Duration::ZERO,
            duree_propre_outil: Duration::ZERO,
            duree_attente_equipement: Duration::ZERO,
        };
        assert!(format!("{rapport:?}").contains("[résultat]"));
    }

    #[tokio::test]
    async fn flotte_vide_se_charge_et_termine_sans_session() {
        let magasin = Arc::new(Magasin::en_memoire().expect("magasin"));
        let inventaire = Arc::new(Inventaire::sur(&magasin));
        let flotte = Flotte::nouvelle(
            Arc::new(ConnecteurInutilise),
            Arc::clone(&inventaire),
            Arc::clone(&magasin),
            Arc::new(ContexteInutilise),
            BudgetRessources::default(),
        );
        assert!(matches!(flotte.charger_inventaire().await, Ok(0)));
        let suivi = flotte
            .planifier(
                Tache::VerifierEcarts,
                SelectionEquipements::Liste(Vec::new()),
                None,
            )
            .await
            .expect("suivi");
        let rapport = suivi.attendre().await.expect("rapport");
        assert_eq!(rapport.total, 0);
        assert_eq!(flotte.etat().nombre, 0);
    }

    #[tokio::test]
    async fn equipement_sans_identifiants_est_rapporte_sans_ouverture() {
        let equipement = Equipement::nouveau(
            "r1",
            "127.0.0.1",
            "p",
            SourceIdentifiants::Environnement {
                utilisateur: "NOS_WP813_ABSENT_U".to_owned(),
                mot_de_passe: "NOS_WP813_ABSENT_P".to_owned(),
            },
            "empreinte",
        )
        .expect("eq");
        let magasin = Arc::new(Magasin::en_memoire().expect("magasin"));
        let mut tx = magasin.ecriture().expect("tx");
        tx.ajouter(ChangementEquipement::Fiche {
            equipement: equipement.id.clone(),
            fiche: Some(encoder_fiche(&equipement)),
        })
        .expect("ajout");
        tx.valider("test".to_owned(), "init".to_owned(), Horodatage(1))
            .expect("valider");

        let deps = ExecutionDeps {
            connecteur: Arc::new(ConnecteurInutilise),
            magasin: Arc::clone(&magasin),
            contexte: Arc::new(ContexteInutilise),
            horodatage: Horodatage(1),
        };
        let ordonnanceur = Arc::new(Ordonnanceur::nouveau());
        let permis = PermisExecution {
            ordonnanceur: Arc::clone(&ordonnanceur),
            reservation: 4_194_304,
            connexion_reservee: true,
            session_ouverte: false,
        };
        let (rapport, _, _) = executer_equipement(
            deps,
            equipement.id.clone(),
            Tache::VerifierEcarts,
            BudgetRessources::default(),
            permis,
        )
        .await;
        assert!(matches!(rapport.resultat, Err(ErreurFlotte::Equipement(_))));
        assert_eq!(ordonnanceur.connexions_ouvertes.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn taux_surcout_distingue_attente_reseau_et_calcul_outil() {
        let magasin = creer_magasin_avec_equipements(2, "taux");
        let inventaire = Arc::new(Inventaire::sur(&magasin));

        let conn_reseau = Arc::new(ConnecteurDoublureTest::nouveau(
            Vec::new(),
            Duration::from_millis(40),
        ));
        let flotte_reseau = Flotte::nouvelle(
            conn_reseau,
            Arc::clone(&inventaire),
            Arc::clone(&magasin),
            Arc::new(ContexteInutilise),
            BudgetRessources::default(),
        );
        assert_eq!(flotte_reseau.charger_inventaire().await.ok(), Some(2));
        let r_reseau = flotte_reseau
            .planifier(
                Tache::Personnalisee(Arc::new(TacheLectureReseau)),
                SelectionEquipements::Tous,
                None,
            )
            .await
            .expect("planifier")
            .attendre()
            .await
            .expect("rapport");
        assert!(r_reseau.taux_surcout_outil < 0.25);

        let conn_cpu = Arc::new(ConnecteurDoublureTest::nouveau(Vec::new(), Duration::ZERO));
        let flotte_cpu = Flotte::nouvelle(
            conn_cpu,
            inventaire,
            Arc::clone(&magasin),
            Arc::new(ContexteInutilise),
            BudgetRessources::default(),
        );
        assert_eq!(flotte_cpu.charger_inventaire().await.ok(), Some(2));
        let r_cpu = flotte_cpu
            .planifier(
                Tache::Personnalisee(Arc::new(TacheCalculSansReseau {
                    marqueur: "ok",
                    calcul: Duration::from_millis(25),
                    fermer_session: true,
                })),
                SelectionEquipements::Tous,
                None,
            )
            .await
            .expect("planifier")
            .attendre()
            .await
            .expect("rapport");
        assert!(r_cpu.taux_surcout_outil > 0.50);
        assert_eq!(r_cpu.en_phase, 2);
    }

    #[tokio::test]
    async fn ordonnanceur_respecte_fifo_et_budget_dynamique() {
        let magasin = creer_magasin_avec_equipements(12, "fifo");
        let inventaire = Arc::new(Inventaire::sur(&magasin));
        let connecteur = Arc::new(ConnecteurDoublureTest::nouveau(
            Vec::new(),
            Duration::from_millis(10),
        ));
        let flotte = Flotte::nouvelle(
            Arc::clone(&connecteur),
            inventaire,
            Arc::clone(&magasin),
            Arc::new(ContexteInutilise),
            BudgetRessources {
                parallelisme_max: 2,
                connexions_max: 2,
                ..BudgetRessources::default()
            },
        );
        assert_eq!(flotte.charger_inventaire().await.ok(), Some(12));

        let t1 = flotte
            .planifier(
                Tache::Personnalisee(Arc::new(TacheLectureReseau)),
                SelectionEquipements::Prefixe("eq000".to_owned()),
                None,
            )
            .await
            .expect("lot 1");
        let t2 = flotte
            .planifier(
                Tache::Personnalisee(Arc::new(TacheLectureReseau)),
                SelectionEquipements::Liste(vec![
                    IdEquipement::nouveau("eq0010").expect("id"),
                    IdEquipement::nouveau("eq0011").expect("id"),
                    IdEquipement::nouveau("eq0012").expect("id"),
                ]),
                None,
            )
            .await
            .expect("lot 2");

        let (r1, r2) = tokio::join!(t1.attendre(), t2.attendre());
        assert!(r1.is_ok() && r2.is_ok());
        assert!(connecteur.max_actives.load(Ordering::SeqCst) <= 2);

        let ordre = connecteur.journal_ordre.lock().expect("journal");
        assert_eq!(ordre.len(), 12);
        let dernier_lot1 = ordre
            .iter()
            .rposition(|h| {
                let n: usize = h
                    .strip_prefix("fifo-")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                n <= 9
            })
            .expect("lot1");
        let premier_lot2 = ordre
            .iter()
            .position(|h| {
                let n: usize = h
                    .strip_prefix("fifo-")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                n >= 10
            })
            .expect("lot2");
        assert!(dernier_lot1 < premier_lot2);
        assert_eq!(flotte.etat().taches_en_cours, 0);
        assert_eq!(flotte.etat().connexions_ouvertes, 0);
        assert_eq!(flotte.etat().memoire_comptee, 0);
    }

    #[tokio::test]
    async fn lecture_superieure_au_budget_suivant_donne_budget_depasse() {
        let magasin = creer_magasin_avec_equipements(2, "mem");
        let inventaire = Arc::new(Inventaire::sur(&magasin));
        let grande_charge = vec![b'x'; 2_500_000];
        let connecteur = Arc::new(ConnecteurDoublureTest::nouveau(
            grande_charge,
            Duration::ZERO,
        ));
        let flotte = Flotte::nouvelle(
            connecteur,
            inventaire,
            Arc::clone(&magasin),
            Arc::new(ContexteInutilise),
            BudgetRessources {
                memoire_max: 12_000_000,
                ..BudgetRessources::default()
            },
        );
        assert_eq!(flotte.charger_inventaire().await.ok(), Some(2));
        let r1 = flotte
            .planifier(
                Tache::Personnalisee(Arc::new(TacheLectureReseau)),
                SelectionEquipements::Tous,
                None,
            )
            .await
            .expect("planifier 1")
            .attendre()
            .await
            .expect("rapport 1");
        assert_eq!(r1.en_phase, 2);

        flotte.definir_budget(BudgetRessources {
            memoire_max: 8_000_000,
            ..BudgetRessources::default()
        });
        let r2 = flotte
            .planifier(
                Tache::Personnalisee(Arc::new(TacheLectureReseau)),
                SelectionEquipements::Tous,
                None,
            )
            .await
            .expect("planifier 2")
            .attendre()
            .await
            .expect("rapport 2");
        assert_eq!(r2.echecs, 2);
    }

    #[tokio::test]
    async fn erreur_fermeture_session_est_rapportee_comme_echec() {
        let magasin = creer_magasin_avec_equipements(1, "ferm");
        let inventaire = Arc::new(Inventaire::sur(&magasin));
        let mut connecteur = ConnecteurDoublureTest::nouveau(Vec::new(), Duration::ZERO);
        connecteur.erreur_fermeture = true;
        let flotte = Flotte::nouvelle(
            Arc::new(connecteur),
            inventaire,
            Arc::clone(&magasin),
            Arc::new(ContexteInutilise),
            BudgetRessources::default(),
        );
        assert_eq!(flotte.charger_inventaire().await.ok(), Some(1));
        let rapport = flotte
            .planifier(
                Tache::Personnalisee(Arc::new(TacheCalculSansReseau {
                    marqueur: "ok",
                    calcul: Duration::ZERO,
                    fermer_session: false,
                })),
                SelectionEquipements::Tous,
                None,
            )
            .await
            .expect("planifier")
            .attendre()
            .await
            .expect("rapport");
        assert_eq!(rapport.echecs, 1);
        assert_eq!(rapport.en_phase, 0);
    }

    struct ContexteValideTest {
        schema: Arc<ContexteYang>,
        reglages: ReglagesEffectifs,
    }

    impl ContexteValideTest {
        fn nouveau() -> Self {
            let yang = r#"module m { yang-version 1.1; namespace "urn:m"; prefix m; container conf { leaf nom { type string; } } }"#;
            let constructeur = nos_yang::contexte::ConstructeurContexte::nouveau()
                .ajouter_module_texte(yang, nos_yang::contexte::FormatSource::Yang)
                .expect("yang");
            let schema = Arc::new(constructeur.compiler().expect("schema"));
            let reglages = ReglagesEffectifs {
                cible: IdDatastore::Running,
                verrouiller: false,
                valider: false,
                suppression: nos_data::fusion::Suppression::Delete,
                operation_par_defaut: nos_data::fusion::OperationParDefaut::Fusion,
                mode_defauts: nos_data::defauts::ModeDefauts::Explicite,
                filtres_lecture: vec!["<conf xmlns=\"urn:m\"/>".to_owned()],
            };
            Self { schema, reglages }
        }
    }

    impl SourceContexte for ContexteValideTest {
        fn reglages(&self, _eq: &Equipement) -> Result<ReglagesEffectifs, ErreurEquipement> {
            Ok(self.reglages.clone())
        }

        fn schema(&self, _eq: &Equipement) -> Result<Arc<ContexteYang>, ErreurEquipement> {
            Ok(Arc::clone(&self.schema))
        }
    }

    struct ConnecteurMutableTest {
        charge: Arc<Mutex<Vec<u8>>>,
    }

    impl Connecteur for ConnecteurMutableTest {
        type Session = SessionDoublure;

        async fn ouvrir(
            &self,
            _cible: &CibleSsh,
            _observateur: Option<Arc<dyn ObservateurEchanges>>,
        ) -> Result<Self::Session, ErreurConnexion> {
            let octets = self.charge.lock().expect("charge").clone();
            Ok(SessionDoublure {
                capacites: Capacites::default(),
                charge: octets,
                delai_lecture: Duration::ZERO,
                erreur_fermeture: false,
            })
        }
    }

    struct TacheEditionEtEcheances {
        fermee_applies: Arc<AtomicUsize>,
    }

    impl TacheEquipement for TacheEditionEtEcheances {
        fn executer<'a>(
            &'a self,
            _equipement: &'a Equipement,
            session: &'a mut dyn SessionTache,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<SortieTache, ErreurEquipement>> + Send + 'a,
            >,
        > {
            Box::pin(async move {
                let passe = Instant::now() - Duration::from_secs(1);
                assert!(session.lire_config(passe).await.is_err());
                assert!(session.editer(b"<conf/>", passe).await.is_err());

                let futur = Instant::now() + Duration::from_secs(5);
                session.editer(b"<conf/>", futur).await?;
                session.fermer(futur).await?;
                assert!(session.lire_config(futur).await.is_err());
                assert!(session.editer(b"<conf/>", futur).await.is_err());
                session.fermer(futur).await?;
                self.fermee_applies.fetch_add(1, Ordering::SeqCst);
                Ok(SortieTache {
                    resultat: ResultatEquipement::Personnalise("x".repeat(300)),
                    difference: None,
                })
            })
        }
    }

    #[tokio::test]
    async fn synchroniser_puis_verifier_ecarts_et_selection_par_etat() {
        let magasin = creer_magasin_avec_equipements(2, "sync");
        let inventaire = Arc::new(Inventaire::sur(&magasin));
        let charge = Arc::new(Mutex::new(
            b"<conf xmlns=\"urn:m\"><nom>routeur</nom></conf>".to_vec(),
        ));
        let flotte = Flotte::nouvelle(
            Arc::new(ConnecteurMutableTest {
                charge: Arc::clone(&charge),
            }),
            inventaire,
            Arc::clone(&magasin),
            Arc::new(ContexteValideTest::nouveau()),
            BudgetRessources::default(),
        );
        assert_eq!(flotte.charger_inventaire().await.ok(), Some(2));

        let r_sync = flotte
            .planifier(
                Tache::SynchroniserDepuis,
                SelectionEquipements::Prefixe("eq0001".to_owned()),
                None,
            )
            .await
            .expect("sync")
            .attendre()
            .await
            .expect("rapport sync");
        assert_eq!(r_sync.synchronises, 1);
        assert_eq!(r_sync.echecs, 0);

        let r_ok = flotte
            .planifier(
                Tache::VerifierEcarts,
                SelectionEquipements::Etat(EtatSynchro::EnPhase),
                None,
            )
            .await
            .expect("verif 1")
            .attendre()
            .await
            .expect("rapport verif 1");
        assert_eq!(r_ok.total, 1);
        assert_eq!(r_ok.en_phase, 1);

        *charge.lock().expect("charge") =
            b"<conf xmlns=\"urn:m\"><nom>modifie</nom></conf>".to_vec();
        let r_ecart = flotte
            .planifier(
                Tache::VerifierEcarts,
                SelectionEquipements::Etat(EtatSynchro::EnPhase),
                None,
            )
            .await
            .expect("verif 2")
            .attendre()
            .await
            .expect("rapport verif 2");
        assert_eq!(r_ecart.hors_phase, 1);
        assert_eq!(r_ecart.en_phase, 0);

        let r_etat_ecart = flotte
            .planifier(
                Tache::VerifierEcarts,
                SelectionEquipements::Etat(EtatSynchro::Ecart),
                None,
            )
            .await
            .expect("verif 3")
            .attendre()
            .await
            .expect("rapport verif 3");
        assert_eq!(r_etat_ecart.total, 1);
        assert_eq!(r_etat_ecart.hors_phase, 1);
    }

    #[tokio::test]
    async fn adaptateur_session_edite_echeances_et_annulation_arrete_suite() {
        let magasin = creer_magasin_avec_equipements(4, "adapt");
        let inventaire = Arc::new(Inventaire::sur(&magasin));
        let flotte = Flotte::nouvelle(
            Arc::new(ConnecteurDoublureTest::nouveau(Vec::new(), Duration::ZERO)),
            inventaire,
            Arc::clone(&magasin),
            Arc::new(ContexteInutilise),
            BudgetRessources::default(),
        );
        assert_eq!(flotte.charger_inventaire().await.ok(), Some(4));
        let appels = Arc::new(AtomicUsize::new(0));
        let suivi = flotte
            .planifier(
                Tache::Personnalisee(Arc::new(TacheEditionEtEcheances {
                    fermee_applies: Arc::clone(&appels),
                })),
                SelectionEquipements::Tous,
                None,
            )
            .await
            .expect("planifier");
        assert_eq!(suivi.progression().1, 4);
        let rapport = suivi.attendre().await.expect("rapport");
        assert_eq!(appels.load(Ordering::SeqCst), 4);
        assert_eq!(rapport.total, 4);

        let flotte_lente = Flotte::nouvelle(
            Arc::new(ConnecteurDoublureTest::nouveau(
                Vec::new(),
                Duration::from_millis(250),
            )),
            Arc::new(Inventaire::sur(&magasin)),
            Arc::clone(&magasin),
            Arc::new(ContexteInutilise),
            BudgetRessources {
                parallelisme_max: 1,
                connexions_max: 1,
                delai_operation: Duration::from_millis(30),
                ..BudgetRessources::default()
            },
        );
        assert_eq!(flotte_lente.charger_inventaire().await.ok(), Some(4));
        let suivi_lent = flotte_lente
            .planifier(
                Tache::Personnalisee(Arc::new(TacheLectureReseau)),
                SelectionEquipements::Tous,
                None,
            )
            .await
            .expect("planifier lent");
        tokio::time::sleep(Duration::from_millis(5)).await;
        suivi_lent.annuler();
        let rapport_annule = suivi_lent.attendre().await.expect("rapport annule");
        assert!(rapport_annule.total <= 4);
        assert_eq!(flotte_lente.etat().connexions_ouvertes, 0);
    }

    #[tokio::test]
    async fn session_chrono_relaye_toutes_methodes_et_fiche_absente_echoue() {
        let attente = Arc::new(AtomicU64::new(0));
        let taille = Arc::new(AtomicU64::new(0));
        let mut chrono = super::SessionChrono {
            interne: SessionDoublure {
                capacites: Capacites::default(),
                charge: b"<c/>".to_vec(),
                delai_lecture: Duration::ZERO,
                erreur_fermeture: false,
            },
            attente_nanos: Arc::clone(&attente),
            taille_lue_max: Arc::clone(&taille),
        };
        let _ = chrono.capacites();
        assert!(chrono.est_utilisable());
        assert!(chrono.reglages().is_none());
        assert!(chrono.lire_etat(None).await.is_err());
        assert!(chrono.obtenir_schema("m", None, "yang").await.is_err());
        assert!(
            chrono
                .editer(IdDatastore::Running, b"<c/>", &OptionsEdition::default())
                .await
                .is_ok()
        );
        assert!(chrono.verrouiller(IdDatastore::Candidate).await.is_ok());
        assert!(chrono.deverrouiller(IdDatastore::Candidate).await.is_ok());
        assert!(chrono.valider(IdDatastore::Candidate).await.is_ok());
        assert!(chrono.valider_candidat().await.is_ok());
        assert!(
            chrono
                .commit_confirme(Duration::from_secs(5), Some("p"))
                .await
                .is_err()
        );
        assert!(chrono.confirmer_commit(Some("p")).await.is_err());
        assert!(chrono.annuler_commit(Some("p")).await.is_err());
        assert!(
            chrono
                .commit_confirme_prolonge(Duration::from_secs(5), "p", None)
                .await
                .is_err()
        );
        assert!(chrono.abandonner().await.is_ok());
        assert!(chrono.fermer().await.is_ok());

        let mut session_expiree = Some(super::SessionChrono {
            interne: SessionDoublure {
                capacites: Capacites::default(),
                charge: Vec::new(),
                delai_lecture: Duration::ZERO,
                erreur_fermeture: false,
            },
            attente_nanos: Arc::new(AtomicU64::new(0)),
            taille_lue_max: Arc::new(AtomicU64::new(0)),
        });
        let id_exp = IdEquipement::nouveau("exp").expect("id");
        let mut adapt = super::AdaptateurSession {
            session: &mut session_expiree,
            id: id_exp,
        };
        let passe = Instant::now() - Duration::from_secs(1);
        assert!(adapt.fermer(passe).await.is_err());
        assert!(session_expiree.is_none());

        let magasin = Arc::new(Magasin::en_memoire().expect("mag"));
        let deps = ExecutionDeps {
            connecteur: Arc::new(ConnecteurInutilise),
            magasin,
            contexte: Arc::new(ContexteInutilise),
            horodatage: Horodatage(1),
        };
        let ordonnanceur = Arc::new(Ordonnanceur::nouveau());
        let permis = PermisExecution {
            ordonnanceur,
            reservation: 1_048_576,
            connexion_reservee: true,
            session_ouverte: false,
        };
        let id = IdEquipement::nouveau("absent").expect("id");
        let (rapport, _, _) = executer_equipement(
            deps,
            id,
            Tache::VerifierEcarts,
            BudgetRessources::default(),
            permis,
        )
        .await;
        assert!(matches!(rapport.resultat, Err(ErreurFlotte::Equipement(_))));
    }
}
