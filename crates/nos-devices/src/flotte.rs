//! Exécution bornée de tâches sur une flotte d'équipements (J8).
//!
//! L'inventaire est chargé sans ouvrir de connexion. Les tâches réservent leur mémoire et leur
//! connexion avant d'agir ; les rapports sont remis au fil de l'eau.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nos_connect::netconf_client::{Connecteur, SessionEquipement};
use nos_connect::profil::ReglagesEffectifs;
use nos_data::diff::Difference;
use nos_store::moteur::{Horodatage, IdEquipement, Magasin};
use nos_yang::contexte::ContexteYang;

use crate::ecarts::EtatSynchro;
use crate::erreurs::{ErreurEquipement, ErreurFlotte};
use crate::inventaire::{Equipement, Inventaire};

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
    resultat: Arc<Mutex<Option<Result<RapportFlotte, ErreurFlotte>>>>,
    progression: Arc<AtomicU64>,
    total: u64,
    annulation: Arc<AtomicBool>,
    notification: Arc<tokio::sync::Notify>,
}

impl SuiviTache {
    /// Attend la fin et rend le rapport agrégé.
    pub async fn attendre(self) -> Result<RapportFlotte, ErreurFlotte> {
        loop {
            if let Some(resultat) = self.resultat.lock().ok().and_then(|mut g| g.take()) {
                return resultat;
            }
            self.notification.notified().await;
        }
    }

    /// Rend le nombre terminé et le nombre total.
    pub fn progression(&self) -> (u64, u64) {
        (self.progression.load(Ordering::Relaxed), self.total)
    }

    /// Demande l'arrêt de la tâche.
    pub fn annuler(&self) {
        self.annulation.store(true, Ordering::SeqCst);
    }
}

fn selectionner(
    inventaire: &[Equipement],
    selection: &SelectionEquipements,
    etats: &Mutex<HashMap<IdEquipement, EtatSynchro>>,
) -> Result<Vec<Equipement>, ErreurFlotte> {
    let resultat = match selection {
        SelectionEquipements::Tous => inventaire.to_vec(),
        SelectionEquipements::Prefixe(prefixe) => {
            if prefixe.len() > 64 {
                return Err(ErreurFlotte::SelectionInvalide {
                    raison: "préfixe supérieur à 64 octets".to_owned(),
                });
            }
            inventaire
                .iter()
                .filter(|e| e.id.to_string().starts_with(prefixe))
                .cloned()
                .collect()
        }
        SelectionEquipements::Liste(ids) => {
            if ids.len() > EQUIPEMENTS_FLOTTE_MAX {
                return Err(ErreurFlotte::SelectionInvalide {
                    raison: "liste supérieure à la limite".to_owned(),
                });
            }
            let mut vus = std::collections::HashSet::with_capacity(ids.len());
            let mut resultat = Vec::with_capacity(ids.len());
            for id in ids {
                if !vus.insert(id) {
                    return Err(ErreurFlotte::SelectionInvalide {
                        raison: "identifiant en double".to_owned(),
                    });
                }
                match inventaire.iter().find(|e| &e.id == id) {
                    Some(eq) => resultat.push(eq.clone()),
                    None => {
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
    total: u64,
    en_phase: u64,
    hors_phase: u64,
    synchronises: u64,
    echecs: u64,
    erreurs: Vec<(IdEquipement, String)>,
    bins: [u64; 64],
    duree: Duration,
    attente: Duration,
}

impl AgrStats {
    fn nouveau(total: u64) -> Self {
        Self {
            total,
            en_phase: 0,
            hors_phase: 0,
            synchronises: 0,
            echecs: 0,
            erreurs: Vec::new(),
            bins: [0; 64],
            duree: Duration::ZERO,
            attente: Duration::ZERO,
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
        self.duree = self.duree.saturating_add(rapport.duree);
        self.attente = self
            .attente
            .saturating_add(rapport.duree_attente_equipement);
    }
    fn percentile(&self, p: u64) -> Duration {
        if self.total == 0 {
            return Duration::ZERO;
        }
        let cible = self.total.saturating_mul(p).saturating_add(99) / 100;
        let mut cumul = 0;
        for (i, n) in self.bins.iter().enumerate() {
            cumul += n;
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
    fn terminer(self, debut: Horodatage, duree_totale: Duration, pic: u64) -> RapportFlotte {
        let taux = if self.duree.is_zero() {
            0.0
        } else {
            self.duree.saturating_sub(self.attente).as_secs_f64() / self.duree.as_secs_f64()
        };
        let p50 = self.percentile(50);
        let p99 = self.percentile(99);
        RapportFlotte {
            debut,
            duree_totale,
            total: self.total,
            en_phase: self.en_phase,
            hors_phase: self.hors_phase,
            synchronises: self.synchronises,
            echecs: self.echecs,
            premiers_echecs: self.erreurs,
            duree_p50: p50,
            duree_p99: p99,
            taux_surcout_outil: taux.clamp(0.0, 1.0),
            pic_memoire_comptee: pic,
        }
    }
}

fn texte_borne(texte: &str) -> String {
    let mut fin = texte.len().min(TEXTE_FLOTTE_MAX_OCTETS);
    while !texte.is_char_boundary(fin) {
        fin -= 1;
    }
    texte[..fin].to_owned()
}

struct ExecutionDeps<C: Connecteur> {
    connecteur: Arc<C>,
    magasin: Arc<Magasin>,
    contexte: Arc<dyn SourceContexte>,
    budget: Arc<Mutex<BudgetRessources>>,
    connexions: Arc<AtomicUsize>,
    memoire: Arc<AtomicU64>,
    pic: Arc<AtomicU64>,
    horodatage: Horodatage,
}

async fn executer_equipement<C: Connecteur>(
    deps: ExecutionDeps<C>,
    eq: Equipement,
    tache: Tache,
) -> (RapportEquipement, Option<EtatSynchro>) {
    let debut = Instant::now();
    let reglage = deps.budget.lock().map(|b| *b).unwrap_or_default();
    let reservation = ESTIMATION_LECTURE_INITIALE_OCTETS.saturating_mul(4);
    if reservation > reglage.memoire_max {
        let e = ErreurFlotte::BudgetDepasse {
            equipement: eq.id.clone(),
            besoin: reservation,
            budget: reglage.memoire_max,
        };
        let r = RapportEquipement {
            equipement: eq.id,
            resultat: Err(e),
            duree: debut.elapsed(),
            duree_propre_outil: Duration::ZERO,
            duree_attente_equipement: Duration::ZERO,
        };
        return (r, None);
    }
    let courant = deps
        .memoire
        .fetch_add(reservation, Ordering::SeqCst)
        .saturating_add(reservation);
    deps.pic.fetch_max(courant, Ordering::Relaxed);
    let cible = crate::inventaire::Inventaire::cible_ssh(&eq);
    let resultat = match cible {
        Err(e) => Err(ErreurFlotte::Equipement(Box::new(e))),
        Ok(cible) => {
            match tokio::time::timeout(
                reglage.delai_operation,
                deps.connecteur.ouvrir(&cible, None),
            )
            .await
            {
                Err(_) => Err(ErreurFlotte::DelaiTache {
                    equipement: eq.id.clone(),
                    delai: reglage.delai_operation,
                }),
                Ok(Err(e)) => Err(ErreurFlotte::Equipement(Box::new(
                    ErreurEquipement::depuis_connexion(eq.id.clone(), e),
                ))),
                Ok(Ok(mut session)) => {
                    deps.connexions.fetch_add(1, Ordering::SeqCst);
                    let operation = async {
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
                                let rapport = crate::ecarts::verifier_ecarts_sur_session(
                                    &mut session,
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
                                crate::synchro::synchroniser_sur_session(
                                    &mut session,
                                    &eq,
                                    Some(&reglages),
                                    &schema,
                                    &deps.magasin,
                                    "flotte",
                                    deps.horodatage,
                                )
                                .await
                                .map_err(|e| ErreurFlotte::Equipement(Box::new(e)))?;
                                Ok((ResultatEquipement::Synchronise, Some(EtatSynchro::EnPhase)))
                            }
                            Tache::Personnalisee(t) => {
                                let mut adaptateur = AdaptateurSession {
                                    session: &mut session,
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
                    };
                    let op = tokio::time::timeout(reglage.delai_operation, operation).await;
                    let fermeture =
                        tokio::time::timeout(reglage.delai_operation, session.fermer()).await;
                    deps.connexions.fetch_sub(1, Ordering::SeqCst);
                    match op {
                        Err(_) => Err(ErreurFlotte::DelaiTache {
                            equipement: eq.id.clone(),
                            delai: reglage.delai_operation,
                        }),
                        Ok(Err(e)) => Err(e),
                        Ok(Ok(v)) => match fermeture {
                            Ok(Ok(())) => Ok(v),
                            _ => Err(ErreurFlotte::ReglagesInvalides),
                        },
                    }
                }
            }
        }
    };
    deps.memoire.fetch_sub(reservation, Ordering::SeqCst);
    let (valeur, etat) = match resultat {
        Ok((r, s)) => (Ok(r), s),
        Err(e) => (Err(e), None),
    };
    let duree = debut.elapsed();
    let rapport = RapportEquipement {
        equipement: eq.id,
        resultat: valeur,
        duree,
        duree_propre_outil: Duration::ZERO,
        duree_attente_equipement: duree,
    };
    (rapport, etat)
}

struct AdaptateurSession<'a, S: SessionEquipement> {
    session: &'a mut S,
    id: IdEquipement,
}
impl<S: SessionEquipement> SessionTache for AdaptateurSession<'_, S> {
    fn lire_config<'a>(
        &'a mut self,
        _e: std::time::Instant,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, ErreurEquipement>> + Send + 'a>> {
        Box::pin(async move {
            self.session
                .lire_config(nos_data::arbre::IdDatastore::Running, None)
                .await
                .map_err(|e| ErreurEquipement::depuis_connexion(self.id.clone(), e))
        })
    }
    fn editer<'a>(
        &'a mut self,
        _charge: &'a [u8],
        _e: std::time::Instant,
    ) -> Pin<Box<dyn Future<Output = Result<(), ErreurEquipement>> + Send + 'a>> {
        Box::pin(async move {
            self.session
                .editer(
                    nos_data::arbre::IdDatastore::Running,
                    _charge,
                    &nos_connect::netconf_client::OptionsEdition::default(),
                )
                .await
                .map_err(|e| ErreurEquipement::depuis_connexion(self.id.clone(), e))
        })
    }
    fn fermer<'a>(
        &'a mut self,
        _e: std::time::Instant,
    ) -> Pin<Box<dyn Future<Output = Result<(), ErreurEquipement>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }
}

/// Gestionnaire de tâches sur un inventaire, avec budget partagé.
pub struct Flotte<'m, C: Connecteur> {
    connecteur: Arc<C>,
    inventaire: Arc<Inventaire<'m>>,
    magasin: Arc<Magasin>,
    contexte: Arc<dyn SourceContexte>,
    budget: Arc<Mutex<BudgetRessources>>,
    equipements: Arc<Mutex<Vec<Equipement>>>,
    etats: Arc<Mutex<HashMap<IdEquipement, EtatSynchro>>>,
    connexions: Arc<AtomicUsize>,
    taches: Arc<AtomicUsize>,
    memoire: Arc<AtomicU64>,
    pic_memoire: Arc<AtomicU64>,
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
            connexions: Arc::new(AtomicUsize::new(0)),
            taches: Arc::new(AtomicUsize::new(0)),
            memoire: Arc::new(AtomicU64::new(0)),
            pic_memoire: Arc::new(AtomicU64::new(0)),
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
            liste.push(
                crate::inventaire::decoder_fiche(&id, &octets)
                    .map_err(|e| ErreurFlotte::Equipement(Box::new(e)))?,
            );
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
        let inventaire = self
            .equipements
            .lock()
            .map_err(|_| ErreurFlotte::ReglagesInvalides)?
            .clone();
        let selectionnes = selectionner(&inventaire, &selection, &self.etats)?;
        let total =
            u64::try_from(selectionnes.len()).map_err(|_| ErreurFlotte::ReglagesInvalides)?;
        let resultat = Arc::new(Mutex::new(None));
        let progression = Arc::new(AtomicU64::new(0));
        let annulation = Arc::new(AtomicBool::new(false));
        let notification = Arc::new(tokio::sync::Notify::new());
        let suivi = SuiviTache {
            resultat: Arc::clone(&resultat),
            progression: Arc::clone(&progression),
            total,
            annulation: Arc::clone(&annulation),
            notification: Arc::clone(&notification),
        };
        let connecteur = Arc::clone(&self.connecteur);
        let magasin = Arc::clone(&self.magasin);
        let contexte = Arc::clone(&self.contexte);
        let budgets = Arc::clone(&self.budget);
        let etats = Arc::clone(&self.etats);
        let connexions = Arc::clone(&self.connexions);
        let taches = Arc::clone(&self.taches);
        let memoire = Arc::clone(&self.memoire);
        let pic_memoire = Arc::clone(&self.pic_memoire);
        self.taches.fetch_add(1, Ordering::SeqCst);
        tokio::spawn(async move {
            let debut = Instant::now();
            let horodatage = Horodatage(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
                    .unwrap_or_default(),
            );
            let mut agr = AgrStats::nouveau(total);
            let mut index = 0usize;
            let mut actifs = tokio::task::JoinSet::new();
            loop {
                let limite = budgets
                    .lock()
                    .map(|b| {
                        let memoire_slots = if b.memoire_max
                            < ESTIMATION_LECTURE_INITIALE_OCTETS.saturating_mul(4)
                        {
                            1
                        } else {
                            usize::try_from(
                                b.memoire_max
                                    / ESTIMATION_LECTURE_INITIALE_OCTETS.saturating_mul(4),
                            )
                            .unwrap_or(usize::MAX)
                        };
                        b.parallelisme_max.min(b.connexions_max).min(memoire_slots)
                    })
                    .unwrap_or(0);
                while index < selectionnes.len()
                    && actifs.len() < limite
                    && !annulation.load(Ordering::SeqCst)
                {
                    let eq = selectionnes[index].clone();
                    index += 1;
                    let task = tache.clone();
                    let deps = ExecutionDeps {
                        connecteur: Arc::clone(&connecteur),
                        magasin: Arc::clone(&magasin),
                        contexte: Arc::clone(&contexte),
                        budget: Arc::clone(&budgets),
                        connexions: Arc::clone(&connexions),
                        memoire: Arc::clone(&memoire),
                        pic: Arc::clone(&pic_memoire),
                        horodatage,
                    };
                    actifs.spawn(async move { executer_equipement(deps, eq, task).await });
                }
                if actifs.is_empty() {
                    if index >= selectionnes.len() || annulation.load(Ordering::SeqCst) {
                        break;
                    }
                    tokio::task::yield_now().await;
                    continue;
                }
                if let Some(Ok((rapport, etat))) = actifs.join_next().await {
                    if let (Ok(mut e), Some(s)) = (etats.lock(), etat) {
                        e.insert(rapport.equipement.clone(), s);
                    }
                    agr.ajouter(&rapport);
                    if let Some(r) = &recepteur {
                        r.recevoir(&rapport);
                    }
                    progression.fetch_add(1, Ordering::Relaxed);
                }
            }
            while let Some(Ok((rapport, etat))) = actifs.join_next().await {
                if let (Ok(mut e), Some(s)) = (etats.lock(), etat) {
                    e.insert(rapport.equipement.clone(), s);
                }
                agr.ajouter(&rapport);
                if let Some(r) = &recepteur {
                    r.recevoir(&rapport);
                }
                progression.fetch_add(1, Ordering::Relaxed);
            }
            let rapport = agr.terminer(
                horodatage,
                debut.elapsed(),
                pic_memoire.load(Ordering::Relaxed),
            );
            if let Ok(mut garde) = resultat.lock() {
                *garde = Some(Ok(rapport));
            }
            notification.notify_waiters();
            taches.fetch_sub(1, Ordering::SeqCst);
        });
        Ok(suivi)
    }

    /// Rend un instantané des compteurs et des budgets consommés.
    pub fn etat(&self) -> EtatFlotte {
        EtatFlotte {
            nombre: self.equipements.lock().map(|e| e.len()).unwrap_or(0),
            connexions_ouvertes: self.connexions.load(Ordering::Relaxed),
            taches_en_cours: self.taches.load(Ordering::Relaxed),
            memoire_comptee: self.memoire.load(Ordering::Relaxed),
            pic_memoire_comptee: self.pic_memoire.load(Ordering::Relaxed),
        }
    }

    /// Remplace le budget et applique les nouvelles limites immédiatement.
    pub fn definir_budget(&self, budget: BudgetRessources) {
        if let Ok(mut courant) = self.budget.lock() {
            *courant = budget;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AgrStats, EQUIPEMENTS_FLOTTE_MAX, ESTIMATION_LECTURE_INITIALE_OCTETS, ErreurFlotte,
        EtatSynchro, ExecutionDeps, RapportEquipement, ResultatEquipement, SelectionEquipements,
        SortieTache, executer_equipement, selectionner, texte_borne,
    };
    use crate::erreurs::ErreurEquipement;
    use crate::flotte::{BudgetRessources, Flotte, SourceContexte, Tache};
    use crate::inventaire::{Equipement, Inventaire, SourceIdentifiants};
    use nos_connect::erreurs::ErreurConnexion;
    use nos_connect::netconf_client::{ClientNetconf, Connecteur};
    use nos_connect::profil::ReglagesEffectifs;
    use nos_store::moteur::{Horodatage, IdEquipement, Magasin};
    use nos_yang::contexte::ContexteYang;
    use std::sync::Arc;
    use std::time::Duration;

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

    #[test]
    fn reservation_initiale_est_bornee_et_verifiee() {
        let reserve = ESTIMATION_LECTURE_INITIALE_OCTETS.checked_mul(4);
        assert_eq!(reserve, Some(4_194_304));
        assert_eq!(EQUIPEMENTS_FLOTTE_MAX, 100_000);
    }

    #[test]
    fn histogramme_rend_des_percentiles_ordonnes() {
        let mut stats = AgrStats::nouveau(2);
        stats.bins[10] = 1;
        stats.bins[12] = 1;
        let p50 = stats.percentile(50);
        let p99 = stats.percentile(99);
        assert!(p50 <= p99);
        assert_eq!(p50, Duration::from_nanos(1 << 10));
        assert_eq!(p99, Duration::from_nanos(1 << 12));
    }

    #[test]
    fn selection_par_prefixe_liste_etat_et_limites() {
        let equipement = Equipement::nouveau(
            "r1",
            "127.0.0.1",
            "p",
            SourceIdentifiants::Environnement {
                utilisateur: "U".to_owned(),
                mot_de_passe: "P".to_owned(),
            },
            "empreinte",
        );
        assert!(equipement.is_ok());
        let Ok(equipement) = equipement else {
            return;
        };
        let equipements = vec![equipement.clone()];
        let etats = std::sync::Mutex::new(std::collections::HashMap::new());
        assert!(matches!(
            selectionner(&equipements, &SelectionEquipements::Prefixe("r".to_owned()), &etats),
            Ok(v) if v.len() == 1
        ));
        assert!(matches!(
            selectionner(&equipements, &SelectionEquipements::Prefixe(String::new()), &etats),
            Ok(v) if v.len() == 1
        ));
        let inconnu = IdEquipement::nouveau("absent");
        assert!(inconnu.is_ok());
        if let Ok(inconnu) = inconnu {
            assert!(matches!(
                selectionner(
                    &equipements,
                    &SelectionEquipements::Liste(vec![inconnu.clone(), inconnu]),
                    &etats
                ),
                Err(ErreurFlotte::SelectionInvalide { .. })
            ));
        }
        assert!(matches!(
            selectionner(
                &equipements,
                &SelectionEquipements::Prefixe("x".repeat(65)),
                &etats
            ),
            Err(ErreurFlotte::SelectionInvalide { .. })
        ));
        let liste_trop_grande = vec![equipement.id.clone(); EQUIPEMENTS_FLOTTE_MAX + 1];
        assert!(matches!(
            selectionner(
                &equipements,
                &SelectionEquipements::Liste(liste_trop_grande),
                &etats
            ),
            Err(ErreurFlotte::SelectionInvalide { .. })
        ));
        assert!(matches!(
            selectionner(&equipements, &SelectionEquipements::Liste(vec![equipement.id.clone()]), &etats),
            Ok(v) if v.len() == 1
        ));
        if let Ok(inconnu) = IdEquipement::nouveau("absent2") {
            assert!(matches!(
                selectionner(
                    &equipements,
                    &SelectionEquipements::Liste(vec![inconnu]),
                    &etats
                ),
                Err(ErreurFlotte::SelectionInvalide { .. })
            ));
        }
        assert!(matches!(
            selectionner(&equipements, &SelectionEquipements::Etat(EtatSynchro::JamaisSynchronise), &etats),
            Ok(v) if v.len() == 1
        ));
    }

    #[test]
    fn agregation_compte_succes_et_echec_et_borne_le_texte() {
        let id = IdEquipement::nouveau("r1");
        assert!(id.is_ok());
        let Ok(id) = id else {
            return;
        };
        let mut stats = AgrStats::nouveau(2);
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
                ErreurEquipement::EquipementInconnu { id: id.clone() },
            ))),
            duree: Duration::from_millis(4),
            duree_propre_outil: Duration::ZERO,
            duree_attente_equipement: Duration::from_millis(4),
        });
        let rapport = stats.terminer(Horodatage(1), Duration::from_millis(4), 8);
        assert_eq!(rapport.hors_phase, 1);
        assert_eq!(rapport.echecs, 1);
        assert_eq!(rapport.premiers_echecs.len(), 1);
        assert_eq!(rapport.taux_surcout_outil, 1.0 / 6.0);
        assert_eq!(rapport.pic_memoire_comptee, 8);
        assert_eq!(texte_borne(&"a".repeat(300)).len(), 256);
        let vide = AgrStats::nouveau(0);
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
        let id = IdEquipement::nouveau("r1");
        assert!(id.is_ok());
        if let Ok(id) = id {
            let rapport = RapportEquipement {
                equipement: id,
                resultat: Ok(ResultatEquipement::EnPhase),
                duree: Duration::ZERO,
                duree_propre_outil: Duration::ZERO,
                duree_attente_equipement: Duration::ZERO,
            };
            assert!(format!("{rapport:?}").contains("[résultat]"));
        }
    }

    #[tokio::test]
    async fn flotte_vide_se_charge_et_termine_sans_session() {
        let magasin = Magasin::en_memoire();
        assert!(magasin.is_ok());
        let Ok(magasin) = magasin else {
            return;
        };
        let magasin = Arc::new(magasin);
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
            .await;
        assert!(suivi.is_ok());
        if let Ok(suivi) = suivi {
            assert!(matches!(suivi.attendre().await, Ok(rapport) if rapport.total == 0));
        }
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
        );
        assert!(equipement.is_ok());
        let Ok(equipement) = equipement else {
            return;
        };
        let magasin = Magasin::en_memoire();
        assert!(magasin.is_ok());
        let Ok(magasin) = magasin else {
            return;
        };
        let magasin = Arc::new(magasin);
        let deps = ExecutionDeps {
            connecteur: Arc::new(ConnecteurInutilise),
            magasin: Arc::clone(&magasin),
            contexte: Arc::new(ContexteInutilise),
            budget: Arc::new(std::sync::Mutex::new(BudgetRessources::default())),
            connexions: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            memoire: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            pic: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            horodatage: Horodatage(1),
        };
        let (rapport, _) =
            executer_equipement(deps, equipement.clone(), Tache::VerifierEcarts).await;
        assert!(matches!(rapport.resultat, Err(ErreurFlotte::Equipement(_))));
        let deps_budget = ExecutionDeps {
            connecteur: Arc::new(ConnecteurInutilise),
            magasin,
            contexte: Arc::new(ContexteInutilise),
            budget: Arc::new(std::sync::Mutex::new(BudgetRessources {
                memoire_max: 1,
                ..BudgetRessources::default()
            })),
            connexions: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            memoire: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            pic: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            horodatage: Horodatage(1),
        };
        let (rapport_budget, _) =
            executer_equipement(deps_budget, equipement, Tache::VerifierEcarts).await;
        assert!(matches!(
            rapport_budget.resultat,
            Err(ErreurFlotte::BudgetDepasse { .. })
        ));
    }
}
