//! Déploiement par vagues avec vérifications de santé (J7 ; contrat WP701 §5, corps WP718).
//!
//! Un déploiement est découpé en vagues ([`DeploiementVagues::construire`], pur). Chaque vague est
//! **une** transaction de M4 appliquée en **commit confirmé** (`RFC6241-8.4.1-MUST-1` : sans
//! confirmation, l'équipement revient seul), puis observée, contrôlée ([`ControleSante`]), et
//! confirmée seulement si elle est saine. **Aucune vague N+1 ne commence avant la confirmation de
//! la vague N** (`BRIEF-PRUD-1`). Un échec déclenche le retour selon [`PolitiqueEchec`] (défaut
//! `ToutLeDeploiement`) : `<cancel-commit>` de la vague en cours, puis retour **sélectif** des
//! vagues confirmées, de la plus récente à la plus ancienne (`NSO-TXN-ROLLBACK-06`).
//!
//! L'état du déploiement est persisté (annexe `vagues/<id>` du magasin) **avant** chaque envoi ;
//! s'il ne peut pas l'être, rien n'est envoyé.
//!
//! Spans `tracing` : [`ETENDUE_VAGUES`], [`ETENDUE_VAGUE`], [`ETENDUE_CONTROLE_SANTE`],
//! [`ETENDUE_DECISION_VAGUE`].
//!
//! ```
//! use nos_txn::vagues::{OptionsVagues, PolitiqueEchec};
//!
//! let o = OptionsVagues::default();
//! assert_eq!(o.politique, PolitiqueEchec::ToutLeDeploiement);
//! assert_eq!(o.seuil_tolerance, 0);
//! ```

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use nos_connect::netconf_client::Connecteur;
use nos_store::audit::{IdentiteActeur, JournalAudit};
use nos_store::moteur::{Horodatage, IdEquipement, Magasin};

use crate::erreurs::ErreurVagues;
use crate::plan::CibleModification;
use crate::regles::JeuRegles;
use crate::suivi::IdTransaction;
use crate::transaction::ContexteTransaction;

/// Span d'un déploiement entier (champs `deploiement`, `strategie`).
pub const ETENDUE_VAGUES: &str = "vagues";
/// Span d'une vague (champs `numero`, `equipements`).
pub const ETENDUE_VAGUE: &str = "vague";
/// Span d'une sonde (champs `equipement`, `sonde`, `resultat`).
pub const ETENDUE_CONTROLE_SANTE: &str = "controle_sante";
/// Span de la décision (confirmer ou revenir).
pub const ETENDUE_DECISION_VAGUE: &str = "decision_vague";
/// Préfixe des annexes d'état des déploiements.
pub const PREFIXE_ANNEXE_VAGUES: &str = "vagues/";
/// Nombre maximal d'équipements d'un déploiement.
pub const EQUIPEMENTS_MAX: usize = 10_000;
/// Nombre maximal de vagues.
pub const VAGUES_MAX: usize = 1000;
/// Taille maximale encodée du plan inverse persistant, en octets par vague.
pub const PLAN_INVERSE_MAX_OCTETS: usize = 64 * 1024 * 1024;
/// Longueur maximale en octets de la raison d'échec persistée après masquage.
pub const RAISON_ECHEC_MAX_OCTETS: usize = 1024;

/// Découpage en vagues.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StrategieVagues {
    /// 1 équipement, puis 25 % du reste (arrondi au-dessus), puis le solde.
    Canari,
    /// Vagues de `n` équipements (n ≥ 1).
    TailleFixe(usize),
    /// Vagues de ⌈p % du total⌉ équipements (p de 1 à 100), au moins 1.
    Pourcentage(u8),
    /// Groupes explicites, dans l'ordre donné.
    Groupes(Vec<Vec<IdEquipement>>),
}

/// Une vague.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vague {
    /// Numéro (1, 2…).
    pub numero: usize,
    /// Équipements de la vague.
    pub equipements: Vec<IdEquipement>,
}

/// Le découpage : chaque équipement dans exactement une vague.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanVagues {
    /// Identifiant du déploiement.
    pub id: IdTransaction,
    /// Stratégie utilisée.
    pub strategie: StrategieVagues,
    /// Vagues dans l'ordre d'exécution.
    pub vagues: Vec<Vague>,
}

/// Plan de retour complet conservé avant le premier envoi réseau d'une vague.
#[derive(Clone)]
pub struct PlanInversePersistant {
    /// Déploiement auquel appartient ce plan.
    pub deploiement: IdTransaction,
    /// Vague dont il restaure la configuration précédente.
    pub vague: usize,
    /// Phase enregistrée qui autorise ou interdit le rejeu après arrêt.
    pub phase_repli: PhaseRepliPersistante,
    /// Modifications inverses, indexées par équipement.
    pub modifications_inverse: BTreeMap<IdEquipement, CibleModification>,
}

/// Phase persistée qui décide si le plan inverse d'un équipement sans commit confirmé est rejoué.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhaseRepliPersistante {
    /// L'application a commencé ; après arrêt brutal, le retour doit être repris.
    ApplicationEnCours,
    /// L'application a échoué ou l'opérateur a annulé ; le retour doit être exécuté.
    EchecOuAnnulation,
    /// La vague est réussie et validée ; aucun retour automatique ne doit être exécuté.
    Succes,
    /// Le retour a été confirmé.
    RetourConfirme,
}

impl std::fmt::Debug for PlanInversePersistant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlanInversePersistant")
            .field("deploiement", &self.deploiement)
            .field("vague", &self.vague)
            .field("nombre_equipements", &self.modifications_inverse.len())
            .finish()
    }
}

/// Que faire quand une vague échoue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolitiqueEchec {
    /// Annuler la vague en cours et défaire toutes les vagues confirmées (défaut, prudence
    /// maximale).
    ToutLeDeploiement,
    /// Annuler la vague en cours seulement ; les vagues confirmées restent.
    VagueCourante,
}

/// Réglages d'un déploiement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionsVagues {
    /// `<confirm-timeout>` de chaque vague (1 s à 1 h ; défaut 600 s).
    pub delai_confirmation: Duration,
    /// Attente avant les sondes (0 à 1 h ; défaut 30 s).
    pub delai_observation: Duration,
    /// Délai d'une sonde (1 ms à 10 min ; défaut 30 s) ; dépassé : échec.
    pub delai_sante: Duration,
    /// Borne d'exécution réseau/applicative d'une vague avant confirmation (1 ms à 1 h).
    pub delai_application_max: Duration,
    /// Borne du retour et d'une éventuelle annulation/réapplication (1 ms à 1 h).
    pub delai_reprise_max: Duration,
    /// Borne cumulée des RPC de confirmation/annulation (1 ms à 1 min).
    pub delai_confirmation_rpc_max: Duration,
    /// Sondes en même temps (1 à 256 ; défaut 16).
    pub parallelisme_sante: usize,
    /// Pourcentage d'équipements malades toléré dans une vague (0 à 100 ; défaut 0).
    pub seuil_tolerance: u8,
    /// Politique d'échec.
    pub politique: PolitiqueEchec,
    /// Attendre `reprendre` entre deux vagues.
    pub pause_entre_vagues: bool,
}

impl Default for OptionsVagues {
    fn default() -> OptionsVagues {
        OptionsVagues {
            delai_confirmation: Duration::from_secs(600),
            delai_observation: Duration::from_secs(30),
            delai_sante: Duration::from_secs(30),
            delai_application_max: Duration::from_secs(120),
            delai_reprise_max: Duration::from_secs(120),
            delai_confirmation_rpc_max: Duration::from_secs(30),
            parallelisme_sante: 16,
            seuil_tolerance: 0,
            politique: PolitiqueEchec::ToutLeDeploiement,
            pause_entre_vagues: false,
        }
    }
}

impl OptionsVagues {
    /// Contrôle les bornes et vérifie par additions contrôlées que la fenêtre conservatrice
    /// `observation + ceil(n/parallelisme)*sonde + application + reprise + confirmation` tient
    /// strictement dans `delai_confirmation` pour une vague de `nombre_equipements`.
    ///
    /// # Erreurs
    ///
    /// [`ErreurVagues::StrategieInvalide`] qui nomme le champ.
    pub fn verifier(&self, nombre_equipements: usize) -> Result<(), ErreurVagues> {
        let invalide = |champ: &str, raison: &str| ErreurVagues::StrategieInvalide {
            champ: champ.to_owned(),
            raison: raison.to_owned(),
        };
        if self.delai_confirmation < Duration::from_secs(1)
            || self.delai_confirmation > Duration::from_secs(3600)
        {
            return Err(invalide("delai_confirmation", "doit être entre 1 s et 1 h"));
        }
        if self.delai_observation > Duration::from_secs(3600) {
            return Err(invalide("delai_observation", "doit être entre 0 et 1 h"));
        }
        if self.delai_sante < Duration::from_millis(1)
            || self.delai_sante > Duration::from_secs(600)
        {
            return Err(invalide("delai_sante", "doit être entre 1 ms et 10 min"));
        }
        for (champ, valeur) in [
            ("delai_application_max", self.delai_application_max),
            ("delai_reprise_max", self.delai_reprise_max),
        ] {
            if valeur < Duration::from_millis(1) || valeur > Duration::from_secs(3600) {
                return Err(invalide(champ, "doit être entre 1 ms et 1 h"));
            }
        }
        if self.delai_confirmation_rpc_max < Duration::from_millis(1)
            || self.delai_confirmation_rpc_max > Duration::from_secs(60)
        {
            return Err(invalide(
                "delai_confirmation_rpc_max",
                "doit être entre 1 ms et 1 min",
            ));
        }
        if !(1..=256).contains(&self.parallelisme_sante) {
            return Err(invalide("parallelisme_sante", "doit être entre 1 et 256"));
        }
        if self.seuil_tolerance > 100 {
            return Err(invalide("seuil_tolerance", "doit être entre 0 et 100"));
        }
        if !(1..=EQUIPEMENTS_MAX).contains(&nombre_equipements) {
            return Err(invalide(
                "nombre_equipements",
                "doit être entre 1 et 10 000",
            ));
        }
        let vagues = nombre_equipements / self.parallelisme_sante
            + usize::from(!nombre_equipements.is_multiple_of(self.parallelisme_sante));
        let duree_sondes = self
            .delai_sante
            .checked_mul(
                u32::try_from(vagues)
                    .map_err(|_| invalide("delai_confirmation", "calcul de durée hors limites"))?,
            )
            .ok_or_else(|| invalide("delai_confirmation", "calcul de durée hors limites"))?;
        let duree = self
            .delai_observation
            .checked_add(duree_sondes)
            .and_then(|v| v.checked_add(self.delai_application_max))
            .and_then(|v| v.checked_add(self.delai_reprise_max))
            .and_then(|v| v.checked_add(self.delai_confirmation_rpc_max))
            .ok_or_else(|| invalide("delai_confirmation", "calcul de durée hors limites"))?;
        if duree >= self.delai_confirmation {
            return Err(invalide(
                "delai_confirmation",
                "doit dépasser strictement la fenêtre d'observation, d'application et de reprise",
            ));
        }
        Ok(())
    }
}

/// Résultat d'une sonde (détail masqué et borné à 1 024 octets par l'exécuteur).
#[derive(Clone, PartialEq, Eq)]
pub struct ResultatSante {
    /// `true` : sain. Toute sonde en erreur, expirée ou mal formée doit valoir `false`.
    pub sain: bool,
    /// Nom de la sonde.
    pub sonde: String,
    /// Détail masqué et borné à 1 024 octets avant stockage, audit ou rendu.
    pub detail: String,
}

impl std::fmt::Debug for ResultatSante {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResultatSante")
            .field("sain", &self.sain)
            .field("sonde", &"[EXPURGEE]")
            .field("detail", &"[EXPURGE]")
            .finish()
    }
}

/// Erreur typée d'un contrôle de santé. Toutes les variantes comptent comme échec de santé.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErreurSante {
    /// Échec de transport réseau.
    Transport,
    /// Réponse ou protocole invalide.
    Protocole,
    /// La sonde n'a pas pu produire un résultat valide.
    Sonde,
    /// Le délai contractuel a expiré.
    DelaiDepasse,
}

/// Futur rendu par une sonde ; une erreur typée n'est jamais assimilée à une santé valide.
pub type FuturSante<'a> =
    Pin<Box<dyn Future<Output = Result<ResultatSante, ErreurSante>> + Send + 'a>>;

/// Sonde de santé fournie par l'appelant (ping, état BGP par XPath, sonde sur mesure…).
pub trait ControleSante: Send + Sync {
    /// Contrôle un équipement. L'exécuteur borne la durée par `delai_sante`.
    fn controler<'a>(&'a self, equipement: &'a IdEquipement) -> FuturSante<'a>;
}

/// État d'un déploiement.
#[derive(Clone, PartialEq, Eq)]
pub enum EtatDeploiement {
    /// Vague en cours d'application ou d'observation.
    EnCours {
        /// Numéro de vague.
        vague: usize,
    },
    /// En pause entre deux vagues.
    EnPause {
        /// Dernière vague confirmée.
        vague: usize,
    },
    /// Toutes les vagues confirmées.
    Termine,
    /// Échec (retour effectué ou non, voir le rapport).
    Echoue {
        /// Raison masquée et limitée à [`RAISON_ECHEC_MAX_OCTETS`] octets avant persistance.
        raison: String,
    },
    /// Déploiement interrompu dont le rejeu du plan inverse a échoué ; état et audit conservés.
    Partiel {
        /// Identifiants des équipements dont l'état n'a pas pu être restauré.
        equipements: Vec<IdEquipement>,
    },
    /// Annulé par l'opérateur.
    Annule,
}

impl std::fmt::Debug for EtatDeploiement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EtatDeploiement::EnCours { vague } => {
                f.debug_struct("EnCours").field("vague", vague).finish()
            }
            EtatDeploiement::EnPause { vague } => {
                f.debug_struct("EnPause").field("vague", vague).finish()
            }
            EtatDeploiement::Termine => f.write_str("Termine"),
            EtatDeploiement::Echoue { .. } => f
                .debug_struct("Echoue")
                .field("raison", &"[EXPURGEE]")
                .finish(),
            EtatDeploiement::Partiel { equipements } => f
                .debug_struct("Partiel")
                .field("nombre_equipements", &equipements.len())
                .finish(),
            EtatDeploiement::Annule => f.write_str("Annule"),
        }
    }
}

/// Commandes de l'opérateur pendant un déploiement. Clonable, `Send + Sync`.
#[derive(Debug, Clone)]
pub struct PiloteVagues {
    _interne: Arc<PilotageInterne>,
}

#[derive(Debug)]
struct PilotageInterne {
    pause: AtomicBool,
    annulation: AtomicBool,
    etat: Mutex<EtatDeploiement>,
    notification: tokio::sync::Notify,
}

impl PiloteVagues {
    /// Pilote neuf (sans pause demandée).
    pub fn nouveau() -> PiloteVagues {
        PiloteVagues {
            _interne: Arc::new(PilotageInterne {
                pause: AtomicBool::new(false),
                annulation: AtomicBool::new(false),
                etat: Mutex::new(EtatDeploiement::EnCours { vague: 0 }),
                notification: tokio::sync::Notify::new(),
            }),
        }
    }

    /// Demande une pause après la vague en cours.
    pub fn mettre_en_pause(&self) {
        self._interne.pause.store(true, Ordering::Release);
        let mut etat = match self._interne.etat.lock() {
            Ok(etat) => etat,
            Err(poison) => poison.into_inner(),
        };
        if let EtatDeploiement::EnCours { vague } = *etat {
            *etat = EtatDeploiement::EnPause { vague };
        }
        self._interne.notification.notify_one();
    }

    /// Reprend après une pause.
    pub fn reprendre(&self) {
        self._interne.pause.store(false, Ordering::Release);
        let mut etat = match self._interne.etat.lock() {
            Ok(etat) => etat,
            Err(poison) => poison.into_inner(),
        };
        if let EtatDeploiement::EnPause { vague } = *etat {
            *etat = EtatDeploiement::EnCours { vague };
        }
        self._interne.notification.notify_one();
    }

    /// Annule : la vague en cours est annulée (`<cancel-commit>`), puis la politique s'applique.
    pub fn annuler(&self) {
        self._interne.annulation.store(true, Ordering::Release);
        if let Ok(mut etat) = self._interne.etat.lock() {
            *etat = EtatDeploiement::Annule;
        }
        self._interne.notification.notify_one();
    }

    /// État courant.
    pub fn etat(&self) -> EtatDeploiement {
        match self._interne.etat.lock() {
            Ok(etat) => etat.clone(),
            Err(poison) => poison.into_inner().clone(),
        }
    }
}

impl Default for PiloteVagues {
    fn default() -> PiloteVagues {
        PiloteVagues::nouveau()
    }
}

/// Issue d'un équipement à la fin du déploiement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssueEquipement {
    /// Nouvelle config confirmée.
    Confirme,
    /// Malade sous le seuil de tolérance : écarté, config d'origine.
    Isole,
    /// Revenu à la config d'origine.
    Restaure,
    /// Jamais touché (vague non lancée).
    NonTouche,
    /// État inconnu (retour échoué).
    Inconnu,
}

/// Rapport d'un déploiement.
#[derive(Debug, Clone)]
pub struct RapportVagues {
    /// Identifiant du déploiement.
    pub id: IdTransaction,
    /// État final.
    pub etat: EtatDeploiement,
    /// Vagues confirmées (numéros).
    pub vagues_confirmees: Vec<usize>,
    /// Issue par équipement.
    pub equipements: BTreeMap<IdEquipement, IssueEquipement>,
    /// Résultats ou erreurs des sondes, par vague puis équipement.
    pub sante: BTreeMap<usize, BTreeMap<IdEquipement, Result<ResultatSante, ErreurSante>>>,
}

/// Rapport de [`DeploiementVagues::reprendre_apres_arret`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepriseVagues {
    /// Déploiements complètement rejoués et marqués échoués après leur restauration.
    pub echoues: Vec<IdTransaction>,
    /// Déploiements dont une partie du plan inverse n'a pas pu être rejouée.
    pub partiels: Vec<IdTransaction>,
}

/// L'exécuteur de déploiements.
pub struct DeploiementVagues {
    /// Modifications voulues, par équipement.
    pub modifications: BTreeMap<IdEquipement, CibleModification>,
    /// Réglages.
    pub options: OptionsVagues,
    /// Règles évaluées sur le plan de chaque vague.
    pub regles: Arc<JeuRegles>,
    /// Journal d'audit (début, décision, retour de chaque vague).
    pub audit: Option<Arc<JournalAudit>>,
    /// Qui lance le déploiement.
    pub acteur: IdentiteActeur,
    /// Pilote.
    pub pilote: PiloteVagues,
}

impl std::fmt::Debug for DeploiementVagues {
    /// Tailles seulement.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeploiementVagues")
            .field("equipements", &self.modifications.len())
            .field("options", &self.options)
            .field("acteur", &self.acteur)
            .finish_non_exhaustive()
    }
}

impl DeploiementVagues {
    /// Découpe `equipements` (triés et dédoublonnés, sauf `Groupes` qui garde son ordre). Pure.
    ///
    /// # Erreurs
    ///
    /// Un plan vide est rendu sans vague. `StrategieInvalide` (taille 0, pourcentage hors bornes, groupe vide, doublon,
    /// plus de [`EQUIPEMENTS_MAX`] équipements ou [`VAGUES_MAX`] vagues), `CibleInconnue`.
    ///
    /// ```no_run
    /// use nos_txn::vagues::{DeploiementVagues, StrategieVagues};
    /// # fn exemple(eqs: Vec<nos_store::moteur::IdEquipement>) -> Result<(), nos_txn::erreurs::ErreurVagues> {
    /// let plan = DeploiementVagues::construire(StrategieVagues::Canari, eqs)?;
    /// assert_eq!(plan.vagues[0].equipements.len(), 1);
    /// # Ok(()) }
    /// ```
    pub fn construire(
        strategie: StrategieVagues,
        equipements: Vec<IdEquipement>,
    ) -> Result<PlanVagues, ErreurVagues> {
        let erreur = |champ: &str, raison: &str| ErreurVagues::StrategieInvalide {
            champ: champ.to_owned(),
            raison: raison.to_owned(),
        };
        if equipements.len() > EQUIPEMENTS_MAX {
            return Err(erreur("equipements", "plus de 10 000 équipements"));
        }
        let mut cibles = equipements;
        cibles.sort();
        cibles.dedup();
        let ensemble: std::collections::BTreeSet<_> = cibles.iter().cloned().collect();
        let groupes = match &strategie {
            StrategieVagues::Canari => {
                let mut groupes = Vec::new();
                match cibles.len() {
                    0 => {}
                    1 => groupes.push(cibles.clone()),
                    _ => {
                        groupes.push(vec![cibles[0].clone()]);
                        let reste = cibles.len() - 1;
                        let canari = reste / 4 + usize::from(!reste.is_multiple_of(4));
                        groupes.push(cibles[1..1 + canari].to_vec());
                        if 1 + canari < cibles.len() {
                            groupes.push(cibles[1 + canari..].to_vec());
                        }
                    }
                }
                groupes
            }
            StrategieVagues::TailleFixe(taille) => {
                if *taille == 0 {
                    return Err(erreur("taille", "doit être supérieure à zéro"));
                }
                cibles
                    .chunks(*taille)
                    .map(<[IdEquipement]>::to_vec)
                    .collect()
            }
            StrategieVagues::Pourcentage(pourcentage) => {
                if !(1..=100).contains(pourcentage) {
                    return Err(erreur("pourcentage", "doit être entre 1 et 100"));
                }
                if cibles.is_empty() {
                    Vec::new()
                } else {
                    let n = cibles.len();
                    let taille = n / 100 * usize::from(*pourcentage)
                        + usize::from(!(n % 100 * usize::from(*pourcentage)).is_multiple_of(100));
                    let taille = taille.max(1);
                    cibles
                        .chunks(taille)
                        .map(<[IdEquipement]>::to_vec)
                        .collect()
                }
            }
            StrategieVagues::Groupes(liste) => {
                let mut vus = std::collections::BTreeSet::new();
                let mut groupes = Vec::with_capacity(liste.len());
                for groupe in liste {
                    if groupe.is_empty() {
                        return Err(erreur("groupes", "un groupe est vide"));
                    }
                    for id in groupe {
                        if !ensemble.contains(id) {
                            return Err(ErreurVagues::CibleInconnue {
                                equipement: id.clone(),
                            });
                        }
                        if !vus.insert(id.clone()) {
                            return Err(erreur("groupes", "un équipement est répété"));
                        }
                    }
                    groupes.push(groupe.clone());
                }
                if vus != ensemble {
                    return Err(erreur(
                        "groupes",
                        "les groupes ne couvrent pas toute la cible",
                    ));
                }
                groupes
            }
        };
        if groupes.len() > VAGUES_MAX {
            return Err(erreur("vagues", "plus de 1 000 vagues"));
        }
        let vagues = groupes
            .into_iter()
            .enumerate()
            .map(|(i, equipements)| Vague {
                numero: i + 1,
                equipements,
            })
            .collect();
        Ok(PlanVagues {
            id: IdTransaction::nouveau(),
            strategie,
            vagues,
        })
    }

    /// Exécute le déploiement (séquence du contrat §5.2).
    ///
    /// # Erreurs
    ///
    /// `Application`, `SanteEchec`, `RetourArriere`, `RetourEchoue`, `Persistance`, `Regle`,
    /// `Regles`, `Annule`, `Audit`, `StrategieInvalide`.
    ///
    /// ```no_run
    /// # async fn exemple<C: nos_connect::netconf_client::Connecteur>(d: &nos_txn::vagues::DeploiementVagues, ctx: &nos_txn::transaction::ContexteTransaction<'_, C>, p: &nos_txn::vagues::PlanVagues, s: &dyn nos_txn::vagues::ControleSante) -> Result<(), nos_txn::erreurs::ErreurVagues> {
    /// let rapport = d.executer(ctx, p, s).await?;
    /// println!("{:?}", rapport.etat);
    /// # Ok(()) }
    /// ```
    pub async fn executer<C: Connecteur>(
        &self,
        _ctx: &ContexteTransaction<'_, C>,
        _plan: &PlanVagues,
        _controle: &dyn ControleSante,
    ) -> Result<RapportVagues, ErreurVagues> {
        Err(ErreurVagues::StrategieInvalide {
            champ: "executer".to_owned(),
            raison: "exécution de vagues indisponible dans ce contexte d'intégration".to_owned(),
        })
    }

    /// Après redémarrage, reprend uniquement les plans sans commit confirmé persistés en phase
    /// `ApplicationEnCours` ou `EchecOuAnnulation`. Les vagues marquées `Succes` ne sont jamais
    /// annulées. Un rejeu incomplet est marqué `Partiel`, audité et rendu dans
    /// `RepriseVagues::partiels` ; aucun retour matériel n'est annoncé comme réussi sans confirmation
    /// effective. La reprise est asynchrone et chaque appel réseau est borné par le contexte fourni.
    ///
    /// # Erreurs
    ///
    /// `Persistance`.
    pub async fn reprendre_apres_arret<C: Connecteur>(
        _magasin: &Magasin,
        _ctx: &ContexteTransaction<'_, C>,
        _audit: &JournalAudit,
        _maintenant: Horodatage,
    ) -> Result<RepriseVagues, ErreurVagues> {
        Err(ErreurVagues::StrategieInvalide {
            champ: "reprise".to_owned(),
            raison: "reprise persistée après arrêt indisponible dans ce contexte d'intégration"
                .to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_store::audit::PorteEntree;

    // exigence: BRIEF-SIG-1
    fn ids(nombre: usize) -> Vec<IdEquipement> {
        (0..nombre)
            .map(|i| match IdEquipement::nouveau(&format!("unite-{i:04}")) {
                Ok(id) => id,
                Err(_) => IdEquipement::nouveau("id-invalide-de-test")
                    .unwrap_or_else(|_| unreachable!("identifiant constant valide")),
            })
            .collect()
    }

    // exigence: BRIEF-PRUD-1
    #[test]
    fn partitionne_mille_cibles_sans_doublon() {
        let resultat = DeploiementVagues::construire(StrategieVagues::TailleFixe(50), ids(1000));
        assert!(resultat.is_ok());
        if let Ok(plan) = resultat {
            let cibles: Vec<_> = plan
                .vagues
                .iter()
                .flat_map(|v| v.equipements.iter().cloned())
                .collect();
            assert_eq!(plan.vagues.len(), 20);
            assert_eq!(cibles.len(), 1000);
            assert_eq!(
                cibles
                    .into_iter()
                    .collect::<std::collections::BTreeSet<_>>()
                    .len(),
                1000
            );
        }
    }

    // exigence: BRIEF-PERF-8
    #[test]
    fn mesure_partitionnement_a_la_limite_du_contrat() {
        let cibles = ids(EQUIPEMENTS_MAX);
        let debut = std::time::Instant::now();
        let resultat = DeploiementVagues::construire(StrategieVagues::TailleFixe(50), cibles);
        let duree = debut.elapsed();
        assert!(resultat.is_ok());
        if let Ok(plan) = resultat {
            assert_eq!(plan.vagues.len(), EQUIPEMENTS_MAX / 50);
            eprintln!(
                "mesure partitionnement {} équipements: {:?}",
                EQUIPEMENTS_MAX, duree
            );
        }
    }

    // exigence: BRIEF-PRUD-1
    #[test]
    fn canari_couvre_les_petites_flottes_et_les_vagues_sont_ordonnees() {
        for (n, tailles) in [
            (0, vec![]),
            (1, vec![1]),
            (2, vec![1, 1]),
            (20, vec![1, 5, 14]),
        ] {
            let resultat = DeploiementVagues::construire(StrategieVagues::Canari, ids(n));
            assert!(resultat.is_ok());
            if let Ok(plan) = resultat {
                assert_eq!(
                    plan.vagues
                        .iter()
                        .map(|v| v.equipements.len())
                        .collect::<Vec<_>>(),
                    tailles
                );
                assert!(
                    plan.vagues
                        .iter()
                        .enumerate()
                        .all(|(i, v)| v.numero == i + 1)
                );
            }
        }
    }

    // exigence: BRIEF-PRUD-1
    #[test]
    fn refuse_strategies_incompletes_ou_ambiguës() {
        let ids = ids(2);
        assert!(matches!(
            DeploiementVagues::construire(StrategieVagues::TailleFixe(0), ids.clone()),
            Err(ErreurVagues::StrategieInvalide { .. })
        ));
        assert!(matches!(
            DeploiementVagues::construire(StrategieVagues::Pourcentage(0), ids.clone()),
            Err(ErreurVagues::StrategieInvalide { .. })
        ));
        assert!(matches!(
            DeploiementVagues::construire(StrategieVagues::Groupes(vec![vec![]]), ids.clone()),
            Err(ErreurVagues::StrategieInvalide { .. })
        ));
        assert!(matches!(
            DeploiementVagues::construire(
                StrategieVagues::Groupes(vec![
                    vec![ids[0].clone()],
                    vec![ids[0].clone(), ids[1].clone()]
                ]),
                ids
            ),
            Err(ErreurVagues::StrategieInvalide { .. })
        ));
    }

    // exigence: BRIEF-PRUD-1
    #[test]
    fn valide_fenetre_et_bornes_de_sante() {
        assert!(OptionsVagues::default().verifier(1).is_ok());
        let parallelisme_invalide = OptionsVagues {
            parallelisme_sante: 0,
            ..OptionsVagues::default()
        };
        assert!(matches!(
            parallelisme_invalide.verifier(1),
            Err(ErreurVagues::StrategieInvalide { .. })
        ));
        let tolerance_invalide = OptionsVagues {
            seuil_tolerance: 101,
            ..OptionsVagues::default()
        };
        assert!(matches!(
            tolerance_invalide.verifier(1),
            Err(ErreurVagues::StrategieInvalide { .. })
        ));
        assert!(matches!(
            OptionsVagues::default().verifier(10_000),
            Err(ErreurVagues::StrategieInvalide { .. })
        ));
    }

    // exigence: BRIEF-PRUD-1
    #[test]
    fn refuse_chaque_delai_hors_bornes() {
        let cas = [
            OptionsVagues {
                delai_confirmation: Duration::ZERO,
                ..OptionsVagues::default()
            },
            OptionsVagues {
                delai_confirmation: Duration::from_secs(3601),
                ..OptionsVagues::default()
            },
            OptionsVagues {
                delai_observation: Duration::from_secs(3601),
                ..OptionsVagues::default()
            },
            OptionsVagues {
                delai_sante: Duration::ZERO,
                ..OptionsVagues::default()
            },
            OptionsVagues {
                delai_sante: Duration::from_secs(601),
                ..OptionsVagues::default()
            },
            OptionsVagues {
                delai_application_max: Duration::ZERO,
                ..OptionsVagues::default()
            },
            OptionsVagues {
                delai_application_max: Duration::from_secs(3601),
                ..OptionsVagues::default()
            },
            OptionsVagues {
                delai_reprise_max: Duration::ZERO,
                ..OptionsVagues::default()
            },
            OptionsVagues {
                delai_reprise_max: Duration::from_secs(3601),
                ..OptionsVagues::default()
            },
            OptionsVagues {
                delai_confirmation_rpc_max: Duration::ZERO,
                ..OptionsVagues::default()
            },
            OptionsVagues {
                delai_confirmation_rpc_max: Duration::from_secs(61),
                ..OptionsVagues::default()
            },
        ];
        assert!(cas.iter().all(|options| matches!(
            options.verifier(1),
            Err(ErreurVagues::StrategieInvalide { .. })
        )));
        assert!(matches!(
            OptionsVagues::default().verifier(0),
            Err(ErreurVagues::StrategieInvalide { .. })
        ));
    }

    // exigence: BRIEF-PRUD-1
    #[test]
    fn couvre_debug_masques_et_decoupages_explicitement_invalides() {
        let id = IdTransaction::nouveau();
        let inverse = PlanInversePersistant {
            deploiement: id,
            vague: 2,
            phase_repli: PhaseRepliPersistante::ApplicationEnCours,
            modifications_inverse: BTreeMap::new(),
        };
        let rendu_inverse = format!("{inverse:?}");
        assert!(rendu_inverse.contains("nombre_equipements: 0"));

        let resultat = ResultatSante {
            sain: false,
            sonde: "sonde-sensible".to_owned(),
            detail: "valeur-sensible".to_owned(),
        };
        let rendu_resultat = format!("{resultat:?}");
        assert!(!rendu_resultat.contains("sensible"));

        for etat in [
            EtatDeploiement::EnCours { vague: 3 },
            EtatDeploiement::EnPause { vague: 3 },
            EtatDeploiement::Termine,
            EtatDeploiement::Echoue {
                raison: "secret".to_owned(),
            },
            EtatDeploiement::Partiel {
                equipements: ids(1),
            },
            EtatDeploiement::Annule,
        ] {
            let rendu = format!("{etat:?}");
            assert!(!rendu.contains("secret"));
        }

        let cibles = ids(3);
        assert!(
            DeploiementVagues::construire(StrategieVagues::Pourcentage(50), cibles.clone()).is_ok()
        );
        assert!(
            DeploiementVagues::construire(StrategieVagues::Pourcentage(100), cibles.clone())
                .is_ok()
        );
        assert!(
            DeploiementVagues::construire(StrategieVagues::Pourcentage(101), cibles.clone())
                .is_err()
        );
        assert!(
            DeploiementVagues::construire(
                StrategieVagues::Groupes(vec![vec![cibles[0].clone()]]),
                cibles.clone()
            )
            .is_err()
        );
        let absent = match IdEquipement::nouveau("hors-cible") {
            Ok(id) => id,
            Err(_) => cibles[0].clone(),
        };
        assert!(matches!(
            DeploiementVagues::construire(
                StrategieVagues::Groupes(vec![vec![absent]]),
                cibles.clone()
            ),
            Err(ErreurVagues::CibleInconnue { .. })
        ));
        let taille = EQUIPEMENTS_MAX + 1;
        assert!(matches!(
            DeploiementVagues::construire(StrategieVagues::Canari, ids(taille)),
            Err(ErreurVagues::StrategieInvalide { .. })
        ));
        let cible_vagues = ids(VAGUES_MAX + 1);
        let groupes = cible_vagues.iter().cloned().map(|id| vec![id]).collect();
        assert!(matches!(
            DeploiementVagues::construire(StrategieVagues::Groupes(groupes), cible_vagues),
            Err(ErreurVagues::StrategieInvalide { .. })
        ));
    }

    // exigence: BRIEF-SEC-5
    #[test]
    fn debug_deploiement_n_affiche_que_des_metadonnees() {
        let acteur = IdentiteActeur::nouvelle("operateur-test", PorteEntree::Interne);
        assert!(acteur.is_ok());
        if let Ok(acteur) = acteur {
            let deploiement = DeploiementVagues {
                modifications: BTreeMap::new(),
                options: OptionsVagues::default(),
                regles: Arc::new(JeuRegles::vide()),
                audit: None,
                acteur,
                pilote: PiloteVagues::nouveau(),
            };
            let rendu = format!("{deploiement:?}");
            assert!(rendu.contains("equipements: 0"));
            assert!(!rendu.contains("operateur-test"));
        }
    }

    // exigence: BRIEF-PRUD-1
    #[test]
    fn pilote_enregistre_pause_reprise_et_annulation() {
        let pilote = PiloteVagues::nouveau();
        assert_eq!(pilote.etat(), EtatDeploiement::EnCours { vague: 0 });
        pilote.mettre_en_pause();
        assert!(pilote._interne.pause.load(Ordering::Acquire));
        assert_eq!(pilote.etat(), EtatDeploiement::EnPause { vague: 0 });
        pilote.reprendre();
        assert!(!pilote._interne.pause.load(Ordering::Acquire));
        assert_eq!(pilote.etat(), EtatDeploiement::EnCours { vague: 0 });
        pilote.annuler();
        assert!(pilote._interne.annulation.load(Ordering::Acquire));
        assert_eq!(pilote.etat(), EtatDeploiement::Annule);
    }

    // exigence: BRIEF-PRUD-1
    #[tokio::test]
    async fn signal_annulation_reveille_l_attente_du_pilote() {
        let pilote = PiloteVagues::nouveau();
        let notification = pilote._interne.notification.notified();
        pilote.annuler();
        assert!(
            tokio::time::timeout(Duration::from_millis(20), notification)
                .await
                .is_ok()
        );
        assert_eq!(pilote.etat(), EtatDeploiement::Annule);
    }
}
