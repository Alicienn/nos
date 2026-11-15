//! Détection des écarts en direct : les changements poussés par l'équipement (YANG-Push, gNMI)
//! sont comparés, feuille par feuille, à la configuration attendue (copie gardée par M3).
//!
//! Contrat J7 (WP702, section 5). Corps réalisés par WP714.
//!
//! Le détecteur est une **machine à états pure** : il ne lit pas l'horloge (l'instant vient de
//! chaque appel), n'ouvre aucune connexion et ne bloque jamais. Ses entrées sont les événements
//! de `nos_connect::abonnements` convertis en [`NotificationChangement`], les débuts et fins des
//! transactions de l'orchestrateur, et le temps qui passe ([`DetecteurEcartsDirect::echeance`]).
//! Ses sorties sont des [`EvenementEcart`] (écart confirmé, écart résolu, resynchronisation
//! programmée). La comparaison complète de l'état est déléguée à un [`Resynchroniseur`].
//!
//! Règles fixes :
//!
//! 1. **Zéro faux écart dû à l'orchestrateur** : un changement sous un chemin d'une transaction
//!    ouverte, ou fermée depuis moins de `fenetre_grace`, est mis de côté ; à la fin de la fenêtre,
//!    la **dernière** valeur observée de chaque chemin mis de côté est comparée à l'attendu (qui
//!    contient alors le commit) : seuls les vrais écarts restent.
//! 2. **Amortissement** : un écart n'est confirmé qu'après `amortissement` sans retour à la valeur
//!    attendue ; un retour pendant ce délai n'émet rien.
//! 3. **Idempotence** : un écart déjà signalé n'est pas resignalé tant qu'il n'est pas résolu.
//! 4. **Données d'état ignorées** : un chemin `config false` n'est jamais un écart.
//! 5. **Défauts** : une valeur observée égale au défaut du schéma d'une feuille absente de la
//!    copie gardée n'est pas un écart (`with-defaults`, RFC 6243).
//! 6. **Toute perte donne une resynchronisation** : trou de séquence, mise à jour incomplète,
//!    perte de file, coupure, débordement des écarts en attente.
//! 7. **Repli** : un équipement sans télémétrie poussée est suivi par sondage espacé
//!    ([`SourceChangements::Sondage`]), via le même [`Resynchroniseur`].

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use nos_connect::abonnements::{CauseResynchronisation, ChangementObserve};
use nos_connect::notifications::DateHeure;
use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::CheminDonnees;
use nos_data::valeur::Valeur;
use nos_store::moteur::IdEquipement;

use crate::erreurs::ErreurEcart;

/// Ce que l'équipement offre pour être suivi, tel que lu à la connexion (capacités NETCONF,
/// modules annoncés, `Capabilities` gNMI).
///
/// ```
/// use nos_devices::ecarts_direct::OffreTelemetrie;
/// let o = OffreTelemetrie::default();
/// assert!(!o.yang_push_sur_changement);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OffreTelemetrie {
    /// YANG-Push `on-change` (modules `ietf-subscribed-notifications`, `ietf-yang-push` avec la
    /// fonction `on-change`, et `:interleave`).
    pub yang_push_sur_changement: bool,
    /// YANG-Push périodique seulement.
    pub yang_push_periodique: bool,
    /// gNMI `Subscribe` `ON_CHANGE`.
    pub gnmi_sur_changement: bool,
    /// gNMI `Subscribe` `SAMPLE`.
    pub gnmi_echantillon: bool,
}

/// Source des changements d'un équipement suivi.
///
/// ```
/// use nos_devices::ecarts_direct::SourceChangements;
/// let s = SourceChangements::Sondage { periode: std::time::Duration::from_secs(300) };
/// assert!(matches!(s, SourceChangements::Sondage { .. }));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceChangements {
    /// YANG-Push `on-change` sur `running`.
    YangPushSurChangement,
    /// YANG-Push périodique sur `running` (période en centisecondes).
    YangPushPeriodique {
        /// Période, en centisecondes.
        periode_cs: u32,
    },
    /// gNMI `ON_CHANGE`.
    GnmiSurChangement,
    /// gNMI `SAMPLE`.
    GnmiEchantillon {
        /// Intervalle.
        intervalle: Duration,
    },
    /// Repli : relecture complète programmée toutes les `periode`.
    Sondage {
        /// Période entre deux relectures.
        periode: Duration,
    },
}

/// Choisit la source, dans cet ordre de préférence : YANG-Push `on-change`, gNMI `ON_CHANGE`,
/// YANG-Push périodique, gNMI `SAMPLE`, sondage. Les périodes viennent de `reglages`
/// (`periode_echantillon`, `periode_sondage`). Pure.
///
/// ```no_run
/// use nos_devices::ecarts_direct::{choisir_source, OffreTelemetrie, ReglagesDetecteur, SourceChangements};
/// let s = choisir_source(&OffreTelemetrie::default(), &ReglagesDetecteur::par_defaut());
/// assert!(matches!(s, SourceChangements::Sondage { .. }));
/// ```
pub fn choisir_source(offre: &OffreTelemetrie, reglages: &ReglagesDetecteur) -> SourceChangements {
    if offre.yang_push_sur_changement {
        SourceChangements::YangPushSurChangement
    } else if offre.gnmi_sur_changement {
        SourceChangements::GnmiSurChangement
    } else if offre.yang_push_periodique {
        SourceChangements::YangPushPeriodique {
            periode_cs: u32::try_from(reglages.periode_echantillon.as_millis() / 10)
                .unwrap_or(u32::MAX),
        }
    } else if offre.gnmi_echantillon {
        SourceChangements::GnmiEchantillon {
            intervalle: reglages.periode_echantillon,
        }
    } else {
        SourceChangements::Sondage {
            periode: reglages.periode_sondage,
        }
    }
}

/// Contenu d'une notification de changement.
#[derive(Clone)]
pub enum ContenuChangement {
    /// Changements feuille à feuille (`push-change-update`, mises à jour gNMI).
    Delta(Vec<ChangementObserve>),
    /// Vue complète de la sélection (`push-update`, état initial gNMI) : comparée à l'attendu
    /// **sous la sélection seulement**.
    Complet(ArbreDonnees),
    /// La source signale une perte : resynchronisation complète.
    Resynchroniser(CauseResynchronisation),
    /// La source est perdue (abonnement terminé, refusé, coupure définitive) : le détecteur
    /// passe l'équipement en sondage et programme une relecture.
    SourcePerdue {
        /// Raison courte, sans secret.
        raison: String,
    },
}

impl fmt::Debug for ContenuChangement {
    /// Sans valeurs : nombre de changements ou de nœuds.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ContenuChangement::Delta(c) => f.debug_tuple("Delta").field(&c.len()).finish(),
            ContenuChangement::Complet(a) => f.debug_tuple("Complet").field(&a.taille()).finish(),
            ContenuChangement::Resynchroniser(c) => {
                f.debug_tuple("Resynchroniser").field(c).finish()
            }
            ContenuChangement::SourcePerdue { raison } => f
                .debug_struct("SourcePerdue")
                .field("raison", raison)
                .finish(),
        }
    }
}

/// Une entrée du détecteur.
///
/// ```no_run
/// # fn exemple(n: &nos_devices::ecarts_direct::NotificationChangement) {
/// println!("{} {}", n.equipement, n.recu);
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct NotificationChangement {
    /// Équipement.
    pub equipement: IdEquipement,
    /// Instant de réception (horloge de l'orchestrateur ; sert de « maintenant »).
    pub recu: DateHeure,
    /// Contenu.
    pub contenu: ContenuChangement,
}

/// Valeur attendue d'une feuille, lue dans la copie gardée.
///
/// ```
/// use nos_devices::ecarts_direct::ValeurAttendue;
/// assert_eq!(ValeurAttendue::Absente, ValeurAttendue::Absente);
/// ```
#[derive(Clone, PartialEq, Eq)]
pub enum ValeurAttendue {
    /// La feuille n'existe pas et n'a pas de défaut.
    Absente,
    /// Valeur explicite.
    Explicite(Valeur),
    /// Absente de la copie, mais le schéma donne ce défaut (une observation égale n'est pas un
    /// écart).
    Defaut(Valeur),
}

impl fmt::Debug for ValeurAttendue {
    /// Sans la valeur (elle peut être secrète).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ValeurAttendue::Absente => f.write_str("Absente"),
            ValeurAttendue::Explicite(_) => f.write_str("Explicite(…)"),
            ValeurAttendue::Defaut(_) => f.write_str("Defaut(…)"),
        }
    }
}

/// Accès à la configuration attendue (copie gardée par M3, schéma par M1). Implémenté par WP714
/// sur `nos-store` ; les tests en donnent un en mémoire. Doit être rapide (pas de réseau) :
/// une lecture d'empreinte de branche ou de feuille, jamais une copie complète de l'arbre
/// (`BRIEF-PERF-8`).
pub trait ConfigurationAttendue: Send + Sync {
    /// Valeur attendue de la feuille `chemin`.
    ///
    /// # Erreurs
    ///
    /// [`ErreurEcart::LectureConfiguration`], [`ErreurEcart::DonneesInvalides`] (hors schéma).
    fn valeur_attendue(
        &self,
        equipement: &IdEquipement,
        chemin: &CheminDonnees,
    ) -> Result<ValeurAttendue, ErreurEcart>;

    /// `true` si `chemin` est de la configuration (`config true`) ; `false` pour l'état.
    fn est_configuration(&self, equipement: &IdEquipement, chemin: &CheminDonnees) -> bool;
}

/// Motif d'une relecture complète.
///
/// ```
/// use nos_devices::ecarts_direct::MotifResynchronisation;
/// assert!(matches!(MotifResynchronisation::Sondage, MotifResynchronisation::Sondage));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MotifResynchronisation {
    /// Signalée par la source.
    Source(CauseResynchronisation),
    /// Échéance du sondage de repli.
    Sondage,
    /// Source perdue, passage en sondage.
    SourcePerdue,
    /// Trop d'écarts en attente pour cet équipement.
    Debordement,
    /// Demandée par l'appelant ([`DetecteurEcartsDirect::resynchroniser`]).
    Demandee,
}

/// Programme une comparaison complète de l'état **sans attendre** qu'elle
/// soit faite. L'appelant rappelle [`DetecteurEcartsDirect::resynchronisation_terminee`] quand
/// elle l'est. Deux demandes pour le même équipement avant la fin n'en font qu'une.
pub trait Resynchroniseur: Send + Sync {
    /// Programme la relecture.
    ///
    /// # Erreurs
    ///
    /// [`ErreurEcart::Application`] (file pleine, programmeur arrêté).
    fn programmer(
        &self,
        equipement: &IdEquipement,
        motif: MotifResynchronisation,
    ) -> Result<(), ErreurEcart>;
}

/// Identifiant d'une transaction de l'orchestrateur, tel que donné par M4 (le détecteur ne
/// dépend pas de `nos-txn`).
///
/// ```
/// use nos_devices::ecarts_direct::IdTransactionLocale;
/// assert_eq!(IdTransactionLocale(4).0, 4);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IdTransactionLocale(pub u64);

/// Un écart confirmé. `Debug` ne montre **pas** les valeurs (une valeur de configuration peut être
/// un secret) : seulement leur présence.
#[derive(Clone, PartialEq, Eq)]
pub struct EcartDirectDetecte {
    /// Équipement.
    pub equipement: IdEquipement,
    /// Feuille (ou nœud supprimé).
    pub chemin: CheminDonnees,
    /// Valeur attendue (`None` : absente).
    pub attendu: Option<Valeur>,
    /// Valeur observée (`None` : supprimée).
    pub observe: Option<Valeur>,
    /// Première observation.
    pub premier_vu: DateHeure,
    /// Confirmation (fin de l'amortissement).
    pub confirme: DateHeure,
    /// Source.
    pub source: SourceChangements,
}

impl fmt::Debug for EcartDirectDetecte {
    /// Sans les valeurs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EcartDirectDetecte")
            .field("equipement", &self.equipement)
            .field("chemin", &self.chemin)
            .field("attendu_present", &self.attendu.is_some())
            .field("observe_present", &self.observe.is_some())
            .field("premier_vu", &self.premier_vu)
            .field("confirme", &self.confirme)
            .field("source", &self.source)
            .finish()
    }
}

/// Sortie du détecteur, dans l'ordre de production.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvenementEcart {
    /// Écart confirmé (une seule fois par chemin tant qu'il n'est pas résolu).
    Ecart(EcartDirectDetecte),
    /// Un écart signalé a disparu (valeur revenue à l'attendu, ou relecture en phase).
    Resolu {
        /// Équipement.
        equipement: IdEquipement,
        /// Chemin.
        chemin: CheminDonnees,
        /// Instant.
        a: DateHeure,
    },
    /// Une relecture complète a été programmée.
    ResynchronisationProgrammee {
        /// Équipement.
        equipement: IdEquipement,
        /// Motif.
        motif: MotifResynchronisation,
    },
}

/// Réglages du détecteur (`BRIEF-PERF-8` : tout est borné par équipement, rien ne dépend du
/// nombre total d'équipements sauf `equipements_max`). Les sous-budgets locaux sont également
/// soumis à l'arbitre mémoire global J7 : 570 425 344 octets partagés entre toutes les connexions
/// et tous les répartiteurs, abonnements, détecteurs et tables d'alarmes. Toute charge est
/// réservée avant allocation ; au plafond global, le changement est abandonné, compté comme perte
/// et déclenche une resynchronisation sans allocation supplémentaire.
///
/// ```
/// let r = nos_devices::ecarts_direct::ReglagesDetecteur::par_defaut();
/// assert_eq!(r.amortissement, std::time::Duration::from_millis(500));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReglagesDetecteur {
    /// Amortissement avant confirmation (défaut 500 ms).
    pub amortissement: Duration,
    /// Fenêtre de grâce après la fin d'une transaction de l'orchestrateur (défaut 2 s).
    pub fenetre_grace: Duration,
    /// Période du sondage de repli (défaut 300 s).
    pub periode_sondage: Duration,
    /// Intervalle d'échantillonnage gNMI ou période YANG-Push quand seule l'offre périodique
    /// existe (défaut 60 s).
    pub periode_echantillon: Duration,
    /// Équipements suivis au plus (défaut 20 000).
    pub equipements_max: usize,
    /// Écarts en attente (amortissement ou fenêtre) par équipement ; au-delà : tout est oublié et
    /// une relecture est programmée (défaut 1 024).
    pub en_attente_max: usize,
    /// Octets de changements en attente par équipement (défaut 8 Mio).
    pub octets_attente_max: usize,
    /// Écarts signalés non résolus gardés par équipement ; au-delà : relecture (défaut 4 096).
    pub signales_max: usize,
    /// Octets des écarts signalés par équipement (défaut 16 Mio).
    pub octets_signales_max: usize,
    /// Budget total d'octets des changements suivis par ce détecteur (défaut 128 Mio).
    pub octets_detecteur_max: usize,
}

impl ReglagesDetecteur {
    /// Durées 500 ms, 2 s, 300 s, 60 s ; 20 000 équipements ; 1 024 / 8 Mio en attente,
    /// 4 096 / 16 Mio signalés par équipement, 128 Mio cumulés.
    ///
    /// ```
    /// let r = nos_devices::ecarts_direct::ReglagesDetecteur::par_defaut();
    /// assert_eq!(r.equipements_max, 20_000);
    /// ```
    pub fn par_defaut() -> ReglagesDetecteur {
        ReglagesDetecteur {
            amortissement: Duration::from_millis(500),
            fenetre_grace: Duration::from_secs(2),
            periode_sondage: Duration::from_secs(300),
            periode_echantillon: Duration::from_secs(60),
            equipements_max: 20_000,
            en_attente_max: 1024,
            octets_attente_max: 8 * 1024 * 1024,
            signales_max: 4096,
            octets_signales_max: 16 * 1024 * 1024,
            octets_detecteur_max: 128 * 1024 * 1024,
        }
    }

    /// Refuse une période nulle, toute durée supérieure à 24 h et les réglages dont une échéance
    /// composée déborde. Les échéances sont calculées avec `checked_add`; un dépassement rend
    /// `ReglagesInvalides`, jamais une panique ni une échéance saturée implicite.
    pub fn verifier(&self) -> Result<(), ErreurEcart> {
        let jour = Duration::from_secs(24 * 60 * 60);
        let invalide = self.amortissement > jour
            || self.fenetre_grace > jour
            || self.periode_sondage.is_zero()
            || self.periode_sondage > jour
            || self.periode_echantillon.is_zero()
            || self.periode_echantillon > jour
            || self.equipements_max == 0
            || self.en_attente_max == 0
            || self.octets_attente_max == 0
            || self.signales_max == 0
            || self.octets_signales_max == 0
            || self.octets_detecteur_max == 0
            || self.octets_detecteur_max > 128 * 1024 * 1024
            || self.octets_attente_max > self.octets_detecteur_max
            || self.octets_signales_max > self.octets_detecteur_max;
        if invalide {
            return Err(ErreurEcart::ReglagesInvalides {
                raison: "durée ou budget hors des limites J7".to_owned(),
            });
        }
        let max_nanos = i64::MAX as u128;
        for duree in [
            self.amortissement,
            self.fenetre_grace,
            self.periode_sondage,
            self.periode_echantillon,
        ] {
            if duree.as_nanos() > max_nanos {
                return Err(ErreurEcart::ReglagesInvalides {
                    raison: "échéance non représentable".to_owned(),
                });
            }
        }
        Ok(())
    }
}

impl Default for ReglagesDetecteur {
    fn default() -> ReglagesDetecteur {
        ReglagesDetecteur::par_defaut()
    }
}

/// Détecteur d'écarts en direct pour tout un parc. `Send` ; méthodes en `&mut self` (un
/// propriétaire ; pour paralléliser, l'appelant répartit les équipements entre plusieurs
/// détecteurs).
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_devices::ecarts_direct::*;
/// # fn exemple(attendue: Arc<dyn ConfigurationAttendue>, resync: Arc<dyn Resynchroniseur>,
/// #     eq: nos_store::moteur::IdEquipement, n: NotificationChangement) -> Result<(), nos_devices::erreurs::ErreurEcart> {
/// let mut d = DetecteurEcartsDirect::nouveau(ReglagesDetecteur::par_defaut(), attendue, resync);
/// d.demarrer(eq, SourceChangements::YangPushSurChangement)?;
/// for evenement in d.traiter(n)? {
///     println!("{evenement:?}");
/// }
/// # Ok(()) }
/// ```
pub struct DetecteurEcartsDirect {
    reglages: ReglagesDetecteur,
    attendue: Arc<dyn ConfigurationAttendue>,
    resynchroniseur: Arc<dyn Resynchroniseur>,
    equipements: HashMap<IdEquipement, EtatEquipement>,
    octets_gardes: usize,
}

#[derive(Clone)]
struct ChangementEnAttente {
    observe: Option<Valeur>,
    attendu: Option<Valeur>,
    premier_vu: DateHeure,
    echeance: DateHeure,
}

#[derive(Clone)]
struct FenetreGrace {
    chemin: CheminDonnees,
    echeance: DateHeure,
}

struct EtatEquipement {
    source: SourceChangements,
    prochaine_echeance: DateHeure,
    transactions: HashMap<IdTransactionLocale, Vec<CheminDonnees>>,
    grace: Vec<FenetreGrace>,
    reportes: HashMap<CheminDonnees, (Option<Valeur>, DateHeure)>,
    attente: HashMap<CheminDonnees, ChangementEnAttente>,
    signales: HashMap<CheminDonnees, EcartDirectDetecte>,
    resynchronisation_en_cours: bool,
}

impl fmt::Debug for DetecteurEcartsDirect {
    /// Réglages seulement.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DetecteurEcartsDirect")
            .field("reglages", &self.reglages)
            .field("equipements", &self.equipements.len())
            .finish_non_exhaustive()
    }
}

impl DetecteurEcartsDirect {
    /// Détecteur vide.
    pub fn nouveau(
        reglages: ReglagesDetecteur,
        attendue: Arc<dyn ConfigurationAttendue>,
        resynchroniseur: Arc<dyn Resynchroniseur>,
    ) -> DetecteurEcartsDirect {
        DetecteurEcartsDirect {
            reglages,
            attendue,
            resynchroniseur,
            equipements: HashMap::new(),
            octets_gardes: 0,
        }
    }

    /// Commence à suivre un équipement avec cette source. Pour `Sondage`, la première relecture
    /// est due à la première [`DetecteurEcartsDirect::echeance`] qui suit `periode`.
    ///
    /// # Erreurs
    ///
    /// `DejaSuivi`, `LimiteAtteinte` (`equipements_max`). (`Connexion` et `CapaciteAbsente`
    /// viennent de la mise en place de la source par l'appelant, qui les enveloppe.)
    pub fn demarrer(
        &mut self,
        equipement: IdEquipement,
        source: SourceChangements,
    ) -> Result<(), ErreurEcart> {
        self.reglages.verifier()?;
        if self.equipements.contains_key(&equipement) {
            return Err(ErreurEcart::DejaSuivi { equipement });
        }
        if self.equipements.len() >= self.reglages.equipements_max {
            return Err(ErreurEcart::LimiteAtteinte {
                quoi: "équipements suivis".to_owned(),
                limite: self.reglages.equipements_max,
            });
        }
        let zero = DateHeure::depuis_nanos(0);
        let prochaine_echeance = match source {
            SourceChangements::Sondage { periode } => {
                ajouter_duree(zero, periode).ok_or_else(|| ErreurEcart::ReglagesInvalides {
                    raison: "première échéance de sondage non représentable".to_owned(),
                })?
            }
            _ => zero,
        };
        self.equipements.insert(
            equipement,
            EtatEquipement {
                source,
                prochaine_echeance,
                transactions: HashMap::new(),
                grace: Vec::new(),
                reportes: HashMap::new(),
                attente: HashMap::new(),
                signales: HashMap::new(),
                resynchronisation_en_cours: false,
            },
        );
        Ok(())
    }

    /// Arrête le suivi et libère tout l'état de l'équipement (écarts en attente, signalés,
    /// fenêtres).
    ///
    /// # Erreurs
    ///
    /// `EquipementInconnu`.
    pub fn arreter(&mut self, equipement: &IdEquipement) -> Result<(), ErreurEcart> {
        let etat =
            self.equipements
                .remove(equipement)
                .ok_or_else(|| ErreurEcart::EquipementInconnu {
                    equipement: equipement.clone(),
                })?;
        self.octets_gardes = self.octets_gardes.saturating_sub(occupation_etat(&etat));
        Ok(())
    }

    /// Traite une notification ; `notification.recu` sert de « maintenant » (les échéances
    /// dépassées sont traitées d'abord).
    ///
    /// # Erreurs
    ///
    /// `EquipementInconnu`, `DonneesInvalides`, `LectureConfiguration` ; `Application` si la
    /// relecture demandée n'a pas pu être programmée. En cas d'erreur, l'état du détecteur pour
    /// cet équipement est inchangé.
    pub fn traiter(
        &mut self,
        notification: NotificationChangement,
    ) -> Result<Vec<EvenementEcart>, ErreurEcart> {
        let eq = notification.equipement.clone();
        if !self.equipements.contains_key(&eq) {
            return Err(ErreurEcart::EquipementInconnu { equipement: eq });
        }
        let mut evenements = self.echeance(notification.recu);
        match notification.contenu {
            ContenuChangement::Delta(changements) => {
                for changement in changements {
                    self.traiter_delta(&eq, changement, notification.recu, &mut evenements)?;
                }
            }
            ContenuChangement::Complet(arbre) => {
                for (chemin, noeud) in arbre.parcourir() {
                    if let Some(valeur) = noeud.valeur()
                        && self.attendue.est_configuration(&eq, &chemin)
                    {
                        self.traiter_delta(
                            &eq,
                            ChangementObserve {
                                chemin,
                                valeur: Some(valeur.clone()),
                            },
                            notification.recu,
                            &mut evenements,
                        )?;
                    }
                }
            }
            ContenuChangement::Resynchroniser(cause) => {
                self.demander_resynchronisation(
                    &eq,
                    MotifResynchronisation::Source(cause),
                    &mut evenements,
                )?;
            }
            ContenuChangement::SourcePerdue { .. } => {
                let periode = self.reglages.periode_sondage;
                let prochaine =
                    ajouter_duree(notification.recu, periode).unwrap_or(notification.recu);
                if let Some(etat) = self.equipements.get_mut(&eq) {
                    etat.source = SourceChangements::Sondage { periode };
                    etat.prochaine_echeance = prochaine;
                }
                self.demander_resynchronisation(
                    &eq,
                    MotifResynchronisation::SourcePerdue,
                    &mut evenements,
                )?;
            }
        }
        Ok(evenements)
    }

    /// Fait passer le temps : confirme les écarts dont l'amortissement est fini, ferme les
    /// fenêtres de grâce échues (comparaison ciblée), programme les sondages dus.
    pub fn echeance(&mut self, maintenant: DateHeure) -> Vec<EvenementEcart> {
        let ids: Vec<IdEquipement> = self.equipements.keys().cloned().collect();
        let mut resultats = Vec::new();
        for eq in ids {
            let expires: Vec<CheminDonnees> = self
                .equipements
                .get(&eq)
                .map(|e| {
                    e.grace
                        .iter()
                        .filter(|f| f.echeance <= maintenant)
                        .map(|f| f.chemin.clone())
                        .collect()
                })
                .unwrap_or_default();
            if let Some(etat) = self.equipements.get_mut(&eq) {
                etat.grace.retain(|f| f.echeance > maintenant);
            }
            for chemin in expires {
                let reporte = self
                    .equipements
                    .get_mut(&eq)
                    .and_then(|e| e.reportes.remove(&chemin));
                if let Some((valeur, recu)) = reporte {
                    let _ = self.traiter_delta(
                        &eq,
                        ChangementObserve { chemin, valeur },
                        recu,
                        &mut resultats,
                    );
                }
            }
            let dues: Vec<(CheminDonnees, ChangementEnAttente)> = self
                .equipements
                .get(&eq)
                .map(|e| {
                    e.attente
                        .iter()
                        .filter(|(_, v)| v.echeance <= maintenant)
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect()
                })
                .unwrap_or_default();
            for (chemin, attente) in dues {
                let peut_signaler = self.equipements.get(&eq).is_some_and(|etat| {
                    etat.signales.contains_key(&chemin)
                        || (etat.signales.len() < self.reglages.signales_max
                            && cout_changement(&chemin, &attente.observe)
                                .saturating_add(cout_valeur(attente.attendu.as_ref()))
                                <= self
                                    .reglages
                                    .octets_signales_max
                                    .saturating_sub(occupation_signales(etat)))
                });
                if !peut_signaler {
                    let mut evenements = Vec::new();
                    let _ = self.demander_resynchronisation(
                        &eq,
                        MotifResynchronisation::Debordement,
                        &mut evenements,
                    );
                    resultats.extend(evenements);
                    continue;
                }
                if let Some(etat) = self.equipements.get_mut(&eq) {
                    etat.attente.remove(&chemin);
                    let source = etat.source;
                    let ecart = EcartDirectDetecte {
                        equipement: eq.clone(),
                        chemin: chemin.clone(),
                        attendu: attente.attendu,
                        observe: attente.observe,
                        premier_vu: attente.premier_vu,
                        confirme: attente.echeance,
                        source,
                    };
                    etat.signales.insert(chemin, ecart.clone());
                    resultats.push(EvenementEcart::Ecart(ecart));
                }
            }
            let poll = self.equipements.get(&eq).is_some_and(|e| {
                matches!(e.source, SourceChangements::Sondage { .. })
                    && e.prochaine_echeance <= maintenant
            });
            if poll {
                let periode = self.reglages.periode_sondage;
                if let Some(etat) = self.equipements.get_mut(&eq) {
                    etat.prochaine_echeance =
                        ajouter_duree(maintenant, periode).unwrap_or(maintenant);
                }
                let _ = self.programmer_resync_sans_erreur(
                    &eq,
                    MotifResynchronisation::Sondage,
                    &mut resultats,
                );
            }
        }
        self.octets_gardes = self.recalculer_octets();
        resultats
    }

    /// Une transaction de l'orchestrateur commence sur ces chemins (sous-arbres) de l'équipement.
    ///
    /// # Erreurs
    ///
    /// `EquipementInconnu`.
    pub fn debut_transaction(
        &mut self,
        equipement: &IdEquipement,
        transaction: IdTransactionLocale,
        chemins: Vec<CheminDonnees>,
        _maintenant: DateHeure,
    ) -> Result<(), ErreurEcart> {
        let etat =
            self.equipements
                .get_mut(equipement)
                .ok_or_else(|| ErreurEcart::EquipementInconnu {
                    equipement: equipement.clone(),
                })?;
        etat.transactions.insert(transaction, chemins);
        Ok(())
    }

    /// La transaction est finie (validée ou annulée) : la fenêtre de grâce commence.
    ///
    /// # Erreurs
    ///
    /// `EquipementInconnu`.
    pub fn fin_transaction(
        &mut self,
        equipement: &IdEquipement,
        transaction: IdTransactionLocale,
        maintenant: DateHeure,
    ) -> Result<(), ErreurEcart> {
        let chemins = self
            .equipements
            .get_mut(equipement)
            .ok_or_else(|| ErreurEcart::EquipementInconnu {
                equipement: equipement.clone(),
            })?
            .transactions
            .remove(&transaction)
            .ok_or_else(|| ErreurEcart::DonneesInvalides {
                equipement: equipement.clone(),
                raison: "fin de transaction inconnue".to_owned(),
            })?;
        let echeance = ajouter_duree(maintenant, self.reglages.fenetre_grace).ok_or_else(|| {
            ErreurEcart::ReglagesInvalides {
                raison: "échéance de grâce non représentable".to_owned(),
            }
        })?;
        let etat =
            self.equipements
                .get_mut(equipement)
                .ok_or_else(|| ErreurEcart::EquipementInconnu {
                    equipement: equipement.clone(),
                })?;
        for chemin in chemins {
            etat.grace.push(FenetreGrace { chemin, echeance });
        }
        Ok(())
    }

    /// Programme une relecture complète de l'équipement (motif `Demandee`) et oublie ses écarts
    /// en attente.
    ///
    /// # Erreurs
    ///
    /// `EquipementInconnu`, `Application`.
    pub fn resynchroniser(&mut self, equipement: &IdEquipement) -> Result<(), ErreurEcart> {
        let mut evenements = Vec::new();
        self.demander_resynchronisation(
            equipement,
            MotifResynchronisation::Demandee,
            &mut evenements,
        )
    }

    /// La relecture complète est faite. `en_phase` : la copie gardée et l'équipement sont égaux
    /// (alors chaque écart signalé devient `Resolu`) ; sinon les écarts signalés sont gardés (le
    /// rapport complet vient de `ecarts::verifier_ecarts`, pas du détecteur).
    ///
    /// # Erreurs
    ///
    /// `EquipementInconnu`.
    pub fn resynchronisation_terminee(
        &mut self,
        equipement: &IdEquipement,
        en_phase: bool,
        maintenant: DateHeure,
    ) -> Result<Vec<EvenementEcart>, ErreurEcart> {
        let etat =
            self.equipements
                .get_mut(equipement)
                .ok_or_else(|| ErreurEcart::EquipementInconnu {
                    equipement: equipement.clone(),
                })?;
        etat.resynchronisation_en_cours = false;
        let mut resultats = Vec::new();
        if en_phase {
            let chemins: Vec<_> = etat.signales.keys().cloned().collect();
            for chemin in chemins {
                etat.signales.remove(&chemin);
                resultats.push(EvenementEcart::Resolu {
                    equipement: equipement.clone(),
                    chemin,
                    a: maintenant,
                });
            }
        }
        self.octets_gardes = self.recalculer_octets();
        Ok(resultats)
    }

    /// Source courante de l'équipement (après un éventuel passage en sondage).
    pub fn source(&self, equipement: &IdEquipement) -> Option<SourceChangements> {
        self.equipements.get(equipement).map(|e| e.source)
    }

    /// Nombre d'équipements suivis.
    pub fn nombre_suivis(&self) -> usize {
        self.equipements.len()
    }
}

impl DetecteurEcartsDirect {
    fn traiter_delta(
        &mut self,
        eq: &IdEquipement,
        changement: ChangementObserve,
        recu: DateHeure,
        sorties: &mut Vec<EvenementEcart>,
    ) -> Result<(), ErreurEcart> {
        if !self.attendue.est_configuration(eq, &changement.chemin) {
            return Ok(());
        }
        let retenu = self.equipements.get(eq).is_some_and(|etat| {
            etat.transactions
                .values()
                .flatten()
                .any(|p| chemins_recouvrent(p, &changement.chemin))
                || etat
                    .grace
                    .iter()
                    .any(|g| g.echeance > recu && chemins_recouvrent(&g.chemin, &changement.chemin))
        });
        if retenu {
            let cout = cout_changement(&changement.chemin, &changement.valeur);
            self.verifier_budget(eq, cout, true)?;
            let etat =
                self.equipements
                    .get_mut(eq)
                    .ok_or_else(|| ErreurEcart::EquipementInconnu {
                        equipement: eq.clone(),
                    })?;
            etat.reportes
                .insert(changement.chemin, (changement.valeur, recu));
            self.octets_gardes = self.recalculer_octets();
            return Ok(());
        }
        let valeur_attendue = self.attendue.valeur_attendue(eq, &changement.chemin)?;
        let (attendu, identique) = match valeur_attendue {
            ValeurAttendue::Absente => (None, changement.valeur.is_none()),
            ValeurAttendue::Explicite(v) => {
                (Some(v.clone()), changement.valeur.as_ref() == Some(&v))
            }
            ValeurAttendue::Defaut(v) => (
                Some(v.clone()),
                changement
                    .valeur
                    .as_ref()
                    .is_none_or(|observe| observe == &v),
            ),
        };
        if identique {
            if let Some(etat) = self.equipements.get_mut(eq) {
                etat.attente.remove(&changement.chemin);
                if etat.signales.remove(&changement.chemin).is_some() {
                    sorties.push(EvenementEcart::Resolu {
                        equipement: eq.clone(),
                        chemin: changement.chemin,
                        a: recu,
                    });
                }
            }
            self.octets_gardes = self.recalculer_octets();
            return Ok(());
        }
        if self
            .equipements
            .get(eq)
            .is_some_and(|e| e.signales.contains_key(&changement.chemin))
        {
            return Ok(());
        }
        if let Some(existing) = self
            .equipements
            .get_mut(eq)
            .and_then(|e| e.attente.get_mut(&changement.chemin))
        {
            existing.observe = changement.valeur;
        } else {
            let echeance = ajouter_duree(recu, self.reglages.amortissement).ok_or_else(|| {
                ErreurEcart::ReglagesInvalides {
                    raison: "échéance d'amortissement non représentable".to_owned(),
                }
            })?;
            let cout = cout_changement(&changement.chemin, &changement.valeur)
                .saturating_add(cout_valeur(attendu.as_ref()));
            self.verifier_budget(eq, cout, false)?;
            let etat =
                self.equipements
                    .get_mut(eq)
                    .ok_or_else(|| ErreurEcart::EquipementInconnu {
                        equipement: eq.clone(),
                    })?;
            etat.attente.insert(
                changement.chemin.clone(),
                ChangementEnAttente {
                    observe: changement.valeur,
                    attendu,
                    premier_vu: recu,
                    echeance,
                },
            );
        }
        self.octets_gardes = self.recalculer_octets();
        if self.reglages.amortissement.is_zero() {
            sorties.extend(self.echeance(recu));
        }
        Ok(())
    }

    fn verifier_budget(
        &mut self,
        eq: &IdEquipement,
        ajout: usize,
        reporte: bool,
    ) -> Result<(), ErreurEcart> {
        let etat = self
            .equipements
            .get(eq)
            .ok_or_else(|| ErreurEcart::EquipementInconnu {
                equipement: eq.clone(),
            })?;
        let octets_equipement = occupation_attente(etat);
        let depasse = if reporte {
            etat.reportes.len() >= self.reglages.en_attente_max
                || ajout
                    > self
                        .reglages
                        .octets_attente_max
                        .saturating_sub(octets_equipement)
        } else {
            etat.attente.len() >= self.reglages.en_attente_max
                || ajout
                    > self
                        .reglages
                        .octets_attente_max
                        .saturating_sub(octets_equipement)
        };
        if self.octets_gardes.saturating_add(ajout) > self.reglages.octets_detecteur_max || depasse
        {
            let mut ev = Vec::new();
            self.demander_resynchronisation(eq, MotifResynchronisation::Debordement, &mut ev)?;
            if let Some(etat) = self.equipements.get_mut(eq) {
                etat.attente.clear();
                etat.reportes.clear();
            }
            self.octets_gardes = self.recalculer_octets();
            return Err(ErreurEcart::LimiteAtteinte {
                quoi: "changements en attente".to_owned(),
                limite: self.reglages.octets_detecteur_max,
            });
        }
        Ok(())
    }

    fn demander_resynchronisation(
        &mut self,
        eq: &IdEquipement,
        motif: MotifResynchronisation,
        sorties: &mut Vec<EvenementEcart>,
    ) -> Result<(), ErreurEcart> {
        let etat = self
            .equipements
            .get_mut(eq)
            .ok_or_else(|| ErreurEcart::EquipementInconnu {
                equipement: eq.clone(),
            })?;
        etat.attente.clear();
        if !etat.resynchronisation_en_cours {
            self.resynchroniseur.programmer(eq, motif.clone())?;
            etat.resynchronisation_en_cours = true;
            sorties.push(EvenementEcart::ResynchronisationProgrammee {
                equipement: eq.clone(),
                motif,
            });
        }
        self.octets_gardes = self.recalculer_octets();
        Ok(())
    }

    fn programmer_resync_sans_erreur(
        &mut self,
        eq: &IdEquipement,
        motif: MotifResynchronisation,
        sorties: &mut Vec<EvenementEcart>,
    ) -> Result<(), ErreurEcart> {
        self.demander_resynchronisation(eq, motif, sorties)
    }

    fn recalculer_octets(&self) -> usize {
        self.equipements
            .values()
            .map(occupation_etat)
            .fold(0usize, usize::saturating_add)
    }
}

fn ajouter_duree(heure: DateHeure, duree: Duration) -> Option<DateHeure> {
    let nanos = i64::try_from(duree.as_nanos()).ok()?;
    heure
        .nanos()
        .checked_add(nanos)
        .map(DateHeure::depuis_nanos)
}

fn chemins_recouvrent(a: &CheminDonnees, b: &CheminDonnees) -> bool {
    a.est_prefixe_de(b) || b.est_prefixe_de(a)
}

fn cout_valeur(valeur: Option<&Valeur>) -> usize {
    match valeur {
        None => 0,
        Some(Valeur::Chaine(s) | Valeur::Enumeration(s)) => s.len(),
        Some(Valeur::Binaire(b)) => b.len(),
        Some(Valeur::Bits(bits)) => bits
            .iter()
            .map(String::len)
            .fold(0usize, usize::saturating_add),
        Some(Valeur::InstanceIdentifier(c)) => longueur_affichage(c),
        Some(Valeur::Identityref(i)) => longueur_affichage(i),
        Some(_) => std::mem::size_of::<Valeur>(),
    }
}

fn cout_changement(chemin: &CheminDonnees, valeur: &Option<Valeur>) -> usize {
    longueur_affichage(chemin)
        .saturating_add(cout_valeur(valeur.as_ref()))
        .saturating_add(std::mem::size_of::<ChangementEnAttente>())
}

struct CompteurAffichage(usize);

impl fmt::Write for CompteurAffichage {
    fn write_str(&mut self, texte: &str) -> fmt::Result {
        self.0 = self.0.saturating_add(texte.len());
        Ok(())
    }
}

fn longueur_affichage<T: fmt::Display>(valeur: &T) -> usize {
    use fmt::Write as _;
    let mut compteur = CompteurAffichage(0);
    let _ = write!(&mut compteur, "{valeur}");
    compteur.0
}

fn occupation_etat(etat: &EtatEquipement) -> usize {
    occupation_attente(etat).saturating_add(occupation_signales(etat))
}

fn occupation_attente(etat: &EtatEquipement) -> usize {
    etat.attente
        .iter()
        .map(|(c, v)| {
            cout_changement(c, &v.observe).saturating_add(cout_valeur(v.attendu.as_ref()))
        })
        .chain(
            etat.reportes
                .iter()
                .map(|(c, (v, _))| cout_changement(c, v)),
        )
        .fold(0usize, usize::saturating_add)
}

fn occupation_signales(etat: &EtatEquipement) -> usize {
    etat.signales
        .values()
        .map(|e| {
            cout_changement(&e.chemin, &e.observe).saturating_add(cout_valeur(e.attendu.as_ref()))
        })
        .fold(0usize, usize::saturating_add)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    #[derive(Default)]
    struct AttendueMemoire(Mutex<HashMap<(IdEquipement, CheminDonnees), ValeurAttendue>>);

    impl ConfigurationAttendue for AttendueMemoire {
        fn valeur_attendue(
            &self,
            equipement: &IdEquipement,
            chemin: &CheminDonnees,
        ) -> Result<ValeurAttendue, ErreurEcart> {
            Ok(self
                .0
                .lock()
                .map_err(|_| ErreurEcart::LectureConfiguration {
                    equipement: equipement.clone(),
                    raison: "verrou de test empoisonné".to_owned(),
                })?
                .get(&(equipement.clone(), chemin.clone()))
                .cloned()
                .unwrap_or(ValeurAttendue::Absente))
        }

        fn est_configuration(&self, _equipement: &IdEquipement, _chemin: &CheminDonnees) -> bool {
            true
        }
    }

    #[derive(Default)]
    struct ResyncMemoire(Mutex<usize>);

    impl Resynchroniseur for ResyncMemoire {
        fn programmer(
            &self,
            equipement: &IdEquipement,
            _motif: MotifResynchronisation,
        ) -> Result<(), ErreurEcart> {
            let mut appels = self.0.lock().map_err(|_| ErreurEcart::Application {
                equipement: equipement.clone(),
                raison: "verrou de test empoisonné".to_owned(),
            })?;
            *appels += 1;
            Ok(())
        }
    }

    fn equipement_test() -> IdEquipement {
        IdEquipement::nouveau("unite").unwrap_or_else(|e| panic!("nom de test valide: {e:?}"))
    }

    fn chemin_test(nom: &str) -> CheminDonnees {
        CheminDonnees::analyser(&format!("/test:interfaces/interface[nom='eth0']/{nom}"))
            .unwrap_or_else(|e| panic!("chemin de test valide: {e:?}"))
    }

    fn date_test(ms: i64) -> DateHeure {
        DateHeure::depuis_nanos(ms * 1_000_000)
    }

    fn construire_detecteur(
        amortissement: Duration,
    ) -> (DetecteurEcartsDirect, Arc<AttendueMemoire>) {
        let attendue = Arc::new(AttendueMemoire::default());
        let resync = Arc::new(ResyncMemoire::default());
        let mut reglages = ReglagesDetecteur::par_defaut();
        reglages.amortissement = amortissement;
        (
            DetecteurEcartsDirect::nouveau(reglages, attendue.clone(), resync),
            attendue,
        )
    }

    #[test]
    fn choisir_source_respecte_ordre_de_preference() {
        let offre = OffreTelemetrie {
            yang_push_sur_changement: true,
            gnmi_sur_changement: true,
            yang_push_periodique: true,
            gnmi_echantillon: true,
        };
        assert_eq!(
            choisir_source(&offre, &ReglagesDetecteur::par_defaut()),
            SourceChangements::YangPushSurChangement
        );
    }

    #[test]
    fn reglages_refusent_une_periode_nulle() {
        let mut reglages = ReglagesDetecteur::par_defaut();
        reglages.periode_sondage = Duration::ZERO;
        assert!(matches!(
            reglages.verifier(),
            Err(ErreurEcart::ReglagesInvalides { .. })
        ));
    }

    #[test]
    fn duree_date_est_bornee_par_i64() {
        assert_eq!(
            ajouter_duree(DateHeure::depuis_nanos(i64::MAX), Duration::from_nanos(1)),
            None
        );
    }

    #[test]
    fn detecte_plusieurs_chemins_dans_un_meme_equipement() {
        let (mut detecteur, attendue) = construire_detecteur(Duration::ZERO);
        let equipement = equipement_test();
        let chemin_a = chemin_test("mtu");
        let chemin_b = chemin_test("description");
        if let Ok(mut valeurs) = attendue.0.lock() {
            valeurs.insert(
                (equipement.clone(), chemin_a.clone()),
                ValeurAttendue::Explicite(Valeur::Uint16(1500)),
            );
            valeurs.insert(
                (equipement.clone(), chemin_b.clone()),
                ValeurAttendue::Explicite(Valeur::Chaine("attendue".to_owned())),
            );
        }
        assert!(
            detecteur
                .demarrer(equipement.clone(), SourceChangements::GnmiSurChangement)
                .is_ok()
        );
        let evenements = detecteur.traiter(NotificationChangement {
            equipement,
            recu: date_test(1_000),
            contenu: ContenuChangement::Delta(vec![
                ChangementObserve {
                    chemin: chemin_a,
                    valeur: Some(Valeur::Uint16(9000)),
                },
                ChangementObserve {
                    chemin: chemin_b,
                    valeur: Some(Valeur::Chaine("observee".to_owned())),
                },
            ]),
        });
        assert!(matches!(evenements, Ok(ref e) if e.len() == 2));
    }

    #[test]
    fn ferme_la_fenetre_de_grace_et_compare_le_changement_differe() {
        let (mut detecteur, attendue) = construire_detecteur(Duration::ZERO);
        let equipement = equipement_test();
        let chemin = chemin_test("mtu");
        if let Ok(mut valeurs) = attendue.0.lock() {
            valeurs.insert(
                (equipement.clone(), chemin.clone()),
                ValeurAttendue::Explicite(Valeur::Uint16(9000)),
            );
        }
        assert!(
            detecteur
                .demarrer(equipement.clone(), SourceChangements::YangPushSurChangement)
                .is_ok()
        );
        let transaction = IdTransactionLocale(7);
        assert!(
            detecteur
                .debut_transaction(
                    &equipement,
                    transaction,
                    vec![chemin.clone()],
                    date_test(100)
                )
                .is_ok()
        );
        assert!(
            detecteur
                .fin_transaction(&equipement, transaction, date_test(200))
                .is_ok()
        );
        let pendant_grace = detecteur.traiter(NotificationChangement {
            equipement: equipement.clone(),
            recu: date_test(300),
            contenu: ContenuChangement::Delta(vec![ChangementObserve {
                chemin: chemin.clone(),
                valeur: Some(Valeur::Uint16(8000)),
            }]),
        });
        assert!(matches!(pendant_grace, Ok(ref e) if e.is_empty()));
        let apres_grace = detecteur.echeance(date_test(2_200));
        assert!(matches!(apres_grace.as_slice(), [EvenementEcart::Ecart(e)] if e.chemin == chemin));
    }

    #[test]
    fn rejette_un_equipement_deja_suivi_et_applique_la_limite() {
        let (mut detecteur, _) = construire_detecteur(Duration::ZERO);
        let equipement = equipement_test();
        detecteur.reglages.equipements_max = 1;
        assert!(
            detecteur
                .demarrer(equipement.clone(), SourceChangements::GnmiSurChangement)
                .is_ok()
        );
        assert!(matches!(
            detecteur.demarrer(equipement.clone(), SourceChangements::GnmiSurChangement),
            Err(ErreurEcart::DejaSuivi { .. })
        ));
        assert!(matches!(
            detecteur.demarrer(
                IdEquipement::nouveau("second").unwrap_or_else(|e| panic!("id valide: {e:?}")),
                SourceChangements::GnmiSurChangement
            ),
            Err(ErreurEcart::LimiteAtteinte { .. })
        ));
        assert!(detecteur.arreter(&equipement).is_ok());
        assert_eq!(detecteur.nombre_suivis(), 0);
    }

    #[test]
    fn source_perdue_passe_au_sondage_et_reprise_en_phase_resout() {
        let (mut detecteur, attendue) = construire_detecteur(Duration::ZERO);
        let equipement = equipement_test();
        let chemin = chemin_test("mtu");
        if let Ok(mut valeurs) = attendue.0.lock() {
            valeurs.insert(
                (equipement.clone(), chemin.clone()),
                ValeurAttendue::Explicite(Valeur::Uint16(1500)),
            );
        }
        assert!(
            detecteur
                .demarrer(equipement.clone(), SourceChangements::GnmiSurChangement)
                .is_ok()
        );
        let ecart = detecteur.traiter(NotificationChangement {
            equipement: equipement.clone(),
            recu: date_test(100),
            contenu: ContenuChangement::Delta(vec![ChangementObserve {
                chemin: chemin.clone(),
                valeur: Some(Valeur::Uint16(9000)),
            }]),
        });
        assert!(matches!(ecart, Ok(ref e) if e.len() == 1));
        assert!(
            detecteur
                .traiter(NotificationChangement {
                    equipement: equipement.clone(),
                    recu: date_test(200),
                    contenu: ContenuChangement::SourcePerdue {
                        raison: "flux terminé".to_owned(),
                    },
                })
                .is_ok()
        );
        assert!(matches!(
            detecteur.source(&equipement),
            Some(SourceChangements::Sondage { .. })
        ));
        let resolus = detecteur.resynchronisation_terminee(&equipement, true, date_test(300));
        assert!(
            matches!(resolus, Ok(ref e) if e.len() == 1 && matches!(e[0], EvenementEcart::Resolu { .. }))
        );
        assert!(detecteur.resynchroniser(&equipement).is_ok());
    }

    #[test]
    fn choix_source_couvre_les_modes_de_repli() {
        let reglages = ReglagesDetecteur::par_defaut();
        let mut offre = OffreTelemetrie {
            gnmi_sur_changement: true,
            ..OffreTelemetrie::default()
        };
        assert_eq!(
            choisir_source(&offre, &reglages),
            SourceChangements::GnmiSurChangement
        );
        offre.gnmi_sur_changement = false;
        offre.yang_push_periodique = true;
        assert_eq!(
            choisir_source(&offre, &reglages),
            SourceChangements::YangPushPeriodique { periode_cs: 6000 }
        );
        offre.yang_push_periodique = false;
        offre.gnmi_echantillon = true;
        assert_eq!(
            choisir_source(&offre, &reglages),
            SourceChangements::GnmiEchantillon {
                intervalle: reglages.periode_echantillon
            }
        );
    }
}
