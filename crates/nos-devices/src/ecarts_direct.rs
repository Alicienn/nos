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
pub fn choisir_source(
    _offre: &OffreTelemetrie,
    _reglages: &ReglagesDetecteur,
) -> SourceChangements {
    unimplemented!("WP714")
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
        unimplemented!("WP714")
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
    _reglages: ReglagesDetecteur,
    _attendue: Arc<dyn ConfigurationAttendue>,
    _resynchroniseur: Arc<dyn Resynchroniseur>,
}

impl fmt::Debug for DetecteurEcartsDirect {
    /// Réglages seulement.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DetecteurEcartsDirect")
            .field("reglages", &self._reglages)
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
            _reglages: reglages,
            _attendue: attendue,
            _resynchroniseur: resynchroniseur,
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
        _equipement: IdEquipement,
        _source: SourceChangements,
    ) -> Result<(), ErreurEcart> {
        unimplemented!("WP714")
    }

    /// Arrête le suivi et libère tout l'état de l'équipement (écarts en attente, signalés,
    /// fenêtres).
    ///
    /// # Erreurs
    ///
    /// `EquipementInconnu`.
    pub fn arreter(&mut self, _equipement: &IdEquipement) -> Result<(), ErreurEcart> {
        unimplemented!("WP714")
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
        _notification: NotificationChangement,
    ) -> Result<Vec<EvenementEcart>, ErreurEcart> {
        unimplemented!("WP714")
    }

    /// Fait passer le temps : confirme les écarts dont l'amortissement est fini, ferme les
    /// fenêtres de grâce échues (comparaison ciblée), programme les sondages dus.
    pub fn echeance(&mut self, _maintenant: DateHeure) -> Vec<EvenementEcart> {
        unimplemented!("WP714")
    }

    /// Une transaction de l'orchestrateur commence sur ces chemins (sous-arbres) de l'équipement.
    ///
    /// # Erreurs
    ///
    /// `EquipementInconnu`.
    pub fn debut_transaction(
        &mut self,
        _equipement: &IdEquipement,
        _transaction: IdTransactionLocale,
        _chemins: Vec<CheminDonnees>,
        _maintenant: DateHeure,
    ) -> Result<(), ErreurEcart> {
        unimplemented!("WP714")
    }

    /// La transaction est finie (validée ou annulée) : la fenêtre de grâce commence.
    ///
    /// # Erreurs
    ///
    /// `EquipementInconnu`.
    pub fn fin_transaction(
        &mut self,
        _equipement: &IdEquipement,
        _transaction: IdTransactionLocale,
        _maintenant: DateHeure,
    ) -> Result<(), ErreurEcart> {
        unimplemented!("WP714")
    }

    /// Programme une relecture complète de l'équipement (motif `Demandee`) et oublie ses écarts
    /// en attente.
    ///
    /// # Erreurs
    ///
    /// `EquipementInconnu`, `Application`.
    pub fn resynchroniser(&mut self, _equipement: &IdEquipement) -> Result<(), ErreurEcart> {
        unimplemented!("WP714")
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
        _equipement: &IdEquipement,
        _en_phase: bool,
        _maintenant: DateHeure,
    ) -> Result<Vec<EvenementEcart>, ErreurEcart> {
        unimplemented!("WP714")
    }

    /// Source courante de l'équipement (après un éventuel passage en sondage).
    pub fn source(&self, _equipement: &IdEquipement) -> Option<SourceChangements> {
        unimplemented!("WP714")
    }

    /// Nombre d'équipements suivis.
    pub fn nombre_suivis(&self) -> usize {
        unimplemented!("WP714")
    }
}
