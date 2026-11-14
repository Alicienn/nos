//! Abonnements dynamiques aux données : YANG-Push sur NETCONF (RFC 8639, RFC 8641) et gNMI
//! `Subscribe` en mode `STREAM`.
//!
//! Contrat J7 (WP702, section 4). Corps réalisés par WP713 ; simulateur : WP724 (NETCONF) et
//! WP511 (gNMI, déjà livré).
//!
//! L'orchestrateur est **abonné** (récepteur) : il établit des abonnements **dynamiques** (jamais
//! d'abonnement configuré sur l'équipement, RFC 8639 §2.5 hors périmètre), reçoit les mises à
//! jour, les convertit en changements de l'arbre de M2 ([`ChangementObserve`]) et les remet à des
//! consommateurs locaux (le détecteur d'écarts de `nos-devices`) par une file bornée.
//!
//! Règle centrale : **toute ambiguïté donne une demande de resynchronisation**
//! ([`EvenementAbonnement::DemandeResynchronisation`]) : trou de `patch-id`, drapeau
//! `incomplete-update`, reprise après suspension, perte de file, coupure, mise à jour illisible,
//! reconnexion gNMI. Le consommateur programme alors une comparaison complète de l'état.
//!
//! Une vue n'est **synchronisée** qu'après la première mise à jour complète (`push-update` de
//! `sync-on-start`, ou `sync_response: true` en gNMI) : [`EvenementAbonnement::Synchronise`].

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use nos_data::arbre::{ArbreDonnees, IdDatastore};
use nos_data::chemin::CheminDonnees;
use nos_data::valeur::Valeur;
use nos_yang::contexte::ContexteYang;

use crate::erreurs::{ErreurAbonnement, IndicesRejet};
use crate::gnmi::{CheminGnmi, ClientGnmi, EncodageGnmi, PrefixeGnmi};
use crate::notifications::{
    DateHeure, EtatAbonnement, IdentifiantAbonnement, SessionId, SessionNotifications,
    TAILLE_GNMI_RECUE_MAX_OCTETS,
};

/// Espace de noms de `ietf-subscribed-notifications` (RFC 8639).
///
/// ```
/// assert!(nos_connect::abonnements::ESPACE_SUBSCRIBED_NOTIFICATIONS.ends_with("ietf-subscribed-notifications"));
/// ```
pub const ESPACE_SUBSCRIBED_NOTIFICATIONS: &str =
    "urn:ietf:params:xml:ns:yang:ietf-subscribed-notifications";

/// Espace de noms de `ietf-yang-push` (RFC 8641).
///
/// ```
/// assert!(nos_connect::abonnements::ESPACE_YANG_PUSH.ends_with("ietf-yang-push"));
/// ```
pub const ESPACE_YANG_PUSH: &str = "urn:ietf:params:xml:ns:yang:ietf-yang-push";

/// Identifiant d'abonnement **donné par l'équipement** (`subscription-id`, `uint32`, RFC 8639 ;
/// pour gNMI, numéro local du flux `Subscribe`).
///
/// ```
/// use nos_connect::abonnements::IdAbonnementEquipement;
/// assert_eq!(IdAbonnementEquipement(3).0, 3);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IdAbonnementEquipement(pub u32);

/// Filtre de sélection (RFC 8641 §3.6 : au moins un type de filtre ; gNMI : liste de chemins).
///
/// ```
/// use nos_connect::abonnements::FiltreSelection;
/// let f = FiltreSelection::XPath("/if:interfaces".to_owned());
/// assert!(matches!(f, FiltreSelection::XPath(_)));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FiltreSelection {
    /// `datastore-subtree-filter` : élément XML de filtre de sous-arbre (au plus 64 Kio).
    SousArbre(Vec<u8>),
    /// `datastore-xpath-filter` : expression XPath (au plus 4 096 octets).
    XPath(String),
    /// Chemins gNMI (au moins un, sans joker `...` ; au plus `LimitesGnmi::chemins_max`).
    CheminsGnmi(Vec<CheminGnmi>),
}

/// Sélection d'un datastore et d'un filtre (RFC 8641 §3.6). Les écarts en direct ne suivent que
/// `running` (`NSO-DEVICE-DATASTORE-04` : `candidate` peut être touché par l'orchestrateur
/// lui-même) ; un autre datastore est permis pour l'observation.
///
/// ```
/// use nos_connect::abonnements::{FiltreSelection, SelectionDatastore};
/// use nos_data::arbre::IdDatastore;
/// let s = SelectionDatastore { datastore: IdDatastore::Running, filtre: FiltreSelection::XPath("/".to_owned()) };
/// assert_eq!(s.datastore, IdDatastore::Running);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectionDatastore {
    /// Datastore suivi.
    pub datastore: IdDatastore,
    /// Filtre.
    pub filtre: FiltreSelection,
}

/// Type de changement qu'un abonnement `on-change` peut exclure (`excluded-change`, RFC 8641).
///
/// ```
/// use nos_connect::abonnements::ChangementExclu;
/// assert_ne!(ChangementExclu::Creation, ChangementExclu::Suppression);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChangementExclu {
    /// `create`.
    Creation,
    /// `delete`.
    Suppression,
    /// `insert`.
    Insertion,
    /// `move`.
    Deplacement,
    /// `replace`.
    Remplacement,
}

/// Déclencheur d'un abonnement YANG-Push (RFC 8641 §3.1 et §4.2). Les durées sont en
/// **centisecondes** comme sur le fil.
///
/// ```
/// use nos_connect::abonnements::DeclencheurAbonnement;
/// let d = DeclencheurAbonnement::SurChangement { amortissement_cs: 50, synchro_au_depart: true, exclus: Vec::new() };
/// assert!(matches!(d, DeclencheurAbonnement::SurChangement { .. }));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeclencheurAbonnement {
    /// `periodic` : `push-update` toutes les `periode_cs` centisecondes (au moins 1), alignées
    /// sur `ancre` (`anchor-time`) si elle est donnée.
    Periodique {
        /// Période, en centisecondes.
        periode_cs: u32,
        /// `anchor-time`.
        ancre: Option<DateHeure>,
    },
    /// `on-change` : `push-change-update` à chaque changement, regroupés par
    /// `amortissement_cs` (`dampening-period`, 0 : sans amortissement).
    SurChangement {
        /// `dampening-period`, en centisecondes.
        amortissement_cs: u32,
        /// `sync-on-start` (défaut RFC : `true`) : un `push-update` complet d'abord.
        synchro_au_depart: bool,
        /// `excluded-change`.
        exclus: Vec<ChangementExclu>,
    },
}

impl DeclencheurAbonnement {
    /// Valide `period` dans 1..=8_640_000 centisecondes (24 h) et `dampening-period` dans
    /// 0..=8_640_000 centisecondes avant tout calcul d'échéance.
    pub fn verifier(&self) -> Result<(), ErreurAbonnement> {
        unimplemented!("WP713")
    }
}

/// Mode d'un abonnement gNMI `STREAM` (`Subscription.mode`).
///
/// ```
/// use nos_connect::abonnements::ModeGnmi;
/// let m = ModeGnmi::Echantillon { intervalle: std::time::Duration::from_secs(10) };
/// assert!(matches!(m, ModeGnmi::Echantillon { .. }));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModeGnmi {
    /// `ON_CHANGE`.
    SurChangement,
    /// `SAMPLE` avec `sample_interval` (au moins 1 ms).
    Echantillon {
        /// Intervalle d'échantillonnage.
        intervalle: Duration,
    },
    /// `TARGET_DEFINED`.
    DefiniParCible,
}

impl ModeGnmi {
    /// Valide l'intervalle `SAMPLE` dans 1 ms..=24 h.
    pub fn verifier(&self) -> Result<(), ErreurAbonnement> {
        unimplemented!("WP713")
    }
}

/// Demande `Subscribe` gNMI en mode `STREAM` (gNMI §3.5). Le client n'envoie **jamais**
/// `allow_aggregation` (`gNMI-spec-3.5-MUST-1` : l'agrégation n'est pas demandée) ; il attend donc
/// des mises à jour feuille par feuille (`gNMI-spec-3.5-MUST-2`).
///
/// ```
/// use nos_connect::abonnements::{DemandeAbonnementGnmi, ModeGnmi};
/// use nos_connect::gnmi::{EncodageGnmi, PrefixeGnmi};
/// let d = DemandeAbonnementGnmi { prefixe: PrefixeGnmi::default(), chemins: Vec::new(), mode: ModeGnmi::SurChangement, mises_a_jour_seules: false, encodage: EncodageGnmi::JsonIetf };
/// assert!(!d.mises_a_jour_seules);
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct DemandeAbonnementGnmi {
    /// Préfixe (`target` seulement).
    pub prefixe: PrefixeGnmi,
    /// Chemins suivis (au moins un).
    pub chemins: Vec<CheminGnmi>,
    /// Mode appliqué à chaque chemin.
    pub mode: ModeGnmi,
    /// `updates_only` : pas d'état initial (alors pas de vue synchronisée : refusé pour la
    /// détection d'écarts, voir contrat § 4.3).
    pub mises_a_jour_seules: bool,
    /// Encodage demandé (`JsonIetf` seulement en J7).
    pub encodage: EncodageGnmi,
}

/// Demande d'abonnement dynamique.
///
/// ```
/// use nos_connect::abonnements::{DeclencheurAbonnement, DemandeAbonnement, FiltreSelection, SelectionDatastore};
/// use nos_data::arbre::IdDatastore;
/// let d = DemandeAbonnement::YangPush {
///     selection: SelectionDatastore { datastore: IdDatastore::Running, filtre: FiltreSelection::XPath("/".to_owned()) },
///     declencheur: DeclencheurAbonnement::Periodique { periode_cs: 100, ancre: None },
///     fin: None,
/// };
/// assert!(matches!(d, DemandeAbonnement::YangPush { .. }));
/// ```
#[derive(Debug, Clone, PartialEq)]
pub enum DemandeAbonnement {
    /// `establish-subscription` YANG-Push sur la session NETCONF dédiée (encodage XML, celui de
    /// la RPC : `RFC8639-2.4.2-MUST-1`, aucun `encoding` envoyé).
    YangPush {
        /// Datastore et filtre.
        selection: SelectionDatastore,
        /// Déclencheur.
        declencheur: DeclencheurAbonnement,
        /// `stop-time`.
        fin: Option<DateHeure>,
    },
    /// `Subscribe` gNMI `STREAM`.
    Gnmi(DemandeAbonnementGnmi),
}

/// Modification d'un abonnement YANG-Push (`modify-subscription`, RFC 8641 §4.4.2). Au moins un
/// champ ; le **type** de déclencheur ne change pas (périodique reste périodique).
///
/// ```
/// use nos_connect::abonnements::ModificationAbonnement;
/// let m = ModificationAbonnement::default();
/// assert!(m.declencheur.is_none());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModificationAbonnement {
    /// Nouveau déclencheur, du même type.
    pub declencheur: Option<DeclencheurAbonnement>,
    /// Nouveau filtre.
    pub filtre: Option<FiltreSelection>,
    /// Nouvelle fin (`Some(None)` : retirer la fin).
    pub fin: Option<Option<DateHeure>>,
}

/// Abonnement établi.
///
/// ```no_run
/// # fn exemple(a: &nos_connect::abonnements::AbonnementEtabli) {
/// println!("{:?} {:?}", a.id, a.id_equipement);
/// # }
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct AbonnementEtabli {
    /// Identifiant local.
    pub id: IdentifiantAbonnement,
    /// Équipement.
    pub equipement: String,
    /// Identifiant de l'équipement.
    pub id_equipement: IdAbonnementEquipement,
    /// Consommateur propriétaire.
    pub proprietaire: SessionId,
    /// Demande telle qu'acceptée (après modification éventuelle).
    pub demande: DemandeAbonnement,
    /// État courant.
    pub etat: EtatAbonnement,
}

/// Description d'un abonnement gNMI établi (nom imposé par le paquet : c'est la forme gNMI de
/// [`AbonnementEtabli::demande`]).
///
/// ```
/// use nos_connect::abonnements::AbonnementGnmi;
/// fn _f(a: &AbonnementGnmi) -> bool { a.synchronise }
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct AbonnementGnmi {
    /// Demande envoyée.
    pub demande: DemandeAbonnementGnmi,
    /// `sync_response: true` reçu depuis la dernière (re)connexion.
    pub synchronise: bool,
}

/// Opération d'une édition de patch YANG (RFC 8072 §2.5).
///
/// ```
/// use nos_connect::abonnements::OperationPatch;
/// assert_ne!(OperationPatch::Fusionner, OperationPatch::Remplacer);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperationPatch {
    /// `create`.
    Creer,
    /// `delete`.
    Supprimer,
    /// `insert`.
    Inserer,
    /// `merge`.
    Fusionner,
    /// `move`.
    Deplacer,
    /// `replace`.
    Remplacer,
    /// `remove`.
    Retirer,
}

/// Une édition d'un patch YANG.
///
/// ```
/// use nos_connect::abonnements::{EditionPatch, OperationPatch};
/// let e = EditionPatch { id_edition: "1".to_owned(), operation: OperationPatch::Supprimer, cible: "/a".to_owned(), valeur: None };
/// assert!(e.valeur.is_none());
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct EditionPatch {
    /// `edit-id`.
    pub id_edition: String,
    /// `operation`.
    pub operation: OperationPatch,
    /// `target` : chemin d'instance, tel que reçu (borné à 4 096 octets).
    pub cible: String,
    /// `value` : octets XML, absent pour `delete` et `remove`.
    pub valeur: Option<Vec<u8>>,
}

impl fmt::Debug for EditionPatch {
    /// Sans la valeur (taille seulement).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EditionPatch")
            .field("id_edition", &self.id_edition)
            .field("operation", &self.operation)
            .field("cible", &self.cible)
            .field("taille_valeur", &self.valeur.as_ref().map(Vec::len))
            .finish()
    }
}

/// Patch YANG d'un `push-change-update` (RFC 8641 §3.7).
///
/// ```
/// use nos_connect::abonnements::PatchYang;
/// let p = PatchYang { id_patch: "0".to_owned(), editions: Vec::new() };
/// assert!(p.editions.is_empty());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchYang {
    /// `patch-id` (texte ; [`SuiviPatch`] le lit comme compteur quand c'est un entier).
    pub id_patch: String,
    /// Éditions, dans l'ordre (au plus `LimitesAbonnements::editions_max`).
    pub editions: Vec<EditionPatch>,
}

/// Mise à jour YANG-Push lue sur le fil, avant conversion vers M2.
///
/// ```
/// use nos_connect::abonnements::{IdAbonnementEquipement, MiseAJourYangPush};
/// use nos_connect::notifications::DateHeure;
/// let m = MiseAJourYangPush::Complete { id: IdAbonnementEquipement(1), heure: DateHeure::depuis_nanos(0), contenu: Vec::new(), incomplete: false };
/// assert!(matches!(m, MiseAJourYangPush::Complete { .. }));
/// ```
#[derive(Clone, PartialEq, Eq)]
pub enum MiseAJourYangPush {
    /// `push-update` : contenu complet de la sélection (`datastore-contents`).
    Complete {
        /// `id`.
        id: IdAbonnementEquipement,
        /// `eventTime` de la notification.
        heure: DateHeure,
        /// Octets XML de `datastore-contents`.
        contenu: Vec<u8>,
        /// `incomplete-update` présent.
        incomplete: bool,
    },
    /// `push-change-update` : patch YANG.
    Changement {
        /// `id`.
        id: IdAbonnementEquipement,
        /// `eventTime` de la notification.
        heure: DateHeure,
        /// `datastore-changes`.
        patch: PatchYang,
        /// `incomplete-update` présent.
        incomplete: bool,
    },
}

impl fmt::Debug for MiseAJourYangPush {
    /// Sans le contenu (taille seulement).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MiseAJourYangPush::Complete {
                id,
                heure,
                contenu,
                incomplete,
            } => f
                .debug_struct("Complete")
                .field("id", id)
                .field("heure", heure)
                .field("taille", &contenu.len())
                .field("incomplete", incomplete)
                .finish(),
            MiseAJourYangPush::Changement {
                id,
                heure,
                patch,
                incomplete,
            } => f
                .debug_struct("Changement")
                .field("id", id)
                .field("heure", heure)
                .field("patch", patch)
                .field("incomplete", incomplete)
                .finish(),
        }
    }
}

/// Notification d'état d'un abonnement (RFC 8639 §2.7).
///
/// ```
/// use nos_connect::abonnements::{IdAbonnementEquipement, NotificationEtat};
/// let n = NotificationEtat::Reprise { id: IdAbonnementEquipement(1) };
/// assert!(matches!(n, NotificationEtat::Reprise { .. }));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotificationEtat {
    /// `subscription-started` (abonnements configurés : ignorée, journalisée).
    Demarre {
        /// `id`.
        id: IdAbonnementEquipement,
    },
    /// `subscription-modified`.
    Modifie {
        /// `id`.
        id: IdAbonnementEquipement,
    },
    /// `subscription-suspended`.
    Suspendu {
        /// `id`.
        id: IdAbonnementEquipement,
        /// `reason` (identité, bornée).
        motif: String,
    },
    /// `subscription-resumed`.
    Reprise {
        /// `id`.
        id: IdAbonnementEquipement,
    },
    /// `subscription-terminated`.
    Termine {
        /// `id`.
        id: IdAbonnementEquipement,
        /// `reason` (identité, bornée).
        motif: String,
    },
    /// `replay-completed`.
    RejeuTermine {
        /// `id`.
        id: IdAbonnementEquipement,
    },
}

/// Un changement de l'arbre de M2, au niveau **feuille** (ou nœud supprimé).
///
/// ```
/// use nos_connect::abonnements::ChangementObserve;
/// use nos_data::chemin::CheminDonnees;
/// let c = ChangementObserve { chemin: CheminDonnees::default(), valeur: None };
/// assert!(c.valeur.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangementObserve {
    /// Chemin de la feuille (ou du nœud supprimé).
    pub chemin: CheminDonnees,
    /// Nouvelle valeur ; `None` : nœud supprimé.
    pub valeur: Option<Valeur>,
}

/// Contenu d'une mise à jour, converti vers M2.
#[derive(Clone)]
pub enum ContenuMiseAJour {
    /// Vue complète de la sélection (`push-update`, ou fin de l'état initial gNMI).
    Complet(ArbreDonnees),
    /// Changements feuille à feuille, dans l'ordre reçu.
    Delta(Vec<ChangementObserve>),
}

impl fmt::Debug for ContenuMiseAJour {
    /// Sans les valeurs : nombre de nœuds ou de changements.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ContenuMiseAJour::Complet(arbre) => {
                f.debug_tuple("Complet").field(&arbre.taille()).finish()
            }
            ContenuMiseAJour::Delta(changements) => {
                f.debug_tuple("Delta").field(&changements.len()).finish()
            }
        }
    }
}

/// Pourquoi une resynchronisation complète est demandée.
///
/// ```
/// use nos_connect::abonnements::CauseResynchronisation;
/// let c = CauseResynchronisation::TrouPatch { attendu: 3, recu: 5 };
/// assert!(matches!(c, CauseResynchronisation::TrouPatch { .. }));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CauseResynchronisation {
    /// `patch-id` non consécutif.
    TrouPatch {
        /// Valeur attendue.
        attendu: u32,
        /// Valeur reçue.
        recu: u32,
    },
    /// Drapeau `incomplete-update` (RFC 8641 §3.11.1).
    MiseAJourIncomplete,
    /// `subscription-resumed` après une suspension.
    Reprise,
    /// File d'un consommateur pleine.
    PerteFile {
        /// Mises à jour perdues.
        perdues: u64,
    },
    /// Session ou flux coupé, puis rétabli (gNMI : nouvelle attente de `sync_response`).
    Reconnexion,
    /// Mise à jour illisible ignorée.
    MiseAJourIllisible,
}

/// Ce que le gestionnaire remet au consommateur, dans l'ordre.
#[derive(Debug, Clone)]
pub enum EvenementAbonnement {
    /// Mise à jour convertie.
    MiseAJour {
        /// Abonnement local.
        abonnement: IdentifiantAbonnement,
        /// Équipement.
        equipement: String,
        /// Instant de l'équipement.
        heure: DateHeure,
        /// Contenu.
        contenu: ContenuMiseAJour,
    },
    /// La vue est complète (première vue reçue, ou `sync_response`).
    Synchronise {
        /// Abonnement local.
        abonnement: IdentifiantAbonnement,
    },
    /// Changement d'état (suspension, reprise, fin) ; `motif` borné.
    Etat {
        /// Abonnement local.
        abonnement: IdentifiantAbonnement,
        /// Nouvel état.
        etat: EtatAbonnement,
        /// Motif (identité RFC 8639 ou raison courte).
        motif: String,
    },
    /// Une vérification complète de l'équipement est due.
    DemandeResynchronisation {
        /// Abonnement local.
        abonnement: IdentifiantAbonnement,
        /// Équipement.
        equipement: String,
        /// Cause.
        cause: CauseResynchronisation,
    },
}

/// Suivi pur de la séquence `patch-id` d'un abonnement `on-change` (RFC 8641 §3.7).
///
/// Règles : un `push-update` remet le compteur attendu à 0 (`RFC8641-3.7-MUST-2`) ; après
/// `4294967295` on attend 0 (`RFC8641-3.7-MUST-3`) ; un `patch-id` qui n'est pas un entier
/// désactive le suivi (l'équipement ne l'emploie pas en compteur, permis : c'est un SHOULD) ;
/// tout autre écart rend [`CauseResynchronisation::TrouPatch`].
///
/// ```no_run
/// use nos_connect::abonnements::SuiviPatch;
/// let mut s = SuiviPatch::nouveau();
/// s.mise_a_jour_complete();
/// assert!(s.observer("0").is_ok());
/// assert!(s.observer("2").is_err());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SuiviPatch {
    _attendu: Option<u32>,
    _actif: bool,
}

impl SuiviPatch {
    /// Suivi neuf : rien n'est attendu avant le premier `push-update` ou `patch-id`.
    pub fn nouveau() -> SuiviPatch {
        SuiviPatch::default()
    }

    /// Un `push-update` est arrivé : on attend `0` ensuite.
    pub fn mise_a_jour_complete(&mut self) {
        unimplemented!("WP713")
    }

    /// Un `push-change-update` est arrivé avec ce `patch-id`.
    ///
    /// # Erreurs
    ///
    /// La cause de resynchronisation (`TrouPatch`) ; le suivi repart alors du `patch-id` reçu.
    pub fn observer(&mut self, _id_patch: &str) -> Result<(), CauseResynchronisation> {
        unimplemented!("WP713")
    }
}

/// Bornes des abonnements (`BRIEF-PERF-8`). Le plafond YANG-Push est appliqué par le lecteur
/// NETCONF avant accumulation par morceaux ; gNMI conserve le plafond effectif J5 de
/// [`TAILLE_GNMI_RECUE_MAX_OCTETS`] (4 Mio), sans valeur concurrente. Le budget du gestionnaire
/// est subordonné à l'arbitre mémoire global J7 (570 425 344 octets pour toutes les connexions et
/// tous les modules J7). Les octets sont réservés avant chaque allocation/copie.
///
/// ```
/// let l = nos_connect::abonnements::LimitesAbonnements::par_defaut();
/// assert_eq!(l.capacite_file, 4096);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LimitesAbonnements {
    /// Taille maximale d'une mise à jour YANG-Push, en octets (défaut 16 Mio). Pour gNMI, le
    /// plafond de réception est toujours [`TAILLE_GNMI_RECUE_MAX_OCTETS`] (4 Mio), identique au
    /// réglage effectif du décodeur Tonic de J5.
    pub taille_message_max: usize,
    /// Plafond gNMI effectif, identique à J5 : 4 194 304 octets. Toute valeur supérieure est
    /// invalide et le décodeur Tonic n'est jamais réglé au-dessus de cette valeur.
    pub taille_message_gnmi_max: usize,
    /// Éditions par patch (défaut 10 000).
    pub editions_max: usize,
    /// Profondeur XML (défaut 64).
    pub profondeur_xml_max: usize,
    /// Capacité de la file vers le consommateur, en événements (défaut 4 096).
    pub capacite_file: usize,
    /// Octets cumulés au plus dans la file de chaque abonnement (défaut 16 Mio).
    pub octets_file_max: usize,
    /// Abonnements simultanés par gestionnaire (défaut 16).
    pub abonnements_max: usize,
    /// Budget total d'octets détenus par ce gestionnaire, files comprises (défaut 128 Mio).
    /// Les messages immuables partagés sont comptés une seule fois par stockage physique. Chaque
    /// réservation passe également par l'arbitre mémoire global J7 partagé entre connexions ; un
    /// budget global épuisé refuse typiquement un nouvel abonnement et compte les pertes entrantes.
    pub octets_gestionnaire_max: usize,
}

impl LimitesAbonnements {
    /// YANG-Push 16 Mio, gNMI 4 Mio, 10 000 éditions, profondeur 64, file 4 096 / 16 Mio,
    /// 16 abonnements, budget du gestionnaire 128 Mio.
    ///
    /// ```
    /// let l = nos_connect::abonnements::LimitesAbonnements::par_defaut();
    /// assert_eq!(l.abonnements_max, 16);
    /// ```
    pub fn par_defaut() -> LimitesAbonnements {
        LimitesAbonnements {
            taille_message_max: 16 * 1024 * 1024,
            taille_message_gnmi_max: TAILLE_GNMI_RECUE_MAX_OCTETS,
            editions_max: 10_000,
            profondeur_xml_max: 64,
            capacite_file: 4096,
            octets_file_max: 16 * 1024 * 1024,
            abonnements_max: 16,
            octets_gestionnaire_max: 128 * 1024 * 1024,
        }
    }

    /// Vérifie les limites non nulles et la cohérence des budgets par file et par gestionnaire
    /// avant d'ouvrir un flux ou d'allouer une file.
    pub fn verifier(&self) -> Result<(), ErreurAbonnement> {
        unimplemented!("WP713")
    }
}

impl Default for LimitesAbonnements {
    fn default() -> LimitesAbonnements {
        LimitesAbonnements::par_defaut()
    }
}

/// Lit une `<notification>` YANG-Push (`push-update` ou `push-change-update`). Pure, bornée, ne
/// panique jamais (fuzzing).
///
/// # Erreurs
///
/// [`ErreurAbonnement::MiseAJourInvalide`] ; [`ErreurAbonnement::LimiteAtteinte`] (éditions).
///
/// ```no_run
/// use nos_connect::abonnements::{decoder_mise_a_jour_yang_push, LimitesAbonnements};
/// # fn exemple(octets: &[u8]) -> Result<(), nos_connect::erreurs::ErreurAbonnement> {
/// let m = decoder_mise_a_jour_yang_push(octets, &LimitesAbonnements::par_defaut())?;
/// println!("{m:?}");
/// # Ok(()) }
/// ```
pub fn decoder_mise_a_jour_yang_push(
    _octets: &[u8],
    _limites: &LimitesAbonnements,
) -> Result<MiseAJourYangPush, ErreurAbonnement> {
    unimplemented!("WP713")
}

/// Lit une notification d'état RFC 8639 §2.7. `Ok(None)` : ce n'est pas une notification d'état.
///
/// # Erreurs
///
/// [`ErreurAbonnement::MiseAJourInvalide`].
///
/// ```no_run
/// use nos_connect::abonnements::{decoder_notification_etat, LimitesAbonnements};
/// # fn exemple(octets: &[u8]) -> Result<(), nos_connect::erreurs::ErreurAbonnement> {
/// let _n = decoder_notification_etat(octets, &LimitesAbonnements::par_defaut())?;
/// # Ok(()) }
/// ```
pub fn decoder_notification_etat(
    _octets: &[u8],
    _limites: &LimitesAbonnements,
) -> Result<Option<NotificationEtat>, ErreurAbonnement> {
    unimplemented!("WP713")
}

/// Lit les indices d'un refus (`<error-info>` d'une `<rpc-error>`, octets XML). Champs inconnus
/// ignorés ; jamais d'erreur (au pire des indices vides).
///
/// ```no_run
/// let i = nos_connect::abonnements::lire_indices_rejet(b"<error-info/>");
/// assert!(i.periode_min_cs.is_none());
/// ```
pub fn lire_indices_rejet(_error_info: &[u8]) -> IndicesRejet {
    unimplemented!("WP713")
}

/// Gestionnaire des abonnements dynamiques d'**un** équipement, sur **un** transport (NETCONF ou
/// gNMI). `Send`, pas `Sync` : un propriétaire (la tâche de suivi de l'équipement dans
/// `nos-devices`).
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_connect::abonnements::{GestionnaireAbonnements, LimitesAbonnements};
/// # async fn exemple(session: nos_connect::notifications::SessionNotifications, schema: Arc<nos_yang::contexte::ContexteYang>)
/// # -> Result<(), nos_connect::erreurs::ErreurAbonnement> {
/// let mut g = GestionnaireAbonnements::sur_netconf(session, schema, LimitesAbonnements::par_defaut()).await?;
/// while let Some(e) = g.recevoir().await {
///     println!("{e:?}");
/// }
/// # Ok(()) }
/// ```
pub struct GestionnaireAbonnements {
    _nom: String,
    _limites: LimitesAbonnements,
}

impl fmt::Debug for GestionnaireAbonnements {
    /// Nom et bornes seulement.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GestionnaireAbonnements")
            .field("nom", &self._nom)
            .field("limites", &self._limites)
            .finish_non_exhaustive()
    }
}

impl GestionnaireAbonnements {
    /// Sur une session NETCONF dédiée (non abonnée). Vérifie les modules annoncés :
    /// `ietf-subscribed-notifications`, `ietf-yang-push` et `:interleave` ; sinon
    /// [`ErreurAbonnement::CapaciteAbsente`] (repli), rien n'est envoyé. Démarre la lecture
    /// (`SessionNotifications::demarrer_lecture`).
    pub async fn sur_netconf(
        _session: SessionNotifications,
        _schema: Arc<ContexteYang>,
        _limites: LimitesAbonnements,
    ) -> Result<GestionnaireAbonnements, ErreurAbonnement> {
        unimplemented!("WP713")
    }

    /// Sur un client gNMI connecté. Le canal gRPC et la vérification TLS sont ceux du client
    /// (aucune seconde configuration TLS ; les accès internes sont limités aux types nécessaires
    /// à `Subscribe`).
    pub async fn sur_gnmi(
        _client: ClientGnmi,
        _schema: Arc<ContexteYang>,
        _limites: LimitesAbonnements,
    ) -> Result<GestionnaireAbonnements, ErreurAbonnement> {
        unimplemented!("WP713")
    }

    /// Nom de l'équipement.
    pub fn nom(&self) -> &str {
        &self._nom
    }

    /// Établit un abonnement (`establish-subscription` ou `Subscribe`).
    ///
    /// # Erreurs
    ///
    /// `FiltreInvalide` (avant envoi ; chemin gNMI syntaxiquement invalide ⇒ `INVALID_ARGUMENT`,
    /// RPC fermée, abonnement non conservé), `CapaciteAbsente` (`UNIMPLEMENTED` pour un chemin ou
    /// capacité absente), `AccesRefuse` (`PERMISSION_DENIED` ou `access-denied`), `Rejete` pour les
    /// autres refus gRPC terminaux ou NETCONF, `LimiteAtteinte`, `Connexion`. Un chemin inexistant
    /// en gNMI `STREAM` ne produit aucune mise à jour et ne ferme pas l'appel. Toute erreur terminale
    /// supprime l'appel concerné ; une coupure transport marque tous les abonnements perdus.
    pub async fn etablir(
        &mut self,
        _demande: DemandeAbonnement,
        _proprietaire: SessionId,
    ) -> Result<AbonnementEtabli, ErreurAbonnement> {
        unimplemented!("WP713")
    }

    /// `modify-subscription` (YANG-Push seulement).
    ///
    /// # Erreurs
    ///
    /// `AbonnementInconnu`, `ModificationInvalide` (gNMI, type de déclencheur changé, vide),
    /// `Rejete`.
    pub async fn modifier(
        &mut self,
        _id: IdentifiantAbonnement,
        _modification: ModificationAbonnement,
    ) -> Result<AbonnementEtabli, ErreurAbonnement> {
        unimplemented!("WP713")
    }

    /// `delete-subscription` (YANG-Push) ou annulation du RPC `Subscribe` (gNMI). Plus aucun
    /// événement de cet abonnement n'est remis après le retour.
    ///
    /// # Erreurs
    ///
    /// `AbonnementInconnu` ; `AccesRefuse` si `demandeur` n'est pas le propriétaire.
    pub async fn supprimer(
        &mut self,
        _id: IdentifiantAbonnement,
        _demandeur: SessionId,
    ) -> Result<(), ErreurAbonnement> {
        unimplemented!("WP713")
    }

    /// Injecte un changement observé **hors abonnement** (relecture de repli, sondage) dans la
    /// même file, pour chaque abonnement dont la sélection contient `chemin`. Rend le nombre
    /// d'abonnements servis.
    ///
    /// # Erreurs
    ///
    /// `FiltreInvalide` (chemin vide) ; `TamponPlein` si toutes les files concernées sont pleines.
    pub fn publier_changement(
        &mut self,
        _chemin: &CheminDonnees,
        _valeur: &Valeur,
    ) -> Result<usize, ErreurAbonnement> {
        unimplemented!("WP713")
    }

    /// Prochain événement, tous abonnements confondus, dans l'ordre d'arrivée. `None` : transport
    /// fermé et file vide.
    pub async fn recevoir(&mut self) -> Option<EvenementAbonnement> {
        unimplemented!("WP713")
    }

    /// Abonnements en cours.
    pub fn abonnements(&self) -> Vec<AbonnementEtabli> {
        unimplemented!("WP713")
    }

    /// Supprime tous les abonnements puis ferme le transport.
    pub async fn fermer(self) -> Result<(), ErreurAbonnement> {
        unimplemented!("WP713")
    }
}
