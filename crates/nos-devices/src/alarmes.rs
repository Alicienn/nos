//! Table des alarmes, au comportement compatible avec la liste d'alarmes de NSO.
//!
//! Contrat J7 (WP702, section 6). Corps réalisés par WP715 (avec le modèle YANG
//! `nos-alarmes-compat.yang`, écrit par le projet d'après la documentation, sans copie).
//!
//! Comportement (décrit avec nos mots d'après la documentation de compatibility target, fiches
//! `NSO-OPS-ALARME-*`) :
//!
//! - une alarme est identifiée par **quatre** éléments : équipement, objet géré, type, problème
//!   spécifique (chaîne, vide si absente) (`NSO-OPS-ALARME-03`) ;
//! - **état de la ressource** et **état de traitement de l'opérateur** sont séparés : la ressource
//!   lève, change la gravité, efface ; l'opérateur acquitte, enquête, ferme, sans jamais effacer
//!   (`NSO-OPS-ALARME-02`, `NSO-OPS-ALARME-06`) ;
//! - une alarme effacée **reste** dans la table (drapeau `est_effacee`) jusqu'à une purge
//!   explicite ; elle peut redevenir active ;
//! - chaque alarme garde le dernier changement et un historique chronologique borné des
//!   changements (`NSO-OPS-ALARME-03`, `BRIEF-PERF-8`) ;
//! - les types listés comme silencieux (`filter-types`) sont tenus dans la table mais ne
//!   produisent pas d'événement vers les abonnés.
//!
//! Types d'alarme de J7 : perte de connexion (`connection-failure`), écart hors bande
//! (`out-of-sync`), perte d'abonnement de télémétrie et notification corrompue (identités propres
//! au projet, `NSO-OPS-ALARME-17` pour les deux premières).

use std::collections::VecDeque;
use std::fmt;
use std::sync::Arc;

use nos_connect::erreurs::ErreurConnexion;
use nos_connect::notifications::DateHeure;
use nos_store::moteur::{IdEquipement, Magasin};

use crate::ecarts_direct::EcartDirectDetecte;
use crate::erreurs::ErreurAlarme;

/// Préfixe des annexes de `nos-store` où la table est persistée (`alarmes/<clé encodée>`).
///
/// ```
/// assert_eq!(nos_devices::alarmes::PREFIXE_ANNEXES, "alarmes/");
/// ```
pub const PREFIXE_ANNEXES: &str = "alarmes/";

/// Longueur maximale d'un champ de clé ou d'un texte d'alarme, en caractères.
///
/// ```
/// assert_eq!(nos_devices::alarmes::LONGUEUR_TEXTE_MAX, 512);
/// ```
pub const LONGUEUR_TEXTE_MAX: usize = 512;

/// Objet géré dans l'équipement (`NSO-OPS-ALARME-05`).
///
/// ```
/// use nos_devices::alarmes::ObjetGere;
/// let o = ObjetGere::Texte("equipement".to_owned());
/// assert_eq!(o.comme_texte(), "equipement");
/// ```
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ObjetGere {
    /// Identificateur d'instance YANG (chemin), texte.
    Chemin(String),
    /// Identifiant d'objet SNMP (`1.3.6...`).
    Oid(String),
    /// Chaîne libre (objet non modélisé).
    Texte(String),
}

impl fmt::Debug for ObjetGere {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ObjetGere::Chemin(_) => f.write_str("ObjetGere::Chemin([expurgé])"),
            ObjetGere::Oid(_) => f.write_str("ObjetGere::Oid([expurgé])"),
            ObjetGere::Texte(_) => f.write_str("ObjetGere::Texte([expurgé])"),
        }
    }
}

impl ObjetGere {
    /// Texte de l'objet, quelle que soit sa forme.
    ///
    /// ```
    /// assert_eq!(nos_devices::alarmes::ObjetGere::Oid("1.3".to_owned()).comme_texte(), "1.3");
    /// ```
    pub fn comme_texte(&self) -> &str {
        match self {
            ObjetGere::Chemin(t) | ObjetGere::Oid(t) | ObjetGere::Texte(t) => t,
        }
    }
}

/// Type d'alarme (identité YANG).
///
/// ```
/// use nos_devices::alarmes::TypeAlarme;
/// assert_eq!(TypeAlarme::ConnexionPerdue.identite(), "connection-failure");
/// assert_eq!(TypeAlarme::HorsSynchro.identite(), "out-of-sync");
/// ```
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TypeAlarme {
    /// `connection-failure` : l'équipement ne répond plus (`NSO-DEVICE-CONNECT-14`).
    ConnexionPerdue,
    /// `out-of-sync` : la configuration de l'équipement a changé hors de l'orchestrateur.
    HorsSynchro,
    /// Identité du projet : abonnement de télémétrie perdu (repli en sondage).
    AbonnementPerdu,
    /// Identité du projet : notification reçue corrompue ou trop grande.
    NotificationCorrompue,
    /// Autre identité (qualifiée `module:nom`), bornée.
    Autre(String),
}

impl fmt::Debug for TypeAlarme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TypeAlarme([identité expurgée])")
    }
}

impl TypeAlarme {
    /// Nom de l'identité YANG (sans préfixe de module pour les types de J7).
    ///
    /// ```
    /// use nos_devices::alarmes::TypeAlarme;
    /// assert_eq!(TypeAlarme::AbonnementPerdu.identite(), "nos-subscription-lost");
    /// assert_eq!(TypeAlarme::NotificationCorrompue.identite(), "nos-notification-corrupt");
    /// ```
    pub fn identite(&self) -> &str {
        match self {
            TypeAlarme::ConnexionPerdue => "connection-failure",
            TypeAlarme::HorsSynchro => "out-of-sync",
            TypeAlarme::AbonnementPerdu => "nos-subscription-lost",
            TypeAlarme::NotificationCorrompue => "nos-notification-corrupt",
            TypeAlarme::Autre(nom) => nom,
        }
    }
}

/// Gravité perçue. L'ordre des variantes est l'ordre de gravité (`Effacee` à part, en dernier).
///
/// ```
/// use nos_devices::alarmes::GraviteAlarme;
/// assert!(GraviteAlarme::Mineure < GraviteAlarme::Majeure);
/// assert_eq!(GraviteAlarme::Critique.nom(), "critical");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum GraviteAlarme {
    /// `indeterminate`.
    Indeterminee,
    /// `warning`.
    Avertissement,
    /// `minor`.
    Mineure,
    /// `major`.
    Majeure,
    /// `critical`.
    Critique,
    /// `cleared` : seulement dans l'historique (un effacement).
    Effacee,
}

impl GraviteAlarme {
    /// Nom sur le fil.
    ///
    /// ```
    /// assert_eq!(nos_devices::alarmes::GraviteAlarme::Effacee.nom(), "cleared");
    /// ```
    pub fn nom(&self) -> &'static str {
        match self {
            GraviteAlarme::Indeterminee => "indeterminate",
            GraviteAlarme::Avertissement => "warning",
            GraviteAlarme::Mineure => "minor",
            GraviteAlarme::Majeure => "major",
            GraviteAlarme::Critique => "critical",
            GraviteAlarme::Effacee => "cleared",
        }
    }
}

/// Clé d'une alarme : le quadruplet (`NSO-OPS-ALARME-03`). `Debug` et `Display` l'expurgent ; la
/// persistance utilise un encodage interne stable qui n'est jamais repris dans un message.
///
/// ```
/// use nos_devices::alarmes::{CleAlarme, ObjetGere, TypeAlarme};
/// use nos_store::moteur::IdEquipement;
/// # fn exemple() -> Result<(), nos_store::erreurs::ErreurStockage> {
/// let c = CleAlarme {
///     equipement: IdEquipement::nouveau("r1")?,
///     objet_gere: ObjetGere::Texte("r1".to_owned()),
///     type_alarme: TypeAlarme::ConnexionPerdue,
///     probleme_specifique: String::new(),
/// };
/// assert!(!c.to_string().contains("connection-failure"));
/// # Ok(()) }
/// ```
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CleAlarme {
    /// Équipement.
    pub equipement: IdEquipement,
    /// Objet géré (1 à [`LONGUEUR_TEXTE_MAX`] caractères, sans contrôle).
    pub objet_gere: ObjetGere,
    /// Type.
    pub type_alarme: TypeAlarme,
    /// Problème spécifique ; vide s'il n'y en a pas.
    pub probleme_specifique: String,
}

impl fmt::Debug for CleAlarme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CleAlarme([expurgée])")
    }
}

impl fmt::Display for CleAlarme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[clé d'alarme expurgée]")
    }
}

impl CleAlarme {
    /// Vérifie les règles de la clé (longueurs, caractères de contrôle, objet non vide).
    ///
    /// # Erreurs
    ///
    /// [`ErreurAlarme::CleInvalide`].
    ///
    /// ```no_run
    /// # fn exemple(c: &nos_devices::alarmes::CleAlarme) -> Result<(), nos_devices::erreurs::ErreurAlarme> {
    /// c.verifier()?;
    /// # Ok(()) }
    /// ```
    pub fn verifier(&self) -> Result<(), ErreurAlarme> {
        unimplemented!("WP715")
    }
}

/// Un changement d'état de la ressource (`NSO-OPS-ALARME-04`).
///
/// ```
/// use nos_devices::alarmes::{ChangementEtatAlarme, GraviteAlarme};
/// use nos_connect::notifications::DateHeure;
/// let c = ChangementEtatAlarme { heure_evenement: DateHeure::depuis_nanos(0), heure_reception: DateHeure::depuis_nanos(1), gravite: GraviteAlarme::Majeure, texte: "coupure".to_owned() };
/// assert_eq!(c.gravite, GraviteAlarme::Majeure);
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct ChangementEtatAlarme {
    /// Heure rapportée par la source (`event-time`).
    pub heure_evenement: DateHeure,
    /// Heure de réception par l'orchestrateur (`received-time`).
    pub heure_reception: DateHeure,
    /// Gravité (`Effacee` pour un effacement).
    pub gravite: GraviteAlarme,
    /// Texte (borné, sans secret).
    pub texte: String,
}

impl fmt::Debug for ChangementEtatAlarme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChangementEtatAlarme")
            .field("heure_evenement", &self.heure_evenement)
            .field("heure_reception", &self.heure_reception)
            .field("gravite", &self.gravite)
            .field("texte", &"[expurgé]")
            .finish()
    }
}

/// État de traitement posé par un opérateur (vue de l'opérateur, `NSO-OPS-ALARME-06`).
///
/// ```
/// use nos_devices::alarmes::EtatTraitementAlarme;
/// assert_eq!(EtatTraitementAlarme::Acquittee.nom(), "ack");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EtatTraitementAlarme {
    /// `none`.
    Aucun,
    /// `ack`.
    Acquittee,
    /// `investigation`.
    EnEnquete,
    /// `observation`.
    EnObservation,
    /// `closed`.
    Fermee,
}

impl EtatTraitementAlarme {
    /// Nom sur le fil.
    ///
    /// ```
    /// assert_eq!(nos_devices::alarmes::EtatTraitementAlarme::Fermee.nom(), "closed");
    /// ```
    pub fn nom(&self) -> &'static str {
        match self {
            EtatTraitementAlarme::Aucun => "none",
            EtatTraitementAlarme::Acquittee => "ack",
            EtatTraitementAlarme::EnEnquete => "investigation",
            EtatTraitementAlarme::EnObservation => "observation",
            EtatTraitementAlarme::Fermee => "closed",
        }
    }
}

/// Preuve opaque qu'une requête de traitement a été autorisée par NACM.
///
/// Les champs et le constructeur restent privés : aucun appelant ne peut fabriquer cette preuve
/// ni déclarer lui-même son droit. La couche NACM de `nos-north` (WP703/WP710) est l'unique
/// émetteur après décision positive et l'unique appelant des méthodes de traitement. Son crate
/// obtient cette valeur par le pont restreint défini par son paquet (constructeur `pub(crate)` côté
/// contrôle ou adaptateur à trait scellé) ; aucune fabrique publique n'est exposée aux appelants
/// ordinaires. Son formatage ne révèle pas l'identité de l'opérateur.
pub struct AutorisationTraitementAlarme {
    _opaque: std::marker::PhantomData<fn() -> ()>,
}

impl fmt::Debug for AutorisationTraitementAlarme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AutorisationTraitementAlarme([expurgé])")
    }
}

/// Un traitement d'opérateur.
#[derive(Clone, PartialEq, Eq)]
pub struct TraitementOperateur {
    /// État posé.
    pub etat: EtatTraitementAlarme,
    /// Opérateur.
    pub acteur: String,
    /// Instant.
    pub heure: DateHeure,
    /// Note (bornée).
    pub note: String,
}

impl fmt::Debug for TraitementOperateur {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TraitementOperateur")
            .field("etat", &self.etat)
            .field("acteur", &"[expurgé]")
            .field("heure", &self.heure)
            .field("note", &"[expurgée]")
            .finish()
    }
}

/// Une alarme de la table.
///
/// Invariants : `historique` est chronologique, non vide, au plus `historique_max` entrées ;
/// `est_effacee` vaut `true` si et seulement si le dernier changement est un effacement ;
/// `derniere_gravite` n'est jamais `Effacee` (dernière gravité active, gardée après effacement).
#[derive(Clone, PartialEq, Eq)]
pub struct Alarme {
    /// Clé.
    pub cle: CleAlarme,
    /// `is-cleared`.
    pub est_effacee: bool,
    /// `last-perceived-severity` (jamais `Effacee`).
    pub derniere_gravite: GraviteAlarme,
    /// `last-status-change`.
    pub dernier_changement: DateHeure,
    /// `last-alarm-text`.
    pub dernier_texte: String,
    /// Changements d'état de la ressource, du plus ancien au plus récent (borné).
    pub historique: VecDeque<ChangementEtatAlarme>,
    /// Dernier traitement d'opérateur, s'il y en a un.
    pub traitement: Option<TraitementOperateur>,
    /// Traitements d'opérateur, du plus ancien au plus récent (borné).
    pub historique_traitements: VecDeque<TraitementOperateur>,
}

impl fmt::Debug for Alarme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Alarme")
            .field("cle", &"[expurgée]")
            .field("est_effacee", &self.est_effacee)
            .field("derniere_gravite", &self.derniere_gravite)
            .field("dernier_changement", &self.dernier_changement)
            .field("dernier_texte", &"[expurgé]")
            .field("historique", &self.historique.len())
            .field("traitement_present", &self.traitement.is_some())
            .field("historique_traitements", &self.historique_traitements.len())
            .finish()
    }
}

/// Ce qu'une source soumet (« puits d'alarmes », `NSO-OPS-ALARME-11`).
///
/// ```no_run
/// # fn exemple(s: &nos_devices::alarmes::SignalAlarme) { println!("{}", s.cle); }
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct SignalAlarme {
    /// Clé.
    pub cle: CleAlarme,
    /// Gravité (jamais `Effacee` : pour effacer, [`TableAlarmes::effacer`]).
    pub gravite: GraviteAlarme,
    /// Texte (borné à [`LONGUEUR_TEXTE_MAX`], nettoyé).
    pub texte: String,
    /// Heure de la source.
    pub heure_evenement: DateHeure,
}

impl fmt::Debug for SignalAlarme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignalAlarme")
            .field("cle", &"[expurgée]")
            .field("gravite", &self.gravite)
            .field("texte", &"[expurgé]")
            .field("heure_evenement", &self.heure_evenement)
            .finish()
    }
}

/// Résultat d'une levée.
///
/// ```
/// use nos_devices::alarmes::ResultatLevee;
/// assert_ne!(ResultatLevee::Nouvelle, ResultatLevee::Repetee);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResultatLevee {
    /// Clé inconnue : alarme créée.
    Nouvelle,
    /// Alarme active, gravité différente : changement ajouté.
    GraviteModifiee,
    /// Alarme effacée qui redevient active : changement ajouté.
    Reapparue,
    /// Alarme active, même gravité et même texte : rien n'est ajouté (pas de doublon), pas
    /// d'événement.
    Repetee,
}

/// Critères de consultation. Tous les champs présents doivent correspondre.
///
/// ```
/// let f = nos_devices::alarmes::FiltreAlarmes::default();
/// assert!(f.xpath.is_none());
/// ```
#[derive(Clone, Default, PartialEq, Eq)]
pub struct FiltreAlarmes {
    /// Équipement.
    pub equipement: Option<IdEquipement>,
    /// Type.
    pub type_alarme: Option<TypeAlarme>,
    /// Gravité minimale (sur `derniere_gravite`).
    pub gravite_min: Option<GraviteAlarme>,
    /// `Some(true)` : effacées seulement ; `Some(false)` : actives seulement.
    pub effacee: Option<bool>,
    /// Expression XPath évaluée sur la projection de la table dans le modèle
    /// `nos-alarmes-compat` (exige [`TableAlarmes::avec_schema`]).
    pub xpath: Option<String>,
}

impl fmt::Debug for FiltreAlarmes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FiltreAlarmes")
            .field("equipement_present", &self.equipement.is_some())
            .field("type_present", &self.type_alarme.is_some())
            .field("gravite_min", &self.gravite_min)
            .field("effacee", &self.effacee)
            .field("xpath_present", &self.xpath.is_some())
            .finish()
    }
}

/// Critères de purge (une alarme est purgée si **tous** les critères présents correspondent).
///
/// ```
/// let c = nos_devices::alarmes::CriteresPurge::default();
/// assert!(c.effacees_seulement);
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct CriteresPurge {
    /// Ne purger que les alarmes effacées (défaut `true`).
    pub effacees_seulement: bool,
    /// Dernier changement strictement avant cet instant.
    pub avant: Option<DateHeure>,
    /// Filtre en plus.
    pub filtre: FiltreAlarmes,
}

impl fmt::Debug for CriteresPurge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CriteresPurge")
            .field("effacees_seulement", &self.effacees_seulement)
            .field("avant", &self.avant)
            .field("filtre", &self.filtre)
            .finish()
    }
}

impl Default for CriteresPurge {
    fn default() -> CriteresPurge {
        CriteresPurge {
            effacees_seulement: true,
            avant: None,
            filtre: FiltreAlarmes::default(),
        }
    }
}

/// Genre d'un événement d'alarme.
///
/// ```
/// use nos_devices::alarmes::GenreEvenementAlarme;
/// assert_ne!(GenreEvenementAlarme::Levee, GenreEvenementAlarme::Effacee);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GenreEvenementAlarme {
    /// Nouvelle alarme ou réapparition.
    Levee,
    /// Changement de gravité.
    GraviteModifiee,
    /// Effacement par la ressource.
    Effacee,
    /// Traitement d'opérateur.
    Traitee,
    /// Purge.
    Purgee,
}

/// Événement remis aux abonnés. Le canal est un signal de changement ; la table et son instantané
/// atomique sont la source de vérité après toute perte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvenementAlarme {
    /// Changement d'une alarme.
    Changement {
        /// Numéro croissant attribué à chaque changement visible (les types silencieux ne
        /// consomment pas de numéro). Un abonné peut observer des trous après une perte.
        numero: u64,
        /// Genre.
        genre: GenreEvenementAlarme,
        /// Clé.
        cle: CleAlarme,
        /// Gravité après le changement.
        gravite: GraviteAlarme,
        /// Instant (réception).
        heure: DateHeure,
    },
    /// Signal coalescé de perte ; `perdus` compte les changements omis. L'abonné prend ensuite un
    /// `TableAlarmes::instantane` atomique, et reprend les numéros postérieurs au curseur.
    Perte {
        /// Événements perdus.
        perdus: u64,
    },
}

/// Instantané cohérent de la table au numéro d'événement indiqué.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstantaneAlarmes {
    /// Dernier numéro attribué dans la même section critique que la copie des alarmes.
    pub dernier_numero: u64,
    /// État faisant autorité à ce curseur.
    pub alarmes: Vec<Alarme>,
}

/// Bornes de la table (`BRIEF-PERF-8`). Le budget de la table est un sous-budget de l'arbitre
/// mémoire global J7 : 570 425 344 octets, partagé par toutes les connexions et toutes les
/// instances des répartiteurs, abonnements, détecteurs et tables d'alarmes. Un manque au niveau
/// global refuse une nouvelle alarme avec `ErreurAlarme::TablePleine`; aucune allocation ne
/// dépasse la réservation.
///
/// ```
/// let r = nos_devices::alarmes::ReglagesAlarmes::par_defaut();
/// assert_eq!(r.historique_max, 32);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReglagesAlarmes {
    /// Alarmes au plus (défaut 100 000). Pleine : la plus ancienne alarme **effacée** sort ; sans
    /// alarme effacée : [`ErreurAlarme::TablePleine`].
    pub alarmes_max: usize,
    /// Changements gardés par alarme (défaut 32, fenêtre glissante).
    pub historique_max: usize,
    /// Traitements gardés par alarme (défaut 16).
    pub traitements_max: usize,
    /// Capacité de la file de chaque abonné (défaut 4 096).
    pub capacite_file: usize,
    /// Octets cumulés au plus dans la file de chaque abonné (défaut 4 Mio).
    pub octets_file_max: usize,
    /// Abonnés au plus (défaut 16).
    pub abonnes_max: usize,
    /// Budget total de mémoire d'événements de la table et de ses files (défaut 32 Mio).
    pub octets_table_max: usize,
}

impl ReglagesAlarmes {
    /// 100 000 alarmes, historiques 32 / 16, files 4 096 / 4 Mio, 16 abonnés, budget 32 Mio.
    ///
    /// ```
    /// assert_eq!(nos_devices::alarmes::ReglagesAlarmes::par_defaut().alarmes_max, 100_000);
    /// ```
    pub fn par_defaut() -> ReglagesAlarmes {
        ReglagesAlarmes {
            alarmes_max: 100_000,
            historique_max: 32,
            traitements_max: 16,
            capacite_file: 4096,
            octets_file_max: 4 * 1024 * 1024,
            abonnes_max: 16,
            octets_table_max: 32 * 1024 * 1024,
        }
    }

    /// Valide tous les compteurs et budgets mémoire avant l'ouverture ou l'allocation d'une file.
    pub fn verifier(&self) -> Result<(), ErreurAlarme> {
        unimplemented!("WP715")
    }
}

impl Default for ReglagesAlarmes {
    fn default() -> ReglagesAlarmes {
        ReglagesAlarmes::par_defaut()
    }
}

/// Récepteur d'événements d'un abonné (file bornée, ordre strict).
pub struct RecepteurAlarmes {
    _capacite: usize,
}

impl fmt::Debug for RecepteurAlarmes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecepteurAlarmes")
            .field("capacite", &self._capacite)
            .finish_non_exhaustive()
    }
}

impl RecepteurAlarmes {
    /// Prochain événement ; `None` quand la table est abandonnée et la file vide.
    pub async fn recevoir(&mut self) -> Option<EvenementAlarme> {
        unimplemented!("WP715")
    }
}

/// Table des alarmes. `Send + Sync`, méthodes en `&self` (verrou interne court, jamais tenu
/// pendant une écriture dans le magasin). Les budgets en octets de `ReglagesAlarmes` et l'arbitre
/// global partagé de 570 425 344 octets sont vérifiés avant de copier ou conserver une charge ; un
/// manque de budget rend `ErreurAlarme::TablePleine`, sans allocation au-delà ni perte silencieuse.
///
/// Persistance : la table en mémoire fait foi pendant la marche ; [`TableAlarmes::persister`]
/// écrit en **un** commit les alarmes modifiées depuis la dernière fois (annexes
/// [`PREFIXE_ANNEXES`]). WP722 appelle périodiquement `persister()`, démarre l'ordonnanceur après
/// l'ouverture de la table et l'arrête après le vidage final. Une première modification non
/// persistée doit être écrite avec succès au plus 1 s après ce changement si le magasin répond ;
/// un échec laisse la table sale et WP722 retente sans repousser l'échéance initiale. Un changement
/// vers une gravité plus grave est persisté avant le
/// retour de l'opération. Après échec, les données restent sales, l'échéance initiale n'est pas
/// repoussée et l'erreur est rendue ; une nouvelle tentative est requise. En cas de panne durable
/// du magasin, aucune borne de durabilité ne peut être garantie et la perte n'est jamais déclarée
/// réussie. La persistance à l'arrêt est seulement un complément. À la
/// reprise, une source encore vraie peut relever l'alarme, mais ne peut effacer un traitement
/// opérateur plus récent. [`TableAlarmes::ouvrir`] relit tout au démarrage.
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_devices::alarmes::*;
/// # fn exemple(magasin: Arc<nos_store::moteur::Magasin>, signal: SignalAlarme) -> Result<(), nos_devices::erreurs::ErreurAlarme> {
/// let table = TableAlarmes::ouvrir(magasin, ReglagesAlarmes::par_defaut())?;
/// let _r = table.lever(signal)?;
/// table.persister()?;
/// # Ok(()) }
/// ```
pub struct TableAlarmes {
    _reglages: ReglagesAlarmes,
    _magasin: Option<Arc<Magasin>>,
}

impl fmt::Debug for TableAlarmes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TableAlarmes")
            .field("reglages", &self._reglages)
            .finish_non_exhaustive()
    }
}

impl TableAlarmes {
    /// Table en mémoire seulement (tests, outils) : `persister` ne fait rien.
    pub fn en_memoire(reglages: ReglagesAlarmes) -> TableAlarmes {
        TableAlarmes {
            _reglages: reglages,
            _magasin: None,
        }
    }

    /// Ouvre la table et relit les annexes `alarmes/`. Une annexe corrompue est ignorée (et
    /// comptée par [`TableAlarmes::corrompues_au_chargement`]) ; elle ne bloque pas le démarrage.
    ///
    /// # Erreurs
    ///
    /// [`ErreurAlarme::Stockage`].
    pub fn ouvrir(
        _magasin: Arc<Magasin>,
        _reglages: ReglagesAlarmes,
    ) -> Result<TableAlarmes, ErreurAlarme> {
        unimplemented!("WP715")
    }

    /// Joint le schéma du modèle `nos-alarmes-compat` pour les filtres XPath.
    pub fn avec_schema(self, _schema: Arc<nos_yang::contexte::ContexteYang>) -> TableAlarmes {
        unimplemented!("WP715")
    }

    /// Annexes ignorées au chargement parce que corrompues.
    pub fn corrompues_au_chargement(&self) -> usize {
        unimplemented!("WP715")
    }

    /// Lève (ou met à jour) une alarme ; `maintenant` est l'heure de réception.
    ///
    /// # Erreurs
    ///
    /// `CleInvalide` (clé, ou gravité `Effacee`), `TablePleine` (nombre ou budget d'octets),
    /// `Stockage` si une aggravation ne peut pas être persistée immédiatement. Une erreur de
    /// stockage ne marque jamais l'alarme comme persistée.
    pub fn lever(&self, _signal: SignalAlarme) -> Result<ResultatLevee, ErreurAlarme> {
        unimplemented!("WP715")
    }

    /// Efface l'alarme (vue de la ressource) : `est_effacee = true`, changement `Effacee` ajouté,
    /// `derniere_gravite` gardée. Rend `false` si elle était déjà effacée (rien n'est ajouté) ou
    /// absente.
    ///
    /// # Erreurs
    ///
    /// `CleInvalide`.
    pub fn effacer(
        &self,
        _cle: &CleAlarme,
        _heure_evenement: DateHeure,
        _texte: &str,
    ) -> Result<bool, ErreurAlarme> {
        unimplemented!("WP715")
    }

    /// Acquitte (traitement `Acquittee`) ; ne touche pas à l'état de la ressource.
    ///
    /// # Erreurs
    ///
    /// `Absente`, `DroitInsuffisant`.
    pub fn acquitter(
        &self,
        _cle: CleAlarme,
        _acteur: String,
        _autorisation: AutorisationTraitementAlarme,
    ) -> Result<Alarme, ErreurAlarme> {
        unimplemented!("WP715")
    }

    /// Pose un état de traitement quelconque avec une note (fermer, enquêter...).
    ///
    /// # Erreurs
    ///
    /// `Absente`, `DroitInsuffisant`.
    pub fn traiter(
        &self,
        _cle: CleAlarme,
        _etat: EtatTraitementAlarme,
        _acteur: String,
        _autorisation: AutorisationTraitementAlarme,
        _note: &str,
    ) -> Result<Alarme, ErreurAlarme> {
        unimplemented!("WP715")
    }

    /// Alarmes qui correspondent, triées par clé.
    ///
    /// # Erreurs
    ///
    /// `FiltreInvalide`, `Lecture`.
    pub fn lister(&self, _filtre: FiltreAlarmes) -> Result<Vec<Alarme>, ErreurAlarme> {
        unimplemented!("WP715")
    }

    /// Copie atomique de la table et de son dernier numéro d'événement. Après un `Perte`, le
    /// consommateur reprend cette source de vérité à `dernier_numero`, puis reprend les événements
    /// strictement postérieurs à ce curseur.
    pub fn instantane(&self) -> Result<InstantaneAlarmes, ErreurAlarme> {
        unimplemented!("WP715")
    }

    /// Une alarme.
    pub fn obtenir(&self, _cle: &CleAlarme) -> Option<Alarme> {
        unimplemented!("WP715")
    }

    /// Supprime les alarmes qui correspondent ; rend leur nombre.
    ///
    /// # Erreurs
    ///
    /// `FiltreInvalide`.
    pub fn purger(&self, _criteres: CriteresPurge) -> Result<usize, ErreurAlarme> {
        unimplemented!("WP715")
    }

    /// Réduit l'historique de chaque alarme qui correspond à son dernier changement ; rend le
    /// nombre d'entrées retirées.
    ///
    /// # Erreurs
    ///
    /// `FiltreInvalide`.
    pub fn compresser(&self, _filtre: FiltreAlarmes) -> Result<usize, ErreurAlarme> {
        unimplemented!("WP715")
    }

    /// Remplace la liste des types silencieux (`filter-types`, correspondance exacte).
    pub fn regler_types_silencieux(&self, _types: Vec<TypeAlarme>) {
        unimplemented!("WP715")
    }

    /// Nouvel abonné aux événements.
    ///
    /// # Erreurs
    ///
    /// `Lecture` si `abonnes_max` est atteint.
    pub fn abonner(&self) -> Result<RecepteurAlarmes, ErreurAlarme> {
        unimplemented!("WP715")
    }

    /// Écrit les alarmes modifiées en un commit ; rend leur nombre.
    ///
    /// # Erreurs
    ///
    /// `Stockage` (les alarmes restent marquées modifiées).
    pub fn persister(&self) -> Result<usize, ErreurAlarme> {
        unimplemented!("WP715")
    }
}

/// Signal `connection-failure` (gravité par défaut `Majeure`, à vérifier sur NSO ; objet géré : le
/// nom de l'équipement) ; le texte reprend le message de l'erreur, borné (`NSO-DEVICE-CONNECT-14`).
///
/// ```no_run
/// use nos_connect::erreurs::ErreurConnexion;
/// use nos_connect::notifications::DateHeure;
/// # fn exemple(eq: nos_store::moteur::IdEquipement) {
/// let s = nos_devices::alarmes::signal_connexion_perdue(&eq, &ErreurConnexion::SessionFermee, DateHeure::depuis_nanos(0));
/// println!("{}", s.texte);
/// # }
/// ```
pub fn signal_connexion_perdue(
    _equipement: &IdEquipement,
    _erreur: &ErreurConnexion,
    _heure: DateHeure,
) -> SignalAlarme {
    unimplemented!("WP715")
}

/// Signal `out-of-sync` d'un écart (gravité par défaut `Majeure`, à vérifier sur NSO ; objet : le nom de l'équipement, texte : le
/// chemin, **jamais** les valeurs).
pub fn signal_hors_synchro(_ecart: &EcartDirectDetecte) -> SignalAlarme {
    unimplemented!("WP715")
}

/// Signal « abonnement perdu » (gravité `Avertissement`).
pub fn signal_abonnement_perdu(
    _equipement: &IdEquipement,
    _motif: &str,
    _heure: DateHeure,
) -> SignalAlarme {
    unimplemented!("WP715")
}

/// Signal « notification corrompue » (gravité `Avertissement`).
pub fn signal_notification_corrompue(
    _equipement: &IdEquipement,
    _raison: &str,
    _heure: DateHeure,
) -> SignalAlarme {
    unimplemented!("WP715")
}

/// Clé de l'alarme d'un type de J7 pour un équipement (objet géré : le nom de l'équipement,
/// problème spécifique vide) : sert à effacer.
pub fn cle_equipement(_equipement: &IdEquipement, _type_alarme: TypeAlarme) -> CleAlarme {
    unimplemented!("WP715")
}
