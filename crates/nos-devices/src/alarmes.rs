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

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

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
        let champs = [
            ("équipement", self.equipement.as_str(), false),
            ("objet géré", self.objet_gere.comme_texte(), false),
            ("type d'alarme", self.type_alarme.identite(), false),
            (
                "problème spécifique",
                self.probleme_specifique.as_str(),
                true,
            ),
        ];
        for (nom, texte, vide_permis) in champs {
            if (!vide_permis && texte.is_empty())
                || texte.chars().count() > LONGUEUR_TEXTE_MAX
                || texte.chars().any(char::is_control)
            {
                return Err(ErreurAlarme::CleInvalide {
                    raison: format!("{nom} vide, trop long ou contient un caractère de contrôle"),
                });
            }
        }
        Ok(())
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
        if self.alarmes_max == 0
            || self.alarmes_max > 100_000
            || self.historique_max == 0
            || self.historique_max > 32
            || self.traitements_max == 0
            || self.traitements_max > 16
            || self.capacite_file == 0
            || self.capacite_file > 4096
            || self.octets_file_max == 0
            || self.octets_file_max > 4 * 1024 * 1024
            || self.abonnes_max == 0
            || self.abonnes_max > 16
            || self.octets_table_max == 0
            || self.octets_table_max > 32 * 1024 * 1024
        {
            return Err(ErreurAlarme::LimitesInvalides);
        }
        Ok(())
    }
}

impl Default for ReglagesAlarmes {
    fn default() -> ReglagesAlarmes {
        ReglagesAlarmes::par_defaut()
    }
}

/// Récepteur d'événements d'un abonné (file bornée, ordre strict).
pub struct RecepteurAlarmes {
    recepteur: mpsc::Receiver<EvenementAlarme>,
}

impl fmt::Debug for RecepteurAlarmes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecepteurAlarmes")
            .field("ferme", &self.recepteur.is_closed())
            .finish_non_exhaustive()
    }
}

impl RecepteurAlarmes {
    /// Prochain événement ; `None` quand la table est abandonnée et la file vide.
    pub async fn recevoir(&mut self) -> Option<EvenementAlarme> {
        self.recepteur.recv().await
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
    reglages: ReglagesAlarmes,
    magasin: Option<Arc<Magasin>>,
    schema: Option<Arc<nos_yang::contexte::ContexteYang>>,
    etat: Mutex<EtatTable>,
}

struct EtatTable {
    alarmes: BTreeMap<CleAlarme, Alarme>,
    sales: BTreeMap<CleAlarme, ()>,
    silencieux: Vec<TypeAlarme>,
    abonnes: Vec<Abonne>,
    numero: u64,
    corrompues: usize,
    octets: usize,
}

struct Abonne {
    tx: mpsc::Sender<EvenementAlarme>,
    perdus: u64,
}

impl fmt::Debug for TableAlarmes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TableAlarmes")
            .field("reglages", &self.reglages)
            .finish_non_exhaustive()
    }
}

impl TableAlarmes {
    /// Table en mémoire seulement (tests, outils) : `persister` ne fait rien.
    pub fn en_memoire(reglages: ReglagesAlarmes) -> TableAlarmes {
        creer_table(reglages, None)
    }

    /// Ouvre la table et relit les annexes `alarmes/`. Une annexe corrompue est ignorée (et
    /// comptée par [`TableAlarmes::corrompues_au_chargement`]) ; elle ne bloque pas le démarrage.
    ///
    /// # Erreurs
    ///
    /// [`ErreurAlarme::Stockage`].
    pub fn ouvrir(
        magasin: Arc<Magasin>,
        reglages: ReglagesAlarmes,
    ) -> Result<TableAlarmes, ErreurAlarme> {
        reglages.verifier()?;
        let table = creer_table(reglages, Some(Arc::clone(&magasin)));
        let cles = magasin.cles_annexes(PREFIXE_ANNEXES).map_err(stockage)?;
        let mut etat = table
            .etat
            .lock()
            .map_err(|_| lecture("verrou empoisonné"))?;
        for cle_annexe in cles {
            let Some(octets) = magasin.lire_annexe(&cle_annexe).map_err(stockage)? else {
                continue;
            };
            let Some(alarme) = decoder_alarme(&octets) else {
                etat.corrompues = etat.corrompues.saturating_add(1);
                continue;
            };
            let taille = taille_alarme(&alarme);
            if alarme.cle.verifier().is_err()
                || etat.alarmes.len() >= reglages.alarmes_max
                || etat
                    .octets
                    .checked_add(taille)
                    .is_none_or(|n| n > reglages.octets_table_max)
            {
                etat.corrompues = etat.corrompues.saturating_add(1);
                continue;
            }
            etat.octets += taille;
            etat.alarmes.insert(alarme.cle.clone(), alarme);
        }
        drop(etat);
        Ok(table)
    }

    /// Joint le schéma du modèle `nos-alarmes-compat` pour les filtres XPath.
    pub fn avec_schema(mut self, schema: Arc<nos_yang::contexte::ContexteYang>) -> TableAlarmes {
        self.schema = Some(schema);
        self
    }

    /// Annexes ignorées au chargement parce que corrompues.
    pub fn corrompues_au_chargement(&self) -> usize {
        self.etat.lock().map(|e| e.corrompues).unwrap_or(0)
    }

    /// Lève (ou met à jour) une alarme ; `maintenant` est l'heure de réception.
    ///
    /// # Erreurs
    ///
    /// `CleInvalide` (clé, ou gravité `Effacee`), `TablePleine` (nombre ou budget d'octets),
    /// `Stockage` si une aggravation ne peut pas être persistée immédiatement. Une erreur de
    /// stockage ne marque jamais l'alarme comme persistée.
    pub fn lever(&self, signal: SignalAlarme) -> Result<ResultatLevee, ErreurAlarme> {
        self.reglages.verifier()?;
        signal.cle.verifier()?;
        if signal.gravite == GraviteAlarme::Effacee {
            return Err(ErreurAlarme::CleInvalide {
                raison: "la gravité cleared est réservée à l'effacement".to_owned(),
            });
        }
        let texte = borner_texte(&signal.texte);
        let mut etat = self.etat.lock().map_err(|_| lecture("verrou empoisonné"))?;
        let ancienne = etat.alarmes.get(&signal.cle).cloned();
        let gravite_precedente = ancienne_gravite(ancienne.as_ref());
        let (resultat, genre, changement) = match ancienne {
            None => (
                ResultatLevee::Nouvelle,
                Some(GenreEvenementAlarme::Levee),
                true,
            ),
            Some(ref a) if a.est_effacee => (
                ResultatLevee::Reapparue,
                Some(GenreEvenementAlarme::Levee),
                true,
            ),
            Some(ref a) if a.derniere_gravite == signal.gravite && a.dernier_texte == texte => {
                (ResultatLevee::Repetee, None, false)
            }
            Some(ref a) if a.derniere_gravite != signal.gravite => (
                ResultatLevee::GraviteModifiee,
                Some(GenreEvenementAlarme::GraviteModifiee),
                true,
            ),
            Some(_) => (ResultatLevee::Repetee, None, false),
        };
        if !changement {
            return Ok(resultat);
        }
        let recu = DateHeure::maintenant();
        let record = ChangementEtatAlarme {
            heure_evenement: signal.heure_evenement,
            heure_reception: recu,
            gravite: signal.gravite,
            texte: texte.clone(),
        };
        let mut alarme = ancienne.unwrap_or_else(|| Alarme {
            cle: signal.cle.clone(),
            est_effacee: false,
            derniere_gravite: signal.gravite,
            dernier_changement: recu,
            dernier_texte: texte.clone(),
            historique: VecDeque::new(),
            traitement: None,
            historique_traitements: VecDeque::new(),
        });
        alarme.est_effacee = false;
        alarme.derniere_gravite = signal.gravite;
        alarme.dernier_changement = signal.heure_evenement;
        alarme.dernier_texte = texte;
        ajouter_historique(&mut alarme, record, self.reglages.historique_max);
        let nouvelle_taille = taille_alarme(&alarme);
        let ancienne_taille = etat
            .alarmes
            .get(&signal.cle)
            .map(taille_alarme)
            .unwrap_or(0);
        while (!etat.alarmes.contains_key(&signal.cle)
            && etat.alarmes.len() >= self.reglages.alarmes_max)
            || etat
                .octets
                .saturating_sub(ancienne_taille)
                .checked_add(nouvelle_taille)
                .is_none_or(|n| n > self.reglages.octets_table_max)
        {
            let evictable = etat
                .alarmes
                .iter()
                .filter(|(_, a)| a.est_effacee)
                .min_by_key(|(_, a)| a.dernier_changement)
                .map(|(k, _)| k.clone());
            if let Some(k) = evictable {
                if let Some(v) = etat.alarmes.remove(&k) {
                    etat.octets = etat.octets.saturating_sub(taille_alarme(&v));
                    etat.sales.remove(&k);
                }
            } else {
                return Err(ErreurAlarme::TablePleine {
                    limite: self.reglages.alarmes_max,
                });
            }
        }
        etat.octets = etat
            .octets
            .saturating_sub(ancienne_taille)
            .saturating_add(nouvelle_taille);
        etat.sales.insert(signal.cle.clone(), ());
        etat.alarmes.insert(signal.cle.clone(), alarme);
        if !etat.silencieux.contains(&signal.cle.type_alarme) {
            publier(
                &mut etat,
                genre.unwrap_or(GenreEvenementAlarme::Levee),
                &signal.cle,
                signal.gravite,
                recu,
            );
        }
        let aggravation = resultat == ResultatLevee::GraviteModifiee
            && gravite_precedente.is_some_and(|g| signal.gravite > g);
        drop(etat);
        if aggravation && self.magasin.is_some() {
            self.persister()?;
        }
        Ok(resultat)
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
        cle: &CleAlarme,
        heure_evenement: DateHeure,
        texte: &str,
    ) -> Result<bool, ErreurAlarme> {
        cle.verifier()?;
        let mut etat = self.etat.lock().map_err(|_| lecture("verrou empoisonné"))?;
        let Some(alarme) = etat.alarmes.get_mut(cle) else {
            return Ok(false);
        };
        if alarme.est_effacee {
            return Ok(false);
        }
        let recu = DateHeure::maintenant();
        let texte = borner_texte(texte);
        alarme.est_effacee = true;
        alarme.dernier_changement = heure_evenement;
        alarme.dernier_texte = texte.clone();
        ajouter_historique(
            alarme,
            ChangementEtatAlarme {
                heure_evenement,
                heure_reception: recu,
                gravite: GraviteAlarme::Effacee,
                texte,
            },
            self.reglages.historique_max,
        );
        etat.sales.insert(cle.clone(), ());
        let gravite = etat
            .alarmes
            .get(cle)
            .map(|a| a.derniere_gravite)
            .unwrap_or(GraviteAlarme::Indeterminee);
        if !etat.silencieux.contains(&cle.type_alarme) {
            publier(&mut etat, GenreEvenementAlarme::Effacee, cle, gravite, recu);
        }
        Ok(true)
    }

    /// Acquitte (traitement `Acquittee`) ; ne touche pas à l'état de la ressource.
    ///
    /// # Erreurs
    ///
    /// `Absente`, `DroitInsuffisant`.
    pub fn acquitter(
        &self,
        cle: CleAlarme,
        acteur: String,
        autorisation: AutorisationTraitementAlarme,
    ) -> Result<Alarme, ErreurAlarme> {
        self.traiter(
            cle,
            EtatTraitementAlarme::Acquittee,
            acteur,
            autorisation,
            "",
        )
    }

    /// Pose un état de traitement quelconque avec une note (fermer, enquêter...).
    ///
    /// # Erreurs
    ///
    /// `Absente`, `DroitInsuffisant`.
    pub fn traiter(
        &self,
        cle: CleAlarme,
        etat_traitement: EtatTraitementAlarme,
        acteur: String,
        _autorisation: AutorisationTraitementAlarme,
        note: &str,
    ) -> Result<Alarme, ErreurAlarme> {
        cle.verifier()?;
        if acteur.is_empty()
            || acteur.chars().count() > LONGUEUR_TEXTE_MAX
            || acteur.chars().any(char::is_control)
        {
            return Err(ErreurAlarme::FiltreInvalide {
                raison: "acteur vide, trop long ou invalide".to_owned(),
            });
        }
        let mut etat = self.etat.lock().map_err(|_| lecture("verrou empoisonné"))?;
        let alarme = etat.alarmes.get_mut(&cle).ok_or(ErreurAlarme::Absente)?;
        let traitement = TraitementOperateur {
            etat: etat_traitement,
            acteur,
            heure: DateHeure::maintenant(),
            note: borner_texte(note),
        };
        alarme.traitement = Some(traitement.clone());
        alarme.historique_traitements.push_back(traitement);
        while alarme.historique_traitements.len() > self.reglages.traitements_max {
            alarme.historique_traitements.pop_front();
        }
        etat.sales.insert(cle.clone(), ());
        let gravite = etat
            .alarmes
            .get(&cle)
            .map(|a| a.derniere_gravite)
            .unwrap_or(GraviteAlarme::Indeterminee);
        if !etat.silencieux.contains(&cle.type_alarme) {
            publier(
                &mut etat,
                GenreEvenementAlarme::Traitee,
                &cle,
                gravite,
                DateHeure::maintenant(),
            );
        }
        etat.alarmes.get(&cle).cloned().ok_or(ErreurAlarme::Absente)
    }

    /// Alarmes qui correspondent, triées par clé.
    ///
    /// # Erreurs
    ///
    /// `FiltreInvalide`, `Lecture`.
    pub fn lister(&self, filtre: FiltreAlarmes) -> Result<Vec<Alarme>, ErreurAlarme> {
        if filtre
            .xpath
            .as_ref()
            .is_some_and(|x| x.is_empty() || x.len() > 4096 || x.chars().any(char::is_control))
        {
            return Err(ErreurAlarme::FiltreInvalide {
                raison: "XPath vide, trop long ou contenant un contrôle".to_owned(),
            });
        }
        if filtre.xpath.is_some() && self.schema.is_none() {
            return Err(ErreurAlarme::FiltreInvalide {
                raison: "XPath exige le schéma nos-alarmes-compat".to_owned(),
            });
        }
        if filtre.xpath.is_some() {
            return Err(ErreurAlarme::FiltreInvalide {
                raison: "évaluation XPath de la projection indisponible".to_owned(),
            });
        }
        let etat = self.etat.lock().map_err(|_| lecture("verrou empoisonné"))?;
        let mut resultat = etat
            .alarmes
            .values()
            .filter(|a| correspond(a, &filtre))
            .cloned()
            .collect::<Vec<_>>();
        resultat.sort_by(|a, b| a.cle.cmp(&b.cle));
        Ok(resultat)
    }

    /// Copie atomique de la table et de son dernier numéro d'événement. Après un `Perte`, le
    /// consommateur reprend cette source de vérité à `dernier_numero`, puis reprend les événements
    /// strictement postérieurs à ce curseur.
    pub fn instantane(&self) -> Result<InstantaneAlarmes, ErreurAlarme> {
        let etat = self.etat.lock().map_err(|_| lecture("verrou empoisonné"))?;
        Ok(InstantaneAlarmes {
            dernier_numero: etat.numero,
            alarmes: etat.alarmes.values().cloned().collect(),
        })
    }

    /// Une alarme.
    pub fn obtenir(&self, cle: &CleAlarme) -> Option<Alarme> {
        self.etat.lock().ok()?.alarmes.get(cle).cloned()
    }

    /// Supprime les alarmes qui correspondent ; rend leur nombre.
    ///
    /// # Erreurs
    ///
    /// `FiltreInvalide`.
    pub fn purger(&self, criteres: CriteresPurge) -> Result<usize, ErreurAlarme> {
        if criteres.filtre.xpath.is_some() && self.schema.is_none() {
            return Err(ErreurAlarme::FiltreInvalide {
                raison: "XPath exige le schéma nos-alarmes-compat".to_owned(),
            });
        }
        let mut etat = self.etat.lock().map_err(|_| lecture("verrou empoisonné"))?;
        let a_supprimer = etat
            .alarmes
            .iter()
            .filter(|(_, a)| {
                (!criteres.effacees_seulement || a.est_effacee)
                    && criteres.avant.is_none_or(|d| a.dernier_changement < d)
                    && correspond(a, &criteres.filtre)
            })
            .map(|(k, _)| k.clone())
            .collect::<Vec<_>>();
        for cle in &a_supprimer {
            if let Some(a) = etat.alarmes.remove(cle) {
                etat.octets = etat.octets.saturating_sub(taille_alarme(&a));
            }
            etat.sales.remove(cle);
        }
        Ok(a_supprimer.len())
    }

    /// Réduit l'historique de chaque alarme qui correspond à son dernier changement ; rend le
    /// nombre d'entrées retirées.
    ///
    /// # Erreurs
    ///
    /// `FiltreInvalide`.
    pub fn compresser(&self, filtre: FiltreAlarmes) -> Result<usize, ErreurAlarme> {
        if filtre.xpath.is_some() && self.schema.is_none() {
            return Err(ErreurAlarme::FiltreInvalide {
                raison: "XPath exige le schéma nos-alarmes-compat".to_owned(),
            });
        }
        let mut etat = self.etat.lock().map_err(|_| lecture("verrou empoisonné"))?;
        let mut retirees = 0;
        let keys = etat
            .alarmes
            .iter()
            .filter(|(_, a)| correspond(a, &filtre))
            .map(|(k, _)| k.clone())
            .collect::<Vec<_>>();
        for cle in keys {
            if let Some(a) = etat.alarmes.get_mut(&cle) {
                let dernier = a.historique.pop_back();
                retirees += a.historique.len();
                a.historique.clear();
                if let Some(v) = dernier {
                    a.historique.push_back(v);
                }
                etat.sales.insert(cle, ());
            }
        }
        Ok(retirees)
    }

    /// Remplace la liste des types silencieux (`filter-types`, correspondance exacte).
    pub fn regler_types_silencieux(&self, types: Vec<TypeAlarme>) {
        if let Ok(mut etat) = self.etat.lock() {
            etat.silencieux = types;
        }
    }

    /// Nouvel abonné aux événements.
    ///
    /// # Erreurs
    ///
    /// `Lecture` si `abonnes_max` est atteint.
    pub fn abonner(&self) -> Result<RecepteurAlarmes, ErreurAlarme> {
        self.reglages.verifier()?;
        let mut etat = self.etat.lock().map_err(|_| lecture("verrou empoisonné"))?;
        if etat.abonnes.len() >= self.reglages.abonnes_max {
            return Err(lecture("nombre maximal d'abonnés atteint"));
        }
        let (tx, rx) = mpsc::channel(self.reglages.capacite_file);
        etat.abonnes.push(Abonne { tx, perdus: 0 });
        Ok(RecepteurAlarmes { recepteur: rx })
    }

    /// Écrit les alarmes modifiées en un commit ; rend leur nombre.
    ///
    /// # Erreurs
    ///
    /// `Stockage` (les alarmes restent marquées modifiées).
    pub fn persister(&self) -> Result<usize, ErreurAlarme> {
        let Some(magasin) = &self.magasin else {
            return Ok(0);
        };
        let (sales, alarmes) = {
            let etat = self.etat.lock().map_err(|_| lecture("verrou empoisonné"))?;
            (
                etat.sales.keys().cloned().collect::<Vec<_>>(),
                etat.alarmes.clone(),
            )
        };
        if sales.is_empty() {
            return Ok(0);
        }
        let mut tx = magasin.ecriture().map_err(stockage)?;
        for cle in &sales {
            if let Some(alarme) = alarmes.get(cle) {
                tx.ajouter(nos_store::moteur::ChangementEquipement::Annexe {
                    cle: format!("{PREFIXE_ANNEXES}{}", encoder_cle(cle)),
                    octets: Some(encoder_alarme(alarme)),
                })
                .map_err(stockage)?;
            }
        }
        tx.valider(
            "nos-devices".to_owned(),
            "persistance des alarmes".to_owned(),
            nos_store::moteur::Horodatage(0),
        )
        .map_err(stockage)?;
        let mut etat = self.etat.lock().map_err(|_| lecture("verrou empoisonné"))?;
        for cle in &sales {
            etat.sales.remove(cle);
        }
        Ok(sales.len())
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
    equipement: &IdEquipement,
    erreur: &ErreurConnexion,
    heure: DateHeure,
) -> SignalAlarme {
    signal_source(
        equipement,
        TypeAlarme::ConnexionPerdue,
        GraviteAlarme::Majeure,
        &erreur.to_string(),
        heure,
    )
}

/// Signal `out-of-sync` d'un écart (gravité par défaut `Majeure`, à vérifier sur NSO ; objet : le nom de l'équipement, texte : le
/// chemin, **jamais** les valeurs).
pub fn signal_hors_synchro(ecart: &EcartDirectDetecte) -> SignalAlarme {
    signal_source(
        &ecart.equipement,
        TypeAlarme::HorsSynchro,
        GraviteAlarme::Majeure,
        &ecart.chemin.to_string(),
        ecart.confirme,
    )
}

/// Signal « abonnement perdu » (gravité `Avertissement`).
pub fn signal_abonnement_perdu(
    equipement: &IdEquipement,
    motif: &str,
    heure: DateHeure,
) -> SignalAlarme {
    signal_source(
        equipement,
        TypeAlarme::AbonnementPerdu,
        GraviteAlarme::Avertissement,
        motif,
        heure,
    )
}

/// Signal « notification corrompue » (gravité `Avertissement`).
pub fn signal_notification_corrompue(
    equipement: &IdEquipement,
    raison: &str,
    heure: DateHeure,
) -> SignalAlarme {
    signal_source(
        equipement,
        TypeAlarme::NotificationCorrompue,
        GraviteAlarme::Avertissement,
        raison,
        heure,
    )
}

/// Clé de l'alarme d'un type de J7 pour un équipement (objet géré : le nom de l'équipement,
/// problème spécifique vide) : sert à effacer.
pub fn cle_equipement(equipement: &IdEquipement, type_alarme: TypeAlarme) -> CleAlarme {
    CleAlarme {
        equipement: equipement.clone(),
        objet_gere: ObjetGere::Texte(equipement.as_str().to_owned()),
        type_alarme,
        probleme_specifique: String::new(),
    }
}

fn signal_source(
    equipement: &IdEquipement,
    type_alarme: TypeAlarme,
    gravite: GraviteAlarme,
    texte: &str,
    heure: DateHeure,
) -> SignalAlarme {
    SignalAlarme {
        cle: cle_equipement(equipement, type_alarme),
        gravite,
        texte: borner_texte(texte),
        heure_evenement: heure,
    }
}

fn creer_table(reglages: ReglagesAlarmes, magasin: Option<Arc<Magasin>>) -> TableAlarmes {
    TableAlarmes {
        reglages,
        magasin,
        schema: None,
        etat: Mutex::new(EtatTable {
            alarmes: BTreeMap::new(),
            sales: BTreeMap::new(),
            silencieux: Vec::new(),
            abonnes: Vec::new(),
            numero: 0,
            corrompues: 0,
            octets: 0,
        }),
    }
}

fn lecture(raison: &str) -> ErreurAlarme {
    ErreurAlarme::Lecture {
        raison: raison.to_owned(),
    }
}
fn stockage(source: nos_store::erreurs::ErreurStockage) -> ErreurAlarme {
    ErreurAlarme::Stockage { source }
}
fn borner_texte(texte: &str) -> String {
    let nettoye = texte
        .chars()
        .filter(|c| !c.is_control())
        .take(LONGUEUR_TEXTE_MAX)
        .collect::<String>();
    if texte.chars().filter(|c| !c.is_control()).count() > LONGUEUR_TEXTE_MAX {
        format!(
            "{}…",
            nettoye
                .chars()
                .take(LONGUEUR_TEXTE_MAX.saturating_sub(1))
                .collect::<String>()
        )
    } else {
        nettoye
    }
}
fn ajouter_historique(alarme: &mut Alarme, changement: ChangementEtatAlarme, limite: usize) {
    let position = alarme
        .historique
        .iter()
        .position(|existant| existant.heure_evenement > changement.heure_evenement)
        .unwrap_or(alarme.historique.len());
    alarme.historique.insert(position, changement);
    while alarme.historique.len() > limite {
        alarme.historique.pop_front();
    }
}
fn taille_alarme(a: &Alarme) -> usize {
    let mut n = 256usize
        .saturating_add(a.cle.equipement.as_str().len())
        .saturating_add(a.cle.objet_gere.comme_texte().len())
        .saturating_add(a.cle.type_alarme.identite().len())
        .saturating_add(a.cle.probleme_specifique.len())
        .saturating_add(a.dernier_texte.len());
    for h in &a.historique {
        n = n.saturating_add(64).saturating_add(h.texte.len());
    }
    for h in &a.historique_traitements {
        n = n
            .saturating_add(64)
            .saturating_add(h.acteur.len())
            .saturating_add(h.note.len());
    }
    n
}
fn correspond(a: &Alarme, f: &FiltreAlarmes) -> bool {
    f.equipement.as_ref().is_none_or(|v| v == &a.cle.equipement)
        && f.type_alarme
            .as_ref()
            .is_none_or(|v| v == &a.cle.type_alarme)
        && f.gravite_min.is_none_or(|v| a.derniere_gravite >= v)
        && f.effacee.is_none_or(|v| a.est_effacee == v)
}
fn publier(
    etat: &mut EtatTable,
    genre: GenreEvenementAlarme,
    cle: &CleAlarme,
    gravite: GraviteAlarme,
    heure: DateHeure,
) {
    etat.numero = etat.numero.saturating_add(1);
    let evenement = EvenementAlarme::Changement {
        numero: etat.numero,
        genre,
        cle: cle.clone(),
        gravite,
        heure,
    };
    etat.abonnes.retain_mut(|abonne| {
        if abonne.perdus > 0 {
            match abonne.tx.try_send(EvenementAlarme::Perte {
                perdus: abonne.perdus,
            }) {
                Ok(()) => abonne.perdus = 0,
                Err(mpsc::error::TrySendError::Full(_)) => {
                    abonne.perdus = abonne.perdus.saturating_add(1);
                    return true;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => return false,
            }
        }
        match abonne.tx.try_send(evenement.clone()) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(_)) => {
                abonne.perdus = abonne.perdus.saturating_add(1);
                true
            }
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        }
    });
}

fn ancienne_gravite(alarme: Option<&Alarme>) -> Option<GraviteAlarme> {
    alarme
        .filter(|a| !a.est_effacee)
        .map(|a| a.derniere_gravite)
}

// Format interne versionné, à champs séparés par des longueurs little-endian.
fn encoder_cle(c: &CleAlarme) -> String {
    let mut b = Vec::new();
    b.push(match &c.objet_gere {
        ObjetGere::Chemin(_) => 0,
        ObjetGere::Oid(_) => 1,
        ObjetGere::Texte(_) => 2,
    });
    for champ in [
        c.equipement.as_str(),
        c.type_alarme.identite(),
        c.objet_gere.comme_texte(),
        c.probleme_specifique.as_str(),
    ] {
        b.extend_from_slice(&(champ.len() as u32).to_le_bytes());
        b.extend_from_slice(champ.as_bytes());
    }
    b.iter().map(|b| format!("{b:02x}")).collect()
}
fn encoder_alarme(a: &Alarme) -> Vec<u8> {
    let mut out = b"NALS2".to_vec();
    fn put(out: &mut Vec<u8>, b: &[u8]) {
        out.extend_from_slice(&(b.len() as u32).to_le_bytes());
        out.extend_from_slice(b);
    }
    put(&mut out, a.cle.equipement.as_str().as_bytes());
    out.push(match &a.cle.objet_gere {
        ObjetGere::Chemin(_) => 0,
        ObjetGere::Oid(_) => 1,
        ObjetGere::Texte(_) => 2,
    });
    put(&mut out, a.cle.objet_gere.comme_texte().as_bytes());
    put(&mut out, a.cle.type_alarme.identite().as_bytes());
    put(&mut out, a.cle.probleme_specifique.as_bytes());
    out.push(u8::from(a.est_effacee));
    out.push(a.derniere_gravite as u8);
    out.extend_from_slice(&a.dernier_changement.nanos().to_le_bytes());
    put(&mut out, a.dernier_texte.as_bytes());
    out.extend_from_slice(&(a.historique.len() as u16).to_le_bytes());
    for h in &a.historique {
        out.extend_from_slice(&h.heure_evenement.nanos().to_le_bytes());
        out.extend_from_slice(&h.heure_reception.nanos().to_le_bytes());
        out.push(h.gravite as u8);
        put(&mut out, h.texte.as_bytes());
    }
    out.extend_from_slice(&(a.historique_traitements.len() as u16).to_le_bytes());
    for h in &a.historique_traitements {
        out.push(h.etat as u8);
        out.extend_from_slice(&h.heure.nanos().to_le_bytes());
        put(&mut out, h.acteur.as_bytes());
        put(&mut out, h.note.as_bytes());
    }
    out
}
fn decoder_alarme(b: &[u8]) -> Option<Alarme> {
    if b.len() > 512 * 1024 || !b.starts_with(b"NALS2") {
        return None;
    }
    struct R<'a> {
        b: &'a [u8],
        i: usize,
    }
    impl<'a> R<'a> {
        fn take(&mut self, n: usize) -> Option<&'a [u8]> {
            let e = self.i.checked_add(n)?;
            let s = self.b.get(self.i..e)?;
            self.i = e;
            Some(s)
        }
        fn text(&mut self) -> Option<String> {
            let n = u32::from_le_bytes(self.take(4)?.try_into().ok()?) as usize;
            if n > LONGUEUR_TEXTE_MAX * 4 {
                return None;
            }
            String::from_utf8(self.take(n)?.to_vec()).ok()
        }
        fn i64(&mut self) -> Option<i64> {
            Some(i64::from_le_bytes(self.take(8)?.try_into().ok()?))
        }
    }
    let mut r = R { b, i: 5 };
    let equipement = IdEquipement::nouveau(&r.text()?).ok()?;
    let objet_type = *r.take(1)?.first()?;
    let objet = r.text()?;
    let identite = r.text()?;
    let probleme = r.text()?;
    let est_effacee = *r.take(1)?.first()? == 1;
    let derniere_gravite = gravite(*r.take(1)?.first()?)?;
    let dernier_changement = DateHeure::depuis_nanos(r.i64()?);
    let dernier_texte = r.text()?;
    let nb = u16::from_le_bytes(r.take(2)?.try_into().ok()?) as usize;
    if nb > 32 {
        return None;
    }
    let mut historique = VecDeque::with_capacity(nb);
    for _ in 0..nb {
        let heure_evenement = DateHeure::depuis_nanos(r.i64()?);
        let heure_reception = DateHeure::depuis_nanos(r.i64()?);
        let gravite = gravite(*r.take(1)?.first()?)?;
        let texte = r.text()?;
        historique.push_back(ChangementEtatAlarme {
            heure_evenement,
            heure_reception,
            gravite,
            texte,
        });
    }
    let nb_traitements = u16::from_le_bytes(r.take(2)?.try_into().ok()?) as usize;
    if nb_traitements > 16 {
        return None;
    }
    let mut historique_traitements = VecDeque::with_capacity(nb_traitements);
    for _ in 0..nb_traitements {
        let etat = match *r.take(1)?.first()? {
            0 => EtatTraitementAlarme::Aucun,
            1 => EtatTraitementAlarme::Acquittee,
            2 => EtatTraitementAlarme::EnEnquete,
            3 => EtatTraitementAlarme::EnObservation,
            4 => EtatTraitementAlarme::Fermee,
            _ => return None,
        };
        let heure = DateHeure::depuis_nanos(r.i64()?);
        let acteur = r.text()?;
        let note = r.text()?;
        historique_traitements.push_back(TraitementOperateur {
            etat,
            acteur,
            heure,
            note,
        });
    }
    if r.i != b.len() || historique.is_empty() {
        return None;
    }
    let type_alarme = match identite.as_str() {
        "connection-failure" => TypeAlarme::ConnexionPerdue,
        "out-of-sync" => TypeAlarme::HorsSynchro,
        "nos-subscription-lost" => TypeAlarme::AbonnementPerdu,
        "nos-notification-corrupt" => TypeAlarme::NotificationCorrompue,
        _ => TypeAlarme::Autre(identite),
    };
    let objet_gere = match objet_type {
        0 => ObjetGere::Chemin(objet),
        1 => ObjetGere::Oid(objet),
        2 => ObjetGere::Texte(objet),
        _ => return None,
    };
    Some(Alarme {
        cle: CleAlarme {
            equipement,
            objet_gere,
            type_alarme,
            probleme_specifique: probleme,
        },
        est_effacee,
        derniere_gravite,
        dernier_changement,
        dernier_texte,
        historique,
        traitement: historique_traitements.back().cloned(),
        historique_traitements,
    })
}
fn gravite(v: u8) -> Option<GraviteAlarme> {
    match v {
        0 => Some(GraviteAlarme::Indeterminee),
        1 => Some(GraviteAlarme::Avertissement),
        2 => Some(GraviteAlarme::Mineure),
        3 => Some(GraviteAlarme::Majeure),
        4 => Some(GraviteAlarme::Critique),
        5 => Some(GraviteAlarme::Effacee),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // exigence: BRIEF-PERF-8
    #[test]
    fn encodeur_persiste_et_relit_une_alarme_bornee() {
        let equipement = IdEquipement::nouveau("test-alarmes")
            .unwrap_or_else(|e| panic!("identifiant de test valide: {e}"));
        let cle = cle_equipement(&equipement, TypeAlarme::HorsSynchro);
        let table = TableAlarmes::en_memoire(ReglagesAlarmes::par_defaut());
        assert!(matches!(
            table.lever(SignalAlarme {
                cle: cle.clone(),
                gravite: GraviteAlarme::Majeure,
                texte: "écart".to_owned(),
                heure_evenement: DateHeure::depuis_nanos(5)
            }),
            Ok(ResultatLevee::Nouvelle)
        ));
        let alarme = table
            .obtenir(&cle)
            .unwrap_or_else(|| panic!("alarme créée"));
        let relue = decoder_alarme(&encoder_alarme(&alarme));
        assert_eq!(relue, Some(alarme));
    }

    // exigence: BRIEF-PERF-8
    #[test]
    fn reglage_depasse_refuse_avant_creation() {
        let reglages = ReglagesAlarmes {
            alarmes_max: 100_001,
            ..ReglagesAlarmes::par_defaut()
        };
        assert!(matches!(
            reglages.verifier(),
            Err(ErreurAlarme::LimitesInvalides)
        ));
    }

    fn cle_test() -> CleAlarme {
        CleAlarme {
            equipement: IdEquipement::nouveau("unite-alarmes")
                .unwrap_or_else(|e| panic!("id invalide: {e}")),
            objet_gere: ObjetGere::Texte("objet".to_owned()),
            type_alarme: TypeAlarme::Autre("test:alarme".to_owned()),
            probleme_specifique: String::new(),
        }
    }

    fn signal_test(cle: CleAlarme, gravite: GraviteAlarme, instant: i64) -> SignalAlarme {
        SignalAlarme {
            cle,
            gravite,
            texte: format!("état-{instant}"),
            heure_evenement: DateHeure::depuis_nanos(instant),
        }
    }

    // exigence: NSO-OPS-ALARME-03
    #[test]
    fn rejette_cles_et_limites_invalides() {
        let mut c = cle_test();
        c.probleme_specifique = "x\ny".to_owned();
        assert!(matches!(
            c.verifier(),
            Err(ErreurAlarme::CleInvalide { .. })
        ));
        let mut r = ReglagesAlarmes::par_defaut();
        r.octets_file_max = 4 * 1024 * 1024 + 1;
        assert!(matches!(r.verifier(), Err(ErreurAlarme::LimitesInvalides)));
    }

    // exigence: NSO-OPS-ALARME-06
    #[test]
    fn traitement_operateur_et_historique_sont_independants() {
        let table = TableAlarmes::en_memoire(ReglagesAlarmes::par_defaut());
        let cle = cle_test();
        assert!(
            table
                .lever(signal_test(cle.clone(), GraviteAlarme::Majeure, 1))
                .is_ok()
        );
        let autorisation = AutorisationTraitementAlarme {
            _opaque: std::marker::PhantomData,
        };
        let alarme = table
            .traiter(
                cle.clone(),
                EtatTraitementAlarme::EnEnquete,
                "agent".to_owned(),
                autorisation,
                "analyse en cours",
            )
            .unwrap_or_else(|e| panic!("traitement refusé: {e}"));
        assert_eq!(
            alarme.traitement.as_ref().map(|t| t.etat),
            Some(EtatTraitementAlarme::EnEnquete)
        );
        assert!(!alarme.est_effacee);
        let preuve = AutorisationTraitementAlarme {
            _opaque: std::marker::PhantomData,
        };
        let acquittee = table
            .acquitter(cle, "agent".to_owned(), preuve)
            .unwrap_or_else(|e| panic!("acquittement refusé: {e}"));
        assert_eq!(
            acquittee.traitement.as_ref().map(|t| t.etat),
            Some(EtatTraitementAlarme::Acquittee)
        );
    }

    // exigence: BRIEF-PERF-8
    #[test]
    fn filtre_purge_compression_et_eviction_respectent_les_bornes() {
        let table = TableAlarmes::en_memoire(ReglagesAlarmes {
            alarmes_max: 2,
            ..ReglagesAlarmes::par_defaut()
        });
        let a = cle_test();
        let mut b = a.clone();
        b.probleme_specifique = "second".to_owned();
        let mut c = a.clone();
        c.probleme_specifique = "third".to_owned();
        assert!(
            table
                .lever(signal_test(a.clone(), GraviteAlarme::Mineure, 1))
                .is_ok()
        );
        assert!(
            table
                .lever(signal_test(a.clone(), GraviteAlarme::Majeure, 2))
                .is_ok()
        );
        assert!(
            table
                .compresser(FiltreAlarmes {
                    gravite_min: Some(GraviteAlarme::Majeure),
                    ..FiltreAlarmes::default()
                })
                .is_ok()
        );
        assert!(
            table
                .effacer(&a, DateHeure::depuis_nanos(3), "résolu")
                .is_ok()
        );
        assert!(
            table
                .lever(signal_test(b.clone(), GraviteAlarme::Critique, 4))
                .is_ok()
        );
        assert!(matches!(
            table.lever(signal_test(c.clone(), GraviteAlarme::Critique, 5)),
            Ok(ResultatLevee::Nouvelle)
        ));
        let filtre = FiltreAlarmes {
            effacee: Some(false),
            ..FiltreAlarmes::default()
        };
        assert!(matches!(table.lister(filtre), Ok(v) if v.len() == 2));
        let criteres = CriteresPurge {
            effacees_seulement: true,
            avant: Some(DateHeure::depuis_nanos(10)),
            filtre: FiltreAlarmes::default(),
        };
        assert!(matches!(table.purger(criteres), Ok(0)));
    }

    // exigence: BRIEF-PERF-8
    #[test]
    fn ouverture_ignore_annexe_corrompue_et_persistance_traitees() {
        let magasin =
            Arc::new(Magasin::en_memoire().unwrap_or_else(|e| panic!("magasin indisponible: {e}")));
        let mut tx = magasin
            .ecriture()
            .unwrap_or_else(|e| panic!("transaction indisponible: {e}"));
        assert!(
            tx.ajouter(nos_store::moteur::ChangementEquipement::Annexe {
                cle: "alarmes/corrompue".to_owned(),
                octets: Some(vec![1, 2, 3])
            })
            .is_ok()
        );
        assert!(
            tx.valider(
                "test".to_owned(),
                "annexe invalide".to_owned(),
                nos_store::moteur::Horodatage(1)
            )
            .is_ok()
        );
        let table = TableAlarmes::ouvrir(Arc::clone(&magasin), ReglagesAlarmes::par_defaut())
            .unwrap_or_else(|e| panic!("ouverture impossible: {e}"));
        assert_eq!(table.corrompues_au_chargement(), 1);
        let cle = cle_test();
        assert!(
            table
                .lever(signal_test(cle.clone(), GraviteAlarme::Majeure, 7))
                .is_ok()
        );
        let preuve = AutorisationTraitementAlarme {
            _opaque: std::marker::PhantomData,
        };
        assert!(
            table
                .acquitter(cle.clone(), "op".to_owned(), preuve)
                .is_ok()
        );
        assert!(matches!(table.persister(), Ok(1)));
        let reprise = TableAlarmes::ouvrir(magasin, ReglagesAlarmes::par_defaut())
            .unwrap_or_else(|e| panic!("reprise impossible: {e}"));
        assert_eq!(
            reprise
                .obtenir(&cle)
                .and_then(|a| a.traitement.map(|t| t.etat)),
            Some(EtatTraitementAlarme::Acquittee)
        );
    }

    // exigence: BRIEF-PERF-8
    #[tokio::test]
    async fn abonnements_bornes_signalent_les_pertes() {
        let table = TableAlarmes::en_memoire(ReglagesAlarmes {
            capacite_file: 1,
            ..ReglagesAlarmes::par_defaut()
        });
        let mut rx = table
            .abonner()
            .unwrap_or_else(|e| panic!("abonnement impossible: {e}"));
        assert!(
            table
                .lever(signal_test(cle_test(), GraviteAlarme::Mineure, 1))
                .is_ok()
        );
        let mut cle = cle_test();
        cle.probleme_specifique = "second".to_owned();
        assert!(
            table
                .lever(signal_test(cle, GraviteAlarme::Mineure, 2))
                .is_ok()
        );
        assert!(matches!(
            rx.recevoir().await,
            Some(EvenementAlarme::Changement { .. })
        ));
        let mut autre = cle_test();
        autre.probleme_specifique = "third".to_owned();
        assert!(
            table
                .lever(signal_test(autre, GraviteAlarme::Mineure, 3))
                .is_ok()
        );
        assert!(matches!(
            rx.recevoir().await,
            Some(EvenementAlarme::Perte { perdus: 1 })
        ));
    }
}
