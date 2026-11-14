//! Pont gRPC vers l'API Python, dans un processus séparé (contrat de WP601, corps de WP612).
//!
//! Le code Python des paquets tourne dans un **processus séparé** relié au serveur par gRPC
//! (`BRIEF-PROD-1`) : si Python plante, le serveur ne plante pas. Le protocole est
//! `crates/nos-compat/proto/pont_python.proto` (`package nos.pont.v1;`, 20 RPC) ; la compilation par
//! `tonic-build` est branchée par WP612.
//!
//! # Principes fixés
//!
//! - **Le processus Python est le client.** Le serveur écoute sur une **socket Unix** (une par VM,
//!   nom court `<n>.sock`, dans un sous-répertoire du répertoire d'état en `0700` créé par
//!   `DirBuilder` avec `mode(0o700)`). **Aucun port réseau** n'est ouvert et aucune option n'en ouvre.
//! - **Un jeton aléatoire de 256 bits par lancement de VM** (lu dans `/dev/urandom`, écrit en 64
//!   caractères hexadécimaux), passé par la variable d'environnement `NOS_PONT_JETON` et exigé dans la
//!   métadonnée gRPC `nos-jeton` de **chaque** appel, comparé en temps constant. Un jeton n'est valable
//!   que pour le lancement qui l'a produit. Il n'apparaît jamais dans un journal, une erreur, une trace
//!   ou un `Debug` (`BRIEF-SEC-1`, `BRIEF-SEC-5`).
//! - **Commande de lancement** : `python3 -s -B -c "import ncs.application as a;
//!   a._demarrer_vm()"` (pas de `-I` : le mode isolé ignorerait `PYTHONPATH`), avec un environnement
//!   **vidé** puis rempli de `PYTHONPATH`, `NOS_PONT_ADRESSE`, `NOS_PONT_JETON`, `NOS_VM_NOM`,
//!   `LANG` et `PATH` minimal ; dossier courant : un dossier vide du répertoire d'état ; propre groupe de
//!   processus. [`DefinitionVm::commande`] remplace cette commande (tests de WP612T).
//! - **Séquence** : `Bonjour` (version du protocole, nom de VM, paquets) → `EnregistrerPoint` →
//!   `EtatComposant` → flux bidirectionnel `Rappels`. Par ce flux le serveur envoie `create`,
//!   `pre_modification`, `post_modification`, `arreter` et reçoit les réponses ; les appels de la VM
//!   vers le serveur (sessions, transactions, lecture, écriture, schéma, template, journal) sont des
//!   RPC unaires qui citent l'**identifiant de transaction du `create` en cours** : tout autre
//!   identifiant est refusé.
//! - **Limites** : message 16 Mio au plus ([`VERSION_PROTOCOLE`] 1) ; 8 rappels simultanés par VM ;
//!   ligne de journal de 8 Kio ; aucune allocation de la taille annoncée par un message avant de
//!   l'avoir bornée. Tout message est une donnée externe : jamais de `panic!`.
//! - **Panne** : exception, `exit`, signal, boucle sans fin, mémoire, sortie inondée, message mal
//!   formé, coupure du flux : la demande en cours reçoit une erreur typée (`ExceptionPython`,
//!   `VmMorte`, `DelaiDepasse`, `ProtocolePont`), la VM est relancée avec une attente croissante
//!   (1 s doublée, plafond 60 s) et passe en [`StatutVm::EnEchec`] après 5 échecs de démarrage.
//!
//! ```no_run
//! use nos_compat::python_pont::{ConfigPont, DefinitionVm, PontPython};
//! use nos_compat::meta_paquet::ModeleRappel;
//!
//! # async fn exemple() -> Result<(), nos_compat::erreurs::ErreurCompat> {
//! let pont = PontPython::demarrer(ConfigPont::default()).await?;
//! let vm = DefinitionVm {
//!     nom: "l3vpn".to_owned(),
//!     paquets: vec!["l3vpn".to_owned()],
//!     python_path: Vec::new(),
//!     modele_rappel: ModeleRappel::Threading,
//!     composants: Vec::new(),
//!     commande: None,
//! };
//! let id = pont.lancer_vm(vm).await?;
//! println!("{} VM", pont.etat_vms().len());
//! pont.arreter_vm(&id).await?;
//! # Ok(()) }
//! ```

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use nos_services::servicepoint::RappelServiceExterne;

use crate::erreurs::ErreurCompat;
use crate::meta_paquet::ModeleRappel;

/// Version du protocole du pont (`Bonjour`) : l'entier `1`. Une autre version est refusée
/// (`VersionProtocole`).
pub const VERSION_PROTOCOLE: u32 = 1;

/// Nom de la métadonnée gRPC qui porte le jeton.
pub const METADONNEE_JETON: &str = "nos-jeton";

/// Taille maximale d'un message gRPC : 16 Mio (réglable dans [`ConfigPont`]).
pub const TAILLE_MAX_MESSAGE: usize = 16 * 1024 * 1024;

/// Longueur maximale d'un chemin de socket Unix (limite des systèmes : 108 octets, terminateur compris).
pub const LONGUEUR_SOCKET_MAX: usize = 107;

/// Identifiant d'une VM : son nom (`vm-name`, ou le nom du paquet). Unique dans un pont.
///
/// ```
/// use nos_compat::python_pont::IdVm;
///
/// let id = IdVm::nouveau("l3vpn");
/// assert_eq!(id.nom(), "l3vpn");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IdVm(String);

impl IdVm {
    /// Construit l'identifiant d'une VM. Fonction écrite.
    pub fn nouveau(nom: &str) -> IdVm {
        IdVm(nom.to_owned())
    }

    /// Le nom de la VM. Fonction écrite.
    pub fn nom(&self) -> &str {
        &self.0
    }
}

/// Un composant Python à démarrer dans une VM (`NSO-PYAPI-VM-04`).
///
/// ```
/// use nos_compat::python_pont::ComposantPython;
///
/// let c = ComposantPython {
///     paquet: "l3vpn".to_owned(),
///     composant: "main".to_owned(),
///     classe: "l3vpn.main.Main".to_owned(),
///     phase_demarrage: None,
/// };
/// assert_eq!(c.classe, "l3vpn.main.Main");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComposantPython {
    /// Paquet qui déclare le composant.
    pub paquet: String,
    /// Nom du composant dans le paquet.
    pub composant: String,
    /// Classe, en notation pointée (`module.Classe`).
    pub classe: String,
    /// Phase de démarrage (`start-phase`), si donnée.
    pub phase_demarrage: Option<String>,
}

/// Description d'une VM à lancer : ce que `Chargeur::definitions_vm` rend et ce que le serveur remet
/// à [`PontPython::lancer_vm`]. Le chargeur ne dépend pas de la supervision.
///
/// ```
/// use nos_compat::meta_paquet::ModeleRappel;
/// use nos_compat::python_pont::DefinitionVm;
///
/// let d = DefinitionVm {
///     nom: "vm1".to_owned(),
///     paquets: vec!["p".to_owned()],
///     python_path: Vec::new(),
///     modele_rappel: ModeleRappel::Threading,
///     composants: Vec::new(),
///     commande: None,
/// };
/// assert!(d.commande.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefinitionVm {
    /// Nom de la VM (`vm-name`, ou le nom du paquet).
    pub nom: String,
    /// Les paquets qui tournent dans cette VM, triés.
    pub paquets: Vec<String>,
    /// Chemin de modules (`PYTHONPATH`) : dossier `python/` de chaque paquet de la VM, puis ceux des
    /// paquets requis qui en ont un (`NSO-PYAPI-VM-02`).
    pub python_path: Vec<PathBuf>,
    /// Modèle de rappel demandé. `Multiprocessing` est accepté mais la VM tourne en `Threading`, avec
    /// un avertissement dans le journal (`NSO-PYAPI-VM-05`).
    pub modele_rappel: ModeleRappel,
    /// Composants Python à démarrer.
    pub composants: Vec<ComposantPython>,
    /// Remplace la commande de lancement par défaut (premier élément : le programme). Sert aux tests
    /// de WP612T ; `None` en production.
    pub commande: Option<Vec<String>>,
}

/// Réglages du pont (délais, relance, limites). `Default` donne les valeurs du contrat ; chaque test
/// fixe ses propres délais.
///
/// Défauts des quatre délais de NSO : connexion 10 s, nouvelle session 30 s, requête 120 s, action
/// 240 s : valeurs **proposées**, à aligner sur compatibility target par l'observation (étiquette `interop`).
///
/// ```
/// use std::time::Duration;
/// use nos_compat::python_pont::ConfigPont;
///
/// let c = ConfigPont::default();
/// assert_eq!(c.delai_arret, Duration::from_secs(1));
/// assert_eq!(c.rappels_simultanes_max, 8);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigPont {
    /// Répertoire d'état : le pont y crée son sous-répertoire `0700` (sockets) et le dossier courant
    /// vide des VM. Doit être inscriptible, sinon `VmDemarrage` qui le nomme.
    pub repertoire_etat: PathBuf,
    /// Programme Python par défaut (`python3`).
    pub programme_python: String,
    /// Version de NSO émulée, exposée à Python (`__nos_compat__`) ; défaut `6.1.21`.
    pub version_ncs_emulee: String,
    /// Attente maximale du `Bonjour` après le lancement (défaut 10 s ; `new-session`... voir plus bas).
    pub delai_connexion: Duration,
    /// Délai de `OuvrirSession` (défaut 30 s) : `new-session-timeout` de NSO.
    pub delai_nouvelle_session: Duration,
    /// Délai d'un appel de lecture, d'écriture ou d'un `create` (défaut 120 s) : `query-timeout`.
    pub delai_requete: Duration,
    /// Délai d'une action (défaut 240 s) : `action-timeout`. Aucune action en J6.
    pub delai_action: Duration,
    /// Attente de la fin d'une VM après `arreter`, avant de tuer son groupe (défaut 1 s,
    /// `NSO-PYAPI-DELAI-04`).
    pub delai_arret: Duration,
    /// Première attente avant une relance (défaut 1 s).
    pub attente_relance_initiale: Duration,
    /// Plafond de l'attente de relance, qui double à chaque échec (défaut 60 s).
    pub attente_relance_max: Duration,
    /// Échecs de démarrage de suite avant le statut `EnEchec` (défaut 5).
    pub echecs_avant_en_echec: u32,
    /// Limite de mémoire par VM, en Mio (`None` : aucune). Défaut `None`.
    pub memoire_max_mio: Option<u64>,
    /// Rappels simultanés au plus par VM (défaut 8).
    pub rappels_simultanes_max: u32,
    /// Taille maximale d'un message gRPC (défaut [`TAILLE_MAX_MESSAGE`]).
    pub taille_max_message: usize,
    /// Taille maximale d'une ligne de journal en octets (défaut 8 Kio) ; le reste est tronqué et
    /// marqué.
    pub taille_max_ligne_journal: usize,
    /// Lignes de journal acceptées par seconde et par VM (défaut 1 000) ; le surplus est compté et
    /// jeté.
    pub debit_journal_max: u32,
}

impl Default for ConfigPont {
    /// Valeurs du contrat (voir la documentation du type). Fonction écrite.
    fn default() -> ConfigPont {
        ConfigPont {
            repertoire_etat: PathBuf::from("nos-etat"),
            programme_python: "python3".to_owned(),
            version_ncs_emulee: "6.1.21".to_owned(),
            delai_connexion: Duration::from_secs(10),
            delai_nouvelle_session: Duration::from_secs(30),
            delai_requete: Duration::from_secs(120),
            delai_action: Duration::from_secs(240),
            delai_arret: Duration::from_secs(1),
            attente_relance_initiale: Duration::from_secs(1),
            attente_relance_max: Duration::from_secs(60),
            echecs_avant_en_echec: 5,
            memoire_max_mio: None,
            rappels_simultanes_max: 8,
            taille_max_message: TAILLE_MAX_MESSAGE,
            taille_max_ligne_journal: 8 * 1024,
            debit_journal_max: 1000,
        }
    }
}

/// Statut d'une VM (`show python-vm status`, `NSO-PYAPI-VM-08`).
///
/// ```
/// use nos_compat::python_pont::StatutVm;
///
/// assert_eq!(StatutVm::EnEchec.texte(), "en-echec");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StatutVm {
    /// Processus lancé, `Bonjour` pas encore reçu (ou relance en attente).
    Demarrage,
    /// `Bonjour` reçu et flux `Rappels` ouvert.
    Prete,
    /// Arrêtée sur demande.
    Arretee,
    /// Trop d'échecs de démarrage de suite : plus de relance automatique.
    EnEchec,
}

impl StatutVm {
    /// Texte stable utilisé par `python etat` : `demarrage`, `prete`, `arretee`, `en-echec`.
    /// Fonction écrite (table pure).
    ///
    /// ```
    /// assert_eq!(nos_compat::python_pont::StatutVm::Prete.texte(), "prete");
    /// ```
    pub fn texte(self) -> &'static str {
        match self {
            StatutVm::Demarrage => "demarrage",
            StatutVm::Prete => "prete",
            StatutVm::Arretee => "arretee",
            StatutVm::EnEchec => "en-echec",
        }
    }
}

/// Statut d'un composant dans une VM (`EtatComposant`).
///
/// ```
/// assert_eq!(nos_compat::python_pont::StatutComposantVm::Demarre.texte(), "actif");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StatutComposantVm {
    /// `setup()` terminé sans erreur.
    Demarre,
    /// `setup()` a levé une exception (`teardown()` a été appelé).
    EnEchec,
    /// Arrêté (`teardown()` terminé).
    Arrete,
}

impl StatutComposantVm {
    /// Texte stable : `actif`, `erreur`, `arrete`. Fonction écrite.
    pub fn texte(self) -> &'static str {
        match self {
            StatutComposantVm::Demarre => "actif",
            StatutComposantVm::EnEchec => "erreur",
            StatutComposantVm::Arrete => "arrete",
        }
    }
}

/// Dernière erreur d'une VM ou d'un composant : classe, message, trace (jamais de jeton).
///
/// ```
/// use nos_compat::python_pont::ErreurVm;
///
/// let e = ErreurVm { classe: "KeyError".to_owned(), message: "x".to_owned(), trace: String::new() };
/// assert_eq!(e.classe, "KeyError");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErreurVm {
    /// Classe de l'exception, ou type d'incident du pont (`VmMorte`, `DelaiDepasse`).
    pub classe: String,
    /// Message ou détail.
    pub message: String,
    /// Trace Python (peut être vide).
    pub trace: String,
}

/// État d'un composant d'une VM, tel que la VM l'a signalé.
///
/// ```
/// use nos_compat::python_pont::{EtatComposantVm, StatutComposantVm};
///
/// let e = EtatComposantVm {
///     paquet: "l3vpn".to_owned(),
///     composant: "main".to_owned(),
///     classe: "l3vpn.main.Main".to_owned(),
///     statut: StatutComposantVm::Demarre,
///     erreur: None,
/// };
/// assert!(e.erreur.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EtatComposantVm {
    /// Paquet.
    pub paquet: String,
    /// Composant.
    pub composant: String,
    /// Classe Python.
    pub classe: String,
    /// Statut.
    pub statut: StatutComposantVm,
    /// Erreur de `setup()`, si le composant est en échec.
    pub erreur: Option<ErreurVm>,
}

/// État d'une VM : tout ce que `python etat` affiche. **Jamais** le jeton ni l'adresse de la socket.
///
/// ```
/// use nos_compat::python_pont::{EtatVm, IdVm, StatutVm};
///
/// let e = EtatVm {
///     id: IdVm::nouveau("vm1"),
///     paquets: vec!["p".to_owned()],
///     statut: StatutVm::Prete,
///     relances: 0,
///     derniere_erreur: None,
///     composants: Vec::new(),
/// };
/// assert_eq!(e.statut, StatutVm::Prete);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EtatVm {
    /// Identifiant (nom) de la VM.
    pub id: IdVm,
    /// Paquets de la VM, triés.
    pub paquets: Vec<String>,
    /// Statut.
    pub statut: StatutVm,
    /// Nombre de relances depuis `lancer_vm`.
    pub relances: u32,
    /// Dernière erreur de la VM (exception, mort, délai, protocole).
    pub derniere_erreur: Option<ErreurVm>,
    /// Composants et leur statut, dans l'ordre de `DefinitionVm::composants`.
    pub composants: Vec<EtatComposantVm>,
}

/// Un point de service enregistré par une VM (`EnregistrerPoint`) : ce que WP618 lit pour
/// l'enregistrer dans le registre de M7.
///
/// ```
/// use nos_compat::python_pont::{IdVm, PointEnregistre};
///
/// let p = PointEnregistre {
///     point: "l3vpn-servicepoint".to_owned(),
///     vm: IdVm::nouveau("vm1"),
///     classe: "l3vpn.main.Vpn".to_owned(),
///     pre_modification: false,
///     post_modification: false,
/// };
/// assert!(!p.pre_modification);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PointEnregistre {
    /// Nom du point de service.
    pub point: String,
    /// VM qui le sert.
    pub vm: IdVm,
    /// Classe Python enregistrée.
    pub classe: String,
    /// `pre_modification` enregistré.
    pub pre_modification: bool,
    /// `post_modification` enregistré.
    pub post_modification: bool,
}

/// Compteurs du pont, pour les métriques de WP618.
///
/// ```
/// assert_eq!(nos_compat::python_pont::CompteursPont::default().relances, 0);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CompteursPont {
    /// Lancements de processus.
    pub lancements: u64,
    /// Relances après une panne.
    pub relances: u64,
    /// Rappels envoyés aux VM.
    pub rappels: u64,
    /// Rappels terminés en erreur (exception, mort, délai, protocole).
    pub rappels_en_erreur: u64,
    /// Délais dépassés.
    pub delais_depasses: u64,
    /// Somme des durées des rappels, en millisecondes.
    pub duree_rappels_ms: u64,
}

/// Politique de relance d'une VM : attente croissante et nombre d'échecs. Tout ce qui est pur est ici,
/// pour être testé sans processus.
///
/// ```
/// use std::time::Duration;
/// use nos_compat::python_pont::Superviseur;
///
/// let s = Superviseur::nouveau(Duration::from_secs(1), Duration::from_secs(60), 5);
/// assert_eq!(s.echecs_max(), 5);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Superviseur {
    initiale: Duration,
    plafond: Duration,
    echecs_max: u32,
}

impl Superviseur {
    /// Construit la politique. Fonction écrite.
    pub fn nouveau(initiale: Duration, plafond: Duration, echecs_max: u32) -> Superviseur {
        Superviseur {
            initiale,
            plafond,
            echecs_max,
        }
    }

    /// Nombre d'échecs de suite avant `EnEchec`. Fonction écrite.
    pub fn echecs_max(&self) -> u32 {
        self.echecs_max
    }

    /// Attente avant la relance qui suit le `n`-ième échec de suite (`n` à partir de 1) : `initiale`
    /// doublée à chaque échec, plafonnée, sans débordement.
    ///
    /// ```no_run
    /// # use std::time::Duration;
    /// # fn exemple(s: &nos_compat::python_pont::Superviseur) {
    /// assert_eq!(s.attente_relance(1), Duration::from_secs(1));
    /// assert_eq!(s.attente_relance(3), Duration::from_secs(4));
    /// # }
    /// ```
    pub fn attente_relance(&self, echecs: u32) -> Duration {
        let _ = (self.initiale, self.plafond, echecs);
        unimplemented!("WP612")
    }

    /// Le statut qui suit le `n`-ième échec de démarrage de suite : `EnEchec` à partir de
    /// `echecs_max`, sinon `Demarrage` (relance en attente).
    ///
    /// ```no_run
    /// # fn exemple(s: &nos_compat::python_pont::Superviseur) {
    /// let _statut = s.statut_apres_echec(5);
    /// # }
    /// ```
    pub fn statut_apres_echec(&self, echecs: u32) -> StatutVm {
        let _ = echecs;
        unimplemented!("WP612")
    }
}

/// Le pont : lance, surveille, relance et arrête les VM Python, et dialogue avec elles par gRPC.
///
/// Abandonner le `PontPython` (`Drop`) arrête toutes les VM de son groupe de processus : aucun
/// processus orphelin, aucune demande pendante (chacune reçoit `PontArrete`).
///
/// ```no_run
/// use nos_compat::python_pont::{ConfigPont, PontPython};
///
/// # async fn exemple() -> Result<(), nos_compat::erreurs::ErreurCompat> {
/// let pont = PontPython::demarrer(ConfigPont::default()).await?;
/// assert!(pont.etat_vms().is_empty());
/// # Ok(()) }
/// ```
pub struct PontPython {
    config: ConfigPont,
}

impl PontPython {
    /// Démarre le pont : crée le sous-répertoire `0700` du répertoire d'état (`DirBuilder`,
    /// `mode(0o700)`, sans `unsafe`) et vérifie qu'il appartient à l'utilisateur du serveur. Ne lance
    /// aucune VM et n'ouvre aucune socket (une par VM, à `lancer_vm`).
    ///
    /// # Erreurs
    ///
    /// `Io` (répertoire d'état absent ou non inscriptible : le message le nomme), `PontArrete` jamais.
    ///
    /// ```no_run
    /// use nos_compat::python_pont::{ConfigPont, PontPython};
    ///
    /// # async fn exemple() -> Result<(), nos_compat::erreurs::ErreurCompat> {
    /// let _pont = PontPython::demarrer(ConfigPont::default()).await?;
    /// # Ok(()) }
    /// ```
    pub async fn demarrer(config: ConfigPont) -> Result<PontPython, ErreurCompat> {
        let _ = config;
        unimplemented!("WP612")
    }

    /// Les réglages du pont. Fonction écrite.
    ///
    /// ```no_run
    /// # fn exemple(p: &nos_compat::python_pont::PontPython) {
    /// let _arret = p.config().delai_arret;
    /// # }
    /// ```
    pub fn config(&self) -> &ConfigPont {
        &self.config
    }

    /// Lance une VM : jeton neuf, socket neuve, processus dans son propre groupe, puis **attend le
    /// `Bonjour`** au plus `delai_connexion`. Rend l'identifiant quand la VM a dit `Bonjour` (elle peut
    /// encore être `Demarrage` : le flux `Rappels` s'ouvre ensuite ; `etat_vms` le dit). Les relances
    /// suivantes sont faites par le pont seul.
    ///
    /// # Erreurs
    ///
    /// `VmDejaLancee`, `PontArrete`, `VmDemarrage` (commande introuvable, répertoire d'état inutilisable,
    /// pas de `Bonjour` dans le délai : le processus est tué et rien ne reste), `VersionProtocole`
    /// (version annoncée différente : VM arrêtée, aucune donnée servie).
    ///
    /// ```no_run
    /// # use nos_compat::python_pont::{DefinitionVm, PontPython};
    /// # async fn exemple(pont: &PontPython, definition: DefinitionVm) -> Result<(), nos_compat::erreurs::ErreurCompat> {
    /// let _id = pont.lancer_vm(definition).await?;
    /// # Ok(()) }
    /// ```
    pub async fn lancer_vm(&self, definition: DefinitionVm) -> Result<IdVm, ErreurCompat> {
        let _ = definition;
        unimplemented!("WP612")
    }

    /// Arrête une VM : `arreter` sur le flux `Rappels`, attente de `delai_arret`, puis arrêt du groupe
    /// de processus (enfants compris), socket supprimée. Les demandes en cours reçoivent `VmMorte`.
    ///
    /// # Erreurs
    ///
    /// `VmInconnue`, `PontArrete`.
    ///
    /// ```no_run
    /// # use nos_compat::python_pont::{IdVm, PontPython};
    /// # async fn exemple(pont: &PontPython, id: IdVm) -> Result<(), nos_compat::erreurs::ErreurCompat> {
    /// pont.arreter_vm(&id).await?;
    /// # Ok(()) }
    /// ```
    pub async fn arreter_vm(&self, id: &IdVm) -> Result<(), ErreurCompat> {
        let _ = id;
        unimplemented!("WP612")
    }

    /// Arrête toutes les VM puis le pont ; les appels suivants rendent `PontArrete`.
    ///
    /// ```no_run
    /// # async fn exemple(pont: &nos_compat::python_pont::PontPython) {
    /// pont.arreter().await;
    /// # }
    /// ```
    pub async fn arreter(&self) {
        unimplemented!("WP612")
    }

    /// Photographie de l'état de toutes les VM, triée par nom (`NSO-PYAPI-VM-08`). Fonction rapide, sans
    /// attente d'une VM.
    ///
    /// ```no_run
    /// # fn exemple(pont: &nos_compat::python_pont::PontPython) {
    /// for vm in pont.etat_vms() {
    ///     println!("{} {}", vm.id.nom(), vm.statut.texte());
    /// }
    /// # }
    /// ```
    pub fn etat_vms(&self) -> Vec<EtatVm> {
        unimplemented!("WP612")
    }

    /// Les points de service enregistrés par les VM, triés par nom de point.
    ///
    /// ```no_run
    /// # fn exemple(pont: &nos_compat::python_pont::PontPython) {
    /// let _points = pont.points_enregistres();
    /// # }
    /// ```
    pub fn points_enregistres(&self) -> Vec<PointEnregistre> {
        unimplemented!("WP612")
    }

    /// Les compteurs du pont (relances, rappels, délais).
    ///
    /// ```no_run
    /// # fn exemple(pont: &nos_compat::python_pont::PontPython) {
    /// let _c = pont.compteurs();
    /// # }
    /// ```
    pub fn compteurs(&self) -> CompteursPont {
        unimplemented!("WP612")
    }

    /// Le rappel externe d'un point de service, utilisable comme `Arc<dyn RappelServiceExterne>` et
    /// enregistrable par `RegistreServicePoint::enregistrer_rappel_externe`. Choisit la VM qui a
    /// enregistré `point` **à chaque appel** (une VM relancée est de nouveau servie). Pour un point
    /// qu'aucune VM n'a enregistré, l'objet est rendu quand même : son `creer` rend
    /// `ErreurRappelExterne::Absent` (`RappelAbsent`), sans rien envoyer à une VM.
    ///
    /// Un `create` : le pont alloue un identifiant de demande et de transaction, envoie la demande sur
    /// `Rappels` avec le délai de requête et le `traceparent`, relaie les appels de la VM vers
    /// `ContexteRappel::acces`, puis rend les propriétés ou une erreur typée. Jamais plus de
    /// `rappels_simultanes_max` demandes en vol par VM ; la réponse est toujours rattachée à **sa**
    /// demande.
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use nos_services::servicepoint::{RappelServiceExterne, RegistreServicePoint};
    /// # fn exemple(pont: &nos_compat::python_pont::PontPython, registre: &RegistreServicePoint) -> Result<(), nos_services::erreurs::ErreurService> {
    /// let rappel: Arc<dyn RappelServiceExterne> = pont.rappel_pour("l3vpn-servicepoint");
    /// registre.enregistrer_rappel_externe("l3vpn-servicepoint", rappel)?;
    /// # Ok(()) }
    /// ```
    pub fn rappel_pour(&self, point: &str) -> Arc<dyn RappelServiceExterne> {
        let _ = point;
        unimplemented!("WP612")
    }
}
