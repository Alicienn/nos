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
//! - **Commande de lancement** : **aucun shell**. Le pont lance directement `python3 -s -B -c
//!   "import ncs.application as a; a._demarrer_vm()"` avec `Command::env_clear()` puis **exactement six
//!   variables** : `PYTHONPATH`, `NOS_PONT_ADRESSE`, `NOS_PONT_JETON`, `NOS_VM_NOM`, `LANG` et `PATH`
//!   minimal (un `sh -c 'ulimit ...'` est exclu : `dash` exporte `PWD`). `PYTHONPATH` = les
//!   [`ConfigPont::chemins_python_pont`] (le dossier de `ncs` de WP602, puis ceux de `grpcio` et
//!   `protobuf`), **puis** les dossiers du paquet ([`DefinitionVm::python_path`]) : un paquet ne peut
//!   donc pas masquer `ncs`. `python3 -s` est **gardé** (pas de dossier utilisateur) ; les
//!   dépendances installées par `pip install --user` sont rendues par le **chemin explicite** dans
//!   `chemins_python_pont` (WP602 et WP612T le trouvent par
//!   `python3 -c "import site; print(site.getusersitepackages())"`). Pas de `-I` : le mode isolé
//!   ignorerait `PYTHONPATH`. Une entrée de `PYTHONPATH` qui contient `:`, un caractère nul ou qui
//!   n'est pas un chemin absolu est refusée (`VmDemarrage`). Dossier courant : un dossier vide du
//!   répertoire du pont ; propre groupe de processus (`Command::process_group(0)`).
//!   Limite de mémoire (facultative) : `prlimit --data=<octets> --` devant la commande, jamais
//!   `RLIMIT_AS` (grpcio réserve beaucoup d'adresses virtuelles et y échoue) ; la valeur minimale
//!   acceptée est [`MEMOIRE_MIN_MIO`], en dessous : `VmDemarrage`. [`DefinitionVm::commande`] remplace
//!   la commande (tests de WP612T).
//! - **Sortie de la VM** : `stdout` et `stderr` sont **lus** par deux tâches du pont (jamais un tube
//!   laissé sans lecteur : il bloquerait la VM), ligne par ligne, chaque ligne bornée à
//!   `taille_max_ligne_journal` et assainie, au plus `debit_journal_max` lignes par seconde (le surplus
//!   est compté et jeté), puis écrites dans le journal du serveur sous le composant
//!   `vm:<nom>:stdout|stderr`. Le **jeton est masqué** (remplacé par `***`) dans tout ce que le serveur
//!   journalise, y compris ces lignes. Côté Python, `_pont.py` (WP602) **retire** `NOS_PONT_JETON` de
//!   `os.environ` après l'avoir lu.
//! - **Pas de VM orpheline** : la VM sort d'elle-même quand son flux `Rappels` se ferme ou que son
//!   processus parent change (`os.getppid()` surveillé toutes les
//!   `periode_surveillance_parent` ; exigence de WP613 et WP615). Au démarrage, le serveur supprime
//!   les sockets périmées du dossier du pont et vérifie ce dossier (WP612). Voir la proposition, § 6.1.
//! - **Dossier du pont** : `<repertoire_etat>/`[`NOM_REPERTOIRE_PONT`], créé en `0700` ; refus
//!   (`PontRepertoireInvalide`) s'il existe avec d'autres droits, un autre propriétaire (comparé au
//!   propriétaire de `/proc/self`) ou comme lien symbolique.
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

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UnixListener;
use tokio::sync::{Semaphore, mpsc, oneshot};
use tonic::transport::Server;
use tonic::{Request, Response, Status};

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

/// Longueur maximale d'une ligne de journal de VM (8 Kio).
pub const TAILLE_MAX_LIGNE_JOURNAL: usize = 8 * 1024;

const DUREE_MAX_CONFIG: Duration = Duration::from_millis(u32::MAX as u64);

/// Longueur maximale d'un chemin de socket Unix (limite des systèmes : 108 octets, terminateur compris).
pub const LONGUEUR_SOCKET_MAX: usize = 107;

/// Nom du sous-répertoire du pont, dans le répertoire d'état : `pont`. Il contient les sockets (`<n>.sock`)
/// et le dossier courant vide des VM.
pub const NOM_REPERTOIRE_PONT: &str = "pont";

/// Mémoire minimale acceptée pour `memoire_max_mio` : 512 Mio. En dessous, `RLIMIT_DATA` fait échouer
/// `grpcio` au démarrage : `lancer_vm` rend `VmDemarrage`.
pub const MEMOIRE_MIN_MIO: u64 = 512;

/// Longueur maximale (octets) du nom d'une VM (`vm-name`) : 64.
pub const LONGUEUR_NOM_VM_MAX: usize = 64;
/// Longueur maximale (octets) d'un nom de composant ou de paquet venant de la VM : 128.
pub const LONGUEUR_NOM_COMPOSANT_MAX: usize = 128;
/// Longueur maximale (octets) d'un nom de classe Python : 256.
pub const LONGUEUR_CLASSE_MAX: usize = 256;
/// Longueur maximale (octets) du message d'une erreur venue de la VM : 1 024.
pub const LONGUEUR_MESSAGE_ERREUR_MAX: usize = 1024;
/// Longueur maximale (octets) de la trace d'une erreur venue de la VM : 8 192.
pub const LONGUEUR_TRACE_MAX: usize = 8192;
/// Nombre maximal de composants et de paquets dans une VM : 256.
pub const ELEMENTS_VM_MAX: usize = 256;

/// Assainit un texte d'**une seule ligne** venu de la VM (`ErreurPont.classe`, `.message`,
/// `Journal.composant`, `point`, `classe`, `EtatComposantDemande`...) : tout caractère de contrôle
/// (catégories Unicode Cc et Cf : nul, saut de ligne, retour chariot, échappement, `DEL`, marques
/// bidirectionnelles) est remplacé par une espace, puis le texte est tronqué à `max` octets au
/// caractère entier, avec `…` en fin (compté dans `max`) quand il est coupé. Fonction pure, sans
/// panique, quel que soit le texte ; `max` à 0 rend la chaîne vide.
///
/// ```no_run
/// use nos_compat::python_pont::assainir_ligne;
///
/// assert_eq!(assainir_ligne("a\u{1b}[31mb\n", 64), "a [31mb ");
/// ```
pub fn assainir_ligne(texte: &str, max: usize) -> String {
    assainir(texte, max, false)
}

/// Assainit une **trace** venue de la VM : comme [`assainir_ligne`], mais le saut de ligne et la
/// tabulation sont gardés.
///
/// ```no_run
/// use nos_compat::python_pont::assainir_trace;
///
/// assert_eq!(assainir_trace("a\nb\u{0}", 64), "a\nb ");
/// ```
pub fn assainir_trace(texte: &str, max: usize) -> String {
    assainir(texte, max, true)
}

fn assainir(texte: &str, max: usize, garder_lignes: bool) -> String {
    if max == 0 {
        return String::new();
    }
    let mut propre = String::new();
    for c in texte.chars() {
        let categorie = c.is_control()
            || matches!(c as u32, 0x00ad | 0x061c | 0x200e..=0x200f | 0x202a..=0x202e | 0x2060..=0x206f | 0xfeff);
        propre.push(
            if categorie && !(garder_lignes && (c == '\n' || c == '\t')) {
                ' '
            } else {
                c
            },
        );
    }
    if propre.len() <= max {
        return propre;
    }
    let suffixe = if max >= '…'.len_utf8() { "…" } else { "" };
    let limite = max.saturating_sub(suffixe.len());
    let mut fin = limite.min(propre.len());
    while !propre.is_char_boundary(fin) {
        fin = fin.saturating_sub(1);
    }
    let mut resultat = propre[..fin].to_owned();
    resultat.push_str(suffixe);
    resultat
}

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
    /// Nom du composant dans le paquet (alphabet `A-Z a-z 0-9 _ - .`, 1 à
    /// [`LONGUEUR_NOM_COMPOSANT_MAX`] octets).
    pub composant: String,
    /// Classe, en notation pointée (`module.Classe` : identifiants Python séparés par des points, 1 à
    /// [`LONGUEUR_CLASSE_MAX`] octets).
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
    /// Nom de la VM (`vm-name`, ou le nom du paquet). Alphabet `A-Z a-z 0-9 _ - .`, 1 à
    /// [`LONGUEUR_NOM_VM_MAX`] octets, premier caractère lettre ou chiffre ; vérifié par `lire_meta`
    /// (`MetaInvalide`, élément `vm-name`) et par `lancer_vm` (`VmDemarrage`). Il sert de nom de fichier
    /// de socket : jamais de `/`.
    pub nom: String,
    /// Les paquets qui tournent dans cette VM, triés (au plus [`ELEMENTS_VM_MAX`]).
    pub paquets: Vec<String>,
    /// Chemin de modules (`PYTHONPATH`) : dossier `python/` de chaque paquet de la VM, puis ceux des
    /// paquets requis qui en ont un (`NSO-PYAPI-VM-02`). Chaque entrée est un chemin **absolu** sans `:`
    /// ni nul : une entrée qui contient `:` est refusée (`VmDemarrage`), car elle serait coupée en deux
    /// par `PYTHONPATH`.
    pub python_path: Vec<PathBuf>,
    /// Modèle de rappel demandé. `Multiprocessing` est accepté mais la VM tourne en `Threading`, avec
    /// un avertissement dans le journal (`NSO-PYAPI-VM-05`).
    pub modele_rappel: ModeleRappel,
    /// Composants Python à démarrer, dans l'ordre où la VM doit les démarrer : le pont les range par
    /// phase de démarrage puis par ordre de paquet et de fichier, et les rend dans `BonjourReponse`.
    pub composants: Vec<ComposantPython>,
    /// Remplace la commande de lancement par défaut (premier élément : le programme). Sert aux tests
    /// de WP612T ; `None` en production.
    pub commande: Option<Vec<String>>,
}

/// Réglages du pont (délais, relance, limites). `Default` donne les valeurs du contrat ; chaque test
/// fixe ses propres délais.
///
/// Défauts des quatre délais de NSO : connexion 10 s, nouvelle session 30 s, requête 120 s, action
/// 240 s : valeurs **proposées**, à aligner sur compatibility target par l'observation (étiquette `interop`,
/// cas S15 « quatre délais » de WP619T). Le tableau **RPC -> délai** (tous les RPC), la règle « quel
/// délai l'emporte », la file d'attente du 9e rappel, le passage `Bonjour` -> `Prete` et la
/// conséquence d'un `DelaiDepasse` sont au § 6.4 de la proposition.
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
    /// Délai de `OuvrirSession` (défaut 30 s) : `new-session-timeout` de NSO. Voir la table du § 6.4.
    pub delai_nouvelle_session: Duration,
    /// Délai d'un appel de lecture, d'écriture ou d'un `create` (défaut 120 s) : `query-timeout`.
    pub delai_requete: Duration,
    /// Délai d'une action (défaut 240 s) : `action-timeout`. Aucune action en J6.
    pub delai_action: Duration,
    /// Attente de la fin d'une VM après `arreter`, avant de tuer son groupe (défaut 1 s,
    /// `NSO-PYAPI-DELAI-04`).
    pub delai_arret: Duration,
    /// Temps accordé à une VM, après le lancement, pour dire `Bonjour` puis ouvrir le flux `Rappels`
    /// (passage `Demarrage` -> `Prete`), au total (défaut 20 s). Au-delà : la VM est tuée et relancée,
    /// et compte pour un échec de démarrage. `delai_connexion` ne mesure que la première moitié
    /// (lancement -> `Bonjour`) ; le reste (`Bonjour` -> flux) dure au plus ce délai moins le temps
    /// déjà écoulé.
    pub delai_ouverture_flux: Duration,
    /// Période de la surveillance du processus parent par la VM (`os.getppid()`), donnée à la VM par
    /// `Bonjour` (défaut 1 s).
    pub periode_surveillance_parent: Duration,
    /// Première attente avant une relance (défaut 1 s).
    pub attente_relance_initiale: Duration,
    /// Plafond de l'attente de relance, qui double à chaque échec (défaut 60 s).
    pub attente_relance_max: Duration,
    /// Échecs de démarrage de suite avant le statut `EnEchec` (défaut 5).
    pub echecs_avant_en_echec: u32,
    /// Limite de mémoire par VM, en Mio (`None` : aucune). Défaut `None`.
    pub memoire_max_mio: Option<u64>,
    /// Dossiers ajoutés **en tête** de `PYTHONPATH` : celui du paquet `ncs` de WP602, puis ceux de
    /// `grpcio` et `protobuf` (y compris le dossier de `pip install --user`, que `python3 -s` ne
    /// regarde pas). Chemins absolus, sans `:`. Défaut : vide (WP618 le remplit).
    pub chemins_python_pont: Vec<PathBuf>,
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

impl ConfigPont {
    /// Dossier du pont : `<repertoire_etat>/pont` ([`NOM_REPERTOIRE_PONT`]). Les sockets (`<n>.sock`) y
    /// sont, ainsi que le dossier courant vide des VM. Nom **fixé** : aucune autre configuration ne le
    /// déplace. Fonction écrite.
    ///
    /// ```
    /// use nos_compat::python_pont::ConfigPont;
    ///
    /// assert!(ConfigPont::default().repertoire_pont().ends_with("pont"));
    /// ```
    pub fn repertoire_pont(&self) -> PathBuf {
        self.repertoire_etat.join(NOM_REPERTOIRE_PONT)
    }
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
            delai_ouverture_flux: Duration::from_secs(20),
            periode_surveillance_parent: Duration::from_secs(1),
            attente_relance_initiale: Duration::from_secs(1),
            attente_relance_max: Duration::from_secs(60),
            echecs_avant_en_echec: 5,
            memoire_max_mio: None,
            chemins_python_pont: Vec::new(),
            rappels_simultanes_max: 8,
            taille_max_message: TAILLE_MAX_MESSAGE,
            taille_max_ligne_journal: TAILLE_MAX_LIGNE_JOURNAL,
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
    /// Lignes de journal de VM écartées par la limite de débit.
    pub lignes_journal_jetées: u64,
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
        let mut attente = self.initiale;
        for _ in 1..echecs {
            attente = attente
                .checked_mul(2)
                .unwrap_or(Duration::MAX)
                .min(self.plafond);
            if attente == self.plafond {
                break;
            }
        }
        attente.min(self.plafond)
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
        if echecs >= self.echecs_max {
            StatutVm::EnEchec
        } else {
            StatutVm::Demarrage
        }
    }
}

/// Le pont : lance, surveille, relance et arrête les VM Python, et dialogue avec elles par gRPC.
///
/// Abandonner le `PontPython` (`Drop`) arrête toutes les VM de son groupe de processus : aucun
/// processus orphelin, aucune demande pendante (chacune reçoit `PontArrete`). **Le `Drop` est écrit
/// par WP612** (le squelette n'en a pas : un corps manquant y paniquerait) ; il tue les
/// groupes de processus **avant** d'attendre les fils, sans attendre `delai_arret`.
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
    inner: Arc<Interne>,
}

struct Interne {
    config: ConfigPont,
    arrete: AtomicBool,
    vms: Mutex<BTreeMap<String, Arc<VmInterne>>>,
    points: Mutex<BTreeMap<String, PointEnregistre>>,
    compteurs: Mutex<CompteursPont>,
    prochain: AtomicU64,
    repertoire: PathBuf,
}

struct VmInterne {
    definition: DefinitionVm,
    etat: Mutex<EtatVm>,
    jeton: Mutex<String>,
    socket: PathBuf,
    enfant: Mutex<Option<Child>>,
    sorties: Mutex<Option<mpsc::Sender<Result<proto::MessageServeur, Status>>>>,
    attente: Mutex<BTreeMap<u64, oneshot::Sender<proto::ReponseRappel>>>,
    acces: Mutex<BTreeMap<u64, Arc<dyn nos_services::servicepoint::AccesTransactionService>>>,
    echeances: Mutex<BTreeMap<u64, tokio::time::Instant>>,
    semaphore: Semaphore,
    version_refusee: Mutex<Option<u32>>,
    /// Cause de la mort en cours (faute de protocole, délai), publiée par le superviseur.
    cause_mort: Mutex<Option<ErreurVm>>,
    limiteur_journal: Arc<Mutex<LimiteurJournal>>,
}

struct LimiteurJournal {
    debut: std::time::Instant,
    lignes: u32,
    lignes_jetées: u64,
}

mod proto {
    tonic::include_proto!("nos.pont.v1");
}

impl PontPython {
    /// Démarre le pont : crée le sous-répertoire [`NOM_REPERTOIRE_PONT`] du répertoire d'état en
    /// `0700` (`DirBuilder`, `mode(0o700)`), supprime les sockets `*.sock` périmées
    /// qu'il contient (restes d'un serveur tué par `SIGKILL`), vérifie la configuration (délais non
    /// nuls, `memoire_max_mio` au moins [`MEMOIRE_MIN_MIO`]) et ne lance aucune VM ni aucune socket
    /// (une par VM, à `lancer_vm`).
    ///
    /// Si le dossier existe déjà, il est **refusé** quand ses droits ne sont pas exactement `0700`,
    /// quand son propriétaire n'est pas celui du processus du serveur (comparé à `/proc/self`), ou
    /// quand c'est un lien symbolique ou autre chose qu'un dossier : aucun correctif silencieux.
    ///
    /// # Erreurs
    ///
    /// `Io` (répertoire d'état absent ou non inscriptible : le message le nomme),
    /// `PontRepertoireInvalide` (droits, propriétaire, lien symbolique), `PontArrete` jamais.
    ///
    /// ```no_run
    /// use nos_compat::python_pont::{ConfigPont, PontPython};
    ///
    /// # async fn exemple() -> Result<(), nos_compat::erreurs::ErreurCompat> {
    /// let _pont = PontPython::demarrer(ConfigPont::default()).await?;
    /// # Ok(()) }
    /// ```
    pub async fn demarrer(config: ConfigPont) -> Result<PontPython, ErreurCompat> {
        let dossier = config.repertoire_pont();
        if config.delai_connexion.is_zero()
            || config.delai_nouvelle_session.is_zero()
            || config.delai_requete.is_zero()
            || config.delai_action.is_zero()
            || config.delai_arret.is_zero()
            || config.delai_ouverture_flux.is_zero()
            || config.periode_surveillance_parent.is_zero()
            || config.attente_relance_initiale.is_zero()
            || config.attente_relance_max < config.attente_relance_initiale
            || config.echecs_avant_en_echec == 0
            || config.rappels_simultanes_max == 0
            || config.taille_max_message == 0
        {
            return Err(ErreurCompat::VmDemarrage {
                vm: "pont".into(),
                raison: "les délais et limites doivent être strictement positifs".into(),
            });
        }
        if [
            config.delai_connexion,
            config.delai_nouvelle_session,
            config.delai_requete,
            config.delai_action,
            config.delai_arret,
            config.delai_ouverture_flux,
            config.periode_surveillance_parent,
            config.attente_relance_initiale,
            config.attente_relance_max,
        ]
        .into_iter()
        .any(|d| d > DUREE_MAX_CONFIG)
        {
            return Err(vm_demarrage(
                "pont",
                "un délai dépasse la borne représentable par le protocole",
            ));
        }
        if config.taille_max_message > TAILLE_MAX_MESSAGE
            || config.taille_max_ligne_journal > TAILLE_MAX_LIGNE_JOURNAL
        {
            return Err(vm_demarrage(
                "pont",
                "les tailles configurées dépassent les limites du protocole",
            ));
        }
        if config.memoire_max_mio.is_some_and(|m| m < MEMOIRE_MIN_MIO) {
            return Err(ErreurCompat::VmDemarrage {
                vm: "pont".into(),
                raison: format!("la limite mémoire doit être d'au moins {MEMOIRE_MIN_MIO} Mio"),
            });
        }
        if !config.repertoire_etat.is_dir() {
            return Err(io_compat(&config.repertoire_etat));
        }
        if dossier.exists() {
            let meta = fs::symlink_metadata(&dossier)
                .map_err(|_| pont_dir_error(&dossier, "lecture des droits impossible"))?;
            let owner = fs::metadata("/proc/self")
                .map(|m| m.uid())
                .unwrap_or(meta.uid());
            let defaut = if meta.file_type().is_symlink() {
                Some("le dossier du pont ne doit pas être un lien symbolique")
            } else if !meta.is_dir() {
                Some("le dossier du pont existe mais n'est pas un dossier")
            } else if meta.uid() != owner {
                Some("le dossier du pont doit appartenir au serveur")
            } else if meta.permissions().mode() & 0o777 != 0o700 {
                Some("le dossier du pont doit avoir les droits 0700")
            } else {
                None
            };
            if let Some(raison) = defaut {
                return Err(pont_dir_error(&dossier, raison));
            }
        } else {
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700);
            builder.create(&dossier).map_err(|_| io_compat(&dossier))?;
        }
        for entry in fs::read_dir(&dossier).map_err(|_| io_compat(&dossier))? {
            let entry = entry.map_err(|_| io_compat(&dossier))?;
            if entry.path().extension().is_some_and(|e| e == "sock") {
                let _ = fs::remove_file(entry.path());
            }
        }
        Ok(PontPython {
            inner: Arc::new(Interne {
                config,
                arrete: AtomicBool::new(false),
                vms: Mutex::new(BTreeMap::new()),
                points: Mutex::new(BTreeMap::new()),
                compteurs: Mutex::new(CompteursPont::default()),
                prochain: AtomicU64::new(1),
                repertoire: dossier,
            }),
        })
    }

    /// Les réglages du pont. Fonction écrite.
    ///
    /// ```no_run
    /// # fn exemple(p: &nos_compat::python_pont::PontPython) {
    /// let _arret = p.config().delai_arret;
    /// # }
    /// ```
    pub fn config(&self) -> &ConfigPont {
        &self.inner.config
    }

    /// Lance une VM : jeton neuf, socket neuve, processus dans son propre groupe, puis **attend le
    /// `Bonjour`** au plus `delai_connexion`. Rend l'identifiant quand la VM a dit `Bonjour` (elle peut
    /// encore être `Demarrage` : le flux `Rappels` s'ouvre ensuite, au plus `delai_ouverture_flux` après
    /// le lancement, sinon la VM est tuée et relancée ; `etat_vms` le dit). Les relances suivantes sont
    /// faites par le pont seul. Un `create` demandé pendant `Demarrage` **attend** (dans son propre
    /// délai, § 6.4 de la proposition) ; si la VM passe `EnEchec` ou `Arretee` pendant l'attente, il rend
    /// `VmMorte`.
    ///
    /// Le nom de la VM, les chemins de `PYTHONPATH` (pas de `:`) et `memoire_max_mio` (au moins
    /// [`MEMOIRE_MIN_MIO`]) sont contrôlés avant tout lancement.
    ///
    /// # Erreurs
    ///
    /// `VmDejaLancee`, `PontArrete`, `VmDemarrage` (nom invalide, entrée de `PYTHONPATH` contenant `:`,
    /// commande introuvable, répertoire d'état inutilisable, pas de `Bonjour` dans le délai : le
    /// processus est tué et rien ne reste), `VersionProtocole` (version annoncée différente : la
    /// réponse de `Bonjour` porte `CODE_ERREUR_VERSION_PROTOCOLE`, VM arrêtée, aucune donnée servie).
    ///
    /// ```no_run
    /// # use nos_compat::python_pont::{DefinitionVm, PontPython};
    /// # async fn exemple(pont: &PontPython, definition: DefinitionVm) -> Result<(), nos_compat::erreurs::ErreurCompat> {
    /// let _id = pont.lancer_vm(definition).await?;
    /// # Ok(()) }
    /// ```
    pub async fn lancer_vm(&self, definition: DefinitionVm) -> Result<IdVm, ErreurCompat> {
        if self.inner.arrete.load(Ordering::SeqCst) {
            return Err(ErreurCompat::PontArrete);
        }
        let nom = definition.nom.clone();
        if !nom_valide(&nom)
            || definition.paquets.len() > ELEMENTS_VM_MAX
            || definition.composants.len() > ELEMENTS_VM_MAX
            || definition.python_path.len() > ELEMENTS_VM_MAX
        {
            return Err(vm_demarrage(&nom, "nom ou nombre de composants invalide"));
        }
        for p in definition
            .python_path
            .iter()
            .chain(self.inner.config.chemins_python_pont.iter())
        {
            let s = p.to_string_lossy();
            if !p.is_absolute() || s.contains(':') || s.contains('\0') {
                return Err(vm_demarrage(
                    &nom,
                    "PYTHONPATH doit contenir des chemins absolus sans ':' ni nul",
                ));
            }
        }
        if definition.modele_rappel == ModeleRappel::Multiprocessing {
            tracing::warn!(
                target: "nos_compat::python",
                vm = %nom,
                "modèle multiprocessing demandé : la VM tourne en threading (J6)"
            );
        }
        let socket = self.inner.repertoire.join(format!("{}.sock", nom));
        if socket.as_os_str().as_encoded_bytes().len() > LONGUEUR_SOCKET_MAX {
            return Err(vm_demarrage(&nom, "chemin de socket Unix trop long"));
        }
        let vm = Arc::new(VmInterne {
            definition: definition.clone(),
            etat: Mutex::new(EtatVm {
                id: IdVm::nouveau(&nom),
                paquets: definition.paquets.clone(),
                statut: StatutVm::Demarrage,
                relances: 0,
                derniere_erreur: None,
                composants: Vec::new(),
            }),
            jeton: Mutex::new(jeton()),
            socket: socket.clone(),
            enfant: Mutex::new(None),
            sorties: Mutex::new(None),
            attente: Mutex::new(BTreeMap::new()),
            acces: Mutex::new(BTreeMap::new()),
            echeances: Mutex::new(BTreeMap::new()),
            semaphore: Semaphore::new(self.inner.config.rappels_simultanes_max as usize),
            version_refusee: Mutex::new(None),
            cause_mort: Mutex::new(None),
            limiteur_journal: Arc::new(Mutex::new(LimiteurJournal {
                debut: std::time::Instant::now(),
                lignes: 0,
                lignes_jetées: 0,
            })),
        });
        {
            let mut vms = lock(&self.inner.vms);
            if vms.contains_key(&nom) {
                return Err(ErreurCompat::VmDejaLancee { vm: nom });
            }
            vms.insert(nom.clone(), vm.clone());
        }
        match demarrer_processus(&self.inner, &vm).await {
            Ok(()) => {
                lancer_superviseur(self.inner.clone(), vm);
                Ok(IdVm::nouveau(&nom))
            }
            Err(e) => {
                lock(&vm.etat).derniere_erreur = Some(ErreurVm {
                    classe: "VmDemarrage".into(),
                    message: e.to_string(),
                    trace: String::new(),
                });
                lancer_superviseur(self.inner.clone(), vm);
                Err(e)
            }
        }
    }

    /// Arrête une VM : `arreter` sur le flux `Rappels`, attente de **la sortie volontaire** pendant au
    /// plus `delai_arret`, puis arrêt du **groupe** de processus (enfants compris) **avant** d'attendre
    /// le fils (`wait`) : on ne se met jamais à attendre un fils sans avoir déjà tué son groupe, sinon
    /// un petit-fils qui garde les tubes ouverts bloquerait l'attente. Socket supprimée. Les demandes en
    /// cours reçoivent `VmMorte`.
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
        let vm = lock(&self.inner.vms)
            .get(id.nom())
            .cloned()
            .ok_or_else(|| ErreurCompat::VmInconnue {
                vm: id.nom().to_owned(),
            })?;
        // Avant tout : sans cela le superviseur verrait la sortie volontaire et relancerait la VM.
        lock(&vm.etat).statut = StatutVm::Arretee;
        let sortie = { lock(&vm.sorties).clone() };
        if let Some(tx) = sortie {
            let _ = tx
                .send(Ok(proto::MessageServeur {
                    id_demande: 0,
                    corps: Some(proto::message_serveur::Corps::Arret(proto::DemandeArret {
                        delai_ms: millis(self.inner.config.delai_arret),
                    })),
                }))
                .await;
        }
        arreter_processus(&self.inner, &vm, self.inner.config.delai_arret).await;
        lock(&vm.etat).statut = StatutVm::Arretee;
        let _ = fs::remove_file(&vm.socket);
        Ok(())
    }

    /// Arrête toutes les VM puis le pont ; les appels suivants rendent `PontArrete`.
    ///
    /// ```no_run
    /// # async fn exemple(pont: &nos_compat::python_pont::PontPython) {
    /// pont.arreter().await;
    /// # }
    /// ```
    pub async fn arreter(&self) {
        if self.inner.arrete.swap(true, Ordering::SeqCst) {
            return;
        }
        let vms: Vec<_> = lock(&self.inner.vms).values().cloned().collect();
        for vm in vms {
            arreter_processus(&self.inner, &vm, Duration::ZERO).await;
            lock(&vm.etat).statut = StatutVm::Arretee;
        }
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
        let mut etats: Vec<_> = lock(&self.inner.vms)
            .values()
            .map(|v| lock(&v.etat).clone())
            .collect();
        etats.sort_by(|a, b| a.id.cmp(&b.id));
        etats
    }

    /// Les points de service enregistrés par les VM, triés par nom de point.
    ///
    /// ```no_run
    /// # fn exemple(pont: &nos_compat::python_pont::PontPython) {
    /// let _points = pont.points_enregistres();
    /// # }
    /// ```
    pub fn points_enregistres(&self) -> Vec<PointEnregistre> {
        lock(&self.inner.points).values().cloned().collect()
    }

    /// Les compteurs du pont (relances, rappels, délais).
    ///
    /// ```no_run
    /// # fn exemple(pont: &nos_compat::python_pont::PontPython) {
    /// let _c = pont.compteurs();
    /// # }
    /// ```
    pub fn compteurs(&self) -> CompteursPont {
        let mut compteurs = *lock(&self.inner.compteurs);
        compteurs.lignes_journal_jetées = lock(&self.inner.vms)
            .values()
            .map(|vm| lock(&vm.limiteur_journal).lignes_jetées)
            .fold(0u64, u64::saturating_add);
        compteurs
    }

    /// Le rappel externe d'un point de service, utilisable comme `Arc<dyn RappelServiceExterne>` et
    /// enregistrable par `RegistreServicePoint::enregistrer_rappel_externe`. Choisit la VM qui a
    /// enregistré `point` **à chaque appel** (une VM relancée est de nouveau servie). Pour un point
    /// qu'aucune VM n'a enregistré, l'objet est rendu quand même : son `creer` rend
    /// `ErreurRappelExterne::Absent` (`RappelAbsent`), sans rien envoyer à une VM.
    ///
    /// **Déterminisme** : un point est servi par **une seule** VM (un second `EnregistrerPoint` du même
    /// point par une autre VM est refusé) ; si l'état intermédiaire d'une relance en montrait deux, la
    /// VM de nom le plus petit l'emporte. Le résultat de `rappel_pour` ne dépend donc jamais d'un ordre
    /// d'arrivée.
    ///
    /// Un `create` : le pont alloue un identifiant de demande et de transaction, envoie la demande sur
    /// `Rappels` avec son délai et le `traceparent`, relaie les appels de la VM vers
    /// `ContexteRappel::acces`, puis rend les propriétés ou une erreur typée. Jamais plus de
    /// `rappels_simultanes_max` demandes en vol par VM ; la réponse est toujours rattachée à **sa**
    /// demande. Un rappel de plus (le 9e quand 8 sont en cours) **attend son tour** dans une file d'attente
    /// **bornée par son propre délai** (le délai court dès l'entrée dans `creer`) ; s'il expire avant de
    /// partir, il rend `DelaiDepasse` avec l'appel `file-rappels`, et rien n'est envoyé à la VM. Quel
    /// délai l'emporte (`ContexteRappel::delai` ou `delai_requete`), le sort d'un `DelaiDepasse` (la VM
    /// est tuée, relancée, et les autres demandes en cours de cette VM échouent avec `VmMorte`) : § 6.4
    /// de la proposition.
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
        Arc::new(RappelPont {
            inner: self.inner.clone(),
            point: point.to_owned(),
        })
    }
}

impl Drop for PontPython {
    fn drop(&mut self) {
        if self.inner.arrete.swap(true, Ordering::SeqCst) {
            return;
        }
        let vms: Vec<_> = lock(&self.inner.vms).values().cloned().collect();
        for vm in vms {
            let child = lock(&vm.enfant).take();
            if let Some(mut child) = child {
                tuer_groupe(child.id());
                let _ = child.wait();
            }
            notifier_vm_morte(&vm, "pont abandonné");
            lock(&vm.etat).statut = StatutVm::Arretee;
            let _ = fs::remove_file(&vm.socket);
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}
fn io_compat(p: &Path) -> ErreurCompat {
    ErreurCompat::Io {
        chemin: p.to_path_buf(),
        message: "accès au répertoire du pont impossible".into(),
    }
}
fn pont_dir_error(p: &Path, raison: &str) -> ErreurCompat {
    ErreurCompat::PontRepertoireInvalide {
        repertoire: p.to_path_buf(),
        raison: raison.into(),
    }
}
fn vm_demarrage(vm: &str, raison: &str) -> ErreurCompat {
    ErreurCompat::VmDemarrage {
        vm: vm.into(),
        raison: raison.into(),
    }
}
fn millis(d: Duration) -> u32 {
    d.as_millis().min(u32::MAX as u128) as u32
}
fn nom_valide(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= LONGUEUR_NOM_VM_MAX
        && n.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        && !n.contains("..")
}
fn jeton() -> String {
    let mut b = [0u8; 32];
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        use std::io::Read;
        if f.read_exact(&mut b).is_ok() {
            return b.iter().map(|x| format!("{x:02x}")).collect();
        }
    }
    // Lancement refusé si l'aléa système manque ; cette valeur aléatoire ne sert pas de secret.
    String::new()
}
fn nouveau_traceparent() -> Option<String> {
    let alea = jeton();
    if alea.len() != 64 {
        return None;
    }
    let trace = &alea[..32];
    let span = &alea[32..48];
    if trace.bytes().all(|b| b == b'0') || span.bytes().all(|b| b == b'0') {
        return None;
    }
    Some(format!("00-{trace}-{span}-01"))
}
fn constant_time(a: &[u8], b: &[u8]) -> bool {
    let mut d = a.len() ^ b.len();
    for i in 0..a.len().max(b.len()) {
        d |= (a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0)) as usize;
    }
    d == 0
}

async fn demarrer_processus(i: &Arc<Interne>, vm: &Arc<VmInterne>) -> Result<(), ErreurCompat> {
    *lock(&vm.cause_mort) = None;
    let jeton_courant = lock(&vm.jeton).clone();
    if jeton_courant.len() != 64 {
        return Err(vm_demarrage(
            vm.etat
                .lock()
                .map(|s| s.id.nom().to_owned())
                .unwrap_or_default()
                .as_str(),
            "source d'aléa système indisponible",
        ));
    }
    let _ = fs::remove_file(&vm.socket);
    let listener = UnixListener::bind(&vm.socket).map_err(|e| {
        vm_demarrage(
            vm.etat
                .lock()
                .map(|s| s.id.nom().to_owned())
                .unwrap_or_default()
                .as_str(),
            &format!("socket Unix: {e}"),
        )
    })?;
    let mut perms = fs::metadata(&vm.socket)
        .map_err(|_| io_compat(&vm.socket))?
        .permissions();
    perms.set_mode(0o600);
    fs::set_permissions(&vm.socket, perms).map_err(|_| io_compat(&vm.socket))?;
    let name = vm
        .etat
        .lock()
        .map(|s| s.id.nom().to_owned())
        .unwrap_or_default();
    let mut cmd = if let Some(args) = &vm.definition.commande {
        let (program, rest) = args
            .split_first()
            .ok_or_else(|| vm_demarrage(&name, "commande de lancement vide"))?;
        let mut c = Command::new(program);
        c.args(rest);
        c
    } else {
        let mut c = Command::new(&i.config.programme_python);
        c.args([
            "-s",
            "-B",
            "-c",
            "import ncs.application as a; a._demarrer_vm()",
        ]);
        c
    };
    let paths: Vec<String> = i
        .config
        .chemins_python_pont
        .iter()
        .chain(vm.definition.python_path.iter())
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    cmd.env_clear()
        .env("PYTHONPATH", paths.join(":"))
        .env(
            "NOS_PONT_ADRESSE",
            format!("unix://{}", vm.socket.display()),
        )
        .env("NOS_PONT_JETON", &jeton_courant)
        .env("NOS_VM_NOM", &name)
        .env("LANG", "C.UTF-8")
        .env("PATH", "/usr/bin:/bin")
        .current_dir(&i.repertoire)
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(m) = i.config.memoire_max_mio {
        let bytes = m
            .checked_mul(1024 * 1024)
            .ok_or_else(|| vm_demarrage(&name, "limite mémoire trop grande"))?;
        let mut c = Command::new("prlimit");
        c.arg(format!("--data={bytes}")).arg("--");
        if let Some(args) = &vm.definition.commande {
            c.args(args);
        } else {
            c.arg(&i.config.programme_python).args([
                "-s",
                "-B",
                "-c",
                "import ncs.application as a; a._demarrer_vm()",
            ]);
        }
        c.env_clear()
            .env("PYTHONPATH", paths_join(&i.config, &vm.definition))
            .env(
                "NOS_PONT_ADRESSE",
                format!("unix://{}", vm.socket.display()),
            )
            .env("NOS_PONT_JETON", &jeton_courant)
            .env("NOS_VM_NOM", &name)
            .env("LANG", "C.UTF-8")
            .env("PATH", "/usr/bin:/bin")
            .current_dir(&i.repertoire)
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd = c;
    }
    let programme = cmd.get_program().to_string_lossy().into_owned();
    let mut child = cmd.spawn().map_err(|e| {
        vm_demarrage(
            &name,
            &format!(
                "lancement du processus {}: {e}",
                assainir_ligne(&programme, 512)
            ),
        )
    })?;
    if let Some(out) = child.stdout.take() {
        lire_sortie(
            out,
            format!("vm:{name}:stdout"),
            i.config.taille_max_ligne_journal,
            i.config.debit_journal_max,
            &jeton_courant,
            vm.limiteur_journal.clone(),
        );
    }
    if let Some(err) = child.stderr.take() {
        lire_sortie(
            err,
            format!("vm:{name}:stderr"),
            i.config.taille_max_ligne_journal,
            i.config.debit_journal_max,
            &jeton_courant,
            vm.limiteur_journal.clone(),
        );
    }
    *lock(&vm.enfant) = Some(child);
    if i.arrete.load(Ordering::SeqCst) {
        arreter_processus(i, vm, Duration::ZERO).await;
        return Err(ErreurCompat::PontArrete);
    }
    let i2 = i.clone();
    let vm2 = vm.clone();
    tokio::spawn(async move {
        // Voir `FluxAutoriteTolerante` : `grpcio` envoie une autorité que `h2` refuse sur une socket Unix.
        let incoming = tonic::codegen::tokio_stream::StreamExt::map(
            tonic::codegen::tokio_stream::wrappers::UnixListenerStream::new(listener),
            |connexion| connexion.map(FluxAutoriteTolerante::nouveau),
        );
        let service = PontGrpc {
            inner: i2.clone(),
            vm: vm2.clone(),
        };
        let vm3 = vm2.clone();
        if let Err(e) = Server::builder()
            .add_service(
                proto::serveur_server::ServeurServer::new(service)
                    .max_decoding_message_size(i2.config.taille_max_message)
                    .max_encoding_message_size(i2.config.taille_max_message),
            )
            .serve_with_incoming(incoming)
            .await
        {
            let message = assainir_ligne(&e.to_string(), LONGUEUR_MESSAGE_ERREUR_MAX);
            lock(&vm3.etat).derniere_erreur = Some(ErreurVm {
                classe: "ServeurGrpc".into(),
                message: message.clone(),
                trace: String::new(),
            });
            tracing::error!(target: "nos_compat::python", error = %e, "serveur gRPC Unix interrompu");
        }
    });
    let child_pid = lock(&vm.enfant).as_ref().map(Child::id).unwrap_or_default();
    let timeout = i.config.delai_connexion;
    let ouverture = i.config.delai_ouverture_flux;
    let mut connected = false;
    let debut = tokio::time::Instant::now();
    loop {
        if let Some(ch) = lock(&vm.enfant).as_mut()
            && ch.try_wait().ok().flatten().is_some()
        {
            break;
        }
        let prete = lock(&vm.etat).statut == StatutVm::Prete;
        let flux_ouvert = lock(&vm.sorties).is_some();
        if prete && flux_ouvert {
            connected = true;
            break;
        }
        let version_refusee = *lock(&vm.version_refusee);
        if let Some(recue) = version_refusee {
            tuer_groupe(child_pid);
            arreter_processus(i, vm, Duration::ZERO).await;
            return Err(ErreurCompat::VersionProtocole {
                attendue: VERSION_PROTOCOLE,
                recue,
            });
        }
        let ecoule = debut.elapsed();
        if (lock(&vm.etat).statut != StatutVm::Prete && ecoule >= timeout) || ecoule >= ouverture {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    if connected {
        let mut compteurs = lock(&i.compteurs);
        compteurs.lancements = compteurs.lancements.saturating_add(1);
        Ok(())
    } else {
        let flux_attendu = lock(&vm.etat).statut == StatutVm::Prete;
        let erreur_serveur = lock(&vm.etat)
            .derniere_erreur
            .as_ref()
            .filter(|e| e.classe == "ServeurGrpc")
            .map(|e| format!("; serveur gRPC : {}", e.message))
            .unwrap_or_default();
        tuer_groupe(child_pid);
        arreter_processus(i, vm, Duration::ZERO).await;
        // Le démarrage a échoué : la VM n'est plus prête (Bonjour a pu réussir sans flux Rappels).
        lock(&vm.etat).statut = StatutVm::Demarrage;
        Err(ErreurCompat::VmDemarrage {
            vm: name,
            raison: format!(
                "{} dans le délai de {} ms{erreur_serveur}",
                if flux_attendu {
                    "flux Rappels non ouvert"
                } else {
                    "aucun Bonjour"
                },
                if flux_attendu {
                    ouverture.as_millis()
                } else {
                    timeout.as_millis()
                }
            ),
        })
    }
}
fn paths_join(c: &ConfigPont, d: &DefinitionVm) -> String {
    c.chemins_python_pont
        .iter()
        .chain(d.python_path.iter())
        .map(|p| p.to_string_lossy())
        .collect::<Vec<_>>()
        .join(":")
}
fn lire_sortie<R: std::io::Read + Send + 'static>(
    r: R,
    cible: String,
    max: usize,
    debit: u32,
    secret: &str,
    limiteur: Arc<Mutex<LimiteurJournal>>,
) {
    let secret = secret.to_owned();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(r);
        let mut line = Vec::new();
        loop {
            match lire_ligne_bornee(&mut reader, &mut line, max) {
                Ok((0, false)) | Err(_) => break,
                Ok((_, tronquee)) => {
                    if tronquee && max >= '…'.len_utf8() {
                        let fin = max - '…'.len_utf8();
                        line.truncate(fin.min(line.len()));
                        line.extend_from_slice("…".as_bytes());
                    }
                    if autoriser_journal(&limiteur, debit) {
                        let s = String::from_utf8_lossy(&line);
                        let s = s.replace(&secret, "***").replace(['\n', '\r'], " ");
                        tracing::info!(target: "nos_compat::python", component = %cible, message = %assainir_ligne(&s, max));
                    }
                }
            }
        }
    });
}

fn autoriser_journal(limiteur: &Mutex<LimiteurJournal>, debit_max: u32) -> bool {
    let mut limite = lock(limiteur);
    if limite.debut.elapsed() >= Duration::from_secs(1) {
        limite.debut = std::time::Instant::now();
        limite.lignes = 0;
    }
    if limite.lignes >= debit_max {
        limite.lignes_jetées = limite.lignes_jetées.saturating_add(1);
        return false;
    }
    limite.lignes = limite.lignes.saturating_add(1);
    true
}

fn lire_ligne_bornee<R: BufRead>(
    reader: &mut R,
    line: &mut Vec<u8>,
    max: usize,
) -> std::io::Result<(usize, bool)> {
    line.clear();
    let mut longueur = 0usize;
    let mut tronquee = false;
    loop {
        let tampon = reader.fill_buf()?;
        if tampon.is_empty() {
            return Ok((longueur, tronquee));
        }
        let fin_ligne = tampon.iter().position(|b| *b == b'\n');
        let consommer = fin_ligne.map_or(tampon.len(), |p| p + 1);
        let restant = max.saturating_sub(line.len());
        let garder = restant.min(consommer);
        line.extend_from_slice(&tampon[..garder]);
        longueur = longueur.saturating_add(consommer);
        tronquee |= garder < consommer;
        reader.consume(consommer);
        if fin_ligne.is_some() {
            return Ok((longueur, tronquee));
        }
    }
}
fn tuer_groupe(pid: u32) {
    if pid != 0 {
        let _ = Command::new("kill")
            .args(["-KILL", "--", &format!("-{pid}")])
            .status();
    }
}

/// Note la cause de la mort d'une VM tuée parce qu'un appel a dépassé son délai.
fn noter_delai(vm: &VmInterne, delai_ms: u32) {
    noter_cause_mort(
        vm,
        ErreurVm {
            classe: "DelaiDepasse".into(),
            message: format!("appel requete : délai de {delai_ms} ms dépassé"),
            trace: String::new(),
        },
    );
}

/// Publie tout de suite la cause de la mort d'une VM et la garde pour le superviseur (qui ne la
/// remplace pas par le code de sortie du processus).
fn noter_cause_mort(vm: &VmInterne, erreur: ErreurVm) {
    lock(&vm.etat).derniere_erreur = Some(erreur.clone());
    *lock(&vm.cause_mort) = Some(erreur);
}

fn tuer_vm_bloquee(vm: &VmInterne) {
    if let Some(pid) = lock(&vm.enfant).as_ref().map(Child::id) {
        tuer_groupe(pid);
    }
    notifier_vm_morte(vm, "processus Python bloqué puis arrêté");
}

fn notifier_vm_morte(vm: &VmInterne, message: &str) {
    let pending = std::mem::take(&mut *lock(&vm.attente));
    for (_, tx) in pending {
        let _ = tx.send(proto::ReponseRappel {
            id_demande: 0,
            resultat: Some(proto::reponse_rappel::Resultat::Erreur(proto::ErreurPont {
                code: proto::CodeErreur::Interne as i32,
                classe: "VmMorte".into(),
                message: message.into(),
                trace: String::new(),
            })),
        });
    }
    lock(&vm.acces).clear();
    lock(&vm.echeances).clear();
}
async fn arreter_processus(i: &Arc<Interne>, vm: &Arc<VmInterne>, delai: Duration) {
    let pid = lock(&vm.enfant).as_ref().map(Child::id).unwrap_or_default();
    let delai = delai.min(Duration::from_millis(u32::MAX as u64));
    let debut = tokio::time::Instant::now();
    let echeance = debut.checked_add(delai).unwrap_or(debut);
    while pid != 0 && tokio::time::Instant::now() < echeance {
        let termine = lock(&vm.enfant)
            .as_mut()
            .and_then(|child| child.try_wait().ok().flatten())
            .is_some();
        if termine {
            break;
        }
        let restant = echeance.saturating_duration_since(tokio::time::Instant::now());
        tokio::time::sleep(restant.min(Duration::from_millis(10))).await;
    }
    tuer_groupe(pid);
    let child = { lock(&vm.enfant).take() };
    if let Some(mut child) = child {
        // Attente par sondage (jamais un `wait` bloquant sur un fil de l'exécuteur) ; le signal est
        // renvoyé à chaque tour : un signal perdu ne doit pas bloquer l'arrêt.
        for _ in 0..500 {
            if child.try_wait().map(|s| s.is_some()).unwrap_or(true) {
                break;
            }
            tuer_groupe(pid);
            let _ = child.kill();
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    notifier_vm_morte(vm, "pont arrêté");
    let _ = fs::remove_file(&vm.socket);
    let _ = i;
}

fn lancer_superviseur(i: Arc<Interne>, vm: Arc<VmInterne>) {
    tokio::spawn(async move {
        let mut echecs = 0u32;
        let politique = Superviseur::nouveau(
            i.config.attente_relance_initiale,
            i.config.attente_relance_max,
            i.config.echecs_avant_en_echec,
        );
        loop {
            if i.arrete.load(Ordering::SeqCst) || lock(&vm.etat).statut == StatutVm::Arretee {
                break;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
            let sortie = {
                let mut enfant = lock(&vm.enfant);
                match enfant.as_mut().and_then(|c| c.try_wait().ok().flatten()) {
                    Some(s) => {
                        *enfant = None;
                        Some(s)
                    }
                    None => None,
                }
            };
            if let Some(status) = sortie {
                use std::os::unix::process::ExitStatusExt;
                echecs = echecs.saturating_add(1);
                let nom = vm
                    .etat
                    .lock()
                    .map(|e| e.id.nom().to_owned())
                    .unwrap_or_default();
                let erreur = ErreurVm {
                    classe: "VmMorte".into(),
                    message: status
                        .code()
                        .map(|c| format!("code {c}"))
                        .or_else(|| status.signal().map(|s| format!("signal {s}")))
                        .unwrap_or_else(|| "sortie inconnue".into()),
                    trace: String::new(),
                };
                // La cause notée avant la mort (faute de protocole, délai) passe avant le code de sortie.
                let cause = lock(&vm.cause_mort).take();
                lock(&vm.etat).derniere_erreur = Some(cause.unwrap_or(erreur));
                let pending = std::mem::take(&mut *lock(&vm.attente));
                for (_, tx) in pending {
                    let _ = tx.send(proto::ReponseRappel {
                        id_demande: 0,
                        resultat: Some(proto::reponse_rappel::Resultat::Erreur(
                            proto::ErreurPont {
                                code: proto::CodeErreur::Interne as i32,
                                classe: "VmMorte".into(),
                                message: "processus Python arrêté".into(),
                                trace: String::new(),
                            },
                        )),
                    });
                }
                if echecs >= politique.echecs_max() {
                    lock(&vm.etat).statut = StatutVm::EnEchec;
                    break;
                }
                lock(&vm.etat).statut = StatutVm::Demarrage;
                let attente = politique.attente_relance(echecs);
                let _ = &nom;
                tokio::time::sleep(attente).await;
                lock(&vm.sorties).take();
                let nouveau_jeton = jeton();
                if nouveau_jeton.is_empty() {
                    lock(&vm.etat).statut = StatutVm::EnEchec;
                    break;
                }
                *lock(&vm.jeton) = nouveau_jeton;
                {
                    let mut etat = lock(&vm.etat);
                    etat.relances = etat.relances.saturating_add(1);
                }
                {
                    let mut compteurs = lock(&i.compteurs);
                    compteurs.relances = compteurs.relances.saturating_add(1);
                }
                match demarrer_processus(&i, &vm).await {
                    Ok(()) => {
                        echecs = 0;
                    }
                    Err(e) => {
                        lock(&vm.etat).derniere_erreur = Some(ErreurVm {
                            classe: "VmDemarrage".into(),
                            message: e.to_string(),
                            trace: String::new(),
                        });
                    }
                }
            } else if lock(&vm.enfant).is_none() && lock(&vm.etat).statut == StatutVm::Demarrage {
                echecs = echecs.saturating_add(1);
                if echecs >= politique.echecs_max() {
                    lock(&vm.etat).statut = StatutVm::EnEchec;
                    break;
                }
                tokio::time::sleep(politique.attente_relance(echecs)).await;
                *lock(&vm.jeton) = jeton();
                {
                    let mut etat = lock(&vm.etat);
                    etat.relances = etat.relances.saturating_add(1);
                }
                {
                    let mut compteurs = lock(&i.compteurs);
                    compteurs.relances = compteurs.relances.saturating_add(1);
                }
                match demarrer_processus(&i, &vm).await {
                    Ok(()) => {
                        echecs = 0;
                    }
                    Err(e) => {
                        lock(&vm.etat).derniere_erreur = Some(ErreurVm {
                            classe: "VmDemarrage".into(),
                            message: e.to_string(),
                            trace: String::new(),
                        });
                    }
                }
            }
        }
    });
}

struct PontGrpc {
    inner: Arc<Interne>,
    vm: Arc<VmInterne>,
}
type FluxSortant =
    tonic::codegen::tokio_stream::wrappers::ReceiverStream<Result<proto::MessageServeur, Status>>;

struct RpcErreur {
    code: tonic::Code,
    message: &'static str,
}

impl From<RpcErreur> for Status {
    fn from(e: RpcErreur) -> Self {
        match e.code {
            tonic::Code::InvalidArgument => Self::invalid_argument(e.message),
            tonic::Code::Unauthenticated => Self::unauthenticated(e.message),
            tonic::Code::PermissionDenied => Self::permission_denied(e.message),
            tonic::Code::FailedPrecondition => Self::failed_precondition(e.message),
            tonic::Code::ResourceExhausted => Self::resource_exhausted(e.message),
            _ => Self::unknown(e.message),
        }
    }
}

fn auth<T>(r: &Request<T>, vm: &VmInterne) -> Result<(), RpcErreur> {
    let valeur = r
        .metadata()
        .get(METADONNEE_JETON)
        .and_then(|m| m.to_str().ok())
        .unwrap_or("");
    if constant_time(valeur.as_bytes(), lock(&vm.jeton).as_bytes()) {
        Ok(())
    } else {
        let nom_vm = lock(&vm.etat).id.nom().to_owned();
        tracing::warn!(target: "nos_compat::python", vm = %nom_vm, "jeton refusé : appel rejeté");
        Err(RpcErreur {
            code: tonic::Code::Unauthenticated,
            message: "jeton refusé",
        })
    }
}
fn identite(vm: &VmInterne, c: Option<&proto::Contexte>) -> Result<(), RpcErreur> {
    let c = c.ok_or(RpcErreur {
        code: tonic::Code::InvalidArgument,
        message: "contexte absent",
    })?;
    if c.vm
        != vm
            .etat
            .lock()
            .map(|e| e.id.nom().to_owned())
            .unwrap_or_default()
    {
        return Err(RpcErreur {
            code: tonic::Code::PermissionDenied,
            message: "identité VM refusée",
        });
    }
    if c.transaction != 0 && !lock(&vm.acces).contains_key(&c.transaction) {
        return Err(RpcErreur {
            code: tonic::Code::FailedPrecondition,
            message: "transaction inconnue ou terminée",
        });
    }
    Ok(())
}
fn err(code: proto::CodeErreur, classe: &str, message: &str) -> Option<proto::ErreurPont> {
    Some(proto::ErreurPont {
        code: code as i32,
        classe: classe.into(),
        message: assainir_ligne(message, LONGUEUR_MESSAGE_ERREUR_MAX),
        trace: String::new(),
    })
}
fn erreur_service(e: nos_services::erreurs::ErreurService) -> proto::ErreurPont {
    proto::ErreurPont {
        code: proto::CodeErreur::Donnees as i32,
        classe: "ErreurService".into(),
        message: assainir_ligne(&e.to_string(), LONGUEUR_MESSAGE_ERREUR_MAX),
        trace: String::new(),
    }
}
fn acces(
    vm: &VmInterne,
    c: &proto::Contexte,
) -> Result<Arc<dyn nos_services::servicepoint::AccesTransactionService>, RpcErreur> {
    lock(&vm.acces)
        .get(&c.transaction)
        .cloned()
        .ok_or(RpcErreur {
            code: tonic::Code::FailedPrecondition,
            message: "transaction inconnue ou terminée",
        })
}

fn delai_requete(vm: &VmInterne, transaction: u64, maximum: Duration) -> Duration {
    lock(&vm.echeances)
        .get(&transaction)
        .map(|echeance| {
            maximum.min(echeance.saturating_duration_since(tokio::time::Instant::now()))
        })
        .unwrap_or(maximum)
}

#[tonic::async_trait]
impl proto::serveur_server::Serveur for PontGrpc {
    type RappelsStream = FluxSortant;
    async fn bonjour(
        &self,
        r: Request<proto::BonjourDemande>,
    ) -> Result<Response<proto::BonjourReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        let nom = self
            .vm
            .etat
            .lock()
            .map(|e| e.id.nom().to_owned())
            .unwrap_or_default();
        if d.vm != nom {
            return Err(Status::permission_denied("identité VM refusée"));
        }
        if d.paquets.len() > ELEMENTS_VM_MAX
            || d.paquets
                .iter()
                .any(|p| p.len() > LONGUEUR_NOM_COMPOSANT_MAX)
        {
            return Err(Status::resource_exhausted("Bonjour trop grand"));
        }
        if d.version_protocole != VERSION_PROTOCOLE {
            *lock(&self.vm.version_refusee) = Some(d.version_protocole);
            return Ok(Response::new(proto::BonjourReponse {
                version_protocole: VERSION_PROTOCOLE,
                version_ncs_emulee: String::new(),
                delai_nouvelle_session_ms: 0,
                delai_requete_ms: 0,
                delai_action_ms: 0,
                delai_arret_ms: 0,
                rappels_simultanes_max: 0,
                taille_max_message: 0,
                taille_max_ligne_journal: 0,
                composants: Vec::new(),
                modele_rappel_demande: 0,
                modele_rappel_effectif: 0,
                delai_ouverture_flux_ms: 0,
                periode_surveillance_parent_ms: 0,
                erreur: err(
                    proto::CodeErreur::VersionProtocole,
                    "VersionProtocole",
                    "version de protocole refusée",
                ),
            }));
        }
        let mut etat = lock(&self.vm.etat);
        if etat.statut == StatutVm::Prete {
            return Err(Status::already_exists("Bonjour déjà reçu"));
        }
        etat.statut = StatutVm::Prete;
        etat.paquets = d.paquets;
        let composants = self
            .vm
            .definition
            .composants
            .iter()
            .map(|c| proto::ComposantADemarrer {
                paquet: c.paquet.clone(),
                composant: c.composant.clone(),
                classe: c.classe.clone(),
                phase_demarrage: c.phase_demarrage.clone().unwrap_or_default(),
            })
            .collect();
        Ok(Response::new(proto::BonjourReponse {
            version_protocole: VERSION_PROTOCOLE,
            version_ncs_emulee: self.inner.config.version_ncs_emulee.clone(),
            delai_nouvelle_session_ms: millis(self.inner.config.delai_nouvelle_session),
            delai_requete_ms: millis(self.inner.config.delai_requete),
            delai_action_ms: millis(self.inner.config.delai_action),
            delai_arret_ms: millis(self.inner.config.delai_arret),
            rappels_simultanes_max: self.inner.config.rappels_simultanes_max,
            taille_max_message: self.inner.config.taille_max_message.min(u32::MAX as usize) as u32,
            taille_max_ligne_journal: self
                .inner
                .config
                .taille_max_ligne_journal
                .min(u32::MAX as usize) as u32,
            composants,
            modele_rappel_demande: if self.vm.definition.modele_rappel == ModeleRappel::Threading {
                0
            } else {
                1
            },
            modele_rappel_effectif: 0,
            delai_ouverture_flux_ms: millis(self.inner.config.delai_ouverture_flux),
            periode_surveillance_parent_ms: millis(self.inner.config.periode_surveillance_parent),
            erreur: None,
        }))
    }
    async fn rappels(
        &self,
        r: Request<tonic::Streaming<proto::MessageVm>>,
    ) -> Result<Response<Self::RappelsStream>, Status> {
        auth(&r, &self.vm)?;
        if lock(&self.vm.sorties).is_some() {
            return Err(Status::already_exists("flux déjà ouvert"));
        }
        let mut input = r.into_inner();
        let ouverture =
            tokio::time::timeout(self.inner.config.delai_ouverture_flux, input.message())
                .await
                .map_err(|_| Status::deadline_exceeded("ouverture du flux expirée"))?
                .map_err(|_| Status::unavailable("flux Rappels interrompu"))?
                .ok_or_else(|| Status::invalid_argument("message d'ouverture absent"))?;
        let nom = lock(&self.vm.etat).id.nom().to_owned();
        match ouverture.corps {
            Some(proto::message_vm::Corps::Ouverture(o)) if o.vm == nom => {}
            _ => return Err(Status::permission_denied("identité VM refusée")),
        }
        let (tx, rx) = mpsc::channel(64);
        *lock(&self.vm.sorties) = Some(tx.clone());
        let inner = self.inner.clone();
        let vm = self.vm.clone();
        tokio::spawn(async move {
            let mut faute = None;
            while let Ok(Some(msg)) = input.message().await {
                match msg.corps {
                    Some(proto::message_vm::Corps::Reponse(rep)) => {
                        if let Some(waiter) = lock(&vm.attente).remove(&rep.id_demande) {
                            let _ = waiter.send(rep);
                        } else {
                            faute = Some("réponse à une demande inconnue ou déjà reçue");
                            break;
                        }
                    }
                    _ => {
                        faute = Some("message inattendu sur le flux Rappels");
                        break;
                    }
                }
            }
            if !inner.arrete.load(Ordering::SeqCst) {
                // Une faute de protocole est la cause de la mort ; une simple fin de flux laisse le
                // superviseur dire pourquoi le processus est sorti (code, signal).
                if let Some(raison) = faute {
                    noter_cause_mort(
                        &vm,
                        ErreurVm {
                            classe: "ProtocolePont".into(),
                            message: raison.into(),
                            trace: String::new(),
                        },
                    );
                }
                if let Some(pid) = lock(&vm.enfant).as_ref().map(Child::id) {
                    tuer_groupe(pid);
                }
            }
            *lock(&vm.sorties) = None;
        });
        Ok(Response::new(
            tonic::codegen::tokio_stream::wrappers::ReceiverStream::new(rx),
        ))
    }
    async fn enregistrer_point(
        &self,
        r: Request<proto::EnregistrerPointDemande>,
    ) -> Result<Response<proto::EnregistrerPointReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identite(&self.vm, d.contexte.as_ref())?;
        if d.point.len() > 128 || d.classe.len() > 256 {
            return Err(Status::resource_exhausted("champ trop long"));
        }
        // Le contrat demande aussi que le point appartienne aux paquets de la VM, mais rien ne relie un
        // nom de point de service à un paquet (ni le YANG ni `DefinitionVm`) : seule l'identité (jeton
        // lié à la VM) et l'unicité du point sont contrôlées ici.
        let nom = self
            .vm
            .etat
            .lock()
            .map(|e| e.id.clone())
            .unwrap_or_else(|_| IdVm::nouveau("?"));
        let mut pts = lock(&self.inner.points);
        if pts.get(&d.point).is_some_and(|p| p.vm != nom) {
            return Err(Status::already_exists("point déjà enregistré"));
        }
        pts.insert(
            d.point.clone(),
            PointEnregistre {
                point: d.point,
                vm: nom,
                classe: assainir_ligne(&d.classe, 256),
                pre_modification: d.pre_modification,
                post_modification: d.post_modification,
            },
        );
        Ok(Response::new(proto::EnregistrerPointReponse {
            erreur: None,
        }))
    }
    async fn etat_composant(
        &self,
        r: Request<proto::EtatComposantDemande>,
    ) -> Result<Response<proto::EtatComposantReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identite(&self.vm, d.contexte.as_ref())?;
        let statut = match proto::StatutComposant::try_from(d.statut)
            .unwrap_or(proto::StatutComposant::Inconnu)
        {
            proto::StatutComposant::Demarre => StatutComposantVm::Demarre,
            proto::StatutComposant::Arrete => StatutComposantVm::Arrete,
            _ => StatutComposantVm::EnEchec,
        };
        let erreur = d.derniere_erreur.map(|e| ErreurVm {
            classe: assainir_ligne(&e.classe, 256),
            message: assainir_ligne(&e.message, 1024),
            trace: assainir_trace(&e.trace, 8192),
        });
        let mut et = lock(&self.vm.etat);
        if let Some(c) = et
            .composants
            .iter_mut()
            .find(|c| c.composant == d.composant && c.paquet == d.paquet)
        {
            c.statut = statut;
            c.erreur = erreur.clone()
        } else {
            et.composants.push(EtatComposantVm {
                paquet: assainir_ligne(&d.paquet, 128),
                composant: assainir_ligne(&d.composant, 128),
                classe: assainir_ligne(&d.classe, 256),
                statut,
                erreur,
            })
        }
        Ok(Response::new(proto::EtatComposantReponse { erreur: None }))
    }
    async fn ouvrir_session(
        &self,
        r: Request<proto::OuvrirSessionDemande>,
    ) -> Result<Response<proto::OuvrirSessionReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identite(&self.vm, d.contexte.as_ref())?;
        Ok(Response::new(proto::OuvrirSessionReponse {
            session: self.inner.prochain.fetch_add(1, Ordering::Relaxed),
            erreur: None,
        }))
    }
    async fn fermer_session(
        &self,
        r: Request<proto::FermerSessionDemande>,
    ) -> Result<Response<proto::FermerSessionReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identite(&self.vm, d.contexte.as_ref())?;
        Ok(Response::new(proto::FermerSessionReponse { erreur: None }))
    }
    async fn ouvrir_transaction(
        &self,
        r: Request<proto::OuvrirTransactionDemande>,
    ) -> Result<Response<proto::OuvrirTransactionReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identite(&self.vm, d.contexte.as_ref())?;
        if let Some(proto::ouvrir_transaction_demande::Cible::RattacheeA(id)) = d.cible {
            if lock(&self.vm.acces).contains_key(&id) {
                return Ok(Response::new(proto::OuvrirTransactionReponse {
                    transaction: id,
                    erreur: None,
                }));
            }
            return Err(Status::failed_precondition("transaction inconnue"));
        }
        Ok(Response::new(proto::OuvrirTransactionReponse {
            transaction: 0,
            erreur: err(
                proto::CodeErreur::NonSupporte,
                "NonSupporte",
                "OuvrirTransaction hors rappel n'est pas pris en charge",
            ),
        }))
    }
    async fn fermer_transaction(
        &self,
        r: Request<proto::FermerTransactionDemande>,
    ) -> Result<Response<proto::FermerTransactionReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identite(&self.vm, d.contexte.as_ref())?;
        Ok(Response::new(proto::FermerTransactionReponse {
            erreur: None,
        }))
    }
    async fn lire(
        &self,
        r: Request<proto::LireDemande>,
    ) -> Result<Response<proto::LireReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identite(&self.vm, d.contexte.as_ref())?;
        let c = d
            .contexte
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("contexte absent"))?;
        champ(&d.chemin, 4096)?;
        let a = acces(&self.vm, c)?;
        let delai = delai_requete(&self.vm, c.transaction, self.inner.config.delai_requete);
        let res = tokio::time::timeout(delai, a.lire(&d.chemin)).await;
        match res {
            Ok(Ok(v)) => Ok(Response::new(proto::LireReponse {
                present: v.is_some(),
                valeur: v.unwrap_or_default(),
                erreur: None,
            })),
            Ok(Err(e)) => Ok(Response::new(proto::LireReponse {
                present: false,
                valeur: String::new(),
                erreur: Some(erreur_service(e)),
            })),
            Err(_) => Ok(Response::new(proto::LireReponse {
                present: false,
                valeur: String::new(),
                erreur: err(
                    proto::CodeErreur::Delai,
                    "DelaiDepasse",
                    "requete a dépassé son délai",
                ),
            })),
        }
    }
    async fn ecrire(
        &self,
        r: Request<proto::EcrireDemande>,
    ) -> Result<Response<proto::EcrireReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identite(&self.vm, d.contexte.as_ref())?;
        champ(&d.chemin, 4096)?;
        champ(&d.valeur, 1024 * 1024)?;
        let c = d
            .contexte
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("contexte absent"))?;
        let a = acces(&self.vm, c)?;
        let delai = delai_requete(&self.vm, c.transaction, self.inner.config.delai_requete);
        let x = tokio::time::timeout(delai, a.ecrire(&d.chemin, &d.valeur)).await;
        Ok(Response::new(proto::EcrireReponse {
            erreur: match x {
                Ok(Ok(())) => None,
                Ok(Err(e)) => Some(erreur_service(e)),
                Err(_) => err(
                    proto::CodeErreur::Delai,
                    "DelaiDepasse",
                    "requete a dépassé son délai",
                ),
            },
        }))
    }
    async fn creer(
        &self,
        r: Request<proto::CreerDemande>,
    ) -> Result<Response<proto::CreerReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identite(&self.vm, d.contexte.as_ref())?;
        champ(&d.chemin, 4096)?;
        let c = d
            .contexte
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("contexte absent"))?;
        let a = acces(&self.vm, c)?;
        let delai = delai_requete(&self.vm, c.transaction, self.inner.config.delai_requete);
        let x = tokio::time::timeout(delai, a.creer(&d.chemin)).await;
        Ok(Response::new(proto::CreerReponse {
            erreur: match x {
                Ok(Ok(())) => None,
                Ok(Err(e)) => Some(erreur_service(e)),
                Err(_) => err(
                    proto::CodeErreur::Delai,
                    "DelaiDepasse",
                    "requete a dépassé son délai",
                ),
            },
        }))
    }
    async fn supprimer(
        &self,
        r: Request<proto::SupprimerDemande>,
    ) -> Result<Response<proto::SupprimerReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identite(&self.vm, d.contexte.as_ref())?;
        champ(&d.chemin, 4096)?;
        let c = d
            .contexte
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("contexte absent"))?;
        let a = acces(&self.vm, c)?;
        let delai = delai_requete(&self.vm, c.transaction, self.inner.config.delai_requete);
        let x = tokio::time::timeout(delai, a.supprimer(&d.chemin)).await;
        Ok(Response::new(proto::SupprimerReponse {
            erreur: match x {
                Ok(Ok(())) => None,
                Ok(Err(e)) => Some(erreur_service(e)),
                Err(_) => err(
                    proto::CodeErreur::Delai,
                    "DelaiDepasse",
                    "requete a dépassé son délai",
                ),
            },
        }))
    }
    async fn existe(
        &self,
        r: Request<proto::ExisteDemande>,
    ) -> Result<Response<proto::ExisteReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identite(&self.vm, d.contexte.as_ref())?;
        champ(&d.chemin, 4096)?;
        let c = d
            .contexte
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("contexte absent"))?;
        let a = acces(&self.vm, c)?;
        let delai = delai_requete(&self.vm, c.transaction, self.inner.config.delai_requete);
        let x = tokio::time::timeout(delai, a.existe(&d.chemin)).await;
        Ok(Response::new(proto::ExisteReponse {
            existe: x
                .as_ref()
                .ok()
                .and_then(|r| r.as_ref().ok())
                .copied()
                .unwrap_or(false),
            erreur: match x {
                Ok(Ok(_)) => None,
                Ok(Err(e)) => Some(erreur_service(e)),
                Err(_) => err(
                    proto::CodeErreur::Delai,
                    "DelaiDepasse",
                    "requete a dépassé son délai",
                ),
            },
        }))
    }
    async fn lister_cles(
        &self,
        r: Request<proto::ListerClesDemande>,
    ) -> Result<Response<proto::ListerClesReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identite(&self.vm, d.contexte.as_ref())?;
        champ(&d.chemin, 4096)?;
        let c = d
            .contexte
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("contexte absent"))?;
        let a = acces(&self.vm, c)?;
        let depuis = d.depuis.map(|k| k.valeurs);
        let delai = delai_requete(&self.vm, c.transaction, self.inner.config.delai_requete);
        let x = tokio::time::timeout(
            delai,
            a.lister_cles(&d.chemin, depuis.as_deref(), d.taille_lot.min(1000)),
        )
        .await;
        match x {
            Ok(Ok(l)) => Ok(Response::new(proto::ListerClesReponse {
                cles: l
                    .cles
                    .into_iter()
                    .map(|v| proto::Cle { valeurs: v })
                    .collect(),
                suite: l.reprise.is_some(),
                reprise: l.reprise.map(|v| proto::Cle { valeurs: v }),
                erreur: None,
            })),
            Ok(Err(e)) => Ok(Response::new(proto::ListerClesReponse {
                cles: vec![],
                suite: false,
                reprise: None,
                erreur: Some(erreur_service(e)),
            })),
            Err(_) => Ok(Response::new(proto::ListerClesReponse {
                cles: vec![],
                suite: false,
                reprise: None,
                erreur: err(
                    proto::CodeErreur::Delai,
                    "DelaiDepasse",
                    "requete a dépassé son délai",
                ),
            })),
        }
    }
    async fn schema(
        &self,
        r: Request<proto::SchemaDemande>,
    ) -> Result<Response<proto::SchemaReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identite(&self.vm, d.contexte.as_ref())?;
        champ(&d.chemin, 4096)?;
        let c = d
            .contexte
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("contexte absent"))?;
        let a = acces(&self.vm, c)?;
        let delai = delai_requete(&self.vm, c.transaction, self.inner.config.delai_requete);
        match tokio::time::timeout(delai, a.schema(&d.chemin)).await {
            Ok(Ok(n)) => Ok(Response::new(proto::SchemaReponse {
                noeud: Some(noeud_proto(n)),
                erreur: None,
            })),
            Ok(Err(e)) => Ok(Response::new(proto::SchemaReponse {
                noeud: None,
                erreur: Some(erreur_service(e)),
            })),
            Err(_) => Ok(Response::new(proto::SchemaReponse {
                noeud: None,
                erreur: err(
                    proto::CodeErreur::Delai,
                    "DelaiDepasse",
                    "requete a dépassé son délai",
                ),
            })),
        }
    }
    async fn appliquer_template(
        &self,
        r: Request<proto::AppliquerTemplateDemande>,
    ) -> Result<Response<proto::AppliquerTemplateReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identite(&self.vm, d.contexte.as_ref())?;
        if d.variables.len() > 1024 {
            return Err(Status::resource_exhausted("trop de variables"));
        }
        let c = d
            .contexte
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("contexte absent"))?;
        let a = acces(&self.vm, c)?;
        let delai = delai_requete(&self.vm, c.transaction, self.inner.config.delai_requete);
        let p = nos_services::servicepoint::ParametresTemplate {
            nom: assainir_ligne(&d.nom, 256),
            variables: d.variables.into_iter().map(|v| (v.nom, v.valeur)).collect(),
            chemin_contexte: (!d.chemin_contexte.is_empty()).then_some(d.chemin_contexte),
            drapeaux: d.drapeaux,
        };
        let x = tokio::time::timeout(delai, a.appliquer_template(&p)).await;
        Ok(Response::new(proto::AppliquerTemplateReponse {
            erreur: match x {
                Ok(Ok(())) => None,
                Ok(Err(e)) => Some(erreur_service(e)),
                Err(_) => err(
                    proto::CodeErreur::Delai,
                    "DelaiDepasse",
                    "requete a dépassé son délai",
                ),
            },
        }))
    }
    async fn valider(
        &self,
        r: Request<proto::ValiderDemande>,
    ) -> Result<Response<proto::ValiderReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identite(&self.vm, d.contexte.as_ref())?;
        let c = d
            .contexte
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("contexte absent"))?;
        let a = acces(&self.vm, c)?;
        let delai = delai_requete(&self.vm, c.transaction, self.inner.config.delai_requete);
        match tokio::time::timeout(delai, a.valider()).await {
            Ok(Ok(v)) => Ok(Response::new(proto::ValiderReponse {
                avertissements: v,
                erreur: None,
            })),
            Ok(Err(e)) => Ok(Response::new(proto::ValiderReponse {
                avertissements: vec![],
                erreur: Some(erreur_service(e)),
            })),
            Err(_) => Ok(Response::new(proto::ValiderReponse {
                avertissements: vec![],
                erreur: err(
                    proto::CodeErreur::Delai,
                    "DelaiDepasse",
                    "requete a dépassé son délai",
                ),
            })),
        }
    }
    async fn appliquer(
        &self,
        r: Request<proto::AppliquerDemande>,
    ) -> Result<Response<proto::AppliquerReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identite(&self.vm, d.contexte.as_ref())?;
        Ok(Response::new(proto::AppliquerReponse {
            resultat: String::new(),
            erreur: err(
                proto::CodeErreur::NonSupporte,
                "NonSupporte",
                "Appliquer est réservé au gestionnaire de service",
            ),
        }))
    }
    async fn abandonner(
        &self,
        r: Request<proto::AbandonnerDemande>,
    ) -> Result<Response<proto::AbandonnerReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identite(&self.vm, d.contexte.as_ref())?;
        Ok(Response::new(proto::AbandonnerReponse {
            erreur: err(
                proto::CodeErreur::NonSupporte,
                "NonSupporte",
                "Abandonner est réservé au gestionnaire de service",
            ),
        }))
    }
    async fn journal(
        &self,
        r: Request<proto::JournalDemande>,
    ) -> Result<Response<proto::JournalReponse>, Status> {
        auth(&r, &self.vm)?;
        let d = r.into_inner();
        identite(&self.vm, d.contexte.as_ref())?;
        champ(&d.composant, 128)?;
        if autoriser_journal(
            &self.vm.limiteur_journal,
            self.inner.config.debit_journal_max,
        ) {
            let message = assainir_ligne(&d.message, self.inner.config.taille_max_ligne_journal);
            let nom_vm = lock(&self.vm.etat).id.nom().to_owned();
            tracing::info!(target:"nos_compat::python",vm=%nom_vm,component=%format!("paquet:{}",d.composant),message=%message);
        }
        Ok(Response::new(proto::JournalReponse {}))
    }
}

fn champ(s: &str, max: usize) -> Result<(), RpcErreur> {
    if s.len() > max {
        Err(RpcErreur {
            code: tonic::Code::ResourceExhausted,
            message: "champ du protocole trop long",
        })
    } else {
        Ok(())
    }
}
fn noeud_proto(n: nos_services::servicepoint::DescriptionNoeud) -> proto::DescriptionNoeud {
    use nos_services::servicepoint::GenreNoeud as G;
    proto::DescriptionNoeud {
        nom: n.nom,
        espace_de_noms: n.espace_de_noms,
        genre: match n.genre {
            G::Autre => 0,
            G::Conteneur => 1,
            G::Liste => 2,
            G::Feuille => 3,
            G::ListeDeFeuilles => 4,
        },
        type_yang: n.type_yang.unwrap_or_default(),
        cles: n.cles,
        enfants: n.enfants,
        presence: n.presence,
        config: n.config,
    }
}

struct RappelPont {
    inner: Arc<Interne>,
    point: String,
}

struct MesureRappel {
    inner: Arc<Interne>,
    debut: tokio::time::Instant,
    succes: bool,
}

impl MesureRappel {
    fn nouveau(inner: Arc<Interne>) -> MesureRappel {
        let mut compteurs = lock(&inner.compteurs);
        compteurs.rappels = compteurs.rappels.saturating_add(1);
        drop(compteurs);
        MesureRappel {
            inner,
            debut: tokio::time::Instant::now(),
            succes: false,
        }
    }
}

impl Drop for MesureRappel {
    fn drop(&mut self) {
        let mut compteurs = lock(&self.inner.compteurs);
        compteurs.duree_rappels_ms = compteurs
            .duree_rappels_ms
            .saturating_add(self.debut.elapsed().as_millis().min(u64::MAX as u128) as u64);
        if !self.succes {
            compteurs.rappels_en_erreur = compteurs.rappels_en_erreur.saturating_add(1);
        }
    }
}

impl nos_services::servicepoint::RappelServiceExterne for RappelPont {
    fn creer(
        &self,
        c: nos_services::servicepoint::ContexteRappel,
    ) -> nos_services::servicepoint::FuturRappel<
        '_,
        Result<
            nos_services::servicepoint::ResultatRappel,
            nos_services::servicepoint::ErreurRappelExterne,
        >,
    > {
        Box::pin(async move { rappel_creer(&self.inner, &self.point, c).await })
    }
    fn capacites(&self) -> nos_services::servicepoint::CapacitesRappel {
        lock(&self.inner.points)
            .get(&self.point)
            .map(|p| nos_services::servicepoint::CapacitesRappel {
                pre_modification: p.pre_modification,
                post_modification: p.post_modification,
            })
            .unwrap_or_default()
    }
}
async fn rappel_creer(
    i: &Arc<Interne>,
    point: &str,
    c: nos_services::servicepoint::ContexteRappel,
) -> Result<
    nos_services::servicepoint::ResultatRappel,
    nos_services::servicepoint::ErreurRappelExterne,
> {
    let mut mesure = MesureRappel::nouveau(i.clone());
    let delai = c
        .delai
        .unwrap_or(i.config.delai_requete)
        .min(i.config.delai_requete)
        .min(Duration::from_millis(u32::MAX as u64));
    let debut = tokio::time::Instant::now();
    let echeance = debut.checked_add(delai).unwrap_or(debut);
    let p = lock(&i.points)
        .get(point)
        .cloned()
        .ok_or(nos_services::servicepoint::ErreurRappelExterne::Absent)?;
    let vm = lock(&i.vms).get(p.vm.nom()).cloned().ok_or_else(|| {
        nos_services::servicepoint::ErreurRappelExterne::VmMorte {
            vm: p.vm.nom().into(),
        }
    })?;
    loop {
        let statut = lock(&vm.etat).statut;
        if matches!(statut, StatutVm::EnEchec | StatutVm::Arretee) {
            return Err(nos_services::servicepoint::ErreurRappelExterne::VmMorte {
                vm: p.vm.nom().into(),
            });
        }
        if lock(&vm.sorties).is_some() {
            break;
        }
        let restant = echeance.saturating_duration_since(tokio::time::Instant::now());
        if restant.is_zero() {
            let mut compteurs = lock(&i.compteurs);
            compteurs.delais_depasses = compteurs.delais_depasses.saturating_add(1);
            return Err(
                nos_services::servicepoint::ErreurRappelExterne::DelaiDepasse {
                    delai_ms: millis(delai) as u64,
                },
            );
        }
        tokio::time::sleep(restant.min(Duration::from_millis(10))).await;
    }
    let permit = tokio::time::timeout_at(echeance, vm.semaphore.acquire())
        .await
        .map_err(|_| {
            let mut compteurs = lock(&i.compteurs);
            compteurs.delais_depasses = compteurs.delais_depasses.saturating_add(1);
            nos_services::servicepoint::ErreurRappelExterne::DelaiDepasse {
                delai_ms: millis(delai) as u64,
            }
        })?
        .map_err(
            |_| nos_services::servicepoint::ErreurRappelExterne::VmMorte {
                vm: p.vm.nom().into(),
            },
        )?;
    let sender = lock(&vm.sorties).clone().ok_or_else(|| {
        nos_services::servicepoint::ErreurRappelExterne::VmMorte {
            vm: p.vm.nom().into(),
        }
    })?;
    let traceparent = c
        .traceparent
        .filter(|trace| !trace.is_empty())
        .map(|trace| assainir_ligne(&trace, 128))
        .or_else(nouveau_traceparent)
        .ok_or_else(
            || nos_services::servicepoint::ErreurRappelExterne::Protocole {
                raison: "source d'aléa système indisponible pour la trace".into(),
            },
        )?;
    let tx = i.prochain.fetch_add(1, Ordering::Relaxed);
    lock(&vm.acces).insert(tx, c.acces.clone());
    lock(&vm.echeances).insert(tx, echeance);
    let id = i.prochain.fetch_add(1, Ordering::Relaxed);
    let (ot, or) = oneshot::channel();
    lock(&vm.attente).insert(id, ot);
    let props = c
        .proprietes
        .iter()
        .map(|(nom, valeur)| proto::Propriete {
            nom: nom.clone(),
            valeur: valeur.clone(),
        })
        .collect();
    let msg = proto::MessageServeur {
        id_demande: id,
        corps: Some(proto::message_serveur::Corps::Create(
            proto::DemandeCreate {
                contexte: Some(proto::Contexte {
                    vm: p.vm.nom().into(),
                    transaction: tx,
                    traceparent,
                }),
                point: point.into(),
                chemin_service: c.chemin_service,
                proprietes: props,
                delai_ms: millis(delai),
            },
        )),
    };
    let envoi = tokio::time::timeout_at(echeance, sender.send(Ok(msg))).await;
    match envoi {
        Ok(Ok(())) => {}
        Ok(Err(_)) => {
            lock(&vm.acces).remove(&tx);
            lock(&vm.echeances).remove(&tx);
            lock(&vm.attente).remove(&id);
            drop(permit);
            return Err(nos_services::servicepoint::ErreurRappelExterne::VmMorte {
                vm: p.vm.nom().into(),
            });
        }
        Err(_) => {
            lock(&vm.acces).remove(&tx);
            lock(&vm.echeances).remove(&tx);
            lock(&vm.attente).remove(&id);
            drop(permit);
            let mut compteurs = lock(&i.compteurs);
            compteurs.delais_depasses = compteurs.delais_depasses.saturating_add(1);
            drop(compteurs);
            noter_delai(&vm, millis(delai));
            tuer_vm_bloquee(&vm);
            return Err(
                nos_services::servicepoint::ErreurRappelExterne::DelaiDepasse {
                    delai_ms: millis(delai) as u64,
                },
            );
        }
    }
    let result = tokio::time::timeout_at(echeance, or).await;
    lock(&vm.acces).remove(&tx);
    lock(&vm.echeances).remove(&tx);
    drop(permit);
    match result {
        Err(_) => {
            let mut compteurs = lock(&i.compteurs);
            compteurs.delais_depasses = compteurs.delais_depasses.saturating_add(1);
            drop(compteurs);
            noter_delai(&vm, millis(delai));
            tuer_vm_bloquee(&vm);
            Err(
                nos_services::servicepoint::ErreurRappelExterne::DelaiDepasse {
                    delai_ms: millis(delai) as u64,
                },
            )
        }
        Ok(Err(_)) => Err(nos_services::servicepoint::ErreurRappelExterne::VmMorte {
            vm: p.vm.nom().into(),
        }),
        Ok(Ok(rep)) => match rep.resultat {
            Some(proto::reponse_rappel::Resultat::Succes(s)) => {
                mesure.succes = true;
                Ok(nos_services::servicepoint::ResultatRappel {
                    proprietes: s
                        .proprietes
                        .into_iter()
                        .map(|p| (p.nom, p.valeur))
                        .collect(),
                })
            }
            Some(proto::reponse_rappel::Resultat::Erreur(e)) => {
                match proto::CodeErreur::try_from(e.code).ok() {
                    Some(proto::CodeErreur::Exception) => {
                        Err(nos_services::servicepoint::ErreurRappelExterne::Exception {
                            classe: assainir_ligne(&e.classe, 256),
                            message: assainir_ligne(&e.message, 1024),
                            trace: assainir_trace(&e.trace, 8192),
                        })
                    }
                    Some(proto::CodeErreur::Interne) if e.classe == "VmMorte" => {
                        Err(nos_services::servicepoint::ErreurRappelExterne::VmMorte {
                            vm: p.vm.nom().into(),
                        })
                    }
                    Some(proto::CodeErreur::Delai) => Err(
                        nos_services::servicepoint::ErreurRappelExterne::DelaiDepasse {
                            delai_ms: millis(delai) as u64,
                        },
                    ),
                    _ => Err(nos_services::servicepoint::ErreurRappelExterne::Protocole {
                        raison: assainir_ligne(&e.message, 1024),
                    }),
                }
            }
            None => Err(nos_services::servicepoint::ErreurRappelExterne::Protocole {
                raison: "réponse sans résultat".into(),
            }),
        },
    }
}

// ---------------------------------------------------------------------------------------------
// Tolérance de l'autorité HTTP/2 envoyée par `grpcio` sur une socket Unix
// ---------------------------------------------------------------------------------------------
//
// Pour une cible `unix:/chemin`, le client Python (C-core) envoie `:authority: tmp%2Fx.sock`
// (le chemin, sans le premier `/`, avec `/` codé `%2F`) ; aucune forme d'adresse ne change cela.
// La couche HTTP/2 du serveur (`h2`, `server.rs`, conversion en `uri::Authority`) refuse ce `%`
// (`malformed headers: malformed authority ... invalid authority`), ferme le flux par
// `RST_STREAM(PROTOCOL_ERROR)` avant tout code de `hyper` ou `tonic` : le client voit `INTERNAL`.
// Rien ne règle ce contrôle dans `h2`, `hyper` ou `tonic`. Le pont enveloppe donc chaque connexion
// acceptée : la lecture est analysée trame par trame, et dans un bloc d'en-têtes HPACK, une valeur
// d'`:authority` non compressée (Huffman) reçoit `_` à la place de chaque `%`. La longueur ne
// change pas : la table dynamique HPACK du client et celle du serveur restent d'accord. L'autorité
// n'est lue nulle part ailleurs. Tout ce qui n'est pas reconnu passe sans changement.

/// Préface HTTP/2 que tout client envoie en premier.
const PREFACE_HTTP2: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const TAILLE_ENTETE_TRAME: usize = 9;
/// Au-delà, une trame n'est plus analysée (le flux passe sans changement).
const TAILLE_MAX_TRAME_ANALYSEE: usize = 64 * 1024;
const TYPE_TRAME_HEADERS: u8 = 0x1;
const DRAPEAU_END_HEADERS: u8 = 0x4;
const DRAPEAU_PADDED: u8 = 0x8;
const DRAPEAU_PRIORITY: u8 = 0x20;
const TAILLE_LECTURE: usize = 8 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
enum EtapeFlux {
    Preface,
    Trames,
    Direct,
}

/// Connexion dont la lecture est filtrée par [`normaliser_autorite`]. L'écriture est transmise telle quelle.
struct FluxAutoriteTolerante<IO> {
    flux: IO,
    etape: EtapeFlux,
    attente: Vec<u8>,
    prets: usize,
    rendus: usize,
    fin: bool,
}

impl<IO> FluxAutoriteTolerante<IO> {
    fn nouveau(flux: IO) -> Self {
        Self {
            flux,
            etape: EtapeFlux::Preface,
            attente: Vec::new(),
            prets: 0,
            rendus: 0,
            fin: false,
        }
    }

    /// Valide (et corrige) toutes les unités complètes de `attente`.
    fn analyser(&mut self) {
        loop {
            match self.etape {
                EtapeFlux::Direct => {
                    self.prets = self.attente.len();
                    return;
                }
                EtapeFlux::Preface => {
                    let Some(debut) = self.attente.get(self.prets..) else {
                        return;
                    };
                    if debut.len() < PREFACE_HTTP2.len() {
                        return;
                    }
                    if debut.starts_with(PREFACE_HTTP2) {
                        self.prets += PREFACE_HTTP2.len();
                        self.etape = EtapeFlux::Trames;
                    } else {
                        self.etape = EtapeFlux::Direct;
                    }
                }
                EtapeFlux::Trames => {
                    let Some(restant) = self.attente.get_mut(self.prets..) else {
                        return;
                    };
                    let Some((entete, suite)) =
                        restant.split_first_chunk_mut::<TAILLE_ENTETE_TRAME>()
                    else {
                        return;
                    };
                    let longueur = (usize::from(entete[0]) << 16)
                        | (usize::from(entete[1]) << 8)
                        | usize::from(entete[2]);
                    if longueur > TAILLE_MAX_TRAME_ANALYSEE {
                        self.etape = EtapeFlux::Direct;
                        continue;
                    }
                    let Some(charge) = suite.get_mut(..longueur) else {
                        return;
                    };
                    let (type_trame, drapeaux) = (entete[3], entete[4]);
                    if type_trame == TYPE_TRAME_HEADERS && drapeaux & DRAPEAU_END_HEADERS != 0 {
                        normaliser_autorite(charge, drapeaux);
                    }
                    self.prets += TAILLE_ENTETE_TRAME + longueur;
                }
            }
        }
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for FluxAutoriteTolerante<IO> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        loop {
            if self.rendus < self.prets {
                let (debut, fin) = (self.rendus, self.prets);
                let n = buf.remaining().min(fin - debut);
                if let Some(tranche) = self.attente.get(debut..debut + n) {
                    buf.put_slice(tranche);
                }
                self.rendus += n;
                return Poll::Ready(Ok(()));
            }
            if self.prets > 0 {
                let prets = self.prets;
                self.attente.drain(..prets);
                self.prets = 0;
                self.rendus = 0;
            }
            if self.fin {
                return Poll::Ready(Ok(()));
            }
            let mut morceau = [0u8; TAILLE_LECTURE];
            let mut lecture = ReadBuf::new(&mut morceau);
            match Pin::new(&mut self.flux).poll_read(cx, &mut lecture) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
            if lecture.filled().is_empty() {
                self.fin = true;
                self.prets = self.attente.len();
            } else {
                self.attente.extend_from_slice(lecture.filled());
                self.analyser();
            }
        }
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for FluxAutoriteTolerante<IO> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.flux).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.flux).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.flux).poll_shutdown(cx)
    }
}

impl<IO: tonic::transport::server::Connected> tonic::transport::server::Connected
    for FluxAutoriteTolerante<IO>
{
    type ConnectInfo = IO::ConnectInfo;
    fn connect_info(&self) -> Self::ConnectInfo {
        self.flux.connect_info()
    }
}

/// Entier HPACK (RFC 7541 § 5.1) : rend `(valeur, position suivante)`.
fn lire_entier_hpack(bloc: &[u8], pos: usize, bits: u32) -> Option<(usize, usize)> {
    let masque = (1usize << bits) - 1;
    let mut valeur = usize::from(*bloc.get(pos)?) & masque;
    let mut pos = pos + 1;
    if valeur < masque {
        return Some((valeur, pos));
    }
    let mut decalage = 0u32;
    loop {
        let octet = *bloc.get(pos)?;
        pos += 1;
        valeur = valeur.checked_add(usize::from(octet & 0x7f).checked_shl(decalage)?)?;
        if octet & 0x80 == 0 {
            return Some((valeur, pos));
        }
        decalage += 7;
        if decalage > 28 {
            return None;
        }
    }
}

/// Chaîne HPACK : rend `(codée Huffman, début, fin)` ; `None` si elle sort du bloc.
fn lire_chaine_hpack(bloc: &[u8], pos: usize) -> Option<(bool, usize, usize)> {
    let huffman = *bloc.get(pos)? & 0x80 != 0;
    let (longueur, debut) = lire_entier_hpack(bloc, pos, 7)?;
    let fin = debut.checked_add(longueur)?;
    (fin <= bloc.len()).then_some((huffman, debut, fin))
}

/// Remplace chaque `%` d'une valeur `:authority` non Huffman par `_` (même longueur) dans un bloc
/// d'en-têtes HPACK (charge d'une trame HEADERS complète). Un bloc mal formé est laissé tel quel.
fn normaliser_autorite(charge: &mut [u8], drapeaux: u8) {
    let mut fin = charge.len();
    let mut pos = 0;
    if drapeaux & DRAPEAU_PADDED != 0 {
        let Some(&bourrage) = charge.first() else {
            return;
        };
        pos = 1;
        fin = match fin.checked_sub(usize::from(bourrage)) {
            Some(f) => f,
            None => return,
        };
    }
    if drapeaux & DRAPEAU_PRIORITY != 0 {
        pos += 5;
    }
    let Some(bloc) = charge.get_mut(..fin) else {
        return;
    };
    while pos < bloc.len() {
        let octet = bloc[pos];
        let bits = if octet & 0x80 != 0 {
            match lire_entier_hpack(bloc, pos, 7) {
                Some((_, suite)) => {
                    pos = suite;
                    continue;
                }
                None => return,
            }
        } else if octet & 0xC0 == 0x40 {
            6
        } else if octet & 0xE0 == 0x20 {
            match lire_entier_hpack(bloc, pos, 5) {
                Some((_, suite)) => {
                    pos = suite;
                    continue;
                }
                None => return,
            }
        } else {
            4
        };
        let Some((indice, suite)) = lire_entier_hpack(bloc, pos, bits) else {
            return;
        };
        pos = suite;
        // Indice 1 de la table statique : `:authority`.
        let mut autorite = indice == 1;
        if indice == 0 {
            let Some((huffman, debut, fin_nom)) = lire_chaine_hpack(bloc, pos) else {
                return;
            };
            autorite = !huffman && bloc.get(debut..fin_nom) == Some(b":authority".as_slice());
            pos = fin_nom;
        }
        let Some((huffman, debut, fin_valeur)) = lire_chaine_hpack(bloc, pos) else {
            return;
        };
        if autorite
            && !huffman
            && let Some(valeur) = bloc.get_mut(debut..fin_valeur)
        {
            for o in valeur.iter_mut().filter(|o| **o == b'%') {
                *o = b'_';
            }
        }
        pos = fin_valeur;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn bloc_autorite(valeur: &[u8]) -> Vec<u8> {
        let mut b = vec![0x40, 0x05];
        b.extend_from_slice(b":path");
        b.push(0x04);
        b.extend_from_slice(b"/a/b");
        b.extend_from_slice(&[0x40, 0x0a]);
        b.extend_from_slice(b":authority");
        b.push(valeur.len() as u8);
        b.extend_from_slice(valeur);
        b.extend_from_slice(&[0x83, 0x86]);
        b
    }
    fn trame_headers(drapeaux: u8, charge: &[u8]) -> Vec<u8> {
        let n = charge.len();
        let mut t = vec![
            (n >> 16) as u8,
            (n >> 8) as u8,
            n as u8,
            TYPE_TRAME_HEADERS,
            drapeaux,
            0,
            0,
            0,
            1,
        ];
        t.extend_from_slice(charge);
        t
    }
    #[test]
    fn autorite_percent_encodee_est_normalisee_a_longueur_egale() {
        let mut b = bloc_autorite(b"tmp%2Fx.sock");
        let avant = b.len();
        normaliser_autorite(&mut b, DRAPEAU_END_HEADERS);
        assert_eq!(b.len(), avant);
        assert_eq!(b, bloc_autorite(b"tmp_2Fx.sock"));
    }
    #[test]
    fn autorite_sans_pourcent_et_blocs_mal_formes_restent_intacts() {
        let mut b = bloc_autorite(b"localhost");
        normaliser_autorite(&mut b, DRAPEAU_END_HEADERS);
        assert_eq!(b, bloc_autorite(b"localhost"));
        let mut coupe = bloc_autorite(b"tmp%2Fx.sock");
        coupe.truncate(coupe.len() - 8);
        let copie = coupe.clone();
        normaliser_autorite(&mut coupe, DRAPEAU_END_HEADERS);
        assert_eq!(coupe, copie);
        let mut vide: Vec<u8> = Vec::new();
        normaliser_autorite(&mut vide, DRAPEAU_PADDED);
        assert!(vide.is_empty());
    }
    #[test]
    fn autorite_avec_bourrage_priorite_et_nom_indexe() {
        let mut charge = vec![2, 0, 0, 0, 0, 0];
        charge.extend_from_slice(&bloc_autorite(b"a%2Fb"));
        charge.extend_from_slice(&[0, 0]);
        normaliser_autorite(&mut charge, DRAPEAU_PADDED | DRAPEAU_PRIORITY);
        let mut attendu = vec![2, 0, 0, 0, 0, 0];
        attendu.extend_from_slice(&bloc_autorite(b"a_2Fb"));
        attendu.extend_from_slice(&[0, 0]);
        assert_eq!(charge, attendu);
        // Nom indexé (indice 1) sans indexation : 0x01 puis la valeur.
        let mut indexe = vec![0x01, 0x05];
        indexe.extend_from_slice(b"a%2Fb");
        normaliser_autorite(&mut indexe, 0);
        assert_eq!(&indexe[2..], b"a_2Fb");
        // Valeur Huffman : inchangée.
        let mut huff = vec![0x01, 0x85];
        huff.extend_from_slice(b"a%2Fb");
        normaliser_autorite(&mut huff, 0);
        assert_eq!(&huff[2..], b"a%2Fb");
        // Mise à jour de table et entier indexé sont sautés.
        let mut saut = vec![0x3f, 0x01, 0x82];
        saut.extend_from_slice(&[0x01, 0x03]);
        saut.extend_from_slice(b"a%b");
        normaliser_autorite(&mut saut, 0);
        assert_eq!(&saut[5..], b"a_b");
    }
    #[tokio::test]
    async fn flux_filtre_les_trames_decoupees_et_laisse_passer_le_reste() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut entree = PREFACE_HTTP2.to_vec();
        entree.extend_from_slice(&trame_headers(
            DRAPEAU_END_HEADERS,
            &bloc_autorite(b"tmp%2Fx.sock"),
        ));
        entree.extend_from_slice(&[0, 0, 1, 0, 0, 0, 0, 0, 1, 7]);
        let mut attendu = PREFACE_HTTP2.to_vec();
        attendu.extend_from_slice(&trame_headers(
            DRAPEAU_END_HEADERS,
            &bloc_autorite(b"tmp_2Fx.sock"),
        ));
        attendu.extend_from_slice(&[0, 0, 1, 0, 0, 0, 0, 0, 1, 7]);
        let (mut client, serveur) = tokio::io::duplex(64);
        let ecrivain = tokio::spawn(async move {
            for morceau in entree.chunks(5) {
                if client.write_all(morceau).await.is_err() {
                    return;
                }
            }
            let _ = client.shutdown().await;
        });
        let mut flux = FluxAutoriteTolerante::nouveau(serveur);
        let mut recu = Vec::new();
        let lu = flux.read_to_end(&mut recu).await;
        assert!(lu.is_ok());
        assert_eq!(recu, attendu);
        assert!(ecrivain.await.is_ok());
        // Autre protocole : passe sans changement ; l'écriture est transmise.
        let (mut client, serveur) = tokio::io::duplex(64);
        assert!(
            client
                .write_all(b"GET / HTTP/1.1\r\nHost: tmp%2Fx\r\n\r\n")
                .await
                .is_ok()
        );
        assert!(client.shutdown().await.is_ok());
        let mut flux = FluxAutoriteTolerante::nouveau(serveur);
        let mut recu = Vec::new();
        assert!(flux.read_to_end(&mut recu).await.is_ok());
        assert_eq!(recu, b"GET / HTTP/1.1\r\nHost: tmp%2Fx\r\n\r\n");
        assert!(flux.write_all(b"ok").await.is_ok());
        assert!(flux.flush().await.is_ok());
        let mut retour = [0u8; 2];
        assert!(client.read_exact(&mut retour).await.is_ok());
        assert_eq!(&retour, b"ok");
    }
    use std::io::Cursor;
    #[test]
    fn assainissement_borne_les_lignes_et_le_controle() {
        let s = assainir_ligne("abc\nxyz", 5);
        assert!(s.len() <= 5);
        assert!(!s.contains('\n'));
    }
    #[test]
    fn attente_relance_double_et_plafonne() {
        let s = Superviseur::nouveau(Duration::from_millis(300), Duration::from_secs(2), 5);
        assert_eq!(s.attente_relance(3), Duration::from_millis(1200));
        assert_eq!(s.attente_relance(8), Duration::from_secs(2));
    }
    #[test]
    fn comparaison_jeton_tient_compte_de_la_longueur() {
        assert!(constant_time(b"abc", b"abc"));
        assert!(!constant_time(b"abc", b"ab"));
    }

    #[test]
    fn lecture_journal_ne_stocke_que_la_borne_et_draine_la_ligne() {
        let mut reader = Cursor::new(vec![b'x'; 1024 * 1024]);
        let mut line = Vec::new();
        let resultat = lire_ligne_bornee(&mut reader, &mut line, 32);
        assert!(resultat.is_ok());
        let (longueur, tronquee) = match resultat {
            Ok(v) => v,
            Err(e) => panic!("lecture du flux de journal: {e}"),
        };
        assert_eq!(longueur, 1024 * 1024);
        assert!(tronquee);
        assert_eq!(line, vec![b'x'; 32]);
        assert_eq!(reader.position(), 1024 * 1024);
    }

    #[test]
    fn limiteur_journal_partage_compte_les_lignes_ecartees() {
        let limiteur = Mutex::new(LimiteurJournal {
            debut: std::time::Instant::now(),
            lignes: 0,
            lignes_jetées: 0,
        });
        assert!(autoriser_journal(&limiteur, 1));
        assert!(!autoriser_journal(&limiteur, 1));
        assert_eq!(lock(&limiteur).lignes_jetées, 1);
    }

    #[tokio::test]
    async fn demarrer_refuse_les_tailles_de_protocole_hors_bornes() {
        static PROCHAIN: AtomicU64 = AtomicU64::new(0);
        let dossier = std::env::temp_dir().join(format!(
            "nos612-limites-{}-{}",
            std::process::id(),
            PROCHAIN.fetch_add(1, Ordering::Relaxed)
        ));
        let creation = fs::create_dir_all(&dossier);
        assert!(
            creation.is_ok(),
            "création du dossier d'état de test: {creation:?}"
        );

        for (message, ligne, connexion) in [
            (
                TAILLE_MAX_MESSAGE + 1,
                TAILLE_MAX_LIGNE_JOURNAL,
                Duration::from_secs(10),
            ),
            (
                TAILLE_MAX_MESSAGE,
                TAILLE_MAX_LIGNE_JOURNAL + 1,
                Duration::from_secs(10),
            ),
            (TAILLE_MAX_MESSAGE, TAILLE_MAX_LIGNE_JOURNAL, Duration::MAX),
        ] {
            let config = ConfigPont {
                repertoire_etat: dossier.clone(),
                taille_max_message: message,
                taille_max_ligne_journal: ligne,
                delai_connexion: connexion,
                ..ConfigPont::default()
            };
            let resultat = PontPython::demarrer(config).await;
            assert!(matches!(&resultat, Err(ErreurCompat::VmDemarrage { .. })));
            if let Ok(pont) = resultat {
                pont.arreter().await;
            }
        }

        let suppression = fs::remove_dir_all(&dossier);
        assert!(
            suppression.is_ok(),
            "suppression du dossier de test: {suppression:?}"
        );
    }
}
