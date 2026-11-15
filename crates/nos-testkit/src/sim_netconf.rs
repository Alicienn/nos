//! Simulateur NETCONF sur SSH : trames, processeur de messages, serveur, journal.
//!
//! Contrat de WP014, implémenté par WP015 (le serveur) ; WP016 branche les réglages
//! (latence, pannes, particularités). `nos-testkit` ne dépend d'aucune crate produit.
//!
//! Le client de test ([`crate::client_netconf`]) a son propre code de trames : il ne
//! réutilise rien de ce module hormis les types de données, pour que l'un vérifie l'autre.
//!
//! # Fonctionnement
//!
//! Chaque connexion SSH a un gestionnaire `russh` ; la demande du sous-système `netconf`
//! lance une tâche par session NETCONF. La tâche envoie le `<hello>` du serveur, attend celui
//! du client (délai `delai_hello`), puis décode les trames, passe chaque message au
//! [`ProcesseurNetconf`] et renvoie la réponse. Le magasin est partagé par toutes les
//! sessions d'un simulateur (`Arc<Mutex<_>>`) ; les verrous NETCONF y sont tenus par numéro
//! de session.

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};
use russh::keys::{HashAlg, PrivateKey, PublicKey};
use russh::server::{
    Auth, ChannelOpenHandle, Config as ConfigSsh, Handler, Msg, PublicKeyOffer, Session,
    VerifiedPublicKey, run_stream,
};
use russh::{Channel, ChannelId, ChannelMsg, Disconnect};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, watch};
use tokio::task::{JoinHandle, JoinSet};

use crate::sim_comportements::{
    Alea, Comportements, Effet, EtapeOperation, EtatPannes, Latence, Particularites,
};
use crate::sim_store::{
    AttributXml, Datastore, ErreurRpc, FiltreSousArbre, MagasinSimule, NS_NETCONF_BASE, NoeudXml,
    OperationDefaut, OptionErreur, SchemaLeger, Severite, SourceCopie, TagErreur, TypeErreur,
    erreur_protocole,
};

/// Version de la base NETCONF négociée dans les `<hello>` (RFC 6241 §8.1, RFC 6242 §4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VersionBase {
    /// NETCONF 1.0 : messages terminés par `]]>]]>`.
    V1_0,
    /// NETCONF 1.1 : messages découpés en blocs (RFC 6242 §4.2).
    V1_1,
}

impl VersionBase {
    /// URN de la capacité de base (`urn:ietf:params:netconf:base:1.0` ou `...:1.1`).
    ///
    /// ```no_run
    /// use nos_testkit::sim_netconf::VersionBase;
    /// assert!(VersionBase::V1_1.urn().ends_with("1.1"));
    /// ```
    pub fn urn(&self) -> &'static str {
        match self {
            VersionBase::V1_0 => "urn:ietf:params:netconf:base:1.0",
            VersionBase::V1_1 => "urn:ietf:params:netconf:base:1.1",
        }
    }
}

/// Encode un message avec les trames de la version donnée.
///
/// En 1.0 : le message suivi de `]]>]]>`. En 1.1 : un ou plusieurs blocs `\n#<taille>\n...`
/// puis `\n##\n` (RFC 6242 §4.2).
///
/// ```no_run
/// use nos_testkit::sim_netconf::{encoder_trame, VersionBase};
/// let octets = encoder_trame(VersionBase::V1_0, "<hello/>");
/// assert!(octets.ends_with(b"]]>]]>"));
/// ```
pub fn encoder_trame(version: VersionBase, message: &str) -> Vec<u8> {
    match version {
        VersionBase::V1_0 => {
            let mut octets = Vec::with_capacity(message.len() + MARQUE_FIN_10.len());
            octets.extend_from_slice(message.as_bytes());
            octets.extend_from_slice(MARQUE_FIN_10);
            octets
        }
        VersionBase::V1_1 => {
            let mut octets = Vec::with_capacity(message.len() + 16);
            if !message.is_empty() {
                octets.extend_from_slice(format!("\n#{}\n", message.len()).as_bytes());
                octets.extend_from_slice(message.as_bytes());
            }
            octets.extend_from_slice(b"\n##\n");
            octets
        }
    }
}

/// Marque de fin de message en base 1.0 (RFC 6242 §4.3).
const MARQUE_FIN_10: &[u8] = b"]]>]]>";

/// Plus grande taille de bloc permise en base 1.1 (RFC 6242 §4.2).
const BLOC_MAX: u64 = 4_294_967_295;

/// Découpe un flux d'octets en messages NETCONF complets.
#[derive(Debug)]
pub struct DecodeurTrames {
    version: VersionBase,
    taille_max: usize,
    /// Octets reçus et pas encore consommés.
    tampon: Vec<u8>,
    /// Base 1.0 : longueur du tampon déjà examinée sans trouver la marque de fin.
    balayage: usize,
    /// Base 1.1 : contenu des blocs déjà lus du message en cours.
    message: Vec<u8>,
    /// Base 1.1 : octets (en-têtes compris) des blocs déjà lus du message en cours.
    brut: Vec<u8>,
}

impl DecodeurTrames {
    /// Crée un décodeur pour une version et une taille maximale de message.
    ///
    /// ```no_run
    /// use nos_testkit::sim_netconf::{DecodeurTrames, VersionBase};
    /// let _d = DecodeurTrames::nouveau(VersionBase::V1_0, 64 * 1024 * 1024);
    /// ```
    pub fn nouveau(version: VersionBase, taille_max: usize) -> DecodeurTrames {
        DecodeurTrames {
            version,
            taille_max,
            tampon: Vec::new(),
            balayage: 0,
            message: Vec::new(),
            brut: Vec::new(),
        }
    }

    /// Change de version de trames (après l'échange des `<hello>`, RFC 6242 §4.1).
    ///
    /// ```no_run
    /// use nos_testkit::sim_netconf::{DecodeurTrames, VersionBase};
    /// let mut d = DecodeurTrames::nouveau(VersionBase::V1_0, 1024);
    /// d.passer_en(VersionBase::V1_1);
    /// ```
    pub fn passer_en(&mut self, version: VersionBase) {
        self.version = version;
        self.balayage = 0;
    }

    /// Ajoute des octets reçus et renvoie les messages devenus complets (le reste est gardé).
    ///
    /// # Erreurs
    ///
    /// [`ErreurTrame`] si l'en-tête ou la taille d'un bloc est invalide, si un message
    /// dépasse la taille maximale ou si le texte n'est pas de l'UTF-8.
    ///
    /// ```no_run
    /// use nos_testkit::sim_netconf::{DecodeurTrames, VersionBase};
    /// let mut d = DecodeurTrames::nouveau(VersionBase::V1_0, 1024);
    /// let messages = d.pousser(b"<hello/>]]>]]>");
    /// assert_eq!(messages.map(|m| m.len()).ok(), Some(1));
    /// ```
    pub fn pousser(&mut self, octets: &[u8]) -> Result<Vec<String>, ErreurTrame> {
        Ok(self
            .pousser_brut(octets, usize::MAX)?
            .into_iter()
            .map(|(message, _)| message)
            .collect())
    }

    /// Comme [`DecodeurTrames::pousser`], mais rend aussi les octets exacts de chaque message
    /// (trames comprises) et s'arrête après `limite` messages ; le reste attend dans le
    /// tampon (utile pour changer de version après le `<hello>`).
    pub(crate) fn pousser_brut(
        &mut self,
        octets: &[u8],
        limite: usize,
    ) -> Result<Vec<(String, Vec<u8>)>, ErreurTrame> {
        self.tampon.extend_from_slice(octets);
        let mut sortie = Vec::new();
        while sortie.len() < limite {
            let suivant = match self.version {
                VersionBase::V1_0 => self.extraire_10()?,
                VersionBase::V1_1 => self.extraire_11()?,
            };
            match suivant {
                Some(message) => sortie.push(message),
                None => break,
            }
        }
        Ok(sortie)
    }

    fn trop_grand(&self) -> ErreurTrame {
        ErreurTrame::MessageTropGrand {
            limite: self.taille_max,
        }
    }

    /// Base 1.0 : un message se termine par `]]>]]>`.
    fn extraire_10(&mut self) -> Result<Option<(String, Vec<u8>)>, ErreurTrame> {
        let marque = MARQUE_FIN_10.len();
        let depart = self.balayage.saturating_sub(marque - 1);
        let trouve = self
            .tampon
            .get(depart..)
            .and_then(|reste| reste.windows(marque).position(|w| w == MARQUE_FIN_10))
            .map(|p| p + depart);
        let Some(position) = trouve else {
            if self.tampon.len() > self.taille_max.saturating_add(marque) {
                return Err(self.trop_grand());
            }
            self.balayage = self.tampon.len();
            return Ok(None);
        };
        self.balayage = 0;
        let brut: Vec<u8> = self.tampon.drain(..position + marque).collect();
        if position > self.taille_max {
            return Err(self.trop_grand());
        }
        let charge = brut.get(..position).unwrap_or_default().to_vec();
        let texte = String::from_utf8(charge).map_err(|_| ErreurTrame::Utf8Invalide)?;
        Ok(Some((texte, brut)))
    }

    /// Base 1.1 : blocs `\n#<taille>\n<données>` puis `\n##\n` (RFC 6242 §4.2).
    fn extraire_11(&mut self) -> Result<Option<(String, Vec<u8>)>, ErreurTrame> {
        loop {
            let Some(etape) = self.lire_entete_11()? else {
                return Ok(None);
            };
            match etape {
                EtapeBloc::Fin => {
                    self.brut.extend(self.tampon.drain(..4));
                    let message = std::mem::take(&mut self.message);
                    let brut = std::mem::take(&mut self.brut);
                    let texte =
                        String::from_utf8(message).map_err(|_| ErreurTrame::Utf8Invalide)?;
                    return Ok(Some((texte, brut)));
                }
                EtapeBloc::Bloc { debut, taille } => {
                    let bloc: Vec<u8> = self.tampon.drain(..debut + taille).collect();
                    self.message
                        .extend_from_slice(bloc.get(debut..).unwrap_or_default());
                    self.brut.extend_from_slice(&bloc);
                }
            }
        }
    }

    /// Examine le début du tampon : `None` s'il est incomplet, une erreur s'il est invalide.
    /// Le bloc n'est pas consommé ici.
    fn lire_entete_11(&self) -> Result<Option<EtapeBloc>, ErreurTrame> {
        let tampon = &self.tampon;
        match tampon.first() {
            None => return Ok(None),
            Some(b'\n') => {}
            Some(_) => return Err(ErreurTrame::EnTeteInvalide),
        }
        match tampon.get(1) {
            None => return Ok(None),
            Some(b'#') => {}
            Some(_) => return Err(ErreurTrame::EnTeteInvalide),
        }
        match tampon.get(2) {
            None => return Ok(None),
            Some(b'#') => {
                return match tampon.get(3) {
                    None => Ok(None),
                    Some(b'\n') => Ok(Some(EtapeBloc::Fin)),
                    Some(_) => Err(ErreurTrame::EnTeteInvalide),
                };
            }
            Some(_) => {}
        }
        let apres = tampon.get(2..).unwrap_or_default();
        let chiffres = match apres.iter().position(|b| *b == b'\n') {
            Some(fin) => apres.get(..fin).unwrap_or_default(),
            None => {
                // En-tête incomplet : refuser tout de suite ce qui ne peut plus devenir valide.
                if apres.len() > 10 || !apres.iter().all(u8::is_ascii_digit) {
                    return Err(ErreurTrame::TailleBlocInvalide);
                }
                return Ok(None);
            }
        };
        if chiffres.is_empty() || !chiffres.iter().all(u8::is_ascii_digit) {
            return Err(ErreurTrame::TailleBlocInvalide);
        }
        let taille: u64 = std::str::from_utf8(chiffres)
            .ok()
            .and_then(|t| t.parse().ok())
            .ok_or(ErreurTrame::TailleBlocInvalide)?;
        if taille == 0 || taille > BLOC_MAX {
            return Err(ErreurTrame::TailleBlocInvalide);
        }
        let taille = usize::try_from(taille).map_err(|_| ErreurTrame::TailleBlocInvalide)?;
        if self.message.len().saturating_add(taille) > self.taille_max {
            return Err(self.trop_grand());
        }
        let debut = 3 + chiffres.len();
        if tampon.len() < debut + taille {
            return Ok(None);
        }
        Ok(Some(EtapeBloc::Bloc { debut, taille }))
    }
}

/// Ce que le début du tampon contient en base 1.1.
enum EtapeBloc {
    /// `\n##\n` : fin du message.
    Fin,
    /// Un bloc complet : longueur de l'en-tête et du contenu.
    Bloc { debut: usize, taille: usize },
}

/// Erreur de décodage des trames (RFC 6242 §4).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ErreurTrame {
    /// L'en-tête d'un bloc (`\n#`) est invalide.
    #[error("en-tête de bloc invalide")]
    EnTeteInvalide,
    /// La taille d'un bloc est invalide (zéro, non numérique, hors limites).
    #[error("taille de bloc invalide")]
    TailleBlocInvalide,
    /// Le message dépasse la taille maximale.
    #[error("message trop grand (limite : {limite} octets)")]
    MessageTropGrand {
        /// La limite configurée, en octets.
        limite: usize,
    },
    /// Le message n'est pas de l'UTF-8 valide.
    #[error("message non UTF-8")]
    Utf8Invalide,
}

/// Identifiants acceptés par le simulateur.
///
/// `Debug` masque les secrets (`"***"`).
#[derive(Clone, PartialEq, Eq)]
pub enum Authentification {
    /// Authentification par mot de passe.
    MotDePasse {
        /// Nom d'utilisateur.
        utilisateur: String,
        /// Mot de passe (jamais affiché).
        mot_de_passe: String,
    },
    /// Authentification par clé publique.
    ClesPubliques {
        /// Nom d'utilisateur.
        utilisateur: String,
        /// Clés autorisées, au format `authorized_keys` d'OpenSSH.
        cles_openssh: Vec<String>,
    },
}

impl fmt::Debug for Authentification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Authentification::MotDePasse { utilisateur, .. } => f
                .debug_struct("MotDePasse")
                .field("utilisateur", utilisateur)
                .field("mot_de_passe", &"***")
                .finish(),
            Authentification::ClesPubliques {
                utilisateur,
                cles_openssh,
            } => f
                .debug_struct("ClesPubliques")
                .field("utilisateur", utilisateur)
                .field(
                    "cles_openssh",
                    &format_args!("*** ({})", cles_openssh.len()),
                )
                .finish(),
        }
    }
}

/// Module YANG servi par `<get-schema>` (RFC 6022 §3.1) et listé dans la YANG library.
///
/// Dans les listes calculées (`/netconf-state/schemas`, `/yang-library`, `/modules-state`),
/// chaque module a `conformance-type` = `implement` ; ses `feature` et ses `deviation`
/// sont **vides**. Le format de schéma servi est `yang` seulement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleYang {
    /// Nom du module.
    pub nom: String,
    /// Révision (`AAAA-MM-JJ`).
    pub revision: String,
    /// Espace de noms (URI).
    pub espace_noms: String,
    /// Texte YANG du module.
    pub texte: String,
}

/// Clé d'hôte SSH partageable entre plusieurs simulateurs (une flotte n'en génère qu'une).
///
/// `Debug` n'affiche que l'empreinte, jamais la clé privée.
pub struct CleHotePartagee {
    cle: PrivateKey,
}

impl fmt::Debug for CleHotePartagee {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CleHotePartagee")
            .field("empreinte", &self.empreinte())
            .finish()
    }
}

impl CleHotePartagee {
    /// Génère une nouvelle clé d'hôte (Ed25519).
    ///
    /// # Erreurs
    ///
    /// [`ErreurSimulateur::CleHote`] si la génération échoue.
    ///
    /// ```no_run
    /// use nos_testkit::sim_netconf::CleHotePartagee;
    /// assert!(CleHotePartagee::generer().is_ok());
    /// ```
    pub fn generer() -> Result<CleHotePartagee, ErreurSimulateur> {
        let paire = Ed25519Keypair::from_seed(&graine_aleatoire());
        let cle = PrivateKey::new(KeypairData::Ed25519(paire), "nos-sim").map_err(|e| {
            ErreurSimulateur::CleHote {
                chemin: None,
                raison: e.to_string(),
            }
        })?;
        Ok(CleHotePartagee { cle })
    }

    /// Lit une clé d'hôte au format OpenSSH.
    ///
    /// # Erreurs
    ///
    /// [`ErreurSimulateur::CleHote`] si le fichier est illisible ou invalide.
    ///
    /// ```no_run
    /// use std::path::Path;
    /// use nos_testkit::sim_netconf::CleHotePartagee;
    /// assert!(CleHotePartagee::charger(Path::new("cle_hote")).is_ok());
    /// ```
    pub fn charger(chemin: &Path) -> Result<CleHotePartagee, ErreurSimulateur> {
        let erreur = |raison: String| ErreurSimulateur::CleHote {
            chemin: Some(chemin.to_path_buf()),
            raison,
        };
        let texte = std::fs::read_to_string(chemin).map_err(|e| erreur(e.to_string()))?;
        let cle = PrivateKey::from_openssh(texte.as_bytes()).map_err(|e| erreur(e.to_string()))?;
        if cle.is_encrypted() {
            return Err(erreur("clé chiffrée non prise en charge".to_string()));
        }
        Ok(CleHotePartagee { cle })
    }

    /// Empreinte de la clé, au format OpenSSH : `SHA256:<base64 sans =>`.
    ///
    /// ```no_run
    /// # fn f(cle: &nos_testkit::sim_netconf::CleHotePartagee) {
    /// assert!(cle.empreinte().starts_with("SHA256:"));
    /// # }
    /// ```
    pub fn empreinte(&self) -> String {
        self.cle.fingerprint(HashAlg::Sha256).to_string()
    }
}

/// 32 octets imprévisibles pour la clé d'hôte générée : l'état aléatoire de la bibliothèque
/// standard (initialisé par le système), mélangé à l'heure, au processus et à un compteur.
/// Suffisant pour la clé d'un simulateur de test ; pas pour un secret de production.
fn graine_aleatoire() -> [u8; 32] {
    use std::hash::{BuildHasher, Hasher};
    let etat = std::collections::hash_map::RandomState::new();
    let heure = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut graine = [0_u8; 32];
    for (i, morceau) in graine.chunks_mut(8).enumerate() {
        let mut hachage = etat.build_hasher();
        hachage.write_usize(i);
        hachage.write_u128(heure);
        hachage.write_u32(std::process::id());
        morceau.copy_from_slice(&hachage.finish().to_le_bytes());
    }
    graine
}

/// Origine de la clé d'hôte d'un simulateur.
#[derive(Debug, Clone)]
pub enum CleHote {
    /// Clé lue dans un fichier au format OpenSSH.
    Fichier(PathBuf),
    /// Clé générée au démarrage, propre à ce simulateur.
    Generee,
    /// Clé déjà chargée, partagée (une flotte n'en génère qu'une pour tous ses équipements).
    Partagee(Arc<CleHotePartagee>),
}

/// Version du commit confirmé annoncée et gérée par le simulateur (J2, WP203).
///
/// | Valeur | Capacité annoncée | `<confirmed/>`, `<confirm-timeout>` | `<persist>`, `<persist-id>`, `<cancel-commit>` |
/// |---|---|---|---|
/// | `Aucune` | aucune (J0) | refusés (`operation-not-supported`) | refusés |
/// | `V1_0` | `urn:ietf:params:netconf:capability:confirmed-commit:1.0` | acceptés (confirmation sur la **même** session, retour à la fin de session) | **refusés** (`operation-not-supported`) |
/// | `V1_1` | `urn:ietf:params:netconf:capability:confirmed-commit:1.1` | acceptés | acceptés |
///
/// Sert à tester le repli `1.0` de M4 (`ModeProtection::CandidateConfirme { avec_persist: false }`).
///
/// ```
/// use nos_testkit::sim_netconf::VersionCommitConfirme;
///
/// assert_ne!(VersionCommitConfirme::V1_0, VersionCommitConfirme::V1_1);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum VersionCommitConfirme {
    /// Pas de commit confirmé (comportement de J0, défaut de `ConfigSimulateur::nouvelle`).
    #[default]
    Aucune,
    /// `:confirmed-commit:1.0` seul.
    V1_0,
    /// `:confirmed-commit:1.1` (défaut de `ConfigSimulateur::nouvelle_j2`).
    V1_1,
}

/// Configuration d'un simulateur NETCONF.
///
/// Pas de `PartialEq` : la clé d'hôte partagée est opaque.
#[derive(Debug, Clone)]
pub struct ConfigSimulateur {
    /// Nom du simulateur (utilisé dans les journaux et les flottes).
    pub nom: String,
    /// Adresse d'écoute (port 0 : choisi par le système).
    pub ecoute: SocketAddr,
    /// Identifiants acceptés.
    pub authentification: Authentification,
    /// Origine de la clé d'hôte.
    pub cle_hote: CleHote,
    /// Versions de base annoncées dans le `<hello>`.
    pub versions_base: Vec<VersionBase>,
    /// Annonce et gère `:candidate`.
    pub avec_candidate: bool,
    /// Annonce `:writable-running` (`running` modifiable).
    pub running_modifiable: bool,
    /// Capacités annoncées en plus des capacités de base.
    pub capacites_supplementaires: Vec<String>,
    /// Schéma léger du magasin.
    pub schema: SchemaLeger,
    /// Configuration initiale : élément `<data>`, partagée par `Arc` (copiée à la première
    /// modification d'un datastore seulement).
    pub config_initiale: Option<Arc<NoeudXml>>,
    /// Réglages de latence, de pannes et de particularités.
    pub comportements: Comportements,
    /// Garde un journal des messages.
    pub journaliser: bool,
    /// Délai maximal pour recevoir le `<hello>` du client.
    pub delai_hello: Duration,
    /// Taille maximale d'un message, en octets.
    pub taille_max_message: usize,
    /// Modules YANG servis par `<get-schema>` et la YANG library.
    pub modules: Vec<ModuleYang>,
    /// **J2 (WP203)** : annonce et gère `:confirmed-commit:1.1` (`<confirmed/>`, `<confirm-timeout>`,
    /// `<persist>`, `<persist-id>`, `<cancel-commit>`). Défaut `false` (J0/J1 inchangés) ;
    /// `ConfigSimulateur::nouvelle_j2` le met à `true`.
    pub avec_confirmed_commit: bool,
    /// **J2 (WP203)** : version du commit confirmé (`avec_commit_confirme`). Reste cohérente avec
    /// `avec_confirmed_commit` : `Aucune` ⇔ `false`. Défaut `Aucune` ; `nouvelle_j2` : `V1_1`.
    pub version_commit_confirme: VersionCommitConfirme,
    /// **J2 (WP203)** : annonce et gère `:validate:1.1`. Défaut `false`.
    pub avec_validate: bool,
    /// **J2 (WP203)** : horloge **manuelle** : les minuteurs de commit confirmé ne bougent que par
    /// `PoigneeSimulateur::avancer`. Défaut `false` (temps réel).
    pub horloge_manuelle: bool,
    /// **J2 (WP203)** : le minuteur d'un commit confirmé ne revient jamais (équipement qui ne se
    /// remet pas en arrière seul). Défaut `false`.
    pub ignorer_minuteur: bool,
}

impl ConfigSimulateur {
    /// Crée une configuration avec les valeurs par défaut.
    ///
    /// Valeurs : écoute `127.0.0.1:0`, clé d'hôte `Generee`, les deux versions de base,
    /// `candidate` et `running` modifiables, journal actif, `delai_hello` de 30 s, 64 Mio,
    /// aucun module, aucune capacité supplémentaire, comportements neutres.
    ///
    /// ```no_run
    /// use nos_testkit::sim_netconf::{Authentification, ConfigSimulateur};
    /// let utilisateur = std::env::var("NOS_SIM_UTILISATEUR").unwrap_or_default();
    /// let mot_de_passe = std::env::var("NOS_SIM_MOT_DE_PASSE").unwrap_or_default();
    /// let config = ConfigSimulateur::nouvelle(
    ///     "sim-00001",
    ///     Authentification::MotDePasse { utilisateur, mot_de_passe },
    /// );
    /// assert!(config.journaliser);
    /// ```
    pub fn nouvelle(nom: &str, authentification: Authentification) -> ConfigSimulateur {
        ConfigSimulateur {
            nom: nom.to_string(),
            ecoute: SocketAddr::from(([127, 0, 0, 1], 0)),
            authentification,
            cle_hote: CleHote::Generee,
            versions_base: vec![VersionBase::V1_0, VersionBase::V1_1],
            avec_candidate: true,
            running_modifiable: true,
            capacites_supplementaires: Vec::new(),
            schema: SchemaLeger::vide(),
            config_initiale: None,
            comportements: Comportements::default(),
            journaliser: true,
            delai_hello: Duration::from_secs(30),
            taille_max_message: 64 * 1024 * 1024,
            modules: Vec::new(),
            avec_confirmed_commit: false,
            version_commit_confirme: VersionCommitConfirme::Aucune,
            avec_validate: false,
            horloge_manuelle: false,
            ignorer_minuteur: false,
        }
    }

    /// Configuration **J2** : comme [`ConfigSimulateur::nouvelle`] avec `:confirmed-commit:1.1` et
    /// `:validate:1.1` annoncés et gérés (`candidate_annoncee` de WP223T). Le `<hello>` contient alors
    /// `urn:ietf:params:netconf:capability:confirmed-commit:1.1` et
    /// `urn:ietf:params:netconf:capability:validate:1.1`.
    ///
    /// ```no_run
    /// use nos_testkit::sim_netconf::{Authentification, ConfigSimulateur};
    /// let c = ConfigSimulateur::nouvelle_j2(
    ///     "sim-00001",
    ///     Authentification::ClesPubliques { utilisateur: "u".into(), cles_openssh: vec![] },
    /// );
    /// assert!(c.avec_confirmed_commit && c.avec_validate);
    /// ```
    pub fn nouvelle_j2(nom: &str, authentification: Authentification) -> ConfigSimulateur {
        let mut config = ConfigSimulateur::nouvelle(nom, authentification);
        config.avec_confirmed_commit = true;
        config.version_commit_confirme = VersionCommitConfirme::V1_1;
        config.avec_validate = true;
        config
    }

    /// **J2 (WP203)** : règle la version du commit confirmé (voir [`VersionCommitConfirme`]) ; met aussi
    /// `avec_confirmed_commit` (`version != Aucune`). `V1_0` : le `<hello>` annonce
    /// `:confirmed-commit:1.0` **seulement**, et `<persist>`, `<persist-id>` et `<cancel-commit>` sont
    /// refusés. Ne change ni `nouvelle` ni `nouvelle_j2`.
    ///
    /// ```no_run
    /// use nos_testkit::sim_netconf::{Authentification, ConfigSimulateur, VersionCommitConfirme};
    /// let c = ConfigSimulateur::nouvelle_j2(
    ///     "sim-00001",
    ///     Authentification::ClesPubliques { utilisateur: "u".into(), cles_openssh: vec![] },
    /// )
    /// .avec_commit_confirme(VersionCommitConfirme::V1_0);
    /// assert_eq!(c.version_commit_confirme, VersionCommitConfirme::V1_0);
    /// ```
    pub fn avec_commit_confirme(mut self, version: VersionCommitConfirme) -> ConfigSimulateur {
        self.version_commit_confirme = version;
        self.avec_confirmed_commit = version != VersionCommitConfirme::Aucune;
        self
    }
}

/// Erreur de lecture d'un `<hello>` du client.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ErreurHello {
    /// Le message n'est pas un `<hello>` bien formé.
    #[error("<hello> invalide")]
    XmlInvalide,
    /// Aucune version de base en commun avec le serveur.
    #[error("aucune version de base commune")]
    SansVersionCommune,
    /// Le client a envoyé un `<session-id>` (réservé au serveur, RFC 6241 §8.1).
    #[error("<session-id> interdit dans le <hello> du client")]
    SessionIdPresent,
}

/// Réponse du processeur à un message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReponseProcesseur {
    /// Message à renvoyer (`None` : aucune réponse).
    pub xml: Option<String>,
    /// Fermer la session après l'envoi (`<close-session>`).
    pub fermer: bool,
    /// Session à fermer de force (`<kill-session>`), s'il y en a une.
    pub tuer_session: Option<u32>,
}

/// Processeur de messages NETCONF : transforme un `<rpc>` en `<rpc-reply>`, sans réseau.
///
/// Il sert au simulateur SSH et aux mesures de traitement (`bench`).
#[derive(Debug)]
pub struct ProcesseurNetconf {
    magasin: Arc<Mutex<MagasinSimule>>,
    versions_base: Vec<VersionBase>,
    capacites_supplementaires: Vec<String>,
    running_modifiable: bool,
    modules: Vec<ModuleYang>,
    prefixe_reponse: Option<String>,
    attributs_reponse: Vec<(String, String)>,
    version_commit_confirme: VersionCommitConfirme,
    avec_validate: bool,
    ignorer_minuteur: bool,
    horloge_manuelle: bool,
    horloge: Mutex<Duration>,
    debut: Instant,
    /// Version de base négociée de chaque session (RFC 6242 §4.1) : elle décide de la
    /// réponse à un message illisible (RFC 6241 annexe A, `malformed-message`).
    versions_sessions: Mutex<HashMap<u32, VersionBase>>,
}

impl ProcesseurNetconf {
    /// Crée un processeur au-dessus d'un magasin partagé et d'une configuration.
    ///
    /// Le processeur lit dans `config` : `versions_base`, `capacites_supplementaires`,
    /// `running_modifiable`, `modules` et, dans `comportements.particularites`,
    /// `prefixe_reponse` et `attributs_reponse`. Il **n'applique pas** lui-même
    /// `Particularites::appliquer` : `Simulateur::demarrer` l'a déjà fait, et un test qui
    /// construit le processeur seul passe une configuration déjà ajustée. `nom`, `ecoute`,
    /// `authentification` et `cle_hote` sont ignorés.
    ///
    /// Capacités annoncées dans `hello_serveur` :
    /// - une capacité de base par version de `versions_base` ;
    /// - `urn:ietf:params:netconf:capability:candidate:1.0` si le magasin possède
    ///   `candidate` (`MagasinSimule::possede_candidate`), et `...:validate`/`confirmed-commit`
    ///   jamais ;
    /// - `urn:ietf:params:netconf:capability:writable-running:1.0` si `running_modifiable` ;
    /// - la capacité `ietf-netconf-monitoring` (RFC 6022 §2) **dès que `modules` est non
    ///   vide** ;
    /// - puis `capacites_supplementaires`, dans l'ordre.
    ///
    /// ```no_run
    /// use std::sync::{Arc, Mutex};
    /// use nos_testkit::sim_netconf::{Authentification, ConfigSimulateur, ProcesseurNetconf};
    /// use nos_testkit::sim_store::{MagasinSimule, SchemaLeger};
    /// let config = ConfigSimulateur::nouvelle(
    ///     "sim-00001",
    ///     Authentification::ClesPubliques { utilisateur: "u".into(), cles_openssh: vec![] },
    /// );
    /// let Ok(m) = MagasinSimule::nouveau(SchemaLeger::vide(), None, true) else { return };
    /// let magasin = Arc::new(Mutex::new(m));
    /// let _p = ProcesseurNetconf::nouveau(magasin, &config);
    /// ```
    pub fn nouveau(
        magasin: Arc<Mutex<MagasinSimule>>,
        config: &ConfigSimulateur,
    ) -> ProcesseurNetconf {
        let particularites = &config.comportements.particularites;
        ProcesseurNetconf {
            magasin,
            versions_base: config.versions_base.clone(),
            capacites_supplementaires: config.capacites_supplementaires.clone(),
            running_modifiable: config.running_modifiable,
            modules: config.modules.clone(),
            prefixe_reponse: particularites
                .prefixe_reponse
                .clone()
                .filter(|p| !p.is_empty()),
            attributs_reponse: particularites.attributs_reponse.clone(),
            version_commit_confirme: config.version_commit_confirme,
            avec_validate: config.avec_validate,
            ignorer_minuteur: config.ignorer_minuteur,
            horloge_manuelle: config.horloge_manuelle,
            horloge: Mutex::new(Duration::ZERO),
            debut: Instant::now(),
            versions_sessions: Mutex::new(HashMap::new()),
        }
    }

    /// Texte du `<hello>` du serveur pour une session (RFC 6241 §8.1).
    ///
    /// ```no_run
    /// # fn f(p: &nos_testkit::sim_netconf::ProcesseurNetconf) {
    /// assert!(p.hello_serveur(1).contains("session-id"));
    /// # }
    /// ```
    pub fn hello_serveur(&self, session_id: u32) -> String {
        let mut capacites = NoeudXml::element(Some(NS_NETCONF_BASE), "capabilities");
        for capacite in self.capacites_annoncees() {
            capacites = capacites.avec_enfant(
                NoeudXml::element(Some(NS_NETCONF_BASE), "capability").avec_texte(&capacite),
            );
        }
        NoeudXml::element(Some(NS_NETCONF_BASE), "hello")
            .avec_enfant(capacites)
            .avec_enfant(
                NoeudXml::element(Some(NS_NETCONF_BASE), "session-id")
                    .avec_texte(&session_id.to_string()),
            )
            .serialiser()
    }

    /// Lit le `<hello>` du client et renvoie la version de base à utiliser.
    ///
    /// La version est la plus haute annoncée par les deux côtés (RFC 6242 §4.1) ; les
    /// versions du serveur sont celles de `versions_base`.
    ///
    /// # Erreurs
    ///
    /// [`ErreurHello`] : XML invalide, aucune version commune, `<session-id>` présent.
    ///
    /// ```no_run
    /// # fn f(p: &nos_testkit::sim_netconf::ProcesseurNetconf) {
    /// assert!(p.traiter_hello_client("<hello/>").is_err());
    /// # }
    /// ```
    pub fn traiter_hello_client(&self, xml: &str) -> Result<VersionBase, ErreurHello> {
        let hello = NoeudXml::analyser(xml).map_err(|_| ErreurHello::XmlInvalide)?;
        if hello.nom != "hello" || hello.espace_noms.as_deref() != Some(NS_NETCONF_BASE) {
            return Err(ErreurHello::XmlInvalide);
        }
        let capacites = enfant_nomme(&hello, "capabilities").ok_or(ErreurHello::XmlInvalide)?;
        if enfant_nomme(&hello, "session-id").is_some() {
            return Err(ErreurHello::SessionIdPresent);
        }
        let annoncees: Vec<&str> = capacites
            .enfants
            .iter()
            .filter(|c| c.nom == "capability")
            .filter_map(|c| c.texte.as_deref().map(str::trim))
            .collect();
        [VersionBase::V1_1, VersionBase::V1_0]
            .into_iter()
            .find(|v| self.versions_base.contains(v) && annoncees.contains(&v.urn()))
            .ok_or(ErreurHello::SansVersionCommune)
    }

    /// Traite un message d'une session établie.
    ///
    /// Gère les opérations de RFC 6241 §7.1 à §7.9 (`get-config`, `edit-config`,
    /// `copy-config`, `delete-config`, `lock`, `unlock`, `get`, `close-session`,
    /// `kill-session`) et `commit`, `discard-changes` (§8.3).
    ///
    /// Les attributs du `<rpc>` sont renvoyés dans le `<rpc-reply>` (§4.2) ; un `message-id`
    /// absent donne `missing-attribute` (§4.1), un message illisible `malformed-message`.
    /// `prefixe_reponse` et `attributs_reponse` des particularités s'appliquent à chaque
    /// `<rpc-reply>`.
    ///
    /// Supervision et schémas (seulement si `modules` est non vide ; sinon ces opérations
    /// et ces données sont absentes et donnent `operation-not-supported` / un `<data/>`
    /// sans ces sous-arbres) :
    /// - `<get-schema>` (RFC 6022 §3.1, format `yang`) renvoie le texte du module ; module
    ///   inconnu ou format autre que `yang` → `invalid-value` ; `version` omise alors que
    ///   le module existe en plusieurs révisions → `operation-failed` avec
    ///   `error-app-tag` = `data-not-unique` ;
    /// - `<get>` renvoie en plus `/netconf-state/schemas` (RFC 6022 §2), `/yang-library`
    ///   (RFC 8525 §3) et `/modules-state` (RFC 7895 §2), calculés depuis `modules`.
    ///
    /// ```no_run
    /// # fn f(p: &nos_testkit::sim_netconf::ProcesseurNetconf) {
    /// let r = p.traiter(1, "<rpc message-id=\"1\"><get/></rpc>");
    /// assert!(r.xml.is_some());
    /// # }
    /// ```
    pub fn traiter(&self, session_id: u32, message: &str) -> ReponseProcesseur {
        if !self.horloge_manuelle {
            verrou(&self.magasin).verifier_expiration(self.maintenant(), self.ignorer_minuteur);
        }
        let racine = match NoeudXml::analyser(message) {
            Ok(racine) if est_rpc(&racine) => racine,
            _ => return self.message_illisible(session_id),
        };
        let attributs = racine.attributs.clone();
        if !racine
            .attributs
            .iter()
            .any(|a| a.espace_noms.is_none() && a.nom == "message-id")
        {
            return self.repondre(&attributs, Sortie::erreur(attribut_manquant()));
        }
        let Some(operation) = racine.enfants.first() else {
            return self.repondre(&attributs, Sortie::erreur(element_manquant("operation")));
        };
        let sortie = self.executer(session_id, operation);
        self.repondre(&attributs, sortie)
    }

    /// Réponse `<rpc-error>` imposée à un message (injection d'erreur de WP016), avec les
    /// attributs du `<rpc>` reçu quand il est lisible.
    pub(crate) fn reponse_erreur(&self, message: &str, erreur: ErreurRpc) -> ReponseProcesseur {
        let attributs = NoeudXml::analyser(message)
            .ok()
            .filter(est_rpc)
            .map(|r| r.attributs)
            .unwrap_or_default();
        self.repondre(&attributs, Sortie::erreur(erreur))
    }

    /// Note la version de base négociée d'une session (appelé après le `<hello>`).
    pub(crate) fn enregistrer_session(&self, session_id: u32, version: VersionBase) {
        verrou(&self.versions_sessions).insert(session_id, version);
    }

    /// Oublie une session terminée.
    pub(crate) fn oublier_session(&self, session_id: u32) {
        verrou(&self.versions_sessions).remove(&session_id);
        verrou(&self.magasin).terminer_session(session_id);
    }

    /// Capacités annoncées dans le `<hello>` du serveur, dans l'ordre du contrat.
    pub(crate) fn capacites_annoncees(&self) -> Vec<String> {
        let mut capacites: Vec<String> = self
            .versions_base
            .iter()
            .map(|v| v.urn().to_string())
            .collect();
        if verrou(&self.magasin).possede_candidate() {
            capacites.push(CAP_CANDIDATE.to_string());
        }
        match self.version_commit_confirme {
            VersionCommitConfirme::Aucune => {}
            VersionCommitConfirme::V1_0 => capacites.push(CAP_CONFIRMED_10.to_string()),
            VersionCommitConfirme::V1_1 => capacites.push(CAP_CONFIRMED_11.to_string()),
        }
        if self.avec_validate {
            capacites.push(CAP_VALIDATE_11.to_string());
        }
        if self.running_modifiable {
            capacites.push(CAP_WRITABLE_RUNNING.to_string());
        }
        if !self.modules.is_empty() {
            capacites.push(format!(
                "{NS_MONITORING}?module=ietf-netconf-monitoring&revision=2010-10-04"
            ));
        }
        capacites.extend(self.capacites_supplementaires.iter().cloned());
        capacites
    }

    /// Version de base de la session ; à défaut, celle que le serveur imposerait seul.
    fn version_session(&self, session_id: u32) -> VersionBase {
        verrou(&self.versions_sessions)
            .get(&session_id)
            .copied()
            .unwrap_or(if self.versions_base.contains(&VersionBase::V1_1) {
                VersionBase::V1_1
            } else {
                VersionBase::V1_0
            })
    }

    /// Message illisible : `malformed-message` (base 1.1) ou fermeture (base 1.0, RFC 6241
    /// annexe A : ce code n'existe que pour un pair en base 1.1).
    fn message_illisible(&self, session_id: u32) -> ReponseProcesseur {
        if self.version_session(session_id) == VersionBase::V1_0 {
            return ReponseProcesseur {
                xml: None,
                fermer: true,
                tuer_session: None,
            };
        }
        let mut erreur = erreur_protocole(TagErreur::MalformedMessage, "message illisible");
        erreur.type_erreur = TypeErreur::Rpc;
        self.repondre(&[], Sortie::erreur(erreur))
    }

    fn repondre(&self, attributs: &[AttributXml], sortie: Sortie) -> ReponseProcesseur {
        let mut reponse = NoeudXml::element(Some(NS_NETCONF_BASE), "rpc-reply");
        reponse.attributs = attributs.to_vec();
        for (nom, valeur) in &self.attributs_reponse {
            reponse.attributs.push(AttributXml {
                espace_noms: None,
                nom: nom.clone(),
                valeur: valeur.clone(),
            });
        }
        reponse.enfants = sortie.corps;
        let xml = match &self.prefixe_reponse {
            Some(prefixe) => reponse.serialiser_avec_prefixe(prefixe, NS_NETCONF_BASE),
            None => reponse.serialiser(),
        };
        ReponseProcesseur {
            xml: Some(xml),
            fermer: sortie.fermer,
            tuer_session: sortie.tuer,
        }
    }

    fn executer(&self, session: u32, operation: &NoeudXml) -> Sortie {
        match operation.nom.as_str() {
            "get-config" => self.get_config(operation),
            "get" => self.get(operation),
            "edit-config" => self.edit_config(session, operation),
            "copy-config" => self.copy_config(session, operation),
            "delete-config" => match datastore_de(operation, "target") {
                Ok(ds) => Sortie::depuis(verrou(&self.magasin).supprimer(session, ds)),
                Err(e) => Sortie::erreur(e),
            },
            "lock" => match datastore_de(operation, "target") {
                Ok(ds) => Sortie::depuis(verrou(&self.magasin).verrouiller(ds, session)),
                Err(e) => Sortie::erreur(e),
            },
            "unlock" => match datastore_de(operation, "target") {
                Ok(ds) => Sortie::depuis(verrou(&self.magasin).deverrouiller(ds, session)),
                Err(e) => Sortie::erreur(e),
            },
            "close-session" => {
                verrou(&self.magasin).terminer_session(session);
                Sortie {
                    fermer: true,
                    ..Sortie::ok()
                }
            }
            "kill-session" => self.kill_session(session, operation),
            "commit" => self.commit(session, operation),
            "cancel-commit" => self.cancel_commit(session, operation),
            "validate" => self.validate(operation),
            "discard-changes" => self.discard_changes(session),
            "get-schema" => self.get_schema(operation),
            autre => Sortie::erreur(erreur_protocole(
                TagErreur::OperationNotSupported,
                &format!("opération non prise en charge : {autre}"),
            )),
        }
    }

    fn get_config(&self, operation: &NoeudXml) -> Sortie {
        let ds = match datastore_de(operation, "source") {
            Ok(ds) => ds,
            Err(e) => return Sortie::erreur(e),
        };
        let filtre = match filtre_de(operation) {
            Ok(f) => f,
            Err(e) => return Sortie::erreur(e),
        };
        match verrou(&self.magasin).lire(ds, filtre.as_ref()) {
            Ok(donnees) => Sortie::contenu(donnees),
            Err(e) => Sortie::erreur(e),
        }
    }

    fn get(&self, operation: &NoeudXml) -> Sortie {
        let filtre = match filtre_de(operation) {
            Ok(f) => f,
            Err(e) => return Sortie::erreur(e),
        };
        let mut donnees = verrou(&self.magasin).instantane(Datastore::Running);
        if !self.modules.is_empty() {
            donnees.enfants.push(self.etat_supervision());
            donnees.enfants.push(self.bibliotheque_yang());
            donnees.enfants.push(self.modules_etat());
        }
        Sortie::contenu(match filtre {
            Some(f) => f.appliquer(&donnees),
            None => donnees,
        })
    }

    fn edit_config(&self, session: u32, operation: &NoeudXml) -> Sortie {
        let ds = match datastore_de(operation, "target") {
            Ok(ds) => ds,
            Err(e) => return Sortie::erreur(e),
        };
        if let Err(e) = self.ecriture_permise(ds) {
            return Sortie::erreur(e);
        }
        let Some(config) = enfant_nomme(operation, "config") else {
            return Sortie::erreur(element_manquant("config"));
        };
        let defaut = match texte_enfant(operation, "default-operation") {
            None | Some("merge") => OperationDefaut::Merge,
            Some("replace") => OperationDefaut::Replace,
            Some("none") => OperationDefaut::Aucune,
            Some(autre) => return Sortie::erreur(valeur_invalide("default-operation", autre)),
        };
        let option = match texte_enfant(operation, "error-option") {
            None | Some("stop-on-error") => OptionErreur::StopOnError,
            Some("continue-on-error") => OptionErreur::ContinueOnError,
            Some("rollback-on-error") => {
                // RFC 6241 §8.5 : l'option n'existe que si la capacité est annoncée.
                if !self
                    .capacites_supplementaires
                    .iter()
                    .any(|c| c == CAP_ROLLBACK_ON_ERROR)
                {
                    return Sortie::erreur(erreur_protocole(
                        TagErreur::OperationNotSupported,
                        "rollback-on-error n'est pas annoncé",
                    ));
                }
                OptionErreur::RollbackOnError
            }
            Some(autre) => return Sortie::erreur(valeur_invalide("error-option", autre)),
        };
        match verrou(&self.magasin).editer(session, ds, config, defaut, option) {
            Ok(()) => Sortie::ok(),
            Err(erreurs) => Sortie::erreurs(erreurs),
        }
    }

    fn copy_config(&self, session: u32, operation: &NoeudXml) -> Sortie {
        let cible = match datastore_de(operation, "target") {
            Ok(ds) => ds,
            Err(e) => return Sortie::erreur(e),
        };
        if let Err(e) = self.ecriture_permise(cible) {
            return Sortie::erreur(e);
        }
        let Some(source) = enfant_nomme(operation, "source") else {
            return Sortie::erreur(element_manquant("source"));
        };
        let Some(contenu) = source.enfants.first() else {
            return Sortie::erreur(element_manquant("source"));
        };
        let source = match contenu.nom.as_str() {
            "running" => SourceCopie::Datastore(Datastore::Running),
            "candidate" => SourceCopie::Datastore(Datastore::Candidate),
            "config" => SourceCopie::Config(contenu.clone()),
            autre => {
                return Sortie::erreur(erreur_protocole(
                    TagErreur::OperationNotSupported,
                    &format!("source non prise en charge : {autre}"),
                ));
            }
        };
        Sortie::depuis(verrou(&self.magasin).copier(session, cible, source))
    }

    /// `running` n'est modifiable que si `:writable-running` est annoncé (RFC 6241 §8.2).
    fn ecriture_permise(&self, ds: Datastore) -> Result<(), ErreurRpc> {
        if ds == Datastore::Running && !self.running_modifiable {
            return Err(erreur_protocole(
                TagErreur::OperationNotSupported,
                ":writable-running n'est pas annoncé",
            ));
        }
        Ok(())
    }

    fn kill_session(&self, session: u32, operation: &NoeudXml) -> Sortie {
        let Some(texte) = texte_enfant(operation, "session-id") else {
            return Sortie::erreur(element_manquant("session-id"));
        };
        let Ok(cible) = texte.parse::<u32>() else {
            return Sortie::erreur(valeur_invalide("session-id", texte));
        };
        if cible == session {
            return Sortie::erreur(erreur_protocole(
                TagErreur::InvalidValue,
                "une session ne se tue pas elle-même (utiliser <close-session>)",
            ));
        }
        verrou(&self.magasin).terminer_session(cible);
        Sortie {
            tuer: Some(cible),
            ..Sortie::ok()
        }
    }

    fn commit(&self, session: u32, operation: &NoeudXml) -> Sortie {
        let confirmed = enfant_nomme(operation, "confirmed").is_some();
        let persist = texte_enfant(operation, "persist");
        let persist_id = texte_enfant(operation, "persist-id");
        let timeout = match texte_enfant(operation, "confirm-timeout") {
            None => Duration::from_secs(600),
            Some(v) => match v.parse::<u64>() {
                Ok(n) if n > 0 => Duration::from_secs(n),
                _ => return Sortie::erreur(valeur_invalide("confirm-timeout", v)),
            },
        };
        let extended = confirmed
            || persist.is_some()
            || persist_id.is_some()
            || enfant_nomme(operation, "confirm-timeout").is_some();
        if extended && self.version_commit_confirme == VersionCommitConfirme::Aucune {
            return Sortie::erreur(erreur_protocole(
                TagErreur::OperationNotSupported,
                ":confirmed-commit n'est pas annoncé",
            ));
        }
        if !confirmed && (persist.is_some() || enfant_nomme(operation, "confirm-timeout").is_some())
        {
            return Sortie::erreur(valeur_invalide(
                "commit",
                "persist et confirm-timeout exigent <confirmed/>",
            ));
        }
        if self.version_commit_confirme != VersionCommitConfirme::V1_1
            && (persist.is_some() || persist_id.is_some())
        {
            return Sortie::erreur(erreur_protocole(
                TagErreur::OperationNotSupported,
                "persist nécessite :confirmed-commit:1.1",
            ));
        }
        let mut magasin = verrou(&self.magasin);
        if confirmed {
            Sortie::depuis(magasin.commit_confirme(
                session,
                timeout,
                persist,
                persist_id,
                self.maintenant(),
            ))
        } else {
            Sortie::depuis(magasin.confirmer(session, persist_id, self.maintenant()))
        }
    }

    fn cancel_commit(&self, session: u32, operation: &NoeudXml) -> Sortie {
        if self.version_commit_confirme != VersionCommitConfirme::V1_1 {
            return Sortie::erreur(erreur_protocole(
                TagErreur::OperationNotSupported,
                "<cancel-commit> exige :confirmed-commit:1.1",
            ));
        }
        Sortie::depuis(
            verrou(&self.magasin).annuler_commit(session, texte_enfant(operation, "persist-id")),
        )
    }

    fn validate(&self, operation: &NoeudXml) -> Sortie {
        if !self.avec_validate {
            return Sortie::erreur(erreur_protocole(
                TagErreur::OperationNotSupported,
                ":validate n'est pas annoncé",
            ));
        }
        if enfant_nomme(operation, "source")
            .and_then(|s| s.enfants.first())
            .is_none_or(|d| d.nom != "candidate")
        {
            return Sortie::erreur(erreur_protocole(
                TagErreur::BadElement,
                "<validate> exige <source><candidate/></source>",
            ));
        }
        Sortie::depuis(verrou(&self.magasin).valider_contenu_candidate())
    }

    fn maintenant(&self) -> Duration {
        if self.horloge_manuelle {
            *verrou(&self.horloge)
        } else {
            self.debut.elapsed()
        }
    }

    fn avancer(&self, duree: Duration) {
        if self.horloge_manuelle {
            let mut horloge = verrou(&self.horloge);
            *horloge = horloge.saturating_add(duree);
            verrou(&self.magasin).verifier_expiration(*horloge, self.ignorer_minuteur);
        }
    }

    fn redemarrer(&self) {
        verrou(&self.magasin).redemarrer();
        verrou(&self.versions_sessions).clear();
    }

    fn verifier_minuteur(&self) {
        if !self.horloge_manuelle {
            verrou(&self.magasin).verifier_expiration(self.maintenant(), self.ignorer_minuteur);
        }
    }

    fn discard_changes(&self, session: u32) -> Sortie {
        let mut magasin = verrou(&self.magasin);
        if !magasin.possede_candidate() {
            return Sortie::erreur(erreur_protocole(
                TagErreur::OperationNotSupported,
                ":candidate n'est pas annoncé",
            ));
        }
        if let Some(detenteur) = magasin.detenteur_verrou(Datastore::Candidate)
            && detenteur != session
        {
            return Sortie::erreur(erreur_protocole(
                TagErreur::InUse,
                &format!("candidate est verrouillée par la session {detenteur}"),
            ));
        }
        magasin.abandonner_candidate(session);
        Sortie::ok()
    }

    fn get_schema(&self, operation: &NoeudXml) -> Sortie {
        if self.modules.is_empty() {
            return Sortie::erreur(erreur_protocole(
                TagErreur::OperationNotSupported,
                "<get-schema> n'est pas disponible sans module",
            ));
        }
        let Some(identifiant) = texte_enfant(operation, "identifier") else {
            return Sortie::erreur(element_manquant("identifier"));
        };
        if let Some(format) = texte_enfant(operation, "format")
            && format != "yang"
        {
            return Sortie::erreur(valeur_invalide("format", format));
        }
        let candidats: Vec<&ModuleYang> = self
            .modules
            .iter()
            .filter(|m| m.nom == identifiant)
            .collect();
        let version = texte_enfant(operation, "version").filter(|v| !v.is_empty());
        let module = match (version, candidats.as_slice()) {
            (_, []) => return Sortie::erreur(valeur_invalide("identifier", identifiant)),
            (Some(v), liste) => liste.iter().find(|m| m.revision == v).copied(),
            (None, [seul]) => Some(*seul),
            (None, _) => {
                let mut erreur = erreur_protocole(
                    TagErreur::OperationFailed,
                    "plusieurs révisions de ce module : préciser <version>",
                );
                erreur.app_tag = Some("data-not-unique".to_string());
                return Sortie::erreur(erreur);
            }
        };
        match module {
            Some(m) => {
                Sortie::contenu(NoeudXml::element(Some(NS_MONITORING), "data").avec_texte(&m.texte))
            }
            None => Sortie::erreur(valeur_invalide("version", version.unwrap_or_default())),
        }
    }

    /// `/netconf-state/schemas` (RFC 6022 §2).
    fn etat_supervision(&self) -> NoeudXml {
        let champ =
            |nom: &str, texte: &str| NoeudXml::element(Some(NS_MONITORING), nom).avec_texte(texte);
        let mut schemas = NoeudXml::element(Some(NS_MONITORING), "schemas");
        for module in &self.modules {
            schemas = schemas.avec_enfant(
                NoeudXml::element(Some(NS_MONITORING), "schema")
                    .avec_enfant(champ("identifier", &module.nom))
                    .avec_enfant(champ("version", &module.revision))
                    .avec_enfant(champ("format", "yang"))
                    .avec_enfant(champ("namespace", &module.espace_noms))
                    .avec_enfant(champ("location", "NETCONF")),
            );
        }
        NoeudXml::element(Some(NS_MONITORING), "netconf-state").avec_enfant(schemas)
    }

    /// `/yang-library` (RFC 8525 §3) : un seul jeu de modules, `complete`.
    fn bibliotheque_yang(&self) -> NoeudXml {
        let champ = |nom: &str, texte: &str| {
            NoeudXml::element(Some(NS_YANG_LIBRARY), nom).avec_texte(texte)
        };
        let mut jeu = NoeudXml::element(Some(NS_YANG_LIBRARY), "module-set")
            .avec_enfant(champ("name", "complete"));
        for module in &self.modules {
            jeu = jeu.avec_enfant(
                NoeudXml::element(Some(NS_YANG_LIBRARY), "module")
                    .avec_enfant(champ("name", &module.nom))
                    .avec_enfant(champ("revision", &module.revision))
                    .avec_enfant(champ("namespace", &module.espace_noms)),
            );
        }
        NoeudXml::element(Some(NS_YANG_LIBRARY), "yang-library")
            .avec_enfant(jeu)
            .avec_enfant(
                NoeudXml::element(Some(NS_YANG_LIBRARY), "schema")
                    .avec_enfant(champ("name", "complete"))
                    .avec_enfant(champ("module-set", "complete")),
            )
            .avec_enfant(champ("content-id", &self.empreinte_modules()))
    }

    /// `/modules-state` (RFC 7895 §2).
    fn modules_etat(&self) -> NoeudXml {
        let champ = |nom: &str, texte: &str| {
            NoeudXml::element(Some(NS_YANG_LIBRARY), nom).avec_texte(texte)
        };
        let mut etat = NoeudXml::element(Some(NS_YANG_LIBRARY), "modules-state")
            .avec_enfant(champ("module-set-id", &self.empreinte_modules()));
        for module in &self.modules {
            etat = etat.avec_enfant(
                NoeudXml::element(Some(NS_YANG_LIBRARY), "module")
                    .avec_enfant(champ("name", &module.nom))
                    .avec_enfant(champ("revision", &module.revision))
                    .avec_enfant(champ("namespace", &module.espace_noms))
                    .avec_enfant(champ("conformance-type", "implement")),
            );
        }
        etat
    }

    /// Identifiant du jeu de modules : empreinte FNV-1a des noms et révisions.
    fn empreinte_modules(&self) -> String {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for module in &self.modules {
            for octet in module
                .nom
                .bytes()
                .chain(std::iter::once(b'@'))
                .chain(module.revision.bytes())
                .chain(std::iter::once(b';'))
            {
                h ^= u64::from(octet);
                h = h.wrapping_mul(0x0000_0100_0000_01b3);
            }
        }
        format!("{h:016x}")
    }
}

const NS_MONITORING: &str = "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring";
const NS_YANG_LIBRARY: &str = "urn:ietf:params:xml:ns:yang:ietf-yang-library";
const CAP_CANDIDATE: &str = "urn:ietf:params:netconf:capability:candidate:1.0";
const CAP_CONFIRMED_10: &str = "urn:ietf:params:netconf:capability:confirmed-commit:1.0";
const CAP_CONFIRMED_11: &str = "urn:ietf:params:netconf:capability:confirmed-commit:1.1";
const CAP_VALIDATE_11: &str = "urn:ietf:params:netconf:capability:validate:1.1";
const CAP_WRITABLE_RUNNING: &str = "urn:ietf:params:netconf:capability:writable-running:1.0";
const CAP_ROLLBACK_ON_ERROR: &str = "urn:ietf:params:netconf:capability:rollback-on-error:1.0";

/// Verrou d'un `Mutex` ; un verrou empoisonné (panique dans un autre fil) reste utilisable.
fn verrou<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Contenu d'un `<rpc-reply>` et suites à donner à la session.
struct Sortie {
    corps: Vec<NoeudXml>,
    fermer: bool,
    tuer: Option<u32>,
}

impl Sortie {
    fn ok() -> Sortie {
        Sortie::contenu(NoeudXml::element(Some(NS_NETCONF_BASE), "ok"))
    }

    fn contenu(noeud: NoeudXml) -> Sortie {
        Sortie {
            corps: vec![noeud],
            fermer: false,
            tuer: None,
        }
    }

    fn erreurs(erreurs: Vec<ErreurRpc>) -> Sortie {
        Sortie {
            corps: erreurs.iter().map(ErreurRpc::vers_xml).collect(),
            fermer: false,
            tuer: None,
        }
    }

    fn erreur(erreur: ErreurRpc) -> Sortie {
        Sortie::erreurs(vec![erreur])
    }

    fn depuis(resultat: Result<(), ErreurRpc>) -> Sortie {
        match resultat {
            Ok(()) => Sortie::ok(),
            Err(e) => Sortie::erreur(e),
        }
    }
}

fn est_rpc(racine: &NoeudXml) -> bool {
    racine.nom == "rpc" && matches!(racine.espace_noms.as_deref(), None | Some(NS_NETCONF_BASE))
}

fn enfant_nomme<'a>(noeud: &'a NoeudXml, nom: &str) -> Option<&'a NoeudXml> {
    noeud.enfants.iter().find(|e| e.nom == nom)
}

fn texte_enfant<'a>(noeud: &'a NoeudXml, nom: &str) -> Option<&'a str> {
    enfant_nomme(noeud, nom)
        .and_then(|e| e.texte.as_deref())
        .map(str::trim)
}

fn info_base(nom: &str, texte: &str) -> NoeudXml {
    NoeudXml::element(Some(NS_NETCONF_BASE), nom).avec_texte(texte)
}

fn element_manquant(nom: &str) -> ErreurRpc {
    let mut erreur = erreur_protocole(
        TagErreur::MissingElement,
        &format!("élément <{nom}> manquant"),
    );
    erreur.info.push(info_base("bad-element", nom));
    erreur
}

fn attribut_manquant() -> ErreurRpc {
    let mut erreur = erreur_protocole(TagErreur::MissingAttribute, "attribut message-id manquant");
    erreur.type_erreur = TypeErreur::Rpc;
    erreur.severite = Severite::Error;
    erreur.info.push(info_base("bad-attribute", "message-id"));
    erreur.info.push(info_base("bad-element", "rpc"));
    erreur
}

fn valeur_invalide(element: &str, valeur: &str) -> ErreurRpc {
    let mut erreur = erreur_protocole(
        TagErreur::InvalidValue,
        &format!("valeur « {valeur} » invalide pour <{element}>"),
    );
    erreur.info.push(info_base("bad-element", element));
    erreur
}

/// Datastore désigné par `<parent><running/></parent>` (`source` ou `target`).
fn datastore_de(operation: &NoeudXml, parent: &str) -> Result<Datastore, ErreurRpc> {
    let Some(parent_xml) = enfant_nomme(operation, parent) else {
        return Err(element_manquant(parent));
    };
    match parent_xml.enfants.first().map(|e| e.nom.as_str()) {
        Some("running") => Ok(Datastore::Running),
        Some("candidate") => Ok(Datastore::Candidate),
        Some(autre) => Err(erreur_protocole(
            TagErreur::OperationNotSupported,
            &format!("datastore non pris en charge : {autre}"),
        )),
        None => Err(element_manquant(parent)),
    }
}

/// Filtre de sous-arbre de l'opération, s'il y en a un.
fn filtre_de(operation: &NoeudXml) -> Result<Option<FiltreSousArbre>, ErreurRpc> {
    enfant_nomme(operation, "filter")
        .map(FiltreSousArbre::analyser)
        .transpose()
}

/// Point d'entrée du serveur SSH + NETCONF.
#[derive(Debug)]
pub struct Simulateur;

impl Simulateur {
    /// Démarre un simulateur : serveur SSH (`russh`) avec le sous-système `netconf`.
    ///
    /// Applique d'abord `config.comportements.particularites` à la configuration
    /// (`Particularites::appliquer`). Sortie : la poignée qui permet de l'interroger et de
    /// l'arrêter.
    ///
    /// # Erreurs
    ///
    /// [`ErreurSimulateur`] : écoute impossible, clé d'hôte illisible, configuration
    /// incohérente (par exemple `config_initiale` dont la racine n'est pas `<data>`),
    /// erreur interne.
    ///
    /// ```no_run
    /// use nos_testkit::sim_netconf::{Authentification, ConfigSimulateur, Simulateur};
    /// # async fn f() -> Result<(), Box<dyn std::error::Error>> {
    /// let utilisateur = std::env::var("NOS_SIM_UTILISATEUR")?;
    /// let mot_de_passe = std::env::var("NOS_SIM_MOT_DE_PASSE")?;
    /// let config = ConfigSimulateur::nouvelle(
    ///     "sim-00001",
    ///     Authentification::MotDePasse { utilisateur, mot_de_passe },
    /// );
    /// let sim = Simulateur::demarrer(config).await?;
    /// println!("écoute sur {}", sim.adresse());
    /// sim.arreter().await;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn demarrer(config: ConfigSimulateur) -> Result<PoigneeSimulateur, ErreurSimulateur> {
        let mut config = config;
        if config.comportements.particularites != Particularites::default() {
            let particularites = config.comportements.particularites.clone();
            particularites.appliquer(&mut config);
        }
        let cle = match &config.cle_hote {
            CleHote::Fichier(chemin) => Arc::new(CleHotePartagee::charger(chemin)?),
            CleHote::Generee => Arc::new(CleHotePartagee::generer()?),
            CleHote::Partagee(cle) => Arc::clone(cle),
        };
        let magasin = MagasinSimule::nouveau(
            config.schema.clone(),
            config.config_initiale.clone(),
            config.avec_candidate,
        )
        .map_err(|e| ErreurSimulateur::Configuration {
            raison: e.to_string(),
        })?;
        let magasin = Arc::new(Mutex::new(magasin));
        let (utilisateur, mot_de_passe, cles_autorisees) = identifiants(&config.authentification)?;
        let ecoute = config.ecoute;
        let ecouteur =
            TcpListener::bind(ecoute)
                .await
                .map_err(|source| ErreurSimulateur::Ecoute {
                    adresse: ecoute,
                    source,
                })?;
        let adresse = ecouteur
            .local_addr()
            .map_err(|source| ErreurSimulateur::Ecoute {
                adresse: ecoute,
                source,
            })?;
        let comportements = &config.comportements;
        let latence =
            (comportements.latence != Latence::default()).then_some(comportements.latence);
        let notifications_actives = config.capacites_supplementaires.iter().any(|c| {
            c == crate::sim_notifications::CAP_NOTIFICATION
                || c == crate::sim_notifications::CAP_INTERLEAVE
                || c.contains("ietf-subscribed-notifications")
                || c.contains("ietf-yang-push")
        });
        let ctx = Arc::new(Contexte {
            nom: config.nom.clone(),
            processeur: ProcesseurNetconf::nouveau(Arc::clone(&magasin), &config),
            notifications: crate::sim_notifications::SimNotifications::nouveau(
                crate::sim_notifications::ConfigNotificationsSimulees::par_defaut(),
            )
            .map_err(|e| ErreurSimulateur::Configuration {
                raison: e.to_string(),
            })?,
            notifications_actives,
            delai_hello: config.delai_hello,
            taille_max: config.taille_max_message,
            journaliser: config.journaliser,
            journal: Mutex::new(Vec::new()),
            debut: Instant::now(),
            sessions: Mutex::new(HashMap::new()),
            prochain_id: AtomicU32::new(1),
            utilisateur,
            mot_de_passe,
            cles_autorisees,
            latence,
            alea: latence.map(|_| Mutex::new(Alea::nouveau(comportements.graine))),
            pannes: (!comportements.pannes.is_empty())
                .then(|| Mutex::new(EtatPannes::nouveau(&comportements.pannes))),
            #[cfg(test)]
            effet_test: Mutex::new(None),
        });
        let config_ssh = Arc::new(ConfigSsh {
            keys: vec![cle.cle.clone()],
            auth_rejection_time: Duration::from_millis(5),
            auth_rejection_time_initial: Some(Duration::ZERO),
            inactivity_timeout: None,
            ..ConfigSsh::default()
        });
        let (arret, observateur) = watch::channel(false);
        let tache = tokio::spawn(boucle_acceptation(
            Arc::clone(&ctx),
            ecouteur,
            config_ssh,
            observateur,
        ));
        Ok(PoigneeSimulateur {
            ctx,
            adresse,
            empreinte: cle.empreinte(),
            arret,
            tache,
        })
    }
}

/// Poignée d'un simulateur démarré.
pub struct PoigneeSimulateur {
    ctx: Arc<Contexte>,
    adresse: SocketAddr,
    empreinte: String,
    arret: watch::Sender<bool>,
    tache: JoinHandle<()>,
}

impl fmt::Debug for PoigneeSimulateur {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PoigneeSimulateur")
            .field("nom", &self.ctx.nom)
            .field("adresse", &self.adresse)
            .finish()
    }
}

impl PoigneeSimulateur {
    /// Retourne le moteur partagé des notifications et des abonnements simulés.
    pub fn notifications(&self) -> crate::sim_notifications::SimNotifications {
        self.ctx.notifications.clone()
    }
    /// Nom du simulateur.
    ///
    /// ```no_run
    /// # fn f(sim: &nos_testkit::sim_netconf::PoigneeSimulateur) {
    /// let _nom = sim.nom();
    /// # }
    /// ```
    pub fn nom(&self) -> &str {
        &self.ctx.nom
    }

    /// Adresse réelle d'écoute (le port choisi si la configuration demandait le port 0).
    ///
    /// ```no_run
    /// # fn f(sim: &nos_testkit::sim_netconf::PoigneeSimulateur) {
    /// let _adresse = sim.adresse();
    /// # }
    /// ```
    pub fn adresse(&self) -> SocketAddr {
        self.adresse
    }

    /// Empreinte de la clé d'hôte, au format OpenSSH : `SHA256:<base64 sans =>`.
    ///
    /// ```no_run
    /// # fn f(sim: &nos_testkit::sim_netconf::PoigneeSimulateur) {
    /// assert!(sim.empreinte_cle_hote().starts_with("SHA256:"));
    /// # }
    /// ```
    pub fn empreinte_cle_hote(&self) -> String {
        self.empreinte.clone()
    }

    /// Capacités annoncées dans le `<hello>` du serveur.
    ///
    /// ```no_run
    /// # fn f(sim: &nos_testkit::sim_netconf::PoigneeSimulateur) {
    /// let _capacites = sim.capacites();
    /// # }
    /// ```
    pub fn capacites(&self) -> Vec<String> {
        self.ctx.processeur.capacites_annoncees()
    }

    /// Copie du contenu d'un datastore : élément `<data>`. Si le datastore est absent
    /// (`candidate` sans `avec_candidate`), un `<data/>` vide.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::Datastore;
    /// # fn f(sim: &nos_testkit::sim_netconf::PoigneeSimulateur) {
    /// let _donnees = sim.config(Datastore::Running);
    /// # }
    /// ```
    pub fn config(&self, ds: Datastore) -> NoeudXml {
        verrou(&self.ctx.processeur.magasin).instantane(ds)
    }

    /// Remplace le contenu d'un datastore sans passer par une session ; `config` est un
    /// élément `<data>`. Sans effet si le datastore est absent ou si la racine n'est pas
    /// `<data>`.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{Datastore, NoeudXml};
    /// # fn f(sim: &nos_testkit::sim_netconf::PoigneeSimulateur) {
    /// sim.remplacer_config(Datastore::Running, NoeudXml::element(None, "data"));
    /// # }
    /// ```
    pub fn remplacer_config(&self, ds: Datastore, config: NoeudXml) {
        verrou(&self.ctx.processeur.magasin).remplacer_donnees(ds, config);
    }

    /// Messages journalisés depuis le démarrage (ou le dernier `vider_journal`).
    ///
    /// **Sens du point de vue de l'équipement** : `Sens::Recu` = reçu par le simulateur.
    ///
    /// ```no_run
    /// # fn f(sim: &nos_testkit::sim_netconf::PoigneeSimulateur) {
    /// let _messages = sim.journal();
    /// # }
    /// ```
    pub fn journal(&self) -> Vec<MessageJournal> {
        verrou(&self.ctx.journal).clone()
    }

    /// **J2 (WP203)** : fait avancer l'horloge **manuelle** (`horloge_manuelle`) de `duree` : les commits
    /// confirmés dont l'échéance est atteinte reviennent à l'état d'avant. Ne fait avancer rien d'autre
    /// (ni latences, ni délais des pannes). Sans effet en temps réel.
    ///
    /// ```no_run
    /// # fn f(sim: &nos_testkit::sim_netconf::PoigneeSimulateur) {
    /// sim.avancer(std::time::Duration::from_secs(601));
    /// # }
    /// ```
    pub fn avancer(&self, duree: Duration) {
        self.ctx.processeur.avancer(duree);
    }

    /// **J2 (WP203)** : redémarre l'équipement simulé (`MagasinSimule::redemarrer`) : oublie verrous et
    /// commit en attente, restaure l'état d'avant un commit confirmé (`RFC6241-8.4.1-MUST-5`) et ferme les
    /// sessions ouvertes.
    ///
    /// ```no_run
    /// # fn f(sim: &nos_testkit::sim_netconf::PoigneeSimulateur) {
    /// sim.redemarrer();
    /// # }
    /// ```
    pub fn redemarrer(&self) {
        self.ctx.processeur.redemarrer();
        let sessions = verrou(&self.ctx.sessions);
        for signal in sessions.values() {
            signal.notify_one();
        }
    }

    /// **J2 (WP203)** : le commit confirmé en attente, s'il y en a un.
    ///
    /// ```no_run
    /// # fn f(sim: &nos_testkit::sim_netconf::PoigneeSimulateur) {
    /// assert!(sim.confirmation_en_attente().is_none());
    /// # }
    /// ```
    pub fn confirmation_en_attente(&self) -> Option<crate::sim_store::ConfirmationSimulee> {
        verrou(&self.ctx.processeur.magasin)
            .confirmation_en_attente()
            .cloned()
    }

    /// Efface le journal.
    ///
    /// ```no_run
    /// # fn f(sim: &nos_testkit::sim_netconf::PoigneeSimulateur) {
    /// sim.vider_journal();
    /// # }
    /// ```
    pub fn vider_journal(&self) {
        verrou(&self.ctx.journal).clear();
    }

    /// Nombre de sessions NETCONF ouvertes en ce moment.
    ///
    /// ```no_run
    /// # fn f(sim: &nos_testkit::sim_netconf::PoigneeSimulateur) {
    /// let _n = sim.sessions_ouvertes();
    /// # }
    /// ```
    pub fn sessions_ouvertes(&self) -> usize {
        verrou(&self.ctx.sessions).len()
    }

    /// Arrête le simulateur : ferme l'écoute et les sessions.
    ///
    /// ```no_run
    /// # async fn f(sim: nos_testkit::sim_netconf::PoigneeSimulateur) {
    /// sim.arreter().await;
    /// # }
    /// ```
    pub async fn arreter(self) {
        let _ = self.arret.send(true);
        let _ = self.tache.await;
    }
}

/// Sens d'un message journalisé, **du point de vue de l'équipement** (le simulateur ou
/// l'cible externe capturé).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Sens {
    /// Message **reçu par l'équipement**.
    Recu,
    /// Message **envoyé par l'équipement**.
    Envoye,
}

/// Message du journal d'échanges.
///
/// **Le sens est celui de l'équipement** : `Sens::Recu` = reçu par l'équipement. Le journal
/// du simulateur (`PoigneeSimulateur::journal`) et celui produit par l'action de scénario
/// `capturer: journal` ont cette même vue, même quand le journal vient du client de test
/// (le moteur inverse alors les sens).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageJournal {
    /// Session NETCONF concernée.
    pub session_id: u32,
    /// Sens du message, du point de vue de l'équipement.
    pub sens: Sens,
    /// Instant, en millisecondes depuis le démarrage du journal.
    pub instant_ms: u64,
    /// Texte du message, sans les trames.
    pub xml: String,
    /// Octets reçus ou envoyés tels quels, trames comprises : le journal des octets reçus
    /// sert à comparer exactement ce que l'outil envoie.
    pub octets: Vec<u8>,
}

/// Écrit un journal en YAML : liste de `{session_id, sens, instant_ms, xml, octets}`.
///
/// **Le sens est celui de l'équipement** : `sens` vaut `recu` (reçu par l'équipement) ou
/// `envoye`. `octets` est écrit en hexadécimal minuscule, sans séparateur (deux chiffres par
/// octet ; chaîne vide pour aucun octet), de sorte que
/// `journal_depuis_yaml(&journal_vers_yaml(j)) == Ok(j)` pour tout journal.
///
/// ```no_run
/// use nos_testkit::sim_netconf::journal_vers_yaml;
/// let yaml = journal_vers_yaml(&[]);
/// assert!(!yaml.is_empty());
/// ```
pub fn journal_vers_yaml(journal: &[MessageJournal]) -> String {
    let entrees: Vec<EntreeJournal> = journal
        .iter()
        .map(|m| EntreeJournal {
            session_id: m.session_id,
            sens: match m.sens {
                Sens::Recu => "recu".to_string(),
                Sens::Envoye => "envoye".to_string(),
            },
            instant_ms: m.instant_ms,
            xml: m.xml.clone(),
            octets: hex_depuis_octets(&m.octets),
        })
        .collect();
    yaml_serde::to_string(&entrees).unwrap_or_else(|_| "[]\n".to_string())
}

/// Une entrée du journal telle qu'elle est écrite en YAML.
#[derive(Serialize, Deserialize)]
struct EntreeJournal {
    session_id: u32,
    sens: String,
    instant_ms: u64,
    xml: String,
    #[serde(default)]
    octets: String,
}

fn hex_depuis_octets(octets: &[u8]) -> String {
    octets.iter().map(|o| format!("{o:02x}")).collect()
}

fn octets_depuis_hex(texte: &str) -> Option<Vec<u8>> {
    if !texte.len().is_multiple_of(2) || !texte.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..texte.len())
        .step_by(2)
        .map(|i| {
            texte
                .get(i..i + 2)
                .and_then(|p| u8::from_str_radix(p, 16).ok())
        })
        .collect()
}

/// Lit un journal écrit par [`journal_vers_yaml`].
///
/// La clé `octets` est facultative à la lecture (absente : vide), ce qui permet de lire des
/// journaux écrits à la main ; si elle est présente, elle doit être de l'hexadécimal de
/// longueur paire.
///
/// # Erreurs
///
/// [`ErreurJournal::Yaml`] si le YAML est invalide ou ne respecte pas le format (clé
/// manquante, `sens` inconnu, hexadécimal invalide).
///
/// ```no_run
/// use nos_testkit::sim_netconf::journal_depuis_yaml;
/// assert!(journal_depuis_yaml("[]").is_ok());
/// ```
pub fn journal_depuis_yaml(texte: &str) -> Result<Vec<MessageJournal>, ErreurJournal> {
    let erreur = |message: String| ErreurJournal::Yaml { message };
    let entrees: Vec<EntreeJournal> =
        yaml_serde::from_str(texte).map_err(|e| erreur(e.to_string()))?;
    entrees
        .into_iter()
        .map(|e| {
            let sens = match e.sens.as_str() {
                "recu" => Sens::Recu,
                "envoye" => Sens::Envoye,
                autre => return Err(erreur(format!("sens inconnu : {autre}"))),
            };
            let octets = octets_depuis_hex(&e.octets)
                .ok_or_else(|| erreur(format!("octets : hexadécimal invalide « {} »", e.octets)))?;
            Ok(MessageJournal {
                session_id: e.session_id,
                sens,
                instant_ms: e.instant_ms,
                xml: e.xml,
                octets,
            })
        })
        .collect()
}

/// Erreur de lecture d'un journal.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ErreurJournal {
    /// Le YAML est invalide.
    #[error("journal : YAML invalide : {message}")]
    Yaml {
        /// Message de l'analyseur YAML.
        message: String,
    },
}

/// Erreur de démarrage ou de fonctionnement du simulateur.
#[derive(Debug, Error)]
pub enum ErreurSimulateur {
    /// L'adresse d'écoute n'a pas pu être ouverte.
    #[error("écoute impossible sur {adresse} : {source}")]
    Ecoute {
        /// L'adresse demandée.
        adresse: SocketAddr,
        /// L'erreur système.
        source: std::io::Error,
    },
    /// La clé d'hôte n'a pas pu être lue ou générée.
    #[error("clé d'hôte {chemin:?} : {raison}")]
    CleHote {
        /// Le fichier de la clé (`None` : clé générée).
        chemin: Option<PathBuf>,
        /// Pourquoi elle est refusée.
        raison: String,
    },
    /// La configuration est incohérente.
    #[error("configuration invalide : {raison}")]
    Configuration {
        /// Ce qui est incohérent.
        raison: String,
    },
    /// Erreur interne inattendue.
    #[error("erreur interne : {raison}")]
    Interne {
        /// Description de l'erreur.
        raison: String,
    },
}

// ---------------------------------------------------------------------------
// Serveur SSH : contexte partagé, acceptation, sessions
// ---------------------------------------------------------------------------

/// État partagé par toutes les connexions d'un simulateur.
struct Contexte {
    nom: String,
    processeur: ProcesseurNetconf,
    notifications: crate::sim_notifications::SimNotifications,
    notifications_actives: bool,
    delai_hello: Duration,
    taille_max: usize,
    journaliser: bool,
    journal: Mutex<Vec<MessageJournal>>,
    debut: Instant,
    /// Sessions NETCONF ouvertes : numéro, signal de fermeture (`kill-session`).
    sessions: Mutex<HashMap<u32, Arc<Notify>>>,
    prochain_id: AtomicU32,
    utilisateur: String,
    mot_de_passe: Option<String>,
    cles_autorisees: Vec<PublicKey>,
    /// `Some` seulement si la latence n'est pas neutre (sinon `sim_comportements` n'est pas appelé).
    latence: Option<Latence>,
    alea: Option<Mutex<Alea>>,
    /// `Some` seulement s'il y a des pannes.
    pannes: Option<Mutex<EtatPannes>>,
    /// Effet imposé au prochain message (tests : évite de dépendre des réglages de pannes).
    #[cfg(test)]
    effet_test: Mutex<Option<Effet>>,
}

impl Contexte {
    fn journaliser(&self, session_id: u32, sens: Sens, xml: &str, octets: Vec<u8>) {
        if !self.journaliser {
            return;
        }
        let instant_ms = u64::try_from(self.debut.elapsed().as_millis()).unwrap_or(u64::MAX);
        verrou(&self.journal).push(MessageJournal {
            session_id,
            sens,
            instant_ms,
            xml: xml.to_string(),
            octets,
        });
    }

    /// Envoie un message encadré et le journalise ; faux si le canal est fermé.
    async fn envoyer(
        &self,
        canal: &mut Channel<Msg>,
        session_id: u32,
        version: VersionBase,
        xml: &str,
    ) -> bool {
        let octets = encoder_trame(version, xml);
        if self.journaliser {
            self.journaliser(session_id, Sens::Envoye, xml, octets.clone());
        }
        canal.data_bytes(octets).await.is_ok()
    }

    fn tuer(&self, session_id: u32) {
        if let Some(signal) = verrou(&self.sessions).get(&session_id) {
            signal.notify_one();
        }
    }

    fn cle_autorisee(&self, utilisateur: &str, cle: &PublicKey) -> bool {
        utilisateur == self.utilisateur
            && self
                .cles_autorisees
                .iter()
                .any(|k| k.key_data() == cle.key_data())
    }
}

/// Identifiants du simulateur : utilisateur, mot de passe éventuel, clés publiques autorisées.
fn identifiants(
    authentification: &Authentification,
) -> Result<(String, Option<String>, Vec<PublicKey>), ErreurSimulateur> {
    match authentification {
        Authentification::MotDePasse {
            utilisateur,
            mot_de_passe,
        } => Ok((utilisateur.clone(), Some(mot_de_passe.clone()), Vec::new())),
        Authentification::ClesPubliques {
            utilisateur,
            cles_openssh,
        } => {
            let cles = cles_openssh
                .iter()
                .map(|ligne| {
                    PublicKey::from_openssh(ligne.trim()).map_err(|e| {
                        ErreurSimulateur::Configuration {
                            raison: format!("clé publique autorisée invalide : {e}"),
                        }
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok((utilisateur.clone(), None, cles))
        }
    }
}

/// Accepte les connexions TCP jusqu'à l'arrêt, puis attend (au plus 2 s) leur fin.
async fn boucle_acceptation(
    ctx: Arc<Contexte>,
    ecouteur: TcpListener,
    config: Arc<ConfigSsh>,
    mut arret: watch::Receiver<bool>,
) {
    let mut connexions: JoinSet<()> = JoinSet::new();
    let mut minuterie = tokio::time::interval(Duration::from_millis(10));
    loop {
        tokio::select! {
            _ = arret.changed() => break,
            _ = minuterie.tick() => ctx.processeur.verifier_minuteur(),
            accepte = ecouteur.accept() => {
                let Ok((socket, _)) = accepte else {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                };
                if connexion_refusee(&ctx) {
                    drop(socket);
                    continue;
                }
                connexions.spawn(servir_connexion(
                    Arc::clone(&ctx),
                    Arc::clone(&config),
                    socket,
                    arret.clone(),
                ));
            }
            Some(_) = connexions.join_next(), if !connexions.is_empty() => {}
        }
    }
    drop(ecouteur);
    let attente = async { while connexions.join_next().await.is_some() {} };
    let _ = tokio::time::timeout(Duration::from_secs(2), attente).await;
    connexions.abort_all();
}

/// Applique les pannes de connexion (WP016) : vrai si la connexion doit être coupée.
fn connexion_refusee(ctx: &Contexte) -> bool {
    let Some(pannes) = &ctx.pannes else {
        return false;
    };
    matches!(
        verrou(pannes).sur_connexion(),
        Some(Effet::RefuserConnexion | Effet::CouperConnexion)
    )
}

/// Où en est une connexion SSH (pour fermer celles qui n'ouvrent jamais `netconf`).
#[derive(Clone, Copy, PartialEq, Eq)]
enum EtatConnexion {
    /// Connectée, pas encore authentifiée.
    Ouverte,
    /// Authentifiée, sous-système `netconf` pas encore ouvert.
    Authentifiee,
    /// Sous-système `netconf` ouvert.
    Netconf,
}

/// Instant limite d'une connexion qui n'a pas progressé ; `None` si le délai déborde.
fn echeance(delai: Duration) -> Option<tokio::time::Instant> {
    tokio::time::Instant::now().checked_add(delai)
}

/// Coupe la connexion TCP sans aucun message SSH (comme une panne réseau).
fn couper_brut(socket: &std::net::TcpStream) {
    let _ = socket.shutdown(std::net::Shutdown::Both);
}

async fn servir_connexion(
    ctx: Arc<Contexte>,
    config: Arc<ConfigSsh>,
    socket: TcpStream,
    mut arret: watch::Receiver<bool>,
) {
    // `russh` garde le flux dans une tâche détachée : une copie du descripteur permet de
    // couper la connexion de l'extérieur.
    let Ok(socket) = socket.into_std() else {
        return;
    };
    let Ok(coupeur) = socket.try_clone() else {
        return;
    };
    let Ok(socket) = TcpStream::from_std(socket) else {
        return;
    };
    let (etat_tx, mut etat) = watch::channel(EtatConnexion::Ouverte);
    let couper = Arc::new(Notify::new());
    let delai = ctx.delai_hello;
    let gestionnaire = Gestionnaire {
        ctx,
        arret: arret.clone(),
        canaux: HashMap::new(),
        etat: etat_tx,
        couper: Arc::clone(&couper),
    };
    let Ok(mut session) = run_stream(config, socket, gestionnaire).await else {
        return;
    };
    let poignee = session.handle();
    let mut limite = echeance(delai);
    loop {
        tokio::select! {
            _ = arret.changed() => {
                let _ = poignee
                    .disconnect(Disconnect::ByApplication, "arrêt du simulateur".to_string(), "fr".to_string())
                    .await;
                break;
            }
            _ = &mut session => break,
            () = couper.notified() => {
                couper_brut(&coupeur);
                break;
            }
            () = async {
                match limite {
                    Some(instant) => tokio::time::sleep_until(instant).await,
                    None => std::future::pending().await,
                }
            } => {
                couper_brut(&coupeur);
                break;
            }
            Ok(()) = etat.changed() => {
                limite = match *etat.borrow_and_update() {
                    EtatConnexion::Ouverte => limite,
                    EtatConnexion::Authentifiee => echeance(delai),
                    EtatConnexion::Netconf => None,
                };
            }
        }
    }
}

/// Gestionnaire `russh` d'une connexion : authentification et sous-système `netconf`.
struct Gestionnaire {
    ctx: Arc<Contexte>,
    arret: watch::Receiver<bool>,
    canaux: HashMap<ChannelId, Channel<Msg>>,
    etat: watch::Sender<EtatConnexion>,
    /// Signal de coupure brute de la connexion (effet `CouperConnexion`).
    couper: Arc<Notify>,
}

impl Handler for Gestionnaire {
    type Error = russh::Error;

    async fn auth_password(
        &mut self,
        utilisateur: &str,
        mot_de_passe: &str,
    ) -> Result<Auth, Self::Error> {
        let accepte = utilisateur == self.ctx.utilisateur
            && self.ctx.mot_de_passe.as_deref() == Some(mot_de_passe);
        Ok(if accepte {
            let _ = self.etat.send(EtatConnexion::Authentifiee);
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn auth_publickey_offered(
        &mut self,
        utilisateur: &str,
        offre: PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        Ok(if self.ctx.cle_autorisee(utilisateur, offre.public_key) {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn auth_publickey(
        &mut self,
        utilisateur: &str,
        cle: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        Ok(if self.ctx.cle_autorisee(utilisateur, cle.public_key) {
            let _ = self.etat.send(EtatConnexion::Authentifiee);
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn channel_open_session(
        &mut self,
        canal: Channel<Msg>,
        reponse: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.canaux.insert(canal.id(), canal);
        reponse.accept().await;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        canal: ChannelId,
        nom: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        match self.canaux.remove(&canal) {
            Some(ouvert) if nom == "netconf" => {
                session.channel_success(canal)?;
                let _ = self.etat.send(EtatConnexion::Netconf);
                tokio::spawn(servir_session(
                    Arc::clone(&self.ctx),
                    ouvert,
                    self.arret.clone(),
                    Arc::clone(&self.couper),
                ));
            }
            _ => session.channel_failure(canal)?,
        }
        Ok(())
    }
}

/// Retire la session des tables du simulateur à la fin de sa tâche, quelle que soit la cause.
struct GardeSession {
    ctx: Arc<Contexte>,
    id: u32,
}

impl Drop for GardeSession {
    fn drop(&mut self) {
        self.ctx.processeur.oublier_session(self.id);
        self.ctx.notifications.fermer_session(self.id);
        verrou(&self.ctx.sessions).remove(&self.id);
    }
}

/// Événement de lecture d'un canal.
enum Evenement {
    Octets(Vec<u8>),
    Fin,
}

/// Ce qu'une tâche de session tient pour lire le canal et en sortir (fermeture, `kill-session`, arrêt).
struct Liaison<'a> {
    canal: &'a mut Channel<Msg>,
    tuer: &'a Notify,
    arret: &'a mut watch::Receiver<bool>,
    /// Octets reçus pendant une attente (délai injecté), à décoder ensuite.
    recus: Vec<u8>,
}

impl Liaison<'_> {
    /// Attend des octets du client, ou la fin de la session (fermeture, `kill-session`, arrêt).
    async fn prochain(&mut self) -> Evenement {
        loop {
            tokio::select! {
                message = self.canal.wait() => match message {
                    Some(ChannelMsg::Data { data }) => return Evenement::Octets(data.to_vec()),
                    Some(ChannelMsg::Eof | ChannelMsg::Close) | None => return Evenement::Fin,
                    Some(_) => {}
                },
                () = self.tuer.notified() => return Evenement::Fin,
                _ = self.arret.changed() => return Evenement::Fin,
            }
        }
    }

    /// Attend `duree`. Faux si la session se termine avant (fermeture du canal,
    /// `kill-session`, arrêt du simulateur) : il ne faut alors rien répondre. Les octets
    /// reçus entre-temps sont gardés dans `recus`.
    async fn attendre(&mut self, duree: Duration) -> bool {
        let fin = tokio::time::sleep(duree);
        tokio::pin!(fin);
        loop {
            tokio::select! {
                () = &mut fin => return true,
                message = self.canal.wait() => match message {
                    Some(ChannelMsg::Data { data }) => self.recus.extend_from_slice(&data),
                    Some(ChannelMsg::Eof | ChannelMsg::Close) | None => return false,
                    Some(_) => {}
                },
                () = self.tuer.notified() => return false,
                _ = self.arret.changed() => return false,
            }
        }
    }
}

/// Tâche d'une session NETCONF.
async fn servir_session(
    ctx: Arc<Contexte>,
    mut canal: Channel<Msg>,
    mut arret: watch::Receiver<bool>,
    couper: Arc<Notify>,
) {
    let id = ctx.prochain_id.fetch_add(1, Ordering::Relaxed);
    let tuer = Arc::new(Notify::new());
    verrou(&ctx.sessions).insert(id, Arc::clone(&tuer));
    let _garde = GardeSession {
        ctx: Arc::clone(&ctx),
        id,
    };
    let fin = dialoguer(&ctx, &mut canal, id, &tuer, &mut arret).await;
    if fin == Some(Fin::Coupee) {
        // Coupure brute : aucun message SSH (ni fin de canal) ne doit partir avant.
        couper.notify_one();
        return;
    }
    let _ = canal.eof().await;
    let _ = canal.close().await;
}

/// Suite à donner après un message.
#[derive(PartialEq, Eq)]
enum Suite {
    Continuer,
    Terminer,
    /// Couper la connexion TCP sans message.
    Couper,
}

/// Comment une session se termine.
#[derive(PartialEq, Eq)]
enum Fin {
    Normale,
    Coupee,
}

/// Échange des `<hello>` puis boucle des `<rpc>`. `None` : la session s'arrête avant d'avoir
/// commencé (délai, `<hello>` invalide, trame invalide, canal fermé) ; `Some(_)` : elle s'est
/// terminée après l'échange.
async fn dialoguer(
    ctx: &Contexte,
    canal: &mut Channel<Msg>,
    id: u32,
    tuer: &Notify,
    arret: &mut watch::Receiver<bool>,
) -> Option<Fin> {
    let mut notifications = ctx.notifications.ouvrir_session(id);
    let mut decodeur = DecodeurTrames::nouveau(VersionBase::V1_0, ctx.taille_max);
    let hello = ctx.processeur.hello_serveur(id);
    if !ctx.envoyer(canal, id, VersionBase::V1_0, &hello).await {
        return None;
    }
    let mut liaison = Liaison {
        canal,
        tuer,
        arret,
        recus: Vec::new(),
    };
    let attente_hello = async {
        loop {
            match liaison.prochain().await {
                Evenement::Fin => return None,
                Evenement::Octets(octets) => {
                    let mut messages = decodeur.pousser_brut(&octets, 1).ok()?;
                    if let Some((xml, brut)) = messages.pop() {
                        ctx.journaliser(id, Sens::Recu, &xml, brut);
                        return ctx.processeur.traiter_hello_client(&xml).ok();
                    }
                }
            }
        }
    };
    let version = tokio::time::timeout(ctx.delai_hello, attente_hello)
        .await
        .ok()??;
    decodeur.passer_en(version);
    ctx.processeur.enregistrer_session(id, version);
    let mut en_attente = decodeur.pousser_brut(&[], usize::MAX).ok()?;
    loop {
        for (xml, brut) in std::mem::take(&mut en_attente) {
            match traiter_rpc(ctx, &mut liaison, id, version, xml, brut).await {
                Suite::Continuer => {}
                Suite::Terminer => return Some(Fin::Normale),
                Suite::Couper => return Some(Fin::Coupee),
            }
        }
        if !liaison.recus.is_empty() {
            let octets = std::mem::take(&mut liaison.recus);
            match decodeur.pousser_brut(&octets, usize::MAX) {
                Ok(messages) => {
                    en_attente = messages;
                    continue;
                }
                Err(_) => return Some(Fin::Normale),
            }
        }
        tokio::select! {
            evenement = liaison.prochain() => match evenement {
                Evenement::Fin => return Some(Fin::Normale),
                Evenement::Octets(octets) => match decodeur.pousser_brut(&octets, usize::MAX) {
                    Ok(messages) => en_attente = messages,
                    Err(_) => return Some(Fin::Normale),
                },
            },
            message = notifications.recv() => if let Some(message) = message
                && !ctx.envoyer(liaison.canal, id, version, &message).await { return Some(Fin::Normale); }
        }
    }
}

/// Nom local de l'opération d'un `<rpc>` (pour les pannes par opération).
fn nom_operation(xml: &str) -> String {
    NoeudXml::analyser(xml)
        .ok()
        .and_then(|r| r.enfants.first().map(|e| e.nom.clone()))
        .unwrap_or_default()
}

/// Effet de panne à appliquer au message reçu, s'il y en a un.
fn effet_du_message(ctx: &Contexte, xml: &str) -> Option<Effet> {
    #[cfg(test)]
    if let Some(effet) = verrou(&ctx.effet_test).take() {
        return Some(effet);
    }
    let pannes = ctx.pannes.as_ref()?;
    verrou(pannes).sur_message(&nom_operation(xml))
}

/// Traite un `<rpc>` : pannes, traitement, latence, réponse.
async fn traiter_rpc(
    ctx: &Contexte,
    liaison: &mut Liaison<'_>,
    id: u32,
    version: VersionBase,
    xml: String,
    brut: Vec<u8>,
) -> Suite {
    ctx.journaliser(id, Sens::Recu, &xml, brut);
    let mut fermer_apres = false;
    let mut imposee = None;
    match effet_du_message(ctx, &xml) {
        Some(Effet::Muet) => return Suite::Continuer,
        Some(Effet::CouperConnexion) => return Suite::Couper,
        Some(Effet::Delai(duree)) => {
            if !liaison.attendre(duree).await {
                return Suite::Terminer;
            }
        }
        Some(Effet::FermerApresReponse) => fermer_apres = true,
        Some(Effet::ErreurRpc { tag, message }) => {
            imposee = Some(erreur_protocole(tag, &message));
        }
        Some(Effet::RefuserConnexion) | None => {}
    }
    let operation = nom_operation(&xml);
    let effet_recu = ctx
        .pannes
        .as_ref()
        .and_then(|p| verrou(p).sur_etape(&operation, EtapeOperation::Recu));
    match effet_recu {
        Some(Effet::Muet) => return Suite::Continuer,
        Some(Effet::CouperConnexion) => return Suite::Couper,
        Some(Effet::Delai(duree)) => {
            if !liaison.attendre(duree).await {
                return Suite::Terminer;
            }
        }
        Some(Effet::ErreurRpc { tag, message }) => imposee = Some(erreur_protocole(tag, &message)),
        Some(Effet::FermerApresReponse) => fermer_apres = true,
        Some(Effet::RefuserConnexion) | None => {}
    }
    let mut reponse = match imposee {
        Some(erreur) => ctx.processeur.reponse_erreur(&xml, erreur),
        None => traiter_rpc_notifications(ctx, id, &xml)
            .unwrap_or_else(|| ctx.processeur.traiter(id, &xml)),
    };
    let etape = ctx
        .pannes
        .as_ref()
        .and_then(|p| verrou(p).sur_etape(&operation, EtapeOperation::Applique));
    match etape {
        Some(Effet::Muet) => return Suite::Continuer,
        Some(Effet::CouperConnexion) => return Suite::Couper,
        Some(Effet::Delai(duree)) => {
            if !liaison.attendre(duree).await {
                return Suite::Terminer;
            }
        }
        Some(Effet::ErreurRpc { tag, message }) => {
            reponse = ctx
                .processeur
                .reponse_erreur(&xml, erreur_protocole(tag, &message))
        }
        Some(Effet::FermerApresReponse) => fermer_apres = true,
        Some(Effet::RefuserConnexion) | None => {}
    }
    if let (Some(latence), Some(alea)) = (&ctx.latence, &ctx.alea) {
        let taille = reponse.xml.as_ref().map_or(0, String::len);
        let duree = latence.calculer(taille, &mut verrou(alea));
        if !duree.is_zero() && !liaison.attendre(duree).await {
            return Suite::Terminer;
        }
    }
    let etape = ctx
        .pannes
        .as_ref()
        .and_then(|p| verrou(p).sur_etape(&operation, EtapeOperation::AvantReponse));
    match etape {
        Some(Effet::Muet) => return Suite::Continuer,
        Some(Effet::CouperConnexion) => return Suite::Couper,
        Some(Effet::Delai(duree)) => {
            if !liaison.attendre(duree).await {
                return Suite::Terminer;
            }
        }
        Some(Effet::ErreurRpc { tag, message }) => {
            reponse = ctx
                .processeur
                .reponse_erreur(&xml, erreur_protocole(tag, &message))
        }
        Some(Effet::FermerApresReponse) => fermer_apres = true,
        Some(Effet::RefuserConnexion) | None => {}
    }
    if let Some(texte) = &reponse.xml
        && !ctx.envoyer(liaison.canal, id, version, texte).await
    {
        return Suite::Terminer;
    }
    if let Some(cible) = reponse.tuer_session {
        ctx.tuer(cible);
    }
    if reponse.fermer || fermer_apres {
        Suite::Terminer
    } else {
        Suite::Continuer
    }
}

fn traiter_rpc_notifications(ctx: &Contexte, id: u32, xml: &str) -> Option<ReponseProcesseur> {
    if !ctx.notifications_actives {
        return None;
    }
    let rpc = NoeudXml::analyser(xml).ok()?;
    let capacites = ctx.processeur.capacites_annoncees();
    let interleave = capacites
        .iter()
        .any(|c| c == crate::sim_notifications::CAP_INTERLEAVE);
    let contenu = ctx
        .notifications
        .traiter_rpc(id, &rpc, interleave, ctx.debut.elapsed())?;
    let mut racine = NoeudXml::element(Some(NS_NETCONF_BASE), "rpc-reply");
    racine.attributs = rpc.attributs;
    match contenu {
        Ok(corps) => racine.enfants.push(corps),
        Err(erreur) => racine.enfants.push(erreur.vers_xml()),
    }
    Some(ReponseProcesseur {
        xml: Some(racine.serialiser()),
        fermer: false,
        tuer_session: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::client;

    const BASE: &str = NS_NETCONF_BASE;
    const CAP_10: &str = "urn:ietf:params:netconf:base:1.0";
    const CAP_11: &str = "urn:ietf:params:netconf:base:1.1";
    const NS: &str = "urn:test:u";

    fn config() -> ConfigSimulateur {
        ConfigSimulateur::nouvelle(
            "t",
            Authentification::MotDePasse {
                utilisateur: "u".to_string(),
                mot_de_passe: "secret-xyz".to_string(),
            },
        )
    }

    fn processeur(config: &ConfigSimulateur) -> ProcesseurNetconf {
        let magasin = MagasinSimule::nouveau(
            config.schema.clone(),
            config.config_initiale.clone(),
            config.avec_candidate,
        )
        .unwrap();
        ProcesseurNetconf::nouveau(Arc::new(Mutex::new(magasin)), config)
    }

    fn module(nom: &str, revision: &str) -> ModuleYang {
        ModuleYang {
            nom: nom.to_string(),
            revision: revision.to_string(),
            espace_noms: format!("urn:test:{nom}"),
            texte: format!("module {nom} {{}}"),
        }
    }

    fn rpc(p: &ProcesseurNetconf, session: u32, corps: &str) -> NoeudXml {
        let r = p.traiter(
            session,
            &format!("<rpc xmlns=\"{BASE}\" message-id=\"1\">{corps}</rpc>"),
        );
        NoeudXml::analyser(&r.xml.unwrap()).unwrap()
    }

    fn tags(reponse: &NoeudXml) -> Vec<TagErreur> {
        reponse
            .enfants_nommes(Some(BASE), "rpc-error")
            .iter()
            .map(|e| ErreurRpc::depuis_xml(e).unwrap().tag)
            .collect()
    }

    fn est_ok(reponse: &NoeudXml) -> bool {
        tags(reponse).is_empty() && reponse.enfant(Some(BASE), "ok").is_some()
    }

    // exigence: RFC6242-4.2-MUST-2
    #[test]
    fn decodeur_bloc_de_taille_maximale_exacte() {
        let mut d = DecodeurTrames::nouveau(VersionBase::V1_1, 10);
        assert_eq!(
            d.pousser(b"\n#10\n0123456789\n##\n").unwrap(),
            ["0123456789"]
        );
        let mut d = DecodeurTrames::nouveau(VersionBase::V1_1, 10);
        assert_eq!(
            d.pousser(b"\n#6\nabcdef\n#4\nghij\n##\n").unwrap(),
            ["abcdefghij"]
        );
        let mut d = DecodeurTrames::nouveau(VersionBase::V1_1, 10);
        assert_eq!(
            d.pousser(b"\n#6\nabcdef\n#5\nghijk\n##\n"),
            Err(ErreurTrame::MessageTropGrand { limite: 10 })
        );
        let mut d = DecodeurTrames::nouveau(VersionBase::V1_1, 10);
        assert_eq!(d.pousser(b"\n##\n").unwrap(), [""]);
    }

    // exigence: RFC6242-4.3-MUST-1
    #[test]
    fn decodeur_marque_de_fin_coupee_et_limite_en_attente() {
        let mut d = DecodeurTrames::nouveau(VersionBase::V1_0, 100);
        assert!(d.pousser(b"<a/>]").unwrap().is_empty());
        assert!(d.pousser(b"]>]").unwrap().is_empty());
        assert_eq!(d.pousser(b"]>").unwrap(), ["<a/>"]);
        // Au plus taille_max + 6 octets en attente sans marque.
        let mut d = DecodeurTrames::nouveau(VersionBase::V1_0, 10);
        assert!(d.pousser(&[b'a'; 16]).unwrap().is_empty());
        assert_eq!(
            d.pousser(b"a"),
            Err(ErreurTrame::MessageTropGrand { limite: 10 })
        );
        // Un message vide est un message.
        let mut d = DecodeurTrames::nouveau(VersionBase::V1_0, 10);
        assert_eq!(d.pousser(b"]]>]]>").unwrap(), [""]);
    }

    // exigence: RFC6242-4.2-MUST-1
    #[test]
    fn decodeur_octets_exacts_et_limite() {
        let mut d = DecodeurTrames::nouveau(VersionBase::V1_1, 100);
        let premier: &[u8] = b"\n#3\n<a>\n#4\n</a>\n##\n";
        let second: &[u8] = b"\n#4\n<b/>\n##\n";
        let mut tout = premier.to_vec();
        tout.extend_from_slice(second);
        let un = d.pousser_brut(&tout, 1).unwrap();
        assert_eq!(un, vec![("<a></a>".to_string(), premier.to_vec())]);
        let deux = d.pousser_brut(&[], usize::MAX).unwrap();
        assert_eq!(deux, vec![("<b/>".to_string(), second.to_vec())]);
        assert!(d.pousser_brut(&[], usize::MAX).unwrap().is_empty());
        let mut d = DecodeurTrames::nouveau(VersionBase::V1_0, 100);
        let brut = d.pousser_brut(b"<a/>]]>]]><b/>", 10).unwrap();
        assert_eq!(brut, vec![("<a/>".to_string(), b"<a/>]]>]]>".to_vec())]);
    }

    // exigence: RFC6242-4.2-MUST-1
    #[test]
    fn decodeur_entetes_invalides() {
        let cas: [(&[u8], ErreurTrame); 6] = [
            (b"\n#\n", ErreurTrame::TailleBlocInvalide),
            (b"\nx", ErreurTrame::EnTeteInvalide),
            (b"\n##x", ErreurTrame::EnTeteInvalide),
            (b"\n#12345678901", ErreurTrame::TailleBlocInvalide),
            (b"\n#1a", ErreurTrame::TailleBlocInvalide),
            (
                b"\n#99999999999999999999999\n",
                ErreurTrame::TailleBlocInvalide,
            ),
        ];
        for (octets, attendu) in cas {
            let mut d = DecodeurTrames::nouveau(VersionBase::V1_1, 1 << 20);
            assert_eq!(d.pousser(octets), Err(attendu), "{octets:?}");
        }
        let mut d = DecodeurTrames::nouveau(VersionBase::V1_1, 1 << 20);
        let mut dix = DecodeurTrames::nouveau(VersionBase::V1_1, 1 << 20);
        assert!(dix.pousser(b"\n#1234567890").unwrap().is_empty());
        assert!(d.pousser(b"\n#1234").unwrap().is_empty());
        assert!(d.pousser(b"\n").unwrap().is_empty());
    }

    // exigence: RFC6242-4.2-MUST-1
    #[test]
    fn encodage_des_trames() {
        assert_eq!(encoder_trame(VersionBase::V1_1, ""), b"\n##\n");
        assert_eq!(encoder_trame(VersionBase::V1_0, ""), b"]]>]]>");
        let long = "x".repeat(123);
        let octets = encoder_trame(VersionBase::V1_1, &long);
        assert!(octets.starts_with(b"\n#123\n"));
        assert!(octets.ends_with(b"\n##\n"));
        assert_eq!(octets.len(), 6 + 123 + 4);
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn les_secrets_ne_sont_pas_affiches() {
        let c = config();
        let texte = format!("{c:?}");
        assert!(!texte.contains("secret-xyz"), "{texte}");
        assert!(texte.contains("***"));
        let a = Authentification::MotDePasse {
            utilisateur: "alice".to_string(),
            mot_de_passe: "pw-12345".to_string(),
        };
        let texte = format!("{a:?}");
        assert!(texte.contains("alice") && texte.contains("***") && !texte.contains("pw-12345"));
        let cles = Authentification::ClesPubliques {
            utilisateur: "bob".to_string(),
            cles_openssh: vec!["ssh-ed25519 AAAAC3Nza-cle-publique".to_string()],
        };
        let texte = format!("{cles:?}");
        assert!(
            texte.contains("bob") && !texte.contains("AAAAC3Nza"),
            "{texte}"
        );
        let cle = CleHotePartagee::generer().unwrap();
        let texte = format!("{cle:?}");
        assert!(
            texte.contains("SHA256:") && !texte.contains("PRIVATE"),
            "{texte}"
        );
        assert!(format!("{:?}", CleHote::Partagee(Arc::new(cle))).contains("SHA256:"));
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn cle_d_hote_generee_chargee_et_refusee() {
        let a = CleHotePartagee::generer().unwrap();
        let b = CleHotePartagee::generer().unwrap();
        assert_ne!(a.empreinte(), b.empreinte());
        assert!(a.empreinte().starts_with("SHA256:") && !a.empreinte().ends_with('='));
        let dossier = std::env::temp_dir().join(format!("nos-sim-cle-{}", std::process::id()));
        std::fs::create_dir_all(&dossier).unwrap();
        let fichier = dossier.join("cle");
        let pem = a
            .cle
            .to_openssh(russh::keys::ssh_key::LineEnding::LF)
            .unwrap();
        std::fs::write(&fichier, pem.as_bytes()).unwrap();
        assert_eq!(
            CleHotePartagee::charger(&fichier).unwrap().empreinte(),
            a.empreinte()
        );
        let mauvais = dossier.join("mauvais");
        std::fs::write(&mauvais, "pas une clé").unwrap();
        assert!(matches!(
            CleHotePartagee::charger(&mauvais),
            Err(ErreurSimulateur::CleHote { chemin: Some(c), .. }) if c == mauvais
        ));
        std::fs::remove_dir_all(&dossier).unwrap();
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn identifiants_et_cles_autorisees() {
        let (u, mdp, cles) = identifiants(&Authentification::MotDePasse {
            utilisateur: "u".to_string(),
            mot_de_passe: "p".to_string(),
        })
        .unwrap();
        assert_eq!(
            (u.as_str(), mdp.as_deref(), cles.len()),
            ("u", Some("p"), 0)
        );
        let cle = CleHotePartagee::generer().unwrap();
        let ligne = format!("  {}  ", cle.cle.public_key().to_openssh().unwrap());
        let (_, mdp, cles) = identifiants(&Authentification::ClesPubliques {
            utilisateur: "u".to_string(),
            cles_openssh: vec![ligne],
        })
        .unwrap();
        assert!(mdp.is_none());
        assert_eq!(cles.len(), 1);
        let erreur = identifiants(&Authentification::ClesPubliques {
            utilisateur: "u".to_string(),
            cles_openssh: vec!["pas une clé".to_string()],
        });
        assert!(matches!(
            erreur,
            Err(ErreurSimulateur::Configuration { .. })
        ));
    }

    // exigence: RFC6241-8.1-MUST-2
    #[test]
    fn capacites_dans_l_ordre_du_contrat() {
        let mut c = config();
        c.modules = vec![module("m", "2024-01-01")];
        c.capacites_supplementaires = vec!["urn:x".to_string()];
        let caps = processeur(&c).capacites_annoncees();
        assert_eq!(caps.len(), 6, "{caps:?}");
        assert_eq!((caps[0].as_str(), caps[1].as_str()), (CAP_10, CAP_11));
        assert_eq!(caps[2], "urn:ietf:params:netconf:capability:candidate:1.0");
        assert_eq!(
            caps[3],
            "urn:ietf:params:netconf:capability:writable-running:1.0"
        );
        assert!(caps[4].starts_with(NS_MONITORING), "{}", caps[4]);
        assert_eq!(caps[5], "urn:x");
        c.avec_candidate = false;
        c.running_modifiable = false;
        c.versions_base = vec![VersionBase::V1_1];
        let caps = processeur(&c).capacites_annoncees();
        assert_eq!(caps.len(), 3);
        assert_eq!(caps[0], CAP_11);
    }

    // exigence: RFC7895-2.1.2-MUST-1
    #[test]
    fn identifiant_du_jeu_de_modules() {
        let avec = |modules: Vec<ModuleYang>| {
            let mut c = config();
            c.modules = modules;
            processeur(&c).empreinte_modules()
        };
        let a = avec(vec![module("m", "2024-01-01")]);
        assert_eq!(a, avec(vec![module("m", "2024-01-01")]));
        assert_ne!(a, avec(vec![module("m", "2024-01-02")]));
        assert_ne!(a, avec(vec![module("n", "2024-01-01")]));
        assert_eq!(a.len(), 16);
    }

    // exigence: RFC6241-4.3-MUST-1
    #[test]
    fn messages_hors_protocole() {
        let p = processeur(&config());
        for message in [
            format!("<hello xmlns=\"{BASE}\"/>"),
            "<rpc xmlns=\"urn:autre\" message-id=\"1\"/>".to_string(),
        ] {
            let r = p.traiter(1, &message);
            let reponse = NoeudXml::analyser(&r.xml.unwrap()).unwrap();
            assert_eq!(tags(&reponse), [TagErreur::MalformedMessage]);
        }
        let sans_operation = rpc(&p, 1, "");
        assert_eq!(tags(&sans_operation), [TagErreur::MissingElement]);
        // Le `<rpc>` sans espace de noms est toléré.
        let r = p.traiter(1, "<rpc message-id=\"3\"><get/></rpc>");
        assert!(r.xml.unwrap().contains("message-id=\"3\""));
    }

    // exigence: RFC6241-8.1-MUST-3
    #[test]
    fn hello_et_message_id_avec_espaces_de_noms() {
        let p = processeur(&config());
        let hello = format!(
            "<hello xmlns=\"urn:x\"><capabilities><capability>{CAP_10}</capability></capabilities></hello>"
        );
        assert_eq!(
            p.traiter_hello_client(&hello),
            Err(ErreurHello::XmlInvalide)
        );
        let autre = format!("<autre xmlns=\"{BASE}\"><capabilities/></autre>");
        assert_eq!(
            p.traiter_hello_client(&autre),
            Err(ErreurHello::XmlInvalide)
        );
        let r = p.traiter(
            1,
            &format!("<rpc xmlns=\"{BASE}\" xmlns:x=\"urn:z\" x:message-id=\"1\"><get/></rpc>"),
        );
        let reponse = NoeudXml::analyser(&r.xml.unwrap()).unwrap();
        assert_eq!(tags(&reponse), [TagErreur::MissingAttribute]);
        let r = p.traiter(
            1,
            &format!("<rpc xmlns=\"{BASE}\" message-id=\"1\" autre=\"2\"><get/></rpc>"),
        );
        let reponse = NoeudXml::analyser(&r.xml.unwrap()).unwrap();
        assert!(reponse.enfant(Some(BASE), "data").is_some());
    }

    // exigence: RFC6241-3-SHOULD-1
    #[test]
    fn version_de_session_et_message_illisible() {
        let p = processeur(&config());
        p.enregistrer_session(7, VersionBase::V1_0);
        let r = p.traiter(7, "<bad");
        assert!(r.xml.is_none() && r.fermer && r.tuer_session.is_none());
        let r = p.traiter(8, "<bad");
        assert!(r.xml.is_some() && !r.fermer);
        p.enregistrer_session(9, VersionBase::V1_1);
        assert!(p.traiter(9, "<bad").xml.is_some());
        p.oublier_session(7);
        assert!(p.traiter(7, "<bad").xml.is_some());
        assert_eq!(p.version_session(9), VersionBase::V1_1);
        let mut c = config();
        c.versions_base = vec![VersionBase::V1_0];
        assert_eq!(processeur(&c).version_session(1), VersionBase::V1_0);
    }

    // exigence: RFC6241-4.2-MUST-1
    #[test]
    fn particularites_de_reponse() {
        let mut c = config();
        c.comportements.particularites.prefixe_reponse = Some("nc".to_string());
        c.comportements.particularites.attributs_reponse = vec![("x".to_string(), "y".to_string())];
        let p = processeur(&c);
        let r = p.traiter(1, &format!("<rpc xmlns=\"{BASE}\" message-id=\"5\"><lock><target><running/></target></lock></rpc>"));
        let xml = r.xml.unwrap();
        assert!(
            xml.starts_with(&format!("<nc:rpc-reply xmlns:nc=\"{BASE}\"")),
            "{xml}"
        );
        let arbre = NoeudXml::analyser(&xml).unwrap();
        assert_eq!(arbre.nom, "rpc-reply");
        assert_eq!(arbre.espace_noms.as_deref(), Some(BASE));
        assert_eq!(arbre.attributs.len(), 2);
        assert!(arbre.enfant(Some(BASE), "ok").is_some());
        c.comportements.particularites.prefixe_reponse = Some(String::new());
        c.comportements.particularites.attributs_reponse = Vec::new();
        let r = processeur(&c).traiter(
            1,
            &format!("<rpc xmlns=\"{BASE}\" message-id=\"5\"><get/></rpc>"),
        );
        assert!(r.xml.unwrap().starts_with("<rpc-reply xmlns="));
    }

    // exigence: RFC6241-4.3-MUST-1
    #[test]
    fn reponse_d_erreur_imposee() {
        let p = processeur(&config());
        let erreur = erreur_protocole(TagErreur::ResourceDenied, "refusé");
        let r = p.reponse_erreur(
            &format!("<rpc xmlns=\"{BASE}\" message-id=\"42\"><get/></rpc>"),
            erreur.clone(),
        );
        let reponse = NoeudXml::analyser(&r.xml.unwrap()).unwrap();
        assert_eq!(tags(&reponse), [TagErreur::ResourceDenied]);
        assert_eq!(reponse.attributs.len(), 1);
        let r = p.reponse_erreur("pas du xml", erreur);
        let reponse = NoeudXml::analyser(&r.xml.unwrap()).unwrap();
        assert!(reponse.attributs.is_empty());
        assert_eq!(
            nom_operation(&format!("<rpc xmlns=\"{BASE}\"><commit/></rpc>")),
            "commit"
        );
        assert_eq!(nom_operation("<rpc/>"), "");
        assert_eq!(nom_operation("pas du xml"), "");
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn parametres_de_get_config_et_get() {
        let p = processeur(&config());
        let t = |corps: &str| tags(&rpc(&p, 1, corps));
        assert_eq!(t("<get-config/>"), [TagErreur::MissingElement]);
        assert_eq!(
            t("<get-config><source/></get-config>"),
            [TagErreur::MissingElement]
        );
        assert_eq!(
            t("<get-config><source><startup/></source></get-config>"),
            [TagErreur::OperationNotSupported]
        );
        assert_eq!(
            t("<get><filter type=\"xpath\" select=\"/x\"/></get>"),
            [TagErreur::OperationNotSupported]
        );
        assert_eq!(
            t("<get-config><source><running/></source><filter type=\"xpath\"/></get-config>"),
            [TagErreur::OperationNotSupported]
        );
    }

    // exigence: RFC6241-7.2-MUST-1
    #[test]
    fn parametres_de_edit_config() {
        let mut c = config();
        c.running_modifiable = true;
        let p = processeur(&c);
        let config_xml = format!("<config><top xmlns=\"{NS}\"/></config>");
        let edit = |extra: &str| {
            format!("<edit-config><target><running/></target>{extra}{config_xml}</edit-config>")
        };
        assert!(est_ok(&rpc(&p, 1, &edit(""))));
        assert_eq!(
            tags(&rpc(
                &p,
                1,
                &edit("<default-operation>autre</default-operation>")
            )),
            [TagErreur::InvalidValue]
        );
        assert_eq!(
            tags(&rpc(&p, 1, &edit("<error-option>autre</error-option>"))),
            [TagErreur::InvalidValue]
        );
        assert_eq!(
            tags(&rpc(
                &p,
                1,
                &edit("<error-option>rollback-on-error</error-option>")
            )),
            [TagErreur::OperationNotSupported]
        );
        assert!(est_ok(&rpc(
            &p,
            1,
            &edit("<error-option>continue-on-error</error-option>")
        )));
        assert_eq!(
            tags(&rpc(
                &p,
                1,
                &format!("<edit-config>{config_xml}</edit-config>")
            )),
            [TagErreur::MissingElement]
        );
        assert_eq!(
            tags(&rpc(
                &p,
                1,
                &format!("<edit-config><target><startup/></target>{config_xml}</edit-config>")
            )),
            [TagErreur::OperationNotSupported]
        );
    }

    fn edition_rollback(annoncee: bool) -> ProcesseurNetconf {
        let mut c = config();
        c.running_modifiable = true;
        if annoncee {
            c.capacites_supplementaires = vec![CAP_ROLLBACK_ON_ERROR.to_string()];
        }
        processeur(&c)
    }

    fn edit_rollback(corps: &str) -> String {
        format!(
            "<edit-config><target><running/></target>             <error-option>rollback-on-error</error-option>             <config><top xmlns=\"{NS}\">{corps}</top></config></edit-config>"
        )
    }

    // exigence: RFC6241-7.2-MUST-1
    #[test]
    fn rollback_on_error_annonce_edition_reussie() {
        let p = edition_rollback(true);
        assert!(
            p.capacites_annoncees()
                .iter()
                .any(|c| c == CAP_ROLLBACK_ON_ERROR)
        );
        assert!(est_ok(&rpc(&p, 1, &edit_rollback("<x/>"))));
        let running = p.magasin.lock().unwrap().instantane(Datastore::Running);
        assert!(
            running.enfant(Some(NS), "top").is_some(),
            "édition appliquée"
        );
    }

    // exigence: RFC6241-7.2-MUST-1
    #[test]
    fn rollback_on_error_annonce_echec_laisse_la_config_inchangee() {
        let p = edition_rollback(true);
        assert!(est_ok(&rpc(&p, 1, &edit_rollback("<x/>"))));
        let avant = p.magasin.lock().unwrap().instantane(Datastore::Running);
        // <a/> serait ajouté, puis <x/> en `create` échoue (data-exists) : rien ne doit rester.
        let corps =
            "<a/><x xmlns:nc=\"urn:ietf:params:xml:ns:netconf:base:1.0\" nc:operation=\"create\"/>";
        let reponse = rpc(&p, 1, &edit_rollback(corps));
        assert_eq!(tags(&reponse), [TagErreur::DataExists]);
        let apres = p.magasin.lock().unwrap().instantane(Datastore::Running);
        assert_eq!(
            apres, avant,
            "la cible revient à son état d'avant l'édition"
        );
    }

    // exigence: RFC6241-7.2-MUST-1
    #[test]
    fn rollback_on_error_non_annonce_est_refuse() {
        let p = edition_rollback(false);
        assert_eq!(
            tags(&rpc(&p, 1, &edit_rollback("<x/>"))),
            [TagErreur::OperationNotSupported]
        );
        let running = p.magasin.lock().unwrap().instantane(Datastore::Running);
        assert!(running.enfant(Some(NS), "top").is_none(), "rien d'appliqué");
    }

    // exigence: RFC6241-7.3-MUST-1
    #[test]
    fn parametres_de_copy_config_et_delete_config() {
        let mut c = config();
        c.running_modifiable = false;
        let p = processeur(&c);
        let inline = format!("<config><top xmlns=\"{NS}\"><x/></top></config>");
        let copie = |cible: &str, source: &str| {
            format!(
                "<copy-config><target><{cible}/></target><source>{source}</source></copy-config>"
            )
        };
        assert!(est_ok(&rpc(&p, 1, &copie("candidate", &inline))));
        let candidate = p.magasin.lock().unwrap().instantane(Datastore::Candidate);
        assert_eq!(candidate.enfants[0].nom, "top");
        assert_eq!(
            tags(&rpc(&p, 1, &copie("running", "<candidate/>"))),
            [TagErreur::OperationNotSupported]
        );
        assert_eq!(
            tags(&rpc(&p, 1, &copie("candidate", "<url>x</url>"))),
            [TagErreur::OperationNotSupported]
        );
        assert_eq!(
            tags(&rpc(&p, 1, &copie("candidate", ""))),
            [TagErreur::MissingElement]
        );
        assert_eq!(
            tags(&rpc(
                &p,
                1,
                "<copy-config><target><candidate/></target></copy-config>"
            )),
            [TagErreur::MissingElement]
        );
        assert_eq!(
            tags(&rpc(&p, 1, "<copy-config/>")),
            [TagErreur::MissingElement]
        );
        assert!(est_ok(&rpc(
            &p,
            1,
            "<delete-config><target><candidate/></target></delete-config>"
        )));
        assert!(
            p.magasin
                .lock()
                .unwrap()
                .instantane(Datastore::Candidate)
                .enfants
                .is_empty()
        );
        assert_eq!(
            tags(&rpc(
                &p,
                1,
                "<delete-config><target><startup/></target></delete-config>"
            )),
            [TagErreur::OperationNotSupported]
        );
        assert_eq!(tags(&rpc(&p, 1, "<lock/>")), [TagErreur::MissingElement]);
        assert_eq!(
            tags(&rpc(&p, 1, "<lock><target><startup/></target></lock>")),
            [TagErreur::OperationNotSupported]
        );
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn sessions_tuees_et_fermees_liberent_les_verrous() {
        let p = processeur(&config());
        let verrou_running = "<lock><target><running/></target></lock>";
        assert!(est_ok(&rpc(&p, 5, verrou_running)));
        let tuer = rpc(
            &p,
            2,
            "<kill-session><session-id>5</session-id></kill-session>",
        );
        assert!(est_ok(&tuer));
        assert_eq!(
            p.magasin
                .lock()
                .unwrap()
                .detenteur_verrou(Datastore::Running),
            None
        );
        assert_eq!(
            tags(&rpc(&p, 2, "<kill-session/>")),
            [TagErreur::MissingElement]
        );
        assert_eq!(
            tags(&rpc(
                &p,
                2,
                "<kill-session><session-id>abc</session-id></kill-session>"
            )),
            [TagErreur::InvalidValue]
        );
        assert!(est_ok(&rpc(&p, 3, verrou_running)));
        let r = p.traiter(
            3,
            &format!("<rpc xmlns=\"{BASE}\" message-id=\"9\"><close-session/></rpc>"),
        );
        assert!(r.fermer);
        assert_eq!(
            p.magasin
                .lock()
                .unwrap()
                .detenteur_verrou(Datastore::Running),
            None
        );
    }

    // exigence: RFC6241-8.3.4.1-MUST-3
    #[test]
    fn commit_confirme_et_discard_verrouille() {
        let p = processeur(&config());
        assert_eq!(
            tags(&rpc(&p, 1, "<commit><confirmed/></commit>")),
            [TagErreur::OperationNotSupported]
        );
        assert_eq!(
            tags(&rpc(&p, 1, "<commit><persist>x</persist></commit>")),
            [TagErreur::OperationNotSupported]
        );
        assert!(est_ok(&rpc(
            &p,
            2,
            "<lock><target><candidate/></target></lock>"
        )));
        assert_eq!(tags(&rpc(&p, 1, "<discard-changes/>")), [TagErreur::InUse]);
        assert!(est_ok(&rpc(&p, 2, "<discard-changes/>")));
    }

    // exigence: RFC6022-5-MUST-2
    #[test]
    fn parametres_de_get_schema() {
        let mut c = config();
        c.modules = vec![
            module("m", "2023-01-01"),
            module("m", "2024-01-01"),
            module("n", "2022-02-02"),
        ];
        let p = processeur(&c);
        let gs = |interieur: &str| {
            tags(&rpc(
                &p,
                1,
                &format!("<get-schema xmlns=\"{NS_MONITORING}\">{interieur}</get-schema>"),
            ))
        };
        assert_eq!(gs(""), [TagErreur::MissingElement]);
        assert_eq!(
            gs("<identifier>n</identifier><format>yin</format>"),
            [TagErreur::InvalidValue]
        );
        assert_eq!(
            gs("<identifier>n</identifier><version>2000-01-01</version>"),
            [TagErreur::InvalidValue]
        );
        assert_eq!(
            gs("<identifier>m</identifier>"),
            [TagErreur::OperationFailed]
        );
        assert!(gs("<identifier>n</identifier>").is_empty());
        assert!(gs("<identifier>n</identifier><version></version>").is_empty());
        assert!(
            gs("<identifier>m</identifier><version>2024-01-01</version><format>yang</format>")
                .is_empty()
        );
    }

    // exigence: BRIEF-BANC-3
    #[test]
    fn journal_yaml_cas_limites() {
        assert_eq!(octets_depuis_hex("00ff"), Some(vec![0, 255]));
        assert_eq!(octets_depuis_hex(""), Some(vec![]));
        for mauvais in ["abc", "zz", "+1", "0g"] {
            assert_eq!(octets_depuis_hex(mauvais), None, "{mauvais}");
        }
        assert_eq!(hex_depuis_octets(&[0, 15, 255]), "000fff");
        let message =
            journal_depuis_yaml("- {session_id: 1, sens: ailleurs, instant_ms: 5, xml: x}")
                .unwrap_err()
                .to_string();
        assert!(message.contains("sens inconnu"), "{message}");
        let message =
            journal_depuis_yaml("- {session_id: 1, sens: recu, instant_ms: 5, xml: x, octets: zz}")
                .unwrap_err()
                .to_string();
        assert!(message.contains("hexadécimal"), "{message}");
        let journal = vec![MessageJournal {
            session_id: 4,
            sens: Sens::Envoye,
            instant_ms: 9,
            xml: "<a>\n\"quoted\": &</a>".to_string(),
            octets: vec![1, 2, 3],
        }];
        assert_eq!(
            journal_depuis_yaml(&journal_vers_yaml(&journal)),
            Ok(journal)
        );
    }

    struct AccepteTout;

    impl client::Handler for AccepteTout {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            _cle: &russh::keys::PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }
    }

    /// Lit des messages jusqu'à ce que `tampon` contienne la marque de fin `]]>]]>`.
    async fn lire_message(canal: &mut Channel<client::Msg>, tampon: &mut Vec<u8>) -> String {
        let marque = b"]]>]]>";
        loop {
            if let Some(position) = tampon.windows(marque.len()).position(|w| w == marque) {
                let message: Vec<u8> = tampon.drain(..position + marque.len()).collect();
                return String::from_utf8(message[..position].to_vec()).unwrap();
            }
            let message = tokio::time::timeout(Duration::from_secs(5), canal.wait())
                .await
                .expect("délai");
            if let Some(ChannelMsg::Data { data }) = message {
                tampon.extend_from_slice(&data);
            }
        }
    }

    // exigence: RFC6241-2.1-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn fermeture_brutale_de_la_connexion_libere_les_verrous() {
        let mut c = config();
        c.authentification = Authentification::MotDePasse {
            utilisateur: "u".to_string(),
            mot_de_passe: "p-test-123".to_string(),
        };
        let sim = Simulateur::demarrer(c).await.unwrap();
        let mut handle = client::connect(
            Arc::new(client::Config::default()),
            sim.adresse(),
            AccepteTout,
        )
        .await
        .unwrap();
        assert!(
            handle
                .authenticate_password("u", "p-test-123")
                .await
                .unwrap()
                .success()
        );
        let mut canal = handle.channel_open_session().await.unwrap();
        canal.request_subsystem(true, "netconf").await.unwrap();
        let mut tampon = Vec::new();
        let hello = lire_message(&mut canal, &mut tampon).await;
        assert!(hello.contains("<session-id>"));
        let hello_client = format!(
            "<hello xmlns=\"{BASE}\"><capabilities><capability>{CAP_10}</capability></capabilities></hello>"
        );
        canal
            .data(encoder_trame(VersionBase::V1_0, &hello_client).as_slice())
            .await
            .unwrap();
        let verrou = format!(
            "<rpc xmlns=\"{BASE}\" message-id=\"1\"><lock><target><running/></target></lock></rpc>"
        );
        canal
            .data(encoder_trame(VersionBase::V1_0, &verrou).as_slice())
            .await
            .unwrap();
        let reponse = lire_message(&mut canal, &mut tampon).await;
        assert!(reponse.contains("<ok"), "{reponse}");
        assert_eq!(sim.sessions_ouvertes(), 1);
        assert_eq!(
            sim.ctx
                .processeur
                .magasin
                .lock()
                .unwrap()
                .detenteur_verrou(Datastore::Running),
            Some(1)
        );
        // Coupure sans `close-session` ni fermeture SSH propre.
        drop(canal);
        drop(handle);
        let limite = tokio::time::Instant::now() + Duration::from_secs(5);
        while sim.sessions_ouvertes() != 0
            || sim
                .ctx
                .processeur
                .magasin
                .lock()
                .unwrap()
                .detenteur_verrou(Datastore::Running)
                .is_some()
        {
            assert!(tokio::time::Instant::now() < limite, "verrou jamais libéré");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        sim.arreter().await;
    }

    // exigence: BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn demarrage_avec_cle_autorisee_invalide() {
        let mut c = config();
        c.authentification = Authentification::ClesPubliques {
            utilisateur: "u".to_string(),
            cles_openssh: vec!["pas une clé".to_string()],
        };
        let resultat = Simulateur::demarrer(c).await;
        assert!(matches!(
            resultat,
            Err(ErreurSimulateur::Configuration { .. })
        ));
    }

    // exigence: RFC6242-3-SHOULD-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sous_systeme_inconnu_refuse() {
        let mut c = config();
        c.authentification = Authentification::MotDePasse {
            utilisateur: "u".to_string(),
            mot_de_passe: "p-test-123".to_string(),
        };
        let sim = Simulateur::demarrer(c).await.unwrap();
        let mut handle = client::connect(
            Arc::new(client::Config::default()),
            sim.adresse(),
            AccepteTout,
        )
        .await
        .unwrap();
        assert!(
            handle
                .authenticate_password("u", "p-test-123")
                .await
                .unwrap()
                .success()
        );
        let mut canal = handle.channel_open_session().await.unwrap();
        canal.request_subsystem(true, "autre").await.unwrap();
        loop {
            let message = tokio::time::timeout(Duration::from_secs(5), canal.wait())
                .await
                .expect("délai");
            match message {
                Some(ChannelMsg::Failure) => break,
                Some(ChannelMsg::Success) | None => panic!("refus attendu"),
                Some(_) => {}
            }
        }
        assert_eq!(sim.sessions_ouvertes(), 0);
        sim.arreter().await;
    }

    // exigence: RFC6242-6-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rejet_d_authentification_rapide_et_debug() {
        let sim = Simulateur::demarrer(config()).await.unwrap();
        assert!(format!("{sim:?}").contains("\"t\""));
        let mut handle = client::connect(
            Arc::new(client::Config::default()),
            sim.adresse(),
            AccepteTout,
        )
        .await
        .unwrap();
        let debut = Instant::now();
        let resultat = handle.authenticate_password("u", "mauvais").await.unwrap();
        assert!(!resultat.success());
        assert!(debut.elapsed() < Duration::from_millis(600));
        sim.arreter().await;
    }

    /// Client de test qui note comment la connexion s'est terminée.
    #[derive(Clone, Default)]
    struct Suivi {
        ferme: Arc<std::sync::atomic::AtomicBool>,
        disconnect_recu: Arc<std::sync::atomic::AtomicBool>,
    }

    impl Suivi {
        fn est_ferme(&self) -> bool {
            self.ferme.load(Ordering::SeqCst)
        }

        async fn attendre_ferme(&self, limite: Duration) -> bool {
            let fin = tokio::time::Instant::now() + limite;
            while !self.est_ferme() {
                if tokio::time::Instant::now() >= fin {
                    return false;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            true
        }
    }

    impl client::Handler for Suivi {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            _cle: &russh::keys::PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }

        async fn disconnected(
            &mut self,
            raison: client::DisconnectReason<Self::Error>,
        ) -> Result<(), Self::Error> {
            if matches!(raison, client::DisconnectReason::ReceivedDisconnect(_)) {
                self.disconnect_recu.store(true, Ordering::SeqCst);
            }
            self.ferme.store(true, Ordering::SeqCst);
            Ok(())
        }
    }

    fn config_mdp(delai_hello: Duration) -> ConfigSimulateur {
        let mut c = config();
        c.authentification = Authentification::MotDePasse {
            utilisateur: "u".to_string(),
            mot_de_passe: "p-test-123".to_string(),
        };
        c.delai_hello = delai_hello;
        c
    }

    async fn connecter_ssh(sim: &PoigneeSimulateur) -> (client::Handle<Suivi>, Suivi) {
        let suivi = Suivi::default();
        let handle = client::connect(
            Arc::new(client::Config::default()),
            sim.adresse(),
            suivi.clone(),
        )
        .await
        .unwrap();
        (handle, suivi)
    }

    async fn authentifier(handle: &mut client::Handle<Suivi>) {
        assert!(
            handle
                .authenticate_password("u", "p-test-123")
                .await
                .unwrap()
                .success()
        );
    }

    /// Connexion complète : authentifiée, sous-système ouvert, `<hello>` échangés.
    async fn session_netconf(
        sim: &PoigneeSimulateur,
    ) -> (client::Handle<Suivi>, Suivi, Channel<client::Msg>, Vec<u8>) {
        let (mut handle, suivi) = connecter_ssh(sim).await;
        authentifier(&mut handle).await;
        let mut canal = handle.channel_open_session().await.unwrap();
        canal.request_subsystem(true, "netconf").await.unwrap();
        let mut tampon = Vec::new();
        let hello = lire_message(&mut canal, &mut tampon).await;
        assert!(hello.contains("<session-id>"));
        let hello_client = format!(
            "<hello xmlns=\"{BASE}\"><capabilities><capability>{CAP_10}</capability></capabilities></hello>"
        );
        canal
            .data(encoder_trame(VersionBase::V1_0, &hello_client).as_slice())
            .await
            .unwrap();
        (handle, suivi, canal, tampon)
    }

    async fn envoyer_rpc(canal: &mut Channel<client::Msg>, id: u32, corps: &str) {
        let rpc = format!("<rpc xmlns=\"{BASE}\" message-id=\"{id}\">{corps}</rpc>");
        canal
            .data(encoder_trame(VersionBase::V1_0, &rpc).as_slice())
            .await
            .unwrap();
    }

    async fn attendre_sessions(sim: &PoigneeSimulateur, attendu: usize, limite: Duration) -> bool {
        let fin = tokio::time::Instant::now() + limite;
        while sim.sessions_ouvertes() != attendu {
            if tokio::time::Instant::now() >= fin {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        true
    }

    fn imposer(sim: &PoigneeSimulateur, effet: Effet) {
        *verrou(&sim.ctx.effet_test) = Some(effet);
    }

    const GET_CONFIG: &str = "<get-config><source><running/></source></get-config>";

    // exigence: BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn delai_interrompu_par_la_fermeture_du_canal() {
        let sim = Simulateur::demarrer(config_mdp(Duration::from_secs(30)))
            .await
            .unwrap();
        let (_handle, _suivi, mut canal, _tampon) = session_netconf(&sim).await;
        imposer(&sim, Effet::Delai(Duration::from_secs(120)));
        envoyer_rpc(&mut canal, 1, GET_CONFIG).await;
        assert!(attendre_sessions(&sim, 1, Duration::from_secs(5)).await);
        tokio::time::sleep(Duration::from_millis(200)).await;
        canal.eof().await.unwrap();
        canal.close().await.unwrap();
        assert!(
            attendre_sessions(&sim, 0, Duration::from_secs(5)).await,
            "la session reste bloquée dans le délai"
        );
        sim.arreter().await;
    }

    // exigence: BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn delai_interrompu_par_kill_session() {
        let sim = Simulateur::demarrer(config_mdp(Duration::from_secs(30)))
            .await
            .unwrap();
        let (_h1, _s1, mut canal1, _t1) = session_netconf(&sim).await;
        imposer(&sim, Effet::Delai(Duration::from_secs(120)));
        envoyer_rpc(&mut canal1, 1, GET_CONFIG).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let (_h2, _s2, mut canal2, mut tampon2) = session_netconf(&sim).await;
        assert_eq!(sim.sessions_ouvertes(), 2);
        envoyer_rpc(
            &mut canal2,
            2,
            "<kill-session><session-id>1</session-id></kill-session>",
        )
        .await;
        let reponse = lire_message(&mut canal2, &mut tampon2).await;
        assert!(reponse.contains("<ok"), "{reponse}");
        assert!(
            attendre_sessions(&sim, 1, Duration::from_secs(5)).await,
            "la session tuée reste bloquée dans le délai"
        );
        // Aucune réponse n'est envoyée à la session tuée.
        let mut recu = false;
        while let Ok(Some(message)) =
            tokio::time::timeout(Duration::from_millis(300), canal1.wait()).await
        {
            if matches!(message, ChannelMsg::Data { .. }) {
                recu = true;
            }
        }
        assert!(!recu, "réponse reçue après kill-session");
        sim.arreter().await;
    }

    // exigence: BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn delai_interrompu_par_l_arret_sans_reponse() {
        let sim = Simulateur::demarrer(config_mdp(Duration::from_secs(30)))
            .await
            .unwrap();
        let (_handle, _suivi, mut canal, _tampon) = session_netconf(&sim).await;
        imposer(&sim, Effet::Delai(Duration::from_secs(120)));
        envoyer_rpc(&mut canal, 1, GET_CONFIG).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let sim_ctx = Arc::clone(&sim.ctx);
        let debut = Instant::now();
        sim.arreter().await;
        assert!(debut.elapsed() < Duration::from_millis(1500));
        assert!(
            attendre_sessions_ctx(&sim_ctx, Duration::from_secs(2)).await,
            "la tâche de session ne se termine pas à l'arrêt"
        );
        let mut recu = false;
        while let Ok(Some(message)) =
            tokio::time::timeout(Duration::from_millis(300), canal.wait()).await
        {
            if matches!(message, ChannelMsg::Data { .. }) {
                recu = true;
            }
        }
        assert!(!recu, "réponse reçue après l'arrêt");
    }

    async fn attendre_sessions_ctx(ctx: &Contexte, limite: Duration) -> bool {
        let fin = tokio::time::Instant::now() + limite;
        while !verrou(&ctx.sessions).is_empty() {
            if tokio::time::Instant::now() >= fin {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        true
    }

    // exigence: BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn delai_garde_les_messages_recus_pendant_l_attente() {
        let sim = Simulateur::demarrer(config_mdp(Duration::from_secs(30)))
            .await
            .unwrap();
        let (_handle, _suivi, mut canal, mut tampon) = session_netconf(&sim).await;
        imposer(&sim, Effet::Delai(Duration::from_millis(400)));
        envoyer_rpc(&mut canal, 1, GET_CONFIG).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        envoyer_rpc(&mut canal, 2, GET_CONFIG).await;
        let premiere = lire_message(&mut canal, &mut tampon).await;
        let seconde = lire_message(&mut canal, &mut tampon).await;
        assert!(premiere.contains("message-id=\"1\""), "{premiere}");
        assert!(seconde.contains("message-id=\"2\""), "{seconde}");
        sim.arreter().await;
    }

    // exigence: BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn delai_court_termine_normalement() {
        let sim = Simulateur::demarrer(config_mdp(Duration::from_secs(30)))
            .await
            .unwrap();
        let (_handle, _suivi, mut canal, mut tampon) = session_netconf(&sim).await;
        imposer(&sim, Effet::Delai(Duration::from_millis(300)));
        let debut = Instant::now();
        envoyer_rpc(&mut canal, 1, GET_CONFIG).await;
        let reponse = lire_message(&mut canal, &mut tampon).await;
        assert!(reponse.contains("<data"), "{reponse}");
        assert!(debut.elapsed() >= Duration::from_millis(250));
        sim.arreter().await;
    }

    // exigence: BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn connexion_sans_authentification_fermee_apres_delai_hello() {
        let sim = Simulateur::demarrer(config_mdp(Duration::from_millis(400)))
            .await
            .unwrap();
        let (_handle, suivi) = connecter_ssh(&sim).await;
        assert!(!suivi.est_ferme());
        assert!(
            suivi.attendre_ferme(Duration::from_secs(5)).await,
            "connexion inactive jamais fermée"
        );
        sim.arreter().await;
    }

    // exigence: BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn connexion_authentifiee_sans_netconf_fermee_apres_delai_hello() {
        let sim = Simulateur::demarrer(config_mdp(Duration::from_millis(500)))
            .await
            .unwrap();
        let (mut handle, suivi) = connecter_ssh(&sim).await;
        authentifier(&mut handle).await;
        assert!(!suivi.est_ferme());
        assert!(
            suivi.attendre_ferme(Duration::from_secs(5)).await,
            "connexion authentifiée inactive jamais fermée"
        );
        sim.arreter().await;
    }

    // exigence: BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn le_delai_compte_a_partir_de_l_authentification() {
        let sim = Simulateur::demarrer(config_mdp(Duration::from_millis(1500)))
            .await
            .unwrap();
        let (mut handle, suivi) = connecter_ssh(&sim).await;
        tokio::time::sleep(Duration::from_millis(1000)).await;
        authentifier(&mut handle).await;
        // 2,0 s depuis la connexion mais 1,0 s seulement depuis l'authentification.
        tokio::time::sleep(Duration::from_millis(1000)).await;
        assert!(
            !suivi.est_ferme(),
            "fermée avant la fin du délai compté depuis l'authentification"
        );
        assert!(suivi.attendre_ferme(Duration::from_secs(5)).await);
        sim.arreter().await;
    }

    // exigence: BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn connexion_avec_netconf_n_est_pas_fermee_par_le_delai() {
        let sim = Simulateur::demarrer(config_mdp(Duration::from_millis(400)))
            .await
            .unwrap();
        let (_handle, suivi, mut canal, mut tampon) = session_netconf(&sim).await;
        tokio::time::sleep(Duration::from_millis(1200)).await;
        assert!(!suivi.est_ferme());
        envoyer_rpc(&mut canal, 1, GET_CONFIG).await;
        let reponse = lire_message(&mut canal, &mut tampon).await;
        assert!(reponse.contains("<data"), "{reponse}");
        sim.arreter().await;
    }

    // exigence: BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn couper_connexion_ferme_la_socket_sans_message_ssh() {
        let sim = Simulateur::demarrer(config_mdp(Duration::from_secs(30)))
            .await
            .unwrap();
        let (_handle, suivi, mut canal, _tampon) = session_netconf(&sim).await;
        imposer(&sim, Effet::CouperConnexion);
        envoyer_rpc(&mut canal, 1, GET_CONFIG).await;
        assert!(
            suivi.attendre_ferme(Duration::from_secs(5)).await,
            "connexion non coupée"
        );
        assert!(
            !suivi.disconnect_recu.load(Ordering::SeqCst),
            "un message SSH de déconnexion a été envoyé"
        );
        assert!(attendre_sessions(&sim, 0, Duration::from_secs(5)).await);
        sim.arreter().await;
    }

    // exigence: RFC6241-8.4.1-MUST-1
    #[test]
    fn configuration_j2_annonce_confirmed_commit_11_et_validate() {
        let c = ConfigSimulateur::nouvelle_j2(
            "t",
            Authentification::MotDePasse {
                utilisateur: "u".into(),
                mot_de_passe: "m".into(),
            },
        );
        let capacites = processeur(&c).capacites_annoncees();
        assert!(capacites.contains(&CAP_CONFIRMED_11.to_string()));
        assert!(capacites.contains(&CAP_VALIDATE_11.to_string()));
    }
}
