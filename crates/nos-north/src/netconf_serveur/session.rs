//! Session SSH et trames NETCONF du serveur (contrat de WP402, J4) : serveur SSH partagé avec la CLI,
//! `hello`, trames 1.0 (`]]>]]>`) et 1.1 (morceaux, RFC 6242 §4).
//!
//! # Cycle de vie d'une session NETCONF
//!
//! 1. **Connexion** : le client ouvre le port 830 (`PORT_NETCONF`). Au-delà de
//!    `LimitesPortes::sessions_max`, la connexion est refusée (jamais de plantage).
//! 2. **Authentification** (`RFC6242-6-MUST-2`) : SSH demande le mot de passe ou la clé publique, vérifiés
//!    par l'[`Authentificateur`] unique. Rien n'est échangé avant la réussite.
//! 3. **Sous-système** : le client demande `netconf` ; le serveur attribue un `session-id` (entier non
//!    nul, unique) et envoie son `hello` ([`construire_hello_serveur`]) avec `base:1.1` et `session-id`
//!    (`RFC6241-8.1-MUST-6`).
//! 4. **`hello` du client** : lu par [`analyser_hello`] ; [`version_negociee`] choisit `1.1` si les deux
//!    côtés l'annoncent, sinon `1.0`. Pas de `rpc` avant le `hello`.
//! 5. **Requêtes** : le [`LecteurTrames`] découpe l'entrée en messages ; chaque `<rpc>` va au
//!    [`TraitementRpc`] avec l'[`InfoSession`] et l'identité ; la réponse est écrite par
//!    [`ecrire_trame`]. Un message plus grand que `taille_message_max`, ou une trame mal formée, ferme
//!    la session après un `rpc-error` `too-big` / `malformed-message`.
//! 6. **Fermeture** (`close-session`, `kill-session`, coupure, inactivité) : les verrous de la session
//!    sont libérés (`Coeur::liberer_verrous_de`), la session sort du compte et de la liste des
//!    sessions du monitoring (`RFC6241-2.1-MUST-2`).
//!
//! La CLI interactive partage le même serveur SSH sur son port (`SousSysteme::Cli`). Le lecteur de
//! trames est écrit ici, pas repris de `nos-connect` (le sens est inversé : le serveur lit des `rpc`).
//!
//! Corps : WP415 (lecteur, `hello`, trames) et WP416 (serveur SSH).
//!
//! ```
//! use nos_north::netconf_serveur::session::{ecrire_trame, VersionBase};
//!
//! assert_eq!(ecrire_trame(VersionBase::V1_0, b"<ok/>"), b"<ok/>]]>]]>".to_vec());
//! ```

use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use nos_store::moteur::Horodatage;

use crate::erreurs::ErreurNord;
use crate::tls::{Authentificateur, Identite};

/// Version du cadrage et du protocole de base négociée par le `hello`.
///
/// ```
/// use nos_north::netconf_serveur::session::VersionBase;
///
/// assert_ne!(VersionBase::V1_0, VersionBase::V1_1);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionBase {
    /// `base:1.0` : fin de message `]]>]]>`.
    V1_0,
    /// `base:1.1` : morceaux `\n#<taille>\n...\n##\n`.
    V1_1,
}

/// Un `hello` lu (celui du client).
///
/// ```
/// use nos_north::netconf_serveur::session::Hello;
///
/// let h = Hello { capacites: vec!["urn:ietf:params:netconf:base:1.1".to_owned()], id_session: None };
/// assert!(h.annonce("urn:ietf:params:netconf:base:1.1"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    /// URI des capacités annoncées.
    pub capacites: Vec<String>,
    /// `session-id` (présent dans le `hello` du serveur seulement).
    pub id_session: Option<u32>,
}

impl Hello {
    /// `true` si la capacité exacte est annoncée. Fonction écrite.
    ///
    /// ```
    /// use nos_north::netconf_serveur::session::Hello;
    ///
    /// let h = Hello { capacites: Vec::new(), id_session: None };
    /// assert!(!h.annonce("urn:ietf:params:netconf:base:1.0"));
    /// ```
    pub fn annonce(&self, capacite: &str) -> bool {
        self.capacites.iter().any(|c| c == capacite)
    }
}

/// Écrit le `hello` du serveur : espace de noms de base, `capabilities`, `session-id`
/// (`RFC6241-8.1-MUST-6`). Corps : WP415.
///
/// ```no_run
/// use nos_north::netconf_serveur::session::construire_hello_serveur;
///
/// let xml = construire_hello_serveur(&["urn:ietf:params:netconf:base:1.1".to_owned()], 7);
/// assert!(xml.contains("<session-id>7</session-id>"));
/// ```
pub fn construire_hello_serveur(_capacites: &[String], _id_session: u32) -> String {
    unimplemented!("WP415")
}

/// Lit le `hello` du client. Refuse : XML mal formé, élément racine autre que `hello`, aucune
/// capacité `base:1.0` ni `base:1.1`, `session-id` présent (`malformed-message`). Corps : WP415.
///
/// # Erreurs
///
/// [`ErreurNord::Protocole`].
///
/// ```no_run
/// use nos_north::netconf_serveur::session::analyser_hello;
///
/// # fn exemple(octets: &[u8]) -> Result<(), nos_north::erreurs::ErreurNord> {
/// let h = analyser_hello(octets)?;
/// println!("{}", h.capacites.len());
/// # Ok(()) }
/// ```
pub fn analyser_hello(_octets: &[u8]) -> Result<Hello, ErreurNord> {
    unimplemented!("WP415")
}

/// Choisit la version : `1.1` si le client **et** le serveur l'annoncent, sinon `1.0`.
/// Corps : WP415.
///
/// ```no_run
/// use nos_north::netconf_serveur::session::{version_negociee, Hello, VersionBase};
///
/// # fn exemple(client: &Hello) {
/// assert_eq!(version_negociee(client, &["urn:ietf:params:netconf:base:1.1".to_owned()]), VersionBase::V1_0);
/// # }
/// ```
pub fn version_negociee(_client: &Hello, _serveur: &[String]) -> VersionBase {
    unimplemented!("WP415")
}

/// Lecteur de trames **pur** (aucun réseau) : reçoit des octets par paquets quelconques et rend les
/// messages complets. Sert aussi de cible de fuzzing (`fuzz_netconf_serveur`).
///
/// Règles : en `1.0`, le message finit à `]]>]]>` ; en `1.1`, suite de morceaux `\n#<taille>\n<octets>`
/// finie par `\n##\n` (taille 1 à 4 294 967 295, RFC 6242 §4.2). Taille d'un message (somme des
/// morceaux) au plus `taille_max` : sinon `too-big`. Trame mal formée : `malformed-message`.
///
/// ```no_run
/// use nos_north::netconf_serveur::session::{LecteurTrames, VersionBase};
///
/// # fn exemple() -> Result<(), nos_north::erreurs::ErreurNord> {
/// let mut lecteur = LecteurTrames::nouveau(VersionBase::V1_0, 1024);
/// let messages = lecteur.alimenter(b"<hello/>]]>]]>")?;
/// assert_eq!(messages.len(), 1);
/// # Ok(()) }
/// ```
#[derive(Debug)]
pub struct LecteurTrames {
    version: VersionBase,
    taille_max: usize,
    tampon: Vec<u8>,
}

impl LecteurTrames {
    /// Lecteur vide pour `version`, qui refuse tout message plus grand que `taille_max`.
    /// Fonction écrite.
    ///
    /// ```
    /// use nos_north::netconf_serveur::session::{LecteurTrames, VersionBase};
    ///
    /// let _ = LecteurTrames::nouveau(VersionBase::V1_1, 16 * 1024 * 1024);
    /// ```
    pub fn nouveau(version: VersionBase, taille_max: usize) -> LecteurTrames {
        LecteurTrames {
            version,
            taille_max,
            tampon: Vec::new(),
        }
    }

    /// Passe à la version négociée (après le `hello`). Les octets déjà reçus sont conservés.
    /// Fonction écrite.
    ///
    /// ```
    /// use nos_north::netconf_serveur::session::{LecteurTrames, VersionBase};
    ///
    /// let mut l = LecteurTrames::nouveau(VersionBase::V1_0, 1024);
    /// l.changer_version(VersionBase::V1_1);
    /// ```
    pub fn changer_version(&mut self, version: VersionBase) {
        self.version = version;
    }

    /// Ajoute des octets reçus ; rend les messages complets (zéro, un ou plusieurs). Corps : WP415.
    ///
    /// # Erreurs
    ///
    /// [`ErreurNord::Protocole`] (`too-big`, `malformed-message`) : le lecteur est alors inutilisable
    /// et la session doit se fermer.
    ///
    /// ```no_run
    /// use nos_north::netconf_serveur::session::{LecteurTrames, VersionBase};
    ///
    /// # fn exemple() -> Result<(), nos_north::erreurs::ErreurNord> {
    /// let mut l = LecteurTrames::nouveau(VersionBase::V1_1, 1024);
    /// let m = l.alimenter(b"\n#5\n<ok/>\n##\n")?;
    /// assert_eq!(m, vec![b"<ok/>".to_vec()]);
    /// # Ok(()) }
    /// ```
    pub fn alimenter(&mut self, _octets: &[u8]) -> Result<Vec<Vec<u8>>, ErreurNord> {
        let _ = (&self.version, self.taille_max, &self.tampon);
        unimplemented!("WP415")
    }
}

/// Enveloppe un message sortant : `1.0` ajoute `]]>]]>` ; `1.1` l'écrit en un seul morceau
/// `\n#<taille>\n...\n##\n` (un message vide n'est pas permis en `1.1` : le résultat est alors
/// seulement `\n##\n`). Fonction écrite.
///
/// ```
/// use nos_north::netconf_serveur::session::{ecrire_trame, VersionBase};
///
/// assert_eq!(ecrire_trame(VersionBase::V1_1, b"<ok/>"), b"\n#5\n<ok/>\n##\n".to_vec());
/// ```
pub fn ecrire_trame(version: VersionBase, message: &[u8]) -> Vec<u8> {
    let mut sortie = Vec::with_capacity(message.len() + 16);
    match version {
        VersionBase::V1_0 => {
            sortie.extend_from_slice(message);
            sortie.extend_from_slice(b"]]>]]>");
        }
        VersionBase::V1_1 => {
            if !message.is_empty() {
                sortie.extend_from_slice(format!("\n#{}\n", message.len()).as_bytes());
                sortie.extend_from_slice(message);
            }
            sortie.extend_from_slice(b"\n##\n");
        }
    }
    sortie
}

/// Ce que le serveur sait d'une session ouverte (monitoring RFC 6022 `sessions`, `kill-session`).
///
/// ```no_run
/// use nos_north::netconf_serveur::session::InfoSession;
///
/// # fn exemple(i: &InfoSession) {
/// println!("{} {}", i.id, i.identite.nom);
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct InfoSession {
    /// `session-id`.
    pub id: u32,
    /// Qui est connecté.
    pub identite: Identite,
    /// Version négociée.
    pub version: VersionBase,
    /// Instant d'ouverture.
    pub ouverte_le: Horodatage,
}

/// Réponse à une `<rpc>`.
///
/// ```
/// use nos_north::netconf_serveur::session::ReponseRpc;
///
/// let r = ReponseRpc { xml: b"<rpc-reply/>".to_vec(), fermer_session: false };
/// assert!(!r.fermer_session);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReponseRpc {
    /// `<rpc-reply>` complet (ou `rpc-error`), sans cadrage.
    pub xml: Vec<u8>,
    /// `true` après `close-session` : la session se ferme une fois la réponse envoyée.
    pub fermer_session: bool,
}

/// Le futur d'un traitement de `<rpc>`.
pub type FuturRpc<'a> = Pin<Box<dyn Future<Output = ReponseRpc> + Send + 'a>>;

/// Ce que le serveur SSH demande à la couche des opérations : traiter **une** `<rpc>` décodée.
/// Implémenté par `netconf_serveur::operations` ; `session.rs` se teste avec un faux.
///
/// ```no_run
/// use nos_north::netconf_serveur::session::{InfoSession, TraitementRpc};
///
/// # async fn exemple(t: &dyn TraitementRpc, info: &InfoSession) {
/// let r = t.traiter_rpc(b"<rpc message-id=\"1\"/>", info).await;
/// println!("{}", r.xml.len());
/// # }
/// ```
pub trait TraitementRpc: Send + Sync {
    /// Traite une `<rpc>` (octets d'un message complet, sans cadrage). Ne rend jamais d'erreur Rust :
    /// toute erreur est un `rpc-error` dans la réponse.
    fn traiter_rpc<'a>(&'a self, rpc: &'a [u8], session: &'a InfoSession) -> FuturRpc<'a>;

    /// Libère ce qui tient à la session (verrous, commit confirmé lié) à sa fermeture.
    fn session_fermee<'a>(
        &'a self,
        session: &'a InfoSession,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>>;
}

/// Résultat d'un échange avec une session par octets (CLI).
///
/// ```
/// use nos_north::netconf_serveur::session::SortieSession;
///
/// let s = SortieSession { octets: b"nos# ".to_vec(), fermer: false };
/// assert!(!s.fermer);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SortieSession {
    /// Octets à écrire vers le client.
    pub octets: Vec<u8>,
    /// `true` : fermer la session après l'écriture.
    pub fermer: bool,
}

/// Une session « octets reçus, octets à écrire » : la forme que le serveur SSH donne à la CLI.
///
/// ```no_run
/// use nos_north::netconf_serveur::session::SessionOctets;
///
/// # async fn exemple(s: &mut dyn SessionOctets) {
/// let sortie = s.recevoir(b"show\r").await;
/// println!("{}", sortie.octets.len());
/// # }
/// ```
pub trait SessionOctets: Send {
    /// Octets à envoyer à l'ouverture (invite, bannière).
    fn ouverture(&mut self) -> Vec<u8>;

    /// Traite des octets reçus du terminal.
    fn recevoir<'a>(
        &'a mut self,
        octets: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = SortieSession> + Send + 'a>>;
}

/// Crée une [`SessionOctets`] par session CLI ouverte.
///
/// ```no_run
/// use nos_north::netconf_serveur::session::FabriqueSessionCli;
///
/// # fn exemple(f: &dyn FabriqueSessionCli, id: nos_north::tls::Identite) {
/// let _session = f.ouvrir(id);
/// # }
/// ```
pub trait FabriqueSessionCli: Send + Sync {
    /// Ouvre la session d'un utilisateur déjà authentifié.
    fn ouvrir(&self, identite: Identite) -> Box<dyn SessionOctets>;
}

/// Sous-système que le serveur SSH sert.
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_north::netconf_serveur::session::{SousSysteme, TraitementRpc};
///
/// # fn exemple(t: Arc<dyn TraitementRpc>) {
/// let _ = SousSysteme::Netconf(t);
/// # }
/// ```
pub enum SousSysteme {
    /// Sous-système `netconf` (port 830).
    Netconf(Arc<dyn TraitementRpc>),
    /// Terminal interactif de la CLI (port 2024).
    Cli(Arc<dyn FabriqueSessionCli>),
}

/// Algorithmes SSH permis (point n° 12). La liste ne peut être rendue que **plus restrictive**.
///
/// ```
/// use nos_north::netconf_serveur::session::AlgorithmesSsh;
///
/// let a = AlgorithmesSsh::par_defaut();
/// assert!(a.echange_cles.contains(&"curve25519-sha256".to_owned()));
/// assert!(!a.chiffrement.iter().any(|c| c.contains("3des")));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlgorithmesSsh {
    /// Échange de clés.
    pub echange_cles: Vec<String>,
    /// Chiffrement (modes AEAD : le MAC est intégré).
    pub chiffrement: Vec<String>,
    /// Clés d'hôte.
    pub cles_hote: Vec<String>,
}

impl AlgorithmesSsh {
    /// La liste du contrat : `curve25519-sha256`, `ecdh-sha2-nistp256` ; `chacha20-poly1305@openssh.com`,
    /// `aes256-gcm@openssh.com`, `aes128-gcm@openssh.com` ; `ssh-ed25519`, `rsa-sha2-512`.
    /// Fonction écrite.
    ///
    /// ```
    /// use nos_north::netconf_serveur::session::AlgorithmesSsh;
    ///
    /// assert_eq!(AlgorithmesSsh::par_defaut().cles_hote.len(), 2);
    /// ```
    pub fn par_defaut() -> AlgorithmesSsh {
        let liste = |textes: &[&str]| textes.iter().map(|t| (*t).to_owned()).collect();
        AlgorithmesSsh {
            echange_cles: liste(&["curve25519-sha256", "ecdh-sha2-nistp256"]),
            chiffrement: liste(&[
                "chacha20-poly1305@openssh.com",
                "aes256-gcm@openssh.com",
                "aes128-gcm@openssh.com",
            ]),
            cles_hote: liste(&["ssh-ed25519", "rsa-sha2-512"]),
        }
    }
}

/// Configuration d'un serveur SSH (NETCONF ou CLI).
///
/// ```
/// use std::path::PathBuf;
/// use nos_north::netconf_serveur::session::ConfigSsh;
///
/// let c = ConfigSsh::nouvelle("0.0.0.0:830".parse().unwrap_or_else(|_| ([0, 0, 0, 0], 830).into()), PathBuf::from("hote.cle"));
/// assert_eq!(c.adresse.port(), 830);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigSsh {
    /// Adresse d'écoute.
    pub adresse: SocketAddr,
    /// Clé d'hôte privée (OpenSSH ou PEM). Jamais écrite dans un journal.
    pub cle_hote: PathBuf,
    /// Algorithmes permis.
    pub algorithmes: AlgorithmesSsh,
}

impl ConfigSsh {
    /// Config avec les algorithmes par défaut. Fonction écrite.
    ///
    /// ```
    /// use std::path::PathBuf;
    /// use nos_north::netconf_serveur::session::ConfigSsh;
    ///
    /// let c = ConfigSsh::nouvelle(([127, 0, 0, 1], 2024).into(), PathBuf::from("h.cle"));
    /// assert_eq!(c.adresse.port(), 2024);
    /// ```
    pub fn nouvelle(adresse: SocketAddr, cle_hote: PathBuf) -> ConfigSsh {
        ConfigSsh {
            adresse,
            cle_hote,
            algorithmes: AlgorithmesSsh::par_defaut(),
        }
    }
}

/// Un serveur SSH démarré.
///
/// ```no_run
/// use nos_north::netconf_serveur::session::ServeurSsh;
///
/// # async fn exemple(s: ServeurSsh) {
/// println!("{}", s.adresse_locale());
/// s.arreter().await;
/// # }
/// ```
#[derive(Debug)]
pub struct ServeurSsh {
    adresse: SocketAddr,
}

impl ServeurSsh {
    /// Adresse réellement écoutée (utile avec le port 0 des tests). Fonction écrite.
    ///
    /// ```no_run
    /// # fn exemple(s: &nos_north::netconf_serveur::session::ServeurSsh) {
    /// let _ = s.adresse_locale();
    /// # }
    /// ```
    pub fn adresse_locale(&self) -> SocketAddr {
        self.adresse
    }

    /// Arrête l'écoute et ferme les sessions ouvertes (leurs ressources sont libérées). Corps : WP416.
    ///
    /// ```no_run
    /// # async fn exemple(s: nos_north::netconf_serveur::session::ServeurSsh) {
    /// s.arreter().await;
    /// # }
    /// ```
    pub async fn arreter(self) {
        unimplemented!("WP416")
    }
}

/// Démarre un serveur SSH (pile `russh`) qui authentifie par l'[`Authentificateur`] puis sert le
/// `sous_systeme`. Le même code sert NETCONF et la CLI. Corps : WP416.
///
/// # Erreurs
///
/// [`ErreurNord::Tls`] : clé d'hôte illisible, algorithme hors de la liste permise, adresse occupée.
///
/// ```no_run
/// use std::path::PathBuf;
/// use std::sync::Arc;
/// use nos_north::netconf_serveur::session::{demarrer_serveur_ssh, ConfigSsh, SousSysteme, TraitementRpc};
/// use nos_north::tls::Authentificateur;
///
/// # async fn exemple(auth: Arc<dyn Authentificateur>, t: Arc<dyn TraitementRpc>) -> Result<(), nos_north::erreurs::ErreurNord> {
/// let config = ConfigSsh::nouvelle(([0, 0, 0, 0], 830).into(), PathBuf::from("hote.cle"));
/// let _serveur = demarrer_serveur_ssh(&config, auth, SousSysteme::Netconf(t)).await?;
/// # Ok(()) }
/// ```
pub async fn demarrer_serveur_ssh(
    _config: &ConfigSsh,
    _authentificateur: Arc<dyn Authentificateur>,
    _sous_systeme: SousSysteme,
) -> Result<ServeurSsh, ErreurNord> {
    unimplemented!("WP416")
}
