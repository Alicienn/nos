//! Session SSH et trames NETCONF du serveur (contrat de WP402, J4) : serveur SSH partagé avec la CLI,
//! `hello`, trames 1.0 (`]]>]]>`) et 1.1 (morceaux, RFC 6242 §4).
//!
//! # Cycle de vie d'une session NETCONF
//!
//! 1. **Connexion** : le client ouvre le port 830 (`PORT_NETCONF`). Sont comptées, **avant**
//!    l'authentification, les connexions non authentifiées (`connexions_non_authentifiees_max`) et les
//!    connexions par adresse (`connexions_par_adresse_max`) ; la poignée de main SSH a un délai
//!    (`delai_poignee_main`). Au-delà, la connexion est coupée (jamais de plantage).
//! 2. **Authentification** (`RFC6242-6-MUST-2`) : SSH demande le mot de passe ou la clé publique,
//!    vérifiés par l'[`Authentificateur`] unique, avec au plus `essais_authentification_max` essais.
//!    Rien n'est échangé avant la réussite. Le mode `kex-strict` d'OpenSSH est exigé (contre
//!    l'attaque Terrapin). Une fois authentifiée, la connexion devient une **session** : le
//!    [`RegistreSessions`] lui attribue un `session-id` unique et refuse au-delà de `sessions_max`
//!    (compté **après** l'authentification, pour qu'un client non authentifié ne vide pas les places).
//! 3. **Sous-système** : le client demande `netconf` ; **sur le port NETCONF seul le sous-système
//!    `netconf` est accepté** : `shell`, `exec`, `pty-req`, transferts de ports, agent sont refusés,
//!    avec un message écrit sur le canal avant la fermeture. Le serveur envoie son `hello`
//!    ([`construire_hello_serveur`]) avec `base:1.1` et `session-id` (`RFC6241-8.1-MUST-6`).
//! 4. **`hello` du client**, reçu avant `delai_hello` : lu par [`analyser_hello`] ;
//!    [`version_negociee`] choisit `1.1` si les deux côtés l'annoncent, sinon `1.0`. Pas de `rpc`
//!    avant le `hello`.
//! 5. **Requêtes** : le [`LecteurTrames`] découpe l'entrée en messages ; chaque `<rpc>` va au
//!    [`TraitementRpc`] avec l'[`InfoSession`] ; le registre compte les `rpc` ; la réponse est écrite
//!    par [`ecrire_trame`] (au plus `taille_reponse_max`). Un message plus grand que
//!    `taille_message_max`, ou une trame mal formée, ferme la session après un `rpc-error`.
//! 6. **Fermeture** (`close-session`, `kill-session` par le signal du registre, coupure, inactivité) :
//!    `TraitementRpc::session_fermee` appelle `Coeur::session_terminee` (verrous libérés, commit
//!    confirmé sans `persist` annulé), puis `RegistreSessions::fermer` retire la session du compte et
//!    de la liste du monitoring (`RFC6241-2.1-MUST-2`).
//!
//! # Sur le port de la CLI
//!
//! Même serveur, autre configuration : seuls `pty-req` (type de terminal, colonnes, lignes),
//! `window-change` et `shell` sont acceptés ; le sous-système `netconf` et `exec` sont refusés. Les
//! octets du terminal vont à une [`SessionOctets`] créée par la [`FabriqueSessionCli`].
//!
//! Le lecteur de trames est écrit ici, pas repris de `nos-connect` (le sens est inversé : le serveur
//! lit des `rpc`).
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

pub use crate::tls::InfoSession;

use crate::erreurs::ErreurNord;
use crate::tls::{Authentificateur, LimitesPortes, RegistreSessions};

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

/// Réponse à une `<rpc>`. Le `Debug` écrit la taille, jamais le XML (il peut contenir de la
/// configuration).
///
/// ```
/// use nos_north::netconf_serveur::session::ReponseRpc;
///
/// let r = ReponseRpc { xml: b"<rpc-reply/>".to_vec(), fermer_session: false };
/// assert!(!r.fermer_session);
/// assert!(!format!("{r:?}").contains("rpc-reply"));
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct ReponseRpc {
    /// `<rpc-reply>` complet (ou `rpc-error`), sans cadrage.
    pub xml: Vec<u8>,
    /// `true` après `close-session` : la session se ferme une fois la réponse envoyée.
    pub fermer_session: bool,
}

impl std::fmt::Debug for ReponseRpc {
    /// Taille du XML et drapeau de fermeture.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReponseRpc")
            .field("xml", &self.xml.len())
            .field("fermer_session", &self.fermer_session)
            .finish()
    }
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

    /// À la fermeture de la session : appelle `Coeur::session_terminee` (verrous, commit confirmé).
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

/// Paramètres du terminal d'une session CLI (`pty-req`, puis `window-change`).
///
/// ```
/// use nos_north::netconf_serveur::session::ParametresTerminal;
///
/// let t = ParametresTerminal::par_defaut();
/// assert_eq!((t.colonnes, t.lignes), (80, 24));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParametresTerminal {
    /// Type de terminal (`TERM`), par exemple `xterm-256color`.
    pub type_terminal: String,
    /// Nombre de colonnes.
    pub colonnes: u16,
    /// Nombre de lignes.
    pub lignes: u16,
}

impl ParametresTerminal {
    /// `vt100`, 80 colonnes, 24 lignes : pour un `shell` sans `pty-req`. Fonction écrite.
    ///
    /// ```
    /// use nos_north::netconf_serveur::session::ParametresTerminal;
    ///
    /// assert_eq!(ParametresTerminal::par_defaut().type_terminal, "vt100");
    /// ```
    pub fn par_defaut() -> ParametresTerminal {
        ParametresTerminal {
            type_terminal: "vt100".to_owned(),
            colonnes: 80,
            lignes: 24,
        }
    }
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

    /// Le terminal a changé de taille (`window-change`).
    fn redimensionner(&mut self, terminal: &ParametresTerminal);

    /// Traite des octets reçus du terminal.
    fn recevoir<'a>(
        &'a mut self,
        octets: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = SortieSession> + Send + 'a>>;
}

/// Crée une [`SessionOctets`] par session CLI ouverte.
///
/// ```no_run
/// use nos_north::netconf_serveur::session::{FabriqueSessionCli, ParametresTerminal};
///
/// # fn exemple(f: &dyn FabriqueSessionCli, info: nos_north::tls::InfoSession) {
/// let _session = f.ouvrir(info, ParametresTerminal::par_defaut());
/// # }
/// ```
pub trait FabriqueSessionCli: Send + Sync {
    /// Ouvre la session d'un utilisateur déjà authentifié et enregistré dans le
    /// [`RegistreSessions`] (`info` en vient).
    fn ouvrir(&self, info: InfoSession, terminal: ParametresTerminal) -> Box<dyn SessionOctets>;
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
    /// Sous-système `netconf` (port 830) ; tout autre canal est refusé.
    Netconf(Arc<dyn TraitementRpc>),
    /// Terminal interactif de la CLI (port 2024) : `pty-req` et `shell` ; tout autre canal est
    /// refusé.
    Cli(Arc<dyn FabriqueSessionCli>),
}

/// Algorithmes SSH permis (point n° 12). Les champs sont privés : on part de [`par_defaut`] et on ne
/// peut que **restreindre** ([`restreindre`]). Impossible d'ajouter `3des`, `ssh-rsa` (SHA-1) ou
/// `diffie-hellman-group1-sha1`.
///
/// [`par_defaut`]: AlgorithmesSsh::par_defaut
/// [`restreindre`]: AlgorithmesSsh::restreindre
///
/// ```
/// use nos_north::netconf_serveur::session::AlgorithmesSsh;
///
/// let a = AlgorithmesSsh::par_defaut();
/// assert!(a.echange_cles().contains(&"curve25519-sha256".to_owned()));
/// assert!(a.echange_cles().contains(&"kex-strict-s-v00@openssh.com".to_owned()));
/// assert!(!a.chiffrement().iter().any(|c| c.contains("3des")));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlgorithmesSsh {
    echange_cles: Vec<String>,
    chiffrement: Vec<String>,
    cles_hote: Vec<String>,
    cles_utilisateur: Vec<String>,
}

impl AlgorithmesSsh {
    /// La liste du contrat : échange de clés `curve25519-sha256`, `ecdh-sha2-nistp256` et le
    /// marqueur `kex-strict-s-v00@openssh.com` ; chiffrement `chacha20-poly1305@openssh.com`,
    /// `aes256-gcm@openssh.com`, `aes128-gcm@openssh.com` (MAC intégrés) ; clés d'hôte `ssh-ed25519`,
    /// `rsa-sha2-512` ; clés de l'utilisateur `ssh-ed25519`, `rsa-sha2-512`, `rsa-sha2-256`,
    /// `ecdsa-sha2-nistp256` (jamais `ssh-rsa` SHA-1). Fonction écrite.
    ///
    /// ```
    /// use nos_north::netconf_serveur::session::AlgorithmesSsh;
    ///
    /// assert_eq!(AlgorithmesSsh::par_defaut().cles_hote().len(), 2);
    /// ```
    pub fn par_defaut() -> AlgorithmesSsh {
        let liste = |textes: &[&str]| textes.iter().map(|t| (*t).to_owned()).collect();
        AlgorithmesSsh {
            echange_cles: liste(&[
                "curve25519-sha256",
                "ecdh-sha2-nistp256",
                "kex-strict-s-v00@openssh.com",
            ]),
            chiffrement: liste(&[
                "chacha20-poly1305@openssh.com",
                "aes256-gcm@openssh.com",
                "aes128-gcm@openssh.com",
            ]),
            cles_hote: liste(&["ssh-ed25519", "rsa-sha2-512"]),
            cles_utilisateur: liste(&[
                "ssh-ed25519",
                "rsa-sha2-512",
                "rsa-sha2-256",
                "ecdsa-sha2-nistp256",
            ]),
        }
    }

    /// Échange de clés permis.
    ///
    /// ```
    /// use nos_north::netconf_serveur::session::AlgorithmesSsh;
    ///
    /// assert!(!AlgorithmesSsh::par_defaut().echange_cles().is_empty());
    /// ```
    pub fn echange_cles(&self) -> &[String] {
        &self.echange_cles
    }

    /// Chiffrements permis.
    ///
    /// ```
    /// use nos_north::netconf_serveur::session::AlgorithmesSsh;
    ///
    /// assert_eq!(AlgorithmesSsh::par_defaut().chiffrement().len(), 3);
    /// ```
    pub fn chiffrement(&self) -> &[String] {
        &self.chiffrement
    }

    /// Algorithmes de clé d'hôte permis.
    ///
    /// ```
    /// use nos_north::netconf_serveur::session::AlgorithmesSsh;
    ///
    /// assert_eq!(AlgorithmesSsh::par_defaut().cles_hote()[0], "ssh-ed25519");
    /// ```
    pub fn cles_hote(&self) -> &[String] {
        &self.cles_hote
    }

    /// Algorithmes de clé publique d'utilisateur acceptés.
    ///
    /// ```
    /// use nos_north::netconf_serveur::session::AlgorithmesSsh;
    ///
    /// assert!(AlgorithmesSsh::par_defaut().cles_utilisateur().contains(&"ssh-ed25519".to_owned()));
    /// ```
    pub fn cles_utilisateur(&self) -> &[String] {
        &self.cles_utilisateur
    }

    /// Ne garde que les algorithmes demandés, dans l'ordre demandé. Une catégorie `None` reste
    /// inchangée. Fonction écrite.
    ///
    /// # Erreurs
    ///
    /// [`ErreurNord::Tls`] : un nom demandé n'est pas dans la liste actuelle (on ne peut rien
    /// ajouter), ou une catégorie demandée devient vide.
    ///
    /// ```
    /// use nos_north::netconf_serveur::session::AlgorithmesSsh;
    ///
    /// let a = AlgorithmesSsh::par_defaut();
    /// let r = a.restreindre(None, Some(&["aes256-gcm@openssh.com".to_owned()]), None, None);
    /// assert_eq!(r.map(|x| x.chiffrement().len()).ok(), Some(1));
    /// let ajout = a.restreindre(Some(&["diffie-hellman-group1-sha1".to_owned()]), None, None, None);
    /// assert!(ajout.is_err());
    /// ```
    pub fn restreindre(
        &self,
        echange_cles: Option<&[String]>,
        chiffrement: Option<&[String]>,
        cles_hote: Option<&[String]>,
        cles_utilisateur: Option<&[String]>,
    ) -> Result<AlgorithmesSsh, ErreurNord> {
        fn filtrer(
            actuel: &[String],
            demande: Option<&[String]>,
        ) -> Result<Vec<String>, ErreurNord> {
            let Some(demande) = demande else {
                return Ok(actuel.to_vec());
            };
            if demande.is_empty() {
                return Err(ErreurNord::Tls {
                    raison: "liste d'algorithmes SSH vide".to_owned(),
                });
            }
            if demande.iter().any(|nom| !actuel.contains(nom)) {
                return Err(ErreurNord::Tls {
                    raison: "algorithme SSH non permis".to_owned(),
                });
            }
            Ok(demande.to_vec())
        }
        Ok(AlgorithmesSsh {
            echange_cles: filtrer(&self.echange_cles, echange_cles)?,
            chiffrement: filtrer(&self.chiffrement, chiffrement)?,
            cles_hote: filtrer(&self.cles_hote, cles_hote)?,
            cles_utilisateur: filtrer(&self.cles_utilisateur, cles_utilisateur)?,
        })
    }
}

/// Une clé d'hôte : **une par algorithme** de [`AlgorithmesSsh::cles_hote`], pour qu'un client qui
/// n'accepte qu'un algorithme puisse se connecter.
///
/// ```
/// use std::path::PathBuf;
/// use nos_north::netconf_serveur::session::CleHote;
///
/// let c = CleHote { algorithme: "ssh-ed25519".to_owned(), chemin: PathBuf::from("hote_ed25519") };
/// assert_eq!(c.algorithme, "ssh-ed25519");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleHote {
    /// Algorithme (`ssh-ed25519`, `rsa-sha2-512`).
    pub algorithme: String,
    /// Fichier de la clé privée. Jamais écrit dans un journal.
    pub chemin: PathBuf,
}

/// Configuration d'un serveur SSH (NETCONF ou CLI).
///
/// ```
/// use std::path::PathBuf;
/// use nos_north::netconf_serveur::session::{CleHote, ConfigSsh};
///
/// let cle = CleHote { algorithme: "ssh-ed25519".to_owned(), chemin: PathBuf::from("hote.cle") };
/// let c = ConfigSsh::nouvelle(([0, 0, 0, 0], 830).into(), vec![cle]);
/// assert_eq!(c.adresse.port(), 830);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigSsh {
    /// Adresse d'écoute.
    pub adresse: SocketAddr,
    /// Clés d'hôte, une par algorithme.
    pub cles_hote: Vec<CleHote>,
    /// Algorithmes permis.
    pub algorithmes: AlgorithmesSsh,
}

impl ConfigSsh {
    /// Config avec les algorithmes par défaut. Fonction écrite.
    ///
    /// ```
    /// use nos_north::netconf_serveur::session::ConfigSsh;
    ///
    /// let c = ConfigSsh::nouvelle(([127, 0, 0, 1], 2024).into(), Vec::new());
    /// assert_eq!(c.adresse.port(), 2024);
    /// ```
    pub fn nouvelle(adresse: SocketAddr, cles_hote: Vec<CleHote>) -> ConfigSsh {
        ConfigSsh {
            adresse,
            cles_hote,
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
/// `sous_systeme`. Le même code sert NETCONF et la CLI. Il applique les `limites` (poignée de main,
/// essais, connexions non authentifiées et par adresse, `hello`, inactivité) et enregistre chaque
/// session authentifiée dans le `registre`. Corps : WP416.
///
/// # Erreurs
///
/// [`ErreurNord::Tls`] : clé d'hôte illisible ou manquante pour un algorithme, adresse occupée.
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_north::netconf_serveur::session::{demarrer_serveur_ssh, ConfigSsh, SousSysteme, TraitementRpc};
/// use nos_north::tls::{Authentificateur, LimitesPortes, RegistreSessions};
///
/// # async fn exemple(auth: Arc<dyn Authentificateur>, t: Arc<dyn TraitementRpc>) -> Result<(), nos_north::erreurs::ErreurNord> {
/// let limites = LimitesPortes::default();
/// let registre = Arc::new(RegistreSessions::nouveau(&limites));
/// let config = ConfigSsh::nouvelle(([0, 0, 0, 0], 830).into(), Vec::new());
/// let _serveur = demarrer_serveur_ssh(&config, auth, SousSysteme::Netconf(t), registre, &limites).await?;
/// # Ok(()) }
/// ```
pub async fn demarrer_serveur_ssh(
    _config: &ConfigSsh,
    _authentificateur: Arc<dyn Authentificateur>,
    _sous_systeme: SousSysteme,
    _registre: Arc<RegistreSessions>,
    _limites: &LimitesPortes,
) -> Result<ServeurSsh, ErreurNord> {
    unimplemented!("WP416")
}
