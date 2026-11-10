//! Transport NETCONF sur SSH (RFC 6242) : découpage des messages, session SSH, secrets.
//!
//! Ce module ne connaît pas le contenu des messages NETCONF (c'est le rôle de
//! `netconf_client`). Il fait trois choses :
//!
//! 1. **Découper** un flux d'octets en messages complets, selon les deux mécanismes de la
//!    RFC 6242 §4 : fin de message `]]>]]>` (NETCONF 1.0, et pour les `<hello>`) et morceaux
//!    `\n#<taille>\n…\n##\n` (NETCONF 1.1). [`DecodeurTrames`] et [`encoder_trame`] n'ont **aucune
//!    entrée-sortie** : ils se testent et se fuzzent sans réseau.
//! 2. **Ouvrir** une session SSH (`russh`) vers le sous-système `netconf`, en vérifiant la clé
//!    d'hôte **avant** toute authentification (RFC 6242 §6) : [`TransportNetconf::connecter_ssh`].
//! 3. **Envoyer et recevoir** des messages entiers avec des délais : [`TransportNetconf`],
//!    générique sur un flux `AsyncRead + AsyncWrite + Unpin + Send`, donc utilisable avec un
//!    flux en mémoire (tests, simulateur).
//!
//! Aucun secret ne sort de ce module dans une erreur, un `Debug`, un `Display` ou une trace
//! `tracing` : voir [`Secret`].
//!
//! ```no_run
//! use nos_connect::netconf_transport::{
//!     Authentification, CibleSsh, DelaisTransport, Secret, TransportNetconf, VerificationHote,
//! };
//! # async fn exemple() -> Result<(), nos_connect::erreurs::ErreurConnexion> {
//! let cible = CibleSsh::nouvelle(
//!     "198.51.100.7",
//!     "admin",
//!     Authentification::MotDePasse(Secret::depuis_env("NOS_MDP_EXEMPLE")?),
//!     VerificationHote::Empreinte("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned()),
//! );
//! let mut transport = TransportNetconf::connecter_ssh(&cible, DelaisTransport::default()).await?;
//! transport.envoyer(b"<hello xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"/>").await?;
//! let _hello = transport.recevoir().await?;
//! transport.fermer().await?;
//! # Ok(()) }
//! ```

use std::fmt;
use std::path::PathBuf;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::erreurs::ErreurConnexion;

/// Port NETCONF sur SSH assigné par l'IANA (RFC 6242 §3), valeur par défaut de [`CibleSsh`].
pub const PORT_NETCONF_DEFAUT: u16 = 830;

/// Taille maximale par défaut d'un message : 256 Mio.
pub const LIMITE_MESSAGE_DEFAUT: usize = 256 * 1024 * 1024;

/// Séquence qui termine un message en mode [`ModeTrames::FinDeMessage`] (RFC 6242 §4.3).
pub const FIN_DE_MESSAGE: &[u8] = b"]]>]]>";

/// Mécanisme de découpage des messages (RFC 6242 §4).
///
/// ```
/// use nos_connect::netconf_transport::ModeTrames;
/// assert_ne!(ModeTrames::FinDeMessage, ModeTrames::Morceaux);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ModeTrames {
    /// Chaque message est suivi de `]]>]]>` (`base:1.0`). Aussi utilisé pour les deux `<hello>`
    /// quelle que soit la version négociée.
    FinDeMessage,
    /// Messages en morceaux : `\n#<taille>\n<octets>` répété, puis `\n##\n` (`base:1.1`). La
    /// taille va de 1 à 4294967295 et compte des **octets**.
    Morceaux,
}

/// Découpeur de flux incrémental, sans entrée-sortie.
///
/// # Règles
///
/// - `pousser` reçoit des octets (autant qu'on veut, coupés n'importe où, même au milieu d'un
///   séparateur ou d'un en-tête de morceau) et rend les **messages complets** déjà reçus, sans
///   le découpage ; le reste est gardé pour l'appel suivant.
/// - Mode [`ModeTrames::Morceaux`] : en-tête `\n#` + 1 à 10 chiffres (sans zéro initial, valeur
///   de 1 à 4294967295) + `\n`. Fin de message `\n##\n` seulement après au moins un morceau.
///   Tout autre octet à ces places donne `TrameInvalide` : en particulier `]]>]]>` reçu à la
///   place d'un en-tête (un équipement resté en NETCONF 1.0), une taille de morceau `0`, un
///   zéro initial, plus de 10 chiffres, une valeur supérieure à 4294967295, un LF initial
///   manquant. Jamais un `panic!`. Dans la charge d'un morceau, `]]>]]>` est une donnée comme
///   une autre.
/// - Mode [`ModeTrames::FinDeMessage`] : le message se termine au premier `]]>]]>`, même si le
///   séparateur est coupé entre deux appels. Les blancs (espace, tabulation, `\r`, `\n`) **entre**
///   deux messages, avant le début du suivant, sont ignorés. Un message vide (rien d'autre que
///   des blancs avant `]]>]]>`) donne `TrameInvalide`, de même qu'un message de morceaux sans
///   octet.
/// - **Limite de taille** (`avec_limite`) : elle porte sur la **charge utile** d'un message,
///   sans séparateur ni en-têtes. Un message de `limite` octets est accepté, `limite + 1` octets
///   est refusé (`MessageTropGrand { limite }`) dans les deux modes. En mode morceaux la taille
///   annoncée suffit à refuser (cumul des morceaux du message) : le décodeur ne réserve
///   **jamais** de mémoire d'après une taille annoncée (RFC 6242 §4.2 : pas de débordement).
/// - Après une erreur, le décodeur est **inutilisable** : tout appel suivant rend la même
///   catégorie d'erreur. Le transport ferme alors la session.
///
/// # Changement de mode
///
/// Après les deux `<hello>`, si les deux pairs annoncent `base:1.1`, on passe en
/// [`ModeTrames::Morceaux`] avec [`DecodeurTrames::changer_mode`], **entre deux messages**. Les
/// octets déjà reçus mais pas encore consommés sont relus dans le nouveau mode. Pour que ce
/// passage soit sûr même quand un seul paquet réseau contient le `<hello>` et le message
/// suivant, le transport utilise [`DecodeurTrames::alimenter`] puis
/// [`DecodeurTrames::suivant`] (un message à la fois) ; `pousser` rend tous les messages
/// complets du mode courant, à n'utiliser que quand le mode ne change plus.
///
/// ```no_run
/// use nos_connect::netconf_transport::{DecodeurTrames, ModeTrames};
/// # fn main() -> Result<(), nos_connect::erreurs::ErreurConnexion> {
/// let mut d = DecodeurTrames::nouveau(ModeTrames::Morceaux);
/// assert!(d.pousser(b"\n#4\n<rp")?.is_empty());
/// let messages = d.pousser(b"c/>\n##\n")?;
/// assert_eq!(messages, vec![b"<rpc/>".to_vec()]);
/// # Ok(()) }
/// ```
#[derive(Debug, Clone)]
pub struct DecodeurTrames {
    _prive: (),
}

impl DecodeurTrames {
    /// Décodeur dans le mode donné, avec la limite par défaut ([`LIMITE_MESSAGE_DEFAUT`]).
    ///
    /// ```no_run
    /// use nos_connect::netconf_transport::{DecodeurTrames, ModeTrames};
    /// let _d = DecodeurTrames::nouveau(ModeTrames::FinDeMessage);
    /// ```
    pub fn nouveau(_mode: ModeTrames) -> DecodeurTrames {
        unimplemented!()
    }

    /// Règle la taille maximale d'un message, en octets (`0` est refusé en pratique : tout message
    /// non vide dépasse la limite).
    ///
    /// ```no_run
    /// use nos_connect::netconf_transport::{DecodeurTrames, ModeTrames};
    /// let _d = DecodeurTrames::nouveau(ModeTrames::Morceaux).avec_limite(1_048_576);
    /// ```
    pub fn avec_limite(self, _octets: usize) -> DecodeurTrames {
        unimplemented!()
    }

    /// Mode courant.
    ///
    /// ```no_run
    /// use nos_connect::netconf_transport::{DecodeurTrames, ModeTrames};
    /// let d = DecodeurTrames::nouveau(ModeTrames::FinDeMessage);
    /// assert_eq!(d.mode(), ModeTrames::FinDeMessage);
    /// ```
    pub fn mode(&self) -> ModeTrames {
        unimplemented!()
    }

    /// Limite de taille d'un message, en octets.
    ///
    /// ```no_run
    /// # fn exemple(d: &nos_connect::netconf_transport::DecodeurTrames) -> usize {
    /// d.limite()
    /// # }
    /// ```
    pub fn limite(&self) -> usize {
        unimplemented!()
    }

    /// Ajoute des octets et rend tous les messages complets du mode courant (voir le type).
    ///
    /// # Erreurs
    ///
    /// `TrameInvalide`, `MessageTropGrand` (voir le type). Les messages complets décodés avant
    /// l'erreur dans le même appel sont perdus : l'erreur ferme la session.
    ///
    /// ```no_run
    /// use nos_connect::netconf_transport::{DecodeurTrames, ModeTrames};
    /// # fn main() -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// let mut d = DecodeurTrames::nouveau(ModeTrames::FinDeMessage);
    /// let m = d.pousser(b"<hello/>]]>]]><rpc")?;
    /// assert_eq!(m, vec![b"<hello/>".to_vec()]);
    /// # Ok(()) }
    /// ```
    pub fn pousser(&mut self, _octets: &[u8]) -> Result<Vec<Vec<u8>>, ErreurConnexion> {
        unimplemented!()
    }

    /// Ajoute des octets au tampon **sans rien décoder** : ni syntaxe, ni taille de message (ces
    /// contrôles se font dans `suivant`). Elle ne vérifie que deux choses, immédiatement :
    ///
    /// - le décodeur n'est pas déjà en erreur (sinon la même catégorie d'erreur) ;
    /// - le tampon des octets **pas encore analysés** ne dépasse pas `limite + 64` octets
    ///   (marge pour séparateurs, blancs et en-têtes) : `MessageTropGrand`. Cela borne la mémoire
    ///   quand l'appelant oublie d'appeler `suivant` ; `suivant` consomme les octets au fur et à
    ///   mesure (un morceau complet passe du tampon au message en cours), donc `alimenter` suivi
    ///   de `suivant` en boucle ne dépasse jamais cette borne tant que les lectures sont de taille
    ///   raisonnable. `pousser` découpe lui-même une grosse entrée en tranches pour que la règle
    ///   ne s'applique pas à tort.
    ///
    /// ```no_run
    /// use nos_connect::netconf_transport::{DecodeurTrames, ModeTrames};
    /// # fn main() -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// let mut d = DecodeurTrames::nouveau(ModeTrames::FinDeMessage);
    /// d.alimenter(b"<hello/>]]>]]>")?;
    /// assert!(d.suivant()?.is_some());
    /// # Ok(()) }
    /// ```
    pub fn alimenter(&mut self, _octets: &[u8]) -> Result<(), ErreurConnexion> {
        unimplemented!()
    }

    /// Rend le prochain message complet déjà alimenté, s'il y en a un (`Ok(None)` sinon).
    ///
    /// ```no_run
    /// # fn exemple(d: &mut nos_connect::netconf_transport::DecodeurTrames)
    /// #     -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// while let Some(message) = d.suivant()? {
    ///     println!("{} octets", message.len());
    /// }
    /// # Ok(()) }
    /// ```
    pub fn suivant(&mut self) -> Result<Option<Vec<u8>>, ErreurConnexion> {
        unimplemented!()
    }

    /// Change de mode entre deux messages. Les octets en attente sont relus dans le nouveau
    /// mode. Ne fait rien si le mode est déjà celui demandé. Appelé au milieu d'un message
    /// (octets en attente d'un message incomplet), le décodeur passe à l'état d'erreur.
    ///
    /// ```no_run
    /// use nos_connect::netconf_transport::{DecodeurTrames, ModeTrames};
    /// let mut d = DecodeurTrames::nouveau(ModeTrames::FinDeMessage);
    /// d.changer_mode(ModeTrames::Morceaux);
    /// assert_eq!(d.mode(), ModeTrames::Morceaux);
    /// ```
    pub fn changer_mode(&mut self, _mode: ModeTrames) {
        unimplemented!()
    }

    /// Nombre d'octets reçus et pas encore rendus (message incomplet).
    ///
    /// ```no_run
    /// # fn exemple(d: &nos_connect::netconf_transport::DecodeurTrames) -> usize {
    /// d.octets_en_attente()
    /// # }
    /// ```
    pub fn octets_en_attente(&self) -> usize {
        unimplemented!()
    }

    /// À appeler quand le flux se termine : `TrameInvalide` (« flux terminé au milieu d'un
    /// message ») s'il reste un message incomplet, `Ok(())` sinon.
    ///
    /// ```no_run
    /// use nos_connect::netconf_transport::{DecodeurTrames, ModeTrames};
    /// let d = DecodeurTrames::nouveau(ModeTrames::Morceaux);
    /// assert!(d.terminer().is_ok());
    /// ```
    pub fn terminer(self) -> Result<(), ErreurConnexion> {
        unimplemented!()
    }
}

/// Encode un message pour l'envoi.
///
/// - [`ModeTrames::FinDeMessage`] : le message suivi de `]]>]]>`.
/// - [`ModeTrames::Morceaux`] : `\n#<taille>\n<message>\n##\n`, en **un seul morceau** (la
///   taille est le nombre d'octets UTF-8) ; un message de plus de 4294967295 octets est
///   découpé en plusieurs morceaux de cette taille au plus. Exemple : `<rpc/>` donne
///   `\n#6\n<rpc/>\n##\n`.
///
/// Précondition (vérifiée par [`TransportNetconf::envoyer`], pas ici) : le message est non vide,
/// et ne contient pas `]]>]]>` en mode fin de message. Un message vide est encodé en
/// `\n##\n` / `]]>]]>` seuls, que le décodeur refuse.
///
/// ```no_run
/// use nos_connect::netconf_transport::{encoder_trame, ModeTrames};
/// assert_eq!(encoder_trame(b"<rpc/>", ModeTrames::Morceaux), b"\n#6\n<rpc/>\n##\n".to_vec());
/// assert_eq!(encoder_trame(b"<rpc/>", ModeTrames::FinDeMessage), b"<rpc/>]]>]]>".to_vec());
/// ```
pub fn encoder_trame(_message: &[u8], _mode: ModeTrames) -> Vec<u8> {
    unimplemented!()
}

/// Secret (mot de passe, phrase de passe) : `Debug` et `Display` affichent `***`.
///
/// Le contenu ne se lit que par [`Secret::exposer`], appelé uniquement au moment de
/// l'authentification SSH. La mémoire n'est **pas effacée** à la destruction (pas de `zeroize`
/// en J1 : point ouvert). Pas de `PartialEq` ni de `Hash` (pas de comparaison de secrets), pas
/// de `serde`. En J1, les secrets viennent de variables d'environnement
/// ([`Secret::depuis_env`], catalogue §6.8).
///
/// ```
/// use nos_connect::netconf_transport::Secret;
/// let s = Secret::nouveau("tres-secret".to_owned());
/// assert_eq!(format!("{s:?}"), "***");
/// assert_eq!(s.to_string(), "***");
/// ```
#[derive(Clone)]
pub struct Secret {
    _valeur: String,
}

impl Secret {
    /// Enveloppe une valeur déjà en mémoire (tests, valeurs lues ailleurs).
    ///
    /// ```
    /// use nos_connect::netconf_transport::Secret;
    /// let _s = Secret::nouveau("valeur".to_owned());
    /// ```
    pub fn nouveau(valeur: String) -> Secret {
        Secret { _valeur: valeur }
    }

    /// Lit la variable d'environnement `nom_variable`.
    ///
    /// # Erreurs
    ///
    /// `SecretAbsent { variable }` si elle est absente, vide ou non UTF-8 ; l'erreur nomme la
    /// variable, jamais une valeur.
    ///
    /// ```no_run
    /// use nos_connect::netconf_transport::Secret;
    /// # fn main() -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// let _s = Secret::depuis_env("NOS_MDP_EXEMPLE")?;
    /// # Ok(()) }
    /// ```
    pub fn depuis_env(_nom_variable: &str) -> Result<Secret, ErreurConnexion> {
        unimplemented!()
    }

    /// Valeur en clair. À n'appeler que pour authentifier ; ne jamais l'afficher, la journaliser
    /// ni la mettre dans une erreur.
    ///
    /// ```
    /// use nos_connect::netconf_transport::Secret;
    /// let s = Secret::nouveau("v".to_owned());
    /// assert_eq!(s.exposer(), "v");
    /// ```
    pub fn exposer(&self) -> &str {
        &self._valeur
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("***")
    }
}

impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("***")
    }
}

/// Moyen d'authentification auprès de l'équipement. `Debug` ne montre aucun secret.
///
/// En J1 seul `MotDePasse` est réalisé (WP118) ; `Cle` est accepté par le type mais rend
/// `Ssh { message: "authentification par clé non disponible" }` tant qu'un WP ne le réalise pas.
///
/// ```
/// use nos_connect::netconf_transport::{Authentification, Secret};
/// let a = Authentification::MotDePasse(Secret::nouveau("x".to_owned()));
/// assert!(!format!("{a:?}").contains('x'));
/// ```
#[derive(Debug, Clone)]
pub enum Authentification {
    /// Mot de passe (SSH `password`).
    MotDePasse(Secret),
    /// Clé privée lue dans un fichier.
    Cle {
        /// Chemin de la clé privée (format OpenSSH).
        chemin: PathBuf,
        /// Phrase de passe de la clé, si elle est chiffrée.
        phrase: Option<Secret>,
    },
}

/// Politique de vérification de la clé d'hôte SSH. **Il n'existe aucune option qui accepte une
/// clé inconnue sans vérification** (RFC 6242 §6, `NSO-DEVICE-HOSTKEY-03`).
///
/// ```
/// use nos_connect::netconf_transport::VerificationHote;
/// let _v = VerificationHote::Empreinte("SHA256:abc".to_owned());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationHote {
    /// Empreinte SHA-256 attendue de la clé d'hôte, au format OpenSSH :
    /// `SHA256:` suivi de 43 caractères base64 sans `=`. Une valeur vide ou mal formée est
    /// refusée **avant** toute connexion réseau (`Ssh`).
    Empreinte(String),
    /// Fichier au format `known_hosts` d'OpenSSH. Règles :
    ///
    /// - la cible est cherchée sous `[hote]:port` ; une entrée `hote` sans crochets ne vaut que
    ///   pour le port 22 et ne convient donc pas au port 830 ;
    /// - plusieurs clés pour le même hôte : **une seule** doit correspondre ;
    /// - une entrée `@revoked` qui correspond à la clé présentée : refus (`CleHoteRefusee`),
    ///   même si une autre entrée l'accepte ;
    /// - entrées d'hôte **hachées** (`|1|...`) et `@cert-authority` : refus explicite en J1,
    ///   jamais ignorées en silence (`Ssh`, dont le message dit que ce type d'entrée n'est pas
    ///   pris en charge) ;
    /// - hôte absent : `CleHoteRefusee` avec `empreinte_attendue: None` ; hôte présent avec
    ///   d'autres clés seulement : `CleHoteRefusee` avec l'empreinte d'une des clés attendues.
    ///
    /// Fichier illisible : `Io`.
    FichierConnus(PathBuf),
}

/// Délais du transport. Défauts : 10 s pour la connexion, 60 s pour une réponse (délai
/// d'**inactivité** : voir `TransportNetconf::recevoir`).
///
/// ```
/// use std::time::Duration;
/// use nos_connect::netconf_transport::DelaisTransport;
/// let d = DelaisTransport::default();
/// assert_eq!(d.connexion, Duration::from_secs(10));
/// assert_eq!(d.reponse, Duration::from_secs(60));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DelaisTransport {
    /// Délai pour établir la connexion TCP, la session SSH et ouvrir le sous-système. Au-delà :
    /// `DelaiDepasse { operation: "connexion" }`.
    pub connexion: Duration,
    /// Délai d'inactivité pendant l'attente d'un message de l'équipement (`recevoir`) : relancé à
    /// chaque octet reçu. Au-delà : `DelaiDepasse`.
    pub reponse: Duration,
}

impl Default for DelaisTransport {
    fn default() -> DelaisTransport {
        DelaisTransport {
            connexion: Duration::from_secs(10),
            reponse: Duration::from_secs(60),
        }
    }
}

/// Où et comment se connecter. `Debug` ne montre aucun secret.
///
/// ```
/// use nos_connect::netconf_transport::{Authentification, CibleSsh, Secret, VerificationHote};
/// let c = CibleSsh::nouvelle(
///     "198.51.100.7",
///     "admin",
///     Authentification::MotDePasse(Secret::nouveau("x".to_owned())),
///     VerificationHote::Empreinte("SHA256:abc".to_owned()),
/// );
/// assert_eq!(c.port, 830);
/// assert_eq!(c.adresse(), "198.51.100.7:830");
/// ```
#[derive(Debug, Clone)]
pub struct CibleSsh {
    /// Nom ou adresse de l'équipement.
    pub hote: String,
    /// Port TCP ; 830 par défaut ([`PORT_NETCONF_DEFAUT`]).
    pub port: u16,
    /// Nom d'utilisateur SSH.
    pub utilisateur: String,
    /// Authentification.
    pub authentification: Authentification,
    /// Vérification de la clé d'hôte (obligatoire).
    pub verification: VerificationHote,
}

impl CibleSsh {
    /// Cible sur le port 830.
    ///
    /// ```
    /// # use nos_connect::netconf_transport::*;
    /// let c = CibleSsh::nouvelle("h", "u", Authentification::MotDePasse(Secret::nouveau(String::new())),
    ///     VerificationHote::Empreinte("SHA256:a".to_owned()));
    /// assert_eq!(c.port, PORT_NETCONF_DEFAUT);
    /// ```
    pub fn nouvelle(
        hote: &str,
        utilisateur: &str,
        authentification: Authentification,
        verification: VerificationHote,
    ) -> CibleSsh {
        CibleSsh {
            hote: hote.to_owned(),
            port: PORT_NETCONF_DEFAUT,
            utilisateur: utilisateur.to_owned(),
            authentification,
            verification,
        }
    }

    /// `hote:port`, forme utilisée dans les erreurs (`[hote]:port` si l'hôte est une adresse
    /// IPv6).
    ///
    /// ```no_run
    /// # fn exemple(c: &nos_connect::netconf_transport::CibleSsh) -> String {
    /// c.adresse()
    /// # }
    /// ```
    pub fn adresse(&self) -> String {
        if self.hote.contains(':') {
            format!("[{}]:{}", self.hote, self.port)
        } else {
            format!("{}:{}", self.hote, self.port)
        }
    }
}

/// Flux d'une session SSH ouverte sur le sous-système `netconf` (type opaque : le type de canal
/// de `russh` ne fait pas partie du contrat).
///
/// ```no_run
/// # fn exige_flux<F: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send>() {}
/// # exige_flux::<nos_connect::netconf_transport::FluxSsh>();
/// ```
#[derive(Debug)]
pub struct FluxSsh {
    _prive: (),
}

impl AsyncRead for FluxSsh {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        unimplemented!()
    }
}

impl AsyncWrite for FluxSsh {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        unimplemented!()
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        unimplemented!()
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        unimplemented!()
    }
}

/// Transport NETCONF : envoie et reçoit des **messages entiers** (sans découpage visible).
///
/// # Comportement
///
/// - Mode initial [`ModeTrames::FinDeMessage`] (les `<hello>`). [`TransportNetconf::passer_aux_morceaux`]
///   bascule en [`ModeTrames::Morceaux`] pour les deux sens ; `ClientNetconf` l'appelle quand
///   `base:1.1` est annoncé des deux côtés (RFC 6241 §8.1).
/// - `envoyer` refuse un message vide, et en mode fin de message un message qui contient
///   `]]>]]>` (`TrameInvalide`).
/// - `recevoir` rend le prochain message complet ; il échoue (`DelaiDepasse`) si rien n'arrive
///   pendant `DelaisTransport::reponse` (délai d'inactivité). Fin du flux au milieu d'un message : `TrameInvalide` ; fin du flux entre
///   deux messages : `SessionFermee`. Après toute erreur de `recevoir` ou d'`envoyer`, le
///   transport est inutilisable (`SessionFermee`).
/// - Les erreurs de réseau et de SSH nomment l'équipement (`hote:port`, ou le nom donné par
///   [`TransportNetconf::avec_nom`]) ; aucune ne contient un secret. `envoyer` et `recevoir`
///   rendent l'erreur de fond (sans `Operation`) : c'est `ClientNetconf` qui ajoute l'équipement
///   et l'opération.
///
/// ```no_run
/// use nos_connect::netconf_transport::{DelaisTransport, TransportNetconf};
/// # async fn exemple() -> Result<(), nos_connect::erreurs::ErreurConnexion> {
/// let (client, _serveur) = tokio::io::duplex(65536);
/// let mut transport = TransportNetconf::sur_flux(client, DelaisTransport::default());
/// transport.envoyer(b"<hello/>").await?;
/// # Ok(()) }
/// ```
#[derive(Debug)]
pub struct TransportNetconf<F> {
    _flux: F,
}

impl<F> TransportNetconf<F>
where
    F: AsyncRead + AsyncWrite + Unpin + Send,
{
    /// Transport sur un flux déjà ouvert (flux en mémoire, simulateur, canal SSH déjà ouvert).
    /// Le nom de l'équipement dans les erreurs est `"flux"` tant que [`TransportNetconf::avec_nom`]
    /// n'est pas appelé.
    ///
    /// ```no_run
    /// # use nos_connect::netconf_transport::*;
    /// let (a, _b) = tokio::io::duplex(1024);
    /// let _t = TransportNetconf::sur_flux(a, DelaisTransport::default());
    /// ```
    pub fn sur_flux(_flux: F, _delais: DelaisTransport) -> TransportNetconf<F> {
        unimplemented!()
    }

    /// Donne le nom (équipement ou `hote:port`) utilisé dans les erreurs.
    ///
    /// ```no_run
    /// # use nos_connect::netconf_transport::*;
    /// # let (a, _b) = tokio::io::duplex(1024);
    /// let _t = TransportNetconf::sur_flux(a, DelaisTransport::default()).avec_nom("pe1");
    /// ```
    pub fn avec_nom(self, _nom: &str) -> TransportNetconf<F> {
        unimplemented!()
    }

    /// Règle la taille maximale d'un message reçu (voir [`DecodeurTrames::avec_limite`]).
    ///
    /// ```no_run
    /// # use nos_connect::netconf_transport::*;
    /// # let (a, _b) = tokio::io::duplex(1024);
    /// let _t = TransportNetconf::sur_flux(a, DelaisTransport::default()).avec_limite(1_048_576);
    /// ```
    pub fn avec_limite(self, _octets: usize) -> TransportNetconf<F> {
        unimplemented!()
    }

    /// Nom utilisé dans les erreurs.
    ///
    /// ```no_run
    /// # fn exemple<F: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send>(
    /// #     t: &nos_connect::netconf_transport::TransportNetconf<F>) -> &str {
    /// t.nom()
    /// # }
    /// ```
    pub fn nom(&self) -> &str {
        unimplemented!()
    }

    /// Mode de découpage courant.
    ///
    /// ```no_run
    /// # fn exemple<F: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send>(
    /// #     t: &nos_connect::netconf_transport::TransportNetconf<F>)
    /// #     -> nos_connect::netconf_transport::ModeTrames {
    /// t.mode()
    /// # }
    /// ```
    pub fn mode(&self) -> ModeTrames {
        unimplemented!()
    }

    /// Nom de l'opération NETCONF mis dans `DelaiDepasse.operation` (`hello`, `get-config`...).
    /// `ClientNetconf` le règle avant chaque échange ; sans lui la valeur est `"transport"`.
    ///
    /// ```no_run
    /// # fn exemple<F: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send>(
    /// #     t: &mut nos_connect::netconf_transport::TransportNetconf<F>) {
    /// t.operation_courante("get-config");
    /// # }
    /// ```
    pub fn operation_courante(&mut self, _operation: &str) {
        unimplemented!()
    }

    /// Délais réglés.
    ///
    /// ```no_run
    /// # fn exemple<F: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send>(
    /// #     t: &nos_connect::netconf_transport::TransportNetconf<F>)
    /// #     -> nos_connect::netconf_transport::DelaisTransport {
    /// t.delais()
    /// # }
    /// ```
    pub fn delais(&self) -> DelaisTransport {
        unimplemented!()
    }

    /// Envoie un message entier (encodé selon le mode courant, écrit d'un seul bloc puis vidé).
    ///
    /// # Erreurs
    ///
    /// `TrameInvalide` (message vide ou contenant `]]>]]>` en mode fin de message), `Reseau`,
    /// `SessionFermee`, `DelaiDepasse` (écriture bloquée pendant `DelaisTransport::reponse`, avec
    /// l'opération courante).
    ///
    /// ```no_run
    /// # async fn exemple<F: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send>(
    /// #     t: &mut nos_connect::netconf_transport::TransportNetconf<F>)
    /// #     -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// t.envoyer(b"<rpc message-id=\"1\"/>").await
    /// # }
    /// ```
    pub async fn envoyer(&mut self, _message: &[u8]) -> Result<(), ErreurConnexion> {
        unimplemented!()
    }

    /// Reçoit le prochain message complet (sans découpage).
    ///
    /// Le délai `DelaisTransport::reponse` est un délai d'**inactivité** : il est relancé à
    /// chaque lecture qui rapporte des octets, et expire quand rien n'arrive pendant cette durée.
    ///
    /// # Erreurs
    ///
    /// `DelaiDepasse` (avec l'opération courante, voir [`TransportNetconf::operation_courante`]), `TrameInvalide`, `MessageTropGrand`, `Reseau`,
    /// `SessionFermee` (voir le type).
    ///
    /// ```no_run
    /// # async fn exemple<F: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send>(
    /// #     t: &mut nos_connect::netconf_transport::TransportNetconf<F>)
    /// #     -> Result<Vec<u8>, nos_connect::erreurs::ErreurConnexion> {
    /// t.recevoir().await
    /// # }
    /// ```
    pub async fn recevoir(&mut self) -> Result<Vec<u8>, ErreurConnexion> {
        unimplemented!()
    }

    /// Passe au découpage en morceaux, dans les deux sens, à partir du prochain message.
    ///
    /// ```no_run
    /// # fn exemple<F: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send>(
    /// #     t: &mut nos_connect::netconf_transport::TransportNetconf<F>) {
    /// t.passer_aux_morceaux();
    /// # }
    /// ```
    pub fn passer_aux_morceaux(&mut self) {
        unimplemented!()
    }

    /// Ferme le canal (et la session SSH) proprement. Ne cherche pas à lire ce que l'équipement
    /// pourrait encore envoyer.
    ///
    /// ```no_run
    /// # async fn exemple<F: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send>(
    /// #     t: nos_connect::netconf_transport::TransportNetconf<F>)
    /// #     -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// t.fermer().await
    /// # }
    /// ```
    pub async fn fermer(self) -> Result<(), ErreurConnexion> {
        unimplemented!()
    }
}

impl TransportNetconf<FluxSsh> {
    /// Ouvre une session SSH et le sous-système `netconf`.
    ///
    /// # Ordre imposé
    ///
    /// 1. Validation de la cible sans réseau : empreinte attendue bien formée (`Ssh`).
    /// 2. Connexion TCP (au plus `DelaisTransport::connexion` pour l'ensemble des étapes 2 à 5 ;
    ///    `DelaiDepasse { operation: "connexion" }`) : `Reseau` avec `hote:port`.
    /// 3. Échange de clés SSH. La clé d'hôte est comparée à `verification` **avant toute
    ///    authentification** : en cas de désaccord, la connexion est coupée et l'erreur est
    ///    `CleHoteRefusee` ; aucun mot de passe n'a été envoyé (RFC 6242 §6).
    /// 4. Authentification : `AuthentificationRefusee { hote, utilisateur }`.
    /// 5. Ouverture d'un canal de session et demande du **sous-système `netconf`** (jamais un
    ///    shell, RFC 6242 §3) ; refus : `Ssh`.
    ///
    /// Toutes les erreurs de cette fonction sont enveloppées dans `ErreurConnexion::Operation`
    /// (équipement `hote:port`, opération `connexion`) ; `cause()` donne `Reseau`, `Ssh`,
    /// `CleHoteRefusee`, `AuthentificationRefusee`, `DelaiDepasse`, `Io`...
    ///
    /// Le transport rendu est en mode [`ModeTrames::FinDeMessage`]. Aucun `<hello>` n'est
    /// échangé ici (c'est `ClientNetconf::ouvrir`). Le nom du transport est `hote:port`.
    ///
    /// Aucun secret n'apparaît dans les erreurs ni dans les traces `tracing`.
    ///
    /// ```no_run
    /// use nos_connect::netconf_transport::*;
    /// # async fn exemple() -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// let cible = CibleSsh::nouvelle(
    ///     "198.51.100.7",
    ///     "admin",
    ///     Authentification::MotDePasse(Secret::depuis_env("NOS_MDP_EXEMPLE")?),
    ///     VerificationHote::FichierConnus("/etc/nos/hotes_connus".into()),
    /// );
    /// let _t = TransportNetconf::connecter_ssh(&cible, DelaisTransport::default()).await?;
    /// # Ok(()) }
    /// ```
    pub async fn connecter_ssh(
        _cible: &CibleSsh,
        _delais: DelaisTransport,
    ) -> Result<TransportNetconf<FluxSsh>, ErreurConnexion> {
        unimplemented!()
    }
}
