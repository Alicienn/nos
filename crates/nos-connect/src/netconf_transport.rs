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
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use russh::keys::{HashAlg, PublicKey, PublicKeyOrCertificate};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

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
    mode: ModeTrames,
    limite: usize,
    /// Octets reçus, pas encore analysés : `tampon[pos..]`.
    tampon: Vec<u8>,
    pos: usize,
    /// Mode fin de message : à partir de cet indice du tampon, le séparateur n'a pas été cherché.
    scan: usize,
    /// Mode fin de message : aucun octet du message en cours n'a encore été vu.
    debut_message: bool,
    /// Mode morceaux : charge des morceaux déjà reçus du message en cours.
    courant: Vec<u8>,
    etat: EtatMorceaux,
    /// `true` juste après qu'`suivant` a rendu un message, tant qu'aucun octet n'est ajouté.
    frontiere: bool,
    erreur: Option<ErreurConnexion>,
}

/// État de l'analyse en mode morceaux.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EtatMorceaux {
    /// En-tête attendu ; `premier` vaut `true` tant qu'aucun morceau du message n'est arrivé.
    Entete { premier: bool },
    /// Charge d'un morceau : octets restant à lire.
    Charge { restant: u64 },
}

/// Taille maximale d'un en-tête de morceau (`\n#` + 10 chiffres + `\n`).
const ENTETE_MAX: usize = 13;
/// Plus grande taille de morceau (RFC 6242 §4.2).
const MORCEAU_MAX: u64 = 4_294_967_295;
/// Marge (séparateurs, blancs, en-têtes) acceptée au-delà de la limite par `alimenter`.
const MARGE_TAMPON: usize = 64;
/// Taille des tranches avec lesquelles `pousser` alimente le décodeur.
const TRANCHE_POUSSER: usize = 64 * 1024;

/// Résultat de l'analyse d'un en-tête de morceau.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Entete {
    /// `\n#<taille>\n` : taille et nombre d'octets de l'en-tête.
    Morceau { taille: u64, longueur: usize },
    /// `\n##\n`.
    Fin,
}

fn trame_invalide(raison: &str) -> ErreurConnexion {
    ErreurConnexion::TrameInvalide {
        raison: raison.to_owned(),
    }
}

/// Analyse un en-tête de morceau au début de `octets`. `Ok(None)` : il manque des octets.
/// Chaque octet est validé dès qu'il est là (un octet invalide est refusé sans attendre la suite).
fn analyser_entete(octets: &[u8]) -> Result<Option<Entete>, ErreurConnexion> {
    let Some(&premier) = octets.first() else {
        return Ok(None);
    };
    if premier != b'\n' {
        return Err(trame_invalide(
            "en-tête de morceau attendu (LF initial absent)",
        ));
    }
    let Some(&diese) = octets.get(1) else {
        return Ok(None);
    };
    if diese != b'#' {
        return Err(trame_invalide("en-tête de morceau attendu (« # » absent)"));
    }
    let Some(&debut) = octets.get(2) else {
        return Ok(None);
    };
    if debut == b'#' {
        return match octets.get(3) {
            None => Ok(None),
            Some(b'\n') => Ok(Some(Entete::Fin)),
            Some(_) => Err(trame_invalide("fin de message mal formée après « ## »")),
        };
    }
    if !(b'1'..=b'9').contains(&debut) {
        return Err(trame_invalide(
            "taille de morceau invalide (chiffre 1 à 9 attendu, ni zéro initial ni taille nulle)",
        ));
    }
    let mut taille = u64::from(debut - b'0');
    for (i, &octet) in octets.iter().enumerate().skip(3) {
        match octet {
            b'\n' => {
                return Ok(Some(Entete::Morceau {
                    taille,
                    longueur: i + 1,
                }));
            }
            b'0'..=b'9' => {
                // Un nombre sans zéro initial de 11 chiffres dépasse déjà 4294967295 : la borne
                // de valeur impose aussi la borne de 10 chiffres, et `taille` ne déborde jamais.
                taille = taille * 10 + u64::from(octet - b'0');
                if taille > MORCEAU_MAX {
                    return Err(trame_invalide(
                        "taille de morceau supérieure à 4294967295 (ou de plus de 10 chiffres)",
                    ));
                }
            }
            _ => {
                return Err(trame_invalide(
                    "caractère invalide dans la taille d'un morceau",
                ));
            }
        }
    }
    Ok(None)
}

fn est_blanc(octet: u8) -> bool {
    matches!(octet, b' ' | b'\t' | b'\r' | b'\n')
}

/// Position du premier `]]>]]>` dans `octets` à partir de `depuis`.
fn chercher_separateur(octets: &[u8], depuis: usize) -> Option<usize> {
    octets
        .get(depuis..)?
        .windows(FIN_DE_MESSAGE.len())
        .position(|fenetre| fenetre == FIN_DE_MESSAGE)
        .map(|i| i + depuis)
}

impl DecodeurTrames {
    /// Décodeur dans le mode donné, avec la limite par défaut ([`LIMITE_MESSAGE_DEFAUT`]).
    ///
    /// ```no_run
    /// use nos_connect::netconf_transport::{DecodeurTrames, ModeTrames};
    /// let _d = DecodeurTrames::nouveau(ModeTrames::FinDeMessage);
    /// ```
    pub fn nouveau(mode: ModeTrames) -> DecodeurTrames {
        DecodeurTrames {
            mode,
            limite: LIMITE_MESSAGE_DEFAUT,
            tampon: Vec::new(),
            pos: 0,
            scan: 0,
            debut_message: true,
            courant: Vec::new(),
            etat: EtatMorceaux::Entete { premier: true },
            frontiere: false,
            erreur: None,
        }
    }

    /// Règle la taille maximale d'un message, en octets (`0` est refusé en pratique : tout message
    /// non vide dépasse la limite).
    ///
    /// ```no_run
    /// use nos_connect::netconf_transport::{DecodeurTrames, ModeTrames};
    /// let _d = DecodeurTrames::nouveau(ModeTrames::Morceaux).avec_limite(1_048_576);
    /// ```
    pub fn avec_limite(mut self, octets: usize) -> DecodeurTrames {
        self.limite = octets;
        self
    }

    /// Mode courant.
    ///
    /// ```no_run
    /// use nos_connect::netconf_transport::{DecodeurTrames, ModeTrames};
    /// let d = DecodeurTrames::nouveau(ModeTrames::FinDeMessage);
    /// assert_eq!(d.mode(), ModeTrames::FinDeMessage);
    /// ```
    pub fn mode(&self) -> ModeTrames {
        self.mode
    }

    /// Limite de taille d'un message, en octets.
    ///
    /// ```no_run
    /// # fn exemple(d: &nos_connect::netconf_transport::DecodeurTrames) -> usize {
    /// d.limite()
    /// # }
    /// ```
    pub fn limite(&self) -> usize {
        self.limite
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
    pub fn pousser(&mut self, octets: &[u8]) -> Result<Vec<Vec<u8>>, ErreurConnexion> {
        self.verifier_etat()?;
        let mut messages = Vec::new();
        for tranche in octets.chunks(TRANCHE_POUSSER) {
            self.ajouter(tranche);
            while let Some(message) = self.suivant()? {
                messages.push(message);
            }
        }
        Ok(messages)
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
    pub fn alimenter(&mut self, octets: &[u8]) -> Result<(), ErreurConnexion> {
        self.verifier_etat()?;
        let en_attente = self.tampon.len() - self.pos;
        if en_attente.saturating_add(octets.len()) > self.limite.saturating_add(MARGE_TAMPON) {
            return Err(self.echouer(ErreurConnexion::MessageTropGrand {
                limite: self.limite,
            }));
        }
        self.ajouter(octets);
        Ok(())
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
        self.verifier_etat()?;
        let resultat = match self.mode {
            ModeTrames::FinDeMessage => self.suivant_fin_de_message(),
            ModeTrames::Morceaux => self.suivant_morceaux(),
        };
        match resultat {
            Ok(Some(message)) => {
                self.frontiere = true;
                self.compacter();
                Ok(Some(message))
            }
            Ok(None) => {
                self.frontiere = false;
                self.compacter();
                Ok(None)
            }
            Err(erreur) => Err(self.echouer(erreur)),
        }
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
    pub fn changer_mode(&mut self, mode: ModeTrames) {
        if self.mode == mode || self.erreur.is_some() {
            return;
        }
        if self.au_milieu_d_un_message() {
            self.echouer(trame_invalide("changement de mode au milieu d'un message"));
            return;
        }
        self.mode = mode;
        self.courant.clear();
        self.etat = EtatMorceaux::Entete { premier: true };
        self.debut_message = true;
        self.scan = self.pos;
    }

    /// Nombre d'octets reçus et pas encore rendus (message incomplet).
    ///
    /// ```no_run
    /// # fn exemple(d: &nos_connect::netconf_transport::DecodeurTrames) -> usize {
    /// d.octets_en_attente()
    /// # }
    /// ```
    pub fn octets_en_attente(&self) -> usize {
        (self.tampon.len() - self.pos) + self.courant.len()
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
        self.fin_de_flux()
    }

    /// Contrôle de fin de flux, sans consommer le décodeur.
    fn fin_de_flux(&self) -> Result<(), ErreurConnexion> {
        if let Some(erreur) = &self.erreur {
            return Err(erreur.clone());
        }
        if self.au_milieu_d_un_message_strict() {
            Err(trame_invalide("flux terminé au milieu d'un message"))
        } else {
            Ok(())
        }
    }

    fn verifier_etat(&self) -> Result<(), ErreurConnexion> {
        match &self.erreur {
            Some(erreur) => Err(erreur.clone()),
            None => Ok(()),
        }
    }

    /// Passe à l'état d'erreur (définitif) et rend l'erreur.
    fn echouer(&mut self, erreur: ErreurConnexion) -> ErreurConnexion {
        self.erreur = Some(erreur.clone());
        self.tampon = Vec::new();
        self.pos = 0;
        self.courant = Vec::new();
        erreur
    }

    /// Ajoute des octets sans contrôle de taille (l'appelant borne les tranches).
    fn ajouter(&mut self, octets: &[u8]) {
        self.tampon.extend_from_slice(octets);
        self.frontiere = false;
    }

    /// Libère les octets déjà consommés quand ils sont nombreux.
    fn compacter(&mut self) {
        if self.pos == self.tampon.len() {
            self.tampon.clear();
            self.pos = 0;
            self.scan = 0;
        } else if self.pos >= 64 * 1024 && self.pos * 2 >= self.tampon.len() {
            self.tampon.drain(..self.pos);
            self.scan = self.scan.saturating_sub(self.pos);
            self.pos = 0;
        }
    }

    /// Un message est commencé (octets non blancs en attente, ou analyse entamée).
    fn au_milieu_d_un_message_strict(&self) -> bool {
        let en_attente = &self.tampon[self.pos..];
        match self.mode {
            ModeTrames::FinDeMessage => {
                !self.debut_message || !en_attente.iter().copied().all(est_blanc)
            }
            ModeTrames::Morceaux => {
                self.etat != (EtatMorceaux::Entete { premier: true })
                    || !self.courant.is_empty()
                    || !en_attente.is_empty()
            }
        }
    }

    /// Comme la version stricte, mais les octets en attente juste après un message rendu par
    /// `suivant` appartiennent au message suivant : ils seront relus dans le nouveau mode.
    fn au_milieu_d_un_message(&self) -> bool {
        if self.frontiere {
            match self.mode {
                ModeTrames::FinDeMessage => !self.debut_message,
                ModeTrames::Morceaux => {
                    self.etat != (EtatMorceaux::Entete { premier: true })
                        || !self.courant.is_empty()
                }
            }
        } else {
            self.au_milieu_d_un_message_strict()
        }
    }

    fn suivant_fin_de_message(&mut self) -> Result<Option<Vec<u8>>, ErreurConnexion> {
        if self.debut_message {
            while self.pos < self.tampon.len() && est_blanc(self.tampon[self.pos]) {
                self.pos += 1;
            }
            if self.pos == self.tampon.len() {
                return Ok(None);
            }
            self.debut_message = false;
        }
        let depuis = self.scan.max(self.pos);
        if let Some(fin) = chercher_separateur(&self.tampon, depuis) {
            let taille = fin - self.pos;
            if taille > self.limite {
                return Err(ErreurConnexion::MessageTropGrand {
                    limite: self.limite,
                });
            }
            if taille == 0 {
                return Err(trame_invalide("message vide"));
            }
            let message = self.tampon[self.pos..fin].to_vec();
            self.pos = fin + FIN_DE_MESSAGE.len();
            self.scan = self.pos;
            self.debut_message = true;
            return Ok(Some(message));
        }
        // Le séparateur peut commencer dans les derniers octets : on les réexaminera.
        let reste = FIN_DE_MESSAGE.len() - 1;
        self.scan = self.tampon.len().saturating_sub(reste).max(self.pos);
        if self.scan - self.pos > self.limite {
            return Err(ErreurConnexion::MessageTropGrand {
                limite: self.limite,
            });
        }
        Ok(None)
    }

    fn suivant_morceaux(&mut self) -> Result<Option<Vec<u8>>, ErreurConnexion> {
        loop {
            match self.etat {
                EtatMorceaux::Entete { premier } => {
                    let fin = self.tampon.len().min(self.pos + ENTETE_MAX);
                    match analyser_entete(&self.tampon[self.pos..fin])? {
                        None => return Ok(None),
                        Some(Entete::Fin) => {
                            if premier {
                                return Err(trame_invalide("fin de message sans aucun morceau"));
                            }
                            self.pos += 4;
                            self.etat = EtatMorceaux::Entete { premier: true };
                            return Ok(Some(std::mem::take(&mut self.courant)));
                        }
                        Some(Entete::Morceau { taille, longueur }) => {
                            let cumul = (self.courant.len() as u64).saturating_add(taille);
                            if cumul > self.limite as u64 {
                                return Err(ErreurConnexion::MessageTropGrand {
                                    limite: self.limite,
                                });
                            }
                            self.pos += longueur;
                            self.etat = EtatMorceaux::Charge { restant: taille };
                        }
                    }
                }
                EtatMorceaux::Charge { restant } => {
                    let disponible = (self.tampon.len() - self.pos) as u64;
                    let prise = restant.min(disponible);
                    if prise == 0 {
                        return Ok(None);
                    }
                    // `prise` <= octets disponibles : tient dans un usize.
                    let prise_octets = prise as usize;
                    self.courant
                        .extend_from_slice(&self.tampon[self.pos..self.pos + prise_octets]);
                    self.pos += prise_octets;
                    self.etat = if restant == prise {
                        EtatMorceaux::Entete { premier: false }
                    } else {
                        EtatMorceaux::Charge {
                            restant: restant - prise,
                        }
                    };
                }
            }
        }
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
pub fn encoder_trame(message: &[u8], mode: ModeTrames) -> Vec<u8> {
    match mode {
        ModeTrames::FinDeMessage => {
            let mut sortie = Vec::with_capacity(message.len() + FIN_DE_MESSAGE.len());
            sortie.extend_from_slice(message);
            sortie.extend_from_slice(FIN_DE_MESSAGE);
            sortie
        }
        ModeTrames::Morceaux => {
            let maximum = usize::try_from(MORCEAU_MAX).unwrap_or(usize::MAX);
            let mut sortie = Vec::with_capacity(message.len() + 32);
            for morceau in message.chunks(maximum) {
                sortie.extend_from_slice(format!("\n#{}\n", morceau.len()).as_bytes());
                sortie.extend_from_slice(morceau);
            }
            sortie.extend_from_slice(b"\n##\n");
            sortie
        }
    }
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
    valeur: String,
}

impl Secret {
    /// Enveloppe une valeur déjà en mémoire (tests, valeurs lues ailleurs).
    ///
    /// ```
    /// use nos_connect::netconf_transport::Secret;
    /// let _s = Secret::nouveau("valeur".to_owned());
    /// ```
    pub fn nouveau(valeur: String) -> Secret {
        Secret { valeur }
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
    pub fn depuis_env(nom_variable: &str) -> Result<Secret, ErreurConnexion> {
        match std::env::var(nom_variable) {
            Ok(valeur) if !valeur.is_empty() => Ok(Secret { valeur }),
            _ => Err(ErreurConnexion::SecretAbsent {
                variable: nom_variable.to_owned(),
            }),
        }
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
        &self.valeur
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
pub struct FluxSsh {
    canal: russh::ChannelStream<russh::client::Msg>,
    session: Option<russh::client::Handle<GestionnaireClient>>,
    deconnexion: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
    eof_envoye: bool,
}

impl fmt::Debug for FluxSsh {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FluxSsh").finish_non_exhaustive()
    }
}

impl AsyncRead for FluxSsh {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().canal).poll_read(cx, buf)
    }
}

impl AsyncWrite for FluxSsh {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().canal).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().canal).poll_flush(cx)
    }

    /// Envoie la fin de flux sur le canal puis déconnecte la session SSH. Les erreurs de cette
    /// fermeture sont ignorées : le pair a pu partir avant nous.
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if !this.eof_envoye {
            let _ignore = ready!(Pin::new(&mut this.canal).poll_shutdown(cx));
            this.eof_envoye = true;
        }
        if let Some(session) = this.session.take() {
            this.deconnexion = Some(Box::pin(async move {
                let _ignore = session
                    .disconnect(russh::Disconnect::ByApplication, "fermeture", "fr")
                    .await;
            }));
        }
        if let Some(deconnexion) = this.deconnexion.as_mut() {
            ready!(deconnexion.as_mut().poll(cx));
            this.deconnexion = None;
        }
        Poll::Ready(Ok(()))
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
    flux: F,
    decodeur: DecodeurTrames,
    nom: String,
    delais: DelaisTransport,
    operation: String,
    inutilisable: bool,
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
    pub fn sur_flux(flux: F, delais: DelaisTransport) -> TransportNetconf<F> {
        TransportNetconf {
            flux,
            decodeur: DecodeurTrames::nouveau(ModeTrames::FinDeMessage),
            nom: "flux".to_owned(),
            delais,
            operation: "transport".to_owned(),
            inutilisable: false,
        }
    }

    /// Donne le nom (équipement ou `hote:port`) utilisé dans les erreurs.
    ///
    /// ```no_run
    /// # use nos_connect::netconf_transport::*;
    /// # let (a, _b) = tokio::io::duplex(1024);
    /// let _t = TransportNetconf::sur_flux(a, DelaisTransport::default()).avec_nom("pe1");
    /// ```
    pub fn avec_nom(mut self, nom: &str) -> TransportNetconf<F> {
        self.nom = nom.to_owned();
        self
    }

    /// Règle la taille maximale d'un message reçu (voir [`DecodeurTrames::avec_limite`]).
    ///
    /// ```no_run
    /// # use nos_connect::netconf_transport::*;
    /// # let (a, _b) = tokio::io::duplex(1024);
    /// let _t = TransportNetconf::sur_flux(a, DelaisTransport::default()).avec_limite(1_048_576);
    /// ```
    pub fn avec_limite(mut self, octets: usize) -> TransportNetconf<F> {
        self.decodeur.limite = octets;
        self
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
        &self.nom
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
        self.decodeur.mode()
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
    pub fn operation_courante(&mut self, operation: &str) {
        self.operation = operation.to_owned();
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
        self.delais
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
    pub async fn envoyer(&mut self, message: &[u8]) -> Result<(), ErreurConnexion> {
        if self.inutilisable {
            return Err(ErreurConnexion::SessionFermee);
        }
        let resultat = self.ecrire_message(message).await;
        if resultat.is_err() {
            self.inutilisable = true;
        }
        resultat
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
        if self.inutilisable {
            return Err(ErreurConnexion::SessionFermee);
        }
        let resultat = self.lire_message().await;
        if resultat.is_err() {
            self.inutilisable = true;
        }
        resultat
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
        self.decodeur.changer_mode(ModeTrames::Morceaux);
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
    pub async fn fermer(mut self) -> Result<(), ErreurConnexion> {
        let duree = self.delais.reponse;
        match tokio::time::timeout(duree, self.flux.shutdown()).await {
            Err(_) => Err(ErreurConnexion::DelaiDepasse {
                operation: "fermeture".to_owned(),
                duree,
            }),
            Ok(Err(erreur)) if !fermeture_deja_faite(erreur.kind()) => {
                Err(ErreurConnexion::Reseau {
                    hote: self.nom,
                    message: erreur.to_string(),
                })
            }
            Ok(_) => Ok(()),
        }
    }

    async fn ecrire_message(&mut self, message: &[u8]) -> Result<(), ErreurConnexion> {
        if message.is_empty() {
            return Err(trame_invalide("message vide"));
        }
        let mode = self.decodeur.mode();
        if mode == ModeTrames::FinDeMessage && contient_separateur(message) {
            return Err(trame_invalide(
                "le message contient la séquence de fin de message",
            ));
        }
        let trame = encoder_trame(message, mode);
        let duree = self.delais.reponse;
        let flux = &mut self.flux;
        let ecriture = async {
            flux.write_all(&trame).await?;
            flux.flush().await
        };
        match tokio::time::timeout(duree, ecriture).await {
            Err(_) => Err(ErreurConnexion::DelaiDepasse {
                operation: self.operation.clone(),
                duree,
            }),
            Ok(Err(erreur)) => Err(ErreurConnexion::Reseau {
                hote: self.nom.clone(),
                message: erreur.to_string(),
            }),
            Ok(Ok(())) => {
                tracing::debug!(equipement = %self.nom, octets = trame.len(), "trame envoyée");
                Ok(())
            }
        }
    }

    async fn lire_message(&mut self) -> Result<Vec<u8>, ErreurConnexion> {
        let duree = self.delais.reponse;
        let mut lecture = vec![0u8; TAILLE_LECTURE];
        loop {
            if let Some(message) = self.decodeur.suivant()? {
                tracing::debug!(equipement = %self.nom, octets = message.len(), "message reçu");
                return Ok(message);
            }
            match tokio::time::timeout(duree, self.flux.read(&mut lecture)).await {
                Err(_) => {
                    return Err(ErreurConnexion::DelaiDepasse {
                        operation: self.operation.clone(),
                        duree,
                    });
                }
                Ok(Err(erreur)) => {
                    return Err(ErreurConnexion::Reseau {
                        hote: self.nom.clone(),
                        message: erreur.to_string(),
                    });
                }
                Ok(Ok(0)) => {
                    self.decodeur.fin_de_flux()?;
                    return Err(ErreurConnexion::SessionFermee);
                }
                Ok(Ok(lus)) => self.decodeur.ajouter(&lecture[..lus]),
            }
        }
    }
}

/// Taille d'une lecture sur le flux.
const TAILLE_LECTURE: usize = 16 * 1024;

fn contient_separateur(message: &[u8]) -> bool {
    chercher_separateur(message, 0).is_some()
}

/// Erreurs d'écriture qui disent seulement que le pair est déjà parti.
fn fermeture_deja_faite(genre: std::io::ErrorKind) -> bool {
    use std::io::ErrorKind;
    matches!(
        genre,
        ErrorKind::BrokenPipe
            | ErrorKind::NotConnected
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
    )
}

/// Ce que la politique de clé d'hôte a retenu pour la cible.
#[derive(Debug)]
enum Politique {
    Empreinte(String),
    Connues(Vec<EntreeConnue>),
}

/// Entrée `known_hosts` qui vise la cible.
#[derive(Debug)]
struct EntreeConnue {
    empreinte: String,
    revoquee: bool,
}

impl Politique {
    fn verifier(&self, hote: &str, cle: &PublicKey) -> Result<(), ErreurConnexion> {
        let recue = cle.fingerprint(HashAlg::Sha256).to_string();
        let refus = |attendue: Option<String>| ErreurConnexion::CleHoteRefusee {
            hote: hote.to_owned(),
            empreinte_recue: recue.clone(),
            empreinte_attendue: attendue,
        };
        match self {
            Politique::Empreinte(attendue) => {
                if *attendue == recue {
                    Ok(())
                } else {
                    Err(refus(Some(attendue.clone())))
                }
            }
            Politique::Connues(entrees) => {
                let premiere_attendue = entrees
                    .iter()
                    .find(|e| !e.revoquee)
                    .map(|e| e.empreinte.clone());
                if entrees.iter().any(|e| e.revoquee && e.empreinte == recue) {
                    return Err(refus(premiere_attendue));
                }
                if entrees.iter().any(|e| !e.revoquee && e.empreinte == recue) {
                    Ok(())
                } else {
                    Err(refus(premiere_attendue))
                }
            }
        }
    }
}

/// Une empreinte attendue est `SHA256:` suivi de 43 caractères base64 sans `=`.
fn empreinte_bien_formee(empreinte: &str) -> bool {
    match empreinte.strip_prefix("SHA256:") {
        Some(reste) => {
            reste.len() == 43
                && reste
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
        }
        None => false,
    }
}

/// Lit un fichier `known_hosts` et garde les entrées qui visent `motif` (`[hote]:port`).
/// Les entrées hachées et `@cert-authority` sont refusées, jamais ignorées.
fn lire_known_hosts(
    texte: &str,
    motif: &str,
    adresse: &str,
) -> Result<Vec<EntreeConnue>, ErreurConnexion> {
    let ssh = |message: String| ErreurConnexion::Ssh {
        hote: adresse.to_owned(),
        message,
    };
    let mut entrees = Vec::new();
    for (index, ligne) in texte.lines().enumerate() {
        let numero = index + 1;
        let ligne = ligne.trim();
        if ligne.is_empty() || ligne.starts_with('#') {
            continue;
        }
        let mut champs = ligne.split_whitespace();
        let Some(mut hotes) = champs.next() else {
            continue;
        };
        let mut revoquee = false;
        if hotes.starts_with('@') {
            match hotes {
                "@revoked" => revoquee = true,
                "@cert-authority" => {
                    return Err(ssh(format!(
                        "known_hosts ligne {numero} : les entrées @cert-authority ne sont pas prises en charge"
                    )));
                }
                autre => {
                    return Err(ssh(format!(
                        "known_hosts ligne {numero} : marqueur {autre} inconnu"
                    )));
                }
            }
            let Some(suivant) = champs.next() else {
                continue;
            };
            hotes = suivant;
        }
        if hotes.starts_with('|') {
            return Err(ssh(format!(
                "known_hosts ligne {numero} : les entrées d'hôte hachées ne sont pas prises en charge"
            )));
        }
        let (Some(type_cle), Some(base64)) = (champs.next(), champs.next()) else {
            continue;
        };
        if !hotes.split(',').any(|m| m.eq_ignore_ascii_case(motif)) {
            continue;
        }
        let cle = PublicKey::from_openssh(&format!("{type_cle} {base64}"))
            .map_err(|e| ssh(format!("known_hosts ligne {numero} : clé illisible ({e})")))?;
        entrees.push(EntreeConnue {
            empreinte: cle.fingerprint(HashAlg::Sha256).to_string(),
            revoquee,
        });
    }
    Ok(entrees)
}

/// Vérifie la politique sans réseau : forme de l'empreinte, lecture du fichier `known_hosts`.
async fn preparer_politique(cible: &CibleSsh, adresse: &str) -> Result<Politique, ErreurConnexion> {
    match &cible.verification {
        VerificationHote::Empreinte(attendue) => {
            if empreinte_bien_formee(attendue) {
                Ok(Politique::Empreinte(attendue.clone()))
            } else {
                Err(ErreurConnexion::Ssh {
                    hote: adresse.to_owned(),
                    message: "empreinte attendue mal formée (SHA256: et 43 caractères base64)"
                        .to_owned(),
                })
            }
        }
        VerificationHote::FichierConnus(chemin) => {
            let texte = lire_fichier(chemin).await?;
            let motif = format!("[{}]:{}", cible.hote, cible.port);
            lire_known_hosts(&texte, &motif, adresse).map(Politique::Connues)
        }
    }
}

async fn lire_fichier(chemin: &Path) -> Result<String, ErreurConnexion> {
    tokio::fs::read_to_string(chemin)
        .await
        .map_err(|e| ErreurConnexion::Io {
            chemin: chemin.to_path_buf(),
            message: e.to_string(),
        })
}

/// Refus de clé d'hôte noté par le gestionnaire, repris par `connecter_ssh`.
type RefusPartage = Arc<Mutex<Option<ErreurConnexion>>>;

/// Gestionnaire `russh` côté client : seule tâche, comparer la clé d'hôte à la politique.
struct GestionnaireClient {
    politique: Politique,
    adresse: String,
    refus: RefusPartage,
}

impl russh::client::Handler for GestionnaireClient {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        cle: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let verdict = match cle {
            PublicKeyOrCertificate::PublicKey { key, .. } => {
                self.politique.verifier(&self.adresse, key)
            }
            PublicKeyOrCertificate::Certificate(_) => Err(ErreurConnexion::Ssh {
                hote: self.adresse.clone(),
                message: "les certificats d'hôte ne sont pas pris en charge".to_owned(),
            }),
        };
        match verdict {
            Ok(()) => Ok(true),
            Err(erreur) => {
                if let Ok(mut refus) = self.refus.lock() {
                    *refus = Some(erreur);
                }
                Ok(false)
            }
        }
    }
}

fn refus_note(refus: &RefusPartage) -> Option<ErreurConnexion> {
    refus.lock().ok().and_then(|mut r| r.take())
}

/// Étapes 2 à 5 de `connecter_ssh` (TCP, clés, authentification, sous-système).
async fn etablir(
    cible: &CibleSsh,
    mot_de_passe: &Secret,
    politique: Politique,
    adresse: &str,
) -> Result<FluxSsh, ErreurConnexion> {
    let ssh = |e: russh::Error| ErreurConnexion::Ssh {
        hote: adresse.to_owned(),
        message: e.to_string(),
    };
    let socket = tokio::net::TcpStream::connect((cible.hote.as_str(), cible.port))
        .await
        .map_err(|e| ErreurConnexion::Reseau {
            hote: adresse.to_owned(),
            message: e.to_string(),
        })?;
    if let Err(erreur) = socket.set_nodelay(true) {
        tracing::debug!(equipement = %adresse, %erreur, "TCP_NODELAY non appliqué");
    }
    let refus: RefusPartage = Arc::new(Mutex::new(None));
    let gestionnaire = GestionnaireClient {
        politique,
        adresse: adresse.to_owned(),
        refus: refus.clone(),
    };
    let config = Arc::new(russh::client::Config::default());
    let mut session = match russh::client::connect_stream(config, socket, gestionnaire).await {
        Ok(session) => session,
        Err(erreur) => return Err(refus_note(&refus).unwrap_or_else(|| ssh(erreur))),
    };
    if let Some(erreur) = refus_note(&refus) {
        return Err(erreur);
    }
    tracing::debug!(equipement = %adresse, "clé d'hôte vérifiée");
    let authentifie = session
        .authenticate_password(cible.utilisateur.clone(), mot_de_passe.exposer().to_owned())
        .await
        .map_err(ssh)?;
    if !authentifie.success() {
        return Err(ErreurConnexion::AuthentificationRefusee {
            hote: adresse.to_owned(),
            utilisateur: cible.utilisateur.clone(),
        });
    }
    let mut canal = session.channel_open_session().await.map_err(ssh)?;
    canal
        .request_subsystem(true, "netconf")
        .await
        .map_err(ssh)?;
    loop {
        match canal.wait().await {
            Some(russh::ChannelMsg::Success) => break,
            Some(russh::ChannelMsg::Failure) => {
                return Err(ErreurConnexion::Ssh {
                    hote: adresse.to_owned(),
                    message: "le sous-système netconf a été refusé".to_owned(),
                });
            }
            Some(_) => {}
            None => {
                return Err(ErreurConnexion::Ssh {
                    hote: adresse.to_owned(),
                    message: "canal fermé avant l'ouverture du sous-système netconf".to_owned(),
                });
            }
        }
    }
    tracing::debug!(equipement = %adresse, "sous-système netconf ouvert");
    Ok(FluxSsh {
        canal: canal.into_stream(),
        session: Some(session),
        deconnexion: None,
        eof_envoye: false,
    })
}

async fn ouvrir_ssh(
    cible: &CibleSsh,
    delais: DelaisTransport,
    adresse: &str,
) -> Result<TransportNetconf<FluxSsh>, ErreurConnexion> {
    let Authentification::MotDePasse(mot_de_passe) = &cible.authentification else {
        return Err(ErreurConnexion::Ssh {
            hote: adresse.to_owned(),
            message: "authentification par clé non disponible".to_owned(),
        });
    };
    let politique = preparer_politique(cible, adresse).await?;
    let etapes = etablir(cible, mot_de_passe, politique, adresse);
    match tokio::time::timeout(delais.connexion, etapes).await {
        Ok(flux) => Ok(TransportNetconf::sur_flux(flux?, delais).avec_nom(adresse)),
        Err(_) => Err(ErreurConnexion::DelaiDepasse {
            operation: "connexion".to_owned(),
            duree: delais.connexion,
        }),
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
        cible: &CibleSsh,
        delais: DelaisTransport,
    ) -> Result<TransportNetconf<FluxSsh>, ErreurConnexion> {
        let adresse = cible.adresse();
        ouvrir_ssh(cible, delais, &adresse)
            .await
            .map_err(|source| ErreurConnexion::Operation {
                equipement: adresse.clone(),
                operation: "connexion".to_owned(),
                source: Box::new(source),
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cle_de_test() -> Option<PublicKey> {
        use russh::keys::PrivateKey;
        use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};
        PrivateKey::new(
            KeypairData::Ed25519(Ed25519Keypair::from_seed(&[7u8; 32])),
            "",
        )
        .ok()
        .map(|k| k.public_key().clone())
    }

    fn delais_courts() -> DelaisTransport {
        DelaisTransport {
            connexion: Duration::from_secs(2),
            reponse: Duration::from_millis(400),
        }
    }

    // exigence: RFC6242-4.2-MUST-1
    #[test]
    fn entete_toutes_longueurs_de_1_a_10_chiffres() {
        for chiffres in 1..=10usize {
            let nombre = "1".repeat(chiffres);
            let entete = format!("\n#{nombre}\n");
            let attendu = Entete::Morceau {
                taille: nombre.parse::<u64>().unwrap_or(0),
                longueur: chiffres + 3,
            };
            assert_eq!(analyser_entete(entete.as_bytes()), Ok(Some(attendu)));
            // Avec un zéro initial : toujours refusé.
            let avec_zero = format!("\n#0{nombre}\n");
            assert!(
                matches!(
                    analyser_entete(avec_zero.as_bytes()),
                    Err(ErreurConnexion::TrameInvalide { .. })
                ),
                "zéro initial accepté pour {chiffres} chiffres"
            );
        }
    }

    // exigence: RFC6242-4.2-MUST-1
    #[test]
    fn entete_bornes_et_prefixes() {
        assert_eq!(
            analyser_entete(b"\n#4294967295\n"),
            Ok(Some(Entete::Morceau {
                taille: 4_294_967_295,
                longueur: 13
            }))
        );
        assert!(analyser_entete(b"\n#4294967296\n").is_err());
        assert!(analyser_entete(b"\n#99999999999\n").is_err());
        assert!(analyser_entete(b"\n#0\n").is_err());
        assert_eq!(analyser_entete(b"\n##\n"), Ok(Some(Entete::Fin)));
        assert!(analyser_entete(b"\n##x").is_err());
        // Tout préfixe d'un en-tête valide demande la suite sans erreur.
        let valide = b"\n#1234\n";
        for coupe in 0..valide.len() {
            assert_eq!(analyser_entete(&valide[..coupe]), Ok(None), "coupe {coupe}");
        }
        assert!(analyser_entete(b"x").is_err());
        assert!(analyser_entete(b"\nx").is_err());
    }

    // exigence: RFC6242-4.3-MUST-1
    #[test]
    fn separateur_chevauchant_chaque_coupure() {
        for flux in [&b"x]]>]]>"[..], &b"]]>]x]]>]]>"[..], &b"a]]>]]]>]]>"[..]] {
            let attendu: Vec<u8> = flux[..flux.len() - 6].to_vec();
            for coupure in 0..=flux.len() {
                let mut decodeur = DecodeurTrames::nouveau(ModeTrames::FinDeMessage);
                let mut messages = Vec::new();
                for tranche in [&flux[..coupure], &flux[coupure..]] {
                    messages.extend(decodeur.pousser(tranche).unwrap_or_default());
                }
                assert_eq!(messages, vec![attendu.clone()], "coupure {coupure}");
            }
        }
        assert_eq!(chercher_separateur(b"ab]]>]]>", 0), Some(2));
        assert_eq!(chercher_separateur(b"ab]]>]]>", 3), None);
        assert_eq!(chercher_separateur(b"ab", 9), None);
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn secret_masque_dans_debug_et_display() {
        let secret = Secret::nouveau("motdepasse-visible".to_owned());
        assert_eq!(format!("{secret:?}"), "***");
        assert_eq!(format!("{secret}"), "***");
        assert_eq!(secret.exposer(), "motdepasse-visible");
        let auth = Authentification::MotDePasse(secret);
        assert!(!format!("{auth:?}").contains("motdepasse-visible"));
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn encodeur_messages_vides_et_simples() {
        assert_eq!(encoder_trame(b"", ModeTrames::Morceaux), b"\n##\n".to_vec());
        assert_eq!(
            encoder_trame(b"", ModeTrames::FinDeMessage),
            b"]]>]]>".to_vec()
        );
        assert_eq!(
            encoder_trame(b"abc", ModeTrames::Morceaux),
            b"\n#3\nabc\n##\n".to_vec()
        );
    }

    // exigence: RFC6242-4.2-MUST-2
    #[test]
    fn limite_par_defaut_et_alimenter_apres_consommation() {
        assert_eq!(LIMITE_MESSAGE_DEFAUT, 268_435_456);
        assert_eq!(
            DecodeurTrames::nouveau(ModeTrames::Morceaux).limite(),
            268_435_456
        );
        // Les octets déjà consommés ne comptent pas dans la borne limite + 64.
        let mut decodeur = DecodeurTrames::nouveau(ModeTrames::FinDeMessage).avec_limite(10);
        assert!(decodeur.alimenter(b"<a/>]]>]]>xxxx").is_ok());
        assert_eq!(decodeur.suivant(), Ok(Some(b"<a/>".to_vec())));
        assert!(decodeur.alimenter(&[b'a'; 70]).is_ok());
    }

    // exigence: RFC6242-4.2-MUST-2
    #[test]
    fn alimenter_borne_le_tampon() {
        let mut decodeur = DecodeurTrames::nouveau(ModeTrames::FinDeMessage).avec_limite(10);
        assert!(decodeur.alimenter(&[b'a'; 74]).is_ok());
        let mut autre = DecodeurTrames::nouveau(ModeTrames::FinDeMessage).avec_limite(10);
        let refus = autre.alimenter(&[b'a'; 75]);
        assert!(matches!(
            refus,
            Err(ErreurConnexion::MessageTropGrand { limite: 10 })
        ));
        // Le décodeur reste en erreur.
        assert!(matches!(
            autre.suivant(),
            Err(ErreurConnexion::MessageTropGrand { limite: 10 })
        ));
    }

    // exigence: RFC6242-4.2-MUST-1
    #[test]
    fn terminer_et_octets_en_attente() {
        let mut decodeur = DecodeurTrames::nouveau(ModeTrames::FinDeMessage);
        assert_eq!(decodeur.octets_en_attente(), 0);
        assert!(decodeur.pousser(b"<a/>]]>]]>\r\n").is_ok());
        assert!(decodeur.clone().terminer().is_ok());
        assert!(decodeur.pousser(b"<b").is_ok());
        assert_eq!(decodeur.octets_en_attente(), 2);
        assert!(matches!(
            decodeur.terminer(),
            Err(ErreurConnexion::TrameInvalide { .. })
        ));

        let mut morceaux = DecodeurTrames::nouveau(ModeTrames::Morceaux);
        assert!(morceaux.pousser(b"\n#2\nab\n").is_ok());
        assert!(matches!(
            morceaux.terminer(),
            Err(ErreurConnexion::TrameInvalide { .. })
        ));
        let mut complet = DecodeurTrames::nouveau(ModeTrames::Morceaux);
        assert_eq!(complet.pousser(b"\n#2\nab\n##\n"), Ok(vec![b"ab".to_vec()]));
        assert!(complet.terminer().is_ok());
    }

    // exigence: RFC6241-8.1-MUST-5
    #[test]
    fn changer_mode_sans_effet_et_retour_en_fin_de_message() {
        let mut decodeur = DecodeurTrames::nouveau(ModeTrames::Morceaux);
        decodeur.changer_mode(ModeTrames::Morceaux);
        assert_eq!(decodeur.mode(), ModeTrames::Morceaux);
        assert_eq!(decodeur.pousser(b"\n#1\na\n##\n"), Ok(vec![b"a".to_vec()]));
        decodeur.changer_mode(ModeTrames::FinDeMessage);
        assert_eq!(decodeur.mode(), ModeTrames::FinDeMessage);
        assert_eq!(decodeur.pousser(b"<b/>]]>]]>"), Ok(vec![b"<b/>".to_vec()]));
        // Au milieu d'un morceau : refusé.
        let mut milieu = DecodeurTrames::nouveau(ModeTrames::Morceaux);
        assert!(milieu.pousser(b"\n#5\nab").is_ok());
        milieu.changer_mode(ModeTrames::FinDeMessage);
        assert!(matches!(
            milieu.suivant(),
            Err(ErreurConnexion::TrameInvalide { .. })
        ));
    }

    // exigence: RFC6242-6-MUST-1
    #[test]
    fn empreinte_attendue_forme() {
        assert!(empreinte_bien_formee(
            "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        ));
        assert!(empreinte_bien_formee(
            "SHA256:aB+/0AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        ));
        assert!(!empreinte_bien_formee(""));
        assert!(!empreinte_bien_formee("SHA256:abc"));
        assert!(!empreinte_bien_formee(
            "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        ));
        assert!(!empreinte_bien_formee(
            "MD5:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        ));
        assert!(!empreinte_bien_formee(
            "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA-"
        ));
    }

    // exigence: NSO-DEVICE-HOSTKEY-03
    #[test]
    fn known_hosts_regles() {
        let Some(cle) = cle_de_test() else {
            panic!("clé de test non construite");
        };
        let openssh = cle.to_openssh().unwrap_or_default();
        let empreinte = cle.fingerprint(HashAlg::Sha256).to_string();
        let motif = "[198.51.100.7]:830";

        // Entrée avec port : retenue ; entrée sans crochets (port 22) : ignorée.
        let texte = format!(
            "# commentaire\n\n[198.51.100.7]:830,autre {openssh}\n198.51.100.7 {openssh}\n[198.51.100.8]:830 {openssh}\n"
        );
        let entrees = lire_known_hosts(&texte, motif, "h").unwrap_or_default();
        assert_eq!(entrees.len(), 1);
        assert_eq!(entrees[0].empreinte, empreinte);
        assert!(!entrees[0].revoquee);

        // @revoked : retenue, marquée.
        let revoque = lire_known_hosts(&format!("@revoked {motif} {openssh}\n"), motif, "h");
        assert!(matches!(revoque, Ok(ref e) if e.len() == 1 && e[0].revoquee));

        // Hachée et @cert-authority : refus explicite.
        let hachee = lire_known_hosts(&format!("|1|aaaa|bbbb {openssh}\n"), motif, "h");
        assert!(
            matches!(hachee, Err(ErreurConnexion::Ssh { ref message, .. })
            if message.contains("hachées"))
        );
        let autorite =
            lire_known_hosts(&format!("@cert-authority {motif} {openssh}\n"), motif, "h");
        assert!(
            matches!(autorite, Err(ErreurConnexion::Ssh { ref message, .. })
            if message.contains("cert-authority"))
        );
        let inconnu = lire_known_hosts(&format!("@autre {motif} {openssh}\n"), motif, "h");
        assert!(matches!(inconnu, Err(ErreurConnexion::Ssh { .. })));

        // Clé illisible sur une entrée qui vise la cible : erreur ; ailleurs : ignorée.
        let illisible = lire_known_hosts(&format!("{motif} ssh-ed25519 !!!\n"), motif, "h");
        assert!(matches!(illisible, Err(ErreurConnexion::Ssh { .. })));
        let ailleurs = lire_known_hosts("[autre]:830 ssh-ed25519 !!!\n", motif, "h");
        assert!(matches!(ailleurs, Ok(ref e) if e.is_empty()));
        // Casse du nom d'hôte ignorée.
        let casse = lire_known_hosts(
            &format!("[HOTE.EXEMPLE]:830 {openssh}\n"),
            "[hote.exemple]:830",
            "h",
        );
        assert!(matches!(casse, Ok(ref e) if e.len() == 1));
    }

    // exigence: RFC6242-6-MUST-1
    #[test]
    fn politique_compare_les_empreintes() {
        let Some(cle) = cle_de_test() else {
            panic!("clé de test non construite");
        };
        let empreinte = cle.fingerprint(HashAlg::Sha256).to_string();
        let autre = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned();

        assert!(
            Politique::Empreinte(empreinte.clone())
                .verifier("h", &cle)
                .is_ok()
        );
        let refus = Politique::Empreinte(autre.clone()).verifier("h:830", &cle);
        assert!(
            matches!(refus, Err(ErreurConnexion::CleHoteRefusee { ref hote, ref empreinte_recue, ref empreinte_attendue })
            if hote == "h:830" && *empreinte_recue == empreinte && empreinte_attendue.as_deref() == Some(autre.as_str()))
        );

        let entree = |e: &str, revoquee| EntreeConnue {
            empreinte: e.to_owned(),
            revoquee,
        };
        // Une seule clé sur plusieurs doit correspondre.
        let plusieurs = Politique::Connues(vec![entree(&autre, false), entree(&empreinte, false)]);
        assert!(plusieurs.verifier("h", &cle).is_ok());
        // Révoquée : refus même si une autre entrée l'accepte.
        let revoquee =
            Politique::Connues(vec![entree(&empreinte, false), entree(&empreinte, true)]);
        assert!(matches!(
            revoquee.verifier("h", &cle),
            Err(ErreurConnexion::CleHoteRefusee { .. })
        ));
        // Hôte absent : pas d'empreinte attendue.
        let absent = Politique::Connues(Vec::new());
        assert!(matches!(
            absent.verifier("h", &cle),
            Err(ErreurConnexion::CleHoteRefusee {
                empreinte_attendue: None,
                ..
            })
        ));
        // Autres clés seulement : l'empreinte d'une des clés attendues.
        let autres = Politique::Connues(vec![entree(&autre, false)]);
        assert!(matches!(
            autres.verifier("h", &cle),
            Err(ErreurConnexion::CleHoteRefusee { empreinte_attendue: Some(ref a), .. }) if *a == autre
        ));
    }

    // exigence: RFC6242-6-MUST-1
    #[tokio::test]
    async fn cible_invalide_refusee_avant_le_reseau() {
        let mut cible = CibleSsh::nouvelle(
            "127.0.0.1",
            "u",
            Authentification::MotDePasse(Secret::nouveau("x".to_owned())),
            VerificationHote::Empreinte("vide".to_owned()),
        );
        // Port fermé : si le réseau était tenté, l'erreur serait `Reseau`.
        cible.port = 1;
        let mal_formee = TransportNetconf::connecter_ssh(&cible, delais_courts()).await;
        assert!(matches!(
            mal_formee.err().as_ref().map(ErreurConnexion::cause),
            Some(ErreurConnexion::Ssh { message, .. }) if message.contains("mal formée")
        ));
        cible.verification = VerificationHote::FichierConnus("/nos-inexistant/known_hosts".into());
        let illisible = TransportNetconf::connecter_ssh(&cible, delais_courts()).await;
        assert!(matches!(
            illisible.err().as_ref().map(ErreurConnexion::cause),
            Some(ErreurConnexion::Io { .. })
        ));
        cible.verification = VerificationHote::Empreinte(
            "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
        );
        cible.authentification = Authentification::Cle {
            chemin: "/nos-inexistant/cle".into(),
            phrase: None,
        };
        let par_cle = TransportNetconf::connecter_ssh(&cible, delais_courts()).await;
        let erreur = par_cle.err();
        assert!(matches!(
            erreur.as_ref().map(ErreurConnexion::cause),
            Some(ErreurConnexion::Ssh { message, .. }) if message.contains("clé non disponible")
        ));
        assert!(matches!(
            erreur,
            Some(ErreurConnexion::Operation { ref operation, .. }) if operation == "connexion"
        ));
    }

    // exigence: RFC6242-4.3-MUST-1
    #[tokio::test]
    async fn envoyer_refuse_message_vide_et_separateur() {
        let (client, _pair) = tokio::io::duplex(1024);
        let mut transport = TransportNetconf::sur_flux(client, delais_courts());
        assert!(matches!(
            transport.envoyer(b"").await,
            Err(ErreurConnexion::TrameInvalide { .. })
        ));
        assert!(matches!(
            transport.envoyer(b"<a/>").await,
            Err(ErreurConnexion::SessionFermee)
        ));
        let (client, _pair) = tokio::io::duplex(1024);
        let mut transport = TransportNetconf::sur_flux(client, delais_courts());
        assert!(matches!(
            transport.envoyer(b"<a>]]>]]></a>").await,
            Err(ErreurConnexion::TrameInvalide { .. })
        ));
        // En mode morceaux, le séparateur est une donnée comme une autre.
        let (client, _pair) = tokio::io::duplex(1024);
        let mut transport = TransportNetconf::sur_flux(client, delais_courts());
        transport.passer_aux_morceaux();
        assert!(transport.envoyer(b"<a>]]>]]></a>").await.is_ok());
    }

    // exigence: RFC6242-4.2-MUST-1
    #[tokio::test]
    async fn recevoir_fin_de_flux() {
        // Entre deux messages : session fermée.
        let (client, mut pair) = tokio::io::duplex(1024);
        let mut transport = TransportNetconf::sur_flux(client, delais_courts());
        assert!(pair.write_all(b"<a/>]]>]]>").await.is_ok());
        drop(pair);
        assert_eq!(transport.recevoir().await, Ok(b"<a/>".to_vec()));
        assert_eq!(
            transport.recevoir().await,
            Err(ErreurConnexion::SessionFermee)
        );
        // Au milieu d'un message : trame invalide.
        let (client, mut pair) = tokio::io::duplex(1024);
        let mut transport = TransportNetconf::sur_flux(client, delais_courts());
        assert!(pair.write_all(b"<a/").await.is_ok());
        drop(pair);
        assert!(matches!(
            transport.recevoir().await,
            Err(ErreurConnexion::TrameInvalide { .. })
        ));
    }

    // exigence: RFC6241-8.1-MUST-1
    #[tokio::test]
    async fn delai_d_inactivite_relance_a_chaque_octet() {
        let (client, mut pair) = tokio::io::duplex(1024);
        let mut transport = TransportNetconf::sur_flux(client, delais_courts());
        let ecrivain = tokio::spawn(async move {
            // Au total plus long que le délai (400 ms), mais jamais 400 ms sans octet.
            for morceau in [&b"<a"[..], b"/>", b"]]>", b"]]>"] {
                tokio::time::sleep(Duration::from_millis(200)).await;
                let _ = pair.write_all(morceau).await;
            }
            pair
        });
        assert_eq!(transport.recevoir().await, Ok(b"<a/>".to_vec()));
        let _pair = ecrivain.await;
        // Rien n'arrive plus : le délai expire avec l'opération courante.
        transport.operation_courante("get-config");
        assert!(matches!(
            transport.recevoir().await,
            Err(ErreurConnexion::DelaiDepasse { ref operation, duree })
                if operation == "get-config" && duree == Duration::from_millis(400)
        ));
    }

    // exigence: BRIEF-SEC-1
    #[tokio::test]
    async fn erreur_reseau_nomme_l_equipement() {
        let (client, pair) = tokio::io::duplex(1024);
        drop(pair);
        let mut transport = TransportNetconf::sur_flux(client, delais_courts()).avec_nom("pe1");
        assert_eq!(transport.nom(), "pe1");
        assert_eq!(transport.delais(), delais_courts());
        let envoi = transport.envoyer(b"<a/>").await;
        assert!(matches!(envoi, Err(ErreurConnexion::Reseau { ref hote, .. }) if hote == "pe1"));
        assert!(transport.fermer().await.is_ok());
    }
}
