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
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, UNIX_EPOCH};

use quick_xml::{Reader, events::Event};
use russh::server::{Auth, Msg, Server as _, Session as SessionSsh};
use russh::{Channel, ChannelId};

pub use crate::tls::InfoSession;

use crate::erreurs::{ErreurNord, EtiquetteErreur, TypeErreur};
use crate::tls::{Authentificateur, Identite, LimitesPortes, Porte, RegistreSessions};

fn erreur_xml(etiquette: EtiquetteErreur, message: &str) -> ErreurNord {
    ErreurNord::Protocole {
        type_erreur: TypeErreur::Rpc,
        etiquette,
        chemin: None,
        message: message.to_owned(),
        app_tag: None,
        info: Vec::new(),
    }
}

fn echapper_xml(texte: &str) -> String {
    texte
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn analyser_document(octets: &[u8], racine_attendue: &str) -> Result<(), ErreurNord> {
    let texte = std::str::from_utf8(octets).map_err(|_| {
        erreur_xml(
            EtiquetteErreur::MalformedMessage,
            "le message NETCONF n'est pas en UTF-8 valide",
        )
    })?;
    let mut lecteur = Reader::from_str(texte);
    lecteur.config_mut().check_end_names = true;
    let mut pile: Vec<String> = Vec::new();
    let mut racine_vue = false;
    let mut racine_fermee = false;
    loop {
        match lecteur.read_event() {
            Ok(Event::DocType(_)) => {
                return Err(erreur_xml(
                    EtiquetteErreur::MalformedMessage,
                    "les déclarations DOCTYPE ne sont pas admises",
                ));
            }
            Ok(Event::Start(e)) => {
                if pile.is_empty() {
                    if racine_vue || racine_fermee {
                        return Err(erreur_xml(
                            EtiquetteErreur::MalformedMessage,
                            "le document XML contient plusieurs racines",
                        ));
                    }
                    if e.local_name().as_ref() != racine_attendue {
                        return Err(erreur_xml(
                            EtiquetteErreur::UnknownElement,
                            "élément racine NETCONF inattendu",
                        ));
                    }
                    racine_vue = true;
                }
                if pile.len() >= 1024 {
                    return Err(erreur_xml(
                        EtiquetteErreur::MalformedMessage,
                        "profondeur XML supérieure à la limite",
                    ));
                }
                pile.push(e.name().as_ref().to_owned());
            }
            Ok(Event::Empty(e)) => {
                if pile.is_empty() {
                    if racine_vue || racine_fermee {
                        return Err(erreur_xml(
                            EtiquetteErreur::MalformedMessage,
                            "le document XML contient plusieurs racines",
                        ));
                    }
                    if e.local_name().as_ref() != racine_attendue {
                        return Err(erreur_xml(
                            EtiquetteErreur::UnknownElement,
                            "élément racine NETCONF inattendu",
                        ));
                    }
                    racine_vue = true;
                    racine_fermee = true;
                }
            }
            Ok(Event::End(e)) => {
                if pile.pop().as_deref() != Some(e.name().as_ref()) {
                    return Err(erreur_xml(
                        EtiquetteErreur::MalformedMessage,
                        "balises XML incompatibles",
                    ));
                }
                if pile.is_empty() {
                    racine_fermee = true;
                }
            }
            Ok(Event::Eof) => break,
            Err(_) => {
                return Err(erreur_xml(
                    EtiquetteErreur::MalformedMessage,
                    "le message NETCONF contient un XML mal formé",
                ));
            }
            _ => {}
        }
    }
    if !racine_vue || !racine_fermee || !pile.is_empty() {
        return Err(erreur_xml(
            EtiquetteErreur::MalformedMessage,
            "le message NETCONF est incomplet",
        ));
    }
    Ok(())
}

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
pub fn construire_hello_serveur(capacites: &[String], id_session: u32) -> String {
    let mut xml =
        String::from("<hello xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><capabilities>");
    for capacite in capacites {
        xml.push_str("<capability>");
        xml.push_str(&echapper_xml(capacite));
        xml.push_str("</capability>");
    }
    xml.push_str(&format!(
        "</capabilities><session-id>{id_session}</session-id></hello>"
    ));
    xml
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
pub fn analyser_hello(octets: &[u8]) -> Result<Hello, ErreurNord> {
    analyser_document(octets, "hello")?;
    let texte = std::str::from_utf8(octets).map_err(|_| {
        erreur_xml(
            EtiquetteErreur::MalformedMessage,
            "le hello n'est pas en UTF-8 valide",
        )
    })?;
    let mut lecteur = Reader::from_str(texte);
    lecteur.config_mut().trim_text(true);
    let mut profondeur = 0usize;
    let mut capacites = Vec::new();
    let mut id_session = None;
    let mut id_session_vu = false;
    let mut dans_capacite = false;
    let mut dans_id = false;
    loop {
        match lecteur.read_event() {
            Ok(Event::Start(e)) => {
                profondeur += 1;
                match e.local_name().as_ref() {
                    "capability" => dans_capacite = true,
                    "session-id" => {
                        dans_id = true;
                        id_session_vu = true;
                    }
                    _ => {}
                }
            }
            Ok(Event::Text(e)) => {
                let texte = e.as_ref().to_owned();
                if dans_capacite {
                    capacites.push(texte.clone());
                }
                if dans_id {
                    id_session = texte.parse::<u32>().ok();
                }
            }
            Ok(Event::End(e)) => {
                match e.local_name().as_ref() {
                    "capability" => dans_capacite = false,
                    "session-id" => dans_id = false,
                    _ => {}
                }
                profondeur = profondeur.saturating_sub(1);
            }
            Ok(Event::Eof) => break,
            Err(_) => {
                return Err(erreur_xml(
                    EtiquetteErreur::MalformedMessage,
                    "hello XML mal formé",
                ));
            }
            _ => {}
        }
    }
    if id_session_vu {
        return Err(erreur_xml(
            EtiquetteErreur::MalformedMessage,
            "un hello client ne doit pas contenir session-id",
        ));
    }
    if profondeur != 0 {
        return Err(erreur_xml(
            EtiquetteErreur::MalformedMessage,
            "hello XML incomplet",
        ));
    }
    if !capacites
        .iter()
        .any(|c| c == "urn:ietf:params:netconf:base:1.0" || c == "urn:ietf:params:netconf:base:1.1")
    {
        return Err(erreur_xml(
            EtiquetteErreur::MalformedMessage,
            "le hello n'annonce aucune version de base NETCONF",
        ));
    }
    Ok(Hello {
        capacites,
        id_session,
    })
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
pub fn version_negociee(client: &Hello, serveur: &[String]) -> VersionBase {
    let base11 = "urn:ietf:params:netconf:base:1.1";
    if client.annonce(base11) && serveur.iter().any(|c| c == base11) {
        VersionBase::V1_1
    } else {
        VersionBase::V1_0
    }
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
    message: Vec<u8>,
    position: usize,
    taille_attendue: Option<usize>,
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
            message: Vec::new(),
            position: 0,
            taille_attendue: None,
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
        self.position = 0;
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
    pub fn alimenter(&mut self, octets: &[u8]) -> Result<Vec<Vec<u8>>, ErreurNord> {
        let pas = self.taille_max.saturating_add(32).clamp(1, 8192);
        let mut messages = Vec::new();
        for partie in octets.chunks(pas) {
            messages.extend(self.alimenter_bloc(partie)?);
        }
        Ok(messages)
    }

    fn alimenter_bloc(&mut self, octets: &[u8]) -> Result<Vec<Vec<u8>>, ErreurNord> {
        let borne_tampon = self.taille_max.saturating_add(32);
        if octets.len() > borne_tampon.saturating_sub(self.tampon.len()) {
            return Err(erreur_xml(
                EtiquetteErreur::TooBig,
                "le tampon de trames NETCONF dépasse sa limite",
            ));
        }
        self.tampon.extend_from_slice(octets);
        let mut messages = Vec::new();
        match self.version {
            VersionBase::V1_0 => loop {
                let debut = self.position.saturating_sub(5);
                let Some(rel) = self
                    .tampon
                    .get(debut..)
                    .and_then(|s| s.windows(6).position(|w| w == b"]]>]]>"))
                else {
                    self.position = self.tampon.len();
                    if self.tampon.len() > self.taille_max.saturating_add(5) {
                        return Err(erreur_xml(
                            EtiquetteErreur::TooBig,
                            "message NETCONF supérieur à la taille autorisée",
                        ));
                    }
                    break;
                };
                let fin = debut + rel;
                if fin > self.taille_max {
                    return Err(erreur_xml(
                        EtiquetteErreur::TooBig,
                        "message NETCONF supérieur à la taille autorisée",
                    ));
                }
                messages.push(self.tampon.drain(..fin).collect());
                self.tampon.drain(..6);
                self.position = 0;
            },
            VersionBase::V1_1 => loop {
                if let Some(n) = self.taille_attendue {
                    let fin = self.position.saturating_add(n);
                    if self.tampon.len() < fin.saturating_add(1) {
                        break;
                    }
                    if self.tampon.get(fin) != Some(&b'\n') {
                        return Err(erreur_xml(
                            EtiquetteErreur::MalformedMessage,
                            "terminaison de morceau NETCONF invalide",
                        ));
                    }
                    if self
                        .message
                        .len()
                        .checked_add(n)
                        .is_none_or(|total| total > self.taille_max)
                    {
                        return Err(erreur_xml(
                            EtiquetteErreur::TooBig,
                            "message NETCONF supérieur à la taille autorisée",
                        ));
                    }
                    self.message
                        .extend_from_slice(&self.tampon[self.position..fin]);
                    self.tampon.drain(..fin);
                    self.position = 0;
                    self.taille_attendue = None;
                    continue;
                }
                if self.tampon.len() < self.position.saturating_add(3) {
                    break;
                }
                if self.tampon.get(self.position..self.position + 2) != Some(b"\n#") {
                    return Err(erreur_xml(
                        EtiquetteErreur::MalformedMessage,
                        "en-tête de morceau NETCONF invalide",
                    ));
                }
                let debut_n = self.position + 2;
                let Some(rel_fin) = self.tampon[debut_n..].iter().position(|b| *b == b'\n') else {
                    let partiel = &self.tampon[debut_n..];
                    if partiel.len() > 10
                        || partiel.iter().any(|b| !b.is_ascii_digit() && *b != b'#')
                        || partiel.iter().filter(|b| **b == b'#').count() > 1
                    {
                        return Err(erreur_xml(
                            EtiquetteErreur::MalformedMessage,
                            "taille de morceau NETCONF invalide",
                        ));
                    }
                    break;
                };
                let fin_n = debut_n + rel_fin;
                let nombre = &self.tampon[debut_n..fin_n];
                if nombre == b"#" {
                    messages.push(std::mem::take(&mut self.message));
                    self.tampon.drain(..fin_n + 1);
                    self.position = 0;
                    continue;
                }
                if nombre.is_empty()
                    || nombre.len() > 10
                    || (nombre.len() > 1 && nombre[0] == b'0')
                    || !nombre.iter().all(u8::is_ascii_digit)
                {
                    return Err(erreur_xml(
                        EtiquetteErreur::MalformedMessage,
                        "taille de morceau NETCONF invalide",
                    ));
                }
                let n = std::str::from_utf8(nombre)
                    .ok()
                    .and_then(|s| s.parse::<u64>().ok())
                    .filter(|n| *n > 0 && *n <= u32::MAX as u64)
                    .ok_or_else(|| {
                        erreur_xml(
                            EtiquetteErreur::MalformedMessage,
                            "taille de morceau NETCONF hors limites",
                        )
                    })? as usize;
                if self
                    .message
                    .len()
                    .checked_add(n)
                    .is_none_or(|total| total > self.taille_max)
                {
                    return Err(erreur_xml(
                        EtiquetteErreur::TooBig,
                        "message NETCONF supérieur à la taille autorisée",
                    ));
                }
                self.position = fin_n + 1;
                self.taille_attendue = Some(n);
            },
        }
        Ok(messages)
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
    let mut sortie = Vec::with_capacity(message.len().saturating_add(16));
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
    tache: tokio::task::JoinHandle<std::io::Result<()>>,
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
        self.tache.abort();
        let _ = self.tache.await;
    }
}

struct ServeurInterne {
    auth: Arc<dyn Authentificateur>,
    mode: ModeSsh,
    registre: Arc<RegistreSessions>,
    limites: LimitesPortes,
    cles_utilisateur: Vec<String>,
}

#[derive(Clone)]
enum ModeSsh {
    Netconf(Arc<dyn TraitementRpc>),
    Cli(Arc<dyn FabriqueSessionCli>),
}

impl russh::server::Server for ServeurInterne {
    type Handler = SessionSshNetconf;

    fn new_client(&mut self, adresse: Option<SocketAddr>) -> Self::Handler {
        SessionSshNetconf {
            auth: self.auth.clone(),
            traitement: match &self.mode {
                ModeSsh::Netconf(t) => Some(t.clone()),
                ModeSsh::Cli(_) => None,
            },
            fabrique_cli: match &self.mode {
                ModeSsh::Cli(f) => Some(f.clone()),
                ModeSsh::Netconf(_) => None,
            },
            registre: self.registre.clone(),
            limites: self.limites.clone(),
            cles_utilisateur: self.cles_utilisateur.clone(),
            adresse: adresse
                .map(|a| a.ip())
                .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
            identite: None,
            session: None,
            session_cli: None,
            canal: None,
            hello_tampon: Vec::new(),
            activite: None,
            fermeture: Arc::new(AtomicBool::new(false)),
            terminal: ParametresTerminal::par_defaut(),
            lecteur: Some(LecteurTrames::nouveau(
                VersionBase::V1_0,
                self.limites.taille_message_max,
            )),
            version: None,
            dernier_octet: std::time::Instant::now(),
            ferme: false,
        }
    }
}

struct SessionSshNetconf {
    auth: Arc<dyn Authentificateur>,
    traitement: Option<Arc<dyn TraitementRpc>>,
    fabrique_cli: Option<Arc<dyn FabriqueSessionCli>>,
    registre: Arc<RegistreSessions>,
    limites: LimitesPortes,
    cles_utilisateur: Vec<String>,
    adresse: IpAddr,
    identite: Option<Identite>,
    session: Option<crate::tls::SessionOuverte>,
    session_cli: Option<Box<dyn SessionOctets>>,
    canal: Option<ChannelId>,
    hello_tampon: Vec<u8>,
    activite: Option<tokio::sync::watch::Sender<()>>,
    fermeture: Arc<AtomicBool>,
    terminal: ParametresTerminal,
    lecteur: Option<LecteurTrames>,
    version: Option<VersionBase>,
    dernier_octet: std::time::Instant,
    ferme: bool,
}

impl SessionSshNetconf {
    fn nom_xml_valide(nom: &str) -> bool {
        !nom.is_empty()
            && nom.len() <= 64
            && nom
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
            && !nom.starts_with('-')
    }

    fn reponse_erreur(
        etiquette: EtiquetteErreur,
        message: &str,
        message_id: Option<&str>,
    ) -> Vec<u8> {
        let id = message_id
            .map(|id| format!(" message-id=\"{}\"", echapper_xml(id)))
            .unwrap_or_default();
        let info = if etiquette == EtiquetteErreur::MissingAttribute {
            "<error-info><bad-attribute>message-id</bad-attribute></error-info>"
        } else {
            ""
        };
        format!("<rpc-reply xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"{id}><rpc-error><error-type>rpc</error-type><error-tag>{}</error-tag><error-severity>error</error-severity><error-message>{}</error-message>{info}</rpc-error></rpc-reply>", etiquette.texte(), echapper_xml(message)).into_bytes()
    }

    fn valider_rpc(octets: &[u8]) -> Result<(), (EtiquetteErreur, String, Option<String>)> {
        analyser_document(octets, "rpc").map_err(|e| match e {
            ErreurNord::Protocole {
                etiquette, message, ..
            } => (etiquette, message, None),
            _ => (
                EtiquetteErreur::MalformedMessage,
                "message NETCONF invalide".to_owned(),
                None,
            ),
        })?;
        let texte = std::str::from_utf8(octets).map_err(|_| {
            (
                EtiquetteErreur::MalformedMessage,
                "RPC non UTF-8".to_owned(),
                None,
            )
        })?;
        let mut reader = Reader::from_str(texte);
        let mut found = None;
        if let Ok(Event::Start(e) | Event::Empty(e)) = reader.read_event() {
            for attr in e.attributes().flatten() {
                if attr.key.local_name().as_ref() == "message-id" {
                    found = Some(attr.value.as_ref().to_owned());
                }
            }
        }
        if found.is_none() {
            return Err((
                EtiquetteErreur::MissingAttribute,
                "l'attribut message-id est absent de rpc".to_owned(),
                None,
            ));
        }
        Ok(())
    }

    async fn fermer_session(&mut self) {
        if self.ferme || self.fermeture.swap(true, Ordering::AcqRel) {
            return;
        }
        self.ferme = true;
        self.activite.take();
        if let Some(ouverte) = self.session.take() {
            if let Some(traitement) = &self.traitement {
                traitement.session_fermee(&ouverte.info).await;
            }
            self.registre.fermer(ouverte.info.id);
        }
        self.session_cli.take();
    }
}

impl Drop for SessionSshNetconf {
    fn drop(&mut self) {
        if self.fermeture.swap(true, Ordering::AcqRel) {
            return;
        }
        self.activite.take();
        let Some(ouverte) = self.session.take() else {
            return;
        };
        let traitement = self.traitement.clone();
        let registre = self.registre.clone();
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                if let Some(traitement) = traitement {
                    traitement.session_fermee(&ouverte.info).await;
                }
                registre.fermer(ouverte.info.id);
            });
        } else {
            self.registre.fermer(ouverte.info.id);
        }
    }
}

impl russh::server::Handler for SessionSshNetconf {
    type Error = russh::Error;

    async fn auth_none(&mut self, _user: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::reject())
    }

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        let porte = if self.traitement.is_some() {
            Porte::Netconf
        } else {
            Porte::Cli
        };
        if self.traitement.is_some() && !Self::nom_xml_valide(user) {
            return Ok(Auth::reject());
        }
        let auth = self.auth.clone();
        let nom = user.to_owned();
        let secret = password.to_owned();
        let adresse = self.adresse;
        match tokio::task::spawn_blocking(move || {
            auth.verifier_mot_de_passe(&nom, &secret, adresse, porte)
        })
        .await
        {
            Ok(Ok(id)) if id.nom == user => {
                self.identite = Some(id);
                Ok(Auth::Accept)
            }
            _ => Ok(Auth::reject()),
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: russh::server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        let porte = if self.traitement.is_some() {
            Porte::Netconf
        } else {
            Porte::Cli
        };
        if self.traitement.is_some() && !Self::nom_xml_valide(user) {
            return Ok(Auth::reject());
        }
        if !self
            .cles_utilisateur
            .iter()
            .any(|algo| algo == key.algorithm.as_ref())
        {
            return Ok(Auth::reject());
        }
        let Ok(ligne) = key.public_key.to_openssh() else {
            return Ok(Auth::reject());
        };
        let auth = self.auth.clone();
        let nom = user.to_owned();
        let adresse = self.adresse;
        match tokio::task::spawn_blocking(move || {
            auth.verifier_cle_publique(&nom, &ligne, adresse, porte)
        })
        .await
        {
            Ok(Ok(id)) if id.nom == user => {
                self.identite = Some(id);
                Ok(Auth::Accept)
            }
            _ => Ok(Auth::reject()),
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: russh::server::ChannelOpenHandle,
        session: &mut SessionSsh,
    ) -> Result<(), Self::Error> {
        if self.canal.is_some() {
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
        } else {
            self.canal = Some(channel.id());
            reply.accept().await;
        }
        let _ = session;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut SessionSsh,
    ) -> Result<(), Self::Error> {
        if self.traitement.is_none()
            || name != "netconf"
            || self.session.is_some()
            || self.canal != Some(channel)
        {
            session.channel_failure(channel)?;
            session.close(channel)?;
            return Ok(());
        }
        let Some(identite) = self.identite.as_ref() else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        let now = UNIX_EPOCH
            .elapsed()
            .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
            .unwrap_or(0);
        let ouverte = match self
            .registre
            .ouvrir(identite, nos_store::moteur::Horodatage(now))
        {
            Ok(s) => s,
            Err(_) => {
                session.channel_failure(channel)?;
                return Ok(());
            }
        };
        let id = ouverte.info.id;
        if let Some(delai) = self.limites.inactivite_netconf {
            let (activite, mut changements) = tokio::sync::watch::channel(());
            self.activite = Some(activite);
            let traitement = self.traitement.clone();
            let registre = self.registre.clone();
            let fermeture = self.fermeture.clone();
            let info = ouverte.info.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = tokio::time::sleep(delai) => {
                            if !fermeture.swap(true, Ordering::AcqRel) {
                                if let Some(traitement) = traitement {
                                    traitement.session_fermee(&info).await;
                                }
                                registre.fermer(info.id);
                            }
                            break;
                        }
                        resultat = changements.changed() => {
                            if resultat.is_err() { break; }
                        }
                    }
                }
            });
        }
        self.session = Some(ouverte);
        session.channel_success(channel)?;
        let caps = crate::netconf_serveur::operations::capacites_annoncees("0");
        let hello = construire_hello_serveur(&caps, id);
        session.data(channel, ecrire_trame(VersionBase::V1_0, hello.as_bytes()))?;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut SessionSsh,
    ) -> Result<(), Self::Error> {
        if self.fabrique_cli.is_none() || self.canal != Some(channel) || self.session.is_some() {
            session.channel_failure(channel)?;
            session.close(channel)?;
            return Ok(());
        }
        let Some(identite) = self.identite.as_ref() else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        let now = UNIX_EPOCH
            .elapsed()
            .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
            .unwrap_or(0);
        let ouverte = match self
            .registre
            .ouvrir(identite, nos_store::moteur::Horodatage(now))
        {
            Ok(s) => s,
            Err(_) => {
                session.channel_failure(channel)?;
                return Ok(());
            }
        };
        let Some(fabrique) = self.fabrique_cli.as_ref() else {
            return Ok(());
        };
        let mut session_cli = fabrique.ouvrir(ouverte.info.clone(), self.terminal.clone());
        let bannieres = session_cli.ouverture();
        if bannieres.len() > self.limites.taille_reponse_max {
            self.registre.fermer(ouverte.info.id);
            session.channel_failure(channel)?;
            session.close(channel)?;
            return Ok(());
        }
        let info = ouverte.info.clone();
        self.session = Some(ouverte);
        self.session_cli = Some(session_cli);
        if let Some(delai) = self.limites.inactivite_cli {
            let (activite, mut changements) = tokio::sync::watch::channel(());
            self.activite = Some(activite);
            let registre = self.registre.clone();
            let fermeture = self.fermeture.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = tokio::time::sleep(delai) => {
                            if !fermeture.swap(true, Ordering::AcqRel) {
                                registre.fermer(info.id);
                            }
                        }
                        resultat = changements.changed() => {
                            if resultat.is_err() { break; }
                        }
                    }
                }
            });
        }
        session.channel_success(channel)?;
        if !bannieres.is_empty() {
            session.data(channel, bannieres)?;
        }
        Ok(())
    }
    async fn exec_request(
        &mut self,
        channel: ChannelId,
        _data: &[u8],
        session: &mut SessionSsh,
    ) -> Result<(), Self::Error> {
        session.channel_failure(channel)?;
        session.close(channel)?;
        Ok(())
    }
    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        cols: u32,
        rows: u32,
        _pixw: u32,
        _pixh: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut SessionSsh,
    ) -> Result<(), Self::Error> {
        if self.fabrique_cli.is_none()
            || self.canal != Some(channel)
            || term.len() > 64
            || !term.is_ascii()
        {
            session.channel_failure(channel)?;
            session.close(channel)?;
            return Ok(());
        }
        self.terminal = ParametresTerminal {
            type_terminal: term.to_owned(),
            colonnes: u16::try_from(cols).unwrap_or(u16::MAX),
            lignes: u16::try_from(rows).unwrap_or(u16::MAX),
        };
        session.channel_success(channel)?;
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        cols: u32,
        rows: u32,
        _pixw: u32,
        _pixh: u32,
        session: &mut SessionSsh,
    ) -> Result<(), Self::Error> {
        if self.fabrique_cli.is_none() || self.canal != Some(channel) {
            session.channel_failure(channel)?;
            return Ok(());
        }
        self.terminal.colonnes = u16::try_from(cols).unwrap_or(u16::MAX);
        self.terminal.lignes = u16::try_from(rows).unwrap_or(u16::MAX);
        if let Some(cli) = self.session_cli.as_mut() {
            cli.redimensionner(&self.terminal);
        }
        session.channel_success(channel)?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut SessionSsh,
    ) -> Result<(), Self::Error> {
        if self.session.is_none() || self.canal != Some(channel) || self.ferme {
            return Ok(());
        }
        if data.len() > self.limites.taille_message_max.saturating_add(64) {
            session.close(channel)?;
            self.fermer_session().await;
            return Ok(());
        }
        let delai_inactivite = if self.traitement.is_some() {
            self.limites.inactivite_netconf
        } else {
            self.limites.inactivite_cli
        };
        if delai_inactivite.is_some_and(|d| self.dernier_octet.elapsed() >= d) {
            session.close(channel)?;
            self.fermer_session().await;
            return Ok(());
        }
        self.dernier_octet = std::time::Instant::now();
        if let Some(activite) = &self.activite {
            activite.send_replace(());
        }
        if let Some(cli) = self.session_cli.as_mut() {
            let sortie = cli.recevoir(data).await;
            if sortie.octets.len() > self.limites.taille_reponse_max {
                session.close(channel)?;
                self.fermer_session().await;
                return Ok(());
            }
            if !sortie.octets.is_empty() {
                session.data(channel, sortie.octets)?;
            }
            if sortie.fermer {
                session.close(channel)?;
                self.fermer_session().await;
            }
            return Ok(());
        }
        let messages = if self.version.is_none() {
            if data.len() > self.limites.taille_message_max.saturating_add(64)
                || data.len()
                    > self
                        .limites
                        .taille_message_max
                        .saturating_add(64)
                        .saturating_sub(self.hello_tampon.len())
            {
                session.close(channel)?;
                self.fermer_session().await;
                return Ok(());
            }
            self.hello_tampon.extend_from_slice(data);
            let Some(fin) = self.hello_tampon.windows(6).position(|w| w == b"]]>]]>") else {
                if self.hello_tampon.len() > self.limites.taille_message_max {
                    session.close(channel)?;
                    self.fermer_session().await;
                }
                return Ok(());
            };
            let hello = self.hello_tampon[..fin].to_vec();
            self.hello_tampon.drain(..fin + 6);
            let Ok(hello) = analyser_hello(&hello) else {
                session.close(channel)?;
                self.fermer_session().await;
                return Ok(());
            };
            let serveur = crate::netconf_serveur::operations::capacites_annoncees("0");
            let version = version_negociee(&hello, &serveur);
            self.version = Some(version);
            let reste = std::mem::take(&mut self.hello_tampon);
            let Some(lecteur) = self.lecteur.as_mut() else {
                return Ok(());
            };
            lecteur.changer_version(version);
            match lecteur.alimenter(&reste) {
                Ok(m) => m,
                Err(_) => {
                    session.close(channel)?;
                    self.fermer_session().await;
                    return Ok(());
                }
            }
        } else {
            let Some(lecteur) = self.lecteur.as_mut() else {
                return Ok(());
            };
            match lecteur.alimenter(data) {
                Ok(m) => m,
                Err(_) => {
                    session.close(channel)?;
                    self.fermer_session().await;
                    return Ok(());
                }
            }
        };
        for message in messages {
            let version = self.version.unwrap_or(VersionBase::V1_0);
            match Self::valider_rpc(&message) {
                Ok(()) => {
                    let Some(ouverte) = self.session.as_ref() else {
                        return Ok(());
                    };
                    let Some(traitement) = self.traitement.as_ref() else {
                        session.close(channel)?;
                        self.fermer_session().await;
                        return Ok(());
                    };
                    let id = ouverte.info.id;
                    let reponse = traitement.traiter_rpc(&message, &ouverte.info).await;
                    self.registre
                        .compter_requete(id, reponse.xml.windows(10).any(|w| w == b"<rpc-error>"));
                    if reponse.xml.len() > self.limites.taille_reponse_max {
                        session.close(channel)?;
                        self.fermer_session().await;
                        return Ok(());
                    }
                    session.data(channel, ecrire_trame(version, &reponse.xml))?;
                    if reponse.fermer_session {
                        session.close(channel)?;
                        self.fermer_session().await;
                        return Ok(());
                    }
                }
                Err((etiquette, message_erreur, msg_id)) => {
                    if etiquette == EtiquetteErreur::MalformedMessage
                        && version == VersionBase::V1_0
                    {
                        session.close(channel)?;
                        self.fermer_session().await;
                        return Ok(());
                    }
                    let err = Self::reponse_erreur(etiquette, &message_erreur, msg_id.as_deref());
                    session.data(channel, ecrire_trame(version, &err))?;
                }
            }
        }
        Ok(())
    }

    async fn channel_close(
        &mut self,
        _channel: ChannelId,
        _session: &mut SessionSsh,
    ) -> Result<(), Self::Error> {
        self.fermer_session().await;
        Ok(())
    }
    async fn channel_eof(
        &mut self,
        _channel: ChannelId,
        _session: &mut SessionSsh,
    ) -> Result<(), Self::Error> {
        self.fermer_session().await;
        Ok(())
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
    config: &ConfigSsh,
    authentificateur: Arc<dyn Authentificateur>,
    sous_systeme: SousSysteme,
    registre: Arc<RegistreSessions>,
    limites: &LimitesPortes,
) -> Result<ServeurSsh, ErreurNord> {
    let listener = tokio::net::TcpListener::bind(config.adresse)
        .await
        .map_err(|e| ErreurNord::Tls {
            raison: format!("impossible d'écouter sur {} : {e}", config.adresse),
        })?;
    let adresse = listener.local_addr().map_err(|e| ErreurNord::Tls {
        raison: format!("adresse d'écoute SSH indisponible : {e}"),
    })?;
    let mut cles = Vec::new();
    for algo in &config.algorithmes.cles_hote {
        let Some(cle) = config.cles_hote.iter().find(|c| &c.algorithme == algo) else {
            return Err(ErreurNord::Tls {
                raison: format!("clé d'hôte manquante pour {algo}"),
            });
        };
        let loaded =
            russh::keys::load_secret_key(&cle.chemin, None).map_err(|_| ErreurNord::Tls {
                raison: format!("clé d'hôte illisible : {}", cle.chemin.display()),
            })?;
        cles.push(loaded);
    }
    if cles.is_empty() {
        return Err(ErreurNord::Tls {
            raison: "aucune clé d'hôte SSH configurée".to_owned(),
        });
    }
    let mode = match sous_systeme {
        SousSysteme::Netconf(t) => ModeSsh::Netconf(t),
        SousSysteme::Cli(f) => ModeSsh::Cli(f),
    };
    let defaults = russh::Preferred::default();
    let preferred = russh::Preferred {
        kex: config
            .algorithmes
            .echange_cles
            .iter()
            .filter_map(|nom| russh::kex::Name::try_from(nom.as_str()).ok())
            .collect::<Vec<_>>()
            .into(),
        key: config
            .algorithmes
            .cles_hote
            .iter()
            .filter_map(|nom| russh::keys::ssh_key::Algorithm::from_str(nom).ok())
            .collect::<Vec<_>>()
            .into(),
        host_key_certificates: Vec::new().into(),
        cipher: config
            .algorithmes
            .chiffrement
            .iter()
            .filter_map(|nom| russh::cipher::Name::try_from(nom.as_str()).ok())
            .collect::<Vec<_>>()
            .into(),
        mac: defaults.mac,
        compression: defaults.compression,
    };
    if preferred.kex.is_empty() || preferred.key.is_empty() || preferred.cipher.is_empty() {
        return Err(ErreurNord::Tls {
            raison: "les algorithmes SSH configurés ne sont pas pris en charge".to_owned(),
        });
    }
    let ssh_config = Arc::new(russh::server::Config {
        keys: cles,
        preferred,
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::ZERO),
        max_auth_attempts: usize::try_from(limites.essais_authentification_max)
            .unwrap_or(usize::MAX),
        inactivity_timeout: limites
            .inactivite_netconf
            .or(limites.inactivite_cli)
            .or(Some(Duration::from_secs(600))),
        ..Default::default()
    });
    let mut server = ServeurInterne {
        auth: authentificateur,
        mode,
        registre,
        limites: limites.clone(),
        cles_utilisateur: config.algorithmes.cles_utilisateur.clone(),
    };
    let tache = tokio::spawn(async move { server.run_on_socket(ssh_config, &listener).await });
    Ok(ServeurSsh { adresse, tache })
}

#[cfg(test)]
mod tests {
    use super::{
        Hello, LecteurTrames, VersionBase, analyser_hello, construire_hello_serveur, ecrire_trame,
        version_negociee,
    };
    use crate::erreurs::{ErreurNord, EtiquetteErreur};

    #[test]
    fn hello_serveur_encode_capacites_et_identifiant() {
        let xml = construire_hello_serveur(&["urn:example:capability?a=1&b=2".to_owned()], 9);
        assert!(xml.contains("a=1&amp;b=2"));
        assert!(xml.contains("<session-id>9</session-id>"));
    }

    #[test]
    fn hello_client_refuse_doctype_et_identifiant() {
        let avec_id = b"<hello><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability></capabilities><session-id>x</session-id></hello>";
        let avec_doctype = b"<!DOCTYPE hello><hello><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability></capabilities></hello>";
        assert!(analyser_hello(avec_id).is_err());
        assert!(matches!(
            analyser_hello(avec_doctype),
            Err(ErreurNord::Protocole {
                etiquette: EtiquetteErreur::MalformedMessage,
                ..
            })
        ));
    }

    #[test]
    fn lecteur_conserve_une_rpc_apres_le_hello_et_borne_les_morceaux() {
        let mut lecteur = LecteurTrames::nouveau(VersionBase::V1_0, 8);
        let hello = lecteur
            .alimenter(b"<hello/>]]>]]>\n#6\n<rpc/>")
            .unwrap_or_default();
        assert_eq!(hello, vec![b"<hello/>".to_vec()]);
        lecteur.changer_version(VersionBase::V1_1);
        assert_eq!(
            lecteur.alimenter(b"\n##\n").ok(),
            Some(vec![b"<rpc/>".to_vec()])
        );
        let trop_gros = ecrire_trame(VersionBase::V1_1, b"123456789");
        let mut petit = LecteurTrames::nouveau(VersionBase::V1_1, 8);
        assert!(matches!(
            petit.alimenter(&trop_gros),
            Err(ErreurNord::Protocole {
                etiquette: EtiquetteErreur::TooBig,
                ..
            })
        ));
    }

    #[test]
    fn version_negociee_exige_base_11_des_deux_cotes() {
        let client = Hello {
            capacites: vec!["urn:ietf:params:netconf:base:1.1".to_owned()],
            id_session: None,
        };
        assert_eq!(
            version_negociee(&client, &["urn:ietf:params:netconf:base:1.0".to_owned()]),
            VersionBase::V1_0
        );
        assert_eq!(
            version_negociee(&client, &["urn:ietf:params:netconf:base:1.1".to_owned()]),
            VersionBase::V1_1
        );
    }

    #[test]
    fn mesure_lecteur_trames_a_la_taille_maximale() {
        use std::time::Instant;

        let limite = 16 * 1024 * 1024;
        let fermeture = b"</get-config></rpc>";
        let mut message =
            b"<rpc xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"1\"><get-config>"
                .to_vec();
        for id in 0..500_000u32 {
            let element =
                format!("<interface name=\"xe-{id}\"><enabled>true</enabled></interface>");
            if message
                .len()
                .saturating_add(element.len())
                .saturating_add(fermeture.len())
                > limite
            {
                break;
            }
            message.extend_from_slice(element.as_bytes());
        }
        message.resize(limite - fermeture.len(), b' ');
        message.extend_from_slice(fermeture);
        assert_eq!(message.len(), limite);
        let flux = ecrire_trame(VersionBase::V1_1, &message);

        for passage in 1..=2 {
            let mut lecteur = LecteurTrames::nouveau(VersionBase::V1_1, limite);
            let debut = Instant::now();
            let resultat = lecteur.alimenter(&flux);
            let duree = debut.elapsed();
            assert_eq!(resultat.ok(), Some(vec![message.clone()]));
            println!("MESURE lecteur NETCONF 16 Mio, passage {passage}: {duree:?}");
        }
    }
}
