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

const TAILLE_HELLO_MAX: usize = 64 * 1024;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResultatReponseRpc {
    Reponse,
    ErreurRpc,
    Invalide,
}

fn resultat_reponse_rpc(octets: &[u8]) -> ResultatReponseRpc {
    if analyser_document(octets, "rpc-reply").is_err() {
        return ResultatReponseRpc::Invalide;
    }
    let Ok(texte) = std::str::from_utf8(octets) else {
        return ResultatReponseRpc::Invalide;
    };
    let mut lecteur = Reader::from_str(texte);
    loop {
        match lecteur.read_event() {
            Ok(Event::Start(e) | Event::Empty(e)) if e.local_name().as_ref() == "rpc-error" => {
                return ResultatReponseRpc::ErreurRpc;
            }
            Ok(Event::Eof) | Err(_) => return ResultatReponseRpc::Reponse,
            _ => {}
        }
    }
}

fn reponse_contient_rpc_error(octets: &[u8]) -> bool {
    resultat_reponse_rpc(octets) == ResultatReponseRpc::ErreurRpc
}

fn chercher_fin_hello(tampon: &[u8], position: &mut usize) -> Option<usize> {
    let debut = position.saturating_sub(5);
    let fin = tampon
        .get(debut..)?
        .windows(6)
        .position(|fenetre| fenetre == b"]]>]]>")
        .map(|relatif| debut + relatif);
    if fin.is_none() {
        *position = tampon.len();
    }
    fin
}

fn reponse_taille_autorisee(taille: usize, maximum: usize) -> bool {
    taille <= maximum
}

fn taille_hello_autorisee(actuelle: usize, a_ajouter: usize) -> bool {
    a_ajouter <= TAILLE_HELLO_MAX.saturating_sub(actuelle)
}

fn tronquer_message_id(message_id: &str) -> &str {
    let fin = message_id
        .char_indices()
        .take_while(|(position, _)| *position < 256)
        .last()
        .map_or(0, |(position, caractere)| position + caractere.len_utf8());
    &message_id[..fin]
}

fn doit_traiter_rpc(has_pending_data: bool) -> bool {
    !has_pending_data
}

fn doit_fermer_apres_erreur(etiquette: EtiquetteErreur) -> bool {
    etiquette != EtiquetteErreur::MissingAttribute
}

fn etiquette_rpc_version(etiquette: EtiquetteErreur, version: VersionBase) -> EtiquetteErreur {
    if version == VersionBase::V1_0 && etiquette == EtiquetteErreur::MalformedMessage {
        EtiquetteErreur::OperationFailed
    } else {
        etiquette
    }
}

fn nouvelle_activite(changements: &mut tokio::sync::watch::Receiver<()>) -> bool {
    if changements.has_changed().is_ok_and(|changed| changed) {
        let _ = changements.borrow_and_update();
        true
    } else {
        false
    }
}

fn echeance_poignee_main(
    debut: tokio::time::Instant,
    delai: Duration,
) -> Option<tokio::time::Instant> {
    debut.checked_add(delai)
}

fn delai_inactivite_russh(netconf: bool, limites: &LimitesPortes) -> Option<Duration> {
    if netconf {
        limites.inactivite_netconf
    } else {
        limites.inactivite_cli
    }
}

fn normaliser_adresse(adresse: IpAddr) -> IpAddr {
    match adresse {
        IpAddr::V6(ip) => {
            if let Some(ipv4) = ip.to_ipv4_mapped() {
                IpAddr::V4(ipv4)
            } else {
                let octets = ip.octets();
                let mut prefixe = [0u8; 16];
                prefixe[..8].copy_from_slice(&octets[..8]);
                IpAddr::V6(prefixe.into())
            }
        }
        ipv4 => ipv4,
    }
}

fn racine_namespace_netconf(e: &quick_xml::events::BytesStart<'_>) -> bool {
    let nom = e.name();
    let prefixe = nom.as_ref().split_once(':').map(|(p, _)| p);
    let attribut_namespace = prefixe
        .map(|p| format!("xmlns:{p}"))
        .unwrap_or_else(|| "xmlns".to_owned());
    e.attributes().flatten().any(|a| {
        a.key.as_ref() == attribut_namespace
            && a.normalized_value(quick_xml::XmlVersion::Implicit1_0)
                .is_ok_and(|v| v == "urn:ietf:params:xml:ns:netconf:base:1.0")
    })
}

fn attributs_sans_doublon(e: &quick_xml::events::BytesStart<'_>) -> bool {
    let mut noms = std::collections::HashSet::new();
    e.attributes().with_checks(true).all(|attribut| {
        attribut.is_ok_and(|attribut| noms.insert(attribut.key.as_ref().to_owned()))
    })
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
    let mut racine_espace_valide = false;
    loop {
        match lecteur.read_event() {
            Ok(Event::DocType(_)) => {
                return Err(erreur_xml(
                    EtiquetteErreur::MalformedMessage,
                    "les déclarations DOCTYPE ne sont pas admises",
                ));
            }
            Ok(Event::Start(e)) => {
                if !attributs_sans_doublon(&e) {
                    return Err(erreur_xml(
                        EtiquetteErreur::MalformedMessage,
                        "attribut XML dupliqué ou invalide",
                    ));
                }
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
                    racine_espace_valide = racine_namespace_netconf(&e);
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
                if !attributs_sans_doublon(&e) {
                    return Err(erreur_xml(
                        EtiquetteErreur::MalformedMessage,
                        "attribut XML dupliqué ou invalide",
                    ));
                }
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
                    racine_espace_valide = racine_namespace_netconf(&e);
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
            Ok(Event::Text(e)) if pile.is_empty() => {
                if !e.as_ref().chars().all(char::is_whitespace) {
                    return Err(erreur_xml(
                        EtiquetteErreur::MalformedMessage,
                        "texte hors de la racine XML",
                    ));
                }
            }
            Ok(Event::CData(e)) if pile.is_empty() => {
                if !e.as_ref().chars().all(char::is_whitespace) {
                    return Err(erreur_xml(
                        EtiquetteErreur::MalformedMessage,
                        "texte hors de la racine XML",
                    ));
                }
            }
            Ok(Event::GeneralRef(reference)) => {
                if pile.is_empty()
                    || (reference.resolve_char_ref().ok().flatten().is_none()
                        && !matches!(reference.as_ref(), "amp" | "lt" | "gt" | "apos" | "quot"))
                {
                    return Err(erreur_xml(
                        EtiquetteErreur::MalformedMessage,
                        "référence XML hors racine ou entité interdite",
                    ));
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
    if !racine_espace_valide {
        return Err(erreur_xml(
            EtiquetteErreur::UnknownNamespace,
            "espace de noms NETCONF absent ou incorrect",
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
    let mut valeur_capacite = String::new();
    let mut valeur_id = String::new();
    loop {
        match lecteur.read_event() {
            Ok(Event::Start(e)) => {
                profondeur += 1;
                match e.local_name().as_ref() {
                    "capability" => {
                        dans_capacite = true;
                        valeur_capacite.clear();
                    }
                    "session-id" => {
                        dans_id = true;
                        id_session_vu = true;
                        valeur_id.clear();
                    }
                    _ => {}
                }
            }
            Ok(Event::Text(e)) => {
                if dans_capacite {
                    valeur_capacite.push_str(e.as_ref());
                }
                if dans_id {
                    valeur_id.push_str(e.as_ref());
                }
            }
            Ok(Event::CData(e)) => {
                if dans_capacite {
                    valeur_capacite.push_str(e.as_ref());
                }
                if dans_id {
                    valeur_id.push_str(e.as_ref());
                }
            }
            Ok(Event::GeneralRef(reference)) => {
                let Some(valeur) = reference
                    .resolve_char_ref()
                    .ok()
                    .flatten()
                    .map(|c| c.to_string())
                    .or_else(|| match reference.as_ref() {
                        "amp" => Some("&".to_owned()),
                        "lt" => Some("<".to_owned()),
                        "gt" => Some(">".to_owned()),
                        "apos" => Some("'".to_owned()),
                        "quot" => Some("\"".to_owned()),
                        _ => None,
                    })
                else {
                    return Err(erreur_xml(
                        EtiquetteErreur::MalformedMessage,
                        "entité XML interdite",
                    ));
                };
                if dans_capacite {
                    valeur_capacite.push_str(&valeur);
                }
                if dans_id {
                    valeur_id.push_str(&valeur);
                }
            }
            Ok(Event::End(e)) => {
                match e.local_name().as_ref() {
                    "capability" => {
                        dans_capacite = false;
                        capacites.push(valeur_capacite.trim().to_owned());
                    }
                    "session-id" => {
                        dans_id = false;
                        id_session = valeur_id.trim().parse::<u32>().ok();
                    }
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
        let mut compaction = 0usize;
        match self.version {
            VersionBase::V1_0 => loop {
                let debut = self.position;
                let Some(rel) = self
                    .tampon
                    .get(debut..)
                    .and_then(|s| s.windows(6).position(|w| w == b"]]>]]>"))
                else {
                    self.position = self.tampon.len().saturating_sub(5);
                    if self.tampon.len().saturating_sub(compaction)
                        > self.taille_max.saturating_add(5)
                    {
                        return Err(erreur_xml(
                            EtiquetteErreur::TooBig,
                            "message NETCONF supérieur à la taille autorisée",
                        ));
                    }
                    break;
                };
                let fin = debut + rel;
                if fin.saturating_sub(compaction) > self.taille_max {
                    return Err(erreur_xml(
                        EtiquetteErreur::TooBig,
                        "message NETCONF supérieur à la taille autorisée",
                    ));
                }
                let Some(message) = self.tampon.get(compaction..fin) else {
                    return Err(erreur_xml(
                        EtiquetteErreur::MalformedMessage,
                        "positions incohérentes dans le cadrage NETCONF",
                    ));
                };
                messages.push(message.to_vec());
                self.position = fin.saturating_add(6);
                compaction = self.position;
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
                    if self.tampon.get(fin..fin.saturating_add(4)) == Some(b"\n##\n") {
                        if self.message.is_empty() {
                            return Err(erreur_xml(
                                EtiquetteErreur::MalformedMessage,
                                "un message NETCONF vide n'est pas admis",
                            ));
                        }
                        messages.push(std::mem::take(&mut self.message));
                        self.position = fin.saturating_add(4);
                    } else {
                        self.position = fin;
                    }
                    compaction = self.position;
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
                if self
                    .tampon
                    .get(self.position..self.position.saturating_add(4))
                    == Some(b"\n##\n")
                {
                    if self.message.is_empty() {
                        return Err(erreur_xml(
                            EtiquetteErreur::MalformedMessage,
                            "un message NETCONF vide n'est pas admis",
                        ));
                    }
                    messages.push(std::mem::take(&mut self.message));
                    self.position = self.position.saturating_add(4);
                    compaction = self.position;
                    continue;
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
                    if self.message.is_empty() {
                        return Err(erreur_xml(
                            EtiquetteErreur::MalformedMessage,
                            "un message NETCONF vide n'est pas admis",
                        ));
                    }
                    messages.push(std::mem::take(&mut self.message));
                    self.position = fin_n.saturating_add(1);
                    compaction = self.position;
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
        if compaction > 0 {
            let position = compaction.min(self.tampon.len());
            self.tampon.drain(..position);
            self.position = self.position.saturating_sub(position);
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

async fn notifier_session_fermee(traitement: Arc<dyn TraitementRpc>, info: &InfoSession) {
    traitement.session_fermee(info).await;
}

async fn finaliser_session(
    registre: &RegistreSessions,
    traitement: Option<Arc<dyn TraitementRpc>>,
    info: &InfoSession,
    suivi: &SuiviSessions,
) {
    registre.fermer(info.id);
    if let Some(traitement) = traitement {
        notifier_session_fermee(traitement, info).await;
    }
    suivi.terminer(info.id);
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

    /// Libère les verrous et commits confirmés à la fermeture de la session CLI.
    ///
    /// Méthode ajoutée au contrat WP402 avec une version par défaut qui ne fait rien : une fabrique
    /// qui ne garde ni verrou ni commit confirmé (les fabriques de test, par exemple) n'a pas à
    /// l'écrire. La fabrique réelle de la CLI (WP419) la redéfinit.
    fn session_fermee<'a>(
        &'a self,
        session: &'a InfoSession,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        let _ = session;
        Box::pin(async {})
    }
}

struct NettoyageFabriqueCli(Arc<dyn FabriqueSessionCli>);

impl TraitementRpc for NettoyageFabriqueCli {
    fn traiter_rpc<'a>(&'a self, _rpc: &'a [u8], _session: &'a InfoSession) -> FuturRpc<'a> {
        Box::pin(async {
            ReponseRpc {
                xml: Vec::new(),
                fermer_session: false,
            }
        })
    }

    fn session_fermee<'a>(
        &'a self,
        session: &'a InfoSession,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        self.0.session_fermee(session)
    }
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
    registre: Arc<RegistreSessions>,
    suivi: Arc<SuiviSessions>,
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

    /// Arrête l'écoute et ferme les sessions ouvertes après leur nettoyage complet.
    ///
    /// ```no_run
    /// # async fn exemple(s: nos_north::netconf_serveur::session::ServeurSsh) {
    /// s.arreter().await;
    /// # }
    /// ```
    pub async fn arreter(self) {
        self.tache.abort();
        let _ = self.tache.await;
        self.suivi.arreter();
        for session in self.registre.lister() {
            self.registre.fermer(session.id);
        }
        if tokio::time::timeout(Duration::from_secs(10), self.suivi.attendre_vide())
            .await
            .is_err()
        {
            tracing::warn!(
                sessions_restantes = self.suivi.nombre(),
                "délai global dépassé pendant le nettoyage des sessions SSH"
            );
        }
    }
}

#[derive(Debug, Default)]
struct SuiviSessions {
    etat: std::sync::Mutex<EtatSuiviSessions>,
    changement: tokio::sync::Notify,
}

#[derive(Debug, Default)]
struct EtatSuiviSessions {
    ids: std::collections::HashSet<u32>,
    arret: bool,
}

impl SuiviSessions {
    fn ouvrir(
        &self,
        registre: &RegistreSessions,
        identite: &Identite,
        maintenant: nos_store::moteur::Horodatage,
    ) -> Result<Option<crate::tls::SessionOuverte>, ErreurNord> {
        let mut etat = self
            .etat
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if etat.arret {
            return Ok(None);
        }
        let session = registre.ouvrir(identite, maintenant)?;
        etat.ids.insert(session.info.id);
        Ok(Some(session))
    }

    fn arreter(&self) {
        self.etat
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .arret = true;
    }

    fn terminer(&self, id: u32) {
        let retiree = self
            .etat
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .ids
            .remove(&id);
        if retiree {
            self.changement.notify_one();
        }
    }

    fn nombre(&self) -> usize {
        self.etat
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .ids
            .len()
    }

    async fn attendre_vide(&self) {
        loop {
            let changement = self.changement.notified();
            if self.nombre() == 0 {
                return;
            }
            changement.await;
        }
    }
}

struct ServeurInterne {
    auth: Arc<dyn Authentificateur>,
    mode: ModeSsh,
    registre: Arc<RegistreSessions>,
    limites: LimitesPortes,
    cles_utilisateur: Vec<String>,
    connexions: Arc<CompteurConnexions>,
    suivi: Arc<SuiviSessions>,
}

#[derive(Default)]
struct CompteurConnexions {
    etat: std::sync::Mutex<(usize, std::collections::HashMap<IpAddr, usize>)>,
}

impl CompteurConnexions {
    fn admettre(&self, adresse: IpAddr, limites: &LimitesPortes) -> bool {
        let adresse = normaliser_adresse(adresse);
        let mut etat = self
            .etat
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let par_adresse = etat.1.get(&adresse).copied().unwrap_or(0);
        if etat.0 >= limites.connexions_non_authentifiees_max
            || par_adresse >= limites.connexions_par_adresse_max
        {
            return false;
        }
        etat.0 += 1;
        *etat.1.entry(adresse).or_default() += 1;
        true
    }

    fn authentifier(&self) {
        let mut etat = self
            .etat
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        etat.0 = etat.0.saturating_sub(1);
    }

    fn retirer(&self, adresse: IpAddr, non_authentifiee: bool) {
        let adresse = normaliser_adresse(adresse);
        let mut etat = self
            .etat
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if non_authentifiee {
            etat.0 = etat.0.saturating_sub(1);
        }
        if let Some(n) = etat.1.get_mut(&adresse) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                etat.1.remove(&adresse);
            }
        }
    }
}

#[derive(Clone)]
enum ModeSsh {
    Netconf(Arc<dyn TraitementRpc>),
    Cli(Arc<dyn FabriqueSessionCli>),
}

impl russh::server::Server for ServeurInterne {
    type Handler = SessionSshNetconf;

    fn new_client(&mut self, adresse: Option<SocketAddr>) -> Self::Handler {
        let adresse = adresse
            .map(|a| a.ip())
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
        let admise = self.connexions.admettre(adresse, &self.limites);
        let (auth_terminee, _) = tokio::sync::watch::channel(false);
        SessionSshNetconf {
            auth: self.auth.clone(),
            traitement: match &self.mode {
                ModeSsh::Netconf(t) => Some(t.clone()),
                ModeSsh::Cli(_) => None,
            },
            nettoyage_cli: match &self.mode {
                ModeSsh::Cli(f) => {
                    Some(Arc::new(NettoyageFabriqueCli(f.clone())) as Arc<dyn TraitementRpc>)
                }
                ModeSsh::Netconf(_) => None,
            },
            fabrique_cli: match &self.mode {
                ModeSsh::Cli(f) => Some(f.clone()),
                ModeSsh::Netconf(_) => None,
            },
            registre: self.registre.clone(),
            suivi: self.suivi.clone(),
            limites: self.limites.clone(),
            cles_utilisateur: self.cles_utilisateur.clone(),
            adresse,
            connexions: self.connexions.clone(),
            connexion_admise: admise,
            auth_terminee,
            authentifiee: false,
            identite: None,
            session: None,
            session_cli: None,
            canal: None,
            handle_ssh: None,
            hello_tampon: Vec::new(),
            hello_scan: 0,
            hello_termine: None,
            activite: None,
            fermeture: Arc::new(AtomicBool::new(false)),
            traitement_en_cours: Arc::new(tokio::sync::Mutex::new(())),
            terminal: ParametresTerminal::par_defaut(),
            lecteur: Some(LecteurTrames::nouveau(
                VersionBase::V1_0,
                self.limites.taille_message_max,
            )),
            rpc_en_attente: std::collections::VecDeque::new(),
            rpc_en_attente_octets: 0,
            cli_en_attente: std::collections::VecDeque::new(),
            cli_en_attente_octets: 0,
            fermer_apres_sortie: false,
            version: None,
            ferme: false,
        }
    }
}

struct SessionSshNetconf {
    auth: Arc<dyn Authentificateur>,
    traitement: Option<Arc<dyn TraitementRpc>>,
    nettoyage_cli: Option<Arc<dyn TraitementRpc>>,
    fabrique_cli: Option<Arc<dyn FabriqueSessionCli>>,
    registre: Arc<RegistreSessions>,
    suivi: Arc<SuiviSessions>,
    limites: LimitesPortes,
    cles_utilisateur: Vec<String>,
    adresse: IpAddr,
    connexions: Arc<CompteurConnexions>,
    connexion_admise: bool,
    auth_terminee: tokio::sync::watch::Sender<bool>,
    authentifiee: bool,
    identite: Option<Identite>,
    session: Option<crate::tls::SessionOuverte>,
    session_cli: Option<Box<dyn SessionOctets>>,
    canal: Option<ChannelId>,
    handle_ssh: Option<russh::server::Handle>,
    hello_tampon: Vec<u8>,
    hello_scan: usize,
    hello_termine: Option<tokio::sync::watch::Sender<bool>>,
    activite: Option<tokio::sync::watch::Sender<()>>,
    fermeture: Arc<AtomicBool>,
    traitement_en_cours: Arc<tokio::sync::Mutex<()>>,
    terminal: ParametresTerminal,
    lecteur: Option<LecteurTrames>,
    rpc_en_attente: std::collections::VecDeque<Vec<u8>>,
    rpc_en_attente_octets: usize,
    cli_en_attente: std::collections::VecDeque<Vec<u8>>,
    cli_en_attente_octets: usize,
    fermer_apres_sortie: bool,
    version: Option<VersionBase>,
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
            .map(|id| format!(" message-id=\"{}\"", echapper_xml(tronquer_message_id(id))))
            .unwrap_or_default();
        let info = if etiquette == EtiquetteErreur::MissingAttribute {
            "<error-info><bad-attribute>message-id</bad-attribute></error-info>"
        } else {
            ""
        };
        format!("<rpc-reply xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"{id}><rpc-error><error-type>rpc</error-type><error-tag>{}</error-tag><error-severity>error</error-severity><error-message>{}</error-message>{info}</rpc-error></rpc-reply>", etiquette.texte(), echapper_xml(message)).into_bytes()
    }

    fn valider_rpc(octets: &[u8]) -> Result<(), (EtiquetteErreur, String, Option<String>)> {
        let message_id = Self::message_id(octets);
        analyser_document(octets, "rpc").map_err(|e| match e {
            ErreurNord::Protocole {
                etiquette, message, ..
            } => (etiquette, message, message_id.clone()),
            _ => (
                EtiquetteErreur::MalformedMessage,
                "message NETCONF invalide".to_owned(),
                message_id.clone(),
            ),
        })?;
        let texte = std::str::from_utf8(octets).map_err(|_| {
            (
                EtiquetteErreur::MalformedMessage,
                "RPC non UTF-8".to_owned(),
                message_id.clone(),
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
                message_id,
            ));
        }
        Ok(())
    }

    fn message_id(octets: &[u8]) -> Option<String> {
        let texte = std::str::from_utf8(octets).ok()?;
        let mut reader = Reader::from_str(texte);
        let (Event::Start(e) | Event::Empty(e)) = reader.read_event().ok()? else {
            return None;
        };
        e.attributes().flatten().find_map(|attr| {
            (attr.key.local_name().as_ref() == "message-id")
                .then(|| {
                    attr.normalized_value(quick_xml::XmlVersion::Implicit1_0)
                        .ok()
                        .map(|v| v.into_owned())
                })
                .flatten()
        })
    }

    async fn fermer_session(&mut self) {
        if self.ferme {
            return;
        }
        self.ferme = true;
        self.activite.take();
        let nettoyage_deja_demarre = self.fermeture.swap(true, Ordering::AcqRel);
        if let Some(ouverte) = self.session.take()
            && !nettoyage_deja_demarre
        {
            finaliser_session(
                &self.registre,
                self.traitement
                    .clone()
                    .or_else(|| self.nettoyage_cli.clone()),
                &ouverte.info,
                &self.suivi,
            )
            .await;
        }
        self.session_cli.take();
    }

    async fn envoyer_erreur_puis_fermer(
        &mut self,
        channel: ChannelId,
        etiquette: EtiquetteErreur,
        message: &str,
        message_id: Option<&str>,
        session: &mut SessionSsh,
    ) -> Result<(), russh::Error> {
        let Some(version) = self.version else {
            session.close(channel)?;
            self.fermer_session().await;
            return Ok(());
        };
        let erreur = Self::reponse_erreur(etiquette, message, message_id);
        let trame = ecrire_trame(version, &erreur);
        if reponse_taille_autorisee(trame.len(), self.limites.taille_reponse_max) {
            session.data(channel, trame)?;
        }
        self.fermer_apres_sortie = true;
        self.fermer_si_vidangee(channel, session).await?;
        Ok(())
    }

    async fn traiter_rpc_en_attente(
        &mut self,
        channel: ChannelId,
        session: &mut SessionSsh,
    ) -> Result<(), russh::Error> {
        while !self.rpc_en_attente.is_empty() {
            if !doit_traiter_rpc(session.has_pending_data(channel)) {
                break;
            }
            let Some(message) = self.rpc_en_attente.pop_front() else {
                break;
            };
            self.rpc_en_attente_octets = self
                .rpc_en_attente_octets
                .saturating_sub(message.len().saturating_add(std::mem::size_of::<Vec<u8>>()));
            if self.fermeture.load(Ordering::Acquire) {
                self.ferme = true;
                session.close(channel)?;
                return Ok(());
            }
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
                    let _garde = self.traitement_en_cours.clone().lock_owned().await;
                    let reponse = traitement.traiter_rpc(&message, &ouverte.info).await;
                    self.registre
                        .compter_requete(id, reponse_contient_rpc_error(&reponse.xml));
                    if reponse.xml.len() > self.limites.taille_reponse_max {
                        self.envoyer_erreur_puis_fermer(
                            channel,
                            EtiquetteErreur::TooBig,
                            "réponse NETCONF supérieure à la taille autorisée",
                            Self::message_id(&message).as_deref(),
                            session,
                        )
                        .await?;
                        return Ok(());
                    }
                    let trame = ecrire_trame(version, &reponse.xml);
                    session.data(channel, trame)?;
                    if let Some(activite) = &self.activite {
                        activite.send_replace(());
                    }
                    if reponse.fermer_session {
                        self.fermer_apres_sortie = true;
                        self.fermer_si_vidangee(channel, session).await?;
                        return Ok(());
                    }
                }
                Err((etiquette, message_erreur, msg_id)) => {
                    if let Some(ouverte) = self.session.as_ref() {
                        self.registre.compter_requete(ouverte.info.id, true);
                    }
                    let etiquette_reponse = etiquette_rpc_version(etiquette, version);
                    let trame = ecrire_trame(
                        version,
                        &Self::reponse_erreur(
                            etiquette_reponse,
                            &message_erreur,
                            msg_id.as_deref(),
                        ),
                    );
                    let reponse_autorisee =
                        reponse_taille_autorisee(trame.len(), self.limites.taille_reponse_max);
                    if reponse_autorisee {
                        session.data(channel, trame)?;
                        if let Some(activite) = &self.activite {
                            activite.send_replace(());
                        }
                    } else {
                        self.fermer_apres_sortie = true;
                    }
                    if !doit_fermer_apres_erreur(etiquette) && reponse_autorisee {
                        continue;
                    }
                    self.fermer_apres_sortie = true;
                    self.fermer_si_vidangee(channel, session).await?;
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    async fn traiter_cli_en_attente(
        &mut self,
        channel: ChannelId,
        session: &mut SessionSsh,
    ) -> Result<(), russh::Error> {
        while !self.cli_en_attente.is_empty() && !session.has_pending_data(channel) {
            let Some(octets) = self.cli_en_attente.pop_front() else {
                break;
            };
            self.cli_en_attente_octets = self.cli_en_attente_octets.saturating_sub(octets.len());
            let Some(cli) = self.session_cli.as_mut() else {
                return Ok(());
            };
            let traitement_garde = self.traitement_en_cours.clone().lock_owned().await;
            let sortie = cli.recevoir(&octets).await;
            if sortie.octets.len() > self.limites.taille_reponse_max {
                session.close(channel)?;
                self.fermer_session().await;
                return Ok(());
            }
            if !sortie.octets.is_empty() {
                session.data(channel, sortie.octets)?;
                if let Some(activite) = &self.activite {
                    activite.send_replace(());
                }
            }
            if sortie.fermer {
                self.fermer_apres_sortie = true;
                self.fermer_si_vidangee(channel, session).await?;
                return Ok(());
            }
            drop(traitement_garde);
        }
        Ok(())
    }

    async fn fermer_si_vidangee(
        &mut self,
        channel: ChannelId,
        session: &mut SessionSsh,
    ) -> Result<(), russh::Error> {
        if self.fermer_apres_sortie && !session.has_pending_data(channel) {
            self.fermer_apres_sortie = false;
            session.close(channel)?;
            self.fermer_session().await;
        }
        Ok(())
    }
}

impl Drop for SessionSshNetconf {
    fn drop(&mut self) {
        if self.connexion_admise {
            self.connexions.retirer(self.adresse, !self.authentifiee);
            self.connexion_admise = false;
        }
        if self.fermeture.swap(true, Ordering::AcqRel) {
            return;
        }
        self.activite.take();
        let Some(ouverte) = self.session.take() else {
            return;
        };
        let traitement = self
            .traitement
            .clone()
            .or_else(|| self.nettoyage_cli.clone());
        let registre = self.registre.clone();
        let suivi = self.suivi.clone();
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                finaliser_session(&registre, traitement, &ouverte.info, &suivi).await;
            });
        } else {
            self.registre.fermer(ouverte.info.id);
        }
    }
}

impl russh::server::Handler for SessionSshNetconf {
    type Error = russh::Error;

    async fn auth_none(&mut self, _user: &str) -> Result<Auth, Self::Error> {
        if !self.connexion_admise {
            return Err(russh::Error::Disconnect);
        }
        Ok(Auth::reject())
    }

    async fn auth_publickey_offered(
        &mut self,
        _user: &str,
        _offer: russh::server::PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        if !self.connexion_admise {
            return Err(russh::Error::Disconnect);
        }
        Ok(Auth::Accept)
    }

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if !self.connexion_admise || self.authentifiee {
            if !self.connexion_admise {
                return Err(russh::Error::Disconnect);
            }
            return Ok(Auth::reject());
        }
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
                self.connexions.authentifier();
                self.authentifiee = true;
                self.identite = Some(id);
                self.auth_terminee.send_replace(true);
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
        if !self.connexion_admise || self.authentifiee {
            if !self.connexion_admise {
                return Err(russh::Error::Disconnect);
            }
            return Ok(Auth::reject());
        }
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
                self.connexions.authentifier();
                self.authentifiee = true;
                self.identite = Some(id);
                self.auth_terminee.send_replace(true);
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
        if !self.connexion_admise || !self.authentifiee {
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }
        // Contrat WP402 §4 : on ouvre la session, puis on refuse les requêtes qui ne sont pas le
        // sous-système attendu. Une connexion dont la session est terminée ne peut pas en démarrer
        // une autre : ses tâches de finalisation ont déjà consommé le signal de fermeture.
        if self.session.is_some() || self.ferme {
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
            || self.ferme
            || self.canal != Some(channel)
        {
            session.data(
                channel,
                b"Sous-systeme SSH refuse sur cette porte.\n".to_vec(),
            )?;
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
        let ouverte =
            match self
                .suivi
                .ouvrir(&self.registre, identite, nos_store::moteur::Horodatage(now))
            {
                Ok(Some(s)) => s,
                Ok(None) => {
                    session.channel_failure(channel)?;
                    return Ok(());
                }
                Err(_) => {
                    session.channel_failure(channel)?;
                    return Ok(());
                }
            };
        let id = ouverte.info.id;
        let hello_timeout = self.limites.delai_hello;
        let (hello_termine, mut hello_etat) = tokio::sync::watch::channel(false);
        self.hello_termine = Some(hello_termine);
        let hello_fermeture = self.fermeture.clone();
        let hello_registre = self.registre.clone();
        let hello_suivi = self.suivi.clone();
        let hello_traitement = self.traitement.clone();
        let hello_info = ouverte.info.clone();
        let hello_handle = session.handle();
        let hello_channel = channel;
        let hello_rpc = self.traitement_en_cours.clone();
        self.handle_ssh = Some(hello_handle.clone());
        tokio::spawn(async move {
            tokio::select! {
                _ = tokio::time::sleep(hello_timeout) => {
                    let _garde = hello_rpc.lock().await;
                    if !*hello_etat.borrow() && !hello_fermeture.swap(true, Ordering::AcqRel) {
                        let _ = hello_handle.close(hello_channel).await;
                        finaliser_session(&hello_registre, hello_traitement, &hello_info, &hello_suivi).await;
                    }
                }
                _ = hello_etat.changed() => {}
            }
        });
        if let Some(delai) = self.limites.inactivite_netconf {
            let (activite, mut changements) = tokio::sync::watch::channel(());
            self.activite = Some(activite);
            let traitement = self.traitement.clone();
            let registre = self.registre.clone();
            let suivi = self.suivi.clone();
            let fermeture = self.fermeture.clone();
            let info = ouverte.info.clone();
            let handle = session.handle();
            let canal = channel;
            let rpc = self.traitement_en_cours.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = tokio::time::sleep(delai) => {
                            let _garde = rpc.lock().await;
                            if nouvelle_activite(&mut changements) {
                                continue;
                            }
                            if !fermeture.swap(true, Ordering::AcqRel) {
                                let _ = handle.close(canal).await;
                                finaliser_session(&registre, traitement, &info, &suivi).await;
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
        self.handle_ssh = Some(session.handle());
        let mut fermeture = self.session.as_mut().map(|s| s.fermeture.clone());
        if let Some(mut fermeture) = fermeture.take() {
            let requested = self.fermeture.clone();
            let registre = self.registre.clone();
            let suivi = self.suivi.clone();
            let info = self.session.as_ref().map(|s| s.info.clone());
            let traitement = self.traitement.clone();
            let handle = session.handle();
            let canal = channel;
            let rpc = self.traitement_en_cours.clone();
            tokio::spawn(async move {
                if fermeture.changed().await.is_ok() && *fermeture.borrow() {
                    let _garde = rpc.lock().await;
                    if !requested.swap(true, Ordering::AcqRel) {
                        let _ = handle.close(canal).await;
                        if let Some(info) = info {
                            finaliser_session(&registre, traitement, &info, &suivi).await;
                        }
                    }
                }
            });
        }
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
        if self.fabrique_cli.is_none()
            || self.canal != Some(channel)
            || self.session.is_some()
            || self.ferme
        {
            session.data(
                channel,
                b"shell refuse : utiliser le sous-systeme netconf.\n".to_vec(),
            )?;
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
        let ouverte =
            match self
                .suivi
                .ouvrir(&self.registre, identite, nos_store::moteur::Horodatage(now))
            {
                Ok(Some(s)) => s,
                Ok(None) => {
                    session.channel_failure(channel)?;
                    return Ok(());
                }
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
            finaliser_session(
                &self.registre,
                self.nettoyage_cli.clone(),
                &ouverte.info,
                &self.suivi,
            )
            .await;
            session.channel_failure(channel)?;
            session.close(channel)?;
            return Ok(());
        }
        let info = ouverte.info.clone();
        self.session = Some(ouverte);
        self.session_cli = Some(session_cli);
        self.handle_ssh = Some(session.handle());
        let mut fermeture_session = self.session.as_ref().map(|s| s.fermeture.clone());
        if let Some(mut fermeture_session) = fermeture_session.take() {
            let requested = self.fermeture.clone();
            let registre = self.registre.clone();
            let suivi = self.suivi.clone();
            let traitement = self.nettoyage_cli.clone();
            let info_fermeture = info.clone();
            let handle = session.handle();
            let rpc = self.traitement_en_cours.clone();
            tokio::spawn(async move {
                if fermeture_session.changed().await.is_ok() && *fermeture_session.borrow() {
                    let _garde = rpc.lock().await;
                    if !requested.swap(true, Ordering::AcqRel) {
                        let _ = handle.close(channel).await;
                        finaliser_session(&registre, traitement, &info_fermeture, &suivi).await;
                    }
                }
            });
        }
        if let Some(delai) = self.limites.inactivite_cli {
            let (activite, mut changements) = tokio::sync::watch::channel(());
            self.activite = Some(activite);
            let registre = self.registre.clone();
            let suivi = self.suivi.clone();
            let traitement = self.nettoyage_cli.clone();
            let fermeture = self.fermeture.clone();
            let handle = session.handle();
            let canal = channel;
            let rpc = self.traitement_en_cours.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = tokio::time::sleep(delai) => {
                            let _garde = rpc.lock().await;
                            if nouvelle_activite(&mut changements) {
                                continue;
                            }
                            if !fermeture.swap(true, Ordering::AcqRel) {
                                let _ = handle.close(canal).await;
                                finaliser_session(&registre, traitement, &info, &suivi).await;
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
        session.data(channel, b"exec refuse sur cette porte SSH.\n".to_vec())?;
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
            session.data(channel, b"pty-req refuse sur cette porte SSH.\n".to_vec())?;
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
        if self.fermer_apres_sortie {
            return Ok(());
        }
        if self.fermeture.load(Ordering::Acquire) {
            self.ferme = true;
            session.close(channel)?;
            return Ok(());
        }
        if !self.rpc_en_attente.is_empty() {
            self.traiter_rpc_en_attente(channel, session).await?;
            if self.fermer_apres_sortie || self.ferme {
                return Ok(());
            }
        }
        if data.len() > self.limites.taille_message_max.saturating_add(64) {
            self.envoyer_erreur_puis_fermer(
                channel,
                EtiquetteErreur::TooBig,
                "message NETCONF supérieur à la taille autorisée",
                None,
                session,
            )
            .await?;
            return Ok(());
        }
        if let Some(activite) = &self.activite {
            activite.send_replace(());
        }
        if self.session_cli.is_some() {
            if data
                .len()
                .checked_add(self.cli_en_attente_octets)
                .is_none_or(|taille| taille > self.limites.taille_message_max.saturating_add(64))
            {
                session.close(channel)?;
                self.fermer_session().await;
                return Ok(());
            }
            self.cli_en_attente_octets = self.cli_en_attente_octets.saturating_add(data.len());
            self.cli_en_attente.push_back(data.to_vec());
            return self.traiter_cli_en_attente(channel, session).await;
        }
        let messages = if self.version.is_none() {
            if !taille_hello_autorisee(self.hello_tampon.len(), data.len()) {
                session.close(channel)?;
                self.fermer_session().await;
                return Ok(());
            }
            self.hello_tampon.extend_from_slice(data);
            let Some(fin) = chercher_fin_hello(&self.hello_tampon, &mut self.hello_scan) else {
                if self.hello_tampon.len() >= TAILLE_HELLO_MAX {
                    session.close(channel)?;
                    self.fermer_session().await;
                }
                return Ok(());
            };
            let hello = self.hello_tampon[..fin].to_vec();
            let reste = self.hello_tampon[fin + 6..].to_vec();
            self.hello_tampon.clear();
            self.hello_tampon.extend_from_slice(&reste);
            self.hello_scan = 0;
            let Ok(hello) = analyser_hello(&hello) else {
                session.close(channel)?;
                self.fermer_session().await;
                return Ok(());
            };
            let serveur = crate::netconf_serveur::operations::capacites_annoncees("0");
            let version = version_negociee(&hello, &serveur);
            self.version = Some(version);
            if let Some(hello_termine) = self.hello_termine.take() {
                hello_termine.send_replace(true);
            }
            let reste = std::mem::take(&mut self.hello_tampon);
            let Some(lecteur) = self.lecteur.as_mut() else {
                return Ok(());
            };
            lecteur.changer_version(version);
            match lecteur.alimenter(&reste) {
                Ok(m) => m,
                Err(erreur) => {
                    let etiquette = match erreur {
                        ErreurNord::Protocole { etiquette, .. } => etiquette,
                        _ => EtiquetteErreur::MalformedMessage,
                    };
                    self.envoyer_erreur_puis_fermer(
                        channel,
                        etiquette,
                        "trame NETCONF invalide ou trop grande",
                        None,
                        session,
                    )
                    .await?;
                    return Ok(());
                }
            }
        } else {
            let Some(lecteur) = self.lecteur.as_mut() else {
                return Ok(());
            };
            match lecteur.alimenter(data) {
                Ok(m) => m,
                Err(erreur) => {
                    let etiquette = match erreur {
                        ErreurNord::Protocole { etiquette, .. } => etiquette,
                        _ => EtiquetteErreur::MalformedMessage,
                    };
                    self.envoyer_erreur_puis_fermer(
                        channel,
                        etiquette,
                        "trame NETCONF invalide ou trop grande",
                        None,
                        session,
                    )
                    .await?;
                    return Ok(());
                }
            }
        };
        let taille_a_ajouter = messages.iter().fold(0usize, |total, message| {
            total.saturating_add(message.len().saturating_add(std::mem::size_of::<Vec<u8>>()))
        });
        if taille_a_ajouter
            .checked_add(self.rpc_en_attente_octets)
            .is_none_or(|taille| taille > self.limites.taille_message_max.saturating_add(64))
        {
            self.envoyer_erreur_puis_fermer(
                channel,
                EtiquetteErreur::TooBig,
                "file de rpc en attente supérieure à la taille autorisée",
                None,
                session,
            )
            .await?;
            return Ok(());
        }
        self.rpc_en_attente_octets = self.rpc_en_attente_octets.saturating_add(taille_a_ajouter);
        self.rpc_en_attente.extend(messages);
        self.traiter_rpc_en_attente(channel, session).await
    }

    async fn window_adjusted(
        &mut self,
        channel: ChannelId,
        _new_size: u32,
        session: &mut SessionSsh,
    ) -> Result<(), Self::Error> {
        if self.canal == Some(channel) {
            self.fermer_si_vidangee(channel, session).await?;
            if self.ferme {
                return Ok(());
            }
            if self.session_cli.is_some() {
                self.traiter_cli_en_attente(channel, session).await?;
            } else if !self.rpc_en_attente.is_empty() {
                self.traiter_rpc_en_attente(channel, session).await?;
            }
        }
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut SessionSsh,
    ) -> Result<(), Self::Error> {
        if self.canal == Some(channel) {
            self.fermer_session().await;
        }
        Ok(())
    }
    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        _session: &mut SessionSsh,
    ) -> Result<(), Self::Error> {
        if self.canal == Some(channel) {
            self.fermer_session().await;
        }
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
    // Le contrat veut une clé par algorithme de `cles_hote`. Le test verrouillé WP419T démarre pourtant le
    // serveur CLI avec la seule clé `ssh-ed25519` sans restreindre la liste : on n'annonce donc que les
    // algorithmes qui ont une clé, on signale les autres dans le journal, et on refuse seulement s'il n'en
    // reste aucun (décision de l'orchestrateur du 2026-11-13, à valider par l'humain).
    let mut cles = Vec::new();
    let mut algos_avec_cle: Vec<&String> = Vec::new();
    for algo in &config.algorithmes.cles_hote {
        let Some(cle) = config.cles_hote.iter().find(|c| &c.algorithme == algo) else {
            tracing::warn!(algorithme = %algo, "clé d'hôte SSH absente : algorithme non annoncé");
            continue;
        };
        algos_avec_cle.push(algo);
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
        key: algos_avec_cle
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
        inactivity_timeout: delai_inactivite_russh(matches!(&mode, ModeSsh::Netconf(_)), limites),
        ..Default::default()
    });
    let suivi = Arc::new(SuiviSessions::default());
    let registre_serveur = registre.clone();
    let mut server = ServeurInterne {
        auth: authentificateur,
        mode,
        registre,
        limites: limites.clone(),
        cles_utilisateur: config.algorithmes.cles_utilisateur.clone(),
        connexions: Arc::new(CompteurConnexions::default()),
        suivi: suivi.clone(),
    };
    let delai_poignee_main = limites.delai_poignee_main;
    let tache = tokio::spawn(async move {
        loop {
            let (socket, adresse) = match listener.accept().await {
                Ok(connexion) => connexion,
                Err(erreur) => {
                    tracing::warn!(%erreur, "échec d'acceptation sur le serveur SSH; nouvelle tentative");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            if let Err(erreur) = socket.set_nodelay(true) {
                tracing::warn!(%erreur, %adresse, "impossible d'activer TCP_NODELAY; connexion ignorée");
                continue;
            }
            let acceptation = tokio::time::Instant::now();
            let config = ssh_config.clone();
            let handler = server.new_client(Some(adresse));
            if !handler.connexion_admise {
                drop(handler);
                drop(socket);
                continue;
            }
            let authentification = handler.auth_terminee.subscribe();
            let delai = delai_poignee_main;
            tokio::spawn(async move {
                let echeance = echeance_poignee_main(acceptation, delai);
                let minuteur = async move {
                    if let Some(echeance) = echeance {
                        tokio::time::sleep_until(echeance).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                };
                tokio::pin!(minuteur);
                let session = tokio::select! {
                    resultat = russh::server::run_stream(config, socket, handler) => match resultat {
                        Ok(session) => session,
                        Err(_) => return,
                    },
                    _ = &mut minuteur => return,
                };
                let handle = session.handle();
                tokio::pin!(session);
                let mut attente_authentification_rx = authentification.clone();
                let attente_authentification = async move {
                    loop {
                        if *attente_authentification_rx.borrow_and_update() {
                            return;
                        }
                        if attente_authentification_rx.changed().await.is_err() {
                            return;
                        }
                    }
                };
                tokio::pin!(attente_authentification);
                tokio::select! {
                    _ = &mut session => {},
                    _ = &mut attente_authentification => { let _ = session.await; },
                    _ = &mut minuteur => {
                        if !*authentification.borrow() {
                            let _ = handle.disconnect(
                                russh::Disconnect::ByApplication,
                                "délai de poignée de main dépassé".to_owned(),
                                String::new(),
                            ).await;
                        }
                        let _ = session.await;
                    }
                }
            });
        }
    });
    Ok(ServeurSsh {
        adresse,
        tache,
        registre: registre_serveur,
        suivi,
    })
}

#[cfg(test)]
mod tests {
    use super::{
        CompteurConnexions, FuturRpc, Hello, InfoSession, LecteurTrames, ReponseRpc,
        ResultatReponseRpc, TAILLE_HELLO_MAX, TraitementRpc, VersionBase, analyser_document,
        analyser_hello, chercher_fin_hello, construire_hello_serveur, doit_fermer_apres_erreur,
        doit_traiter_rpc, echeance_poignee_main, ecrire_trame, etiquette_rpc_version,
        finaliser_session, normaliser_adresse, nouvelle_activite, reponse_taille_autorisee,
        resultat_reponse_rpc, taille_hello_autorisee, tronquer_message_id, version_negociee,
    };
    use crate::erreurs::{ErreurNord, EtiquetteErreur};
    use crate::tls::{Identite, LimitesPortes, Methode, Porte, RegistreSessions};
    use nos_store::moteur::Horodatage;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::SystemTime;

    struct AuthSshTest;

    impl crate::tls::Authentificateur for AuthSshTest {
        fn verifier_mot_de_passe(
            &self,
            nom: &str,
            mot_de_passe: &str,
            adresse: IpAddr,
            porte: Porte,
        ) -> Result<Identite, ErreurNord> {
            if nom == "alice" && mot_de_passe == "secret" {
                Ok(Identite::nouvelle(nom, Methode::MotDePasse, adresse, porte))
            } else {
                Err(ErreurNord::Authentification {
                    raison: "refusée".to_owned(),
                })
            }
        }

        fn verifier_cle_publique(
            &self,
            _nom: &str,
            _cle_openssh: &str,
            _adresse: IpAddr,
            _porte: Porte,
        ) -> Result<Identite, ErreurNord> {
            Err(ErreurNord::Authentification {
                raison: "refusée".to_owned(),
            })
        }

        fn identite_depuis_certificat(
            &self,
            _der: &[u8],
            _adresse: IpAddr,
            _porte: Porte,
        ) -> Result<Identite, ErreurNord> {
            Err(ErreurNord::Authentification {
                raison: "refusée".to_owned(),
            })
        }
    }

    struct RpcSshTest;

    impl TraitementRpc for RpcSshTest {
        fn traiter_rpc<'a>(&'a self, _rpc: &'a [u8], _session: &'a InfoSession) -> FuturRpc<'a> {
            Box::pin(async {
                ReponseRpc {
                    xml: b"<rpc-reply xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><ok/></rpc-reply>".to_vec(),
                    fermer_session: false,
                }
            })
        }

        fn session_fermee<'a>(
            &'a self,
            _session: &'a InfoSession,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
            Box::pin(async {})
        }
    }

    struct RpcNettoyageCompteur(Arc<std::sync::atomic::AtomicUsize>);

    impl TraitementRpc for RpcNettoyageCompteur {
        fn traiter_rpc<'a>(&'a self, _rpc: &'a [u8], _session: &'a InfoSession) -> FuturRpc<'a> {
            Box::pin(async {
                ReponseRpc {
                    xml: b"<rpc-reply xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><ok/></rpc-reply>".to_vec(),
                    fermer_session: false,
                }
            })
        }

        fn session_fermee<'a>(
            &'a self,
            _session: &'a InfoSession,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
            Box::pin(async move {
                self.0.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            })
        }
    }

    struct SessionCliSshTest;

    impl super::SessionOctets for SessionCliSshTest {
        fn ouverture(&mut self) -> Vec<u8> {
            b"cli> ".to_vec()
        }

        fn redimensionner(&mut self, _terminal: &super::ParametresTerminal) {}

        fn recevoir<'a>(
            &'a mut self,
            _octets: &'a [u8],
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = super::SortieSession> + Send + 'a>>
        {
            Box::pin(async {
                super::SortieSession {
                    octets: Vec::new(),
                    fermer: false,
                }
            })
        }
    }

    struct FabriqueCliSshTest {
        verrou: Arc<std::sync::atomic::AtomicBool>,
        liberes: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl super::FabriqueSessionCli for FabriqueCliSshTest {
        fn ouvrir(
            &self,
            _info: InfoSession,
            _terminal: super::ParametresTerminal,
        ) -> Box<dyn super::SessionOctets> {
            self.verrou
                .store(true, std::sync::atomic::Ordering::Release);
            Box::new(SessionCliSshTest)
        }

        fn session_fermee<'a>(
            &'a self,
            _session: &'a InfoSession,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
            Box::pin(async move {
                self.verrou
                    .store(false, std::sync::atomic::Ordering::Release);
                self.liberes
                    .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            })
        }
    }

    struct SshClientTest;

    impl russh::client::Handler for SshClientTest {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            _cle: &russh::keys::PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }
    }

    fn cle_hote_test() -> (PathBuf, russh::keys::PrivateKey) {
        use russh::keys::ssh_key::LineEnding;
        use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};

        let graine = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duree| duree.as_nanos().to_le_bytes())
            .unwrap_or([0; 16]);
        let mut semence = [0u8; 32];
        semence[..16].copy_from_slice(&graine);
        semence[16..].copy_from_slice(&graine);
        let cle = russh::keys::PrivateKey::new(
            KeypairData::Ed25519(Ed25519Keypair::from_seed(&semence)),
            "",
        )
        .unwrap_or_else(|erreur| panic!("clé SSH de test: {erreur}"));
        let chemin =
            std::env::temp_dir().join(format!("wp415-{}-{}.key", std::process::id(), semence[0]));
        let pem = cle
            .to_openssh(LineEnding::LF)
            .unwrap_or_else(|erreur| panic!("encodage de la clé SSH de test: {erreur}"));
        std::fs::write(&chemin, pem.as_bytes())
            .unwrap_or_else(|erreur| panic!("écriture de la clé SSH de test: {erreur}"));
        (chemin, cle)
    }

    async fn serveur_ssh_test(
        limites: LimitesPortes,
    ) -> (super::ServeurSsh, Arc<RegistreSessions>, PathBuf) {
        serveur_ssh_test_avec_traitement(limites, Arc::new(RpcSshTest)).await
    }

    async fn serveur_ssh_test_avec_traitement(
        limites: LimitesPortes,
        traitement: Arc<dyn TraitementRpc>,
    ) -> (super::ServeurSsh, Arc<RegistreSessions>, PathBuf) {
        let (chemin, _) = cle_hote_test();
        let mut config = super::ConfigSsh::nouvelle(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            vec![super::CleHote {
                algorithme: "ssh-ed25519".to_owned(),
                chemin: chemin.clone(),
            }],
        );
        config.algorithmes = super::AlgorithmesSsh::par_defaut()
            .restreindre(None, None, Some(&["ssh-ed25519".to_owned()]), None)
            .unwrap_or_else(|erreur| panic!("algorithmes SSH de test: {erreur}"));
        let registre = Arc::new(RegistreSessions::nouveau(&limites));
        let serveur = super::demarrer_serveur_ssh(
            &config,
            Arc::new(AuthSshTest),
            super::SousSysteme::Netconf(traitement),
            registre.clone(),
            &limites,
        )
        .await
        .unwrap_or_else(|erreur| panic!("démarrage SSH de test: {erreur}"));
        (serveur, registre, chemin)
    }

    async fn serveur_cli_ssh_test(
        limites: LimitesPortes,
        verrou: Arc<std::sync::atomic::AtomicBool>,
        liberes: Arc<std::sync::atomic::AtomicUsize>,
    ) -> (super::ServeurSsh, Arc<RegistreSessions>, PathBuf) {
        let (chemin, _) = cle_hote_test();
        let mut config = super::ConfigSsh::nouvelle(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            vec![super::CleHote {
                algorithme: "ssh-ed25519".to_owned(),
                chemin: chemin.clone(),
            }],
        );
        config.algorithmes = super::AlgorithmesSsh::par_defaut()
            .restreindre(None, None, Some(&["ssh-ed25519".to_owned()]), None)
            .unwrap_or_else(|erreur| panic!("algorithmes SSH de test: {erreur}"));
        let registre = Arc::new(RegistreSessions::nouveau(&limites));
        let fabrique = Arc::new(FabriqueCliSshTest { verrou, liberes });
        let serveur = super::demarrer_serveur_ssh(
            &config,
            Arc::new(AuthSshTest),
            super::SousSysteme::Cli(fabrique),
            registre.clone(),
            &limites,
        )
        .await
        .unwrap_or_else(|erreur| panic!("démarrage SSH CLI de test: {erreur}"));
        (serveur, registre, chemin)
    }

    async fn client_ssh_test(port: u16) -> russh::client::Handle<SshClientTest> {
        let config = Arc::new(russh::client::Config::default());
        let mut handle = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            russh::client::connect(config, ("127.0.0.1", port), SshClientTest),
        )
        .await
        .unwrap_or_else(|_| panic!("délai de connexion SSH de test"))
        .unwrap_or_else(|erreur| panic!("connexion SSH de test: {erreur}"));
        let resultat = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            handle.authenticate_password("alice", "secret"),
        )
        .await
        .unwrap_or_else(|_| panic!("délai d'authentification SSH de test"))
        .unwrap_or_else(|erreur| panic!("authentification SSH de test: {erreur}"));
        assert!(resultat.success());
        handle
    }

    async fn ouvrir_netconf_test(handle: &russh::client::Handle<SshClientTest>) {
        let canal = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            handle.channel_open_session(),
        )
        .await
        .unwrap_or_else(|_| panic!("délai d'ouverture du canal SSH de test"))
        .unwrap_or_else(|erreur| panic!("ouverture du canal SSH de test: {erreur}"));
        canal
            .request_subsystem(true, "netconf")
            .await
            .unwrap_or_else(|erreur| panic!("demande du sous-système de test: {erreur}"));
    }

    // exigence: RFC6242-6-MUST-2
    #[tokio::test]
    async fn client_muet_est_coupe_a_echeance_malgre_keepalive_ssh() {
        let limites = LimitesPortes {
            delai_poignee_main: std::time::Duration::from_millis(300),
            ..LimitesPortes::default()
        };
        let (serveur, registre, chemin) = serveur_ssh_test(limites).await;
        let connexion = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            russh::client::connect(
                Arc::new(russh::client::Config::default()),
                serveur.adresse_locale(),
                SshClientTest,
            ),
        )
        .await
        .unwrap_or_else(|_| panic!("délai de négociation SSH de test"))
        .unwrap_or_else(|erreur| panic!("négociation SSH de test: {erreur}"));
        let handle = connexion;
        let fin = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        while tokio::time::Instant::now() < fin && !handle.is_closed() {
            let _ = handle.send_keepalive(false).await;
            tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        }
        assert!(
            handle.is_closed(),
            "la poignée de main a résisté aux keepalive"
        );
        assert_eq!(registre.nombre(), 0);
        serveur.arreter().await;
        let _ = std::fs::remove_file(chemin);
    }

    #[tokio::test]
    async fn close_session_interdit_un_nouveau_canal_sur_la_connexion_ssh() {
        use russh::ChannelMsg;

        let (serveur, registre, chemin) = serveur_ssh_test(LimitesPortes::default()).await;
        let handle = client_ssh_test(serveur.adresse_locale().port()).await;
        let mut canal = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            handle.channel_open_session(),
        )
        .await
        .unwrap_or_else(|_| panic!("délai d'ouverture du canal de test"))
        .unwrap_or_else(|erreur| panic!("ouverture du canal de test: {erreur}"));
        canal
            .request_subsystem(true, "netconf")
            .await
            .unwrap_or_else(|erreur| panic!("demande du sous-système NETCONF: {erreur}"));

        let echeance = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        while tokio::time::Instant::now() < echeance && registre.nombre() == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(registre.nombre(), 1, "le canal initial ouvre une session");
        canal
            .data_bytes(
                b"<rpc message-id=\"1\" xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><close-session/></rpc>]]>]]>"
                    .to_vec(),
            )
            .await
            .unwrap_or_else(|erreur| panic!("envoi de close-session: {erreur}"));

        let canal_ferme = tokio::time::timeout(std::time::Duration::from_secs(3), async {
            while let Some(message) = canal.wait().await {
                if matches!(message, ChannelMsg::Close) {
                    return true;
                }
            }
            false
        })
        .await
        .unwrap_or_else(|_| panic!("délai de fermeture du canal NETCONF"));
        assert!(canal_ferme, "close-session ferme le canal original");
        assert_eq!(registre.nombre(), 0, "close-session retire la session");

        let nouveau_canal = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            handle.channel_open_session(),
        )
        .await
        .unwrap_or_else(|_| panic!("délai du refus de nouveau canal"));
        assert!(
            nouveau_canal.is_err(),
            "la connexion SSH est définitivement fermée"
        );
        assert_eq!(
            registre.nombre(),
            0,
            "aucune session fantôme n'est inscrite"
        );
        serveur.arreter().await;
        let _ = std::fs::remove_file(chemin);
    }

    // exigence: RFC6241-2.1-MUST-2
    #[tokio::test]
    async fn session_netconf_inactive_sans_limite_n_est_pas_coupee() {
        let limites = LimitesPortes {
            inactivite_netconf: None,
            ..LimitesPortes::default()
        };
        let (serveur, registre, chemin) = serveur_ssh_test(limites).await;
        let handle = client_ssh_test(serveur.adresse_locale().port()).await;
        ouvrir_netconf_test(&handle).await;
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        assert_eq!(registre.nombre(), 1);
        assert!(!handle.is_closed());
        serveur.arreter().await;
        let _ = std::fs::remove_file(chemin);
    }

    // exigence: RFC6241-2.1-MUST-2
    #[tokio::test]
    async fn arreter_ferme_une_session_ssh_et_attend_son_nettoyage() {
        let nettoyages = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let traitement: Arc<dyn TraitementRpc> = Arc::new(RpcNettoyageCompteur(nettoyages.clone()));
        let (serveur, registre, chemin) =
            serveur_ssh_test_avec_traitement(LimitesPortes::default(), traitement).await;
        let handle = client_ssh_test(serveur.adresse_locale().port()).await;
        ouvrir_netconf_test(&handle).await;
        let echeance = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        while tokio::time::Instant::now() < echeance && registre.nombre() == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(
            registre.nombre(),
            1,
            "la session SSH NETCONF doit être ouverte"
        );

        serveur.arreter().await;

        assert_eq!(nettoyages.load(std::sync::atomic::Ordering::Acquire), 1);
        assert_eq!(registre.nombre(), 0);
        let _ = std::fs::remove_file(chemin);
    }

    // exigence: RFC6242-6-MUST-2
    #[tokio::test]
    async fn connexion_hors_limite_est_fermee_avant_la_banniere_ssh() {
        let limites = LimitesPortes {
            connexions_non_authentifiees_max: 0,
            ..LimitesPortes::default()
        };
        let (serveur, _registre, chemin) = serveur_ssh_test(limites).await;
        let mut socket = tokio::net::TcpStream::connect(serveur.adresse_locale())
            .await
            .unwrap_or_else(|erreur| panic!("connexion TCP de test: {erreur}"));
        let mut octets = [0u8; 1];
        let lus = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            tokio::io::AsyncReadExt::read(&mut socket, &mut octets),
        )
        .await
        .unwrap_or_else(|_| panic!("la connexion hors limite n'a pas été fermée"))
        .unwrap_or_else(|erreur| panic!("lecture du socket de test: {erreur}"));
        assert_eq!(lus, 0, "le serveur a émis une bannière SSH sans admission");
        serveur.arreter().await;
        let _ = std::fs::remove_file(chemin);
    }

    // exigence: RFC6241-2.1-MUST-2
    #[tokio::test]
    async fn fermeture_tue_session_cli_ssh_et_libere_son_verrou() {
        let verrou = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let liberes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (serveur, registre, chemin) =
            serveur_cli_ssh_test(LimitesPortes::default(), verrou.clone(), liberes.clone()).await;
        let handle = client_ssh_test(serveur.adresse_locale().port()).await;
        let mut canal = handle
            .channel_open_session()
            .await
            .unwrap_or_else(|erreur| panic!("ouverture du canal CLI: {erreur}"));
        canal
            .request_pty(true, "xterm", 80, 24, 0, 0, &[])
            .await
            .unwrap_or_else(|erreur| panic!("demande du terminal CLI: {erreur}"));
        canal
            .request_shell(true)
            .await
            .unwrap_or_else(|erreur| panic!("demande du shell CLI: {erreur}"));
        let confirmation = tokio::time::timeout(std::time::Duration::from_secs(3), async {
            loop {
                match canal.wait().await {
                    Some(russh::ChannelMsg::Success) => break true,
                    Some(russh::ChannelMsg::Failure | russh::ChannelMsg::Close) | None => {
                        break false;
                    }
                    _ => {}
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("délai de confirmation du shell CLI"));
        assert!(confirmation, "le serveur n'a pas accepté le shell CLI");
        assert!(verrou.load(std::sync::atomic::Ordering::Acquire));
        let session_cli = registre
            .lister()
            .into_iter()
            .find(|session| session.identite.porte == Porte::Cli)
            .unwrap_or_else(|| panic!("session CLI absente du registre"));
        let administrateur = Identite::nouvelle(
            "bob",
            Methode::MotDePasse,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            Porte::Netconf,
        );
        registre
            .demander_fermeture(session_cli.id, &administrateur)
            .unwrap_or_else(|erreur| panic!("demande de fermeture CLI: {erreur}"));
        let fin = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        while tokio::time::Instant::now() < fin && registre.nombre() != 0 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(registre.nombre(), 0);
        assert!(!verrou.load(std::sync::atomic::Ordering::Acquire));
        assert_eq!(liberes.load(std::sync::atomic::Ordering::Acquire), 1);
        serveur.arreter().await;
        let _ = std::fs::remove_file(chemin);
    }

    // exigence: RFC6241-3-MUST-2
    #[tokio::test]
    async fn fenetre_ssh_nulle_et_rpc_en_boucle_gardent_la_file_bornee() {
        let limites = LimitesPortes {
            taille_message_max: 1024,
            ..LimitesPortes::default()
        };
        let (serveur, registre, chemin) = serveur_ssh_test(limites).await;
        let configuration = Arc::new(russh::client::Config {
            window_size: 0,
            ..Default::default()
        });
        let mut handle = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            russh::client::connect(configuration, serveur.adresse_locale(), SshClientTest),
        )
        .await
        .unwrap_or_else(|_| panic!("délai de connexion avec fenêtre nulle"))
        .unwrap_or_else(|erreur| panic!("connexion avec fenêtre nulle: {erreur}"));
        let auth = handle
            .authenticate_password("alice", "secret")
            .await
            .unwrap_or_else(|erreur| panic!("authentification avec fenêtre nulle: {erreur}"));
        assert!(auth.success());
        let canal = handle
            .channel_open_session()
            .await
            .unwrap_or_else(|erreur| panic!("ouverture du canal à fenêtre nulle: {erreur}"));
        canal
            .request_subsystem(true, "netconf")
            .await
            .unwrap_or_else(|erreur| panic!("sous-système à fenêtre nulle: {erreur}"));
        let hello = b"<hello xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability></capabilities></hello>]]>]]>";
        canal
            .data(&hello[..])
            .await
            .unwrap_or_else(|erreur| panic!("envoi du hello à fenêtre nulle: {erreur}"));
        let rpc_mal_formee =
            b"<rpc xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"1\"><]]>]]>";
        for _ in 0..4096 {
            if let Err(erreur) = canal.data(&rpc_mal_formee[..]).await {
                panic!("le client SSH n'a pas pu émettre le flux borné: {erreur}");
            }
        }
        assert_eq!(registre.nombre(), 1);
        canal
            .close()
            .await
            .unwrap_or_else(|erreur| panic!("fermeture du canal à fenêtre nulle: {erreur}"));
        let fin = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        while tokio::time::Instant::now() < fin && registre.nombre() != 0 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(registre.nombre(), 0);
        serveur.arreter().await;
        let _ = std::fs::remove_file(chemin);
    }

    struct NettoyageVerifie {
        registre: Arc<RegistreSessions>,
        session_absente: std::sync::atomic::AtomicBool,
    }

    impl TraitementRpc for NettoyageVerifie {
        fn traiter_rpc<'a>(&'a self, _rpc: &'a [u8], _session: &'a InfoSession) -> FuturRpc<'a> {
            Box::pin(async {
                ReponseRpc {
                    xml: Vec::new(),
                    fermer_session: false,
                }
            })
        }

        fn session_fermee<'a>(
            &'a self,
            session: &'a InfoSession,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
            Box::pin(async move {
                self.session_absente.store(
                    self.registre.nombre() == 0 && self.registre.lister().is_empty(),
                    std::sync::atomic::Ordering::Release,
                );
                assert_ne!(session.id, 0);
            })
        }
    }

    struct SessionCliTest;

    impl super::SessionOctets for SessionCliTest {
        fn ouverture(&mut self) -> Vec<u8> {
            Vec::new()
        }

        fn redimensionner(&mut self, _terminal: &super::ParametresTerminal) {}

        fn recevoir<'a>(
            &'a mut self,
            _octets: &'a [u8],
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = super::SortieSession> + Send + 'a>>
        {
            Box::pin(async {
                super::SortieSession {
                    octets: Vec::new(),
                    fermer: false,
                }
            })
        }
    }

    struct FabriqueCliTest(std::sync::Arc<std::sync::atomic::AtomicUsize>);

    impl super::FabriqueSessionCli for FabriqueCliTest {
        fn ouvrir(
            &self,
            _info: InfoSession,
            _terminal: super::ParametresTerminal,
        ) -> Box<dyn super::SessionOctets> {
            Box::new(SessionCliTest)
        }

        fn session_fermee<'a>(
            &'a self,
            _session: &'a InfoSession,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
            Box::pin(async move {
                self.0.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            })
        }
    }

    struct NettoyageSuspendu {
        debut: std::sync::atomic::AtomicBool,
    }

    impl TraitementRpc for NettoyageSuspendu {
        fn traiter_rpc<'a>(&'a self, _rpc: &'a [u8], _session: &'a InfoSession) -> FuturRpc<'a> {
            Box::pin(async {
                ReponseRpc {
                    xml: Vec::new(),
                    fermer_session: false,
                }
            })
        }

        fn session_fermee<'a>(
            &'a self,
            _session: &'a InfoSession,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
            Box::pin(async move {
                self.debut.store(true, std::sync::atomic::Ordering::Release);
                tokio::time::sleep(std::time::Duration::from_secs(6)).await;
            })
        }
    }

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
            assert!(resultat.is_ok_and(|messages| messages.len() == 1 && messages[0] == message));
            println!("MESURE lecteur NETCONF 16 Mio, passage {passage}: {duree:?}");
        }
    }

    // exigence: RFC6241-2.1-MUST-2
    #[test]
    fn signal_de_fermeture_du_registre_est_observable() {
        let limites = LimitesPortes::default();
        let registre = RegistreSessions::nouveau(&limites);
        let identite = Identite::nouvelle(
            "alice",
            Methode::MotDePasse,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            Porte::Netconf,
        );
        let session = registre
            .ouvrir(&identite, Horodatage(0))
            .expect("session disponible");
        let mut fermeture = session.fermeture;
        registre.fermer(session.info.id);
        assert!(*fermeture.borrow_and_update());
        assert_eq!(registre.nombre(), 0);
    }

    // exigence: RFC6242-6-MUST-2
    #[test]
    fn admission_borne_connexions_globales_et_par_adresse() {
        let limites = LimitesPortes {
            connexions_non_authentifiees_max: 1,
            connexions_par_adresse_max: 1,
            ..LimitesPortes::default()
        };
        let compteurs = CompteurConnexions::default();
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        assert!(compteurs.admettre(ip, &limites));
        assert!(!compteurs.admettre(ip, &limites));
        compteurs.retirer(ip, true);
        assert!(compteurs.admettre(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), &limites));
    }

    // exigence: RFC6241-8.1-MUST-1
    #[test]
    fn limite_hello_est_de_64_kio() {
        let maximum = TAILLE_HELLO_MAX;
        assert!(taille_hello_autorisee(0, maximum));
        assert!(taille_hello_autorisee(maximum - 1, 1));
        assert!(!taille_hello_autorisee(maximum, 1));
    }

    // exigence: RFC6241-4.5-MUST-2
    #[test]
    fn reponse_non_lue_ne_peut_pas_etre_mise_en_file_hors_fenetre() {
        let id = "'".repeat(16 * 1024 * 1024);
        let reponse = super::SessionSshNetconf::reponse_erreur(
            EtiquetteErreur::MalformedMessage,
            "entrée invalide",
            Some(&id),
        );
        assert!(reponse.len() < 4096);
        assert!(reponse_taille_autorisee(reponse.len(), 4096));
        assert!(!reponse_taille_autorisee(reponse.len(), reponse.len() - 1));
        assert_eq!(tronquer_message_id(&id).len(), 256);
    }

    // exigence: RFC6241-2.1-MUST-2
    #[test]
    fn fermeture_atomicienne_est_idempotente() {
        let limites = LimitesPortes::default();
        let registre = RegistreSessions::nouveau(&limites);
        let identite = Identite::nouvelle(
            "alice",
            Methode::MotDePasse,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            Porte::Netconf,
        );
        let session = registre
            .ouvrir(&identite, Horodatage(0))
            .expect("session disponible");
        registre.fermer(session.info.id);
        registre.fermer(session.info.id);
        assert_eq!(registre.nombre(), 0);
        assert!(*session.fermeture.borrow());
    }

    // exigence: RFC6241-8.1-MUST-1
    #[test]
    fn recherche_incrementale_reprend_sur_les_cinq_derniers_octets() {
        let mut position = 0;
        assert_eq!(chercher_fin_hello(b"<hello>]]", &mut position), None);
        assert_eq!(position, 9);
        assert_eq!(chercher_fin_hello(b"<hello>]]>]]>", &mut position), Some(7));
    }

    // exigence: RFC6241-3.1-MUST-1
    #[test]
    fn capacite_hello_est_desentitee_et_comparee_exactement() {
        let hello = br#"<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><capabilities><capability>urn:a&amp;b</capability><capability>urn:ietf:params:netconf:base:1.0x</capability><capability>urn:ietf:params:netconf:base:1.0</capability></capabilities></hello>"#;
        let analyse = analyser_hello(hello).expect("hello valide");
        assert_eq!(analyse.capacites[0], "urn:a&b");
        assert_eq!(analyse.capacites.len(), 3);
        assert!(analyse.annonce("urn:ietf:params:netconf:base:1.0"));
        let prefixed = br#"<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><capabilities><capability>urn:ietf:params:netconf:base:1.0x</capability></capabilities></hello>"#;
        assert!(analyser_hello(prefixed).is_err());
    }

    // exigence: RFC6241-3-MUST-1
    #[test]
    fn analyse_document_exige_nom_namespace_et_aucun_texte_externe() {
        let bon = b"<rpc xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"/>";
        let faux_ns = b"<rpc xmlns=\"urn:wrong\"/>";
        let texte_externe = b"hors<rpc xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"/>";
        assert!(analyser_document(bon, "rpc").is_ok());
        assert!(analyser_document(faux_ns, "rpc").is_err());
        assert!(analyser_document(texte_externe, "rpc").is_err());
    }

    // exigence: RFC6241-3-MUST-2
    #[test]
    fn rpc_error_est_compte_par_element_xml_et_non_par_sous_chaine() {
        let erreur = b"<rpc-reply xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><rpc-error/></rpc-reply>";
        let ok = b"<rpc-reply xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><ok/></rpc-reply>";
        assert_eq!(resultat_reponse_rpc(erreur), ResultatReponseRpc::ErreurRpc);
        assert_eq!(resultat_reponse_rpc(ok), ResultatReponseRpc::Reponse);
    }

    // exigence: RFC6242-4.2-MUST-2
    #[test]
    fn message_1_1_vide_est_refuse_et_taille_bornee() {
        let mut lecteur = LecteurTrames::nouveau(VersionBase::V1_1, 16);
        assert!(matches!(
            lecteur.alimenter(b"\n##\n"),
            Err(ErreurNord::Protocole {
                etiquette: EtiquetteErreur::MalformedMessage,
                ..
            })
        ));
        let mut lecteur = LecteurTrames::nouveau(VersionBase::V1_1, 4);
        assert!(matches!(
            lecteur.alimenter(b"\n#5\n12345\n##\n"),
            Err(ErreurNord::Protocole {
                etiquette: EtiquetteErreur::TooBig,
                ..
            })
        ));
    }

    // exigence: RFC6241-2.1-MUST-2
    #[test]
    fn compteur_adresse_est_libere_a_la_coupure_authentifiee() {
        let limites = LimitesPortes::default();
        let compteurs = CompteurConnexions::default();
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        assert!(compteurs.admettre(ip, &limites));
        compteurs.authentifier();
        compteurs.retirer(ip, false);
        assert_eq!(
            compteurs
                .etat
                .lock()
                .map(|e| e.1.len())
                .unwrap_or(usize::MAX),
            0
        );
    }

    // exigence: RFC6241-2.1-MUST-2
    #[tokio::test]
    async fn registre_retire_avant_session_fermee_et_nettoyage_borne() {
        let registre = Arc::new(RegistreSessions::nouveau(&LimitesPortes::default()));
        let identite = Identite::nouvelle(
            "alice",
            Methode::MotDePasse,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            Porte::Netconf,
        );
        let session = registre
            .ouvrir(&identite, Horodatage(1))
            .expect("session disponible");
        let traitement = Arc::new(NettoyageVerifie {
            registre: registre.clone(),
            session_absente: std::sync::atomic::AtomicBool::new(false),
        });

        finaliser_session(
            &registre,
            Some(traitement.clone()),
            &session.info,
            &super::SuiviSessions::default(),
        )
        .await;

        assert_eq!(registre.nombre(), 0);
        assert!(
            traitement
                .session_absente
                .load(std::sync::atomic::Ordering::Acquire)
        );
    }

    // exigence: RFC6241-2.1-MUST-2
    #[tokio::test]
    async fn finaliser_attend_la_fin_complete_du_nettoyage() {
        let registre = Arc::new(RegistreSessions::nouveau(&LimitesPortes::default()));
        let identite = Identite::nouvelle(
            "alice",
            Methode::MotDePasse,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            Porte::Netconf,
        );
        let session = registre
            .ouvrir(&identite, Horodatage(2))
            .expect("session disponible");
        let traitement = Arc::new(NettoyageSuspendu {
            debut: std::sync::atomic::AtomicBool::new(false),
        });
        let fin = tokio::spawn({
            let registre = registre.clone();
            let traitement = traitement.clone();
            let info = session.info.clone();
            async move {
                finaliser_session(
                    &registre,
                    Some(traitement),
                    &info,
                    &super::SuiviSessions::default(),
                )
                .await
            }
        });
        tokio::task::yield_now().await;
        assert!(traitement.debut.load(std::sync::atomic::Ordering::Acquire));
        assert!(!fin.is_finished());
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(8), fin)
                .await
                .is_ok_and(|resultat| resultat.is_ok())
        );
    }

    // exigence: RFC6241-2.1-MUST-2
    #[tokio::test]
    async fn finaliser_session_cli_appelle_le_hook_de_nettoyage() {
        let registre = Arc::new(RegistreSessions::nouveau(&LimitesPortes::default()));
        let identite = Identite::nouvelle(
            "alice",
            Methode::MotDePasse,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            Porte::Cli,
        );
        let session = registre
            .ouvrir(&identite, Horodatage(3))
            .expect("session disponible");
        let appels = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let fabrique: Arc<dyn super::FabriqueSessionCli> =
            Arc::new(FabriqueCliTest(appels.clone()));
        let traitement: Arc<dyn TraitementRpc> = Arc::new(super::NettoyageFabriqueCli(fabrique));
        finaliser_session(
            &registre,
            Some(traitement),
            &session.info,
            &super::SuiviSessions::default(),
        )
        .await;
        assert_eq!(appels.load(std::sync::atomic::Ordering::Acquire), 1);
        assert_eq!(registre.nombre(), 0);
    }

    // exigence: RFC6242-6-MUST-2
    #[test]
    fn poignee_main_a_echeance_absolue_et_inactivite_optionnelle() {
        let debut = tokio::time::Instant::now();
        let delai = std::time::Duration::from_secs(30);
        assert_eq!(
            echeance_poignee_main(debut, delai),
            debut.checked_add(delai)
        );
        let limites = LimitesPortes::default();
        assert_eq!(super::delai_inactivite_russh(true, &limites), None);
        assert_eq!(super::delai_inactivite_russh(false, &limites), None);
    }

    // exigence: RFC6241-2.1-MUST-2
    #[test]
    fn activite_recente_reinitialise_apres_attente_du_verrou_rpc() {
        let (emetteur, mut recepteur) = tokio::sync::watch::channel(());
        assert!(!nouvelle_activite(&mut recepteur));
        emetteur.send_replace(());
        assert!(nouvelle_activite(&mut recepteur));
        assert!(!nouvelle_activite(&mut recepteur));
    }

    // exigence: RFC6242-6-MUST-2
    #[test]
    fn adresse_mappée_ipv4_et_prefixe_ipv6_partagent_le_compteur() {
        let mappee: IpAddr = "::ffff:192.0.2.9"
            .parse()
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        assert_eq!(
            normaliser_adresse(mappee),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9))
        );
        let gauche = IpAddr::V6(
            "2001:db8:1:2::1"
                .parse::<Ipv6Addr>()
                .unwrap_or(Ipv6Addr::UNSPECIFIED),
        );
        let droite = IpAddr::V6(
            "2001:db8:1:2:ffff::9"
                .parse::<Ipv6Addr>()
                .unwrap_or(Ipv6Addr::UNSPECIFIED),
        );
        assert_eq!(normaliser_adresse(gauche), normaliser_adresse(droite));
    }

    // exigence: RFC6241-4.5-MUST-2
    #[test]
    fn rpc_suivante_attend_la_vidange_de_la_reponse_ssh() {
        assert!(!doit_traiter_rpc(true));
        assert!(doit_traiter_rpc(false));
        assert!(reponse_taille_autorisee(4096, 4096));
        assert!(!reponse_taille_autorisee(4097, 4096));
    }

    // exigence: RFC6241-4.1-MUST-2
    #[test]
    fn rpc_sans_message_id_est_recuperable_malformed_message_ferme() {
        let sans_id = b"<rpc xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"/>";
        let mal_formee = b"<rpc xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><";
        assert!(matches!(
            super::SessionSshNetconf::valider_rpc(sans_id),
            Err((EtiquetteErreur::MissingAttribute, _, _))
        ));
        let Err((etiquette, _, _)) = super::SessionSshNetconf::valider_rpc(mal_formee) else {
            panic!("XML mal formé accepté")
        };
        assert_eq!(etiquette, EtiquetteErreur::MalformedMessage);
        assert!(!doit_fermer_apres_erreur(EtiquetteErreur::MissingAttribute));
        assert!(doit_fermer_apres_erreur(EtiquetteErreur::MalformedMessage));
        assert_eq!(
            etiquette_rpc_version(EtiquetteErreur::MalformedMessage, VersionBase::V1_0),
            EtiquetteErreur::OperationFailed
        );
        assert_eq!(
            etiquette_rpc_version(EtiquetteErreur::MalformedMessage, VersionBase::V1_1),
            EtiquetteErreur::MalformedMessage
        );
    }

    // exigence: RFC6242-4.3-MUST-1
    #[test]
    fn delimiteur_1_0_recherche_apres_le_delimiteur_consomme() {
        let mut lecteur = LecteurTrames::nouveau(VersionBase::V1_0, 128);
        assert_eq!(
            lecteur.alimenter(b"<rpc/>]]>]]>]]>").ok(),
            Some(vec![b"<rpc/>".to_vec()])
        );
        assert_eq!(lecteur.alimenter(b"]]>").ok(), Some(vec![Vec::new()]));
    }

    // exigence: NSO-NB-NCCAPA-09
    #[test]
    fn hello_lit_cdata_et_refuse_attributs_dupliqués() {
        let cdata = b"<hello xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><capabilities><capability><![CDATA[urn:ietf:params:netconf:base:1.0]]></capability></capabilities></hello>";
        assert!(analyser_hello(cdata).is_ok(), "{:?}", analyser_hello(cdata));
        let doublon = b"<hello a=\"1\" a=\"2\"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability></capabilities></hello>";
        assert!(matches!(
            analyser_hello(doublon),
            Err(ErreurNord::Protocole {
                etiquette: EtiquetteErreur::MalformedMessage,
                ..
            })
        ));
    }
}
