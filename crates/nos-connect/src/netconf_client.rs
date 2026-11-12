//! Client NETCONF (RFC 6241) : `<hello>`, opérations, erreurs RPC, observation des échanges.
//!
//! Le client se place au-dessus d'un [`TransportNetconf`].
//! Il ne code ni n'interprète les **données** de configuration : `edit_config` reçoit les octets
//! exacts du contenu de `<config>` (produits par `nos_data::codec_xml`), `get_config` rend les
//! octets du contenu de `<data>` (à décoder par `nos_data::codec_xml`). Seule l'enveloppe NETCONF
//! (`<rpc>`, `message-id`, paramètres des opérations) est écrite ici.
//!
//! # Séquence d'une session
//!
//! ```text
//! client                                      équipement
//!   | -- SSH, sous-système netconf ------------->|
//!   | -- <hello> (capacités, sans session-id) -->|   les deux <hello> partent sans
//!   | <-- <hello> (capacités, session-id) -------|   attendre l'autre (RFC 6241 §8.1)
//!   |   (base:1.1 des deux côtés : morceaux)     |
//!   | -- <rpc message-id="1"> ----------------->|
//!   | <-- <rpc-reply message-id="1"> -----------|
//!   | -- <rpc message-id="2"> ... ---------------|
//!   | -- <close-session/> ---------------------->|
//! ```
//!
//! Séquence d'écriture sur un datastore candidat (M4, WP124) :
//! `lock(candidate)` → `edit_config(candidate)` → `validate(candidate)` (si `:validate`) →
//! `commit` → `unlock(candidate)`. En cas d'échec après `edit_config` :
//! `discard_changes` puis `unlock`.
//!
//! # Traits pour M4 et M5
//!
//! M4 (`nos-txn`) et M5 (`nos-devices`) sont **génériques** sur [`Connecteur`] et
//! [`SessionEquipement`] ; ils n'importent pas `ClientNetconf`. Ainsi leurs tests utilisent une
//! doublure ou le simulateur de `nos-testkit`.
//!
//! ```no_run
//! use nos_connect::netconf_client::{Connecteur, ConnecteurNetconf, SessionEquipement};
//! use nos_connect::netconf_transport::{Authentification, CibleSsh, Secret, VerificationHote};
//! use nos_data::arbre::IdDatastore;
//! # async fn exemple() -> Result<(), nos_connect::erreurs::ErreurConnexion> {
//! let cible = CibleSsh::nouvelle(
//!     "198.51.100.7",
//!     "admin",
//!     Authentification::MotDePasse(Secret::depuis_env("NOS_MDP_EXEMPLE")?),
//!     VerificationHote::Empreinte("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned()),
//! );
//! let mut session = ConnecteurNetconf::nouveau().ouvrir(&cible, None).await?;
//! let _config = session.lire_config(IdDatastore::Running, None).await?;
//! session.fermer().await?;
//! # Ok(()) }
//! ```

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use nos_data::arbre::IdDatastore;
use nos_data::defauts::CapaciteAvecDefauts;
use nos_data::fusion::OperationParDefaut;
use nos_yang::bibliotheque::IdentifiantBibliotheque;
use quick_xml::Reader;
use quick_xml::events::Event;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::erreurs::{
    ElementInfo, ErreurConnexion, ErreurRpc, EtiquetteRpc, SeveriteRpc, TypeErreurRpc,
};
use crate::netconf_transport::{CibleSsh, DelaisTransport, TransportNetconf};
use crate::profil::{ProfilEquipement, ReglagesEffectifs};

/// Espace de noms XML de NETCONF (RFC 6241 §3.1).
pub const ESPACE_NETCONF: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";
/// Capacité `base:1.0`.
pub const CAP_BASE_1_0: &str = "urn:ietf:params:netconf:base:1.0";
/// Capacité `base:1.1`.
pub const CAP_BASE_1_1: &str = "urn:ietf:params:netconf:base:1.1";
/// Capacité `:writable-running`.
pub const CAP_WRITABLE_RUNNING: &str = "urn:ietf:params:netconf:capability:writable-running:1.0";
/// Capacité `:candidate`.
pub const CAP_CANDIDATE: &str = "urn:ietf:params:netconf:capability:candidate:1.0";
/// Capacité `:confirmed-commit` (lue en J1, utilisée en J2).
pub const CAP_CONFIRMED_COMMIT: &str = "urn:ietf:params:netconf:capability:confirmed-commit:1.1";
/// Capacité `:rollback-on-error`.
pub const CAP_ROLLBACK_ON_ERROR: &str = "urn:ietf:params:netconf:capability:rollback-on-error:1.0";
/// Capacité `:validate` (version 1.1 ; la 1.0 est aussi reconnue).
pub const CAP_VALIDATE: &str = "urn:ietf:params:netconf:capability:validate:1.1";
/// Capacité `:startup`.
pub const CAP_STARTUP: &str = "urn:ietf:params:netconf:capability:startup:1.0";
/// Capacité `:xpath`.
pub const CAP_XPATH: &str = "urn:ietf:params:netconf:capability:xpath:1.0";
/// Capacité `ietf-netconf-monitoring` (RFC 6022), qui apporte `get-schema`.
pub const CAP_MONITORING: &str = "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring";

/// Capacités annoncées par l'équipement dans son `<hello>`.
///
/// Les champs sont publics : les doublures de M4 et M5 construisent une valeur à la main
/// (`Default` = rien d'annoncé). Les capacités se reconnaissent à l'URI **sans** ses paramètres
/// (`?...`) ; une capacité inconnue est gardée dans `toutes` et ignorée (RFC 6241 §8).
///
/// ```
/// use nos_connect::netconf_client::Capacites;
/// let c = Capacites { candidate: true, validate: true, ..Capacites::default() };
/// assert!(c.candidate && !c.writable_running);
/// ```
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Capacites {
    /// `base:1.0` annoncée.
    pub base_1_0: bool,
    /// `base:1.1` annoncée.
    pub base_1_1: bool,
    /// `:candidate`.
    pub candidate: bool,
    /// `:writable-running`.
    pub writable_running: bool,
    /// `:validate` (1.0 ou 1.1).
    pub validate: bool,
    /// `:confirmed-commit` (1.0 ou 1.1). Lue en J1, utilisée en J2.
    pub confirmed_commit: bool,
    /// `:rollback-on-error`.
    pub rollback_on_error: bool,
    /// `:startup`.
    pub startup: bool,
    /// `:xpath`.
    pub xpath: bool,
    /// Module `ietf-netconf-monitoring` annoncé (condition de `get-schema`).
    pub monitoring: bool,
    /// Capacité `with-defaults` (RFC 6243 §4.3) analysée par `nos_data`, si annoncée. C'est une
    /// **déclaration** de ce que fait l'équipement (mode de base, modes aussi acceptés), pas une
    /// demande : en J1 le client n'écrit jamais le paramètre `with-defaults` dans `get-config` ni
    /// `get`, et lit la configuration dans le mode de base annoncé.
    pub avec_defauts: Option<CapaciteAvecDefauts>,
    /// Capacité `yang-library` (RFC 7950 §5.6.4), si annoncée.
    pub bibliotheque: Option<IdentifiantBibliotheque>,
    /// URI des modules annoncés (celles qui portent un paramètre `module=`), telles que
    /// reçues, dans l'ordre du `<hello>`.
    pub modules_annonces: Vec<String>,
    /// Toutes les capacités, telles que reçues, dans l'ordre du `<hello>`.
    pub toutes: Vec<String>,
}

impl Capacites {
    /// Analyse une liste d'URI de capacités.
    pub fn depuis_uris(uris: &[String]) -> Result<Capacites, ErreurConnexion> {
        let mut c = Capacites {
            toutes: uris.to_vec(),
            ..Capacites::default()
        };

        for uri in uris {
            let base = uri.split('?').next().unwrap_or(uri.as_str());

            match base {
                CAP_BASE_1_0 => c.base_1_0 = true,
                CAP_BASE_1_1 => c.base_1_1 = true,
                CAP_WRITABLE_RUNNING => c.writable_running = true,
                CAP_CANDIDATE => c.candidate = true,
                CAP_CONFIRMED_COMMIT
                | "urn:ietf:params:netconf:capability:confirmed-commit:1.0" => {
                    c.confirmed_commit = true;
                }
                CAP_ROLLBACK_ON_ERROR => c.rollback_on_error = true,
                CAP_VALIDATE | "urn:ietf:params:netconf:capability:validate:1.0" => {
                    c.validate = true;
                }
                CAP_STARTUP => c.startup = true,
                CAP_XPATH => c.xpath = true,
                _ => {}
            }

            if base == CAP_MONITORING {
                c.monitoring = true;
            }

            if base == "urn:ietf:params:netconf:capability:with-defaults:1.0" {
                match CapaciteAvecDefauts::analyser(uri) {
                    Ok(wd) => c.avec_defauts = wd,
                    Err(e) => return Err(ErreurConnexion::Donnees(e)),
                }
            }

            if uri.contains("?module=") || uri.contains("&module=") {
                c.modules_annonces.push(uri.clone());
            }
        }

        c.bibliotheque = analyser_identifiant_bibliotheque(uris)?;

        Ok(c)
    }

    /// Analyse un document `<hello>` (octets d'un message complet, d'un fichier de test par
    /// exemple). Le `session-id`, s'il y en a un, est ignoré ici.
    pub fn depuis_hello_xml(hello: &[u8]) -> Result<Capacites, ErreurConnexion> {
        let (caps, _) = analyser_hello_xml(hello)?;
        Capacites::depuis_uris(&caps)
    }

    /// `true` si une capacité reçue a cette URI, paramètres exclus de la comparaison.
    pub fn annonce(&self, uri: &str) -> bool {
        self.toutes.iter().any(|c| c.split('?').next() == Some(uri))
    }
}

/// Analyse locale de la capacité `yang-library`.
fn analyser_identifiant_bibliotheque(
    uris: &[String],
) -> Result<Option<IdentifiantBibliotheque>, ErreurConnexion> {
    let mut cand_1_1: Option<&String> = None;
    let mut cand_1_0: Option<&String> = None;

    for u in uris {
        let base = u.split('?').next().unwrap_or(u.as_str());
        if base == "urn:ietf:params:netconf:capability:yang-library:1.1" {
            cand_1_1 = Some(u);
        } else if base == "urn:ietf:params:netconf:capability:yang-library:1.0" {
            cand_1_0 = Some(u);
        }
    }

    if let Some(u) = cand_1_1 {
        let mut revision = None;
        let mut content_id = None;
        if let Some(query) = u.split('?').nth(1) {
            for param in query.split('&') {
                if let Some((cle, val)) = param.split_once('=') {
                    let dec = decoder_pourcentage(val)?;
                    if cle == "revision" {
                        if revision.is_some() {
                            return Err(ErreurConnexion::Schema(
                                nos_yang::erreurs::ErreurYang::BibliothequeInvalide {
                                    raison: "paramètre 'revision' répété dans yang-library 1.1"
                                        .to_owned(),
                                },
                            ));
                        }
                        if !dec.is_empty() {
                            revision = Some(dec);
                        }
                    } else if cle == "content-id" {
                        if content_id.is_some() {
                            return Err(ErreurConnexion::Schema(
                                nos_yang::erreurs::ErreurYang::BibliothequeInvalide {
                                    raison: "paramètre 'content-id' répété dans yang-library 1.1"
                                        .to_owned(),
                                },
                            ));
                        }
                        if !dec.is_empty() {
                            content_id = Some(dec);
                        }
                    }
                }
            }
        }
        match (revision, content_id) {
            (Some(rev), Some(cid)) => Ok(Some(IdentifiantBibliotheque::Rfc8525 {
                revision: rev,
                content_id: cid,
            })),
            _ => Err(ErreurConnexion::Schema(
                nos_yang::erreurs::ErreurYang::BibliothequeInvalide {
                    raison: "paramètre obligatoire absent de yang-library 1.1".to_owned(),
                },
            )),
        }
    } else if let Some(u) = cand_1_0 {
        let mut revision = None;
        let mut module_set_id = None;
        if let Some(query) = u.split('?').nth(1) {
            for param in query.split('&') {
                if let Some((cle, val)) = param.split_once('=') {
                    let dec = decoder_pourcentage(val)?;
                    if cle == "revision" {
                        if revision.is_some() {
                            return Err(ErreurConnexion::Schema(
                                nos_yang::erreurs::ErreurYang::BibliothequeInvalide {
                                    raison: "paramètre 'revision' répété dans yang-library 1.0"
                                        .to_owned(),
                                },
                            ));
                        }
                        if !dec.is_empty() {
                            revision = Some(dec);
                        }
                    } else if cle == "module-set-id" {
                        if module_set_id.is_some() {
                            return Err(ErreurConnexion::Schema(
                                nos_yang::erreurs::ErreurYang::BibliothequeInvalide {
                                    raison:
                                        "paramètre 'module-set-id' répété dans yang-library 1.0"
                                            .to_owned(),
                                },
                            ));
                        }
                        if !dec.is_empty() {
                            module_set_id = Some(dec);
                        }
                    }
                }
            }
        }
        match (revision, module_set_id) {
            (Some(rev), Some(msid)) => Ok(Some(IdentifiantBibliotheque::Rfc7895 {
                revision: rev,
                module_set_id: msid,
            })),
            _ => Err(ErreurConnexion::Schema(
                nos_yang::erreurs::ErreurYang::BibliothequeInvalide {
                    raison: "paramètre obligatoire absent de yang-library 1.0".to_owned(),
                },
            )),
        }
    } else {
        Ok(None)
    }
}

fn decoder_pourcentage(s: &str) -> Result<String, ErreurConnexion> {
    let mut octets = Vec::with_capacity(s.len());
    let mut chars = s.as_bytes().iter();
    while let Some(&b) = chars.next() {
        if b == b'%' {
            let h1 = chars.next().copied().ok_or_else(|| {
                ErreurConnexion::Schema(nos_yang::erreurs::ErreurYang::BibliothequeInvalide {
                    raison: "encodage en pourcentage incomplet".to_owned(),
                })
            })?;
            let h2 = chars.next().copied().ok_or_else(|| {
                ErreurConnexion::Schema(nos_yang::erreurs::ErreurYang::BibliothequeInvalide {
                    raison: "encodage en pourcentage incomplet".to_owned(),
                })
            })?;
            let v1 = char_hex_val(h1).ok_or_else(|| {
                ErreurConnexion::Schema(nos_yang::erreurs::ErreurYang::BibliothequeInvalide {
                    raison: "caractère hexadécimal invalide".to_owned(),
                })
            })?;
            let v2 = char_hex_val(h2).ok_or_else(|| {
                ErreurConnexion::Schema(nos_yang::erreurs::ErreurYang::BibliothequeInvalide {
                    raison: "caractère hexadécimal invalide".to_owned(),
                })
            })?;
            octets.push((v1 << 4) | v2);
        } else {
            octets.push(b);
        }
    }
    String::from_utf8(octets).map_err(|_| {
        ErreurConnexion::Schema(nos_yang::erreurs::ErreurYang::BibliothequeInvalide {
            raison: "chaîne UTF-8 invalide après décodage de pourcentage".to_owned(),
        })
    })
}

fn char_hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Analyse un document XML `<hello>` et rend `(capacités, session_id_optionnel)`.
fn analyser_hello_xml(hello: &[u8]) -> Result<(Vec<String>, Option<u32>), ErreurConnexion> {
    let texte = std::str::from_utf8(hello).map_err(|e| ErreurConnexion::XmlInvalide {
        raison: format!("UTF-8 invalide : {e}"),
    })?;

    if texte.contains("<!DOCTYPE") {
        return Err(ErreurConnexion::XmlInvalide {
            raison: "déclaration <!DOCTYPE interdite".to_owned(),
        });
    }

    let mut reader = Reader::from_str(texte);
    reader.config_mut().trim_text(true);
    reader.config_mut().allow_dangling_amp = true;

    let mut buf = Vec::new();
    let mut racine_trouvee = false;
    let mut dans_capabilities = false;
    let mut dans_capability = false;
    let mut dans_session_id = false;
    let mut capacites = Vec::new();
    let mut texte_courant = String::new();
    let mut session_id = None;
    let mut a_element_capabilities = false;

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => {
                let local = e.local_name();
                if !racine_trouvee {
                    if local.as_ref() != "hello" {
                        return Err(ErreurConnexion::XmlInvalide {
                            raison: format!(
                                "élément racine attendu 'hello', trouvé '{}'",
                                local.as_ref()
                            ),
                        });
                    }
                    let mut ns_ok = false;
                    for attr in e.attributes().flatten() {
                        let k = attr.key.as_ref();
                        if (k == "xmlns" || k.starts_with("xmlns:"))
                            && attr.value.as_ref() == ESPACE_NETCONF
                        {
                            ns_ok = true;
                            break;
                        }
                    }
                    if !ns_ok {
                        return Err(ErreurConnexion::XmlInvalide {
                            raison: "espace de noms NETCONF manquant sur <hello>".to_owned(),
                        });
                    }
                    racine_trouvee = true;
                } else if local.as_ref() == "capabilities" {
                    dans_capabilities = true;
                    a_element_capabilities = true;
                } else if dans_capabilities && local.as_ref() == "capability" {
                    dans_capability = true;
                    texte_courant.clear();
                } else if local.as_ref() == "session-id" {
                    dans_session_id = true;
                    texte_courant.clear();
                }
            }
            Ok(Event::Text(ref e)) => {
                if dans_capability || dans_session_id {
                    let dec = match quick_xml::escape::unescape(e.as_ref()) {
                        Ok(s) => s,
                        Err(_) => std::borrow::Cow::Borrowed(e.as_ref()),
                    };
                    texte_courant.push_str(&dec);
                }
            }
            Ok(Event::GeneralRef(ref r)) => {
                if dans_capability || dans_session_id {
                    let ref_str = format!("&{};", r.as_ref());
                    let s = quick_xml::escape::unescape(&ref_str).map_err(|err| {
                        ErreurConnexion::XmlInvalide {
                            raison: format!("entité XML invalide : {err}"),
                        }
                    })?;
                    texte_courant.push_str(&s);
                }
            }
            Ok(Event::End(ref e)) => {
                let local = e.local_name();
                if local.as_ref() == "capabilities" {
                    dans_capabilities = false;
                } else if dans_capabilities && local.as_ref() == "capability" {
                    dans_capability = false;
                    let trimmed = texte_courant.trim();
                    if !trimmed.is_empty() {
                        capacites.push(trimmed.to_owned());
                    }
                    texte_courant.clear();
                } else if local.as_ref() == "session-id" {
                    dans_session_id = false;
                    let trimmed = texte_courant.trim();
                    if let Some(id) = trimmed.parse::<u32>().ok().filter(|&id| id >= 1) {
                        session_id = Some(id);
                    }
                    texte_courant.clear();
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(ErreurConnexion::XmlInvalide {
                    raison: format!("erreur XML : {e}"),
                });
            }
            _ => {}
        }
        buf.clear();
    }

    if !racine_trouvee || !a_element_capabilities {
        return Err(ErreurConnexion::HelloInvalide {
            raison: "élément <capabilities> absent du <hello>".to_owned(),
        });
    }

    Ok((capacites, session_id))
}

/// Filtre de lecture (`<filter>`, RFC 6241 §6 et §8.9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Filtre {
    /// Filtre de sous-arbre : contenu XML du `<filter type="subtree">`, octets copiés tels quels.
    SousArbre(Vec<u8>),
    /// Filtre XPath (`<filter type="xpath" select="…"/>`) ; exige `:xpath`.
    XPath(String),
}

/// Paramètre `test-option` d'`edit-config` (RFC 6241 §8.6.5.1 ; exige `:validate`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OptionTest {
    /// `test-then-set`.
    TestThenSet,
    /// `set`.
    Set,
    /// `test-only`.
    TestOnly,
}

impl OptionTest {
    fn chaine(self) -> &'static str {
        match self {
            OptionTest::TestThenSet => "test-then-set",
            OptionTest::Set => "set",
            OptionTest::TestOnly => "test-only",
        }
    }
}

/// Paramètre `error-option` d'`edit-config` (RFC 6241 §7.2 ; `rollback-on-error` exige
/// `:rollback-on-error`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OptionErreur {
    /// `stop-on-error`.
    StopOnError,
    /// `continue-on-error`.
    ContinueOnError,
    /// `rollback-on-error`.
    RollbackOnError,
}

impl OptionErreur {
    fn chaine(self) -> &'static str {
        match self {
            OptionErreur::StopOnError => "stop-on-error",
            OptionErreur::ContinueOnError => "continue-on-error",
            OptionErreur::RollbackOnError => "rollback-on-error",
        }
    }
}

/// Paramètres facultatifs d'`edit-config` (RFC 6241 §7.2).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct OptionsEdition {
    /// `default-operation` (`merge`, `replace`, `none`).
    pub operation_defaut: Option<OperationParDefaut>,
    /// `test-option` ; exige `:validate`.
    pub test: Option<OptionTest>,
    /// `error-option` ; `RollbackOnError` exige `:rollback-on-error`.
    pub erreur: Option<OptionErreur>,
}

/// Observateur des échanges, pour prouver ce qui est réellement envoyé.
pub trait ObservateurEchanges: Send + Sync {
    /// Message complet envoyé à l'équipement (sans découpage).
    fn envoye(&self, message: &[u8]);
    /// Message complet reçu de l'équipement (sans découpage).
    fn recu(&self, message: &[u8]);
}

/// Trait d'effacement de type pour le transport sous-jacent.
trait TransportClient: Send {
    fn envoyer_msg<'a>(
        &'a mut self,
        corps: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), ErreurConnexion>> + Send + 'a>>;

    fn recevoir_msg<'a>(
        &'a mut self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, ErreurConnexion>> + Send + 'a>>;

    fn fermer_transport(
        self: Box<Self>,
    ) -> Pin<Box<dyn Future<Output = Result<(), ErreurConnexion>> + Send>>;
}

impl<F> TransportClient for TransportNetconf<F>
where
    F: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    fn envoyer_msg<'a>(
        &'a mut self,
        corps: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), ErreurConnexion>> + Send + 'a>> {
        Box::pin(self.envoyer(corps))
    }

    fn recevoir_msg<'a>(
        &'a mut self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, ErreurConnexion>> + Send + 'a>> {
        Box::pin(self.recevoir())
    }

    fn fermer_transport(
        self: Box<Self>,
    ) -> Pin<Box<dyn Future<Output = Result<(), ErreurConnexion>> + Send>> {
        Box::pin((*self).fermer())
    }
}

/// Client d'une session NETCONF ouverte.
pub struct ClientNetconf {
    transport: Option<Box<dyn TransportClient>>,
    capacites: Capacites,
    id_session: u32,
    utilisable: bool,
    prochain_message_id: u32,
    derniers_avertissements: Vec<ErreurRpc>,
    observateur: Option<Arc<dyn ObservateurEchanges>>,
    nom_equipement: String,
    reglages: Option<ReglagesEffectifs>,
    delais: DelaisTransport,
}

impl ClientNetconf {
    /// Ouvre la session : envoie le `<hello>` du client **sans attendre** celui du serveur,
    /// lit le `<hello>` du serveur, choisit la version de base, passe aux morceaux si `base:1.1` est commune.
    pub async fn ouvrir<F>(
        transport: TransportNetconf<F>,
        capacites_client: &[String],
    ) -> Result<ClientNetconf, ErreurConnexion>
    where
        F: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::ouvrir_avec_observateur(transport, capacites_client, None).await
    }

    /// Comme [`ClientNetconf::ouvrir`], avec un observateur qui voit aussi les deux `<hello>`.
    pub async fn ouvrir_avec_observateur<F>(
        mut transport: TransportNetconf<F>,
        capacites_client: &[String],
        observateur: Option<Arc<dyn ObservateurEchanges>>,
    ) -> Result<ClientNetconf, ErreurConnexion>
    where
        F: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let nom_eq = transport.nom().to_owned();
        let delais = transport.delais();

        let client_a_base = capacites_client
            .iter()
            .any(|c| c == CAP_BASE_1_0 || c == CAP_BASE_1_1);
        if !client_a_base {
            return Err(ErreurConnexion::Operation {
                equipement: nom_eq,
                operation: "hello".to_owned(),
                source: Box::new(ErreurConnexion::HelloInvalide {
                    raison: "aucune capacité de base annoncée par le client".to_owned(),
                }),
            });
        }

        let mut hello_client = format!("<hello xmlns=\"{ESPACE_NETCONF}\"><capabilities>");
        for c in capacites_client {
            hello_client.push_str("<capability>");
            hello_client.push_str(&echapper_texte(c));
            hello_client.push_str("</capability>");
        }
        hello_client.push_str("</capabilities></hello>");

        let octets_client = hello_client.as_bytes();
        if let Some(ref obs) = observateur {
            obs.envoye(octets_client);
        }

        let res_envoi = transport.envoyer(octets_client).await;
        if let Err(e) = res_envoi {
            return Err(ErreurConnexion::Operation {
                equipement: nom_eq,
                operation: "hello".to_owned(),
                source: Box::new(e),
            });
        }

        let recu = match transport.recevoir().await {
            Ok(msg) => msg,
            Err(e) => {
                let err_finale = if let ErreurConnexion::DelaiDepasse { .. } = e {
                    ErreurConnexion::DelaiDepasse {
                        operation: "hello".to_owned(),
                        duree: delais.reponse,
                    }
                } else {
                    e
                };
                return Err(ErreurConnexion::Operation {
                    equipement: nom_eq,
                    operation: "hello".to_owned(),
                    source: Box::new(err_finale),
                });
            }
        };

        if let Some(ref obs) = observateur {
            obs.recu(&recu);
        }

        let (serveur_caps, session_id_opt) = match analyser_hello_xml(&recu) {
            Ok(r) => r,
            Err(e) => {
                return Err(ErreurConnexion::Operation {
                    equipement: nom_eq,
                    operation: "hello".to_owned(),
                    source: Box::new(e),
                });
            }
        };

        let session_id = match session_id_opt {
            Some(id) if id >= 1 => id,
            _ => {
                return Err(ErreurConnexion::Operation {
                    equipement: nom_eq,
                    operation: "hello".to_owned(),
                    source: Box::new(ErreurConnexion::HelloInvalide {
                        raison: "session-id manquant ou nul dans le <hello> du serveur".to_owned(),
                    }),
                });
            }
        };

        let cap_serveur = match Capacites::depuis_uris(&serveur_caps) {
            Ok(c) => c,
            Err(e) => {
                return Err(ErreurConnexion::Operation {
                    equipement: nom_eq,
                    operation: "hello".to_owned(),
                    source: Box::new(e),
                });
            }
        };

        let client_a_1_1 = capacites_client.iter().any(|c| c == CAP_BASE_1_1);
        let client_a_1_0 = capacites_client.iter().any(|c| c == CAP_BASE_1_0);

        let commun_1_1 = client_a_1_1 && cap_serveur.base_1_1;
        let commun_1_0 = client_a_1_0 && cap_serveur.base_1_0;

        if !commun_1_1 && !commun_1_0 {
            return Err(ErreurConnexion::Operation {
                equipement: nom_eq,
                operation: "hello".to_owned(),
                source: Box::new(ErreurConnexion::AucuneVersionCommune),
            });
        }

        if commun_1_1 {
            transport.passer_aux_morceaux();
        }

        Ok(ClientNetconf {
            transport: Some(Box::new(transport)),
            capacites: cap_serveur,
            id_session: session_id,
            utilisable: true,
            prochain_message_id: 1,
            derniers_avertissements: Vec::new(),
            observateur,
            nom_equipement: nom_eq,
            reglages: None,
            delais,
        })
    }

    /// Branche un observateur pour les messages suivants (remplace le précédent).
    pub fn avec_observateur(mut self, observateur: Arc<dyn ObservateurEchanges>) -> ClientNetconf {
        self.observateur = Some(observateur);
        self
    }

    /// Donne à l'équipement un nom pour les erreurs (par défaut le nom du transport).
    pub fn avec_nom(mut self, nom: &str) -> ClientNetconf {
        self.nom_equipement = nom.to_owned();
        self
    }

    /// Capacités annoncées par l'équipement.
    pub fn capacites(&self) -> &Capacites {
        &self.capacites
    }

    /// Réglages du profil calculés à l'ouverture.
    pub fn reglages(&self) -> Option<&ReglagesEffectifs> {
        self.reglages.as_ref()
    }

    /// Attache des réglages à un client ouvert à la main (tests).
    pub fn avec_reglages(mut self, reglages: ReglagesEffectifs) -> ClientNetconf {
        self.reglages = Some(reglages);
        self
    }

    /// `session-id` donné par l'équipement dans son `<hello>`.
    pub fn id_session(&self) -> u32 {
        self.id_session
    }

    /// `true` tant que la session peut servir.
    pub fn est_utilisable(&self) -> bool {
        self.utilisable
    }

    /// Avertissements de la dernière opération réussie.
    pub fn derniers_avertissements(&self) -> &[ErreurRpc] {
        &self.derniers_avertissements
    }

    /// Exécute un échange RPC complet avec gestion du `message-id`, délais, annulation et observation.
    async fn executer_rpc(
        &mut self,
        operation: &str,
        corps_rpc: &[u8],
    ) -> Result<Vec<u8>, ErreurConnexion> {
        if !self.utilisable {
            return Err(ErreurConnexion::Operation {
                equipement: self.nom_equipement.clone(),
                operation: operation.to_owned(),
                source: Box::new(ErreurConnexion::SessionFermee),
            });
        }

        self.derniers_avertissements.clear();

        let msg_id = self.prochain_message_id;
        self.prochain_message_id = self.prochain_message_id.saturating_add(1);

        let mut requete =
            format!("<rpc message-id=\"{msg_id}\" xmlns=\"{ESPACE_NETCONF}\">").into_bytes();
        requete.extend_from_slice(corps_rpc);
        requete.extend_from_slice(b"</rpc>");

        if let Some(ref obs) = self.observateur {
            obs.envoye(&requete);
        }

        struct InvalidationGuard<'a> {
            utilisable: &'a mut bool,
            desactiver: bool,
        }
        impl<'a> Drop for InvalidationGuard<'a> {
            fn drop(&mut self) {
                if !self.desactiver {
                    *self.utilisable = false;
                }
            }
        }

        let mut guard = InvalidationGuard {
            utilisable: &mut self.utilisable,
            desactiver: false,
        };

        let transport = match self.transport.as_mut() {
            Some(t) => t,
            None => {
                guard.desactiver = true;
                return Err(ErreurConnexion::Operation {
                    equipement: self.nom_equipement.clone(),
                    operation: operation.to_owned(),
                    source: Box::new(ErreurConnexion::SessionFermee),
                });
            }
        };

        let res_envoi = transport.envoyer_msg(&requete).await;

        if let Err(e) = res_envoi {
            *guard.utilisable = false;
            let err = if let ErreurConnexion::DelaiDepasse { .. } = e {
                ErreurConnexion::DelaiDepasse {
                    operation: operation.to_owned(),
                    duree: self.delais.reponse,
                }
            } else {
                e
            };
            return Err(ErreurConnexion::Operation {
                equipement: self.nom_equipement.clone(),
                operation: operation.to_owned(),
                source: Box::new(err),
            });
        }

        let recu = match transport.recevoir_msg().await {
            Ok(msg) => msg,
            Err(e) => {
                *guard.utilisable = false;
                let err = if let ErreurConnexion::DelaiDepasse { .. } = e {
                    ErreurConnexion::DelaiDepasse {
                        operation: operation.to_owned(),
                        duree: self.delais.reponse,
                    }
                } else {
                    e
                };
                return Err(ErreurConnexion::Operation {
                    equipement: self.nom_equipement.clone(),
                    operation: operation.to_owned(),
                    source: Box::new(err),
                });
            }
        };

        if let Some(ref obs) = self.observateur {
            obs.recu(&recu);
        }

        let reponse_analyse = analyser_reponse_rpc(&recu, msg_id, &self.nom_equipement);
        match reponse_analyse {
            Ok(reponse) => {
                guard.desactiver = true;
                self.derniers_avertissements = reponse.avertissements;
                Ok(reponse.contenu_brut)
            }
            Err(e) => {
                if let ErreurConnexion::Rpc { .. } = e {
                    guard.desactiver = true;
                } else {
                    *guard.utilisable = false;
                }
                Err(ErreurConnexion::Operation {
                    equipement: self.nom_equipement.clone(),
                    operation: operation.to_owned(),
                    source: Box::new(e),
                })
            }
        }
    }

    fn verifier_datastore(
        &self,
        ds: IdDatastore,
        op: &str,
    ) -> Result<&'static str, ErreurConnexion> {
        match ds {
            IdDatastore::Running => Ok("running"),
            IdDatastore::Candidate => {
                if !self.capacites.candidate {
                    return Err(ErreurConnexion::Operation {
                        equipement: self.nom_equipement.clone(),
                        operation: op.to_owned(),
                        source: Box::new(ErreurConnexion::CapaciteAbsente {
                            capacite: ":candidate".to_owned(),
                        }),
                    });
                }
                Ok("candidate")
            }
            IdDatastore::Startup => {
                if !self.capacites.startup {
                    return Err(ErreurConnexion::Operation {
                        equipement: self.nom_equipement.clone(),
                        operation: op.to_owned(),
                        source: Box::new(ErreurConnexion::CapaciteAbsente {
                            capacite: ":startup".to_owned(),
                        }),
                    });
                }
                Ok("startup")
            }
            IdDatastore::Intended => Err(ErreurConnexion::Operation {
                equipement: self.nom_equipement.clone(),
                operation: op.to_owned(),
                source: Box::new(ErreurConnexion::CapaciteAbsente {
                    capacite: "datastore intended".to_owned(),
                }),
            }),
            IdDatastore::Operational => Err(ErreurConnexion::Operation {
                equipement: self.nom_equipement.clone(),
                operation: op.to_owned(),
                source: Box::new(ErreurConnexion::CapaciteAbsente {
                    capacite: "datastore operational".to_owned(),
                }),
            }),
        }
    }

    /// `<get-config>` (RFC 6241 §7.1). Rend l'intérieur de `<data>`.
    pub async fn get_config(
        &mut self,
        source: IdDatastore,
        filtre: Option<&Filtre>,
    ) -> Result<Vec<u8>, ErreurConnexion> {
        let nom_ds = self.verifier_datastore(source, "get-config")?;

        let mut corps = format!("<get-config><source><{nom_ds}/></source>").into_bytes();
        if let Some(f) = filtre {
            self.ecrire_filtre(&mut corps, f, "get-config")?;
        }
        corps.extend_from_slice(b"</get-config>");

        let reponse_rpc = self.executer_rpc("get-config", &corps).await?;
        extraire_data_avec_namespaces(&reponse_rpc, &self.nom_equipement, "get-config")
    }

    /// `<get>` (RFC 6241 §7.7) : configuration et état. Rend l'intérieur de `<data>`.
    pub async fn get(&mut self, filtre: Option<&Filtre>) -> Result<Vec<u8>, ErreurConnexion> {
        let mut corps = b"<get>".to_vec();
        if let Some(f) = filtre {
            self.ecrire_filtre(&mut corps, f, "get")?;
        }
        corps.extend_from_slice(b"</get>");

        let reponse_rpc = self.executer_rpc("get", &corps).await?;
        extraire_data_avec_namespaces(&reponse_rpc, &self.nom_equipement, "get")
    }

    fn ecrire_filtre(
        &self,
        buf: &mut Vec<u8>,
        f: &Filtre,
        op: &str,
    ) -> Result<(), ErreurConnexion> {
        match f {
            Filtre::SousArbre(octets) => {
                buf.extend_from_slice(b"<filter type=\"subtree\">");
                buf.extend_from_slice(octets);
                buf.extend_from_slice(b"</filter>");
                Ok(())
            }
            Filtre::XPath(select) => {
                if !self.capacites.xpath {
                    return Err(ErreurConnexion::Operation {
                        equipement: self.nom_equipement.clone(),
                        operation: op.to_owned(),
                        source: Box::new(ErreurConnexion::CapaciteAbsente {
                            capacite: ":xpath".to_owned(),
                        }),
                    });
                }
                let echappe = echapper_attribut(select);
                buf.extend_from_slice(
                    format!("<filter type=\"xpath\" select=\"{echappe}\"/>").as_bytes(),
                );
                Ok(())
            }
        }
    }

    /// `<edit-config>` (RFC 6241 §7.2). `config` est le contenu exact de `<config>` : aucun octet n'est modifié.
    pub async fn edit_config(
        &mut self,
        cible: IdDatastore,
        config: &[u8],
        options: &OptionsEdition,
    ) -> Result<(), ErreurConnexion> {
        if config.is_empty() {
            return Err(ErreurConnexion::Operation {
                equipement: self.nom_equipement.clone(),
                operation: "edit-config".to_owned(),
                source: Box::new(ErreurConnexion::XmlInvalide {
                    raison: "charge <config> vide refusée".to_owned(),
                }),
            });
        }

        let nom_ds = self.verifier_datastore(cible, "edit-config")?;

        if cible == IdDatastore::Running && !self.capacites.writable_running {
            return Err(ErreurConnexion::Operation {
                equipement: self.nom_equipement.clone(),
                operation: "edit-config".to_owned(),
                source: Box::new(ErreurConnexion::CapaciteAbsente {
                    capacite: ":writable-running".to_owned(),
                }),
            });
        }

        if options.test.is_some() && !self.capacites.validate {
            return Err(ErreurConnexion::Operation {
                equipement: self.nom_equipement.clone(),
                operation: "edit-config".to_owned(),
                source: Box::new(ErreurConnexion::CapaciteAbsente {
                    capacite: ":validate".to_owned(),
                }),
            });
        }

        if options.erreur == Some(OptionErreur::RollbackOnError)
            && !self.capacites.rollback_on_error
        {
            return Err(ErreurConnexion::Operation {
                equipement: self.nom_equipement.clone(),
                operation: "edit-config".to_owned(),
                source: Box::new(ErreurConnexion::CapaciteAbsente {
                    capacite: ":rollback-on-error".to_owned(),
                }),
            });
        }

        let mut corps = format!("<edit-config><target><{nom_ds}/></target>");
        if let Some(op_def) = options.operation_defaut {
            corps.push_str(&format!(
                "<default-operation>{}</default-operation>",
                op_def.nom_xml()
            ));
        }
        if let Some(t) = options.test {
            corps.push_str(&format!("<test-option>{}</test-option>", t.chaine()));
        }
        if let Some(err) = options.erreur {
            corps.push_str(&format!("<error-option>{}</error-option>", err.chaine()));
        }

        corps.push_str("<config>");
        let mut octets_corps = corps.into_bytes();
        octets_corps.extend_from_slice(config);
        octets_corps.extend_from_slice(b"</config></edit-config>");

        let reponse = self.executer_rpc("edit-config", &octets_corps).await?;
        verifier_reponse_ok(&reponse, &self.nom_equipement, "edit-config")
    }

    /// `<lock>` (RFC 6241 §7.5).
    pub async fn lock(&mut self, cible: IdDatastore) -> Result<(), ErreurConnexion> {
        let nom_ds = self.verifier_datastore(cible, "lock")?;
        let corps = format!("<lock><target><{nom_ds}/></target></lock>");
        let reponse = self.executer_rpc("lock", corps.as_bytes()).await?;
        verifier_reponse_ok(&reponse, &self.nom_equipement, "lock")
    }

    /// `<unlock>` (RFC 6241 §7.6).
    pub async fn unlock(&mut self, cible: IdDatastore) -> Result<(), ErreurConnexion> {
        let nom_ds = self.verifier_datastore(cible, "unlock")?;
        let corps = format!("<unlock><target><{nom_ds}/></target></unlock>");
        let reponse = self.executer_rpc("unlock", corps.as_bytes()).await?;
        verifier_reponse_ok(&reponse, &self.nom_equipement, "unlock")
    }

    /// `<commit/>` (RFC 6241 §8.3.4.1). Sans `confirmed` en J1.
    pub async fn commit(&mut self) -> Result<(), ErreurConnexion> {
        if !self.capacites.candidate {
            return Err(ErreurConnexion::Operation {
                equipement: self.nom_equipement.clone(),
                operation: "commit".to_owned(),
                source: Box::new(ErreurConnexion::CapaciteAbsente {
                    capacite: ":candidate".to_owned(),
                }),
            });
        }
        let reponse = self.executer_rpc("commit", b"<commit/>").await?;
        verifier_reponse_ok(&reponse, &self.nom_equipement, "commit")
    }

    /// Commit confirmé (RFC 6241 §8.4.1) : `<commit><confirmed/><confirm-timeout>N</confirm-timeout>`
    /// suivi de `<persist>J</persist>` si `persist` est donné ; `N` est le délai en secondes entières.
    ///
    /// Contrôles locaux, sans rien envoyer : capacité `:confirmed-commit` annoncée (sinon
    /// `CapaciteAbsente`), délai d'au moins une seconde et jeton non vide (sinon `OperationRefusee`).
    /// Le jeton est échappé en XML.
    ///
    /// ```no_run
    /// # async fn f(mut client: nos_connect::netconf_client::ClientNetconf) {
    /// use std::time::Duration;
    /// let _ = client.commit_confirme(Duration::from_secs(90), Some("mon-jeton")).await;
    /// # }
    /// ```
    pub async fn commit_confirme(
        &mut self,
        delai: Duration,
        persist: Option<&str>,
    ) -> Result<(), ErreurConnexion> {
        if !self.capacites.confirmed_commit {
            return Err(erreur_capacite_confirmee(
                &self.nom_equipement,
                "commit",
                "confirmed-commit",
            ));
        }
        if delai < Duration::from_secs(1) {
            return Err(erreur_operation_refusee(
                &self.nom_equipement,
                "commit",
                "le délai de confirmation doit être d'au moins une seconde",
            ));
        }
        if persist.is_some_and(str::is_empty) {
            return Err(erreur_operation_refusee(
                &self.nom_equipement,
                "commit",
                "le jeton persist ne peut pas être vide",
            ));
        }
        if persist.is_some() && !self.capacites.annonce(CAP_CONFIRMED_COMMIT) {
            return Err(erreur_operation_refusee(
                &self.nom_equipement,
                "commit",
                "persist exige la capacité confirmed-commit:1.1",
            ));
        }

        let secondes = delai
            .as_secs()
            .saturating_add(u64::from(delai.subsec_nanos() > 0));
        let mut corps =
            format!("<commit><confirmed/><confirm-timeout>{secondes}</confirm-timeout>");
        if let Some(jeton) = persist {
            corps.push_str("<persist>");
            corps.push_str(&echapper_texte(jeton));
            corps.push_str("</persist>");
        }
        corps.push_str("</commit>");
        let reponse = self.executer_rpc("commit", corps.as_bytes()).await?;
        verifier_reponse_ok(&reponse, &self.nom_equipement, "commit")
    }

    /// Confirme un commit confirmé : `<commit/>` sans `persist_id` (même session), sinon
    /// `<commit><persist-id>J</persist-id></commit>` (RFC 6241 §8.4.1). Mêmes contrôles locaux.
    ///
    /// ```no_run
    /// # async fn f(mut client: nos_connect::netconf_client::ClientNetconf) {
    /// let _ = client.confirmer_commit(Some("mon-jeton")).await;
    /// # }
    /// ```
    pub async fn confirmer_commit(
        &mut self,
        persist_id: Option<&str>,
    ) -> Result<(), ErreurConnexion> {
        if !self.capacites.confirmed_commit {
            return Err(erreur_capacite_confirmee(
                &self.nom_equipement,
                "commit",
                "confirmed-commit",
            ));
        }
        if persist_id.is_some_and(str::is_empty) {
            return Err(erreur_operation_refusee(
                &self.nom_equipement,
                "commit",
                "le jeton persist-id ne peut pas être vide",
            ));
        }
        if persist_id.is_some() && !self.capacites.annonce(CAP_CONFIRMED_COMMIT) {
            return Err(erreur_operation_refusee(
                &self.nom_equipement,
                "commit",
                "persist-id exige la capacité confirmed-commit:1.1",
            ));
        }

        let corps = match persist_id {
            Some(jeton) => format!(
                "<commit><persist-id>{}</persist-id></commit>",
                echapper_texte(jeton)
            ),
            None => "<commit/>".to_owned(),
        };
        let reponse = self.executer_rpc("commit", corps.as_bytes()).await?;
        verifier_reponse_ok(&reponse, &self.nom_equipement, "commit")
    }

    /// Annule un commit confirmé : `<cancel-commit/>` ou
    /// `<cancel-commit><persist-id>J</persist-id></cancel-commit>` (RFC 6241 §8.4.4.1). Exige
    /// `:confirmed-commit:1.1` (sinon `CapaciteAbsente`).
    ///
    /// ```no_run
    /// # async fn f(mut client: nos_connect::netconf_client::ClientNetconf) {
    /// let _ = client.annuler_commit(None).await;
    /// # }
    /// ```
    pub async fn annuler_commit(
        &mut self,
        persist_id: Option<&str>,
    ) -> Result<(), ErreurConnexion> {
        if !self.capacites.annonce(CAP_CONFIRMED_COMMIT) {
            return Err(erreur_capacite_confirmee(
                &self.nom_equipement,
                "cancel-commit",
                "confirmed-commit:1.1",
            ));
        }
        if persist_id.is_some_and(str::is_empty) {
            return Err(erreur_operation_refusee(
                &self.nom_equipement,
                "cancel-commit",
                "le jeton persist-id ne peut pas être vide",
            ));
        }
        let corps = match persist_id {
            Some(jeton) => format!(
                "<cancel-commit><persist-id>{}</persist-id></cancel-commit>",
                echapper_texte(jeton)
            ),
            None => "<cancel-commit/>".to_owned(),
        };
        let reponse = self.executer_rpc("cancel-commit", corps.as_bytes()).await?;
        verifier_reponse_ok(&reponse, &self.nom_equipement, "cancel-commit")
    }

    /// Prolonge une attente : commit confirmé de suite qui identifie l'attente existante par son
    /// `persist-id` (RFC 6241 §8.4.1) :
    /// `<commit><confirmed/><confirm-timeout>N</confirm-timeout><persist-id>J</persist-id>[<persist>NJ</persist>]</commit>`.
    /// Mêmes contrôles locaux que `commit_confirme` ; `persist_id` vide : `OperationRefusee`.
    ///
    /// ```no_run
    /// # async fn f(mut client: nos_connect::netconf_client::ClientNetconf) {
    /// use std::time::Duration;
    /// let _ = client.commit_confirme_prolonge(Duration::from_secs(120), "mon-jeton", None).await;
    /// # }
    /// ```
    pub async fn commit_confirme_prolonge(
        &mut self,
        delai: Duration,
        persist_id: &str,
        nouveau_jeton: Option<&str>,
    ) -> Result<(), ErreurConnexion> {
        if !self.capacites.annonce(CAP_CONFIRMED_COMMIT) {
            return Err(erreur_capacite_confirmee(
                &self.nom_equipement,
                "commit",
                "confirmed-commit:1.1",
            ));
        }
        if delai < Duration::from_secs(1) {
            return Err(erreur_operation_refusee(
                &self.nom_equipement,
                "commit",
                "le délai de confirmation doit être d'au moins une seconde",
            ));
        }
        if persist_id.is_empty() || nouveau_jeton.is_some_and(str::is_empty) {
            return Err(erreur_operation_refusee(
                &self.nom_equipement,
                "commit",
                "les jetons persist-id et persist éventuel ne peuvent pas être vides",
            ));
        }

        let secondes = delai
            .as_secs()
            .saturating_add(u64::from(delai.subsec_nanos() > 0));
        let mut corps = format!(
            "<commit><confirmed/><confirm-timeout>{secondes}</confirm-timeout><persist-id>{}</persist-id>",
            echapper_texte(persist_id),
        );
        if let Some(jeton) = nouveau_jeton {
            corps.push_str("<persist>");
            corps.push_str(&echapper_texte(jeton));
            corps.push_str("</persist>");
        }
        corps.push_str("</commit>");
        let reponse = self.executer_rpc("commit", corps.as_bytes()).await?;
        verifier_reponse_ok(&reponse, &self.nom_equipement, "commit")
    }

    /// `<discard-changes/>` (RFC 6241 §8.3.4.2).
    pub async fn discard_changes(&mut self) -> Result<(), ErreurConnexion> {
        if !self.capacites.candidate {
            return Err(ErreurConnexion::Operation {
                equipement: self.nom_equipement.clone(),
                operation: "discard-changes".to_owned(),
                source: Box::new(ErreurConnexion::CapaciteAbsente {
                    capacite: ":candidate".to_owned(),
                }),
            });
        }
        let reponse = self
            .executer_rpc("discard-changes", b"<discard-changes/>")
            .await?;
        verifier_reponse_ok(&reponse, &self.nom_equipement, "discard-changes")
    }

    /// `<validate>` d'un datastore (RFC 6241 §8.6.4.1).
    pub async fn validate(&mut self, source: IdDatastore) -> Result<(), ErreurConnexion> {
        if !self.capacites.validate {
            return Err(ErreurConnexion::Operation {
                equipement: self.nom_equipement.clone(),
                operation: "validate".to_owned(),
                source: Box::new(ErreurConnexion::CapaciteAbsente {
                    capacite: ":validate".to_owned(),
                }),
            });
        }
        let nom_ds = self.verifier_datastore(source, "validate")?;
        let corps = format!("<validate><source><{nom_ds}/></source></validate>");
        let reponse = self.executer_rpc("validate", corps.as_bytes()).await?;
        verifier_reponse_ok(&reponse, &self.nom_equipement, "validate")
    }

    /// `<close-session/>` (RFC 6241 §7.8), puis fermeture du transport.
    pub async fn close_session(mut self) -> Result<(), ErreurConnexion> {
        let t = match self.transport.take() {
            Some(t) => t,
            None => return Ok(()),
        };

        if !self.utilisable {
            let _ = t.fermer_transport().await;
            return Ok(());
        }

        self.transport = Some(t);
        let res = self
            .executer_rpc("close-session", b"<close-session/>")
            .await;
        if let Some(t) = self.transport.take() {
            let _ = t.fermer_transport().await;
        }

        match res {
            Ok(rep) => verifier_reponse_ok(&rep, &self.nom_equipement, "close-session"),
            Err(e) => Err(e),
        }
    }

    /// `<copy-config>` (RFC 6241 §7.3) entre deux datastores.
    pub async fn copy_config(
        &mut self,
        source: IdDatastore,
        cible: IdDatastore,
    ) -> Result<(), ErreurConnexion> {
        let nom_source = self.verifier_datastore(source, "copy-config")?;
        let nom_cible = self.verifier_datastore(cible, "copy-config")?;

        if source == cible {
            return Err(ErreurConnexion::Operation {
                equipement: self.nom_equipement.clone(),
                operation: "copy-config".to_owned(),
                source: Box::new(ErreurConnexion::OperationRefusee {
                    raison: "source et cible de copy-config identiques".to_owned(),
                }),
            });
        }

        if cible == IdDatastore::Running && !self.capacites.writable_running {
            return Err(ErreurConnexion::Operation {
                equipement: self.nom_equipement.clone(),
                operation: "copy-config".to_owned(),
                source: Box::new(ErreurConnexion::CapaciteAbsente {
                    capacite: ":writable-running".to_owned(),
                }),
            });
        }

        let corps = format!(
            "<copy-config><target><{nom_cible}/></target><source><{nom_source}/></source></copy-config>"
        );
        let reponse = self.executer_rpc("copy-config", corps.as_bytes()).await?;
        verifier_reponse_ok(&reponse, &self.nom_equipement, "copy-config")
    }

    /// `<delete-config>` (RFC 6241 §7.4).
    pub async fn delete_config(&mut self, cible: IdDatastore) -> Result<(), ErreurConnexion> {
        if cible == IdDatastore::Running {
            return Err(ErreurConnexion::Operation {
                equipement: self.nom_equipement.clone(),
                operation: "delete-config".to_owned(),
                source: Box::new(ErreurConnexion::OperationRefusee {
                    raison: "suppression interdite pour le datastore running".to_owned(),
                }),
            });
        }

        let nom_cible = self.verifier_datastore(cible, "delete-config")?;
        let corps = format!("<delete-config><target><{nom_cible}/></target></delete-config>");
        let reponse = self.executer_rpc("delete-config", corps.as_bytes()).await?;
        verifier_reponse_ok(&reponse, &self.nom_equipement, "delete-config")
    }

    /// `<kill-session>` d'une autre session (RFC 6241 §7.9).
    pub async fn kill_session(&mut self, id: u32) -> Result<(), ErreurConnexion> {
        let corps = format!("<kill-session><session-id>{id}</session-id></kill-session>");
        let reponse = self.executer_rpc("kill-session", corps.as_bytes()).await?;
        verifier_reponse_ok(&reponse, &self.nom_equipement, "kill-session")
    }

    /// `<get-schema>` (RFC 6022 §3.1). Rend le texte du module (contenu de `<data>`, entités décodées).
    pub async fn get_schema(
        &mut self,
        identifiant: &str,
        version: Option<&str>,
        format: &str,
    ) -> Result<String, ErreurConnexion> {
        if !self.capacites.monitoring {
            return Err(ErreurConnexion::Operation {
                equipement: self.nom_equipement.clone(),
                operation: "get-schema".to_owned(),
                source: Box::new(ErreurConnexion::CapaciteAbsente {
                    capacite: "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring".to_owned(),
                }),
            });
        }

        let mut corps = format!(
            "<get-schema xmlns=\"{CAP_MONITORING}\"><identifier>{}</identifier>",
            echapper_texte(identifiant)
        );
        if let Some(v) = version {
            corps.push_str(&format!("<version>{}</version>", echapper_texte(v)));
        }
        corps.push_str(&format!(
            "<format>{}</format></get-schema>",
            echapper_texte(format)
        ));

        let reponse = self.executer_rpc("get-schema", corps.as_bytes()).await?;
        extraire_texte_schema(&reponse, &self.nom_equipement, "get-schema")
    }

    /// Envoie un corps de `<rpc>` quelconque et rend l'intérieur du `<rpc-reply>`.
    pub async fn rpc_brut(&mut self, contenu: &[u8]) -> Result<Vec<u8>, ErreurConnexion> {
        let reponse = self.executer_rpc("rpc-brut", contenu).await?;
        extraire_corps_rpc_reply(&reponse, &self.nom_equipement, "rpc-brut")
    }
}

fn echapper_texte(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(c),
        }
    }
    out
}

fn erreur_capacite_confirmee(equipement: &str, operation: &str, capacite: &str) -> ErreurConnexion {
    ErreurConnexion::Operation {
        equipement: equipement.to_owned(),
        operation: operation.to_owned(),
        source: Box::new(ErreurConnexion::CapaciteAbsente {
            capacite: capacite.to_owned(),
        }),
    }
}

fn erreur_operation_refusee(equipement: &str, operation: &str, raison: &str) -> ErreurConnexion {
    ErreurConnexion::Operation {
        equipement: equipement.to_owned(),
        operation: operation.to_owned(),
        source: Box::new(ErreurConnexion::OperationRefusee {
            raison: raison.to_owned(),
        }),
    }
}

fn echapper_attribut(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(c),
        }
    }
    out
}

struct AnalyseReponseRpc {
    contenu_brut: Vec<u8>,
    avertissements: Vec<ErreurRpc>,
}

/// Analyse un `<rpc-reply>` complet et vérifie le `message-id` et les éventuelles `<rpc-error>`.
fn analyser_reponse_rpc(
    xml: &[u8],
    attendu_id: u32,
    nom_equipement: &str,
) -> Result<AnalyseReponseRpc, ErreurConnexion> {
    let texte = std::str::from_utf8(xml).map_err(|e| ErreurConnexion::XmlInvalide {
        raison: format!("UTF-8 invalide dans la réponse : {e}"),
    })?;

    if texte.contains("<!DOCTYPE") {
        return Err(ErreurConnexion::XmlInvalide {
            raison: "déclaration <!DOCTYPE interdite dans <rpc-reply>".to_owned(),
        });
    }

    let mut reader = Reader::from_str(texte);
    let mut buf = Vec::new();
    let mut racine_trouvee = false;
    let mut message_id_recu = None;

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => {
                let local = e.local_name();
                if local.as_ref() == "rpc-reply" {
                    racine_trouvee = true;
                    for attr in e.attributes().flatten() {
                        if attr.key.as_ref() == "message-id" {
                            message_id_recu = Some(attr.value.as_ref().to_owned());
                            break;
                        }
                    }
                    break;
                } else {
                    return Err(ErreurConnexion::ReponseInattendue {
                        attendu: attendu_id.to_string(),
                        recu: None,
                        erreurs: Vec::new(),
                    });
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(ErreurConnexion::XmlInvalide {
                    raison: format!("erreur XML : {e}"),
                });
            }
            _ => {}
        }
        buf.clear();
    }

    if !racine_trouvee {
        return Err(ErreurConnexion::ReponseInattendue {
            attendu: attendu_id.to_string(),
            recu: None,
            erreurs: Vec::new(),
        });
    }

    let id_chaine = attendu_id.to_string();
    let id_correspond = message_id_recu.as_deref() == Some(&id_chaine);

    let erreurs = extraire_erreurs_rpc(xml)?;

    if !id_correspond {
        return Err(ErreurConnexion::ReponseInattendue {
            attendu: attendu_id.to_string(),
            recu: message_id_recu,
            erreurs,
        });
    }

    let au_moins_une_erreur = erreurs.iter().any(|e| e.severite == SeveriteRpc::Error);
    if au_moins_une_erreur {
        return Err(ErreurConnexion::Rpc {
            equipement: nom_equipement.to_owned(),
            erreurs,
        });
    }

    Ok(AnalyseReponseRpc {
        contenu_brut: xml.to_vec(),
        avertissements: erreurs,
    })
}

/// Analyse les éléments `<rpc-error>` d'un `<rpc-reply>`.
fn extraire_erreurs_rpc(xml: &[u8]) -> Result<Vec<ErreurRpc>, ErreurConnexion> {
    let texte = std::str::from_utf8(xml).map_err(|e| ErreurConnexion::XmlInvalide {
        raison: format!("UTF-8 invalide : {e}"),
    })?;

    let mut reader = Reader::from_str(texte);
    reader.config_mut().trim_text(true);
    reader.config_mut().allow_dangling_amp = true;

    let mut buf = Vec::new();
    let mut erreurs = Vec::new();
    let mut dans_rpc_error = false;
    let mut profondeur = 0usize;
    let mut profondeur_rpc_reply: Option<usize> = None;
    let mut profondeur_rpc_error: Option<usize> = None;

    let mut champ_courant: Option<String> = None;
    let mut texte_courant = String::new();

    let mut cur_type = TypeErreurRpc::Application;
    let mut cur_tag = EtiquetteRpc::OperationFailed;
    let mut cur_sev = SeveriteRpc::Error;
    let mut cur_app_tag = None;
    let mut cur_path = None;
    let mut cur_message = None;
    let mut cur_info = Vec::new();

    let mut dans_error_info = false;
    let mut element_info_nom = None;
    let mut element_info_ns = None;
    let mut element_info_pos_start = 0;
    let mut element_info_profondeur = 0;

    loop {
        let pos_avant = reader.buffer_position() as usize;
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => {
                let local = e.local_name();
                let nom_local = local.as_ref().to_owned();

                if profondeur_rpc_reply.is_none() && local.as_ref() == "rpc-reply" {
                    profondeur_rpc_reply = Some(profondeur);
                } else if !dans_rpc_error
                    && profondeur_rpc_reply == Some(profondeur.saturating_sub(1))
                    && local.as_ref() == "rpc-error"
                {
                    dans_rpc_error = true;
                    profondeur_rpc_error = Some(profondeur);
                    cur_type = TypeErreurRpc::Application;
                    cur_tag = EtiquetteRpc::OperationFailed;
                    cur_sev = SeveriteRpc::Error;
                    cur_app_tag = None;
                    cur_path = None;
                    cur_message = None;
                    cur_info.clear();
                    dans_error_info = false;
                } else if dans_rpc_error {
                    if !dans_error_info {
                        if local.as_ref() == "error-info" {
                            dans_error_info = true;
                        } else {
                            champ_courant = Some(nom_local);
                            texte_courant.clear();
                        }
                    } else if element_info_profondeur == 0 {
                        element_info_nom = Some(nom_local);
                        element_info_ns = None;
                        for a in e.attributes().flatten() {
                            let k = a.key.as_ref();
                            if k == "xmlns" {
                                element_info_ns = Some(a.value.as_ref().to_owned());
                            }
                        }
                        element_info_pos_start = reader.buffer_position() as usize;
                        element_info_profondeur = 1;
                        texte_courant.clear();
                    } else {
                        element_info_profondeur += 1;
                    }
                }
                profondeur += 1;
            }
            Ok(Event::Empty(ref e)) => {
                let local = e.local_name();
                if !dans_rpc_error
                    && profondeur_rpc_reply == Some(profondeur.saturating_sub(1))
                    && local.as_ref() == "rpc-error"
                {
                    erreurs.push(ErreurRpc {
                        type_erreur: TypeErreurRpc::Application,
                        etiquette: EtiquetteRpc::OperationFailed,
                        severite: SeveriteRpc::Error,
                        etiquette_app: None,
                        chemin: None,
                        message: None,
                        info: Vec::new(),
                    });
                } else if dans_rpc_error && dans_error_info && element_info_profondeur == 0 {
                    let nom_local = local.as_ref().to_owned();
                    let mut ns = None;
                    for a in e.attributes().flatten() {
                        if a.key.as_ref() == "xmlns" {
                            ns = Some(a.value.as_ref().to_owned());
                        }
                    }
                    cur_info.push(ElementInfo {
                        nom: nom_local,
                        espace_de_noms: ns,
                        contenu: String::new(),
                    });
                }
            }
            Ok(Event::Text(ref e)) => {
                if dans_rpc_error {
                    let dec = quick_xml::escape::unescape(e.as_ref()).map_err(|err| {
                        ErreurConnexion::XmlInvalide {
                            raison: format!("entité XML invalide : {err}"),
                        }
                    })?;
                    texte_courant.push_str(&dec);
                }
            }
            Ok(Event::GeneralRef(ref r)) => {
                if dans_rpc_error {
                    let ref_str = format!("&{};", r.as_ref());
                    let s = quick_xml::escape::unescape(&ref_str).map_err(|err| {
                        ErreurConnexion::XmlInvalide {
                            raison: format!("entité XML invalide : {err}"),
                        }
                    })?;
                    texte_courant.push_str(&s);
                }
            }
            Ok(Event::End(ref e)) => {
                profondeur = profondeur.saturating_sub(1);
                let local = e.local_name();

                if dans_rpc_error
                    && profondeur_rpc_error == Some(profondeur)
                    && local.as_ref() == "rpc-error"
                {
                    dans_rpc_error = false;
                    profondeur_rpc_error = None;
                    erreurs.push(ErreurRpc {
                        type_erreur: cur_type.clone(),
                        etiquette: cur_tag.clone(),
                        severite: cur_sev,
                        etiquette_app: cur_app_tag.take(),
                        chemin: cur_path.take(),
                        message: cur_message.take(),
                        info: cur_info.clone(),
                    });
                } else if dans_rpc_error {
                    if dans_error_info {
                        if element_info_profondeur > 1 {
                            element_info_profondeur -= 1;
                        } else if element_info_profondeur == 1 {
                            element_info_profondeur = 0;
                            let end_pos = pos_avant;
                            let raw_contenu = if end_pos >= element_info_pos_start {
                                &texte[element_info_pos_start..end_pos]
                            } else {
                                ""
                            };
                            let contenu = if raw_contenu.contains('<') {
                                raw_contenu.trim().to_owned()
                            } else {
                                texte_courant.trim().to_owned()
                            };

                            if let Some(nom) = element_info_nom.take() {
                                cur_info.push(ElementInfo {
                                    nom,
                                    espace_de_noms: element_info_ns.take(),
                                    contenu,
                                });
                            }
                            texte_courant.clear();
                        } else if local.as_ref() == "error-info" {
                            dans_error_info = false;
                        }
                    } else if let Some(ref c) = champ_courant {
                        let txt = texte_courant.trim();
                        match c.as_str() {
                            "error-type" => cur_type = TypeErreurRpc::depuis_texte(txt),
                            "error-tag" => cur_tag = EtiquetteRpc::depuis_texte(txt),
                            "error-severity" => {
                                cur_sev = if txt == "warning" {
                                    SeveriteRpc::Warning
                                } else {
                                    SeveriteRpc::Error
                                };
                            }
                            "error-app-tag" => cur_app_tag = Some(txt.to_owned()),
                            "error-path" => cur_path = Some(txt.to_owned()),
                            "error-message" => cur_message = Some(txt.to_owned()),
                            _ => {}
                        }
                        champ_courant = None;
                        texte_courant.clear();
                    }
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(ErreurConnexion::XmlInvalide {
                    raison: format!("erreur XML : {e}"),
                });
            }
            _ => {}
        }
        buf.clear();
    }

    Ok(erreurs)
}

/// Vérifie qu'une réponse RPC contient `<ok/>`.
fn verifier_reponse_ok(
    reponse: &[u8],
    nom_equipement: &str,
    op: &str,
) -> Result<(), ErreurConnexion> {
    let texte = std::str::from_utf8(reponse).map_err(|e| ErreurConnexion::Operation {
        equipement: nom_equipement.to_owned(),
        operation: op.to_owned(),
        source: Box::new(ErreurConnexion::XmlInvalide {
            raison: format!("UTF-8 invalide : {e}"),
        }),
    })?;

    let mut reader = Reader::from_str(texte);
    let mut buf = Vec::new();
    let mut profondeur = 0usize;
    let mut profondeur_rpc_reply: Option<usize> = None;
    let mut ok_trouve = false;

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => {
                let local = e.local_name();
                if profondeur_rpc_reply.is_none() && local.as_ref() == "rpc-reply" {
                    profondeur_rpc_reply = Some(profondeur);
                } else if profondeur_rpc_reply == Some(profondeur.saturating_sub(1))
                    && local.as_ref() == "ok"
                {
                    ok_trouve = true;
                }
                profondeur += 1;
            }
            Ok(Event::Empty(ref e)) => {
                let local = e.local_name();
                if profondeur_rpc_reply == Some(profondeur.saturating_sub(1))
                    && local.as_ref() == "ok"
                {
                    ok_trouve = true;
                }
            }
            Ok(Event::End(_)) => {
                profondeur = profondeur.saturating_sub(1);
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(ErreurConnexion::Operation {
                    equipement: nom_equipement.to_owned(),
                    operation: op.to_owned(),
                    source: Box::new(ErreurConnexion::XmlInvalide {
                        raison: format!("erreur XML : {e}"),
                    }),
                });
            }
            _ => {}
        }
        buf.clear();
    }

    if ok_trouve {
        Ok(())
    } else {
        Err(ErreurConnexion::Operation {
            equipement: nom_equipement.to_owned(),
            operation: op.to_owned(),
            source: Box::new(ErreurConnexion::XmlInvalide {
                raison: "élément <ok/> manquant dans la réponse".to_owned(),
            }),
        })
    }
}

/// Extrait le contenu intérieur de `<rpc-reply>` pour `rpc_brut`.
fn extraire_corps_rpc_reply(
    reponse: &[u8],
    nom_equipement: &str,
    op: &str,
) -> Result<Vec<u8>, ErreurConnexion> {
    let texte = std::str::from_utf8(reponse).map_err(|e| ErreurConnexion::XmlInvalide {
        raison: format!("UTF-8 invalide : {e}"),
    })?;

    let p_open = texte.find("<rpc-reply");
    let p_end = texte.rfind("</rpc-reply>");
    let corps_opt = match (p_open, p_end) {
        (Some(o), Some(e)) => texte[o..e]
            .find('>')
            .map(|close_tag| texte[o + close_tag + 1..e].trim().as_bytes().to_vec()),
        _ => None,
    };
    if let Some(corps) = corps_opt {
        return Ok(corps);
    }

    Err(ErreurConnexion::Operation {
        equipement: nom_equipement.to_owned(),
        operation: op.to_owned(),
        source: Box::new(ErreurConnexion::XmlInvalide {
            raison: "enveloppe <rpc-reply> introuvable".to_owned(),
        }),
    })
}

/// Extrait le texte d'un module depuis la réponse `<get-schema>`.
fn extraire_texte_schema(
    reponse: &[u8],
    nom_equipement: &str,
    op: &str,
) -> Result<String, ErreurConnexion> {
    let texte = std::str::from_utf8(reponse).map_err(|e| ErreurConnexion::XmlInvalide {
        raison: format!("UTF-8 invalide : {e}"),
    })?;

    let mut reader = Reader::from_str(texte);
    reader.config_mut().trim_text(false);

    let mut buf = Vec::new();
    let mut dans_data = false;
    let mut data_trouve = false;
    let mut contenu = String::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) if e.local_name().as_ref() == "data" => {
                dans_data = true;
                data_trouve = true;
            }
            Ok(Event::Text(ref e)) if dans_data => {
                let dec = quick_xml::escape::unescape(e.as_ref()).map_err(|err| {
                    ErreurConnexion::XmlInvalide {
                        raison: format!("entité XML invalide : {err}"),
                    }
                })?;
                contenu.push_str(&dec);
            }
            Ok(Event::GeneralRef(ref r)) if dans_data => {
                let ref_str = format!("&{};", r.as_ref());
                let s = quick_xml::escape::unescape(&ref_str).map_err(|err| {
                    ErreurConnexion::XmlInvalide {
                        raison: format!("entité XML invalide : {err}"),
                    }
                })?;
                contenu.push_str(&s);
            }
            Ok(Event::CData(ref e)) if dans_data => {
                contenu.push_str(e.as_ref());
            }
            Ok(Event::End(ref e)) if e.local_name().as_ref() == "data" => {
                break;
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(ErreurConnexion::Operation {
                    equipement: nom_equipement.to_owned(),
                    operation: op.to_owned(),
                    source: Box::new(ErreurConnexion::XmlInvalide {
                        raison: format!("erreur XML : {e}"),
                    }),
                });
            }
            _ => {}
        }
        buf.clear();
    }

    if !data_trouve {
        return Err(ErreurConnexion::Operation {
            equipement: nom_equipement.to_owned(),
            operation: op.to_owned(),
            source: Box::new(ErreurConnexion::XmlInvalide {
                raison: "élément <data> absent de la réponse get-schema".to_owned(),
            }),
        });
    }

    Ok(contenu)
}

/// Extrait l'intérieur de `<data>` avec héritage des espaces de noms de `<rpc-reply>` et `<data>`.
fn extraire_data_avec_namespaces(
    reponse: &[u8],
    nom_equipement: &str,
    op: &str,
) -> Result<Vec<u8>, ErreurConnexion> {
    let texte = std::str::from_utf8(reponse).map_err(|e| ErreurConnexion::XmlInvalide {
        raison: format!("UTF-8 invalide : {e}"),
    })?;

    let mut reader = Reader::from_str(texte);
    let mut buf = Vec::new();

    let mut namespaces_herites: BTreeMap<String, String> = BTreeMap::new();
    let mut data_trouve = false;
    let mut data_vide = false;
    let mut data_start_pos = 0;
    let mut data_end_pos = 0;

    let mut profondeur = 0usize;
    let mut profondeur_rpc_reply: Option<usize> = None;
    let mut profondeur_data_direct: Option<usize> = None;

    loop {
        let pos_avant = reader.buffer_position() as usize;
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => {
                let local = e.local_name();
                let est_rpc_reply = local.as_ref() == "rpc-reply";
                let est_data = local.as_ref() == "data";

                if profondeur_rpc_reply.is_none() && est_rpc_reply {
                    profondeur_rpc_reply = Some(profondeur);
                    for attr in e.attributes().flatten() {
                        let k = attr.key.as_ref();
                        if k == "xmlns" || k.starts_with("xmlns:") {
                            namespaces_herites.insert(k.to_owned(), attr.value.as_ref().to_owned());
                        }
                    }
                } else if est_data && !data_trouve {
                    let est_data_direct = (profondeur_rpc_reply.is_none() && profondeur == 0)
                        || profondeur_rpc_reply == Some(profondeur.saturating_sub(1));
                    if est_data_direct {
                        data_trouve = true;
                        profondeur_data_direct = Some(profondeur);
                        data_start_pos = reader.buffer_position() as usize;
                        for attr in e.attributes().flatten() {
                            let k = attr.key.as_ref();
                            if k == "xmlns" || k.starts_with("xmlns:") {
                                namespaces_herites
                                    .insert(k.to_owned(), attr.value.as_ref().to_owned());
                            }
                        }
                    }
                }

                profondeur += 1;
            }
            Ok(Event::Empty(ref e)) => {
                let local = e.local_name();
                let est_data = local.as_ref() == "data";

                if est_data && !data_trouve {
                    let est_data_direct = (profondeur_rpc_reply.is_none() && profondeur == 0)
                        || profondeur_rpc_reply == Some(profondeur.saturating_sub(1));
                    if est_data_direct {
                        data_trouve = true;
                        data_vide = true;
                        for attr in e.attributes().flatten() {
                            let k = attr.key.as_ref();
                            if k == "xmlns" || k.starts_with("xmlns:") {
                                namespaces_herites
                                    .insert(k.to_owned(), attr.value.as_ref().to_owned());
                            }
                        }
                        break;
                    }
                }
            }
            Ok(Event::End(ref e)) => {
                profondeur = profondeur.saturating_sub(1);
                let local = e.local_name();
                if profondeur_data_direct == Some(profondeur) && local.as_ref() == "data" {
                    data_end_pos = pos_avant;
                    break;
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(ErreurConnexion::Operation {
                    equipement: nom_equipement.to_owned(),
                    operation: op.to_owned(),
                    source: Box::new(ErreurConnexion::XmlInvalide {
                        raison: format!("erreur XML : {e}"),
                    }),
                });
            }
            _ => {}
        }
        buf.clear();
    }

    if !data_trouve {
        return Err(ErreurConnexion::Operation {
            equipement: nom_equipement.to_owned(),
            operation: op.to_owned(),
            source: Box::new(ErreurConnexion::XmlInvalide {
                raison: "élément <data> absent de la réponse".to_owned(),
            }),
        });
    }

    if data_vide || data_start_pos >= data_end_pos {
        return Ok(Vec::new());
    }

    let interieur_data = &texte[data_start_pos..data_end_pos];
    let resultat = injecter_namespaces(interieur_data, &namespaces_herites)?;
    Ok(resultat.into_bytes())
}

/// Analyse les éléments de premier niveau dans `xml_fragment`, supprime les blancs entre eux,
/// et ajoute à chacun les déclarations `xmlns` héritées qu'il ne redéfinit pas.
fn injecter_namespaces(
    xml_fragment: &str,
    namespaces_herites: &BTreeMap<String, String>,
) -> Result<String, ErreurConnexion> {
    let mut reader = Reader::from_str(xml_fragment);
    let mut buf = Vec::new();
    let mut resultat = String::new();

    let mut profondeur = 0;
    let mut debut_element = 0;

    loop {
        let pos_avant = reader.buffer_position() as usize;
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(_)) => {
                if profondeur == 0 {
                    debut_element = pos_avant;
                }
                profondeur += 1;
            }
            Ok(Event::Empty(_)) => {
                if profondeur == 0 {
                    let fin_elem = reader.buffer_position() as usize;
                    let raw = &xml_fragment[pos_avant..fin_elem];
                    let modifie = enrichir_balise_ouvrante(raw, namespaces_herites, true);
                    resultat.push_str(&modifie);
                }
            }
            Ok(Event::End(_)) => {
                profondeur -= 1;
                if profondeur == 0 {
                    let fin_element = reader.buffer_position() as usize;
                    let raw = &xml_fragment[debut_element..fin_element];
                    let modifie = enrichir_balise_ouvrante(raw, namespaces_herites, false);
                    resultat.push_str(&modifie);
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(ErreurConnexion::XmlInvalide {
                    raison: format!("erreur XML dans le fragment data : {e}"),
                });
            }
            _ => {}
        }
        buf.clear();
    }

    Ok(resultat)
}

/// Injecte les namespaces dans la première balise d'un fragment d'élément XML.
fn enrichir_balise_ouvrante(
    raw_elem: &str,
    herites: &BTreeMap<String, String>,
    est_vide: bool,
) -> String {
    let trimmed = raw_elem.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    let premier_gt = match trimmed.find('>') {
        Some(p) => p,
        None => return trimmed.to_owned(),
    };

    let balise_initiale = &trimmed[..premier_gt];
    let balise_avec_fin = format!("{balise_initiale}>");
    let mut parser = Reader::from_str(&balise_avec_fin);
    let mut buf = Vec::new();

    let mut ns_presents = Vec::new();
    if let Ok(Event::Start(e)) | Ok(Event::Empty(e)) = parser.read_event_into(&mut buf) {
        for attr in e.attributes().flatten() {
            let k = attr.key.as_ref();
            if k == "xmlns" || k.starts_with("xmlns:") {
                ns_presents.push(k.to_owned());
            }
        }
    }

    let mut ajouts = String::new();
    for (k, v) in herites {
        if !ns_presents.contains(k) {
            ajouts.push_str(&format!(" {k}=\"{v}\""));
        }
    }

    if ajouts.is_empty() {
        return trimmed.to_owned();
    }

    if est_vide && balise_initiale.ends_with('/') {
        let avant_slash = balise_initiale[..balise_initiale.len() - 1].trim_end();
        format!("{avant_slash}{ajouts}/>")
    } else {
        format!("{balise_initiale}{ajouts}>{}", &trimmed[premier_gt + 1..])
    }
}

/// Ce que M4 et M5 demandent à une session. Implémenté par [`ClientNetconf`].
pub trait SessionEquipement: Send {
    /// Capacités annoncées par l'équipement.
    fn capacites(&self) -> &Capacites;

    /// `false` quand la session est inutilisable.
    fn est_utilisable(&self) -> bool;

    /// Réglages du profil calculés à l'ouverture depuis le `<hello>`.
    fn reglages(&self) -> Option<&ReglagesEffectifs>;

    /// Avertissements de la dernière opération réussie. Par défaut : aucun.
    fn derniers_avertissements(&self) -> &[ErreurRpc] {
        &[]
    }

    /// `get-config` : intérieur de `<data>`.
    fn lire_config(
        &mut self,
        source: IdDatastore,
        filtre: Option<&Filtre>,
    ) -> impl Future<Output = Result<Vec<u8>, ErreurConnexion>> + Send;

    /// `get` : intérieur de `<data>`.
    fn lire_etat(
        &mut self,
        filtre: Option<&Filtre>,
    ) -> impl Future<Output = Result<Vec<u8>, ErreurConnexion>> + Send;

    /// `get-schema` : texte du module.
    fn obtenir_schema(
        &mut self,
        identifiant: &str,
        version: Option<&str>,
        format: &str,
    ) -> impl Future<Output = Result<String, ErreurConnexion>> + Send;

    /// `edit-config` : `config` est copié tel quel dans `<config>`.
    fn editer(
        &mut self,
        cible: IdDatastore,
        config: &[u8],
        options: &OptionsEdition,
    ) -> impl Future<Output = Result<(), ErreurConnexion>> + Send;

    /// `lock`.
    fn verrouiller(
        &mut self,
        cible: IdDatastore,
    ) -> impl Future<Output = Result<(), ErreurConnexion>> + Send;

    /// `unlock`.
    fn deverrouiller(
        &mut self,
        cible: IdDatastore,
    ) -> impl Future<Output = Result<(), ErreurConnexion>> + Send;

    /// `validate`.
    fn valider(
        &mut self,
        source: IdDatastore,
    ) -> impl Future<Output = Result<(), ErreurConnexion>> + Send;

    /// `commit`.
    fn valider_candidat(&mut self) -> impl Future<Output = Result<(), ErreurConnexion>> + Send;

    /// `commit` confirmé (RFC 6241 §8.4.1).
    ///
    /// Corps par défaut : `CapaciteAbsente { capacite: "confirmed-commit" }` (les doublures qui
    /// n'implémentent pas le commit confirmé compilent sans changement).
    fn commit_confirme(
        &mut self,
        _delai: Duration,
        _persist: Option<&str>,
    ) -> impl Future<Output = Result<(), ErreurConnexion>> + Send {
        async {
            Err(ErreurConnexion::CapaciteAbsente {
                capacite: "confirmed-commit".to_owned(),
            })
        }
    }

    /// Confirmation d'un commit confirmé (`<commit/>` ou avec `<persist-id>`).
    ///
    /// Corps par défaut : `CapaciteAbsente { capacite: "confirmed-commit" }` (les doublures qui
    /// n'implémentent pas le commit confirmé compilent sans changement).
    fn confirmer_commit(
        &mut self,
        _persist_id: Option<&str>,
    ) -> impl Future<Output = Result<(), ErreurConnexion>> + Send {
        async {
            Err(ErreurConnexion::CapaciteAbsente {
                capacite: "confirmed-commit".to_owned(),
            })
        }
    }

    /// `cancel-commit` (RFC 6241 §8.4.4.1).
    ///
    /// Corps par défaut : `CapaciteAbsente { capacite: "confirmed-commit" }` (les doublures qui
    /// n'implémentent pas le commit confirmé compilent sans changement).
    fn annuler_commit(
        &mut self,
        _persist_id: Option<&str>,
    ) -> impl Future<Output = Result<(), ErreurConnexion>> + Send {
        async {
            Err(ErreurConnexion::CapaciteAbsente {
                capacite: "confirmed-commit".to_owned(),
            })
        }
    }

    /// Commit confirmé de suite qui identifie l'attente par son `persist-id` (prolongation).
    ///
    /// Corps par défaut : `CapaciteAbsente { capacite: "confirmed-commit" }` (les doublures qui
    /// n'implémentent pas le commit confirmé compilent sans changement).
    fn commit_confirme_prolonge(
        &mut self,
        _delai: Duration,
        _persist_id: &str,
        _nouveau_jeton: Option<&str>,
    ) -> impl Future<Output = Result<(), ErreurConnexion>> + Send {
        async {
            Err(ErreurConnexion::CapaciteAbsente {
                capacite: "confirmed-commit".to_owned(),
            })
        }
    }

    /// `discard-changes`.
    fn abandonner(&mut self) -> impl Future<Output = Result<(), ErreurConnexion>> + Send;

    /// `close-session`, puis fermeture du transport.
    fn fermer(self) -> impl Future<Output = Result<(), ErreurConnexion>> + Send
    where
        Self: Sized;
}

impl SessionEquipement for ClientNetconf {
    fn capacites(&self) -> &Capacites {
        ClientNetconf::capacites(self)
    }

    fn est_utilisable(&self) -> bool {
        ClientNetconf::est_utilisable(self)
    }

    fn reglages(&self) -> Option<&ReglagesEffectifs> {
        ClientNetconf::reglages(self)
    }

    fn derniers_avertissements(&self) -> &[ErreurRpc] {
        ClientNetconf::derniers_avertissements(self)
    }

    async fn lire_config(
        &mut self,
        source: IdDatastore,
        filtre: Option<&Filtre>,
    ) -> Result<Vec<u8>, ErreurConnexion> {
        self.get_config(source, filtre).await
    }

    async fn lire_etat(&mut self, filtre: Option<&Filtre>) -> Result<Vec<u8>, ErreurConnexion> {
        self.get(filtre).await
    }

    async fn obtenir_schema(
        &mut self,
        identifiant: &str,
        version: Option<&str>,
        format: &str,
    ) -> Result<String, ErreurConnexion> {
        self.get_schema(identifiant, version, format).await
    }

    async fn editer(
        &mut self,
        cible: IdDatastore,
        config: &[u8],
        options: &OptionsEdition,
    ) -> Result<(), ErreurConnexion> {
        self.edit_config(cible, config, options).await
    }

    async fn verrouiller(&mut self, cible: IdDatastore) -> Result<(), ErreurConnexion> {
        self.lock(cible).await
    }

    async fn deverrouiller(&mut self, cible: IdDatastore) -> Result<(), ErreurConnexion> {
        self.unlock(cible).await
    }

    async fn valider(&mut self, source: IdDatastore) -> Result<(), ErreurConnexion> {
        self.validate(source).await
    }

    async fn valider_candidat(&mut self) -> Result<(), ErreurConnexion> {
        self.commit().await
    }

    async fn commit_confirme(
        &mut self,
        delai: Duration,
        persist: Option<&str>,
    ) -> Result<(), ErreurConnexion> {
        ClientNetconf::commit_confirme(self, delai, persist).await
    }

    async fn confirmer_commit(&mut self, persist_id: Option<&str>) -> Result<(), ErreurConnexion> {
        ClientNetconf::confirmer_commit(self, persist_id).await
    }

    async fn annuler_commit(&mut self, persist_id: Option<&str>) -> Result<(), ErreurConnexion> {
        ClientNetconf::annuler_commit(self, persist_id).await
    }

    async fn commit_confirme_prolonge(
        &mut self,
        delai: Duration,
        persist_id: &str,
        nouveau_jeton: Option<&str>,
    ) -> Result<(), ErreurConnexion> {
        ClientNetconf::commit_confirme_prolonge(self, delai, persist_id, nouveau_jeton).await
    }

    async fn abandonner(&mut self) -> Result<(), ErreurConnexion> {
        self.discard_changes().await
    }

    async fn fermer(self) -> Result<(), ErreurConnexion> {
        self.close_session().await
    }
}

/// Ouvre des sessions vers un équipement.
pub trait Connecteur: Send + Sync {
    /// Type de session rendu.
    type Session: SessionEquipement;

    /// Ouvre une session (connexion, vérification de la clé d'hôte, authentification, `<hello>`).
    fn ouvrir(
        &self,
        cible: &CibleSsh,
        observateur: Option<Arc<dyn ObservateurEchanges>>,
    ) -> impl Future<Output = Result<Self::Session, ErreurConnexion>> + Send;
}

/// Connecteur réel : SSH (`russh`) puis `<hello>`.
#[derive(Debug, Clone)]
pub struct ConnecteurNetconf {
    _capacites_client: Vec<String>,
    _delais: DelaisTransport,
    _profil: Option<ProfilEquipement>,
}

impl ConnecteurNetconf {
    /// Connecteur d'un profil : délais du profil, réglages calculés à chaque ouverture.
    pub fn pour_profil(profil: ProfilEquipement) -> ConnecteurNetconf {
        ConnecteurNetconf {
            _capacites_client: vec![CAP_BASE_1_0.to_owned(), CAP_BASE_1_1.to_owned()],
            _delais: profil.delais,
            _profil: Some(profil),
        }
    }

    /// Connecteur avec `base:1.0`, `base:1.1` et les délais par défaut.
    pub fn nouveau() -> ConnecteurNetconf {
        ConnecteurNetconf {
            _capacites_client: vec![CAP_BASE_1_0.to_owned(), CAP_BASE_1_1.to_owned()],
            _delais: DelaisTransport::default(),
            _profil: None,
        }
    }

    /// Règle les délais (par exemple ceux d'un profil).
    pub fn avec_delais(self, delais: DelaisTransport) -> ConnecteurNetconf {
        ConnecteurNetconf {
            _delais: delais,
            ..self
        }
    }

    /// Remplace les capacités annoncées par le client.
    pub fn avec_capacites_client(self, capacites: Vec<String>) -> ConnecteurNetconf {
        ConnecteurNetconf {
            _capacites_client: capacites,
            ..self
        }
    }
}

impl Default for ConnecteurNetconf {
    fn default() -> Self {
        Self::nouveau()
    }
}

impl Connecteur for ConnecteurNetconf {
    type Session = ClientNetconf;

    async fn ouvrir(
        &self,
        cible: &CibleSsh,
        observateur: Option<Arc<dyn ObservateurEchanges>>,
    ) -> Result<ClientNetconf, ErreurConnexion> {
        let nom_eq = format!("{}:{}", cible.hote, cible.port);
        let transport = TransportNetconf::connecter_ssh(cible, self._delais)
            .await?
            .avec_nom(&nom_eq);

        let mut client =
            ClientNetconf::ouvrir_avec_observateur(transport, &self._capacites_client, observateur)
                .await?;

        if let Some(ref profil) = self._profil {
            let reglages = match profil.reglages_effectifs(client.capacites()) {
                Ok(r) => r,
                Err(e) => {
                    let _ = client.close_session().await;
                    return Err(e);
                }
            };
            client = client.avec_reglages(reglages);
        }

        Ok(client)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // exigence: RFC6241-4.3-MUST-1
    #[test]
    fn rpc_error_sans_optionnels_puis_complete() {
        let minimal = concat!(
            "<rpc-reply xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"1\">",
            "<rpc-error>",
            "<error-type>transport</error-type>",
            "<error-tag>in-use</error-tag>",
            "<error-severity>error</error-severity>",
            "</rpc-error>",
            "</rpc-reply>"
        );

        let errs_min = extraire_erreurs_rpc(minimal.as_bytes()).expect("analyse minimale");
        assert_eq!(errs_min.len(), 1);
        assert_eq!(errs_min[0].type_erreur, TypeErreurRpc::Transport);
        assert_eq!(errs_min[0].etiquette, EtiquetteRpc::InUse);
        assert_eq!(errs_min[0].severite, SeveriteRpc::Error);
        assert_eq!(errs_min[0].etiquette_app, None);
        assert_eq!(errs_min[0].chemin, None);
        assert_eq!(errs_min[0].message, None);
        assert!(errs_min[0].info.is_empty());

        let complet = concat!(
            "<rpc-reply xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"1\">",
            "<rpc-error>",
            "<error-type>application</error-type>",
            "<error-tag>invalid-value</error-tag>",
            "<error-severity>error</error-severity>",
            "<error-app-tag>mon-app-tag</error-app-tag>",
            "<error-path>/interfaces/interface[name='eth0']</error-path>",
            "<error-message>valeur hors limites</error-message>",
            "<error-info>",
            "<bad-element>mtu</bad-element>",
            "<details><min>64</min><max>9000</max></details>",
            "</error-info>",
            "</rpc-error>",
            "</rpc-reply>"
        );

        let errs_comp = extraire_erreurs_rpc(complet.as_bytes()).expect("analyse complete");
        assert_eq!(errs_comp.len(), 1);
        let e = &errs_comp[0];
        assert_eq!(e.type_erreur, TypeErreurRpc::Application);
        assert_eq!(e.etiquette, EtiquetteRpc::InvalidValue);
        assert_eq!(e.severite, SeveriteRpc::Error);
        assert_eq!(e.etiquette_app.as_deref(), Some("mon-app-tag"));
        assert_eq!(
            e.chemin.as_deref(),
            Some("/interfaces/interface[name='eth0']")
        );
        assert_eq!(e.message.as_deref(), Some("valeur hors limites"));
        assert_eq!(e.info.len(), 2);
        assert_eq!(e.info_texte("bad-element"), Some("mtu"));
        assert_eq!(
            e.info_texte("details"),
            Some("<min>64</min><max>9000</max>")
        );
    }

    // exigence: RFC6241-8-MUST-1
    #[test]
    fn extraction_module_revision_avec_amp_et_parametres() {
        let hello = concat!(
            "<hello xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\">",
            "<capabilities>",
            "<capability>urn:ietf:params:netconf:base:1.0</capability>",
            "<capability>urn:example:conf?module=ex-conf&amp;revision=2024-01-10&amp;features=vlan,ipv6&amp;deviations=ex-conf-dev</capability>",
            "</capabilities>",
            "<session-id>42</session-id>",
            "</hello>"
        );

        let caps = Capacites::depuis_hello_xml(hello.as_bytes()).expect("hello valide");
        assert!(caps.base_1_0);
        assert_eq!(caps.modules_annonces.len(), 1);
        let uri = &caps.modules_annonces[0];
        assert!(uri.starts_with("urn:example:conf?"));
        assert!(uri.contains("module=ex-conf"));
        assert!(uri.contains("revision=2024-01-10"));
        assert!(uri.contains("features=vlan,ipv6"));
        assert!(uri.contains("deviations=ex-conf-dev"));
        assert!(
            !uri.contains("&amp;"),
            "les entités &amp; doivent être décodées en &"
        );
    }

    // exigence: RFC6241-8-MUST-1
    #[test]
    fn capacites_annonce_et_depuis_uris() {
        let uris = vec![
            CAP_BASE_1_0.to_owned(),
            CAP_BASE_1_1.to_owned(),
            CAP_CANDIDATE.to_owned(),
            CAP_VALIDATE.to_owned(),
            CAP_STARTUP.to_owned(),
            CAP_XPATH.to_owned(),
            CAP_ROLLBACK_ON_ERROR.to_owned(),
            CAP_MONITORING.to_owned(),
            "urn:ietf:params:netconf:capability:yang-library:1.1?revision=2019-01-04&content-id=id1".to_owned(),
        ];
        let c = Capacites::depuis_uris(&uris).expect("uris valides");
        assert!(c.base_1_0);
        assert!(c.base_1_1);
        assert!(c.candidate);
        assert!(c.validate);
        assert!(c.startup);
        assert!(c.xpath);
        assert!(c.rollback_on_error);
        assert!(c.monitoring);
        assert!(c.annonce(CAP_CANDIDATE));
        assert!(!c.annonce("urn:inconnue"));

        // Paramètre répété -> rejeté
        let repete = vec!["urn:ietf:params:netconf:capability:yang-library:1.1?revision=2019-01-04&revision=2019-01-05&content-id=id1".to_owned()];
        assert!(Capacites::depuis_uris(&repete).is_err());

        // Pourcentage mal formé -> rejeté
        let pct_mal = vec!["urn:ietf:params:netconf:capability:yang-library:1.1?revision=2019-01-%ZZ&content-id=id1".to_owned()];
        assert!(Capacites::depuis_uris(&pct_mal).is_err());
    }

    // exigence: RFC6241-4.3-MUST-1
    #[test]
    fn conversions_etiquettes_et_options() {
        assert_eq!(EtiquetteRpc::depuis_texte("in-use"), EtiquetteRpc::InUse);
        assert_eq!(
            EtiquetteRpc::depuis_texte("invalid-value"),
            EtiquetteRpc::InvalidValue
        );
        assert_eq!(EtiquetteRpc::depuis_texte("too-big"), EtiquetteRpc::TooBig);
        assert_eq!(
            EtiquetteRpc::depuis_texte("missing-attribute"),
            EtiquetteRpc::MissingAttribute
        );
        assert_eq!(
            EtiquetteRpc::depuis_texte("bad-attribute"),
            EtiquetteRpc::BadAttribute
        );
        assert_eq!(
            EtiquetteRpc::depuis_texte("unknown-attribute"),
            EtiquetteRpc::UnknownAttribute
        );
        assert_eq!(
            EtiquetteRpc::depuis_texte("missing-element"),
            EtiquetteRpc::MissingElement
        );
        assert_eq!(
            EtiquetteRpc::depuis_texte("bad-element"),
            EtiquetteRpc::BadElement
        );
        assert_eq!(
            EtiquetteRpc::depuis_texte("unknown-element"),
            EtiquetteRpc::UnknownElement
        );
        assert_eq!(
            EtiquetteRpc::depuis_texte("unknown-namespace"),
            EtiquetteRpc::UnknownNamespace
        );
        assert_eq!(
            EtiquetteRpc::depuis_texte("access-denied"),
            EtiquetteRpc::AccessDenied
        );
        assert_eq!(
            EtiquetteRpc::depuis_texte("lock-denied"),
            EtiquetteRpc::LockDenied
        );
        assert_eq!(
            EtiquetteRpc::depuis_texte("resource-denied"),
            EtiquetteRpc::ResourceDenied
        );
        assert_eq!(
            EtiquetteRpc::depuis_texte("rollback-failed"),
            EtiquetteRpc::RollbackFailed
        );
        assert_eq!(
            EtiquetteRpc::depuis_texte("data-exists"),
            EtiquetteRpc::DataExists
        );
        assert_eq!(
            EtiquetteRpc::depuis_texte("data-missing"),
            EtiquetteRpc::DataMissing
        );
        assert_eq!(
            EtiquetteRpc::depuis_texte("operation-not-supported"),
            EtiquetteRpc::OperationNotSupported
        );
        assert_eq!(
            EtiquetteRpc::depuis_texte("operation-failed"),
            EtiquetteRpc::OperationFailed
        );
        assert_eq!(
            EtiquetteRpc::depuis_texte("partial-operation"),
            EtiquetteRpc::PartialOperation
        );
        assert_eq!(
            EtiquetteRpc::depuis_texte("malformed-message"),
            EtiquetteRpc::MalformedMessage
        );
        assert_eq!(
            EtiquetteRpc::depuis_texte("inconnu-x"),
            EtiquetteRpc::Autre("inconnu-x".to_owned())
        );

        assert_eq!(
            TypeErreurRpc::depuis_texte("transport"),
            TypeErreurRpc::Transport
        );
        assert_eq!(TypeErreurRpc::depuis_texte("rpc"), TypeErreurRpc::Rpc);
        assert_eq!(
            TypeErreurRpc::depuis_texte("protocol"),
            TypeErreurRpc::Protocol
        );
        assert_eq!(
            TypeErreurRpc::depuis_texte("application"),
            TypeErreurRpc::Application
        );
        assert_eq!(
            TypeErreurRpc::depuis_texte("inconnu"),
            TypeErreurRpc::Autre("inconnu".to_owned())
        );

        assert_eq!(OptionErreur::StopOnError.chaine(), "stop-on-error");
        assert_eq!(OptionErreur::ContinueOnError.chaine(), "continue-on-error");
        assert_eq!(OptionErreur::RollbackOnError.chaine(), "rollback-on-error");

        assert_eq!(OptionTest::TestThenSet.chaine(), "test-then-set");
        assert_eq!(OptionTest::Set.chaine(), "set");
        assert_eq!(OptionTest::TestOnly.chaine(), "test-only");
    }

    // exigence: RFC6022-2.1.3-MUST-1
    #[test]
    fn extraction_texte_schema_et_cdata() {
        let xml_cdata = b"<rpc-reply xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"1\"><data xmlns=\"urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring\"><![CDATA[module test {}]]></data></rpc-reply>";
        let txt = extraire_texte_schema(xml_cdata, "eq", "test").unwrap();
        assert_eq!(txt, "module test {}");

        let xml_normal = b"<rpc-reply xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"1\"><data xmlns=\"urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring\">module normal {}</data></rpc-reply>";
        let txt2 = extraire_texte_schema(xml_normal, "eq", "normal").unwrap();
        assert_eq!(txt2, "module normal {}");

        let xml_corps = b"<rpc-reply xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"1\"><ok/></rpc-reply>";
        let corps = extraire_corps_rpc_reply(xml_corps, "eq", "test-op").unwrap();
        assert_eq!(corps, b"<ok/>");
    }

    // Test unitaire interne : constructeurs du connecteur.
    // exigence: BRIEF-TEST-1
    #[test]
    fn connecteur_netconf_constructeurs() {
        use std::time::Duration;
        let conn = ConnecteurNetconf::nouveau();
        assert!(conn._capacites_client.contains(&CAP_BASE_1_0.to_owned()));
        let conn_def = ConnecteurNetconf::default();
        assert_eq!(conn._capacites_client, conn_def._capacites_client);

        let delais = DelaisTransport {
            connexion: Duration::from_secs(10),
            reponse: Duration::from_secs(20),
        };
        let conn = conn.avec_delais(delais);
        assert_eq!(conn._delais.connexion, Duration::from_secs(10));

        let caps = vec!["urn:custom".to_owned()];
        let conn = conn.avec_capacites_client(caps.clone());
        assert_eq!(conn._capacites_client, caps);
    }

    // exigence: RFC6241-7.2-MUST-1
    #[test]
    fn injection_namespaces_et_echappement() {
        let parent =
            "<data xmlns:foo=\"urn:foo\" xmlns:bar=\"urn:bar\"><foo:elem>1</foo:elem></data>";
        let extrait = extraire_data_avec_namespaces(parent.as_bytes(), "eq", "op").unwrap();
        let s = String::from_utf8(extrait).unwrap();
        assert!(s.contains("xmlns:foo=\"urn:foo\""));
        assert!(s.contains("xmlns:bar=\"urn:bar\""));

        assert_eq!(echapper_texte("a & b < c > d"), "a &amp; b &lt; c &gt; d");
        assert_eq!(echapper_attribut("a \" b ' c"), "a &quot; b ' c");

        let mut herites = std::collections::BTreeMap::new();
        herites.insert("xmlns:a".to_owned(), "urn:a".to_owned());

        let enrichie = enrichir_balise_ouvrante("<config>", &herites, false);
        assert_eq!(enrichie, "<config xmlns:a=\"urn:a\">");

        let enrichie_vide = enrichir_balise_ouvrante("<config/>", &herites, true);
        assert_eq!(enrichie_vide, "<config xmlns:a=\"urn:a\"/>");
    }

    // Test unitaire interne : accesseurs client et trait SessionEquipement.
    // exigence: BRIEF-TEST-1
    #[tokio::test]
    async fn client_netconf_accesseurs_et_session_trait() {
        use std::time::Duration;
        use tokio::io::AsyncWriteExt;
        let (client_stream, mut server_stream) = tokio::io::duplex(4096);
        let delais = DelaisTransport {
            connexion: Duration::from_secs(5),
            reponse: Duration::from_secs(5),
        };
        tokio::spawn(async move {
            let hello_srv = b"<hello xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability><capability>urn:ietf:params:netconf:capability:candidate:1.0</capability></capabilities><session-id>10</session-id></hello>]]>]]>";
            let _ = server_stream.write_all(hello_srv).await;
        });

        let transport = TransportNetconf::sur_flux(client_stream, delais);
        let mut client = ClientNetconf::ouvrir(transport, &[CAP_BASE_1_0.to_owned()])
            .await
            .expect("ouvrir")
            .avec_nom("routeur-1");
        assert_eq!(client.nom_equipement, "routeur-1");
        assert!(client.reglages().is_none());
        assert!(client.derniers_avertissements().is_empty());
        assert!(client.est_utilisable());
        assert_eq!(client.id_session(), 10);

        fn verifier_trait<S: SessionEquipement>(s: &mut S) {
            assert!(s.est_utilisable());
            assert!(s.capacites().candidate);
            assert!(s.reglages().is_none());
            assert!(s.derniers_avertissements().is_empty());
        }
        verifier_trait(&mut client);
    }

    // exigence: RFC6241-4.1-MUST-2
    #[test]
    fn verifier_reponse_ok_et_erreurs() {
        let ok_xml = b"<rpc-reply xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"1\"><ok/></rpc-reply>";
        assert!(verifier_reponse_ok(ok_xml, "eq", "test").is_ok());

        let err_xml = b"<rpc-reply xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"1\"><rpc-error><error-type>transport</error-type><error-tag>in-use</error-tag><error-severity>error</error-severity></rpc-error></rpc-reply>";
        assert!(verifier_reponse_ok(err_xml, "eq", "test").is_err());

        let vide_xml = b"";
        assert!(verifier_reponse_ok(vide_xml, "eq", "test").is_err());
    }

    // exigence: RFC6241-7.2-MUST-1
    #[test]
    fn extraire_data_avec_namespaces_imbriques() {
        let parent = concat!(
            "<rpc-reply xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"1\">",
            "<data>",
            "<interfaces xmlns=\"urn:ietf:params:xml:ns:yang:ietf-interfaces\">",
            "<interface>",
            "<name>eth0</name>",
            "<data>valeur-imbriquee</data>",
            "<data/>",
            "</interface>",
            "</interfaces>",
            "</data>",
            "</rpc-reply>"
        );
        let extrait = extraire_data_avec_namespaces(parent.as_bytes(), "eq", "get").unwrap();
        let s = String::from_utf8(extrait).unwrap();
        assert!(s.contains("<interfaces"));
        assert!(s.contains("<name>eth0</name>"));
        assert!(s.contains("<data>valeur-imbriquee</data>"));
        assert!(s.contains("<data/>"));

        // Un <data/> enfant direct rend une charge vide
        let vide_direct = b"<rpc-reply xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"1\"><data/></rpc-reply>";
        let res_vide = extraire_data_avec_namespaces(vide_direct, "eq", "get").unwrap();
        assert!(res_vide.is_empty());
    }

    // exigence: RFC6241-4.1-MUST-2
    #[test]
    fn verifier_reponse_ok_prefixed_et_rpc_error_dans_data() {
        // Préfixe nc:ok/ permis
        let ok_pref = b"<nc:rpc-reply xmlns:nc=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"1\"><nc:ok/></nc:rpc-reply>";
        assert!(verifier_reponse_ok(ok_pref, "eq", "test").is_ok());

        // <ok/> dans <data> ne doit pas être pris pour un succès
        let faux_ok = b"<rpc-reply xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"1\"><data><ok/></data></rpc-reply>";
        assert!(verifier_reponse_ok(faux_ok, "eq", "test").is_err());

        // <rpc-error> dans <data> ne doit pas compter comme erreur RPC
        let faux_err = b"<rpc-reply xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"1\"><data><system><rpc-error><error-message>fake</error-message></rpc-error></system></data></rpc-reply>";
        let errs = extraire_erreurs_rpc(faux_err).expect("analyse valide");
        assert!(
            errs.is_empty(),
            "un <rpc-error> imbriqué dans <data> ne doit pas compter"
        );
    }

    // exigence: BRIEF-TEST-3
    #[tokio::test]
    async fn client_netconf_toutes_operations_session() {
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (client_stream, mut server_stream) = tokio::io::duplex(16384);
        let delais = DelaisTransport {
            connexion: Duration::from_secs(5),
            reponse: Duration::from_secs(5),
        };

        tokio::spawn(async move {
            let hello = b"<hello xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability><capability>urn:ietf:params:netconf:capability:candidate:1.0</capability><capability>urn:ietf:params:netconf:capability:validate:1.0</capability><capability>urn:ietf:params:netconf:capability:startup:1.0</capability><capability>urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring</capability></capabilities><session-id>42</session-id></hello>]]>]]>";
            if server_stream.write_all(hello).await.is_err() {
                return;
            }

            let mut tampon = Vec::new();
            let mut octets = [0u8; 1024];
            loop {
                let n = match server_stream.read(&mut octets).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                tampon.extend_from_slice(&octets[..n]);
                while let Some(pos) = tampon.windows(6).position(|w| w == b"]]>]]>") {
                    let msg = String::from_utf8_lossy(&tampon[..pos]).to_string();
                    tampon.drain(..pos + 6);
                    if !msg.contains("<rpc") {
                        continue;
                    }

                    let msg_id = msg
                        .find("message-id=\"")
                        .and_then(|d| {
                            let d = d + 12;
                            msg[d..].find('"').map(|f| msg[d..d + f].to_owned())
                        })
                        .unwrap_or_else(|| "1".to_owned());

                    let reponse = if msg.contains("<get-schema") {
                        format!(
                            "<rpc-reply xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"{msg_id}\"><data xmlns=\"urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring\">module m {{}}</data></rpc-reply>]]>]]>"
                        )
                    } else if msg.contains("<get") {
                        format!(
                            "<rpc-reply xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"{msg_id}\"><data><contenu/></data></rpc-reply>]]>]]>"
                        )
                    } else {
                        format!(
                            "<rpc-reply xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"{msg_id}\"><ok/></rpc-reply>]]>]]>"
                        )
                    };

                    if server_stream.write_all(reponse.as_bytes()).await.is_err() {
                        return;
                    }
                    if msg.contains("<close-session") {
                        return;
                    }
                }
            }
        });

        let transport = TransportNetconf::sur_flux(client_stream, delais);
        let mut client = ClientNetconf::ouvrir(transport, &[CAP_BASE_1_0.to_owned()])
            .await
            .expect("ouvrir");

        assert!(
            client
                .copy_config(IdDatastore::Running, IdDatastore::Startup)
                .await
                .is_ok()
        );
        let res_del = client.delete_config(IdDatastore::Startup).await;
        assert!(res_del.is_ok(), "delete_config failed: {res_del:?}");
        assert!(client.kill_session(99).await.is_ok());
        assert!(client.rpc_brut(b"<test/>").await.is_ok());

        async fn tester_trait<S: SessionEquipement>(s: &mut S) {
            assert!(s.lire_config(IdDatastore::Running, None).await.is_ok());
            assert!(s.lire_etat(None).await.is_ok());
            assert!(s.obtenir_schema("m", None, "yang").await.is_ok());
            assert!(
                s.editer(IdDatastore::Candidate, b"<a/>", &OptionsEdition::default())
                    .await
                    .is_ok()
            );
            assert!(s.verrouiller(IdDatastore::Candidate).await.is_ok());
            assert!(s.deverrouiller(IdDatastore::Candidate).await.is_ok());
            assert!(s.valider(IdDatastore::Candidate).await.is_ok());
            assert!(s.valider_candidat().await.is_ok());
            assert!(s.abandonner().await.is_ok());
        }
        tester_trait(&mut client).await;
        assert!(client.fermer().await.is_ok());
    }
}
