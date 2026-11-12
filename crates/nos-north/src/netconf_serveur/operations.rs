//! Opérations du serveur NETCONF (contrat de WP402, J4) : analyse d'une `<rpc>`, exécution des
//! opérations de base (RFC 6241), verrous, commit confirmé, monitoring (RFC 6022), `get-schema`,
//! `rpc-error`, liste des capacités annoncées.
//!
//! # Capacités annoncées
//!
//! [`capacites_annoncees`] en est la liste fixe (point n° 5, écart `:candidate` et `:confirmed-commit`
//! voulu : `agentwork/propositions/decisions/J4-netconf-capacites.md`). Ni `:url` ni `:startup` ni
//! `:notification` ne sont annoncés en J4.
//!
//! # Règles des opérations
//!
//! - `running` est inscriptible : `edit-config` sur `running` passe par `Coeur::preparer_plan` puis
//!   `appliquer_plan` (une transaction M4 immédiate) **sans toucher `candidate`**. `edit-config` sur
//!   `candidate` ne touche que la copie partagée (protégée par les verrous), `commit` la publie (une
//!   transaction M4) ; un `commit` est refusé (`operation-failed`, `error-app-tag`
//!   `candidate-perime`) si `running` a changé depuis la synchronisation de `candidate`.
//! - `kill-session` passe par `RegistreSessions::demander_fermeture` (session d'une autre porte
//!   comprise ; sa propre session ou un numéro inconnu : `invalid-value`) ; le monitoring
//!   (`sessions`, compteurs `in-rpcs`, `in-bad-rpcs`) lit `RegistreSessions::lister` ;
//!   `ietf-netconf-monitoring` est servi sous son URI de module **sans paramètres de requête**.
//! - Le serveur annule toujours tout en cas d'erreur (`rollback-on-error`) : `error-option` `stop-on-error`
//!   et `continue-on-error` sont refusés (`operation-not-supported`), `rollback-on-error` accepté.
//! - Verrous : `lock`/`unlock` (`Coeur::poser_verrou`) ; un verrou tenu par une autre session refuse
//!   `edit-config`, `commit` et `lock` avec `lock-denied` et le numéro de session du détenteur dans
//!   `error-info` (`session-id`).
//! - Commit confirmé : `commit` avec `confirmed`, `confirm-timeout`, `persist` ; confirmation par un
//!   `commit` (avec `persist-id` si besoin) ; `cancel-commit` ; retour automatique à l'expiration.
//! - Chaque `rpc-error` porte `error-type`, `error-tag`, `error-severity`, et selon le cas
//!   `error-app-tag`, `error-path`, `error-message` et `error-info` (`ErreurNord::Protocole`) ;
//!   l'`error-tag` est celui de l'erreur, sans table HTTP (`etiquette_de`). Le `<rpc-reply>` recopie
//!   **tous** les attributs du `<rpc>` reçu, espaces de noms compris (RFC 6241 §4.2).
//! - Nom de session de commit : `netconf <opération>` (point n° 8).
//!
//! Corps : WP416.
//!
//! ```
//! use nos_north::netconf_serveur::operations::capacites_annoncees;
//!
//! let c = capacites_annoncees("abc");
//! assert!(c.iter().any(|u| u == "urn:ietf:params:netconf:base:1.1"));
//! ```

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use nos_data::codec_xml::{
    Enveloppe, OptionsDecodage, OptionsEncodage, decoder_edition_xml, encoder_xml,
};
use nos_data::defauts::{ModeDefauts, forme_complete, forme_explicite, forme_reduite};
use nos_data::xpath::{ContexteXPath, Expression, Prefixes};
use nos_txn::plan::CibleModification;
use quick_xml::{Reader, events::Event};

use super::session::{FuturRpc, InfoSession, TraitementRpc};
use crate::erreurs::{ErreurNord, EtiquetteErreur, TypeErreur};
use crate::tls::{ContextePortes, Datastore, ModificationNord, OptionsCommitNord};

/// Filtre d'un `get` / `get-config`.
///
/// ```
/// use nos_north::netconf_serveur::operations::Filtre;
///
/// assert_eq!(Filtre::XPath("/a".to_owned()), Filtre::XPath("/a".to_owned()));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Filtre {
    /// `type="subtree"` : le XML du filtre (RFC 6241 §6).
    Sujet(String),
    /// `type="xpath"` : l'expression (capacité `:xpath`).
    XPath(String),
}

/// Valeur de `with-defaults` (RFC 6243).
///
/// ```
/// use nos_north::netconf_serveur::operations::ModeDefautsNetconf;
///
/// assert_eq!(ModeDefautsNetconf::default(), ModeDefautsNetconf::Explicit);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ModeDefautsNetconf {
    /// `explicit` (mode de base).
    #[default]
    Explicit,
    /// `report-all`.
    ReportAll,
    /// `trim`.
    Trim,
    /// `report-all-tagged`.
    ReportAllTagged,
}

/// Un texte XML fourni par le client (configuration, RPC) : son `Debug` n'écrit que la taille, jamais
/// le contenu.
///
/// ```
/// use nos_north::netconf_serveur::operations::TexteXml;
///
/// let t = TexteXml("<mtu>1500</mtu>".to_owned());
/// assert!(!format!("{t:?}").contains("mtu"));
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct TexteXml(pub String);

impl std::fmt::Debug for TexteXml {
    /// Taille seulement.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "TexteXml({} octets)", self.0.len())
    }
}

#[derive(Default, Clone)]
struct NoeudXml {
    nom: String,
    ns: String,
    texte: String,
    xml: String,
    attrs: Vec<(String, String)>,
    enfants: Vec<NoeudXml>,
}

type ResultatLectureXml = (String, Vec<(String, String)>, Vec<NoeudXml>);

fn lire_xml(octets: &[u8]) -> Result<ResultatLectureXml, ErreurNord> {
    let source = std::str::from_utf8(octets).map_err(|_| {
        protocole(
            EtiquetteErreur::MalformedMessage,
            "XML non UTF-8",
            None,
            vec![],
        )
    })?;
    let mut r = Reader::from_str(source);
    r.config_mut().trim_text(false);
    let mut pile: Vec<NoeudXml> = Vec::new();
    let mut racine = None;
    loop {
        match r.read_event() {
            Ok(ev @ (Event::Start(_) | Event::Empty(_))) => {
                let empty = matches!(ev, Event::Empty(_));
                let e = match ev {
                    Event::Start(e) | Event::Empty(e) => e,
                    _ => continue,
                };
                let name = e.name().as_ref().to_owned();
                let mut n = NoeudXml {
                    nom: name.rsplit(':').next().unwrap_or(&name).to_owned(),
                    ..NoeudXml::default()
                };
                for a in e.attributes() {
                    let a = a.map_err(|_| {
                        protocole(
                            EtiquetteErreur::MalformedMessage,
                            "attribut XML invalide",
                            None,
                            vec![],
                        )
                    })?;
                    let k = a.key.as_ref().to_owned();
                    let v = a
                        .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                        .map_err(|_| {
                            protocole(
                                EtiquetteErreur::MalformedMessage,
                                "attribut XML invalide",
                                None,
                                vec![],
                            )
                        })?
                        .into_owned();
                    if k == "xmlns" {
                        n.ns = v.clone();
                    }
                    n.attrs.push((k, v));
                }
                if n.ns.is_empty() {
                    n.ns = pile.last().map(|p| p.ns.clone()).unwrap_or_default();
                }
                n.xml.push('<');
                n.xml.push_str(&name);
                for (k, v) in &n.attrs {
                    n.xml.push_str(&format!(" {k}=\"{}\"", echapper(v)));
                }
                n.xml.push('>');
                if empty {
                    n.xml.push_str(&format!("</{name}>"));
                    if let Some(parent) = pile.last_mut() {
                        parent.xml.push_str(&n.xml);
                        parent.enfants.push(n);
                    } else {
                        racine = Some(n);
                    }
                } else {
                    pile.push(n);
                }
            }
            Ok(Event::Text(t)) => {
                let s = t.xml_content(quick_xml::XmlVersion::Implicit1_0);
                if let Some(n) = pile.last_mut() {
                    n.texte.push_str(s.as_ref());
                    n.xml.push_str(&echapper(s.as_ref()));
                }
            }
            Ok(Event::CData(t)) => {
                let s = t.as_ref();
                if let Some(n) = pile.last_mut() {
                    n.texte.push_str(s);
                    n.xml.push_str(&echapper(s));
                }
            }
            Ok(Event::End(e)) => {
                let name = e.name().as_ref().to_owned();
                let Some(mut n) = pile.pop() else {
                    return Err(protocole(
                        EtiquetteErreur::MalformedMessage,
                        "fermeture XML inattendue",
                        None,
                        vec![],
                    ));
                };
                n.xml.push_str(&format!("</{name}>"));
                if let Some(parent) = pile.last_mut() {
                    parent.xml.push_str(&n.xml);
                    parent.enfants.push(n);
                } else {
                    racine = Some(n);
                }
            }
            Ok(Event::Eof) => break,
            Ok(Event::Decl(_) | Event::Comment(_) | Event::DocType(_)) => {}
            Err(_) => {
                return Err(protocole(
                    EtiquetteErreur::MalformedMessage,
                    "document XML mal formé",
                    None,
                    vec![],
                ));
            }
            _ => {}
        }
    }
    if !pile.is_empty() {
        return Err(protocole(
            EtiquetteErreur::MalformedMessage,
            "document XML incomplet",
            None,
            vec![],
        ));
    }
    let n = racine.ok_or_else(|| {
        protocole(
            EtiquetteErreur::MalformedMessage,
            "document XML vide",
            None,
            vec![],
        )
    })?;
    Ok((n.nom, n.attrs, n.enfants))
}

fn attributs_rpc_bruts(octets: &[u8]) -> Vec<(String, String)> {
    let Ok(source) = std::str::from_utf8(octets) else {
        return Vec::new();
    };
    let mut r = Reader::from_str(source);
    loop {
        match r.read_event() {
            Ok(Event::Start(e) | Event::Empty(e)) if e.local_name().as_ref() == "rpc" => {
                return e
                    .attributes()
                    .filter_map(Result::ok)
                    .filter_map(|a| {
                        a.normalized_value(quick_xml::XmlVersion::Implicit1_0)
                            .ok()
                            .map(|v| (a.key.as_ref().to_owned(), v.into_owned()))
                    })
                    .collect();
            }
            Ok(Event::Eof) | Err(_) => return Vec::new(),
            _ => {}
        }
    }
}

/// Source ou cible d'une opération (`<config>` en ligne est permis pour `edit-config` et `copy-config`
/// vers `candidate` ; `url` est refusé).
///
/// ```
/// use nos_north::netconf_serveur::operations::Magasin;
/// use nos_north::tls::Datastore;
///
/// assert_eq!(Magasin::Datastore(Datastore::Running), Magasin::Datastore(Datastore::Running));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Magasin {
    /// `<running/>` ou `<candidate/>`.
    Datastore(Datastore),
    /// Contenu `<config>` donné dans le message.
    Config(TexteXml),
}

/// Une opération NETCONF décodée. Les opérations propres aux modèles YANG (RPC et actions) sont
/// regroupées dans `Yang` : le XML de l'opération telle que reçue.
///
/// ```
/// use nos_north::netconf_serveur::operations::OperationNetconf;
///
/// assert_eq!(OperationNetconf::CloseSession, OperationNetconf::CloseSession);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperationNetconf {
    /// `get`.
    Get {
        /// Filtre.
        filtre: Option<Filtre>,
        /// `with-defaults`.
        avec_defauts: Option<ModeDefautsNetconf>,
    },
    /// `get-config`.
    GetConfig {
        /// Source (`running` ou `candidate`).
        source: Datastore,
        /// Filtre.
        filtre: Option<Filtre>,
        /// `with-defaults`.
        avec_defauts: Option<ModeDefautsNetconf>,
    },
    /// `edit-config`.
    EditConfig {
        /// Cible.
        cible: Datastore,
        /// `<config>` : le XML de l'édition.
        config: TexteXml,
        /// Opération par défaut : `merge` (défaut), `replace` ou `none`.
        operation_par_defaut: String,
        /// `test-option` : `test-then-set` (défaut), `set` ou `test-only`.
        option_test: String,
    },
    /// `copy-config`.
    CopyConfig {
        /// Cible.
        cible: Magasin,
        /// Source.
        source: Magasin,
    },
    /// `delete-config` : toujours refusée (`operation-not-supported`) : ni `running` ni `candidate` ne
    /// s'effacent.
    DeleteConfig,
    /// `lock`.
    Lock(Datastore),
    /// `unlock`.
    Unlock(Datastore),
    /// `commit`.
    Commit {
        /// `confirmed`.
        confirme: bool,
        /// `confirm-timeout` en secondes (600 par défaut).
        delai_secondes: u32,
        /// `persist`.
        persist: Option<String>,
        /// `persist-id`.
        persist_id: Option<String>,
    },
    /// `cancel-commit`.
    CancelCommit {
        /// `persist-id`.
        persist_id: Option<String>,
    },
    /// `discard-changes`.
    DiscardChanges,
    /// `validate`.
    Validate(Magasin),
    /// `close-session`.
    CloseSession,
    /// `kill-session`.
    KillSession(u32),
    /// `get-schema` (RFC 6022 §3.1).
    GetSchema {
        /// `identifier` : nom du module.
        identifiant: String,
        /// `version` : révision.
        version: Option<String>,
        /// `format` : seulement `yang`.
        format: Option<String>,
    },
    /// RPC ou action définie par un module YANG.
    Yang {
        /// XML complet du contenu de `<rpc>`.
        xml: TexteXml,
    },
}

/// Une `<rpc>` lue.
///
/// ```
/// use nos_north::netconf_serveur::operations::{OperationNetconf, RequeteRpc};
///
/// let r = RequeteRpc {
///     id_message: "101".to_owned(),
///     attributs: vec![("message-id".to_owned(), "101".to_owned())],
///     operation: OperationNetconf::CloseSession,
/// };
/// assert_eq!(r.id_message, "101");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequeteRpc {
    /// Attribut `message-id` (recopié dans la réponse).
    pub id_message: String,
    /// **Tous** les attributs de `<rpc>` (`message-id` compris, espaces de noms compris), recopiés
    /// dans la réponse (RFC 6241 §4.2).
    pub attributs: Vec<(String, String)>,
    /// Opération.
    pub operation: OperationNetconf,
}

/// Lit une `<rpc>` (fonction **pure**, cible de fuzzing). Erreurs : XML mal formé, racine autre que
/// `rpc` (`malformed-message`), `message-id` absent (`missing-attribute`), élément inconnu
/// (`unknown-element`), espace de noms inconnu (`unknown-namespace`), paramètre invalide
/// (`bad-element`). Aucune entrée ne fait paniquer. Corps : WP416.
///
/// # Erreurs
///
/// [`ErreurNord::Protocole`].
///
/// ```no_run
/// use nos_north::netconf_serveur::operations::analyser_rpc;
///
/// # fn exemple(octets: &[u8]) -> Result<(), nos_north::erreurs::ErreurNord> {
/// let r = analyser_rpc(octets)?;
/// println!("{}", r.id_message);
/// # Ok(()) }
/// ```
pub fn analyser_rpc(octets: &[u8]) -> Result<RequeteRpc, ErreurNord> {
    if octets.len() > 16 * 1024 * 1024 {
        return Err(protocole(
            EtiquetteErreur::TooBig,
            "message rpc trop volumineux",
            None,
            vec![],
        ));
    }
    let _texte = std::str::from_utf8(octets).map_err(|_| {
        protocole(
            EtiquetteErreur::MalformedMessage,
            "message rpc non UTF-8",
            None,
            vec![],
        )
    })?;
    let (racine, attributs_rpc, enfants) = lire_xml(octets)?;
    if racine != "rpc" {
        return Err(protocole(
            EtiquetteErreur::MalformedMessage,
            "la racine doit être rpc",
            None,
            vec![],
        ));
    }
    if !attributs_rpc
        .iter()
        .any(|(k, v)| k == "xmlns" && v == "urn:ietf:params:xml:ns:netconf:base:1.0")
    {
        return Err(protocole(
            EtiquetteErreur::UnknownNamespace,
            "espace de noms NETCONF inconnu",
            None,
            vec![],
        ));
    }
    let id = attributs_rpc
        .iter()
        .find(|(k, _)| k == "message-id")
        .map(|(_, v)| v.clone())
        .ok_or_else(|| {
            protocole(
                EtiquetteErreur::MissingAttribute,
                "attribut message-id requis",
                None,
                vec![],
            )
        })?;
    let op = enfants.first().ok_or_else(|| {
        protocole(
            EtiquetteErreur::MissingElement,
            "opération NETCONF absente",
            None,
            vec![],
        )
    })?;
    let nom = op.nom.clone();
    let op_ns = op.ns.clone();
    let op_xml = op.xml.clone();
    let champs = &op.enfants;
    let netconf = "urn:ietf:params:xml:ns:netconf:base:1.0";
    let operation =
        if nom == "get-schema" && op_ns == "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring" {
            let arg = |n: &str| {
                op.enfants
                    .iter()
                    .find(|e| e.nom == n)
                    .map(|e| e.texte.trim().to_owned())
            };
            OperationNetconf::GetSchema {
                identifiant: arg("identifier").unwrap_or_default(),
                version: arg("version"),
                format: arg("format"),
            }
        } else if op_ns != netconf && !op_ns.is_empty() {
            OperationNetconf::Yang {
                xml: TexteXml(op_xml),
            }
        } else {
            let arg = |n: &str| champs.iter().find(|e| e.nom == n).map(|e| e.texte.as_str());
            match nom.as_str() {
                "get" => OperationNetconf::Get {
                    filtre: parse_filtre(
                        champs
                            .iter()
                            .find(|e| e.nom == "filter")
                            .map(|e| e.xml.as_str()),
                    )?,
                    avec_defauts: parse_defauts(arg("with-defaults"))?,
                },
                "get-config" => OperationNetconf::GetConfig {
                    source: parse_store(op, "source")?,
                    filtre: parse_filtre(
                        champs
                            .iter()
                            .find(|e| e.nom == "filter")
                            .map(|e| e.xml.as_str()),
                    )?,
                    avec_defauts: parse_defauts(arg("with-defaults"))?,
                },
                "edit-config" => OperationNetconf::EditConfig {
                    cible: parse_store(op, "target")?,
                    config: TexteXml(
                        champs
                            .iter()
                            .find(|e| e.nom == "config")
                            .map(config_interieur)
                            .unwrap_or_default(),
                    ),
                    operation_par_defaut: arg("default-operation").unwrap_or("merge").to_owned(),
                    option_test: format!(
                        "{}|{}",
                        arg("test-option").unwrap_or("test-then-set"),
                        arg("error-option").unwrap_or("rollback-on-error")
                    ),
                },
                "copy-config" => OperationNetconf::CopyConfig {
                    cible: parse_magasin(op, "target")?,
                    source: parse_magasin(op, "source")?,
                },
                "delete-config" => OperationNetconf::DeleteConfig,
                "lock" => OperationNetconf::Lock(parse_store(op, "target")?),
                "unlock" => OperationNetconf::Unlock(parse_store(op, "target")?),
                "commit" => OperationNetconf::Commit {
                    confirme: champs.iter().any(|e| e.nom == "confirmed"),
                    delai_secondes: arg("confirm-timeout")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(600),
                    persist: arg("persist").map(str::to_owned),
                    persist_id: arg("persist-id").map(str::to_owned),
                },
                "cancel-commit" => OperationNetconf::CancelCommit {
                    persist_id: arg("persist-id").map(str::to_owned),
                },
                "discard-changes" => OperationNetconf::DiscardChanges,
                "validate" => OperationNetconf::Validate(parse_magasin(op, "source")?),
                "close-session" => OperationNetconf::CloseSession,
                "kill-session" => OperationNetconf::KillSession(
                    arg("session-id")
                        .and_then(|v| v.parse().ok())
                        .ok_or_else(|| {
                            protocole(
                                EtiquetteErreur::InvalidValue,
                                "session-id invalide",
                                None,
                                vec![],
                            )
                        })?,
                ),
                "get-schema" => OperationNetconf::GetSchema {
                    identifiant: arg("identifier").unwrap_or("").to_owned(),
                    version: arg("version").map(str::to_owned),
                    format: arg("format").map(str::to_owned),
                },
                _ => {
                    return Err(protocole(
                        EtiquetteErreur::UnknownElement,
                        "opération NETCONF inconnue",
                        None,
                        vec![],
                    ));
                }
            }
        };
    Ok(RequeteRpc {
        id_message: id,
        attributs: attributs_rpc,
        operation,
    })
}

/// Écrit un `rpc-error` dans un `<rpc-reply>` : `error-type`, `error-tag`, `error-severity` `error`,
/// `error-app-tag`, `error-path`, `error-message` et `error-info` quand ils sont connus.
/// `attributs` : les attributs du `<rpc>` reçu, tous recopiés sur `<rpc-reply>` (RFC 6241 §4.2) ;
/// vide si le message n'a pas pu être lu. Corps : WP416.
///
/// ```no_run
/// use nos_north::erreurs::ErreurNord;
/// use nos_north::netconf_serveur::operations::reponse_erreur;
///
/// let e = ErreurNord::Usage { message: "filtre invalide".to_owned() };
/// let attributs = vec![("message-id".to_owned(), "101".to_owned())];
/// let xml = reponse_erreur(&attributs, &e);
/// assert!(xml.contains("rpc-error"));
/// ```
pub fn reponse_erreur(attributs: &[(String, String)], erreur: &ErreurNord) -> String {
    if let ErreurNord::Donnees(e) = erreur {
        let mapped = ErreurNord::Protocole {
            type_erreur: TypeErreur::Application,
            etiquette: EtiquetteErreur::depuis_texte(e.etiquette_netconf())
                .unwrap_or(EtiquetteErreur::OperationFailed),
            chemin: None,
            message: e.to_string(),
            app_tag: e.etiquette_application().map(str::to_owned),
            info: Vec::new(),
        };
        return reponse_erreur(attributs, &mapped);
    }
    let (kind, tag, path, message, app, info) = match erreur {
        ErreurNord::Protocole {
            type_erreur,
            etiquette,
            chemin,
            message,
            app_tag,
            info,
        } => (
            type_erreur.texte(),
            etiquette.texte(),
            chemin.as_deref(),
            message.as_str(),
            app_tag.as_deref(),
            info.as_slice(),
        ),
        _ => (
            "application",
            "operation-failed",
            None,
            "échec de l'opération NETCONF",
            None,
            &[][..],
        ),
    };
    let mut out = String::from("<rpc-reply");
    for (k, v) in attributs {
        out.push_str(&format!(" {}=\"{}\"", k, echapper(v)));
    }
    out.push_str("><rpc-error><error-type>");
    out.push_str(kind);
    out.push_str("</error-type><error-tag>");
    out.push_str(tag);
    out.push_str("</error-tag><error-severity>error</error-severity>");
    if let Some(v) = app {
        out.push_str("<error-app-tag>");
        out.push_str(&echapper(v));
        out.push_str("</error-app-tag>");
    }
    if let Some(v) = path {
        out.push_str("<error-path>");
        out.push_str(&echapper(v));
        out.push_str("</error-path>");
    }
    out.push_str("<error-message>");
    out.push_str(&echapper(message));
    out.push_str("</error-message>");
    if !info.is_empty() {
        out.push_str("<error-info>");
        for (k, v) in info {
            out.push('<');
            out.push_str(k);
            out.push('>');
            out.push_str(&echapper(v));
            out.push_str("</");
            out.push_str(k);
            out.push('>');
        }
        out.push_str("</error-info>");
    }
    out.push_str("</rpc-error></rpc-reply>");
    out
}

fn echapper(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn config_interieur(config: &NoeudXml) -> String {
    let declarations: Vec<_> = config
        .attrs
        .iter()
        .filter(|(k, _)| k == "xmlns" || k.starts_with("xmlns:"))
        .collect();
    let mut result = String::new();
    for child in &config.enfants {
        let mut xml = child.xml.clone();
        if let Some(pos) = xml.find('>') {
            let head = &xml[..pos];
            let additions = declarations
                .iter()
                .filter(|(k, _)| !head.contains(&format!("{k}=\"")))
                .map(|(k, v)| format!(" {k}=\"{}\"", echapper(v)))
                .collect::<String>();
            xml.insert_str(pos, &additions);
        }
        result.push_str(&xml);
    }
    result
}

fn xml_noeud(n: &NoeudXml, enfants: Vec<String>) -> String {
    let mut s = format!("<{}", n.nom);
    if !n.ns.is_empty() {
        s.push_str(&format!(" xmlns=\"{}\"", echapper(&n.ns)));
    }
    for (k, v) in &n.attrs {
        if k != "xmlns" {
            s.push_str(&format!(" {k}=\"{}\"", echapper(v)));
        }
    }
    if enfants.is_empty() && n.texte.is_empty() {
        s.push_str("/>");
        return s;
    }
    s.push('>');
    s.push_str(&echapper(&n.texte));
    for e in enfants {
        s.push_str(&e)
    }
    s.push_str(&format!("</{}>", n.nom));
    s
}

fn filtrer_xml(xml: &str, filtre: &str) -> Result<String, ErreurNord> {
    let (_, _, data_roots) = lire_xml(xml.as_bytes())?;
    let (root, attrs, children) = lire_xml(filtre.as_bytes())?;
    let ns = attrs
        .iter()
        .find(|(k, _)| k == "xmlns")
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    let pattern = NoeudXml {
        nom: root,
        ns,
        attrs,
        texte: String::new(),
        xml: filtre.to_owned(),
        enfants: children,
    };
    let mut rendered = Vec::new();
    for data in &data_roots {
        if let Some(x) = filtrer_noeud(data, &pattern) {
            rendered.push(x)
        }
    }
    if rendered.is_empty() {
        rendered.push(xml_noeud(&pattern, Vec::new()));
    }
    Ok(format!("<data>{}</data>", rendered.join("")))
}

fn fusionner_etat(xml: &str, etat: &str) -> Result<String, ErreurNord> {
    let (root, attrs, mut data) = lire_xml(xml.as_bytes())?;
    let (_, _, states) = lire_xml(etat.as_bytes())?;
    for state in states {
        if let Some(existing) = data
            .iter_mut()
            .find(|n| n.nom == state.nom && n.ns == state.ns)
        {
            existing.enfants.extend(state.enfants);
            let children = existing.enfants.iter().map(|c| c.xml.clone()).collect();
            existing.xml = xml_noeud(existing, children);
        } else if let Some(parent) = data
            .iter_mut()
            .find(|n| n.ns == state.ns && n.nom != "devices")
        {
            let mut parent = parent.clone();
            parent.enfants.push(state);
            parent.xml = xml_noeud(
                &parent,
                parent.enfants.iter().map(|c| c.xml.clone()).collect(),
            );
            if let Some(slot) = data
                .iter_mut()
                .find(|n| n.nom == parent.nom && n.ns == parent.ns)
            {
                *slot = parent;
            }
        } else {
            data.push(state);
        }
    }
    let ns = attrs
        .iter()
        .find(|(k, _)| k == "xmlns")
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    let wrapper = NoeudXml {
        nom: root,
        ns,
        attrs,
        texte: String::new(),
        xml: String::new(),
        enfants: Vec::new(),
    };
    Ok(xml_noeud(
        &wrapper,
        data.iter().map(|n| n.xml.clone()).collect(),
    ))
}

fn filtrer_noeud(data: &NoeudXml, filter: &NoeudXml) -> Option<String> {
    if data.nom != filter.nom || (!filter.ns.is_empty() && data.ns != filter.ns) {
        return None;
    }
    let attrs: Vec<_> = filter
        .attrs
        .iter()
        .filter(|(k, _)| k != "xmlns" && !k.starts_with("xmlns:"))
        .collect();
    if !attrs.is_empty() {
        return None;
    }
    for content in filter
        .enfants
        .iter()
        .filter(|f| f.enfants.is_empty() && !f.texte.trim().is_empty())
    {
        if !data
            .enfants
            .iter()
            .any(|d| d.nom == content.nom && d.texte == content.texte)
        {
            return None;
        }
    }
    if filter.enfants.is_empty() && filter.texte.trim().is_empty() {
        return Some(data.xml.clone());
    }
    if filter.enfants.is_empty() {
        return (data.enfants.is_empty() && data.texte == filter.texte)
            .then(|| xml_noeud(data, Vec::new()));
    }
    let mut kept = Vec::new();
    for f in &filter.enfants {
        for d in &data.enfants {
            if let Some(s) = filtrer_noeud(d, f) {
                kept.push(s)
            }
        }
    }
    (!kept.is_empty()).then(|| xml_noeud(data, kept))
}

fn filtrer_xpath_xml(xml: &str, chemins: &[String]) -> Result<String, ErreurNord> {
    let (_, _, roots) = lire_xml(xml.as_bytes())?;
    let mut rendered = Vec::new();
    for chemin in chemins {
        let steps: Vec<_> = chemin
            .split('/')
            .filter(|s| !s.is_empty())
            .map(|s| {
                let (nom, preds) = if let Some((n, p)) = s.split_once('[') {
                    (n, p.trim_end_matches(']'))
                } else {
                    (s, "")
                };
                let nom = nom.rsplit(':').next().unwrap_or(nom).to_owned();
                let pred = if preds.is_empty() {
                    None
                } else {
                    preds
                        .split('=')
                        .collect::<Vec<_>>()
                        .get(1)
                        .map(|v| v.trim().trim_matches('\'').trim_matches('"').to_owned())
                        .map(|v| {
                            (
                                preds
                                    .split('=')
                                    .next()
                                    .unwrap_or("")
                                    .rsplit(':')
                                    .next()
                                    .unwrap_or("")
                                    .to_owned(),
                                v,
                            )
                        })
                };
                (nom, pred)
            })
            .collect();
        if steps.is_empty() {
            continue;
        }
        for root in &roots {
            if let Some(s) = selection_xpath(root, &steps, 0)
                && !rendered.contains(&s)
            {
                rendered.push(s)
            }
        }
    }
    Ok(format!("<data>{}</data>", rendered.join("")))
}

fn selection_xpath(
    n: &NoeudXml,
    steps: &[(String, Option<(String, String)>)],
    index: usize,
) -> Option<String> {
    let (nom, pred) = steps.get(index)?;
    if &n.nom != nom {
        return None;
    }
    if let Some((key, value)) = pred
        && !n.enfants.iter().any(|c| c.nom == *key && c.texte == *value)
    {
        return None;
    }
    if index + 1 == steps.len() {
        return Some(n.xml.clone());
    }
    let mut kept = Vec::new();
    for child in &n.enfants {
        if let Some(s) = selection_xpath(child, steps, index + 1) {
            kept.push(s)
        }
    }
    if let Some((key, _)) = pred {
        for child in &n.enfants {
            if child.nom == *key {
                kept.push(child.xml.clone())
            }
        }
    }
    Some(xml_noeud(n, kept))
}

fn normaliser_config_defauts(
    config: &str,
    schema: &nos_yang::contexte::ContexteYang,
    operation_par_defaut: &str,
) -> Result<String, ErreurNord> {
    let (nom, attrs, enfants) = lire_xml(config.as_bytes())?;
    let ns = attrs
        .iter()
        .find(|(k, _)| k == "xmlns")
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    let root = NoeudXml {
        nom,
        ns,
        attrs,
        texte: String::new(),
        xml: config.to_owned(),
        enfants,
    };
    normaliser_noeud_defauts(&root, schema, "", operation_par_defaut)
}

fn normaliser_noeud_defauts(
    n: &NoeudXml,
    schema: &nos_yang::contexte::ContexteYang,
    parent: &str,
    operation_par_defaut: &str,
) -> Result<String, ErreurNord> {
    let module = schema
        .module_par_espace_de_noms(&n.ns)
        .map(|m| m.nom)
        .unwrap_or_default();
    let chemin = if parent.is_empty() {
        format!("/{module}:{}", n.nom)
    } else {
        format!("{parent}/{}", n.nom)
    };
    let default = n.attrs.iter().find(|(k, _)| k == "wd:default");
    if let Some((_, lexical)) = default {
        let operation = n
            .attrs
            .iter()
            .find(|(k, _)| k == "nc:operation")
            .map(|(_, v)| v.as_str())
            .unwrap_or(operation_par_defaut);
        if !matches!(lexical.as_str(), "true" | "1")
            || !matches!(operation, "create" | "merge" | "replace")
        {
            return Err(protocole(
                EtiquetteErreur::InvalidValue,
                "attribut wd:default incompatible avec la valeur ou l'opération",
                None,
                vec![],
            ));
        }
        let node = schema.noeud(&chemin).map_err(|_| {
            protocole(
                EtiquetteErreur::InvalidValue,
                "nœud wd:default absent du schéma",
                None,
                vec![],
            )
        })?;
        if !node.defauts().iter().any(|d| d == n.texte.trim()) {
            return Err(protocole(
                EtiquetteErreur::InvalidValue,
                "wd:default exige la valeur par défaut du schéma",
                None,
                vec![],
            ));
        }
    }
    let clone = NoeudXml {
        nom: n.nom.clone(),
        ns: n.ns.clone(),
        texte: n.texte.clone(),
        xml: String::new(),
        attrs: n
            .attrs
            .iter()
            .filter(|(k, _)| k != "wd:default")
            .cloned()
            .collect(),
        enfants: Vec::new(),
    };
    let mut rendered = Vec::new();
    for child in &n.enfants {
        let s = normaliser_noeud_defauts(child, schema, &chemin, operation_par_defaut)?;
        rendered.push(s);
    }
    Ok(xml_noeud(&clone, rendered))
}
fn protocole(
    tag: EtiquetteErreur,
    message: &str,
    app_tag: Option<String>,
    info: Vec<(String, String)>,
) -> ErreurNord {
    ErreurNord::Protocole {
        type_erreur: TypeErreur::Rpc,
        etiquette: tag,
        chemin: None,
        message: message.to_owned(),
        app_tag,
        info,
    }
}

fn normaliser_erreur(erreur: ErreurNord) -> ErreurNord {
    match erreur {
        ErreurNord::Donnees(e) => ErreurNord::Protocole {
            type_erreur: TypeErreur::Application,
            etiquette: EtiquetteErreur::depuis_texte(e.etiquette_netconf())
                .unwrap_or(EtiquetteErreur::OperationFailed),
            chemin: None,
            message: e.to_string(),
            app_tag: e.etiquette_application().map(str::to_owned),
            info: Vec::new(),
        },
        other => other,
    }
}
fn parse_ds(s: Option<&str>) -> Result<Datastore, ErreurNord> {
    match s.map(str::trim) {
        Some("running") => Ok(Datastore::Running),
        Some("candidate") => Ok(Datastore::Candidate),
        Some("startup") | Some("url") => Err(protocole(
            EtiquetteErreur::InvalidValue,
            "datastore NETCONF non pris en charge",
            None,
            vec![],
        )),
        _ => Err(protocole(
            EtiquetteErreur::BadElement,
            "datastore NETCONF invalide",
            None,
            vec![],
        )),
    }
}
fn parse_store(n: &NoeudXml, name: &str) -> Result<Datastore, ErreurNord> {
    let wrapper = n.enfants.iter().find(|e| e.nom == name).ok_or_else(|| {
        protocole(
            EtiquetteErreur::MissingElement,
            "source ou cible requise",
            None,
            vec![],
        )
    })?;
    if let Some(store) = wrapper.enfants.first() {
        return parse_ds(Some(&store.nom));
    }
    parse_ds(Some(&wrapper.texte))
}
fn parse_defauts(s: Option<&str>) -> Result<Option<ModeDefautsNetconf>, ErreurNord> {
    match s {
        None => Ok(None),
        Some("explicit") => Ok(Some(ModeDefautsNetconf::Explicit)),
        Some("report-all") => Ok(Some(ModeDefautsNetconf::ReportAll)),
        Some("trim") => Ok(Some(ModeDefautsNetconf::Trim)),
        Some("report-all-tagged") => Ok(Some(ModeDefautsNetconf::ReportAllTagged)),
        Some(_) => Err(protocole(
            EtiquetteErreur::InvalidValue,
            "mode with-defaults invalide",
            None,
            vec![],
        )),
    }
}
fn parse_filtre(s: Option<&str>) -> Result<Option<Filtre>, ErreurNord> {
    let Some(xml) = s else { return Ok(None) };
    let (root, attrs, children) = lire_xml(xml.as_bytes())?;
    if root != "filter" {
        return Err(protocole(
            EtiquetteErreur::BadElement,
            "élément filter invalide",
            None,
            vec![],
        ));
    }
    let ty = attrs
        .iter()
        .find(|(k, _)| k == "type")
        .map(|(_, v)| v.as_str())
        .unwrap_or("subtree");
    match ty {
        "subtree" => Ok(Some(Filtre::Sujet(
            children.first().map(|e| e.xml.clone()).unwrap_or_default(),
        ))),
        "xpath" => {
            if !children.is_empty() {
                return Err(protocole(
                    EtiquetteErreur::InvalidValue,
                    "un filtre XPath ne peut contenir de sous-arbre",
                    None,
                    vec![],
                ));
            }
            attrs
                .iter()
                .find(|(k, _)| k == "select")
                .map(|(_, v)| Ok(Some(Filtre::XPath(v.clone()))))
                .unwrap_or_else(|| {
                    Err(protocole(
                        EtiquetteErreur::MissingAttribute,
                        "select requis pour un filtre XPath",
                        None,
                        vec![],
                    ))
                })
        }
        _ => Err(protocole(
            EtiquetteErreur::InvalidValue,
            "type de filtre invalide",
            None,
            vec![],
        )),
    }
}
fn parse_magasin(n: &NoeudXml, name: &str) -> Result<Magasin, ErreurNord> {
    let w = n.enfants.iter().find(|e| e.nom == name).ok_or_else(|| {
        protocole(
            EtiquetteErreur::MissingElement,
            "source ou cible requise",
            None,
            vec![],
        )
    })?;
    if let Some(d) = w.enfants.first() {
        parse_ds(Some(&d.nom)).map(Magasin::Datastore)
    } else if let Some(c) = w.enfants.iter().find(|e| e.nom == "config") {
        Ok(Magasin::Config(TexteXml(c.xml.clone())))
    } else if w.nom == "source" && w.attrs.iter().any(|(k, _)| k == "url") {
        Err(protocole(
            EtiquetteErreur::OperationNotSupported,
            "source url non prise en charge",
            None,
            vec![],
        ))
    } else {
        Err(protocole(
            EtiquetteErreur::MissingElement,
            "datastore ou config requis",
            None,
            vec![],
        ))
    }
}

/// Les URI des capacités du `hello` du serveur (point n° 5), dans cet ordre : `base:1.0`, `base:1.1`,
/// `writable-running:1.0`, `candidate:1.0`, `confirmed-commit:1.1`, `rollback-on-error:1.0`,
/// `validate:1.0`, `validate:1.1`, `xpath:1.0`, `with-defaults:1.0` (mode de base `explicit`, aussi
/// `report-all`, `trim`, `report-all-tagged`), `ietf-netconf-monitoring` et la YANG library
/// (`yang-library:1.1` avec la révision et le `content-id` donné). Fonction écrite.
///
/// ```
/// use nos_north::netconf_serveur::operations::capacites_annoncees;
///
/// let c = capacites_annoncees("42");
/// assert_eq!(c.len(), 12);
/// assert!(c.iter().all(|u| !u.contains(":url") && !u.contains(":startup")));
/// ```
pub fn capacites_annoncees(content_id: &str) -> Vec<String> {
    let mut capacites: Vec<String> = [
        "urn:ietf:params:netconf:base:1.0",
        "urn:ietf:params:netconf:base:1.1",
        "urn:ietf:params:netconf:capability:writable-running:1.0",
        "urn:ietf:params:netconf:capability:candidate:1.0",
        "urn:ietf:params:netconf:capability:confirmed-commit:1.1",
        "urn:ietf:params:netconf:capability:rollback-on-error:1.0",
        "urn:ietf:params:netconf:capability:validate:1.0",
        "urn:ietf:params:netconf:capability:validate:1.1",
        "urn:ietf:params:netconf:capability:xpath:1.0",
        "urn:ietf:params:netconf:capability:with-defaults:1.0?basic-mode=explicit&also-supported=report-all,trim,report-all-tagged",
        "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring?module=ietf-netconf-monitoring&revision=2010-10-04",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    capacites.push(format!(
        "urn:ietf:params:netconf:capability:yang-library:1.1?revision=2019-01-04&content-id={content_id}"
    ));
    capacites
}

/// La couche des opérations : implémente [`TraitementRpc`] au-dessus du [`ContextePortes`].
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_north::netconf_serveur::operations::OperationsNetconf;
/// use nos_north::tls::ContextePortes;
///
/// # fn exemple(c: Arc<ContextePortes>) {
/// let _ops = OperationsNetconf::nouvelles(c);
/// # }
/// ```
pub struct OperationsNetconf {
    contexte: Arc<ContextePortes>,
}

impl OperationsNetconf {
    /// Crée la couche. Fonction écrite.
    ///
    /// ```no_run
    /// # fn exemple(c: std::sync::Arc<nos_north::tls::ContextePortes>) {
    /// let _ = nos_north::netconf_serveur::operations::OperationsNetconf::nouvelles(c);
    /// # }
    /// ```
    pub fn nouvelles(contexte: Arc<ContextePortes>) -> OperationsNetconf {
        OperationsNetconf { contexte }
    }
}

impl std::fmt::Debug for OperationsNetconf {
    /// Sans le contexte.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OperationsNetconf").finish_non_exhaustive()
    }
}

impl TraitementRpc for OperationsNetconf {
    /// Analyse la `<rpc>` ([`analyser_rpc`]), appelle le [`Coeur`](crate::tls::Coeur) avec l'identité
    /// de la session, écrit le `<rpc-reply>`. Corps : WP416.
    fn traiter_rpc<'a>(&'a self, rpc: &'a [u8], session: &'a InfoSession) -> FuturRpc<'a> {
        Box::pin(async move {
            let request = match analyser_rpc(rpc) {
                Ok(r) => r,
                Err(e) => {
                    return super::session::ReponseRpc {
                        xml: reponse_erreur(&attributs_rpc_bruts(rpc), &e).into_bytes(),
                        fermer_session: false,
                    };
                }
            };
            let attrs = request.attributs.clone();
            let identite = session.identite.clone();
            let result = self.executer(&identite, &request.operation).await;
            match result {
                Ok(body) => {
                    let mut out = String::from("<rpc-reply");
                    for (k, v) in attrs {
                        out.push_str(&format!(" {k}=\"{}\"", echapper(&v)));
                    }
                    out.push('>');
                    out.push_str(&body);
                    out.push_str("</rpc-reply>");
                    super::session::ReponseRpc {
                        xml: out.into_bytes(),
                        fermer_session: matches!(request.operation, OperationNetconf::CloseSession),
                    }
                }
                Err(e) => super::session::ReponseRpc {
                    xml: reponse_erreur(&attrs, &normaliser_erreur(e)).into_bytes(),
                    fermer_session: false,
                },
            }
        })
    }

    /// Libère verrous et commit confirmé lié à la session. Corps : WP416.
    fn session_fermee<'a>(
        &'a self,
        session: &'a InfoSession,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            let _ = self.contexte.coeur.session_terminee(session.id).await;
        })
    }
}

impl OperationsNetconf {
    async fn executer(
        &self,
        identite: &crate::tls::Identite,
        op: &OperationNetconf,
    ) -> Result<String, ErreurNord> {
        let coeur = &self.contexte.coeur;
        match op {
            OperationNetconf::Get { avec_defauts, .. }
            | OperationNetconf::GetConfig {
                source: _,
                avec_defauts,
                ..
            } => {
                if let Some(Filtre::Sujet(f)) = match op {
                    OperationNetconf::Get { filtre, .. }
                    | OperationNetconf::GetConfig { filtre, .. } => filtre.as_ref(),
                    _ => None,
                } && f.contains("netconf-state")
                {
                    return Ok(self.reponse_monitoring(f));
                }
                let ds = match op {
                    OperationNetconf::GetConfig { source, .. } => *source,
                    _ => Datastore::Running,
                };
                let cible =
                    crate::tls::CibleNord::Serveur(nos_data::chemin::CheminDonnees::racine());
                coeur.autoriser(identite, crate::tls::ActionAcces::Lecture, &cible)?;
                let conf = coeur
                    .lire_config(identite, ds, &cible, crate::tls::VersionLue::Courante)
                    .await?;
                if matches!(op, OperationNetconf::Get { filtre: Some(Filtre::Sujet(s)), .. } | OperationNetconf::GetConfig { filtre: Some(Filtre::Sujet(s)), .. } if s.trim().is_empty())
                {
                    return Ok("<data/>".into());
                }
                let filtre = match op {
                    OperationNetconf::Get { filtre, .. }
                    | OperationNetconf::GetConfig { filtre, .. } => filtre.as_ref(),
                    _ => None,
                };
                if let Some(Filtre::XPath(expression)) = filtre {
                    let Some(arbre) = conf.as_ref() else {
                        return Ok("<data/>".into());
                    };
                    let schema = coeur.schema_serveur();
                    let prefixes = schema
                        .modules()
                        .into_iter()
                        .fold(Prefixes::nouveau(), |p, m| p.avec(&m.prefixe, &m.nom));
                    let expression = Expression::analyser(expression, &prefixes).map_err(|_| {
                        protocole(
                            EtiquetteErreur::InvalidValue,
                            "expression XPath invalide",
                            None,
                            vec![],
                        )
                    })?;
                    let resultat = expression
                        .evaluer_noeuds(&ContexteXPath::nouveau(
                            arbre,
                            &nos_data::chemin::CheminDonnees::racine(),
                        ))
                        .map_err(|_| {
                            protocole(
                                EtiquetteErreur::InvalidValue,
                                "le filtre XPath doit rendre un ensemble de nœuds",
                                None,
                                vec![],
                            )
                        })?;
                    let xml = encoder_xml(
                        arbre,
                        &OptionsEncodage {
                            enveloppe: Some(Enveloppe::Data),
                            ..OptionsEncodage::default()
                        },
                    );
                    return filtrer_xpath_xml(
                        &xml,
                        &resultat.iter().map(ToString::to_string).collect::<Vec<_>>(),
                    );
                }
                let mode = match avec_defauts.unwrap_or(ModeDefautsNetconf::Explicit) {
                    ModeDefautsNetconf::Explicit => ModeDefauts::Explicite,
                    ModeDefautsNetconf::ReportAll => ModeDefauts::RapporterTout,
                    ModeDefautsNetconf::Trim => ModeDefauts::Reduire,
                    ModeDefautsNetconf::ReportAllTagged => ModeDefauts::RapporterToutMarque,
                };
                let mut xml = conf
                    .map(|a| {
                        let arbre = match mode {
                            ModeDefauts::RapporterTout | ModeDefauts::RapporterToutMarque => {
                                forme_complete(&a)
                            }
                            ModeDefauts::Reduire => forme_reduite(&a),
                            ModeDefauts::Explicite => forme_explicite(&a),
                        };
                        encoder_xml(
                            &arbre,
                            &OptionsEncodage {
                                enveloppe: Some(Enveloppe::Data),
                                marquer_defauts: *avec_defauts
                                    == Some(ModeDefautsNetconf::ReportAllTagged),
                                ..OptionsEncodage::default()
                            },
                        )
                    })
                    .unwrap_or_else(|| "<data/>".to_owned());
                if matches!(op, OperationNetconf::Get { .. })
                    && let Some(etat) = coeur.lire_etat(identite, &cible).await?
                {
                    let etat = if mode == ModeDefauts::Reduire {
                        forme_reduite(&etat)
                    } else {
                        etat
                    };
                    let e = encoder_xml(&etat, &OptionsEncodage::default());
                    xml = fusionner_etat(&xml, &e)?;
                }
                if let Some(Filtre::Sujet(f)) = filtre {
                    xml = filtrer_xml(&xml, f)?;
                }
                Ok(xml)
            }
            OperationNetconf::Lock(ds) => {
                coeur.poser_verrou(identite, *ds).await?;
                Ok("<ok/>".into())
            }
            OperationNetconf::Unlock(ds) => {
                coeur.liberer_verrou(identite, *ds).await?;
                Ok("<ok/>".into())
            }
            OperationNetconf::EditConfig {
                cible,
                config,
                operation_par_defaut,
                option_test,
                ..
            } => {
                if operation_par_defaut != "merge"
                    && operation_par_defaut != "none"
                    && operation_par_defaut != "replace"
                {
                    return Err(protocole(
                        EtiquetteErreur::InvalidValue,
                        "default-operation invalide",
                        None,
                        vec![],
                    ));
                }
                let mut options = option_test.split('|');
                let test_option = options.next().unwrap_or("test-then-set");
                let error_option = options.next().unwrap_or("rollback-on-error");
                if error_option != "rollback-on-error" {
                    return Err(protocole(
                        EtiquetteErreur::OperationNotSupported,
                        "seul rollback-on-error est pris en charge",
                        None,
                        vec![],
                    ));
                }
                if test_option != "test-then-set"
                    && test_option != "set"
                    && test_option != "test-only"
                {
                    return Err(protocole(
                        EtiquetteErreur::InvalidValue,
                        "test-option invalide",
                        None,
                        vec![],
                    ));
                }
                let (racine, _, racines) = lire_xml(config.0.as_bytes())?;
                let mut modifications = Vec::new();
                if racine == "devices" {
                    for device in racines.iter().filter(|e| e.nom == "device") {
                        let name = device
                            .enfants
                            .iter()
                            .find(|e| e.nom == "name")
                            .map(|e| e.texte.trim())
                            .ok_or_else(|| {
                                protocole(
                                    EtiquetteErreur::MissingElement,
                                    "nom d'équipement manquant",
                                    None,
                                    vec![],
                                )
                            })?;
                        let cfg = device
                            .enfants
                            .iter()
                            .find(|e| e.nom == "config")
                            .ok_or_else(|| {
                                protocole(
                                    EtiquetteErreur::MissingElement,
                                    "configuration d'équipement manquante",
                                    None,
                                    vec![],
                                )
                            })?;
                        let id = nos_store::moteur::IdEquipement::nouveau(name)
                            .map_err(|e| ErreurNord::Stockage(Box::new(e)))?;
                        let schema = coeur.schema_equipement(&id).await?;
                        let payload = normaliser_config_defauts(
                            &config_interieur(cfg),
                            &schema,
                            operation_par_defaut,
                        )?;
                        let ed = decoder_edition_xml(
                            &schema,
                            payload.as_bytes(),
                            &OptionsDecodage {
                                attribut_defaut: true,
                                ..OptionsDecodage::default()
                            },
                        )
                        .map_err(|e| ErreurNord::Donnees(Box::new(e)))?;
                        modifications.push(ModificationNord {
                            equipement: Some(id),
                            cible: CibleModification::Edition(ed),
                        });
                    }
                } else {
                    let schema = coeur.schema_serveur();
                    let payload =
                        normaliser_config_defauts(&config.0, &schema, operation_par_defaut)?;
                    let ed = decoder_edition_xml(
                        &schema,
                        payload.as_bytes(),
                        &OptionsDecodage {
                            attribut_defaut: true,
                            ..OptionsDecodage::default()
                        },
                    )
                    .map_err(|e| ErreurNord::Donnees(Box::new(e)))?;
                    let cible_modification = if operation_par_defaut == "merge" {
                        CibleModification::Edition(ed)
                    } else {
                        let nord = crate::tls::CibleNord::Serveur(
                            nos_data::chemin::CheminDonnees::racine(),
                        );
                        let mut arbre = coeur
                            .lire_config(identite, *cible, &nord, crate::tls::VersionLue::Courante)
                            .await?
                            .unwrap_or_else(|| {
                                nos_data::arbre::ArbreDonnees::nouveau(schema.clone())
                            });
                        let mode = match operation_par_defaut.as_str() {
                            "none" => nos_data::fusion::OperationParDefaut::Aucune,
                            "replace" => nos_data::fusion::OperationParDefaut::Remplacement,
                            _ => nos_data::fusion::OperationParDefaut::Fusion,
                        };
                        nos_data::fusion::appliquer_edition(&mut arbre, &ed, mode)
                            .map_err(|e| ErreurNord::Donnees(Box::new(e)))?;
                        CibleModification::Voulue(arbre)
                    };
                    modifications.push(ModificationNord {
                        equipement: None,
                        cible: cible_modification,
                    });
                }
                if test_option == "test-only" {
                    let _ = coeur.preparer_plan(identite, modifications).await?;
                    return Ok("<ok/>".into());
                }
                if *cible == Datastore::Candidate {
                    coeur.modifier_candidate(identite, modifications).await?;
                } else {
                    let plan = coeur.preparer_plan(identite, modifications).await?;
                    let mut opt = OptionsCommitNord::nouvelles("netconf edit-config");
                    opt.sans_effet = false;
                    coeur.appliquer_plan(identite, &plan, &opt).await?;
                }
                Ok("<ok/>".into())
            }
            OperationNetconf::Commit {
                confirme,
                delai_secondes,
                persist,
                persist_id,
            } => {
                if !confirme && coeur.etat_confirmation().await?.is_some() {
                    coeur.confirmer(identite, persist_id.as_deref()).await?;
                    return Ok("<ok/>".into());
                }
                let plan = coeur.preparer_plan_candidate(identite).await?;
                let mut opt = OptionsCommitNord::nouvelles("netconf commit");
                if *confirme {
                    opt.confirme = Some(crate::tls::ConfirmeNord {
                        delai: std::time::Duration::from_secs(u64::from(*delai_secondes)),
                        persist: persist.clone(),
                    });
                }
                coeur.appliquer_plan(identite, &plan, &opt).await?;
                Ok("<ok/>".into())
            }
            OperationNetconf::DiscardChanges => {
                coeur.annuler_candidate(identite).await?;
                Ok("<ok/>".into())
            }
            OperationNetconf::Validate(store) => {
                let ds = match store {
                    Magasin::Datastore(d) => *d,
                    Magasin::Config(_) => Datastore::Running,
                };
                coeur.valider(identite, ds).await?;
                Ok("<ok/>".into())
            }
            OperationNetconf::DeleteConfig => Err(protocole(
                EtiquetteErreur::OperationNotSupported,
                "delete-config n'est pas pris en charge",
                None,
                vec![],
            )),
            OperationNetconf::CopyConfig { cible, source } => {
                if cible == source {
                    return Err(protocole(
                        EtiquetteErreur::InvalidValue,
                        "source et cible identiques",
                        None,
                        vec![],
                    ));
                }
                let (Magasin::Datastore(source), Magasin::Datastore(cible)) = (source, cible)
                else {
                    return Err(protocole(
                        EtiquetteErreur::OperationNotSupported,
                        "copy-config avec config en ligne non pris en charge",
                        None,
                        vec![],
                    ));
                };
                let cible_nord =
                    crate::tls::CibleNord::Serveur(nos_data::chemin::CheminDonnees::racine());
                let arbre = coeur
                    .lire_config(
                        identite,
                        *source,
                        &cible_nord,
                        crate::tls::VersionLue::Courante,
                    )
                    .await?
                    .ok_or_else(|| {
                        protocole(
                            EtiquetteErreur::DataMissing,
                            "configuration source absente",
                            None,
                            vec![],
                        )
                    })?;
                let modif = ModificationNord {
                    equipement: None,
                    cible: CibleModification::Voulue(arbre),
                };
                if *cible == Datastore::Candidate {
                    coeur.modifier_candidate(identite, vec![modif]).await?;
                } else {
                    let plan = coeur.preparer_plan(identite, vec![modif]).await?;
                    coeur
                        .appliquer_plan(
                            identite,
                            &plan,
                            &OptionsCommitNord::nouvelles("netconf copy-config"),
                        )
                        .await?;
                }
                Ok("<ok/>".into())
            }
            OperationNetconf::CancelCommit { persist_id } => {
                coeur
                    .annuler_confirmation(identite, persist_id.as_deref())
                    .await?;
                Ok("<ok/>".into())
            }
            OperationNetconf::CloseSession => Ok("<ok/>".into()),
            OperationNetconf::KillSession(id) => {
                self.contexte.sessions.demander_fermeture(*id, identite)?;
                Ok("<ok/>".into())
            }
            OperationNetconf::GetSchema {
                identifiant,
                version,
                format,
            } => {
                if format.as_deref().is_some_and(|f| f != "yang") {
                    return Err(protocole(
                        EtiquetteErreur::InvalidValue,
                        "format de schéma invalide",
                        None,
                        vec![],
                    ));
                }
                let yang = coeur.source_module(identifiant, version.as_deref()).await?;
                Ok(format!(
                    "<data xmlns=\"urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring\">{}</data>",
                    echapper(&yang)
                ))
            }
            OperationNetconf::Yang { .. } => Err(protocole(
                EtiquetteErreur::OperationNotSupported,
                "RPC YANG non prise en charge",
                None,
                vec![],
            )),
        }
    }

    fn reponse_monitoring(&self, filtre: &str) -> String {
        let ns = "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring";
        if filtre.contains("<sessions") {
            let sessions=self.contexte.sessions.lister().into_iter().map(|s|format!("<session><session-id>{}</session-id><username>{}</username><source-host>{}</source-host><in-rpcs>{}</in-rpcs><in-bad-rpcs>{}</in-bad-rpcs></session>",s.id,echapper(&s.identite.nom),s.identite.adresse,s.rpc_recus,s.rpc_en_erreur)).collect::<String>();
            return format!(
                "<data><netconf-state xmlns=\"{ns}\"><sessions>{sessions}</sessions></netconf-state></data>"
            );
        }
        if filtre.contains("<capabilities") {
            let caps = capacites_annoncees("0")
                .into_iter()
                .map(|c| format!("<capability>{}</capability>", echapper(&c)))
                .collect::<String>();
            return format!(
                "<data><netconf-state xmlns=\"{ns}\"><capabilities>{caps}</capabilities></netconf-state></data>"
            );
        }
        if filtre.contains("<schemas") {
            let mut schemas = String::new();
            for m in self.contexte.coeur.schema_serveur().modules() {
                if m.implemente {
                    let rev = m.revision.unwrap_or_default();
                    schemas.push_str(&format!("<schema><identifier>{}</identifier><version>{}</version><format>yang</format><namespace>{}</namespace><location>NETCONF</location></schema>",echapper(&m.nom),echapper(&rev),echapper(&m.espace_de_noms)));
                }
            }
            for (name, rev) in [
                ("ietf-netconf-monitoring", "2010-10-04"),
                ("ietf-netconf-with-defaults", "2011-06-01"),
            ] {
                if !schemas.contains(name) {
                    schemas.push_str(&format!("<schema><identifier>{name}</identifier><version>{rev}</version><format>yang</format><namespace>urn:ietf:params:xml:ns:yang:{name}</namespace><location>NETCONF</location></schema>"));
                }
            }
            return format!(
                "<data><netconf-state xmlns=\"{ns}\"><schemas>{schemas}</schemas></netconf-state></data>"
            );
        }
        format!("<data><netconf-state xmlns=\"{ns}\"/></data>")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn analyse_un_get_config_candidate() {
        let xml = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="42"><get-config><source><candidate/></source></get-config></rpc>"#;
        let rpc = analyser_rpc(xml).expect("requête de test valide");
        assert_eq!(rpc.id_message, "42");
        assert!(matches!(
            rpc.operation,
            OperationNetconf::GetConfig {
                source: Datastore::Candidate,
                ..
            }
        ));
    }

    #[test]
    fn traduit_une_erreur_protocole_en_rpc_error() {
        let error = protocole(
            EtiquetteErreur::InvalidValue,
            "valeur invalide",
            Some("bad-value".into()),
            vec![],
        );
        let xml = reponse_erreur(&[("message-id".into(), "9".into())], &error);
        assert!(xml.contains("<error-app-tag>bad-value</error-app-tag>"));
        assert!(xml.contains("message-id=\"9\""));
    }
}
