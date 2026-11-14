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

use nos_data::chemin::{CheminDonnees, Etape, Predicat};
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
    prefixe_nom: Option<String>,
    ns: std::sync::Arc<str>,
    texte: String,
    attrs: Vec<(String, std::sync::Arc<str>)>,
    declarations_ns: std::collections::HashMap<String, std::sync::Arc<str>>,
    declarations_ancetres: Vec<(String, std::sync::Arc<str>)>,
    cles_instance: Vec<(String, String)>,
    enfants: Vec<NoeudXml>,
}

type ResultatLectureXml = (
    String,
    Vec<(String, std::sync::Arc<str>)>,
    Vec<NoeudXml>,
    String,
);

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
    let mut heritage_config_effectue = false;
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
                    prefixe_nom: name.split_once(':').map(|(prefixe, _)| prefixe.to_owned()),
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
                    n.attrs.push((k, std::sync::Arc::from(v)));
                }
                for (key, value) in &n.attrs {
                    let prefix = if key == "xmlns" {
                        Some(String::new())
                    } else {
                        key.strip_prefix("xmlns:").map(str::to_owned)
                    };
                    if let Some(prefix) = prefix {
                        n.declarations_ns
                            .insert(prefix, std::sync::Arc::clone(value));
                    }
                }
                if n.nom == "config"
                    && pile.len() == 2
                    && pile[0].nom == "rpc"
                    && pile[1].nom == "edit-config"
                    && !heritage_config_effectue
                {
                    heritage_config_effectue = true;
                    let mut prefixes_vus = std::collections::HashSet::new();
                    for parent in pile.iter().rev() {
                        for (prefixe, espace) in &parent.declarations_ns {
                            if prefixes_vus.insert(prefixe.clone())
                                && !n.declarations_ns.contains_key(prefixe)
                            {
                                n.declarations_ancetres
                                    .push((prefixe.clone(), std::sync::Arc::clone(espace)));
                            }
                        }
                    }
                }
                let prefix = name.split_once(':').map(|(p, _)| p);
                let declaration = prefix.map(|p| format!("xmlns:{p}"));
                n.ns = if let Some(declaration) = declaration {
                    n.attrs
                        .iter()
                        .find(|(key, _)| key == &declaration)
                        .map(|(_, value)| std::sync::Arc::clone(value))
                        .or_else(|| {
                            let prefix = declaration.strip_prefix("xmlns:").unwrap_or_default();
                            pile.iter()
                                .rev()
                                .find_map(|parent| parent.declarations_ns.get(prefix).cloned())
                        })
                        .unwrap_or_else(|| std::sync::Arc::from(""))
                } else {
                    n.attrs
                        .iter()
                        .find(|(key, _)| key == "xmlns")
                        .map(|(_, value)| std::sync::Arc::clone(value))
                        .or_else(|| {
                            pile.iter()
                                .rev()
                                .find_map(|parent| parent.declarations_ns.get("").cloned())
                        })
                        .unwrap_or_else(|| std::sync::Arc::from(""))
                };
                // Ne conserve que les déclarations de préfixe utilisées sur cet élément.
                // Les déclarations héritées sont résolues de l'ancêtre le plus proche et ajoutées
                // seulement si un attribut préfixé doit être sérialisé avec cet élément.
                let prefixes_utilises: std::collections::BTreeSet<String> = n
                    .attrs
                    .iter()
                    .filter_map(|(key, _)| key.split_once(':').map(|(prefix, _)| prefix.to_owned()))
                    .filter(|prefix| prefix != "xmlns")
                    .collect();
                let mut prefixes_declares: std::collections::HashSet<String> = n
                    .attrs
                    .iter()
                    .filter_map(|(key, _)| key.strip_prefix("xmlns:").map(str::to_owned))
                    .collect();
                for prefix in prefixes_utilises {
                    let declaration = format!("xmlns:{prefix}");
                    if prefixes_declares.insert(prefix.clone())
                        && let Some(value) = pile
                            .iter()
                            .rev()
                            .find_map(|parent| parent.declarations_ns.get(&prefix))
                    {
                        n.attrs.push((declaration, std::sync::Arc::clone(value)));
                    }
                }
                if empty {
                    if let Some(parent) = pile.last_mut() {
                        parent.enfants.push(n);
                    } else {
                        racine = Some(n);
                    }
                } else {
                    if pile.len() >= 256 {
                        return Err(protocole(
                            EtiquetteErreur::TooBig,
                            "profondeur XML maximale dépassée",
                            None,
                            vec![],
                        ));
                    }
                    pile.push(n);
                }
            }
            Ok(Event::Text(t)) => {
                let s = t.xml_content(quick_xml::XmlVersion::Implicit1_0);
                if let Some(n) = pile.last_mut() {
                    n.texte.push_str(s.as_ref());
                }
            }
            Ok(Event::CData(t)) => {
                let s = t.as_ref();
                if let Some(n) = pile.last_mut() {
                    n.texte.push_str(s);
                }
            }
            Ok(Event::GeneralRef(reference)) => {
                let value = if let Some(character) = reference.resolve_char_ref().map_err(|_| {
                    protocole(
                        EtiquetteErreur::MalformedMessage,
                        "référence XML invalide",
                        None,
                        vec![],
                    )
                })? {
                    character
                } else {
                    match reference.as_ref() {
                        "amp" => '&',
                        "lt" => '<',
                        "gt" => '>',
                        "apos" => '\'',
                        "quot" => '"',
                        _ => {
                            return Err(protocole(
                                EtiquetteErreur::MalformedMessage,
                                "entité XML non prise en charge",
                                None,
                                vec![],
                            ));
                        }
                    }
                };
                if let Some(n) = pile.last_mut() {
                    n.texte.push(value);
                }
            }
            Ok(Event::End(_)) => {
                let Some(n) = pile.pop() else {
                    return Err(protocole(
                        EtiquetteErreur::MalformedMessage,
                        "fermeture XML inattendue",
                        None,
                        vec![],
                    ));
                };
                if let Some(parent) = pile.last_mut() {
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
    Ok((n.nom, n.attrs, n.enfants, n.texte))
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

/// Source ou cible d'une opération (`<config>` en ligne est analysé pour `edit-config` et pour les
/// formes RFC de `copy-config`, mais l'exécution de cette dernière forme reste non prise en charge ;
/// `url` est refusé).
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
        /// `error-option` ; seule `rollback-on-error` est prise en charge.
        option_erreur: String,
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
    let (racine, attributs_rpc, enfants, _) = lire_xml(octets)?;
    if racine != "rpc" {
        return Err(protocole(
            EtiquetteErreur::MalformedMessage,
            "la racine doit être rpc",
            None,
            vec![],
        ));
    }
    if !attributs_rpc.iter().any(|(k, v)| {
        (k == "xmlns" || k.starts_with("xmlns:"))
            && v.as_ref() == "urn:ietf:params:xml:ns:netconf:base:1.0"
    }) {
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
    let champs = &op.enfants;
    let netconf = "urn:ietf:params:xml:ns:netconf:base:1.0";
    let operation = if nom == "get-schema"
        && op_ns.as_ref() == "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring"
    {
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
    } else if op_ns.as_ref() != netconf && !op_ns.is_empty() {
        OperationNetconf::Yang {
            xml: TexteXml(serialiser_noeud_rpc_borne(op, octets.len())?),
        }
    } else {
        let arg = |n: &str| champs.iter().find(|e| e.nom == n).map(|e| e.texte.trim());
        match nom.as_str() {
            "get" => OperationNetconf::Get {
                filtre: parse_filtre(
                    champs
                        .iter()
                        .find(|e| e.nom == "filter")
                        .map(|node| {
                            serialiser_noeud_borne(node, octets.len(), FormatSerialisation::Filtre)
                        })
                        .transpose()?
                        .as_deref(),
                )?,
                avec_defauts: parse_defauts(arg("with-defaults"))?,
            },
            "get-config" => OperationNetconf::GetConfig {
                source: parse_store(op, "source")?,
                filtre: parse_filtre(
                    champs
                        .iter()
                        .find(|e| e.nom == "filter")
                        .map(|node| {
                            serialiser_noeud_borne(node, octets.len(), FormatSerialisation::Filtre)
                        })
                        .transpose()?
                        .as_deref(),
                )?,
                avec_defauts: parse_defauts(arg("with-defaults"))?,
            },
            "edit-config" => OperationNetconf::EditConfig {
                cible: parse_store(op, "target")?,
                config: TexteXml(match champs.iter().find(|e| e.nom == "config") {
                    Some(config) => config_interieur(config, octets.len())?,
                    None => String::new(),
                }),
                operation_par_defaut: arg("default-operation").unwrap_or("merge").to_owned(),
                option_test: arg("test-option").unwrap_or("test-then-set").to_owned(),
                option_erreur: arg("error-option")
                    .unwrap_or("rollback-on-error")
                    .to_owned(),
            },
            "copy-config" => OperationNetconf::CopyConfig {
                cible: parse_magasin(op, "target", octets.len())?,
                source: parse_magasin(op, "source", octets.len())?,
            },
            "delete-config" => OperationNetconf::DeleteConfig,
            "lock" => OperationNetconf::Lock(parse_store(op, "target")?),
            "unlock" => OperationNetconf::Unlock(parse_store(op, "target")?),
            "commit" => OperationNetconf::Commit {
                confirme: champs.iter().any(|e| e.nom == "confirmed"),
                delai_secondes: arg("confirm-timeout")
                    .map(|v| {
                        v.parse::<u32>().ok().filter(|n| *n > 0).ok_or_else(|| {
                            protocole(
                                EtiquetteErreur::InvalidValue,
                                "confirm-timeout doit être un entier positif",
                                None,
                                vec![],
                            )
                        })
                    })
                    .transpose()?
                    .unwrap_or(600),
                persist: arg("persist").map(str::to_owned),
                persist_id: arg("persist-id").map(str::to_owned),
            },
            "cancel-commit" => OperationNetconf::CancelCommit {
                persist_id: arg("persist-id").map(str::to_owned),
            },
            "discard-changes" => OperationNetconf::DiscardChanges,
            "validate" => OperationNetconf::Validate(parse_magasin(op, "source", octets.len())?),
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
        id_message: id.to_string(),
        attributs: attributs_rpc
            .into_iter()
            .map(|(k, v)| (k, v.to_string()))
            .collect(),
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

fn limite_serialisation(taille_message: usize) -> usize {
    taille_message.saturating_mul(4).max(32 * 1024 * 1024)
}

#[derive(Clone, Copy)]
enum FormatSerialisation {
    Filtre,
    Configuration,
}

fn config_interieur(config: &NoeudXml, taille_message: usize) -> Result<String, ErreurNord> {
    let limite = limite_serialisation(taille_message);
    let mut declarations = std::collections::BTreeMap::<String, &str>::new();
    for (prefixe, espace) in &config.declarations_ancetres {
        declarations.insert(prefixe.clone(), espace);
    }
    for (nom, espace) in &config.attrs {
        if nom == "xmlns" {
            declarations.insert(String::new(), espace);
        } else if let Some(prefixe) = nom.strip_prefix("xmlns:") {
            declarations.insert(prefixe.to_owned(), espace);
        }
    }

    let mut result = String::new();
    for child in &config.enfants {
        let prefixes = prefixes_herites_utilises(child);
        let locales: std::collections::HashSet<&str> = child
            .attrs
            .iter()
            .filter(|(nom, _)| nom == "xmlns" || nom.starts_with("xmlns:"))
            .map(|(nom, _)| nom.as_str())
            .collect();
        let additions: Vec<(String, &str)> = prefixes
            .into_iter()
            .filter_map(|prefixe| {
                let nom = if prefixe.is_empty() {
                    "xmlns".to_owned()
                } else {
                    format!("xmlns:{prefixe}")
                };
                (!locales.contains(nom.as_str()))
                    .then(|| declarations.get(&prefixe).map(|espace| (prefixe, *espace)))
                    .flatten()
            })
            .collect();
        serialiser_noeud_limite(
            child,
            &mut result,
            limite,
            &additions,
            "",
            FormatSerialisation::Configuration,
            None,
        )?;
    }
    Ok(result)
}

fn prefixes_herites_utilises(racine: &NoeudXml) -> std::collections::BTreeSet<String> {
    fn visiter(
        noeud: &NoeudXml,
        prefixes_locaux: &mut std::collections::HashSet<String>,
        utilises: &mut std::collections::BTreeSet<String>,
    ) {
        let mut ajoutes = Vec::new();
        for (nom, _) in &noeud.attrs {
            let prefixe = if nom == "xmlns" {
                Some(String::new())
            } else {
                nom.strip_prefix("xmlns:").map(str::to_owned)
            };
            if let Some(prefixe) = prefixe
                && prefixes_locaux.insert(prefixe.clone())
            {
                ajoutes.push(prefixe);
            }
        }
        if let Some(prefixe) = &noeud.prefixe_nom
            && !prefixes_locaux.contains(prefixe)
        {
            utilises.insert(prefixe.clone());
        }
        for (nom, _) in &noeud.attrs {
            if let Some((prefixe, _)) = nom.split_once(':')
                && prefixe != "xmlns"
                && !prefixes_locaux.contains(prefixe)
            {
                utilises.insert(prefixe.to_owned());
            }
        }
        let mut caracteres = noeud.texte.char_indices().peekable();
        while let Some((debut, premier)) = caracteres.next() {
            if !premier.is_alphabetic() && premier != '_' {
                continue;
            }
            let mut fin = debut + premier.len_utf8();
            while let Some((index, caractere)) = caracteres.peek()
                && (caractere.is_alphanumeric() || matches!(caractere, '_' | '-' | '.'))
            {
                fin = *index + caractere.len_utf8();
                caracteres.next();
            }
            if caracteres
                .peek()
                .is_some_and(|(_, caractere)| *caractere == ':')
            {
                let prefixe = &noeud.texte[debut..fin];
                if !prefixes_locaux.contains(prefixe) {
                    utilises.insert(prefixe.to_owned());
                }
            }
        }
        for enfant in &noeud.enfants {
            visiter(enfant, prefixes_locaux, utilises);
        }
        for prefixe in ajoutes {
            prefixes_locaux.remove(&prefixe);
        }
    }

    let mut utilises = std::collections::BTreeSet::new();
    visiter(racine, &mut std::collections::HashSet::new(), &mut utilises);
    utilises
}

fn serialiser_noeud_limite(
    n: &NoeudXml,
    sortie: &mut String,
    limite: usize,
    ajouts_racine: &[(String, &str)],
    espace_parent: &str,
    format: FormatSerialisation,
    enfants_rendus: Option<&[String]>,
) -> Result<(), ErreurNord> {
    enum Evenement<'a> {
        Noeud {
            noeud: &'a NoeudXml,
            espace_parent: &'a str,
            ajouts: &'a [(String, &'a str)],
            rendus: Option<&'a [String]>,
        },
        Fin(&'a str),
    }

    let mut pile = vec![Evenement::Noeud {
        noeud: n,
        espace_parent,
        ajouts: ajouts_racine,
        rendus: enfants_rendus,
    }];
    while let Some(evenement) = pile.pop() {
        let Evenement::Noeud {
            noeud,
            espace_parent,
            ajouts,
            rendus,
        } = evenement
        else {
            if let Evenement::Fin(nom) = evenement {
                append_borne(sortie, "</", limite)?;
                append_borne(sortie, nom, limite)?;
                append_borne(sortie, ">", limite)?;
            }
            continue;
        };
        append_borne(sortie, "<", limite)?;
        append_borne(sortie, &noeud.nom, limite)?;
        if noeud.ns.as_ref() != espace_parent || matches!(format, FormatSerialisation::Filtre) {
            append_borne(sortie, " xmlns=\"", limite)?;
            append_echappe_borne(sortie, &noeud.ns, limite)?;
            append_borne(sortie, "\"", limite)?;
        }
        for (k, v) in &noeud.attrs {
            if k != "xmlns" {
                append_borne(sortie, " ", limite)?;
                append_borne(sortie, k, limite)?;
                append_borne(sortie, "=\"", limite)?;
                append_echappe_borne(sortie, v, limite)?;
                append_borne(sortie, "\"", limite)?;
            }
        }
        for (prefixe, espace) in ajouts {
            append_borne(sortie, " xmlns", limite)?;
            if !prefixe.is_empty() {
                append_borne(sortie, ":", limite)?;
                append_borne(sortie, prefixe, limite)?;
            }
            append_borne(sortie, "=\"", limite)?;
            append_echappe_borne(sortie, espace, limite)?;
            append_borne(sortie, "\"", limite)?;
        }
        let sans_enfants = rendus.map_or(noeud.enfants.is_empty(), <[String]>::is_empty);
        if sans_enfants && noeud.texte.is_empty() {
            append_borne(sortie, "/>", limite)?;
            continue;
        }
        append_borne(sortie, ">", limite)?;
        append_echappe_borne(sortie, &noeud.texte, limite)?;
        if let Some(fragments) = rendus {
            for fragment in fragments {
                append_borne(sortie, fragment, limite)?;
            }
            append_borne(sortie, "</", limite)?;
            append_borne(sortie, &noeud.nom, limite)?;
            append_borne(sortie, ">", limite)?;
        } else {
            pile.push(Evenement::Fin(&noeud.nom));
            for enfant in noeud.enfants.iter().rev() {
                pile.push(Evenement::Noeud {
                    noeud: enfant,
                    espace_parent: &noeud.ns,
                    ajouts: &[],
                    rendus: None,
                });
            }
        }
    }
    Ok(())
}

fn append_borne(sortie: &mut String, valeur: &str, limite: usize) -> Result<(), ErreurNord> {
    if sortie
        .len()
        .checked_add(valeur.len())
        .is_none_or(|taille| taille > limite)
    {
        return Err(protocole(
            EtiquetteErreur::TooBig,
            "configuration XML sérialisée trop volumineuse",
            None,
            vec![],
        ));
    }
    sortie.push_str(valeur);
    Ok(())
}

fn ajouter_fragment_xml(
    fragments: &mut Vec<String>,
    taille: &mut usize,
    fragment: String,
) -> Result<(), ErreurNord> {
    let limite = limite_serialisation(16 * 1024 * 1024);
    let prochaine_taille = taille.checked_add(fragment.len()).filter(|n| *n <= limite);
    let Some(prochaine_taille) = prochaine_taille else {
        return Err(protocole(
            EtiquetteErreur::TooBig,
            "configuration XML sérialisée trop volumineuse",
            None,
            vec![],
        ));
    };
    fragments.push(fragment);
    *taille = prochaine_taille;
    Ok(())
}

fn append_echappe_borne(
    sortie: &mut String,
    valeur: &str,
    limite: usize,
) -> Result<(), ErreurNord> {
    for caractere in valeur.chars() {
        let echappe = match caractere {
            '&' => "&amp;",
            '<' => "&lt;",
            '>' => "&gt;",
            '"' => "&quot;",
            '\'' => "&apos;",
            _ => {
                let mut tampon = [0; 4];
                append_borne(sortie, caractere.encode_utf8(&mut tampon), limite)?;
                continue;
            }
        };
        append_borne(sortie, echappe, limite)?;
    }
    Ok(())
}

fn serialiser_noeud_borne(
    n: &NoeudXml,
    taille_message: usize,
    format: FormatSerialisation,
) -> Result<String, ErreurNord> {
    let mut sortie = String::new();
    serialiser_noeud_limite(
        n,
        &mut sortie,
        limite_serialisation(taille_message),
        &[],
        "",
        format,
        None,
    )?;
    Ok(sortie)
}

fn serialiser_noeud(n: &NoeudXml) -> Result<String, ErreurNord> {
    serialiser_noeud_borne(n, 16 * 1024 * 1024, FormatSerialisation::Filtre)
}

fn serialiser_noeud_rpc_borne(n: &NoeudXml, taille_message: usize) -> Result<String, ErreurNord> {
    serialiser_noeud_borne(n, taille_message, FormatSerialisation::Configuration)
}

fn xml_noeud(n: &NoeudXml, enfants: Vec<String>) -> Result<String, ErreurNord> {
    let mut sortie = String::new();
    serialiser_noeud_limite(
        n,
        &mut sortie,
        limite_serialisation(16 * 1024 * 1024),
        &[],
        "",
        FormatSerialisation::Configuration,
        Some(&enfants),
    )?;
    Ok(sortie)
}

fn filtrer_xml(xml: &str, filtre: &str) -> Result<String, ErreurNord> {
    let (_, _, data_roots, _) = lire_xml(xml.as_bytes())?;
    let (root, attrs, children, _) = lire_xml(filtre.as_bytes())?;
    let patterns = if root == "__subtree" {
        children
    } else {
        let ns = attrs
            .iter()
            .find(|(k, _)| k == "xmlns")
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        vec![NoeudXml {
            nom: root,
            ns,
            attrs,
            texte: String::new(),
            enfants: children,
            ..NoeudXml::default()
        }]
    };
    let mut rendered = Vec::new();
    let mut taille_rendered = 0;
    for pattern in &patterns {
        for data in &data_roots {
            if let Some(x) = filtrer_noeud(data, pattern)? {
                ajouter_fragment_xml(&mut rendered, &mut taille_rendered, x)?;
            }
        }
    }
    if rendered.is_empty() {
        for pattern in &patterns {
            ajouter_fragment_xml(
                &mut rendered,
                &mut taille_rendered,
                xml_noeud(pattern, Vec::new())?,
            )?;
        }
    }
    xml_noeud(
        &NoeudXml {
            nom: "data".to_owned(),
            ..NoeudXml::default()
        },
        rendered,
    )
}

fn contient_monitoring(n: &NoeudXml) -> bool {
    n.ns.as_ref() == "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring"
        && matches!(n.nom.as_str(), "netconf-state" | "get-schema")
        || n.enfants.iter().any(contient_monitoring)
}

fn filtre_monitoring(filtre: &str) -> bool {
    lire_xml(filtre.as_bytes())
        .ok()
        .is_some_and(|(_, _, racines, _)| racines.iter().any(contient_monitoring))
}

fn fusionner_etat(xml: &str, etat: &str) -> Result<String, ErreurNord> {
    let (root, attrs, mut data, _) = lire_xml(xml.as_bytes())?;
    let (_, _, states, _) = lire_xml(etat.as_bytes())?;
    for state in states {
        if let Some(existing) = data
            .iter_mut()
            .find(|n| n.nom == state.nom && n.ns == state.ns)
        {
            existing.enfants.extend(state.enfants);
        } else if let Some(parent) = data
            .iter_mut()
            .find(|n| n.ns == state.ns && n.nom != "devices")
        {
            parent.enfants.push(state);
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
        enfants: Vec::new(),
        ..NoeudXml::default()
    };
    let mut rendus = Vec::new();
    let mut taille_rendus = 0;
    for noeud in &data {
        ajouter_fragment_xml(&mut rendus, &mut taille_rendus, serialiser_noeud(noeud)?)?;
    }
    xml_noeud(&wrapper, rendus)
}

fn filtrer_noeud(data: &NoeudXml, filter: &NoeudXml) -> Result<Option<String>, ErreurNord> {
    if data.nom != filter.nom || (!filter.ns.is_empty() && data.ns != filter.ns) {
        return Ok(None);
    }
    let attrs: Vec<_> = filter
        .attrs
        .iter()
        .filter(|(k, _)| k != "xmlns" && !k.starts_with("xmlns:"))
        .collect();
    if !attrs.is_empty() {
        return Ok(None);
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
            return Ok(None);
        }
    }
    let content_match = filter.enfants.iter().any(|f| {
        f.enfants.is_empty()
            && !f.texte.trim().is_empty()
            && data
                .enfants
                .iter()
                .any(|d| d.nom == f.nom && (f.ns.is_empty() || d.ns == f.ns) && d.texte == f.texte)
    });
    let contenu_seul = filter
        .enfants
        .iter()
        .all(|f| f.enfants.is_empty() && !f.texte.trim().is_empty());
    if content_match && contenu_seul {
        return serialiser_noeud(data).map(Some);
    }
    if filter.enfants.is_empty() && filter.texte.trim().is_empty() {
        return serialiser_noeud(data).map(Some);
    }
    if filter.enfants.is_empty() {
        return if data.enfants.is_empty() && data.texte == filter.texte {
            xml_noeud(data, Vec::new()).map(Some)
        } else {
            Ok(None)
        };
    }
    let mut kept = Vec::new();
    let mut taille_kept = 0;
    for f in &filter.enfants {
        for d in &data.enfants {
            if let Some(s) = filtrer_noeud(d, f)? {
                ajouter_fragment_xml(&mut kept, &mut taille_kept, s)?;
            }
        }
    }
    if kept.is_empty() {
        Ok(None)
    } else {
        xml_noeud(data, kept).map(Some)
    }
}

type CleFusionXPath = (std::sync::Arc<str>, String, Vec<(String, String)>);

fn filtrer_xpath_xml(
    xml: &str,
    chemins: &[CheminDonnees],
    modules: &std::collections::HashMap<String, String>,
) -> Result<String, ErreurNord> {
    let (_, _, roots, _) = lire_xml(xml.as_bytes())?;
    let mut rendered: Vec<NoeudXml> = Vec::new();
    let mut positions: std::collections::HashMap<CleFusionXPath, usize> =
        std::collections::HashMap::new();
    for chemin in chemins {
        let steps = chemin.etapes();
        if steps.is_empty() {
            continue;
        }
        for root in &roots {
            if let Some(s) = selection_xpath(root, steps, 0, modules)? {
                let (name, attrs, children, texte) = lire_xml(s.as_bytes())?;
                let ns = attrs
                    .iter()
                    .find(|(k, _)| k == "xmlns")
                    .map(|(_, v)| v.clone())
                    .unwrap_or_default();
                let mut node = NoeudXml {
                    nom: name,
                    ns,
                    attrs,
                    enfants: children,
                    texte,
                    ..NoeudXml::default()
                };
                marquer_cles_xpath(&mut node, steps, 0);
                let cle_fusion = (
                    node.ns.clone(),
                    node.nom.clone(),
                    node.cles_instance.clone(),
                );
                if let Some(position) = positions.get(&cle_fusion).copied() {
                    let existing = &mut rendered[position];
                    fusionner_noeud(existing, node);
                } else {
                    positions.insert(cle_fusion, rendered.len());
                    rendered.push(node);
                }
            }
        }
    }
    let mut fragments = Vec::new();
    let mut taille_fragments = 0;
    for node in &rendered {
        ajouter_fragment_xml(
            &mut fragments,
            &mut taille_fragments,
            serialiser_noeud(node)?,
        )?;
    }
    xml_noeud(
        &NoeudXml {
            nom: "data".to_owned(),
            ..NoeudXml::default()
        },
        fragments,
    )
}

fn fusionner_noeud(destination: &mut NoeudXml, source: NoeudXml) {
    if destination.texte.is_empty() {
        destination.texte = source.texte;
    }
    for enfant in source.enfants {
        if let Some(existing) = destination.enfants.iter_mut().find(|e| {
            e.nom == enfant.nom
                && e.ns == enfant.ns
                && e.cles_instance == enfant.cles_instance
                && (e.texte == enfant.texte || !e.cles_instance.is_empty())
        }) {
            fusionner_noeud(existing, enfant);
        } else {
            destination.enfants.push(enfant);
        }
    }
}

fn marquer_cles_xpath(n: &mut NoeudXml, steps: &[nos_data::chemin::Etape], index: usize) {
    let Some(step) = steps.get(index) else {
        return;
    };
    if n.nom != step.nom {
        return;
    }
    if let nos_data::chemin::Predicat::Cles(cles) = &step.predicat {
        n.cles_instance.clone_from(cles);
    }
    if let Some(suivant) = steps.get(index + 1) {
        for enfant in &mut n.enfants {
            if enfant.nom == suivant.nom {
                marquer_cles_xpath(enfant, steps, index + 1);
            }
        }
    }
}

fn selection_xpath(
    n: &NoeudXml,
    steps: &[Etape],
    index: usize,
    modules: &std::collections::HashMap<String, String>,
) -> Result<Option<String>, ErreurNord> {
    let Some(etape) = steps.get(index) else {
        return Ok(None);
    };
    if n.nom != etape.nom
        || etape
            .module
            .as_ref()
            .is_some_and(|module| modules.get(module).is_some_and(|ns| n.ns.as_ref() != ns))
    {
        return Ok(None);
    }
    match &etape.predicat {
        Predicat::Cles(cles)
            if cles.iter().any(|(key, value)| {
                !n.enfants.iter().any(|c| c.nom == *key && c.texte == *value)
            }) =>
        {
            return Ok(None);
        }
        Predicat::Valeur(value) if n.texte != *value => return Ok(None),
        _ => {}
    }
    if index + 1 == steps.len() {
        return serialiser_noeud(n).map(Some);
    }
    let mut kept = Vec::new();
    let mut taille_kept = 0;
    for child in &n.enfants {
        if let Some(s) = selection_xpath(child, steps, index + 1, modules)? {
            ajouter_fragment_xml(&mut kept, &mut taille_kept, s)?;
        }
    }
    if let Predicat::Cles(cles) = &etape.predicat {
        for (key, value) in cles {
            for child in &n.enfants {
                if child.nom == *key && child.texte == *value {
                    ajouter_fragment_xml(&mut kept, &mut taille_kept, serialiser_noeud(child)?)?;
                }
            }
        }
    }
    xml_noeud(n, kept).map(Some)
}

fn normaliser_config_defauts(
    config: &str,
    schema: &nos_yang::contexte::ContexteYang,
    operation_par_defaut: &str,
) -> Result<String, ErreurNord> {
    let wrapped = format!("<netconf-config>{config}</netconf-config>");
    let (_, _, enfants, _) = lire_xml(wrapped.as_bytes())?;
    let mut rendered = String::new();
    // Règle A : la somme des racines est bornée elle aussi (chaque racine l'était, pas leur cumul).
    let limite = limite_serialisation(config.len());
    for enfant in &enfants {
        let mut noeud = enfant.clone();
        if operation_par_defaut == "replace" && !has_operation(&noeud) {
            noeud.attrs.push((
                "nc:operation".to_owned(),
                std::sync::Arc::from(operation_par_defaut),
            ));
            if !noeud.attrs.iter().any(|(k, _)| k == "xmlns:nc") {
                noeud.attrs.push((
                    "xmlns:nc".to_owned(),
                    std::sync::Arc::from("urn:ietf:params:xml:ns:netconf:base:1.0"),
                ));
            }
        }
        let fragment = normaliser_noeud_defauts(&noeud, schema, "", operation_par_defaut)?;
        if rendered
            .len()
            .checked_add(fragment.len())
            .is_none_or(|total| total > limite)
        {
            return Err(protocole(
                EtiquetteErreur::TooBig,
                "configuration XML normalisée trop volumineuse",
                None,
                vec![],
            ));
        }
        rendered.push_str(&fragment);
    }
    if enfants.len() == 1 {
        Ok(rendered)
    } else {
        Ok(format!(
            "<config xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\">{rendered}</config>"
        ))
    }
}

fn has_operation(n: &NoeudXml) -> bool {
    n.attrs
        .iter()
        .any(|(k, _)| k.ends_with(":operation") || k == "operation")
}

fn contient_operation(n: &NoeudXml) -> bool {
    has_operation(n) || n.enfants.iter().any(contient_operation)
}

fn chemin_config_existant(
    n: &NoeudXml,
    parent: &str,
    schema: &nos_yang::contexte::ContexteYang,
    arbre: &nos_data::arbre::ArbreDonnees,
) -> bool {
    let module = schema
        .module_par_espace_de_noms(&n.ns)
        .map(|m| m.nom)
        .unwrap_or_default();
    let chemin = if parent.is_empty() {
        format!("/{module}:{}", n.nom)
    } else {
        format!("{parent}/{}", n.nom)
    };
    let Some(chemin_donnees) = CheminDonnees::analyser(&chemin).ok() else {
        return false;
    };
    arbre.obtenir(&chemin_donnees).is_some()
        && n.enfants
            .iter()
            .all(|enfant| chemin_config_existant(enfant, &chemin, schema, arbre))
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
            .map(|(_, v)| v.as_ref())
            .unwrap_or(operation_par_defaut);
        if !matches!(lexical.as_ref(), "true" | "1")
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
        attrs: n
            .attrs
            .iter()
            .filter(|(k, _)| k != "wd:default")
            .cloned()
            .collect(),
        enfants: Vec::new(),
        ..NoeudXml::default()
    };
    let mut rendered = Vec::new();
    let mut taille_rendered = 0;
    for child in &n.enfants {
        let s = normaliser_noeud_defauts(child, schema, &chemin, operation_par_defaut)?;
        ajouter_fragment_xml(&mut rendered, &mut taille_rendered, s)?;
    }
    xml_noeud(&clone, rendered)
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

fn refus_acces() -> ErreurNord {
    ErreurNord::Protocole {
        type_erreur: TypeErreur::Application,
        etiquette: EtiquetteErreur::AccessDenied,
        chemin: None,
        message: "accès refusé".to_owned(),
        app_tag: None,
        info: Vec::new(),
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
    let (root, attrs, children, _) = lire_xml(xml.as_bytes())?;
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
        .map(|(_, v)| v.as_ref())
        .unwrap_or("subtree");
    match ty {
        "subtree" => {
            let subtree = NoeudXml {
                nom: "__subtree".to_owned(),
                enfants: children,
                ..NoeudXml::default()
            };
            Ok(Some(Filtre::Sujet(serialiser_noeud_borne(
                &subtree,
                xml.len(),
                FormatSerialisation::Filtre,
            )?)))
        }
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
                .map(|(_, v)| Ok(Some(Filtre::XPath(v.to_string()))))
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
fn parse_magasin(n: &NoeudXml, name: &str, taille_message: usize) -> Result<Magasin, ErreurNord> {
    let w = n.enfants.iter().find(|e| e.nom == name).ok_or_else(|| {
        protocole(
            EtiquetteErreur::MissingElement,
            "source ou cible requise",
            None,
            vec![],
        )
    })?;
    if let Some(c) = w.enfants.iter().find(|e| e.nom == "config") {
        Ok(Magasin::Config(TexteXml(serialiser_noeud_borne(
            c,
            taille_message,
            FormatSerialisation::Configuration,
        )?)))
    } else if let Some(d) = w.enfants.first() {
        parse_ds(Some(&d.nom)).map(Magasin::Datastore)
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
            if let Err(erreur) = self.contexte.coeur.session_terminee(session.id).await {
                tracing::error!(%erreur, session_id = session.id, "échec du nettoyage de session NETCONF");
            }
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
        let action = match op {
            OperationNetconf::Get { .. }
            | OperationNetconf::GetConfig { .. }
            | OperationNetconf::GetSchema { .. } => crate::tls::ActionAcces::Lecture,
            OperationNetconf::EditConfig { .. }
            | OperationNetconf::CopyConfig { .. }
            | OperationNetconf::DeleteConfig
            | OperationNetconf::Commit { .. }
            | OperationNetconf::DiscardChanges
            | OperationNetconf::Lock(_)
            | OperationNetconf::Unlock(_)
            | OperationNetconf::CancelCommit { .. }
            | OperationNetconf::Validate(_) => crate::tls::ActionAcces::Ecriture,
            OperationNetconf::KillSession(_) | OperationNetconf::Yang { .. } => {
                crate::tls::ActionAcces::Execution
            }
            OperationNetconf::CloseSession => return Ok("<ok/>".into()),
        };
        let cible_acces = crate::tls::CibleNord::Serveur(nos_data::chemin::CheminDonnees::racine());
        coeur
            .autoriser(identite, action, &cible_acces)
            .map_err(|_| refus_acces())?;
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
                } && filtre_monitoring(f)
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
                let mode = match avec_defauts.unwrap_or(ModeDefautsNetconf::Explicit) {
                    ModeDefautsNetconf::Explicit => ModeDefauts::Explicite,
                    ModeDefautsNetconf::ReportAll => ModeDefauts::RapporterTout,
                    ModeDefautsNetconf::Trim => ModeDefauts::Reduire,
                    ModeDefautsNetconf::ReportAllTagged => ModeDefauts::RapporterToutMarque,
                };
                if let Some(Filtre::XPath(expression)) = filtre {
                    let schema = coeur.schema_serveur();
                    let arbre = conf
                        .as_ref()
                        .cloned()
                        .unwrap_or_else(|| nos_data::arbre::ArbreDonnees::nouveau(schema.clone()));
                    let arbre_mode = match mode {
                        ModeDefauts::RapporterTout | ModeDefauts::RapporterToutMarque => {
                            forme_complete(&arbre)
                        }
                        ModeDefauts::Reduire => forme_reduite(&arbre),
                        ModeDefauts::Explicite => forme_explicite(&arbre),
                    };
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
                    let mut resultat = expression
                        .evaluer_noeuds(&ContexteXPath::nouveau(
                            &arbre_mode,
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
                    let mut xml = encoder_xml(
                        &arbre_mode,
                        &OptionsEncodage {
                            enveloppe: Some(Enveloppe::Data),
                            marquer_defauts: *avec_defauts
                                == Some(ModeDefautsNetconf::ReportAllTagged),
                            ..OptionsEncodage::default()
                        },
                    );
                    if matches!(op, OperationNetconf::Get { .. })
                        && let Some(etat) = coeur.lire_etat(identite, &cible).await?
                    {
                        let etat = if mode == ModeDefauts::Reduire {
                            forme_reduite(&etat)
                        } else {
                            etat
                        };
                        resultat.extend(
                            expression
                                .evaluer_noeuds(&ContexteXPath::nouveau(
                                    &etat,
                                    &nos_data::chemin::CheminDonnees::racine(),
                                ))
                                .map_err(|_| {
                                    protocole(
                                        EtiquetteErreur::InvalidValue,
                                        "le filtre XPath doit rendre un ensemble de nœuds",
                                        None,
                                        vec![],
                                    )
                                })?,
                        );
                        let etat_xml = encoder_xml(
                            &etat,
                            &OptionsEncodage {
                                marquer_defauts: *avec_defauts
                                    == Some(ModeDefautsNetconf::ReportAllTagged),
                                ..OptionsEncodage::default()
                            },
                        );
                        xml = fusionner_etat(&xml, &etat_xml)?;
                    }
                    let modules = schema
                        .modules()
                        .into_iter()
                        .map(|module| (module.nom, module.espace_de_noms))
                        .collect();
                    return filtrer_xpath_xml(&xml, &resultat, &modules);
                }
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
                option_erreur,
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
                let test_option = option_test.as_str();
                if option_erreur != "rollback-on-error" {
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
                let enveloppee = format!("<netconf-config>{}</netconf-config>", config.0);
                let (_, attributs_config, mut racines, _) = lire_xml(enveloppee.as_bytes())?;
                let contenus_devices = racines
                    .iter()
                    .find(|n| n.nom == "devices")
                    .map(|n| n.enfants.clone());
                if contenus_devices.is_some() && racines.len() != 1 {
                    return Err(protocole(
                        EtiquetteErreur::InvalidValue,
                        "config mélange des racines serveur et devices; envoyez-les séparément",
                        None,
                        vec![],
                    ));
                }
                let racine = if let Some(devices) = contenus_devices {
                    racines = devices;
                    "devices"
                } else {
                    "config"
                };
                let mut modifications = Vec::new();
                if racine == "devices" {
                    for device in racines.iter().filter(|e| e.nom == "device") {
                        let operation = device
                            .attrs
                            .iter()
                            .find(|(k, _)| k.ends_with(":operation") || k == "operation")
                            .map(|(_, v)| v.as_ref());
                        if matches!(operation, Some("delete" | "remove")) {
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
                            let id =
                                nos_store::moteur::IdEquipement::nouveau(name).map_err(|_| {
                                    protocole(
                                        EtiquetteErreur::InvalidValue,
                                        "nom d'équipement invalide",
                                        None,
                                        vec![],
                                    )
                                })?;
                            let cible_equipement = crate::tls::CibleNord::Equipement {
                                id,
                                chemin: CheminDonnees::racine(),
                            };
                            coeur
                                .autoriser(
                                    identite,
                                    crate::tls::ActionAcces::Ecriture,
                                    &cible_equipement,
                                )
                                .map_err(|_| refus_acces())?;
                            let ns = attributs_config
                                .iter()
                                .find(|(k, _)| k == "xmlns")
                                .map(|(_, v)| v.as_ref())
                                .unwrap_or_default();
                            let payload = format!(
                                "<devices xmlns=\"{}\">{}</devices>",
                                echapper(ns),
                                serialiser_noeud(device)?
                            );
                            let schema = coeur.schema_serveur();
                            let normalise =
                                normaliser_config_defauts(&payload, &schema, operation_par_defaut)?;
                            let edition = decoder_edition_xml(
                                &schema,
                                normalise.as_bytes(),
                                &OptionsDecodage::default(),
                            )
                            .map_err(|e| ErreurNord::Donnees(Box::new(e)))?;
                            modifications.push(ModificationNord {
                                equipement: None,
                                cible: CibleModification::Edition(edition),
                            });
                            continue;
                        }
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
                        let id = nos_store::moteur::IdEquipement::nouveau(name).map_err(|_| {
                            protocole(
                                EtiquetteErreur::InvalidValue,
                                "nom d'équipement invalide",
                                None,
                                vec![],
                            )
                        })?;
                        let schema = coeur.schema_equipement(&id).await?;
                        let cible_equipement = crate::tls::CibleNord::Equipement {
                            id: id.clone(),
                            chemin: CheminDonnees::racine(),
                        };
                        coeur
                            .autoriser(
                                identite,
                                crate::tls::ActionAcces::Ecriture,
                                &cible_equipement,
                            )
                            .map_err(|_| refus_acces())?;
                        if operation_par_defaut == "none"
                            && !cfg.enfants.iter().any(contient_operation)
                        {
                            let arbre = coeur
                                .lire_config(
                                    identite,
                                    *cible,
                                    &cible_equipement,
                                    crate::tls::VersionLue::Courante,
                                )
                                .await?;
                            if !arbre.as_ref().is_some_and(|arbre| {
                                cfg.enfants
                                    .iter()
                                    .all(|n| chemin_config_existant(n, "", &schema, arbre))
                            }) {
                                return Err(protocole(
                                    EtiquetteErreur::DataMissing,
                                    "un ancêtre de l'édition d'équipement est absent",
                                    None,
                                    vec![],
                                ));
                            }
                            continue;
                        }
                        let payload = normaliser_config_defauts(
                            &config_interieur(cfg, config.0.len())?,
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
                    if operation_par_defaut == "none" {
                        let _ = normaliser_config_defauts(&config.0, &schema, "none")?;
                        let wrapped = format!("<netconf-config>{}</netconf-config>", config.0);
                        let (_, _, racines, _) = lire_xml(wrapped.as_bytes())?;
                        if !racines.iter().any(contient_operation) {
                            let nord = crate::tls::CibleNord::Serveur(
                                nos_data::chemin::CheminDonnees::racine(),
                            );
                            let arbre = coeur
                                .lire_config(
                                    identite,
                                    *cible,
                                    &nord,
                                    crate::tls::VersionLue::Courante,
                                )
                                .await?;
                            let present = arbre.as_ref().is_some_and(|arbre| {
                                racines
                                    .iter()
                                    .all(|n| chemin_config_existant(n, "", &schema, arbre))
                            });
                            if !present {
                                return Err(protocole(
                                    EtiquetteErreur::DataMissing,
                                    "un ancêtre de l'édition est absent",
                                    None,
                                    vec![],
                                ));
                            }
                            return Ok("<ok/>".into());
                        }
                    }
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
                    let cible_modification = CibleModification::Edition(ed);
                    modifications.push(ModificationNord {
                        equipement: None,
                        cible: cible_modification,
                    });
                }
                if modifications.is_empty() {
                    return Ok("<ok/>".into());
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
                let confirmation = if !confirme {
                    coeur.etat_confirmation().await?
                } else {
                    None
                };
                if let Some(etat) = confirmation {
                    let autorise = match etat.persist.as_deref() {
                        Some(persist) => persist_id.as_deref() == Some(persist),
                        None => persist_id.is_none() && etat.utilisateur == identite.nom,
                    };
                    if !autorise {
                        return Err(protocole(
                            EtiquetteErreur::InvalidValue,
                            "identifiants de confirmation incorrects",
                            None,
                            vec![],
                        ));
                    }
                    let plan = coeur.preparer_plan_candidate(identite).await?;
                    coeur
                        .appliquer_plan(
                            identite,
                            &plan,
                            &OptionsCommitNord::nouvelles("netconf commit"),
                        )
                        .await?;
                    coeur.confirmer(identite, persist_id.as_deref()).await?;
                    return Ok("<ok/>".into());
                }
                if !confirme && persist_id.is_some() {
                    return Err(protocole(
                        EtiquetteErreur::InvalidValue,
                        "persist-id sans commit confirmé en cours",
                        None,
                        vec![],
                    ));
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
                match store {
                    Magasin::Datastore(ds) => coeur.valider(identite, *ds).await?,
                    Magasin::Config(xml) => {
                        let schema = coeur.schema_serveur();
                        let edition = decoder_edition_xml(
                            &schema,
                            xml.0.as_bytes(),
                            &OptionsDecodage {
                                attribut_defaut: true,
                                ..OptionsDecodage::default()
                            },
                        )
                        .map_err(|e| ErreurNord::Donnees(Box::new(e)))?;
                        let modification = ModificationNord {
                            equipement: None,
                            cible: CibleModification::Edition(edition),
                        };
                        let _ = coeur.preparer_plan(identite, vec![modification]).await?;
                    }
                }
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
                coeur
                    .autoriser(identite, crate::tls::ActionAcces::Lecture, &cible_nord)
                    .map_err(|_| refus_acces())?;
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
        let racine_sans_selection = filtre.trim().is_empty()
            || (filtre.contains("<netconf-state")
                && !filtre.contains("<sessions")
                && !filtre.contains("<capabilities")
                && !filtre.contains("<schemas")
                && !filtre.contains("<get-schema"));
        if racine_sans_selection {
            let caps = capacites_annoncees("0")
                .into_iter()
                .map(|c| format!("<capability>{}</capability>", echapper(&c)))
                .collect::<String>();
            let mut schemas = String::new();
            for m in self.contexte.coeur.schema_serveur().modules() {
                if m.implemente {
                    let rev = m.revision.unwrap_or_default();
                    schemas.push_str(&format!("<schema><identifier>{}</identifier><version>{}</version><format>yang</format><namespace>{}</namespace><location>NETCONF</location></schema>", echapper(&m.nom), echapper(&rev), echapper(&m.espace_de_noms)));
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
            let sessions=self.contexte.sessions.lister().into_iter().map(|s|format!("<session><session-id>{}</session-id><username>{}</username><source-host>{}</source-host><in-rpcs>{}</in-rpcs><in-bad-rpcs>{}</in-bad-rpcs></session>",s.id,echapper(&s.identite.nom),s.identite.adresse,s.rpc_recus,s.rpc_en_erreur)).collect::<String>();
            return format!(
                "<data><netconf-state xmlns=\"{ns}\"><capabilities>{caps}</capabilities><schemas>{schemas}</schemas><sessions>{sessions}</sessions></netconf-state></data>"
            );
        }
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
    use std::net::IpAddr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::tls::{
        Authentificateur, Coeur, FuturCoeur, Identite, LimitesPortes, Methode, PlanNord, Porte,
    };
    use nos_data::arbre::ArbreDonnees;
    use nos_data::chemin::CheminDonnees;
    use nos_store::moteur::Horodatage;
    use nos_yang::contexte::{ConstructeurContexte, FormatSource};

    #[test]
    fn lire_xml_decode_les_references_xml() {
        let (_, _, roots, _) =
            lire_xml(b"<top><description>R&amp;D &lt;centre&gt; &#35;</description></top>")
                .expect("XML correct");
        assert_eq!(roots[0].texte, "R&D <centre> #");
    }

    #[test]
    fn lire_xml_resout_le_prefixe_redclare_par_l_ancetre_le_plus_proche() {
        let (_, _, roots, _) =
            lire_xml(br#"<a xmlns:p="X"><b xmlns:p="Y"><p:c/></b></a>"#).expect("XML correct");
        assert_eq!(roots[0].enfants[0].ns.as_ref(), "Y");
    }

    #[test]
    fn lire_xml_garde_un_cout_lineaire_avec_de_nombreux_noms_espaces() {
        let mut xml = String::from("<rpc");
        for index in 0..15_000 {
            xml.push_str(&format!(" xmlns:p{index}=\"urn:p{index}\""));
        }
        xml.push('>');
        for _ in 0..100_000 {
            xml.push_str("<a/>");
        }
        xml.push_str("</rpc>");
        let debut = std::time::Instant::now();
        let (_, _, roots, _) = lire_xml(xml.as_bytes()).expect("XML correct");
        let duree = debut.elapsed();
        println!("lecture XML 15 000 préfixes + 100 000 enfants: {duree:?}");
        assert_eq!(roots.len(), 100_000);
        assert!(
            duree < std::time::Duration::from_secs(20),
            "lecture trop lente: {duree:?}"
        );
    }

    #[tokio::test]
    async fn rpc_edit_config_limite_les_declarations_heritees_aux_prefixes_utilises() {
        let (ops, session) = operations_rpc_test();
        let mut rpc =
            String::from(r#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="1""#);
        for index in 0..15_000 {
            rpc.push_str(&format!(" xmlns:p{index}=\"urn:p{index}\""));
        }
        rpc.push_str("<edit-config><target><candidate/></target><config>");
        for index in 0..20_000 {
            rpc.push_str(&format!(
                "<item xmlns=\"urn:test\"><name>item-{index}</name><type>p0:ethernet</type></item>"
            ));
        }
        rpc.push_str("</config></edit-config></rpc>");
        assert!(
            rpc.len() < 16 * 1024 * 1024,
            "requête hors limite de charge"
        );

        let debut = std::time::Instant::now();
        let response = ops.traiter_rpc(rpc.as_bytes(), &session).await;
        let duree = debut.elapsed();
        println!("traiter_rpc 15 000 préfixes + 20 000 racines: {duree:?}");
        println!("taille réponse traiter_rpc: {} octets", response.xml.len());
        assert!(duree < std::time::Duration::from_secs(30));
        assert!(response.xml.windows(10).any(|part| part == b"<rpc-reply"));
        assert!(response.xml.len() < 1024 * 1024);
    }

    #[tokio::test]
    async fn rpc_edit_config_mille_interfaces_ne_depasse_pas_le_plafond_de_sortie() {
        let (ops, session) = operations_rpc_test_avec_capture();
        let mut rpc = String::from(
            r#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" xmlns:x="urn:base" message-id="1"><edit-config><target><candidate/></target><config xmlns="urn:test">"#,
        );
        for index in 0..1_000 {
            rpc.push_str(&format!(
                "<item><name>interface-{index:04}</name><type>x:ethernet</type></item>"
            ));
        }
        rpc.push_str("</config></edit-config></rpc>");
        assert!(rpc.len() < 64 * 1024, "requête réaliste trop volumineuse");

        let response = ops.traiter_rpc(rpc.as_bytes(), &session).await;
        let text = String::from_utf8_lossy(&response.xml);
        assert!(
            text.contains("<ok/>") || text.contains("<ok />"),
            "réponse : {text}"
        );
        assert!(
            !text.contains("<error-tag>too-big</error-tag>"),
            "réponse : {text}"
        );
    }

    #[tokio::test]
    async fn rpc_edit_config_accepte_beaucoup_de_noeuds_sous_uri_ietf_interfaces() {
        const URI: &str = "urn:ietf:params:xml:ns:yang:ietf-interfaces";
        for nombre in [1_000, 6_000] {
            let (ops, session) = operations_rpc_test_avec_capture();
            let mut rpc = format!(
                r#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="1"><edit-config><target><candidate/></target><config xmlns="{URI}">"#
            );
            for index in 0..nombre {
                rpc.push_str(&format!("<i><n>if{index}</n></i>"));
            }
            rpc.push_str("</config></edit-config></rpc>");
            if nombre == 6_000 {
                assert!(rpc.len() >= 105 * 1024 && rpc.len() <= 130 * 1024);
            }
            let debut = std::time::Instant::now();
            let response = ops.traiter_rpc(rpc.as_bytes(), &session).await;
            println!(
                "traiter_rpc {nombre} nœuds sous URI ietf-interfaces: {:?}",
                debut.elapsed()
            );
            let text = String::from_utf8_lossy(&response.xml);
            assert!(text.contains("<rpc-reply"), "réponse : {text}");
            assert!(
                text.contains("<ok") || text.contains("<ok />"),
                "edit-config de {nombre} interfaces refusé : {text}"
            );
        }
    }

    #[tokio::test]
    async fn rpc_traiter_rpc_borne_les_config_freres_et_hors_edit_config() {
        let (ops, session) = operations_rpc_test();
        let mut declarations = String::new();
        for index in 0..15_000 {
            declarations.push_str(&format!(" xmlns:p{index}=\"urn:p{index}\""));
        }
        let mut direct = format!(
            r#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="1"{declarations}><edit-config><target><candidate/></target>"#
        );
        for _ in 0..100_000 {
            direct.push_str("<config/>");
        }
        direct.push_str("</edit-config></rpc>");
        let debut = std::time::Instant::now();
        let response = ops.traiter_rpc(direct.as_bytes(), &session).await;
        let duree_direct = debut.elapsed();
        println!("traiter_rpc 100 000 config frères + 15 000 préfixes: {duree_direct:?}");
        assert!(duree_direct < std::time::Duration::from_secs(30));
        assert!(response.xml.windows(10).any(|part| part == b"<rpc-reply"));

        let mut filtre = format!(
            r#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="2"{declarations}><get><filter type="subtree">"#
        );
        for _ in 0..100_000 {
            filtre.push_str("<edit-config><config/></edit-config>");
        }
        filtre.push_str("</filter></get></rpc>");
        let debut = std::time::Instant::now();
        let response = ops.traiter_rpc(filtre.as_bytes(), &session).await;
        let duree_filtre = debut.elapsed();
        println!("traiter_rpc 100 000 edit-config sous filter + 15 000 préfixes: {duree_filtre:?}");
        assert!(duree_filtre < std::time::Duration::from_secs(30));
        assert!(response.xml.windows(10).any(|part| part == b"<rpc-reply"));
    }

    #[tokio::test]
    async fn rpc_traiter_rpc_refuse_rapidement_les_filtres_et_config_inline_trop_grands() {
        let uri = "u".repeat(8 * 1024 * 1024);
        let filter = |op: &str, message_id: &str| {
            let source = if op == "get-config" {
                "<source><running/></source>"
            } else {
                ""
            };
            let mut rpc = format!(
                r#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" xmlns:p0="{uri}" message-id="{message_id}"><{op}>{source}<filter type="subtree">"#
            );
            for _ in 0..100_000 {
                rpc.push_str("<p0:a/>");
            }
            rpc.push_str("</filter></");
            rpc.push_str(op);
            rpc.push_str("></rpc>");
            rpc
        };
        let cases = [filter("get", "1"), filter("get-config", "2"), {
            let mut rpc = format!(
                r#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" xmlns:p0="{uri}" message-id="3"><copy-config><target><candidate/></target><source><config>"#
            );
            for _ in 0..100_000 {
                rpc.push_str("<p0:a/>");
            }
            rpc.push_str("</config></source></copy-config></rpc>");
            rpc
        }];
        for rpc in cases {
            let (ops, session) = operations_rpc_test();
            let debut = std::time::Instant::now();
            let response = ops.traiter_rpc(rpc.as_bytes(), &session).await;
            let duree = debut.elapsed();
            println!("traiter_rpc requête à expansion hostile: {duree:?}");
            assert!(duree < std::time::Duration::from_secs(30));
            assert!(rpc.len() < 11 * 1024 * 1024);
            assert!(response.xml.windows(10).any(|part| part == b"<rpc-reply"));
            let text = String::from_utf8_lossy(&response.xml);
            assert!(
                text.contains("<error-tag>too-big</error-tag>"),
                "réponse : {text}"
            );
        }
    }

    #[test]
    fn config_interieur_accepte_plusieurs_milliers_de_noeuds_minuscules_sous_uri_reelle() {
        const URI: &str = "urn:ietf:params:xml:ns:yang:ietf-interfaces";
        let config = NoeudXml {
            nom: "config".to_owned(),
            attrs: vec![("xmlns".to_owned(), std::sync::Arc::from(URI))],
            enfants: (0..6_000)
                .map(|_| NoeudXml {
                    nom: "a".to_owned(),
                    ns: std::sync::Arc::from(URI),
                    ..NoeudXml::default()
                })
                .collect(),
            ..NoeudXml::default()
        };
        let xml = config_interieur(&config, 6_000 * 4).expect("la configuration reste sous 32 Mio");
        assert_eq!(
            xml.matches("<a xmlns=\"urn:ietf:params:xml:ns:yang:ietf-interfaces\"/>")
                .count(),
            6_000
        );
    }

    #[test]
    fn normaliser_config_defauts_borne_la_somme_des_racines() {
        // Retouche de l'orchestrateur après la contre-relecture de la 10e passe : chaque racine était
        // bornée, pas leur cumul. Douze racines dont l'URI de 1 Kio est recopiée sur 3 000 feuilles
        // donnent ~36 Mio pour ~150 Ko d'entrée : refus `too-big` au lieu d'une sortie de plusieurs Go.
        let uri = format!("urn:test:{}", "x".repeat(1024));
        let schema = ConstructeurContexte::nouveau()
            .ajouter_module_texte(
                "module test { yang-version 1.1; namespace \"urn:test\"; prefix t; container top { leaf a { type string; } } }",
                FormatSource::Yang,
            )
            .and_then(ConstructeurContexte::compiler)
            .unwrap_or_else(|e| panic!("schéma de test : {e:?}"));
        let racine = format!("<top xmlns=\"{uri}\">{}</top>", "<a/>".repeat(3_000));
        let config = racine.repeat(12);
        let resultat = normaliser_config_defauts(&config, &schema, "merge");
        assert!(
            matches!(&resultat, Err(e) if format!("{e:?}").contains("TooBig")),
            "{:?}",
            resultat.as_ref().map(String::len)
        );
        // Une seule racine reste acceptée.
        assert!(normaliser_config_defauts(&racine, &schema, "merge").is_ok());
    }

    #[tokio::test]
    async fn rpc_traiter_rpc_resout_chaque_prefixe_d_un_instance_identifier() {
        let schema = Arc::new(
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(
                    "module test { yang-version 1.1; namespace \"urn:test\"; prefix t; container top { leaf ref { type instance-identifier; } list item { key name; leaf name { type string; } } } }",
                    FormatSource::Yang,
                )
                .and_then(ConstructeurContexte::compiler)
                .unwrap_or_else(|e| panic!("schéma de test : {e:?}")),
        );
        let modifications_recues = Arc::new(std::sync::Mutex::new(Vec::new()));
        let coeur = Arc::new(CoeurLectureRpc {
            schema: Arc::clone(&schema),
            arbre: ArbreDonnees::nouveau(schema),
            refus_action: None,
            refus_equipement: false,
            confirmation_en_cours: false,
            confirmations: Arc::new(AtomicUsize::new(0)),
            preparations_candidate: Arc::new(AtomicUsize::new(0)),
            modifications_recues: Some(Arc::clone(&modifications_recues)),
        });
        let contexte = Arc::new(crate::tls::ContextePortes::nouveau(
            coeur,
            Arc::new(AuthRpc),
            LimitesPortes::default(),
        ));
        let ops = OperationsNetconf::nouvelles(contexte);
        let identite = Identite::nouvelle(
            "rpc-test",
            Methode::MotDePasse,
            IpAddr::from([127, 0, 0, 1]),
            Porte::Netconf,
        )
        .avec_session(1);
        let session = InfoSession {
            id: 1,
            identite,
            ouverte_le: Horodatage(1),
            rpc_recus: 0,
            rpc_en_erreur: 0,
        };
        let rpc = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" xmlns:ex="urn:test" message-id="1"><edit-config><target><candidate/></target><config><top xmlns="urn:test"><ref>/ex:top/ex:item[ex:name='a']</ref></top></config></edit-config></rpc>"#;
        let response = ops.traiter_rpc(rpc, &session).await;
        let text = String::from_utf8_lossy(&response.xml);
        assert!(text.contains("<ok"), "réponse RPC : {text}");
        let recues = modifications_recues.lock().expect("verrou test");
        assert_eq!(
            recues.len(),
            1,
            "la valeur instance-identifier a atteint le cœur"
        );
    }

    fn operations_rpc_test() -> (OperationsNetconf, InfoSession) {
        operations_rpc_test_interne(false)
    }

    fn operations_rpc_test_avec_capture() -> (OperationsNetconf, InfoSession) {
        operations_rpc_test_interne(true)
    }

    fn operations_rpc_test_interne(capturer: bool) -> (OperationsNetconf, InfoSession) {
        let schema = Arc::new(
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(
                    "module identity-base { yang-version 1.1; namespace \"urn:base\"; prefix b; identity hardware; identity ethernet { base hardware; } }",
                    FormatSource::Yang,
                )
                .and_then(|builder| {
                    builder.ajouter_module_texte(
                        "module ietf-interfaces { yang-version 1.1; namespace \"urn:ietf:params:xml:ns:yang:ietf-interfaces\"; prefix if; list i { key n; leaf n { type string; } } }",
                        FormatSource::Yang,
                    )
                })
                .and_then(|builder| {
                    builder.ajouter_module_texte(
                        "module test { yang-version 1.1; namespace \"urn:test\"; prefix t; import identity-base { prefix b; } list item { key name; leaf name { type string; } leaf type { type identityref { base b:hardware; } } } }",
                        FormatSource::Yang,
                    )
                })
                .and_then(ConstructeurContexte::compiler)
                .unwrap_or_else(|e| panic!("schéma de test : {e:?}")),
        );
        let coeur = Arc::new(CoeurLectureRpc {
            schema: Arc::clone(&schema),
            arbre: ArbreDonnees::nouveau(schema),
            refus_action: None,
            refus_equipement: false,
            confirmation_en_cours: false,
            confirmations: Arc::new(AtomicUsize::new(0)),
            preparations_candidate: Arc::new(AtomicUsize::new(0)),
            modifications_recues: capturer.then(|| Arc::new(std::sync::Mutex::new(Vec::new()))),
        });
        let contexte = Arc::new(crate::tls::ContextePortes::nouveau(
            coeur,
            Arc::new(AuthRpc),
            LimitesPortes::default(),
        ));
        let ops = OperationsNetconf::nouvelles(contexte);
        let identite = Identite::nouvelle(
            "rpc-charge",
            Methode::MotDePasse,
            IpAddr::from([127, 0, 0, 1]),
            Porte::Netconf,
        )
        .avec_session(1);
        let session = InfoSession {
            id: 1,
            identite,
            ouverte_le: Horodatage(1),
            rpc_recus: 0,
            rpc_en_erreur: 0,
        };
        (ops, session)
    }

    #[test]
    fn config_interieur_declare_les_espaces_dans_un_element_vide() {
        let config = NoeudXml {
            nom: "config".to_owned(),
            attrs: vec![
                ("xmlns".to_owned(), std::sync::Arc::from("urn:test")),
                ("xmlns:nc".to_owned(), std::sync::Arc::from("urn:operation")),
            ],
            enfants: vec![NoeudXml {
                nom: "top".to_owned(),
                ns: std::sync::Arc::from("urn:test"),
                attrs: vec![("nc:operation".to_owned(), std::sync::Arc::from("delete"))],
                ..NoeudXml::default()
            }],
            ..NoeudXml::default()
        };
        let inner = config_interieur(&config, 1024).expect("configuration dans la limite");
        assert!(
            inner.contains("xmlns=\"urn:test\" nc:operation=\"delete\" xmlns:nc=\"urn:operation\"")
        );
        assert!(!inner.contains("/> xmlns"));
        assert!(lire_xml(inner.as_bytes()).is_ok());
    }

    #[test]
    fn serialiser_noeud_limite_ne_redeclare_pas_un_espace_herite() {
        let config = NoeudXml {
            enfants: vec![NoeudXml {
                nom: "interface".to_owned(),
                ns: std::sync::Arc::from("urn:test"),
                enfants: vec![NoeudXml {
                    nom: "mtu".to_owned(),
                    ns: std::sync::Arc::from("urn:test"),
                    texte: "1".to_owned(),
                    ..NoeudXml::default()
                }],
                ..NoeudXml::default()
            }],
            ..NoeudXml::default()
        };
        let inner = config_interieur(&config, 1024).expect("configuration dans la limite");
        assert_eq!(
            inner,
            "<interface xmlns=\"urn:test\"><mtu>1</mtu></interface>"
        );

        let sans_espace = NoeudXml {
            enfants: vec![NoeudXml {
                nom: "mtu".to_owned(),
                ..NoeudXml::default()
            }],
            ..NoeudXml::default()
        };
        assert_eq!(
            config_interieur(&sans_espace, 1024).expect("configuration sans espace"),
            "<mtu/>"
        );
    }

    #[test]
    fn config_interieur_trie_les_declarations_heritees_par_prefixe() {
        let declarations = ["j", "b", "h", "a", "z", "d", "f", "c", "i", "e"]
            .into_iter()
            .map(|prefixe| {
                (
                    prefixe.to_owned(),
                    std::sync::Arc::from(format!("urn:{prefixe}")),
                )
            })
            .collect();
        let config = NoeudXml {
            declarations_ancetres: declarations,
            enfants: vec![NoeudXml {
                nom: "top".to_owned(),
                ns: std::sync::Arc::from("urn:test"),
                texte: "j:item /b:other /h:item /a:item /z:item /d:item /f:item /c:item /i:item /e:item".to_owned(),
                ..NoeudXml::default()
            }],
            ..NoeudXml::default()
        };
        let inner = config_interieur(&config, 1024).expect("configuration dans la limite");
        assert!(
            inner.find("xmlns:a").expect("préfixe a") < inner.find("xmlns:z").expect("préfixe z")
        );
        assert_eq!(inner.matches("xmlns:").count(), 10);
    }

    #[tokio::test]
    async fn rpc_edit_config_transmet_au_coeur_le_prefixe_identityref_herite_du_rpc() {
        let schema = Arc::new(
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(
                    "module identity-base { yang-version 1.1; namespace \"urn:base\"; prefix b; identity hardware; identity ethernet { base hardware; } }",
                    FormatSource::Yang,
                )
                .and_then(|builder| {
                    builder.ajouter_module_texte(
                        "module test { yang-version 1.1; namespace \"urn:test\"; prefix t; import identity-base { prefix b; } container top { leaf type { type identityref { base b:hardware; } } } }",
                        FormatSource::Yang,
                    )
                })
                .and_then(ConstructeurContexte::compiler)
                .unwrap_or_else(|e| panic!("schéma de test : {e:?}")),
        );
        let modifications_recues = Arc::new(std::sync::Mutex::new(Vec::new()));
        let coeur = Arc::new(CoeurLectureRpc {
            schema: Arc::clone(&schema),
            arbre: ArbreDonnees::nouveau(schema),
            refus_action: None,
            refus_equipement: false,
            confirmation_en_cours: false,
            confirmations: Arc::new(AtomicUsize::new(0)),
            preparations_candidate: Arc::new(AtomicUsize::new(0)),
            modifications_recues: Some(Arc::clone(&modifications_recues)),
        });
        let contexte = Arc::new(crate::tls::ContextePortes::nouveau(
            coeur,
            Arc::new(AuthRpc),
            LimitesPortes::default(),
        ));
        let ops = OperationsNetconf::nouvelles(contexte);
        let identite = Identite::nouvelle(
            "rpc-test",
            Methode::MotDePasse,
            IpAddr::from([127, 0, 0, 1]),
            Porte::Netconf,
        )
        .avec_session(1);
        let session = InfoSession {
            id: 1,
            identite,
            ouverte_le: Horodatage(1),
            rpc_recus: 0,
            rpc_en_erreur: 0,
        };
        let rpc = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" xmlns:x="urn:base" message-id="1"><edit-config><target><candidate/></target><config><top xmlns="urn:test"><type>x:ethernet</type></top></config></edit-config></rpc>"#;
        let response = ops.traiter_rpc(rpc, &session).await;
        let text = String::from_utf8_lossy(&response.xml);
        assert!(text.contains("<ok"), "réponse RPC : {text}");
        let rpc_redclare = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" xmlns:x="urn:wrong" message-id="2"><edit-config xmlns:x="urn:base"><target><candidate/></target><config><top xmlns="urn:test"><type>x:ethernet</type></top></config></edit-config></rpc>"#;
        let response = ops.traiter_rpc(rpc_redclare, &session).await;
        let text = String::from_utf8_lossy(&response.xml);
        assert!(text.contains("<ok"), "préfixe redéclaré dans RPC : {text}");
        let recues = modifications_recues.lock().expect("verrou test");
        assert_eq!(
            recues.as_slice(),
            ["identity-base:ethernet", "identity-base:ethernet"]
        );
    }

    #[test]
    fn serialisation_profonde_avec_texte_partage_un_tampon() {
        let text: String = (0..16_384)
            .map(|index| format!("interface-{index:05} description=uplink-{index:05};"))
            .collect();
        let mut node = NoeudXml {
            nom: "leaf".to_owned(),
            texte: text.clone(),
            ..NoeudXml::default()
        };
        for _ in 0..254 {
            node = NoeudXml {
                nom: "container".to_owned(),
                enfants: vec![node],
                ..NoeudXml::default()
            };
        }
        let debut = std::time::Instant::now();
        let xml = serialiser_noeud(&node).expect("noeud dans la limite de sérialisation");
        println!(
            "sérialisation 255 niveaux + {} octets: {:?}",
            text.len(),
            debut.elapsed()
        );
        assert!(xml.contains(&text));
        assert_eq!(xml.matches("<container").count(), 254);
        assert_eq!(xml.matches(&text).count(), 1);
        assert_eq!(xml.matches("</container>").count(), 254);
    }

    struct CoeurLectureRpc {
        schema: Arc<nos_yang::contexte::ContexteYang>,
        arbre: ArbreDonnees,
        refus_action: Option<crate::tls::ActionAcces>,
        refus_equipement: bool,
        confirmation_en_cours: bool,
        confirmations: Arc<AtomicUsize>,
        preparations_candidate: Arc<AtomicUsize>,
        modifications_recues: Option<Arc<std::sync::Mutex<Vec<String>>>>,
    }

    fn erreur_non_utilisee() -> ErreurNord {
        ErreurNord::Usage {
            message: "appel inattendu du cœur de test".to_owned(),
        }
    }

    fn plan_candidate_test(schema: Arc<nos_yang::contexte::ContexteYang>) -> PlanNord {
        let empreinte = nos_txn::plan::EmpreintePlan::depuis_octets([0; 32]);
        let plan = nos_txn::plan::Plan {
            id: nos_txn::suivi::IdTransaction::nouveau(),
            equipement: nos_store::moteur::IdEquipement::nouveau("serveur")
                .unwrap_or_else(|e| panic!("identifiant de test : {e:?}")),
            version_base: nos_store::moteur::NumeroCommit::PREMIER,
            cible: nos_data::arbre::IdDatastore::Running,
            difference: nos_data::diff::Difference::vide(Arc::clone(&schema)),
            voulue: ArbreDonnees::nouveau(Arc::clone(&schema)),
            edition_envoyee: nos_data::fusion::Edition::nouvelle(Arc::clone(&schema)),
            charge: Vec::new(),
            etapes: Vec::new(),
            empreinte,
            operation_defaut: nos_data::fusion::OperationParDefaut::Fusion,
            empreinte_schema: nos_yang::contexte::EmpreinteSchema::depuis_octets([0; 32]),
            mode_defauts: nos_data::defauts::ModeDefauts::RapporterTout,
        };
        PlanNord {
            plan,
            empreinte,
            equipements: Vec::new(),
            vide: true,
        }
    }

    impl Coeur for CoeurLectureRpc {
        fn schema_serveur(&self) -> Arc<nos_yang::contexte::ContexteYang> {
            Arc::clone(&self.schema)
        }

        fn schema_equipement(
            &self,
            _: &nos_store::moteur::IdEquipement,
        ) -> FuturCoeur<'_, Arc<nos_yang::contexte::ContexteYang>> {
            Box::pin(std::future::ready(Err(erreur_non_utilisee())))
        }

        fn lister_equipements(&self) -> FuturCoeur<'_, Vec<nos_store::moteur::IdEquipement>> {
            Box::pin(std::future::ready(Ok(Vec::new())))
        }

        fn lire_config(
            &self,
            _: &Identite,
            _: Datastore,
            _: &crate::tls::CibleNord,
            _: crate::tls::VersionLue,
        ) -> FuturCoeur<'_, Option<ArbreDonnees>> {
            Box::pin(std::future::ready(Ok(Some(self.arbre.clone()))))
        }

        fn lire_etat(
            &self,
            _: &Identite,
            _: &crate::tls::CibleNord,
        ) -> FuturCoeur<'_, Option<ArbreDonnees>> {
            Box::pin(std::future::ready(Ok(None)))
        }

        fn preparer_plan(
            &self,
            _: &Identite,
            _: Vec<crate::tls::ModificationNord>,
        ) -> FuturCoeur<'_, PlanNord> {
            Box::pin(std::future::ready(Err(erreur_non_utilisee())))
        }

        fn preparer_plan_candidate(&self, _: &Identite) -> FuturCoeur<'_, PlanNord> {
            self.preparations_candidate.fetch_add(1, Ordering::SeqCst);
            Box::pin(std::future::ready(Ok(plan_candidate_test(Arc::clone(
                &self.schema,
            )))))
        }

        fn appliquer_plan(
            &self,
            _: &Identite,
            _: &PlanNord,
            _: &crate::tls::OptionsCommitNord,
        ) -> FuturCoeur<'_, crate::tls::ResultatCommitNord> {
            Box::pin(std::future::ready(Err(erreur_non_utilisee())))
        }

        fn modifier_candidate(
            &self,
            _: &Identite,
            modifications: Vec<crate::tls::ModificationNord>,
        ) -> FuturCoeur<'_, ()> {
            if let Some(recues) = &self.modifications_recues
                && let Ok(mut recues) = recues.lock()
            {
                for modification in modifications {
                    if let nos_txn::plan::CibleModification::Edition(edition) = modification.cible {
                        for racine in edition.racines {
                            for enfant in racine.enfants {
                                if let Some(valeur) = enfant.valeur {
                                    recues.push(valeur.canonique());
                                }
                            }
                        }
                    }
                }
                return Box::pin(std::future::ready(Ok(())));
            }
            Box::pin(std::future::ready(Err(erreur_non_utilisee())))
        }

        fn valider(&self, _: &Identite, _: Datastore) -> FuturCoeur<'_, ()> {
            Box::pin(std::future::ready(Err(erreur_non_utilisee())))
        }

        fn annuler_candidate(&self, _: &Identite) -> FuturCoeur<'_, ()> {
            Box::pin(std::future::ready(Err(erreur_non_utilisee())))
        }

        fn poser_verrou(&self, _: &Identite, _: Datastore) -> FuturCoeur<'_, ()> {
            Box::pin(std::future::ready(Err(erreur_non_utilisee())))
        }

        fn liberer_verrou(&self, _: &Identite, _: Datastore) -> FuturCoeur<'_, ()> {
            Box::pin(std::future::ready(Err(erreur_non_utilisee())))
        }

        fn session_terminee(&self, _: u32) -> FuturCoeur<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }

        fn tenant_verrou(&self, _: Datastore) -> FuturCoeur<'_, Option<crate::tls::VerrouNord>> {
            Box::pin(std::future::ready(Ok(None)))
        }

        fn etat_confirmation(&self) -> FuturCoeur<'_, Option<crate::tls::EtatConfirmationNord>> {
            let confirmation =
                self.confirmation_en_cours
                    .then(|| crate::tls::EtatConfirmationNord {
                        persist: Some("persistant".to_owned()),
                        secondes_restantes: 30,
                        utilisateur: "rpc-test".to_owned(),
                    });
            Box::pin(std::future::ready(Ok(confirmation)))
        }

        fn confirmer(&self, _: &Identite, _: Option<&str>) -> FuturCoeur<'_, ()> {
            self.confirmations.fetch_add(1, Ordering::SeqCst);
            Box::pin(std::future::ready(Ok(())))
        }

        fn annuler_confirmation(&self, _: &Identite, _: Option<&str>) -> FuturCoeur<'_, ()> {
            Box::pin(std::future::ready(Err(erreur_non_utilisee())))
        }

        fn executer_operation(
            &self,
            _: &Identite,
            _: Option<&nos_store::moteur::IdEquipement>,
            _: nos_data::codec_json::ArbreOperation,
        ) -> FuturCoeur<'_, Option<nos_data::codec_json::ArbreOperation>> {
            Box::pin(std::future::ready(Err(erreur_non_utilisee())))
        }

        fn source_module(&self, _: &str, _: Option<&str>) -> FuturCoeur<'_, String> {
            Box::pin(std::future::ready(Err(erreur_non_utilisee())))
        }

        fn historique(
            &self,
            _: &Identite,
            _: usize,
        ) -> FuturCoeur<'_, Vec<nos_store::historique::ResumeCommit>> {
            Box::pin(std::future::ready(Ok(Vec::new())))
        }

        fn autoriser(
            &self,
            _: &Identite,
            action: crate::tls::ActionAcces,
            cible: &crate::tls::CibleNord,
        ) -> Result<(), ErreurNord> {
            if self.refus_action == Some(action)
                || (self.refus_equipement
                    && matches!(cible, crate::tls::CibleNord::Equipement { .. }))
            {
                Err(ErreurNord::Protocole {
                    type_erreur: TypeErreur::Application,
                    etiquette: EtiquetteErreur::AccessDenied,
                    chemin: None,
                    message: "refusé par le cœur de test".to_owned(),
                    app_tag: None,
                    info: Vec::new(),
                })
            } else {
                Ok(())
            }
        }
    }

    struct AuthRpc;

    impl Authentificateur for AuthRpc {
        fn verifier_mot_de_passe(
            &self,
            _: &str,
            _: &str,
            _: IpAddr,
            _: Porte,
        ) -> Result<Identite, ErreurNord> {
            Err(erreur_non_utilisee())
        }

        fn verifier_cle_publique(
            &self,
            _: &str,
            _: &str,
            _: IpAddr,
            _: Porte,
        ) -> Result<Identite, ErreurNord> {
            Err(erreur_non_utilisee())
        }

        fn identite_depuis_certificat(
            &self,
            _: &[u8],
            _: IpAddr,
            _: Porte,
        ) -> Result<Identite, ErreurNord> {
            Err(erreur_non_utilisee())
        }
    }

    #[tokio::test]
    async fn rpc_get_config_filtre_avec_entites_passe_par_execution() {
        let schema = Arc::new(
            ConstructeurContexte::nouveau()
            .ajouter_module_texte(
                "module test { yang-version 1.1; namespace \"urn:test\"; prefix t; container top { leaf description { type string; } leaf state { type string; } } }",
                FormatSource::Yang,
            )
            .and_then(ConstructeurContexte::compiler)
            .unwrap_or_else(|e| panic!("schéma de test : {e:?}")),
        );
        let mut arbre = ArbreDonnees::nouveau(Arc::clone(&schema));
        let chemin = CheminDonnees::analyser("/test:top/description")
            .unwrap_or_else(|e| panic!("chemin de test : {e:?}"));
        arbre
            .definir_texte(&chemin, "R&D <centre> #")
            .unwrap_or_else(|e| panic!("donnée de test : {e:?}"));
        let state = CheminDonnees::analyser("/test:top/state")
            .unwrap_or_else(|e| panic!("chemin de test : {e:?}"));
        arbre
            .definir_texte(&state, "up")
            .unwrap_or_else(|e| panic!("donnée de test : {e:?}"));
        let coeur = Arc::new(CoeurLectureRpc {
            schema,
            arbre,
            refus_action: None,
            refus_equipement: false,
            confirmation_en_cours: false,
            confirmations: Arc::new(AtomicUsize::new(0)),
            preparations_candidate: Arc::new(AtomicUsize::new(0)),
            modifications_recues: None,
        });
        let contexte = Arc::new(crate::tls::ContextePortes::nouveau(
            coeur,
            Arc::new(AuthRpc),
            LimitesPortes::default(),
        ));
        let ops = OperationsNetconf::nouvelles(contexte);
        let identite = Identite::nouvelle(
            "rpc-test",
            Methode::MotDePasse,
            IpAddr::from([127, 0, 0, 1]),
            Porte::Netconf,
        )
        .avec_session(1);
        let session = InfoSession {
            id: 1,
            identite,
            ouverte_le: Horodatage(1),
            rpc_recus: 0,
            rpc_en_erreur: 0,
        };
        let rpc = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" xmlns:t="urn:test" message-id="1"><get-config><source><running/></source><filter type="subtree"><t:top><t:description>R&amp;D &lt;centre&gt; &#35;</t:description></t:top></filter></get-config></rpc>"#;
        let response = ops.traiter_rpc(rpc, &session).await;
        let text = String::from_utf8_lossy(&response.xml);
        assert!(
            text.contains("R&amp;D &lt;centre&gt; #"),
            "réponse RPC : {text}"
        );
        assert!(
            text.contains("<state xmlns=\"urn:test\">up</state>"),
            "réponse RPC : {text}"
        );
    }

    #[tokio::test]
    async fn rpc_edit_config_element_vide_est_parse_et_valide() {
        let schema = Arc::new(
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(
                    "module test { yang-version 1.1; namespace \"urn:test\"; prefix t; container top; }",
                    FormatSource::Yang,
                )
                .and_then(ConstructeurContexte::compiler)
                .unwrap_or_else(|e| panic!("schéma de test : {e:?}")),
        );
        let coeur = Arc::new(CoeurLectureRpc {
            schema: Arc::clone(&schema),
            arbre: ArbreDonnees::nouveau(schema),
            refus_action: None,
            refus_equipement: false,
            confirmation_en_cours: false,
            confirmations: Arc::new(AtomicUsize::new(0)),
            preparations_candidate: Arc::new(AtomicUsize::new(0)),
            modifications_recues: None,
        });
        let contexte = Arc::new(crate::tls::ContextePortes::nouveau(
            coeur,
            Arc::new(AuthRpc),
            LimitesPortes::default(),
        ));
        let ops = OperationsNetconf::nouvelles(contexte);
        let identite = Identite::nouvelle(
            "rpc-test",
            Methode::MotDePasse,
            IpAddr::from([127, 0, 0, 1]),
            Porte::Netconf,
        )
        .avec_session(1);
        let session = InfoSession {
            id: 1,
            identite,
            ouverte_le: Horodatage(1),
            rpc_recus: 0,
            rpc_en_erreur: 0,
        };
        let rpc = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="e"><edit-config><target><running/></target><config xmlns="urn:test" xmlns:nc="urn:ietf:params:xml:ns:yang:1"><top nc:operation="delete"/></config></edit-config></rpc>"#;
        let response = ops.traiter_rpc(rpc, &session).await;
        let text = String::from_utf8_lossy(&response.xml);
        assert!(
            !text.contains("<error-tag>malformed-message</error-tag>"),
            "élément vide rejeté comme XML invalide : {text}"
        );
        assert!(text.contains("<rpc-error>"), "réponse RPC : {text}");
    }

    #[tokio::test]
    async fn commit_en_cours_refuse_les_identifiants_avant_preparation_et_ne_confirme_pas_si_application_echoue()
     {
        let schema = Arc::new(
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(
                    "module test { yang-version 1.1; namespace \"urn:test\"; prefix t; container top; }",
                    FormatSource::Yang,
                )
                .and_then(ConstructeurContexte::compiler)
                .unwrap_or_else(|e| panic!("schéma de test : {e:?}")),
        );
        let confirmations = Arc::new(AtomicUsize::new(0));
        let preparations_candidate = Arc::new(AtomicUsize::new(0));
        let coeur = Arc::new(CoeurLectureRpc {
            schema: Arc::clone(&schema),
            arbre: ArbreDonnees::nouveau(schema),
            refus_action: None,
            refus_equipement: false,
            confirmation_en_cours: true,
            confirmations: Arc::clone(&confirmations),
            preparations_candidate: Arc::clone(&preparations_candidate),
            modifications_recues: None,
        });
        let contexte = Arc::new(crate::tls::ContextePortes::nouveau(
            coeur,
            Arc::new(AuthRpc),
            LimitesPortes::default(),
        ));
        let ops = OperationsNetconf::nouvelles(contexte);
        let identite = Identite::nouvelle(
            "rpc-test",
            Methode::MotDePasse,
            IpAddr::from([127, 0, 0, 1]),
            Porte::Netconf,
        )
        .avec_session(1);
        let session = InfoSession {
            id: 1,
            identite,
            ouverte_le: Horodatage(1),
            rpc_recus: 0,
            rpc_en_erreur: 0,
        };
        let rpc = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="c"><commit><persist-id>zzz</persist-id></commit></rpc>"#;
        let response = ops.traiter_rpc(rpc, &session).await;
        let text = String::from_utf8_lossy(&response.xml);
        assert!(text.contains("<rpc-error>"), "réponse RPC : {text}");
        assert_eq!(confirmations.load(Ordering::SeqCst), 0);
        assert_eq!(preparations_candidate.load(Ordering::SeqCst), 0);

        let rpc = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="c2"><commit><persist-id>persistant</persist-id></commit></rpc>"#;
        let response = ops.traiter_rpc(rpc, &session).await;
        let text = String::from_utf8_lossy(&response.xml);
        assert!(text.contains("<rpc-error>"), "réponse RPC : {text}");
        assert_eq!(preparations_candidate.load(Ordering::SeqCst), 1);
        assert_eq!(confirmations.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn rpc_xpath_fusionne_plusieurs_resultats_dans_un_seul_arbre() {
        let schema = Arc::new(
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(
                    "module test { yang-version 1.1; namespace \"urn:test\"; prefix t; container top { leaf description { type string; } leaf state { type string; } } }",
                    FormatSource::Yang,
                )
                .and_then(|builder| {
                    builder.ajouter_module_texte(
                        "module other { yang-version 1.1; namespace \"urn:other\"; prefix o; container top { leaf description { type string; } leaf state { type string; } } }",
                        FormatSource::Yang,
                    )
                })
                .and_then(ConstructeurContexte::compiler)
                .unwrap_or_else(|e| panic!("schéma de test : {e:?}")),
        );
        let mut arbre = ArbreDonnees::nouveau(Arc::clone(&schema));
        for (path, value) in [
            ("/test:top/description", "desc"),
            ("/test:top/state", "up"),
            ("/other:top/description", "hidden-desc"),
            ("/other:top/state", "hidden-state"),
        ] {
            let chemin =
                CheminDonnees::analyser(path).unwrap_or_else(|e| panic!("chemin de test : {e:?}"));
            arbre
                .definir_texte(&chemin, value)
                .unwrap_or_else(|e| panic!("donnée de test : {e:?}"));
        }
        let coeur = Arc::new(CoeurLectureRpc {
            schema,
            arbre,
            refus_action: None,
            refus_equipement: false,
            confirmation_en_cours: false,
            confirmations: Arc::new(AtomicUsize::new(0)),
            preparations_candidate: Arc::new(AtomicUsize::new(0)),
            modifications_recues: None,
        });
        let contexte = Arc::new(crate::tls::ContextePortes::nouveau(
            coeur,
            Arc::new(AuthRpc),
            LimitesPortes::default(),
        ));
        let ops = OperationsNetconf::nouvelles(contexte);
        let identite = Identite::nouvelle(
            "rpc-test",
            Methode::MotDePasse,
            IpAddr::from([127, 0, 0, 1]),
            Porte::Netconf,
        )
        .avec_session(1);
        let session = InfoSession {
            id: 1,
            identite,
            ouverte_le: Horodatage(1),
            rpc_recus: 0,
            rpc_en_erreur: 0,
        };
        let rpc = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="1"><get-config><source><running/></source><filter xmlns:t="urn:test" type="xpath" select="/t:top/t:description | /t:top/t:state"/></get-config></rpc>"#;
        let response = ops.traiter_rpc(rpc, &session).await;
        let text = String::from_utf8_lossy(&response.xml);
        assert_eq!(
            text.matches("<top xmlns=\"urn:test\">").count(),
            1,
            "réponse RPC : {text}"
        );
        assert!(
            text.contains("<description xmlns=\"urn:test\">desc</description>"),
            "réponse RPC : {text}"
        );
        assert!(
            text.contains("<state xmlns=\"urn:test\">up</state>"),
            "réponse RPC : {text}"
        );
        assert!(!text.contains("hidden-"), "réponse RPC : {text}");
    }

    #[tokio::test]
    async fn rpc_xpath_preserve_deux_instances_de_liste_aux_cles_distinctes() {
        let schema = Arc::new(
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(
                    "module test { yang-version 1.1; namespace \"urn:test\"; prefix t; container top { list interface { key name; leaf name { type string; } leaf mtu { type uint16; } } } }",
                    FormatSource::Yang,
                )
                .and_then(ConstructeurContexte::compiler)
                .unwrap_or_else(|e| panic!("schéma de test : {e:?}")),
        );
        let mut arbre = ArbreDonnees::nouveau(Arc::clone(&schema));
        for (path, value) in [
            ("/test:top/interface[name='a']/mtu", "1500"),
            ("/test:top/interface[name='b']/mtu", "9000"),
        ] {
            let chemin =
                CheminDonnees::analyser(path).unwrap_or_else(|e| panic!("chemin de test : {e:?}"));
            arbre
                .definir_texte(&chemin, value)
                .unwrap_or_else(|e| panic!("donnée de test : {e:?}"));
        }
        let coeur = Arc::new(CoeurLectureRpc {
            schema,
            arbre,
            refus_action: None,
            refus_equipement: false,
            confirmation_en_cours: false,
            confirmations: Arc::new(AtomicUsize::new(0)),
            preparations_candidate: Arc::new(AtomicUsize::new(0)),
            modifications_recues: None,
        });
        let contexte = Arc::new(crate::tls::ContextePortes::nouveau(
            coeur,
            Arc::new(AuthRpc),
            LimitesPortes::default(),
        ));
        let ops = OperationsNetconf::nouvelles(contexte);
        let identite = Identite::nouvelle(
            "rpc-test",
            Methode::MotDePasse,
            IpAddr::from([127, 0, 0, 1]),
            Porte::Netconf,
        )
        .avec_session(1);
        let session = InfoSession {
            id: 1,
            identite,
            ouverte_le: Horodatage(1),
            rpc_recus: 0,
            rpc_en_erreur: 0,
        };
        let rpc = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" xmlns:t="urn:test" message-id="1"><get-config><source><running/></source><filter type="xpath" select="/t:top/t:interface/t:mtu"/></get-config></rpc>"#;
        let response = ops.traiter_rpc(rpc, &session).await;
        let text = String::from_utf8_lossy(&response.xml);
        assert_eq!(
            text.matches("<interface xmlns=\"urn:test\">").count(),
            2,
            "réponse RPC : {text}"
        );
        assert!(
            text.contains("<name xmlns=\"urn:test\">a</name>"),
            "réponse RPC : {text}"
        );
        assert!(
            text.contains("<mtu xmlns=\"urn:test\">1500</mtu>"),
            "réponse RPC : {text}"
        );
        assert!(
            text.contains("<name xmlns=\"urn:test\">b</name>"),
            "réponse RPC : {text}"
        );
        assert!(
            text.contains("<mtu xmlns=\"urn:test\">9000</mtu>"),
            "réponse RPC : {text}"
        );
    }

    #[tokio::test]
    async fn rpc_xpath_garde_la_valeur_de_la_feuille_racine_selectionnee() {
        let schema = Arc::new(
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(
                    "module test { yang-version 1.1; namespace \"urn:test\"; prefix t; leaf hostname { type string; } }",
                    FormatSource::Yang,
                )
                .and_then(ConstructeurContexte::compiler)
                .unwrap_or_else(|e| panic!("schéma de test : {e:?}")),
        );
        let mut arbre = ArbreDonnees::nouveau(Arc::clone(&schema));
        let chemin = CheminDonnees::analyser("/test:hostname")
            .unwrap_or_else(|e| panic!("chemin de test : {e:?}"));
        arbre
            .definir_texte(&chemin, "edge-01")
            .unwrap_or_else(|e| panic!("donnée de test : {e:?}"));
        let coeur = Arc::new(CoeurLectureRpc {
            schema,
            arbre,
            refus_action: None,
            refus_equipement: false,
            confirmation_en_cours: false,
            confirmations: Arc::new(AtomicUsize::new(0)),
            preparations_candidate: Arc::new(AtomicUsize::new(0)),
            modifications_recues: None,
        });
        let contexte = Arc::new(crate::tls::ContextePortes::nouveau(
            coeur,
            Arc::new(AuthRpc),
            LimitesPortes::default(),
        ));
        let ops = OperationsNetconf::nouvelles(contexte);
        let identite = Identite::nouvelle(
            "rpc-test",
            Methode::MotDePasse,
            IpAddr::from([127, 0, 0, 1]),
            Porte::Netconf,
        )
        .avec_session(1);
        let session = InfoSession {
            id: 1,
            identite,
            ouverte_le: Horodatage(1),
            rpc_recus: 0,
            rpc_en_erreur: 0,
        };
        let rpc = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" xmlns:t="urn:test" message-id="1"><get-config><source><running/></source><filter type="xpath" select="/t:hostname"/></get-config></rpc>"#;
        let response = ops.traiter_rpc(rpc, &session).await;
        let text = String::from_utf8_lossy(&response.xml);
        assert!(
            text.contains("<hostname xmlns=\"urn:test\">edge-01</hostname>"),
            "réponse RPC : {text}"
        );
    }

    #[tokio::test]
    async fn refus_du_coeur_est_application_pour_lecture_ecriture_et_execution() {
        let schema = Arc::new(
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(
                    "module test { yang-version 1.1; namespace \"urn:test\"; prefix t; container top; }",
                    FormatSource::Yang,
                )
                .and_then(ConstructeurContexte::compiler)
                .unwrap_or_else(|e| panic!("schéma de test : {e:?}")),
        );
        let arbre = ArbreDonnees::nouveau(Arc::clone(&schema));
        let identite = Identite::nouvelle(
            "rpc-test",
            Methode::MotDePasse,
            IpAddr::from([127, 0, 0, 1]),
            Porte::Netconf,
        )
        .avec_session(1);
        let session = InfoSession {
            id: 1,
            identite,
            ouverte_le: Horodatage(1),
            rpc_recus: 0,
            rpc_en_erreur: 0,
        };
        for (action, body) in [
            (
                crate::tls::ActionAcces::Lecture,
                "<get-config><source><running/></source></get-config>",
            ),
            (crate::tls::ActionAcces::Ecriture, "<commit/>"),
            (
                crate::tls::ActionAcces::Execution,
                "<action xmlns=\"urn:custom\"/>",
            ),
        ] {
            let coeur = Arc::new(CoeurLectureRpc {
                schema: Arc::clone(&schema),
                arbre: arbre.clone(),
                refus_action: Some(action),
                refus_equipement: false,
                confirmation_en_cours: false,
                confirmations: Arc::new(AtomicUsize::new(0)),
                preparations_candidate: Arc::new(AtomicUsize::new(0)),
                modifications_recues: None,
            });
            let contexte = Arc::new(crate::tls::ContextePortes::nouveau(
                coeur,
                Arc::new(AuthRpc),
                LimitesPortes::default(),
            ));
            let ops = OperationsNetconf::nouvelles(contexte);
            let rpc = format!(
                "<rpc xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"1\">{body}</rpc>"
            );
            let response = ops.traiter_rpc(rpc.as_bytes(), &session).await;
            let text = String::from_utf8_lossy(&response.xml);
            assert!(
                text.contains("<error-type>application</error-type>"),
                "réponse RPC : {text}"
            );
            assert!(
                text.contains("<error-tag>access-denied</error-tag>"),
                "réponse RPC : {text}"
            );
        }
        let coeur = Arc::new(CoeurLectureRpc {
            schema: Arc::clone(&schema),
            arbre: arbre.clone(),
            refus_action: None,
            refus_equipement: true,
            confirmation_en_cours: false,
            confirmations: Arc::new(AtomicUsize::new(0)),
            preparations_candidate: Arc::new(AtomicUsize::new(0)),
            modifications_recues: None,
        });
        let contexte = Arc::new(crate::tls::ContextePortes::nouveau(
            coeur,
            Arc::new(AuthRpc),
            LimitesPortes::default(),
        ));
        let ops = OperationsNetconf::nouvelles(contexte);
        let delete = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="1"><edit-config><target><running/></target><config xmlns:nc="urn:ietf:params:xml:ns:yang:1"><devices xmlns="urn:ncs"><device nc:operation="delete"><name>sim1</name></device></devices></config></edit-config></rpc>"#;
        let response = ops.traiter_rpc(delete, &session).await;
        let text = String::from_utf8_lossy(&response.xml);
        assert!(
            text.contains("<error-type>application</error-type>"),
            "réponse RPC : {text}"
        );
        assert!(
            text.contains("<error-tag>access-denied</error-tag>"),
            "réponse RPC : {text}"
        );
    }

    #[tokio::test]
    async fn rpc_edit_config_refuse_explicitement_des_racines_mixtes() {
        let schema = Arc::new(
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(
                    "module test { yang-version 1.1; namespace \"urn:test\"; prefix t; container top; }",
                    FormatSource::Yang,
                )
                .and_then(ConstructeurContexte::compiler)
                .unwrap_or_else(|e| panic!("schéma de test : {e:?}")),
        );
        let coeur = Arc::new(CoeurLectureRpc {
            schema: Arc::clone(&schema),
            arbre: ArbreDonnees::nouveau(schema),
            refus_action: None,
            refus_equipement: false,
            confirmation_en_cours: false,
            confirmations: Arc::new(AtomicUsize::new(0)),
            preparations_candidate: Arc::new(AtomicUsize::new(0)),
            modifications_recues: None,
        });
        let contexte = Arc::new(crate::tls::ContextePortes::nouveau(
            coeur,
            Arc::new(AuthRpc),
            LimitesPortes::default(),
        ));
        let ops = OperationsNetconf::nouvelles(contexte);
        let identite = Identite::nouvelle(
            "rpc-test",
            Methode::MotDePasse,
            IpAddr::from([127, 0, 0, 1]),
            Porte::Netconf,
        )
        .avec_session(1);
        let session = InfoSession {
            id: 1,
            identite,
            ouverte_le: Horodatage(1),
            rpc_recus: 0,
            rpc_en_erreur: 0,
        };
        let rpc = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="1"><edit-config><target><running/></target><config><top/><devices/></config></edit-config></rpc>"#;
        let response = ops.traiter_rpc(rpc, &session).await;
        let text = String::from_utf8_lossy(&response.xml);
        assert!(
            text.contains("<error-tag>invalid-value</error-tag>"),
            "réponse RPC : {text}"
        );
        assert!(text.contains("mélange des racines"), "réponse RPC : {text}");
    }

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

    // exigence: BRIEF-TEST-7
    #[test]
    fn rpc_profond_avec_gros_texte_reste_borne() {
        let mut rpc = String::from(
            "<rpc xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"d\"><get><filter type=\"subtree\">",
        );
        for _ in 0..1000 {
            rpc.push_str("<n>");
        }
        rpc.push_str(&"x".repeat(15 * 1024 * 1024));
        for _ in 0..1000 {
            rpc.push_str("</n>");
        }
        rpc.push_str("</filter></get></rpc>");
        let debut = std::time::Instant::now();
        let resultat = analyser_rpc(rpc.as_bytes());
        assert!(matches!(
            resultat,
            Err(ErreurNord::Protocole {
                etiquette: EtiquetteErreur::TooBig,
                ..
            })
        ));
        assert!(debut.elapsed() < std::time::Duration::from_secs(2));
    }

    // exigence: RFC6241-6.2.1-MUST-2
    #[test]
    fn rpc_prefixed_and_subtree_filter_keeps_every_branch() {
        let rpc = br#"<nc:rpc xmlns:nc="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="f"><nc:get-config><nc:source><nc:running/></nc:source><nc:filter type="subtree"><x:a xmlns:x="urn:a"><x:b/><x:c/></x:a></nc:filter></nc:get-config></nc:rpc>"#;
        let request = analyser_rpc(rpc).expect("RPC préfixée et complète");
        let OperationNetconf::GetConfig {
            filtre: Some(Filtre::Sujet(filtre)),
            ..
        } = request.operation
        else {
            panic!("get-config avec filtre attendu");
        };
        assert!(filtre.contains("<b"));
        assert!(filtre.contains("<c"));
    }

    // exigence: RFC6241-8.4.1-MUST-1
    #[test]
    fn rpc_parametres_sont_separes_et_espaces_ignores() {
        let rpc = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="p"><edit-config><target><running/></target><test-option> set </test-option><error-option> rollback-on-error </error-option><config><a/></config></edit-config></rpc>"#;
        let request = analyser_rpc(rpc).expect("options NETCONF valides");
        assert!(matches!(
            request.operation,
            OperationNetconf::EditConfig {
                option_test,
                option_erreur,
                ..
            } if option_test == "set" && option_erreur == "rollback-on-error"
        ));
        let invalid = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="p"><commit><confirm-timeout>abc</confirm-timeout></commit></rpc>"#;
        assert!(matches!(
            analyser_rpc(invalid),
            Err(ErreurNord::Protocole {
                etiquette: EtiquetteErreur::InvalidValue,
                ..
            })
        ));
    }
}
