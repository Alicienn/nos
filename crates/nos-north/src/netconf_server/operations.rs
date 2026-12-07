//! Operations of the NETCONF server (contract of WP402, J4): parsing of a `<rpc>`, execution of
//! the base operations (RFC 6241), locks, confirmed commit, monitoring (RFC 6022), `get-schema`,
//! `rpc-error`, listing of the announced capabilities.
//!
//! # Announced capabilities
//!
//! [`capabilities_announced`] is its fixed list (point no. 5, intended
//! deviation `:candidate` and `:confirmed-commit`: `agentwork/proposals/decisions/J4-netconf-capabilities.md`). Neither `:url` nor
//! `:startup` nor `:notification` are announced in J4.
//!
//! # Operation rules
//!
//! - `running` is writable: `edit-config` on `running` goes through `Core::prepare_plan` then
//!   `apply_plan` (an immediate M4 transaction) **without touching `candidate`**. `edit-config` on
//!   `candidate` only touches the shared copy (protected by the locks), `commit` publishes it (an M4
//!   transaction); a `commit` is refused (`operation-failed`, `error-app-tag`
//!   `candidate-expired`) if `running` has changed since the synchronization of `candidate`.
//! - `kill-session` goes through `SessionRegistry::request_close` (session of another listener
//!   included; its own session or an unknown number: `invalid-value`); monitoring
//!   (`sessions`, counters `in-rpcs`, `in-bad-rpcs`) reads `SessionRegistry::list_entries`;
//!   `ietf-netconf-monitoring` is served under its module URI **without query parameters**.
//! - The server always rolls back everything on error (`rollback-on-error`): `error-option` `stop-on-error`
//!   and `continue-on-error` are refused (`operation-not-supported`), `rollback-on-error` accepted.
//! - Locks: `lock`/`unlock` (`Core::set_lock`); a lock held by another session refuses
//!   `edit-config`, `commit` and `lock` with `lock-denied` and the session number of the holder in
//!   `error-info` (`session-id`).
//! - Confirmed commit: `commit` with `confirmed`, `confirm-timeout`, `persist`; confirmation by a
//!   `commit` (with `persist-id` if needed); `cancel-commit`; automatic rollback at expiry.
//! - Each `rpc-error` carries `error-type`, `error-tag`, `error-severity`, and depending on the case
//!   `error-app-tag`, `error-path`, `error-message` and `error-info` (`NorthError::Protocol`);
//!   the `error-tag` is that of the error, without HTTP table (`label_of`). The `<rpc-reply>` copies
//!   **all** attributes of the received `<rpc>`, namespaces included (RFC 6241 §4.2).
//! - Commit session name: `netconf <operation>` (point no. 8).
//!
//! Body: WP416.
//!
//! ```
//! use nos_north::netconf_server::operations::capabilities_announced;
//!
//! let c = capabilities_announced("abc");
//! assert!(c.iter().any(|u| u == "urn:ietf:params:netconf:base:1.1"));
//! ```

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use nos_data::codec_xml::{
    DecodingOptions, EncodingOptions, Envelope, decoder_edition_xml, encoder_xml,
};
use nos_data::defaults::{DefaultMode, explicit_form, full_form, reduced_form};
use nos_data::path::{DataPath, Predicate, Step};
use nos_data::xpath::{Expression, Prefixes, XPathContext};
use nos_txn::plan::ModificationTarget;
use quick_xml::{Reader, events::Event};

use super::lsa;
use super::session::{FutureRpc, InfoSession, RpcProcessing};
use crate::errors::{ErrorLabel, ErrorType, NorthError};
use crate::tls::{Datastore, ListenersContext, NorthCommitOptions, NorthboundModification};

/// Filter of a `get` / `get-config`.
///
/// ```
/// use nos_north::netconf_server::operations::Filter;
///
/// assert_eq!(Filter::XPath("/a".to_owned()), Filter::XPath("/a".to_owned()));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Filter {
    /// `type="subtree"`: the XML of the filter (RFC 6241 §6).
    Subject(String),
    /// `type="xpath"`: the expression (capability `:xpath`).
    XPath(String),
}

/// Value of `with-defaults` (RFC 6243).
///
/// ```
/// use nos_north::netconf_server::operations::NetconfDefaultMode;
///
/// assert_eq!(NetconfDefaultMode::default(), NetconfDefaultMode::Explicit);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NetconfDefaultMode {
    /// `explicit` (base mode).
    #[default]
    Explicit,
    /// `report-all`.
    ReportAll,
    /// `trim`.
    Trim,
    /// `report-all-tagged`.
    ReportAllTagged,
}

/// An XML text supplied by the client (configuration, RPC): its `Debug` only records the size, never
/// the content.
///
/// ```
/// use nos_north::netconf_server::operations::XmlText;
///
/// let t = XmlText("<mtu>1500</mtu>".to_owned());
/// assert!(!format!("{t:?}").contains("mtu"));
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct XmlText(pub String);

impl std::fmt::Debug for XmlText {
    /// Size only.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "TexteXml({} octets)", self.0.len())
    }
}

#[derive(Default, Clone)]
struct NodeXml {
    name: String,
    prefix_name: Option<String>,
    ns: std::sync::Arc<str>,
    text: String,
    attrs: Vec<(String, std::sync::Arc<str>)>,
    declarations_ns: std::collections::HashMap<String, std::sync::Arc<str>>,
    ancestor_declarations: Vec<(String, std::sync::Arc<str>)>,
    instance_keys: Vec<(String, String)>,
    children: Vec<NodeXml>,
}

type XmlReadResult = (
    String,
    Vec<(String, std::sync::Arc<str>)>,
    Vec<NodeXml>,
    String,
);

fn parse_commit_queue(
    fields: &[NodeXml],
) -> Result<Option<crate::tls::NorthCommitQueueOptions>, NorthError> {
    const NCS_NAMESPACE: &str = "http://tail-f.com/ns/ncs";
    let Some(node) = fields
        .iter()
        .find(|field| field.name == "commit-queue" && field.ns.as_ref() == NCS_NAMESPACE)
    else {
        return Ok(None);
    };
    let mode_text = if node.text.trim().is_empty() {
        node.children.first().map(|child| child.name.as_str())
    } else {
        Some(node.text.trim())
    }
    .ok_or_else(|| {
        protocol(
            ErrorLabel::MissingElement,
            "commit-queue mode required",
            None,
            vec![],
        )
    })?;
    let dispatch = match mode_text {
        "async" => nos_txn::commit_queue::Dispatch::Asynchronous,
        "sync" => nos_txn::commit_queue::Dispatch::Synchronous,
        "bypass" => nos_txn::commit_queue::Dispatch::Bypass,
        _ => {
            return Err(protocol(
                ErrorLabel::InvalidValue,
                "invalid commit-queue mode",
                None,
                vec![],
            ));
        }
    };
    let timeout = node
        .children
        .iter()
        .find(|child| child.name == "timeout")
        .or_else(|| {
            node.children
                .first()
                .and_then(|mode| mode.children.iter().find(|child| child.name == "timeout"))
        })
        .map(|child| {
            child
                .text
                .trim()
                .parse::<u64>()
                .ok()
                .filter(|seconds| *seconds > 0 && *seconds <= 86_400)
                .map(std::time::Duration::from_secs)
                .ok_or_else(|| {
                    protocol(
                        ErrorLabel::InvalidValue,
                        "commit-queue timeout must be 1 to 86400 seconds",
                        None,
                        vec![],
                    )
                })
        })
        .transpose()?;
    if timeout.is_some() && dispatch != nos_txn::commit_queue::Dispatch::Synchronous {
        return Err(protocol(
            ErrorLabel::InvalidValue,
            "timeout requires commit-queue sync",
            None,
            vec![],
        ));
    }
    let error_option = node
        .children
        .iter()
        .find(|child| child.name == "error-option")
        .map(|child| match child.text.trim() {
            "continue-on-error" => Ok(nos_txn::commit_queue::ErrorOption::Continue),
            "rollback-on-error" => Ok(nos_txn::commit_queue::ErrorOption::Rollback),
            "stop-on-error" => Ok(nos_txn::commit_queue::ErrorOption::Stop),
            _ => Err(protocol(
                ErrorLabel::InvalidValue,
                "invalid commit-queue error-option",
                None,
                vec![],
            )),
        })
        .transpose()?;
    Ok(Some(crate::tls::NorthCommitQueueOptions {
        dispatch,
        timeout,
        error_option,
        services: Vec::new(),
    }))
}

fn read_xml(bytes: &[u8]) -> Result<XmlReadResult, NorthError> {
    let source = std::str::from_utf8(bytes)
        .map_err(|_| protocol(ErrorLabel::MalformedMessage, "XML non UTF-8", None, vec![]))?;
    let mut r = Reader::from_str(source);
    r.config_mut().trim_text(false);
    let mut stack: Vec<NodeXml> = Vec::new();
    let mut root = None;
    let mut inheritance_config_performed = false;
    loop {
        match r.read_event() {
            Ok(evnt @ (Event::Start(_) | Event::Empty(_))) => {
                let empty = matches!(evnt, Event::Empty(_));
                let e = match evnt {
                    Event::Start(e) | Event::Empty(e) => e,
                    _ => continue,
                };
                let name = e.name().as_ref().to_owned();
                let mut n = NodeXml {
                    name: name.rsplit(':').next().unwrap_or(&name).to_owned(),
                    prefix_name: name
                        .split_once(':')
                        .map(|(path_prefix, _)| path_prefix.to_owned()),
                    ..NodeXml::default()
                };
                for a in e.attributes() {
                    let a = a.map_err(|_| {
                        protocol(
                            ErrorLabel::MalformedMessage,
                            "invalid XML attribute",
                            None,
                            vec![],
                        )
                    })?;
                    let k = a.key.as_ref().to_owned();
                    let v = a
                        .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                        .map_err(|_| {
                            protocol(
                                ErrorLabel::MalformedMessage,
                                "invalid XML attribute",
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
                if n.name == "config"
                    && stack.len() == 2
                    && stack[0].name == "rpc"
                    && stack[1].name == "edit-config"
                    && !inheritance_config_performed
                {
                    inheritance_config_performed = true;
                    let mut prefixes_seen = std::collections::HashSet::new();
                    for parent in stack.iter().rev() {
                        for (path_prefix, space) in &parent.declarations_ns {
                            if prefixes_seen.insert(path_prefix.clone())
                                && !n.declarations_ns.contains_key(path_prefix)
                            {
                                n.ancestor_declarations
                                    .push((path_prefix.clone(), std::sync::Arc::clone(space)));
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
                            stack
                                .iter()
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
                            stack
                                .iter()
                                .rev()
                                .find_map(|parent| parent.declarations_ns.get("").cloned())
                        })
                        .unwrap_or_else(|| std::sync::Arc::from(""))
                };
                // Keeps only the prefix declarations used on this element.
                // Inherited declarations are resolved from the nearest ancestor and added
                // only if a prefixed attribute must be serialized with this element.
                let prefixes_used: std::collections::BTreeSet<String> = n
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
                for prefix in prefixes_used {
                    let declaration = format!("xmlns:{prefix}");
                    if prefixes_declares.insert(prefix.clone())
                        && let Some(value) = stack
                            .iter()
                            .rev()
                            .find_map(|parent| parent.declarations_ns.get(&prefix))
                    {
                        n.attrs.push((declaration, std::sync::Arc::clone(value)));
                    }
                }
                if empty {
                    if let Some(parent) = stack.last_mut() {
                        parent.children.push(n);
                    } else {
                        root = Some(n);
                    }
                } else {
                    if stack.len() >= 256 {
                        return Err(protocol(
                            ErrorLabel::TooBig,
                            "maximum XML depth exceeded",
                            None,
                            vec![],
                        ));
                    }
                    stack.push(n);
                }
            }
            Ok(Event::Text(t)) => {
                let s = t.xml_content(quick_xml::XmlVersion::Implicit1_0);
                if let Some(n) = stack.last_mut() {
                    n.text.push_str(s.as_ref());
                }
            }
            Ok(Event::CData(t)) => {
                let s = t.as_ref();
                if let Some(n) = stack.last_mut() {
                    n.text.push_str(s);
                }
            }
            Ok(Event::GeneralRef(reference)) => {
                let value = if let Some(character) = reference.resolve_char_ref().map_err(|_| {
                    protocol(
                        ErrorLabel::MalformedMessage,
                        "invalid XML reference",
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
                            return Err(protocol(
                                ErrorLabel::MalformedMessage,
                                "XML entity not supported",
                                None,
                                vec![],
                            ));
                        }
                    }
                };
                if let Some(n) = stack.last_mut() {
                    n.text.push(value);
                }
            }
            Ok(Event::End(_)) => {
                let Some(n) = stack.pop() else {
                    return Err(protocol(
                        ErrorLabel::MalformedMessage,
                        "unexpected XML closing",
                        None,
                        vec![],
                    ));
                };
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(n);
                } else {
                    root = Some(n);
                }
            }
            Ok(Event::Eof) => break,
            Ok(Event::Decl(_) | Event::Comment(_) | Event::DocType(_)) => {}
            Err(_) => {
                return Err(protocol(
                    ErrorLabel::MalformedMessage,
                    "malformed XML document",
                    None,
                    vec![],
                ));
            }
            _ => {}
        }
    }
    if !stack.is_empty() {
        return Err(protocol(
            ErrorLabel::MalformedMessage,
            "incomplete XML document",
            None,
            vec![],
        ));
    }
    let n = root.ok_or_else(|| {
        protocol(
            ErrorLabel::MalformedMessage,
            "empty XML document",
            None,
            vec![],
        )
    })?;
    Ok((n.name, n.attrs, n.children, n.text))
}

fn attributes_rpc_raw(bytes: &[u8]) -> Vec<(String, String)> {
    let Ok(source) = std::str::from_utf8(bytes) else {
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

/// Source or target of an operation (`<config>` inline is parsed
/// for `edit-config` and for the RFC forms of `copy-config`, but execution of
/// the latter form remains unsupported; `url` is refused).
///
/// ```
/// use nos_north::netconf_server::operations::Store;
/// use nos_north::tls::Datastore;
///
/// assert_eq!(Store::Datastore(Datastore::Running), Store::Datastore(Datastore::Running));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Store {
    /// `<running/>` or `<candidate/>`.
    Datastore(Datastore),
    /// Content `<config>` given in the message.
    Config(XmlText),
}

/// A decoded NETCONF operation. The operations specific to YANG models (RPCs and actions) are
/// grouped in `Yang`: the XML of the operation as received.
///
/// ```
/// use nos_north::netconf_server::operations::OperationNetconf;
///
/// assert_eq!(OperationNetconf::CloseSession, OperationNetconf::CloseSession);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperationNetconf {
    /// `get`.
    Get {
        /// Filter.
        filter: Option<Filter>,
        /// `with-defaults`.
        with_defaults: Option<NetconfDefaultMode>,
    },
    /// `get-config`.
    GetConfig {
        /// Source (`running` or `candidate`).
        source: Datastore,
        /// Filter.
        filter: Option<Filter>,
        /// `with-defaults`.
        with_defaults: Option<NetconfDefaultMode>,
    },
    /// `edit-config`.
    EditConfig {
        /// Target.
        target: Datastore,
        /// `<config>`: the XML of the edit.
        config: XmlText,
        /// Default operation: `merge` (default), `replace` or `none`.
        default_operation: String,
        /// `test-option`: `test-then-set` (default), `set` or `test-only`.
        option_test: String,
        /// `error-option`; only `rollback-on-error` is supported.
        option_error: String,
    },
    /// `copy-config`.
    CopyConfig {
        /// Target.
        target: Store,
        /// Source.
        source: Store,
    },
    /// `delete-config`: always refused (`operation-not-supported`): neither `running` nor `candidate`
    /// are erased.
    DeleteConfig,
    /// `lock`.
    Lock(Datastore),
    /// `unlock`.
    Unlock(Datastore),
    /// `commit`.
    Commit {
        /// `confirmed`.
        confirmed: bool,
        /// `confirm-timeout` in seconds (600 by default).
        timeout_seconds: u32,
        /// `persist`.
        persist: Option<String>,
        /// `persist-id`.
        persist_id: Option<String>,
        /// `ncs:commit-queue` dispatch and error policy.
        commit_queue: Option<crate::tls::NorthCommitQueueOptions>,
    },
    /// `cancel-commit`.
    CancelCommit {
        /// `persist-id`.
        persist_id: Option<String>,
    },
    /// `discard-changes`.
    DiscardChanges,
    /// `validate`.
    Validate(Store),
    /// `close-session`.
    CloseSession,
    /// `kill-session`.
    KillSession(u32),
    /// `get-schema` (RFC 6022 §3.1).
    GetSchema {
        /// `identifier`: module name.
        identifier: String,
        /// `version`: revision.
        version: Option<String>,
        /// `format`: only `yang`.
        format: Option<String>,
    },
    /// RPC or action defined by a YANG module.
    Yang {
        /// Full XML content of `<rpc>`.
        xml: XmlText,
    },
}

/// A `<rpc>` read.
///
/// ```
/// use nos_north::netconf_server::operations::{OperationNetconf, RpcRequest};
///
/// let r = RpcRequest {
///     id_message: "101".to_owned(),
///     attributes: vec![("message-id".to_owned(), "101".to_owned())],
///     operation: OperationNetconf::CloseSession,
/// };
/// assert_eq!(r.id_message, "101");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcRequest {
    /// `message-id` attribute (copied into the response).
    pub id_message: String,
    /// **All** attributes of `<rpc>` (`message-id` included, namespaces included), copied
    /// into the response (RFC 6241 §4.2).
    pub attributes: Vec<(String, String)>,
    /// Operation.
    pub operation: OperationNetconf,
}

/// Reads a `<rpc>` (**pure** function, fuzzing target). Errors: malformed XML, root other than
/// `rpc` (`malformed-message`), `message-id` missing (`missing-attribute`), unknown element
/// (`unknown-element`), unknown namespace (`unknown-namespace`), invalid parameter
/// (`bad-element`). No input panics. Body: WP416.
///
/// # Errors
///
/// [`NorthError::Protocol`].
///
/// ```no_run
/// use nos_north::netconf_server::operations::parse_rpc;
///
/// # fn example(bytes: &[u8]) -> Result<(), nos_north::errors::NorthError> {
/// let r = parse_rpc(bytes)?;
/// println!("{}", r.id_message);
/// # Ok(()) }
/// ```
pub fn parse_rpc(bytes: &[u8]) -> Result<RpcRequest, NorthError> {
    if bytes.len() > 16 * 1024 * 1024 {
        return Err(protocol(
            ErrorLabel::TooBig,
            "rpc message too large",
            None,
            vec![],
        ));
    }
    let _text = std::str::from_utf8(bytes).map_err(|_| {
        protocol(
            ErrorLabel::MalformedMessage,
            "rpc message not UTF-8",
            None,
            vec![],
        )
    })?;
    let (root, attributs_rpc, children, _) = read_xml(bytes)?;
    if root != "rpc" {
        return Err(protocol(
            ErrorLabel::MalformedMessage,
            "the root must be rpc",
            None,
            vec![],
        ));
    }
    if !attributs_rpc.iter().any(|(k, v)| {
        (k == "xmlns" || k.starts_with("xmlns:"))
            && v.as_ref() == "urn:ietf:params:xml:ns:netconf:base:1.0"
    }) {
        return Err(protocol(
            ErrorLabel::UnknownNamespace,
            "unknown NETCONF namespace",
            None,
            vec![],
        ));
    }
    let id = attributs_rpc
        .iter()
        .find(|(k, _)| k == "message-id")
        .map(|(_, v)| v.clone())
        .ok_or_else(|| {
            protocol(
                ErrorLabel::MissingAttribute,
                "message-id attribute required",
                None,
                vec![],
            )
        })?;
    let op = children.first().ok_or_else(|| {
        protocol(
            ErrorLabel::MissingElement,
            "NETCONF operation missing",
            None,
            vec![],
        )
    })?;
    let name = op.name.clone();
    let op_ns = op.ns.clone();
    let fields = &op.children;
    let netconf = "urn:ietf:params:xml:ns:netconf:base:1.0";
    let operation = if name == "get-schema"
        && op_ns.as_ref() == "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring"
    {
        let arg = |n: &str| {
            op.children
                .iter()
                .find(|e| e.name == n)
                .map(|e| e.text.trim().to_owned())
        };
        OperationNetconf::GetSchema {
            identifier: arg("identifier").unwrap_or_default(),
            version: arg("version"),
            format: arg("format"),
        }
    } else if op_ns.as_ref() != netconf && !op_ns.is_empty() {
        OperationNetconf::Yang {
            xml: XmlText(serialize_node_rpc_bound(op, bytes.len())?),
        }
    } else {
        let arg = |n: &str| fields.iter().find(|e| e.name == n).map(|e| e.text.trim());
        match name.as_str() {
            "get" => OperationNetconf::Get {
                filter: parse_filter(
                    fields
                        .iter()
                        .find(|e| e.name == "filter")
                        .map(|node| {
                            serialize_node_bound(node, bytes.len(), SerializationFormat::Filter)
                        })
                        .transpose()?
                        .as_deref(),
                )?,
                with_defaults: parse_defaults(arg("with-defaults"))?,
            },
            "get-config" => OperationNetconf::GetConfig {
                source: parse_store(op, "source")?,
                filter: parse_filter(
                    fields
                        .iter()
                        .find(|e| e.name == "filter")
                        .map(|node| {
                            serialize_node_bound(node, bytes.len(), SerializationFormat::Filter)
                        })
                        .transpose()?
                        .as_deref(),
                )?,
                with_defaults: parse_defaults(arg("with-defaults"))?,
            },
            "edit-config" => OperationNetconf::EditConfig {
                target: parse_store(op, "target")?,
                config: XmlText(match fields.iter().find(|e| e.name == "config") {
                    Some(config) => config_inner(config, bytes.len())?,
                    None => String::new(),
                }),
                default_operation: arg("default-operation").unwrap_or("merge").to_owned(),
                option_test: arg("test-option").unwrap_or("test-then-set").to_owned(),
                option_error: arg("error-option")
                    .unwrap_or("rollback-on-error")
                    .to_owned(),
            },
            "copy-config" => OperationNetconf::CopyConfig {
                target: parse_datastore(op, "target", bytes.len())?,
                source: parse_datastore(op, "source", bytes.len())?,
            },
            "delete-config" => OperationNetconf::DeleteConfig,
            "lock" => OperationNetconf::Lock(parse_store(op, "target")?),
            "unlock" => OperationNetconf::Unlock(parse_store(op, "target")?),
            "commit" => OperationNetconf::Commit {
                confirmed: fields.iter().any(|e| e.name == "confirmed"),
                timeout_seconds: arg("confirm-timeout")
                    .map(|v| {
                        v.parse::<u32>().ok().filter(|n| *n > 0).ok_or_else(|| {
                            protocol(
                                ErrorLabel::InvalidValue,
                                "confirm-timeout must be a positive integer",
                                None,
                                vec![],
                            )
                        })
                    })
                    .transpose()?
                    .unwrap_or(600),
                persist: arg("persist").map(str::to_owned),
                persist_id: arg("persist-id").map(str::to_owned),
                commit_queue: parse_commit_queue(fields)?,
            },
            "cancel-commit" => OperationNetconf::CancelCommit {
                persist_id: arg("persist-id").map(str::to_owned),
            },
            "discard-changes" => OperationNetconf::DiscardChanges,
            "validate" => OperationNetconf::Validate(parse_datastore(op, "source", bytes.len())?),
            "close-session" => OperationNetconf::CloseSession,
            "kill-session" => OperationNetconf::KillSession(
                arg("session-id")
                    .and_then(|v| v.parse().ok())
                    .ok_or_else(|| {
                        protocol(ErrorLabel::InvalidValue, "invalid session-id", None, vec![])
                    })?,
            ),
            "get-schema" => OperationNetconf::GetSchema {
                identifier: arg("identifier").unwrap_or("").to_owned(),
                version: arg("version").map(str::to_owned),
                format: arg("format").map(str::to_owned),
            },
            _ => {
                return Err(protocol(
                    ErrorLabel::UnknownElement,
                    "unknown NETCONF operation",
                    None,
                    vec![],
                ));
            }
        }
    };
    Ok(RpcRequest {
        id_message: id.to_string(),
        attributes: attributs_rpc
            .into_iter()
            .map(|(k, v)| (k, v.to_string()))
            .collect(),
        operation,
    })
}

/// Writes a `rpc-error` into a `<rpc-reply>`: `error-type`, `error-tag`, `error-severity` `error`,
/// `error-app-tag`, `error-path`, `error-message` and `error-info` when known.
/// `attributes`: the attributes of the received `<rpc>`, all copied onto `<rpc-reply>` (RFC 6241 §4.2);
/// empty if the message could not be read. Body: WP416.
///
/// ```no_run
/// use nos_north::errors::NorthError;
/// use nos_north::netconf_server::operations::error_response;
///
/// let e = NorthError::Usage { message: "invalid filter".to_owned() };
/// let attributes = vec![("message-id".to_owned(), "101".to_owned())];
/// let xml = error_response(&attributes, &e);
/// assert!(xml.contains("rpc-error"));
/// ```
pub fn error_response(attributes: &[(String, String)], error: &NorthError) -> String {
    let txn = match error {
        NorthError::Transaction(txn) => Some(txn.as_ref()),
        NorthError::Service(se) => match se.as_ref() {
            nos_services::errors::ServiceError::Transaction(txn) => Some(txn.as_ref()),
            _ => None,
        },
        _ => None,
    };
    if let Some(txn) = txn {
        match txn {
            nos_txn::errors::TxnError::DeviceValidationDenied { device, report } => {
                if let Some(first) = report.errors.first() {
                    let mapped = NorthError::Protocol {
                        error_type: ErrorType::Application,
                        label: ErrorLabel::OperationFailed,
                        path: Some(format!(
                            "/ncs:devices/ncs:device[ncs:name='{}']/ncs:config{}",
                            device.as_str(),
                            first.path
                        )),
                        message: txn.to_string(),
                        app_tag: None,
                        info: Vec::new(),
                    };
                    return error_response(attributes, &mapped);
                }
            }
            nos_txn::errors::TxnError::BlockedPlan { rules } => {
                let mapped = NorthError::Protocol {
                    error_type: ErrorType::Application,
                    label: ErrorLabel::ResourceDenied,
                    path: None,
                    message: txn.to_string(),
                    app_tag: Some("blocked-by-rules".to_owned()),
                    info: vec![("rules".to_owned(), rules.join(","))],
                };
                return error_response(attributes, &mapped);
            }
            nos_txn::errors::TxnError::Rules(_) => {
                let mapped = NorthError::Protocol {
                    error_type: ErrorType::Application,
                    label: ErrorLabel::ResourceDenied,
                    path: None,
                    message: txn.to_string(),
                    app_tag: None,
                    info: Vec::new(),
                };
                return error_response(attributes, &mapped);
            }
            _ => {}
        }
    }
    if let NorthError::Data(e) = error {
        let mapped = NorthError::Protocol {
            error_type: ErrorType::Application,
            label: ErrorLabel::from_text(e.netconf_label()).unwrap_or(ErrorLabel::OperationFailed),
            path: None,
            message: e.to_string(),
            app_tag: e.application_label().map(str::to_owned),
            info: Vec::new(),
        };
        return error_response(attributes, &mapped);
    }
    if let NorthError::Storage(se) = error
        && matches!(
            se.as_ref(),
            nos_store::errors::StorageError::LeaderStep { .. }
                | nos_store::errors::StorageError::QuorumLost
        )
    {
        let info = match se.as_ref() {
            nos_store::errors::StorageError::LeaderStep {
                known_leader: Some(leader),
            } => vec![("leader".to_owned(), leader.clone())],
            _ => Vec::new(),
        };
        let mapped = NorthError::Protocol {
            error_type: ErrorType::Application,
            label: ErrorLabel::OperationFailed,
            path: None,
            message: se.to_string(),
            app_tag: Some("step-leader".to_owned()),
            info,
        };
        return error_response(attributes, &mapped);
    }
    let readable;
    let filtered_info: Vec<(String, String)>;
    let (kind, tag, path, message, app, info) = match error {
        NorthError::Protocol {
            error_type,
            label,
            path,
            message,
            app_tag,
            info,
        } => {
            let mapped_app = match app_tag.as_deref() {
                Some("not-leader") => Some("step-leader"),
                other => other,
            };
            filtered_info = info
                .iter()
                .filter(|(k, _)| k != "redirect-base")
                .cloned()
                .collect();
            (
                error_type.text(),
                label.text(),
                path.as_deref(),
                message.as_str(),
                mapped_app,
                filtered_info.as_slice(),
            )
        }
        _ => {
            readable = readable_message(error);
            (
                "application",
                "operation-failed",
                None,
                readable.as_str(),
                None,
                &[][..],
            )
        }
    };
    let mut out = String::from("<rpc-reply");
    for (k, v) in attributes {
        out.push_str(&format!(" {}=\"{}\"", k, escape(v)));
    }
    out.push_str("><rpc-error><error-type>");
    out.push_str(kind);
    out.push_str("</error-type><error-tag>");
    out.push_str(tag);
    out.push_str("</error-tag><error-severity>error</error-severity>");
    if let Some(v) = app {
        out.push_str("<error-app-tag>");
        out.push_str(&escape(v));
        out.push_str("</error-app-tag>");
    }
    if let Some(v) = path {
        out.push_str("<error-path>");
        out.push_str(&escape(v));
        out.push_str("</error-path>");
    }
    out.push_str("<error-message>");
    out.push_str(&escape(message));
    out.push_str("</error-message>");
    if !info.is_empty() {
        out.push_str("<error-info>");
        for (k, v) in info {
            out.push('<');
            out.push_str(k);
            out.push('>');
            out.push_str(&escape(v));
            out.push_str("</");
            out.push_str(k);
            out.push('>');
        }
        out.push_str("</error-info>");
    }
    out.push_str("</rpc-error></rpc-reply>");
    out
}

/// Longest text of an `error-message` built from an error that has no protocol label.
const ERROR_MESSAGE_MAX_BYTES: usize = 1024;

/// The text of an error that has no protocol label, for the `error-message` of the reply: the text
/// the error already gives to the CLI (it names what failed, never a secret or configuration data),
/// on one line and bounded. A caller that only got "operation failed" could not tell a lower node
/// that refuses a change from a node that is down.
fn readable_message(error: &NorthError) -> String {
    let mut text = String::new();
    for c in error.to_string().chars() {
        let c = if c.is_control() { ' ' } else { c };
        if text.len() + c.len_utf8() > ERROR_MESSAGE_MAX_BYTES {
            break;
        }
        text.push(c);
    }
    if text.trim().is_empty() {
        "NETCONF operation failed".to_owned()
    } else {
        text
    }
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn serialization_limit(message_size: usize) -> usize {
    message_size.saturating_mul(4).max(32 * 1024 * 1024)
}

#[derive(Clone, Copy)]
enum SerializationFormat {
    Filter,
    Configuration,
}

fn config_inner(config: &NodeXml, message_size: usize) -> Result<String, NorthError> {
    let limit = serialization_limit(message_size);
    let mut declarations = std::collections::BTreeMap::<String, &str>::new();
    for (path_prefix, space) in &config.ancestor_declarations {
        declarations.insert(path_prefix.clone(), space);
    }
    for (name, space) in &config.attrs {
        if name == "xmlns" {
            declarations.insert(String::new(), space);
        } else if let Some(path_prefix) = name.strip_prefix("xmlns:") {
            declarations.insert(path_prefix.to_owned(), space);
        }
    }

    let mut result = String::new();
    for child in &config.children {
        let prefixes = inherited_prefixes_used(child);
        let locals: std::collections::HashSet<&str> = child
            .attrs
            .iter()
            .filter(|(name, _)| name == "xmlns" || name.starts_with("xmlns:"))
            .map(|(name, _)| name.as_str())
            .collect();
        let additions: Vec<(String, &str)> = prefixes
            .into_iter()
            .filter_map(|path_prefix| {
                let name = if path_prefix.is_empty() {
                    "xmlns".to_owned()
                } else {
                    format!("xmlns:{path_prefix}")
                };
                (!locals.contains(name.as_str()))
                    .then(|| {
                        declarations
                            .get(&path_prefix)
                            .map(|space| (path_prefix, *space))
                    })
                    .flatten()
            })
            .collect();
        serialize_node_limit(
            child,
            &mut result,
            limit,
            &additions,
            "",
            SerializationFormat::Configuration,
            None,
        )?;
    }
    Ok(result)
}

fn inherited_prefixes_used(root: &NodeXml) -> std::collections::BTreeSet<String> {
    fn traverse(
        node: &NodeXml,
        local_prefixes: &mut std::collections::HashSet<String>,
        used_items: &mut std::collections::BTreeSet<String>,
    ) {
        let mut added_items = Vec::new();
        for (name, _) in &node.attrs {
            let path_prefix = if name == "xmlns" {
                Some(String::new())
            } else {
                name.strip_prefix("xmlns:").map(str::to_owned)
            };
            if let Some(path_prefix) = path_prefix
                && local_prefixes.insert(path_prefix.clone())
            {
                added_items.push(path_prefix);
            }
        }
        if let Some(path_prefix) = &node.prefix_name
            && !local_prefixes.contains(path_prefix)
        {
            used_items.insert(path_prefix.clone());
        }
        for (name, _) in &node.attrs {
            if let Some((path_prefix, _)) = name.split_once(':')
                && path_prefix != "xmlns"
                && !local_prefixes.contains(path_prefix)
            {
                used_items.insert(path_prefix.to_owned());
            }
        }
        let mut characters = node.text.char_indices().peekable();
        while let Some((start, first)) = characters.next() {
            if !first.is_alphabetic() && first != '_' {
                continue;
            }
            let mut end = start + first.len_utf8();
            while let Some((index, character)) = characters.peek()
                && (character.is_alphanumeric() || matches!(character, '_' | '-' | '.'))
            {
                end = *index + character.len_utf8();
                characters.next();
            }
            if characters
                .peek()
                .is_some_and(|(_, character)| *character == ':')
            {
                let path_prefix = &node.text[start..end];
                if !local_prefixes.contains(path_prefix) {
                    used_items.insert(path_prefix.to_owned());
                }
            }
        }
        for child in &node.children {
            traverse(child, local_prefixes, used_items);
        }
        for path_prefix in added_items {
            local_prefixes.remove(&path_prefix);
        }
    }

    let mut used_items = std::collections::BTreeSet::new();
    traverse(root, &mut std::collections::HashSet::new(), &mut used_items);
    used_items
}

fn serialize_node_limit(
    n: &NodeXml,
    output: &mut String,
    limit: usize,
    root_additions: &[(String, &str)],
    parent_space: &str,
    format: SerializationFormat,
    rendered_children: Option<&[String]>,
) -> Result<(), NorthError> {
    enum Event<'a> {
        Node {
            node: &'a NodeXml,
            parent_space: &'a str,
            additions: &'a [(String, &'a str)],
            rendered_items: Option<&'a [String]>,
        },
        End(&'a str),
    }

    let mut stack = vec![Event::Node {
        node: n,
        parent_space,
        additions: root_additions,
        rendered_items: rendered_children,
    }];
    while let Some(event) = stack.pop() {
        let Event::Node {
            node,
            parent_space,
            additions,
            rendered_items,
        } = event
        else {
            if let Event::End(name) = event {
                append_bound(output, "</", limit)?;
                append_bound(output, name, limit)?;
                append_bound(output, ">", limit)?;
            }
            continue;
        };
        append_bound(output, "<", limit)?;
        append_bound(output, &node.name, limit)?;
        if node.ns.as_ref() != parent_space || matches!(format, SerializationFormat::Filter) {
            append_bound(output, " xmlns=\"", limit)?;
            append_escaped_bound(output, &node.ns, limit)?;
            append_bound(output, "\"", limit)?;
        }
        for (k, v) in &node.attrs {
            if k != "xmlns" {
                append_bound(output, " ", limit)?;
                append_bound(output, k, limit)?;
                append_bound(output, "=\"", limit)?;
                append_escaped_bound(output, v, limit)?;
                append_bound(output, "\"", limit)?;
            }
        }
        for (path_prefix, space) in additions {
            append_bound(output, " xmlns", limit)?;
            if !path_prefix.is_empty() {
                append_bound(output, ":", limit)?;
                append_bound(output, path_prefix, limit)?;
            }
            append_bound(output, "=\"", limit)?;
            append_escaped_bound(output, space, limit)?;
            append_bound(output, "\"", limit)?;
        }
        let without_children =
            rendered_items.map_or(node.children.is_empty(), <[String]>::is_empty);
        if without_children && node.text.is_empty() {
            append_bound(output, "/>", limit)?;
            continue;
        }
        append_bound(output, ">", limit)?;
        append_escaped_bound(output, &node.text, limit)?;
        if let Some(fragments) = rendered_items {
            for fragment in fragments {
                append_bound(output, fragment, limit)?;
            }
            append_bound(output, "</", limit)?;
            append_bound(output, &node.name, limit)?;
            append_bound(output, ">", limit)?;
        } else {
            stack.push(Event::End(&node.name));
            for child in node.children.iter().rev() {
                stack.push(Event::Node {
                    node: child,
                    parent_space: &node.ns,
                    additions: &[],
                    rendered_items: None,
                });
            }
        }
    }
    Ok(())
}

fn append_bound(output: &mut String, value: &str, limit: usize) -> Result<(), NorthError> {
    if output
        .len()
        .checked_add(value.len())
        .is_none_or(|size| size > limit)
    {
        return Err(protocol(
            ErrorLabel::TooBig,
            "serialized XML configuration too large",
            None,
            vec![],
        ));
    }
    output.push_str(value);
    Ok(())
}

fn add_xml_fragment(
    fragments: &mut Vec<String>,
    size: &mut usize,
    fragment: String,
) -> Result<(), NorthError> {
    let limit = serialization_limit(16 * 1024 * 1024);
    let next_size = size.checked_add(fragment.len()).filter(|n| *n <= limit);
    let Some(next_size) = next_size else {
        return Err(protocol(
            ErrorLabel::TooBig,
            "serialized XML configuration too large",
            None,
            vec![],
        ));
    };
    fragments.push(fragment);
    *size = next_size;
    Ok(())
}

fn append_escaped_bound(output: &mut String, value: &str, limit: usize) -> Result<(), NorthError> {
    for character in value.chars() {
        let escaped = match character {
            '&' => "&amp;",
            '<' => "&lt;",
            '>' => "&gt;",
            '"' => "&quot;",
            '\'' => "&apos;",
            _ => {
                let mut buffer = [0; 4];
                append_bound(output, character.encode_utf8(&mut buffer), limit)?;
                continue;
            }
        };
        append_bound(output, escaped, limit)?;
    }
    Ok(())
}

fn serialize_node_bound(
    n: &NodeXml,
    message_size: usize,
    format: SerializationFormat,
) -> Result<String, NorthError> {
    let mut output = String::new();
    serialize_node_limit(
        n,
        &mut output,
        serialization_limit(message_size),
        &[],
        "",
        format,
        None,
    )?;
    Ok(output)
}

fn serialize_node(n: &NodeXml) -> Result<String, NorthError> {
    serialize_node_bound(n, 16 * 1024 * 1024, SerializationFormat::Filter)
}

fn serialize_node_rpc_bound(n: &NodeXml, message_size: usize) -> Result<String, NorthError> {
    serialize_node_bound(n, message_size, SerializationFormat::Configuration)
}

fn xml_node(n: &NodeXml, children: Vec<String>) -> Result<String, NorthError> {
    let mut output = String::new();
    serialize_node_limit(
        n,
        &mut output,
        serialization_limit(16 * 1024 * 1024),
        &[],
        "",
        SerializationFormat::Configuration,
        Some(&children),
    )?;
    Ok(output)
}

fn apply_xml_filter(xml: &str, filter: &str) -> Result<String, NorthError> {
    let (_, _, data_roots, _) = read_xml(xml.as_bytes())?;
    let (root, attrs, children, _) = read_xml(filter.as_bytes())?;
    let patterns = if root == "__subtree" {
        children
    } else {
        let ns = attrs
            .iter()
            .find(|(k, _)| k == "xmlns")
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        vec![NodeXml {
            name: root,
            ns,
            attrs,
            text: String::new(),
            children,
            ..NodeXml::default()
        }]
    };
    let mut rendered = Vec::new();
    let mut rendered_size = 0;
    for pattern in &patterns {
        for data in &data_roots {
            if let Some(x) = filter_node(data, pattern)? {
                add_xml_fragment(&mut rendered, &mut rendered_size, x)?;
            }
        }
    }
    if rendered.is_empty() {
        for pattern in &patterns {
            add_xml_fragment(
                &mut rendered,
                &mut rendered_size,
                xml_node(pattern, Vec::new())?,
            )?;
        }
    }
    xml_node(
        &NodeXml {
            name: "data".to_owned(),
            ..NodeXml::default()
        },
        rendered,
    )
}

fn contains_monitoring(n: &NodeXml) -> bool {
    n.ns.as_ref() == "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring"
        && matches!(n.name.as_str(), "netconf-state" | "get-schema")
        || n.children.iter().any(contains_monitoring)
}

fn filter_monitoring(filter: &str) -> bool {
    read_xml(filter.as_bytes())
        .ok()
        .is_some_and(|(_, _, roots, _)| roots.iter().any(contains_monitoring))
}

fn merge_state_children(existing: &mut NodeXml, incoming: NodeXml) {
    for child in incoming.children {
        if child.children.is_empty()
            && existing
                .children
                .iter()
                .any(|e| e.name == child.name && e.ns == child.ns && e.text == child.text)
        {
            continue;
        }
        let incoming_key = child
            .children
            .iter()
            .find(|c| c.children.is_empty() && matches!(c.name.as_str(), "name" | "id"))
            .map(|c| (c.name.as_str(), c.text.as_str()));
        let matched = existing.children.iter_mut().find(|e| {
            if e.name != child.name || e.ns != child.ns {
                return false;
            }
            if let Some((k_name, k_val)) = incoming_key {
                e.children
                    .iter()
                    .any(|c| c.children.is_empty() && c.name == k_name && c.text == k_val)
            } else {
                !e.children.is_empty()
                    && !child.children.is_empty()
                    && !e
                        .children
                        .iter()
                        .any(|c| c.children.is_empty() && matches!(c.name.as_str(), "name" | "id"))
            }
        });
        if let Some(target) = matched {
            merge_state_children(target, child);
        } else {
            existing.children.push(child);
        }
    }
}

fn merge_state(xml: &str, state: &str) -> Result<String, NorthError> {
    if state.trim().is_empty() {
        return Ok(xml.to_owned());
    }
    let (root, attrs, mut data, _) = read_xml(xml.as_bytes())?;
    let (_, _, states, _) = if state.trim_start().starts_with("<data") {
        read_xml(state.as_bytes())?
    } else {
        let wrapped = format!("<data>{state}</data>");
        read_xml(wrapped.as_bytes())?
    };
    for state in states {
        if let Some(existing) = data
            .iter_mut()
            .find(|n| n.name == state.name && n.ns == state.ns)
        {
            merge_state_children(existing, state);
        } else {
            data.push(state);
        }
    }
    let ns = attrs
        .iter()
        .find(|(k, _)| k == "xmlns")
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    let wrapper = NodeXml {
        name: root,
        ns,
        attrs,
        text: String::new(),
        children: Vec::new(),
        ..NodeXml::default()
    };
    let mut rendered_items = Vec::new();
    let mut rendered_sizes = 0;
    for node in &data {
        add_xml_fragment(
            &mut rendered_items,
            &mut rendered_sizes,
            serialize_node(node)?,
        )?;
    }
    xml_node(&wrapper, rendered_items)
}

fn filter_node(data: &NodeXml, filter: &NodeXml) -> Result<Option<String>, NorthError> {
    if data.name != filter.name || (!filter.ns.is_empty() && data.ns != filter.ns) {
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
        .children
        .iter()
        .filter(|f| f.children.is_empty() && !f.text.trim().is_empty())
    {
        if !data
            .children
            .iter()
            .any(|d| d.name == content.name && d.text == content.text)
        {
            return Ok(None);
        }
    }
    let content_match = filter.children.iter().any(|f| {
        f.children.is_empty()
            && !f.text.trim().is_empty()
            && data
                .children
                .iter()
                .any(|d| d.name == f.name && (f.ns.is_empty() || d.ns == f.ns) && d.text == f.text)
    });
    let content_only = filter
        .children
        .iter()
        .all(|f| f.children.is_empty() && !f.text.trim().is_empty());
    if content_match && content_only {
        return serialize_node(data).map(Some);
    }
    if filter.children.is_empty() && filter.text.trim().is_empty() {
        return serialize_node(data).map(Some);
    }
    if filter.children.is_empty() {
        return if data.children.is_empty() && data.text == filter.text {
            xml_node(data, Vec::new()).map(Some)
        } else {
            Ok(None)
        };
    }
    let mut kept = Vec::new();
    let mut kept_size = 0;
    for f in &filter.children {
        for d in &data.children {
            if let Some(s) = filter_node(d, f)? {
                add_xml_fragment(&mut kept, &mut kept_size, s)?;
            }
        }
    }
    if kept.is_empty() {
        Ok(None)
    } else {
        xml_node(data, kept).map(Some)
    }
}

type XPathMergeKey = (std::sync::Arc<str>, String, Vec<(String, String)>);

fn filter_xpath_xml(
    xml: &str,
    paths: &[DataPath],
    modules: &std::collections::HashMap<String, String>,
) -> Result<String, NorthError> {
    let (_, _, roots, _) = read_xml(xml.as_bytes())?;
    let mut rendered: Vec<NodeXml> = Vec::new();
    let mut positions: std::collections::HashMap<XPathMergeKey, usize> =
        std::collections::HashMap::new();
    for path in paths {
        let steps = path.steps();
        if steps.is_empty() {
            continue;
        }
        for root in &roots {
            if let Some(s) = selection_xpath(root, steps, 0, modules)? {
                let (name, attrs, children, text) = read_xml(s.as_bytes())?;
                let ns = attrs
                    .iter()
                    .find(|(k, _)| k == "xmlns")
                    .map(|(_, v)| v.clone())
                    .unwrap_or_default();
                let mut node = NodeXml {
                    name,
                    ns,
                    attrs,
                    children,
                    text,
                    ..NodeXml::default()
                };
                mark_xpath_keys(&mut node, steps, 0);
                let merge_key = (
                    node.ns.clone(),
                    node.name.clone(),
                    node.instance_keys.clone(),
                );
                if let Some(position) = positions.get(&merge_key).copied() {
                    let existing = &mut rendered[position];
                    merge_node(existing, node);
                } else {
                    positions.insert(merge_key, rendered.len());
                    rendered.push(node);
                }
            }
        }
    }
    let mut fragments = Vec::new();
    let mut fragments_size = 0;
    for node in &rendered {
        add_xml_fragment(&mut fragments, &mut fragments_size, serialize_node(node)?)?;
    }
    xml_node(
        &NodeXml {
            name: "data".to_owned(),
            ..NodeXml::default()
        },
        fragments,
    )
}

fn merge_node(destination: &mut NodeXml, source: NodeXml) {
    if destination.text.is_empty() {
        destination.text = source.text;
    }
    for child in source.children {
        if let Some(existing) = destination.children.iter_mut().find(|e| {
            e.name == child.name
                && e.ns == child.ns
                && e.instance_keys == child.instance_keys
                && (e.text == child.text || !e.instance_keys.is_empty())
        }) {
            merge_node(existing, child);
        } else {
            destination.children.push(child);
        }
    }
}

fn mark_xpath_keys(n: &mut NodeXml, steps: &[nos_data::path::Step], index: usize) {
    let Some(step) = steps.get(index) else {
        return;
    };
    if n.name != step.name {
        return;
    }
    if let nos_data::path::Predicate::Keys(keys) = &step.predicate {
        n.instance_keys.clone_from(keys);
    }
    if let Some(next) = steps.get(index + 1) {
        for child in &mut n.children {
            if child.name == next.name {
                mark_xpath_keys(child, steps, index + 1);
            }
        }
    }
}

fn selection_xpath(
    n: &NodeXml,
    steps: &[Step],
    index: usize,
    modules: &std::collections::HashMap<String, String>,
) -> Result<Option<String>, NorthError> {
    let Some(step) = steps.get(index) else {
        return Ok(None);
    };
    if n.name != step.name
        || step
            .module
            .as_ref()
            .is_some_and(|module| modules.get(module).is_some_and(|ns| n.ns.as_ref() != ns))
    {
        return Ok(None);
    }
    match &step.predicate {
        Predicate::Keys(keys)
            if keys.iter().any(|(key, value)| {
                !n.children
                    .iter()
                    .any(|c| c.name == *key && c.text == *value)
            }) =>
        {
            return Ok(None);
        }
        Predicate::DataValue(value) if n.text != *value => return Ok(None),
        _ => {}
    }
    if index + 1 == steps.len() {
        return serialize_node(n).map(Some);
    }
    let mut kept = Vec::new();
    let mut kept_size = 0;
    for child in &n.children {
        if let Some(s) = selection_xpath(child, steps, index + 1, modules)? {
            add_xml_fragment(&mut kept, &mut kept_size, s)?;
        }
    }
    if let Predicate::Keys(keys) = &step.predicate {
        for (key, value) in keys {
            for child in &n.children {
                if child.name == *key && child.text == *value {
                    add_xml_fragment(&mut kept, &mut kept_size, serialize_node(child)?)?;
                }
            }
        }
    }
    xml_node(n, kept).map(Some)
}

fn normalize_config_defaults(
    config: &str,
    schema: &nos_yang::context::YangContext,
    default_operation: &str,
) -> Result<String, NorthError> {
    let wrapped = format!("<netconf-config>{config}</netconf-config>");
    let (_, _, children, _) = read_xml(wrapped.as_bytes())?;
    let mut rendered = String::new();
    // Rule A: the sum of the roots is bounded too (each root was bounded, not their total).
    let limit = serialization_limit(config.len());
    for child in &children {
        let mut node = child.clone();
        if default_operation == "replace" && !has_operation(&node) {
            node.attrs.push((
                "nc:operation".to_owned(),
                std::sync::Arc::from(default_operation),
            ));
            if !node.attrs.iter().any(|(k, _)| k == "xmlns:nc") {
                node.attrs.push((
                    "xmlns:nc".to_owned(),
                    std::sync::Arc::from("urn:ietf:params:xml:ns:netconf:base:1.0"),
                ));
            }
        }
        let fragment = normalize_node_defaults(&node, schema, "", default_operation)?;
        if rendered
            .len()
            .checked_add(fragment.len())
            .is_none_or(|total| total > limit)
        {
            return Err(protocol(
                ErrorLabel::TooBig,
                "normalized XML configuration too large",
                None,
                vec![],
            ));
        }
        rendered.push_str(&fragment);
    }
    if children.len() == 1 {
        Ok(rendered)
    } else {
        Ok(format!(
            "<config xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\">{rendered}</config>"
        ))
    }
}

fn netconf_read_target(filter: Option<&Filter>) -> crate::tls::NorthboundTarget {
    let asks_devices = match filter {
        Some(Filter::Subject(xml)) => {
            read_xml(xml.as_bytes())
                .ok()
                .is_some_and(|(root, _, children, _)| {
                    root == "devices"
                        || (root == "__subtree" && children.iter().any(|n| n.name == "devices"))
                })
        }
        Some(Filter::XPath(expr)) => {
            let trimmed = expr.trim_start();
            trimmed.starts_with("/ncs:devices")
                || trimmed.starts_with("/tailf-ncs:devices")
                || trimmed.starts_with("/devices")
        }
        None => false,
    };
    if asks_devices && let Ok(path) = DataPath::parse("/tailf-ncs:devices") {
        return crate::tls::NorthboundTarget::Server(path);
    }
    crate::tls::NorthboundTarget::Server(DataPath::root())
}

fn wrap_devices_inventory_edit(
    devices_node: Option<&NodeXml>,
    attributs_config: &[(String, std::sync::Arc<str>)],
    device: &NodeXml,
) -> Result<String, NorthError> {
    let mut ns_attrs = std::collections::BTreeMap::<String, String>::new();
    for (k, v) in attributs_config {
        if k == "xmlns" || k.starts_with("xmlns:") {
            ns_attrs.insert(k.clone(), v.to_string());
        }
    }
    if let Some(devices) = devices_node {
        for (prefix, uri) in &devices.ancestor_declarations {
            let key = if prefix.is_empty() {
                "xmlns".to_owned()
            } else {
                format!("xmlns:{prefix}")
            };
            ns_attrs.insert(key, uri.to_string());
        }
        for (k, v) in &devices.attrs {
            if k == "xmlns" || k.starts_with("xmlns:") {
                ns_attrs.insert(k.clone(), v.to_string());
            }
        }
        if !devices.ns.is_empty() {
            ns_attrs.insert("xmlns".to_owned(), devices.ns.to_string());
        }
    }
    ns_attrs
        .entry("xmlns".to_owned())
        .or_insert_with(|| "http://tail-f.com/ns/ncs".to_owned());
    let mut open = String::from("<devices");
    for (k, v) in ns_attrs {
        open.push(' ');
        open.push_str(&k);
        open.push_str("=\"");
        open.push_str(&escape(&v));
        open.push('"');
    }
    open.push('>');
    Ok(format!("{open}{}</devices>", serialize_node(device)?))
}

fn extract_xml_ned_id(device: &NodeXml) -> Option<String> {
    device
        .children
        .iter()
        .find(|n| n.name == "device-type")
        .and_then(|dt| dt.children.iter().find(|n| n.name == "netconf"))
        .and_then(|nc| nc.children.iter().find(|n| n.name == "ned-id"))
        .map(|ned| ned.text.trim().to_owned())
        .filter(|text| !text.is_empty())
}

fn qualify_local_ned_id_xml(
    payload: &str,
    raw: &str,
    known: &[String],
    schema: &nos_yang::context::YangContext,
) -> String {
    if raw.contains(':') {
        return payload.to_owned();
    }
    let mut matches = known.iter().filter(|identity| {
        identity
            .rsplit_once(':')
            .is_some_and(|(_, name)| name == raw)
    });
    let Some(identity) = matches.next().filter(|_| matches.next().is_none()) else {
        return payload.to_owned();
    };
    let Some((prefix, _)) = identity.split_once(':') else {
        return payload.to_owned();
    };
    let Some(module) = schema
        .modules_ref()
        .iter()
        .find(|module| module.name == prefix)
    else {
        return payload.to_owned();
    };
    let Some(start) = payload.find("<ned-id") else {
        return payload.to_owned();
    };
    let Some(open_end) = payload[start..].find('>').map(|offset| start + offset) else {
        return payload.to_owned();
    };
    let Some(close) = payload[open_end + 1..]
        .find('<')
        .map(|offset| open_end + 1 + offset)
    else {
        return payload.to_owned();
    };
    let declaration = format!(" xmlns:{prefix}=\"{}\"", escape(&module.namespace));
    let mut qualified = payload.to_owned();
    qualified.insert_str(open_end, &declaration);
    qualified.replace_range(
        open_end + declaration.len() + 1..close + declaration.len(),
        identity,
    );
    qualified
}

fn has_operation(n: &NodeXml) -> bool {
    n.attrs
        .iter()
        .any(|(k, _)| k.ends_with(":operation") || k == "operation")
}

fn contains_operation(n: &NodeXml) -> bool {
    has_operation(n) || n.children.iter().any(contains_operation)
}

fn existing_config_path(
    n: &NodeXml,
    parent: &str,
    schema: &nos_yang::context::YangContext,
    tree: &nos_data::tree::DataTree,
) -> bool {
    let module = schema
        .module_by_namespace(&n.ns)
        .map(|m| m.name)
        .unwrap_or_default();
    let path = if parent.is_empty() {
        format!("/{module}:{}", n.name)
    } else {
        format!("{parent}/{}", n.name)
    };
    let Some(chemin_donnees) = DataPath::parse(&path).ok() else {
        return false;
    };
    tree.obtain(&chemin_donnees).is_some()
        && n.children
            .iter()
            .all(|child| existing_config_path(child, &path, schema, tree))
}

fn normalize_node_defaults(
    n: &NodeXml,
    schema: &nos_yang::context::YangContext,
    parent: &str,
    default_operation: &str,
) -> Result<String, NorthError> {
    let module = schema
        .module_by_namespace(&n.ns)
        .map(|m| m.name)
        .unwrap_or_default();
    let path = if parent.is_empty() {
        format!("/{module}:{}", n.name)
    } else {
        format!("{parent}/{}", n.name)
    };
    let default = n.attrs.iter().find(|(k, _)| k == "wd:default");
    if let Some((_, lexical)) = default {
        let operation = n
            .attrs
            .iter()
            .find(|(k, _)| k == "nc:operation")
            .map(|(_, v)| v.as_ref())
            .unwrap_or(default_operation);
        if !matches!(lexical.as_ref(), "true" | "1")
            || !matches!(operation, "create" | "merge" | "replace")
        {
            return Err(protocol(
                ErrorLabel::InvalidValue,
                "wd:default attribute incompatible with the value or operation",
                None,
                vec![],
            ));
        }
        let node = schema.node(&path).map_err(|_| {
            protocol(
                ErrorLabel::InvalidValue,
                "wd:default node missing from the schema",
                None,
                vec![],
            )
        })?;
        if !node.defaults().iter().any(|d| d == n.text.trim()) {
            return Err(protocol(
                ErrorLabel::InvalidValue,
                "wd:default requires the schema default value",
                None,
                vec![],
            ));
        }
    }
    let clone = NodeXml {
        name: n.name.clone(),
        ns: n.ns.clone(),
        text: n.text.clone(),
        attrs: n
            .attrs
            .iter()
            .filter(|(k, _)| k != "wd:default")
            .cloned()
            .collect(),
        children: Vec::new(),
        ..NodeXml::default()
    };
    let mut rendered = Vec::new();
    let mut rendered_size = 0;
    for child in &n.children {
        let s = normalize_node_defaults(child, schema, &path, default_operation)?;
        add_xml_fragment(&mut rendered, &mut rendered_size, s)?;
    }
    xml_node(&clone, rendered)
}
fn protocol(
    tag: ErrorLabel,
    message: &str,
    app_tag: Option<String>,
    info: Vec<(String, String)>,
) -> NorthError {
    NorthError::Protocol {
        error_type: ErrorType::Rpc,
        label: tag,
        path: None,
        message: message.to_owned(),
        app_tag,
        info,
    }
}

fn access_denial() -> NorthError {
    NorthError::Protocol {
        error_type: ErrorType::Application,
        label: ErrorLabel::AccessDenied,
        path: None,
        message: "access denied".to_owned(),
        app_tag: None,
        info: Vec::new(),
    }
}

fn normalize_error(error: NorthError) -> NorthError {
    match error {
        NorthError::Data(e) => NorthError::Protocol {
            error_type: ErrorType::Application,
            label: ErrorLabel::from_text(e.netconf_label()).unwrap_or(ErrorLabel::OperationFailed),
            path: None,
            message: e.to_string(),
            app_tag: e.application_label().map(str::to_owned),
            info: Vec::new(),
        },
        other => other,
    }
}
fn parse_ds(s: Option<&str>) -> Result<Datastore, NorthError> {
    match s.map(str::trim) {
        Some("running") => Ok(Datastore::Running),
        Some("candidate") => Ok(Datastore::Candidate),
        Some("startup") | Some("url") => Err(protocol(
            ErrorLabel::InvalidValue,
            "NETCONF datastore not supported",
            None,
            vec![],
        )),
        _ => Err(protocol(
            ErrorLabel::BadElement,
            "invalid NETCONF datastore",
            None,
            vec![],
        )),
    }
}
fn parse_store(n: &NodeXml, name: &str) -> Result<Datastore, NorthError> {
    let wrapper = n.children.iter().find(|e| e.name == name).ok_or_else(|| {
        protocol(
            ErrorLabel::MissingElement,
            "source or target required",
            None,
            vec![],
        )
    })?;
    if let Some(store) = wrapper.children.first() {
        return parse_ds(Some(&store.name));
    }
    parse_ds(Some(&wrapper.text))
}
fn parse_defaults(s: Option<&str>) -> Result<Option<NetconfDefaultMode>, NorthError> {
    match s {
        None => Ok(None),
        Some("explicit") => Ok(Some(NetconfDefaultMode::Explicit)),
        Some("report-all") => Ok(Some(NetconfDefaultMode::ReportAll)),
        Some("trim") => Ok(Some(NetconfDefaultMode::Trim)),
        Some("report-all-tagged") => Ok(Some(NetconfDefaultMode::ReportAllTagged)),
        Some(_) => Err(protocol(
            ErrorLabel::InvalidValue,
            "invalid with-defaults mode",
            None,
            vec![],
        )),
    }
}
fn parse_filter(s: Option<&str>) -> Result<Option<Filter>, NorthError> {
    let Some(xml) = s else { return Ok(None) };
    let (root, attrs, children, _) = read_xml(xml.as_bytes())?;
    if root != "filter" {
        return Err(protocol(
            ErrorLabel::BadElement,
            "invalid filter element",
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
            let subtree = NodeXml {
                name: "__subtree".to_owned(),
                children,
                ..NodeXml::default()
            };
            Ok(Some(Filter::Subject(serialize_node_bound(
                &subtree,
                xml.len(),
                SerializationFormat::Filter,
            )?)))
        }
        "xpath" => {
            if !children.is_empty() {
                return Err(protocol(
                    ErrorLabel::InvalidValue,
                    "an XPath filter cannot contain a subtree",
                    None,
                    vec![],
                ));
            }
            attrs
                .iter()
                .find(|(k, _)| k == "select")
                .map(|(_, v)| Ok(Some(Filter::XPath(v.to_string()))))
                .unwrap_or_else(|| {
                    Err(protocol(
                        ErrorLabel::MissingAttribute,
                        "select required for an XPath filter",
                        None,
                        vec![],
                    ))
                })
        }
        _ => Err(protocol(
            ErrorLabel::InvalidValue,
            "invalid filter type",
            None,
            vec![],
        )),
    }
}
fn parse_datastore(n: &NodeXml, name: &str, message_size: usize) -> Result<Store, NorthError> {
    let w = n.children.iter().find(|e| e.name == name).ok_or_else(|| {
        protocol(
            ErrorLabel::MissingElement,
            "source or target required",
            None,
            vec![],
        )
    })?;
    if let Some(c) = w.children.iter().find(|e| e.name == "config") {
        Ok(Store::Config(XmlText(serialize_node_bound(
            c,
            message_size,
            SerializationFormat::Configuration,
        )?)))
    } else if let Some(d) = w.children.first() {
        parse_ds(Some(&d.name)).map(Store::Datastore)
    } else if w.name == "source" && w.attrs.iter().any(|(k, _)| k == "url") {
        Err(protocol(
            ErrorLabel::OperationNotSupported,
            "url source not supported",
            None,
            vec![],
        ))
    } else {
        Err(protocol(
            ErrorLabel::MissingElement,
            "datastore or config required",
            None,
            vec![],
        ))
    }
}

/// The capability URIs of the server's `hello` (point no. 5), in this order: `base:1.0`, `base:1.1`,
/// `writable-running:1.0`, `candidate:1.0`, `confirmed-commit:1.1`, `rollback-on-error:1.0`,
/// `validate:1.0`, `validate:1.1`, `xpath:1.0`, `with-defaults:1.0` (base mode `explicit`, also
/// `report-all`, `trim`, `report-all-tagged`), `ietf-netconf-monitoring` and the YANG library
/// (`yang-library:1.1` with the revision and the given `content-id`). Written function.
///
/// ```
/// use nos_north::netconf_server::operations::capabilities_announced;
///
/// let c = capabilities_announced("42");
/// assert_eq!(c.len(), 13);
/// assert!(c.iter().all(|u| !u.contains(":url") && !u.contains(":startup")));
/// ```
pub fn capabilities_announced(content_id: &str) -> Vec<String> {
    let mut capabilities: Vec<String> = [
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
    capabilities.push(lsa::CAPABILITY.to_owned());
    capabilities.push(format!(
        "urn:ietf:params:netconf:capability:yang-library:1.1?revision=2019-01-04&content-id={content_id}"
    ));
    capabilities
}

/// The operations layer: implements [`RpcProcessing`] on top of the [`ListenersContext`].
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_north::netconf_server::operations::OperationsNetconf;
/// use nos_north::tls::ListenersContext;
///
/// # fn example(c: Arc<ListenersContext>) {
/// let _ops = OperationsNetconf::new_items(c);
/// # }
/// ```
pub struct OperationsNetconf {
    context: Arc<ListenersContext>,
}

impl OperationsNetconf {
    /// Creates the layer. Written function.
    ///
    /// ```no_run
    /// # fn example(c: std::sync::Arc<nos_north::tls::ListenersContext>) {
    /// let _ = nos_north::netconf_server::operations::OperationsNetconf::new_items(c);
    /// # }
    /// ```
    pub fn new_items(context: Arc<ListenersContext>) -> OperationsNetconf {
        OperationsNetconf { context }
    }
}

impl std::fmt::Debug for OperationsNetconf {
    /// Without the context.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OperationsNetconf").finish_non_exhaustive()
    }
}

impl RpcProcessing for OperationsNetconf {
    /// The `module=` capabilities of the service package models (see
    /// [`Core::package_module_capabilities`](crate::tls::Core::package_module_capabilities)).
    fn module_capabilities(&self) -> Vec<String> {
        self.context.core.package_module_capabilities()
    }

    /// Parses the `<rpc>` ([`parse_rpc`]), calls the [`Core`](crate::tls::Core) with the identity
    /// of the session, writes the `<rpc-reply>`. Body: WP416.
    fn process_rpc<'a>(&'a self, rpc: &'a [u8], session: &'a InfoSession) -> FutureRpc<'a> {
        Box::pin(async move {
            let request = match parse_rpc(rpc) {
                Ok(r) => r,
                Err(e) => {
                    return super::session::RpcResponse {
                        xml: error_response(&attributes_rpc_raw(rpc), &e).into_bytes(),
                        close_session: false,
                    };
                }
            };
            let attrs = request.attributes.clone();
            let identity = session.identity.clone();
            let result = self.execute(&identity, &request.operation).await;
            match result {
                Ok(body) => {
                    let mut out = String::from("<rpc-reply");
                    for (k, v) in attrs {
                        out.push_str(&format!(" {k}=\"{}\"", escape(&v)));
                    }
                    out.push('>');
                    out.push_str(&body);
                    out.push_str("</rpc-reply>");
                    super::session::RpcResponse {
                        xml: out.into_bytes(),
                        close_session: matches!(request.operation, OperationNetconf::CloseSession),
                    }
                }
                Err(e) => super::session::RpcResponse {
                    xml: error_response(&attrs, &normalize_error(e)).into_bytes(),
                    close_session: false,
                },
            }
        })
    }

    /// Releases locks and the confirmed commit tied to the session. Body: WP416.
    fn session_closed<'a>(
        &'a self,
        session: &'a InfoSession,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            if let Err(error) = self.context.core.session_terminated(session.id).await {
                tracing::error!(%error, session_id = session.id, "NETCONF session cleanup failed");
            }
        })
    }
}

impl OperationsNetconf {
    /// `<schema>` entries of every module of the loaded schema (implemented or only imported),
    /// each name and revision pair once, in schema order.
    fn listed_schemas(&self) -> String {
        let mut seen = std::collections::HashSet::new();
        let mut schemas = String::new();
        for m in self.context.core.schema_server().modules() {
            let rev = m.revision.clone().unwrap_or_default();
            if !seen.insert((m.name.clone(), rev.clone())) {
                continue;
            }
            schemas.push_str(&format!("<schema><identifier>{}</identifier><version>{}</version><format>yang</format><namespace>{}</namespace><location>NETCONF</location></schema>", escape(&m.name), escape(&rev), escape(&m.namespace)));
        }
        if seen.insert((lsa::MODULE.to_owned(), lsa::REVISION.to_owned())) {
            schemas.push_str(&format!("<schema><identifier>{}</identifier><version>{}</version><format>yang</format><namespace>{}</namespace><location>NETCONF</location></schema>", lsa::MODULE, lsa::REVISION, lsa::NAMESPACE));
        }
        schemas
    }
}

impl OperationsNetconf {
    async fn execute(
        &self,
        identity: &crate::tls::Identity,
        op: &OperationNetconf,
    ) -> Result<String, NorthError> {
        let core = &self.context.core;
        let target_access = crate::tls::NorthboundTarget::Server(nos_data::path::DataPath::root());
        match op {
            OperationNetconf::Get { .. }
            | OperationNetconf::GetConfig { .. }
            | OperationNetconf::GetSchema { .. } => {
                core.authorize(identity, crate::tls::AccessAction::Read, &target_access)
                    .map_err(|_| access_denial())?;
            }
            OperationNetconf::DeleteConfig => {
                core.authorize(identity, crate::tls::AccessAction::Write, &target_access)
                    .map_err(|_| access_denial())?;
            }
            OperationNetconf::EditConfig { .. }
            | OperationNetconf::CopyConfig { .. }
            | OperationNetconf::Commit { .. }
            | OperationNetconf::DiscardChanges
            | OperationNetconf::Lock(_)
            | OperationNetconf::Unlock(_)
            | OperationNetconf::CancelCommit { .. } => {
                core.authorize_may_write(identity, &target_access)
                    .map_err(|_| access_denial())?;
            }
            OperationNetconf::Validate(_)
            | OperationNetconf::KillSession(_)
            | OperationNetconf::Yang { .. } => {
                core.authorize(
                    identity,
                    crate::tls::AccessAction::Execution,
                    &target_access,
                )
                .map_err(|_| access_denial())?;
            }
            OperationNetconf::CloseSession => return Ok("<ok/>".into()),
        }
        match op {
            OperationNetconf::Get { with_defaults, .. }
            | OperationNetconf::GetConfig {
                source: _,
                with_defaults,
                ..
            } => {
                if let Some(Filter::Subject(f)) = match op {
                    OperationNetconf::Get { filter, .. }
                    | OperationNetconf::GetConfig { filter, .. } => filter.as_ref(),
                    _ => None,
                } && filter_monitoring(f)
                {
                    let monitoring_path = if f.contains("<sessions") {
                        "/ietf-netconf-monitoring:netconf-state/sessions"
                    } else if f.contains("<schemas") {
                        "/ietf-netconf-monitoring:netconf-state/schemas"
                    } else if f.contains("<capabilities") {
                        "/ietf-netconf-monitoring:netconf-state/capabilities"
                    } else {
                        "/ietf-netconf-monitoring:netconf-state"
                    };
                    let monitoring_target = DataPath::parse(monitoring_path)
                        .map(crate::tls::NorthboundTarget::Server)
                        .unwrap_or_else(|_| target_access.clone());
                    core.authorize(identity, crate::tls::AccessAction::Read, &monitoring_target)?;
                    return Ok(self.monitoring_response(identity, f));
                }
                let ds = match op {
                    OperationNetconf::GetConfig { source, .. } => *source,
                    _ => Datastore::Running,
                };
                let filter = match op {
                    OperationNetconf::Get { filter, .. }
                    | OperationNetconf::GetConfig { filter, .. } => filter.as_ref(),
                    _ => None,
                };
                let target = netconf_read_target(filter);
                core.authorize(identity, crate::tls::AccessAction::Read, &target)?;
                let conf = core
                    .read_config(identity, ds, &target, crate::tls::ReadVersion::Current)
                    .await?;
                if matches!(op, OperationNetconf::Get { filter: Some(Filter::Subject(s)), .. } | OperationNetconf::GetConfig { filter: Some(Filter::Subject(s)), .. } if s.trim().is_empty())
                {
                    return Ok("<data/>".into());
                }
                let mode = match with_defaults.unwrap_or(NetconfDefaultMode::Explicit) {
                    NetconfDefaultMode::Explicit => DefaultMode::Explicit,
                    NetconfDefaultMode::ReportAll => DefaultMode::ReportAll,
                    NetconfDefaultMode::Trim => DefaultMode::Reduce,
                    NetconfDefaultMode::ReportAllTagged => DefaultMode::ReportAllBrands,
                };
                if let Some(Filter::XPath(expression)) = filter {
                    let schema = core.schema_server();
                    let tree = conf
                        .as_ref()
                        .cloned()
                        .unwrap_or_else(|| nos_data::tree::DataTree::new(schema.clone()));
                    let tree_mode = match mode {
                        DefaultMode::ReportAll | DefaultMode::ReportAllBrands => full_form(&tree),
                        DefaultMode::Reduce => reduced_form(&tree),
                        DefaultMode::Explicit => explicit_form(&tree),
                    };
                    let prefixes = schema
                        .modules()
                        .into_iter()
                        .fold(Prefixes::new(), |p, m| p.with(&m.path_prefix, &m.name));
                    let expression = Expression::parse(expression, &prefixes).map_err(|_| {
                        protocol(
                            ErrorLabel::InvalidValue,
                            "invalid XPath expression",
                            None,
                            vec![],
                        )
                    })?;
                    let mut outcome = expression
                        .evaluate_nodes(&XPathContext::new(
                            &tree_mode,
                            &nos_data::path::DataPath::root(),
                        ))
                        .map_err(|_| {
                            protocol(
                                ErrorLabel::InvalidValue,
                                "the XPath filter must return a node set",
                                None,
                                vec![],
                            )
                        })?;
                    let mut xml = encoder_xml(
                        &tree_mode,
                        &EncodingOptions {
                            envelope: Some(Envelope::Data),
                            mark_defaults: *with_defaults
                                == Some(NetconfDefaultMode::ReportAllTagged),
                            ..EncodingOptions::default()
                        },
                    );
                    if matches!(op, OperationNetconf::Get { .. })
                        && let Some(state) = core.read_state(identity, &target).await?
                    {
                        let state = if mode == DefaultMode::Reduce {
                            reduced_form(&state)
                        } else {
                            state
                        };
                        outcome.extend(
                            expression
                                .evaluate_nodes(&XPathContext::new(
                                    &state,
                                    &nos_data::path::DataPath::root(),
                                ))
                                .map_err(|_| {
                                    protocol(
                                        ErrorLabel::InvalidValue,
                                        "the XPath filter must return a node set",
                                        None,
                                        vec![],
                                    )
                                })?,
                        );
                        let xml_state = encoder_xml(
                            &state,
                            &EncodingOptions {
                                envelope: Some(Envelope::Data),
                                mark_defaults: *with_defaults
                                    == Some(NetconfDefaultMode::ReportAllTagged),
                                ..EncodingOptions::default()
                            },
                        );
                        xml = merge_state(&xml, &xml_state)?;
                    }
                    let modules = schema
                        .modules()
                        .into_iter()
                        .map(|module| (module.name, module.namespace))
                        .collect();
                    return filter_xpath_xml(&xml, &outcome, &modules);
                }
                let mut xml = conf
                    .map(|a| {
                        let tree = match mode {
                            DefaultMode::ReportAll | DefaultMode::ReportAllBrands => full_form(&a),
                            DefaultMode::Reduce => reduced_form(&a),
                            DefaultMode::Explicit => explicit_form(&a),
                        };
                        encoder_xml(
                            &tree,
                            &EncodingOptions {
                                envelope: Some(Envelope::Data),
                                mark_defaults: *with_defaults
                                    == Some(NetconfDefaultMode::ReportAllTagged),
                                ..EncodingOptions::default()
                            },
                        )
                    })
                    .unwrap_or_else(|| "<data/>".to_owned());
                if matches!(op, OperationNetconf::Get { .. })
                    && let Some(state) = core.read_state(identity, &target).await?
                {
                    let state = if mode == DefaultMode::Reduce {
                        reduced_form(&state)
                    } else {
                        state
                    };
                    let e = encoder_xml(
                        &state,
                        &EncodingOptions {
                            envelope: Some(Envelope::Data),
                            mark_defaults: *with_defaults
                                == Some(NetconfDefaultMode::ReportAllTagged),
                            ..EncodingOptions::default()
                        },
                    );
                    xml = merge_state(&xml, &e)?;
                }
                if let Some(Filter::Subject(f)) = filter {
                    xml = apply_xml_filter(&xml, f)?;
                }
                Ok(xml)
            }
            OperationNetconf::Lock(ds) => {
                core.set_lock(identity, *ds).await?;
                Ok("<ok/>".into())
            }
            OperationNetconf::Unlock(ds) => {
                core.release_lock(identity, *ds).await?;
                Ok("<ok/>".into())
            }
            OperationNetconf::EditConfig {
                target,
                config,
                default_operation,
                option_test,
                option_error,
                ..
            } => {
                if default_operation != "merge"
                    && default_operation != "none"
                    && default_operation != "replace"
                {
                    return Err(protocol(
                        ErrorLabel::InvalidValue,
                        "invalid default-operation",
                        None,
                        vec![],
                    ));
                }
                let test_option = option_test.as_str();
                if option_error != "rollback-on-error" {
                    return Err(protocol(
                        ErrorLabel::OperationNotSupported,
                        "only rollback-on-error is supported",
                        None,
                        vec![],
                    ));
                }
                if test_option != "test-then-set"
                    && test_option != "set"
                    && test_option != "test-only"
                {
                    return Err(protocol(
                        ErrorLabel::InvalidValue,
                        "invalid test-option",
                        None,
                        vec![],
                    ));
                }
                let wrapped = format!("<netconf-config>{}</netconf-config>", config.0);
                let (_, attributs_config, roots, _) = read_xml(wrapped.as_bytes())?;
                let devices_node = roots.iter().find(|node| node.name == "devices").cloned();
                let (devices_roots, server_roots): (Vec<NodeXml>, Vec<NodeXml>) =
                    roots.into_iter().partition(|n| n.name == "devices");
                let has_device_entries = devices_roots
                    .iter()
                    .any(|d| d.children.iter().any(|c| c.name == "device"));
                if !devices_roots.is_empty()
                    && !server_roots.is_empty()
                    && !has_device_entries
                    && core.schema_server().node("/tailf-ncs:devices").is_err()
                {
                    return Err(protocol(
                        ErrorLabel::InvalidValue,
                        "config mixes server and device roots; send them separately",
                        None,
                        vec![],
                    ));
                }
                let mut modifications = Vec::new();
                if !devices_roots.is_empty() {
                    let device_children: Vec<&NodeXml> = devices_roots
                        .iter()
                        .flat_map(|d| d.children.iter())
                        .filter(|e| e.name == "device")
                        .collect();
                    for device in device_children {
                        let operation = device
                            .attrs
                            .iter()
                            .find(|(k, _)| k.ends_with(":operation") || k == "operation")
                            .map(|(_, v)| v.as_ref());
                        if matches!(operation, Some("delete" | "remove")) {
                            let name = device
                                .children
                                .iter()
                                .find(|e| e.name == "name")
                                .map(|e| e.text.trim())
                                .ok_or_else(|| {
                                    protocol(
                                        ErrorLabel::MissingElement,
                                        "missing device name",
                                        None,
                                        vec![],
                                    )
                                })?;
                            let id = nos_store::engine::DeviceId::new(name).map_err(|_| {
                                protocol(
                                    ErrorLabel::InvalidValue,
                                    "invalid device name",
                                    None,
                                    vec![],
                                )
                            })?;
                            let device_target = crate::tls::NorthboundTarget::Device {
                                id,
                                path: DataPath::root(),
                            };
                            core.authorize(
                                identity,
                                crate::tls::AccessAction::Write,
                                &device_target,
                            )
                            .map_err(|_| access_denial())?;
                            let ns = attributs_config
                                .iter()
                                .find(|(k, _)| k == "xmlns")
                                .map(|(_, v)| v.as_ref())
                                .unwrap_or_default();
                            let payload = format!(
                                "<devices xmlns=\"{}\">{}</devices>",
                                escape(ns),
                                serialize_node(device)?
                            );
                            let schema = core.schema_server();
                            let normalized =
                                normalize_config_defaults(&payload, &schema, default_operation)?;
                            let edition = decoder_edition_xml(
                                &schema,
                                normalized.as_bytes(),
                                &DecodingOptions::default(),
                            )
                            .map_err(|e| NorthError::Data(Box::new(e)))?;
                            modifications.push(NorthboundModification {
                                device: None,
                                target: ModificationTarget::Edition(edition),
                            });
                            continue;
                        }
                        let name = device
                            .children
                            .iter()
                            .find(|e| e.name == "name")
                            .map(|e| e.text.trim())
                            .ok_or_else(|| {
                                protocol(
                                    ErrorLabel::MissingElement,
                                    "missing device name",
                                    None,
                                    vec![],
                                )
                            })?;
                        let cfg = device.children.iter().find(|e| e.name == "config");
                        let Some(cfg) = cfg else {
                            if device.children.iter().any(|e| e.name == "device-type") {
                                let _id = nos_store::engine::DeviceId::new(name).map_err(|_| {
                                    protocol(
                                        ErrorLabel::InvalidValue,
                                        "invalid device name",
                                        None,
                                        vec![],
                                    )
                                })?;
                                let target_path = DataPath::from_steps(vec![
                                    nos_data::path::Step::simple(Some("tailf-ncs"), "devices"),
                                    nos_data::path::Step::new_value(
                                        Some("tailf-ncs"),
                                        "device",
                                        nos_data::path::Predicate::Keys(vec![(
                                            "name".to_owned(),
                                            name.to_owned(),
                                        )]),
                                    ),
                                ]);
                                let server_target =
                                    crate::tls::NorthboundTarget::Server(target_path);
                                core.authorize(
                                    identity,
                                    crate::tls::AccessAction::Write,
                                    &server_target,
                                )
                                .map_err(|_| access_denial())?;
                                let mut payload = wrap_devices_inventory_edit(
                                    devices_node.as_ref(),
                                    &attributs_config,
                                    device,
                                )?;
                                let schema = core.schema_server();
                                if let Some(raw) = extract_xml_ned_id(device) {
                                    let known = core.list_ned_ids().await.unwrap_or_default();
                                    payload =
                                        qualify_local_ned_id_xml(&payload, &raw, &known, &schema);
                                }
                                let normalized = normalize_config_defaults(
                                    &payload,
                                    &schema,
                                    default_operation,
                                )?;
                                let edition = match decoder_edition_xml(
                                    &schema,
                                    normalized.as_bytes(),
                                    &DecodingOptions {
                                        attribute_default: true,
                                        ..DecodingOptions::default()
                                    },
                                ) {
                                    Ok(edition) => edition,
                                    Err(err) => {
                                        if let Some(raw_ned) = extract_xml_ned_id(device) {
                                            let known =
                                                core.list_ned_ids().await.unwrap_or_default();
                                            let choices = if known.is_empty() {
                                                "none".to_owned()
                                            } else {
                                                known.join(", ")
                                            };
                                            return Err(protocol(
                                                ErrorLabel::InvalidValue,
                                                &format!(
                                                    "unknown ned-id '{raw_ned}'; known loaded NETCONF ned-ids: {choices}"
                                                ),
                                                None,
                                                vec![],
                                            ));
                                        }
                                        return Err(NorthError::Data(Box::new(err)));
                                    }
                                };
                                modifications.push(NorthboundModification {
                                    device: None,
                                    target: ModificationTarget::Edition(edition),
                                });
                                continue;
                            }
                            return Err(protocol(
                                ErrorLabel::MissingElement,
                                "missing device configuration",
                                None,
                                vec![],
                            ));
                        };
                        let id = nos_store::engine::DeviceId::new(name).map_err(|_| {
                            protocol(
                                ErrorLabel::InvalidValue,
                                "invalid device name",
                                None,
                                vec![],
                            )
                        })?;
                        let device_target = crate::tls::NorthboundTarget::Device {
                            id: id.clone(),
                            path: DataPath::root(),
                        };
                        let schema = match core.schema_device(&id).await {
                            Ok(schema) => schema,
                            Err(err) => {
                                core.authorize(
                                    identity,
                                    crate::tls::AccessAction::Write,
                                    &device_target,
                                )
                                .map_err(|_| access_denial())?;
                                return Err(err);
                            }
                        };
                        if default_operation == "none"
                            && !cfg.children.iter().any(contains_operation)
                        {
                            let tree = core
                                .read_config(
                                    identity,
                                    *target,
                                    &device_target,
                                    crate::tls::ReadVersion::Current,
                                )
                                .await?;
                            if !tree.as_ref().is_some_and(|tree| {
                                cfg.children
                                    .iter()
                                    .all(|n| existing_config_path(n, "", &schema, tree))
                            }) {
                                return Err(protocol(
                                    ErrorLabel::DataMissing,
                                    "an ancestor of the device edit is missing",
                                    None,
                                    vec![],
                                ));
                            }
                            continue;
                        }
                        let payload = normalize_config_defaults(
                            &config_inner(cfg, config.0.len())?,
                            &schema,
                            default_operation,
                        )?;
                        let ed = decoder_edition_xml(
                            &schema,
                            payload.as_bytes(),
                            &DecodingOptions {
                                attribute_default: true,
                                ..DecodingOptions::default()
                            },
                        )
                        .map_err(|e| NorthError::Data(Box::new(e)))?;
                        modifications.push(NorthboundModification {
                            device: Some(id),
                            target: ModificationTarget::Edition(ed),
                        });
                    }
                }
                if !server_roots.is_empty() {
                    let schema = core.schema_server();
                    let server_xml = if devices_roots.is_empty() {
                        config.0.clone()
                    } else {
                        let mut rendered = String::new();
                        for node in &server_roots {
                            rendered.push_str(&serialize_node_rpc_bound(node, config.0.len())?);
                        }
                        rendered
                    };
                    let mut skip_server_edit = false;
                    if default_operation == "none" {
                        let _ = normalize_config_defaults(&server_xml, &schema, "none")?;
                        let wrapped_server =
                            format!("<netconf-config>{server_xml}</netconf-config>");
                        let (_, _, parsed_server_roots, _) = read_xml(wrapped_server.as_bytes())?;
                        if !parsed_server_roots.iter().any(contains_operation) {
                            let northbound = crate::tls::NorthboundTarget::Server(
                                nos_data::path::DataPath::root(),
                            );
                            let tree = core
                                .read_config(
                                    identity,
                                    *target,
                                    &northbound,
                                    crate::tls::ReadVersion::Current,
                                )
                                .await?;
                            let present = tree.as_ref().is_some_and(|tree| {
                                parsed_server_roots
                                    .iter()
                                    .all(|n| existing_config_path(n, "", &schema, tree))
                            });
                            if !present {
                                return Err(protocol(
                                    ErrorLabel::DataMissing,
                                    "an ancestor of the edit is missing",
                                    None,
                                    vec![],
                                ));
                            }
                            skip_server_edit = true;
                        }
                    }
                    if !skip_server_edit {
                        let payload =
                            normalize_config_defaults(&server_xml, &schema, default_operation)?;
                        let ed = decoder_edition_xml(
                            &schema,
                            payload.as_bytes(),
                            &DecodingOptions {
                                attribute_default: true,
                                ..DecodingOptions::default()
                            },
                        )
                        .map_err(|e| NorthError::Data(Box::new(e)))?;
                        let modification_target = ModificationTarget::Edition(ed);
                        modifications.push(NorthboundModification {
                            device: None,
                            target: modification_target,
                        });
                    }
                }
                if modifications.is_empty() {
                    return Ok("<ok/>".into());
                }
                authorize_netconf_modifications(core.as_ref(), identity, *target, &modifications)
                    .await?;
                if test_option == "test-only" {
                    let _ = core.prepare_plan(identity, modifications).await?;
                    return Ok("<ok/>".into());
                }
                if *target == Datastore::Candidate {
                    core.modify_candidate(identity, modifications).await?;
                } else {
                    let plan = core.prepare_plan(identity, modifications).await?;
                    let mut opt = NorthCommitOptions::new_items("netconf edit-config");
                    opt.without_effect = false;
                    core.apply_plan(identity, &plan, &opt).await?;
                }
                Ok("<ok/>".into())
            }
            OperationNetconf::Commit {
                confirmed,
                timeout_seconds,
                persist,
                persist_id,
                commit_queue,
            } => {
                let confirmation = if !confirmed {
                    core.confirmation_state().await?
                } else {
                    None
                };
                if let Some(state) = confirmation {
                    let authorized = match state.persist.as_deref() {
                        Some(persist) => persist_id.as_deref() == Some(persist),
                        None => persist_id.is_none() && state.user == identity.name,
                    };
                    if !authorized {
                        return Err(protocol(
                            ErrorLabel::InvalidValue,
                            "incorrect confirmation identifiers",
                            None,
                            vec![],
                        ));
                    }
                    let plan = core.prepare_candidate_plan(identity).await?;
                    core.apply_plan(
                        identity,
                        &plan,
                        &NorthCommitOptions {
                            commit_queue: commit_queue.clone(),
                            ..NorthCommitOptions::new_items("netconf commit")
                        },
                    )
                    .await?;
                    core.confirm(identity, persist_id.as_deref()).await?;
                    return Ok("<ok/>".into());
                }
                if !confirmed && persist_id.is_some() {
                    return Err(protocol(
                        ErrorLabel::InvalidValue,
                        "persist-id without a pending confirmed commit",
                        None,
                        vec![],
                    ));
                }
                let plan = core.prepare_candidate_plan(identity).await?;
                let mut opt = NorthCommitOptions::new_items("netconf commit");
                if *confirmed {
                    opt.confirmed = Some(crate::tls::ConfirmedNorthbound {
                        timeout: std::time::Duration::from_secs(u64::from(*timeout_seconds)),
                        persist: persist.clone(),
                    });
                }
                opt.commit_queue = commit_queue.clone();
                core.apply_plan(identity, &plan, &opt).await?;
                Ok("<ok/>".into())
            }
            OperationNetconf::DiscardChanges => {
                core.cancel_candidate(identity).await?;
                Ok("<ok/>".into())
            }
            OperationNetconf::Validate(store) => {
                match store {
                    Store::Datastore(ds) => core.validate(identity, *ds).await?,
                    Store::Config(xml) => {
                        let schema = core.schema_server();
                        let edition = decoder_edition_xml(
                            &schema,
                            xml.0.as_bytes(),
                            &DecodingOptions {
                                attribute_default: true,
                                ..DecodingOptions::default()
                            },
                        )
                        .map_err(|e| NorthError::Data(Box::new(e)))?;
                        let modification = NorthboundModification {
                            device: None,
                            target: ModificationTarget::Edition(edition),
                        };
                        let _ = core.prepare_plan(identity, vec![modification]).await?;
                    }
                }
                Ok("<ok/>".into())
            }
            OperationNetconf::DeleteConfig => Err(protocol(
                ErrorLabel::OperationNotSupported,
                "delete-config is not supported",
                None,
                vec![],
            )),
            OperationNetconf::CopyConfig { target, source } => {
                if target == source {
                    return Err(protocol(
                        ErrorLabel::InvalidValue,
                        "source and target identical",
                        None,
                        vec![],
                    ));
                }
                let (Store::Datastore(source), Store::Datastore(target)) = (source, target) else {
                    return Err(protocol(
                        ErrorLabel::OperationNotSupported,
                        "copy-config with inline config not supported",
                        None,
                        vec![],
                    ));
                };
                let northbound_target =
                    crate::tls::NorthboundTarget::Server(nos_data::path::DataPath::root());
                core.authorize(identity, crate::tls::AccessAction::Read, &northbound_target)
                    .map_err(|_| access_denial())?;
                let tree = core
                    .read_config_for_write(
                        identity,
                        *source,
                        &northbound_target,
                        crate::tls::ReadVersion::Current,
                    )
                    .await?
                    .ok_or_else(|| {
                        protocol(
                            ErrorLabel::DataMissing,
                            "source configuration missing",
                            None,
                            vec![],
                        )
                    })?;
                let target_before = core
                    .read_config_for_write(
                        identity,
                        *target,
                        &northbound_target,
                        crate::tls::ReadVersion::Current,
                    )
                    .await?
                    .unwrap_or_else(|| nos_data::tree::DataTree::new(tree.schema().clone()));
                authorize_netconf_copy(core.as_ref(), identity, &target_before, &tree)?;
                let modification = NorthboundModification {
                    device: None,
                    target: ModificationTarget::Wanted(tree),
                };
                if *target == Datastore::Candidate {
                    core.modify_candidate(identity, vec![modification]).await?;
                } else {
                    let plan = core.prepare_plan(identity, vec![modification]).await?;
                    core.apply_plan(
                        identity,
                        &plan,
                        &NorthCommitOptions::new_items("netconf copy-config"),
                    )
                    .await?;
                }
                Ok("<ok/>".into())
            }
            OperationNetconf::CancelCommit { persist_id } => {
                if persist_id.is_none()
                    && let Some(state) = core.confirmation_state().await?
                {
                    if state.persist.is_some() {
                        return Err(protocol(
                            ErrorLabel::InvalidValue,
                            "persist-id required to cancel a persistent confirmed commit",
                            None,
                            vec![],
                        ));
                    }
                    if state.user != identity.name {
                        return Err(NorthError::Protocol {
                            error_type: ErrorType::Application,
                            label: ErrorLabel::OperationFailed,
                            path: None,
                            message: "only the session of the confirmed commit can cancel it"
                                .to_owned(),
                            app_tag: None,
                            info: Vec::new(),
                        });
                    }
                }
                core.cancel_confirmation(identity, persist_id.as_deref())
                    .await?;
                Ok("<ok/>".into())
            }
            OperationNetconf::CloseSession => Ok("<ok/>".into()),
            OperationNetconf::KillSession(id) => {
                let owner = self
                    .context
                    .sessions
                    .list_entries()
                    .into_iter()
                    .find(|entry| entry.id == *id)
                    .map(|entry| entry.identity.name);
                if let Some(owner) = owner {
                    core.authorize_session_close(identity, &owner)
                        .map_err(|_| access_denial())?;
                }
                self.context.sessions.request_close(*id, identity)?;
                Ok("<ok/>".into())
            }
            OperationNetconf::GetSchema {
                identifier,
                version,
                format,
            } => {
                if format.as_deref().is_some_and(|f| f != "yang") {
                    return Err(protocol(
                        ErrorLabel::InvalidValue,
                        "invalid schema format",
                        None,
                        vec![],
                    ));
                }
                let served_here = identifier == lsa::MODULE
                    && version.as_deref().is_none_or(|v| v == lsa::REVISION);
                let yang = if served_here {
                    lsa::YANG.to_owned()
                } else {
                    core.source_module(identifier, version.as_deref()).await?
                };
                Ok(format!(
                    "<data xmlns=\"urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring\">{}</data>",
                    escape(&yang)
                ))
            }
            OperationNetconf::Yang { xml } => self.execute_yang(identity, xml).await,
        }
    }

    /// RPC defined by a YANG module: only the `nos-lsa` module is served here.
    async fn execute_yang(
        &self,
        identity: &crate::tls::Identity,
        xml: &XmlText,
    ) -> Result<String, NorthError> {
        let (name, attrs, children, _) = read_xml(xml.0.as_bytes())?;
        let in_module = attrs.iter().any(|(key, value)| {
            (key == "xmlns" || key.starts_with("xmlns:")) && value.as_ref() == lsa::NAMESPACE
        });
        let fields: Vec<(String, String)> = children
            .iter()
            .map(|child| (child.name.clone(), child.text.clone()))
            .collect();
        let parsed = if in_module {
            lsa::parse(&name, &fields)?
        } else {
            None
        };
        let Some(rpc) = parsed else {
            if let Some(reply) = self
                .try_execute_server_yang_rpc(identity, &name, &attrs, &children)
                .await?
            {
                return Ok(reply);
            }
            return Err(protocol(
                ErrorLabel::OperationNotSupported,
                "YANG RPC not supported",
                None,
                vec![],
            ));
        };
        let core = &self.context.core;
        let rpc_target = DataPath::parse(&format!("/{}:{name}", lsa::MODULE))
            .map(crate::tls::NorthboundTarget::Server)
            .unwrap_or_else(|_| {
                crate::tls::NorthboundTarget::Server(nos_data::path::DataPath::root())
            });
        core.authorize(identity, crate::tls::AccessAction::Execution, &rpc_target)
            .map_err(|_| access_denial())?;
        match &rpc {
            lsa::LsaRpc::DevicesAction { action, devices } => {
                if devices.is_empty() {
                    let inv = core.list_devices().await?;
                    if inv.is_empty() {
                        let root =
                            crate::tls::NorthboundTarget::Server(nos_data::path::DataPath::root());
                        core.authorize(identity, action.access(), &root)
                            .map_err(|_| access_denial())?;
                    } else if !inv.iter().any(|id| {
                        let dev_target = crate::tls::NorthboundTarget::Device {
                            id: id.clone(),
                            path: DataPath::root(),
                        };
                        core.authorize(identity, action.access(), &dev_target)
                            .is_ok()
                    }) {
                        return Err(access_denial());
                    }
                } else {
                    for raw_dev in devices {
                        if let Ok(id) = nos_store::engine::DeviceId::new(raw_dev) {
                            let dev_target = crate::tls::NorthboundTarget::Device {
                                id,
                                path: DataPath::root(),
                            };
                            core.authorize(identity, action.access(), &dev_target)
                                .map_err(|_| access_denial())?;
                        }
                    }
                }
            }
            lsa::LsaRpc::QueueItemStatus(_) => {
                let root = crate::tls::NorthboundTarget::Server(nos_data::path::DataPath::root());
                core.authorize(identity, crate::tls::AccessAction::Read, &root)
                    .map_err(|_| access_denial())?;
            }
            lsa::LsaRpc::QueueItemRollback(_) => {
                let root = crate::tls::NorthboundTarget::Server(nos_data::path::DataPath::root());
                core.authorize(identity, crate::tls::AccessAction::Write, &root)
                    .map_err(|_| access_denial())?;
            }
            lsa::LsaRpc::CommitQueued(_) => {
                let root = crate::tls::NorthboundTarget::Server(nos_data::path::DataPath::root());
                core.authorize_may_write(identity, &root)
                    .map_err(|_| access_denial())?;
            }
        }
        lsa::execute(core.as_ref(), identity, rpc).await
    }

    async fn try_execute_server_yang_rpc(
        &self,
        identity: &crate::tls::Identity,
        name: &str,
        attrs: &[(String, std::sync::Arc<str>)],
        children: &[NodeXml],
    ) -> Result<Option<String>, NorthError> {
        use nos_data::codec_json::{NodeOperation, OperationDirection, OperationTree};
        use nos_yang::schema::NodeKind;

        let Some(ns) = attrs
            .iter()
            .find(|(k, _)| k == "xmlns")
            .map(|(_, v)| v.as_ref())
        else {
            return Ok(None);
        };
        let core = &self.context.core;
        let schema = core.schema_server();
        let Some(module) = schema.module_by_namespace(ns) else {
            return Ok(None);
        };
        let op_path_str = format!("/{}:{name}", module.name);
        let Ok(op_path) = DataPath::parse(&op_path_str) else {
            return Ok(None);
        };
        let Ok(rpc_node) = schema.node(&op_path_str) else {
            return Ok(None);
        };
        if rpc_node.kind() != NodeKind::Rpc {
            return Ok(None);
        }

        let mut input_nodes = Vec::new();
        if let Some(input_schema) = rpc_node
            .children()
            .into_iter()
            .find(|c| c.kind() == NodeKind::Entry)
        {
            for child in children {
                let Some(field_schema) = input_schema
                    .children_data()
                    .into_iter()
                    .find(|c| c.name() == child.name)
                else {
                    return Err(protocol(
                        ErrorLabel::UnknownElement,
                        &format!("unknown input leaf '{}'", child.name),
                        None,
                        vec![],
                    ));
                };
                let val = nos_data::value::DataValue::from_lexical(field_schema, child.text.trim())
                    .map_err(|e| NorthError::Data(Box::new(e)))?;
                match field_schema.kind() {
                    NodeKind::Leaf => input_nodes.push(NodeOperation::Leaf {
                        node: field_schema.id(),
                        value: val,
                    }),
                    NodeKind::LeavesList => input_nodes.push(NodeOperation::ListLeaf {
                        node: field_schema.id(),
                        value: val,
                    }),
                    _ => {}
                }
            }
        }

        let op_tree = OperationTree {
            schema: Arc::clone(&schema),
            operation: op_path,
            direction: OperationDirection::Entry,
            nodes: input_nodes,
        };
        match core.execute_operation(identity, None, op_tree).await {
            Ok(None) => Ok(Some("<ok/>".to_owned())),
            Ok(Some(output_tree)) => {
                let mut xml = String::new();
                for node in &output_tree.nodes {
                    if let NodeOperation::Leaf { node: id, value }
                    | NodeOperation::ListLeaf { node: id, value } = node
                        && let Some(leaf_schema) = output_tree.schema.node_by_id(*id)
                    {
                        let leaf_name = leaf_schema.name();
                        let text = escape(&value.canonical_form());
                        xml.push_str(&format!(
                            "<{leaf_name} xmlns=\"{}\">{text}</{leaf_name}>",
                            escape(ns)
                        ));
                    }
                }
                if xml.is_empty() {
                    Ok(Some("<ok/>".to_owned()))
                } else {
                    Ok(Some(xml))
                }
            }
            Err(NorthError::Protocol {
                label: ErrorLabel::OperationNotSupported,
                ..
            }) => Ok(None),
            Err(other) => Err(other),
        }
    }

    fn monitoring_response(&self, identity: &crate::tls::Identity, filter: &str) -> String {
        let core = &self.context.core;
        let can_read = |sub: &str| -> bool {
            DataPath::parse(sub)
                .map(crate::tls::NorthboundTarget::Server)
                .is_ok_and(|t| {
                    core.authorize(identity, crate::tls::AccessAction::Read, &t)
                        .is_ok()
                })
        };
        let ns = "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring";
        let root_without_selection = filter.trim().is_empty()
            || (filter.contains("<netconf-state")
                && !filter.contains("<sessions")
                && !filter.contains("<capabilities")
                && !filter.contains("<schemas")
                && !filter.contains("<get-schema"));
        if root_without_selection {
            let mut inner = String::new();
            if can_read("/ietf-netconf-monitoring:netconf-state/capabilities") {
                let caps = capabilities_announced("0")
                    .into_iter()
                    .map(|c| format!("<capability>{}</capability>", escape(&c)))
                    .collect::<String>();
                inner.push_str(&format!("<capabilities>{caps}</capabilities>"));
            }
            if can_read("/ietf-netconf-monitoring:netconf-state/schemas") {
                let mut schemas = self.listed_schemas();
                for (name, rev) in [
                    ("ietf-netconf-monitoring", "2010-10-04"),
                    ("ietf-netconf-with-defaults", "2011-06-01"),
                ] {
                    if !schemas.contains(&format!("<identifier>{name}</identifier>")) {
                        schemas.push_str(&format!("<schema><identifier>{name}</identifier><version>{rev}</version><format>yang</format><namespace>urn:ietf:params:xml:ns:yang:{name}</namespace><location>NETCONF</location></schema>"));
                    }
                }
                inner.push_str(&format!("<schemas>{schemas}</schemas>"));
            }
            if can_read("/ietf-netconf-monitoring:netconf-state/sessions") {
                let sessions=self.context.sessions.list_entries().into_iter().map(|s|format!("<session><session-id>{}</session-id><username>{}</username><source-host>{}</source-host><in-rpcs>{}</in-rpcs><in-bad-rpcs>{}</in-bad-rpcs></session>",s.id,escape(&s.identity.name),s.identity.address,s.rpc_received,s.rpc_in_error)).collect::<String>();
                inner.push_str(&format!("<sessions>{sessions}</sessions>"));
            }
            return format!("<data><netconf-state xmlns=\"{ns}\">{inner}</netconf-state></data>");
        }
        if filter.contains("<sessions") {
            let sessions=self.context.sessions.list_entries().into_iter().map(|s|format!("<session><session-id>{}</session-id><username>{}</username><source-host>{}</source-host><in-rpcs>{}</in-rpcs><in-bad-rpcs>{}</in-bad-rpcs></session>",s.id,escape(&s.identity.name),s.identity.address,s.rpc_received,s.rpc_in_error)).collect::<String>();
            return format!(
                "<data><netconf-state xmlns=\"{ns}\"><sessions>{sessions}</sessions></netconf-state></data>"
            );
        }
        if filter.contains("<capabilities") {
            let caps = capabilities_announced("0")
                .into_iter()
                .map(|c| format!("<capability>{}</capability>", escape(&c)))
                .collect::<String>();
            return format!(
                "<data><netconf-state xmlns=\"{ns}\"><capabilities>{caps}</capabilities></netconf-state></data>"
            );
        }
        if filter.contains("<schemas") {
            let mut schemas = self.listed_schemas();
            for (name, rev) in [
                ("ietf-netconf-monitoring", "2010-10-04"),
                ("ietf-netconf-with-defaults", "2011-06-01"),
            ] {
                if !schemas.contains(&format!("<identifier>{name}</identifier>")) {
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

fn collect_netconf_subtree_checks(
    view: nos_data::tree::NodeView<'_>,
    access: crate::nacm::AccessType,
    out: &mut Vec<(DataPath, crate::nacm::AccessType)>,
) {
    let children = view.children();
    let is_enclosing_np_container = matches!(
        view.schema().kind(),
        nos_yang::schema::NodeKind::Container { presence: false }
    ) && !children.is_empty();
    if !is_enclosing_np_container && !view.schema().is_key() {
        out.push((view.path().clone(), access));
    }
    for child in children {
        collect_netconf_subtree_checks(child, access, out);
    }
}

fn collect_edition_node_checks(
    schema: &nos_yang::context::YangContext,
    base_tree: Option<&nos_data::tree::DataTree>,
    _parent: &DataPath,
    node: &nos_data::merge::NodeEdition,
    out: &mut Vec<(DataPath, crate::nacm::AccessType)>,
) {
    let Ok((_, node_schema)) = node.path.resolve(schema) else {
        return;
    };
    let path = &node.path;
    let non_key_children: Vec<_> = node
        .children
        .iter()
        .filter(|child| child.path.resolve(schema).is_ok_and(|(_, cs)| !cs.is_key()))
        .collect();
    let is_enclosing_np_container = matches!(
        node_schema.kind(),
        nos_yang::schema::NodeKind::Container { presence: false }
    ) && !non_key_children.is_empty()
        && node.operation.is_none();
    if !node_schema.is_key()
        && !is_enclosing_np_container
        && (node.operation.is_some() || node.value.is_some() || non_key_children.is_empty())
    {
        let existed = base_tree.is_some_and(|t| t.obtain(path).is_some());
        let access = match node.operation {
            Some(nos_data::merge::OperationKind::Creation) => crate::nacm::AccessType::Create,
            Some(
                nos_data::merge::OperationKind::Erasure | nos_data::merge::OperationKind::Removal,
            ) => crate::nacm::AccessType::Delete,
            Some(
                nos_data::merge::OperationKind::Replacement | nos_data::merge::OperationKind::Merge,
            )
            | None => {
                if existed {
                    crate::nacm::AccessType::Update
                } else {
                    crate::nacm::AccessType::Create
                }
            }
        };
        out.push((path.clone(), access));
    }
    for child in non_key_children {
        collect_edition_node_checks(schema, base_tree, path, child, out);
    }
}

async fn authorize_netconf_modifications(
    core: &dyn crate::tls::Core,
    identity: &crate::tls::Identity,
    datastore: Datastore,
    modifications: &[NorthboundModification],
) -> Result<(), NorthError> {
    for modification in modifications {
        let base_target = match &modification.device {
            Some(id) => crate::tls::NorthboundTarget::Device {
                id: id.clone(),
                path: DataPath::root(),
            },
            None => crate::tls::NorthboundTarget::Server(DataPath::root()),
        };
        // The base only refines the checks (create vs update, diff of a `Wanted` tree): when it
        // cannot be read (unknown device, projection outside the served schema), the explicit
        // edit paths are still authorized and the core reports the real error afterwards.
        let base_tree = core
            .read_config_for_write(
                identity,
                datastore,
                &base_target,
                crate::tls::ReadVersion::Current,
            )
            .await
            .ok()
            .flatten();
        match &modification.target {
            ModificationTarget::Edition(ed) => {
                let mut checks = Vec::new();
                for root in &ed.roots {
                    collect_edition_node_checks(
                        &ed.schema,
                        base_tree.as_ref(),
                        &DataPath::root(),
                        root,
                        &mut checks,
                    );
                }
                if checks.is_empty() {
                    checks.push((DataPath::root(), crate::nacm::AccessType::Update));
                }
                for (path, access) in checks {
                    let target = match &modification.device {
                        Some(id) => crate::tls::NorthboundTarget::Device {
                            id: id.clone(),
                            path,
                        },
                        None => crate::tls::NorthboundTarget::Server(path),
                    };
                    core.authorize_crud(identity, access, &target, Some(&ed.schema))
                        .map_err(|_| access_denial())?;
                }
                if let Some(prior) = base_tree {
                    let mut after = prior.clone();
                    if nos_data::merge::apply_edition(
                        &mut after,
                        ed,
                        nos_data::merge::DefaultOperation::Merge,
                    )
                    .is_ok()
                        && let Ok(diff) = nos_data::diff::diff(&prior, &after)
                    {
                        let mut diff_checks = Vec::new();
                        for change in diff.changes() {
                            match &change.kind {
                                nos_data::diff::ChangeKind::Created { content, .. } => {
                                    collect_netconf_subtree_checks(
                                        content.view(),
                                        crate::nacm::AccessType::Create,
                                        &mut diff_checks,
                                    );
                                }
                                nos_data::diff::ChangeKind::Deleted { old, .. } => {
                                    collect_netconf_subtree_checks(
                                        old.view(),
                                        crate::nacm::AccessType::Delete,
                                        &mut diff_checks,
                                    );
                                }
                                nos_data::diff::ChangeKind::ModifiedValue { .. }
                                | nos_data::diff::ChangeKind::Moved { .. } => {
                                    diff_checks.push((
                                        change.path.clone(),
                                        crate::nacm::AccessType::Update,
                                    ));
                                }
                            }
                        }
                        for (path, access) in diff_checks {
                            let target = match &modification.device {
                                Some(id) => crate::tls::NorthboundTarget::Device {
                                    id: id.clone(),
                                    path,
                                },
                                None => crate::tls::NorthboundTarget::Server(path),
                            };
                            core.authorize_crud(identity, access, &target, Some(&ed.schema))
                                .map_err(|_| access_denial())?;
                        }
                    }
                }
            }
            ModificationTarget::Wanted(wanted) => {
                let prior = base_tree
                    .unwrap_or_else(|| nos_data::tree::DataTree::new(wanted.schema().clone()));
                authorize_netconf_copy_target(
                    core,
                    identity,
                    modification.device.as_ref(),
                    &prior,
                    wanted,
                )?;
            }
        }
    }
    Ok(())
}

fn authorize_netconf_copy(
    core: &dyn crate::tls::Core,
    identity: &crate::tls::Identity,
    before: &nos_data::tree::DataTree,
    after: &nos_data::tree::DataTree,
) -> Result<(), NorthError> {
    authorize_netconf_copy_target(core, identity, None, before, after)
}

fn authorize_netconf_copy_target(
    core: &dyn crate::tls::Core,
    identity: &crate::tls::Identity,
    device: Option<&nos_store::engine::DeviceId>,
    before: &nos_data::tree::DataTree,
    after: &nos_data::tree::DataTree,
) -> Result<(), NorthError> {
    let diff = nos_data::diff::diff(before, after).map_err(|e| NorthError::Data(Box::new(e)))?;
    let mut checks = Vec::new();
    for change in diff.changes() {
        match &change.kind {
            nos_data::diff::ChangeKind::Created { content, .. } => {
                collect_netconf_subtree_checks(
                    content.view(),
                    crate::nacm::AccessType::Create,
                    &mut checks,
                );
            }
            nos_data::diff::ChangeKind::Deleted { old, .. } => {
                collect_netconf_subtree_checks(
                    old.view(),
                    crate::nacm::AccessType::Delete,
                    &mut checks,
                );
            }
            nos_data::diff::ChangeKind::ModifiedValue { .. }
            | nos_data::diff::ChangeKind::Moved { .. } => {
                checks.push((change.path.clone(), crate::nacm::AccessType::Update));
            }
        }
    }
    if checks.is_empty() {
        let root = match device {
            Some(id) => crate::tls::NorthboundTarget::Device {
                id: id.clone(),
                path: DataPath::root(),
            },
            None => crate::tls::NorthboundTarget::Server(DataPath::root()),
        };
        return core
            .authorize(identity, crate::tls::AccessAction::Write, &root)
            .map_err(|_| access_denial());
    }
    for (path, access) in checks {
        let target = match device {
            Some(id) => crate::tls::NorthboundTarget::Device {
                id: id.clone(),
                path,
            },
            None => crate::tls::NorthboundTarget::Server(path),
        };
        core.authorize_crud(identity, access, &target, Some(after.schema()))
            .map_err(|_| access_denial())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn error_response_without_label_carries_the_readable_message() {
        let attributes = vec![("message-id".to_owned(), "1".to_owned())];
        let error = NorthError::Usage {
            message: "device r1: refused\nthe change".to_owned(),
        };
        let xml = error_response(&attributes, &error);
        assert!(
            xml.contains("<error-tag>operation-failed</error-tag>"),
            "{xml}"
        );
        assert!(
            xml.contains("<error-message>device r1: refused the change</error-message>"),
            "{xml}"
        );
        // The text is bounded.
        let long = NorthError::Usage {
            message: "x".repeat(10_000),
        };
        let xml = error_response(&attributes, &long);
        assert!(xml.len() < 2_000, "{}", xml.len());
        // An empty text keeps the generic message.
        let empty = NorthError::Usage {
            message: String::new(),
        };
        assert!(error_response(&attributes, &empty).contains("NETCONF operation failed"));
    }

    use std::net::IpAddr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::tls::{
        Authenticator, Core, FutureCore, Identity, Listener, ListenerLimits, Method, NorthPlan,
    };
    use nos_data::path::DataPath;
    use nos_data::tree::DataTree;
    use nos_store::engine::Timestamp;
    use nos_yang::context::{ContextBuilder, FormatSource};

    #[test]
    fn read_xml_decodes_xml_references() {
        let (_, _, roots, _) =
            read_xml(b"<top><description>R&amp;D &lt;centre&gt; &#35;</description></top>")
                .expect("XML correct");
        assert_eq!(roots[0].text, "R&D <centre> #");
    }

    #[test]
    fn read_xml_resolves_redeclared_prefix_from_nearest_ancestor() {
        let (_, _, roots, _) =
            read_xml(br#"<a xmlns:p="X"><b xmlns:p="Y"><p:c/></b></a>"#).expect("XML correct");
        assert_eq!(roots[0].children[0].ns.as_ref(), "Y");
    }

    #[test]
    fn read_xml_keeps_linear_cost_with_many_namespace_names() {
        let mut xml = String::from("<rpc");
        for index in 0..15_000 {
            xml.push_str(&format!(" xmlns:p{index}=\"urn:p{index}\""));
        }
        xml.push('>');
        for _ in 0..100_000 {
            xml.push_str("<a/>");
        }
        xml.push_str("</rpc>");
        let start = std::time::Instant::now();
        let (_, _, roots, _) = read_xml(xml.as_bytes()).expect("XML correct");
        let duration = start.elapsed();
        println!("XML read 15,000 prefixes + 100,000 children: {duration:?}");
        assert_eq!(roots.len(), 100_000);
        assert!(
            duration < std::time::Duration::from_secs(20),
            "read too slow: {duration:?}"
        );
    }

    #[tokio::test]
    async fn rpc_edit_config_limits_inherited_declarations_to_used_prefixes() {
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
        assert!(rpc.len() < 16 * 1024 * 1024, "request beyond load limit");

        let start = std::time::Instant::now();
        let response = ops.process_rpc(rpc.as_bytes(), &session).await;
        let duration = start.elapsed();
        println!("process_rpc 15,000 prefixes + 20,000 roots: {duration:?}");
        println!("reply size process_rpc: {} octets", response.xml.len());
        assert!(duration < std::time::Duration::from_secs(30));
        assert!(response.xml.windows(10).any(|part| part == b"<rpc-reply"));
        assert!(response.xml.len() < 1024 * 1024);
    }

    #[tokio::test]
    async fn rpc_edit_config_thousand_interfaces_does_not_exceed_output_cap() {
        let (ops, session) = operations_rpc_test_with_capture();
        let mut rpc = String::from(
            r#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" xmlns:x="urn:base" message-id="1"><edit-config><target><candidate/></target><config xmlns="urn:test">"#,
        );
        for index in 0..1_000 {
            rpc.push_str(&format!(
                "<item><name>interface-{index:04}</name><type>x:ethernet</type></item>"
            ));
        }
        rpc.push_str("</config></edit-config></rpc>");
        assert!(rpc.len() < 64 * 1024, "realistic request too large");

        let response = ops.process_rpc(rpc.as_bytes(), &session).await;
        let text = String::from_utf8_lossy(&response.xml);
        assert!(
            text.contains("<ok/>") || text.contains("<ok />"),
            "reply: {text}"
        );
        assert!(
            !text.contains("<error-tag>too-big</error-tag>"),
            "reply: {text}"
        );
    }

    #[tokio::test]
    async fn rpc_edit_config_accepts_many_nodes_under_ietf_interfaces_uri() {
        const URI: &str = "urn:ietf:params:xml:ns:yang:ietf-interfaces";
        for count in [1_000, 6_000] {
            let (ops, session) = operations_rpc_test_with_capture();
            let mut rpc = format!(
                r#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="1"><edit-config><target><candidate/></target><config xmlns="{URI}">"#
            );
            for index in 0..count {
                rpc.push_str(&format!("<i><n>if{index}</n></i>"));
            }
            rpc.push_str("</config></edit-config></rpc>");
            if count == 6_000 {
                assert!(rpc.len() >= 105 * 1024 && rpc.len() <= 130 * 1024);
            }
            let start = std::time::Instant::now();
            let response = ops.process_rpc(rpc.as_bytes(), &session).await;
            println!(
                "traiter_rpc {count} nodes under URI ietf-interfaces: {:?}",
                start.elapsed()
            );
            let text = String::from_utf8_lossy(&response.xml);
            assert!(text.contains("<rpc-reply"), "reply: {text}");
            assert!(
                text.contains("<ok") || text.contains("<ok />"),
                "edit-config of {count} interfaces refused: {text}"
            );
        }
    }

    #[tokio::test]
    async fn rpc_process_rpc_bounds_sibling_configs_and_out_of_edit_config() {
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
        let start = std::time::Instant::now();
        let response = ops.process_rpc(direct.as_bytes(), &session).await;
        let direct_duration = start.elapsed();
        println!("process_rpc 100,000 sibling config + 15,000 prefixes: {direct_duration:?}");
        assert!(direct_duration < std::time::Duration::from_secs(30));
        assert!(response.xml.windows(10).any(|part| part == b"<rpc-reply"));

        let mut filter = format!(
            r#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="2"{declarations}><get><filter type="subtree">"#
        );
        for _ in 0..100_000 {
            filter.push_str("<edit-config><config/></edit-config>");
        }
        filter.push_str("</filter></get></rpc>");
        let start = std::time::Instant::now();
        let response = ops.process_rpc(filter.as_bytes(), &session).await;
        let filter_duration = start.elapsed();
        println!(
            "process_rpc 100,000 edit-config under filter + 15,000 prefixes: {filter_duration:?}"
        );
        assert!(filter_duration < std::time::Duration::from_secs(30));
        assert!(response.xml.windows(10).any(|part| part == b"<rpc-reply"));
    }

    #[tokio::test]
    async fn rpc_process_rpc_refuses_quickly_filters_and_inline_config_too_large() {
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
            let start = std::time::Instant::now();
            let response = ops.process_rpc(rpc.as_bytes(), &session).await;
            let duration = start.elapsed();
            println!("process_rpc hostile expansion request: {duration:?}");
            assert!(duration < std::time::Duration::from_secs(30));
            assert!(rpc.len() < 11 * 1024 * 1024);
            assert!(response.xml.windows(10).any(|part| part == b"<rpc-reply"));
            let text = String::from_utf8_lossy(&response.xml);
            assert!(
                text.contains("<error-tag>too-big</error-tag>"),
                "reply: {text}"
            );
        }
    }

    #[test]
    fn config_inner_accepts_thousands_of_tiny_nodes_under_real_uri() {
        const URI: &str = "urn:ietf:params:xml:ns:yang:ietf-interfaces";
        let config = NodeXml {
            name: "config".to_owned(),
            attrs: vec![("xmlns".to_owned(), std::sync::Arc::from(URI))],
            children: (0..6_000)
                .map(|_| NodeXml {
                    name: "a".to_owned(),
                    ns: std::sync::Arc::from(URI),
                    ..NodeXml::default()
                })
                .collect(),
            ..NodeXml::default()
        };
        let xml = config_inner(&config, 6_000 * 4).expect("the configuration stays under 32 MiB");
        assert_eq!(
            xml.matches("<a xmlns=\"urn:ietf:params:xml:ns:yang:ietf-interfaces\"/>")
                .count(),
            6_000
        );
    }

    #[test]
    fn normalize_config_defaults_bounds_roots_sum() {
        // Rework by the orchestrator after the counter-review of the 10th pass: each root was bounded,
        // not their total. Twelve roots whose 1 KiB URI is copied onto 3,000 leaves give ~36 MiB for
        // ~150 KB of input: refusal `too-big` instead of a multi-GB output.
        let uri = format!("urn:test:{}", "x".repeat(1024));
        let schema = ContextBuilder::new()
            .add_module_text(
                "module test { yang-version 1.1; namespace \"urn:test\"; prefix t; container top { leaf a { type string; } } }",
                FormatSource::Yang,
            )
            .and_then(ContextBuilder::compile)
            .unwrap_or_else(|e| panic!("test schema: {e:?}"));
        let root = format!("<top xmlns=\"{uri}\">{}</top>", "<a/>".repeat(3_000));
        let config = root.repeat(12);
        let outcome = normalize_config_defaults(&config, &schema, "merge");
        assert!(
            matches!(&outcome, Err(e) if format!("{e:?}").contains("TooBig")),
            "{:?}",
            outcome.as_ref().map(String::len)
        );
        // Only one root remains accepted.
        assert!(normalize_config_defaults(&root, &schema, "merge").is_ok());
    }

    #[tokio::test]
    async fn rpc_process_rpc_resolves_each_prefix_of_instance_identifier() {
        let schema = Arc::new(
            ContextBuilder::new()
                .add_module_text(
                    "module test { yang-version 1.1; namespace \"urn:test\"; prefix t; container top { leaf ref { type instance-identifier; } list item { key name; leaf name { type string; } } } }",
                    FormatSource::Yang,
                )
                .and_then(ContextBuilder::compile)
                .unwrap_or_else(|e| panic!("test schema: {e:?}")),
        );
        let received_modifications = Arc::new(std::sync::Mutex::new(Vec::new()));
        let core = Arc::new(RpcReadCore {
            schema: Arc::clone(&schema),
            tree: DataTree::new(schema),
            action_denial: None,
            device_denial: false,
            confirmation_running: false,
            confirmations: Arc::new(AtomicUsize::new(0)),
            candidate_preparations: Arc::new(AtomicUsize::new(0)),
            received_modifications: Some(Arc::clone(&received_modifications)),
        });
        let context = Arc::new(crate::tls::ListenersContext::new(
            core,
            Arc::new(AuthRpc),
            ListenerLimits::default(),
        ));
        let ops = OperationsNetconf::new_items(context);
        let identity = Identity::new_value(
            "rpc-test",
            Method::Password,
            IpAddr::from([127, 0, 0, 1]),
            Listener::Netconf,
        )
        .with_session(1);
        let session = InfoSession {
            id: 1,
            identity,
            opened_at: Timestamp(1),
            rpc_received: 0,
            rpc_in_error: 0,
        };
        let rpc = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" xmlns:ex="urn:test" message-id="1"><edit-config><target><candidate/></target><config><top xmlns="urn:test"><ref>/ex:top/ex:item[ex:name='a']</ref></top></config></edit-config></rpc>"#;
        let response = ops.process_rpc(rpc, &session).await;
        let text = String::from_utf8_lossy(&response.xml);
        assert!(text.contains("<ok"), "RPC reply: {text}");
        let received_items = received_modifications.lock().expect("test lock");
        assert_eq!(
            received_items.len(),
            1,
            "the instance-identifier value reached the core"
        );
    }

    fn operations_rpc_test() -> (OperationsNetconf, InfoSession) {
        operations_rpc_test_internal(false)
    }

    fn operations_rpc_test_with_capture() -> (OperationsNetconf, InfoSession) {
        operations_rpc_test_internal(true)
    }

    fn operations_rpc_test_internal(capture: bool) -> (OperationsNetconf, InfoSession) {
        let schema = Arc::new(
            ContextBuilder::new()
                .add_module_text(
                    "module identity-base { yang-version 1.1; namespace \"urn:base\"; prefix b; identity hardware; identity ethernet { base hardware; } }",
                    FormatSource::Yang,
                )
                .and_then(|builder| {
                    builder.add_module_text(
                        "module ietf-interfaces { yang-version 1.1; namespace \"urn:ietf:params:xml:ns:yang:ietf-interfaces\"; prefix if; list i { key n; leaf n { type string; } } }",
                        FormatSource::Yang,
                    )
                })
                .and_then(|builder| {
                    builder.add_module_text(
                        "module test { yang-version 1.1; namespace \"urn:test\"; prefix t; import identity-base { prefix b; } list item { key name; leaf name { type string; } leaf type { type identityref { base b:hardware; } } } }",
                        FormatSource::Yang,
                    )
                })
                .and_then(ContextBuilder::compile)
                .unwrap_or_else(|e| panic!("test schema: {e:?}")),
        );
        let core = Arc::new(RpcReadCore {
            schema: Arc::clone(&schema),
            tree: DataTree::new(schema),
            action_denial: None,
            device_denial: false,
            confirmation_running: false,
            confirmations: Arc::new(AtomicUsize::new(0)),
            candidate_preparations: Arc::new(AtomicUsize::new(0)),
            received_modifications: capture.then(|| Arc::new(std::sync::Mutex::new(Vec::new()))),
        });
        let context = Arc::new(crate::tls::ListenersContext::new(
            core,
            Arc::new(AuthRpc),
            ListenerLimits::default(),
        ));
        let ops = OperationsNetconf::new_items(context);
        let identity = Identity::new_value(
            "rpc-charge",
            Method::Password,
            IpAddr::from([127, 0, 0, 1]),
            Listener::Netconf,
        )
        .with_session(1);
        let session = InfoSession {
            id: 1,
            identity,
            opened_at: Timestamp(1),
            rpc_received: 0,
            rpc_in_error: 0,
        };
        (ops, session)
    }

    #[test]
    fn config_inner_declares_spaces_in_empty_element() {
        let config = NodeXml {
            name: "config".to_owned(),
            attrs: vec![
                ("xmlns".to_owned(), std::sync::Arc::from("urn:test")),
                ("xmlns:nc".to_owned(), std::sync::Arc::from("urn:operation")),
            ],
            children: vec![NodeXml {
                name: "top".to_owned(),
                ns: std::sync::Arc::from("urn:test"),
                attrs: vec![("nc:operation".to_owned(), std::sync::Arc::from("delete"))],
                ..NodeXml::default()
            }],
            ..NodeXml::default()
        };
        let inner = config_inner(&config, 1024).expect("configuration within the limit");
        assert!(
            inner.contains("xmlns=\"urn:test\" nc:operation=\"delete\" xmlns:nc=\"urn:operation\"")
        );
        assert!(!inner.contains("/> xmlns"));
        assert!(read_xml(inner.as_bytes()).is_ok());
    }

    #[test]
    fn serialize_node_limit_does_not_redeclare_inherited_space() {
        let config = NodeXml {
            children: vec![NodeXml {
                name: "interface".to_owned(),
                ns: std::sync::Arc::from("urn:test"),
                children: vec![NodeXml {
                    name: "mtu".to_owned(),
                    ns: std::sync::Arc::from("urn:test"),
                    text: "1".to_owned(),
                    ..NodeXml::default()
                }],
                ..NodeXml::default()
            }],
            ..NodeXml::default()
        };
        let inner = config_inner(&config, 1024).expect("configuration within the limit");
        assert_eq!(
            inner,
            "<interface xmlns=\"urn:test\"><mtu>1</mtu></interface>"
        );

        let without_space = NodeXml {
            children: vec![NodeXml {
                name: "mtu".to_owned(),
                ..NodeXml::default()
            }],
            ..NodeXml::default()
        };
        assert_eq!(
            config_inner(&without_space, 1024).expect("configuration without space"),
            "<mtu/>"
        );
    }

    #[test]
    fn config_inner_sorts_inherited_declarations_by_prefix() {
        let declarations = ["j", "b", "h", "a", "z", "d", "f", "c", "i", "e"]
            .into_iter()
            .map(|path_prefix| {
                (
                    path_prefix.to_owned(),
                    std::sync::Arc::from(format!("urn:{path_prefix}")),
                )
            })
            .collect();
        let config = NodeXml {
            ancestor_declarations: declarations,
            children: vec![NodeXml {
                name: "top".to_owned(),
                ns: std::sync::Arc::from("urn:test"),
                text: "j:item /b:other /h:item /a:item /z:item /d:item /f:item /c:item /i:item /e:item".to_owned(),
                ..NodeXml::default()
            }],
            ..NodeXml::default()
        };
        let inner = config_inner(&config, 1024).expect("configuration within the limit");
        assert!(
            inner.find("xmlns:a").expect("prefix a") < inner.find("xmlns:z").expect("prefix z")
        );
        assert_eq!(inner.matches("xmlns:").count(), 10);
    }

    #[tokio::test]
    async fn rpc_edit_config_transmits_to_core_identityref_prefix_inherited_from_rpc() {
        let schema = Arc::new(
            ContextBuilder::new()
                .add_module_text(
                    "module identity-base { yang-version 1.1; namespace \"urn:base\"; prefix b; identity hardware; identity ethernet { base hardware; } }",
                    FormatSource::Yang,
                )
                .and_then(|builder| {
                    builder.add_module_text(
                        "module test { yang-version 1.1; namespace \"urn:test\"; prefix t; import identity-base { prefix b; } container top { leaf type { type identityref { base b:hardware; } } } }",
                        FormatSource::Yang,
                    )
                })
                .and_then(ContextBuilder::compile)
                .unwrap_or_else(|e| panic!("test schema: {e:?}")),
        );
        let received_modifications = Arc::new(std::sync::Mutex::new(Vec::new()));
        let core = Arc::new(RpcReadCore {
            schema: Arc::clone(&schema),
            tree: DataTree::new(schema),
            action_denial: None,
            device_denial: false,
            confirmation_running: false,
            confirmations: Arc::new(AtomicUsize::new(0)),
            candidate_preparations: Arc::new(AtomicUsize::new(0)),
            received_modifications: Some(Arc::clone(&received_modifications)),
        });
        let context = Arc::new(crate::tls::ListenersContext::new(
            core,
            Arc::new(AuthRpc),
            ListenerLimits::default(),
        ));
        let ops = OperationsNetconf::new_items(context);
        let identity = Identity::new_value(
            "rpc-test",
            Method::Password,
            IpAddr::from([127, 0, 0, 1]),
            Listener::Netconf,
        )
        .with_session(1);
        let session = InfoSession {
            id: 1,
            identity,
            opened_at: Timestamp(1),
            rpc_received: 0,
            rpc_in_error: 0,
        };
        let rpc = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" xmlns:x="urn:base" message-id="1"><edit-config><target><candidate/></target><config><top xmlns="urn:test"><type>x:ethernet</type></top></config></edit-config></rpc>"#;
        let response = ops.process_rpc(rpc, &session).await;
        let text = String::from_utf8_lossy(&response.xml);
        assert!(text.contains("<ok"), "RPC reply: {text}");
        let rpc_redeclare = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" xmlns:x="urn:wrong" message-id="2"><edit-config xmlns:x="urn:base"><target><candidate/></target><config><top xmlns="urn:test"><type>x:ethernet</type></top></config></edit-config></rpc>"#;
        let response = ops.process_rpc(rpc_redeclare, &session).await;
        let text = String::from_utf8_lossy(&response.xml);
        assert!(text.contains("<ok"), "prefix redeclared in RPC: {text}");
        let received_items = received_modifications.lock().expect("test lock");
        assert_eq!(
            received_items.as_slice(),
            ["identity-base:ethernet", "identity-base:ethernet"]
        );
    }

    #[test]
    fn serialization_deep_with_shared_text_buffer() {
        let text: String = (0..16_384)
            .map(|index| format!("interface-{index:05} description=uplink-{index:05};"))
            .collect();
        let mut node = NodeXml {
            name: "leaf".to_owned(),
            text: text.clone(),
            ..NodeXml::default()
        };
        for _ in 0..254 {
            node = NodeXml {
                name: "container".to_owned(),
                children: vec![node],
                ..NodeXml::default()
            };
        }
        let start = std::time::Instant::now();
        let xml = serialize_node(&node).expect("node within the serialization limit");
        println!(
            "serialization 255 levels + {} bytes: {:?}",
            text.len(),
            start.elapsed()
        );
        assert!(xml.contains(&text));
        assert_eq!(xml.matches("<container").count(), 254);
        assert_eq!(xml.matches(&text).count(), 1);
        assert_eq!(xml.matches("</container>").count(), 254);
    }

    struct RpcReadCore {
        schema: Arc<nos_yang::context::YangContext>,
        tree: DataTree,
        action_denial: Option<crate::tls::AccessAction>,
        device_denial: bool,
        confirmation_running: bool,
        confirmations: Arc<AtomicUsize>,
        candidate_preparations: Arc<AtomicUsize>,
        received_modifications: Option<Arc<std::sync::Mutex<Vec<String>>>>,
    }

    fn unused_error() -> NorthError {
        NorthError::Usage {
            message: "unexpected call to test core".to_owned(),
        }
    }

    fn plan_candidate_test(schema: Arc<nos_yang::context::YangContext>) -> NorthPlan {
        let fingerprint = nos_txn::plan::PlanFingerprint::from_bytes([0; 32]);
        let plan = nos_txn::plan::Plan {
            id: nos_txn::tracked::IdTransaction::new(),
            device: nos_store::engine::DeviceId::new("serveur")
                .unwrap_or_else(|e| panic!("test identifier: {e:?}")),
            version_base: nos_store::engine::CommitNumber::FIRST,
            target: nos_data::tree::IdDatastore::Running,
            difference: nos_data::diff::Difference::empty(Arc::clone(&schema)),
            desired: DataTree::new(Arc::clone(&schema)),
            revision_sent: nos_data::merge::Edition::new_value(Arc::clone(&schema)),
            load: Vec::new(),
            steps: Vec::new(),
            fingerprint,
            default_operation: nos_data::merge::DefaultOperation::Merge,
            fingerprint_schema: nos_yang::context::SchemaFingerprint::from_bytes([0; 32]),
            defaults_mode: nos_data::defaults::DefaultMode::ReportAll,
        };
        NorthPlan {
            plan,
            fingerprint,
            devices: Vec::new(),
            empty: true,
        }
    }

    impl Core for RpcReadCore {
        fn schema_server(&self) -> Arc<nos_yang::context::YangContext> {
            Arc::clone(&self.schema)
        }

        fn schema_device(
            &self,
            _: &nos_store::engine::DeviceId,
        ) -> FutureCore<'_, Arc<nos_yang::context::YangContext>> {
            Box::pin(std::future::ready(Err(unused_error())))
        }

        fn list_devices(&self) -> FutureCore<'_, Vec<nos_store::engine::DeviceId>> {
            Box::pin(std::future::ready(Ok(Vec::new())))
        }

        fn read_config(
            &self,
            _: &Identity,
            _: Datastore,
            _: &crate::tls::NorthboundTarget,
            _: crate::tls::ReadVersion,
        ) -> FutureCore<'_, Option<DataTree>> {
            Box::pin(std::future::ready(Ok(Some(self.tree.clone()))))
        }

        fn read_state(
            &self,
            _: &Identity,
            _: &crate::tls::NorthboundTarget,
        ) -> FutureCore<'_, Option<DataTree>> {
            Box::pin(std::future::ready(Ok(None)))
        }

        fn prepare_plan(
            &self,
            _: &Identity,
            _: Vec<crate::tls::NorthboundModification>,
        ) -> FutureCore<'_, NorthPlan> {
            Box::pin(std::future::ready(Err(unused_error())))
        }

        fn prepare_candidate_plan(&self, _: &Identity) -> FutureCore<'_, NorthPlan> {
            self.candidate_preparations.fetch_add(1, Ordering::SeqCst);
            Box::pin(std::future::ready(Ok(plan_candidate_test(Arc::clone(
                &self.schema,
            )))))
        }

        fn apply_plan(
            &self,
            _: &Identity,
            _: &NorthPlan,
            _: &crate::tls::NorthCommitOptions,
        ) -> FutureCore<'_, crate::tls::NorthboundCommitResult> {
            Box::pin(std::future::ready(Err(unused_error())))
        }

        fn modify_candidate(
            &self,
            _: &Identity,
            modifications: Vec<crate::tls::NorthboundModification>,
        ) -> FutureCore<'_, ()> {
            if let Some(received_items) = &self.received_modifications
                && let Ok(mut received_items) = received_items.lock()
            {
                for modification in modifications {
                    if let nos_txn::plan::ModificationTarget::Edition(edition) = modification.target
                    {
                        for root in edition.roots {
                            for child in root.children {
                                if let Some(value) = child.value {
                                    received_items.push(value.canonical_form());
                                }
                            }
                        }
                    }
                }
                return Box::pin(std::future::ready(Ok(())));
            }
            Box::pin(std::future::ready(Err(unused_error())))
        }

        fn validate(&self, _: &Identity, _: Datastore) -> FutureCore<'_, ()> {
            Box::pin(std::future::ready(Err(unused_error())))
        }

        fn cancel_candidate(&self, _: &Identity) -> FutureCore<'_, ()> {
            Box::pin(std::future::ready(Err(unused_error())))
        }

        fn set_lock(&self, _: &Identity, _: Datastore) -> FutureCore<'_, ()> {
            Box::pin(std::future::ready(Err(unused_error())))
        }

        fn release_lock(&self, _: &Identity, _: Datastore) -> FutureCore<'_, ()> {
            Box::pin(std::future::ready(Err(unused_error())))
        }

        fn session_terminated(&self, _: u32) -> FutureCore<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }

        fn holding_lock(&self, _: Datastore) -> FutureCore<'_, Option<crate::tls::NorthboundLock>> {
            Box::pin(std::future::ready(Ok(None)))
        }

        fn confirmation_state(&self) -> FutureCore<'_, Option<crate::tls::NorthConfirmationState>> {
            let confirmation =
                self.confirmation_running
                    .then(|| crate::tls::NorthConfirmationState {
                        persist: Some("persistant".to_owned()),
                        seconds_remaining: 30,
                        user: "rpc-test".to_owned(),
                    });
            Box::pin(std::future::ready(Ok(confirmation)))
        }

        fn confirm(&self, _: &Identity, _: Option<&str>) -> FutureCore<'_, ()> {
            self.confirmations.fetch_add(1, Ordering::SeqCst);
            Box::pin(std::future::ready(Ok(())))
        }

        fn cancel_confirmation(&self, _: &Identity, _: Option<&str>) -> FutureCore<'_, ()> {
            Box::pin(std::future::ready(Err(unused_error())))
        }

        fn execute_operation(
            &self,
            _: &Identity,
            _: Option<&nos_store::engine::DeviceId>,
            _: nos_data::codec_json::OperationTree,
        ) -> FutureCore<'_, Option<nos_data::codec_json::OperationTree>> {
            Box::pin(std::future::ready(Err(unused_error())))
        }

        fn source_module(&self, _: &str, _: Option<&str>) -> FutureCore<'_, String> {
            Box::pin(std::future::ready(Err(unused_error())))
        }

        fn history_log(
            &self,
            _: &Identity,
            _: usize,
        ) -> FutureCore<'_, Vec<nos_store::history_log::CommitSummary>> {
            Box::pin(std::future::ready(Ok(Vec::new())))
        }

        fn authorize(
            &self,
            _: &Identity,
            action: crate::tls::AccessAction,
            target: &crate::tls::NorthboundTarget,
        ) -> Result<(), NorthError> {
            if self.action_denial == Some(action)
                || (self.device_denial
                    && matches!(target, crate::tls::NorthboundTarget::Device { .. }))
            {
                Err(NorthError::Protocol {
                    error_type: ErrorType::Application,
                    label: ErrorLabel::AccessDenied,
                    path: None,
                    message: "refused by the test core".to_owned(),
                    app_tag: None,
                    info: Vec::new(),
                })
            } else {
                Ok(())
            }
        }
    }

    struct AuthRpc;

    impl Authenticator for AuthRpc {
        fn verify_password(
            &self,
            _: &str,
            _: &str,
            _: IpAddr,
            _: Listener,
        ) -> Result<Identity, NorthError> {
            Err(unused_error())
        }

        fn verify_public_key(
            &self,
            _: &str,
            _: &str,
            _: IpAddr,
            _: Listener,
        ) -> Result<Identity, NorthError> {
            Err(unused_error())
        }

        fn identity_from_certificate(
            &self,
            _: &[u8],
            _: IpAddr,
            _: Listener,
        ) -> Result<Identity, NorthError> {
            Err(unused_error())
        }
    }

    #[tokio::test]
    async fn rpc_get_config_filter_with_entities_passes_through_execution() {
        let schema = Arc::new(
            ContextBuilder::new()
            .add_module_text(
                "module test { yang-version 1.1; namespace \"urn:test\"; prefix t; container top { leaf description { type string; } leaf state { type string; } } }",
                FormatSource::Yang,
            )
            .and_then(ContextBuilder::compile)
            .unwrap_or_else(|e| panic!("test schema: {e:?}")),
        );
        let mut tree = DataTree::new(Arc::clone(&schema));
        let path =
            DataPath::parse("/test:top/description").unwrap_or_else(|e| panic!("test path: {e:?}"));
        tree.define_text(&path, "R&D <centre> #")
            .unwrap_or_else(|e| panic!("test data: {e:?}"));
        let state =
            DataPath::parse("/test:top/state").unwrap_or_else(|e| panic!("test path: {e:?}"));
        tree.define_text(&state, "up")
            .unwrap_or_else(|e| panic!("test data: {e:?}"));
        let core = Arc::new(RpcReadCore {
            schema,
            tree,
            action_denial: None,
            device_denial: false,
            confirmation_running: false,
            confirmations: Arc::new(AtomicUsize::new(0)),
            candidate_preparations: Arc::new(AtomicUsize::new(0)),
            received_modifications: None,
        });
        let context = Arc::new(crate::tls::ListenersContext::new(
            core,
            Arc::new(AuthRpc),
            ListenerLimits::default(),
        ));
        let ops = OperationsNetconf::new_items(context);
        let identity = Identity::new_value(
            "rpc-test",
            Method::Password,
            IpAddr::from([127, 0, 0, 1]),
            Listener::Netconf,
        )
        .with_session(1);
        let session = InfoSession {
            id: 1,
            identity,
            opened_at: Timestamp(1),
            rpc_received: 0,
            rpc_in_error: 0,
        };
        let rpc = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" xmlns:t="urn:test" message-id="1"><get-config><source><running/></source><filter type="subtree"><t:top><t:description>R&amp;D &lt;centre&gt; &#35;</t:description></t:top></filter></get-config></rpc>"#;
        let response = ops.process_rpc(rpc, &session).await;
        let text = String::from_utf8_lossy(&response.xml);
        assert!(
            text.contains("R&amp;D &lt;centre&gt; #"),
            "RPC reply: {text}"
        );
        assert!(
            text.contains("<state xmlns=\"urn:test\">up</state>"),
            "RPC reply: {text}"
        );
    }

    #[tokio::test]
    async fn rpc_edit_config_empty_element_is_parsed_and_validated() {
        let schema = Arc::new(
            ContextBuilder::new()
                .add_module_text(
                    "module test { yang-version 1.1; namespace \"urn:test\"; prefix t; container top; }",
                    FormatSource::Yang,
                )
                .and_then(ContextBuilder::compile)
                .unwrap_or_else(|e| panic!("test schema: {e:?}")),
        );
        let core = Arc::new(RpcReadCore {
            schema: Arc::clone(&schema),
            tree: DataTree::new(schema),
            action_denial: None,
            device_denial: false,
            confirmation_running: false,
            confirmations: Arc::new(AtomicUsize::new(0)),
            candidate_preparations: Arc::new(AtomicUsize::new(0)),
            received_modifications: None,
        });
        let context = Arc::new(crate::tls::ListenersContext::new(
            core,
            Arc::new(AuthRpc),
            ListenerLimits::default(),
        ));
        let ops = OperationsNetconf::new_items(context);
        let identity = Identity::new_value(
            "rpc-test",
            Method::Password,
            IpAddr::from([127, 0, 0, 1]),
            Listener::Netconf,
        )
        .with_session(1);
        let session = InfoSession {
            id: 1,
            identity,
            opened_at: Timestamp(1),
            rpc_received: 0,
            rpc_in_error: 0,
        };
        let rpc = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="e"><edit-config><target><running/></target><config xmlns="urn:test" xmlns:nc="urn:ietf:params:xml:ns:yang:1"><top nc:operation="delete"/></config></edit-config></rpc>"#;
        let response = ops.process_rpc(rpc, &session).await;
        let text = String::from_utf8_lossy(&response.xml);
        assert!(
            !text.contains("<error-tag>malformed-message</error-tag>"),
            "empty element rejected as invalid XML: {text}"
        );
        assert!(text.contains("<rpc-error>"), "RPC reply: {text}");
    }

    #[tokio::test]
    async fn commit_in_progress_refuses_credentials_before_prepare_and_does_not_confirm_if_apply_failed()
     {
        let schema = Arc::new(
            ContextBuilder::new()
                .add_module_text(
                    "module test { yang-version 1.1; namespace \"urn:test\"; prefix t; container top; }",
                    FormatSource::Yang,
                )
                .and_then(ContextBuilder::compile)
                .unwrap_or_else(|e| panic!("test schema: {e:?}")),
        );
        let confirmations = Arc::new(AtomicUsize::new(0));
        let candidate_preparations = Arc::new(AtomicUsize::new(0));
        let core = Arc::new(RpcReadCore {
            schema: Arc::clone(&schema),
            tree: DataTree::new(schema),
            action_denial: None,
            device_denial: false,
            confirmation_running: true,
            confirmations: Arc::clone(&confirmations),
            candidate_preparations: Arc::clone(&candidate_preparations),
            received_modifications: None,
        });
        let context = Arc::new(crate::tls::ListenersContext::new(
            core,
            Arc::new(AuthRpc),
            ListenerLimits::default(),
        ));
        let ops = OperationsNetconf::new_items(context);
        let identity = Identity::new_value(
            "rpc-test",
            Method::Password,
            IpAddr::from([127, 0, 0, 1]),
            Listener::Netconf,
        )
        .with_session(1);
        let session = InfoSession {
            id: 1,
            identity,
            opened_at: Timestamp(1),
            rpc_received: 0,
            rpc_in_error: 0,
        };
        let rpc = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="c"><commit><persist-id>zzz</persist-id></commit></rpc>"#;
        let response = ops.process_rpc(rpc, &session).await;
        let text = String::from_utf8_lossy(&response.xml);
        assert!(text.contains("<rpc-error>"), "RPC reply: {text}");
        assert_eq!(confirmations.load(Ordering::SeqCst), 0);
        assert_eq!(candidate_preparations.load(Ordering::SeqCst), 0);

        let rpc = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="c2"><commit><persist-id>persistant</persist-id></commit></rpc>"#;
        let response = ops.process_rpc(rpc, &session).await;
        let text = String::from_utf8_lossy(&response.xml);
        assert!(text.contains("<rpc-error>"), "RPC reply: {text}");
        assert_eq!(candidate_preparations.load(Ordering::SeqCst), 1);
        assert_eq!(confirmations.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn rpc_xpath_merges_multiple_results_into_one_tree() {
        let schema = Arc::new(
            ContextBuilder::new()
                .add_module_text(
                    "module test { yang-version 1.1; namespace \"urn:test\"; prefix t; container top { leaf description { type string; } leaf state { type string; } } }",
                    FormatSource::Yang,
                )
                .and_then(|builder| {
                    builder.add_module_text(
                        "module other { yang-version 1.1; namespace \"urn:other\"; prefix o; container top { leaf description { type string; } leaf state { type string; } } }",
                        FormatSource::Yang,
                    )
                })
                .and_then(ContextBuilder::compile)
                .unwrap_or_else(|e| panic!("test schema: {e:?}")),
        );
        let mut tree = DataTree::new(Arc::clone(&schema));
        for (path, value) in [
            ("/test:top/description", "desc"),
            ("/test:top/state", "up"),
            ("/other:top/description", "hidden-desc"),
            ("/other:top/state", "hidden-state"),
        ] {
            let path = DataPath::parse(path).unwrap_or_else(|e| panic!("test path: {e:?}"));
            tree.define_text(&path, value)
                .unwrap_or_else(|e| panic!("test data: {e:?}"));
        }
        let core = Arc::new(RpcReadCore {
            schema,
            tree,
            action_denial: None,
            device_denial: false,
            confirmation_running: false,
            confirmations: Arc::new(AtomicUsize::new(0)),
            candidate_preparations: Arc::new(AtomicUsize::new(0)),
            received_modifications: None,
        });
        let context = Arc::new(crate::tls::ListenersContext::new(
            core,
            Arc::new(AuthRpc),
            ListenerLimits::default(),
        ));
        let ops = OperationsNetconf::new_items(context);
        let identity = Identity::new_value(
            "rpc-test",
            Method::Password,
            IpAddr::from([127, 0, 0, 1]),
            Listener::Netconf,
        )
        .with_session(1);
        let session = InfoSession {
            id: 1,
            identity,
            opened_at: Timestamp(1),
            rpc_received: 0,
            rpc_in_error: 0,
        };
        let rpc = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="1"><get-config><source><running/></source><filter xmlns:t="urn:test" type="xpath" select="/t:top/t:description | /t:top/t:state"/></get-config></rpc>"#;
        let response = ops.process_rpc(rpc, &session).await;
        let text = String::from_utf8_lossy(&response.xml);
        assert_eq!(
            text.matches("<top xmlns=\"urn:test\">").count(),
            1,
            "RPC reply: {text}"
        );
        assert!(
            text.contains("<description xmlns=\"urn:test\">desc</description>"),
            "RPC reply: {text}"
        );
        assert!(
            text.contains("<state xmlns=\"urn:test\">up</state>"),
            "RPC reply: {text}"
        );
        assert!(!text.contains("hidden-"), "RPC reply: {text}");
    }

    #[tokio::test]
    async fn rpc_xpath_preserves_two_list_instances_with_distinct_keys() {
        let schema = Arc::new(
            ContextBuilder::new()
                .add_module_text(
                    "module test { yang-version 1.1; namespace \"urn:test\"; prefix t; container top { list interface { key name; leaf name { type string; } leaf mtu { type uint16; } } } }",
                    FormatSource::Yang,
                )
                .and_then(ContextBuilder::compile)
                .unwrap_or_else(|e| panic!("test schema: {e:?}")),
        );
        let mut tree = DataTree::new(Arc::clone(&schema));
        for (path, value) in [
            ("/test:top/interface[name='a']/mtu", "1500"),
            ("/test:top/interface[name='b']/mtu", "9000"),
        ] {
            let path = DataPath::parse(path).unwrap_or_else(|e| panic!("test path: {e:?}"));
            tree.define_text(&path, value)
                .unwrap_or_else(|e| panic!("test data: {e:?}"));
        }
        let core = Arc::new(RpcReadCore {
            schema,
            tree,
            action_denial: None,
            device_denial: false,
            confirmation_running: false,
            confirmations: Arc::new(AtomicUsize::new(0)),
            candidate_preparations: Arc::new(AtomicUsize::new(0)),
            received_modifications: None,
        });
        let context = Arc::new(crate::tls::ListenersContext::new(
            core,
            Arc::new(AuthRpc),
            ListenerLimits::default(),
        ));
        let ops = OperationsNetconf::new_items(context);
        let identity = Identity::new_value(
            "rpc-test",
            Method::Password,
            IpAddr::from([127, 0, 0, 1]),
            Listener::Netconf,
        )
        .with_session(1);
        let session = InfoSession {
            id: 1,
            identity,
            opened_at: Timestamp(1),
            rpc_received: 0,
            rpc_in_error: 0,
        };
        let rpc = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" xmlns:t="urn:test" message-id="1"><get-config><source><running/></source><filter type="xpath" select="/t:top/t:interface/t:mtu"/></get-config></rpc>"#;
        let response = ops.process_rpc(rpc, &session).await;
        let text = String::from_utf8_lossy(&response.xml);
        assert_eq!(
            text.matches("<interface xmlns=\"urn:test\">").count(),
            2,
            "RPC reply: {text}"
        );
        assert!(
            text.contains("<name xmlns=\"urn:test\">a</name>"),
            "RPC reply: {text}"
        );
        assert!(
            text.contains("<mtu xmlns=\"urn:test\">1500</mtu>"),
            "RPC reply: {text}"
        );
        assert!(
            text.contains("<name xmlns=\"urn:test\">b</name>"),
            "RPC reply: {text}"
        );
        assert!(
            text.contains("<mtu xmlns=\"urn:test\">9000</mtu>"),
            "RPC reply: {text}"
        );
    }

    #[tokio::test]
    async fn rpc_xpath_guards_value_of_selected_root_leaf() {
        let schema = Arc::new(
            ContextBuilder::new()
                .add_module_text(
                    "module test { yang-version 1.1; namespace \"urn:test\"; prefix t; leaf hostname { type string; } }",
                    FormatSource::Yang,
                )
                .and_then(ContextBuilder::compile)
                .unwrap_or_else(|e| panic!("test schema: {e:?}")),
        );
        let mut tree = DataTree::new(Arc::clone(&schema));
        let path = DataPath::parse("/test:hostname").unwrap_or_else(|e| panic!("test path: {e:?}"));
        tree.define_text(&path, "edge-01")
            .unwrap_or_else(|e| panic!("test data: {e:?}"));
        let core = Arc::new(RpcReadCore {
            schema,
            tree,
            action_denial: None,
            device_denial: false,
            confirmation_running: false,
            confirmations: Arc::new(AtomicUsize::new(0)),
            candidate_preparations: Arc::new(AtomicUsize::new(0)),
            received_modifications: None,
        });
        let context = Arc::new(crate::tls::ListenersContext::new(
            core,
            Arc::new(AuthRpc),
            ListenerLimits::default(),
        ));
        let ops = OperationsNetconf::new_items(context);
        let identity = Identity::new_value(
            "rpc-test",
            Method::Password,
            IpAddr::from([127, 0, 0, 1]),
            Listener::Netconf,
        )
        .with_session(1);
        let session = InfoSession {
            id: 1,
            identity,
            opened_at: Timestamp(1),
            rpc_received: 0,
            rpc_in_error: 0,
        };
        let rpc = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" xmlns:t="urn:test" message-id="1"><get-config><source><running/></source><filter type="xpath" select="/t:hostname"/></get-config></rpc>"#;
        let response = ops.process_rpc(rpc, &session).await;
        let text = String::from_utf8_lossy(&response.xml);
        assert!(
            text.contains("<hostname xmlns=\"urn:test\">edge-01</hostname>"),
            "RPC reply: {text}"
        );
    }

    #[tokio::test]
    async fn core_denial_applies_to_read_write_and_execute() {
        let schema = Arc::new(
            ContextBuilder::new()
                .add_module_text(
                    "module test { yang-version 1.1; namespace \"urn:test\"; prefix t; container top; }",
                    FormatSource::Yang,
                )
                .and_then(ContextBuilder::compile)
                .unwrap_or_else(|e| panic!("test schema: {e:?}")),
        );
        let tree = DataTree::new(Arc::clone(&schema));
        let identity = Identity::new_value(
            "rpc-test",
            Method::Password,
            IpAddr::from([127, 0, 0, 1]),
            Listener::Netconf,
        )
        .with_session(1);
        let session = InfoSession {
            id: 1,
            identity,
            opened_at: Timestamp(1),
            rpc_received: 0,
            rpc_in_error: 0,
        };
        for (action, body) in [
            (
                crate::tls::AccessAction::Read,
                "<get-config><source><running/></source></get-config>",
            ),
            (crate::tls::AccessAction::Write, "<commit/>"),
            (
                crate::tls::AccessAction::Execution,
                "<action xmlns=\"urn:custom\"/>",
            ),
        ] {
            let core = Arc::new(RpcReadCore {
                schema: Arc::clone(&schema),
                tree: tree.clone(),
                action_denial: Some(action),
                device_denial: false,
                confirmation_running: false,
                confirmations: Arc::new(AtomicUsize::new(0)),
                candidate_preparations: Arc::new(AtomicUsize::new(0)),
                received_modifications: None,
            });
            let context = Arc::new(crate::tls::ListenersContext::new(
                core,
                Arc::new(AuthRpc),
                ListenerLimits::default(),
            ));
            let ops = OperationsNetconf::new_items(context);
            let rpc = format!(
                "<rpc xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"1\">{body}</rpc>"
            );
            let response = ops.process_rpc(rpc.as_bytes(), &session).await;
            let text = String::from_utf8_lossy(&response.xml);
            assert!(
                text.contains("<error-type>application</error-type>"),
                "RPC reply: {text}"
            );
            assert!(
                text.contains("<error-tag>access-denied</error-tag>"),
                "RPC reply: {text}"
            );
        }
        let core = Arc::new(RpcReadCore {
            schema: Arc::clone(&schema),
            tree: tree.clone(),
            action_denial: None,
            device_denial: true,
            confirmation_running: false,
            confirmations: Arc::new(AtomicUsize::new(0)),
            candidate_preparations: Arc::new(AtomicUsize::new(0)),
            received_modifications: None,
        });
        let context = Arc::new(crate::tls::ListenersContext::new(
            core,
            Arc::new(AuthRpc),
            ListenerLimits::default(),
        ));
        let ops = OperationsNetconf::new_items(context);
        let delete = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="1"><edit-config><target><running/></target><config xmlns:nc="urn:ietf:params:xml:ns:yang:1"><devices xmlns="urn:ncs"><device nc:operation="delete"><name>sim1</name></device></devices></config></edit-config></rpc>"#;
        let response = ops.process_rpc(delete, &session).await;
        let text = String::from_utf8_lossy(&response.xml);
        assert!(
            text.contains("<error-type>application</error-type>"),
            "RPC reply: {text}"
        );
        assert!(
            text.contains("<error-tag>access-denied</error-tag>"),
            "RPC reply: {text}"
        );
    }

    #[tokio::test]
    async fn rpc_edit_config_explicitly_refuses_mixed_roots() {
        let schema = Arc::new(
            ContextBuilder::new()
                .add_module_text(
                    "module test { yang-version 1.1; namespace \"urn:test\"; prefix t; container top; }",
                    FormatSource::Yang,
                )
                .and_then(ContextBuilder::compile)
                .unwrap_or_else(|e| panic!("test schema: {e:?}")),
        );
        let core = Arc::new(RpcReadCore {
            schema: Arc::clone(&schema),
            tree: DataTree::new(schema),
            action_denial: None,
            device_denial: false,
            confirmation_running: false,
            confirmations: Arc::new(AtomicUsize::new(0)),
            candidate_preparations: Arc::new(AtomicUsize::new(0)),
            received_modifications: None,
        });
        let context = Arc::new(crate::tls::ListenersContext::new(
            core,
            Arc::new(AuthRpc),
            ListenerLimits::default(),
        ));
        let ops = OperationsNetconf::new_items(context);
        let identity = Identity::new_value(
            "rpc-test",
            Method::Password,
            IpAddr::from([127, 0, 0, 1]),
            Listener::Netconf,
        )
        .with_session(1);
        let session = InfoSession {
            id: 1,
            identity,
            opened_at: Timestamp(1),
            rpc_received: 0,
            rpc_in_error: 0,
        };
        let rpc = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="1"><edit-config><target><running/></target><config><top/><devices/></config></edit-config></rpc>"#;
        let response = ops.process_rpc(rpc, &session).await;
        let text = String::from_utf8_lossy(&response.xml);
        assert!(
            text.contains("<error-tag>invalid-value</error-tag>"),
            "RPC reply: {text}"
        );
        assert!(
            text.contains("mixes server and device roots"),
            "RPC reply: {text}"
        );
    }

    #[test]
    fn parse_get_config_candidate() {
        let xml = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="42"><get-config><source><candidate/></source></get-config></rpc>"#;
        let rpc = parse_rpc(xml).expect("valid test request");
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
    fn translates_protocol_error_to_rpc_error() {
        let error = protocol(
            ErrorLabel::InvalidValue,
            "invalid value",
            Some("bad-value".into()),
            vec![],
        );
        let xml = error_response(&[("message-id".into(), "9".into())], &error);
        assert!(xml.contains("<error-app-tag>bad-value</error-app-tag>"));
        assert!(xml.contains("message-id=\"9\""));
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn rpc_deep_with_big_text_remains_bounded() {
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
        let start = std::time::Instant::now();
        let outcome = parse_rpc(rpc.as_bytes());
        assert!(matches!(
            outcome,
            Err(NorthError::Protocol {
                label: ErrorLabel::TooBig,
                ..
            })
        ));
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
    }

    // exigence: RFC6241-6.2.1-MUST-2
    #[test]
    fn rpc_prefixed_and_subtree_filter_keeps_every_branch() {
        let rpc = br#"<nc:rpc xmlns:nc="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="f"><nc:get-config><nc:source><nc:running/></nc:source><nc:filter type="subtree"><x:a xmlns:x="urn:a"><x:b/><x:c/></x:a></nc:filter></nc:get-config></nc:rpc>"#;
        let request = parse_rpc(rpc).expect("complete prefixed RPC");
        let OperationNetconf::GetConfig {
            filter: Some(Filter::Subject(filter)),
            ..
        } = request.operation
        else {
            panic!("get-config with filter expected");
        };
        assert!(filter.contains("<b"));
        assert!(filter.contains("<c"));
    }

    // exigence: RFC6241-8.4.1-MUST-1
    #[test]
    fn rpc_parameters_separated_and_spaces_ignored() {
        let rpc = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="p"><edit-config><target><running/></target><test-option> set </test-option><error-option> rollback-on-error </error-option><config><a/></config></edit-config></rpc>"#;
        let request = parse_rpc(rpc).expect("valid NETCONF options");
        assert!(matches!(
            request.operation,
            OperationNetconf::EditConfig {
                option_test,
                option_error,
                ..
            } if option_test == "set" && option_error == "rollback-on-error"
        ));
        let invalid = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="p"><commit><confirm-timeout>abc</confirm-timeout></commit></rpc>"#;
        assert!(matches!(
            parse_rpc(invalid),
            Err(NorthError::Protocol {
                label: ErrorLabel::InvalidValue,
                ..
            })
        ));
    }

    #[test]
    fn netconf_ncs_commit_queue_options_are_decoded() {
        let rpc = br#"<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" xmlns:ncs="http://tail-f.com/ns/ncs" message-id="q"><commit><ncs:commit-queue><ncs:sync><ncs:timeout>5</ncs:timeout></ncs:sync><ncs:error-option>rollback-on-error</ncs:error-option></ncs:commit-queue></commit></rpc>"#;
        let request = parse_rpc(rpc).expect("valid ncs commit queue request");
        let OperationNetconf::Commit { commit_queue, .. } = request.operation else {
            panic!("commit operation expected");
        };
        let options = commit_queue.expect("commit queue options");
        assert_eq!(
            options.dispatch,
            nos_txn::commit_queue::Dispatch::Synchronous
        );
        assert_eq!(options.timeout, Some(std::time::Duration::from_secs(5)));
        assert_eq!(
            options.error_option,
            Some(nos_txn::commit_queue::ErrorOption::Rollback)
        );
    }

    #[test]
    fn error_response_surfaces_blocked_plan_direct_and_via_service() {
        let attrs = vec![("message-id".to_owned(), "42".to_owned())];
        let direct = NorthError::Transaction(Box::new(nos_txn::errors::TxnError::BlockedPlan {
            rules: vec!["no-shut".to_owned(), "protect-bgp".to_owned()],
        }));
        let via_service =
            NorthError::Service(Box::new(nos_services::errors::ServiceError::Transaction(
                Box::new(nos_txn::errors::TxnError::BlockedPlan {
                    rules: vec!["no-shut".to_owned(), "protect-bgp".to_owned()],
                }),
            )));
        for err in [&direct, &via_service] {
            let xml = error_response(&attrs, err);
            assert!(
                xml.contains("<error-type>application</error-type>"),
                "{xml}"
            );
            assert!(
                xml.contains("<error-tag>resource-denied</error-tag>"),
                "{xml}"
            );
            assert!(
                xml.contains("<error-app-tag>blocked-by-rules</error-app-tag>"),
                "{xml}"
            );
            assert!(
                xml.contains("no-shut") && xml.contains("protect-bgp"),
                "{xml}"
            );
            assert!(
                xml.contains("<error-info><rules>no-shut,protect-bgp</rules></error-info>"),
                "{xml}"
            );
        }
    }
}
