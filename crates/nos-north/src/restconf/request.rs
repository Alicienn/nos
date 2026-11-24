//! RESTCONF query parameters (contract of WP402, J4): `content`, `depth`, `fields`, `exclude`,
//! `with-defaults`, `insert`, `point` (RFC 8040 §4.8; `exclude` is the NSO extension,
//! `NSO-NB-RCPARAM-06`). The NSO parameter `params` is deferred to J6.
//!
//! **Pure** reader (no core, no network): [`parse`] is called by `data` and is fuzzed
//! on its own. Body: WP413.
//!
//! ```no_run
//! use nos_north::restconf::request::{parse, TargetKind, HttpMethod};
//!
//! # fn example() -> Result<(), nos_north::errors::NorthError> {
//! let p = parse("depth=2&content=config", HttpMethod::Get, TargetKind::Data)?;
//! assert!(p.depth.is_some());
//! # Ok(()) }
//! ```

use nos_data::defaults::DefaultMode;
use nos_data::path::DataPath;

use crate::errors::{ErrorLabel, ErrorType, NorthError};

const REQUEST_SIZE_MAX: usize = 8 * 1024;
const FIELDS_MAX_DEPTH: usize = 64;
const SELECTOR_COUNT_MAX: usize = 1024;

/// HTTP method of a RESTCONF request.
///
/// ```
/// use nos_north::restconf::request::HttpMethod;
///
/// assert_eq!(HttpMethod::from_text("PATCH"), Some(HttpMethod::Patch));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HttpMethod {
    /// `GET`.
    Get,
    /// `HEAD`.
    Head,
    /// `POST`.
    Post,
    /// `PUT`.
    Put,
    /// `PATCH` (plain-text data merge, RFC 8040 §4.6.1).
    Patch,
    /// `DELETE`.
    Delete,
    /// `OPTIONS`.
    Options,
}

impl HttpMethod {
    /// Reads the name of a method (exact uppercase). `None` for any other. Hand-written function.
    ///
    /// ```
    /// use nos_north::restconf::request::HttpMethod;
    ///
    /// assert_eq!(HttpMethod::from_text("GET"), Some(HttpMethod::Get));
    /// assert_eq!(HttpMethod::from_text("get"), None);
    /// ```
    pub fn from_text(text: &str) -> Option<HttpMethod> {
        match text {
            "GET" => Some(HttpMethod::Get),
            "HEAD" => Some(HttpMethod::Head),
            "POST" => Some(HttpMethod::Post),
            "PUT" => Some(HttpMethod::Put),
            "PATCH" => Some(HttpMethod::Patch),
            "DELETE" => Some(HttpMethod::Delete),
            "OPTIONS" => Some(HttpMethod::Options),
            _ => None,
        }
    }
}

/// Kind of the targeted resource: the allowed parameters depend on it.
///
/// ```
/// use nos_north::restconf::request::TargetKind;
///
/// assert_ne!(TargetKind::Data, TargetKind::Operation);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetKind {
    /// The datastore or a data node (`/restconf/data/...`).
    Data,
    /// An RPC or an action (`POST`).
    Operation,
    /// Discovery and monitoring (no parameter except `depth`, `fields`).
    Discovery,
}

/// Value of `content`.
///
/// ```
/// use nos_north::restconf::request::Content;
///
/// assert_eq!(Content::default(), Content::All);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Content {
    /// `config`: configuration data only.
    Config,
    /// `nonconfig`: state data only.
    NotConfig,
    /// `all`: both (default).
    #[default]
    All,
}

/// Position of an insertion (`insert`, `point`) in a list or leaf-list ordered by
/// the user (RFC 8040 §4.8.5).
///
/// ```
/// use nos_north::restconf::request::PositionInsertion;
///
/// assert_eq!(PositionInsertion::First, PositionInsertion::First);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PositionInsertion {
    /// `first`.
    First,
    /// `last` (default).
    Last,
    /// `before`, with `point`.
    Before(DataPath),
    /// `after`, with `point`.
    After(DataPath),
}

/// A selector of `fields` or `exclude`: a path of names separated by `/`, followed by sub-selectors
/// in parentheses separated by `;` (`a/b(c;d/e)`).
///
/// ```
/// use nos_north::restconf::request::FieldItem;
///
/// let e = FieldItem { path: vec!["interface".to_owned()], sub: Vec::new() };
/// assert_eq!(e.path.len(), 1);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldItem {
    /// Names (with optional module prefix) of the path.
    pub path: Vec<String>,
    /// Sub-selectors.
    pub sub: Vec<FieldItem>,
}

/// The recognized parameters of a request, in decoded form.
///
/// ```
/// use nos_north::restconf::request::RequestParameters;
///
/// let p = RequestParameters::default();
/// assert!(p.fields.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RequestParameters {
    /// `content`.
    pub content: Content,
    /// `depth`: `None` for `unbounded` or absent; otherwise 1 to 65,535.
    pub depth: Option<u16>,
    /// `fields`: keep only these nodes.
    pub fields: Option<Vec<FieldItem>>,
    /// `exclude` (NSO): remove these nodes. Same syntax as `fields`.
    pub exclude: Option<Vec<FieldItem>>,
    /// `with-defaults`: `None` if absent (the base mode `explicit` applies).
    pub with_defaults: Option<DefaultMode>,
    /// `insert` (and `point`).
    pub insertion: Option<PositionInsertion>,
    /// `dry-run` (NSO): compute and show the plan of a write without applying it.
    pub dry_run: Option<DryRun>,
    /// `commit-queue=async|sync|bypass` (NSO).
    pub commit_queue: Option<crate::tls::NorthCommitQueueOptions>,
}

/// Format of the plan shown by `?dry-run=` (NSO): the native payload, the CLI-like changes, or XML.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DryRun {
    /// `dry-run` or `dry-run=native`: what would be sent to each device.
    Native,
    /// `dry-run=cli`: the changes as text.
    Cli,
    /// `dry-run=xml`: the payload as XML where the device speaks XML.
    Xml,
}

/// Decodes the query part of a URI (after `?`, without the `?`), according to the method and the kind of
/// resource.
///
/// Rules: an unknown, repeated, or not-allowed parameter for this method / kind, a value
/// out of range, a `point` without `insert` or a `insert` `before` / `after` without `point` give
/// `Protocol` (`invalid-value`, `400`, `RFC8040-4.8`). `exclude` and `fields` together are refused.
/// `filter` and `start-time` (event streams) are **refused** in `400` before J7. Discovery resources
/// (`TargetKind::Discovery`) accept only `depth` and `fields`.
/// Values are percent-decoded (UTF-8). No input makes the reader panic.
///
/// # Errors
///
/// [`NorthError::Protocol`] as above.
///
/// ```no_run
/// use nos_north::restconf::request::{parse, TargetKind, HttpMethod};
///
/// # fn example() -> Result<(), nos_north::errors::NorthError> {
/// let p = parse("fields=name;mtu", HttpMethod::Get, TargetKind::Data)?;
/// assert!(p.fields.is_some());
/// # Ok(()) }
/// ```
pub fn parse(
    request: &str,
    method: HttpMethod,
    kind: TargetKind,
) -> Result<RequestParameters, NorthError> {
    if request.len() > REQUEST_SIZE_MAX {
        return Err(error("the query string exceeds 8 KiB"));
    }
    let mut outcome = RequestParameters::default();
    let mut seen_items = std::collections::HashSet::new();
    let mut insertion: Option<PositionInsertion> = None;
    let mut point: Option<String> = None;
    let mut queue_dispatch = None;
    let mut queue_error_option = None;
    let mut queue_timeout = None;
    if request.is_empty() {
        return Ok(outcome);
    }
    for pair in request.split('&') {
        // NSO accepts a bare `dry-run` (same as `dry-run=native`).
        let (nom_encode, valeur_encode) = if pair == "dry-run" {
            ("dry-run", "native")
        } else {
            pair.split_once('=')
                .ok_or_else(|| error("parameter without equal sign"))?
        };
        if nom_encode.is_empty() || pair.is_empty() {
            return Err(error("empty parameter name"));
        }
        let name = decode_percent_request(nom_encode)?;
        let value = decode_percent_request(valeur_encode)?;
        if !seen_items.insert(name.clone()) {
            return Err(error("repeated parameter"));
        }
        match name.as_str() {
            "content" if authorized_read(method, kind) && kind == TargetKind::Data => {
                outcome.content = match value.as_str() {
                    "config" => Content::Config,
                    "nonconfig" => Content::NotConfig,
                    "all" => Content::All,
                    _ => return Err(error("unknown content value")),
                };
            }
            "depth" if authorized_read(method, kind) => {
                outcome.depth = match value.as_str() {
                    "unbounded" => None,
                    _ => Some(
                        value
                            .parse::<u16>()
                            .ok()
                            .filter(|n| *n != 0)
                            .ok_or_else(|| error("depth must be between 1 and 65535"))?,
                    ),
                };
            }
            "fields" if authorized_read(method, kind) => {
                outcome.fields = Some(ParseFields::new(&value, false)?.parse()?);
            }
            "exclude" if authorized_read(method, kind) && kind == TargetKind::Data => {
                outcome.exclude = Some(ParseFields::new(&value, true)?.parse()?);
            }
            "with-defaults" if authorized_read(method, kind) && kind == TargetKind::Data => {
                outcome.with_defaults = Some(
                    DefaultMode::from_parameter(&value)
                        .ok_or_else(|| error("unknown with-defaults value"))?,
                );
            }
            "insert" if authorized_write(method, kind) => {
                insertion = Some(match value.as_str() {
                    "first" => PositionInsertion::First,
                    "last" => PositionInsertion::Last,
                    "before" | "after" => {
                        // The point is replaced by its resolved path after parsing the pairs.
                        if value == "before" {
                            PositionInsertion::Before(DataPath::root())
                        } else {
                            PositionInsertion::After(DataPath::root())
                        }
                    }
                    _ => return Err(error("insert must be first, last, before or after")),
                });
            }
            "point" if authorized_write(method, kind) => point = Some(value),
            "dry-run" if authorized_dry_run(method, kind) => {
                outcome.dry_run = Some(match value.as_str() {
                    "native" => DryRun::Native,
                    "cli" => DryRun::Cli,
                    "xml" => DryRun::Xml,
                    _ => return Err(error("dry-run must be native, cli or xml")),
                });
            }
            "commit-queue" if authorized_dry_run(method, kind) => {
                queue_dispatch = Some(match value.as_str() {
                    "async" => nos_txn::commit_queue::Dispatch::Asynchronous,
                    "sync" => nos_txn::commit_queue::Dispatch::Synchronous,
                    "bypass" => nos_txn::commit_queue::Dispatch::Bypass,
                    _ => return Err(error("commit-queue must be async, sync or bypass")),
                });
            }
            "commit-queue-error-option" if authorized_dry_run(method, kind) => {
                queue_error_option = Some(match value.as_str() {
                    "continue-on-error" => nos_txn::commit_queue::ErrorOption::Continue,
                    "rollback-on-error" => nos_txn::commit_queue::ErrorOption::Rollback,
                    "stop-on-error" => nos_txn::commit_queue::ErrorOption::Stop,
                    _ => return Err(error("invalid commit-queue error-option")),
                });
            }
            "commit-queue-timeout" if authorized_dry_run(method, kind) => {
                queue_timeout = Some(
                    value
                        .parse::<u64>()
                        .ok()
                        .filter(|seconds| *seconds > 0 && *seconds <= 86_400)
                        .ok_or_else(|| error("commit-queue-timeout must be 1 to 86400 seconds"))?,
                );
            }
            _ => return Err(error("unknown or forbidden parameter for this resource")),
        }
    }
    if outcome.fields.is_some() && outcome.exclude.is_some() {
        return Err(error("fields and exclude cannot be combined"));
    }
    match (insertion.take(), point) {
        (Some(PositionInsertion::Before(_)), Some(point)) => {
            insertion = Some(PositionInsertion::Before(parse_point(&point)?))
        }
        (Some(PositionInsertion::After(_)), Some(point)) => {
            insertion = Some(PositionInsertion::After(parse_point(&point)?))
        }
        (Some(PositionInsertion::Before(_) | PositionInsertion::After(_)), None) => {
            return Err(error("insert before or after requires point"));
        }
        (Some(PositionInsertion::First | PositionInsertion::Last), Some(_)) | (None, Some(_)) => {
            return Err(error("point requires insert before or after"));
        }
        (position, None) => insertion = position,
    }
    outcome.insertion = insertion;
    if queue_error_option.is_some() && queue_dispatch.is_none() {
        return Err(error("commit-queue-error-option requires commit-queue"));
    }
    if queue_timeout.is_some()
        && queue_dispatch != Some(nos_txn::commit_queue::Dispatch::Synchronous)
    {
        return Err(error("commit-queue-timeout requires commit-queue=sync"));
    }
    outcome.commit_queue = queue_dispatch.map(|dispatch| crate::tls::NorthCommitQueueOptions {
        dispatch,
        timeout: queue_timeout.map(std::time::Duration::from_secs),
        error_option: queue_error_option,
        services: Vec::new(),
    });
    Ok(outcome)
}

fn error(message: &str) -> NorthError {
    NorthError::Protocol {
        error_type: ErrorType::Protocol,
        label: ErrorLabel::InvalidValue,
        path: None,
        message: message.to_owned(),
        app_tag: None,
        info: Vec::new(),
    }
}

fn authorized_read(method: HttpMethod, kind: TargetKind) -> bool {
    matches!(method, HttpMethod::Get | HttpMethod::Head)
        && matches!(kind, TargetKind::Data | TargetKind::Discovery)
}

fn authorized_dry_run(method: HttpMethod, kind: TargetKind) -> bool {
    matches!(
        method,
        HttpMethod::Post | HttpMethod::Put | HttpMethod::Patch | HttpMethod::Delete
    ) && kind == TargetKind::Data
}

fn authorized_write(method: HttpMethod, kind: TargetKind) -> bool {
    matches!(method, HttpMethod::Post | HttpMethod::Put) && kind == TargetKind::Data
}

fn decode_percent_request(text: &str) -> Result<String, NorthError> {
    let bytes = text.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let Some(hex) = bytes.get(i + 1..i + 3) else {
                return Err(error("incomplete %xx sequence"));
            };
            let Some(high) = hex_digit(hex[0]) else {
                return Err(error("invalid %xx sequence"));
            };
            let Some(low) = hex_digit(hex[1]) else {
                return Err(error("invalid %xx sequence"));
            };
            decoded.push((high << 4) | low);
            i += 3;
        } else {
            decoded.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(decoded).map_err(|_| error("encoded value that is not UTF-8"))
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn parse_point(point: &str) -> Result<DataPath, NorthError> {
    let path = point
        .strip_prefix("/restconf/data")
        .ok_or_else(|| error("point must designate a /restconf/data resource"))?;
    if path.is_empty() {
        return Err(error("point does not designate an entry"));
    }
    let converted = path
        .split('/')
        .map(|segment| {
            segment.split_once('=').map_or_else(
                || segment.to_owned(),
                |(name, value)| format!("{name}[.={}]", quote_point_value(value)),
            )
        })
        .collect::<Vec<_>>()
        .join("/");
    DataPath::parse(&converted).map_err(|_| error("invalid point syntax"))
}

fn quote_point_value(value: &str) -> String {
    if value.contains('\'') {
        let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    } else {
        format!("'{value}'")
    }
}

struct ParseFields<'a> {
    bytes: &'a [u8],
    position: usize,
    count: usize,
    wildcard: bool,
}

impl<'a> ParseFields<'a> {
    fn new(text: &'a str, wildcard: bool) -> Result<Self, NorthError> {
        if text.is_empty() {
            return Err(error("empty fields/exclude selector"));
        }
        Ok(Self {
            bytes: text.as_bytes(),
            position: 0,
            count: 0,
            wildcard,
        })
    }

    fn parse(mut self) -> Result<Vec<FieldItem>, NorthError> {
        let outcome = self.list(0, false)?;
        if self.position != self.bytes.len() {
            return Err(error("unexpected character in fields/exclude"));
        }
        Ok(outcome)
    }

    fn list(&mut self, depth: usize, nested_entry: bool) -> Result<Vec<FieldItem>, NorthError> {
        if depth > FIELDS_MAX_DEPTH {
            return Err(error("fields/exclude nesting too deep"));
        }
        let mut elements = Vec::new();
        loop {
            self.count += 1;
            if self.count > SELECTOR_COUNT_MAX {
                return Err(error("too many fields/exclude selectors"));
            }
            let path = self.name_path()?;
            let mut sub = Vec::new();
            if self.bytes.get(self.position) == Some(&b'(') {
                self.position += 1;
                sub = self.list(depth + 1, true)?;
                if self.bytes.get(self.position) != Some(&b')') {
                    return Err(error("unbalanced fields/exclude parentheses"));
                }
                self.position += 1;
            }
            elements.push(FieldItem { path, sub });
            match self.bytes.get(self.position) {
                Some(b';') => {
                    self.position += 1;
                    if self.position >= self.bytes.len() || self.bytes[self.position] == b')' {
                        return Err(error("empty selector in fields/exclude"));
                    }
                }
                Some(b')') if nested_entry => break,
                None if !nested_entry => break,
                _ => return Err(error("invalid fields/exclude separator")),
            }
        }
        Ok(elements)
    }

    fn name_path(&mut self) -> Result<Vec<String>, NorthError> {
        let mut path = Vec::new();
        loop {
            let start = self.position;
            while self.bytes.get(self.position).is_some_and(|c| {
                c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.' | b':')
            }) {
                self.position += 1;
            }
            let name = &self.bytes[start..self.position];
            if name.is_empty() && self.wildcard && self.bytes.get(self.position) == Some(&b'*') {
                self.position += 1;
                path.push("*".to_owned());
            } else {
                let name = std::str::from_utf8(name).map_err(|_| error("invalid node name"))?;
                if !valid_name(name) {
                    return Err(error("node name missing or invalid in fields/exclude"));
                }
                path.push(name.to_owned());
            }
            if self.bytes.get(self.position) != Some(&b'/') {
                break;
            }
            self.position += 1;
        }
        Ok(path)
    }
}

fn valid_name(name: &str) -> bool {
    let mut pieces = name.split(':');
    let first = pieces.next().unwrap_or_default();
    let second = pieces.next();
    if pieces.next().is_some() || second.is_some_and(str::is_empty) || first.is_empty() {
        return false;
    }
    [Some(first), second].into_iter().flatten().all(|piece| {
        let mut chars = piece.bytes();
        chars
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == b'_')
            && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_nested_and_decoded_selection() {
        let outcome = parse(
            "fields=a%2Fb(c;d/e)&depth=%32",
            HttpMethod::Get,
            TargetKind::Data,
        );
        assert!(outcome.is_ok());
        let params = outcome.unwrap_or_default();
        assert_eq!(params.depth, Some(2));
        assert_eq!(
            params.fields.as_ref().map(|v| v[0].path.clone()),
            Some(vec!["a".to_owned(), "b".to_owned()])
        );
    }

    #[test]
    fn rejects_duplicate_and_nesting_beyond_limit() {
        assert!(parse("depth=1&depth=2", HttpMethod::Get, TargetKind::Data).is_err());
        let text = format!("fields={}a{}", "a(".repeat(70), ")".repeat(70));
        assert!(parse(&text, HttpMethod::Get, TargetKind::Data).is_err());
    }

    #[test]
    fn insertion_simple_and_ordered() {
        let first = parse("insert=first", HttpMethod::Post, TargetKind::Data);
        assert!(matches!(
            first,
            Ok(RequestParameters {
                insertion: Some(PositionInsertion::First),
                ..
            })
        ));
        let last = parse("insert=last", HttpMethod::Put, TargetKind::Data);
        assert!(matches!(
            last,
            Ok(RequestParameters {
                insertion: Some(PositionInsertion::Last),
                ..
            })
        ));
        let point = parse(
            "insert=after&point=/restconf/data/ex-req:top/item=b",
            HttpMethod::Post,
            TargetKind::Data,
        );
        assert!(matches!(
            point,
            Ok(RequestParameters {
                insertion: Some(PositionInsertion::After(_)),
                ..
            })
        ));
    }

    #[test]
    fn point_accepts_composite_key_and_encoded_apostrophe() {
        let composite = parse(
            "insert=after&point=/restconf/data/ex-req:top/item=alpha,beta",
            HttpMethod::Post,
            TargetKind::Data,
        );
        let Ok(RequestParameters {
            insertion: Some(PositionInsertion::After(point)),
            ..
        }) = composite
        else {
            panic!("composite point accepted");
        };
        assert!(matches!(
            point.steps().last().map(|step| &step.predicate),
            Some(nos_data::path::Predicate::DataValue(value)) if value == "alpha,beta"
        ));

        let apostrophe = parse(
            "insert=before&point=/restconf/data/ex-req:top/item=O%27Reilly",
            HttpMethod::Post,
            TargetKind::Data,
        );
        let Ok(RequestParameters {
            insertion: Some(PositionInsertion::Before(point)),
            ..
        }) = apostrophe
        else {
            panic!("point with apostrophe accepted");
        };
        assert!(matches!(
            point.steps().last().map(|step| &step.predicate),
            Some(nos_data::path::Predicate::DataValue(value)) if value == "O'Reilly"
        ));
    }

    #[test]
    fn dry_run_is_accepted_on_writes_only_with_a_known_format() {
        let bare = parse("dry-run", HttpMethod::Patch, TargetKind::Data).expect("bare dry-run");
        assert_eq!(bare.dry_run, Some(DryRun::Native));
        let cli = parse("dry-run=cli", HttpMethod::Put, TargetKind::Data).expect("cli");
        assert_eq!(cli.dry_run, Some(DryRun::Cli));
        let xml = parse("dry-run=xml", HttpMethod::Delete, TargetKind::Data).expect("xml");
        assert_eq!(xml.dry_run, Some(DryRun::Xml));
        assert!(parse("dry-run=other", HttpMethod::Post, TargetKind::Data).is_err());
        assert!(parse("dry-run", HttpMethod::Get, TargetKind::Data).is_err());
        assert!(parse("dry-run=cli&dry-run=xml", HttpMethod::Put, TargetKind::Data).is_err());
    }

    #[test]
    fn commit_queue_parameters_are_validated_and_decoded() {
        let params = parse(
            "commit-queue=sync&commit-queue-timeout=5&commit-queue-error-option=rollback-on-error",
            HttpMethod::Patch,
            TargetKind::Data,
        )
        .expect("NSO commit queue parameters");
        let queue = params.commit_queue.expect("queue options");
        assert_eq!(queue.dispatch, nos_txn::commit_queue::Dispatch::Synchronous);
        assert_eq!(queue.timeout, Some(std::time::Duration::from_secs(5)));
        assert_eq!(
            queue.error_option,
            Some(nos_txn::commit_queue::ErrorOption::Rollback)
        );
        assert!(parse("commit-queue=async", HttpMethod::Get, TargetKind::Data).is_err());
        assert!(
            parse(
                "commit-queue=async&commit-queue-timeout=5",
                HttpMethod::Patch,
                TargetKind::Data
            )
            .is_err()
        );
    }

    #[test]
    fn request_max_size_remains_bounded() {
        let mut request = String::from("fields=a");
        while request.len() + 2 <= REQUEST_SIZE_MAX {
            request.push_str(";a");
        }
        let start = std::time::Instant::now();
        let outcome = parse(&request, HttpMethod::Get, TargetKind::Data);
        let duration = start.elapsed();
        assert!(outcome.is_err());
        eprintln!("fields analysis close to 8 KiB : {duration:?}");
    }
}
