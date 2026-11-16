//! Paramètres de requête RESTCONF (contrat de WP402, J4) : `content`, `depth`, `fields`, `exclude`,
//! `with-defaults`, `insert`, `point` (RFC 8040 §4.8 ; `exclude` est l'extension de NSO,
//! `NSO-NB-RCPARAM-06`). Le paramètre `params` de NSO est reporté à J6.
//!
//! Lecteur **pur** (aucun cœur, aucun réseau) : [`parse`] est appelée par `data` et se fuzze
//! seule. Corps : WP413.
//!
//! ```no_run
//! use nos_north::restconf::request::{parse, TargetKind, HttpMethod};
//!
//! # fn exemple() -> Result<(), nos_north::errors::NorthError> {
//! let p = parse("depth=2&content=config", HttpMethod::Get, TargetKind::Data)?;
//! assert!(p.depth.is_some());
//! # Ok(()) }
//! ```

use nos_data::path::DataPath;
use nos_data::defaults::DefaultMode;

use crate::errors::{NorthError, ErrorLabel, ErrorType};

const REQUEST_SIZE_MAX: usize = 8 * 1024;
const FIELDS_MAX_DEPTH: usize = 64;
const SELECTOR_COUNT_MAX: usize = 1024;

/// Méthode HTTP d'une requête RESTCONF.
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
    /// `PATCH` (fusion de données en texte simple, RFC 8040 §4.6.1).
    Patch,
    /// `DELETE`.
    Delete,
    /// `OPTIONS`.
    Options,
}

impl HttpMethod {
    /// Lit le nom d'une méthode (majuscules exactes). `None` pour toute autre. Fonction écrite.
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

/// Genre de la ressource visée : les paramètres permis en dépendent.
///
/// ```
/// use nos_north::restconf::request::TargetKind;
///
/// assert_ne!(TargetKind::Data, TargetKind::Operation);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetKind {
    /// Le datastore ou un nœud de données (`/restconf/data/...`).
    Data,
    /// Une RPC ou une action (`POST`).
    Operation,
    /// La découverte et le monitoring (aucun paramètre sauf `depth`, `fields`).
    Discovery,
}

/// Valeur de `content`.
///
/// ```
/// use nos_north::restconf::request::Content;
///
/// assert_eq!(Content::default(), Content::All);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Content {
    /// `config` : données de configuration seulement.
    Config,
    /// `nonconfig` : données d'état seulement.
    NotConfig,
    /// `all` : les deux (défaut).
    #[default]
    All,
}

/// Position d'une insertion (`insert`, `point`) dans une liste ou une liste de feuilles ordonnée par
/// l'utilisateur (RFC 8040 §4.8.5).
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
    /// `last` (défaut).
    Last,
    /// `before`, avec `point`.
    Before(DataPath),
    /// `after`, avec `point`.
    After(DataPath),
}

/// Un sélecteur de `fields` ou `exclude` : un chemin de noms séparés par `/`, suivi de sous-sélecteurs
/// entre parenthèses séparés par `;` (`a/b(c;d/e)`).
///
/// ```
/// use nos_north::restconf::request::FieldItem;
///
/// let e = FieldItem { path: vec!["interface".to_owned()], sub: Vec::new() };
/// assert_eq!(e.path.len(), 1);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldItem {
    /// Noms (avec préfixe de module éventuel) du chemin.
    pub path: Vec<String>,
    /// Sous-sélecteurs.
    pub sub: Vec<FieldItem>,
}

/// Les paramètres reconnus d'une requête, dans une forme décodée.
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
    /// `depth` : `None` pour `unbounded` ou absent ; sinon 1 à 65 535.
    pub depth: Option<u16>,
    /// `fields` : ne garder que ces nœuds.
    pub fields: Option<Vec<FieldItem>>,
    /// `exclude` (NSO) : retirer ces nœuds. Même syntaxe que `fields`.
    pub exclude: Option<Vec<FieldItem>>,
    /// `with-defaults` : `None` si absent (le mode de base `explicit` s'applique).
    pub with_defaults: Option<DefaultMode>,
    /// `insert` (et `point`).
    pub insertion: Option<PositionInsertion>,
}

/// Décode la partie requête d'un URI (après `?`, sans le `?`), selon la méthode et le genre de
/// ressource.
///
/// Règles : un paramètre inconnu, répété, ou non permis pour cette méthode / ce genre, une valeur
/// hors domaine, un `point` sans `insert` ou un `insert` `before` / `after` sans `point` donnent
/// `Protocol` (`invalid-value`, `400`, `RFC8040-4.8`). `exclude` et `fields` ensemble sont refusés.
/// `filter` et `start-time` (flux d'événements) sont **refusés** en `400` avant J7. Les ressources de
/// découverte (`TargetKind::Discovery`) n'acceptent que `depth` et `fields`.
/// Les valeurs sont décodées en pourcentage (UTF-8). Aucune entrée ne fait paniquer le lecteur.
///
/// # Erreurs
///
/// [`NorthError::Protocol`] comme ci-dessus.
///
/// ```no_run
/// use nos_north::restconf::request::{parse, TargetKind, HttpMethod};
///
/// # fn exemple() -> Result<(), nos_north::errors::NorthError> {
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
        return Err(error("la chaîne de requête dépasse 8 Kio"));
    }
    let mut outcome = RequestParameters::default();
    let mut seen_items = std::collections::HashSet::new();
    let mut insertion: Option<PositionInsertion> = None;
    let mut point: Option<String> = None;
    if request.is_empty() {
        return Ok(outcome);
    }
    for pair in request.split('&') {
        let Some((nom_encode, valeur_encode)) = pair.split_once('=') else {
            return Err(error("paramètre sans signe égal"));
        };
        if nom_encode.is_empty() || pair.is_empty() {
            return Err(error("nom de paramètre vide"));
        }
        let name = decode_percent_request(nom_encode)?;
        let value = decode_percent_request(valeur_encode)?;
        if !seen_items.insert(name.clone()) {
            return Err(error("paramètre répété"));
        }
        match name.as_str() {
            "content" if authorized_read(method, kind) && kind == TargetKind::Data => {
                outcome.content = match value.as_str() {
                    "config" => Content::Config,
                    "nonconfig" => Content::NotConfig,
                    "all" => Content::All,
                    _ => return Err(error("valeur de content inconnue")),
                };
            }
            "depth" if authorized_read(method, kind) => {
                outcome.depth =
                    match value.as_str() {
                        "unbounded" => None,
                        _ => {
                            Some(value.parse::<u16>().ok().filter(|n| *n != 0).ok_or_else(
                                || error("depth doit être compris entre 1 et 65535"),
                            )?)
                        }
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
                        .ok_or_else(|| error("valeur de with-defaults inconnue"))?,
                );
            }
            "insert" if authorized_write(method, kind) => {
                insertion = Some(match value.as_str() {
                    "first" => PositionInsertion::First,
                    "last" => PositionInsertion::Last,
                    "before" | "after" => {
                        // Le point est remplacé par son chemin résolu après l'analyse des paires.
                        if value == "before" {
                            PositionInsertion::Before(DataPath::root())
                        } else {
                            PositionInsertion::After(DataPath::root())
                        }
                    }
                    _ => return Err(error("insert doit valoir first, last, before ou after")),
                });
            }
            "point" if authorized_write(method, kind) => point = Some(value),
            _ => return Err(error("paramètre inconnu ou interdit pour cette ressource")),
        }
    }
    if outcome.fields.is_some() && outcome.exclude.is_some() {
        return Err(error("fields et exclude ne peuvent pas être combinés"));
    }
    match (insertion.take(), point) {
        (Some(PositionInsertion::Before(_)), Some(point)) => {
            insertion = Some(PositionInsertion::Before(parse_point(&point)?))
        }
        (Some(PositionInsertion::After(_)), Some(point)) => {
            insertion = Some(PositionInsertion::After(parse_point(&point)?))
        }
        (Some(PositionInsertion::Before(_) | PositionInsertion::After(_)), None) => {
            return Err(error("insert before ou after exige point"));
        }
        (Some(PositionInsertion::First | PositionInsertion::Last), Some(_))
        | (None, Some(_)) => return Err(error("point exige insert before ou after")),
        (position, None) => insertion = position,
    }
    outcome.insertion = insertion;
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
                return Err(error("séquence %xx incomplète"));
            };
            let Some(high) = hex_digit(hex[0]) else {
                return Err(error("séquence %xx invalide"));
            };
            let Some(low) = hex_digit(hex[1]) else {
                return Err(error("séquence %xx invalide"));
            };
            decoded.push((high << 4) | low);
            i += 3;
        } else {
            decoded.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(decoded).map_err(|_| error("valeur codée qui n'est pas en UTF-8"))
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
        .ok_or_else(|| error("point doit désigner une ressource /restconf/data"))?;
    if path.is_empty() {
        return Err(error("point ne désigne pas une entrée"));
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
    DataPath::parse(&converted).map_err(|_| error("syntaxe du point invalide"))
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
            return Err(error("sélecteur fields/exclude vide"));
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
            return Err(error("caractère inattendu dans fields/exclude"));
        }
        Ok(outcome)
    }

    fn list(
        &mut self,
        depth: usize,
        nested_entry: bool,
    ) -> Result<Vec<FieldItem>, NorthError> {
        if depth > FIELDS_MAX_DEPTH {
            return Err(error("imbrication fields/exclude trop profonde"));
        }
        let mut elements = Vec::new();
        loop {
            self.count += 1;
            if self.count > SELECTOR_COUNT_MAX {
                return Err(error("trop de sélecteurs fields/exclude"));
            }
            let path = self.name_path()?;
            let mut sub = Vec::new();
            if self.bytes.get(self.position) == Some(&b'(') {
                self.position += 1;
                sub = self.list(depth + 1, true)?;
                if self.bytes.get(self.position) != Some(&b')') {
                    return Err(error("parenthèses fields/exclude non équilibrées"));
                }
                self.position += 1;
            }
            elements.push(FieldItem { path, sub });
            match self.bytes.get(self.position) {
                Some(b';') => {
                    self.position += 1;
                    if self.position >= self.bytes.len() || self.bytes[self.position] == b')' {
                        return Err(error("sélecteur vide dans fields/exclude"));
                    }
                }
                Some(b')') if nested_entry => break,
                None if !nested_entry => break,
                _ => return Err(error("séparateur fields/exclude invalide")),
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
                let name = std::str::from_utf8(name).map_err(|_| error("nom de nœud invalide"))?;
                if !valid_name(name) {
                    return Err(error("nom de nœud absent ou invalide dans fields/exclude"));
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
            panic!("point composite accepté");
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
            panic!("point avec apostrophe accepté");
        };
        assert!(matches!(
            point.steps().last().map(|step| &step.predicate),
            Some(nos_data::path::Predicate::DataValue(value)) if value == "O'Reilly"
        ));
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
        eprintln!("analyse fields proche de 8 Kio : {duration:?}");
    }
}
