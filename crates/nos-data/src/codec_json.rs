//! Codec JSON (RFC 7951) des arbres de données YANG.
//!
//! Même forme d'API que [`crate::codec_xml`] : [`decoder_json`] et [`decode_json_detailed`] lisent,
//! [`encoder_json`], [`encode_json_target`] et [`encode_json_to`] écrivent. Les entrées et sorties
//! d'opérations (`rpc`, `action`), que [`DataTree`] ne sait pas représenter, passent par
//! [`OperationTree`], [`decoder_operation_json`] et [`encoder_operation_json`]. Les corps sont à
//! écrire par WP410.
//!
//! # Entrée
//!
//! - Octets UTF-8 (RFC 7951 §5) ; un BOM UTF-8 est toléré (comme le XML). Texte non UTF-8, JSON
//!   invalide, valeur de premier niveau qui n'est pas un objet, texte vide : `JsonMalformed` (ligne
//!   et colonne). Texte plus long que `max_size` : `ExcessiveSize`, contrôlé avant toute
//!   lecture. Aucune entrée ne fait paniquer le lecteur.
//! - **Profondeur** : chaque objet et chaque tableau JSON ouvre un niveau (la valeur de premier
//!   niveau est au niveau 1) ; au-delà de `max_depth` (256 par défaut) :
//!   `ExcessiveDepth`. L'analyseur JSON strict maison conserve l'ordre des membres et le
//!   lexique exact des nombres ; doublons détectés pendant l'analyse. Les tableaux conservent aussi
//!   l'ordre `ordered-by user`. `encode_json_to` construit d'abord la chaîne complète : ce n'est
//!   pas un vrai flux.
//! - Un membre en double dans un même objet (I-JSON, RFC 7951 §7, qui renvoie à RFC 7493 §2.3) :
//!   `DuplicateJsonMember`. Le même nœud écrit sous deux orthographes (`mtu` et `example-network:mtu`)
//!   n'est pas le même nom de membre : `DuplicatedItem`.
//! - Nom de membre (RFC 7951 §4) : `module:name` (nom du **module**, pas son préfixe) ou `name`. Au
//!   premier niveau, le préfixe est obligatoire (sans préfixe : `UnknownNamespace` avec `space`
//!   vide ; module inconnu : `UnknownNamespace` avec le préfixe). Sous un parent, le nom simple
//!   désigne le module du parent ; le nom qualifié du même module est accepté (jamais écrit). Membre
//!   inconnu sous un parent connu : `UnknownPath`.
//! - Formes des valeurs (RFC 7951 §6) : voir la proposition de contrat, section 3. `int64`, `uint64`
//!   et `decimal64` se lisent en chaîne seulement (un nombre JSON : `InvalidValue`) ; un nombre
//!   non entier (`1.5`) ou hors du type pour un type entier : `InvalidValue` ; `decimal64` : la
//!   chaîne `"3.50"` est acceptée en lecture (zéros de fin permis), l'écriture est canonique
//!   (`"3.5"`) ; `empty` est `[null]` ; `identityref` et `instance-identifier` portent des noms de
//!   modules ; l'`instance-identifier` est lu sous ses deux formes (qualifié à chaque pas, ou
//!   seulement au premier pas et aux changements de module).
//! - **`Resource` et `Child`** (RFC 8040 §4.5, §4.4.1) : l'arbre rendu est l'arbre **complet
//!   depuis la racine** : les ancêtres sont créés (conteneurs) et les clés des listes ancêtres sont
//!   tirées du chemin ; le nœud décodé est greffé dessous. `Resource(path)` : exactement un
//!   membre de premier niveau, le nœud désigné par le chemin (autre nœud : `UnknownPath`).
//!   `Child(path)` (corps d'un `POST`, le chemin est celui du **parent**) : exactement un
//!   membre, enfant direct du parent (sinon `UnknownPath`) ; une liste ou une liste de feuilles
//!   s'écrit en tableau d'**une seule** entrée (zéro ou plusieurs : `IncompatibleKind`). Clés du
//!   corps différentes de celles du chemin, ou valeur de liste de feuilles différente de celle du
//!   chemin : `InvalidValue`.
//! - Feuille-liste et liste : tableau JSON ; l'ordre du tableau est l'ordre de l'arbre pour une
//!   entrée `ordered-by user`. Un tableau là où le nœud n'est pas une liste, ou un objet là où le
//!   nœud est une feuille : `IncompatibleKind`. Clés manquantes : `MissingKeys`. Même entrée deux
//!   fois : `DuplicatedItem`. Plusieurs cas d'un choix : `MultipleCases`. `anydata` et `anyxml` :
//!   `IncompatibleKind`. Nœud `config false` avec `scope: Config` : `NodeNotConfig`.
//! - Métadonnées (RFC 7951 §5.7, RFC 7952 §5.2.1) : seul `ietf-netconf-with-defaults:default` est
//!   compris, et seulement avec `metadata_default: true` ; sa valeur est un booléen JSON (sinon
//!   `InvalidValue`). Pour une liste ou une liste de feuilles, `"@name"` est un tableau de même
//!   longueur que `"name"`, dont chaque élément est `null` ou un objet de métadonnées (autre
//!   longueur ou autre forme : `IncompatibleKind`). `"@name"` sans `"name"` : `UnknownPath`. Toute
//!   autre métadonnée est rejetée (`UnknownAttribute`) avec `Unknowns::Reject`, ou ajoutée à la
//!   liste des éléments ignorés avec `Unknowns::Ignore`. `"@@name"` suit l'échappement RFC 7951
//!   d'un nom de donnée qui commence par `@` ; si le schéma ne le connaît pas, il est rejeté ou
//!   ignoré comme membre, pas comme métadonnée.
//! - `Unknowns::Ignore` s'applique aussi aux paramètres inconnus des opérations. Les membres
//!   ignorés par `decode_json_detailed` et les enfants d'opération sont parcourus dans l'ordre du
//!   document.
//!
//! # Sortie canonique (octet pour octet)
//!
//! - Membres de premier niveau et membres qui changent de module : `module:name` ; les autres : `name`.
//! - Ordre des membres : celui de l'arbre ([`DataTree::roots`] et ses enfants), déterministe ;
//!   une entrée `ordered-by user` garde l'ordre de l'arbre.
//! - Compact : aucune espace ni `\n`, `,` et `:` collés. Indenté (`indentation: Some(n)`) : un membre
//!   par ligne, `n` espaces par niveau, `\n` entre les lignes, pas de `\n` final.
//! - Échappement des chaînes : `"` `\` et les caractères de contrôle (`\n`, `\r`, `\t`, `\b`, `\f`
//!   en forme courte, les autres en `\u00XX`) ; rien d'autre n'est échappé (UTF-8 écrit tel quel).
//! - Arbre vide : `{}`. Avec `envelope: Some(EnvelopeJson::Data)` : tout le document est le seul
//!   membre `"ietf-restconf:data"` (RFC 8040 annexe B.3.3). `decoder_json` avec `Data` accepte
//!   les deux formes (document nu, ou seul membre `ietf-restconf:data` qui le contient).
//!   `encode_json_target` n'écrit jamais l'envelope.
//! - `identityref` : toujours qualifié (`module:identité`), même quand l'identité est du module de
//!   la feuille ; le décodeur accepte aussi le nom simple dans ce cas.
//! - `instance-identifier` : le premier pas et tout pas qui change de module portent `module:` ;
//!   les autres pas sont simples ; la même règle vaut pour les noms des prédicats (qualifiés si leur
//!   module n'est pas celui de la liste, RFC 7951 §6.11).
//! - Nœuds marqués par `define_default` : avec `DefaultMode::ReportAllBrands`, le membre
//!   `"@name": {"ietf-netconf-with-defaults:default": true}` est écrit juste avant le membre `name`
//!   (pour une liste de feuilles ou une liste, un tableau `"@name"` parallèle, `null` pour les
//!   éléments non marqués, écrit seulement si au moins un élément est marqué).
//!
//! Exemples chiffrés : proposition de contrat, section 3.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::sync::Arc;

use nos_yang::context::{YangContext, SchemaNodeId};
use nos_yang::schema::{NodeKind, TypeKind, NodeSchema};

use crate::tree::{DataTree, NodeView};
use crate::path::{DataPath, Step, Predicate};
use crate::codec_xml::{ElementIgnore, Unknowns};
use crate::defaults::DefaultMode;
use crate::errors::DataError;
use crate::value::DataValue;
use crate::validation::Scope;

/// Arbre syntaxique JSON propre au décodeur : les objets sont ordonnés et les nombres restent
/// lexicaux afin de ne perdre ni précision entière ni représentation décimale.
#[derive(Debug, Clone, PartialEq)]
enum JsonValue<'a> {
    Object(JsonObject<'a>),
    Array(Vec<JsonValue<'a>>),
    String(String),
    Number(Cow<'a, str>),
    Bool(bool),
    Null,
}

#[derive(Debug, Clone, PartialEq, Default)]
struct JsonObject<'a> {
    fields: Vec<(String, JsonValue<'a>)>,
    index: Option<HashMap<String, usize>>,
}
impl<'a> JsonObject<'a> {
    fn from_entries(fields: Vec<(String, JsonValue<'a>)>) -> Self {
        let index = (fields.len() > 8).then(|| {
            fields
                .iter()
                .enumerate()
                .map(|(i, (key, _))| (key.clone(), i))
                .collect()
        });
        Self { fields, index }
    }
    fn push(&mut self, key: String, value: JsonValue<'a>) {
        let i = self.fields.len();
        if self.index.is_none() && i >= 8 {
            self.index = Some(
                self.fields
                    .iter()
                    .enumerate()
                    .map(|(i, (key, _))| (key.clone(), i))
                    .collect(),
            );
        }
        if let Some(index) = &mut self.index {
            index.insert(key.clone(), i);
        }
        self.fields.push((key, value));
    }
    fn len(&self) -> usize {
        self.fields.len()
    }
    fn is_empty(&self) -> bool {
        self.fields.is_empty()
    }
    fn iter(&self) -> std::slice::Iter<'_, (String, JsonValue<'a>)> {
        self.fields.iter()
    }
    fn get(&self, key: &str) -> Option<&JsonValue<'a>> {
        if let Some(index) = &self.index {
            index
                .get(key)
                .and_then(|i| self.fields.get(*i))
                .map(|(_, v)| v)
        } else {
            self.fields.iter().find(|(k, _)| k == key).map(|(_, v)| v)
        }
    }
    fn contains_key(&self, key: &str) -> bool {
        self.get(key).is_some()
    }
    fn keys(&self) -> impl Iterator<Item = &String> {
        self.fields.iter().map(|(k, _)| k)
    }
    fn remove(&mut self, key: &str) -> Option<JsonValue<'a>> {
        let i = if let Some(index) = &mut self.index {
            index.remove(key)?
        } else {
            self.fields.iter().position(|(k, _)| k == key)?
        };
        let value = self.fields.remove(i).1;
        if self.index.is_some() {
            self.index = Some(
                self.fields
                    .iter()
                    .enumerate()
                    .map(|(i, (key, _))| (key.clone(), i))
                    .collect(),
            );
        }
        Some(value)
    }
    fn insert(&mut self, key: String, value: JsonValue<'a>) {
        let existing = match &self.index {
            Some(index) => index.get(&key).copied(),
            None => self.fields.iter().position(|(k, _)| k == &key),
        };
        if let Some(i) = existing {
            let old = &mut self.fields[i].1;
            *old = value;
        } else {
            self.push(key, value);
        }
    }
}
impl<'a> IntoIterator for JsonObject<'a> {
    type Item = (String, JsonValue<'a>);
    type IntoIter = std::vec::IntoIter<(String, JsonValue<'a>)>;
    fn into_iter(self) -> Self::IntoIter {
        self.fields.into_iter()
    }
}
impl<'b, 'a> IntoIterator for &'b JsonObject<'a> {
    type Item = &'b (String, JsonValue<'a>);
    type IntoIter = std::slice::Iter<'b, (String, JsonValue<'a>)>;
    fn into_iter(self) -> Self::IntoIter {
        self.fields.iter()
    }
}

impl<'a> JsonValue<'a> {
    fn as_object(&self) -> Option<&JsonObject<'_>> {
        if let Self::Object(v) = self {
            Some(v)
        } else {
            None
        }
    }
    fn as_object_mut(&mut self) -> Option<&mut JsonObject<'a>> {
        if let Self::Object(v) = self {
            Some(v)
        } else {
            None
        }
    }
    fn as_array(&self) -> Option<&Vec<Self>> {
        if let Self::Array(v) = self {
            Some(v)
        } else {
            None
        }
    }
    fn as_bool(&self) -> Option<bool> {
        if let Self::Bool(v) = self {
            Some(*v)
        } else {
            None
        }
    }
    fn is_object(&self) -> bool {
        matches!(self, Self::Object(_))
    }
    fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }
    fn rendered(&self) -> String {
        match self {
            Self::Object(fields) => format!(
                "{{{}}}",
                fields
                    .iter()
                    .map(|(k, v)| format!("{}:{}", json_string(k), v.rendered()))
                    .collect::<Vec<_>>()
                    .join(",")
            ),
            Self::Array(values) => format!(
                "[{}]",
                values.iter().map(Self::rendered).collect::<Vec<_>>().join(",")
            ),
            Self::String(s) => json_string(s),
            Self::Number(n) => n.to_string(),
            Self::Bool(b) => b.to_string(),
            Self::Null => "null".to_owned(),
        }
    }
}
impl std::fmt::Display for JsonValue<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.rendered())
    }
}

#[derive(Debug)]
enum ParseJsonError {
    Malformed(usize, String),
    Duplicate(String, Vec<String>),
    Depth,
    TooManyValues,
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    limit: usize,
    values: usize,
    max_values: usize,
}

impl<'a> JsonParser<'a> {
    fn parse(bytes: &'a [u8], limit: usize) -> Result<JsonValue<'a>, ParseJsonError> {
        let mut p = Self {
            bytes,
            pos: 0,
            limit,
            values: 0,
            max_values: (bytes.len() / 2 + 1).min(1_000_000),
        };
        p.ws();
        let value = p.value(0, &mut Vec::new())?;
        p.ws();
        if p.pos != bytes.len() {
            return Err(ParseJsonError::Malformed(
                p.pos,
                "données après la valeur JSON".to_owned(),
            ));
        }
        Ok(value)
    }
    fn ws(&mut self) {
        while self
            .bytes
            .get(self.pos)
            .is_some_and(|b| matches!(b, b' ' | b'\n' | b'\r' | b'\t'))
        {
            self.pos += 1;
        }
    }
    fn value(
        &mut self,
        parent_depth: usize,
        parents: &mut Vec<String>,
    ) -> Result<JsonValue<'a>, ParseJsonError> {
        self.ws();
        let Some(&b) = self.bytes.get(self.pos) else {
            return Err(ParseJsonError::Malformed(
                self.pos,
                "valeur attendue".to_owned(),
            ));
        };
        if self.values >= self.max_values {
            return Err(ParseJsonError::TooManyValues);
        }
        self.values += 1;
        match b {
            b'{' | b'[' => {
                let depth = parent_depth + 1;
                if depth > self.limit {
                    return Err(ParseJsonError::Depth);
                }
                self.pos += 1;
                if b == b'{' {
                    self.ws();
                    let mut members = JsonObject::default();

                    if self.consume(b'}') {
                        return Ok(JsonValue::Object(members));
                    }
                    loop {
                        self.ws();
                        let key = self.chain()?;
                        if members.contains_key(&key) {
                            return Err(ParseJsonError::Duplicate(key, parents.clone()));
                        }
                        self.ws();
                        self.wait_byte(b':', "':' attendu après le nom")?;
                        parents.push(key.clone());
                        let value = self.value(depth, parents)?;
                        parents.pop();
                        members.push(key, value);
                        self.ws();
                        if self.consume(b'}') {
                            break;
                        }
                        self.wait_byte(b',', "',' ou '}' attendu")?;
                        if self.bytes.get(self.pos) == Some(&b'}') {
                            return Err(ParseJsonError::Malformed(
                                self.pos,
                                "virgule finale interdite".to_owned(),
                            ));
                        }
                    }
                    Ok(JsonValue::Object(members))
                } else {
                    self.ws();
                    let mut values = Vec::new();
                    if self.consume(b']') {
                        return Ok(JsonValue::Array(values));
                    }
                    loop {
                        values.push(self.value(depth, parents)?);
                        self.ws();
                        if self.consume(b']') {
                            break;
                        }
                        self.wait_byte(b',', "',' ou ']' attendu")?;
                        if self.bytes.get(self.pos) == Some(&b']') {
                            return Err(ParseJsonError::Malformed(
                                self.pos,
                                "virgule finale interdite".to_owned(),
                            ));
                        }
                    }
                    Ok(JsonValue::Array(values))
                }
            }
            b'"' => self.chain().map(JsonValue::String),
            b't' => self.literal(b"true", JsonValue::Bool(true)),
            b'f' => self.literal(b"false", JsonValue::Bool(false)),
            b'n' => self.literal(b"null", JsonValue::Null),
            b'-' | b'0'..=b'9' => self.count(),
            _ => Err(ParseJsonError::Malformed(
                self.pos,
                "valeur JSON invalide".to_owned(),
            )),
        }
    }
    fn consume(&mut self, b: u8) -> bool {
        if self.bytes.get(self.pos) == Some(&b) {
            self.pos += 1;
            true
        } else {
            false
        }
    }
    fn wait_byte(&mut self, b: u8, why: &str) -> Result<(), ParseJsonError> {
        if self.consume(b) {
            Ok(())
        } else {
            Err(ParseJsonError::Malformed(self.pos, why.to_owned()))
        }
    }
    fn literal(
        &mut self,
        expected: &[u8],
        value: JsonValue<'a>,
    ) -> Result<JsonValue<'a>, ParseJsonError> {
        if self.bytes.get(self.pos..self.pos + expected.len()) == Some(expected) {
            self.pos += expected.len();
            Ok(value)
        } else {
            Err(ParseJsonError::Malformed(
                self.pos,
                "littéral JSON invalide".to_owned(),
            ))
        }
    }
    fn chain(&mut self) -> Result<String, ParseJsonError> {
        self.wait_byte(b'"', "chaîne attendue")?;
        let mut out = String::new();
        let mut segment = self.pos;
        loop {
            let b = *self.bytes.get(self.pos).ok_or_else(|| {
                ParseJsonError::Malformed(self.pos, "chaîne non terminée".to_owned())
            })?;
            match b {
                b'"' => {
                    let s = std::str::from_utf8(&self.bytes[segment..self.pos]).map_err(|e| {
                        ParseJsonError::Malformed(
                            segment + e.valid_up_to(),
                            "UTF-8 invalide".to_owned(),
                        )
                    })?;
                    out.push_str(s);
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    let s = std::str::from_utf8(&self.bytes[segment..self.pos]).map_err(|e| {
                        ParseJsonError::Malformed(
                            segment + e.valid_up_to(),
                            "UTF-8 invalide".to_owned(),
                        )
                    })?;
                    out.push_str(s);
                    self.pos += 1;
                    let esc = *self.bytes.get(self.pos).ok_or_else(|| {
                        ParseJsonError::Malformed(self.pos, "échappement incomplet".to_owned())
                    })?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let first = self.hex4()?;
                            let scalar = if (0xD800..=0xDBFF).contains(&first) {
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err(ParseJsonError::Malformed(
                                        self.pos,
                                        "paire de substitution incomplète".to_owned(),
                                    ));
                                }
                                self.pos += 2;
                                let second = self.hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&second) {
                                    return Err(ParseJsonError::Malformed(
                                        self.pos - 4,
                                        "paire de substitution invalide".to_owned(),
                                    ));
                                }
                                0x10000
                                    + (((first - 0xD800) as u32) << 10)
                                    + (second - 0xDC00) as u32
                            } else if (0xDC00..=0xDFFF).contains(&first) {
                                return Err(ParseJsonError::Malformed(
                                    self.pos - 4,
                                    "substitut isolé".to_owned(),
                                ));
                            } else {
                                first as u32
                            };
                            out.push(char::from_u32(scalar).ok_or_else(|| {
                                ParseJsonError::Malformed(
                                    self.pos,
                                    "point de code invalide".to_owned(),
                                )
                            })?);
                        }
                        _ => {
                            return Err(ParseJsonError::Malformed(
                                self.pos - 1,
                                "échappement JSON invalide".to_owned(),
                            ));
                        }
                    }
                    segment = self.pos;
                }
                0..=0x1f => {
                    return Err(ParseJsonError::Malformed(
                        self.pos,
                        "caractère de contrôle non échappé".to_owned(),
                    ));
                }
                _ => self.pos += 1,
            }
        }
    }
    fn hex4(&mut self) -> Result<u16, ParseJsonError> {
        let mut n = 0u16;
        for _ in 0..4 {
            let b = *self.bytes.get(self.pos).ok_or_else(|| {
                ParseJsonError::Malformed(self.pos, "échappement unicode incomplet".to_owned())
            })?;
            self.pos += 1;
            let d = match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                b'A'..=b'F' => b - b'A' + 10,
                _ => {
                    return Err(ParseJsonError::Malformed(
                        self.pos - 1,
                        "chiffre hexadécimal attendu".to_owned(),
                    ));
                }
            };
            n = (n << 4) | d as u16;
        }
        Ok(n)
    }
    fn count(&mut self) -> Result<JsonValue<'a>, ParseJsonError> {
        let start = self.pos;
        self.consume(b'-');
        match self.bytes.get(self.pos) {
            Some(b'0') => {
                self.pos += 1;
                if self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                    return Err(ParseJsonError::Malformed(
                        self.pos,
                        "zéro initial interdit".to_owned(),
                    ));
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                    self.pos += 1;
                }
            }
            _ => {
                return Err(ParseJsonError::Malformed(
                    self.pos,
                    "chiffre attendu".to_owned(),
                ));
            }
        }
        if self.consume(b'.') {
            let before = self.pos;
            while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                self.pos += 1;
            }
            if before == self.pos {
                return Err(ParseJsonError::Malformed(
                    self.pos,
                    "chiffre attendu après le point".to_owned(),
                ));
            }
        }
        if self
            .bytes
            .get(self.pos)
            .is_some_and(|b| matches!(b, b'e' | b'E'))
        {
            self.pos += 1;
            if self
                .bytes
                .get(self.pos)
                .is_some_and(|b| matches!(b, b'+' | b'-'))
            {
                self.pos += 1;
            }
            let before = self.pos;
            while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                self.pos += 1;
            }
            if before == self.pos {
                return Err(ParseJsonError::Malformed(
                    self.pos,
                    "exposant incomplet".to_owned(),
                ));
            }
        }
        let number = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|e| {
            ParseJsonError::Malformed(start + e.valid_up_to(), "nombre UTF-8 invalide".to_owned())
        })?;
        Ok(JsonValue::Number(Cow::Borrowed(number)))
    }
}

/// Options de décodage JSON.
///
/// ```
/// use nos_data::codec_json::JsonDecodingOptions;
/// use nos_data::codec_xml::Unknowns;
/// use nos_data::validation::Scope;
///
/// let o = JsonDecodingOptions::default();
/// assert_eq!(
///     (o.scope, o.unknown_fields, o.metadata_default, o.max_depth, o.max_size),
///     (Scope::Config, Unknowns::Reject, false, 256, 16 * 1024 * 1024),
/// );
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct JsonDecodingOptions {
    /// `Config` : un nœud `config false` est refusé (`NodeNotConfig`). `All` : permis.
    pub scope: Scope,
    /// Traitement des membres et métadonnées inconnus. **Recommandation : `Reject`** pour toute
    /// synchronisation ; `Ignore` est réservé à l'exploration, avec [`decode_json_detailed`].
    pub unknown_fields: Unknowns,
    /// Lire la métadonnée `ietf-netconf-with-defaults:default` : `true` marque le nœud par
    /// `define_default` (sa valeur doit être un défaut effectif du nœud, sinon `InvalidValue`).
    /// Si `false`, cette métadonnée est traitée comme une métadonnée inconnue.
    pub metadata_default: bool,
    /// Imbrication maximale des objets et tableaux JSON (chacun compte pour un niveau) ; au-delà :
    /// `ExcessiveDepth`. Le défaut est 256.
    pub max_depth: usize,
    /// Taille maximale du texte en octets ; au-delà : `ExcessiveSize`.
    pub max_size: usize,
}

impl Default for JsonDecodingOptions {
    /// `Config`, `Reject`, `metadata_default: false`, `max_depth: 256`, `max_size: 16 Mio`.
    ///
    /// ```
    /// use nos_data::codec_json::JsonDecodingOptions;
    ///
    /// assert_eq!(JsonDecodingOptions::default().max_depth, 256);
    /// ```
    fn default() -> JsonDecodingOptions {
        JsonDecodingOptions {
            scope: Scope::Config,
            unknown_fields: Unknowns::Reject,
            metadata_default: false,
            max_depth: 256,
            max_size: 16 * 1024 * 1024,
        }
    }
}

/// Options d'encodage JSON.
///
/// ```
/// use nos_data::codec_json::JsonEncodingOptions;
/// use nos_data::defaults::DefaultMode;
/// use nos_data::validation::Scope;
///
/// let o = JsonEncodingOptions::default();
/// assert_eq!(
///     (o.indentation, o.defaults_mode, o.scope, o.envelope),
///     (None, DefaultMode::Explicit, Scope::Config, None),
/// );
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct JsonEncodingOptions {
    /// `None` : compact. `Some(n)` : indenté de `n` espaces par niveau.
    pub indentation: Option<u8>,
    /// Mode `with-defaults` de l'écriture (RFC 6243). `Explicit` par défaut, le mode de base du
    /// serveur. `ReportAllBrands` écrit la métadonnée `default` sur chaque nœud marqué.
    pub defaults_mode: DefaultMode,
    /// `Config` : les nœuds `config false` ne sont pas écrits. `All` : tout est écrit.
    pub scope: Scope,
    /// Enveloppe RESTCONF autour du document de [`encoder_json`], ou `None`. Sans effet sur
    /// [`encode_json_target`].
    pub envelope: Option<EnvelopeJson>,
}

/// Enveloppe RESTCONF écrite autour du document (comme `Envelope` du codec XML).
///
/// ```
/// use nos_data::codec_json::EnvelopeJson;
///
/// assert_eq!(EnvelopeJson::Data, EnvelopeJson::Data);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EnvelopeJson {
    /// `{"ietf-restconf:data": {...}}` (RFC 8040 annexe B.3.3, réponse à un `GET` du datastore).
    Data,
}

impl Default for JsonEncodingOptions {
    /// Compact, `DefaultMode::Explicit`, `Scope::Config`, sans enveloppe.
    ///
    /// ```
    /// use nos_data::codec_json::JsonEncodingOptions;
    ///
    /// assert_eq!(JsonEncodingOptions::default().indentation, None);
    /// ```
    fn default() -> JsonEncodingOptions {
        JsonEncodingOptions {
            indentation: None,
            defaults_mode: DefaultMode::Explicit,
            scope: Scope::Config,
            envelope: None,
        }
    }
}

/// Ce que le texte JSON à décoder représente.
///
/// ```
/// use nos_data::path::DataPath;
/// use nos_data::codec_json::JsonDecodingContext;
///
/// let c = JsonDecodingContext::Resource(DataPath::root());
/// assert_ne!(c, JsonDecodingContext::Data);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonDecodingContext {
    /// Document complet d'un datastore : plusieurs membres de premier niveau permis ; l'enveloppe
    /// `ietf-restconf:data` est acceptée.
    Data,
    /// Corps d'une requête RESTCONF `PUT` ou `PATCH` (RFC 8040 §4.5) : exactement un membre de
    /// premier niveau, qui doit être le nœud désigné par le chemin (sinon `UnknownPath`). L'arbre
    /// rendu est complet depuis la racine (ancêtres et clés tirés du chemin). Clés ou valeur
    /// différentes de celles du chemin : `InvalidValue`.
    Resource(DataPath),
    /// Corps d'une requête RESTCONF `POST` de création (RFC 8040 §4.4.1) : le chemin est celui du
    /// **parent** ; exactement un membre, enfant direct du parent ; liste et liste de feuilles en
    /// tableau d'une seule entrée (sinon `IncompatibleKind`). L'arbre rendu est complet depuis la
    /// racine, comme pour `Resource`.
    Child(DataPath),
    /// Entrée de l'opération (`rpc` ou `action`) désignée par le chemin : un seul membre
    /// `module:input`. Pour [`decoder_operation_json`] seulement.
    OperationEntry(DataPath),
    /// Sortie de l'opération désignée par le chemin : un seul membre `module:output`. Pour
    /// [`decoder_operation_json`] seulement.
    OperationOutput(DataPath),
}

/// Côté d'une opération : ses paramètres (`input`) ou son résultat (`output`).
///
/// ```
/// use nos_data::codec_json::OperationDirection;
///
/// assert_ne!(OperationDirection::Entry, OperationDirection::Output);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperationDirection {
    /// `input`.
    Entry,
    /// `output`.
    Output,
}

/// Un nœud d'une entrée ou sortie d'opération, adressé par son identifiant de schéma.
///
/// ```no_run
/// use nos_data::codec_json::NodeOperation;
/// use nos_data::value::DataValue;
/// # fn exemple(id: nos_yang::context::SchemaNodeId) {
/// let n = NodeOperation::Leaf { node: id, value: DataValue::Uint16(9) };
/// assert!(matches!(n, NodeOperation::Leaf { .. }));
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeOperation {
    /// Feuille et sa valeur.
    Leaf {
        /// Nœud de schéma de la feuille.
        node: SchemaNodeId,
        /// La valeur.
        value: DataValue,
    },
    /// Une valeur d'une liste de feuilles (l'ordre du vecteur parent fait foi).
    ListLeaf {
        /// Nœud de schéma de la liste de feuilles.
        node: SchemaNodeId,
        /// La valeur.
        value: DataValue,
    },
    /// Conteneur et ses enfants.
    Container {
        /// Nœud de schéma du conteneur.
        node: SchemaNodeId,
        /// Enfants, dans l'ordre du document.
        children: Vec<NodeOperation>,
    },
    /// Une entrée de liste : ses clés (dans l'ordre de la clause `key`) et ses autres enfants.
    List {
        /// Nœud de schéma de la liste.
        node: SchemaNodeId,
        /// Nœud de schéma de chaque clé et sa valeur, dans l'ordre de la clause `key`.
        keys: Vec<(SchemaNodeId, DataValue)>,
        /// Enfants autres que les clés.
        children: Vec<NodeOperation>,
    },
}

/// Entrée ou sortie d'une opération (`rpc` ou `action`), lue ou écrite en JSON. Ne touche pas à
/// [`DataTree`] (contrat de nos-data inchangé).
///
/// ```no_run
/// use nos_data::codec_json::OperationDirection;
/// # fn exemple(a: &nos_data::codec_json::OperationTree) {
/// assert_eq!(a.direction, OperationDirection::Entry);
/// assert!(a.nodes.len() < 100);
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct OperationTree {
    /// Le contexte de schéma.
    pub schema: Arc<YangContext>,
    /// Chemin de l'opération (`rpc` : chemin de premier niveau ; `action` : chemin du nœud qui la
    /// porte, avec les clés, suivi de son nom).
    pub operation: DataPath,
    /// Entrée ou sortie.
    pub direction: OperationDirection,
    /// Nœuds de premier niveau de l'entrée ou de la sortie, dans l'ordre du document.
    pub nodes: Vec<NodeOperation>,
}

impl PartialEq for OperationTree {
    /// Égalité des opérations : même chemin, même sens, mêmes nœuds, et même schéma (le même
    /// `Arc`, ou deux schémas de même empreinte).
    ///
    /// ```no_run
    /// # fn exemple(a: &nos_data::codec_json::OperationTree, b: &nos_data::codec_json::OperationTree) {
    /// assert!(a == &a.clone() && a != b);
    /// # }
    /// ```
    fn eq(&self, other: &OperationTree) -> bool {
        (Arc::ptr_eq(&self.schema, &other.schema)
            || self.schema.fingerprint() == other.schema.fingerprint())
            && self.operation == other.operation
            && self.direction == other.direction
            && self.nodes == other.nodes
    }
}

/// Décode un document JSON de données (RFC 7951) en arbre, avec le schéma. Règles : documentation du
/// module (dont l'arbre rendu pour `Resource` et `Child`). Les contextes `OperationEntry` et
/// `OperationOutput` sont refusés par `IncompatibleKind` (utiliser [`decoder_operation_json`]).
///
/// Erreurs : `JsonMalformed`, `ExcessiveSize`, `ExcessiveDepth`, `DuplicateJsonMember`,
/// `UnknownNamespace`, `UnknownPath`, `MissingKeys`, `InvalidValue`, `IncompatibleKind`,
/// `DuplicatedItem`, `MultipleCases`, `NodeNotConfig`, `UnknownAttribute`.
///
/// ```no_run
/// use nos_data::codec_json::{decoder_json, JsonDecodingContext, JsonDecodingOptions};
/// # fn exemple(ctx: &std::sync::Arc<nos_yang::context::YangContext>) -> Result<(), nos_data::errors::DataError> {
/// let json = br#"{"example-network:network":{"description":"core"}}"#;
/// let tree = decoder_json(ctx, json, &JsonDecodingContext::Data, &JsonDecodingOptions::default())?;
/// assert_eq!(tree.size(), 2);
/// # Ok(()) }
/// ```
pub fn decoder_json(
    schema: &Arc<YangContext>,
    bytes: &[u8],
    context: &JsonDecodingContext,
    options: &JsonDecodingOptions,
) -> Result<DataTree, DataError> {
    decode_json_detailed(schema, bytes, context, options).map(|(a, _)| a)
}

/// Comme [`decoder_json`], et rend en plus la liste des membres et métadonnées ignorés (toujours
/// vide avec `Unknowns::Reject`), dans l'ordre du document. Pour un membre ignoré,
/// [`ElementIgnore::space`] est le **nom du module** (vide s'il n'y en avait pas) ;
/// `is_attribute` vaut `true` pour une métadonnée (`@name`).
///
/// ```no_run
/// use nos_data::codec_json::{decode_json_detailed, JsonDecodingContext, JsonDecodingOptions};
/// use nos_data::codec_xml::Unknowns;
/// # fn exemple(ctx: &std::sync::Arc<nos_yang::context::YangContext>, json: &[u8]) -> Result<(), nos_data::errors::DataError> {
/// let opt = JsonDecodingOptions { unknown_fields: Unknowns::Ignore, ..JsonDecodingOptions::default() };
/// let (tree, ignored_fields) = decode_json_detailed(ctx, json, &JsonDecodingContext::Data, &opt)?;
/// println!("{} nœuds, {} ignorés", tree.size(), ignored_fields.len());
/// # Ok(()) }
/// ```
pub fn decode_json_detailed(
    schema: &Arc<YangContext>,
    bytes: &[u8],
    context: &JsonDecodingContext,
    options: &JsonDecodingOptions,
) -> Result<(DataTree, Vec<ElementIgnore>), DataError> {
    let text = prepare_json(bytes, options)?;
    let mut root = parse_json(text, options)?;
    let Some(obj) = root.as_object() else {
        return Err(root_object_error(
            text,
            "la valeur JSON de premier niveau doit être un objet",
        ));
    };
    if matches!(context, JsonDecodingContext::Data)
        && obj.contains_key("ietf-restconf:data")
        && obj.len() != 1
    {
        return Err(kind(
            &DataPath::root(),
            "l'envelope ietf-restconf:data doit être le seul membre de premier niveau",
        ));
    }
    let wrapped = matches!(context, JsonDecodingContext::Data)
        && obj.len() == 1
        && obj
            .get("ietf-restconf:data")
            .is_some_and(JsonValue::is_object);
    let mut document = if wrapped {
        root
            .as_object_mut()
            .and_then(|m| m.remove("ietf-restconf:data"))
            .unwrap_or(JsonValue::Null)
    } else {
        root
    };
    if let JsonDecodingContext::Resource(_) | JsonDecodingContext::Child(_) = context {
        document = wrap_context(schema, document, context)?;
    } else if matches!(
        context,
        JsonDecodingContext::OperationEntry(_) | JsonDecodingContext::OperationOutput(_)
    ) {
        return Err(kind(
            &DataPath::root(),
            "ce contexte exige decoder_operation_json",
        ));
    }
    let Some(data) = document.as_object() else {
        return Err(root_object_error(
            text,
            "la valeur JSON de premier niveau doit être un objet",
        ));
    };
    let mut tree = DataTree::new(schema.clone());
    let mut ignored_fields = Vec::new();
    let mut seen_items = HashSet::new();
    let mut meta_views = HashSet::new();
    let roots = schema.roots();
    let mut root_marks = Vec::new();
    for (key, value) in data {
        if key.starts_with('@') {
            if !key.starts_with("@@") && options.metadata_default {
                let attr = key.strip_prefix('@').unwrap_or(key);
                let (module, local) = attr
                    .split_once(':')
                    .map_or((None, attr), |(m, n)| (Some(m), n));
                let Some(sibling) = roots
                    .iter()
                    .find(|n| n.name() == local && module.is_none_or(|m| n.module() == m))
                    .copied()
                else {
                    if options.unknown_fields == Unknowns::Ignore {
                        ignored_fields.push(ElementIgnore {
                            parent: DataPath::root(),
                            space: module.unwrap_or("").to_owned(),
                            name: local.to_owned(),
                            is_attribute: true,
                        });
                        continue;
                    }
                    return Err(DataError::UnknownPath {
                        path: DataPath::root().join(Step::simple(module, local)),
                    });
                };
                let path = DataPath::root()
                    .join(Step::simple(Some(sibling.module()), sibling.name()));
                if !meta_views.insert(sibling.id()) {
                    return Err(DataError::DuplicatedItem { path: path });
                }
                match sibling.kind() {
                    NodeKind::Leaf => {
                        verify_meta_extra(value, &path, options, &mut ignored_fields)?;
                        let flag = value
                            .as_object()
                            .and_then(|m| m.get("ietf-netconf-with-defaults:default"))
                            .map(|v| metadata_flag_value(v, &path))
                            .transpose()?
                            .unwrap_or(false);
                        root_marks.push((sibling, value.clone(), flag));
                    }
                    NodeKind::LeavesList => {
                        let tags = value
                            .as_array()
                            .ok_or_else(|| kind(&path, "tableau de métadonnées attendu"))?;
                        for tag in tags {
                            if !tag.is_null() {
                                verify_meta_extra(tag, &path, options, &mut ignored_fields)?;
                            }
                        }
                        root_marks.push((sibling, value.clone(), false));
                    }
                    _ => return Err(kind(&path, "métadonnée sur ce genre non prise en charge")),
                }
                continue;
            }
            if options.unknown_fields == Unknowns::Ignore {
                let (name, is_attribute) = if let Some(escaped) = key.strip_prefix("@@") {
                    (format!("@{escaped}"), false)
                } else {
                    (key.strip_prefix('@').unwrap_or(key).to_owned(), true)
                };
                ignored_fields.push(ElementIgnore {
                    parent: DataPath::root(),
                    space: String::new(),
                    name,
                    is_attribute,
                });
                continue;
            }
            return Err(DataError::UnknownAttribute {
                path: DataPath::root(),
                attribute: key.clone(),
            });
        }
        let Some((module, name)) = key.split_once(':') else {
            return Err(DataError::UnknownNamespace {
                space: String::new(),
            });
        };
        if schema.module(module).is_none() {
            if options.unknown_fields == Unknowns::Ignore {
                ignored_fields.push(ElementIgnore {
                    parent: DataPath::root(),
                    space: module.to_owned(),
                    name: name.to_owned(),
                    is_attribute: false,
                });
                continue;
            }
            return Err(DataError::UnknownNamespace {
                space: module.to_owned(),
            });
        }
        let Some(node) = roots
            .iter()
            .find(|n| n.module() == module && n.name() == name)
            .copied()
        else {
            if options.unknown_fields == Unknowns::Ignore {
                ignored_fields.push(ElementIgnore {
                    parent: DataPath::root(),
                    space: module.to_owned(),
                    name: name.to_owned(),
                    is_attribute: false,
                });
                continue;
            }
            return Err(DataError::UnknownPath {
                path: DataPath::root().join(Step::simple(Some(module), name)),
            });
        };
        decode_node(
            &mut tree,
            node,
            value,
            &DataPath::root(),
            options,
            &mut ignored_fields,
            &mut seen_items,
        )?;
    }
    for (node, mark, marked) in root_marks {
        let path = DataPath::root().join(Step::simple(Some(node.module()), node.name()));
        let value_key = format!("{}:{}", node.module(), node.name());
        let Some(root_value) = data.get(&value_key) else {
            return Err(DataError::UnknownPath { path: path });
        };
        if node.kind() == NodeKind::Leaf && marked {
            if let Some(value) = tree.obtain(&path).and_then(|v| v.value()).cloned() {
                verify_default_value(node, &value, &path)?;
                tree.delete(&path)?;
                tree.define_default(&path, value)?;
            }
        } else if node.kind() == NodeKind::LeavesList {
            let values = root_value
                .as_array()
                .ok_or_else(|| DataError::UnknownPath {
                    path: path.clone(),
                })?;
            let tags = mark
                .as_array()
                .ok_or_else(|| kind(&path, "tableau parallèle de métadonnées attendu"))?;
            if values.len() != tags.len() {
                return Err(kind(
                    &path,
                    "longueurs des tableaux de métadonnées et de valeurs différentes",
                ));
            }
            for (value, tag) in values.iter().zip(tags) {
                if tag.as_object().is_some() && metadata_flag(tag, &path, node.name())? {
                    let typed = scalar(schema, node, value, &path)?;
                    verify_default_value(node, &typed, &path)?;
                    let item = path.join(Step::new_value(
                        Some(node.module()),
                        node.name(),
                        Predicate::DataValue(typed.canonical_form()),
                    ));
                    tree.delete(&item)?;
                    tree.define_default(&item, typed)?;
                }
            }
        }
    }
    Ok((tree, ignored_fields))
}

fn wrap_context<'a>(
    ctx: &Arc<YangContext>,
    doc: JsonValue<'a>,
    context: &JsonDecodingContext,
) -> Result<JsonValue<'a>, DataError> {
    let (path, resource) = match context {
        JsonDecodingContext::Resource(p) => (p, true),
        JsonDecodingContext::Child(p) => (p, false),
        _ => return Ok(doc),
    };
    let JsonValue::Object(current) = doc else {
        return Err(kind(&DataPath::root(), "objet JSON attendu"));
    };
    if current.len() != 1 {
        return Err(kind(
            &DataPath::root(),
            "un seul membre est attendu dans ce contexte",
        ));
    }
    let (received, value) = match current.into_iter().next() {
        Some(x) => x,
        None => return Err(kind(&DataPath::root(), "un membre est attendu")),
    };
    let (modu, local) =
        received
            .split_once(':')
            .ok_or_else(|| DataError::UnknownNamespace {
                space: String::new(),
            })?;
    let steps = path.steps();
    if resource && steps.is_empty() {
        return Err(kind(path, "le chemin racine ne désigne aucun nœud"));
    }
    let target_index = if resource {
        steps.len() - 1
    } else {
        steps.len()
    };
    let parent_schema = if target_index == 0 {
        None
    } else {
        Some(
            ctx.node(&schema_path(steps, target_index - 1))
                .map_err(|_| DataError::UnknownPath {
                    path: path.clone(),
                })?,
        )
    };
    let target = if resource {
        Some(
            ctx.node(&schema_path(steps, steps.len() - 1))
                .map_err(|_| DataError::UnknownPath {
                    path: path.clone(),
                })?,
        )
    } else if target_index == 0 {
        ctx.roots()
            .into_iter()
            .find(|n| n.module() == modu && n.name() == local)
    } else {
        parent_schema.and_then(|p| p.child(Some(modu), local))
    };
    let Some(target) = target else {
        return Err(DataError::UnknownPath {
            path: path.clone(),
        });
    };
    if target.module() != modu || target.name() != local {
        return Err(DataError::UnknownPath {
            path: path.clone(),
        });
    }
    let singleton = Some(target);
    if matches!(
        singleton.map(|n| n.kind()),
        Some(NodeKind::List | NodeKind::LeavesList)
    ) {
        let Some(items) = value.as_array() else {
            return Err(kind(path, "tableau requis pour une liste"));
        };
        if items.len() != 1 {
            return Err(kind(path, "une seule entrée est requise dans ce contexte"));
        }
        if resource && let Predicate::Keys(expected) = &steps[steps.len() - 1].predicate {
            let item = items
                .first()
                .and_then(JsonValue::as_object)
                .ok_or_else(|| kind(path, "entrée de liste objet attendue"))?;
            for (k, v) in expected {
                let list = ctx
                    .node(&schema_path(steps, steps.len() - 1))
                    .map_err(|_| DataError::UnknownPath {
                        path: path.clone(),
                    })?;
                let key = list.keys().into_iter().find(|key| key.name() == k);
                let canonical = if let Some(key) = key {
                    let key_value = item
                        .get(k)
                        .or_else(|| item.get(&format!("{}:{k}", key.module())))
                        .ok_or_else(|| DataError::MissingKeys {
                            path: path.clone(),
                            keys: vec![k.clone()],
                        })?;
                    Some(scalar(ctx, key, key_value, path)?.canonical_form())
                } else {
                    None
                };
                let expected_canonical =
                    if let Some(key) = list.keys().into_iter().find(|key| key.name() == k) {
                        DataValue::from_lexical(key, v)?.canonical_form()
                    } else {
                        v.clone()
                    };
                if canonical.as_deref() != Some(expected_canonical.as_str()) {
                    return Err(DataError::InvalidValue {
                        path: path.clone(),
                        value: item
                            .get(k)
                            .map_or_else(|| "<absent>".to_owned(), value_short),
                        reason: format!("la clé {k} diffère du chemin de ressource"),
                        label_app: None,
                    });
                }
            }
        }
        if resource && let Predicate::DataValue(expected) = &steps[steps.len() - 1].predicate {
            let typed = ctx
                .node(&schema_path(steps, steps.len() - 1))
                .map_err(|_| DataError::UnknownPath {
                    path: path.clone(),
                })?;
            let received = items
                .first()
                .ok_or_else(|| kind(path, "valeur de liste de feuilles absente"))?;
            let actual = scalar(ctx, typed, received, path)?.canonical_form();
            let expected_canonical = DataValue::from_lexical(typed, expected)?.canonical_form();
            if actual != expected_canonical {
                return Err(DataError::InvalidValue {
                    path: path.clone(),
                    value: value_short(received),
                    reason: "la valeur diffère du chemin de ressource".to_owned(),
                    label_app: None,
                });
            }
        }
    } else if resource && let Predicate::DataValue(expected) = &steps[steps.len() - 1].predicate {
        let typed = ctx
            .node(&schema_path(steps, steps.len() - 1))
            .map_err(|_| DataError::UnknownPath {
                path: path.clone(),
            })?;
        let actual = scalar(ctx, typed, &value, path)?.canonical_form();
        let expected_canonical = DataValue::from_lexical(typed, expected)?.canonical_form();
        if actual != expected_canonical {
            return Err(DataError::InvalidValue {
                path: path.clone(),
                value: value_short(&value),
                reason: "la valeur diffère du chemin de ressource".to_owned(),
                label_app: None,
            });
        }
    }
    if !resource && value.as_object().is_some_and(JsonObject::is_empty) {
        return Err(DataError::MissingKeys {
            path: path.clone(),
            keys: vec!["entrée du corps".to_owned()],
        });
    }
    let mut wrapped = JsonValue::Object(JsonObject::from_entries(vec![(received, value)]));
    let wrap_count = if resource {
        steps.len().saturating_sub(1)
    } else {
        steps.len()
    };
    for idx in (0..wrap_count).rev() {
        let step = &steps[idx];
        let name = if idx == 0 || steps[idx - 1].module.as_deref() != step.module.as_deref() {
            format!("{}:{}", step.module.as_deref().unwrap_or(""), step.name)
        } else {
            step.name.clone()
        };
        let mut value = wrapped;
        if let Predicate::Keys(keys) = &step.predicate {
            let mut ent = match value {
                JsonValue::Object(obj) => obj,
                _ => JsonObject::default(),
            };
            let list =
                ctx.node(&schema_path(steps, idx))
                    .map_err(|_| DataError::UnknownPath {
                        path: path.clone(),
                    })?;
            for (k, v) in keys {
                let key = list
                    .keys()
                    .into_iter()
                    .find(|key| key.name() == k)
                    .ok_or_else(|| DataError::UnknownPath {
                        path: path.clone(),
                    })?;
                let typed = DataValue::from_lexical(key, v)?;
                let json = json_scalar_owned(&typed);
                ent.insert(k.clone(), json);
            }
            value = JsonValue::Array(vec![JsonValue::Object(JsonObject::from_entries(
                ent.into_iter().collect(),
            ))]);
        }
        wrapped = JsonValue::Object(JsonObject::from_entries(vec![(name, value)]));
    }
    Ok(wrapped)
}
fn schema_path(steps: &[Step], end: usize) -> String {
    let mut p = String::new();
    for (i, s) in steps.iter().take(end + 1).enumerate() {
        p.push('/');
        if i == 0 || steps[i - 1].module != s.module {
            p.push_str(s.module.as_deref().unwrap_or(""));
            p.push(':')
        }
        p.push_str(&s.name);
    }
    p
}

/// Encode l'arbre complet en JSON canonique (règles de sortie dans la documentation du module).
/// Ne peut pas échouer (précondition : l'arbre respecte I1). Déterministe. Arbre vide : `{}`.
///
/// ```no_run
/// use nos_data::codec_json::{encoder_json, JsonEncodingOptions};
/// # fn exemple(a: &nos_data::tree::DataTree) {
/// let compact = encoder_json(a, &JsonEncodingOptions::default());
/// let indented = encoder_json(a, &JsonEncodingOptions { indentation: Some(2), ..JsonEncodingOptions::default() });
/// assert!(indented.len() >= compact.len());
/// # }
/// ```
pub fn encoder_json(tree: &DataTree, options: &JsonEncodingOptions) -> String {
    let complete;
    let reduced;
    let tree = match options.defaults_mode {
        DefaultMode::ReportAll | DefaultMode::ReportAllBrands => {
            complete = crate::defaults::full_form(tree);
            &complete
        }
        DefaultMode::Reduce => {
            reduced = crate::defaults::reduced_form(tree);
            &reduced
        }
        DefaultMode::Explicit => tree,
    };
    let mut s = String::new();
    let mut members = Vec::new();
    let roots = tree.roots();
    let mut i = 0;
    while i < roots.len() {
        let n = &roots[i];
        let mut j = i + 1;
        while j < roots.len() && roots[j].module() == n.module() && roots[j].name() == n.name() {
            j += 1;
        }
        let selected: Vec<_> = roots[i..j].iter().filter(|x| include(x, options)).collect();
        if !selected.is_empty() {
            if options.defaults_mode == DefaultMode::ReportAllBrands {
                if n.schema().kind() == NodeKind::LeavesList
                    && selected.iter().any(|x| x.is_default())
                {
                    let tags: Vec<_> = selected
                        .iter()
                        .map(|x| {
                            if x.is_default() {
                                meta_default()
                            } else {
                                "null".to_owned()
                            }
                        })
                        .collect();
                    members.push((
                        format!("@{}:{}", n.module(), n.name()),
                        render_raw_array(
                            &tags,
                            options.indentation,
                            if options.envelope.is_some() { 3 } else { 2 },
                        ),
                    ));
                } else if n.schema().kind() == NodeKind::Leaf && n.is_default() {
                    members.push((format!("@{}:{}", n.module(), n.name()), meta_default()));
                }
            }
            let value = match n.schema().kind() {
                NodeKind::List => render_array_refs(
                    &selected,
                    options,
                    if options.envelope.is_some() { 3 } else { 2 },
                ),
                NodeKind::LeavesList => render_array_values_refs(
                    &selected,
                    options.indentation,
                    if options.envelope.is_some() { 3 } else { 2 },
                ),
                _ => render_node(n, options, if options.envelope.is_some() { 2 } else { 1 }),
            };
            members.push((format!("{}:{}", n.module(), n.name()), value));
        }
        i = j;
    }
    render_object(
        &members,
        &mut s,
        options.indentation,
        if options.envelope.is_some() { 1 } else { 0 },
    );
    if options.envelope.is_some() {
        let mut out = String::new();
        render_object(
            &[("ietf-restconf:data".to_owned(), s)],
            &mut out,
            options.indentation,
            0,
        );
        out
    } else {
        s
    }
}

/// Encode un seul nœud de l'arbre, pour une réponse RESTCONF `GET` : un objet avec un seul membre de
/// premier niveau, le nœud désigné (qualifié par son module), avec ses descendants. Une entrée de
/// liste ou de liste de feuilles est écrite comme tableau d'un élément. Chemin absent de l'arbre :
/// `UnknownPath`. Nœud `config false` avec `scope: Config` : `NodeNotConfig` (il n'est pas
/// écrit). `envelope` est sans effet.
///
/// ```no_run
/// use nos_data::path::DataPath;
/// use nos_data::codec_json::{encode_json_target, JsonEncodingOptions};
/// # fn exemple(a: &nos_data::tree::DataTree) -> Result<(), nos_data::errors::DataError> {
/// let path = DataPath::parse("/ex-reseau:reseau")?;
/// let json = encode_json_target(a, &path, &JsonEncodingOptions::default())?;
/// assert!(json.starts_with("{\"example-network:network\":"));
/// # Ok(()) }
/// ```
pub fn encode_json_target(
    tree: &DataTree,
    path: &DataPath,
    options: &JsonEncodingOptions,
) -> Result<String, DataError> {
    let complete;
    let reduced;
    let source = match options.defaults_mode {
        DefaultMode::ReportAll | DefaultMode::ReportAllBrands => {
            complete = crate::defaults::full_form(tree);
            &complete
        }
        DefaultMode::Reduce => {
            reduced = crate::defaults::reduced_form(tree);
            &reduced
        }
        DefaultMode::Explicit => tree,
    };
    let Some(n) = source.obtain(path) else {
        return Err(DataError::UnknownPath {
            path: path.clone(),
        });
    };
    if options.scope == Scope::Config && !n.schema().is_config() {
        return Err(DataError::NodeNotConfig {
            path: path.clone(),
        });
    }
    if !include(&n, options) {
        return Ok("{}".to_owned());
    }
    let value = match n.schema().kind() {
        NodeKind::List => render_array_refs(&[&n], options, 2),
        NodeKind::LeavesList => render_array_values_refs(&[&n], options.indentation, 2),
        _ => render_node(&n, options, 1),
    };
    let mut out = String::new();
    render_object(
        &[(format!("{}:{}", n.module(), n.name()), value)],
        &mut out,
        options.indentation,
        0,
    );
    Ok(out)
}

/// Comme [`encoder_json`], vers un flux (grosses réponses) : écrit exactement le même texte. Les
/// erreurs sont celles du flux.
///
/// ```no_run
/// use nos_data::codec_json::{encode_json_to, JsonEncodingOptions};
/// # fn exemple(a: &nos_data::tree::DataTree) -> std::io::Result<()> {
/// let mut output: Vec<u8> = Vec::new();
/// encode_json_to(a, &JsonEncodingOptions::default(), &mut output)?;
/// assert!(!output.is_empty());
/// # Ok(()) }
/// ```
pub fn encode_json_to<W: Write>(
    tree: &DataTree,
    options: &JsonEncodingOptions,
    output: &mut W,
) -> std::io::Result<()> {
    output.write_all(encoder_json(tree, options).as_bytes())
}

/// Décode l'entrée ou la sortie d'une opération. `context` doit être `OperationEntry(path)` ou
/// `OperationOutput(path)` (sinon `IncompatibleKind`) ; le document est un objet avec le seul
/// membre `module:input` (ou `module:output`) de l'opération désignée. Chemin qui ne désigne pas un
/// `rpc` ou une `action` : `UnknownPath`. Les règles de nom, de valeur, de clé et de limite sont
/// celles de [`decoder_json`] ; `scope` ne joue pas (une opération n'a pas de `config`). Un corps
/// vide (zéro octet) n'est pas du JSON : `JsonMalformed` ; c'est à la porte de ne pas appeler le
/// décodeur quand l'opération n'a pas de corps.
///
/// ```no_run
/// use nos_data::path::DataPath;
/// use nos_data::codec_json::{decoder_operation_json, JsonDecodingContext, JsonDecodingOptions};
/// # fn exemple(ctx: &std::sync::Arc<nos_yang::context::YangContext>) -> Result<(), nos_data::errors::DataError> {
/// let op = DataPath::parse("/ex-reseau:redemarrer")?;
/// let json = br#"{"example-network:input":{"timeout":5}}"#;
/// let context = JsonDecodingContext::OperationEntry(op);
/// let tree = decoder_operation_json(ctx, json, &context, &JsonDecodingOptions::default())?;
/// assert_eq!(tree.nodes.len(), 1);
/// # Ok(()) }
/// ```
pub fn decoder_operation_json(
    schema: &Arc<YangContext>,
    bytes: &[u8],
    context: &JsonDecodingContext,
    options: &JsonDecodingOptions,
) -> Result<OperationTree, DataError> {
    let (operation, direction) = match context {
        JsonDecodingContext::OperationEntry(p) => (p, OperationDirection::Entry),
        JsonDecodingContext::OperationOutput(p) => (p, OperationDirection::Output),
        _ => {
            return Err(kind(
                &DataPath::root(),
                "contexte d'opération attendu",
            ));
        }
    };
    let text = prepare_json(bytes, options)?;
    let value = parse_json(text, options)?;
    let obj = value.as_object().ok_or_else(|| {
        root_object_error(text, "la valeur JSON de premier niveau doit être un objet")
    })?;
    if obj.len() != 1 {
        return Err(kind(
            &DataPath::root(),
            "un seul membre d'opération est requis",
        ));
    }
    let oper = schema
        .node(&schema_path(
            operation.steps(),
            operation.depth().saturating_sub(1),
        ))
        .map_err(|_| DataError::UnknownPath {
            path: operation.clone(),
        })?;
    if !matches!(oper.kind(), NodeKind::Rpc | NodeKind::Action) {
        return Err(DataError::UnknownPath {
            path: operation.clone(),
        });
    }
    let name = if direction == OperationDirection::Entry {
        "input"
    } else {
        "output"
    };
    let Some((k, body)) = obj.iter().next() else {
        return Err(kind(operation, "membre d'opération absent"));
    };
    if k != &format!("{}:{name}", oper.module()) {
        return Err(DataError::UnknownPath {
            path: operation.join(Step::simple(Some(oper.module()), name)),
        });
    }
    let schema_body = oper
        .child(None, name)
        .ok_or_else(|| DataError::UnknownPath {
            path: operation.join(Step::simple(Some(oper.module()), name)),
        })?;
    let body_object = body
        .as_object()
        .ok_or_else(|| kind(operation, "objet input/output attendu"))?;
    let mut nodes = Vec::new();
    let mut consumed = HashSet::new();
    for (key, value) in body_object {
        if key.starts_with('@') {
            if options.unknown_fields == Unknowns::Ignore {
                continue;
            }
            return Err(DataError::UnknownAttribute {
                path: operation.clone(),
                attribute: key.clone(),
            });
        }
        let (module, local) = key
            .split_once(':')
            .map_or((None, key.as_str()), |(m, n)| (Some(m), n));
        let Some(child) = schema_body.child(module, local) else {
            if options.unknown_fields == Unknowns::Ignore {
                continue;
            }
            return Err(DataError::UnknownPath {
                path: operation
                    .join(Step::simple(module.or(Some(schema_body.module())), local)),
            });
        };
        if !consumed.insert(child.id()) {
            return Err(DataError::DuplicatedItem {
                path: operation.join(Step::simple(Some(child.module()), child.name())),
            });
        }
        nodes.extend(decode_operation_nodes(
            schema, child, value, operation, options,
        )?);
    }
    Ok(OperationTree {
        schema: schema.clone(),
        operation: operation.clone(),
        direction,
        nodes,
    })
}

/// Encode l'entrée ou la sortie d'une opération : `{"module:input": {...}}` (ou `output`), mêmes
/// règles de sortie que [`encoder_json`]. Erreur : `UnknownPath` si un identifiant de nœud ne
/// correspond à aucun nœud du schéma de l'arbre.
///
/// ```no_run
/// use nos_data::codec_json::{encoder_operation_json, JsonEncodingOptions};
/// # fn exemple(a: &nos_data::codec_json::OperationTree) -> Result<(), nos_data::errors::DataError> {
/// let json = encoder_operation_json(a, &JsonEncodingOptions::default())?;
/// assert!(json.starts_with('{'));
/// # Ok(()) }
/// ```
pub fn encoder_operation_json(
    tree: &OperationTree,
    options: &JsonEncodingOptions,
) -> Result<String, DataError> {
    let op = tree
        .schema
        .node(&schema_path(
            tree.operation.steps(),
            tree.operation.depth().saturating_sub(1),
        ))
        .map_err(|_| DataError::UnknownPath {
            path: tree.operation.clone(),
        })?;
    let label = if tree.direction == OperationDirection::Entry {
        "input"
    } else {
        "output"
    };
    let fields = operation_nodes_json(&tree.schema, &tree.nodes, options, op.module(), 1)?;
    let mut inner = String::new();
    render_object(&fields, &mut inner, options.indentation, 1);
    let mut outer = String::new();
    render_object(
        &[(format!("{}:{label}", op.module()), inner)],
        &mut outer,
        options.indentation,
        0,
    );
    Ok(outer)
}

fn decode_operation_nodes(
    ctx: &Arc<YangContext>,
    n: NodeSchema<'_>,
    v: &JsonValue,
    path: &DataPath,
    options: &JsonDecodingOptions,
) -> Result<Vec<NodeOperation>, DataError> {
    let cur_path = path.join(Step::simple(Some(n.module()), n.name()));
    match n.kind() {
        NodeKind::Leaf => Ok(vec![NodeOperation::Leaf {
            node: n.id(),
            value: scalar(ctx, n, v, &cur_path)?,
        }]),
        NodeKind::LeavesList => {
            let arr = v.as_array().ok_or_else(|| kind(&cur_path, "tableau attendu"))?;
            let mut nodes = Vec::new();
            let mut seen_values = HashSet::new();
            for x in arr {
                let val = scalar(ctx, n, x, &cur_path)?;
                if !seen_values.insert(val.clone()) {
                    return Err(DataError::DuplicatedItem { path: cur_path.clone() });
                }
                nodes.push(NodeOperation::ListLeaf {
                    node: n.id(),
                    value: val,
                });
            }
            Ok(nodes)
        }
        NodeKind::List => {
            let arr = v.as_array().ok_or_else(|| kind(&cur_path, "tableau attendu"))?;
            let mut out = Vec::new();
            let mut seen_entries = HashSet::new();
            for item in arr {
                let obj = item
                    .as_object()
                    .ok_or_else(|| kind(&cur_path, "entrée de liste objet attendue"))?;
                let mut keys = Vec::new();
                for key in n.keys() {
                    if obj.get(key.name()).is_some()
                        && obj
                            .get(&format!("{}:{}", key.module(), key.name()))
                            .is_some()
                    {
                        return Err(DataError::DuplicatedItem { path: cur_path.clone() });
                    }
                    let x = obj
                        .get(key.name())
                        .or_else(|| obj.get(&format!("{}:{}", key.module(), key.name())))
                        .ok_or_else(|| DataError::MissingKeys {
                            path: cur_path.clone(),
                            keys: vec![key.name().to_owned()],
                        })?;
                    keys.push((key.id(), scalar(ctx, key, x, &cur_path)?));
                }
                let entry_key = keys
                    .iter()
                    .map(|(id, value)| (*id, value.canonical_form()))
                    .collect::<Vec<_>>();
                if !seen_entries.insert(entry_key) {
                    return Err(DataError::DuplicatedItem { path: cur_path.clone() });
                }
                let mut children = Vec::new();
                let mut seen_children = HashSet::new();
                for (k, x) in obj {
                    if k.starts_with('@') {
                        if options.unknown_fields == Unknowns::Ignore {
                            continue;
                        }
                        return Err(DataError::UnknownAttribute {
                            path: cur_path.clone(),
                            attribute: k.clone(),
                        });
                    }
                    if n.keys().iter().any(|key| {
                        k == key.name() || k == &format!("{}:{}", key.module(), key.name())
                    }) {
                        continue;
                    }
                    let (m, name) = k
                        .split_once(':')
                        .map_or((None, k.as_str()), |(m, n)| (Some(m), n));
                    let Some(child) = n.child(m, name) else {
                        if options.unknown_fields == Unknowns::Ignore {
                            continue;
                        }
                        return Err(DataError::UnknownPath {
                            path: cur_path.join(Step::simple(m.or(Some(n.module())), name)),
                        });
                    };
                    if !seen_children.insert(child.id()) {
                        return Err(DataError::DuplicatedItem {
                            path: cur_path.join(Step::simple(Some(child.module()), child.name())),
                        });
                    }
                    children.extend(decode_operation_nodes(ctx, child, x, &cur_path, options)?);
                }
                out.push(NodeOperation::List {
                    node: n.id(),
                    keys: keys,
                    children: children,
                });
            }
            Ok(out)
        }
        NodeKind::Container { .. } | NodeKind::Entry | NodeKind::Output => {
            let obj = v.as_object().ok_or_else(|| kind(&cur_path, "objet attendu"))?;
            let mut children = Vec::new();
            let mut seen_children = HashSet::new();
            for (k, x) in obj {
                if k.starts_with('@') {
                    if options.unknown_fields == Unknowns::Ignore {
                        continue;
                    }
                    return Err(DataError::UnknownAttribute {
                        path: cur_path.clone(),
                        attribute: k.clone(),
                    });
                }
                let (m, name) = k
                    .split_once(':')
                    .map_or((None, k.as_str()), |(m, n)| (Some(m), n));
                let Some(c) = n.child(m, name) else {
                    if options.unknown_fields == Unknowns::Ignore {
                        continue;
                    }
                    return Err(DataError::UnknownPath {
                        path: cur_path.join(Step::simple(m, name)),
                    });
                };
                if !seen_children.insert(c.id()) {
                    return Err(DataError::DuplicatedItem {
                        path: cur_path.join(Step::simple(Some(c.module()), c.name())),
                    });
                }
                children.extend(decode_operation_nodes(ctx, c, x, &cur_path, options)?)
            }
            Ok(vec![NodeOperation::Container {
                node: n.id(),
                children,
            }])
        }
        _ => Err(kind(&cur_path, "genre d'opération non pris en charge")),
    }
}
fn operation_node_json(
    ctx: &Arc<YangContext>,
    n: &NodeOperation,
    o: &JsonEncodingOptions,
    parent_module: &str,
    depth: usize,
) -> Result<(String, String), DataError> {
    let id = match n {
        NodeOperation::Leaf { node, .. }
        | NodeOperation::ListLeaf { node, .. }
        | NodeOperation::Container { node, .. }
        | NodeOperation::List { node, .. } => *node,
    };
    let s = ctx
        .node_by_id(id)
        .ok_or_else(|| DataError::UnknownPath {
            path: DataPath::root(),
        })?;
    let name = if s.module() == parent_module {
        s.name().to_owned()
    } else {
        format!("{}:{}", s.module(), s.name())
    };
    let val = match n {
        NodeOperation::Leaf { value, .. } | NodeOperation::ListLeaf { value, .. } => {
            scalar_json(value)
        }
        NodeOperation::Container { children, .. } => {
            let fields = operation_nodes_json(ctx, children, o, s.module(), depth + 1)?;
            let mut out = String::new();
            render_object(&fields, &mut out, o.indentation, depth + 1);
            out
        }
        NodeOperation::List { keys, children, .. } => {
            let mut fields = Vec::new();
            for (id, val) in keys {
                let key = ctx
                    .node_by_id(*id)
                    .ok_or_else(|| DataError::UnknownPath {
                        path: DataPath::root(),
                    })?;
                fields.push((key.name().to_owned(), scalar_json(val)));
            }
            fields.extend(operation_nodes_json(
                ctx,
                children,
                o,
                s.module(),
                depth + 1,
            )?);
            let mut out = String::new();
            render_object(&fields, &mut out, o.indentation, depth + 1);
            out
        }
    };
    Ok((name, val))
}
fn operation_nodes_json(
    ctx: &Arc<YangContext>,
    nodes: &[NodeOperation],
    o: &JsonEncodingOptions,
    parent_module: &str,
    depth: usize,
) -> Result<Vec<(String, String)>, DataError> {
    let mut fields = Vec::new();
    let mut i = 0;
    while i < nodes.len() {
        let id = operation_node_id(&nodes[i]);
        let mut j = i + 1;
        while j < nodes.len() && operation_node_id(&nodes[j]) == id {
            j += 1
        }
        let node_depth = if matches!(nodes[i], NodeOperation::List { .. }) {
            depth + 1
        } else {
            depth
        };
        let (name, value) = operation_node_json(ctx, &nodes[i], o, parent_module, node_depth)?;
        let rendered = match nodes[i] {
            NodeOperation::List { .. } => {
                let mut vals = vec![value];
                vals.extend(
                    nodes[i + 1..j]
                        .iter()
                        .map(|x| {
                            operation_node_json(ctx, x, o, parent_module, depth + 1).map(|(_, v)| v)
                        })
                        .collect::<Result<Vec<_>, _>>()?,
                );
                render_json_array_strings(&vals, o.indentation, depth + 1)
            }
            NodeOperation::ListLeaf { .. } => {
                let mut vals = vec![value];
                vals.extend(
                    nodes[i + 1..j]
                        .iter()
                        .map(|x| {
                            operation_node_json(ctx, x, o, parent_module, depth).map(|(_, v)| v)
                        })
                        .collect::<Result<Vec<_>, _>>()?,
                );
                render_json_array_strings(&vals, o.indentation, depth + 1)
            }
            _ => value,
        };
        fields.push((name, rendered));
        i = j;
    }
    Ok(fields)
}
fn render_json_array_strings(values: &[String], indent: Option<u8>, depth: usize) -> String {
    let mut out = String::from("[");
    for (i, value) in values.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        if let Some(width) = indent {
            out.push('\n');
            out.push_str(&" ".repeat(width as usize * depth));
        }
        out.push_str(value);
    }
    if !values.is_empty()
        && let Some(width) = indent
    {
        out.push('\n');
        out.push_str(&" ".repeat(width as usize * depth.saturating_sub(1)));
    }
    out.push(']');
    out
}
fn operation_node_id(n: &NodeOperation) -> SchemaNodeId {
    match n {
        NodeOperation::Leaf { node, .. }
        | NodeOperation::ListLeaf { node, .. }
        | NodeOperation::Container { node, .. }
        | NodeOperation::List { node, .. } => *node,
    }
}

fn prepare_json<'a>(
    bytes: &'a [u8],
    options: &JsonDecodingOptions,
) -> Result<&'a str, DataError> {
    if bytes.len() > options.max_size {
        return Err(DataError::ExcessiveSize {
            limit: options.max_size,
        });
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|e| json_err(bytes, e.valid_up_to(), e.to_string()))?;
    Ok(text.strip_prefix('\u{feff}').unwrap_or(text))
}

fn parse_json<'a>(
    text: &'a str,
    options: &JsonDecodingOptions,
) -> Result<JsonValue<'a>, DataError> {
    // Le parseur est récursif ; 256 garde une marge confortable pour la pile et reste sous le
    // plafond de sécurité du contrat (1024).
    let limit = options.max_depth.min(256);
    match JsonParser::parse(text.as_bytes(), limit) {
        Ok(value) => Ok(value),
        Err(ParseJsonError::Depth) => Err(DataError::ExcessiveDepth { limit }),
        Err(ParseJsonError::TooManyValues) => {
            Err(DataError::ExcessiveSize { limit: text.len() })
        }
        Err(error) => Err(parse_json_error(error, text.as_bytes())),
    }
}

fn parse_json_error(error: ParseJsonError, bytes: &[u8]) -> DataError {
    match error {
        ParseJsonError::Depth => DataError::ExcessiveDepth { limit: 256 },
        ParseJsonError::TooManyValues => DataError::ExcessiveSize {
            limit: bytes.len(),
        },
        ParseJsonError::Duplicate(name, parents) => DataError::DuplicateJsonMember {
            path: parent_paths(&parents),
            name,
        },
        ParseJsonError::Malformed(pos, reason) => json_err(bytes, pos, reason),
    }
}

fn is_json_integer(count: &str) -> bool {
    !count.contains(['.', 'e', 'E'])
}

fn json_err(b: &[u8], pos: usize, reason: String) -> DataError {
    let p = pos.min(b.len());
    let t = String::from_utf8_lossy(&b[..p]);
    let line = t.bytes().filter(|x| *x == b'\n').count() as u32 + 1;
    let column = t
        .rsplit('\n')
        .next()
        .map_or(1, |s| s.chars().count() as u32 + 1);
    DataError::JsonMalformed {
        line,
        column,
        reason,
    }
}
fn root_object_error(text: &str, reason: &str) -> DataError {
    let position = text
        .as_bytes()
        .iter()
        .position(|b| !matches!(b, b' ' | b'\n' | b'\r' | b'\t'))
        .unwrap_or(0);
    json_err(text.as_bytes(), position, reason.to_owned())
}
fn value_short(value: &JsonValue<'_>) -> String {
    match value {
        JsonValue::String(value) => {
            let mut chars = value.chars();
            let prefix = chars.by_ref().take(96).collect::<String>();
            if chars.next().is_some() {
                format!("{}…", json_string(&prefix))
            } else {
                json_string(value)
            }
        }
        JsonValue::Number(number) => short_text(number),
        JsonValue::Object(_) => "{…}".to_owned(),
        JsonValue::Array(_) => "[…]".to_owned(),
        JsonValue::Bool(value) => value.to_string(),
        JsonValue::Null => "null".to_owned(),
    }
}
fn short_text(value: &str) -> String {
    let mut chars = value.chars();
    let prefix = chars.by_ref().take(100).collect::<String>();
    if chars.next().is_some() {
        format!("{prefix}…")
    } else {
        prefix
    }
}

fn parent_paths(parents: &[String]) -> DataPath {
    let mut path = DataPath::root();
    for key in parents {
        if key == "ietf-restconf:data" {
            continue;
        }
        let (module, name) = key
            .split_once(':')
            .map_or((None, key.as_str()), |(m, n)| (Some(m), n));
        let inherits = path.last_step().and_then(|e| e.module.as_deref());
        path = path.join(Step::simple(module.or(inherits), name));
    }
    path
}
fn decode_node(
    a: &mut DataTree,
    n: NodeSchema<'_>,
    v: &JsonValue,
    parent: &DataPath,
    o: &JsonDecodingOptions,
    ign: &mut Vec<ElementIgnore>,
    seen_items: &mut HashSet<DataPath>,
) -> Result<(), DataError> {
    let cur_path = parent.join(Step::simple(Some(n.module()), n.name()));
    if o.scope == Scope::Config && !n.is_config() {
        return Err(DataError::NodeNotConfig { path: cur_path });
    }
    match n.kind() {
        NodeKind::Container { .. } => {
            let Some(obj) = v.as_object() else {
                return Err(kind(&cur_path, "objet attendu"));
            };
            if obj.is_empty() && matches!(n.kind(), NodeKind::Container { presence: true }) {
                a.create(&cur_path)?;
            }
            let mut marks: Vec<(String, JsonValue)> = Vec::new();
            let mut metadata_seen = HashSet::new();
            for (k, x) in obj {
                if k.starts_with('@') {
                    if k.starts_with("@@") {
                        if o.unknown_fields == Unknowns::Ignore {
                            ign.push(ElementIgnore {
                                parent: cur_path.clone(),
                                space: n.module().to_owned(),
                                name: k.strip_prefix('@').unwrap_or(k).to_owned(),
                                is_attribute: false,
                            });
                            continue;
                        }
                        return Err(DataError::UnknownAttribute {
                            path: cur_path.clone(),
                            attribute: k.clone(),
                        });
                    }
                    let attribute = k.strip_prefix('@').unwrap_or(k);
                    let (module_attribut, name) = attribute
                        .split_once(':')
                        .map_or((None, attribute), |(module, name)| (Some(module), name));
                    if name.is_empty() {
                        if o.unknown_fields == Unknowns::Ignore {
                            ign.push(ElementIgnore {
                                parent: cur_path.clone(),
                                space: n.module().to_owned(),
                                name: String::new(),
                                is_attribute: true,
                            });
                            continue;
                        }
                        return Err(DataError::UnknownAttribute {
                            path: cur_path.clone(),
                            attribute: k.clone(),
                        });
                    }
                    if !o.metadata_default {
                        if o.unknown_fields == Unknowns::Reject {
                            return Err(DataError::UnknownAttribute {
                                path: cur_path.join(Step::simple(Some(n.module()), name)),
                                attribute: k.clone(),
                            });
                        }
                        ign.push(ElementIgnore {
                            parent: cur_path.clone(),
                            space: n.module().to_owned(),
                            name: name.to_owned(),
                            is_attribute: true,
                        });
                        continue;
                    }
                    let Some(sibling) = n.child(module_attribut, name) else {
                        if o.unknown_fields == Unknowns::Ignore {
                            ign.push(ElementIgnore {
                                parent: cur_path.clone(),
                                space: module_attribut.unwrap_or(n.module()).to_owned(),
                                name: name.to_owned(),
                                is_attribute: true,
                            });
                            continue;
                        }
                        return Err(DataError::UnknownPath {
                            path: cur_path
                                .join(Step::simple(module_attribut.or(Some(n.module())), name)),
                        });
                    };
                    let sibling_path =
                        cur_path.join(Step::simple(Some(sibling.module()), sibling.name()));
                    if !metadata_seen.insert(sibling.id()) {
                        return Err(DataError::DuplicatedItem {
                            path: sibling_path,
                        });
                    }
                    match sibling.kind() {
                        NodeKind::Leaf => {
                            if !x.is_object() {
                                return Err(kind(&cur_path, "objet de métadonnées attendu"));
                            }
                            verify_meta_extra(x, &sibling_path, o, ign)?;
                            if let Some(flag) = x
                                .as_object()
                                .and_then(|m| m.get("ietf-netconf-with-defaults:default"))
                            {
                                let flag = metadata_flag_value(flag, &sibling_path)?;
                                marks.push((
                                    format!("{}:{}", sibling.module(), sibling.name()),
                                    JsonValue::Bool(flag),
                                ));
                            } else {
                                marks.push((
                                    format!("{}:{}", sibling.module(), sibling.name()),
                                    JsonValue::Bool(false),
                                ));
                            }
                        }
                        NodeKind::LeavesList => {
                            let Some(items) = x.as_array() else {
                                return Err(kind(&cur_path, "tableau de métadonnées attendu"));
                            };
                            for item in items {
                                if !item.is_null() {
                                    if !item.is_object() {
                                        return Err(kind(
                                            &cur_path,
                                            "élément de métadonnées ni null ni objet",
                                        ));
                                    }
                                    verify_meta_extra(item, &sibling_path, o, ign)?;
                                    if let Some(flag) = item
                                        .as_object()
                                        .and_then(|m| m.get("ietf-netconf-with-defaults:default"))
                                    {
                                        metadata_flag_value(flag, &sibling_path)?;
                                    }
                                }
                            }
                            marks.push((
                                format!("{}:{}", sibling.module(), sibling.name()),
                                x.clone(),
                            ));
                        }
                        _ => return Err(kind(&cur_path, "métadonnée sur ce genre non prise en charge")),
                    }
                    continue;
                }
                let (m, name) = k
                    .split_once(':')
                    .map_or((None, k.as_str()), |(m, n)| (Some(m), n));
                let Some(child) = n.child(m, name) else {
                    if let Some(module) = m
                        && module != n.module()
                        && a.schema().module(module).is_none()
                    {
                        return Err(DataError::UnknownNamespace {
                            space: module.to_owned(),
                        });
                    }
                    if o.unknown_fields == Unknowns::Ignore {
                        ign.push(ElementIgnore {
                            parent: cur_path.clone(),
                            space: m.unwrap_or(n.module()).to_owned(),
                            name: name.to_owned(),
                            is_attribute: false,
                        });
                        continue;
                    }
                    return Err(DataError::UnknownPath {
                        path: cur_path.join(Step::simple(m.or(Some(n.module())), name)),
                    });
                };
                let normalized = cur_path.join(Step::simple(Some(child.module()), child.name()));
                if !seen_items.insert(normalized.clone()) {
                    return Err(DataError::DuplicatedItem { path: normalized });
                }
                decode_node(a, child, x, &cur_path, o, ign, seen_items)?;
            }
            for (name, mark) in &marks {
                let (_, local) = name.split_once(':').unwrap_or((n.module(), name.as_str()));
                let Some(value) = obj.get(local).or_else(|| obj.get(name)) else {
                    return Err(DataError::UnknownPath {
                        path: cur_path.join(Step::simple(Some(n.module()), local)),
                    });
                };
                let Some((module, local)) = name.split_once(':') else {
                    continue;
                };
                let Some(child) = n.child(Some(module), local) else {
                    continue;
                };
                if child.kind() == NodeKind::Leaf && mark.as_bool() == Some(true) {
                    let path = cur_path.join(Step::simple(Some(child.module()), child.name()));
                    if let Some(value) = a.obtain(&path).and_then(|v| v.value()).cloned() {
                        verify_default_value(child, &value, &path)?;
                        a.delete(&path)?;
                        a.define_default(&path, value)?;
                    }
                } else if child.kind() == NodeKind::LeavesList {
                    let values = value
                        .as_array()
                        .ok_or_else(|| kind(&cur_path, "tableau attendu"))?;
                    let tags = mark
                        .as_array()
                        .ok_or_else(|| kind(&cur_path, "tableau parallèle de métadonnées attendu"))?;
                    if values.len() != tags.len() {
                        return Err(kind(
                            &cur_path,
                            "longueurs des tableaux de métadonnées et de valeurs différentes",
                        ));
                    }
                    for (value, tag) in values.iter().zip(tags) {
                        if tag.as_object().is_some() && metadata_flag(tag, &cur_path, local)? {
                            let val = scalar(a.schema(), child, value, &cur_path)?;
                            let path = cur_path.join(Step::new_value(
                                Some(child.module()),
                                child.name(),
                                Predicate::DataValue(val.canonical_form()),
                            ));
                            verify_default_value(child, &val, &path)?;
                            a.delete(&path)?;
                            a.define_default(&path, val)?;
                        }
                    }
                }
            }
        }
        NodeKind::List => {
            let Some(arr) = v.as_array() else {
                return Err(kind(&cur_path, "tableau attendu pour une liste"));
            };
            for item in arr {
                let Some(obj) = item.as_object() else {
                    return Err(kind(&cur_path, "entrée de liste objet attendue"));
                };
                let mut keyvals = Vec::new();
                for k in n.keys() {
                    let simple = obj.get(k.name());
                    let qualified = obj.get(&format!("{}:{}", k.module(), k.name()));
                    if simple.is_some() && qualified.is_some() {
                        return Err(DataError::DuplicatedItem {
                            path: cur_path.join(Step::simple(Some(n.module()), n.name())),
                        });
                    }
                    let Some(x) = simple.or(qualified) else {
                        return Err(DataError::MissingKeys {
                            path: cur_path.clone(),
                            keys: vec![k.name().to_owned()],
                        });
                    };
                    let val = scalar(a.schema(), k, x, &cur_path)?;
                    keyvals.push((k.name().to_owned(), val));
                }
                let pred = Predicate::Keys(
                    keyvals
                        .iter()
                        .map(|(k, v)| (k.clone(), v.canonical_form()))
                        .collect(),
                );
                let entry = parent.join(Step::new_value(Some(n.module()), n.name(), pred));
                if !seen_items.insert(entry.clone()) {
                    return Err(DataError::DuplicatedItem { path: entry });
                }
                for (k, val) in &keyvals {
                    a.define_leaf(
                        &entry.join(Step::simple(Some(n.module()), k)),
                        val.clone(),
                    )?;
                }
                let mut entry_marks = HashSet::new();
                let mut entry_list_marks = Vec::new();
                let mut seen_meta = HashSet::new();
                let mut seen_children = HashSet::new();
                for (k, meta) in obj.iter().filter(|(k, _)| k.starts_with('@')) {
                    if k.starts_with("@@") {
                        continue;
                    }
                    let attribute = k.strip_prefix('@').unwrap_or(k);
                    let (module_attribut, name) = attribute
                        .split_once(':')
                        .map_or((None, attribute), |(module, name)| (Some(module), name));
                    if !o.metadata_default {
                        if o.unknown_fields == Unknowns::Reject {
                            return Err(DataError::UnknownAttribute {
                                path: entry.clone(),
                                attribute: k.clone(),
                            });
                        }
                        continue;
                    }
                    let Some(child) = n.child(module_attribut, name) else {
                        if o.unknown_fields == Unknowns::Ignore {
                            ign.push(ElementIgnore {
                                parent: entry.clone(),
                                space: module_attribut.unwrap_or(n.module()).to_owned(),
                                name: name.to_owned(),
                                is_attribute: true,
                            });
                            continue;
                        }
                        return Err(DataError::UnknownPath {
                            path: entry
                                .join(Step::simple(module_attribut.or(Some(n.module())), name)),
                        });
                    };
                    if !obj.contains_key(child.name())
                        && !obj.contains_key(&format!("{}:{}", child.module(), child.name()))
                    {
                        return Err(DataError::UnknownPath {
                            path: entry.join(Step::simple(Some(child.module()), child.name())),
                        });
                    }
                    if !seen_meta.insert(child.id()) {
                        return Err(DataError::DuplicatedItem {
                            path: entry.join(Step::simple(Some(child.module()), child.name())),
                        });
                    }
                    match child.kind() {
                        NodeKind::Leaf if meta.is_object() => {
                            let mut ignored_metadata = Vec::new();
                            verify_meta_extra(
                                meta,
                                &entry.join(Step::simple(Some(child.module()), child.name())),
                                o,
                                &mut ignored_metadata,
                            )?;
                            if let Some(flag) = meta
                                .as_object()
                                .and_then(|m| m.get("ietf-netconf-with-defaults:default"))
                                && metadata_flag_value(flag, &entry)?
                            {
                                entry_marks.insert(format!("{}:{}", child.module(), child.name()));
                            }
                        }
                        NodeKind::LeavesList => {
                            let tags = meta.as_array().ok_or_else(|| {
                                kind(&entry, "tableau parallèle de métadonnées attendu")
                            })?;
                            let data = obj
                                .get(child.name())
                                .or_else(|| obj.get(&format!("{}:{}", child.module(), child.name())))
                                .and_then(JsonValue::as_array)
                                .ok_or_else(|| kind(&entry, "tableau de valeurs attendu"))?;
                            if tags.len() != data.len() {
                                return Err(kind(
                                    &entry,
                                    "longueurs des tableaux de métadonnées et de valeurs différentes",
                                ));
                            }
                            for tag in tags {
                                if tag.is_null() {
                                    continue;
                                }
                                if !tag.is_object() {
                                    return Err(kind(
                                        &entry,
                                        "élément de métadonnées ni null ni objet",
                                    ));
                                }
                                let mut ignored_metadata = Vec::new();
                                verify_meta_extra(
                                    tag,
                                    &entry
                                        .join(Step::simple(Some(child.module()), child.name())),
                                    o,
                                    &mut ignored_metadata,
                                )?;
                                if let Some(flag) = tag
                                    .as_object()
                                    .and_then(|m| m.get("ietf-netconf-with-defaults:default"))
                                {
                                    metadata_flag_value(flag, &entry)?;
                                }
                            }
                            entry_list_marks.push((child.id(), tags.clone()));
                        }
                        _ => return Err(kind(&entry, "métadonnée sur un genre incompatible")),
                    }
                }
                for (k, x) in obj {
                    if k.starts_with('@') {
                        if k.starts_with("@@") {
                            if o.unknown_fields == Unknowns::Ignore {
                                ign.push(ElementIgnore {
                                    parent: entry.clone(),
                                    space: n.module().to_owned(),
                                    name: k.strip_prefix('@').unwrap_or(k).to_owned(),
                                    is_attribute: false,
                                });
                                continue;
                            }
                            return Err(DataError::UnknownAttribute {
                                path: entry.clone(),
                                attribute: k.clone(),
                            });
                        }
                        let attribute = k.strip_prefix('@').unwrap_or(k);
                        let (module_attribut, local) = attribute
                            .split_once(':')
                            .map_or((None, attribute), |(module, local)| (Some(module), local));
                        if !o.metadata_default {
                            if o.unknown_fields == Unknowns::Reject {
                                return Err(DataError::UnknownAttribute {
                                    path: entry.clone(),
                                    attribute: k.clone(),
                                });
                            }
                            ign.push(ElementIgnore {
                                parent: entry.clone(),
                                space: n.module().to_owned(),
                                name: local.to_owned(),
                                is_attribute: true,
                            });
                        } else if let Some(child) = n.child(module_attribut, local) {
                            verify_meta_extra(
                                x,
                                &entry.join(Step::simple(Some(child.module()), child.name())),
                                o,
                                ign,
                            )?;
                        } else if o.unknown_fields == Unknowns::Ignore {
                            ign.push(ElementIgnore {
                                parent: entry.clone(),
                                space: module_attribut.unwrap_or(n.module()).to_owned(),
                                name: local.to_owned(),
                                is_attribute: true,
                            });
                        } else {
                            return Err(DataError::UnknownPath {
                                path: entry.join(Step::simple(
                                    module_attribut.or(Some(n.module())),
                                    local,
                                )),
                            });
                        }
                        continue;
                    }
                    if n.keys()
                        .iter()
                        .any(|z| k == z.name() || k == &format!("{}:{}", z.module(), z.name()))
                    {
                        continue;
                    }
                    let (m, name) = k
                        .split_once(':')
                        .map_or((None, k.as_str()), |(m, n)| (Some(m), n));
                    let Some(child) = n.child(m, name) else {
                        if o.unknown_fields == Unknowns::Ignore {
                            ign.push(ElementIgnore {
                                parent: entry.clone(),
                                space: m.unwrap_or(n.module()).to_owned(),
                                name: name.to_owned(),
                                is_attribute: false,
                            });
                            continue;
                        }
                        return Err(DataError::UnknownPath {
                            path: entry.join(Step::simple(m, name)),
                        });
                    };
                    if !n.keys().iter().any(|key| key.id() == child.id())
                        && !seen_children.insert(child.id())
                    {
                        return Err(DataError::DuplicatedItem {
                            path: entry.join(Step::simple(Some(child.module()), child.name())),
                        });
                    }
                    decode_node(a, child, x, &entry, o, ign, seen_items)?;
                    if entry_marks.contains(&format!("{}:{}", child.module(), child.name()))
                        && child.kind() == NodeKind::Leaf
                    {
                        let p = entry.join(Step::simple(Some(child.module()), child.name()));
                        if let Some(value) = a.obtain(&p).and_then(|v| v.value()).cloned() {
                            verify_default_value(child, &value, &p)?;
                            a.delete(&p)?;
                            a.define_default(&p, value)?;
                        }
                    }
                    if child.kind() == NodeKind::LeavesList
                        && let Some((_, tags)) =
                            entry_list_marks.iter().find(|(id, _)| *id == child.id())
                        && let Some(values) = x.as_array()
                    {
                        for (value, tag) in values.iter().zip(tags) {
                            if tag.as_object().is_some() && metadata_flag(tag, &entry, child.name())?
                            {
                                let typed = scalar(a.schema(), child, value, &entry)?;
                                let p = entry.join(Step::new_value(
                                    Some(child.module()),
                                    child.name(),
                                    Predicate::DataValue(typed.canonical_form()),
                                ));
                                verify_default_value(child, &typed, &p)?;
                                a.delete(&p)?;
                                a.define_default(&p, typed)?;
                            }
                        }
                    }
                }
            }
        }
        NodeKind::LeavesList => {
            let Some(arr) = v.as_array() else {
                return Err(kind(&cur_path, "tableau attendu"));
            };
            for x in arr {
                let val = scalar(a.schema(), n, x, &cur_path)?;
                let it = parent.join(Step::new_value(
                    Some(n.module()),
                    n.name(),
                    Predicate::DataValue(val.canonical_form()),
                ));
                if !seen_items.insert(it.clone()) {
                    return Err(DataError::DuplicatedItem { path: it });
                }
                a.define_leaf(&it, val)?;
            }
        }
        NodeKind::Leaf => {
            let leaf_type = n.leaf_type();
            let array_incompatible = v.as_array().is_some()
                && leaf_type
                    .as_ref()
                    .is_none_or(|t| t.kind() != TypeKind::Empty);
            if v.is_object()
                || (array_incompatible
                    && leaf_type
                        .as_ref()
                        .is_none_or(|t| t.kind() != TypeKind::Bits))
            {
                return Err(kind(&cur_path, "une valeur JSON scalaire est attendue"));
            }
            let val = scalar(a.schema(), n, v, &cur_path)?;
            a.define_leaf(&cur_path, val)?
        }
        _ => return Err(kind(&cur_path, "genre YANG non pris en charge")),
    }
    Ok(())
}
fn kind(c: &DataPath, r: &str) -> DataError {
    DataError::IncompatibleKind {
        path: c.clone(),
        reason: r.to_owned(),
    }
}
fn metadata_flag(
    v: &JsonValue,
    path: &DataPath,
    attribute: &str,
) -> Result<bool, DataError> {
    let Some(meta) = v.as_object() else {
        return Err(kind(path, "objet de métadonnées attendu"));
    };
    let Some(flag) = meta.get("ietf-netconf-with-defaults:default") else {
        return Err(DataError::UnknownAttribute {
            path: path.clone(),
            attribute: attribute.to_owned(),
        });
    };
    metadata_flag_value(flag, path)
}
fn metadata_flag_value(flag: &JsonValue, path: &DataPath) -> Result<bool, DataError> {
    flag.as_bool().ok_or_else(|| DataError::InvalidValue {
        path: path.clone(),
        value: value_short(flag),
        reason: "default doit être un booléen JSON".to_owned(),
        label_app: None,
    })
}
fn verify_default_value(
    n: NodeSchema<'_>,
    value: &DataValue,
    path: &DataPath,
) -> Result<(), DataError> {
    let valid = n
        .defaults()
        .iter()
        .any(|d| DataValue::from_lexical(n, d).is_ok_and(|v| v == *value));
    if valid {
        Ok(())
    } else {
        Err(DataError::InvalidValue {
            path: path.clone(),
            value: value.canonical_form(),
            reason: "la valeur marquée n'est pas un défaut effectif".to_owned(),
            label_app: None,
        })
    }
}
fn verify_meta_extra(
    v: &JsonValue,
    path: &DataPath,
    o: &JsonDecodingOptions,
    ign: &mut Vec<ElementIgnore>,
) -> Result<(), DataError> {
    if let Some(m) = v.as_object() {
        for key in m
            .keys()
            .filter(|k| k.as_str() != "ietf-netconf-with-defaults:default")
        {
            if o.unknown_fields == Unknowns::Reject {
                return Err(DataError::UnknownAttribute {
                    path: path.clone(),
                    attribute: key.clone(),
                });
            }
            let (space, name) = key
                .split_once(':')
                .map_or(("", key.as_str()), |(a, b)| (a, b));
            ign.push(ElementIgnore {
                parent: path.clone(),
                space: space.to_owned(),
                name: name.to_owned(),
                is_attribute: true,
            });
        }
    }
    Ok(())
}
fn scalar(
    ctx: &YangContext,
    n: NodeSchema<'_>,
    v: &JsonValue,
    c: &DataPath,
) -> Result<DataValue, DataError> {
    let leaf_type = n.leaf_type();
    if let Some(union) = leaf_type
        .as_ref()
        .filter(|t| t.kind() == TypeKind::Union)
    {
        return scalar_union(ctx, n, v, c, union.union_members());
    }
    let leafref_target = leaf_type
        .as_ref()
        .filter(|t| t.kind() == TypeKind::Leafref)
        .and_then(|t| t.leafref_target());
    let ty = leafref_target
        .as_ref()
        .and_then(|t| t.leaf_type())
        .map(|t| t.kind())
        .or_else(|| leaf_type.map(|t| t.kind()));
    let txt = match (ty, v) {
        (
            Some(TypeKind::Int64 | TypeKind::Uint64 | TypeKind::Decimal64 { .. }),
            JsonValue::String(s),
        ) => s.to_string(),
        (
            Some(
                TypeKind::Chain
                | TypeKind::Enumeration
                | TypeKind::Bits
                | TypeKind::Binary
                | TypeKind::Identityref
                | TypeKind::InstanceIdentifier,
            ),
            JsonValue::String(s),
        ) => s.to_string(),
        (Some(TypeKind::Leafref), JsonValue::String(s)) => s.to_string(),
        (Some(TypeKind::Leafref), JsonValue::Number(x)) if is_json_integer(x) => x.to_string(),
        (Some(TypeKind::Boolean), JsonValue::Bool(b)) => b.to_string(),
        (
            Some(
                TypeKind::Int8
                | TypeKind::Int16
                | TypeKind::Int32
                | TypeKind::Uint8
                | TypeKind::Uint16
                | TypeKind::Uint32,
            ),
            JsonValue::Number(x),
        ) if is_json_integer(x) => x.to_string(),
        (Some(TypeKind::Empty), JsonValue::Array(a)) if a.len() == 1 && a[0].is_null() => {
            String::new()
        }
        _ => {
            return Err(DataError::InvalidValue {
                path: c.clone(),
                value: value_short(v),
                reason: "forme JSON incompatible avec le type YANG".to_owned(),
                label_app: None,
            });
        }
    };
    let parsed = DataValue::from_lexical(n, &txt).map_err(|e| match e {
        DataError::InvalidValue {
            value,
            reason,
            label_app,
            ..
        } => DataError::InvalidValue {
            path: c.clone(),
            value: short_text(&value),
            reason,
            label_app,
        },
        x => x,
    })?;
    Ok(parsed)
}
fn scalar_union(
    ctx: &YangContext,
    n: NodeSchema<'_>,
    v: &JsonValue<'_>,
    c: &DataPath,
    members: Vec<nos_yang::schema::LeafType<'_>>,
) -> Result<DataValue, DataError> {
    let text = match v {
        JsonValue::String(s) => s.as_str(),
        JsonValue::Number(s) => s.as_ref(),
        JsonValue::Bool(b) => {
            if *b {
                "true"
            } else {
                "false"
            }
        }
        _ => {
            return Err(DataError::InvalidValue {
                path: c.clone(),
                value: value_short(v),
                reason: "forme JSON incompatible avec l'union".to_owned(),
                label_app: None,
            });
        }
    };
    for (index, member) in members.iter().enumerate() {
        let kind = member.kind();
        if let JsonValue::Bool(value) = v
            && kind == TypeKind::Boolean
        {
            return Ok(DataValue::Boolean(*value));
        }
        let form_ok = match v {
            JsonValue::String(_) => matches!(
                kind,
                TypeKind::Chain
                    | TypeKind::Enumeration
                    | TypeKind::Bits
                    | TypeKind::Binary
                    | TypeKind::Identityref
                    | TypeKind::InstanceIdentifier
                    | TypeKind::Int64
                    | TypeKind::Uint64
                    | TypeKind::Decimal64 { .. }
                    | TypeKind::Union
            ),
            JsonValue::Number(number) => {
                matches!(
                    kind,
                    TypeKind::Int8
                        | TypeKind::Int16
                        | TypeKind::Int32
                        | TypeKind::Uint8
                        | TypeKind::Uint16
                        | TypeKind::Uint32
                ) && is_json_integer(number)
            }
            JsonValue::Bool(_) => kind == TypeKind::Boolean,
            _ => false,
        };
        if !form_ok {
            continue;
        }
        if let JsonValue::String(value) = v
            && kind == TypeKind::Chain
        {
            let length = value.chars().count() as i128;
            let lengths_ok = member.lengths().is_empty()
                || member.lengths().iter().any(|p| match (p.min, p.max) {
                    (
                        nos_yang::schema::Bound::Integer(min),
                        nos_yang::schema::Bound::Integer(max),
                    ) => min <= length && length <= max,
                    _ => false,
                });
            let patterns_ok = member.patterns().iter().all(|m| {
                ctx.pattern_matches(&m.expression, m.inverse, value)
                    .is_ok_and(|matches| matches)
            });
            if lengths_ok && patterns_ok {
                return Ok(DataValue::Chain(value.clone()));
            }
            continue;
        }
        if let Ok(canonical) = n.canonize(text)
            && canonical.union_member == Some(index)
        {
            return DataValue::from_lexical(n, text);
        }
    }
    Err(DataError::InvalidValue {
        path: c.clone(),
        value: value_short(v),
        reason: "aucun membre de l'union ne valide cette forme JSON".to_owned(),
        label_app: None,
    })
}
fn include(v: &NodeView<'_>, o: &JsonEncodingOptions) -> bool {
    if o.scope == Scope::Config && !v.schema().is_config() {
        return false;
    }
    match o.defaults_mode {
        DefaultMode::Explicit | DefaultMode::Reduce => !v.is_default(),
        _ => true,
    }
}
fn render_node(v: &NodeView<'_>, o: &JsonEncodingOptions, depth: usize) -> String {
    match v.schema().kind() {
        NodeKind::Container { .. } | NodeKind::List => {
            let mut m = Vec::new();
            let children = v.children();
            let mut i = 0;
            while i < children.len() {
                let c = &children[i];
                let mut j = i + 1;
                while j < children.len()
                    && children[j].module() == c.module()
                    && children[j].name() == c.name()
                {
                    j += 1
                }
                let selected: Vec<_> = children[i..j].iter().filter(|x| include(x, o)).collect();
                if !selected.is_empty() {
                    let name = if c.module() != v.module() {
                        format!("{}:{}", c.module(), c.name())
                    } else {
                        c.name().to_owned()
                    };
                    let value = match c.schema().kind() {
                        NodeKind::List => render_array_refs(&selected, o, depth + 2),
                        NodeKind::LeavesList => {
                            render_array_values_refs(&selected, o.indentation, depth + 2)
                        }
                        _ => render_node(c, o, depth + 1),
                    };
                    if o.defaults_mode == DefaultMode::ReportAllBrands {
                        if c.schema().kind() == NodeKind::LeavesList
                            && selected.iter().any(|x| x.is_default())
                        {
                            let tags: Vec<String> = selected
                                .iter()
                                .map(|x| {
                                    if x.is_default() {
                                        meta_default()
                                    } else {
                                        "null".to_owned()
                                    }
                                })
                                .collect();
                            let meta_name = if c.module() != v.module() {
                                format!("@{}:{}", c.module(), c.name())
                            } else {
                                format!("@{}", c.name())
                            };
                            m.push((meta_name, render_raw_array(&tags, o.indentation, depth + 2)));
                        } else if c.schema().kind() == NodeKind::Leaf && c.is_default() {
                            let meta_name = if c.module() != v.module() {
                                format!("@{}:{}", c.module(), c.name())
                            } else {
                                format!("@{}", c.name())
                            };
                            m.push((meta_name, meta_default()));
                        }
                    }
                    m.push((name, value));
                }
                i = j;
            }
            let mut s = String::new();
            render_object(&m, &mut s, o.indentation, depth);
            s
        }
        NodeKind::LeavesList => v.value().map_or("null".to_owned(), scalar_json),
        _ => v.value().map_or("null".to_owned(), scalar_json),
    }
}
fn render_array_refs(nodes: &[&NodeView<'_>], o: &JsonEncodingOptions, depth: usize) -> String {
    let mut s = String::from("[");
    for (i, n) in nodes.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        if let Some(w) = o.indentation {
            s.push('\n');
            s.push_str(&" ".repeat(w as usize * depth));
        }
        s.push_str(&render_node(n, o, depth));
    }
    if !nodes.is_empty()
        && let Some(w) = o.indentation
    {
        s.push('\n');
        s.push_str(&" ".repeat(w as usize * depth.saturating_sub(1)));
    }
    s.push(']');
    s
}
fn render_array_values_refs(nodes: &[&NodeView<'_>], indent: Option<u8>, depth: usize) -> String {
    let mut s = String::from("[");
    for (i, n) in nodes.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        if let Some(w) = indent {
            s.push('\n');
            s.push_str(&" ".repeat(w as usize * depth));
        }
        s.push_str(&n.value().map_or("null".to_owned(), scalar_json));
    }
    if !nodes.is_empty()
        && let Some(w) = indent
    {
        s.push('\n');
        s.push_str(&" ".repeat(w as usize * depth.saturating_sub(1)));
    }
    s.push(']');
    s
}
fn scalar_json(v: &DataValue) -> String {
    match v {
        DataValue::Chain(s) | DataValue::Enumeration(s) => json_string(s),
        DataValue::InstanceIdentifier(c) => json_string(&c.to_string()),
        DataValue::Identityref(i) => json_string(&i.to_string()),
        DataValue::Binary(b) => json_string(&encode_base64(b)),
        DataValue::Bits(b) => json_string(&b.join(" ")),
        DataValue::Decimal64 { .. } | DataValue::Uint64(_) | DataValue::Int64(_) => {
            json_string(&v.canonical_form())
        }
        DataValue::Boolean(b) => b.to_string(),
        DataValue::Empty => "[null]".to_owned(),
        x => x.canonical_form(),
    }
}
fn json_scalar_owned(v: &DataValue) -> JsonValue<'static> {
    match v {
        DataValue::Chain(s) | DataValue::Enumeration(s) => JsonValue::String(s.clone()),
        DataValue::Boolean(b) => JsonValue::Bool(*b),
        DataValue::Empty => JsonValue::Array(vec![JsonValue::Null]),
        DataValue::Int8(_)
        | DataValue::Int16(_)
        | DataValue::Int32(_)
        | DataValue::Uint8(_)
        | DataValue::Uint16(_)
        | DataValue::Uint32(_) => JsonValue::Number(Cow::Owned(v.canonical_form())),
        _ => JsonValue::String(match v {
            DataValue::InstanceIdentifier(c) => c.to_string(),
            DataValue::Identityref(i) => i.to_string(),
            DataValue::Binary(b) => encode_base64(b),
            DataValue::Bits(b) => b.join(" "),
            _ => v.canonical_form(),
        }),
    }
}
fn json_string(s: &str) -> String {
    let mut o = String::new();
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            '\u{08}' => o.push_str("\\b"),
            '\u{0c}' => o.push_str("\\f"),
            c if c < ' ' => o.push_str(&format!("\\u{:04X}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}
fn meta_default() -> String {
    "{\"ietf-netconf-with-defaults:default\":true}".to_owned()
}
fn render_raw_array(values: &[String], indent: Option<u8>, depth: usize) -> String {
    let mut s = String::from("[");
    for (i, v) in values.iter().enumerate() {
        if i > 0 {
            s.push(',')
        }
        if let Some(w) = indent {
            s.push('\n');
            s.push_str(&" ".repeat(w as usize * depth));
        }
        s.push_str(v);
    }
    if !values.is_empty()
        && let Some(w) = indent
    {
        s.push('\n');
        s.push_str(&" ".repeat(w as usize * depth.saturating_sub(1)));
    }
    s.push(']');
    s
}
fn encode_base64(b: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in b.chunks(3) {
        let n = ((c[0] as u32) << 16)
            | ((c.get(1).copied().unwrap_or(0) as u32) << 8)
            | c.get(2).copied().unwrap_or(0) as u32;
        for j in 0..4 {
            if j > c.len() {
                s.push('=')
            } else {
                s.push(T[((n >> (18 - 6 * j)) & 63) as usize] as char)
            }
        }
    }
    s
}
fn render_object(m: &[(String, String)], out: &mut String, indent: Option<u8>, depth: usize) {
    out.push('{');
    for (i, (k, v)) in m.iter().enumerate() {
        if i > 0 {
            out.push(',')
        }
        if let Some(n) = indent {
            out.push('\n');
            out.push_str(&" ".repeat(n as usize * (depth + 1)));
        }
        out.push_str(&json_string(k));
        if indent.is_some() {
            out.push_str(": ")
        } else {
            out.push(':')
        }
        out.push_str(v)
    }
    if !m.is_empty()
        && let Some(n) = indent
    {
        out.push('\n');
        out.push_str(&" ".repeat(n as usize * depth));
    }
    out.push('}')
}

#[cfg(test)]
mod tests {
    use super::{
        JsonParser, JsonDecodingContext, JsonObject, JsonValue, JsonDecodingOptions,
        JsonEncodingOptions, OperationDirection, parse_json, decode_json_detailed,
        decoder_operation_json, encoder_json, encode_json_target, encoder_operation_json, json_err,
        json_string,
    };
    use crate::path::DataPath;
    use crate::codec_xml::Unknowns;
    use crate::defaults::DefaultMode;
    use crate::errors::DataError;
    use nos_yang::context::{ContextBuilder, FormatSource};
    use std::borrow::Cow;
    use std::fmt::Write as _;
    use std::sync::Arc;

    fn schema_order() -> Arc<nos_yang::context::YangContext> {
        let yang = r#"module ordre { yang-version 1.1; namespace "urn:ordre"; prefix o;
            container root {
                leaf ok { type uint8; }
                leaf flag { type boolean; }
                leaf choice { type union { type boolean; type string { length "2..4"; pattern "[a-z]+"; } } }
                leaf numeric-choice { type union { type uint8; type string; } }
                leaf decimal-choice { type union { type decimal64 { fraction-digits 2; } type string; } }
                list items { key k; leaf k { type uint8; } leaf descr { type string; }
                    leaf-list ll { type string; default a; default b; } }
            }
            leaf defaulted { type string; default x; }
            leaf-list root-tags { type string; default a; default b; }
            rpc op { input {
                leaf second { type string; } leaf first { type string; }
                container deep { container inner { leaf value { type string; }
                    list entry { key id; leaf id { type string; } leaf descr { type string; } } } }
            } }
        }"#;
        let builder = ContextBuilder::new()
            .add_module_text(yang, FormatSource::Yang)
            .unwrap_or_else(|e| panic!("modèle de test invalide: {e}"));
        Arc::new(
            builder
                .compile()
                .unwrap_or_else(|e| panic!("compilation de test invalide: {e}")),
        )
    }

    #[test]
    fn depth_255_256_257_and_chosen_limit() {
        // limite par défaut 256, sans récursion non bornée.
        // exigence: BRIEF-TEST-7
        let default_value = JsonDecodingOptions::default();
        for level in [255, 256] {
            let text = format!("{}0{}", "[".repeat(level), "]".repeat(level));
            assert!(parse_json(&text, &default_value).is_ok(), "niveau {level}");
        }
        let text = format!("{}0{}", "[".repeat(257), "]".repeat(257));
        assert!(matches!(
            parse_json(&text, &default_value),
            Err(DataError::ExcessiveDepth { limit: 256 })
        ));
        let limit_10 = JsonDecodingOptions {
            max_depth: 10,
            ..default_value
        };
        let text = format!("{}0{}", "[".repeat(10), "]".repeat(10));
        assert!(parse_json(&text, &limit_10).is_ok());
        let text = format!("{}0{}", "[".repeat(11), "]".repeat(11));
        assert!(matches!(
            parse_json(&text, &limit_10),
            Err(DataError::ExcessiveDepth { limit: 10 })
        ));
    }

    #[test]
    fn chains_utf8_substitutions_and_duplicates() {
        // RFC 8259 §7 : caractères UTF-8 et paires de substitution.
        // exigence: BRIEF-TEST-1
        let value = JsonParser::parse("[\"😀\", \"\\ud83d\\ude00\"]".as_bytes(), 256)
            .unwrap_or(JsonValue::Null);
        assert_eq!(
            value,
            JsonValue::Array(vec![
                JsonValue::String("😀".to_owned()),
                JsonValue::String("😀".to_owned())
            ])
        );
        assert!(JsonParser::parse(br#""\ud800""#, 256).is_err());
        assert!(JsonParser::parse(br#""\udc00""#, 256).is_err());
        assert!(matches!(
            JsonParser::parse(br#"{"a":1,"a":2}"#, 256),
            Err(super::ParseJsonError::Duplicate(_, _))
        ));
        let controls = JsonParser::parse(br#""\"\\\/\b\f\n\r\t\u0061""#, 256)
            .expect("échappements JSON simples et Unicode BMP");
        assert_eq!(
            controls,
            JsonValue::String("\"\\/\u{8}\u{c}\n\r\ta".to_owned())
        );
        for invalid in [b"\"\xff\"".as_slice(), b"\"a\xff\\n\"", b"\"\\u12"] {
            assert!(JsonParser::parse(invalid, 256).is_err());
        }
        assert!(JsonParser::parse(b"1\xff", 256).is_err());
    }

    #[test]
    fn parser_preserves_order_of_objects_and_lexical_numbers() {
        // WP410 : l'ordre du document doit parvenir aux éléments ignorés et opérations.
        // exigence: BRIEF-TEST-1
        let value = JsonParser::parse(br#"{"z":18446744073709551615,"a":1.2300}"#, 256)
            .unwrap_or(JsonValue::Null);
        let object = value.as_object().expect("objet produit par l'analyseur");
        assert_eq!(
            object
                .iter()
                .map(|(key, _)| key.as_str())
                .collect::<Vec<_>>(),
            vec!["z", "a"]
        );
        assert_eq!(
            object.get("z").map(ToString::to_string).as_deref(),
            Some("18446744073709551615")
        );
        assert_eq!(
            object.get("a").map(ToString::to_string).as_deref(),
            Some("1.2300")
        );
        assert_eq!(
            value.to_string(),
            r#"{"z":18446744073709551615,"a":1.2300}"#
        );
    }

    #[test]
    fn parser_rejects_invalid_json_syntaxes() {
        // RFC 8259 : grammaires de nombre, chaînes et échappements strictes.
        // exigence: BRIEF-TEST-1
        for invalid in [
            &b"01"[..],
            b"-",
            b"1.",
            b"1e+",
            br#""\u12xz""#,
            br#""\uD800""#,
            br#""\uD800\u0041""#,
            b"\"a\x01b\"",
            b"\"a\\",
        ] {
            assert!(JsonParser::parse(invalid, 256).is_err());
        }
        for invalid in [
            &b""[..],
            b"?",
            b"truX",
            b"{\"a\" 1}",
            b"{\"a\":1,}",
            b"[1,]",
            b"1x",
            b"-x",
            b"1e",
            b"1e-",
            b"1.0e+",
            br#""\x""#,
            br#""\u1""#,
            br#""\uD800x""#,
            br#""\uD800\uD800""#,
            br#""\uDC00""#,
        ] {
            assert!(JsonParser::parse(invalid, 256).is_err(), "{invalid:?}");
        }
    }

    #[test]
    fn json_small_indexed_objects_and_mutations_are_coherent() {
        let mut small = JsonObject::default();
        small.push("a".to_owned(), JsonValue::Bool(true));
        assert!(small.contains_key("a"));
        assert!(!small.contains_key("b"));
        assert_eq!(small.remove("absent"), None);
        small.insert("a".to_owned(), JsonValue::Null);
        assert_eq!(small.get("a"), Some(&JsonValue::Null));
        assert_eq!(small.remove("a"), Some(JsonValue::Null));

        let entries = (0..10)
            .map(|i| {
                (
                    format!("k{i}"),
                    JsonValue::Number(Cow::Owned(i.to_string())),
                )
            })
            .collect();
        let mut indexed = JsonObject::from_entries(entries);
        assert_eq!(
            indexed.get("k9"),
            Some(&JsonValue::Number(Cow::Owned("9".to_owned())))
        );
        indexed.insert("k9".to_owned(), JsonValue::Bool(false));
        assert_eq!(indexed.get("k9"), Some(&JsonValue::Bool(false)));
        assert!(indexed.remove("k4").is_some());
        assert_eq!(indexed.get("k9"), Some(&JsonValue::Bool(false)));
        assert_eq!(indexed.len(), 9);
        assert!(!indexed.is_empty());
        assert_eq!(indexed.keys().count(), 9);
        assert!(indexed.iter().count() == 9);
        assert_eq!(indexed.into_iter().count(), 9);

        let mut value = JsonValue::Object(JsonObject::default());
        assert!(value.as_object_mut().is_some());
        assert!(JsonValue::Array(vec![]).as_array().is_some());
        assert!(JsonValue::Bool(false).as_object_mut().is_none());
        assert_eq!(JsonValue::Bool(true).as_bool(), Some(true));
        assert!(JsonValue::Null.is_null());
        assert!(!JsonValue::Bool(false).is_object());
        assert_eq!(
            JsonValue::Array(vec![JsonValue::Null]).to_string(),
            "[null]"
        );
        assert_eq!(JsonValue::Bool(false).to_string(), "false");
        assert_eq!(JsonValue::Number(Cow::Borrowed("1.2")).to_string(), "1.2");
        assert_eq!(
            JsonValue::String("texte".to_owned()).to_string(),
            "\"texte\""
        );
    }

    #[test]
    fn orders_ignored_and_children_operation_follow_document() {
        // WP410 : ordre exact du document conservé dans les sorties détaillées.
        // exigence: BRIEF-TEST-1
        let schema = schema_order();
        let options = JsonDecodingOptions {
            unknown_fields: Unknowns::Ignore,
            ..JsonDecodingOptions::default()
        };
        let (_, ignored) = decode_json_detailed(
            &schema,
            br#"{"ordre:root":{"inconnu-z":1,"@":{},"@@echappe":2,"inconnu-a":2,"ok":1}}"#,
            &JsonDecodingContext::Data,
            &options,
        )
        .unwrap_or_else(|e| panic!("document d'ordre invalide: {e}"));
        assert_eq!(
            ignored.iter().map(|x| x.name.as_str()).collect::<Vec<_>>(),
            vec!["inconnu-z", "", "@echappe", "inconnu-a"]
        );

        let path = DataPath::parse("/ordre:op")
            .unwrap_or_else(|e| panic!("chemin d'opération invalide: {e}"));
        let operation = decoder_operation_json(
            &schema,
            br#"{"ordre:input":{"inconnu":"x","first":"a","deep":{"inner":{"value":"d"}},"second":"b"}}"#,
            &JsonDecodingContext::OperationEntry(path),
            &options,
        )
        .unwrap_or_else(|e| panic!("entrée d'opération invalide: {e}"));
        let names = operation
            .nodes
            .iter()
            .map(|n| {
                schema
                    .node_by_id(super::operation_node_id(n))
                    .map(|s| s.name().to_owned())
                    .unwrap_or_default()
            })
            .collect::<Vec<_>>();
        assert_eq!(operation.direction, OperationDirection::Entry);
        assert_eq!(names, vec!["first", "deep", "second"]);
        let encoded = encoder_operation_json(
            &operation,
            &super::JsonEncodingOptions {
                indentation: Some(2),
                ..super::JsonEncodingOptions::default()
            },
        )
        .unwrap_or_else(|e| panic!("encodage d'opération invalide: {e}"));
        assert_eq!(
            encoded,
            "{\n  \"ordre:input\": {\n    \"first\": \"a\",\n    \"deep\": {\n      \"inner\": {\n        \"value\": \"d\"\n      }\n    },\n    \"second\": \"b\"\n  }\n}"
        );
    }

    #[test]
    fn hostile_depth_is_refused_before_filling_stack() {
        // un million de tableaux ouvrants n'entraîne pas de débordement.
        // exigence: BRIEF-TEST-7
        let text = "[".repeat(1_000_000);
        assert!(matches!(
            JsonParser::parse(text.as_bytes(), 256),
            Err(super::ParseJsonError::Depth)
        ));
    }

    #[test]
    fn malformed_json_positions_are_exact_line_column() {
        let error = json_err(b"{\"a\":1,\n\"b\":}", 12, "syntaxe".to_owned());
        assert!(matches!(
            error,
            DataError::JsonMalformed {
                line: 2,
                column: 5,
                ..
            }
        ));
    }

    #[test]
    fn json_string_escaped_controls() {
        assert_eq!(json_string("a\n\"é"), r#""a\n\"é""#);
    }

    #[test]
    fn duplicates_orthographic_in_containers_lists_and_operations() {
        let schema = schema_order();
        for json in [
            br#"{"ordre:root":{"ok":1,"ordre:ok":2}}"#.as_slice(),
            br#"{"ordre:root":{"items":[{"k":1,"descr":"x","ordre:descr":"y"}]}}"#,
            br#"{"ordre:root":{"items":[{"k":1,"ll":["a"],"ordre:ll":["b"]}]}}"#,
        ] {
            assert!(matches!(
                decode_json_detailed(
                    &schema,
                    json,
                    &JsonDecodingContext::Data,
                    &JsonDecodingOptions::default()
                ),
                Err(DataError::DuplicatedItem { .. })
            ));
        }
        let path = DataPath::parse("/ordre:op").expect("chemin d'opération valide");
        for json in [
            br#"{"ordre:input":{"deep":{"inner":{"value":"a","ordre:value":"b"}}}}"#.as_slice(),
            br#"{"ordre:input":{"deep":{"inner":{"entry":[{"id":"a","descr":"x","ordre:descr":"y"}]}}}}"#,
            br#"{"ordre:input":{"deep":{"inner":{"entry":[{"id":"a"},{"id":"a"}]}}}}"#,
        ] {
            assert!(matches!(
                decoder_operation_json(&schema, json, &JsonDecodingContext::OperationEntry(path.clone()), &JsonDecodingOptions::default()),
                Err(DataError::DuplicatedItem { .. })
            ));
        }
    }

    #[test]
    fn operations_group_recursively_and_indent_arrays() {
        let schema = schema_order();
        let path = DataPath::parse("/ordre:op").expect("chemin d'opération valide");
        let tree = decoder_operation_json(
            &schema,
            br#"{"ordre:input":{"deep":{"inner":{"entry":[{"id":"a","descr":"A"},{"id":"b","descr":"B"}]}}}}"#,
            &JsonDecodingContext::OperationEntry(path),
            &JsonDecodingOptions::default(),
        ).expect("tableau de liste imbriquée valide");
        let text = encoder_operation_json(
            &tree,
            &JsonEncodingOptions {
                indentation: Some(2),
                ..JsonEncodingOptions::default()
            },
        )
        .expect("encodage d'opération");
        assert!(text.contains("\"entry\": [\n"));
        assert_eq!(text.matches("\"id\":").count(), 2);
        let reparsed = decoder_operation_json(
            &schema,
            text.as_bytes(),
            &JsonDecodingContext::OperationEntry(tree.operation.clone()),
            &JsonDecodingOptions::default(),
        )
        .expect("sortie réanalysable");
        assert_eq!(reparsed.nodes, tree.nodes);
    }

    #[test]
    fn operation_errors_and_options_ignore_cover_invalid_forms() {
        let schema = schema_order();
        let op = DataPath::parse("/ordre:op").expect("chemin rpc");
        let root = DataPath::parse("/ordre:root").expect("chemin conteneur");
        let opts = JsonDecodingOptions::default();
        for (body, context) in [
            (
                br#"[]"#.as_slice(),
                JsonDecodingContext::OperationEntry(op.clone()),
            ),
            (br#"{}"#, JsonDecodingContext::OperationEntry(op.clone())),
            (
                br#"{"ordre:input":1}"#,
                JsonDecodingContext::OperationEntry(op.clone()),
            ),
            (
                br#"{"ordre:output":{}}"#,
                JsonDecodingContext::OperationEntry(op.clone()),
            ),
            (
                br#"{"ordre:input":{}}"#,
                JsonDecodingContext::OperationEntry(root.clone()),
            ),
            (
                br#"{"ordre:input":{"@meta":1}}"#,
                JsonDecodingContext::OperationEntry(op.clone()),
            ),
            (
                br#"{"ordre:input":{"unknown":1}}"#,
                JsonDecodingContext::OperationEntry(op.clone()),
            ),
        ] {
            assert!(
                decoder_operation_json(&schema, body, &context, &opts).is_err(),
                "{body:?}"
            );
        }
        assert!(
            decoder_operation_json(
                &schema,
                br#"{"ordre:input":{"@meta":1,"unknown":1}}"#,
                &JsonDecodingContext::OperationEntry(op.clone()),
                &JsonDecodingOptions {
                    unknown_fields: Unknowns::Ignore,
                    ..opts
                }
            )
            .is_ok()
        );
        assert!(
            decoder_operation_json(
                &schema,
                br#"{"ordre:input":{"first":"a","ordre:first":"b"}}"#,
                &JsonDecodingContext::OperationEntry(op.clone()),
                &opts
            )
            .is_err()
        );
        assert!(
            decoder_operation_json(
                &schema,
                br#"{"ordre:input":{"deep":{"inner":{"entry":[{}]}}}}"#,
                &JsonDecodingContext::OperationEntry(op.clone()),
                &opts
            )
            .is_err()
        );
        assert!(
            decoder_operation_json(
                &schema,
                br#"{"ordre:input":{"deep":{"inner":{"entry":[{"id":"a","id":"a"}]}}}}"#,
                &JsonDecodingContext::OperationEntry(op.clone()),
                &opts
            )
            .is_err()
        );
        assert!(decoder_operation_json(&schema, br#"{"ordre:input":{"deep":{"inner":{"entry":[{"id":"a","descr":"x","ordre:descr":"y"}]}}}}"#,
            &JsonDecodingContext::OperationEntry(op.clone()), &opts).is_err());
        assert!(
            decoder_operation_json(
                &schema,
                br#"{"ordre:input":{"deep":{"inner":{"entry":[{"id":"a","x":1}]}}}}"#,
                &JsonDecodingContext::OperationEntry(op.clone()),
                &opts
            )
            .is_err()
        );
        let output = DataPath::parse("/ordre:op").expect("chemin rpc sortie");
        assert!(
            decoder_operation_json(
                &schema,
                br#"{"ordre:output":{}}"#,
                &JsonDecodingContext::OperationOutput(output),
                &opts
            )
            .is_err()
        );
        assert!(
            decoder_operation_json(&schema, br#"{}"#, &JsonDecodingContext::Data, &opts)
                .is_err()
        );
    }

    #[test]
    fn encoding_target_and_root_cover_reduction_and_envelope() {
        let schema = schema_order();
        let (tree, _) = decode_json_detailed(
            &schema,
            br#"{"ordre:root":{"ok":2},"ordre:defaulted":"custom"}"#,
            &JsonDecodingContext::Data,
            &JsonDecodingOptions::default(),
        )
        .expect("arbre racine");
        let missing = DataPath::parse("/ordre:unknown").expect("chemin absent");
        assert!(encode_json_target(&tree, &missing, &JsonEncodingOptions::default()).is_err());
        let reduced = encoder_json(
            &tree,
            &JsonEncodingOptions {
                defaults_mode: DefaultMode::Reduce,
                envelope: Some(super::EnvelopeJson::Data),
                ..JsonEncodingOptions::default()
            },
        );
        assert!(reduced.starts_with("{\"ietf-restconf:data\":"));
        assert!(reduced.contains("\"ordre:root\""));
    }

    #[test]
    fn unknown_ignored_and_invalid_metadata_are_signaled() {
        let schema = schema_order();
        let options = JsonDecodingOptions {
            unknown_fields: Unknowns::Ignore,
            metadata_default: true,
            ..JsonDecodingOptions::default()
        };
        let (_, ignored) = decode_json_detailed(
            &schema,
            br#"{"@ghost":1,"@@escaped":2,"other:unknown":3,"ordre:unknown":4}"#,
            &JsonDecodingContext::Data,
            &options,
        )
        .expect("membres inconnus ignorés");
        assert_eq!(ignored.len(), 4);
        assert_eq!(
            ignored.iter().map(|x| x.is_attribute).collect::<Vec<_>>(),
            vec![true, false, false, false]
        );
        assert!(
            decode_json_detailed(
                &schema,
                br#"{"@ordre:missing":{}}"#,
                &JsonDecodingContext::Data,
                &options,
            )
            .is_ok()
        );
        assert!(
            decode_json_detailed(
                &schema,
                br#"{"@ordre:root":{},"ordre:root":{}}"#,
                &JsonDecodingContext::Data,
                &options,
            )
            .is_err()
        );
        assert!(
            decode_json_detailed(
                &schema,
                br#"{"ietf-restconf:data":{},"ordre:root":{}}"#,
                &JsonDecodingContext::Data,
                &options,
            )
            .is_err()
        );
    }

    #[test]
    fn metadata_defaults_on_entry_leaf_list_and_roots() {
        let schema = schema_order();
        let options = JsonDecodingOptions {
            metadata_default: true,
            ..JsonDecodingOptions::default()
        };
        let input = br#"{"@ordre:defaulted":{"ietf-netconf-with-defaults:default":true},"ordre:defaulted":"x","@ordre:root-tags":[null],"ordre:root-tags":["tag"],"ordre:root":{"items":[{"k":1,"@ll":[null,{"ietf-netconf-with-defaults:default":true}],"ll":["a","b"]}]}}"#;
        let (tree, _) =
            decode_json_detailed(&schema, input, &JsonDecodingContext::Data, &options)
                .expect("métadonnées RFC 7952");
        let output = encoder_json(
            &tree,
            &JsonEncodingOptions {
                defaults_mode: DefaultMode::ReportAllBrands,
                ..JsonEncodingOptions::default()
            },
        );
        assert!(output.contains("\"@ordre:defaulted\""));
        assert!(output.contains("\"@ll\":[null,{\"ietf-netconf-with-defaults:default\":true}]"));
        assert!(output.contains("\"ll\":[\"a\",\"b\"]"));

        let missing = br#"{"@ordre:defaulted":{"ietf-netconf-with-defaults:default":true}}"#;
        assert!(matches!(
            decode_json_detailed(&schema, missing, &JsonDecodingContext::Data, &options),
            Err(DataError::UnknownPath { .. })
        ));
        let duplicate_meta = br#"{"@defaulted":{},"@ordre:defaulted":{},"ordre:defaulted":"x"}"#;
        assert!(matches!(
            decode_json_detailed(
                &schema,
                duplicate_meta,
                &JsonDecodingContext::Data,
                &options
            ),
            Err(DataError::DuplicatedItem { .. })
        ));
        let duplicate_in_entry =
            br#"{"ordre:root":{"items":[{"k":1,"descr":"x","@descr":{},"@ordre:descr":{}}]}}"#;
        assert!(matches!(
            decode_json_detailed(
                &schema,
                duplicate_in_entry,
                &JsonDecodingContext::Data,
                &options
            ),
            Err(DataError::DuplicatedItem { .. })
        ));
    }

    #[test]
    fn path_canonizes_keys_and_rejects_missing_key() {
        let schema = schema_order();
        let path = DataPath::parse("/ordre:root/items[k='01']").expect("chemin numérique");
        let body = br#"{"ordre:items":[{"k":1,"descr":"x"}]}"#;
        let canonical_result = decode_json_detailed(
            &schema,
            body,
            &JsonDecodingContext::Resource(path.clone()),
            &JsonDecodingOptions::default(),
        );
        assert!(canonical_result.is_ok(), "{canonical_result:?}");
        let missing = br#"{"ordre:items":[{"descr":"x"}]}"#;
        assert!(matches!(
            decode_json_detailed(
                &schema,
                missing,
                &JsonDecodingContext::Resource(path),
                &JsonDecodingOptions::default()
            ),
            Err(DataError::MissingKeys { .. })
        ));
    }

    #[test]
    fn contexts_resource_child_and_predicate_leaf_list() {
        let schema = schema_order();
        let options = JsonDecodingOptions::default();
        let root = DataPath::parse("/ordre:root").expect("chemin racine");
        let full = br#"{"ordre:root":{"ok":2}}"#;
        assert!(
            decode_json_detailed(
                &schema,
                full,
                &JsonDecodingContext::Resource(root.clone()),
                &options
            )
            .is_ok()
        );
        let child = br#"{"ordre:ok":2}"#;
        assert!(
            decode_json_detailed(
                &schema,
                child,
                &JsonDecodingContext::Child(root.clone()),
                &options
            )
            .is_ok()
        );
        let child_list = br#"{"ordre:items":[{"k":1,"descr":"x"}]}"#;
        assert!(
            decode_json_detailed(
                &schema,
                child_list,
                &JsonDecodingContext::Child(root.clone()),
                &options
            )
            .is_ok()
        );

        let target = DataPath::parse("/ordre:root-tags[.='tag']").expect("cible leaf-list");
        assert!(
            decode_json_detailed(
                &schema,
                br#"{"ordre:root-tags":["tag"]}"#,
                &JsonDecodingContext::Resource(target.clone()),
                &options
            )
            .is_ok()
        );
        assert!(matches!(
            decode_json_detailed(
                &schema,
                br#"{"ordre:root-tags":["other"]}"#,
                &JsonDecodingContext::Resource(target),
                &options
            ),
            Err(DataError::InvalidValue { .. })
        ));

        assert!(matches!(
            decode_json_detailed(
                &schema,
                br#"{"ordre:root":{"ok":1},"ordre:defaulted":"x"}"#,
                &JsonDecodingContext::Resource(root.clone()),
                &options
            ),
            Err(DataError::IncompatibleKind { .. })
        ));
        assert!(matches!(
            decode_json_detailed(
                &schema,
                br#"{"ordre:defaulted":"x"}"#,
                &JsonDecodingContext::Resource(root),
                &options
            ),
            Err(DataError::UnknownPath { .. })
        ));
        let empty = DataPath::root();
        assert!(matches!(
            decode_json_detailed(
                &schema,
                br#"{"ordre:root":{}}"#,
                &JsonDecodingContext::Resource(empty),
                &options
            ),
            Err(DataError::IncompatibleKind { .. })
        ));
    }

    #[test]
    fn root_errors_depth_limit_value_and_kind_are_uniform() {
        let schema = schema_order();
        let bytes = b"\n [1]";
        let data_error = decode_json_detailed(
            &schema,
            bytes,
            &JsonDecodingContext::Data,
            &JsonDecodingOptions::default(),
        )
        .expect_err("objet racine exigé");
        let path = DataPath::parse("/ordre:op").expect("chemin d'opération");
        let op_error = decoder_operation_json(
            &schema,
            bytes,
            &JsonDecodingContext::OperationEntry(path),
            &JsonDecodingOptions::default(),
        )
        .expect_err("objet racine exigé");
        assert_eq!(data_error, op_error);
        assert!(matches!(
            data_error,
            DataError::JsonMalformed {
                line: 2,
                column: 2,
                ..
            }
        ));

        let deep = format!("{}0{}", "[".repeat(257), "]".repeat(257));
        let options = JsonDecodingOptions {
            max_depth: 4096,
            ..JsonDecodingOptions::default()
        };
        assert!(matches!(
            parse_json(&deep, &options),
            Err(DataError::ExcessiveDepth { limit: 256 })
        ));
        let limit_bytes = 16 * 1024 * 1024;
        let mut huge = String::with_capacity(limit_bytes);
        huge.push_str("{\"devices\":[");
        for index in 0..200_000_u32 {
            let separator = if index == 0 { "" } else { "," };
            let before_entry = huge.len();
            write!(
                huge,
                "{separator}{{\"name\":\"edge-router-{index:06}\",\"management\":\"2001:db8::{index:x}\",\"description\":\"uplink-port-{index:06}-site-paris\"}}"
            )
            .expect("écriture dans la chaîne de test");
            if huge.len().saturating_add(2) > limit_bytes {
                huge.truncate(before_entry);
                break;
            }
        }
        huge.push_str("]}");
        huge.extend(std::iter::repeat_n(' ', limit_bytes - huge.len()));
        assert_eq!(huge.len(), limit_bytes);
        let start = std::time::Instant::now();
        let outcome = parse_json(&huge, &JsonDecodingOptions::default());
        println!("analyse JSON réaliste de 16 Mio: {:?}", start.elapsed());
        assert!(outcome.is_ok());
        let too_many_values = format!("[{}0]", "0,".repeat(1_000_000));
        assert!(matches!(
            JsonParser::parse(too_many_values.as_bytes(), 256),
            Err(super::ParseJsonError::TooManyValues)
        ));
        let long = format!(
            "{{\"ordre:root\":{{\"flag\":{}}}}}",
            json_string(&"x".repeat(200))
        );
        let error = decode_json_detailed(
            &schema,
            long.as_bytes(),
            &JsonDecodingContext::Data,
            &JsonDecodingOptions::default(),
        )
        .expect_err("type invalide");
        if let DataError::InvalidValue { value, .. } = error {
            assert!(value.chars().count() <= 101);
        } else {
            panic!("erreur de valeur attendue: {error}");
        }
        let array_leaf = br#"{"ordre:root":{"ok":[]}}"#;
        assert!(matches!(
            decode_json_detailed(
                &schema,
                array_leaf,
                &JsonDecodingContext::Data,
                &JsonDecodingOptions::default()
            ),
            Err(DataError::IncompatibleKind { .. })
        ));
    }

    #[test]
    fn target_applies_defaults_indentation_and_ignores_unknown_metadata() {
        let schema = schema_order();
        let empty = decode_json_detailed(
            &schema,
            br#"{"ordre:root":{}}"#,
            &JsonDecodingContext::Data,
            &JsonDecodingOptions::default(),
        )
        .expect("conteneur vide")
        .0;
        let path = DataPath::parse("/ordre:defaulted").expect("chemin cible");
        let options = JsonEncodingOptions {
            defaults_mode: DefaultMode::ReportAll,
            indentation: Some(2),
            ..JsonEncodingOptions::default()
        };
        let rendered =
            encode_json_target(&empty, &path, &options).expect("cible avec valeur par défaut");
        assert!(rendered.starts_with("{\n  \"ordre:defaulted\": \"x\"\n}"));
        let ignore = JsonDecodingOptions {
            unknown_fields: Unknowns::Ignore,
            metadata_default: true,
            ..JsonDecodingOptions::default()
        };
        let (_, ignored) = decode_json_detailed(
            &schema,
            br#"{"ordre:root":{"@unknown":{},"ok":1}}"#,
            &JsonDecodingContext::Data,
            &ignore,
        )
        .expect("métadonnée inconnue ignorée");
        assert_eq!(ignored.len(), 1);
        assert!(ignored[0].is_attribute);
    }

    #[test]
    fn union_validates_members_in_order_per_json_form() {
        let schema = schema_order();
        let options = JsonDecodingOptions::default();
        let bool_json = br#"{"ordre:root":{"choice":true}}"#;
        let (tree, _) =
            decode_json_detailed(&schema, bool_json, &JsonDecodingContext::Data, &options)
                .expect("booléen d'union");
        let bool_path = DataPath::parse("/ordre:root/choice").expect("chemin choice");
        assert_eq!(
            tree.obtain(&bool_path).and_then(|v| v.value()).cloned(),
            Some(crate::value::DataValue::Boolean(true))
        );

        let string_json = br#"{"ordre:root":{"choice":"abc"}}"#;
        let (tree, _) = decode_json_detailed(
            &schema,
            string_json,
            &JsonDecodingContext::Data,
            &options,
        )
        .expect("membre string valide");
        assert_eq!(
            tree.obtain(&bool_path).and_then(|v| v.value()).cloned(),
            Some(crate::value::DataValue::Chain("abc".to_owned()))
        );
        let numeric_union_path =
            DataPath::parse("/ordre:root/numeric-choice").expect("chemin numeric-choice");
        for (document, expected) in [
            (
                br#"{"ordre:root":{"numeric-choice":42}}"#.as_slice(),
                crate::value::DataValue::Uint8(42),
            ),
            (
                br#"{"ordre:root":{"numeric-choice":"abc"}}"#.as_slice(),
                crate::value::DataValue::Chain("abc".to_owned()),
            ),
        ] {
            let (tree, _) =
                decode_json_detailed(&schema, document, &JsonDecodingContext::Data, &options)
                    .expect("forme JSON choisit le membre correspondant de l'union");
            assert_eq!(
                tree.obtain(&numeric_union_path)
                    .and_then(|node| node.value())
                    .cloned(),
                Some(expected)
            );
        }
        let bad_string = br#"{"ordre:root":{"choice":"A1"}}"#;
        assert!(matches!(
            decode_json_detailed(
                &schema,
                bad_string,
                &JsonDecodingContext::Data,
                &options
            ),
            Err(DataError::InvalidValue { .. })
        ));

        let decimal = br#"{"ordre:root":{"decimal-choice":"1.25"}}"#;
        let (_, _) =
            decode_json_detailed(&schema, decimal, &JsonDecodingContext::Data, &options)
                .expect("decimal64 en chaîne");
        let numeric_decimal = br#"{"ordre:root":{"decimal-choice":1.25}}"#;
        assert!(matches!(
            decode_json_detailed(
                &schema,
                numeric_decimal,
                &JsonDecodingContext::Data,
                &options
            ),
            Err(DataError::InvalidValue { .. })
        ));
    }

    #[test]
    fn json_operations_truncated_are_syntax_errors() {
        let schema = schema_order();
        let operation = DataPath::parse("/ordre:op").expect("chemin de RPC valide");
        for body in [
            b"[".as_slice(),
            b"{".as_slice(),
            b"{\"a\":".as_slice(),
            b"[1,".as_slice(),
        ] {
            assert!(matches!(
                decoder_operation_json(
                    &schema,
                    body,
                    &JsonDecodingContext::OperationEntry(operation.clone()),
                    &JsonDecodingOptions::default(),
                ),
                Err(DataError::JsonMalformed { .. })
            ));
        }
    }

    #[test]
    fn operation_json_beyond_size_limit_refused() {
        let schema = schema_order();
        let operation = DataPath::parse("/ordre:op").expect("chemin de RPC valide");
        let options = JsonDecodingOptions {
            max_size: 2,
            ..JsonDecodingOptions::default()
        };
        assert!(matches!(
            decoder_operation_json(
                &schema,
                b"{} ",
                &JsonDecodingContext::OperationEntry(operation),
                &options,
            ),
            Err(DataError::ExcessiveSize { limit: 2 })
        ));
    }
}
