//! Codec JSON (RFC 7951) des arbres de données YANG.
//!
//! Même forme d'API que [`crate::codec_xml`] : [`decoder_json`] et [`decoder_json_detaille`] lisent,
//! [`encoder_json`], [`encoder_json_cible`] et [`encoder_json_vers`] écrivent. Les entrées et sorties
//! d'opérations (`rpc`, `action`), que [`ArbreDonnees`] ne sait pas représenter, passent par
//! [`ArbreOperation`], [`decoder_operation_json`] et [`encoder_operation_json`]. Les corps sont à
//! écrire par WP410.
//!
//! # Entrée
//!
//! - Octets UTF-8 (RFC 7951 §5) ; un BOM UTF-8 est toléré (comme le XML). Texte non UTF-8, JSON
//!   invalide, valeur de premier niveau qui n'est pas un objet, texte vide : `JsonMalForme` (ligne
//!   et colonne). Texte plus long que `taille_max` : `TailleExcessive`, contrôlé avant toute
//!   lecture. Aucune entrée ne fait paniquer le lecteur.
//! - **Profondeur** : chaque objet et chaque tableau JSON ouvre un niveau (la valeur de premier
//!   niveau est au niveau 1) ; au-delà de `profondeur_max` (256 par défaut) :
//!   `ProfondeurExcessive`. L'analyseur JSON strict maison conserve l'ordre des membres et le
//!   lexique exact des nombres ; doublons détectés pendant l'analyse. Les tableaux conservent aussi
//!   l'ordre `ordered-by user`. `encoder_json_vers` construit d'abord la chaîne complète : ce n'est
//!   pas un vrai flux.
//! - Un membre en double dans un même objet (I-JSON, RFC 7951 §7, qui renvoie à RFC 7493 §2.3) :
//!   `MembreJsonEnDouble`. Le même nœud écrit sous deux orthographes (`mtu` et `ex-reseau:mtu`)
//!   n'est pas le même nom de membre : `ElementDuplique`.
//! - Nom de membre (RFC 7951 §4) : `module:nom` (nom du **module**, pas son préfixe) ou `nom`. Au
//!   premier niveau, le préfixe est obligatoire (sans préfixe : `EspaceDeNomsInconnu` avec `espace`
//!   vide ; module inconnu : `EspaceDeNomsInconnu` avec le préfixe). Sous un parent, le nom simple
//!   désigne le module du parent ; le nom qualifié du même module est accepté (jamais écrit). Membre
//!   inconnu sous un parent connu : `CheminInconnu`.
//! - Formes des valeurs (RFC 7951 §6) : voir la proposition de contrat, section 3. `int64`, `uint64`
//!   et `decimal64` se lisent en chaîne seulement (un nombre JSON : `ValeurInvalide`) ; un nombre
//!   non entier (`1.5`) ou hors du type pour un type entier : `ValeurInvalide` ; `decimal64` : la
//!   chaîne `"3.50"` est acceptée en lecture (zéros de fin permis), l'écriture est canonique
//!   (`"3.5"`) ; `empty` est `[null]` ; `identityref` et `instance-identifier` portent des noms de
//!   modules ; l'`instance-identifier` est lu sous ses deux formes (qualifié à chaque pas, ou
//!   seulement au premier pas et aux changements de module).
//! - **`Ressource` et `Enfant`** (RFC 8040 §4.5, §4.4.1) : l'arbre rendu est l'arbre **complet
//!   depuis la racine** : les ancêtres sont créés (conteneurs) et les clés des listes ancêtres sont
//!   tirées du chemin ; le nœud décodé est greffé dessous. `Ressource(chemin)` : exactement un
//!   membre de premier niveau, le nœud désigné par le chemin (autre nœud : `CheminInconnu`).
//!   `Enfant(chemin)` (corps d'un `POST`, le chemin est celui du **parent**) : exactement un
//!   membre, enfant direct du parent (sinon `CheminInconnu`) ; une liste ou une liste de feuilles
//!   s'écrit en tableau d'**une seule** entrée (zéro ou plusieurs : `GenreIncompatible`). Clés du
//!   corps différentes de celles du chemin, ou valeur de liste de feuilles différente de celle du
//!   chemin : `ValeurInvalide`.
//! - Feuille-liste et liste : tableau JSON ; l'ordre du tableau est l'ordre de l'arbre pour une
//!   entrée `ordered-by user`. Un tableau là où le nœud n'est pas une liste, ou un objet là où le
//!   nœud est une feuille : `GenreIncompatible`. Clés manquantes : `ClesManquantes`. Même entrée deux
//!   fois : `ElementDuplique`. Plusieurs cas d'un choix : `CasMultiples`. `anydata` et `anyxml` :
//!   `GenreIncompatible`. Nœud `config false` avec `portee: Config` : `NoeudNonConfig`.
//! - Métadonnées (RFC 7951 §5.7, RFC 7952 §5.2.1) : seul `ietf-netconf-with-defaults:default` est
//!   compris, et seulement avec `metadonnee_defaut: true` ; sa valeur est un booléen JSON (sinon
//!   `ValeurInvalide`). Pour une liste ou une liste de feuilles, `"@nom"` est un tableau de même
//!   longueur que `"nom"`, dont chaque élément est `null` ou un objet de métadonnées (autre
//!   longueur ou autre forme : `GenreIncompatible`). `"@nom"` sans `"nom"` : `CheminInconnu`. Toute
//!   autre métadonnée est rejetée (`AttributInconnu`) avec `Inconnus::Rejeter`, ou ajoutée à la
//!   liste des éléments ignorés avec `Inconnus::Ignorer`. `"@@nom"` suit l'échappement RFC 7951
//!   d'un nom de donnée qui commence par `@` ; si le schéma ne le connaît pas, il est rejeté ou
//!   ignoré comme membre, pas comme métadonnée.
//! - `Inconnus::Ignorer` s'applique aussi aux paramètres inconnus des opérations. Les membres
//!   ignorés par `decoder_json_detaille` et les enfants d'opération sont parcourus dans l'ordre du
//!   document.
//!
//! # Sortie canonique (octet pour octet)
//!
//! - Membres de premier niveau et membres qui changent de module : `module:nom` ; les autres : `nom`.
//! - Ordre des membres : celui de l'arbre ([`ArbreDonnees::racines`] et ses enfants), déterministe ;
//!   une entrée `ordered-by user` garde l'ordre de l'arbre.
//! - Compact : aucune espace ni `\n`, `,` et `:` collés. Indenté (`indentation: Some(n)`) : un membre
//!   par ligne, `n` espaces par niveau, `\n` entre les lignes, pas de `\n` final.
//! - Échappement des chaînes : `"` `\` et les caractères de contrôle (`\n`, `\r`, `\t`, `\b`, `\f`
//!   en forme courte, les autres en `\u00XX`) ; rien d'autre n'est échappé (UTF-8 écrit tel quel).
//! - Arbre vide : `{}`. Avec `enveloppe: Some(EnveloppeJson::Data)` : tout le document est le seul
//!   membre `"ietf-restconf:data"` (RFC 8040 annexe B.3.3). `decoder_json` avec `Donnees` accepte
//!   les deux formes (document nu, ou seul membre `ietf-restconf:data` qui le contient).
//!   `encoder_json_cible` n'écrit jamais l'enveloppe.
//! - `identityref` : toujours qualifié (`module:identité`), même quand l'identité est du module de
//!   la feuille ; le décodeur accepte aussi le nom simple dans ce cas.
//! - `instance-identifier` : le premier pas et tout pas qui change de module portent `module:` ;
//!   les autres pas sont simples ; la même règle vaut pour les noms des prédicats (qualifiés si leur
//!   module n'est pas celui de la liste, RFC 7951 §6.11).
//! - Nœuds marqués par `definir_defaut` : avec `ModeDefauts::RapporterToutMarque`, le membre
//!   `"@nom": {"ietf-netconf-with-defaults:default": true}` est écrit juste avant le membre `nom`
//!   (pour une liste de feuilles ou une liste, un tableau `"@nom"` parallèle, `null` pour les
//!   éléments non marqués, écrit seulement si au moins un élément est marqué).
//!
//! Exemples chiffrés : proposition de contrat, section 3.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::sync::Arc;

use nos_yang::contexte::{ContexteYang, IdNoeudSchema};
use nos_yang::schema::{GenreNoeud, GenreType, NoeudSchema};

use crate::arbre::{ArbreDonnees, VueNoeud};
use crate::chemin::{CheminDonnees, Etape, Predicat};
use crate::codec_xml::{ElementIgnore, Inconnus};
use crate::defauts::ModeDefauts;
use crate::erreurs::ErreurDonnees;
use crate::valeur::Valeur;
use crate::validation::Portee;

/// Arbre syntaxique JSON propre au décodeur : les objets sont ordonnés et les nombres restent
/// lexicaux afin de ne perdre ni précision entière ni représentation décimale.
#[derive(Debug, Clone, PartialEq)]
enum JsonValeur<'a> {
    Object(JsonObjet<'a>),
    Array(Vec<JsonValeur<'a>>),
    String(String),
    Number(Cow<'a, str>),
    Bool(bool),
    Null,
}

#[derive(Debug, Clone, PartialEq, Default)]
struct JsonObjet<'a> {
    champs: Vec<(String, JsonValeur<'a>)>,
    index: Option<HashMap<String, usize>>,
}
impl<'a> JsonObjet<'a> {
    fn from_entries(champs: Vec<(String, JsonValeur<'a>)>) -> Self {
        let index = (champs.len() > 8).then(|| {
            champs
                .iter()
                .enumerate()
                .map(|(i, (key, _))| (key.clone(), i))
                .collect()
        });
        Self { champs, index }
    }
    fn push(&mut self, key: String, value: JsonValeur<'a>) {
        let i = self.champs.len();
        if self.index.is_none() && i >= 8 {
            self.index = Some(
                self.champs
                    .iter()
                    .enumerate()
                    .map(|(i, (key, _))| (key.clone(), i))
                    .collect(),
            );
        }
        if let Some(index) = &mut self.index {
            index.insert(key.clone(), i);
        }
        self.champs.push((key, value));
    }
    fn len(&self) -> usize {
        self.champs.len()
    }
    fn is_empty(&self) -> bool {
        self.champs.is_empty()
    }
    fn iter(&self) -> std::slice::Iter<'_, (String, JsonValeur<'a>)> {
        self.champs.iter()
    }
    fn get(&self, key: &str) -> Option<&JsonValeur<'a>> {
        if let Some(index) = &self.index {
            index
                .get(key)
                .and_then(|i| self.champs.get(*i))
                .map(|(_, v)| v)
        } else {
            self.champs.iter().find(|(k, _)| k == key).map(|(_, v)| v)
        }
    }
    fn contains_key(&self, key: &str) -> bool {
        self.get(key).is_some()
    }
    fn keys(&self) -> impl Iterator<Item = &String> {
        self.champs.iter().map(|(k, _)| k)
    }
    fn remove(&mut self, key: &str) -> Option<JsonValeur<'a>> {
        let i = if let Some(index) = &mut self.index {
            index.remove(key)?
        } else {
            self.champs.iter().position(|(k, _)| k == key)?
        };
        let value = self.champs.remove(i).1;
        if self.index.is_some() {
            self.index = Some(
                self.champs
                    .iter()
                    .enumerate()
                    .map(|(i, (key, _))| (key.clone(), i))
                    .collect(),
            );
        }
        Some(value)
    }
    fn insert(&mut self, key: String, value: JsonValeur<'a>) {
        let existing = match &self.index {
            Some(index) => index.get(&key).copied(),
            None => self.champs.iter().position(|(k, _)| k == &key),
        };
        if let Some(i) = existing {
            let old = &mut self.champs[i].1;
            *old = value;
        } else {
            self.push(key, value);
        }
    }
}
impl<'a> IntoIterator for JsonObjet<'a> {
    type Item = (String, JsonValeur<'a>);
    type IntoIter = std::vec::IntoIter<(String, JsonValeur<'a>)>;
    fn into_iter(self) -> Self::IntoIter {
        self.champs.into_iter()
    }
}
impl<'b, 'a> IntoIterator for &'b JsonObjet<'a> {
    type Item = &'b (String, JsonValeur<'a>);
    type IntoIter = std::slice::Iter<'b, (String, JsonValeur<'a>)>;
    fn into_iter(self) -> Self::IntoIter {
        self.champs.iter()
    }
}

impl<'a> JsonValeur<'a> {
    fn as_object(&self) -> Option<&JsonObjet<'_>> {
        if let Self::Object(v) = self {
            Some(v)
        } else {
            None
        }
    }
    fn as_object_mut(&mut self) -> Option<&mut JsonObjet<'a>> {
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
    fn rendu(&self) -> String {
        match self {
            Self::Object(fields) => format!(
                "{{{}}}",
                fields
                    .iter()
                    .map(|(k, v)| format!("{}:{}", json_string(k), v.rendu()))
                    .collect::<Vec<_>>()
                    .join(",")
            ),
            Self::Array(values) => format!(
                "[{}]",
                values.iter().map(Self::rendu).collect::<Vec<_>>().join(",")
            ),
            Self::String(s) => json_string(s),
            Self::Number(n) => n.to_string(),
            Self::Bool(b) => b.to_string(),
            Self::Null => "null".to_owned(),
        }
    }
}
impl std::fmt::Display for JsonValeur<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.rendu())
    }
}

#[derive(Debug)]
enum ParseJsonError {
    Malforme(usize, String),
    Doublon(String, Vec<String>),
    Profondeur,
    TropDeValeurs,
}

struct AnalyseurJson<'a> {
    bytes: &'a [u8],
    pos: usize,
    limite: usize,
    valeurs: usize,
    max_valeurs: usize,
}

impl<'a> AnalyseurJson<'a> {
    fn parse(bytes: &'a [u8], limite: usize) -> Result<JsonValeur<'a>, ParseJsonError> {
        let mut p = Self {
            bytes,
            pos: 0,
            limite,
            valeurs: 0,
            max_valeurs: (bytes.len() / 2 + 1).min(1_000_000),
        };
        p.ws();
        let value = p.valeur(0, &mut Vec::new())?;
        p.ws();
        if p.pos != bytes.len() {
            return Err(ParseJsonError::Malforme(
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
    fn valeur(
        &mut self,
        parent_depth: usize,
        parents: &mut Vec<String>,
    ) -> Result<JsonValeur<'a>, ParseJsonError> {
        self.ws();
        let Some(&b) = self.bytes.get(self.pos) else {
            return Err(ParseJsonError::Malforme(
                self.pos,
                "valeur attendue".to_owned(),
            ));
        };
        if self.valeurs >= self.max_valeurs {
            return Err(ParseJsonError::TropDeValeurs);
        }
        self.valeurs += 1;
        match b {
            b'{' | b'[' => {
                let depth = parent_depth + 1;
                if depth > self.limite {
                    return Err(ParseJsonError::Profondeur);
                }
                self.pos += 1;
                if b == b'{' {
                    self.ws();
                    let mut members = JsonObjet::default();

                    if self.consume(b'}') {
                        return Ok(JsonValeur::Object(members));
                    }
                    loop {
                        self.ws();
                        let key = self.chaine()?;
                        if members.contains_key(&key) {
                            return Err(ParseJsonError::Doublon(key, parents.clone()));
                        }
                        self.ws();
                        self.attendre_octet(b':', "':' attendu après le nom")?;
                        parents.push(key.clone());
                        let value = self.valeur(depth, parents)?;
                        parents.pop();
                        members.push(key, value);
                        self.ws();
                        if self.consume(b'}') {
                            break;
                        }
                        self.attendre_octet(b',', "',' ou '}' attendu")?;
                        if self.bytes.get(self.pos) == Some(&b'}') {
                            return Err(ParseJsonError::Malforme(
                                self.pos,
                                "virgule finale interdite".to_owned(),
                            ));
                        }
                    }
                    Ok(JsonValeur::Object(members))
                } else {
                    self.ws();
                    let mut values = Vec::new();
                    if self.consume(b']') {
                        return Ok(JsonValeur::Array(values));
                    }
                    loop {
                        values.push(self.valeur(depth, parents)?);
                        self.ws();
                        if self.consume(b']') {
                            break;
                        }
                        self.attendre_octet(b',', "',' ou ']' attendu")?;
                        if self.bytes.get(self.pos) == Some(&b']') {
                            return Err(ParseJsonError::Malforme(
                                self.pos,
                                "virgule finale interdite".to_owned(),
                            ));
                        }
                    }
                    Ok(JsonValeur::Array(values))
                }
            }
            b'"' => self.chaine().map(JsonValeur::String),
            b't' => self.litteral(b"true", JsonValeur::Bool(true)),
            b'f' => self.litteral(b"false", JsonValeur::Bool(false)),
            b'n' => self.litteral(b"null", JsonValeur::Null),
            b'-' | b'0'..=b'9' => self.nombre(),
            _ => Err(ParseJsonError::Malforme(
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
    fn attendre_octet(&mut self, b: u8, why: &str) -> Result<(), ParseJsonError> {
        if self.consume(b) {
            Ok(())
        } else {
            Err(ParseJsonError::Malforme(self.pos, why.to_owned()))
        }
    }
    fn litteral(
        &mut self,
        expected: &[u8],
        value: JsonValeur<'a>,
    ) -> Result<JsonValeur<'a>, ParseJsonError> {
        if self.bytes.get(self.pos..self.pos + expected.len()) == Some(expected) {
            self.pos += expected.len();
            Ok(value)
        } else {
            Err(ParseJsonError::Malforme(
                self.pos,
                "littéral JSON invalide".to_owned(),
            ))
        }
    }
    fn chaine(&mut self) -> Result<String, ParseJsonError> {
        self.attendre_octet(b'"', "chaîne attendue")?;
        let mut out = String::new();
        let mut segment = self.pos;
        loop {
            let b = *self.bytes.get(self.pos).ok_or_else(|| {
                ParseJsonError::Malforme(self.pos, "chaîne non terminée".to_owned())
            })?;
            match b {
                b'"' => {
                    let s = std::str::from_utf8(&self.bytes[segment..self.pos]).map_err(|e| {
                        ParseJsonError::Malforme(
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
                        ParseJsonError::Malforme(
                            segment + e.valid_up_to(),
                            "UTF-8 invalide".to_owned(),
                        )
                    })?;
                    out.push_str(s);
                    self.pos += 1;
                    let esc = *self.bytes.get(self.pos).ok_or_else(|| {
                        ParseJsonError::Malforme(self.pos, "échappement incomplet".to_owned())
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
                                    return Err(ParseJsonError::Malforme(
                                        self.pos,
                                        "paire de substitution incomplète".to_owned(),
                                    ));
                                }
                                self.pos += 2;
                                let second = self.hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&second) {
                                    return Err(ParseJsonError::Malforme(
                                        self.pos - 4,
                                        "paire de substitution invalide".to_owned(),
                                    ));
                                }
                                0x10000
                                    + (((first - 0xD800) as u32) << 10)
                                    + (second - 0xDC00) as u32
                            } else if (0xDC00..=0xDFFF).contains(&first) {
                                return Err(ParseJsonError::Malforme(
                                    self.pos - 4,
                                    "substitut isolé".to_owned(),
                                ));
                            } else {
                                first as u32
                            };
                            out.push(char::from_u32(scalar).ok_or_else(|| {
                                ParseJsonError::Malforme(
                                    self.pos,
                                    "point de code invalide".to_owned(),
                                )
                            })?);
                        }
                        _ => {
                            return Err(ParseJsonError::Malforme(
                                self.pos - 1,
                                "échappement JSON invalide".to_owned(),
                            ));
                        }
                    }
                    segment = self.pos;
                }
                0..=0x1f => {
                    return Err(ParseJsonError::Malforme(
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
                ParseJsonError::Malforme(self.pos, "échappement unicode incomplet".to_owned())
            })?;
            self.pos += 1;
            let d = match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                b'A'..=b'F' => b - b'A' + 10,
                _ => {
                    return Err(ParseJsonError::Malforme(
                        self.pos - 1,
                        "chiffre hexadécimal attendu".to_owned(),
                    ));
                }
            };
            n = (n << 4) | d as u16;
        }
        Ok(n)
    }
    fn nombre(&mut self) -> Result<JsonValeur<'a>, ParseJsonError> {
        let start = self.pos;
        self.consume(b'-');
        match self.bytes.get(self.pos) {
            Some(b'0') => {
                self.pos += 1;
                if self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                    return Err(ParseJsonError::Malforme(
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
                return Err(ParseJsonError::Malforme(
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
                return Err(ParseJsonError::Malforme(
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
                return Err(ParseJsonError::Malforme(
                    self.pos,
                    "exposant incomplet".to_owned(),
                ));
            }
        }
        let number = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|e| {
            ParseJsonError::Malforme(start + e.valid_up_to(), "nombre UTF-8 invalide".to_owned())
        })?;
        Ok(JsonValeur::Number(Cow::Borrowed(number)))
    }
}

/// Options de décodage JSON.
///
/// ```
/// use nos_data::codec_json::OptionsDecodageJson;
/// use nos_data::codec_xml::Inconnus;
/// use nos_data::validation::Portee;
///
/// let o = OptionsDecodageJson::default();
/// assert_eq!(
///     (o.portee, o.inconnus, o.metadonnee_defaut, o.profondeur_max, o.taille_max),
///     (Portee::Config, Inconnus::Rejeter, false, 256, 16 * 1024 * 1024),
/// );
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OptionsDecodageJson {
    /// `Config` : un nœud `config false` est refusé (`NoeudNonConfig`). `Tout` : permis.
    pub portee: Portee,
    /// Traitement des membres et métadonnées inconnus. **Recommandation : `Rejeter`** pour toute
    /// synchronisation ; `Ignorer` est réservé à l'exploration, avec [`decoder_json_detaille`].
    pub inconnus: Inconnus,
    /// Lire la métadonnée `ietf-netconf-with-defaults:default` : `true` marque le nœud par
    /// `definir_defaut` (sa valeur doit être un défaut effectif du nœud, sinon `ValeurInvalide`).
    /// Si `false`, cette métadonnée est traitée comme une métadonnée inconnue.
    pub metadonnee_defaut: bool,
    /// Imbrication maximale des objets et tableaux JSON (chacun compte pour un niveau) ; au-delà :
    /// `ProfondeurExcessive`. Le défaut est 256.
    pub profondeur_max: usize,
    /// Taille maximale du texte en octets ; au-delà : `TailleExcessive`.
    pub taille_max: usize,
}

impl Default for OptionsDecodageJson {
    /// `Config`, `Rejeter`, `metadonnee_defaut: false`, `profondeur_max: 256`, `taille_max: 16 Mio`.
    ///
    /// ```
    /// use nos_data::codec_json::OptionsDecodageJson;
    ///
    /// assert_eq!(OptionsDecodageJson::default().profondeur_max, 256);
    /// ```
    fn default() -> OptionsDecodageJson {
        OptionsDecodageJson {
            portee: Portee::Config,
            inconnus: Inconnus::Rejeter,
            metadonnee_defaut: false,
            profondeur_max: 256,
            taille_max: 16 * 1024 * 1024,
        }
    }
}

/// Options d'encodage JSON.
///
/// ```
/// use nos_data::codec_json::OptionsEncodageJson;
/// use nos_data::defauts::ModeDefauts;
/// use nos_data::validation::Portee;
///
/// let o = OptionsEncodageJson::default();
/// assert_eq!(
///     (o.indentation, o.mode_defauts, o.portee, o.enveloppe),
///     (None, ModeDefauts::Explicite, Portee::Config, None),
/// );
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OptionsEncodageJson {
    /// `None` : compact. `Some(n)` : indenté de `n` espaces par niveau.
    pub indentation: Option<u8>,
    /// Mode `with-defaults` de l'écriture (RFC 6243). `Explicite` par défaut, le mode de base du
    /// serveur. `RapporterToutMarque` écrit la métadonnée `default` sur chaque nœud marqué.
    pub mode_defauts: ModeDefauts,
    /// `Config` : les nœuds `config false` ne sont pas écrits. `Tout` : tout est écrit.
    pub portee: Portee,
    /// Enveloppe RESTCONF autour du document de [`encoder_json`], ou `None`. Sans effet sur
    /// [`encoder_json_cible`].
    pub enveloppe: Option<EnveloppeJson>,
}

/// Enveloppe RESTCONF écrite autour du document (comme `Enveloppe` du codec XML).
///
/// ```
/// use nos_data::codec_json::EnveloppeJson;
///
/// assert_eq!(EnveloppeJson::Data, EnveloppeJson::Data);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EnveloppeJson {
    /// `{"ietf-restconf:data": {...}}` (RFC 8040 annexe B.3.3, réponse à un `GET` du datastore).
    Data,
}

impl Default for OptionsEncodageJson {
    /// Compact, `ModeDefauts::Explicite`, `Portee::Config`, sans enveloppe.
    ///
    /// ```
    /// use nos_data::codec_json::OptionsEncodageJson;
    ///
    /// assert_eq!(OptionsEncodageJson::default().indentation, None);
    /// ```
    fn default() -> OptionsEncodageJson {
        OptionsEncodageJson {
            indentation: None,
            mode_defauts: ModeDefauts::Explicite,
            portee: Portee::Config,
            enveloppe: None,
        }
    }
}

/// Ce que le texte JSON à décoder représente.
///
/// ```
/// use nos_data::chemin::CheminDonnees;
/// use nos_data::codec_json::ContexteDecodageJson;
///
/// let c = ContexteDecodageJson::Ressource(CheminDonnees::racine());
/// assert_ne!(c, ContexteDecodageJson::Donnees);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContexteDecodageJson {
    /// Document complet d'un datastore : plusieurs membres de premier niveau permis ; l'enveloppe
    /// `ietf-restconf:data` est acceptée.
    Donnees,
    /// Corps d'une requête RESTCONF `PUT` ou `PATCH` (RFC 8040 §4.5) : exactement un membre de
    /// premier niveau, qui doit être le nœud désigné par le chemin (sinon `CheminInconnu`). L'arbre
    /// rendu est complet depuis la racine (ancêtres et clés tirés du chemin). Clés ou valeur
    /// différentes de celles du chemin : `ValeurInvalide`.
    Ressource(CheminDonnees),
    /// Corps d'une requête RESTCONF `POST` de création (RFC 8040 §4.4.1) : le chemin est celui du
    /// **parent** ; exactement un membre, enfant direct du parent ; liste et liste de feuilles en
    /// tableau d'une seule entrée (sinon `GenreIncompatible`). L'arbre rendu est complet depuis la
    /// racine, comme pour `Ressource`.
    Enfant(CheminDonnees),
    /// Entrée de l'opération (`rpc` ou `action`) désignée par le chemin : un seul membre
    /// `module:input`. Pour [`decoder_operation_json`] seulement.
    EntreeOperation(CheminDonnees),
    /// Sortie de l'opération désignée par le chemin : un seul membre `module:output`. Pour
    /// [`decoder_operation_json`] seulement.
    SortieOperation(CheminDonnees),
}

/// Côté d'une opération : ses paramètres (`input`) ou son résultat (`output`).
///
/// ```
/// use nos_data::codec_json::SensOperation;
///
/// assert_ne!(SensOperation::Entree, SensOperation::Sortie);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SensOperation {
    /// `input`.
    Entree,
    /// `output`.
    Sortie,
}

/// Un nœud d'une entrée ou sortie d'opération, adressé par son identifiant de schéma.
///
/// ```no_run
/// use nos_data::codec_json::NoeudOperation;
/// use nos_data::valeur::Valeur;
/// # fn exemple(id: nos_yang::contexte::IdNoeudSchema) {
/// let n = NoeudOperation::Feuille { noeud: id, valeur: Valeur::Uint16(9) };
/// assert!(matches!(n, NoeudOperation::Feuille { .. }));
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoeudOperation {
    /// Feuille et sa valeur.
    Feuille {
        /// Nœud de schéma de la feuille.
        noeud: IdNoeudSchema,
        /// La valeur.
        valeur: Valeur,
    },
    /// Une valeur d'une liste de feuilles (l'ordre du vecteur parent fait foi).
    FeuilleListe {
        /// Nœud de schéma de la liste de feuilles.
        noeud: IdNoeudSchema,
        /// La valeur.
        valeur: Valeur,
    },
    /// Conteneur et ses enfants.
    Conteneur {
        /// Nœud de schéma du conteneur.
        noeud: IdNoeudSchema,
        /// Enfants, dans l'ordre du document.
        enfants: Vec<NoeudOperation>,
    },
    /// Une entrée de liste : ses clés (dans l'ordre de la clause `key`) et ses autres enfants.
    Liste {
        /// Nœud de schéma de la liste.
        noeud: IdNoeudSchema,
        /// Nœud de schéma de chaque clé et sa valeur, dans l'ordre de la clause `key`.
        cles: Vec<(IdNoeudSchema, Valeur)>,
        /// Enfants autres que les clés.
        enfants: Vec<NoeudOperation>,
    },
}

/// Entrée ou sortie d'une opération (`rpc` ou `action`), lue ou écrite en JSON. Ne touche pas à
/// [`ArbreDonnees`] (contrat de nos-data inchangé).
///
/// ```no_run
/// use nos_data::codec_json::SensOperation;
/// # fn exemple(a: &nos_data::codec_json::ArbreOperation) {
/// assert_eq!(a.sens, SensOperation::Entree);
/// assert!(a.noeuds.len() < 100);
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct ArbreOperation {
    /// Le contexte de schéma.
    pub schema: Arc<ContexteYang>,
    /// Chemin de l'opération (`rpc` : chemin de premier niveau ; `action` : chemin du nœud qui la
    /// porte, avec les clés, suivi de son nom).
    pub operation: CheminDonnees,
    /// Entrée ou sortie.
    pub sens: SensOperation,
    /// Nœuds de premier niveau de l'entrée ou de la sortie, dans l'ordre du document.
    pub noeuds: Vec<NoeudOperation>,
}

impl PartialEq for ArbreOperation {
    /// Égalité des opérations : même chemin, même sens, mêmes nœuds, et même schéma (le même
    /// `Arc`, ou deux schémas de même empreinte).
    ///
    /// ```no_run
    /// # fn exemple(a: &nos_data::codec_json::ArbreOperation, b: &nos_data::codec_json::ArbreOperation) {
    /// assert!(a == &a.clone() && a != b);
    /// # }
    /// ```
    fn eq(&self, other: &ArbreOperation) -> bool {
        (Arc::ptr_eq(&self.schema, &other.schema)
            || self.schema.empreinte() == other.schema.empreinte())
            && self.operation == other.operation
            && self.sens == other.sens
            && self.noeuds == other.noeuds
    }
}

/// Décode un document JSON de données (RFC 7951) en arbre, avec le schéma. Règles : documentation du
/// module (dont l'arbre rendu pour `Ressource` et `Enfant`). Les contextes `EntreeOperation` et
/// `SortieOperation` sont refusés par `GenreIncompatible` (utiliser [`decoder_operation_json`]).
///
/// Erreurs : `JsonMalForme`, `TailleExcessive`, `ProfondeurExcessive`, `MembreJsonEnDouble`,
/// `EspaceDeNomsInconnu`, `CheminInconnu`, `ClesManquantes`, `ValeurInvalide`, `GenreIncompatible`,
/// `ElementDuplique`, `CasMultiples`, `NoeudNonConfig`, `AttributInconnu`.
///
/// ```no_run
/// use nos_data::codec_json::{decoder_json, ContexteDecodageJson, OptionsDecodageJson};
/// # fn exemple(ctx: &std::sync::Arc<nos_yang::contexte::ContexteYang>) -> Result<(), nos_data::erreurs::ErreurDonnees> {
/// let json = br#"{"ex-reseau:reseau":{"description":"coeur"}}"#;
/// let arbre = decoder_json(ctx, json, &ContexteDecodageJson::Donnees, &OptionsDecodageJson::default())?;
/// assert_eq!(arbre.taille(), 2);
/// # Ok(()) }
/// ```
pub fn decoder_json(
    schema: &Arc<ContexteYang>,
    octets: &[u8],
    contexte: &ContexteDecodageJson,
    options: &OptionsDecodageJson,
) -> Result<ArbreDonnees, ErreurDonnees> {
    decoder_json_detaille(schema, octets, contexte, options).map(|(a, _)| a)
}

/// Comme [`decoder_json`], et rend en plus la liste des membres et métadonnées ignorés (toujours
/// vide avec `Inconnus::Rejeter`), dans l'ordre du document. Pour un membre ignoré,
/// [`ElementIgnore::espace`] est le **nom du module** (vide s'il n'y en avait pas) ;
/// `est_attribut` vaut `true` pour une métadonnée (`@nom`).
///
/// ```no_run
/// use nos_data::codec_json::{decoder_json_detaille, ContexteDecodageJson, OptionsDecodageJson};
/// use nos_data::codec_xml::Inconnus;
/// # fn exemple(ctx: &std::sync::Arc<nos_yang::contexte::ContexteYang>, json: &[u8]) -> Result<(), nos_data::erreurs::ErreurDonnees> {
/// let opt = OptionsDecodageJson { inconnus: Inconnus::Ignorer, ..OptionsDecodageJson::default() };
/// let (arbre, ignores) = decoder_json_detaille(ctx, json, &ContexteDecodageJson::Donnees, &opt)?;
/// println!("{} nœuds, {} ignorés", arbre.taille(), ignores.len());
/// # Ok(()) }
/// ```
pub fn decoder_json_detaille(
    schema: &Arc<ContexteYang>,
    octets: &[u8],
    contexte: &ContexteDecodageJson,
    options: &OptionsDecodageJson,
) -> Result<(ArbreDonnees, Vec<ElementIgnore>), ErreurDonnees> {
    let texte = preparer_json(octets, options)?;
    let mut racine = analyser_json(texte, options)?;
    let Some(obj) = racine.as_object() else {
        return Err(erreur_objet_racine(
            texte,
            "la valeur JSON de premier niveau doit être un objet",
        ));
    };
    if matches!(contexte, ContexteDecodageJson::Donnees)
        && obj.contains_key("ietf-restconf:data")
        && obj.len() != 1
    {
        return Err(genre(
            &CheminDonnees::racine(),
            "l'enveloppe ietf-restconf:data doit être le seul membre de premier niveau",
        ));
    }
    let enveloppee = matches!(contexte, ContexteDecodageJson::Donnees)
        && obj.len() == 1
        && obj
            .get("ietf-restconf:data")
            .is_some_and(JsonValeur::is_object);
    let mut document = if enveloppee {
        racine
            .as_object_mut()
            .and_then(|m| m.remove("ietf-restconf:data"))
            .unwrap_or(JsonValeur::Null)
    } else {
        racine
    };
    if let ContexteDecodageJson::Ressource(_) | ContexteDecodageJson::Enfant(_) = contexte {
        document = envelopper_contexte(schema, document, contexte)?;
    } else if matches!(
        contexte,
        ContexteDecodageJson::EntreeOperation(_) | ContexteDecodageJson::SortieOperation(_)
    ) {
        return Err(genre(
            &CheminDonnees::racine(),
            "ce contexte exige decoder_operation_json",
        ));
    }
    let Some(donnees) = document.as_object() else {
        return Err(erreur_objet_racine(
            texte,
            "la valeur JSON de premier niveau doit être un objet",
        ));
    };
    let mut arbre = ArbreDonnees::nouveau(schema.clone());
    let mut ignores = Vec::new();
    let mut vus = HashSet::new();
    let mut metas_vues = HashSet::new();
    let racines = schema.racines();
    let mut marques_racines = Vec::new();
    for (cle, valeur) in donnees {
        if cle.starts_with('@') {
            if !cle.starts_with("@@") && options.metadonnee_defaut {
                let attr = cle.strip_prefix('@').unwrap_or(cle);
                let (module, local) = attr
                    .split_once(':')
                    .map_or((None, attr), |(m, n)| (Some(m), n));
                let Some(sibling) = racines
                    .iter()
                    .find(|n| n.nom() == local && module.is_none_or(|m| n.module() == m))
                    .copied()
                else {
                    if options.inconnus == Inconnus::Ignorer {
                        ignores.push(ElementIgnore {
                            parent: CheminDonnees::racine(),
                            espace: module.unwrap_or("").to_owned(),
                            nom: local.to_owned(),
                            est_attribut: true,
                        });
                        continue;
                    }
                    return Err(ErreurDonnees::CheminInconnu {
                        chemin: CheminDonnees::racine().joindre(Etape::simple(module, local)),
                    });
                };
                let path = CheminDonnees::racine()
                    .joindre(Etape::simple(Some(sibling.module()), sibling.nom()));
                if !metas_vues.insert(sibling.id()) {
                    return Err(ErreurDonnees::ElementDuplique { chemin: path });
                }
                match sibling.genre() {
                    GenreNoeud::Feuille => {
                        verifier_meta_extra(valeur, &path, options, &mut ignores)?;
                        let flag = valeur
                            .as_object()
                            .and_then(|m| m.get("ietf-netconf-with-defaults:default"))
                            .map(|v| metadata_flag_value(v, &path))
                            .transpose()?
                            .unwrap_or(false);
                        marques_racines.push((sibling, valeur.clone(), flag));
                    }
                    GenreNoeud::ListeFeuilles => {
                        let tags = valeur
                            .as_array()
                            .ok_or_else(|| genre(&path, "tableau de métadonnées attendu"))?;
                        for tag in tags {
                            if !tag.is_null() {
                                verifier_meta_extra(tag, &path, options, &mut ignores)?;
                            }
                        }
                        marques_racines.push((sibling, valeur.clone(), false));
                    }
                    _ => return Err(genre(&path, "métadonnée sur ce genre non prise en charge")),
                }
                continue;
            }
            if options.inconnus == Inconnus::Ignorer {
                let (nom, est_attribut) = if let Some(escaped) = cle.strip_prefix("@@") {
                    (format!("@{escaped}"), false)
                } else {
                    (cle.strip_prefix('@').unwrap_or(cle).to_owned(), true)
                };
                ignores.push(ElementIgnore {
                    parent: CheminDonnees::racine(),
                    espace: String::new(),
                    nom,
                    est_attribut,
                });
                continue;
            }
            return Err(ErreurDonnees::AttributInconnu {
                chemin: CheminDonnees::racine(),
                attribut: cle.clone(),
            });
        }
        let Some((module, nom)) = cle.split_once(':') else {
            return Err(ErreurDonnees::EspaceDeNomsInconnu {
                espace: String::new(),
            });
        };
        if schema.module(module).is_none() {
            if options.inconnus == Inconnus::Ignorer {
                ignores.push(ElementIgnore {
                    parent: CheminDonnees::racine(),
                    espace: module.to_owned(),
                    nom: nom.to_owned(),
                    est_attribut: false,
                });
                continue;
            }
            return Err(ErreurDonnees::EspaceDeNomsInconnu {
                espace: module.to_owned(),
            });
        }
        let Some(noeud) = racines
            .iter()
            .find(|n| n.module() == module && n.nom() == nom)
            .copied()
        else {
            if options.inconnus == Inconnus::Ignorer {
                ignores.push(ElementIgnore {
                    parent: CheminDonnees::racine(),
                    espace: module.to_owned(),
                    nom: nom.to_owned(),
                    est_attribut: false,
                });
                continue;
            }
            return Err(ErreurDonnees::CheminInconnu {
                chemin: CheminDonnees::racine().joindre(Etape::simple(Some(module), nom)),
            });
        };
        decode_noeud(
            &mut arbre,
            noeud,
            valeur,
            &CheminDonnees::racine(),
            options,
            &mut ignores,
            &mut vus,
        )?;
    }
    for (node, mark, marked) in marques_racines {
        let path = CheminDonnees::racine().joindre(Etape::simple(Some(node.module()), node.nom()));
        let value_key = format!("{}:{}", node.module(), node.nom());
        let Some(root_value) = donnees.get(&value_key) else {
            return Err(ErreurDonnees::CheminInconnu { chemin: path });
        };
        if node.genre() == GenreNoeud::Feuille && marked {
            if let Some(value) = arbre.obtenir(&path).and_then(|v| v.valeur()).cloned() {
                verifier_valeur_defaut(node, &value, &path)?;
                arbre.supprimer(&path)?;
                arbre.definir_defaut(&path, value)?;
            }
        } else if node.genre() == GenreNoeud::ListeFeuilles {
            let values = root_value
                .as_array()
                .ok_or_else(|| ErreurDonnees::CheminInconnu {
                    chemin: path.clone(),
                })?;
            let tags = mark
                .as_array()
                .ok_or_else(|| genre(&path, "tableau parallèle de métadonnées attendu"))?;
            if values.len() != tags.len() {
                return Err(genre(
                    &path,
                    "longueurs des tableaux de métadonnées et de valeurs différentes",
                ));
            }
            for (value, tag) in values.iter().zip(tags) {
                if tag.as_object().is_some() && metadata_flag(tag, &path, node.nom())? {
                    let typed = scalar(schema, node, value, &path)?;
                    verifier_valeur_defaut(node, &typed, &path)?;
                    let item = path.joindre(Etape::nouvelle(
                        Some(node.module()),
                        node.nom(),
                        Predicat::Valeur(typed.canonique()),
                    ));
                    arbre.supprimer(&item)?;
                    arbre.definir_defaut(&item, typed)?;
                }
            }
        }
    }
    Ok((arbre, ignores))
}

fn envelopper_contexte<'a>(
    ctx: &Arc<ContexteYang>,
    doc: JsonValeur<'a>,
    contexte: &ContexteDecodageJson,
) -> Result<JsonValeur<'a>, ErreurDonnees> {
    let (path, resource) = match contexte {
        ContexteDecodageJson::Ressource(p) => (p, true),
        ContexteDecodageJson::Enfant(p) => (p, false),
        _ => return Ok(doc),
    };
    let JsonValeur::Object(current) = doc else {
        return Err(genre(&CheminDonnees::racine(), "objet JSON attendu"));
    };
    if current.len() != 1 {
        return Err(genre(
            &CheminDonnees::racine(),
            "un seul membre est attendu dans ce contexte",
        ));
    }
    let (received, value) = match current.into_iter().next() {
        Some(x) => x,
        None => return Err(genre(&CheminDonnees::racine(), "un membre est attendu")),
    };
    let (modu, local) =
        received
            .split_once(':')
            .ok_or_else(|| ErreurDonnees::EspaceDeNomsInconnu {
                espace: String::new(),
            })?;
    let steps = path.etapes();
    if resource && steps.is_empty() {
        return Err(genre(path, "le chemin racine ne désigne aucun nœud"));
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
            ctx.noeud(&schema_path(steps, target_index - 1))
                .map_err(|_| ErreurDonnees::CheminInconnu {
                    chemin: path.clone(),
                })?,
        )
    };
    let target = if resource {
        Some(
            ctx.noeud(&schema_path(steps, steps.len() - 1))
                .map_err(|_| ErreurDonnees::CheminInconnu {
                    chemin: path.clone(),
                })?,
        )
    } else if target_index == 0 {
        ctx.racines()
            .into_iter()
            .find(|n| n.module() == modu && n.nom() == local)
    } else {
        parent_schema.and_then(|p| p.enfant(Some(modu), local))
    };
    let Some(target) = target else {
        return Err(ErreurDonnees::CheminInconnu {
            chemin: path.clone(),
        });
    };
    if target.module() != modu || target.nom() != local {
        return Err(ErreurDonnees::CheminInconnu {
            chemin: path.clone(),
        });
    }
    let singleton = Some(target);
    if matches!(
        singleton.map(|n| n.genre()),
        Some(GenreNoeud::Liste | GenreNoeud::ListeFeuilles)
    ) {
        let Some(items) = value.as_array() else {
            return Err(genre(path, "tableau requis pour une liste"));
        };
        if items.len() != 1 {
            return Err(genre(path, "une seule entrée est requise dans ce contexte"));
        }
        if resource && let Predicat::Cles(expected) = &steps[steps.len() - 1].predicat {
            let item = items
                .first()
                .and_then(JsonValeur::as_object)
                .ok_or_else(|| genre(path, "entrée de liste objet attendue"))?;
            for (k, v) in expected {
                let list = ctx
                    .noeud(&schema_path(steps, steps.len() - 1))
                    .map_err(|_| ErreurDonnees::CheminInconnu {
                        chemin: path.clone(),
                    })?;
                let key = list.cles().into_iter().find(|key| key.nom() == k);
                let canonical = if let Some(key) = key {
                    let key_value = item
                        .get(k)
                        .or_else(|| item.get(&format!("{}:{k}", key.module())))
                        .ok_or_else(|| ErreurDonnees::ClesManquantes {
                            chemin: path.clone(),
                            cles: vec![k.clone()],
                        })?;
                    Some(scalar(ctx, key, key_value, path)?.canonique())
                } else {
                    None
                };
                let expected_canonical =
                    if let Some(key) = list.cles().into_iter().find(|key| key.nom() == k) {
                        Valeur::depuis_lexical(key, v)?.canonique()
                    } else {
                        v.clone()
                    };
                if canonical.as_deref() != Some(expected_canonical.as_str()) {
                    return Err(ErreurDonnees::ValeurInvalide {
                        chemin: path.clone(),
                        valeur: item
                            .get(k)
                            .map_or_else(|| "<absent>".to_owned(), valeur_courte),
                        raison: format!("la clé {k} diffère du chemin de ressource"),
                        etiquette_app: None,
                    });
                }
            }
        }
        if resource && let Predicat::Valeur(expected) = &steps[steps.len() - 1].predicat {
            let typed = ctx
                .noeud(&schema_path(steps, steps.len() - 1))
                .map_err(|_| ErreurDonnees::CheminInconnu {
                    chemin: path.clone(),
                })?;
            let received = items
                .first()
                .ok_or_else(|| genre(path, "valeur de liste de feuilles absente"))?;
            let actual = scalar(ctx, typed, received, path)?.canonique();
            let expected_canonical = Valeur::depuis_lexical(typed, expected)?.canonique();
            if actual != expected_canonical {
                return Err(ErreurDonnees::ValeurInvalide {
                    chemin: path.clone(),
                    valeur: valeur_courte(received),
                    raison: "la valeur diffère du chemin de ressource".to_owned(),
                    etiquette_app: None,
                });
            }
        }
    } else if resource && let Predicat::Valeur(expected) = &steps[steps.len() - 1].predicat {
        let typed = ctx
            .noeud(&schema_path(steps, steps.len() - 1))
            .map_err(|_| ErreurDonnees::CheminInconnu {
                chemin: path.clone(),
            })?;
        let actual = scalar(ctx, typed, &value, path)?.canonique();
        let expected_canonical = Valeur::depuis_lexical(typed, expected)?.canonique();
        if actual != expected_canonical {
            return Err(ErreurDonnees::ValeurInvalide {
                chemin: path.clone(),
                valeur: valeur_courte(&value),
                raison: "la valeur diffère du chemin de ressource".to_owned(),
                etiquette_app: None,
            });
        }
    }
    if !resource && value.as_object().is_some_and(JsonObjet::is_empty) {
        return Err(ErreurDonnees::ClesManquantes {
            chemin: path.clone(),
            cles: vec!["entrée du corps".to_owned()],
        });
    }
    let mut wrapped = JsonValeur::Object(JsonObjet::from_entries(vec![(received, value)]));
    let wrap_count = if resource {
        steps.len().saturating_sub(1)
    } else {
        steps.len()
    };
    for idx in (0..wrap_count).rev() {
        let step = &steps[idx];
        let name = if idx == 0 || steps[idx - 1].module.as_deref() != step.module.as_deref() {
            format!("{}:{}", step.module.as_deref().unwrap_or(""), step.nom)
        } else {
            step.nom.clone()
        };
        let mut value = wrapped;
        if let Predicat::Cles(keys) = &step.predicat {
            let mut ent = match value {
                JsonValeur::Object(obj) => obj,
                _ => JsonObjet::default(),
            };
            let list =
                ctx.noeud(&schema_path(steps, idx))
                    .map_err(|_| ErreurDonnees::CheminInconnu {
                        chemin: path.clone(),
                    })?;
            for (k, v) in keys {
                let key = list
                    .cles()
                    .into_iter()
                    .find(|key| key.nom() == k)
                    .ok_or_else(|| ErreurDonnees::CheminInconnu {
                        chemin: path.clone(),
                    })?;
                let typed = Valeur::depuis_lexical(key, v)?;
                let json = json_scalar_owned(&typed);
                ent.insert(k.clone(), json);
            }
            value = JsonValeur::Array(vec![JsonValeur::Object(JsonObjet::from_entries(
                ent.into_iter().collect(),
            ))]);
        }
        wrapped = JsonValeur::Object(JsonObjet::from_entries(vec![(name, value)]));
    }
    Ok(wrapped)
}
fn schema_path(steps: &[Etape], end: usize) -> String {
    let mut p = String::new();
    for (i, s) in steps.iter().take(end + 1).enumerate() {
        p.push('/');
        if i == 0 || steps[i - 1].module != s.module {
            p.push_str(s.module.as_deref().unwrap_or(""));
            p.push(':')
        }
        p.push_str(&s.nom);
    }
    p
}

/// Encode l'arbre complet en JSON canonique (règles de sortie dans la documentation du module).
/// Ne peut pas échouer (précondition : l'arbre respecte I1). Déterministe. Arbre vide : `{}`.
///
/// ```no_run
/// use nos_data::codec_json::{encoder_json, OptionsEncodageJson};
/// # fn exemple(a: &nos_data::arbre::ArbreDonnees) {
/// let compact = encoder_json(a, &OptionsEncodageJson::default());
/// let indente = encoder_json(a, &OptionsEncodageJson { indentation: Some(2), ..OptionsEncodageJson::default() });
/// assert!(indente.len() >= compact.len());
/// # }
/// ```
pub fn encoder_json(arbre: &ArbreDonnees, options: &OptionsEncodageJson) -> String {
    let complet;
    let reduit;
    let arbre = match options.mode_defauts {
        ModeDefauts::RapporterTout | ModeDefauts::RapporterToutMarque => {
            complet = crate::defauts::forme_complete(arbre);
            &complet
        }
        ModeDefauts::Reduire => {
            reduit = crate::defauts::forme_reduite(arbre);
            &reduit
        }
        ModeDefauts::Explicite => arbre,
    };
    let mut s = String::new();
    let mut membres = Vec::new();
    let roots = arbre.racines();
    let mut i = 0;
    while i < roots.len() {
        let n = &roots[i];
        let mut j = i + 1;
        while j < roots.len() && roots[j].module() == n.module() && roots[j].nom() == n.nom() {
            j += 1;
        }
        let selected: Vec<_> = roots[i..j].iter().filter(|x| inclure(x, options)).collect();
        if !selected.is_empty() {
            if options.mode_defauts == ModeDefauts::RapporterToutMarque {
                if n.schema().genre() == GenreNoeud::ListeFeuilles
                    && selected.iter().any(|x| x.est_defaut())
                {
                    let tags: Vec<_> = selected
                        .iter()
                        .map(|x| {
                            if x.est_defaut() {
                                meta_default()
                            } else {
                                "null".to_owned()
                            }
                        })
                        .collect();
                    membres.push((
                        format!("@{}:{}", n.module(), n.nom()),
                        render_raw_array(
                            &tags,
                            options.indentation,
                            if options.enveloppe.is_some() { 3 } else { 2 },
                        ),
                    ));
                } else if n.schema().genre() == GenreNoeud::Feuille && n.est_defaut() {
                    membres.push((format!("@{}:{}", n.module(), n.nom()), meta_default()));
                }
            }
            let value = match n.schema().genre() {
                GenreNoeud::Liste => render_array_refs(
                    &selected,
                    options,
                    if options.enveloppe.is_some() { 3 } else { 2 },
                ),
                GenreNoeud::ListeFeuilles => render_array_values_refs(
                    &selected,
                    options.indentation,
                    if options.enveloppe.is_some() { 3 } else { 2 },
                ),
                _ => render_noeud(n, options, if options.enveloppe.is_some() { 2 } else { 1 }),
            };
            membres.push((format!("{}:{}", n.module(), n.nom()), value));
        }
        i = j;
    }
    render_obj(
        &membres,
        &mut s,
        options.indentation,
        if options.enveloppe.is_some() { 1 } else { 0 },
    );
    if options.enveloppe.is_some() {
        let mut out = String::new();
        render_obj(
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
/// `CheminInconnu`. Nœud `config false` avec `portee: Config` : `NoeudNonConfig` (il n'est pas
/// écrit). `enveloppe` est sans effet.
///
/// ```no_run
/// use nos_data::chemin::CheminDonnees;
/// use nos_data::codec_json::{encoder_json_cible, OptionsEncodageJson};
/// # fn exemple(a: &nos_data::arbre::ArbreDonnees) -> Result<(), nos_data::erreurs::ErreurDonnees> {
/// let chemin = CheminDonnees::analyser("/ex-reseau:reseau")?;
/// let json = encoder_json_cible(a, &chemin, &OptionsEncodageJson::default())?;
/// assert!(json.starts_with("{\"ex-reseau:reseau\":"));
/// # Ok(()) }
/// ```
pub fn encoder_json_cible(
    arbre: &ArbreDonnees,
    chemin: &CheminDonnees,
    options: &OptionsEncodageJson,
) -> Result<String, ErreurDonnees> {
    let complet;
    let reduit;
    let source = match options.mode_defauts {
        ModeDefauts::RapporterTout | ModeDefauts::RapporterToutMarque => {
            complet = crate::defauts::forme_complete(arbre);
            &complet
        }
        ModeDefauts::Reduire => {
            reduit = crate::defauts::forme_reduite(arbre);
            &reduit
        }
        ModeDefauts::Explicite => arbre,
    };
    let Some(n) = source.obtenir(chemin) else {
        return Err(ErreurDonnees::CheminInconnu {
            chemin: chemin.clone(),
        });
    };
    if options.portee == Portee::Config && !n.schema().est_config() {
        return Err(ErreurDonnees::NoeudNonConfig {
            chemin: chemin.clone(),
        });
    }
    if !inclure(&n, options) {
        return Ok("{}".to_owned());
    }
    let value = match n.schema().genre() {
        GenreNoeud::Liste => render_array_refs(&[&n], options, 2),
        GenreNoeud::ListeFeuilles => render_array_values_refs(&[&n], options.indentation, 2),
        _ => render_noeud(&n, options, 1),
    };
    let mut out = String::new();
    render_obj(
        &[(format!("{}:{}", n.module(), n.nom()), value)],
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
/// use nos_data::codec_json::{encoder_json_vers, OptionsEncodageJson};
/// # fn exemple(a: &nos_data::arbre::ArbreDonnees) -> std::io::Result<()> {
/// let mut sortie: Vec<u8> = Vec::new();
/// encoder_json_vers(a, &OptionsEncodageJson::default(), &mut sortie)?;
/// assert!(!sortie.is_empty());
/// # Ok(()) }
/// ```
pub fn encoder_json_vers<W: Write>(
    arbre: &ArbreDonnees,
    options: &OptionsEncodageJson,
    sortie: &mut W,
) -> std::io::Result<()> {
    sortie.write_all(encoder_json(arbre, options).as_bytes())
}

/// Décode l'entrée ou la sortie d'une opération. `contexte` doit être `EntreeOperation(chemin)` ou
/// `SortieOperation(chemin)` (sinon `GenreIncompatible`) ; le document est un objet avec le seul
/// membre `module:input` (ou `module:output`) de l'opération désignée. Chemin qui ne désigne pas un
/// `rpc` ou une `action` : `CheminInconnu`. Les règles de nom, de valeur, de clé et de limite sont
/// celles de [`decoder_json`] ; `portee` ne joue pas (une opération n'a pas de `config`). Un corps
/// vide (zéro octet) n'est pas du JSON : `JsonMalForme` ; c'est à la porte de ne pas appeler le
/// décodeur quand l'opération n'a pas de corps.
///
/// ```no_run
/// use nos_data::chemin::CheminDonnees;
/// use nos_data::codec_json::{decoder_operation_json, ContexteDecodageJson, OptionsDecodageJson};
/// # fn exemple(ctx: &std::sync::Arc<nos_yang::contexte::ContexteYang>) -> Result<(), nos_data::erreurs::ErreurDonnees> {
/// let op = CheminDonnees::analyser("/ex-reseau:redemarrer")?;
/// let json = br#"{"ex-reseau:input":{"delai":5}}"#;
/// let contexte = ContexteDecodageJson::EntreeOperation(op);
/// let arbre = decoder_operation_json(ctx, json, &contexte, &OptionsDecodageJson::default())?;
/// assert_eq!(arbre.noeuds.len(), 1);
/// # Ok(()) }
/// ```
pub fn decoder_operation_json(
    schema: &Arc<ContexteYang>,
    octets: &[u8],
    contexte: &ContexteDecodageJson,
    options: &OptionsDecodageJson,
) -> Result<ArbreOperation, ErreurDonnees> {
    let (operation, sens) = match contexte {
        ContexteDecodageJson::EntreeOperation(p) => (p, SensOperation::Entree),
        ContexteDecodageJson::SortieOperation(p) => (p, SensOperation::Sortie),
        _ => {
            return Err(genre(
                &CheminDonnees::racine(),
                "contexte d'opération attendu",
            ));
        }
    };
    let text = preparer_json(octets, options)?;
    let value = analyser_json(text, options)?;
    let obj = value.as_object().ok_or_else(|| {
        erreur_objet_racine(text, "la valeur JSON de premier niveau doit être un objet")
    })?;
    if obj.len() != 1 {
        return Err(genre(
            &CheminDonnees::racine(),
            "un seul membre d'opération est requis",
        ));
    }
    let oper = schema
        .noeud(&schema_path(
            operation.etapes(),
            operation.profondeur().saturating_sub(1),
        ))
        .map_err(|_| ErreurDonnees::CheminInconnu {
            chemin: operation.clone(),
        })?;
    if !matches!(oper.genre(), GenreNoeud::Rpc | GenreNoeud::Action) {
        return Err(ErreurDonnees::CheminInconnu {
            chemin: operation.clone(),
        });
    }
    let name = if sens == SensOperation::Entree {
        "input"
    } else {
        "output"
    };
    let Some((k, body)) = obj.iter().next() else {
        return Err(genre(operation, "membre d'opération absent"));
    };
    if k != &format!("{}:{name}", oper.module()) {
        return Err(ErreurDonnees::CheminInconnu {
            chemin: operation.joindre(Etape::simple(Some(oper.module()), name)),
        });
    }
    let schema_body = oper
        .enfant(None, name)
        .ok_or_else(|| ErreurDonnees::CheminInconnu {
            chemin: operation.joindre(Etape::simple(Some(oper.module()), name)),
        })?;
    let body_obj = body
        .as_object()
        .ok_or_else(|| genre(operation, "objet input/output attendu"))?;
    let mut noeuds = Vec::new();
    let mut consommes = HashSet::new();
    for (key, value) in body_obj {
        if key.starts_with('@') {
            if options.inconnus == Inconnus::Ignorer {
                continue;
            }
            return Err(ErreurDonnees::AttributInconnu {
                chemin: operation.clone(),
                attribut: key.clone(),
            });
        }
        let (module, local) = key
            .split_once(':')
            .map_or((None, key.as_str()), |(m, n)| (Some(m), n));
        let Some(child) = schema_body.enfant(module, local) else {
            if options.inconnus == Inconnus::Ignorer {
                continue;
            }
            return Err(ErreurDonnees::CheminInconnu {
                chemin: operation
                    .joindre(Etape::simple(module.or(Some(schema_body.module())), local)),
            });
        };
        if !consommes.insert(child.id()) {
            return Err(ErreurDonnees::ElementDuplique {
                chemin: operation.joindre(Etape::simple(Some(child.module()), child.nom())),
            });
        }
        noeuds.extend(decode_operation_nodes(
            schema, child, value, operation, options,
        )?);
    }
    Ok(ArbreOperation {
        schema: schema.clone(),
        operation: operation.clone(),
        sens,
        noeuds,
    })
}

/// Encode l'entrée ou la sortie d'une opération : `{"module:input": {...}}` (ou `output`), mêmes
/// règles de sortie que [`encoder_json`]. Erreur : `CheminInconnu` si un identifiant de nœud ne
/// correspond à aucun nœud du schéma de l'arbre.
///
/// ```no_run
/// use nos_data::codec_json::{encoder_operation_json, OptionsEncodageJson};
/// # fn exemple(a: &nos_data::codec_json::ArbreOperation) -> Result<(), nos_data::erreurs::ErreurDonnees> {
/// let json = encoder_operation_json(a, &OptionsEncodageJson::default())?;
/// assert!(json.starts_with('{'));
/// # Ok(()) }
/// ```
pub fn encoder_operation_json(
    arbre: &ArbreOperation,
    options: &OptionsEncodageJson,
) -> Result<String, ErreurDonnees> {
    let op = arbre
        .schema
        .noeud(&schema_path(
            arbre.operation.etapes(),
            arbre.operation.profondeur().saturating_sub(1),
        ))
        .map_err(|_| ErreurDonnees::CheminInconnu {
            chemin: arbre.operation.clone(),
        })?;
    let label = if arbre.sens == SensOperation::Entree {
        "input"
    } else {
        "output"
    };
    let fields = operation_nodes_json(&arbre.schema, &arbre.noeuds, options, op.module(), 1)?;
    let mut inner = String::new();
    render_obj(&fields, &mut inner, options.indentation, 1);
    let mut outer = String::new();
    render_obj(
        &[(format!("{}:{label}", op.module()), inner)],
        &mut outer,
        options.indentation,
        0,
    );
    Ok(outer)
}

fn decode_operation_nodes(
    ctx: &Arc<ContexteYang>,
    n: NoeudSchema<'_>,
    v: &JsonValeur,
    path: &CheminDonnees,
    options: &OptionsDecodageJson,
) -> Result<Vec<NoeudOperation>, ErreurDonnees> {
    let ch = path.joindre(Etape::simple(Some(n.module()), n.nom()));
    match n.genre() {
        GenreNoeud::Feuille => Ok(vec![NoeudOperation::Feuille {
            noeud: n.id(),
            valeur: scalar(ctx, n, v, &ch)?,
        }]),
        GenreNoeud::ListeFeuilles => {
            let arr = v.as_array().ok_or_else(|| genre(&ch, "tableau attendu"))?;
            let mut nodes = Vec::new();
            let mut seen_values = HashSet::new();
            for x in arr {
                let val = scalar(ctx, n, x, &ch)?;
                if !seen_values.insert(val.clone()) {
                    return Err(ErreurDonnees::ElementDuplique { chemin: ch.clone() });
                }
                nodes.push(NoeudOperation::FeuilleListe {
                    noeud: n.id(),
                    valeur: val,
                });
            }
            Ok(nodes)
        }
        GenreNoeud::Liste => {
            let arr = v.as_array().ok_or_else(|| genre(&ch, "tableau attendu"))?;
            let mut out = Vec::new();
            let mut seen_entries = HashSet::new();
            for item in arr {
                let obj = item
                    .as_object()
                    .ok_or_else(|| genre(&ch, "entrée de liste objet attendue"))?;
                let mut keys = Vec::new();
                for key in n.cles() {
                    if obj.get(key.nom()).is_some()
                        && obj
                            .get(&format!("{}:{}", key.module(), key.nom()))
                            .is_some()
                    {
                        return Err(ErreurDonnees::ElementDuplique { chemin: ch.clone() });
                    }
                    let x = obj
                        .get(key.nom())
                        .or_else(|| obj.get(&format!("{}:{}", key.module(), key.nom())))
                        .ok_or_else(|| ErreurDonnees::ClesManquantes {
                            chemin: ch.clone(),
                            cles: vec![key.nom().to_owned()],
                        })?;
                    keys.push((key.id(), scalar(ctx, key, x, &ch)?));
                }
                let entry_key = keys
                    .iter()
                    .map(|(id, value)| (*id, value.canonique()))
                    .collect::<Vec<_>>();
                if !seen_entries.insert(entry_key) {
                    return Err(ErreurDonnees::ElementDuplique { chemin: ch.clone() });
                }
                let mut children = Vec::new();
                let mut seen_children = HashSet::new();
                for (k, x) in obj {
                    if k.starts_with('@') {
                        if options.inconnus == Inconnus::Ignorer {
                            continue;
                        }
                        return Err(ErreurDonnees::AttributInconnu {
                            chemin: ch.clone(),
                            attribut: k.clone(),
                        });
                    }
                    if n.cles().iter().any(|key| {
                        k == key.nom() || k == &format!("{}:{}", key.module(), key.nom())
                    }) {
                        continue;
                    }
                    let (m, name) = k
                        .split_once(':')
                        .map_or((None, k.as_str()), |(m, n)| (Some(m), n));
                    let Some(child) = n.enfant(m, name) else {
                        if options.inconnus == Inconnus::Ignorer {
                            continue;
                        }
                        return Err(ErreurDonnees::CheminInconnu {
                            chemin: ch.joindre(Etape::simple(m.or(Some(n.module())), name)),
                        });
                    };
                    if !seen_children.insert(child.id()) {
                        return Err(ErreurDonnees::ElementDuplique {
                            chemin: ch.joindre(Etape::simple(Some(child.module()), child.nom())),
                        });
                    }
                    children.extend(decode_operation_nodes(ctx, child, x, &ch, options)?);
                }
                out.push(NoeudOperation::Liste {
                    noeud: n.id(),
                    cles: keys,
                    enfants: children,
                });
            }
            Ok(out)
        }
        GenreNoeud::Conteneur { .. } | GenreNoeud::Entree | GenreNoeud::Sortie => {
            let obj = v.as_object().ok_or_else(|| genre(&ch, "objet attendu"))?;
            let mut enfants = Vec::new();
            let mut seen_children = HashSet::new();
            for (k, x) in obj {
                if k.starts_with('@') {
                    if options.inconnus == Inconnus::Ignorer {
                        continue;
                    }
                    return Err(ErreurDonnees::AttributInconnu {
                        chemin: ch.clone(),
                        attribut: k.clone(),
                    });
                }
                let (m, name) = k
                    .split_once(':')
                    .map_or((None, k.as_str()), |(m, n)| (Some(m), n));
                let Some(c) = n.enfant(m, name) else {
                    if options.inconnus == Inconnus::Ignorer {
                        continue;
                    }
                    return Err(ErreurDonnees::CheminInconnu {
                        chemin: ch.joindre(Etape::simple(m, name)),
                    });
                };
                if !seen_children.insert(c.id()) {
                    return Err(ErreurDonnees::ElementDuplique {
                        chemin: ch.joindre(Etape::simple(Some(c.module()), c.nom())),
                    });
                }
                enfants.extend(decode_operation_nodes(ctx, c, x, &ch, options)?)
            }
            Ok(vec![NoeudOperation::Conteneur {
                noeud: n.id(),
                enfants,
            }])
        }
        _ => Err(genre(&ch, "genre d'opération non pris en charge")),
    }
}
fn operation_node_json(
    ctx: &Arc<ContexteYang>,
    n: &NoeudOperation,
    o: &OptionsEncodageJson,
    parent_module: &str,
    depth: usize,
) -> Result<(String, String), ErreurDonnees> {
    let id = match n {
        NoeudOperation::Feuille { noeud, .. }
        | NoeudOperation::FeuilleListe { noeud, .. }
        | NoeudOperation::Conteneur { noeud, .. }
        | NoeudOperation::Liste { noeud, .. } => *noeud,
    };
    let s = ctx
        .noeud_par_id(id)
        .ok_or_else(|| ErreurDonnees::CheminInconnu {
            chemin: CheminDonnees::racine(),
        })?;
    let name = if s.module() == parent_module {
        s.nom().to_owned()
    } else {
        format!("{}:{}", s.module(), s.nom())
    };
    let val = match n {
        NoeudOperation::Feuille { valeur, .. } | NoeudOperation::FeuilleListe { valeur, .. } => {
            scalar_json(valeur)
        }
        NoeudOperation::Conteneur { enfants, .. } => {
            let fields = operation_nodes_json(ctx, enfants, o, s.module(), depth + 1)?;
            let mut out = String::new();
            render_obj(&fields, &mut out, o.indentation, depth + 1);
            out
        }
        NoeudOperation::Liste { cles, enfants, .. } => {
            let mut fields = Vec::new();
            for (id, val) in cles {
                let key = ctx
                    .noeud_par_id(*id)
                    .ok_or_else(|| ErreurDonnees::CheminInconnu {
                        chemin: CheminDonnees::racine(),
                    })?;
                fields.push((key.nom().to_owned(), scalar_json(val)));
            }
            fields.extend(operation_nodes_json(
                ctx,
                enfants,
                o,
                s.module(),
                depth + 1,
            )?);
            let mut out = String::new();
            render_obj(&fields, &mut out, o.indentation, depth + 1);
            out
        }
    };
    Ok((name, val))
}
fn operation_nodes_json(
    ctx: &Arc<ContexteYang>,
    nodes: &[NoeudOperation],
    o: &OptionsEncodageJson,
    parent_module: &str,
    depth: usize,
) -> Result<Vec<(String, String)>, ErreurDonnees> {
    let mut fields = Vec::new();
    let mut i = 0;
    while i < nodes.len() {
        let id = operation_node_id(&nodes[i]);
        let mut j = i + 1;
        while j < nodes.len() && operation_node_id(&nodes[j]) == id {
            j += 1
        }
        let node_depth = if matches!(nodes[i], NoeudOperation::Liste { .. }) {
            depth + 1
        } else {
            depth
        };
        let (name, value) = operation_node_json(ctx, &nodes[i], o, parent_module, node_depth)?;
        let rendered = match nodes[i] {
            NoeudOperation::Liste { .. } => {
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
            NoeudOperation::FeuilleListe { .. } => {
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
fn operation_node_id(n: &NoeudOperation) -> IdNoeudSchema {
    match n {
        NoeudOperation::Feuille { noeud, .. }
        | NoeudOperation::FeuilleListe { noeud, .. }
        | NoeudOperation::Conteneur { noeud, .. }
        | NoeudOperation::Liste { noeud, .. } => *noeud,
    }
}

fn preparer_json<'a>(
    octets: &'a [u8],
    options: &OptionsDecodageJson,
) -> Result<&'a str, ErreurDonnees> {
    if octets.len() > options.taille_max {
        return Err(ErreurDonnees::TailleExcessive {
            limite: options.taille_max,
        });
    }
    let text = std::str::from_utf8(octets)
        .map_err(|e| json_err(octets, e.valid_up_to(), e.to_string()))?;
    Ok(text.strip_prefix('\u{feff}').unwrap_or(text))
}

fn analyser_json<'a>(
    text: &'a str,
    options: &OptionsDecodageJson,
) -> Result<JsonValeur<'a>, ErreurDonnees> {
    // Le parseur est récursif ; 256 garde une marge confortable pour la pile et reste sous le
    // plafond de sécurité du contrat (1024).
    let limite = options.profondeur_max.min(256);
    match AnalyseurJson::parse(text.as_bytes(), limite) {
        Ok(value) => Ok(value),
        Err(ParseJsonError::Profondeur) => Err(ErreurDonnees::ProfondeurExcessive { limite }),
        Err(ParseJsonError::TropDeValeurs) => {
            Err(ErreurDonnees::TailleExcessive { limite: text.len() })
        }
        Err(error) => Err(parse_json_error(error, text.as_bytes())),
    }
}

fn parse_json_error(error: ParseJsonError, bytes: &[u8]) -> ErreurDonnees {
    match error {
        ParseJsonError::Profondeur => ErreurDonnees::ProfondeurExcessive { limite: 256 },
        ParseJsonError::TropDeValeurs => ErreurDonnees::TailleExcessive {
            limite: bytes.len(),
        },
        ParseJsonError::Doublon(nom, parents) => ErreurDonnees::MembreJsonEnDouble {
            chemin: chemin_parents(&parents),
            nom,
        },
        ParseJsonError::Malforme(pos, raison) => json_err(bytes, pos, raison),
    }
}

fn est_entier_json(nombre: &str) -> bool {
    !nombre.contains(['.', 'e', 'E'])
}

fn json_err(b: &[u8], pos: usize, raison: String) -> ErreurDonnees {
    let p = pos.min(b.len());
    let t = String::from_utf8_lossy(&b[..p]);
    let ligne = t.bytes().filter(|x| *x == b'\n').count() as u32 + 1;
    let colonne = t
        .rsplit('\n')
        .next()
        .map_or(1, |s| s.chars().count() as u32 + 1);
    ErreurDonnees::JsonMalForme {
        ligne,
        colonne,
        raison,
    }
}
fn erreur_objet_racine(text: &str, raison: &str) -> ErreurDonnees {
    let position = text
        .as_bytes()
        .iter()
        .position(|b| !matches!(b, b' ' | b'\n' | b'\r' | b'\t'))
        .unwrap_or(0);
    json_err(text.as_bytes(), position, raison.to_owned())
}
fn valeur_courte(value: &JsonValeur<'_>) -> String {
    match value {
        JsonValeur::String(value) => {
            let mut chars = value.chars();
            let prefix = chars.by_ref().take(96).collect::<String>();
            if chars.next().is_some() {
                format!("{}…", json_string(&prefix))
            } else {
                json_string(value)
            }
        }
        JsonValeur::Number(number) => texte_court(number),
        JsonValeur::Object(_) => "{…}".to_owned(),
        JsonValeur::Array(_) => "[…]".to_owned(),
        JsonValeur::Bool(value) => value.to_string(),
        JsonValeur::Null => "null".to_owned(),
    }
}
fn texte_court(value: &str) -> String {
    let mut chars = value.chars();
    let prefix = chars.by_ref().take(100).collect::<String>();
    if chars.next().is_some() {
        format!("{prefix}…")
    } else {
        prefix
    }
}

fn chemin_parents(parents: &[String]) -> CheminDonnees {
    let mut chemin = CheminDonnees::racine();
    for key in parents {
        if key == "ietf-restconf:data" {
            continue;
        }
        let (module, nom) = key
            .split_once(':')
            .map_or((None, key.as_str()), |(m, n)| (Some(m), n));
        let herite = chemin.derniere_etape().and_then(|e| e.module.as_deref());
        chemin = chemin.joindre(Etape::simple(module.or(herite), nom));
    }
    chemin
}
fn decode_noeud(
    a: &mut ArbreDonnees,
    n: NoeudSchema<'_>,
    v: &JsonValeur,
    parent: &CheminDonnees,
    o: &OptionsDecodageJson,
    ign: &mut Vec<ElementIgnore>,
    vus: &mut HashSet<CheminDonnees>,
) -> Result<(), ErreurDonnees> {
    let ch = parent.joindre(Etape::simple(Some(n.module()), n.nom()));
    if o.portee == Portee::Config && !n.est_config() {
        return Err(ErreurDonnees::NoeudNonConfig { chemin: ch });
    }
    match n.genre() {
        GenreNoeud::Conteneur { .. } => {
            let Some(obj) = v.as_object() else {
                return Err(genre(&ch, "objet attendu"));
            };
            if obj.is_empty() && matches!(n.genre(), GenreNoeud::Conteneur { presence: true }) {
                a.creer(&ch)?;
            }
            let mut marques: Vec<(String, JsonValeur)> = Vec::new();
            let mut metadata_seen = HashSet::new();
            for (k, x) in obj {
                if k.starts_with('@') {
                    if k.starts_with("@@") {
                        if o.inconnus == Inconnus::Ignorer {
                            ign.push(ElementIgnore {
                                parent: ch.clone(),
                                espace: n.module().to_owned(),
                                nom: k.strip_prefix('@').unwrap_or(k).to_owned(),
                                est_attribut: false,
                            });
                            continue;
                        }
                        return Err(ErreurDonnees::AttributInconnu {
                            chemin: ch.clone(),
                            attribut: k.clone(),
                        });
                    }
                    let attribut = k.strip_prefix('@').unwrap_or(k);
                    let (module_attribut, nom) = attribut
                        .split_once(':')
                        .map_or((None, attribut), |(module, nom)| (Some(module), nom));
                    if nom.is_empty() {
                        if o.inconnus == Inconnus::Ignorer {
                            ign.push(ElementIgnore {
                                parent: ch.clone(),
                                espace: n.module().to_owned(),
                                nom: String::new(),
                                est_attribut: true,
                            });
                            continue;
                        }
                        return Err(ErreurDonnees::AttributInconnu {
                            chemin: ch.clone(),
                            attribut: k.clone(),
                        });
                    }
                    if !o.metadonnee_defaut {
                        if o.inconnus == Inconnus::Rejeter {
                            return Err(ErreurDonnees::AttributInconnu {
                                chemin: ch.joindre(Etape::simple(Some(n.module()), nom)),
                                attribut: k.clone(),
                            });
                        }
                        ign.push(ElementIgnore {
                            parent: ch.clone(),
                            espace: n.module().to_owned(),
                            nom: nom.to_owned(),
                            est_attribut: true,
                        });
                        continue;
                    }
                    let Some(sibling) = n.enfant(module_attribut, nom) else {
                        if o.inconnus == Inconnus::Ignorer {
                            ign.push(ElementIgnore {
                                parent: ch.clone(),
                                espace: module_attribut.unwrap_or(n.module()).to_owned(),
                                nom: nom.to_owned(),
                                est_attribut: true,
                            });
                            continue;
                        }
                        return Err(ErreurDonnees::CheminInconnu {
                            chemin: ch
                                .joindre(Etape::simple(module_attribut.or(Some(n.module())), nom)),
                        });
                    };
                    let chemin_sibling =
                        ch.joindre(Etape::simple(Some(sibling.module()), sibling.nom()));
                    if !metadata_seen.insert(sibling.id()) {
                        return Err(ErreurDonnees::ElementDuplique {
                            chemin: chemin_sibling,
                        });
                    }
                    match sibling.genre() {
                        GenreNoeud::Feuille => {
                            if !x.is_object() {
                                return Err(genre(&ch, "objet de métadonnées attendu"));
                            }
                            verifier_meta_extra(x, &chemin_sibling, o, ign)?;
                            if let Some(flag) = x
                                .as_object()
                                .and_then(|m| m.get("ietf-netconf-with-defaults:default"))
                            {
                                let flag = metadata_flag_value(flag, &chemin_sibling)?;
                                marques.push((
                                    format!("{}:{}", sibling.module(), sibling.nom()),
                                    JsonValeur::Bool(flag),
                                ));
                            } else {
                                marques.push((
                                    format!("{}:{}", sibling.module(), sibling.nom()),
                                    JsonValeur::Bool(false),
                                ));
                            }
                        }
                        GenreNoeud::ListeFeuilles => {
                            let Some(items) = x.as_array() else {
                                return Err(genre(&ch, "tableau de métadonnées attendu"));
                            };
                            for item in items {
                                if !item.is_null() {
                                    if !item.is_object() {
                                        return Err(genre(
                                            &ch,
                                            "élément de métadonnées ni null ni objet",
                                        ));
                                    }
                                    verifier_meta_extra(item, &chemin_sibling, o, ign)?;
                                    if let Some(flag) = item
                                        .as_object()
                                        .and_then(|m| m.get("ietf-netconf-with-defaults:default"))
                                    {
                                        metadata_flag_value(flag, &chemin_sibling)?;
                                    }
                                }
                            }
                            marques.push((
                                format!("{}:{}", sibling.module(), sibling.nom()),
                                x.clone(),
                            ));
                        }
                        _ => return Err(genre(&ch, "métadonnée sur ce genre non prise en charge")),
                    }
                    continue;
                }
                let (m, name) = k
                    .split_once(':')
                    .map_or((None, k.as_str()), |(m, n)| (Some(m), n));
                let Some(child) = n.enfant(m, name) else {
                    if let Some(module) = m
                        && module != n.module()
                        && a.schema().module(module).is_none()
                    {
                        return Err(ErreurDonnees::EspaceDeNomsInconnu {
                            espace: module.to_owned(),
                        });
                    }
                    if o.inconnus == Inconnus::Ignorer {
                        ign.push(ElementIgnore {
                            parent: ch.clone(),
                            espace: m.unwrap_or(n.module()).to_owned(),
                            nom: name.to_owned(),
                            est_attribut: false,
                        });
                        continue;
                    }
                    return Err(ErreurDonnees::CheminInconnu {
                        chemin: ch.joindre(Etape::simple(m.or(Some(n.module())), name)),
                    });
                };
                let normalized = ch.joindre(Etape::simple(Some(child.module()), child.nom()));
                if !vus.insert(normalized.clone()) {
                    return Err(ErreurDonnees::ElementDuplique { chemin: normalized });
                }
                decode_noeud(a, child, x, &ch, o, ign, vus)?;
            }
            for (name, mark) in &marques {
                let (_, local) = name.split_once(':').unwrap_or((n.module(), name.as_str()));
                let Some(value) = obj.get(local).or_else(|| obj.get(name)) else {
                    return Err(ErreurDonnees::CheminInconnu {
                        chemin: ch.joindre(Etape::simple(Some(n.module()), local)),
                    });
                };
                let Some((module, local)) = name.split_once(':') else {
                    continue;
                };
                let Some(child) = n.enfant(Some(module), local) else {
                    continue;
                };
                if child.genre() == GenreNoeud::Feuille && mark.as_bool() == Some(true) {
                    let path = ch.joindre(Etape::simple(Some(child.module()), child.nom()));
                    if let Some(value) = a.obtenir(&path).and_then(|v| v.valeur()).cloned() {
                        verifier_valeur_defaut(child, &value, &path)?;
                        a.supprimer(&path)?;
                        a.definir_defaut(&path, value)?;
                    }
                } else if child.genre() == GenreNoeud::ListeFeuilles {
                    let values = value
                        .as_array()
                        .ok_or_else(|| genre(&ch, "tableau attendu"))?;
                    let tags = mark
                        .as_array()
                        .ok_or_else(|| genre(&ch, "tableau parallèle de métadonnées attendu"))?;
                    if values.len() != tags.len() {
                        return Err(genre(
                            &ch,
                            "longueurs des tableaux de métadonnées et de valeurs différentes",
                        ));
                    }
                    for (value, tag) in values.iter().zip(tags) {
                        if tag.as_object().is_some() && metadata_flag(tag, &ch, local)? {
                            let val = scalar(a.schema(), child, value, &ch)?;
                            let path = ch.joindre(Etape::nouvelle(
                                Some(child.module()),
                                child.nom(),
                                Predicat::Valeur(val.canonique()),
                            ));
                            verifier_valeur_defaut(child, &val, &path)?;
                            a.supprimer(&path)?;
                            a.definir_defaut(&path, val)?;
                        }
                    }
                }
            }
        }
        GenreNoeud::Liste => {
            let Some(arr) = v.as_array() else {
                return Err(genre(&ch, "tableau attendu pour une liste"));
            };
            for item in arr {
                let Some(obj) = item.as_object() else {
                    return Err(genre(&ch, "entrée de liste objet attendue"));
                };
                let mut keyvals = Vec::new();
                for k in n.cles() {
                    let simple = obj.get(k.nom());
                    let qualified = obj.get(&format!("{}:{}", k.module(), k.nom()));
                    if simple.is_some() && qualified.is_some() {
                        return Err(ErreurDonnees::ElementDuplique {
                            chemin: ch.joindre(Etape::simple(Some(n.module()), n.nom())),
                        });
                    }
                    let Some(x) = simple.or(qualified) else {
                        return Err(ErreurDonnees::ClesManquantes {
                            chemin: ch.clone(),
                            cles: vec![k.nom().to_owned()],
                        });
                    };
                    let val = scalar(a.schema(), k, x, &ch)?;
                    keyvals.push((k.nom().to_owned(), val));
                }
                let pred = Predicat::Cles(
                    keyvals
                        .iter()
                        .map(|(k, v)| (k.clone(), v.canonique()))
                        .collect(),
                );
                let entry = parent.joindre(Etape::nouvelle(Some(n.module()), n.nom(), pred));
                if !vus.insert(entry.clone()) {
                    return Err(ErreurDonnees::ElementDuplique { chemin: entry });
                }
                for (k, val) in &keyvals {
                    a.definir_feuille(
                        &entry.joindre(Etape::simple(Some(n.module()), k)),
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
                    let attribut = k.strip_prefix('@').unwrap_or(k);
                    let (module_attribut, name) = attribut
                        .split_once(':')
                        .map_or((None, attribut), |(module, name)| (Some(module), name));
                    if !o.metadonnee_defaut {
                        if o.inconnus == Inconnus::Rejeter {
                            return Err(ErreurDonnees::AttributInconnu {
                                chemin: entry.clone(),
                                attribut: k.clone(),
                            });
                        }
                        continue;
                    }
                    let Some(child) = n.enfant(module_attribut, name) else {
                        if o.inconnus == Inconnus::Ignorer {
                            ign.push(ElementIgnore {
                                parent: entry.clone(),
                                espace: module_attribut.unwrap_or(n.module()).to_owned(),
                                nom: name.to_owned(),
                                est_attribut: true,
                            });
                            continue;
                        }
                        return Err(ErreurDonnees::CheminInconnu {
                            chemin: entry
                                .joindre(Etape::simple(module_attribut.or(Some(n.module())), name)),
                        });
                    };
                    if !obj.contains_key(child.nom())
                        && !obj.contains_key(&format!("{}:{}", child.module(), child.nom()))
                    {
                        return Err(ErreurDonnees::CheminInconnu {
                            chemin: entry.joindre(Etape::simple(Some(child.module()), child.nom())),
                        });
                    }
                    if !seen_meta.insert(child.id()) {
                        return Err(ErreurDonnees::ElementDuplique {
                            chemin: entry.joindre(Etape::simple(Some(child.module()), child.nom())),
                        });
                    }
                    match child.genre() {
                        GenreNoeud::Feuille if meta.is_object() => {
                            let mut ignored_metadata = Vec::new();
                            verifier_meta_extra(
                                meta,
                                &entry.joindre(Etape::simple(Some(child.module()), child.nom())),
                                o,
                                &mut ignored_metadata,
                            )?;
                            if let Some(flag) = meta
                                .as_object()
                                .and_then(|m| m.get("ietf-netconf-with-defaults:default"))
                                && metadata_flag_value(flag, &entry)?
                            {
                                entry_marks.insert(format!("{}:{}", child.module(), child.nom()));
                            }
                        }
                        GenreNoeud::ListeFeuilles => {
                            let tags = meta.as_array().ok_or_else(|| {
                                genre(&entry, "tableau parallèle de métadonnées attendu")
                            })?;
                            let data = obj
                                .get(child.nom())
                                .or_else(|| obj.get(&format!("{}:{}", child.module(), child.nom())))
                                .and_then(JsonValeur::as_array)
                                .ok_or_else(|| genre(&entry, "tableau de valeurs attendu"))?;
                            if tags.len() != data.len() {
                                return Err(genre(
                                    &entry,
                                    "longueurs des tableaux de métadonnées et de valeurs différentes",
                                ));
                            }
                            for tag in tags {
                                if tag.is_null() {
                                    continue;
                                }
                                if !tag.is_object() {
                                    return Err(genre(
                                        &entry,
                                        "élément de métadonnées ni null ni objet",
                                    ));
                                }
                                let mut ignored_metadata = Vec::new();
                                verifier_meta_extra(
                                    tag,
                                    &entry
                                        .joindre(Etape::simple(Some(child.module()), child.nom())),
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
                        _ => return Err(genre(&entry, "métadonnée sur un genre incompatible")),
                    }
                }
                for (k, x) in obj {
                    if k.starts_with('@') {
                        if k.starts_with("@@") {
                            if o.inconnus == Inconnus::Ignorer {
                                ign.push(ElementIgnore {
                                    parent: entry.clone(),
                                    espace: n.module().to_owned(),
                                    nom: k.strip_prefix('@').unwrap_or(k).to_owned(),
                                    est_attribut: false,
                                });
                                continue;
                            }
                            return Err(ErreurDonnees::AttributInconnu {
                                chemin: entry.clone(),
                                attribut: k.clone(),
                            });
                        }
                        let attribut = k.strip_prefix('@').unwrap_or(k);
                        let (module_attribut, local) = attribut
                            .split_once(':')
                            .map_or((None, attribut), |(module, local)| (Some(module), local));
                        if !o.metadonnee_defaut {
                            if o.inconnus == Inconnus::Rejeter {
                                return Err(ErreurDonnees::AttributInconnu {
                                    chemin: entry.clone(),
                                    attribut: k.clone(),
                                });
                            }
                            ign.push(ElementIgnore {
                                parent: entry.clone(),
                                espace: n.module().to_owned(),
                                nom: local.to_owned(),
                                est_attribut: true,
                            });
                        } else if let Some(child) = n.enfant(module_attribut, local) {
                            verifier_meta_extra(
                                x,
                                &entry.joindre(Etape::simple(Some(child.module()), child.nom())),
                                o,
                                ign,
                            )?;
                        } else if o.inconnus == Inconnus::Ignorer {
                            ign.push(ElementIgnore {
                                parent: entry.clone(),
                                espace: module_attribut.unwrap_or(n.module()).to_owned(),
                                nom: local.to_owned(),
                                est_attribut: true,
                            });
                        } else {
                            return Err(ErreurDonnees::CheminInconnu {
                                chemin: entry.joindre(Etape::simple(
                                    module_attribut.or(Some(n.module())),
                                    local,
                                )),
                            });
                        }
                        continue;
                    }
                    if n.cles()
                        .iter()
                        .any(|z| k == z.nom() || k == &format!("{}:{}", z.module(), z.nom()))
                    {
                        continue;
                    }
                    let (m, name) = k
                        .split_once(':')
                        .map_or((None, k.as_str()), |(m, n)| (Some(m), n));
                    let Some(child) = n.enfant(m, name) else {
                        if o.inconnus == Inconnus::Ignorer {
                            ign.push(ElementIgnore {
                                parent: entry.clone(),
                                espace: m.unwrap_or(n.module()).to_owned(),
                                nom: name.to_owned(),
                                est_attribut: false,
                            });
                            continue;
                        }
                        return Err(ErreurDonnees::CheminInconnu {
                            chemin: entry.joindre(Etape::simple(m, name)),
                        });
                    };
                    if !n.cles().iter().any(|key| key.id() == child.id())
                        && !seen_children.insert(child.id())
                    {
                        return Err(ErreurDonnees::ElementDuplique {
                            chemin: entry.joindre(Etape::simple(Some(child.module()), child.nom())),
                        });
                    }
                    decode_noeud(a, child, x, &entry, o, ign, vus)?;
                    if entry_marks.contains(&format!("{}:{}", child.module(), child.nom()))
                        && child.genre() == GenreNoeud::Feuille
                    {
                        let p = entry.joindre(Etape::simple(Some(child.module()), child.nom()));
                        if let Some(value) = a.obtenir(&p).and_then(|v| v.valeur()).cloned() {
                            verifier_valeur_defaut(child, &value, &p)?;
                            a.supprimer(&p)?;
                            a.definir_defaut(&p, value)?;
                        }
                    }
                    if child.genre() == GenreNoeud::ListeFeuilles
                        && let Some((_, tags)) =
                            entry_list_marks.iter().find(|(id, _)| *id == child.id())
                        && let Some(values) = x.as_array()
                    {
                        for (value, tag) in values.iter().zip(tags) {
                            if tag.as_object().is_some() && metadata_flag(tag, &entry, child.nom())?
                            {
                                let typed = scalar(a.schema(), child, value, &entry)?;
                                let p = entry.joindre(Etape::nouvelle(
                                    Some(child.module()),
                                    child.nom(),
                                    Predicat::Valeur(typed.canonique()),
                                ));
                                verifier_valeur_defaut(child, &typed, &p)?;
                                a.supprimer(&p)?;
                                a.definir_defaut(&p, typed)?;
                            }
                        }
                    }
                }
            }
        }
        GenreNoeud::ListeFeuilles => {
            let Some(arr) = v.as_array() else {
                return Err(genre(&ch, "tableau attendu"));
            };
            for x in arr {
                let val = scalar(a.schema(), n, x, &ch)?;
                let it = parent.joindre(Etape::nouvelle(
                    Some(n.module()),
                    n.nom(),
                    Predicat::Valeur(val.canonique()),
                ));
                if !vus.insert(it.clone()) {
                    return Err(ErreurDonnees::ElementDuplique { chemin: it });
                }
                a.definir_feuille(&it, val)?;
            }
        }
        GenreNoeud::Feuille => {
            let type_feuille = n.type_feuille();
            let array_incompatible = v.as_array().is_some()
                && type_feuille
                    .as_ref()
                    .is_none_or(|t| t.genre() != GenreType::Vide);
            if v.is_object()
                || (array_incompatible
                    && type_feuille
                        .as_ref()
                        .is_none_or(|t| t.genre() != GenreType::Bits))
            {
                return Err(genre(&ch, "une valeur JSON scalaire est attendue"));
            }
            let val = scalar(a.schema(), n, v, &ch)?;
            a.definir_feuille(&ch, val)?
        }
        _ => return Err(genre(&ch, "genre YANG non pris en charge")),
    }
    Ok(())
}
fn genre(c: &CheminDonnees, r: &str) -> ErreurDonnees {
    ErreurDonnees::GenreIncompatible {
        chemin: c.clone(),
        raison: r.to_owned(),
    }
}
fn metadata_flag(
    v: &JsonValeur,
    path: &CheminDonnees,
    attribute: &str,
) -> Result<bool, ErreurDonnees> {
    let Some(meta) = v.as_object() else {
        return Err(genre(path, "objet de métadonnées attendu"));
    };
    let Some(flag) = meta.get("ietf-netconf-with-defaults:default") else {
        return Err(ErreurDonnees::AttributInconnu {
            chemin: path.clone(),
            attribut: attribute.to_owned(),
        });
    };
    metadata_flag_value(flag, path)
}
fn metadata_flag_value(flag: &JsonValeur, path: &CheminDonnees) -> Result<bool, ErreurDonnees> {
    flag.as_bool().ok_or_else(|| ErreurDonnees::ValeurInvalide {
        chemin: path.clone(),
        valeur: valeur_courte(flag),
        raison: "default doit être un booléen JSON".to_owned(),
        etiquette_app: None,
    })
}
fn verifier_valeur_defaut(
    n: NoeudSchema<'_>,
    value: &Valeur,
    path: &CheminDonnees,
) -> Result<(), ErreurDonnees> {
    let valide = n
        .defauts()
        .iter()
        .any(|d| Valeur::depuis_lexical(n, d).is_ok_and(|v| v == *value));
    if valide {
        Ok(())
    } else {
        Err(ErreurDonnees::ValeurInvalide {
            chemin: path.clone(),
            valeur: value.canonique(),
            raison: "la valeur marquée n'est pas un défaut effectif".to_owned(),
            etiquette_app: None,
        })
    }
}
fn verifier_meta_extra(
    v: &JsonValeur,
    path: &CheminDonnees,
    o: &OptionsDecodageJson,
    ign: &mut Vec<ElementIgnore>,
) -> Result<(), ErreurDonnees> {
    if let Some(m) = v.as_object() {
        for key in m
            .keys()
            .filter(|k| k.as_str() != "ietf-netconf-with-defaults:default")
        {
            if o.inconnus == Inconnus::Rejeter {
                return Err(ErreurDonnees::AttributInconnu {
                    chemin: path.clone(),
                    attribut: key.clone(),
                });
            }
            let (espace, nom) = key
                .split_once(':')
                .map_or(("", key.as_str()), |(a, b)| (a, b));
            ign.push(ElementIgnore {
                parent: path.clone(),
                espace: espace.to_owned(),
                nom: nom.to_owned(),
                est_attribut: true,
            });
        }
    }
    Ok(())
}
fn scalar(
    ctx: &ContexteYang,
    n: NoeudSchema<'_>,
    v: &JsonValeur,
    c: &CheminDonnees,
) -> Result<Valeur, ErreurDonnees> {
    let type_feuille = n.type_feuille();
    if let Some(union) = type_feuille
        .as_ref()
        .filter(|t| t.genre() == GenreType::Union)
    {
        return scalar_union(ctx, n, v, c, union.membres_union());
    }
    let cible_leafref = type_feuille
        .as_ref()
        .filter(|t| t.genre() == GenreType::Leafref)
        .and_then(|t| t.cible_leafref());
    let ty = cible_leafref
        .as_ref()
        .and_then(|t| t.type_feuille())
        .map(|t| t.genre())
        .or_else(|| type_feuille.map(|t| t.genre()));
    let txt = match (ty, v) {
        (
            Some(GenreType::Int64 | GenreType::Uint64 | GenreType::Decimal64 { .. }),
            JsonValeur::String(s),
        ) => s.to_string(),
        (
            Some(
                GenreType::Chaine
                | GenreType::Enumeration
                | GenreType::Bits
                | GenreType::Binaire
                | GenreType::Identityref
                | GenreType::InstanceIdentifier,
            ),
            JsonValeur::String(s),
        ) => s.to_string(),
        (Some(GenreType::Leafref), JsonValeur::String(s)) => s.to_string(),
        (Some(GenreType::Leafref), JsonValeur::Number(x)) if est_entier_json(x) => x.to_string(),
        (Some(GenreType::Booleen), JsonValeur::Bool(b)) => b.to_string(),
        (
            Some(
                GenreType::Int8
                | GenreType::Int16
                | GenreType::Int32
                | GenreType::Uint8
                | GenreType::Uint16
                | GenreType::Uint32,
            ),
            JsonValeur::Number(x),
        ) if est_entier_json(x) => x.to_string(),
        (Some(GenreType::Vide), JsonValeur::Array(a)) if a.len() == 1 && a[0].is_null() => {
            String::new()
        }
        _ => {
            return Err(ErreurDonnees::ValeurInvalide {
                chemin: c.clone(),
                valeur: valeur_courte(v),
                raison: "forme JSON incompatible avec le type YANG".to_owned(),
                etiquette_app: None,
            });
        }
    };
    let parsed = Valeur::depuis_lexical(n, &txt).map_err(|e| match e {
        ErreurDonnees::ValeurInvalide {
            valeur,
            raison,
            etiquette_app,
            ..
        } => ErreurDonnees::ValeurInvalide {
            chemin: c.clone(),
            valeur: texte_court(&valeur),
            raison,
            etiquette_app,
        },
        x => x,
    })?;
    Ok(parsed)
}
fn scalar_union(
    ctx: &ContexteYang,
    n: NoeudSchema<'_>,
    v: &JsonValeur<'_>,
    c: &CheminDonnees,
    members: Vec<nos_yang::schema::TypeFeuille<'_>>,
) -> Result<Valeur, ErreurDonnees> {
    let text = match v {
        JsonValeur::String(s) => s.as_str(),
        JsonValeur::Number(s) => s.as_ref(),
        JsonValeur::Bool(b) => {
            if *b {
                "true"
            } else {
                "false"
            }
        }
        _ => {
            return Err(ErreurDonnees::ValeurInvalide {
                chemin: c.clone(),
                valeur: valeur_courte(v),
                raison: "forme JSON incompatible avec l'union".to_owned(),
                etiquette_app: None,
            });
        }
    };
    for (index, member) in members.iter().enumerate() {
        let genre = member.genre();
        if let JsonValeur::Bool(value) = v
            && genre == GenreType::Booleen
        {
            return Ok(Valeur::Booleen(*value));
        }
        let forme_ok = match v {
            JsonValeur::String(_) => matches!(
                genre,
                GenreType::Chaine
                    | GenreType::Enumeration
                    | GenreType::Bits
                    | GenreType::Binaire
                    | GenreType::Identityref
                    | GenreType::InstanceIdentifier
                    | GenreType::Int64
                    | GenreType::Uint64
                    | GenreType::Decimal64 { .. }
                    | GenreType::Union
            ),
            JsonValeur::Number(number) => {
                matches!(
                    genre,
                    GenreType::Int8
                        | GenreType::Int16
                        | GenreType::Int32
                        | GenreType::Uint8
                        | GenreType::Uint16
                        | GenreType::Uint32
                ) && est_entier_json(number)
            }
            JsonValeur::Bool(_) => genre == GenreType::Booleen,
            _ => false,
        };
        if !forme_ok {
            continue;
        }
        if let JsonValeur::String(value) = v
            && genre == GenreType::Chaine
        {
            let longueur = value.chars().count() as i128;
            let longueurs_ok = member.longueurs().is_empty()
                || member.longueurs().iter().any(|p| match (p.min, p.max) {
                    (
                        nos_yang::schema::Borne::Entier(min),
                        nos_yang::schema::Borne::Entier(max),
                    ) => min <= longueur && longueur <= max,
                    _ => false,
                });
            let motifs_ok = member.motifs().iter().all(|m| {
                ctx.motif_correspond(&m.expression, m.inverse, value)
                    .is_ok_and(|matches| matches)
            });
            if longueurs_ok && motifs_ok {
                return Ok(Valeur::Chaine(value.clone()));
            }
            continue;
        }
        if let Ok(canonical) = n.canoniser(text)
            && canonical.membre_union == Some(index)
        {
            return Valeur::depuis_lexical(n, text);
        }
    }
    Err(ErreurDonnees::ValeurInvalide {
        chemin: c.clone(),
        valeur: valeur_courte(v),
        raison: "aucun membre de l'union ne valide cette forme JSON".to_owned(),
        etiquette_app: None,
    })
}
fn inclure(v: &VueNoeud<'_>, o: &OptionsEncodageJson) -> bool {
    if o.portee == Portee::Config && !v.schema().est_config() {
        return false;
    }
    match o.mode_defauts {
        ModeDefauts::Explicite | ModeDefauts::Reduire => !v.est_defaut(),
        _ => true,
    }
}
fn render_noeud(v: &VueNoeud<'_>, o: &OptionsEncodageJson, depth: usize) -> String {
    match v.schema().genre() {
        GenreNoeud::Conteneur { .. } | GenreNoeud::Liste => {
            let mut m = Vec::new();
            let children = v.enfants();
            let mut i = 0;
            while i < children.len() {
                let c = &children[i];
                let mut j = i + 1;
                while j < children.len()
                    && children[j].module() == c.module()
                    && children[j].nom() == c.nom()
                {
                    j += 1
                }
                let selected: Vec<_> = children[i..j].iter().filter(|x| inclure(x, o)).collect();
                if !selected.is_empty() {
                    let nom = if c.module() != v.module() {
                        format!("{}:{}", c.module(), c.nom())
                    } else {
                        c.nom().to_owned()
                    };
                    let value = match c.schema().genre() {
                        GenreNoeud::Liste => render_array_refs(&selected, o, depth + 2),
                        GenreNoeud::ListeFeuilles => {
                            render_array_values_refs(&selected, o.indentation, depth + 2)
                        }
                        _ => render_noeud(c, o, depth + 1),
                    };
                    if o.mode_defauts == ModeDefauts::RapporterToutMarque {
                        if c.schema().genre() == GenreNoeud::ListeFeuilles
                            && selected.iter().any(|x| x.est_defaut())
                        {
                            let tags: Vec<String> = selected
                                .iter()
                                .map(|x| {
                                    if x.est_defaut() {
                                        meta_default()
                                    } else {
                                        "null".to_owned()
                                    }
                                })
                                .collect();
                            let meta_name = if c.module() != v.module() {
                                format!("@{}:{}", c.module(), c.nom())
                            } else {
                                format!("@{}", c.nom())
                            };
                            m.push((meta_name, render_raw_array(&tags, o.indentation, depth + 2)));
                        } else if c.schema().genre() == GenreNoeud::Feuille && c.est_defaut() {
                            let meta_name = if c.module() != v.module() {
                                format!("@{}:{}", c.module(), c.nom())
                            } else {
                                format!("@{}", c.nom())
                            };
                            m.push((meta_name, meta_default()));
                        }
                    }
                    m.push((nom, value));
                }
                i = j;
            }
            let mut s = String::new();
            render_obj(&m, &mut s, o.indentation, depth);
            s
        }
        GenreNoeud::ListeFeuilles => v.valeur().map_or("null".to_owned(), scalar_json),
        _ => v.valeur().map_or("null".to_owned(), scalar_json),
    }
}
fn render_array_refs(nodes: &[&VueNoeud<'_>], o: &OptionsEncodageJson, depth: usize) -> String {
    let mut s = String::from("[");
    for (i, n) in nodes.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        if let Some(w) = o.indentation {
            s.push('\n');
            s.push_str(&" ".repeat(w as usize * depth));
        }
        s.push_str(&render_noeud(n, o, depth));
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
fn render_array_values_refs(nodes: &[&VueNoeud<'_>], indent: Option<u8>, depth: usize) -> String {
    let mut s = String::from("[");
    for (i, n) in nodes.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        if let Some(w) = indent {
            s.push('\n');
            s.push_str(&" ".repeat(w as usize * depth));
        }
        s.push_str(&n.valeur().map_or("null".to_owned(), scalar_json));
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
fn scalar_json(v: &Valeur) -> String {
    match v {
        Valeur::Chaine(s) | Valeur::Enumeration(s) => json_string(s),
        Valeur::InstanceIdentifier(c) => json_string(&c.to_string()),
        Valeur::Identityref(i) => json_string(&i.to_string()),
        Valeur::Binaire(b) => json_string(&base64_encode(b)),
        Valeur::Bits(b) => json_string(&b.join(" ")),
        Valeur::Decimal64 { .. } | Valeur::Uint64(_) | Valeur::Int64(_) => {
            json_string(&v.canonique())
        }
        Valeur::Booleen(b) => b.to_string(),
        Valeur::Vide => "[null]".to_owned(),
        x => x.canonique(),
    }
}
fn json_scalar_owned(v: &Valeur) -> JsonValeur<'static> {
    match v {
        Valeur::Chaine(s) | Valeur::Enumeration(s) => JsonValeur::String(s.clone()),
        Valeur::Booleen(b) => JsonValeur::Bool(*b),
        Valeur::Vide => JsonValeur::Array(vec![JsonValeur::Null]),
        Valeur::Int8(_)
        | Valeur::Int16(_)
        | Valeur::Int32(_)
        | Valeur::Uint8(_)
        | Valeur::Uint16(_)
        | Valeur::Uint32(_) => JsonValeur::Number(Cow::Owned(v.canonique())),
        _ => JsonValeur::String(match v {
            Valeur::InstanceIdentifier(c) => c.to_string(),
            Valeur::Identityref(i) => i.to_string(),
            Valeur::Binaire(b) => base64_encode(b),
            Valeur::Bits(b) => b.join(" "),
            _ => v.canonique(),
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
fn base64_encode(b: &[u8]) -> String {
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
fn render_obj(m: &[(String, String)], out: &mut String, indent: Option<u8>, depth: usize) {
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
        AnalyseurJson, ContexteDecodageJson, JsonObjet, JsonValeur, OptionsDecodageJson,
        OptionsEncodageJson, SensOperation, analyser_json, decoder_json_detaille,
        decoder_operation_json, encoder_json, encoder_json_cible, encoder_operation_json, json_err,
        json_string,
    };
    use crate::chemin::CheminDonnees;
    use crate::codec_xml::Inconnus;
    use crate::defauts::ModeDefauts;
    use crate::erreurs::ErreurDonnees;
    use nos_yang::contexte::{ConstructeurContexte, FormatSource};
    use std::borrow::Cow;
    use std::fmt::Write as _;
    use std::sync::Arc;

    fn schema_ordre() -> Arc<nos_yang::contexte::ContexteYang> {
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
        let constructeur = ConstructeurContexte::nouveau()
            .ajouter_module_texte(yang, FormatSource::Yang)
            .unwrap_or_else(|e| panic!("modèle de test invalide: {e}"));
        Arc::new(
            constructeur
                .compiler()
                .unwrap_or_else(|e| panic!("compilation de test invalide: {e}")),
        )
    }

    #[test]
    fn profondeur_255_256_257_et_limite_choisie() {
        // limite par défaut 256, sans récursion non bornée.
        // exigence: BRIEF-TEST-7
        let defaut = OptionsDecodageJson::default();
        for niveau in [255, 256] {
            let texte = format!("{}0{}", "[".repeat(niveau), "]".repeat(niveau));
            assert!(analyser_json(&texte, &defaut).is_ok(), "niveau {niveau}");
        }
        let texte = format!("{}0{}", "[".repeat(257), "]".repeat(257));
        assert!(matches!(
            analyser_json(&texte, &defaut),
            Err(ErreurDonnees::ProfondeurExcessive { limite: 256 })
        ));
        let limite_10 = OptionsDecodageJson {
            profondeur_max: 10,
            ..defaut
        };
        let texte = format!("{}0{}", "[".repeat(10), "]".repeat(10));
        assert!(analyser_json(&texte, &limite_10).is_ok());
        let texte = format!("{}0{}", "[".repeat(11), "]".repeat(11));
        assert!(matches!(
            analyser_json(&texte, &limite_10),
            Err(ErreurDonnees::ProfondeurExcessive { limite: 10 })
        ));
    }

    #[test]
    fn chaines_utf8_substitutions_et_doublons() {
        // RFC 8259 §7 : caractères UTF-8 et paires de substitution.
        // exigence: BRIEF-TEST-1
        let value = AnalyseurJson::parse("[\"😀\", \"\\ud83d\\ude00\"]".as_bytes(), 256)
            .unwrap_or(JsonValeur::Null);
        assert_eq!(
            value,
            JsonValeur::Array(vec![
                JsonValeur::String("😀".to_owned()),
                JsonValeur::String("😀".to_owned())
            ])
        );
        assert!(AnalyseurJson::parse(br#""\ud800""#, 256).is_err());
        assert!(AnalyseurJson::parse(br#""\udc00""#, 256).is_err());
        assert!(matches!(
            AnalyseurJson::parse(br#"{"a":1,"a":2}"#, 256),
            Err(super::ParseJsonError::Doublon(_, _))
        ));
        let controls = AnalyseurJson::parse(br#""\"\\\/\b\f\n\r\t\u0061""#, 256)
            .expect("échappements JSON simples et Unicode BMP");
        assert_eq!(
            controls,
            JsonValeur::String("\"\\/\u{8}\u{c}\n\r\ta".to_owned())
        );
        for invalid in [b"\"\xff\"".as_slice(), b"\"a\xff\\n\"", b"\"\\u12"] {
            assert!(AnalyseurJson::parse(invalid, 256).is_err());
        }
        assert!(AnalyseurJson::parse(b"1\xff", 256).is_err());
    }

    #[test]
    fn analyseur_conserve_ordre_objets_et_nombres_lexicaux() {
        // WP410 : l'ordre du document doit parvenir aux éléments ignorés et opérations.
        // exigence: BRIEF-TEST-1
        let value = AnalyseurJson::parse(br#"{"z":18446744073709551615,"a":1.2300}"#, 256)
            .unwrap_or(JsonValeur::Null);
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
    fn analyseur_refuse_syntaxes_json_invalides() {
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
            assert!(AnalyseurJson::parse(invalid, 256).is_err());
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
            assert!(AnalyseurJson::parse(invalid, 256).is_err(), "{invalid:?}");
        }
    }

    #[test]
    fn objets_json_petits_indexes_et_mutations_sont_coherents() {
        let mut small = JsonObjet::default();
        small.push("a".to_owned(), JsonValeur::Bool(true));
        assert!(small.contains_key("a"));
        assert!(!small.contains_key("b"));
        assert_eq!(small.remove("absent"), None);
        small.insert("a".to_owned(), JsonValeur::Null);
        assert_eq!(small.get("a"), Some(&JsonValeur::Null));
        assert_eq!(small.remove("a"), Some(JsonValeur::Null));

        let entries = (0..10)
            .map(|i| {
                (
                    format!("k{i}"),
                    JsonValeur::Number(Cow::Owned(i.to_string())),
                )
            })
            .collect();
        let mut indexed = JsonObjet::from_entries(entries);
        assert_eq!(
            indexed.get("k9"),
            Some(&JsonValeur::Number(Cow::Owned("9".to_owned())))
        );
        indexed.insert("k9".to_owned(), JsonValeur::Bool(false));
        assert_eq!(indexed.get("k9"), Some(&JsonValeur::Bool(false)));
        assert!(indexed.remove("k4").is_some());
        assert_eq!(indexed.get("k9"), Some(&JsonValeur::Bool(false)));
        assert_eq!(indexed.len(), 9);
        assert!(!indexed.is_empty());
        assert_eq!(indexed.keys().count(), 9);
        assert!(indexed.iter().count() == 9);
        assert_eq!(indexed.into_iter().count(), 9);

        let mut value = JsonValeur::Object(JsonObjet::default());
        assert!(value.as_object_mut().is_some());
        assert!(JsonValeur::Array(vec![]).as_array().is_some());
        assert!(JsonValeur::Bool(false).as_object_mut().is_none());
        assert_eq!(JsonValeur::Bool(true).as_bool(), Some(true));
        assert!(JsonValeur::Null.is_null());
        assert!(!JsonValeur::Bool(false).is_object());
        assert_eq!(
            JsonValeur::Array(vec![JsonValeur::Null]).to_string(),
            "[null]"
        );
        assert_eq!(JsonValeur::Bool(false).to_string(), "false");
        assert_eq!(JsonValeur::Number(Cow::Borrowed("1.2")).to_string(), "1.2");
        assert_eq!(
            JsonValeur::String("texte".to_owned()).to_string(),
            "\"texte\""
        );
    }

    #[test]
    fn ordres_ignores_et_enfants_operation_suivent_le_document() {
        // WP410 : ordre exact du document conservé dans les sorties détaillées.
        // exigence: BRIEF-TEST-1
        let schema = schema_ordre();
        let options = OptionsDecodageJson {
            inconnus: Inconnus::Ignorer,
            ..OptionsDecodageJson::default()
        };
        let (_, ignored) = decoder_json_detaille(
            &schema,
            br#"{"ordre:root":{"inconnu-z":1,"@":{},"@@echappe":2,"inconnu-a":2,"ok":1}}"#,
            &ContexteDecodageJson::Donnees,
            &options,
        )
        .unwrap_or_else(|e| panic!("document d'ordre invalide: {e}"));
        assert_eq!(
            ignored.iter().map(|x| x.nom.as_str()).collect::<Vec<_>>(),
            vec!["inconnu-z", "", "@echappe", "inconnu-a"]
        );

        let path = CheminDonnees::analyser("/ordre:op")
            .unwrap_or_else(|e| panic!("chemin d'opération invalide: {e}"));
        let operation = decoder_operation_json(
            &schema,
            br#"{"ordre:input":{"inconnu":"x","first":"a","deep":{"inner":{"value":"d"}},"second":"b"}}"#,
            &ContexteDecodageJson::EntreeOperation(path),
            &options,
        )
        .unwrap_or_else(|e| panic!("entrée d'opération invalide: {e}"));
        let noms = operation
            .noeuds
            .iter()
            .map(|n| {
                schema
                    .noeud_par_id(super::operation_node_id(n))
                    .map(|s| s.nom().to_owned())
                    .unwrap_or_default()
            })
            .collect::<Vec<_>>();
        assert_eq!(operation.sens, SensOperation::Entree);
        assert_eq!(noms, vec!["first", "deep", "second"]);
        let encoded = encoder_operation_json(
            &operation,
            &super::OptionsEncodageJson {
                indentation: Some(2),
                ..super::OptionsEncodageJson::default()
            },
        )
        .unwrap_or_else(|e| panic!("encodage d'opération invalide: {e}"));
        assert_eq!(
            encoded,
            "{\n  \"ordre:input\": {\n    \"first\": \"a\",\n    \"deep\": {\n      \"inner\": {\n        \"value\": \"d\"\n      }\n    },\n    \"second\": \"b\"\n  }\n}"
        );
    }

    #[test]
    fn profondeur_hostile_est_refusee_avant_de_remplir_la_pile() {
        // un million de tableaux ouvrants n'entraîne pas de débordement.
        // exigence: BRIEF-TEST-7
        let texte = "[".repeat(1_000_000);
        assert!(matches!(
            AnalyseurJson::parse(texte.as_bytes(), 256),
            Err(super::ParseJsonError::Profondeur)
        ));
    }

    #[test]
    fn positions_json_malformees_sont_ligne_colonne_exactes() {
        let error = json_err(b"{\"a\":1,\n\"b\":}", 12, "syntaxe".to_owned());
        assert!(matches!(
            error,
            ErreurDonnees::JsonMalForme {
                ligne: 2,
                colonne: 5,
                ..
            }
        ));
    }

    #[test]
    fn json_string_echappe_les_controles() {
        assert_eq!(json_string("a\n\"é"), r#""a\n\"é""#);
    }

    #[test]
    fn doublons_orthographiques_dans_conteneurs_listes_et_operations() {
        let schema = schema_ordre();
        for json in [
            br#"{"ordre:root":{"ok":1,"ordre:ok":2}}"#.as_slice(),
            br#"{"ordre:root":{"items":[{"k":1,"descr":"x","ordre:descr":"y"}]}}"#,
            br#"{"ordre:root":{"items":[{"k":1,"ll":["a"],"ordre:ll":["b"]}]}}"#,
        ] {
            assert!(matches!(
                decoder_json_detaille(
                    &schema,
                    json,
                    &ContexteDecodageJson::Donnees,
                    &OptionsDecodageJson::default()
                ),
                Err(ErreurDonnees::ElementDuplique { .. })
            ));
        }
        let path = CheminDonnees::analyser("/ordre:op").expect("chemin d'opération valide");
        for json in [
            br#"{"ordre:input":{"deep":{"inner":{"value":"a","ordre:value":"b"}}}}"#.as_slice(),
            br#"{"ordre:input":{"deep":{"inner":{"entry":[{"id":"a","descr":"x","ordre:descr":"y"}]}}}}"#,
            br#"{"ordre:input":{"deep":{"inner":{"entry":[{"id":"a"},{"id":"a"}]}}}}"#,
        ] {
            assert!(matches!(
                decoder_operation_json(&schema, json, &ContexteDecodageJson::EntreeOperation(path.clone()), &OptionsDecodageJson::default()),
                Err(ErreurDonnees::ElementDuplique { .. })
            ));
        }
    }

    #[test]
    fn operations_regroupent_recursivement_et_indentent_les_tableaux() {
        let schema = schema_ordre();
        let path = CheminDonnees::analyser("/ordre:op").expect("chemin d'opération valide");
        let tree = decoder_operation_json(
            &schema,
            br#"{"ordre:input":{"deep":{"inner":{"entry":[{"id":"a","descr":"A"},{"id":"b","descr":"B"}]}}}}"#,
            &ContexteDecodageJson::EntreeOperation(path),
            &OptionsDecodageJson::default(),
        ).expect("tableau de liste imbriquée valide");
        let text = encoder_operation_json(
            &tree,
            &OptionsEncodageJson {
                indentation: Some(2),
                ..OptionsEncodageJson::default()
            },
        )
        .expect("encodage d'opération");
        assert!(text.contains("\"entry\": [\n"));
        assert_eq!(text.matches("\"id\":").count(), 2);
        let reparsed = decoder_operation_json(
            &schema,
            text.as_bytes(),
            &ContexteDecodageJson::EntreeOperation(tree.operation.clone()),
            &OptionsDecodageJson::default(),
        )
        .expect("sortie réanalysable");
        assert_eq!(reparsed.noeuds, tree.noeuds);
    }

    #[test]
    fn erreurs_operation_et_options_ignorer_couvrent_les_formes_invalides() {
        let schema = schema_ordre();
        let op = CheminDonnees::analyser("/ordre:op").expect("chemin rpc");
        let root = CheminDonnees::analyser("/ordre:root").expect("chemin conteneur");
        let opts = OptionsDecodageJson::default();
        for (body, context) in [
            (
                br#"[]"#.as_slice(),
                ContexteDecodageJson::EntreeOperation(op.clone()),
            ),
            (br#"{}"#, ContexteDecodageJson::EntreeOperation(op.clone())),
            (
                br#"{"ordre:input":1}"#,
                ContexteDecodageJson::EntreeOperation(op.clone()),
            ),
            (
                br#"{"ordre:output":{}}"#,
                ContexteDecodageJson::EntreeOperation(op.clone()),
            ),
            (
                br#"{"ordre:input":{}}"#,
                ContexteDecodageJson::EntreeOperation(root.clone()),
            ),
            (
                br#"{"ordre:input":{"@meta":1}}"#,
                ContexteDecodageJson::EntreeOperation(op.clone()),
            ),
            (
                br#"{"ordre:input":{"unknown":1}}"#,
                ContexteDecodageJson::EntreeOperation(op.clone()),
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
                &ContexteDecodageJson::EntreeOperation(op.clone()),
                &OptionsDecodageJson {
                    inconnus: Inconnus::Ignorer,
                    ..opts
                }
            )
            .is_ok()
        );
        assert!(
            decoder_operation_json(
                &schema,
                br#"{"ordre:input":{"first":"a","ordre:first":"b"}}"#,
                &ContexteDecodageJson::EntreeOperation(op.clone()),
                &opts
            )
            .is_err()
        );
        assert!(
            decoder_operation_json(
                &schema,
                br#"{"ordre:input":{"deep":{"inner":{"entry":[{}]}}}}"#,
                &ContexteDecodageJson::EntreeOperation(op.clone()),
                &opts
            )
            .is_err()
        );
        assert!(
            decoder_operation_json(
                &schema,
                br#"{"ordre:input":{"deep":{"inner":{"entry":[{"id":"a","id":"a"}]}}}}"#,
                &ContexteDecodageJson::EntreeOperation(op.clone()),
                &opts
            )
            .is_err()
        );
        assert!(decoder_operation_json(&schema, br#"{"ordre:input":{"deep":{"inner":{"entry":[{"id":"a","descr":"x","ordre:descr":"y"}]}}}}"#,
            &ContexteDecodageJson::EntreeOperation(op.clone()), &opts).is_err());
        assert!(
            decoder_operation_json(
                &schema,
                br#"{"ordre:input":{"deep":{"inner":{"entry":[{"id":"a","x":1}]}}}}"#,
                &ContexteDecodageJson::EntreeOperation(op.clone()),
                &opts
            )
            .is_err()
        );
        let output = CheminDonnees::analyser("/ordre:op").expect("chemin rpc sortie");
        assert!(
            decoder_operation_json(
                &schema,
                br#"{"ordre:output":{}}"#,
                &ContexteDecodageJson::SortieOperation(output),
                &opts
            )
            .is_err()
        );
        assert!(
            decoder_operation_json(&schema, br#"{}"#, &ContexteDecodageJson::Donnees, &opts)
                .is_err()
        );
    }

    #[test]
    fn encodage_cible_et_racine_couvrent_reduction_et_enveloppe() {
        let schema = schema_ordre();
        let (tree, _) = decoder_json_detaille(
            &schema,
            br#"{"ordre:root":{"ok":2},"ordre:defaulted":"custom"}"#,
            &ContexteDecodageJson::Donnees,
            &OptionsDecodageJson::default(),
        )
        .expect("arbre racine");
        let missing = CheminDonnees::analyser("/ordre:unknown").expect("chemin absent");
        assert!(encoder_json_cible(&tree, &missing, &OptionsEncodageJson::default()).is_err());
        let reduced = encoder_json(
            &tree,
            &OptionsEncodageJson {
                mode_defauts: ModeDefauts::Reduire,
                enveloppe: Some(super::EnveloppeJson::Data),
                ..OptionsEncodageJson::default()
            },
        );
        assert!(reduced.starts_with("{\"ietf-restconf:data\":"));
        assert!(reduced.contains("\"ordre:root\""));
    }

    #[test]
    fn inconnus_ignores_et_metadonnees_invalides_sont_signales() {
        let schema = schema_ordre();
        let options = OptionsDecodageJson {
            inconnus: Inconnus::Ignorer,
            metadonnee_defaut: true,
            ..OptionsDecodageJson::default()
        };
        let (_, ignored) = decoder_json_detaille(
            &schema,
            br#"{"@ghost":1,"@@escaped":2,"other:unknown":3,"ordre:unknown":4}"#,
            &ContexteDecodageJson::Donnees,
            &options,
        )
        .expect("membres inconnus ignorés");
        assert_eq!(ignored.len(), 4);
        assert_eq!(
            ignored.iter().map(|x| x.est_attribut).collect::<Vec<_>>(),
            vec![true, false, false, false]
        );
        assert!(
            decoder_json_detaille(
                &schema,
                br#"{"@ordre:missing":{}}"#,
                &ContexteDecodageJson::Donnees,
                &options,
            )
            .is_ok()
        );
        assert!(
            decoder_json_detaille(
                &schema,
                br#"{"@ordre:root":{},"ordre:root":{}}"#,
                &ContexteDecodageJson::Donnees,
                &options,
            )
            .is_err()
        );
        assert!(
            decoder_json_detaille(
                &schema,
                br#"{"ietf-restconf:data":{},"ordre:root":{}}"#,
                &ContexteDecodageJson::Donnees,
                &options,
            )
            .is_err()
        );
    }

    #[test]
    fn metadonnees_defaut_sur_entree_leaf_list_et_racines() {
        let schema = schema_ordre();
        let options = OptionsDecodageJson {
            metadonnee_defaut: true,
            ..OptionsDecodageJson::default()
        };
        let input = br#"{"@ordre:defaulted":{"ietf-netconf-with-defaults:default":true},"ordre:defaulted":"x","@ordre:root-tags":[null],"ordre:root-tags":["tag"],"ordre:root":{"items":[{"k":1,"@ll":[null,{"ietf-netconf-with-defaults:default":true}],"ll":["a","b"]}]}}"#;
        let (tree, _) =
            decoder_json_detaille(&schema, input, &ContexteDecodageJson::Donnees, &options)
                .expect("métadonnées RFC 7952");
        let output = encoder_json(
            &tree,
            &OptionsEncodageJson {
                mode_defauts: ModeDefauts::RapporterToutMarque,
                ..OptionsEncodageJson::default()
            },
        );
        assert!(output.contains("\"@ordre:defaulted\""));
        assert!(output.contains("\"@ll\":[null,{\"ietf-netconf-with-defaults:default\":true}]"));
        assert!(output.contains("\"ll\":[\"a\",\"b\"]"));

        let missing = br#"{"@ordre:defaulted":{"ietf-netconf-with-defaults:default":true}}"#;
        assert!(matches!(
            decoder_json_detaille(&schema, missing, &ContexteDecodageJson::Donnees, &options),
            Err(ErreurDonnees::CheminInconnu { .. })
        ));
        let duplicate_meta = br#"{"@defaulted":{},"@ordre:defaulted":{},"ordre:defaulted":"x"}"#;
        assert!(matches!(
            decoder_json_detaille(
                &schema,
                duplicate_meta,
                &ContexteDecodageJson::Donnees,
                &options
            ),
            Err(ErreurDonnees::ElementDuplique { .. })
        ));
        let duplicate_in_entry =
            br#"{"ordre:root":{"items":[{"k":1,"descr":"x","@descr":{},"@ordre:descr":{}}]}}"#;
        assert!(matches!(
            decoder_json_detaille(
                &schema,
                duplicate_in_entry,
                &ContexteDecodageJson::Donnees,
                &options
            ),
            Err(ErreurDonnees::ElementDuplique { .. })
        ));
    }

    #[test]
    fn chemin_canonise_les_cles_et_refuse_une_cle_manquante() {
        let schema = schema_ordre();
        let path = CheminDonnees::analyser("/ordre:root/items[k='01']").expect("chemin numérique");
        let body = br#"{"ordre:items":[{"k":1,"descr":"x"}]}"#;
        let canonical_result = decoder_json_detaille(
            &schema,
            body,
            &ContexteDecodageJson::Ressource(path.clone()),
            &OptionsDecodageJson::default(),
        );
        assert!(canonical_result.is_ok(), "{canonical_result:?}");
        let missing = br#"{"ordre:items":[{"descr":"x"}]}"#;
        assert!(matches!(
            decoder_json_detaille(
                &schema,
                missing,
                &ContexteDecodageJson::Ressource(path),
                &OptionsDecodageJson::default()
            ),
            Err(ErreurDonnees::ClesManquantes { .. })
        ));
    }

    #[test]
    fn contextes_ressource_enfant_et_predicat_leaf_list() {
        let schema = schema_ordre();
        let options = OptionsDecodageJson::default();
        let root = CheminDonnees::analyser("/ordre:root").expect("chemin racine");
        let full = br#"{"ordre:root":{"ok":2}}"#;
        assert!(
            decoder_json_detaille(
                &schema,
                full,
                &ContexteDecodageJson::Ressource(root.clone()),
                &options
            )
            .is_ok()
        );
        let child = br#"{"ordre:ok":2}"#;
        assert!(
            decoder_json_detaille(
                &schema,
                child,
                &ContexteDecodageJson::Enfant(root.clone()),
                &options
            )
            .is_ok()
        );
        let child_list = br#"{"ordre:items":[{"k":1,"descr":"x"}]}"#;
        assert!(
            decoder_json_detaille(
                &schema,
                child_list,
                &ContexteDecodageJson::Enfant(root.clone()),
                &options
            )
            .is_ok()
        );

        let target = CheminDonnees::analyser("/ordre:root-tags[.='tag']").expect("cible leaf-list");
        assert!(
            decoder_json_detaille(
                &schema,
                br#"{"ordre:root-tags":["tag"]}"#,
                &ContexteDecodageJson::Ressource(target.clone()),
                &options
            )
            .is_ok()
        );
        assert!(matches!(
            decoder_json_detaille(
                &schema,
                br#"{"ordre:root-tags":["other"]}"#,
                &ContexteDecodageJson::Ressource(target),
                &options
            ),
            Err(ErreurDonnees::ValeurInvalide { .. })
        ));

        assert!(matches!(
            decoder_json_detaille(
                &schema,
                br#"{"ordre:root":{"ok":1},"ordre:defaulted":"x"}"#,
                &ContexteDecodageJson::Ressource(root.clone()),
                &options
            ),
            Err(ErreurDonnees::GenreIncompatible { .. })
        ));
        assert!(matches!(
            decoder_json_detaille(
                &schema,
                br#"{"ordre:defaulted":"x"}"#,
                &ContexteDecodageJson::Ressource(root),
                &options
            ),
            Err(ErreurDonnees::CheminInconnu { .. })
        ));
        let empty = CheminDonnees::racine();
        assert!(matches!(
            decoder_json_detaille(
                &schema,
                br#"{"ordre:root":{}}"#,
                &ContexteDecodageJson::Ressource(empty),
                &options
            ),
            Err(ErreurDonnees::GenreIncompatible { .. })
        ));
    }

    #[test]
    fn erreurs_racine_depth_limite_valeur_et_genre_sont_uniformes() {
        let schema = schema_ordre();
        let bytes = b"\n [1]";
        let data_error = decoder_json_detaille(
            &schema,
            bytes,
            &ContexteDecodageJson::Donnees,
            &OptionsDecodageJson::default(),
        )
        .expect_err("objet racine exigé");
        let path = CheminDonnees::analyser("/ordre:op").expect("chemin d'opération");
        let op_error = decoder_operation_json(
            &schema,
            bytes,
            &ContexteDecodageJson::EntreeOperation(path),
            &OptionsDecodageJson::default(),
        )
        .expect_err("objet racine exigé");
        assert_eq!(data_error, op_error);
        assert!(matches!(
            data_error,
            ErreurDonnees::JsonMalForme {
                ligne: 2,
                colonne: 2,
                ..
            }
        ));

        let deep = format!("{}0{}", "[".repeat(257), "]".repeat(257));
        let options = OptionsDecodageJson {
            profondeur_max: 4096,
            ..OptionsDecodageJson::default()
        };
        assert!(matches!(
            analyser_json(&deep, &options),
            Err(ErreurDonnees::ProfondeurExcessive { limite: 256 })
        ));
        let limite_octets = 16 * 1024 * 1024;
        let mut huge = String::with_capacity(limite_octets);
        huge.push_str("{\"devices\":[");
        for index in 0..200_000_u32 {
            let separator = if index == 0 { "" } else { "," };
            let avant_entree = huge.len();
            write!(
                huge,
                "{separator}{{\"name\":\"edge-router-{index:06}\",\"management\":\"2001:db8::{index:x}\",\"description\":\"uplink-port-{index:06}-site-paris\"}}"
            )
            .expect("écriture dans la chaîne de test");
            if huge.len().saturating_add(2) > limite_octets {
                huge.truncate(avant_entree);
                break;
            }
        }
        huge.push_str("]}");
        huge.extend(std::iter::repeat_n(' ', limite_octets - huge.len()));
        assert_eq!(huge.len(), limite_octets);
        let debut = std::time::Instant::now();
        let resultat = analyser_json(&huge, &OptionsDecodageJson::default());
        println!("analyse JSON réaliste de 16 Mio: {:?}", debut.elapsed());
        assert!(resultat.is_ok());
        let trop_de_valeurs = format!("[{}0]", "0,".repeat(1_000_000));
        assert!(matches!(
            AnalyseurJson::parse(trop_de_valeurs.as_bytes(), 256),
            Err(super::ParseJsonError::TropDeValeurs)
        ));
        let long = format!(
            "{{\"ordre:root\":{{\"flag\":{}}}}}",
            json_string(&"x".repeat(200))
        );
        let error = decoder_json_detaille(
            &schema,
            long.as_bytes(),
            &ContexteDecodageJson::Donnees,
            &OptionsDecodageJson::default(),
        )
        .expect_err("type invalide");
        if let ErreurDonnees::ValeurInvalide { valeur, .. } = error {
            assert!(valeur.chars().count() <= 101);
        } else {
            panic!("erreur de valeur attendue: {error}");
        }
        let array_leaf = br#"{"ordre:root":{"ok":[]}}"#;
        assert!(matches!(
            decoder_json_detaille(
                &schema,
                array_leaf,
                &ContexteDecodageJson::Donnees,
                &OptionsDecodageJson::default()
            ),
            Err(ErreurDonnees::GenreIncompatible { .. })
        ));
    }

    #[test]
    fn cible_applique_defauts_indentation_et_ignorer_metadonnees_inconnues() {
        let schema = schema_ordre();
        let empty = decoder_json_detaille(
            &schema,
            br#"{"ordre:root":{}}"#,
            &ContexteDecodageJson::Donnees,
            &OptionsDecodageJson::default(),
        )
        .expect("conteneur vide")
        .0;
        let path = CheminDonnees::analyser("/ordre:defaulted").expect("chemin cible");
        let options = OptionsEncodageJson {
            mode_defauts: ModeDefauts::RapporterTout,
            indentation: Some(2),
            ..OptionsEncodageJson::default()
        };
        let rendered =
            encoder_json_cible(&empty, &path, &options).expect("cible avec valeur par défaut");
        assert!(rendered.starts_with("{\n  \"ordre:defaulted\": \"x\"\n}"));
        let ignore = OptionsDecodageJson {
            inconnus: Inconnus::Ignorer,
            metadonnee_defaut: true,
            ..OptionsDecodageJson::default()
        };
        let (_, ignored) = decoder_json_detaille(
            &schema,
            br#"{"ordre:root":{"@unknown":{},"ok":1}}"#,
            &ContexteDecodageJson::Donnees,
            &ignore,
        )
        .expect("métadonnée inconnue ignorée");
        assert_eq!(ignored.len(), 1);
        assert!(ignored[0].est_attribut);
    }

    #[test]
    fn union_valide_les_membres_dans_l_ordre_et_selon_la_forme_json() {
        let schema = schema_ordre();
        let options = OptionsDecodageJson::default();
        let bool_json = br#"{"ordre:root":{"choice":true}}"#;
        let (tree, _) =
            decoder_json_detaille(&schema, bool_json, &ContexteDecodageJson::Donnees, &options)
                .expect("booléen d'union");
        let bool_path = CheminDonnees::analyser("/ordre:root/choice").expect("chemin choice");
        assert_eq!(
            tree.obtenir(&bool_path).and_then(|v| v.valeur()).cloned(),
            Some(crate::valeur::Valeur::Booleen(true))
        );

        let string_json = br#"{"ordre:root":{"choice":"abc"}}"#;
        let (tree, _) = decoder_json_detaille(
            &schema,
            string_json,
            &ContexteDecodageJson::Donnees,
            &options,
        )
        .expect("membre string valide");
        assert_eq!(
            tree.obtenir(&bool_path).and_then(|v| v.valeur()).cloned(),
            Some(crate::valeur::Valeur::Chaine("abc".to_owned()))
        );
        let numeric_union_path =
            CheminDonnees::analyser("/ordre:root/numeric-choice").expect("chemin numeric-choice");
        for (document, attendu) in [
            (
                br#"{"ordre:root":{"numeric-choice":42}}"#.as_slice(),
                crate::valeur::Valeur::Uint8(42),
            ),
            (
                br#"{"ordre:root":{"numeric-choice":"abc"}}"#.as_slice(),
                crate::valeur::Valeur::Chaine("abc".to_owned()),
            ),
        ] {
            let (tree, _) =
                decoder_json_detaille(&schema, document, &ContexteDecodageJson::Donnees, &options)
                    .expect("forme JSON choisit le membre correspondant de l'union");
            assert_eq!(
                tree.obtenir(&numeric_union_path)
                    .and_then(|node| node.valeur())
                    .cloned(),
                Some(attendu)
            );
        }
        let bad_string = br#"{"ordre:root":{"choice":"A1"}}"#;
        assert!(matches!(
            decoder_json_detaille(
                &schema,
                bad_string,
                &ContexteDecodageJson::Donnees,
                &options
            ),
            Err(ErreurDonnees::ValeurInvalide { .. })
        ));

        let decimal = br#"{"ordre:root":{"decimal-choice":"1.25"}}"#;
        let (_, _) =
            decoder_json_detaille(&schema, decimal, &ContexteDecodageJson::Donnees, &options)
                .expect("decimal64 en chaîne");
        let numeric_decimal = br#"{"ordre:root":{"decimal-choice":1.25}}"#;
        assert!(matches!(
            decoder_json_detaille(
                &schema,
                numeric_decimal,
                &ContexteDecodageJson::Donnees,
                &options
            ),
            Err(ErreurDonnees::ValeurInvalide { .. })
        ));
    }

    #[test]
    fn operations_json_tronquees_sont_des_erreurs_de_syntaxe() {
        let schema = schema_ordre();
        let operation = CheminDonnees::analyser("/ordre:op").expect("chemin de RPC valide");
        for corps in [
            b"[".as_slice(),
            b"{".as_slice(),
            b"{\"a\":".as_slice(),
            b"[1,".as_slice(),
        ] {
            assert!(matches!(
                decoder_operation_json(
                    &schema,
                    corps,
                    &ContexteDecodageJson::EntreeOperation(operation.clone()),
                    &OptionsDecodageJson::default(),
                ),
                Err(ErreurDonnees::JsonMalForme { .. })
            ));
        }
    }

    #[test]
    fn operation_json_au_dela_de_la_limite_de_taille_est_refusee() {
        let schema = schema_ordre();
        let operation = CheminDonnees::analyser("/ordre:op").expect("chemin de RPC valide");
        let options = OptionsDecodageJson {
            taille_max: 2,
            ..OptionsDecodageJson::default()
        };
        assert!(matches!(
            decoder_operation_json(
                &schema,
                b"{} ",
                &ContexteDecodageJson::EntreeOperation(operation),
                &options,
            ),
            Err(ErreurDonnees::TailleExcessive { limite: 2 })
        ));
    }
}
