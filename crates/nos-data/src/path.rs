//! Chemins d'instance dans l'arbre de données (contrat de WP102).
//!
//! Un [`DataPath`] désigne une **instance** (un nœud précis de l'arbre) : une suite d'[`Step`]s
//! depuis la racine, avec les valeurs des clés des listes (RFC 7950 §9.13).
//!
//! # Forme texte
//!
//! `/module:node/list[key='v']/leaf`
//!
//! - les préfixes sont des **noms de modules** (pas des préfixes XML) ;
//! - le premier pas porte toujours son module ; les suivants ne le portent que si le module change ;
//! - un pas sans préfixe hérite du module du pas précédent ;
//! - une liste avec plusieurs clés : `[k1='a'][k2='b']`, dans l'ordre de `key` ;
//! - une entrée de liste de feuilles : `[.='v']` ;
//! - la valeur est entre apostrophes ; si elle contient une apostrophe, entre guillemets avec `\\`
//!   et `\"` comme seules échappes obligatoires (en entrée, `\n` et `\t` sont aussi acceptés) ;
//! - en entrée, des espaces ASCII sont tolérés autour de `=` et à l'intérieur des crochets ; la
//!   sortie n'en contient jamais ;
//! - la racine s'écrit `/`.
//!
//! # Forme normalisée
//!
//! Tout chemin **produit** par la bibliothèque (`NodeView::path`, `Change::path`,
//! `browse`, résultat de [`DataPath::resolve`]) est normalisé : chaque pas a
//! `module: Some(..)`, les clés d'une liste sont dans l'ordre de `key`, leurs valeurs sont en forme
//! canonique. `Eq`, `Hash` et `Ord` comparent des chemins tels quels : deux chemins équivalents mais
//! non normalisés sont différents.

use std::fmt;
use std::str::FromStr;

use nos_yang::context::YangContext;
use nos_yang::schema::{NodeKind, NodeSchema};

use crate::errors::DataError;
use crate::value::DataValue;

/// Prédicat d'un pas de chemin.
///
/// L'ordre `Ord` est celui de la déclaration (`NoneValue` < `Keys` < `DataValue`), puis celui du contenu :
/// pour `Keys`, les couples sont comparés dans l'ordre du vecteur (donc dans l'ordre de `key`), chaque
/// couple par nom puis par valeur **textuelle**.
///
/// ```
/// use nos_data::path::Predicate;
///
/// let p = Predicate::Keys(vec![("id".to_owned(), "1".to_owned())]);
/// assert!(Predicate::NoneValue < p);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Predicate {
    /// Pas sans prédicat (conteneur, feuille).
    NoneValue,
    /// Entrée de liste : couples `(name de current clusteré, value canonical_form)`, dans l'ordre de `key`.
    Keys(Vec<(String, String)>),
    /// Entrée de liste de feuilles : valeur canonique (`[.='v']`).
    DataValue(String),
}

/// Un pas d'un chemin.
///
/// L'ordre `Ord` compare `module` (`None` avant `Some`), puis `name`, puis `predicate`.
///
/// ```
/// use nos_data::path::{Step, Predicate};
///
/// let e = Step::new_value(Some("ex-reseau"), "interface", Predicate::Keys(vec![("nom".to_owned(), "eth0".to_owned())]));
/// assert_eq!(e.name, "interface");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Step {
    /// Nom du module qui définit le nœud ; `None` seulement dans un chemin non normalisé construit
    /// à la main (`resolve` le renseigne).
    pub module: Option<String>,
    /// Nom local du nœud.
    pub name: String,
    /// Prédicat du pas.
    pub predicate: Predicate,
}

impl Step {
    /// Construit un pas.
    ///
    /// ```
    /// use nos_data::path::{Step, Predicate};
    ///
    /// let e = Step::new_value(Some("m"), "n", Predicate::NoneValue);
    /// assert_eq!(e.module.as_deref(), Some("m"));
    /// ```
    pub fn new_value(module: Option<&str>, name: &str, predicate: Predicate) -> Step {
        Step {
            module: module.map(str::to_owned),
            name: name.to_owned(),
            predicate,
        }
    }

    /// Pas sans prédicat.
    ///
    /// ```
    /// use nos_data::path::{Step, Predicate};
    ///
    /// assert_eq!(Step::simple(Some("m"), "n").predicate, Predicate::NoneValue);
    /// ```
    pub fn simple(module: Option<&str>, name: &str) -> Step {
        Step::new_value(module, name, Predicate::NoneValue)
    }
}

/// Chemin d'instance : suite de pas depuis la racine. Le chemin vide est la racine (`/`).
///
/// `Eq + Hash + Ord` : ordre pas à pas (voir [`Step`]). Cet ordre est **textuel** sur les valeurs
/// de clés (`'10'` < `'9'`) ; il ne sert qu'à trier de façon déterministe (`touched_paths`,
/// rapports). L'ordre des entrées dans l'arbre, lui, est celui de `DataValue`.
///
/// ```no_run
/// use nos_data::path::DataPath;
/// # fn main() -> Result<(), nos_data::errors::DataError> {
/// let c = DataPath::parse("/ex-reseau:reseau/interface[name='eth0']/mtu")?;
/// assert_eq!(c.depth(), 3);
/// assert_eq!(c.to_string(), "/ex-reseau:reseau/interface[name='eth0']/mtu");
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DataPath {
    steps: Vec<Step>,
}

impl DataPath {
    /// Le chemin vide : la racine de l'arbre (ce n'est pas un nœud).
    ///
    /// ```
    /// use nos_data::path::DataPath;
    ///
    /// assert_eq!(DataPath::root().depth(), 0);
    /// ```
    pub fn root() -> DataPath {
        DataPath { steps: Vec::new() }
    }

    /// Construit un chemin à partir de pas, sans aucune vérification.
    ///
    /// ```
    /// use nos_data::path::{DataPath, Step};
    ///
    /// let c = DataPath::from_steps(vec![Step::simple(Some("m"), "n")]);
    /// assert_eq!(c.depth(), 1);
    /// ```
    pub fn from_steps(steps: Vec<Step>) -> DataPath {
        DataPath { steps }
    }

    /// Analyse la forme texte (voir la documentation du module). Ne connaît pas le schéma : aucune
    /// vérification des noms, des clés ni des valeurs.
    ///
    /// Le résultat a `module: Some(..)` à chaque pas (héritage du pas précédent) ; les prédicats
    /// sont gardés tels qu'écrits (ordre et valeurs non normalisés).
    ///
    /// Erreurs : `SyntaxPath` (texte vide, pas de `/` initial, premier pas sans préfixe de module,
    /// nom ou prédicat mal formé, guillemet non fermé, prédicat de position `[1]`, caractère après
    /// le dernier pas...).
    ///
    /// ```no_run
    /// use nos_data::path::DataPath;
    /// # fn main() -> Result<(), nos_data::errors::DataError> {
    /// let c = DataPath::parse("/ex-reseau:reseau/regle[id='1']")?;
    /// assert_eq!(c.steps()[1].module.as_deref(), Some("ex-reseau"));
    /// assert!(DataPath::parse("reseau").is_err());
    /// # Ok(()) }
    /// ```
    pub fn parse(text: &str) -> Result<DataPath, DataError> {
        let mut parser = Parser {
            text,
            bytes: text.as_bytes(),
            pos: 0,
        };
        parser.path().map(DataPath::from_steps)
    }

    /// Vérifie le chemin contre le schéma et rend sa **forme normalisée** avec le nœud de schéma du
    /// dernier pas (`NodeSchema` de la racine : erreur, la racine n'est pas un nœud).
    ///
    /// Règles : un pas sans module (`None`) prend le module du pas précédent (le premier : erreur
    /// `UnknownPath`) ; chaque nœud doit exister (`UnknownPath` avec le chemin jusqu'au pas
    /// fautif) ; `Choice` et `Case` sont transparents ; les nœuds qui ne sont pas des données
    /// (`anydata`, `anyxml`, `rpc`, `action`, `notification`, `input`, `output`) et les listes sans
    /// clé donnent `IncompatibleKind` ; une `List` exige **toutes** ses clés (RFC 7950 §9.13) :
    /// `MissingKeys` (prédicat absent ou incomplet), `InvalidPredicate` (nom inconnu, clé
    /// répétée, prédicat `DataValue`) ; une `LeavesList` exige `DataValue` (`MissingKeys` avec
    /// `["."]` si absent, `InvalidPredicate` pour `Keys`) ; conteneur et feuille n'acceptent pas de
    /// prédicat (`InvalidPredicate`). Les clés sont remises dans l'ordre de `key` ; leurs valeurs
    /// sont canonisées par `NodeSchema::canonize` (`InvalidValue`, `path` = chemin déjà
    /// normalisé du pas). Idempotent : `resolve` d'un chemin normalisé le rend inchangé.
    ///
    /// ```no_run
    /// use nos_data::path::DataPath;
    /// # fn exemple(ctx: &nos_yang::context::YangContext) -> Result<(), nos_data::errors::DataError> {
    /// let c = DataPath::parse("/ex-reseau:reseau/interface[name='eth0']/mtu")?;
    /// let (normalized, node) = c.resolve(ctx)?;
    /// assert_eq!(node.name(), "mtu");
    /// assert_eq!(normalized.steps()[2].module.as_deref(), Some("ex-reseau"));
    /// # Ok(()) }
    /// ```
    pub fn resolve<'c>(
        &self,
        context: &'c YangContext,
    ) -> Result<(DataPath, NodeSchema<'c>), DataError> {
        let step = resolve_from_context(&self.steps, context)?;
        match step.last() {
            Some(last) => Ok((
                DataPath::from_steps(step.iter().map(|p| p.step.clone()).collect()),
                last.node,
            )),
            None => Err(DataError::IncompatibleKind {
                path: DataPath::root(),
                reason: "la racine n'est pas un nœud".to_owned(),
            }),
        }
    }

    /// Les pas, de la racine vers le nœud.
    ///
    /// ```
    /// use nos_data::path::DataPath;
    ///
    /// assert!(DataPath::root().steps().is_empty());
    /// ```
    pub fn steps(&self) -> &[Step] {
        &self.steps
    }

    /// Nombre de pas.
    ///
    /// ```
    /// use nos_data::path::DataPath;
    ///
    /// assert_eq!(DataPath::root().depth(), 0);
    /// ```
    pub fn depth(&self) -> usize {
        self.steps.len()
    }

    /// `true` pour le chemin vide.
    ///
    /// ```
    /// use nos_data::path::DataPath;
    ///
    /// assert!(DataPath::root().is_root());
    /// ```
    pub fn is_root(&self) -> bool {
        self.steps.is_empty()
    }

    /// Le chemin sans son dernier pas ; `None` pour la racine. Le parent d'un chemin d'un pas est la
    /// racine.
    ///
    /// ```
    /// use nos_data::path::{DataPath, Step};
    ///
    /// let c = DataPath::root().join(Step::simple(Some("m"), "n"));
    /// assert_eq!(c.parent(), Some(DataPath::root()));
    /// assert_eq!(DataPath::root().parent(), None);
    /// ```
    pub fn parent(&self) -> Option<DataPath> {
        let (_, remains) = self.steps.split_last()?;
        Some(DataPath {
            steps: remains.to_vec(),
        })
    }

    /// Le chemin prolongé d'un pas (sans vérification).
    ///
    /// ```
    /// use nos_data::path::{DataPath, Step};
    ///
    /// let c = DataPath::root().join(Step::simple(Some("m"), "n"));
    /// assert_eq!(c.depth(), 1);
    /// ```
    pub fn join(&self, step: Step) -> DataPath {
        let mut steps = self.steps.clone();
        steps.push(step);
        DataPath { steps }
    }

    /// Dernier pas ; `None` pour la racine.
    ///
    /// ```
    /// use nos_data::path::DataPath;
    ///
    /// assert!(DataPath::root().last_step().is_none());
    /// ```
    pub fn last_step(&self) -> Option<&Step> {
        self.steps.last()
    }

    /// `true` si `self` est un préfixe de `other` au sens des pas (égal compris : un chemin est
    /// préfixe de lui-même ; la racine est préfixe de tout).
    ///
    /// ```
    /// use nos_data::path::{DataPath, Step};
    ///
    /// let a = DataPath::root().join(Step::simple(Some("m"), "a"));
    /// let b = a.join(Step::simple(None, "b"));
    /// assert!(a.is_prefix_of(&b));
    /// assert!(!b.is_prefix_of(&a));
    /// ```
    pub fn is_prefix_of(&self, other: &DataPath) -> bool {
        other.steps.starts_with(&self.steps)
    }
}

impl fmt::Display for DataPath {
    /// Forme texte du module : la racine s'écrit `/`. Le module n'est écrit qu'au premier pas et
    /// quand il change d'un pas à l'autre ; un pas dont `module` est `None` est écrit sans préfixe
    /// (l'aller-retour avec `parse` n'est garanti que pour les chemins normalisés). Les valeurs
    /// des prédicats sont entre apostrophes, ou entre guillemets (avec `\\` et `\"` échappés) si
    /// elles contiennent une apostrophe.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.steps.is_empty() {
            return f.write_str("/");
        }
        let mut current: Option<&str> = None;
        for step in &self.steps {
            f.write_str("/")?;
            if let Some(module) = step.module.as_deref()
                && current != Some(module)
            {
                write!(f, "{module}:")?;
                current = Some(module);
            }
            f.write_str(&step.name)?;
            write_predicate(f, &step.predicate)?;
        }
        Ok(())
    }
}

impl FromStr for DataPath {
    type Err = DataError;

    /// Identique à [`DataPath::parse`].
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        DataPath::parse(s)
    }
}

/// Écrit une valeur de prédicat : entre apostrophes, ou entre guillemets (`\\` et `\"` échappés) si
/// elle contient une apostrophe.
fn write_literal(output: &mut impl fmt::Write, value: &str) -> fmt::Result {
    if value.contains('\'') {
        output.write_char('"')?;
        for c in value.chars() {
            if c == '\\' || c == '"' {
                output.write_char('\\')?;
            }
            output.write_char(c)?;
        }
        output.write_char('"')
    } else {
        output.write_char('\'')?;
        output.write_str(value)?;
        output.write_char('\'')
    }
}

/// Écrit les crochets d'un prédicat (rien pour `NoneValue`).
fn write_predicate(output: &mut impl fmt::Write, predicate: &Predicate) -> fmt::Result {
    match predicate {
        Predicate::NoneValue => Ok(()),
        Predicate::DataValue(v) => {
            output.write_str("[.=")?;
            write_literal(output, v)?;
            output.write_char(']')
        }
        Predicate::Keys(keys) => {
            for (name, value) in keys {
                write!(output, "[{name}=")?;
                write_literal(output, value)?;
                output.write_char(']')?;
            }
            Ok(())
        }
    }
}

/// Forme texte d'un prédicat (`[k='v'][k2='v2']`, `[.='v']`, ou vide pour `NoneValue`), la même que
/// celle des chemins.
pub(crate) fn predicate_text(predicate: &Predicate) -> String {
    let mut text = String::new();
    // L'écriture dans une `String` n'échoue jamais.
    let _ = write_predicate(&mut text, predicate);
    text
}

fn is_identifier_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'_'
}

fn is_identifier_sequence(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.')
}

/// `true` si `text` est un identifiant YANG (`[A-Za-z_][A-Za-z0-9_.-]*`).
fn is_identifier(text: &str) -> bool {
    match text.as_bytes().split_first() {
        Some((first, sequence)) => {
            is_identifier_start(*first) && sequence.iter().all(|c| is_identifier_sequence(*c))
        }
        None => false,
    }
}

/// Analyseur de la forme texte (voir la documentation du module).
struct Parser<'t> {
    text: &'t str,
    bytes: &'t [u8],
    pos: usize,
}

impl<'t> Parser<'t> {
    fn error(&self, position: usize, reason: &str) -> DataError {
        DataError::SyntaxPath {
            text: self.text.to_owned(),
            position,
            reason: reason.to_owned(),
        }
    }

    fn current(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn slice(&self, start: usize, end: usize) -> &'t str {
        self.text.get(start..end).unwrap_or("")
    }

    fn skip_spaces(&mut self) {
        while self.current().is_some_and(|c| c.is_ascii_whitespace()) {
            self.pos += 1;
        }
    }

    fn wait(&mut self, expected: u8) -> Result<(), DataError> {
        if self.current() == Some(expected) {
            self.pos += 1;
            Ok(())
        } else {
            Err(self.error(self.pos, &format!("« {} » attendu", char::from(expected))))
        }
    }

    fn identifier(&mut self) -> Result<&'t str, DataError> {
        let start = self.pos;
        if !self.current().is_some_and(is_identifier_start) {
            return Err(self.error(start, "identifiant attendu"));
        }
        while self.current().is_some_and(is_identifier_sequence) {
            self.pos += 1;
        }
        Ok(self.slice(start, self.pos))
    }

    /// `/` seul (la racine) ou `/step/step...`.
    fn path(&mut self) -> Result<Vec<Step>, DataError> {
        if self.current() != Some(b'/') {
            return Err(self.error(0, "le chemin doit commencer par « / »"));
        }
        self.pos = 1;
        let mut steps = Vec::new();
        if self.pos == self.bytes.len() {
            return Ok(steps);
        }
        let mut current_module: Option<String> = None;
        loop {
            steps.push(self.step(&mut current_module)?);
            match self.current() {
                None => return Ok(steps),
                Some(b'/') => self.pos += 1,
                Some(_) => return Err(self.error(self.pos, "caractère inattendu après un pas")),
            }
        }
    }

    /// `[module:]name` suivi de zéro ou plusieurs prédicats.
    fn step(&mut self, current_module: &mut Option<String>) -> Result<Step, DataError> {
        let start = self.pos;
        let first = self.identifier()?;
        let (module, name) = if self.current() == Some(b':') {
            self.pos += 1;
            (Some(first), self.identifier()?)
        } else {
            (None, first)
        };
        let module = match module {
            Some(m) => {
                *current_module = Some(m.to_owned());
                m.to_owned()
            }
            None => match current_module {
                Some(m) => m.clone(),
                None => {
                    return Err(self.error(start, "le premier pas doit porter son module"));
                }
            },
        };
        let predicate = self.predicates()?;
        Ok(Step {
            module: Some(module),
            name: name.to_owned(),
            predicate,
        })
    }

    /// Suite de `[key='v']` (clés d'une liste) ou un seul `[.='v']` (liste de feuilles).
    fn predicates(&mut self) -> Result<Predicate, DataError> {
        let mut keys: Vec<(String, String)> = Vec::new();
        let mut value: Option<String> = None;
        while self.current() == Some(b'[') {
            let start = self.pos;
            self.pos += 1;
            self.skip_spaces();
            let key_name = if self.current() == Some(b'.') {
                self.pos += 1;
                None
            } else {
                Some(self.name_of_key()?)
            };
            self.skip_spaces();
            self.wait(b'=')?;
            self.skip_spaces();
            let literal = self.literal()?;
            self.skip_spaces();
            self.wait(b']')?;
            match key_name {
                None if value.is_none() && keys.is_empty() => value = Some(literal),
                Some(name) if value.is_none() => keys.push((name.to_owned(), literal)),
                _ => {
                    return Err(self.error(
                        start,
                        "prédicats incompatibles (« . » ne se combine ni avec une clé ni avec lui-même)",
                    ));
                }
            }
        }
        Ok(match value {
            Some(v) => Predicate::DataValue(v),
            None if keys.is_empty() => Predicate::NoneValue,
            None => Predicate::Keys(keys),
        })
    }

    /// Nom d'une clé, avec un préfixe de module facultatif (RFC 7950 §9.13), ignoré : les clés sont
    /// désignées par leur nom local.
    fn name_of_key(&mut self) -> Result<&'t str, DataError> {
        let first = self.identifier()?;
        if self.current() == Some(b':') {
            self.pos += 1;
            self.identifier()
        } else {
            Ok(first)
        }
    }

    /// Valeur entre apostrophes (sans échappement) ou entre guillemets (`\\`, `\"`, `\n`, `\t`).
    fn literal(&mut self) -> Result<String, DataError> {
        let start = self.pos + 1;
        match self.current() {
            Some(b'\'') => {
                let remains = self.text.get(start..).unwrap_or("");
                match remains.find('\'') {
                    Some(length) => {
                        self.pos = start + length + 1;
                        Ok(remains.get(..length).unwrap_or("").to_owned())
                    }
                    None => Err(self.error(self.bytes.len(), "apostrophe fermante manquante")),
                }
            }
            Some(b'"') => {
                let mut value = String::new();
                let mut characters = self.text.get(start..).unwrap_or("").char_indices();
                while let Some((i, c)) = characters.next() {
                    match c {
                        '"' => {
                            self.pos = start + i + 1;
                            return Ok(value);
                        }
                        '\\' => match characters.next() {
                            Some((_, '\\')) => value.push('\\'),
                            Some((_, '"')) => value.push('"'),
                            Some((_, 'n')) => value.push('\n'),
                            Some((_, 't')) => value.push('\t'),
                            Some((j, _)) => {
                                return Err(self.error(start + j, "échappement inconnu"));
                            }
                            None => break,
                        },
                        other => value.push(other),
                    }
                }
                Err(self.error(self.bytes.len(), "guillemet fermant manquant"))
            }
            _ => Err(self.error(
                self.pos,
                "valeur entre apostrophes ou entre guillemets attendue",
            )),
        }
    }
}

/// Un pas résolu contre le schéma : le nœud, le pas normalisé et les valeurs d'identification
/// (valeurs des clés dans l'ordre de `key` pour une entrée de liste, valeur de l'entrée pour une
/// liste de feuilles, vide sinon).
pub(crate) struct ResolvedStep<'c> {
    pub(crate) node: NodeSchema<'c>,
    pub(crate) step: Step,
    pub(crate) keys: Vec<DataValue>,
}

/// Résout les pas contre le schéma du contexte (le premier pas est cherché par `YangContext::node`).
pub(crate) fn resolve_from_context<'c>(
    steps: &[Step],
    context: &'c YangContext,
) -> Result<Vec<ResolvedStep<'c>>, DataError> {
    let root = |module: &str, name: &str| context.node(&format!("/{module}:{name}")).ok();
    resolve_steps(steps, &root)
}

/// Résout les pas ; `root` retrouve un nœud de premier niveau par (module, nom).
pub(crate) fn resolve_steps<'c>(
    steps: &[Step],
    root: &dyn Fn(&str, &str) -> Option<NodeSchema<'c>>,
) -> Result<Vec<ResolvedStep<'c>>, DataError> {
    let mut resolved_items: Vec<ResolvedStep<'c>> = Vec::with_capacity(steps.len());
    for step in steps {
        let parent = resolved_items.last().map(|p| p.node);
        let step = {
            let path_prefix = || {
                resolved_items
                    .iter()
                    .map(|p| p.step.clone())
                    .collect::<Vec<Step>>()
            };
            resolve_step(parent, step, root, &path_prefix)?
        };
        resolved_items.push(step);
    }
    Ok(resolved_items)
}

/// Chemin d'erreur : les pas déjà normalisés puis le pas fautif tel qu'écrit (module renseigné).
fn error_path(
    path_prefix: &dyn Fn() -> Vec<Step>,
    module: Option<&str>,
    step: &Step,
    predicate: Predicate,
) -> DataPath {
    let mut steps = path_prefix();
    steps.push(Step {
        module: module.map(str::to_owned),
        name: step.name.clone(),
        predicate,
    });
    DataPath::from_steps(steps)
}

/// Résout un pas sous `parent` (`None` : premier niveau). Ordre des contrôles : nœud, genre,
/// prédicat, valeurs (voir `DataPath::resolve`).
pub(crate) fn resolve_step<'c>(
    parent: Option<NodeSchema<'c>>,
    step: &Step,
    root: &dyn Fn(&str, &str) -> Option<NodeSchema<'c>>,
    path_prefix: &dyn Fn() -> Vec<Step>,
) -> Result<ResolvedStep<'c>, DataError> {
    let module = step
        .module
        .as_deref()
        .or_else(|| parent.map(|p| p.module()));
    let unknown = || DataError::UnknownPath {
        path: error_path(path_prefix, module, step, step.predicate.clone()),
    };
    let module = module.ok_or_else(unknown)?;
    if !is_identifier(module) || !is_identifier(&step.name) {
        return Err(unknown());
    }
    let node = match parent {
        Some(p) => p.child(Some(module), &step.name),
        None => root(module, &step.name),
    }
    .ok_or_else(unknown)?;
    let written = || error_path(path_prefix, Some(module), step, step.predicate.clone());
    let predicate_invalid = |reason: String| DataError::InvalidPredicate {
        path: written(),
        reason,
    };
    let (predicate, keys) = match node.kind() {
        NodeKind::Container { .. } | NodeKind::Leaf => {
            if step.predicate != Predicate::NoneValue {
                return Err(predicate_invalid(format!(
                    "« {} » n'accepte aucun prédicat",
                    step.name
                )));
            }
            (Predicate::NoneValue, Vec::new())
        }
        NodeKind::LeavesList => resolve_leaf_list(node, step, &written)?,
        NodeKind::List => resolve_list(node, step, module, path_prefix, &written)?,
        NodeKind::Choice | NodeKind::Case => return Err(unknown()),
        NodeKind::Anydata
        | NodeKind::Anyxml
        | NodeKind::Rpc
        | NodeKind::Action
        | NodeKind::Notification
        | NodeKind::Entry
        | NodeKind::Output => {
            return Err(DataError::IncompatibleKind {
                path: written(),
                reason: format!("« {} » n'est pas une donnée représentable", step.name),
            });
        }
    };
    Ok(ResolvedStep {
        node,
        step: Step {
            module: Some(node.module().to_owned()),
            name: step.name.clone(),
            predicate,
        },
        keys,
    })
}

/// Remplace le chemin d'une `InvalidValue` de `DataValue::from_lexical` par `path`.
pub(crate) fn with_path(error: DataError, path: DataPath) -> DataError {
    match error {
        DataError::InvalidValue {
            value,
            reason,
            label_app,
            ..
        } => DataError::InvalidValue {
            path,
            value,
            reason,
            label_app,
        },
        other => other,
    }
}

fn resolve_leaf_list(
    node: NodeSchema<'_>,
    step: &Step,
    written: &dyn Fn() -> DataPath,
) -> Result<(Predicate, Vec<DataValue>), DataError> {
    match &step.predicate {
        Predicate::NoneValue => Err(DataError::MissingKeys {
            path: written(),
            keys: vec![".".to_owned()],
        }),
        Predicate::Keys(_) => Err(DataError::InvalidPredicate {
            path: written(),
            reason: format!(
                "« {} » est une liste de feuilles : le prédicat est « [.='valeur'] »",
                step.name
            ),
        }),
        Predicate::DataValue(text) => {
            let value =
                DataValue::from_lexical(node, text).map_err(|e| with_path(e, written()))?;
            Ok((Predicate::DataValue(value.canonical_form()), vec![value]))
        }
    }
}

fn resolve_list(
    node: NodeSchema<'_>,
    step: &Step,
    module: &str,
    path_prefix: &dyn Fn() -> Vec<Step>,
    written: &dyn Fn() -> DataPath,
) -> Result<(Predicate, Vec<DataValue>), DataError> {
    let predicate_invalid = |reason: String| DataError::InvalidPredicate {
        path: written(),
        reason,
    };
    let keys = node.keys();
    if keys.is_empty() {
        return Err(DataError::IncompatibleKind {
            path: written(),
            reason: format!("la liste « {} » n'a pas de clé", step.name),
        });
    }
    let pairs = match &step.predicate {
        Predicate::NoneValue => {
            return Err(DataError::MissingKeys {
                path: written(),
                keys: keys.iter().map(|c| c.name().to_owned()).collect(),
            });
        }
        Predicate::DataValue(_) => {
            return Err(predicate_invalid(format!(
                "« {} » est une liste : le prédicat donne ses clés",
                step.name
            )));
        }
        Predicate::Keys(pairs) => pairs,
    };
    for (i, (name, _)) in pairs.iter().enumerate() {
        if !keys.iter().any(|c| c.name() == name) {
            return Err(predicate_invalid(format!("« {name} » n'est pas une clé")));
        }
        if pairs.iter().take(i).any(|(other, _)| other == name) {
            return Err(predicate_invalid(format!("la clé « {name} » est répétée")));
        }
    }
    let mut ordered_values: Vec<(NodeSchema<'_>, &str)> = Vec::with_capacity(keys.len());
    let mut missing_items: Vec<String> = Vec::new();
    for key in &keys {
        match pairs.iter().find(|(name, _)| name == key.name()) {
            Some((_, text)) => ordered_values.push((*key, text.as_str())),
            None => missing_items.push(key.name().to_owned()),
        }
    }
    if !missing_items.is_empty() {
        return Err(DataError::MissingKeys {
            path: written(),
            keys: missing_items,
        });
    }
    let mut canonical_forms: Vec<(String, String)> = Vec::with_capacity(ordered_values.len());
    let mut values: Vec<DataValue> = Vec::with_capacity(ordered_values.len());
    for (i, (key, text)) in ordered_values.iter().enumerate() {
        match DataValue::from_lexical(*key, text) {
            Ok(value) => {
                canonical_forms.push((key.name().to_owned(), value.canonical_form()));
                values.push(value);
            }
            Err(error) => {
                let mut partial = canonical_forms.clone();
                partial.extend(
                    ordered_values
                        .iter()
                        .skip(i)
                        .map(|(c, t)| (c.name().to_owned(), (*t).to_owned())),
                );
                let path = error_path(path_prefix, Some(module), step, Predicate::Keys(partial));
                return Err(with_path(error, path));
            }
        }
    }
    Ok((Predicate::Keys(canonical_forms), values))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::value::attempts::context;

    fn cur_path(text: &str) -> DataPath {
        DataPath::parse(text).expect("chemin valide")
    }

    fn key(name: &str, value: &str) -> Predicate {
        Predicate::Keys(vec![(name.to_owned(), value.to_owned())])
    }

    fn syntax_error(text: &str) -> (usize, String) {
        match DataPath::parse(text) {
            Err(DataError::SyntaxPath {
                text: t,
                position,
                reason,
            }) => {
                assert_eq!(t, text);
                (position, reason)
            }
            other => panic!("{text:?} devait donner CheminSyntaxe, obtenu {other:?}"),
        }
    }

    // exigence: RFC7950-9.13.2-MUST-1
    #[test]
    fn display_values_with_apostrophes_and_quotes() {
        let c = |v: &str| {
            DataPath::from_steps(vec![
                Step::simple(Some("m"), "r"),
                Step::new_value(Some("m"), "l", key("k", v)),
            ])
        };
        assert_eq!(c("a").to_string(), "/m:r/l[k='a']");
        assert_eq!(c("a\\b").to_string(), "/m:r/l[k='a\\b']");
        assert_eq!(c("a\"b").to_string(), "/m:r/l[k='a\"b']");
        assert_eq!(c("a'b").to_string(), "/m:r/l[k=\"a'b\"]");
        assert_eq!(c("a'b\"c").to_string(), "/m:r/l[k=\"a'b\\\"c\"]");
        assert_eq!(c("a'b\\c").to_string(), "/m:r/l[k=\"a'b\\\\c\"]");
        assert_eq!(c("").to_string(), "/m:r/l[k='']");
        for v in [
            "a",
            "a\\b",
            "a\"b",
            "a'b",
            "a'b\"c",
            "a'b\\c",
            "",
            "'",
            "\"",
            "\\",
            "é€😀",
        ] {
            let t = c(v).to_string();
            assert_eq!(cur_path(&t), c(v), "{t}");
        }
        let f = DataPath::from_steps(vec![
            Step::simple(Some("m"), "r"),
            Step::new_value(Some("m"), "f", Predicate::DataValue("x'y".to_owned())),
        ]);
        assert_eq!(f.to_string(), "/m:r/f[.=\"x'y\"]");
    }

    // exigence: RFC7950-9.13.2-MUST-1
    #[test]
    fn display_module() {
        // Le module n'est écrit qu'au premier pas et quand il change.
        let c = DataPath::from_steps(vec![
            Step::simple(Some("a"), "x"),
            Step::simple(Some("a"), "y"),
            Step::simple(Some("b"), "z"),
            Step::simple(Some("b"), "t"),
            Step::simple(Some("a"), "u"),
        ]);
        assert_eq!(c.to_string(), "/a:x/y/b:z/t/a:u");
        // Un pas sans module est écrit sans préfixe et n'efface pas le module courant.
        let c = DataPath::from_steps(vec![
            Step::simple(None, "x"),
            Step::simple(Some("a"), "y"),
            Step::simple(None, "z"),
            Step::simple(Some("a"), "t"),
        ]);
        assert_eq!(c.to_string(), "/x/a:y/z/t");
        assert_eq!(DataPath::root().to_string(), "/");
    }

    // exigence: RFC7950-9.13.2-MUST-1
    #[test]
    fn parse_values_between_quotes() {
        let c = cur_path("/m:r/l[k=\"a\\\\b\\\"c\\nd\\te\"]");
        assert_eq!(c.steps()[1].predicate, key("k", "a\\b\"c\nd\te"));
        // Entre apostrophes, rien n'est échappé.
        let c = cur_path("/m:r/l[k='a\\nb\"c']");
        assert_eq!(c.steps()[1].predicate, key("k", "a\\nb\"c"));
        // Espaces tolérés autour de « = » et dans les crochets, y compris retours à la ligne.
        let c = cur_path("/m:r/l[ \t\nk\n=\t'v' ][ j = \"w\" ]");
        assert_eq!(
            c.steps()[1].predicate,
            Predicate::Keys(vec![
                ("k".to_owned(), "v".to_owned()),
                ("j".to_owned(), "w".to_owned())
            ])
        );
        let c = cur_path("/m:r/f[ . = 'v' ]");
        assert_eq!(c.steps()[1].predicate, Predicate::DataValue("v".to_owned()));
        // Préfixe de module sur un nom de clé : ignoré.
        let c = cur_path("/m:r/l[m:k='v']");
        assert_eq!(c.steps()[1].predicate, key("k", "v"));
        // Noms avec tiret, point, souligné et chiffres.
        let c = cur_path("/m-1:_r.x/l-2[k_3.4='v']");
        assert_eq!(c.steps()[0].module.as_deref(), Some("m-1"));
        assert_eq!(c.steps()[0].name, "_r.x");
        assert_eq!(c.steps()[1].predicate, key("k_3.4", "v"));
        // Plusieurs prédicats de clé et une valeur répétée restent tels qu'écrits.
        let c = cur_path("/m:r/l[k='1'][k='2']");
        assert_eq!(
            c.steps()[1].predicate.clone(),
            Predicate::Keys(vec![
                ("k".to_owned(), "1".to_owned()),
                ("k".to_owned(), "2".to_owned()),
            ])
        );
        assert_eq!(cur_path("/").depth(), 0);
    }

    // exigence: RFC7950-9.13-MUST-1
    #[test]
    fn syntax_error_positions() {
        assert_eq!(syntax_error("").0, 0);
        assert_eq!(syntax_error("m:r").0, 0);
        assert_eq!(syntax_error("//").0, 1);
        assert_eq!(syntax_error("/m:r/").0, 5);
        assert_eq!(syntax_error("/r").0, 1);
        assert_eq!(syntax_error("/m:r[").0, 5);
        assert_eq!(syntax_error("/m:r[k").0, 6);
        assert_eq!(syntax_error("/m:r[k=").0, 7);
        assert_eq!(syntax_error("/m:r[k='v'").0, 10);
        assert_eq!(syntax_error("/m:r[k='v").0, 9);
        assert_eq!(syntax_error("/m:r[k=\"v").0, 9);
        assert_eq!(syntax_error("/m:r[k=\"v\\").0, 10);
        assert_eq!(syntax_error("/m:r[k=v]").0, 7);
        assert_eq!(syntax_error("/m:r[1]").0, 5);
        assert_eq!(syntax_error("/m:r[k='v']x").0, 11);
        assert_eq!(syntax_error("/m:r:s").0, 4);
        assert_eq!(syntax_error("/m:r[k=\"a\\qb\"]").0, 10);
        assert_eq!(syntax_error("/m:r/ s").0, 5);
        assert_eq!(syntax_error("/é:r").0, 1);
        assert_eq!(syntax_error("/m:r[.='a'][.='b']").0, 11);
        assert_eq!(syntax_error("/m:r[.='a'][k='b']").0, 11);
        assert_eq!(syntax_error("/m:r[k='b'][.='a']").0, 11);
        for t in [
            "",
            "m:r",
            "//",
            "/m:r/",
            "/r",
            "/m:r[1]",
            "/m:r[k=v]",
            "/m:r:s",
        ] {
            assert!(!syntax_error(t).1.is_empty());
        }
    }

    // exigence: RFC7950-9.13-MUST-1
    #[test]
    fn order_predicates_and_steps() {
        let two = |a: &str, b: &str| {
            Predicate::Keys(vec![
                ("k".to_owned(), a.to_owned()),
                ("j".to_owned(), b.to_owned()),
            ])
        };
        assert!(Predicate::NoneValue < key("a", "1"));
        assert!(key("a", "1") < Predicate::DataValue("0".to_owned()));
        assert!(two("1", "2") < two("1", "3"));
        assert!(two("1", "9") < two("2", "0"));
        assert!(two("10", "0") < two("9", "0"));
        assert!(key("a", "1") < two("1", "1"));
        assert!(
            Predicate::Keys(vec![("a".to_owned(), "9".to_owned())])
                < Predicate::Keys(vec![("b".to_owned(), "1".to_owned())])
        );
        // Étapes : module (None avant Some), nom, prédicat.
        assert!(Step::simple(None, "z") < Step::simple(Some("a"), "a"));
        assert!(Step::simple(Some("a"), "b") < Step::simple(Some("b"), "a"));
        assert!(Step::simple(Some("a"), "a") < Step::simple(Some("a"), "b"));
        assert!(Step::simple(Some("a"), "a") < Step::new_value(Some("a"), "a", key("k", "1")));
        // Chemins : pas à pas ; un préfixe est plus petit.
        assert!(cur_path("/m:a") < cur_path("/m:a/b"));
        assert!(cur_path("/m:a/b") < cur_path("/m:a/c"));
        assert!(cur_path("/m:a[k='10']") < cur_path("/m:a[k='9']"));
    }

    // exigence: RFC7950-9.13.2-MUST-1
    #[test]
    fn resolve_kind_and_predicate_errors() {
        let c = context();
        // Nœuds qui ne sont pas des données représentables, liste sans clé.
        for t in [
            "/t-unite:racine/donnees",
            "/t-unite:action-x",
            "/t-unite:racine/stats",
        ] {
            match cur_path(t).resolve(&c) {
                Err(DataError::IncompatibleKind { path, reason }) => {
                    assert_eq!(path, cur_path(t));
                    assert!(!reason.is_empty());
                }
                other => panic!("{t} devait donner GenreIncompatible, obtenu {other:?}"),
            }
        }
        // Racine : pas un nœud.
        assert!(matches!(
            DataPath::root().resolve(&c),
            Err(DataError::IncompatibleKind { path, .. }) if path.is_root()
        ));
        // Prédicats invalides : feuille, clé inconnue, clé répétée, [.] sur une liste, clés sur une
        // liste de feuilles.
        for t in [
            "/t-unite:racine/nom-hote[x='1']",
            "/t-unite:racine/interface[x='a']",
            "/t-unite:racine/interface[nom='a'][nom='b']",
            "/t-unite:racine/interface[.='a']",
            "/t-unite:racine/libres[k='1']",
        ] {
            assert!(
                matches!(
                    cur_path(t).resolve(&c),
                    Err(DataError::InvalidPredicate { ref path, .. }) if *path == cur_path(t)
                ),
                "{t}"
            );
        }
        // Liste de feuilles sans valeur, liste sans clés.
        assert!(matches!(
            cur_path("/t-unite:racine/libres").resolve(&c),
            Err(DataError::MissingKeys { keys, .. }) if keys == vec![".".to_owned()]
        ));
        assert!(matches!(
            cur_path("/t-unite:racine/interface").resolve(&c),
            Err(DataError::MissingKeys { keys, .. }) if keys == vec!["nom".to_owned()]
        ));
        // Une clé inconnue l'emporte sur une clé manquante.
        assert!(matches!(
            cur_path("/t-unite:racine/voisin[adresse='1'][x='2']").resolve(&c),
            Err(DataError::InvalidPredicate { .. })
        ));
        // Valeur de liste de feuilles invalide.
        match cur_path("/t-unite:racine/libres[.='x']").resolve(&c) {
            Err(DataError::InvalidValue { path, value, .. }) => {
                assert_eq!(value, "x");
                assert_eq!(path, cur_path("/t-unite:racine/libres[.='x']"));
            }
            other => panic!("ValeurInvalide attendue, obtenu {other:?}"),
        }
        // Valeur invalide pour la seconde clé : le chemin d'erreur garde les clés dans l'ordre de
        // `key`, la première canonique, la seconde telle qu'écrite.
        match cur_path("/t-unite:racine/voisin[vrf='r'][adresse='+7x']").resolve(&c) {
            Err(DataError::InvalidValue { path, value, .. }) => {
                assert_eq!(value, "+7x");
                assert_eq!(
                    path.to_string(),
                    "/t-unite:racine/voisin[adresse='+7x'][vrf='r']"
                );
            }
            other => panic!("ValeurInvalide attendue, obtenu {other:?}"),
        }
        match cur_path("/t-unite:racine/voisin[vrf='r'][adresse='x']").resolve(&c) {
            Err(DataError::InvalidValue { path, .. }) => {
                assert_eq!(
                    path.to_string(),
                    "/t-unite:racine/voisin[adresse='x'][vrf='r']"
                );
            }
            other => panic!("ValeurInvalide attendue, obtenu {other:?}"),
        }
        match cur_path("/t-unite:racine/voisin[adresse='+7'][vrf='r']").resolve(&c) {
            Ok((n, _)) => assert_eq!(
                n.to_string(),
                "/t-unite:racine/voisin[adresse='7'][vrf='r']"
            ),
            other => panic!("résolution attendue, obtenu {other:?}"),
        }
    }

    // exigence: RFC7950-9.13.2-MUST-1
    #[test]
    fn resolve_unknown_nodes_and_invalid_names() {
        let c = context();
        // Premier pas sans module : inconnu (le chemin construit à la main n'est pas normalisé).
        let without_module = DataPath::from_steps(vec![Step::simple(None, "racine")]);
        assert!(matches!(
            without_module.resolve(&c),
            Err(DataError::UnknownPath { .. })
        ));
        // Module hérité du pas précédent.
        let inherits = DataPath::from_steps(vec![
            Step::simple(Some("t-unite"), "racine"),
            Step::simple(None, "nom-hote"),
        ]);
        let (normalized, node) = inherits.resolve(&c).expect("module hérité");
        assert_eq!(node.name(), "nom-hote");
        assert_eq!(normalized, cur_path("/t-unite:racine/nom-hote"));
        // Noms qui ne sont pas des identifiants : jamais interprétés comme un chemin de schéma.
        for (module, name) in [
            ("t-unite", "racine/nom-hote"),
            ("t-unite", ""),
            ("t-unite", "1racine"),
            ("t-unite:x", "racine"),
            ("", "racine"),
            ("t-unite", "racine["),
        ] {
            let c1 = DataPath::from_steps(vec![Step::simple(Some(module), name)]);
            assert!(
                matches!(c1.resolve(&c), Err(DataError::UnknownPath { .. })),
                "{module}:{name}"
            );
        }
        // Module inconnu, nœud inconnu sous un nœud connu.
        assert!(matches!(
            cur_path("/inconnu:racine").resolve(&c),
            Err(DataError::UnknownPath { .. })
        ));
        // Choix transparent au premier niveau.
        let (_, h1) = cur_path("/t-unite:h1").resolve(&c).expect("h1");
        assert_eq!(h1.name(), "h1");
        assert_eq!(predicate_text(&Predicate::NoneValue), "");
        assert_eq!(predicate_text(&key("k", "v")), "[k='v']");
        assert_eq!(predicate_text(&Predicate::DataValue("v".to_owned())), "[.='v']");
    }

    // exigence: RFC7950-9.13-MUST-1
    #[test]
    fn identifiers() {
        for ok in ["a", "_", "a1", "a-b", "a.b", "_x-1.y"] {
            assert!(is_identifier(ok), "{ok}");
        }
        for ko in ["", "1a", "-a", ".a", "a b", "a:b", "é", "a/b"] {
            assert!(!is_identifier(ko), "{ko}");
        }
    }
}
