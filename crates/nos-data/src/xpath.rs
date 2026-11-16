//! Évaluation XPath 1.0 sur l'arbre de données (contrat de WP201, J2).
//!
//! L'évaluateur est écrit en Rust, sur l'arbre typé [`DataTree`] de M2 : on n'utilise pas celui
//! de libyang à l'exécution. Il sert à la validation complète (`must`, `when`, `leafref`, voir
//! [`crate::validation`]) et, en J3, aux templates de services.
//!
//! L’évaluateur suit le contrat de WP201. Les constructeurs et accesseurs de [`Prefixes`],
//! [`XPathLimits`] et [`XPathContext`] sont également définis ici.
//!
//! # Règles
//!
//! - **Arbre accessible** : l'arbre fourni à [`XPathContext::new`], tel quel (RFC 7950 §6.4.1).
//!   Les nœuds marqués « défaut » y sont des nœuds comme les autres ; l'évaluateur n'invente aucun
//!   défaut (la validation lui donne `full_form`, voir [`crate::validation`]). Exception du
//!   RFC 7950 §6.4.1 : un conteneur sans `presence` dont le parent existe **existe** dans l'arbre
//!   accessible, même vide : un pas qui le désigne le trouve (chemin normalisé), `string()` rend `""`.
//!   Un **masque** retire des nœuds de l'arbre accessible ([`XPathContext::with_masked_nodes`] :
//!   le nœud et ses descendants disparaissent) ou les remplace par un nœud factice
//!   ([`XPathContext::with_dummy_nodes`] : sans valeur ni enfant). Ils servent à l'évaluation
//!   d'un `when` (RFC 7950 §7.21.5 : l'arbre accessible exclut les nœuds dont le `when` est faux,
//!   et l'arbre est « tentativement » modifié pour le `when` lui-même).
//! - **Ordre** : tout ensemble de nœuds est rendu sans doublon, dans l'**ordre du document**, c'est
//!   l'ordre de l'arbre (I5 de WP102 : clés, puis nœuds dans l'ordre du schéma, entrées
//!   `ordered-by system` triées par clés, entrées `ordered-by user` dans l'ordre de l'utilisateur).
//!   Aucune règle ne doit en dépendre (RFC 7950 §6.4) ; le projet l'impose quand même.
//! - **Noms** : `path_prefix:name` désigne le nœud de ce nom du module que la table [`Prefixes`] associe
//!   au préfixe. Un nom **sans préfixe** appartient à l'espace de noms du **nœud courant**
//!   (`current()`, RFC 7950 §6.4.1) : c'est le module de ce nœud ; si le nœud courant est la
//!   racine, il désigne un nœud de ce nom dans n'importe quel module. Les axes `attribute` et
//!   `namespace` rendent toujours l'ensemble vide (un arbre de données n'a ni attribut ni espace
//!   de noms).
//! - **`name()`, `local-name()`, `namespace-uri()`** (premier nœud en ordre du document ; sans
//!   argument : le nœud de contexte ; ensemble vide ou racine : `""`) : `local-name()` est le nom du
//!   nœud ; `name()` est `module:name` (nom du module YANG, pas son préfixe : même forme que les
//!   chemins de WP102) ; `namespace-uri()` est l'espace de noms du module du nœud.
//! - **Valeur-chaîne d'une feuille** (`string()`, comparaisons) : forme canonique du type effectif.
//!   `identityref` : `path_prefix:name` avec le préfixe déclaré par le module qui définit l'identité
//!   (`InfoModule::path_prefix`) ; `instance-identifier` : la forme texte du chemin de M2 (noms de
//!   modules comme préfixes) ; `union` : forme canonique du membre retenu (la `DataValue` porte déjà
//!   le type effectif) ; `bits` : les noms des bits positionnés séparés par une espace, dans l'ordre
//!   des positions ; `enumeration` : le nom ; `empty` : `""`.
//! - **Fonctions** : les 27 fonctions de base de XPath 1.0 (`id()` rend toujours l'ensemble vide,
//!   `lang()` toujours faux), puis celles de RFC 7950 §10 (`current()`, `re-match()`, `deref()`,
//!   `derived-from()`, `derived-from-or-self()`, `enum-value()`, `bit-is-set()`). Les fonctions
//!   propres à NSO (`sort-by`, `compare`, `max`, `min`) ne sont **pas** fournies : elles s'ajoutent
//!   par [`XPathContext::with_function`] (J3). Une fonction ajoutée ne remplace jamais une fonction
//!   de base : la fonction de base gagne.
//! - **Limites** : [`XPathLimits`], appliquées **par expression** (le compteur d'étapes repart de
//!   zéro à chaque appel d'`evaluate`) ; tout dépassement rend [`XPathError::LimitExceeded`].
//!   Les parenthèses et appels sont analysés récursivement, mais bornés par `depth` ; configurer
//!   une valeur exceptionnellement haute expose le parseur à la taille de pile du thread. Aucune
//!   expression dans les limites par défaut ne provoque de `panic!` ni de boucle sans fin.
//!
//! # Tableau « fonction → erreurs possibles »
//!
//! | Fonction | Erreurs |
//! |---|---|
//! | [`Expression::parse`], [`Expression::parse_with_limits`] | `Syntax` (position en octets), `UnknownPrefix` (préfixe absent de la table), `LimitExceeded` (`TextLength`, `Depth`) |
//! | [`Expression::evaluate`] | `NodeUnknown` (nœud de contexte absent de l'arbre), `UnknownPrefix` (le module associé au préfixe n'est pas dans le schéma), `UnknownFunction`, `AbsentVariable`, `Type` (mauvais nombre ou type d'arguments, ensemble de nœuds attendu), `LimitExceeded` (`Depth`, `Steps`, `SetSize`, `TextLength`) |
//! | [`Expression::evaluate_boolean`] | celles d'`evaluate` |
//! | [`Expression::evaluate_nodes`] | celles d'`evaluate`, et `Type` si le résultat n'est pas un ensemble de nœuds |
//! | [`XPathValue::as_chain`], [`XPathValue::in_count`] | `NodeUnknown` (un chemin de l'ensemble n'est plus dans l'arbre du contexte) |
//! | [`XPathValue::as_boolean`] | aucune |
//!
//! # Invariants
//!
//! - **X1** déterminisme : mêmes expression, arbre, contexte et limites, même résultat (et même
//!   erreur).
//! - **X2** un ensemble de nœuds est sans doublon et en ordre du document.
//! - **X3** aucune panique et aucune boucle sans fin, quelle que soit l'expression (BRIEF-TEST-7) ;
//!   toute limite donne `LimitExceeded`.
//! - **X4** l'évaluation ne modifie pas l'arbre (elle ne peut pas : elle n'a qu'un `&DataTree`).
//! - **X5** `parse` est pur : il ne lit aucun arbre ; ses erreurs ne dépendent que du texte, de la
//!   table de préfixes et des limites.
//! - **X6** `evaluate_boolean(e, c)` vaut `evaluate(e, c)?.as_boolean()`.
//! - **X7** pour une expression qui n'utilise ni variable ni fonction ajoutée, le résultat ne dépend
//!   pas de l'ordre dans lequel les sous-expressions sont calculées.
//!
//! # Cas limites tranchés
//!
//! | Cas | Résultat |
//! |---|---|
//! | chemin qui ne trouve rien (`/a/b`, `b` absent) | `Nodes(vec![])`, jamais une erreur |
//! | nœud de contexte absent de l'arbre | `NodeUnknown` (la racine existe toujours, même pour un arbre vide) |
//! | nom absent du schéma | ensemble vide (comme XPath 1.0 : un test de nom ne trouve rien) |
//! | préfixe absent de la table | `UnknownPrefix` à l'analyse |
//! | préfixe dont le module n'est pas dans le schéma | `UnknownPrefix` à l'évaluation |
//! | `count()` d'un ensemble vide | `Count(0.0)` |
//! | `string()` d'un ensemble vide | `Chain("")` |
//! | `string()` d'un ensemble de plusieurs nœuds | la valeur-chaîne du premier, en ordre du document |
//! | `string()` d'une feuille | sa forme canonique ; `true` / `false` pour un booléen ; `""` pour `empty` |
//! | `string()` d'un conteneur, d'une liste ou d'une entrée de liste | concaténation, en ordre du document, des formes canoniques des feuilles descendantes (comme XPath 1.0 sur du texte) ; `""` s'il n'y en a pas |
//! | `number()` d'une chaîne qui n'est pas un nombre | `Count(NaN)` |
//! | `boolean()` d'un ensemble vide, de `""`, de `0`, de `NaN` | `false` |
//! | `1 div 0` | `Count(+infini)`, jamais une erreur |
//! | `derived-from(n, 'x')` : aucun nœud de `n` n'est une `identityref` dérivée de `x` (RFC 7950 §10.4.1 : « any node ») | `false` |
//! | `derived-from(n, 'x')` avec `n` ensemble vide | `false` |
//! | `derived-from()` ou `derived-from-or-self()` dont l'identité (`'path_prefix:name'`, préfixe de la table, ou module où l'expression est écrite sans préfixe) est inconnue du schéma, y compris un préfixe calculé à l'évaluation | `Type` |
//! | `derived-from-or-self(n, 'x')` avec `n` = `x` | `true` |
//! | `deref(n)` : le premier nœud de `n` n'est ni `leafref` ni `instance-identifier` (RFC 7950 §10.3.1) | ensemble vide (pas une erreur) |
//! | `deref(n)` : `leafref` | les nœuds désignés par le `path` qui ont la même valeur que le premier nœud |
//! | `deref(n)` : `instance-identifier` | le nœud désigné, s'il existe, sinon ensemble vide |
//! | `deref(n)` : `n` ensemble vide | ensemble vide |
//! | `re-match(s, pattern)` | le motif doit couvrir toute la chaîne (ancré) ; motif invalide : `Type` |
//! | `enum-value(n)` : le premier nœud de `n` n'est pas une feuille `enumeration`, ou `n` vide (RFC 7950 §10.5.1) | `Count(NaN)` |
//! | `bit-is-set(n, 'b')` : le premier nœud de `n` n'est pas une feuille `bits`, ou `n` vide (§10.6.1) | `false` |
//! | `name()` d'un ensemble vide, de la racine | `Chain("")` |
//! | nœud masqué ([`XPathContext::with_masked_nodes`]) | absent de tout ensemble, de `count()` et des axes |
//! | nœud factice ([`XPathContext::with_dummy_nodes`]) | présent, `string()` vaut `""`, aucun enfant |
//! | conteneur sans `presence` vide dont le parent existe | présent dans l'arbre accessible (RFC 7950 §6.4.1) |
//! | conteneur virtuel absent de l'arbre stocké | trié après les nœuds stockés ; ses axes `following` et `preceding` ne trouvent pas de rang |
//! | `current()` | le nœud de contexte donné à `XPathContext::new`, même dans un prédicat |
//! | variable `$x` non définie | `AbsentVariable` |

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::Arc;

use nos_yang::context::Identity;
use nos_yang::schema::{NodeKind, TypeKind};

use crate::tree::DataTree;
use crate::path::{DataPath, Step, Predicate};
use crate::errors::XPathError;
use crate::errors::XPathLimit;
use crate::value::DataValue;

/// Table des préfixes d'une expression : préfixe → nom de module (RFC 7950 §6.4.1).
///
/// Une expression de modèle YANG est écrite dans un module ; M1 donne la table de ce module (ses
/// `import` plus son propre préfixe, voir la demande à M1 de la proposition de contrat). Un
/// préfixe absent de la table est une erreur ([`XPathError::UnknownPrefix`], RFC 7950 §6.4,
/// `RFC7950-6.4-MUST-2`). Le **module courant** est celui où l'expression est écrite : il ne sert
/// qu'à résoudre une identité sans préfixe dans `derived-from()` et `derived-from-or-self()` (RFC
/// 7950 §10.4.1). Il ne sert **pas** aux noms de nœuds : un nom de nœud sans préfixe appartient au
/// module du nœud courant (RFC 7950 §6.4.1, voir la doc du module).
///
/// ```
/// use nos_data::xpath::Prefixes;
///
/// let p = Prefixes::new().with("ex", "ex-reseau").with_current_module("ex-reseau");
/// assert_eq!(p.module("ex"), Some("ex-reseau"));
/// assert_eq!(p.module("autre"), None);
/// assert_eq!(p.current_module(), Some("ex-reseau"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Prefixes {
    table: BTreeMap<String, String>,
    current: Option<String>,
}

impl Prefixes {
    /// Table vide, sans module courant.
    ///
    /// ```
    /// use nos_data::xpath::Prefixes;
    ///
    /// assert_eq!(Prefixes::new().module("x"), None);
    /// ```
    pub fn new() -> Prefixes {
        Prefixes::default()
    }

    /// Ajoute `path_prefix` → `module` (un préfixe déjà présent est remplacé).
    ///
    /// ```
    /// use nos_data::xpath::Prefixes;
    ///
    /// let p = Prefixes::new().with("t", "ex-types");
    /// assert_eq!(p.module("t"), Some("ex-types"));
    /// ```
    pub fn with(mut self, path_prefix: &str, module: &str) -> Prefixes {
        self.table.insert(path_prefix.to_owned(), module.to_owned());
        self
    }

    /// Fixe le module courant (celui où l'expression est écrite).
    ///
    /// ```
    /// use nos_data::xpath::Prefixes;
    ///
    /// let p = Prefixes::new().with_current_module("ex-reseau");
    /// assert_eq!(p.current_module(), Some("ex-reseau"));
    /// ```
    pub fn with_current_module(mut self, module: &str) -> Prefixes {
        self.current = Some(module.to_owned());
        self
    }

    /// Module associé à `path_prefix`, s'il y en a un.
    ///
    /// ```
    /// use nos_data::xpath::Prefixes;
    ///
    /// assert_eq!(Prefixes::new().with("a", "m").module("a"), Some("m"));
    /// ```
    pub fn module(&self, path_prefix: &str) -> Option<&str> {
        self.table.get(path_prefix).map(String::as_str)
    }

    /// Module courant, s'il y en a un.
    ///
    /// ```
    /// use nos_data::xpath::Prefixes;
    ///
    /// assert_eq!(Prefixes::new().current_module(), None);
    /// ```
    pub fn current_module(&self) -> Option<&str> {
        self.current.as_deref()
    }
}

/// Limites d'une analyse et d'une évaluation (aucune expression ne boucle ni ne mange la mémoire).
///
/// Les limites s'appliquent **par expression** : chaque appel d'`Expression::evaluate` (donc chaque
/// `must`, chaque `when`, chaque `path` de la validation) a ses propres compteurs ; elles ne
/// bornent pas le total d'une validation.
///
/// Valeurs par défaut (provisoires, révisées après le fuzzing de WP220) : `depth` 64,
/// `steps` 10 000 000, `set_size` 1 000 000, `text_length` 65 536. Un dépassement donne
/// [`XPathError::LimitExceeded`].
///
/// ```
/// use nos_data::xpath::XPathLimits;
///
/// let l = XPathLimits::default();
/// assert_eq!(l.depth, 64);
/// assert_eq!(l.text_length, 65_536);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct XPathLimits {
    /// Imbrication maximale des sous-expressions, contrôlée à l'analyse et à l'évaluation. Chaque
    /// parenthèse de groupe `( ... )`, chaque prédicat `[ ... ]` et chaque liste d'arguments d'un
    /// appel de fonction ouvre **un niveau** ; une expression sans imbrication est au niveau 0 ; une
    /// suite à plat (`a/b/c`, `1 + 2 + 3`) ne compte pas. Frontière : la limite N accepte la
    /// profondeur N et refuse N + 1 (avec 64 : 64 parenthèses imbriquées passent, 65 donnent
    /// `LimitExceeded`). La même frontière vaut pour les trois autres limites.
    pub depth: usize,
    /// Nombre maximal d'étapes d'évaluation (un nœud examiné par un pas, une opération, un appel
    /// de fonction comptent chacun pour une étape) : N étapes passent, la N + 1-ième donne
    /// `LimitExceeded`.
    pub steps: u64,
    /// Nombre maximal de nœuds dans un ensemble de nœuds, résultat intermédiaire compris : un
    /// ensemble de N nœuds passe, N + 1 donne `LimitExceeded`.
    pub set_size: usize,
    /// Longueur maximale, en octets : N octets passent, N + 1 donnent `LimitExceeded`. **À
    /// l'analyse** (`Expression::parse_with_limits`, ou `parse` avec les limites par défaut),
    /// elle borne le texte de l'expression. **À l'évaluation**, elle borne seulement les chaînes
    /// calculées (résultats de `concat`, `substring`, `string`, etc.) et jamais le texte de
    /// l'expression déjà analysée, même si le contexte d'évaluation a des limites plus basses.
    pub text_length: usize,
}

impl Default for XPathLimits {
    /// Les valeurs par défaut décrites plus haut.
    ///
    /// ```
    /// use nos_data::xpath::XPathLimits;
    ///
    /// assert_eq!(XPathLimits::default().steps, 10_000_000);
    /// ```
    fn default() -> XPathLimits {
        XPathLimits {
            depth: 64,
            steps: 10_000_000,
            set_size: 1_000_000,
            text_length: 65_536,
        }
    }
}

/// Résultat d'une évaluation : un des quatre types de XPath 1.0.
///
/// ```
/// use nos_data::xpath::XPathValue;
///
/// assert_eq!(XPathValue::Count(2.0), XPathValue::Count(2.0));
/// assert_ne!(XPathValue::Chain("a".to_owned()), XPathValue::Boolean(true));
/// ```
#[derive(Debug, Clone, PartialEq)]
pub enum XPathValue {
    /// Ensemble de nœuds : chemins normalisés des nœuds de l'arbre, sans doublon, en ordre du
    /// document. La racine est le chemin vide.
    Nodes(Vec<DataPath>),
    /// Chaîne.
    Chain(String),
    /// Nombre (flottant 64 bits IEEE 754, comme XPath 1.0).
    Count(f64),
    /// Booléen.
    Boolean(bool),
}

impl XPathValue {
    /// Conversion `string()` de XPath 1.0. Un ensemble de nœuds donne la valeur-chaîne de son
    /// premier nœud (voir les cas limites du module) ; un nombre entier s'écrit sans partie
    /// décimale (`2`, pas `2.0`), `NaN` s'écrit `NaN`, l'infini `Infinity` / `-Infinity` ; un
    /// booléen `true` / `false`.
    ///
    /// Erreur : [`XPathError::NodeUnknown`] si un chemin de l'ensemble n'est pas dans l'arbre du
    /// contexte.
    ///
    /// ```no_run
    /// use nos_data::xpath::{XPathContext, XPathValue};
    /// # fn exemple(c: &XPathContext<'_>) -> Result<(), nos_data::errors::XPathError> {
    /// assert_eq!(XPathValue::Count(2.0).as_chain(c)?, "2");
    /// assert_eq!(XPathValue::Boolean(true).as_chain(c)?, "true");
    /// # Ok(()) }
    /// ```
    pub fn as_chain(&self, context: &XPathContext<'_>) -> Result<String, XPathError> {
        match self {
            XPathValue::Chain(s) => Ok(s.clone()),
            XPathValue::Boolean(b) => Ok(if *b { "true" } else { "false" }.to_owned()),
            XPathValue::Count(n) if n.is_nan() => Ok("NaN".to_owned()),
            XPathValue::Count(n) if *n == f64::INFINITY => Ok("Infinity".to_owned()),
            XPathValue::Count(n) if *n == f64::NEG_INFINITY => Ok("-Infinity".to_owned()),
            XPathValue::Count(n) if *n == 0.0 => Ok("0".to_owned()),
            XPathValue::Count(n) if n.fract() == 0.0 => Ok(format!("{n:.0}")),
            XPathValue::Count(n) => Ok(n.to_string()),
            XPathValue::Nodes(nodes) => match nodes.first() {
                None => Ok(String::new()),
                Some(path) if path.is_root() => Ok(String::new()),
                Some(path) => value_node_impl(context, path, None),
            },
        }
    }

    /// Conversion `number()` de XPath 1.0 : une chaîne qui n'est pas un nombre donne `NaN` ; un
    /// booléen donne 1 ou 0 ; un ensemble de nœuds passe par `as_chain`.
    ///
    /// Erreur : [`XPathError::NodeUnknown`] comme `as_chain`.
    ///
    /// ```no_run
    /// use nos_data::xpath::{XPathContext, XPathValue};
    /// # fn exemple(c: &XPathContext<'_>) -> Result<(), nos_data::errors::XPathError> {
    /// assert_eq!(XPathValue::Chain(" 12 ".to_owned()).in_count(c)?, 12.0);
    /// assert!(XPathValue::Chain("abc".to_owned()).in_count(c)?.is_nan());
    /// # Ok(()) }
    /// ```
    pub fn in_count(&self, context: &XPathContext<'_>) -> Result<f64, XPathError> {
        match self {
            XPathValue::Count(n) => Ok(*n),
            XPathValue::Boolean(b) => Ok(if *b { 1.0 } else { 0.0 }),
            _ => {
                let s = self.as_chain(context)?;
                Ok(count_from_string(&s))
            }
        }
    }

    /// Conversion `boolean()` de XPath 1.0 : ensemble non vide, chaîne non vide, nombre ni 0 ni
    /// `NaN`. Ne lit aucun arbre.
    ///
    /// ```no_run
    /// use nos_data::xpath::XPathValue;
    ///
    /// assert!(XPathValue::Chain("a".to_owned()).as_boolean());
    /// assert!(!XPathValue::Nodes(Vec::new()).as_boolean());
    /// assert!(!XPathValue::Count(f64::NAN).as_boolean());
    /// ```
    pub fn as_boolean(&self) -> bool {
        match self {
            XPathValue::Nodes(n) => !n.is_empty(),
            XPathValue::Chain(s) => !s.is_empty(),
            XPathValue::Count(n) => *n != 0.0 && !n.is_nan(),
            XPathValue::Boolean(b) => *b,
        }
    }
}

/// Fonction XPath ajoutée par l'appelant (point d'extension pour les fonctions de NSO de J3 :
/// `sort-by`, `compare`, `max`, `min`, `NSO-TEMPLATE-FONCTION-03`, `-04`). J2 n'en fournit aucune.
///
/// `call` reçoit le contexte de l'appel (sans modifier l'arbre) et les arguments déjà évalués ;
/// elle rend une valeur ou une [`XPathError`] (`Type` pour un mauvais argument). Elle doit être
/// déterministe et ne pas paniquer.
///
/// ```no_run
/// use nos_data::errors::XPathError;
/// use nos_data::xpath::{XPathContext, XPathFunction, XPathValue};
///
/// /// Rend always `true`.
/// #[derive(Debug)]
/// struct Always;
///
/// impl XPathFunction for Always {
///     fn call(
///         &self,
///         _context: &XPathContext<'_>,
///         _arguments: &[XPathValue],
///     ) -> Result<XPathValue, XPathError> {
///         Ok(XPathValue::Boolean(true))
///     }
/// }
/// ```
pub trait XPathFunction: fmt::Debug + Send + Sync {
    /// Appelle la fonction avec ses arguments.
    ///
    /// ```no_run
    /// use nos_data::xpath::{XPathContext, XPathFunction, XPathValue};
    /// # fn exemple(f: &dyn XPathFunction, c: &XPathContext<'_>) {
    /// let _r = f.call(c, &[XPathValue::Count(1.0)]);
    /// # }
    /// ```
    fn call(
        &self,
        context: &XPathContext<'_>,
        arguments: &[XPathValue],
    ) -> Result<XPathValue, XPathError>;
}

/// Expression XPath 1.0 analysée : le texte, la table de préfixes et sa forme compilée (privée).
///
/// ```no_run
/// use nos_data::xpath::{Expression, Prefixes};
/// # fn exemple() -> Result<(), nos_data::errors::XPathError> {
/// let e = Expression::parse("../mtu > 1000", &Prefixes::new())?;
/// assert_eq!(e.text(), "../mtu > 1000");
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expression {
    text: String,
    prefixes: Prefixes,
    tree: Expr,
    parse_depth: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Expr {
    Count(String),
    Chain(String),
    Variable(String),
    Call(String, Vec<Expr>),
    Filter(Box<Expr>, Vec<Expr>),
    Unary(usize, Box<Expr>),
    Binary(&'static str, Vec<Expr>),
    Path {
        absolute: bool,
        base: Option<Box<Expr>>,
        step: Vec<XPathStep>,
    },
}
#[derive(Debug, Clone, PartialEq, Eq)]
struct XPathStep {
    axis: XPathAxis,
    test: TestXPath,
    predicates: Vec<Expr>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
enum XPathAxis {
    Child,
    Descendant,
    Parent,
    Ancestor,
    FollowingSibling,
    PrecedingSibling,
    Following,
    Preceding,
    SelfAxis,
    DescendantOrSelf,
    AncestorOrSelf,
    Attribute,
    Namespace,
}
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum TestXPath {
    Name(Option<String>, String),
    AllOfModule(String),
    All,
    Node,
    Text,
    Comment,
    ProcessingInstruction,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Token {
    kind: TokenKind,
    start: usize,
}
#[derive(Debug, Clone, PartialEq, Eq)]
enum TokenKind {
    Name(String),
    Count(String),
    Chain(String),
    Sym(char),
    DoubleSlash,
    Axis,
    Equal,
    Different,
    Less,
    LessEqual,
    Greater,
    GreaterEqual,
    End,
}

fn blank(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}
fn start_name(c: char) -> bool {
    c == '_' || c.is_alphabetic()
}
fn sequence_name(c: char) -> bool {
    start_name(c) || c.is_ascii_digit() || c == '-' || c == '.'
}

fn can_start_step(g: &TokenKind) -> bool {
    match g {
        TokenKind::Name(n) => !matches!(n.as_str(), "and" | "or"),
        TokenKind::Sym('.') | TokenKind::Sym('@') | TokenKind::Sym('*') => true,
        _ => false,
    }
}

fn lex(text: &str) -> Result<Vec<Token>, XPathError> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < text.len() {
        let c = match text[i..].chars().next() {
            Some(c) => c,
            None => break,
        };
        if blank(c) {
            i += c.len_utf8();
            continue;
        }
        let start = i;
        if c.is_control() {
            return Err(xpath_syntax(start, "caractère de contrôle interdit"));
        }
        let push = |out: &mut Vec<Token>, kind| {
            out.push(Token {
                kind,
                start: start,
            })
        };
        if c == '\'' || c == '"' {
            i += 1;
            let mut s = String::new();
            let mut closed = false;
            while i < text.len() {
                let cur_path = match text[i..].chars().next() {
                    Some(cur_path) => cur_path,
                    None => break,
                };
                i += cur_path.len_utf8();
                if cur_path == c {
                    closed = true;
                    break;
                }
                s.push(cur_path);
            }
            if !closed {
                return Err(xpath_syntax(start, "littéral non fermé"));
            }
            push(&mut out, TokenKind::Chain(s));
            continue;
        }
        if text[i..].starts_with("..") {
            i += 2;
            push(&mut out, TokenKind::Name("..".to_owned()));
            continue;
        }
        if c.is_ascii_digit()
            || (c == '.'
                && text[i + 1..]
                    .chars()
                    .next()
                    .is_some_and(|x| x.is_ascii_digit()))
        {
            i += c.len_utf8();
            while i < text.len() && text.as_bytes()[i].is_ascii_digit() {
                i += 1;
            }
            if i < text.len() && text.as_bytes()[i] == b'.' {
                i += 1;
                while i < text.len() && text.as_bytes()[i].is_ascii_digit() {
                    i += 1;
                }
            }
            push(&mut out, TokenKind::Count(text[start..i].to_owned()));
            continue;
        }
        if start_name(c) {
            i += c.len_utf8();
            while i < text.len() {
                let cur_path = match text[i..].chars().next() {
                    Some(cur_path) => cur_path,
                    None => break,
                };
                if !sequence_name(cur_path) {
                    break;
                }
                i += cur_path.len_utf8();
            }
            if text[i..].starts_with(':') && !text[i..].starts_with("::") {
                i += 1;
                if i < text.len() {
                    let cur_path = match text[i..].chars().next() {
                        Some(cur_path) => cur_path,
                        None => break,
                    };
                    if cur_path == '*' {
                        i += 1;
                    } else if start_name(cur_path) {
                        i += cur_path.len_utf8();
                        while i < text.len() {
                            let cur_path = match text[i..].chars().next() {
                                Some(cur_path) => cur_path,
                                None => break,
                            };
                            if !sequence_name(cur_path) {
                                break;
                            }
                            i += cur_path.len_utf8();
                        }
                    } else {
                        return Err(xpath_syntax(i, "nom local attendu"));
                    }
                } else {
                    return Err(xpath_syntax(start, "nom local attendu"));
                }
            }
            push(&mut out, TokenKind::Name(text[start..i].to_owned()));
            continue;
        }
        let (n, kind) = if text[i..].starts_with("//") {
            (2, TokenKind::DoubleSlash)
        } else if text[i..].starts_with("::") {
            (2, TokenKind::Axis)
        } else if text[i..].starts_with("!=") {
            (2, TokenKind::Different)
        } else if text[i..].starts_with("<=") {
            (2, TokenKind::LessEqual)
        } else if text[i..].starts_with(">=") {
            (2, TokenKind::GreaterEqual)
        } else {
            (
                c.len_utf8(),
                match c {
                    '=' => TokenKind::Equal,
                    '<' => TokenKind::Less,
                    '>' => TokenKind::Greater,
                    _ => TokenKind::Sym(c),
                },
            )
        };
        i += n;
        push(&mut out, kind);
    }
    out.push(Token {
        kind: TokenKind::End,
        start: text.len(),
    });
    Ok(out)
}

type TokenPredicate = fn(&TokenKind) -> bool;
type XPathOperator = (&'static str, TokenPredicate);

struct Parser<'a> {
    text: &'a str,
    ts: Vec<Token>,
    i: usize,
    depth: usize,
    max_depth: usize,
    max: usize,
    prefixes: &'a Prefixes,
}
impl<'a> Parser<'a> {
    fn current(&self) -> &TokenKind {
        &self.ts[self.i].kind
    }
    fn takes(&mut self) -> TokenKind {
        let g = self.ts[self.i].kind.clone();
        if !matches!(g, TokenKind::End) {
            self.i += 1;
        }
        g
    }
    fn sym(&mut self, c: char) -> bool {
        if self.current() == &TokenKind::Sym(c) {
            self.takes();
            true
        } else {
            false
        }
    }
    fn level(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<Expr, XPathError>,
    ) -> Result<Expr, XPathError> {
        self.depth += 1;
        self.max_depth = self.max_depth.max(self.depth);
        if self.depth > self.max {
            return Err(XPathError::LimitExceeded {
                limit: XPathLimit::Depth,
            });
        }
        let r = f(self);
        self.depth -= 1;
        r
    }
    fn parse(&mut self) -> Result<Expr, XPathError> {
        let e = self.or()?;
        if !matches!(self.current(), TokenKind::End) {
            return Err(xpath_syntax(self.ts[self.i].start, "jeton inattendu"));
        }
        Ok(e)
    }
    fn binary(
        &mut self,
        lower: fn(&mut Self) -> Result<Expr, XPathError>,
        ops: &[XPathOperator],
    ) -> Result<Expr, XPathError> {
        let mut e = lower(self)?;
        loop {
            let found = ops
                .iter()
                .find(|(s, p)| p(self.current()).then_some(*s).is_some())
                .map(|(s, _)| *s);
            let Some(op) = found else { break };
            self.takes();
            let r = lower(self)?;
            match &mut e {
                Expr::Binary(previous, operands) if *previous == op => operands.push(r),
                _ => e = Expr::Binary(op, vec![e, r]),
            }
        }
        Ok(e)
    }
    fn or(&mut self) -> Result<Expr, XPathError> {
        self.binary(
            Self::and,
            &[("or", |g| matches!(g,TokenKind::Name(n) if n=="or"))],
        )
    }
    fn and(&mut self) -> Result<Expr, XPathError> {
        self.binary(
            Self::equal,
            &[("and", |g| matches!(g,TokenKind::Name(n) if n=="and"))],
        )
    }
    fn equal(&mut self) -> Result<Expr, XPathError> {
        self.binary(
            Self::relation,
            &[
                ("=", |g| matches!(g, TokenKind::Equal)),
                ("!=", |g| matches!(g, TokenKind::Different)),
            ],
        )
    }
    fn relation(&mut self) -> Result<Expr, XPathError> {
        self.binary(
            Self::add,
            &[
                ("<", |g| matches!(g, TokenKind::Less)),
                ("<=", |g| matches!(g, TokenKind::LessEqual)),
                (">", |g| matches!(g, TokenKind::Greater)),
                (">=", |g| matches!(g, TokenKind::GreaterEqual)),
            ],
        )
    }
    fn add(&mut self) -> Result<Expr, XPathError> {
        self.binary(
            Self::mul,
            &[
                ("+", |g| g == &TokenKind::Sym('+')),
                ("-", |g| g == &TokenKind::Sym('-')),
            ],
        )
    }
    fn mul(&mut self) -> Result<Expr, XPathError> {
        self.binary(
            Self::unary,
            &[
                ("*", |g| g == &TokenKind::Sym('*')),
                ("div", |g| matches!(g,TokenKind::Name(n) if n=="div")),
                ("mod", |g| matches!(g,TokenKind::Name(n) if n=="mod")),
            ],
        )
    }
    fn unary(&mut self) -> Result<Expr, XPathError> {
        let mut signs = 0usize;
        while self.sym('-') {
            signs = signs.saturating_add(1);
        }
        let e = self.union()?;
        Ok(if signs == 0 {
            e
        } else {
            Expr::Unary(signs, Box::new(e))
        })
    }
    fn union(&mut self) -> Result<Expr, XPathError> {
        self.binary(Self::expr_path, &[("|", |g| g == &TokenKind::Sym('|'))])
    }
    fn expr_path(&mut self) -> Result<Expr, XPathError> {
        if self.sym('/') || matches!(self.current(), TokenKind::DoubleSlash) {
            let descendant = matches!(self.current(), TokenKind::DoubleSlash);
            if descendant {
                self.takes();
            }
            if descendant && matches!(self.current(), TokenKind::End) {
                return Err(xpath_syntax(self.text.len(), "pas après // attendu"));
            }
            let mut ps = Vec::new();
            if can_start_step(self.current()) {
                let mut p = self.step(XPathAxis::Child)?;
                if descendant {
                    ps.push(XPathStep {
                        axis: XPathAxis::DescendantOrSelf,
                        test: TestXPath::Node,
                        predicates: vec![],
                    });
                }
                ps.append(&mut p);
                self.path_sequence(&mut ps)?;
            }
            return Ok(Expr::Path {
                absolute: true,
                base: None,
                step: ps,
            });
        }
        if matches!(
            self.current(),
            TokenKind::Sym('.') | TokenKind::Sym('@') | TokenKind::Sym('*')
        ) || matches!(self.current(),TokenKind::Name(n) if n==".." || matches!(n.as_str(), "node" | "text" | "comment" | "processing-instruction") && self.ts.get(self.i + 1).is_some_and(|x| x.kind == TokenKind::Sym('(')))
            || (matches!(self.current(), TokenKind::Name(_))
                && !matches!(
                    self.ts.get(self.i + 1).map(|t| &t.kind),
                    Some(TokenKind::Sym('('))
                ))
        {
            let mut ps = self.step(XPathAxis::Child)?;
            self.path_sequence(&mut ps)?;
            return Ok(Expr::Path {
                absolute: false,
                base: None,
                step: ps,
            });
        }
        let mut prim = self.primary()?;
        let filters = self.predicates()?;
        if !filters.is_empty() {
            prim = Expr::Filter(Box::new(prim), filters);
        }
        let mut ps = Vec::new();
        if self.sym('/') {
            let mut p = self.step(XPathAxis::Child)?;
            ps.append(&mut p);
            self.path_sequence(&mut ps)?;
            return Ok(Expr::Path {
                absolute: false,
                base: Some(Box::new(prim)),
                step: ps,
            });
        }
        if matches!(self.current(), TokenKind::DoubleSlash) {
            self.takes();
            ps.push(XPathStep {
                axis: XPathAxis::DescendantOrSelf,
                test: TestXPath::Node,
                predicates: vec![],
            });
            let mut p = self.step(XPathAxis::Child)?;
            ps.append(&mut p);
            self.path_sequence(&mut ps)?;
            return Ok(Expr::Path {
                absolute: false,
                base: Some(Box::new(prim)),
                step: ps,
            });
        }
        Ok(prim)
    }
    fn path_sequence(&mut self, ps: &mut Vec<XPathStep>) -> Result<(), XPathError> {
        loop {
            if self.sym('/') {
                if !can_start_step(self.current()) {
                    break;
                }
                let mut p = self.step(XPathAxis::Child)?;
                ps.append(&mut p);
            } else if matches!(self.current(), TokenKind::DoubleSlash) {
                self.takes();
                ps.push(XPathStep {
                    axis: XPathAxis::DescendantOrSelf,
                    test: TestXPath::Node,
                    predicates: vec![],
                });
                if !can_start_step(self.current()) {
                    return Err(xpath_syntax(self.text.len(), "pas après // attendu"));
                }
                let mut p = self.step(XPathAxis::Child)?;
                ps.append(&mut p);
            } else {
                break;
            }
        }
        Ok(())
    }
    fn step(&mut self, def: XPathAxis) -> Result<Vec<XPathStep>, XPathError> {
        let mut axis = def;
        if matches!(self.current(),TokenKind::Name(n) if n=="..") {
            self.takes();
            return Ok(vec![XPathStep {
                axis: XPathAxis::Parent,
                test: TestXPath::Node,
                predicates: self.predicates()?,
            }]);
        }
        if matches!(self.current(), TokenKind::Sym('.')) {
            self.takes();
            return Ok(vec![XPathStep {
                axis: XPathAxis::SelfAxis,
                test: TestXPath::Node,
                predicates: self.predicates()?,
            }]);
        }
        if self.sym('@') {
            axis = XPathAxis::Attribute;
        } else if let TokenKind::Name(n) = self.current().clone()
            && matches!(
                self.ts.get(self.i + 1).map(|x| &x.kind),
                Some(TokenKind::Axis)
            )
        {
            self.takes();
            self.takes();
            axis = match n.as_str() {
                "child" => XPathAxis::Child,
                "descendant" => XPathAxis::Descendant,
                "parent" => XPathAxis::Parent,
                "ancestor" => XPathAxis::Ancestor,
                "following-sibling" => XPathAxis::FollowingSibling,
                "preceding-sibling" => XPathAxis::PrecedingSibling,
                "following" => XPathAxis::Following,
                "preceding" => XPathAxis::Preceding,
                "self" => XPathAxis::SelfAxis,
                "descendant-or-self" => XPathAxis::DescendantOrSelf,
                "ancestor-or-self" => XPathAxis::AncestorOrSelf,
                "attribute" => XPathAxis::Attribute,
                "namespace" => XPathAxis::Namespace,
                _ => {
                    return Err(xpath_syntax(
                        self.ts[self.i - 2].start,
                        "axe XPath inconnu",
                    ));
                }
            };
        }
        let test = match self.takes() {
            TokenKind::Sym('*') => TestXPath::All,
            TokenKind::Sym('.') => TestXPath::Node,
            TokenKind::Name(n) if n == "node" && self.sym('(') => {
                self.sym(')');
                TestXPath::Node
            }
            TokenKind::Name(n) if n == "text" && self.sym('(') => {
                self.sym(')');
                TestXPath::Text
            }
            TokenKind::Name(n) if n == "comment" && self.sym('(') => {
                if !self.sym(')') {
                    return Err(xpath_syntax(self.ts[self.i].start, "')' attendu"));
                }
                TestXPath::Comment
            }
            TokenKind::Name(n) if n == "processing-instruction" && self.sym('(') => {
                if !self.sym(')') {
                    if !matches!(self.takes(), TokenKind::Chain(_)) {
                        return Err(xpath_syntax(self.ts[self.i].start, "cible attendue"));
                    }
                    if !self.sym(')') {
                        return Err(xpath_syntax(self.ts[self.i].start, "')' attendu"));
                    }
                }
                TestXPath::ProcessingInstruction
            }
            TokenKind::Name(n) => {
                let (p, l) = n
                    .split_once(':')
                    .map_or((None, n.as_str()), |(p, l)| (Some(p.to_owned()), l));
                if l == "*" {
                    let path_prefix = p.clone().unwrap_or_else(String::new);
                    if self.prefixes.module(&path_prefix).is_none() {
                        return Err(XPathError::UnknownPrefix { path_prefix });
                    }
                    return Ok(vec![XPathStep {
                        axis,
                        test: TestXPath::AllOfModule(path_prefix),
                        predicates: self.predicates()?,
                    }]);
                }
                if let Some(ref prefix) = p
                    && self.prefixes.module(prefix).is_none()
                {
                    return Err(XPathError::UnknownPrefix {
                        path_prefix: prefix.clone(),
                    });
                }
                TestXPath::Name(p, l.to_owned())
            }
            _ => {
                return Err(xpath_syntax(
                    if matches!(self.current(), TokenKind::End) {
                        self.text.len()
                    } else {
                        self.ts[self.i.saturating_sub(1)].start
                    },
                    "test de nœud attendu",
                ));
            }
        };
        Ok(vec![XPathStep {
            axis,
            test,
            predicates: self.predicates()?,
        }])
    }
    fn predicates(&mut self) -> Result<Vec<Expr>, XPathError> {
        let mut p = Vec::new();
        while self.sym('[') {
            if matches!(self.current(), TokenKind::End) {
                return Err(xpath_syntax(
                    self.text.len(),
                    "expression de prédicat attendue",
                ));
            }
            let e = self.level(|s| s.or())?;
            if !self.sym(']') {
                let position = if matches!(self.current(), TokenKind::End) {
                    self.text.len()
                } else {
                    self.ts[self.i].start
                };
                return Err(xpath_syntax(position, "']' attendu"));
            }
            p.push(e);
        }
        Ok(p)
    }
    fn arguments(&mut self) -> Result<Vec<Expr>, XPathError> {
        self.depth += 1;
        self.max_depth = self.max_depth.max(self.depth);
        if self.depth > self.max {
            return Err(XPathError::LimitExceeded {
                limit: XPathLimit::Depth,
            });
        }
        let r = (|| {
            let mut a = Vec::new();
            if !self.sym(')') {
                loop {
                    a.push(self.or()?);
                    if self.sym(')') {
                        break;
                    }
                    if !self.sym(',') {
                        return Err(xpath_syntax(self.ts[self.i].start, "',' attendu"));
                    }
                }
            }
            Ok(a)
        })();
        self.depth -= 1;
        r
    }
    fn primary(&mut self) -> Result<Expr, XPathError> {
        match self.takes() {
            TokenKind::Count(n) => Ok(Expr::Count(n)),
            TokenKind::Chain(s) => Ok(Expr::Chain(s)),
            TokenKind::Sym('$') => match self.takes() {
                TokenKind::Name(n) => Ok(Expr::Variable(n)),
                _ => Err(xpath_syntax(
                    self.ts[self.i].start,
                    "nom de variable attendu",
                )),
            },
            TokenKind::Sym('(') => {
                let e = self.level(|s| s.or())?;
                if !self.sym(')') {
                    return Err(xpath_syntax(self.ts[self.i].start, "')' attendu"));
                }
                let predicates = self.predicates()?;
                if predicates.is_empty() {
                    Ok(e)
                } else {
                    Ok(Expr::Filter(Box::new(e), predicates))
                }
            }
            TokenKind::Name(n) if self.sym('(') => {
                let args = self.arguments()?;
                Ok(Expr::Call(n, args))
            }
            TokenKind::Name(n) => {
                let (p, l) = n
                    .split_once(':')
                    .map_or((None, n.as_str()), |(p, l)| (Some(p.to_owned()), l));
                if let Some(ref prefix) = p
                    && self.prefixes.module(prefix).is_none()
                {
                    return Err(XPathError::UnknownPrefix {
                        path_prefix: prefix.clone(),
                    });
                }
                Ok(Expr::Path {
                    absolute: false,
                    base: None,
                    step: vec![XPathStep {
                        axis: XPathAxis::Child,
                        test: TestXPath::Name(p, l.to_owned()),
                        predicates: self.predicates()?,
                    }],
                })
            }
            _ => Err(xpath_syntax(
                if matches!(self.current(), TokenKind::End) {
                    self.text.len()
                } else {
                    self.ts[self.i.saturating_sub(1)].start
                },
                "expression attendue",
            )),
        }
    }
}

impl Expression {
    /// Analyse `text` avec les limites par défaut ([`XPathLimits::default`]).
    ///
    /// XPath 1.0 complet : les 13 axes, les prédicats, les opérateurs (`or`, `and`, `=`, `!=`, `<`,
    /// `<=`, `>`, `>=`, `+`, `-`, `*`, `div`, `mod`, `|`, `-` unaire), les littéraux, les variables
    /// `$name`, les appels de fonction. Les préfixes viennent de `prefixes` ; un préfixe absent est
    /// une erreur (`RFC7950-6.4-MUST-2`, `RFC7950-6.4-MUST-3`). Les noms de fonctions ne sont
    /// **pas** contrôlés ici (une fonction ajoutée par `with_function` n'est connue qu'à
    /// l'évaluation) : `UnknownFunction` ne vient que d'`evaluate`.
    ///
    /// Erreurs : `Syntax { position, reason }` (position = décalage en octets UTF-8 du premier
    /// caractère fautif, égal à la longueur du texte si l'expression se termine trop tôt ; le texte
    /// vide est une erreur à la position 0), `UnknownPrefix`,
    /// `LimitExceeded { Depth | TextLength }`. Complexité O(longueur du texte).
    ///
    /// ```no_run
    /// use nos_data::xpath::{Expression, Prefixes};
    /// # fn exemple() -> Result<(), nos_data::errors::XPathError> {
    /// let p = Prefixes::new().with("ex", "ex-reseau");
    /// let e = Expression::parse("count(/ex:reseau/interface) > 0", &p)?;
    /// assert_eq!(e.text(), "count(/ex:reseau/interface) > 0");
    /// assert!(Expression::parse("autre:x", &p).is_err()); // préfixe unknown
    /// # Ok(()) }
    /// ```
    pub fn parse(text: &str, prefixes: &Prefixes) -> Result<Expression, XPathError> {
        Self::parse_with_limits(text, prefixes, &XPathLimits::default())
    }

    /// Comme [`Expression::parse`] avec des limites choisies (`text_length` borne le texte,
    /// `depth` l'imbrication).
    ///
    /// ```no_run
    /// use nos_data::xpath::{Expression, XPathLimits, Prefixes};
    /// # fn exemple() {
    /// let l = XPathLimits { text_length: 8, ..XPathLimits::default() };
    /// assert!(Expression::parse_with_limits("a/b/c/d/e/f", &Prefixes::new(), &l).is_err());
    /// # }
    /// ```
    pub fn parse_with_limits(
        text: &str,
        prefixes: &Prefixes,
        limits: &XPathLimits,
    ) -> Result<Expression, XPathError> {
        if text.len() > limits.text_length {
            return Err(XPathError::LimitExceeded {
                limit: XPathLimit::TextLength,
            });
        }
        let ts = lex(text)?;
        let mut parser = Parser {
            text,
            ts,
            i: 0,
            depth: 0,
            max_depth: 0,
            max: limits.depth,
            prefixes,
        };
        let tree = parser.parse()?;
        let parse_depth = parser.max_depth;
        Ok(Expression {
            text: text.to_owned(),
            prefixes: prefixes.clone(),
            tree,
            parse_depth,
        })
    }

    /// Texte de l'expression, tel que reçu.
    ///
    /// ```no_run
    /// # fn exemple(e: &nos_data::xpath::Expression) { let _t: &str = e.text(); }
    /// ```
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Table de préfixes de l'expression.
    ///
    /// ```no_run
    /// # fn exemple(e: &nos_data::xpath::Expression) { let _p = e.prefixes(); }
    /// ```
    pub fn prefixes(&self) -> &Prefixes {
        &self.prefixes
    }

    /// Évalue l'expression : le nœud de contexte est celui du contexte (position 1, taille 1).
    ///
    /// Erreurs : voir le tableau du module. Complexité : bornée par `limits.steps`.
    ///
    /// ```no_run
    /// use nos_data::xpath::{XPathContext, Expression, XPathValue};
    /// # fn exemple(e: &Expression, c: &XPathContext<'_>) -> Result<(), nos_data::errors::XPathError> {
    /// match e.evaluate(c)? {
    ///     XPathValue::Nodes(n) => println!("{} nœud(s)", n.len()),
    ///     other => println!("{autre:?}"),
    /// }
    /// # Ok(()) }
    /// ```
    pub fn evaluate(&self, context: &XPathContext<'_>) -> Result<XPathValue, XPathError> {
        if !context.node.is_root() && context.tree.obtain(&context.node).is_none() {
            return Err(XPathError::NodeUnknown {
                path: context.node.clone(),
            });
        }
        verify_schema_prefixes(context, &self.prefixes, &self.tree)?;
        if self.parse_depth.max(expr_depth(&self.tree, 0))
            > context.limits.depth
        {
            return Err(XPathError::LimitExceeded {
                limit: XPathLimit::Depth,
            });
        }
        {
            let focus = Focus {
                node: &context.node,
                position: context.position,
                last: context.context_size,
            };
            evaluate_expr(
                &self.tree,
                context,
                &self.prefixes,
                &mut EvalState::new(context),
                &focus,
            )
        }
    }

    /// Évalue puis convertit par `boolean()` : c'est le résultat d'un `must` ou d'un `when`.
    ///
    /// ```no_run
    /// # fn exemple(e: &nos_data::xpath::Expression, c: &nos_data::xpath::XPathContext<'_>) {
    /// let _vrai: Result<bool, _> = e.evaluate_boolean(c);
    /// # }
    /// ```
    pub fn evaluate_boolean(&self, context: &XPathContext<'_>) -> Result<bool, XPathError> {
        Ok(self.evaluate(context)?.as_boolean())
    }

    /// Évalue et rend l'ensemble de nœuds (sans doublon, en ordre du document). `Type` si le
    /// résultat n'est pas un ensemble de nœuds.
    ///
    /// ```no_run
    /// # fn exemple(e: &nos_data::xpath::Expression, c: &nos_data::xpath::XPathContext<'_>) {
    /// let _noeuds: Result<Vec<nos_data::path::DataPath>, _> = e.evaluate_nodes(c);
    /// # }
    /// ```
    pub fn evaluate_nodes(
        &self,
        context: &XPathContext<'_>,
    ) -> Result<Vec<DataPath>, XPathError> {
        match self.evaluate(context)? {
            XPathValue::Nodes(n) => Ok(n),
            _ => Err(xpath_type("un ensemble de nœuds était attendu")),
        }
    }
}

/// Contexte d'évaluation : l'arbre accessible, le nœud de contexte, les variables, les fonctions
/// ajoutées et les limites.
///
/// ```no_run
/// use nos_data::path::DataPath;
/// use nos_data::xpath::{XPathContext, XPathValue};
/// # fn exemple(a: &nos_data::tree::DataTree) {
/// let c = XPathContext::new(a, &DataPath::root())
///     .with_variable("seuil", XPathValue::Count(10.0));
/// assert!(c.variable("seuil").is_some());
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct XPathContext<'a> {
    tree: &'a DataTree,
    node: DataPath,
    current: DataPath,
    position: usize,
    context_size: usize,
    variables: BTreeMap<String, XPathValue>,
    functions: BTreeMap<String, Arc<dyn XPathFunction>>,
    limits: XPathLimits,
    masks: Vec<DataPath>,
    dummies: Vec<DataPath>,
}

impl<'a> XPathContext<'a> {
    /// Contexte sur `tree` avec `context_node` comme nœud de contexte (la racine : chemin vide),
    /// sans variable ni fonction ajoutée, avec les limites par défaut. Aucun contrôle ici : un
    /// nœud de contexte absent de l'arbre est signalé à l'évaluation (`NodeUnknown`).
    ///
    /// ```no_run
    /// use nos_data::path::DataPath;
    /// use nos_data::xpath::XPathContext;
    /// # fn exemple(a: &nos_data::tree::DataTree) {
    /// let c = XPathContext::new(a, &DataPath::root());
    /// assert!(c.context_node().is_root());
    /// # }
    /// ```
    pub fn new(tree: &'a DataTree, context_node: &DataPath) -> XPathContext<'a> {
        XPathContext {
            tree,
            node: context_node.clone(),
            current: context_node.clone(),
            position: 1,
            context_size: 1,
            variables: BTreeMap::new(),
            functions: BTreeMap::new(),
            limits: XPathLimits::default(),
            masks: Vec::new(),
            dummies: Vec::new(),
        }
    }

    /// Définit la variable `$name` (sans le `$`) ; une variable déjà définie est remplacée. Usage :
    /// templates de J3.
    ///
    /// ```no_run
    /// use nos_data::xpath::XPathValue;
    /// # fn exemple(c: nos_data::xpath::XPathContext<'_>) {
    /// let c = c.with_variable("nom", XPathValue::Chain("eth0".to_owned()));
    /// assert!(c.variable("nom").is_some());
    /// # }
    /// ```
    pub fn with_variable(mut self, name: &str, value: XPathValue) -> XPathContext<'a> {
        self.variables.insert(name.to_owned(), value);
        self
    }

    /// Remplace les limites.
    ///
    /// ```no_run
    /// use nos_data::xpath::XPathLimits;
    /// # fn exemple(c: nos_data::xpath::XPathContext<'_>) {
    /// let c = c.with_limits(XPathLimits { steps: 1000, ..XPathLimits::default() });
    /// assert_eq!(c.limits().steps, 1000);
    /// # }
    /// ```
    pub fn with_limits(mut self, limits: XPathLimits) -> XPathContext<'a> {
        self.limits = limits;
        self
    }

    /// Ajoute la fonction `name` (sans préfixe) ; une fonction de même nom est remplacée. Elle ne
    /// remplace jamais une fonction de base ni de RFC 7950 §10.
    ///
    /// ```no_run
    /// use std::sync::Arc;
    /// use nos_data::xpath::XPathFunction;
    /// # fn exemple(c: nos_data::xpath::XPathContext<'_>, f: Arc<dyn XPathFunction>) {
    /// let c = c.with_function("compare", f);
    /// assert!(c.function("compare").is_some());
    /// # }
    /// ```
    pub fn with_function(
        mut self,
        name: &str,
        function: Arc<dyn XPathFunction>,
    ) -> XPathContext<'a> {
        self.functions.insert(name.to_owned(), function);
        self
    }

    /// Retire de l'arbre accessible les nœuds de `paths` **et leurs descendants** (ils ne sont plus
    /// trouvés par aucun pas, aucun axe, aucune fonction). Un chemin absent de l'arbre est ignoré.
    /// Règle de RFC 7950 §7.21.5 : l'arbre accessible exclut les nœuds dont le `when` est faux ; pour
    /// un `when` d'un `uses`, `augment`, `choice` ou `case`, l'arbre est aussi modifié « tentativement »
    /// en retirant les instances des nœuds ajoutés par cet énoncé. Appels répétés : les masques
    /// s'additionnent.
    ///
    /// ```no_run
    /// use nos_data::path::DataPath;
    /// # fn exemple(c: nos_data::xpath::XPathContext<'_>, bogus: Vec<DataPath>) {
    /// let c = c.with_masked_nodes(bogus);
    /// assert!(c.masked_nodes().len() <= 1_000_000);
    /// # }
    /// ```
    pub fn with_masked_nodes(mut self, paths: Vec<DataPath>) -> XPathContext<'a> {
        self.masks.extend(paths);
        self
    }

    /// Remplace dans l'arbre accessible chaque nœud de `paths` par un **nœud factice** : même nom,
    /// sans valeur ni enfant. Règle de RFC 7950 §7.21.5 pour le `when` d'un nœud de données :
    /// le nœud de contexte est un nœud factice. Un chemin **absent** de l'arbre est **ignoré** (rien
    /// n'est créé) : la validation de J2 n'évalue que des nœuds présents. Un masque l'emporte sur un
    /// nœud factice.
    ///
    /// ```no_run
    /// use nos_data::path::DataPath;
    /// # fn exemple(c: nos_data::xpath::XPathContext<'_>, node: DataPath) {
    /// let c = c.with_dummy_nodes(vec![node]);
    /// assert_eq!(c.dummy_nodes().len(), 1);
    /// # }
    /// ```
    pub fn with_dummy_nodes(mut self, paths: Vec<DataPath>) -> XPathContext<'a> {
        self.dummies.extend(paths);
        self
    }

    /// Les chemins masqués.
    ///
    /// ```no_run
    /// # fn exemple(c: &nos_data::xpath::XPathContext<'_>) { let _m = c.masked_nodes(); }
    /// ```
    pub fn masked_nodes(&self) -> &[DataPath] {
        &self.masks
    }

    /// Les chemins remplacés par un nœud factice.
    ///
    /// ```no_run
    /// # fn exemple(c: &nos_data::xpath::XPathContext<'_>) { let _f = c.dummy_nodes(); }
    /// ```
    pub fn dummy_nodes(&self) -> &[DataPath] {
        &self.dummies
    }

    /// L'arbre accessible.
    ///
    /// ```no_run
    /// # fn exemple(c: &nos_data::xpath::XPathContext<'_>) { let _a = c.tree(); }
    /// ```
    pub fn tree(&self) -> &'a DataTree {
        self.tree
    }

    /// Le nœud de contexte (aussi la valeur de `current()`).
    ///
    /// ```no_run
    /// # fn exemple(c: &nos_data::xpath::XPathContext<'_>) { let _n = c.context_node(); }
    /// ```
    pub fn context_node(&self) -> &DataPath {
        &self.node
    }

    /// Les limites en vigueur.
    ///
    /// ```no_run
    /// # fn exemple(c: &nos_data::xpath::XPathContext<'_>) { let _l = c.limits(); }
    /// ```
    pub fn limits(&self) -> &XPathLimits {
        &self.limits
    }

    /// Valeur de la variable `$name`, si elle est définie.
    ///
    /// ```no_run
    /// # fn exemple(c: &nos_data::xpath::XPathContext<'_>) { assert!(c.variable("absente").is_none()); }
    /// ```
    pub fn variable(&self, name: &str) -> Option<&XPathValue> {
        self.variables.get(name)
    }

    /// Fonction ajoutée de ce nom, si elle existe.
    ///
    /// ```no_run
    /// # fn exemple(c: &nos_data::xpath::XPathContext<'_>) { assert!(c.function("absente").is_none()); }
    /// ```
    pub fn function(&self, name: &str) -> Option<&Arc<dyn XPathFunction>> {
        self.functions.get(name)
    }
}

fn xpath_type(reason: &str) -> XPathError {
    XPathError::Type {
        reason: reason.to_owned(),
    }
}
fn xpath_syntax(position: usize, reason: &str) -> XPathError {
    XPathError::Syntax {
        position,
        reason: reason.to_owned(),
    }
}

fn expr_depth(expr: &Expr, level: usize) -> usize {
    let mut max = level;
    let mut pending = vec![(expr, level)];
    while let Some((e, depth)) = pending.pop() {
        max = max.max(depth);
        match e {
            Expr::Call(_, args) => pending.extend(args.iter().map(|x| (x, depth + 1))),
            Expr::Path { base, step, .. } => {
                pending.extend(base.iter().map(|x| (x.as_ref(), depth)));
                pending.extend(
                    step.iter()
                        .flat_map(|step| step.predicates.iter().map(|x| (x, depth + 1))),
                );
            }
            Expr::Filter(base, predicates) => {
                pending.push((base, depth));
                pending.extend(predicates.iter().map(|x| (x, depth + 1)));
            }
            Expr::Unary(_, x) => pending.push((x, depth)),
            Expr::Binary(_, xs) => pending.extend(xs.iter().map(|x| (x, depth))),
            _ => {}
        }
    }
    max
}

fn verify_schema_prefixes(
    c: &XPathContext<'_>,
    p: &Prefixes,
    expr: &Expr,
) -> Result<(), XPathError> {
    let mut prefixes = Vec::new();
    let mut pending = vec![expr];
    while let Some(expr) = pending.pop() {
        match expr {
            Expr::Path { base, step, .. } => {
                if let Some(base) = base {
                    pending.push(base);
                }
                for step in step {
                    match &step.test {
                        TestXPath::Name(Some(pre), _) | TestXPath::AllOfModule(pre) => {
                            prefixes.push(pre.clone())
                        }
                        _ => {}
                    }
                    pending.extend(step.predicates.iter());
                }
            }
            Expr::Filter(base, predicates) => {
                pending.push(base);
                pending.extend(predicates.iter());
            }
            Expr::Call(_, args) => pending.extend(args.iter()),
            Expr::Unary(_, e) => pending.push(e),
            Expr::Binary(_, xs) => pending.extend(xs.iter()),
            _ => {}
        }
    }
    for prefix in prefixes {
        let Some(module) = p.module(&prefix) else {
            continue;
        };
        if c.tree.schema().module(module).is_none() {
            return Err(XPathError::UnknownPrefix { path_prefix: prefix });
        }
    }
    Ok(())
}
fn chain_xpath(text: String, c: &XPathContext<'_>) -> Result<XPathValue, XPathError> {
    if text.len() > c.limits.text_length {
        return Err(XPathError::LimitExceeded {
            limit: XPathLimit::TextLength,
        });
    }
    Ok(XPathValue::Chain(text))
}

fn evaluate_expr(
    expr: &Expr,
    c: &XPathContext<'_>,
    p: &Prefixes,
    st: &mut EvalState,
    focus: &Focus,
) -> Result<XPathValue, XPathError> {
    st.step(c)?;
    match expr {
        Expr::Count(n) => Ok(XPathValue::Count(count_from_string(n))),
        Expr::Chain(s) => Ok(XPathValue::Chain(s.clone())),
        Expr::Variable(n) => c
            .variable(n)
            .cloned()
            .ok_or_else(|| XPathError::AbsentVariable { name: n.clone() }),
        Expr::Unary(n, e) => {
            let v = evaluate_expr(e, c, p, st, focus)?.in_count(c)?;
            Ok(XPathValue::Count(if n % 2 == 0 { v } else { -v }))
        }
        Expr::Binary(op, operands) => {
            let mut values = operands.iter();
            let mut result = evaluate_expr(
                values.next().ok_or_else(|| xpath_type("suite vide"))?,
                c,
                p,
                st,
                focus,
            )?;
            for operand in values {
                if *op == "and" && !result.as_boolean() {
                    return Ok(XPathValue::Boolean(false));
                }
                if *op == "or" && result.as_boolean() {
                    return Ok(XPathValue::Boolean(true));
                }
                let y = evaluate_expr(operand, c, p, st, focus)?;
                result = match *op {
                    "and" => Ok(XPathValue::Boolean(y.as_boolean())),
                    "or" => Ok(XPathValue::Boolean(y.as_boolean())),
                    "|" => {
                        let (XPathValue::Nodes(mut l), XPathValue::Nodes(r)) = (result, y)
                        else {
                            return Err(xpath_type("union exige des ensembles de nœuds"));
                        };
                        l.extend(r);
                        sort_set(&mut l, c, st)?;
                        check_size(c, l.len())?;
                        Ok(XPathValue::Nodes(l))
                    }
                    "=" | "!=" | "<" | "<=" | ">" | ">=" => {
                        Ok(XPathValue::Boolean(compare_xpath(&result, &y, op, c, st)?))
                    }
                    "+" | "-" | "*" | "div" | "mod" => {
                        let (a, b) = (result.in_count(c)?, y.in_count(c)?);
                        Ok(XPathValue::Count(match *op {
                            "+" => a + b,
                            "-" => a - b,
                            "*" => a * b,
                            "div" => a / b,
                            _ => a % b,
                        }))
                    }
                    _ => Err(xpath_type("opérateur inconnu")),
                }?;
            }
            Ok(result)
        }
        Expr::Path { absolute, base, step } => {
            let seeds = if let Some(b) = base {
                match evaluate_expr(b, c, p, st, focus)? {
                    XPathValue::Nodes(v) => v,
                    _ => return Err(xpath_type("chemin exige un ensemble de nœuds")),
                }
            } else if *absolute {
                vec![DataPath::root()]
            } else {
                vec![focus.node.clone()]
            };
            evaluate_step(seeds, step, c, p, st)
        }
        Expr::Filter(base, predicates) => {
            let mut nodes = match evaluate_expr(base, c, p, st, focus)? {
                XPathValue::Nodes(nodes) => nodes,
                _ => return Err(xpath_type("filtre exige un ensemble de nœuds")),
            };
            for pred in predicates {
                let size = nodes.len();
                let mut kept = Vec::new();
                for (i, node) in nodes.into_iter().enumerate() {
                    let local_focus = Focus {
                        node: &node,
                        position: i + 1,
                        last: size,
                    };
                    st.depth += 1;
                    if st.depth > c.limits.depth {
                        st.depth -= 1;
                        return Err(XPathError::LimitExceeded {
                            limit: XPathLimit::Depth,
                        });
                    }
                    let shortcut = predicate_sibling(pred, &local_focus, c, p, st)?;
                    let value = match shortcut {
                        Some(b) => XPathValue::Boolean(b),
                        None => evaluate_expr(pred, c, p, st, &local_focus)?,
                    };
                    st.depth -= 1;
                    if matches!(value, XPathValue::Count(n) if n == local_focus.position as f64)
                        || (!matches!(value, XPathValue::Count(_)) && value.as_boolean())
                    {
                        kept.push(node);
                    }
                }
                nodes = kept;
            }
            check_size(c, nodes.len())?;
            Ok(XPathValue::Nodes(nodes))
        }
        Expr::Call(n, args) => {
            st.depth += 1;
            if st.depth > c.limits.depth {
                st.depth -= 1;
                return Err(XPathError::LimitExceeded {
                    limit: XPathLimit::Depth,
                });
            }
            let mut vals = Vec::with_capacity(args.len());
            for a in args {
                vals.push(evaluate_expr(a, c, p, st, focus)?);
            }
            let result = call(n, &vals, c, p, st, focus);
            st.depth -= 1;
            result
        }
    }
}

#[derive(Clone)]
struct Focus<'a> {
    node: &'a DataPath,
    position: usize,
    last: usize,
}
struct EvalState {
    rank: std::sync::OnceLock<HashMap<DataPath, usize>>,
    sibling_groups: HashMap<DataPath, Vec<DataPath>>,
    index_siblings: HashMap<DataPath, HashMap<DataPath, usize>>,
    steps: u64,
    depth: usize,
}
impl EvalState {
    fn new(_: &XPathContext<'_>) -> Self {
        Self {
            rank: std::sync::OnceLock::new(),
            sibling_groups: HashMap::new(),
            index_siblings: HashMap::new(),
            steps: 0,
            depth: 0,
        }
    }
    fn step(&mut self, c: &XPathContext<'_>) -> Result<(), XPathError> {
        self.steps = self.steps.saturating_add(1);
        if self.steps > c.limits.steps {
            Err(XPathError::LimitExceeded {
                limit: XPathLimit::Steps,
            })
        } else {
            Ok(())
        }
    }
    fn rank(&mut self, c: &XPathContext<'_>, p: &DataPath) -> Result<usize, XPathError> {
        if self.rank.get().is_none() {
            let mut rank = HashMap::new();
            rank.insert(DataPath::root(), 0);
            for (i, (path, _)) in c.tree.browse().enumerate() {
                self.step(c)?;
                rank.insert(path, i + 1);
            }
            let _ = self.rank.set(rank);
        }
        Ok(match self.rank.get().and_then(|r| r.get(p)) {
            Some(rank) => *rank,
            None => usize::MAX,
        })
    }
    fn sibling_group(
        &mut self,
        c: &XPathContext<'_>,
        parent: &DataPath,
    ) -> Result<Vec<DataPath>, XPathError> {
        if let Some(nodes) = self.sibling_groups.get(parent) {
            return Ok(nodes.clone());
        }
        let nodes = tested_children(parent, &TestXPath::Node, c, &Prefixes::new(), self)?;
        let positions = nodes
            .iter()
            .enumerate()
            .map(|(i, node)| (node.clone(), i))
            .collect();
        self.index_siblings.insert(parent.clone(), positions);
        self.sibling_groups.insert(parent.clone(), nodes.clone());
        Ok(nodes)
    }
    fn sibling_position(
        &mut self,
        c: &XPathContext<'_>,
        node: &DataPath,
    ) -> Result<Option<(usize, usize)>, XPathError> {
        let Some(parent) = node.parent() else {
            return Ok(None);
        };
        if !self.sibling_groups.contains_key(&parent) {
            let _ = self.sibling_group(c, &parent)?;
        }
        let len = self.sibling_groups.get(&parent).map_or(0, Vec::len);
        let position = self
            .index_siblings
            .get(&parent)
            .and_then(|index| index.get(node))
            .copied();
        Ok(position.map(|i| (i, len)))
    }
}
fn check_size(c: &XPathContext<'_>, n: usize) -> Result<(), XPathError> {
    if n > c.limits.set_size {
        Err(XPathError::LimitExceeded {
            limit: XPathLimit::SetSize,
        })
    } else {
        Ok(())
    }
}

fn descendants(
    c: &XPathContext<'_>,
    from: &DataPath,
    include: bool,
    st: &mut EvalState,
) -> Result<Vec<DataPath>, XPathError> {
    let mut out = Vec::new();
    let mut stack = vec![from.clone()];
    while let Some(path) = stack.pop() {
        st.step(c)?;
        if (include || path != *from) && accessible(c, &path) {
            out.push(path.clone());
        }
        let mut kids = tested_children(&path, &TestXPath::Node, c, &Prefixes::new(), st)?;
        kids.reverse();
        stack.extend(kids);
    }
    Ok(out)
}
fn accessible(c: &XPathContext<'_>, p: &DataPath) -> bool {
    !c.masks.iter().any(|m| p.steps().starts_with(m.steps()))
}
fn evaluate_step(
    mut nodes: Vec<DataPath>,
    step: &[XPathStep],
    c: &XPathContext<'_>,
    prefixes: &Prefixes,
    st: &mut EvalState,
) -> Result<XPathValue, XPathError> {
    for step in step {
        if step.predicates.is_empty()
            && matches!(
                step.axis,
                XPathAxis::FollowingSibling | XPathAxis::PrecedingSibling
            )
        {
            nodes = union_siblings(&nodes, step, c, prefixes, st)?;
            check_size(c, nodes.len())?;
            continue;
        }
        let only = nodes.len() <= 1;
        let inverse_axis = matches!(
            step.axis,
            XPathAxis::Ancestor
                | XPathAxis::AncestorOrSelf
                | XPathAxis::Preceding
                | XPathAxis::PrecedingSibling
        );
        let mut next = Vec::new();
        for n in nodes {
            st.step(c)?;
            let mut axis_nodes: Vec<DataPath> = if matches!(step.axis, XPathAxis::Child) {
                tested_children(&n, &step.test, c, prefixes, st)?
            } else {
                axis(&n, &step.axis, c, st)?
                    .into_iter()
                    .filter(|q| node_test(q, &step.test, c, prefixes))
                    .collect()
            };
            if matches!(step.axis, XPathAxis::Preceding | XPathAxis::PrecedingSibling) {
                axis_nodes.reverse();
            }
            for pred in &step.predicates {
                let size = axis_nodes.len();
                let mut kept = Vec::new();
                for (i, q) in axis_nodes.into_iter().enumerate() {
                    let f = Focus {
                        node: &q,
                        position: i + 1,
                        last: size,
                    };
                    st.depth += 1;
                    if st.depth > c.limits.depth {
                        st.depth -= 1;
                        return Err(XPathError::LimitExceeded {
                            limit: XPathLimit::Depth,
                        });
                    }
                    let shortcut = predicate_sibling(pred, &f, c, prefixes, st)?;
                    let v = match shortcut {
                        Some(b) => XPathValue::Boolean(b),
                        None => evaluate_expr(pred, c, prefixes, st, &f)?,
                    };
                    st.depth -= 1;
                    let yes = match v {
                        XPathValue::Count(x) => x == f.position as f64,
                        _ => v.as_boolean(),
                    };
                    if yes {
                        kept.push(q);
                    }
                }
                axis_nodes = kept;
            }
            next.extend(axis_nodes);
        }
        if only && !inverse_axis {
            // Un seul point de départ et un axe vers l'avant : déjà en ordre du document, sans doublon.
        } else {
            sort_set(&mut next, c, st)?;
        }
        check_size(c, next.len())?;
        nodes = next;
    }
    Ok(XPathValue::Nodes(nodes))
}

fn union_siblings(
    sources: &[DataPath],
    step: &XPathStep,
    c: &XPathContext<'_>,
    prefixes: &Prefixes,
    st: &mut EvalState,
) -> Result<Vec<DataPath>, XPathError> {
    let mut groups: HashMap<DataPath, (Vec<DataPath>, Vec<usize>)> = HashMap::new();
    for source in sources {
        st.step(c)?;
        let Some(parent) = source.parent() else {
            continue;
        };
        if !groups.contains_key(&parent) {
            let children = st.sibling_group(c, &parent)?;
            let matching = children
                .into_iter()
                .filter(|child| node_test(child, &step.test, c, prefixes))
                .collect();
            groups.insert(parent.clone(), (matching, Vec::new()));
        }
        let Some((children, positions)) = groups.get_mut(&parent) else {
            continue;
        };
        if let Some(position) = children.iter().position(|child| child == source) {
            positions.push(position);
        }
    }
    let mut outcome = Vec::new();
    for (_parent, (children, positions)) in groups {
        if positions.is_empty() {
            continue;
        }
        let minimum = positions.iter().copied().min().unwrap_or(usize::MAX);
        let maximum = positions.iter().copied().max().unwrap_or(0);
        let start = if matches!(step.axis, XPathAxis::FollowingSibling) {
            minimum.saturating_add(1)
        } else {
            0
        };
        let end = if matches!(step.axis, XPathAxis::PrecedingSibling) {
            maximum
        } else {
            children.len()
        };
        outcome.extend(
            children
                .into_iter()
                .skip(start)
                .take(end.saturating_sub(start)),
        );
    }
    sort_set(&mut outcome, c, st)?;
    Ok(outcome)
}

fn predicate_sibling(
    expr: &Expr,
    focus: &Focus,
    c: &XPathContext<'_>,
    prefixes: &Prefixes,
    st: &mut EvalState,
) -> Result<Option<bool>, XPathError> {
    let Expr::Path {
        absolute: false,
        base: None,
        step,
    } = expr
    else {
        return Ok(None);
    };
    let [step] = step.as_slice() else {
        return Ok(None);
    };
    if !step.predicates.is_empty()
        || !matches!(
            step.axis,
            XPathAxis::FollowingSibling | XPathAxis::PrecedingSibling
        )
    {
        return Ok(None);
    }
    let Some((position, len)) = st.sibling_position(c, focus.node)? else {
        return Ok(Some(false));
    };
    let Some(parent) = focus.node.parent() else {
        return Ok(Some(false));
    };
    let (start, end) = if matches!(step.axis, XPathAxis::FollowingSibling) {
        (position + 1, len)
    } else {
        (0, position)
    };
    for i in start..end {
        st.step(c)?;
        if st
            .sibling_groups
            .get(&parent)
            .and_then(|siblings| siblings.get(i))
            .is_some_and(|node| node_test(node, &step.test, c, prefixes))
        {
            return Ok(Some(true));
        }
    }
    Ok(Some(false))
}
fn axis(
    n: &DataPath,
    a: &XPathAxis,
    c: &XPathContext<'_>,
    st: &mut EvalState,
) -> Result<Vec<DataPath>, XPathError> {
    let one = |q: Option<DataPath>| q.into_iter().collect();
    Ok(match a {
        XPathAxis::Child => tested_children(n, &TestXPath::Node, c, &Prefixes::new(), st)?,
        XPathAxis::Parent => one(n.parent()),
        XPathAxis::SelfAxis => one(Some(n.clone())),
        XPathAxis::Descendant => descendants(c, n, false, st)?,
        XPathAxis::DescendantOrSelf => descendants(c, n, true, st)?,
        XPathAxis::Ancestor | XPathAxis::AncestorOrSelf => {
            let mut o = Vec::new();
            let mut x = if matches!(a, XPathAxis::AncestorOrSelf) {
                Some(n.clone())
            } else {
                n.parent()
            };
            while let Some(q) = x {
                st.step(c)?;
                if accessible(c, &q) {
                    o.push(q.clone());
                }
                x = q.parent();
            }
            o
        }
        XPathAxis::FollowingSibling | XPathAxis::PrecedingSibling => {
            let Some(parent) = n.parent() else {
                return Ok(vec![]);
            };
            let all = st.sibling_group(c, &parent)?;
            let pos = all.iter().position(|q| q == n).unwrap_or(0);
            if matches!(a, XPathAxis::FollowingSibling) {
                all.into_iter().skip(pos + 1).collect()
            } else {
                all.into_iter().take(pos).collect()
            }
        }
        XPathAxis::Following | XPathAxis::Preceding => {
            let rank = st.rank(c, n)?;
            let next = matches!(a, XPathAxis::Following);
            let mut o = Vec::new();
            for (q, _) in c.tree.browse() {
                st.step(c)?;
                let r = st.rank(c, &q)?;
                let ok = if next {
                    r > rank && !q.steps().starts_with(n.steps())
                } else {
                    r < rank && !n.steps().starts_with(q.steps())
                };
                if ok && accessible(c, &q) {
                    o.push(q);
                }
            }
            o
        }
        XPathAxis::Attribute | XPathAxis::Namespace => Vec::new(),
    })
}
fn node_test(path: &DataPath, t: &TestXPath, c: &XPathContext<'_>, p: &Prefixes) -> bool {
    if path.is_root() {
        return matches!(t, TestXPath::Node);
    }
    let Some(v) = c.tree.obtain(path) else {
        let Some(schema) = schema_of_node(c, path) else {
            return false;
        };
        if !matches!(schema.kind(), NodeKind::Container { presence: false })
            || !accessible(c, path)
        {
            return false;
        }
        return match t {
            TestXPath::All | TestXPath::Node => true,
            TestXPath::AllOfModule(pre) => p.module(pre) == Some(schema.module()),
            TestXPath::Text | TestXPath::Comment | TestXPath::ProcessingInstruction => false,
            TestXPath::Name(pre, name) => {
                schema.name() == name
                    && match pre {
                        Some(prefix) => p.module(prefix) == Some(schema.module()),
                        None => context_module(c).is_none_or(|m| m == schema.module()),
                    }
            }
        };
    };
    match t {
        TestXPath::All | TestXPath::Node => true,
        TestXPath::AllOfModule(pre) => p.module(pre) == Some(v.module()),
        // Les valeurs des feuilles ne sont pas des nœuds texte autonomes dans l'arbre YANG.
        TestXPath::Text | TestXPath::Comment | TestXPath::ProcessingInstruction => false,
        TestXPath::Name(pre, name) => {
            if v.name() != name {
                return false;
            }
            match pre {
                Some(x) => p.module(x) == Some(v.module()),
                None => context_module(c).is_none_or(|m| m == v.module()),
            }
        }
    }
}

/// Enfants accessibles de `n` qui passent le test `t`, dans l'ordre de l'arbre (puis les conteneurs
/// sans présence absents de l'arbre). Aucun chemin n'est construit pour un enfant écarté.
fn tested_children(
    n: &DataPath,
    t: &TestXPath,
    c: &XPathContext<'_>,
    p: &Prefixes,
    st: &mut EvalState,
) -> Result<Vec<DataPath>, XPathError> {
    let mut out = Vec::new();
    if c.dummies
        .iter()
        .any(|f| n.steps().starts_with(f.steps()))
    {
        return Ok(out);
    }
    let root = n.is_root();
    let parent = if root { None } else { c.tree.obtain(n) };
    let views = if root {
        c.tree.roots()
    } else {
        parent.map_or_else(Vec::new, |v| v.children())
    };
    let module_context = context_module(c);
    for v in views {
        st.step(c)?;
        if !name_matches(t, v.name(), v.module(), p, module_context) {
            continue;
        }
        let path = if root {
            v.path()
        } else {
            n.join(v.step())
        };
        if accessible(c, &path) {
            out.push(path);
        }
    }
    let schemas = if root {
        c.tree.schema().roots()
    } else if let Some(v) = parent {
        v.schema().children_data()
    } else {
        schema_of_node(c, n).map_or_else(Vec::new, |s| s.children_data())
    };
    for schema in schemas {
        if matches!(schema.kind(), NodeKind::Container { presence: false }) {
            let mut steps = n.steps().to_vec();
            steps.push(Step::new_value(
                Some(schema.module()),
                schema.name(),
                Predicate::NoneValue,
            ));
            let path = DataPath::from_steps(steps);
            if c.tree.obtain(&path).is_none()
                && accessible(c, &path)
                && node_test(&path, t, c, p)
            {
                out.push(path);
            }
        }
    }
    Ok(out)
}

/// Le test de nom `t` accepte-t-il un nœud de nom local `name` et de module `module` ?
fn name_matches(
    t: &TestXPath,
    name: &str,
    module: &str,
    p: &Prefixes,
    module_context: Option<&str>,
) -> bool {
    match t {
        TestXPath::All | TestXPath::Node => true,
        TestXPath::AllOfModule(prefix) => p.module(prefix) == Some(module),
        TestXPath::Text | TestXPath::Comment | TestXPath::ProcessingInstruction => false,
        TestXPath::Name(pre, n) => {
            n == name
                && match pre {
                    Some(prefix) => p.module(prefix) == Some(module),
                    None => module_context.is_none_or(|m| m == module),
                }
        }
    }
}

fn context_module<'a>(c: &XPathContext<'a>) -> Option<&'a str> {
    let current = &c.current;
    if current.is_root() {
        None
    } else {
        c.tree.obtain(current).map(|n| n.module())
    }
}

/// Trie un ensemble en ordre du document et retire les doublons.
fn sort_set(
    l: &mut Vec<DataPath>,
    c: &XPathContext<'_>,
    st: &mut EvalState,
) -> Result<(), XPathError> {
    if l.len() < 2 {
        return Ok(());
    }
    let mut keys = Vec::with_capacity(l.len());
    for q in std::mem::take(l) {
        keys.push((st.rank(c, &q)?, q));
    }
    keys.sort();
    keys.dedup();
    l.extend(keys.into_iter().map(|(_, q)| q));
    Ok(())
}
fn compare_xpath(
    a: &XPathValue,
    b: &XPathValue,
    op: &str,
    c: &XPathContext<'_>,
    st: &mut EvalState,
) -> Result<bool, XPathError> {
    if (op == "=" || op == "!=")
        && (matches!(a, XPathValue::Boolean(_)) || matches!(b, XPathValue::Boolean(_)))
    {
        let equal = a.as_boolean() == b.as_boolean();
        return Ok(if op == "=" { equal } else { !equal });
    }
    let cmp = |x: f64, y: f64| match op {
        "=" => x == y,
        "!=" => x != y,
        "<" => x < y,
        "<=" => x <= y,
        ">" => x > y,
        _ => x >= y,
    };
    if let (XPathValue::Nodes(xs), XPathValue::Nodes(ys)) = (a, b) {
        let left = xs
            .iter()
            .map(|x| value_node(c, x, st))
            .collect::<Result<Vec<_>, _>>()?;
        let right = ys
            .iter()
            .map(|y| value_node(c, y, st))
            .collect::<Result<Vec<_>, _>>()?;
        for sx in &left {
            for sy in &right {
                st.step(c)?;
                let ok = if op == "=" || op == "!=" {
                    if op == "=" { sx == sy } else { sx != sy }
                } else {
                    cmp(count_from_string(sx), count_from_string(sy))
                };
                if ok {
                    return Ok(true);
                }
            }
        }
        return Ok(false);
    }
    if let XPathValue::Nodes(xs) = a {
        for x in xs {
            let sx = value_node(c, x, st)?;
            st.step(c)?;
            let left = if op == "=" || op == "!=" {
                XPathValue::Chain(sx)
            } else {
                XPathValue::Count(count_from_string(&sx))
            };
            let ok = compare_scalars(&left, b, op, c)?;
            if ok {
                return Ok(true);
            }
        }
        return Ok(false);
    }
    if let XPathValue::Nodes(ys) = b {
        for y in ys {
            let sy = value_node(c, y, st)?;
            st.step(c)?;
            let right = if op == "=" || op == "!=" {
                XPathValue::Chain(sy)
            } else {
                XPathValue::Count(count_from_string(&sy))
            };
            if compare_scalars(a, &right, op, c)? {
                return Ok(true);
            }
        }
        return Ok(false);
    }
    compare_scalars(a, b, op, c)
}

fn compare_scalars(
    a: &XPathValue,
    b: &XPathValue,
    op: &str,
    c: &XPathContext<'_>,
) -> Result<bool, XPathError> {
    let cmp = |x: f64, y: f64| match op {
        "=" => x == y,
        "!=" => x != y,
        "<" => x < y,
        "<=" => x <= y,
        ">" => x > y,
        _ => x >= y,
    };
    if op == "=" || op == "!=" {
        let eq = match (a, b) {
            (XPathValue::Boolean(_), _) | (_, XPathValue::Boolean(_)) => {
                a.as_boolean() == b.as_boolean()
            }
            (XPathValue::Count(_), _) | (_, XPathValue::Count(_)) => {
                a.in_count(c)? == b.in_count(c)?
            }
            _ => a.as_chain(c)? == b.as_chain(c)?,
        };
        return Ok(if op == "=" { eq } else { !eq });
    }
    Ok(cmp(a.in_count(c)?, b.in_count(c)?))
}
fn count_from_string(s: &str) -> f64 {
    let t = s.trim_matches(blank);
    if t.is_empty() || t.starts_with('+') || t.contains(['e', 'E']) {
        return f64::NAN;
    }
    let b = t.as_bytes();
    let mut i = usize::from(b.first() == Some(&b'-'));
    let start = i;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    let mut digits = i > start;
    if i < b.len() && b[i] == b'.' {
        i += 1;
        let d = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        digits |= i > d;
    }
    if i != b.len() || !digits {
        return f64::NAN;
    }
    t.parse().unwrap_or(f64::NAN)
}

fn call(
    n: &str,
    args: &[XPathValue],
    c: &XPathContext<'_>,
    p: &Prefixes,
    st: &mut EvalState,
    f: &Focus,
) -> Result<XPathValue, XPathError> {
    let arity = |min, max| {
        if args.len() < min || args.len() > max {
            Err(xpath_type("arité de fonction invalide"))
        } else {
            Ok(())
        }
    };
    match n {
        "true" | "false" => {
            arity(0, 0)?;
            Ok(XPathValue::Boolean(n == "true"))
        }
        "position" => {
            arity(0, 0)?;
            Ok(XPathValue::Count(f.position as f64))
        }
        "last" => {
            arity(0, 0)?;
            Ok(XPathValue::Count(f.last as f64))
        }
        "current" => {
            arity(0, 0)?;
            Ok(XPathValue::Nodes(vec![c.current.clone()]))
        }
        "not" | "boolean" => {
            arity(1, 1)?;
            Ok(XPathValue::Boolean(if n == "not" {
                !args[0].as_boolean()
            } else {
                args[0].as_boolean()
            }))
        }
        "string" | "number" => {
            arity(0, 1)?;
            let v = args
                .first()
                .cloned()
                .unwrap_or_else(|| XPathValue::Nodes(vec![f.node.clone()]));
            if n == "string" {
                chain_xpath(value_string_counted(&v, c, st)?, c)
            } else {
                Ok(XPathValue::Count(v.in_count(c)?))
            }
        }
        "count" => {
            arity(1, 1)?;
            if let XPathValue::Nodes(v) = &args[0] {
                Ok(XPathValue::Count(v.len() as f64))
            } else {
                Err(xpath_type("count exige un ensemble de nœuds"))
            }
        }
        "concat" => {
            arity(2, usize::MAX)?;
            chain_xpath(
                args.iter()
                    .map(|v| v.as_chain(c))
                    .collect::<Result<Vec<_>, _>>()?
                    .concat(),
                c,
            )
        }
        "contains" | "starts-with" => {
            arity(2, 2)?;
            let (a, b) = (args[0].as_chain(c)?, args[1].as_chain(c)?);
            Ok(XPathValue::Boolean(if n == "contains" {
                a.contains(&b)
            } else {
                a.starts_with(&b)
            }))
        }
        "string-length" => {
            arity(0, 1)?;
            let s = match args.first() {
                Some(v) => value_string_counted(v, c, st)?,
                None => value_node(c, f.node, st)?,
            };
            Ok(XPathValue::Count(s.chars().count() as f64))
        }
        "normalize-space" => {
            arity(0, 1)?;
            let s = match args.first() {
                Some(v) => value_string_counted(v, c, st)?,
                None => value_node(c, f.node, st)?,
            };
            Ok(XPathValue::Chain(
                s.split(blank)
                    .filter(|x| !x.is_empty())
                    .collect::<Vec<_>>()
                    .join(" "),
            ))
        }
        "substring-before" | "substring-after" => {
            arity(2, 2)?;
            let (s, needle) = (args[0].as_chain(c)?, args[1].as_chain(c)?);
            let value = match s.find(&needle) {
                Some(i) if n == "substring-before" => s[..i].to_owned(),
                Some(i) => s[i + needle.len()..].to_owned(),
                None => String::new(),
            };
            Ok(XPathValue::Chain(value))
        }
        "substring" => {
            arity(2, 3)?;
            let s = args[0].as_chain(c)?;
            let start = xpath_round(args[1].in_count(c)?);
            let end = if args.len() == 3 {
                start + xpath_round(args[2].in_count(c)?)
            } else {
                f64::INFINITY
            };
            let chars: Vec<char> = s.chars().collect();
            let value: String = chars
                .iter()
                .enumerate()
                .filter_map(|(i, cur_path)| {
                    let pos = (i + 1) as f64;
                    (pos >= start && pos < end).then_some(*cur_path)
                })
                .collect();
            Ok(XPathValue::Chain(value))
        }
        "translate" => {
            arity(3, 3)?;
            let (s, from, to) = (
                args[0].as_chain(c)?,
                args[1].as_chain(c)?,
                args[2].as_chain(c)?,
            );
            let from: Vec<char> = from.chars().collect();
            let to: Vec<char> = to.chars().collect();
            let mut out = String::new();
            for cur_path in s.chars() {
                if let Some(i) = from.iter().position(|x| *x == cur_path) {
                    if let Some(replacement) = to.get(i) {
                        out.push(*replacement);
                    }
                } else {
                    out.push(cur_path);
                }
            }
            Ok(XPathValue::Chain(out))
        }
        "floor" | "ceiling" | "round" => {
            arity(1, 1)?;
            let x = args[0].in_count(c)?;
            let value = match n {
                "floor" => x.floor(),
                "ceiling" => x.ceil(),
                _ => (x + 0.5).floor(),
            };
            Ok(XPathValue::Count(value))
        }
        "sum" => {
            arity(1, 1)?;
            if let XPathValue::Nodes(v) = &args[0] {
                let mut z = 0.0;
                for q in v {
                    z += count_from_string(&value_node(c, q, st)?);
                }
                Ok(XPathValue::Count(z))
            } else {
                Err(xpath_type("sum exige un ensemble de nœuds"))
            }
        }
        "name" | "local-name" | "namespace-uri" => {
            arity(0, 1)?;
            let q = match args.first() {
                Some(XPathValue::Nodes(v)) => v.first().cloned(),
                Some(_) => return Err(xpath_type("ensemble de nœuds attendu")),
                None => Some(f.node.clone()),
            };
            let out = q
                .and_then(|q| q.steps().last().cloned())
                .map_or_else(String::new, |e| match n {
                    "local-name" => e.name,
                    "namespace-uri" => c
                        .tree
                        .schema()
                        .module(e.module.as_deref().unwrap_or(""))
                        .map_or_else(String::new, |m| m.namespace),
                    _ => format!("{}:{}", e.module.unwrap_or_default(), e.name),
                });
            Ok(XPathValue::Chain(out))
        }
        "id" => {
            arity(1, 1)?;
            Ok(XPathValue::Nodes(vec![]))
        }
        "lang" => {
            arity(1, 1)?;
            Ok(XPathValue::Boolean(false))
        }
        "re-match" => {
            arity(2, 2)?;
            let s = args[0].as_chain(c)?;
            let m = args[1].as_chain(c)?;
            Ok(XPathValue::Boolean(
                c.tree
                    .schema()
                    .pattern_matches(&m, false, &s)
                    .map_err(|_| xpath_type("motif invalide"))?,
            ))
        }
        "derived-from" | "derived-from-or-self" => {
            arity(2, 2)?;
            let XPathValue::Nodes(nodes) = &args[0] else {
                return Err(xpath_type("ensemble de nœuds attendu"));
            };
            let identity_text = args[1].as_chain(c)?;
            let identity = identity_from_text(&identity_text, c, p)?
                .ok_or_else(|| xpath_type("identité YANG inconnue"))?;
            let mut matched = false;
            for path in nodes {
                let Some(value) = c.tree.obtain(path).and_then(|v| v.value()) else {
                    continue;
                };
                let DataValue::Identityref(value) = value else {
                    continue;
                };
                if (n == "derived-from-or-self" && value == &identity)
                    || c.tree
                        .schema()
                        .identities_derived(&identity)
                        .contains(value)
                {
                    matched = true;
                }
            }
            Ok(XPathValue::Boolean(matched))
        }
        "enum-value" => {
            arity(1, 1)?;
            let XPathValue::Nodes(nodes) = &args[0] else {
                return Err(xpath_type("ensemble de nœuds attendu"));
            };
            let Some(path) = nodes.first() else {
                return Ok(XPathValue::Count(f64::NAN));
            };
            let Some(value) = c.tree.obtain(path).and_then(|v| v.value()) else {
                return Ok(XPathValue::Count(f64::NAN));
            };
            let (Some(schema), DataValue::Enumeration(name)) = (schema_of_node(c, path), value)
            else {
                return Ok(XPathValue::Count(f64::NAN));
            };
            if schema
                .leaf_type()
                .is_none_or(|t| t.kind() != TypeKind::Enumeration)
            {
                return Ok(XPathValue::Count(f64::NAN));
            }
            let value = schema.leaf_type().and_then(|t| {
                t.enumerations()
                    .into_iter()
                    .find(|(n, _)| n == name)
                    .map(|(_, v)| v)
            });
            Ok(XPathValue::Count(value.map_or(f64::NAN, f64::from)))
        }
        "bit-is-set" => {
            arity(2, 2)?;
            let XPathValue::Nodes(nodes) = &args[0] else {
                return Err(xpath_type("ensemble de nœuds attendu"));
            };
            let bit = args[1].as_chain(c)?;
            let Some(path) = nodes.first() else {
                return Ok(XPathValue::Boolean(false));
            };
            let Some(value) = c.tree.obtain(path).and_then(|v| v.value()) else {
                return Ok(XPathValue::Boolean(false));
            };
            let (Some(schema), DataValue::Bits(bits)) = (schema_of_node(c, path), value) else {
                return Ok(XPathValue::Boolean(false));
            };
            let is_bits = schema
                .leaf_type()
                .is_some_and(|t| t.kind() == TypeKind::Bits);
            Ok(XPathValue::Boolean(
                is_bits && bits.iter().any(|b| b == &bit),
            ))
        }
        "deref" => {
            arity(1, 1)?;
            let XPathValue::Nodes(nodes) = &args[0] else {
                return Err(xpath_type("ensemble de nœuds attendu"));
            };
            let Some(source) = nodes.first() else {
                return Ok(XPathValue::Nodes(Vec::new()));
            };
            let Some(node) = c.tree.obtain(source) else {
                return Ok(XPathValue::Nodes(Vec::new()));
            };
            let Some(value) = node.value() else {
                return Ok(XPathValue::Nodes(Vec::new()));
            };
            let Some(schema) = schema_of_node(c, source) else {
                return Ok(XPathValue::Nodes(Vec::new()));
            };
            let Some(ty) = schema.leaf_type() else {
                return Ok(XPathValue::Nodes(Vec::new()));
            };
            if let DataValue::InstanceIdentifier(path) = value {
                return Ok(XPathValue::Nodes(
                    c.tree
                        .obtain(path)
                        .filter(|_| accessible(c, path))
                        .map(|_| vec![path.clone()])
                        .unwrap_or_default(),
                ));
            }
            if ty.kind() != TypeKind::Leafref {
                return Ok(XPathValue::Nodes(Vec::new()));
            }
            let Some(target) = ty.leafref_target() else {
                return Ok(XPathValue::Nodes(Vec::new()));
            };
            let Some(target_path) = ty.leafref_path() else {
                return Ok(XPathValue::Nodes(Vec::new()));
            };
            let (module, imports) = ty.leafref_context().unwrap_or_default();
            let mut prefixes = Prefixes::new().with_current_module(&module);
            for (prefix, imported) in imports {
                prefixes = prefixes.with(&prefix, &imported);
            }
            if let Some(info) = c.tree.schema().module(&module) {
                prefixes = prefixes.with(&info.path_prefix, &module);
            }
            let expr = Expression::parse(&target_path, &prefixes)?;
            let mut context = c.clone();
            context.node = source.clone();
            context.current = source.clone();
            let focus = Focus {
                node: source,
                position: 1,
                last: 1,
            };
            let targets = match evaluate_expr(&expr.tree, &context, &expr.prefixes, st, &focus)? {
                XPathValue::Nodes(v) => v,
                _ => Vec::new(),
            };
            let wanted = value_node(c, source, st)?;
            let target_module = target.module().to_owned();
            let target_name = target.name().to_owned();
            let mut out = Vec::new();
            for path in targets {
                st.step(c)?;
                if {
                    path.steps().last().is_some_and(|e| {
                        e.module.as_deref() == Some(&target_module) && e.name == target_name
                    }) && value_node(c, &path, st)? == wanted
                } {
                    out.push(path);
                }
            }
            Ok(XPathValue::Nodes(out))
        }
        _ => c
            .function(n)
            .ok_or_else(|| XPathError::UnknownFunction { name: n.to_owned() })?
            .call(c, args),
    }
}

fn value_string_counted(
    v: &XPathValue,
    c: &XPathContext<'_>,
    st: &mut EvalState,
) -> Result<String, XPathError> {
    match v {
        XPathValue::Nodes(nodes) => match nodes.first() {
            Some(path) => value_node(c, path, st),
            None => Ok(String::new()),
        },
        _ => v.as_chain(c),
    }
}

fn xpath_round(value: f64) -> f64 {
    if value.is_nan() || value.is_infinite() {
        value
    } else {
        (value + 0.5).floor()
    }
}

fn value_node(
    c: &XPathContext<'_>,
    path: &DataPath,
    st: &mut EvalState,
) -> Result<String, XPathError> {
    value_node_impl(c, path, Some(st))
}

fn value_node_impl(
    c: &XPathContext<'_>,
    path: &DataPath,
    mut st: Option<&mut EvalState>,
) -> Result<String, XPathError> {
    let Some(v) = c.tree.obtain(path) else {
        return Ok(String::new());
    };
    if c.dummies
        .iter()
        .any(|f| path.steps().starts_with(f.steps()))
    {
        return Ok(String::new());
    }
    if let Some(x) = v.value() {
        return Ok(match x {
            DataValue::Boolean(b) => b.to_string(),
            DataValue::Enumeration(s) => s.clone(),
            DataValue::Bits(bs) => bs.join(" "),
            DataValue::Identityref(id) => {
                let prefix = c
                    .tree
                    .schema()
                    .module(&id.module)
                    .map_or_else(|| id.module.clone(), |m| m.path_prefix);
                format!("{prefix}:{}", id.name)
            }
            DataValue::Empty => String::new(),
            _ => x.canonical_form(),
        });
    }
    let mut out = String::new();
    let mut pending = vec![path.clone()];
    while let Some(current) = pending.pop() {
        if let Some(state) = st.as_deref_mut() {
            state.step(c)?;
        }
        if !accessible(c, &current)
            || c.dummies
                .iter()
                .any(|f| current.steps().starts_with(f.steps()))
        {
            continue;
        }
        if let Some(node) = c.tree.obtain(&current) {
            if current != *path
                && let Some(value) = node.value()
            {
                out.push_str(&value.canonical_form());
            } else {
                let mut children = node
                    .children()
                    .into_iter()
                    .map(|child| current.join(child.step()))
                    .collect::<Vec<_>>();
                children.reverse();
                pending.extend(children);
            }
        }
    }
    Ok(out)
}

fn schema_of_node<'a>(
    c: &'a XPathContext<'_>,
    path: &DataPath,
) -> Option<nos_yang::schema::NodeSchema<'a>> {
    if path.is_root() {
        return None;
    }
    let mut text = String::new();
    for step in path.steps() {
        text.push('/');
        text.push_str(step.module.as_deref().unwrap_or(""));
        text.push(':');
        text.push_str(&step.name);
    }
    c.tree.schema().node(&text).ok()
}

fn identity_from_text(
    text: &str,
    c: &XPathContext<'_>,
    p: &Prefixes,
) -> Result<Option<Identity>, XPathError> {
    let (module, name) = if let Some((prefix, name)) = text.split_once(':') {
        let module = p.module(prefix).ok_or_else(|| {
            xpath_type(&format!(
                "préfixe d'identité inconnu à l'évaluation : « {prefix} »"
            ))
        })?;
        (module, name)
    } else {
        let Some(module) = p.current_module() else {
            return Ok(None);
        };
        (module, text)
    };
    Ok(c.tree.schema().identity(module, name))
}

// Assertions de compilation : ces types passent d'un fil à l'autre (validation parallèle par
// équipement, lecture concurrente).
const _: fn() = || {
    fn sendable<T: Send + Sync>() {}
    sendable::<Expression>();
    sendable::<Prefixes>();
    sendable::<XPathLimits>();
    sendable::<XPathValue>();
    sendable::<XPathContext<'static>>();
};

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use nos_yang::context::{ContextBuilder, FormatSource};

    use super::{XPathContext, Expression, Prefixes};
    use crate::tree::DataTree;
    use crate::path::DataPath;
    use crate::errors::XPathError;

    #[test]
    fn derived_from_prefix_computed_unknown() {
        let module = r#"
            module ex-xp {
              yang-version 1.1;
              namespace "urn:example:xp";
              prefix xp;
              identity lien;
              container interfaces { presence "activation"; }
            }
        "#;
        let yang_context = ContextBuilder::new()
            .add_module_text(module, FormatSource::Yang)
            .unwrap()
            .compile()
            .unwrap();
        let mut tree = DataTree::new(Arc::new(yang_context));
        let path = DataPath::parse("/ex-xp:interfaces").unwrap();
        tree.create(&path).unwrap();

        let context = XPathContext::new(&tree, &DataPath::root());
        let prefixes = Prefixes::new()
            .with("xp", "ex-xp")
            .with_current_module("ex-xp");
        let expression = Expression::parse("derived-from(/, name(//*))", &prefixes).unwrap();

        assert!(matches!(
            expression.evaluate(&context),
            Err(XPathError::Type { .. })
        ));
    }
}
