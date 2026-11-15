//! Évaluation XPath 1.0 sur l'arbre de données (contrat de WP201, J2).
//!
//! L'évaluateur est écrit en Rust, sur l'arbre typé [`ArbreDonnees`] de M2 : on n'utilise pas celui
//! de libyang à l'exécution. Il sert à la validation complète (`must`, `when`, `leafref`, voir
//! [`crate::validation`]) et, en J3, aux templates de services.
//!
//! L’évaluateur suit le contrat de WP201. Les constructeurs et accesseurs de [`Prefixes`],
//! [`LimitesXPath`] et [`ContexteXPath`] sont également définis ici.
//!
//! # Règles
//!
//! - **Arbre accessible** : l'arbre fourni à [`ContexteXPath::nouveau`], tel quel (RFC 7950 §6.4.1).
//!   Les nœuds marqués « défaut » y sont des nœuds comme les autres ; l'évaluateur n'invente aucun
//!   défaut (la validation lui donne `forme_complete`, voir [`crate::validation`]). Exception du
//!   RFC 7950 §6.4.1 : un conteneur sans `presence` dont le parent existe **existe** dans l'arbre
//!   accessible, même vide : un pas qui le désigne le trouve (chemin normalisé), `string()` rend `""`.
//!   Un **masque** retire des nœuds de l'arbre accessible ([`ContexteXPath::avec_noeuds_masques`] :
//!   le nœud et ses descendants disparaissent) ou les remplace par un nœud factice
//!   ([`ContexteXPath::avec_noeuds_factices`] : sans valeur ni enfant). Ils servent à l'évaluation
//!   d'un `when` (RFC 7950 §7.21.5 : l'arbre accessible exclut les nœuds dont le `when` est faux,
//!   et l'arbre est « tentativement » modifié pour le `when` lui-même).
//! - **Ordre** : tout ensemble de nœuds est rendu sans doublon, dans l'**ordre du document**, c'est
//!   l'ordre de l'arbre (I5 de WP102 : clés, puis nœuds dans l'ordre du schéma, entrées
//!   `ordered-by system` triées par clés, entrées `ordered-by user` dans l'ordre de l'utilisateur).
//!   Aucune règle ne doit en dépendre (RFC 7950 §6.4) ; le projet l'impose quand même.
//! - **Noms** : `prefixe:nom` désigne le nœud de ce nom du module que la table [`Prefixes`] associe
//!   au préfixe. Un nom **sans préfixe** appartient à l'espace de noms du **nœud courant**
//!   (`current()`, RFC 7950 §6.4.1) : c'est le module de ce nœud ; si le nœud courant est la
//!   racine, il désigne un nœud de ce nom dans n'importe quel module. Les axes `attribute` et
//!   `namespace` rendent toujours l'ensemble vide (un arbre de données n'a ni attribut ni espace
//!   de noms).
//! - **`name()`, `local-name()`, `namespace-uri()`** (premier nœud en ordre du document ; sans
//!   argument : le nœud de contexte ; ensemble vide ou racine : `""`) : `local-name()` est le nom du
//!   nœud ; `name()` est `module:nom` (nom du module YANG, pas son préfixe : même forme que les
//!   chemins de WP102) ; `namespace-uri()` est l'espace de noms du module du nœud.
//! - **Valeur-chaîne d'une feuille** (`string()`, comparaisons) : forme canonique du type effectif.
//!   `identityref` : `prefixe:nom` avec le préfixe déclaré par le module qui définit l'identité
//!   (`InfoModule::prefixe`) ; `instance-identifier` : la forme texte du chemin de M2 (noms de
//!   modules comme préfixes) ; `union` : forme canonique du membre retenu (la `Valeur` porte déjà
//!   le type effectif) ; `bits` : les noms des bits positionnés séparés par une espace, dans l'ordre
//!   des positions ; `enumeration` : le nom ; `empty` : `""`.
//! - **Fonctions** : les 27 fonctions de base de XPath 1.0 (`id()` rend toujours l'ensemble vide,
//!   `lang()` toujours faux), puis celles de RFC 7950 §10 (`current()`, `re-match()`, `deref()`,
//!   `derived-from()`, `derived-from-or-self()`, `enum-value()`, `bit-is-set()`). Les fonctions
//!   propres à NSO (`sort-by`, `compare`, `max`, `min`) ne sont **pas** fournies : elles s'ajoutent
//!   par [`ContexteXPath::avec_fonction`] (J3). Une fonction ajoutée ne remplace jamais une fonction
//!   de base : la fonction de base gagne.
//! - **Limites** : [`LimitesXPath`], appliquées **par expression** (le compteur d'étapes repart de
//!   zéro à chaque appel d'`evaluer`) ; tout dépassement rend [`ErreurXPath::LimiteDepassee`].
//!   Les parenthèses et appels sont analysés récursivement, mais bornés par `profondeur` ; configurer
//!   une valeur exceptionnellement haute expose le parseur à la taille de pile du thread. Aucune
//!   expression dans les limites par défaut ne provoque de `panic!` ni de boucle sans fin.
//!
//! # Tableau « fonction → erreurs possibles »
//!
//! | Fonction | Erreurs |
//! |---|---|
//! | [`Expression::analyser`], [`Expression::analyser_avec_limites`] | `Syntaxe` (position en octets), `PrefixeInconnu` (préfixe absent de la table), `LimiteDepassee` (`LongueurTexte`, `Profondeur`) |
//! | [`Expression::evaluer`] | `NoeudInconnu` (nœud de contexte absent de l'arbre), `PrefixeInconnu` (le module associé au préfixe n'est pas dans le schéma), `FonctionInconnue`, `VariableAbsente`, `Type` (mauvais nombre ou type d'arguments, ensemble de nœuds attendu), `LimiteDepassee` (`Profondeur`, `Etapes`, `TailleEnsemble`, `LongueurTexte`) |
//! | [`Expression::evaluer_booleen`] | celles d'`evaluer` |
//! | [`Expression::evaluer_noeuds`] | celles d'`evaluer`, et `Type` si le résultat n'est pas un ensemble de nœuds |
//! | [`ValeurXPath::en_chaine`], [`ValeurXPath::en_nombre`] | `NoeudInconnu` (un chemin de l'ensemble n'est plus dans l'arbre du contexte) |
//! | [`ValeurXPath::en_booleen`] | aucune |
//!
//! # Invariants
//!
//! - **X1** déterminisme : mêmes expression, arbre, contexte et limites, même résultat (et même
//!   erreur).
//! - **X2** un ensemble de nœuds est sans doublon et en ordre du document.
//! - **X3** aucune panique et aucune boucle sans fin, quelle que soit l'expression (BRIEF-TEST-7) ;
//!   toute limite donne `LimiteDepassee`.
//! - **X4** l'évaluation ne modifie pas l'arbre (elle ne peut pas : elle n'a qu'un `&ArbreDonnees`).
//! - **X5** `analyser` est pur : il ne lit aucun arbre ; ses erreurs ne dépendent que du texte, de la
//!   table de préfixes et des limites.
//! - **X6** `evaluer_booleen(e, c)` vaut `evaluer(e, c)?.en_booleen()`.
//! - **X7** pour une expression qui n'utilise ni variable ni fonction ajoutée, le résultat ne dépend
//!   pas de l'ordre dans lequel les sous-expressions sont calculées.
//!
//! # Cas limites tranchés
//!
//! | Cas | Résultat |
//! |---|---|
//! | chemin qui ne trouve rien (`/a/b`, `b` absent) | `Noeuds(vec![])`, jamais une erreur |
//! | nœud de contexte absent de l'arbre | `NoeudInconnu` (la racine existe toujours, même pour un arbre vide) |
//! | nom absent du schéma | ensemble vide (comme XPath 1.0 : un test de nom ne trouve rien) |
//! | préfixe absent de la table | `PrefixeInconnu` à l'analyse |
//! | préfixe dont le module n'est pas dans le schéma | `PrefixeInconnu` à l'évaluation |
//! | `count()` d'un ensemble vide | `Nombre(0.0)` |
//! | `string()` d'un ensemble vide | `Chaine("")` |
//! | `string()` d'un ensemble de plusieurs nœuds | la valeur-chaîne du premier, en ordre du document |
//! | `string()` d'une feuille | sa forme canonique ; `true` / `false` pour un booléen ; `""` pour `empty` |
//! | `string()` d'un conteneur, d'une liste ou d'une entrée de liste | concaténation, en ordre du document, des formes canoniques des feuilles descendantes (comme XPath 1.0 sur du texte) ; `""` s'il n'y en a pas |
//! | `number()` d'une chaîne qui n'est pas un nombre | `Nombre(NaN)` |
//! | `boolean()` d'un ensemble vide, de `""`, de `0`, de `NaN` | `false` |
//! | `1 div 0` | `Nombre(+infini)`, jamais une erreur |
//! | `derived-from(n, 'x')` : aucun nœud de `n` n'est une `identityref` dérivée de `x` (RFC 7950 §10.4.1 : « any node ») | `false` |
//! | `derived-from(n, 'x')` avec `n` ensemble vide | `false` |
//! | `derived-from()` ou `derived-from-or-self()` dont l'identité (`'prefixe:nom'`, préfixe de la table, ou module où l'expression est écrite sans préfixe) est inconnue du schéma, y compris un préfixe calculé à l'évaluation | `Type` |
//! | `derived-from-or-self(n, 'x')` avec `n` = `x` | `true` |
//! | `deref(n)` : le premier nœud de `n` n'est ni `leafref` ni `instance-identifier` (RFC 7950 §10.3.1) | ensemble vide (pas une erreur) |
//! | `deref(n)` : `leafref` | les nœuds désignés par le `path` qui ont la même valeur que le premier nœud |
//! | `deref(n)` : `instance-identifier` | le nœud désigné, s'il existe, sinon ensemble vide |
//! | `deref(n)` : `n` ensemble vide | ensemble vide |
//! | `re-match(s, motif)` | le motif doit couvrir toute la chaîne (ancré) ; motif invalide : `Type` |
//! | `enum-value(n)` : le premier nœud de `n` n'est pas une feuille `enumeration`, ou `n` vide (RFC 7950 §10.5.1) | `Nombre(NaN)` |
//! | `bit-is-set(n, 'b')` : le premier nœud de `n` n'est pas une feuille `bits`, ou `n` vide (§10.6.1) | `false` |
//! | `name()` d'un ensemble vide, de la racine | `Chaine("")` |
//! | nœud masqué ([`ContexteXPath::avec_noeuds_masques`]) | absent de tout ensemble, de `count()` et des axes |
//! | nœud factice ([`ContexteXPath::avec_noeuds_factices`]) | présent, `string()` vaut `""`, aucun enfant |
//! | conteneur sans `presence` vide dont le parent existe | présent dans l'arbre accessible (RFC 7950 §6.4.1) |
//! | conteneur virtuel absent de l'arbre stocké | trié après les nœuds stockés ; ses axes `following` et `preceding` ne trouvent pas de rang |
//! | `current()` | le nœud de contexte donné à `ContexteXPath::nouveau`, même dans un prédicat |
//! | variable `$x` non définie | `VariableAbsente` |

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::Arc;

use nos_yang::contexte::Identite;
use nos_yang::schema::{GenreNoeud, GenreType};

use crate::arbre::ArbreDonnees;
use crate::chemin::{CheminDonnees, Etape, Predicat};
use crate::erreurs::ErreurXPath;
use crate::erreurs::LimiteXPath;
use crate::valeur::Valeur;

/// Table des préfixes d'une expression : préfixe → nom de module (RFC 7950 §6.4.1).
///
/// Une expression de modèle YANG est écrite dans un module ; M1 donne la table de ce module (ses
/// `import` plus son propre préfixe, voir la demande à M1 de la proposition de contrat). Un
/// préfixe absent de la table est une erreur ([`ErreurXPath::PrefixeInconnu`], RFC 7950 §6.4,
/// `RFC7950-6.4-MUST-2`). Le **module courant** est celui où l'expression est écrite : il ne sert
/// qu'à résoudre une identité sans préfixe dans `derived-from()` et `derived-from-or-self()` (RFC
/// 7950 §10.4.1). Il ne sert **pas** aux noms de nœuds : un nom de nœud sans préfixe appartient au
/// module du nœud courant (RFC 7950 §6.4.1, voir la doc du module).
///
/// ```
/// use nos_data::xpath::Prefixes;
///
/// let p = Prefixes::nouveau().avec("ex", "ex-reseau").avec_module_courant("ex-reseau");
/// assert_eq!(p.module("ex"), Some("ex-reseau"));
/// assert_eq!(p.module("autre"), None);
/// assert_eq!(p.module_courant(), Some("ex-reseau"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Prefixes {
    table: BTreeMap<String, String>,
    courant: Option<String>,
}

impl Prefixes {
    /// Table vide, sans module courant.
    ///
    /// ```
    /// use nos_data::xpath::Prefixes;
    ///
    /// assert_eq!(Prefixes::nouveau().module("x"), None);
    /// ```
    pub fn nouveau() -> Prefixes {
        Prefixes::default()
    }

    /// Ajoute `prefixe` → `module` (un préfixe déjà présent est remplacé).
    ///
    /// ```
    /// use nos_data::xpath::Prefixes;
    ///
    /// let p = Prefixes::nouveau().avec("t", "ex-types");
    /// assert_eq!(p.module("t"), Some("ex-types"));
    /// ```
    pub fn avec(mut self, prefixe: &str, module: &str) -> Prefixes {
        self.table.insert(prefixe.to_owned(), module.to_owned());
        self
    }

    /// Fixe le module courant (celui où l'expression est écrite).
    ///
    /// ```
    /// use nos_data::xpath::Prefixes;
    ///
    /// let p = Prefixes::nouveau().avec_module_courant("ex-reseau");
    /// assert_eq!(p.module_courant(), Some("ex-reseau"));
    /// ```
    pub fn avec_module_courant(mut self, module: &str) -> Prefixes {
        self.courant = Some(module.to_owned());
        self
    }

    /// Module associé à `prefixe`, s'il y en a un.
    ///
    /// ```
    /// use nos_data::xpath::Prefixes;
    ///
    /// assert_eq!(Prefixes::nouveau().avec("a", "m").module("a"), Some("m"));
    /// ```
    pub fn module(&self, prefixe: &str) -> Option<&str> {
        self.table.get(prefixe).map(String::as_str)
    }

    /// Module courant, s'il y en a un.
    ///
    /// ```
    /// use nos_data::xpath::Prefixes;
    ///
    /// assert_eq!(Prefixes::nouveau().module_courant(), None);
    /// ```
    pub fn module_courant(&self) -> Option<&str> {
        self.courant.as_deref()
    }
}

/// Limites d'une analyse et d'une évaluation (aucune expression ne boucle ni ne mange la mémoire).
///
/// Les limites s'appliquent **par expression** : chaque appel d'`Expression::evaluer` (donc chaque
/// `must`, chaque `when`, chaque `path` de la validation) a ses propres compteurs ; elles ne
/// bornent pas le total d'une validation.
///
/// Valeurs par défaut (provisoires, révisées après le fuzzing de WP220) : `profondeur` 64,
/// `etapes` 10 000 000, `taille_ensemble` 1 000 000, `longueur_texte` 65 536. Un dépassement donne
/// [`ErreurXPath::LimiteDepassee`].
///
/// ```
/// use nos_data::xpath::LimitesXPath;
///
/// let l = LimitesXPath::default();
/// assert_eq!(l.profondeur, 64);
/// assert_eq!(l.longueur_texte, 65_536);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LimitesXPath {
    /// Imbrication maximale des sous-expressions, contrôlée à l'analyse et à l'évaluation. Chaque
    /// parenthèse de groupe `( ... )`, chaque prédicat `[ ... ]` et chaque liste d'arguments d'un
    /// appel de fonction ouvre **un niveau** ; une expression sans imbrication est au niveau 0 ; une
    /// suite à plat (`a/b/c`, `1 + 2 + 3`) ne compte pas. Frontière : la limite N accepte la
    /// profondeur N et refuse N + 1 (avec 64 : 64 parenthèses imbriquées passent, 65 donnent
    /// `LimiteDepassee`). La même frontière vaut pour les trois autres limites.
    pub profondeur: usize,
    /// Nombre maximal d'étapes d'évaluation (un nœud examiné par un pas, une opération, un appel
    /// de fonction comptent chacun pour une étape) : N étapes passent, la N + 1-ième donne
    /// `LimiteDepassee`.
    pub etapes: u64,
    /// Nombre maximal de nœuds dans un ensemble de nœuds, résultat intermédiaire compris : un
    /// ensemble de N nœuds passe, N + 1 donne `LimiteDepassee`.
    pub taille_ensemble: usize,
    /// Longueur maximale, en octets : N octets passent, N + 1 donnent `LimiteDepassee`. **À
    /// l'analyse** (`Expression::analyser_avec_limites`, ou `analyser` avec les limites par défaut),
    /// elle borne le texte de l'expression. **À l'évaluation**, elle borne seulement les chaînes
    /// calculées (résultats de `concat`, `substring`, `string`, etc.) et jamais le texte de
    /// l'expression déjà analysée, même si le contexte d'évaluation a des limites plus basses.
    pub longueur_texte: usize,
}

impl Default for LimitesXPath {
    /// Les valeurs par défaut décrites plus haut.
    ///
    /// ```
    /// use nos_data::xpath::LimitesXPath;
    ///
    /// assert_eq!(LimitesXPath::default().etapes, 10_000_000);
    /// ```
    fn default() -> LimitesXPath {
        LimitesXPath {
            profondeur: 64,
            etapes: 10_000_000,
            taille_ensemble: 1_000_000,
            longueur_texte: 65_536,
        }
    }
}

/// Résultat d'une évaluation : un des quatre types de XPath 1.0.
///
/// ```
/// use nos_data::xpath::ValeurXPath;
///
/// assert_eq!(ValeurXPath::Nombre(2.0), ValeurXPath::Nombre(2.0));
/// assert_ne!(ValeurXPath::Chaine("a".to_owned()), ValeurXPath::Booleen(true));
/// ```
#[derive(Debug, Clone, PartialEq)]
pub enum ValeurXPath {
    /// Ensemble de nœuds : chemins normalisés des nœuds de l'arbre, sans doublon, en ordre du
    /// document. La racine est le chemin vide.
    Noeuds(Vec<CheminDonnees>),
    /// Chaîne.
    Chaine(String),
    /// Nombre (flottant 64 bits IEEE 754, comme XPath 1.0).
    Nombre(f64),
    /// Booléen.
    Booleen(bool),
}

impl ValeurXPath {
    /// Conversion `string()` de XPath 1.0. Un ensemble de nœuds donne la valeur-chaîne de son
    /// premier nœud (voir les cas limites du module) ; un nombre entier s'écrit sans partie
    /// décimale (`2`, pas `2.0`), `NaN` s'écrit `NaN`, l'infini `Infinity` / `-Infinity` ; un
    /// booléen `true` / `false`.
    ///
    /// Erreur : [`ErreurXPath::NoeudInconnu`] si un chemin de l'ensemble n'est pas dans l'arbre du
    /// contexte.
    ///
    /// ```no_run
    /// use nos_data::xpath::{ContexteXPath, ValeurXPath};
    /// # fn exemple(c: &ContexteXPath<'_>) -> Result<(), nos_data::erreurs::ErreurXPath> {
    /// assert_eq!(ValeurXPath::Nombre(2.0).en_chaine(c)?, "2");
    /// assert_eq!(ValeurXPath::Booleen(true).en_chaine(c)?, "true");
    /// # Ok(()) }
    /// ```
    pub fn en_chaine(&self, contexte: &ContexteXPath<'_>) -> Result<String, ErreurXPath> {
        match self {
            ValeurXPath::Chaine(s) => Ok(s.clone()),
            ValeurXPath::Booleen(b) => Ok(if *b { "true" } else { "false" }.to_owned()),
            ValeurXPath::Nombre(n) if n.is_nan() => Ok("NaN".to_owned()),
            ValeurXPath::Nombre(n) if *n == f64::INFINITY => Ok("Infinity".to_owned()),
            ValeurXPath::Nombre(n) if *n == f64::NEG_INFINITY => Ok("-Infinity".to_owned()),
            ValeurXPath::Nombre(n) if *n == 0.0 => Ok("0".to_owned()),
            ValeurXPath::Nombre(n) if n.fract() == 0.0 => Ok(format!("{n:.0}")),
            ValeurXPath::Nombre(n) => Ok(n.to_string()),
            ValeurXPath::Noeuds(nodes) => match nodes.first() {
                None => Ok(String::new()),
                Some(path) if path.est_racine() => Ok(String::new()),
                Some(path) => valeur_noeud_impl(contexte, path, None),
            },
        }
    }

    /// Conversion `number()` de XPath 1.0 : une chaîne qui n'est pas un nombre donne `NaN` ; un
    /// booléen donne 1 ou 0 ; un ensemble de nœuds passe par `en_chaine`.
    ///
    /// Erreur : [`ErreurXPath::NoeudInconnu`] comme `en_chaine`.
    ///
    /// ```no_run
    /// use nos_data::xpath::{ContexteXPath, ValeurXPath};
    /// # fn exemple(c: &ContexteXPath<'_>) -> Result<(), nos_data::erreurs::ErreurXPath> {
    /// assert_eq!(ValeurXPath::Chaine(" 12 ".to_owned()).en_nombre(c)?, 12.0);
    /// assert!(ValeurXPath::Chaine("abc".to_owned()).en_nombre(c)?.is_nan());
    /// # Ok(()) }
    /// ```
    pub fn en_nombre(&self, contexte: &ContexteXPath<'_>) -> Result<f64, ErreurXPath> {
        match self {
            ValeurXPath::Nombre(n) => Ok(*n),
            ValeurXPath::Booleen(b) => Ok(if *b { 1.0 } else { 0.0 }),
            _ => {
                let s = self.en_chaine(contexte)?;
                Ok(nombre_depuis_chaine(&s))
            }
        }
    }

    /// Conversion `boolean()` de XPath 1.0 : ensemble non vide, chaîne non vide, nombre ni 0 ni
    /// `NaN`. Ne lit aucun arbre.
    ///
    /// ```no_run
    /// use nos_data::xpath::ValeurXPath;
    ///
    /// assert!(ValeurXPath::Chaine("a".to_owned()).en_booleen());
    /// assert!(!ValeurXPath::Noeuds(Vec::new()).en_booleen());
    /// assert!(!ValeurXPath::Nombre(f64::NAN).en_booleen());
    /// ```
    pub fn en_booleen(&self) -> bool {
        match self {
            ValeurXPath::Noeuds(n) => !n.is_empty(),
            ValeurXPath::Chaine(s) => !s.is_empty(),
            ValeurXPath::Nombre(n) => *n != 0.0 && !n.is_nan(),
            ValeurXPath::Booleen(b) => *b,
        }
    }
}

/// Fonction XPath ajoutée par l'appelant (point d'extension pour les fonctions de NSO de J3 :
/// `sort-by`, `compare`, `max`, `min`, `NSO-TEMPLATE-FONCTION-03`, `-04`). J2 n'en fournit aucune.
///
/// `appeler` reçoit le contexte de l'appel (sans modifier l'arbre) et les arguments déjà évalués ;
/// elle rend une valeur ou une [`ErreurXPath`] (`Type` pour un mauvais argument). Elle doit être
/// déterministe et ne pas paniquer.
///
/// ```no_run
/// use nos_data::erreurs::ErreurXPath;
/// use nos_data::xpath::{ContexteXPath, FonctionXPath, ValeurXPath};
///
/// /// Rend toujours `true`.
/// #[derive(Debug)]
/// struct Toujours;
///
/// impl FonctionXPath for Toujours {
///     fn appeler(
///         &self,
///         _contexte: &ContexteXPath<'_>,
///         _arguments: &[ValeurXPath],
///     ) -> Result<ValeurXPath, ErreurXPath> {
///         Ok(ValeurXPath::Booleen(true))
///     }
/// }
/// ```
pub trait FonctionXPath: fmt::Debug + Send + Sync {
    /// Appelle la fonction avec ses arguments.
    ///
    /// ```no_run
    /// use nos_data::xpath::{ContexteXPath, FonctionXPath, ValeurXPath};
    /// # fn exemple(f: &dyn FonctionXPath, c: &ContexteXPath<'_>) {
    /// let _r = f.appeler(c, &[ValeurXPath::Nombre(1.0)]);
    /// # }
    /// ```
    fn appeler(
        &self,
        contexte: &ContexteXPath<'_>,
        arguments: &[ValeurXPath],
    ) -> Result<ValeurXPath, ErreurXPath>;
}

/// Expression XPath 1.0 analysée : le texte, la table de préfixes et sa forme compilée (privée).
///
/// ```no_run
/// use nos_data::xpath::{Expression, Prefixes};
/// # fn exemple() -> Result<(), nos_data::erreurs::ErreurXPath> {
/// let e = Expression::analyser("../mtu > 1000", &Prefixes::nouveau())?;
/// assert_eq!(e.texte(), "../mtu > 1000");
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expression {
    texte: String,
    prefixes: Prefixes,
    arbre: Expr,
    profondeur_analyse: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Expr {
    Nombre(String),
    Chaine(String),
    Variable(String),
    Appel(String, Vec<Expr>),
    Filtre(Box<Expr>, Vec<Expr>),
    Unaire(usize, Box<Expr>),
    Binaire(&'static str, Vec<Expr>),
    Chemin {
        absolu: bool,
        base: Option<Box<Expr>>,
        pas: Vec<PasXPath>,
    },
}
#[derive(Debug, Clone, PartialEq, Eq)]
struct PasXPath {
    axe: AxeXPath,
    test: TestXPath,
    predicats: Vec<Expr>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
enum AxeXPath {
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
    Nom(Option<String>, String),
    ToutDuModule(String),
    Tout,
    Node,
    Text,
    Comment,
    ProcessingInstruction,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Jeton {
    genre: GenreJeton,
    debut: usize,
}
#[derive(Debug, Clone, PartialEq, Eq)]
enum GenreJeton {
    Nom(String),
    Nombre(String),
    Chaine(String),
    Sym(char),
    DoubleSlash,
    Axe,
    Egale,
    Different,
    Inferieur,
    InferieurEgal,
    Superieur,
    SuperieurEgal,
    Fin,
}

fn blanc(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}
fn nom_debut(c: char) -> bool {
    c == '_' || c.is_alphabetic()
}
fn nom_suite(c: char) -> bool {
    nom_debut(c) || c.is_ascii_digit() || c == '-' || c == '.'
}

fn peut_commencer_pas(g: &GenreJeton) -> bool {
    match g {
        GenreJeton::Nom(n) => !matches!(n.as_str(), "and" | "or"),
        GenreJeton::Sym('.') | GenreJeton::Sym('@') | GenreJeton::Sym('*') => true,
        _ => false,
    }
}

fn lex(texte: &str) -> Result<Vec<Jeton>, ErreurXPath> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < texte.len() {
        let c = match texte[i..].chars().next() {
            Some(c) => c,
            None => break,
        };
        if blanc(c) {
            i += c.len_utf8();
            continue;
        }
        let start = i;
        if c.is_control() {
            return Err(xpath_syntaxe(start, "caractère de contrôle interdit"));
        }
        let push = |out: &mut Vec<Jeton>, genre| {
            out.push(Jeton {
                genre,
                debut: start,
            })
        };
        if c == '\'' || c == '"' {
            i += 1;
            let mut s = String::new();
            let mut ferme = false;
            while i < texte.len() {
                let ch = match texte[i..].chars().next() {
                    Some(ch) => ch,
                    None => break,
                };
                i += ch.len_utf8();
                if ch == c {
                    ferme = true;
                    break;
                }
                s.push(ch);
            }
            if !ferme {
                return Err(xpath_syntaxe(start, "littéral non fermé"));
            }
            push(&mut out, GenreJeton::Chaine(s));
            continue;
        }
        if texte[i..].starts_with("..") {
            i += 2;
            push(&mut out, GenreJeton::Nom("..".to_owned()));
            continue;
        }
        if c.is_ascii_digit()
            || (c == '.'
                && texte[i + 1..]
                    .chars()
                    .next()
                    .is_some_and(|x| x.is_ascii_digit()))
        {
            i += c.len_utf8();
            while i < texte.len() && texte.as_bytes()[i].is_ascii_digit() {
                i += 1;
            }
            if i < texte.len() && texte.as_bytes()[i] == b'.' {
                i += 1;
                while i < texte.len() && texte.as_bytes()[i].is_ascii_digit() {
                    i += 1;
                }
            }
            push(&mut out, GenreJeton::Nombre(texte[start..i].to_owned()));
            continue;
        }
        if nom_debut(c) {
            i += c.len_utf8();
            while i < texte.len() {
                let ch = match texte[i..].chars().next() {
                    Some(ch) => ch,
                    None => break,
                };
                if !nom_suite(ch) {
                    break;
                }
                i += ch.len_utf8();
            }
            if texte[i..].starts_with(':') && !texte[i..].starts_with("::") {
                i += 1;
                if i < texte.len() {
                    let ch = match texte[i..].chars().next() {
                        Some(ch) => ch,
                        None => break,
                    };
                    if ch == '*' {
                        i += 1;
                    } else if nom_debut(ch) {
                        i += ch.len_utf8();
                        while i < texte.len() {
                            let ch = match texte[i..].chars().next() {
                                Some(ch) => ch,
                                None => break,
                            };
                            if !nom_suite(ch) {
                                break;
                            }
                            i += ch.len_utf8();
                        }
                    } else {
                        return Err(xpath_syntaxe(i, "nom local attendu"));
                    }
                } else {
                    return Err(xpath_syntaxe(start, "nom local attendu"));
                }
            }
            push(&mut out, GenreJeton::Nom(texte[start..i].to_owned()));
            continue;
        }
        let (n, kind) = if texte[i..].starts_with("//") {
            (2, GenreJeton::DoubleSlash)
        } else if texte[i..].starts_with("::") {
            (2, GenreJeton::Axe)
        } else if texte[i..].starts_with("!=") {
            (2, GenreJeton::Different)
        } else if texte[i..].starts_with("<=") {
            (2, GenreJeton::InferieurEgal)
        } else if texte[i..].starts_with(">=") {
            (2, GenreJeton::SuperieurEgal)
        } else {
            (
                c.len_utf8(),
                match c {
                    '=' => GenreJeton::Egale,
                    '<' => GenreJeton::Inferieur,
                    '>' => GenreJeton::Superieur,
                    _ => GenreJeton::Sym(c),
                },
            )
        };
        i += n;
        push(&mut out, kind);
    }
    out.push(Jeton {
        genre: GenreJeton::Fin,
        debut: texte.len(),
    });
    Ok(out)
}

type PredicatJeton = fn(&GenreJeton) -> bool;
type OperateurXPath = (&'static str, PredicatJeton);

struct Analyseur<'a> {
    texte: &'a str,
    ts: Vec<Jeton>,
    i: usize,
    profondeur: usize,
    profondeur_max: usize,
    max: usize,
    prefixes: &'a Prefixes,
}
impl<'a> Analyseur<'a> {
    fn courant(&self) -> &GenreJeton {
        &self.ts[self.i].genre
    }
    fn prend(&mut self) -> GenreJeton {
        let g = self.ts[self.i].genre.clone();
        if !matches!(g, GenreJeton::Fin) {
            self.i += 1;
        }
        g
    }
    fn sym(&mut self, c: char) -> bool {
        if self.courant() == &GenreJeton::Sym(c) {
            self.prend();
            true
        } else {
            false
        }
    }
    fn niveau(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<Expr, ErreurXPath>,
    ) -> Result<Expr, ErreurXPath> {
        self.profondeur += 1;
        self.profondeur_max = self.profondeur_max.max(self.profondeur);
        if self.profondeur > self.max {
            return Err(ErreurXPath::LimiteDepassee {
                limite: LimiteXPath::Profondeur,
            });
        }
        let r = f(self);
        self.profondeur -= 1;
        r
    }
    fn parse(&mut self) -> Result<Expr, ErreurXPath> {
        let e = self.ou()?;
        if !matches!(self.courant(), GenreJeton::Fin) {
            return Err(xpath_syntaxe(self.ts[self.i].debut, "jeton inattendu"));
        }
        Ok(e)
    }
    fn binaire(
        &mut self,
        lower: fn(&mut Self) -> Result<Expr, ErreurXPath>,
        ops: &[OperateurXPath],
    ) -> Result<Expr, ErreurXPath> {
        let mut e = lower(self)?;
        loop {
            let found = ops
                .iter()
                .find(|(s, p)| p(self.courant()).then_some(*s).is_some())
                .map(|(s, _)| *s);
            let Some(op) = found else { break };
            self.prend();
            let r = lower(self)?;
            match &mut e {
                Expr::Binaire(previous, operands) if *previous == op => operands.push(r),
                _ => e = Expr::Binaire(op, vec![e, r]),
            }
        }
        Ok(e)
    }
    fn ou(&mut self) -> Result<Expr, ErreurXPath> {
        self.binaire(
            Self::et,
            &[("or", |g| matches!(g,GenreJeton::Nom(n) if n=="or"))],
        )
    }
    fn et(&mut self) -> Result<Expr, ErreurXPath> {
        self.binaire(
            Self::egal,
            &[("and", |g| matches!(g,GenreJeton::Nom(n) if n=="and"))],
        )
    }
    fn egal(&mut self) -> Result<Expr, ErreurXPath> {
        self.binaire(
            Self::relation,
            &[
                ("=", |g| matches!(g, GenreJeton::Egale)),
                ("!=", |g| matches!(g, GenreJeton::Different)),
            ],
        )
    }
    fn relation(&mut self) -> Result<Expr, ErreurXPath> {
        self.binaire(
            Self::add,
            &[
                ("<", |g| matches!(g, GenreJeton::Inferieur)),
                ("<=", |g| matches!(g, GenreJeton::InferieurEgal)),
                (">", |g| matches!(g, GenreJeton::Superieur)),
                (">=", |g| matches!(g, GenreJeton::SuperieurEgal)),
            ],
        )
    }
    fn add(&mut self) -> Result<Expr, ErreurXPath> {
        self.binaire(
            Self::mul,
            &[
                ("+", |g| g == &GenreJeton::Sym('+')),
                ("-", |g| g == &GenreJeton::Sym('-')),
            ],
        )
    }
    fn mul(&mut self) -> Result<Expr, ErreurXPath> {
        self.binaire(
            Self::unaire,
            &[
                ("*", |g| g == &GenreJeton::Sym('*')),
                ("div", |g| matches!(g,GenreJeton::Nom(n) if n=="div")),
                ("mod", |g| matches!(g,GenreJeton::Nom(n) if n=="mod")),
            ],
        )
    }
    fn unaire(&mut self) -> Result<Expr, ErreurXPath> {
        let mut signes = 0usize;
        while self.sym('-') {
            signes = signes.saturating_add(1);
        }
        let e = self.union()?;
        Ok(if signes == 0 {
            e
        } else {
            Expr::Unaire(signes, Box::new(e))
        })
    }
    fn union(&mut self) -> Result<Expr, ErreurXPath> {
        self.binaire(Self::chemin_expr, &[("|", |g| g == &GenreJeton::Sym('|'))])
    }
    fn chemin_expr(&mut self) -> Result<Expr, ErreurXPath> {
        if self.sym('/') || matches!(self.courant(), GenreJeton::DoubleSlash) {
            let descendant = matches!(self.courant(), GenreJeton::DoubleSlash);
            if descendant {
                self.prend();
            }
            if descendant && matches!(self.courant(), GenreJeton::Fin) {
                return Err(xpath_syntaxe(self.texte.len(), "pas après // attendu"));
            }
            let mut ps = Vec::new();
            if peut_commencer_pas(self.courant()) {
                let mut p = self.pas(AxeXPath::Child)?;
                if descendant {
                    ps.push(PasXPath {
                        axe: AxeXPath::DescendantOrSelf,
                        test: TestXPath::Node,
                        predicats: vec![],
                    });
                }
                ps.append(&mut p);
                self.suite_chemin(&mut ps)?;
            }
            return Ok(Expr::Chemin {
                absolu: true,
                base: None,
                pas: ps,
            });
        }
        if matches!(
            self.courant(),
            GenreJeton::Sym('.') | GenreJeton::Sym('@') | GenreJeton::Sym('*')
        ) || matches!(self.courant(),GenreJeton::Nom(n) if n==".." || matches!(n.as_str(), "node" | "text" | "comment" | "processing-instruction") && self.ts.get(self.i + 1).is_some_and(|x| x.genre == GenreJeton::Sym('(')))
            || (matches!(self.courant(), GenreJeton::Nom(_))
                && !matches!(
                    self.ts.get(self.i + 1).map(|t| &t.genre),
                    Some(GenreJeton::Sym('('))
                ))
        {
            let mut ps = self.pas(AxeXPath::Child)?;
            self.suite_chemin(&mut ps)?;
            return Ok(Expr::Chemin {
                absolu: false,
                base: None,
                pas: ps,
            });
        }
        let mut prim = self.primaire()?;
        let filters = self.predicats()?;
        if !filters.is_empty() {
            prim = Expr::Filtre(Box::new(prim), filters);
        }
        let mut ps = Vec::new();
        if self.sym('/') {
            let mut p = self.pas(AxeXPath::Child)?;
            ps.append(&mut p);
            self.suite_chemin(&mut ps)?;
            return Ok(Expr::Chemin {
                absolu: false,
                base: Some(Box::new(prim)),
                pas: ps,
            });
        }
        if matches!(self.courant(), GenreJeton::DoubleSlash) {
            self.prend();
            ps.push(PasXPath {
                axe: AxeXPath::DescendantOrSelf,
                test: TestXPath::Node,
                predicats: vec![],
            });
            let mut p = self.pas(AxeXPath::Child)?;
            ps.append(&mut p);
            self.suite_chemin(&mut ps)?;
            return Ok(Expr::Chemin {
                absolu: false,
                base: Some(Box::new(prim)),
                pas: ps,
            });
        }
        Ok(prim)
    }
    fn suite_chemin(&mut self, ps: &mut Vec<PasXPath>) -> Result<(), ErreurXPath> {
        loop {
            if self.sym('/') {
                if !peut_commencer_pas(self.courant()) {
                    break;
                }
                let mut p = self.pas(AxeXPath::Child)?;
                ps.append(&mut p);
            } else if matches!(self.courant(), GenreJeton::DoubleSlash) {
                self.prend();
                ps.push(PasXPath {
                    axe: AxeXPath::DescendantOrSelf,
                    test: TestXPath::Node,
                    predicats: vec![],
                });
                if !peut_commencer_pas(self.courant()) {
                    return Err(xpath_syntaxe(self.texte.len(), "pas après // attendu"));
                }
                let mut p = self.pas(AxeXPath::Child)?;
                ps.append(&mut p);
            } else {
                break;
            }
        }
        Ok(())
    }
    fn pas(&mut self, def: AxeXPath) -> Result<Vec<PasXPath>, ErreurXPath> {
        let mut axe = def;
        if matches!(self.courant(),GenreJeton::Nom(n) if n=="..") {
            self.prend();
            return Ok(vec![PasXPath {
                axe: AxeXPath::Parent,
                test: TestXPath::Node,
                predicats: self.predicats()?,
            }]);
        }
        if matches!(self.courant(), GenreJeton::Sym('.')) {
            self.prend();
            return Ok(vec![PasXPath {
                axe: AxeXPath::SelfAxis,
                test: TestXPath::Node,
                predicats: self.predicats()?,
            }]);
        }
        if self.sym('@') {
            axe = AxeXPath::Attribute;
        } else if let GenreJeton::Nom(n) = self.courant().clone()
            && matches!(
                self.ts.get(self.i + 1).map(|x| &x.genre),
                Some(GenreJeton::Axe)
            )
        {
            self.prend();
            self.prend();
            axe = match n.as_str() {
                "child" => AxeXPath::Child,
                "descendant" => AxeXPath::Descendant,
                "parent" => AxeXPath::Parent,
                "ancestor" => AxeXPath::Ancestor,
                "following-sibling" => AxeXPath::FollowingSibling,
                "preceding-sibling" => AxeXPath::PrecedingSibling,
                "following" => AxeXPath::Following,
                "preceding" => AxeXPath::Preceding,
                "self" => AxeXPath::SelfAxis,
                "descendant-or-self" => AxeXPath::DescendantOrSelf,
                "ancestor-or-self" => AxeXPath::AncestorOrSelf,
                "attribute" => AxeXPath::Attribute,
                "namespace" => AxeXPath::Namespace,
                _ => {
                    return Err(xpath_syntaxe(
                        self.ts[self.i - 2].debut,
                        "axe XPath inconnu",
                    ));
                }
            };
        }
        let test = match self.prend() {
            GenreJeton::Sym('*') => TestXPath::Tout,
            GenreJeton::Sym('.') => TestXPath::Node,
            GenreJeton::Nom(n) if n == "node" && self.sym('(') => {
                self.sym(')');
                TestXPath::Node
            }
            GenreJeton::Nom(n) if n == "text" && self.sym('(') => {
                self.sym(')');
                TestXPath::Text
            }
            GenreJeton::Nom(n) if n == "comment" && self.sym('(') => {
                if !self.sym(')') {
                    return Err(xpath_syntaxe(self.ts[self.i].debut, "')' attendu"));
                }
                TestXPath::Comment
            }
            GenreJeton::Nom(n) if n == "processing-instruction" && self.sym('(') => {
                if !self.sym(')') {
                    if !matches!(self.prend(), GenreJeton::Chaine(_)) {
                        return Err(xpath_syntaxe(self.ts[self.i].debut, "cible attendue"));
                    }
                    if !self.sym(')') {
                        return Err(xpath_syntaxe(self.ts[self.i].debut, "')' attendu"));
                    }
                }
                TestXPath::ProcessingInstruction
            }
            GenreJeton::Nom(n) => {
                let (p, l) = n
                    .split_once(':')
                    .map_or((None, n.as_str()), |(p, l)| (Some(p.to_owned()), l));
                if l == "*" {
                    let prefixe = p.clone().unwrap_or_else(String::new);
                    if self.prefixes.module(&prefixe).is_none() {
                        return Err(ErreurXPath::PrefixeInconnu { prefixe });
                    }
                    return Ok(vec![PasXPath {
                        axe,
                        test: TestXPath::ToutDuModule(prefixe),
                        predicats: self.predicats()?,
                    }]);
                }
                if let Some(ref prefix) = p
                    && self.prefixes.module(prefix).is_none()
                {
                    return Err(ErreurXPath::PrefixeInconnu {
                        prefixe: prefix.clone(),
                    });
                }
                TestXPath::Nom(p, l.to_owned())
            }
            _ => {
                return Err(xpath_syntaxe(
                    if matches!(self.courant(), GenreJeton::Fin) {
                        self.texte.len()
                    } else {
                        self.ts[self.i.saturating_sub(1)].debut
                    },
                    "test de nœud attendu",
                ));
            }
        };
        Ok(vec![PasXPath {
            axe,
            test,
            predicats: self.predicats()?,
        }])
    }
    fn predicats(&mut self) -> Result<Vec<Expr>, ErreurXPath> {
        let mut p = Vec::new();
        while self.sym('[') {
            if matches!(self.courant(), GenreJeton::Fin) {
                return Err(xpath_syntaxe(
                    self.texte.len(),
                    "expression de prédicat attendue",
                ));
            }
            let e = self.niveau(|s| s.ou())?;
            if !self.sym(']') {
                let position = if matches!(self.courant(), GenreJeton::Fin) {
                    self.texte.len()
                } else {
                    self.ts[self.i].debut
                };
                return Err(xpath_syntaxe(position, "']' attendu"));
            }
            p.push(e);
        }
        Ok(p)
    }
    fn arguments(&mut self) -> Result<Vec<Expr>, ErreurXPath> {
        self.profondeur += 1;
        self.profondeur_max = self.profondeur_max.max(self.profondeur);
        if self.profondeur > self.max {
            return Err(ErreurXPath::LimiteDepassee {
                limite: LimiteXPath::Profondeur,
            });
        }
        let r = (|| {
            let mut a = Vec::new();
            if !self.sym(')') {
                loop {
                    a.push(self.ou()?);
                    if self.sym(')') {
                        break;
                    }
                    if !self.sym(',') {
                        return Err(xpath_syntaxe(self.ts[self.i].debut, "',' attendu"));
                    }
                }
            }
            Ok(a)
        })();
        self.profondeur -= 1;
        r
    }
    fn primaire(&mut self) -> Result<Expr, ErreurXPath> {
        match self.prend() {
            GenreJeton::Nombre(n) => Ok(Expr::Nombre(n)),
            GenreJeton::Chaine(s) => Ok(Expr::Chaine(s)),
            GenreJeton::Sym('$') => match self.prend() {
                GenreJeton::Nom(n) => Ok(Expr::Variable(n)),
                _ => Err(xpath_syntaxe(
                    self.ts[self.i].debut,
                    "nom de variable attendu",
                )),
            },
            GenreJeton::Sym('(') => {
                let e = self.niveau(|s| s.ou())?;
                if !self.sym(')') {
                    return Err(xpath_syntaxe(self.ts[self.i].debut, "')' attendu"));
                }
                let predicates = self.predicats()?;
                if predicates.is_empty() {
                    Ok(e)
                } else {
                    Ok(Expr::Filtre(Box::new(e), predicates))
                }
            }
            GenreJeton::Nom(n) if self.sym('(') => {
                let args = self.arguments()?;
                Ok(Expr::Appel(n, args))
            }
            GenreJeton::Nom(n) => {
                let (p, l) = n
                    .split_once(':')
                    .map_or((None, n.as_str()), |(p, l)| (Some(p.to_owned()), l));
                if let Some(ref prefix) = p
                    && self.prefixes.module(prefix).is_none()
                {
                    return Err(ErreurXPath::PrefixeInconnu {
                        prefixe: prefix.clone(),
                    });
                }
                Ok(Expr::Chemin {
                    absolu: false,
                    base: None,
                    pas: vec![PasXPath {
                        axe: AxeXPath::Child,
                        test: TestXPath::Nom(p, l.to_owned()),
                        predicats: self.predicats()?,
                    }],
                })
            }
            _ => Err(xpath_syntaxe(
                if matches!(self.courant(), GenreJeton::Fin) {
                    self.texte.len()
                } else {
                    self.ts[self.i.saturating_sub(1)].debut
                },
                "expression attendue",
            )),
        }
    }
}

impl Expression {
    /// Analyse `texte` avec les limites par défaut ([`LimitesXPath::default`]).
    ///
    /// XPath 1.0 complet : les 13 axes, les prédicats, les opérateurs (`or`, `and`, `=`, `!=`, `<`,
    /// `<=`, `>`, `>=`, `+`, `-`, `*`, `div`, `mod`, `|`, `-` unaire), les littéraux, les variables
    /// `$nom`, les appels de fonction. Les préfixes viennent de `prefixes` ; un préfixe absent est
    /// une erreur (`RFC7950-6.4-MUST-2`, `RFC7950-6.4-MUST-3`). Les noms de fonctions ne sont
    /// **pas** contrôlés ici (une fonction ajoutée par `avec_fonction` n'est connue qu'à
    /// l'évaluation) : `FonctionInconnue` ne vient que d'`evaluer`.
    ///
    /// Erreurs : `Syntaxe { position, raison }` (position = décalage en octets UTF-8 du premier
    /// caractère fautif, égal à la longueur du texte si l'expression se termine trop tôt ; le texte
    /// vide est une erreur à la position 0), `PrefixeInconnu`,
    /// `LimiteDepassee { Profondeur | LongueurTexte }`. Complexité O(longueur du texte).
    ///
    /// ```no_run
    /// use nos_data::xpath::{Expression, Prefixes};
    /// # fn exemple() -> Result<(), nos_data::erreurs::ErreurXPath> {
    /// let p = Prefixes::nouveau().avec("ex", "ex-reseau");
    /// let e = Expression::analyser("count(/ex:reseau/interface) > 0", &p)?;
    /// assert_eq!(e.texte(), "count(/ex:reseau/interface) > 0");
    /// assert!(Expression::analyser("autre:x", &p).is_err()); // préfixe inconnu
    /// # Ok(()) }
    /// ```
    pub fn analyser(texte: &str, prefixes: &Prefixes) -> Result<Expression, ErreurXPath> {
        Self::analyser_avec_limites(texte, prefixes, &LimitesXPath::default())
    }

    /// Comme [`Expression::analyser`] avec des limites choisies (`longueur_texte` borne le texte,
    /// `profondeur` l'imbrication).
    ///
    /// ```no_run
    /// use nos_data::xpath::{Expression, LimitesXPath, Prefixes};
    /// # fn exemple() {
    /// let l = LimitesXPath { longueur_texte: 8, ..LimitesXPath::default() };
    /// assert!(Expression::analyser_avec_limites("a/b/c/d/e/f", &Prefixes::nouveau(), &l).is_err());
    /// # }
    /// ```
    pub fn analyser_avec_limites(
        texte: &str,
        prefixes: &Prefixes,
        limites: &LimitesXPath,
    ) -> Result<Expression, ErreurXPath> {
        if texte.len() > limites.longueur_texte {
            return Err(ErreurXPath::LimiteDepassee {
                limite: LimiteXPath::LongueurTexte,
            });
        }
        let ts = lex(texte)?;
        let mut parser = Analyseur {
            texte,
            ts,
            i: 0,
            profondeur: 0,
            profondeur_max: 0,
            max: limites.profondeur,
            prefixes,
        };
        let arbre = parser.parse()?;
        let profondeur_analyse = parser.profondeur_max;
        Ok(Expression {
            texte: texte.to_owned(),
            prefixes: prefixes.clone(),
            arbre,
            profondeur_analyse,
        })
    }

    /// Texte de l'expression, tel que reçu.
    ///
    /// ```no_run
    /// # fn exemple(e: &nos_data::xpath::Expression) { let _t: &str = e.texte(); }
    /// ```
    pub fn texte(&self) -> &str {
        &self.texte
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
    /// Erreurs : voir le tableau du module. Complexité : bornée par `limites.etapes`.
    ///
    /// ```no_run
    /// use nos_data::xpath::{ContexteXPath, Expression, ValeurXPath};
    /// # fn exemple(e: &Expression, c: &ContexteXPath<'_>) -> Result<(), nos_data::erreurs::ErreurXPath> {
    /// match e.evaluer(c)? {
    ///     ValeurXPath::Noeuds(n) => println!("{} nœud(s)", n.len()),
    ///     autre => println!("{autre:?}"),
    /// }
    /// # Ok(()) }
    /// ```
    pub fn evaluer(&self, contexte: &ContexteXPath<'_>) -> Result<ValeurXPath, ErreurXPath> {
        if !contexte.noeud.est_racine() && contexte.arbre.obtenir(&contexte.noeud).is_none() {
            return Err(ErreurXPath::NoeudInconnu {
                chemin: contexte.noeud.clone(),
            });
        }
        verifier_prefixes_schema(contexte, &self.prefixes, &self.arbre)?;
        if self.profondeur_analyse.max(profondeur_expr(&self.arbre, 0))
            > contexte.limites.profondeur
        {
            return Err(ErreurXPath::LimiteDepassee {
                limite: LimiteXPath::Profondeur,
            });
        }
        {
            let focus = Focus {
                node: &contexte.noeud,
                position: contexte.position,
                last: contexte.taille_contexte,
            };
            evaluer_expr(
                &self.arbre,
                contexte,
                &self.prefixes,
                &mut EtatEval::nouveau(contexte),
                &focus,
            )
        }
    }

    /// Évalue puis convertit par `boolean()` : c'est le résultat d'un `must` ou d'un `when`.
    ///
    /// ```no_run
    /// # fn exemple(e: &nos_data::xpath::Expression, c: &nos_data::xpath::ContexteXPath<'_>) {
    /// let _vrai: Result<bool, _> = e.evaluer_booleen(c);
    /// # }
    /// ```
    pub fn evaluer_booleen(&self, contexte: &ContexteXPath<'_>) -> Result<bool, ErreurXPath> {
        Ok(self.evaluer(contexte)?.en_booleen())
    }

    /// Évalue et rend l'ensemble de nœuds (sans doublon, en ordre du document). `Type` si le
    /// résultat n'est pas un ensemble de nœuds.
    ///
    /// ```no_run
    /// # fn exemple(e: &nos_data::xpath::Expression, c: &nos_data::xpath::ContexteXPath<'_>) {
    /// let _noeuds: Result<Vec<nos_data::chemin::CheminDonnees>, _> = e.evaluer_noeuds(c);
    /// # }
    /// ```
    pub fn evaluer_noeuds(
        &self,
        contexte: &ContexteXPath<'_>,
    ) -> Result<Vec<CheminDonnees>, ErreurXPath> {
        match self.evaluer(contexte)? {
            ValeurXPath::Noeuds(n) => Ok(n),
            _ => Err(xpath_type("un ensemble de nœuds était attendu")),
        }
    }
}

/// Contexte d'évaluation : l'arbre accessible, le nœud de contexte, les variables, les fonctions
/// ajoutées et les limites.
///
/// ```no_run
/// use nos_data::chemin::CheminDonnees;
/// use nos_data::xpath::{ContexteXPath, ValeurXPath};
/// # fn exemple(a: &nos_data::arbre::ArbreDonnees) {
/// let c = ContexteXPath::nouveau(a, &CheminDonnees::racine())
///     .avec_variable("seuil", ValeurXPath::Nombre(10.0));
/// assert!(c.variable("seuil").is_some());
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct ContexteXPath<'a> {
    arbre: &'a ArbreDonnees,
    noeud: CheminDonnees,
    courant: CheminDonnees,
    position: usize,
    taille_contexte: usize,
    variables: BTreeMap<String, ValeurXPath>,
    fonctions: BTreeMap<String, Arc<dyn FonctionXPath>>,
    limites: LimitesXPath,
    masques: Vec<CheminDonnees>,
    factices: Vec<CheminDonnees>,
}

impl<'a> ContexteXPath<'a> {
    /// Contexte sur `arbre` avec `noeud_contexte` comme nœud de contexte (la racine : chemin vide),
    /// sans variable ni fonction ajoutée, avec les limites par défaut. Aucun contrôle ici : un
    /// nœud de contexte absent de l'arbre est signalé à l'évaluation (`NoeudInconnu`).
    ///
    /// ```no_run
    /// use nos_data::chemin::CheminDonnees;
    /// use nos_data::xpath::ContexteXPath;
    /// # fn exemple(a: &nos_data::arbre::ArbreDonnees) {
    /// let c = ContexteXPath::nouveau(a, &CheminDonnees::racine());
    /// assert!(c.noeud_contexte().est_racine());
    /// # }
    /// ```
    pub fn nouveau(arbre: &'a ArbreDonnees, noeud_contexte: &CheminDonnees) -> ContexteXPath<'a> {
        ContexteXPath {
            arbre,
            noeud: noeud_contexte.clone(),
            courant: noeud_contexte.clone(),
            position: 1,
            taille_contexte: 1,
            variables: BTreeMap::new(),
            fonctions: BTreeMap::new(),
            limites: LimitesXPath::default(),
            masques: Vec::new(),
            factices: Vec::new(),
        }
    }

    /// Définit la variable `$nom` (sans le `$`) ; une variable déjà définie est remplacée. Usage :
    /// templates de J3.
    ///
    /// ```no_run
    /// use nos_data::xpath::ValeurXPath;
    /// # fn exemple(c: nos_data::xpath::ContexteXPath<'_>) {
    /// let c = c.avec_variable("nom", ValeurXPath::Chaine("eth0".to_owned()));
    /// assert!(c.variable("nom").is_some());
    /// # }
    /// ```
    pub fn avec_variable(mut self, nom: &str, valeur: ValeurXPath) -> ContexteXPath<'a> {
        self.variables.insert(nom.to_owned(), valeur);
        self
    }

    /// Remplace les limites.
    ///
    /// ```no_run
    /// use nos_data::xpath::LimitesXPath;
    /// # fn exemple(c: nos_data::xpath::ContexteXPath<'_>) {
    /// let c = c.avec_limites(LimitesXPath { etapes: 1000, ..LimitesXPath::default() });
    /// assert_eq!(c.limites().etapes, 1000);
    /// # }
    /// ```
    pub fn avec_limites(mut self, limites: LimitesXPath) -> ContexteXPath<'a> {
        self.limites = limites;
        self
    }

    /// Ajoute la fonction `nom` (sans préfixe) ; une fonction de même nom est remplacée. Elle ne
    /// remplace jamais une fonction de base ni de RFC 7950 §10.
    ///
    /// ```no_run
    /// use std::sync::Arc;
    /// use nos_data::xpath::FonctionXPath;
    /// # fn exemple(c: nos_data::xpath::ContexteXPath<'_>, f: Arc<dyn FonctionXPath>) {
    /// let c = c.avec_fonction("compare", f);
    /// assert!(c.fonction("compare").is_some());
    /// # }
    /// ```
    pub fn avec_fonction(
        mut self,
        nom: &str,
        fonction: Arc<dyn FonctionXPath>,
    ) -> ContexteXPath<'a> {
        self.fonctions.insert(nom.to_owned(), fonction);
        self
    }

    /// Retire de l'arbre accessible les nœuds de `chemins` **et leurs descendants** (ils ne sont plus
    /// trouvés par aucun pas, aucun axe, aucune fonction). Un chemin absent de l'arbre est ignoré.
    /// Règle de RFC 7950 §7.21.5 : l'arbre accessible exclut les nœuds dont le `when` est faux ; pour
    /// un `when` d'un `uses`, `augment`, `choice` ou `case`, l'arbre est aussi modifié « tentativement »
    /// en retirant les instances des nœuds ajoutés par cet énoncé. Appels répétés : les masques
    /// s'additionnent.
    ///
    /// ```no_run
    /// use nos_data::chemin::CheminDonnees;
    /// # fn exemple(c: nos_data::xpath::ContexteXPath<'_>, faux: Vec<CheminDonnees>) {
    /// let c = c.avec_noeuds_masques(faux);
    /// assert!(c.noeuds_masques().len() <= 1_000_000);
    /// # }
    /// ```
    pub fn avec_noeuds_masques(mut self, chemins: Vec<CheminDonnees>) -> ContexteXPath<'a> {
        self.masques.extend(chemins);
        self
    }

    /// Remplace dans l'arbre accessible chaque nœud de `chemins` par un **nœud factice** : même nom,
    /// sans valeur ni enfant. Règle de RFC 7950 §7.21.5 pour le `when` d'un nœud de données :
    /// le nœud de contexte est un nœud factice. Un chemin **absent** de l'arbre est **ignoré** (rien
    /// n'est créé) : la validation de J2 n'évalue que des nœuds présents. Un masque l'emporte sur un
    /// nœud factice.
    ///
    /// ```no_run
    /// use nos_data::chemin::CheminDonnees;
    /// # fn exemple(c: nos_data::xpath::ContexteXPath<'_>, noeud: CheminDonnees) {
    /// let c = c.avec_noeuds_factices(vec![noeud]);
    /// assert_eq!(c.noeuds_factices().len(), 1);
    /// # }
    /// ```
    pub fn avec_noeuds_factices(mut self, chemins: Vec<CheminDonnees>) -> ContexteXPath<'a> {
        self.factices.extend(chemins);
        self
    }

    /// Les chemins masqués.
    ///
    /// ```no_run
    /// # fn exemple(c: &nos_data::xpath::ContexteXPath<'_>) { let _m = c.noeuds_masques(); }
    /// ```
    pub fn noeuds_masques(&self) -> &[CheminDonnees] {
        &self.masques
    }

    /// Les chemins remplacés par un nœud factice.
    ///
    /// ```no_run
    /// # fn exemple(c: &nos_data::xpath::ContexteXPath<'_>) { let _f = c.noeuds_factices(); }
    /// ```
    pub fn noeuds_factices(&self) -> &[CheminDonnees] {
        &self.factices
    }

    /// L'arbre accessible.
    ///
    /// ```no_run
    /// # fn exemple(c: &nos_data::xpath::ContexteXPath<'_>) { let _a = c.arbre(); }
    /// ```
    pub fn arbre(&self) -> &'a ArbreDonnees {
        self.arbre
    }

    /// Le nœud de contexte (aussi la valeur de `current()`).
    ///
    /// ```no_run
    /// # fn exemple(c: &nos_data::xpath::ContexteXPath<'_>) { let _n = c.noeud_contexte(); }
    /// ```
    pub fn noeud_contexte(&self) -> &CheminDonnees {
        &self.noeud
    }

    /// Les limites en vigueur.
    ///
    /// ```no_run
    /// # fn exemple(c: &nos_data::xpath::ContexteXPath<'_>) { let _l = c.limites(); }
    /// ```
    pub fn limites(&self) -> &LimitesXPath {
        &self.limites
    }

    /// Valeur de la variable `$nom`, si elle est définie.
    ///
    /// ```no_run
    /// # fn exemple(c: &nos_data::xpath::ContexteXPath<'_>) { assert!(c.variable("absente").is_none()); }
    /// ```
    pub fn variable(&self, nom: &str) -> Option<&ValeurXPath> {
        self.variables.get(nom)
    }

    /// Fonction ajoutée de ce nom, si elle existe.
    ///
    /// ```no_run
    /// # fn exemple(c: &nos_data::xpath::ContexteXPath<'_>) { assert!(c.fonction("absente").is_none()); }
    /// ```
    pub fn fonction(&self, nom: &str) -> Option<&Arc<dyn FonctionXPath>> {
        self.fonctions.get(nom)
    }
}

fn xpath_type(raison: &str) -> ErreurXPath {
    ErreurXPath::Type {
        raison: raison.to_owned(),
    }
}
fn xpath_syntaxe(position: usize, raison: &str) -> ErreurXPath {
    ErreurXPath::Syntaxe {
        position,
        raison: raison.to_owned(),
    }
}

fn profondeur_expr(expr: &Expr, niveau: usize) -> usize {
    let mut max = niveau;
    let mut pending = vec![(expr, niveau)];
    while let Some((e, depth)) = pending.pop() {
        max = max.max(depth);
        match e {
            Expr::Appel(_, args) => pending.extend(args.iter().map(|x| (x, depth + 1))),
            Expr::Chemin { base, pas, .. } => {
                pending.extend(base.iter().map(|x| (x.as_ref(), depth)));
                pending.extend(
                    pas.iter()
                        .flat_map(|step| step.predicats.iter().map(|x| (x, depth + 1))),
                );
            }
            Expr::Filtre(base, predicates) => {
                pending.push((base, depth));
                pending.extend(predicates.iter().map(|x| (x, depth + 1)));
            }
            Expr::Unaire(_, x) => pending.push((x, depth)),
            Expr::Binaire(_, xs) => pending.extend(xs.iter().map(|x| (x, depth))),
            _ => {}
        }
    }
    max
}

fn verifier_prefixes_schema(
    c: &ContexteXPath<'_>,
    p: &Prefixes,
    expr: &Expr,
) -> Result<(), ErreurXPath> {
    let mut prefixes = Vec::new();
    let mut pending = vec![expr];
    while let Some(expr) = pending.pop() {
        match expr {
            Expr::Chemin { base, pas, .. } => {
                if let Some(base) = base {
                    pending.push(base);
                }
                for step in pas {
                    match &step.test {
                        TestXPath::Nom(Some(pre), _) | TestXPath::ToutDuModule(pre) => {
                            prefixes.push(pre.clone())
                        }
                        _ => {}
                    }
                    pending.extend(step.predicats.iter());
                }
            }
            Expr::Filtre(base, predicates) => {
                pending.push(base);
                pending.extend(predicates.iter());
            }
            Expr::Appel(_, args) => pending.extend(args.iter()),
            Expr::Unaire(_, e) => pending.push(e),
            Expr::Binaire(_, xs) => pending.extend(xs.iter()),
            _ => {}
        }
    }
    for prefix in prefixes {
        let Some(module) = p.module(&prefix) else {
            continue;
        };
        if c.arbre.schema().module(module).is_none() {
            return Err(ErreurXPath::PrefixeInconnu { prefixe: prefix });
        }
    }
    Ok(())
}
fn chaine_xpath(texte: String, c: &ContexteXPath<'_>) -> Result<ValeurXPath, ErreurXPath> {
    if texte.len() > c.limites.longueur_texte {
        return Err(ErreurXPath::LimiteDepassee {
            limite: LimiteXPath::LongueurTexte,
        });
    }
    Ok(ValeurXPath::Chaine(texte))
}

fn evaluer_expr(
    expr: &Expr,
    c: &ContexteXPath<'_>,
    p: &Prefixes,
    st: &mut EtatEval,
    focus: &Focus,
) -> Result<ValeurXPath, ErreurXPath> {
    st.step(c)?;
    match expr {
        Expr::Nombre(n) => Ok(ValeurXPath::Nombre(nombre_depuis_chaine(n))),
        Expr::Chaine(s) => Ok(ValeurXPath::Chaine(s.clone())),
        Expr::Variable(n) => c
            .variable(n)
            .cloned()
            .ok_or_else(|| ErreurXPath::VariableAbsente { nom: n.clone() }),
        Expr::Unaire(n, e) => {
            let v = evaluer_expr(e, c, p, st, focus)?.en_nombre(c)?;
            Ok(ValeurXPath::Nombre(if n % 2 == 0 { v } else { -v }))
        }
        Expr::Binaire(op, operands) => {
            let mut values = operands.iter();
            let mut result = evaluer_expr(
                values.next().ok_or_else(|| xpath_type("suite vide"))?,
                c,
                p,
                st,
                focus,
            )?;
            for operand in values {
                if *op == "and" && !result.en_booleen() {
                    return Ok(ValeurXPath::Booleen(false));
                }
                if *op == "or" && result.en_booleen() {
                    return Ok(ValeurXPath::Booleen(true));
                }
                let y = evaluer_expr(operand, c, p, st, focus)?;
                result = match *op {
                    "and" => Ok(ValeurXPath::Booleen(y.en_booleen())),
                    "or" => Ok(ValeurXPath::Booleen(y.en_booleen())),
                    "|" => {
                        let (ValeurXPath::Noeuds(mut l), ValeurXPath::Noeuds(r)) = (result, y)
                        else {
                            return Err(xpath_type("union exige des ensembles de nœuds"));
                        };
                        l.extend(r);
                        trier_ensemble(&mut l, c, st)?;
                        check_size(c, l.len())?;
                        Ok(ValeurXPath::Noeuds(l))
                    }
                    "=" | "!=" | "<" | "<=" | ">" | ">=" => {
                        Ok(ValeurXPath::Booleen(compare_xpath(&result, &y, op, c, st)?))
                    }
                    "+" | "-" | "*" | "div" | "mod" => {
                        let (a, b) = (result.en_nombre(c)?, y.en_nombre(c)?);
                        Ok(ValeurXPath::Nombre(match *op {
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
        Expr::Chemin { absolu, base, pas } => {
            let seeds = if let Some(b) = base {
                match evaluer_expr(b, c, p, st, focus)? {
                    ValeurXPath::Noeuds(v) => v,
                    _ => return Err(xpath_type("chemin exige un ensemble de nœuds")),
                }
            } else if *absolu {
                vec![CheminDonnees::racine()]
            } else {
                vec![focus.node.clone()]
            };
            evaluer_pas(seeds, pas, c, p, st)
        }
        Expr::Filtre(base, predicates) => {
            let mut nodes = match evaluer_expr(base, c, p, st, focus)? {
                ValeurXPath::Noeuds(nodes) => nodes,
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
                    st.profondeur += 1;
                    if st.profondeur > c.limites.profondeur {
                        st.profondeur -= 1;
                        return Err(ErreurXPath::LimiteDepassee {
                            limite: LimiteXPath::Profondeur,
                        });
                    }
                    let shortcut = predicat_fratrie(pred, &local_focus, c, p, st)?;
                    let value = match shortcut {
                        Some(b) => ValeurXPath::Booleen(b),
                        None => evaluer_expr(pred, c, p, st, &local_focus)?,
                    };
                    st.profondeur -= 1;
                    if matches!(value, ValeurXPath::Nombre(n) if n == local_focus.position as f64)
                        || (!matches!(value, ValeurXPath::Nombre(_)) && value.en_booleen())
                    {
                        kept.push(node);
                    }
                }
                nodes = kept;
            }
            check_size(c, nodes.len())?;
            Ok(ValeurXPath::Noeuds(nodes))
        }
        Expr::Appel(n, args) => {
            st.profondeur += 1;
            if st.profondeur > c.limites.profondeur {
                st.profondeur -= 1;
                return Err(ErreurXPath::LimiteDepassee {
                    limite: LimiteXPath::Profondeur,
                });
            }
            let mut vals = Vec::with_capacity(args.len());
            for a in args {
                vals.push(evaluer_expr(a, c, p, st, focus)?);
            }
            let result = appel(n, &vals, c, p, st, focus);
            st.profondeur -= 1;
            result
        }
    }
}

#[derive(Clone)]
struct Focus<'a> {
    node: &'a CheminDonnees,
    position: usize,
    last: usize,
}
struct EtatEval {
    rang: std::sync::OnceLock<HashMap<CheminDonnees, usize>>,
    fratries: HashMap<CheminDonnees, Vec<CheminDonnees>>,
    index_fratries: HashMap<CheminDonnees, HashMap<CheminDonnees, usize>>,
    steps: u64,
    profondeur: usize,
}
impl EtatEval {
    fn nouveau(_: &ContexteXPath<'_>) -> Self {
        Self {
            rang: std::sync::OnceLock::new(),
            fratries: HashMap::new(),
            index_fratries: HashMap::new(),
            steps: 0,
            profondeur: 0,
        }
    }
    fn step(&mut self, c: &ContexteXPath<'_>) -> Result<(), ErreurXPath> {
        self.steps = self.steps.saturating_add(1);
        if self.steps > c.limites.etapes {
            Err(ErreurXPath::LimiteDepassee {
                limite: LimiteXPath::Etapes,
            })
        } else {
            Ok(())
        }
    }
    fn rank(&mut self, c: &ContexteXPath<'_>, p: &CheminDonnees) -> Result<usize, ErreurXPath> {
        if self.rang.get().is_none() {
            let mut rank = HashMap::new();
            rank.insert(CheminDonnees::racine(), 0);
            for (i, (path, _)) in c.arbre.parcourir().enumerate() {
                self.step(c)?;
                rank.insert(path, i + 1);
            }
            let _ = self.rang.set(rank);
        }
        Ok(match self.rang.get().and_then(|r| r.get(p)) {
            Some(rank) => *rank,
            None => usize::MAX,
        })
    }
    fn fratrie(
        &mut self,
        c: &ContexteXPath<'_>,
        parent: &CheminDonnees,
    ) -> Result<Vec<CheminDonnees>, ErreurXPath> {
        if let Some(nodes) = self.fratries.get(parent) {
            return Ok(nodes.clone());
        }
        let nodes = enfants_testes(parent, &TestXPath::Node, c, &Prefixes::nouveau(), self)?;
        let positions = nodes
            .iter()
            .enumerate()
            .map(|(i, node)| (node.clone(), i))
            .collect();
        self.index_fratries.insert(parent.clone(), positions);
        self.fratries.insert(parent.clone(), nodes.clone());
        Ok(nodes)
    }
    fn position_fratrie(
        &mut self,
        c: &ContexteXPath<'_>,
        node: &CheminDonnees,
    ) -> Result<Option<(usize, usize)>, ErreurXPath> {
        let Some(parent) = node.parent() else {
            return Ok(None);
        };
        if !self.fratries.contains_key(&parent) {
            let _ = self.fratrie(c, &parent)?;
        }
        let len = self.fratries.get(&parent).map_or(0, Vec::len);
        let position = self
            .index_fratries
            .get(&parent)
            .and_then(|index| index.get(node))
            .copied();
        Ok(position.map(|i| (i, len)))
    }
}
fn check_size(c: &ContexteXPath<'_>, n: usize) -> Result<(), ErreurXPath> {
    if n > c.limites.taille_ensemble {
        Err(ErreurXPath::LimiteDepassee {
            limite: LimiteXPath::TailleEnsemble,
        })
    } else {
        Ok(())
    }
}

fn descendants(
    c: &ContexteXPath<'_>,
    from: &CheminDonnees,
    include: bool,
    st: &mut EtatEval,
) -> Result<Vec<CheminDonnees>, ErreurXPath> {
    let mut out = Vec::new();
    let mut stack = vec![from.clone()];
    while let Some(path) = stack.pop() {
        st.step(c)?;
        if (include || path != *from) && accessible(c, &path) {
            out.push(path.clone());
        }
        let mut kids = enfants_testes(&path, &TestXPath::Node, c, &Prefixes::nouveau(), st)?;
        kids.reverse();
        stack.extend(kids);
    }
    Ok(out)
}
fn accessible(c: &ContexteXPath<'_>, p: &CheminDonnees) -> bool {
    !c.masques.iter().any(|m| p.etapes().starts_with(m.etapes()))
}
fn evaluer_pas(
    mut nodes: Vec<CheminDonnees>,
    pas: &[PasXPath],
    c: &ContexteXPath<'_>,
    prefixes: &Prefixes,
    st: &mut EtatEval,
) -> Result<ValeurXPath, ErreurXPath> {
    for step in pas {
        if step.predicats.is_empty()
            && matches!(
                step.axe,
                AxeXPath::FollowingSibling | AxeXPath::PrecedingSibling
            )
        {
            nodes = union_fratries(&nodes, step, c, prefixes, st)?;
            check_size(c, nodes.len())?;
            continue;
        }
        let seul = nodes.len() <= 1;
        let axe_inverse = matches!(
            step.axe,
            AxeXPath::Ancestor
                | AxeXPath::AncestorOrSelf
                | AxeXPath::Preceding
                | AxeXPath::PrecedingSibling
        );
        let mut next = Vec::new();
        for n in nodes {
            st.step(c)?;
            let mut axis_nodes: Vec<CheminDonnees> = if matches!(step.axe, AxeXPath::Child) {
                enfants_testes(&n, &step.test, c, prefixes, st)?
            } else {
                axe(&n, &step.axe, c, st)?
                    .into_iter()
                    .filter(|q| test_noeud(q, &step.test, c, prefixes))
                    .collect()
            };
            if matches!(step.axe, AxeXPath::Preceding | AxeXPath::PrecedingSibling) {
                axis_nodes.reverse();
            }
            for pred in &step.predicats {
                let size = axis_nodes.len();
                let mut kept = Vec::new();
                for (i, q) in axis_nodes.into_iter().enumerate() {
                    let f = Focus {
                        node: &q,
                        position: i + 1,
                        last: size,
                    };
                    st.profondeur += 1;
                    if st.profondeur > c.limites.profondeur {
                        st.profondeur -= 1;
                        return Err(ErreurXPath::LimiteDepassee {
                            limite: LimiteXPath::Profondeur,
                        });
                    }
                    let shortcut = predicat_fratrie(pred, &f, c, prefixes, st)?;
                    let v = match shortcut {
                        Some(b) => ValeurXPath::Booleen(b),
                        None => evaluer_expr(pred, c, prefixes, st, &f)?,
                    };
                    st.profondeur -= 1;
                    let yes = match v {
                        ValeurXPath::Nombre(x) => x == f.position as f64,
                        _ => v.en_booleen(),
                    };
                    if yes {
                        kept.push(q);
                    }
                }
                axis_nodes = kept;
            }
            next.extend(axis_nodes);
        }
        if seul && !axe_inverse {
            // Un seul point de départ et un axe vers l'avant : déjà en ordre du document, sans doublon.
        } else {
            trier_ensemble(&mut next, c, st)?;
        }
        check_size(c, next.len())?;
        nodes = next;
    }
    Ok(ValeurXPath::Noeuds(nodes))
}

fn union_fratries(
    sources: &[CheminDonnees],
    step: &PasXPath,
    c: &ContexteXPath<'_>,
    prefixes: &Prefixes,
    st: &mut EtatEval,
) -> Result<Vec<CheminDonnees>, ErreurXPath> {
    let mut groupes: HashMap<CheminDonnees, (Vec<CheminDonnees>, Vec<usize>)> = HashMap::new();
    for source in sources {
        st.step(c)?;
        let Some(parent) = source.parent() else {
            continue;
        };
        if !groupes.contains_key(&parent) {
            let enfants = st.fratrie(c, &parent)?;
            let correspondants = enfants
                .into_iter()
                .filter(|child| test_noeud(child, &step.test, c, prefixes))
                .collect();
            groupes.insert(parent.clone(), (correspondants, Vec::new()));
        }
        let Some((enfants, positions)) = groupes.get_mut(&parent) else {
            continue;
        };
        if let Some(position) = enfants.iter().position(|child| child == source) {
            positions.push(position);
        }
    }
    let mut resultat = Vec::new();
    for (_parent, (enfants, positions)) in groupes {
        if positions.is_empty() {
            continue;
        }
        let minimum = positions.iter().copied().min().unwrap_or(usize::MAX);
        let maximum = positions.iter().copied().max().unwrap_or(0);
        let debut = if matches!(step.axe, AxeXPath::FollowingSibling) {
            minimum.saturating_add(1)
        } else {
            0
        };
        let fin = if matches!(step.axe, AxeXPath::PrecedingSibling) {
            maximum
        } else {
            enfants.len()
        };
        resultat.extend(
            enfants
                .into_iter()
                .skip(debut)
                .take(fin.saturating_sub(debut)),
        );
    }
    trier_ensemble(&mut resultat, c, st)?;
    Ok(resultat)
}

fn predicat_fratrie(
    expr: &Expr,
    focus: &Focus,
    c: &ContexteXPath<'_>,
    prefixes: &Prefixes,
    st: &mut EtatEval,
) -> Result<Option<bool>, ErreurXPath> {
    let Expr::Chemin {
        absolu: false,
        base: None,
        pas,
    } = expr
    else {
        return Ok(None);
    };
    let [step] = pas.as_slice() else {
        return Ok(None);
    };
    if !step.predicats.is_empty()
        || !matches!(
            step.axe,
            AxeXPath::FollowingSibling | AxeXPath::PrecedingSibling
        )
    {
        return Ok(None);
    }
    let Some((position, len)) = st.position_fratrie(c, focus.node)? else {
        return Ok(Some(false));
    };
    let Some(parent) = focus.node.parent() else {
        return Ok(Some(false));
    };
    let (start, end) = if matches!(step.axe, AxeXPath::FollowingSibling) {
        (position + 1, len)
    } else {
        (0, position)
    };
    for i in start..end {
        st.step(c)?;
        if st
            .fratries
            .get(&parent)
            .and_then(|siblings| siblings.get(i))
            .is_some_and(|node| test_noeud(node, &step.test, c, prefixes))
        {
            return Ok(Some(true));
        }
    }
    Ok(Some(false))
}
fn axe(
    n: &CheminDonnees,
    a: &AxeXPath,
    c: &ContexteXPath<'_>,
    st: &mut EtatEval,
) -> Result<Vec<CheminDonnees>, ErreurXPath> {
    let one = |q: Option<CheminDonnees>| q.into_iter().collect();
    Ok(match a {
        AxeXPath::Child => enfants_testes(n, &TestXPath::Node, c, &Prefixes::nouveau(), st)?,
        AxeXPath::Parent => one(n.parent()),
        AxeXPath::SelfAxis => one(Some(n.clone())),
        AxeXPath::Descendant => descendants(c, n, false, st)?,
        AxeXPath::DescendantOrSelf => descendants(c, n, true, st)?,
        AxeXPath::Ancestor | AxeXPath::AncestorOrSelf => {
            let mut o = Vec::new();
            let mut x = if matches!(a, AxeXPath::AncestorOrSelf) {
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
        AxeXPath::FollowingSibling | AxeXPath::PrecedingSibling => {
            let Some(parent) = n.parent() else {
                return Ok(vec![]);
            };
            let all = st.fratrie(c, &parent)?;
            let pos = all.iter().position(|q| q == n).unwrap_or(0);
            if matches!(a, AxeXPath::FollowingSibling) {
                all.into_iter().skip(pos + 1).collect()
            } else {
                all.into_iter().take(pos).collect()
            }
        }
        AxeXPath::Following | AxeXPath::Preceding => {
            let rank = st.rank(c, n)?;
            let suivant = matches!(a, AxeXPath::Following);
            let mut o = Vec::new();
            for (q, _) in c.arbre.parcourir() {
                st.step(c)?;
                let r = st.rank(c, &q)?;
                let ok = if suivant {
                    r > rank && !q.etapes().starts_with(n.etapes())
                } else {
                    r < rank && !n.etapes().starts_with(q.etapes())
                };
                if ok && accessible(c, &q) {
                    o.push(q);
                }
            }
            o
        }
        AxeXPath::Attribute | AxeXPath::Namespace => Vec::new(),
    })
}
fn test_noeud(path: &CheminDonnees, t: &TestXPath, c: &ContexteXPath<'_>, p: &Prefixes) -> bool {
    if path.est_racine() {
        return matches!(t, TestXPath::Node);
    }
    let Some(v) = c.arbre.obtenir(path) else {
        let Some(schema) = schema_du_noeud(c, path) else {
            return false;
        };
        if !matches!(schema.genre(), GenreNoeud::Conteneur { presence: false })
            || !accessible(c, path)
        {
            return false;
        }
        return match t {
            TestXPath::Tout | TestXPath::Node => true,
            TestXPath::ToutDuModule(pre) => p.module(pre) == Some(schema.module()),
            TestXPath::Text | TestXPath::Comment | TestXPath::ProcessingInstruction => false,
            TestXPath::Nom(pre, nom) => {
                schema.nom() == nom
                    && match pre {
                        Some(prefix) => p.module(prefix) == Some(schema.module()),
                        None => context_module(c).is_none_or(|m| m == schema.module()),
                    }
            }
        };
    };
    match t {
        TestXPath::Tout | TestXPath::Node => true,
        TestXPath::ToutDuModule(pre) => p.module(pre) == Some(v.module()),
        // Les valeurs des feuilles ne sont pas des nœuds texte autonomes dans l'arbre YANG.
        TestXPath::Text | TestXPath::Comment | TestXPath::ProcessingInstruction => false,
        TestXPath::Nom(pre, nom) => {
            if v.nom() != nom {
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
fn enfants_testes(
    n: &CheminDonnees,
    t: &TestXPath,
    c: &ContexteXPath<'_>,
    p: &Prefixes,
    st: &mut EtatEval,
) -> Result<Vec<CheminDonnees>, ErreurXPath> {
    let mut out = Vec::new();
    if c.factices
        .iter()
        .any(|f| n.etapes().starts_with(f.etapes()))
    {
        return Ok(out);
    }
    let racine = n.est_racine();
    let parent = if racine { None } else { c.arbre.obtenir(n) };
    let vues = if racine {
        c.arbre.racines()
    } else {
        parent.map_or_else(Vec::new, |v| v.enfants())
    };
    let module_contexte = context_module(c);
    for v in vues {
        st.step(c)?;
        if !nom_correspond(t, v.nom(), v.module(), p, module_contexte) {
            continue;
        }
        let chemin = if racine {
            v.chemin()
        } else {
            n.joindre(v.etape())
        };
        if accessible(c, &chemin) {
            out.push(chemin);
        }
    }
    let schemas = if racine {
        c.arbre.schema().racines()
    } else if let Some(v) = parent {
        v.schema().enfants_donnees()
    } else {
        schema_du_noeud(c, n).map_or_else(Vec::new, |s| s.enfants_donnees())
    };
    for schema in schemas {
        if matches!(schema.genre(), GenreNoeud::Conteneur { presence: false }) {
            let mut etapes = n.etapes().to_vec();
            etapes.push(Etape::nouvelle(
                Some(schema.module()),
                schema.nom(),
                Predicat::Aucun,
            ));
            let chemin = CheminDonnees::depuis_etapes(etapes);
            if c.arbre.obtenir(&chemin).is_none()
                && accessible(c, &chemin)
                && test_noeud(&chemin, t, c, p)
            {
                out.push(chemin);
            }
        }
    }
    Ok(out)
}

/// Le test de nom `t` accepte-t-il un nœud de nom local `nom` et de module `module` ?
fn nom_correspond(
    t: &TestXPath,
    nom: &str,
    module: &str,
    p: &Prefixes,
    module_contexte: Option<&str>,
) -> bool {
    match t {
        TestXPath::Tout | TestXPath::Node => true,
        TestXPath::ToutDuModule(prefix) => p.module(prefix) == Some(module),
        TestXPath::Text | TestXPath::Comment | TestXPath::ProcessingInstruction => false,
        TestXPath::Nom(pre, n) => {
            n == nom
                && match pre {
                    Some(prefix) => p.module(prefix) == Some(module),
                    None => module_contexte.is_none_or(|m| m == module),
                }
        }
    }
}

fn context_module<'a>(c: &ContexteXPath<'a>) -> Option<&'a str> {
    let current = &c.courant;
    if current.est_racine() {
        None
    } else {
        c.arbre.obtenir(current).map(|n| n.module())
    }
}

/// Trie un ensemble en ordre du document et retire les doublons.
fn trier_ensemble(
    l: &mut Vec<CheminDonnees>,
    c: &ContexteXPath<'_>,
    st: &mut EtatEval,
) -> Result<(), ErreurXPath> {
    if l.len() < 2 {
        return Ok(());
    }
    let mut cles = Vec::with_capacity(l.len());
    for q in std::mem::take(l) {
        cles.push((st.rank(c, &q)?, q));
    }
    cles.sort();
    cles.dedup();
    l.extend(cles.into_iter().map(|(_, q)| q));
    Ok(())
}
fn compare_xpath(
    a: &ValeurXPath,
    b: &ValeurXPath,
    op: &str,
    c: &ContexteXPath<'_>,
    st: &mut EtatEval,
) -> Result<bool, ErreurXPath> {
    if (op == "=" || op == "!=")
        && (matches!(a, ValeurXPath::Booleen(_)) || matches!(b, ValeurXPath::Booleen(_)))
    {
        let equal = a.en_booleen() == b.en_booleen();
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
    if let (ValeurXPath::Noeuds(xs), ValeurXPath::Noeuds(ys)) = (a, b) {
        let left = xs
            .iter()
            .map(|x| valeur_noeud(c, x, st))
            .collect::<Result<Vec<_>, _>>()?;
        let right = ys
            .iter()
            .map(|y| valeur_noeud(c, y, st))
            .collect::<Result<Vec<_>, _>>()?;
        for sx in &left {
            for sy in &right {
                st.step(c)?;
                let ok = if op == "=" || op == "!=" {
                    if op == "=" { sx == sy } else { sx != sy }
                } else {
                    cmp(nombre_depuis_chaine(sx), nombre_depuis_chaine(sy))
                };
                if ok {
                    return Ok(true);
                }
            }
        }
        return Ok(false);
    }
    if let ValeurXPath::Noeuds(xs) = a {
        for x in xs {
            let sx = valeur_noeud(c, x, st)?;
            st.step(c)?;
            let left = if op == "=" || op == "!=" {
                ValeurXPath::Chaine(sx)
            } else {
                ValeurXPath::Nombre(nombre_depuis_chaine(&sx))
            };
            let ok = compare_scalars(&left, b, op, c)?;
            if ok {
                return Ok(true);
            }
        }
        return Ok(false);
    }
    if let ValeurXPath::Noeuds(ys) = b {
        for y in ys {
            let sy = valeur_noeud(c, y, st)?;
            st.step(c)?;
            let right = if op == "=" || op == "!=" {
                ValeurXPath::Chaine(sy)
            } else {
                ValeurXPath::Nombre(nombre_depuis_chaine(&sy))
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
    a: &ValeurXPath,
    b: &ValeurXPath,
    op: &str,
    c: &ContexteXPath<'_>,
) -> Result<bool, ErreurXPath> {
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
            (ValeurXPath::Booleen(_), _) | (_, ValeurXPath::Booleen(_)) => {
                a.en_booleen() == b.en_booleen()
            }
            (ValeurXPath::Nombre(_), _) | (_, ValeurXPath::Nombre(_)) => {
                a.en_nombre(c)? == b.en_nombre(c)?
            }
            _ => a.en_chaine(c)? == b.en_chaine(c)?,
        };
        return Ok(if op == "=" { eq } else { !eq });
    }
    Ok(cmp(a.en_nombre(c)?, b.en_nombre(c)?))
}
fn nombre_depuis_chaine(s: &str) -> f64 {
    let t = s.trim_matches(blanc);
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

fn appel(
    n: &str,
    args: &[ValeurXPath],
    c: &ContexteXPath<'_>,
    p: &Prefixes,
    st: &mut EtatEval,
    f: &Focus,
) -> Result<ValeurXPath, ErreurXPath> {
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
            Ok(ValeurXPath::Booleen(n == "true"))
        }
        "position" => {
            arity(0, 0)?;
            Ok(ValeurXPath::Nombre(f.position as f64))
        }
        "last" => {
            arity(0, 0)?;
            Ok(ValeurXPath::Nombre(f.last as f64))
        }
        "current" => {
            arity(0, 0)?;
            Ok(ValeurXPath::Noeuds(vec![c.courant.clone()]))
        }
        "not" | "boolean" => {
            arity(1, 1)?;
            Ok(ValeurXPath::Booleen(if n == "not" {
                !args[0].en_booleen()
            } else {
                args[0].en_booleen()
            }))
        }
        "string" | "number" => {
            arity(0, 1)?;
            let v = args
                .first()
                .cloned()
                .unwrap_or_else(|| ValeurXPath::Noeuds(vec![f.node.clone()]));
            if n == "string" {
                chaine_xpath(valeur_chaine_comptee(&v, c, st)?, c)
            } else {
                Ok(ValeurXPath::Nombre(v.en_nombre(c)?))
            }
        }
        "count" => {
            arity(1, 1)?;
            if let ValeurXPath::Noeuds(v) = &args[0] {
                Ok(ValeurXPath::Nombre(v.len() as f64))
            } else {
                Err(xpath_type("count exige un ensemble de nœuds"))
            }
        }
        "concat" => {
            arity(2, usize::MAX)?;
            chaine_xpath(
                args.iter()
                    .map(|v| v.en_chaine(c))
                    .collect::<Result<Vec<_>, _>>()?
                    .concat(),
                c,
            )
        }
        "contains" | "starts-with" => {
            arity(2, 2)?;
            let (a, b) = (args[0].en_chaine(c)?, args[1].en_chaine(c)?);
            Ok(ValeurXPath::Booleen(if n == "contains" {
                a.contains(&b)
            } else {
                a.starts_with(&b)
            }))
        }
        "string-length" => {
            arity(0, 1)?;
            let s = match args.first() {
                Some(v) => valeur_chaine_comptee(v, c, st)?,
                None => valeur_noeud(c, f.node, st)?,
            };
            Ok(ValeurXPath::Nombre(s.chars().count() as f64))
        }
        "normalize-space" => {
            arity(0, 1)?;
            let s = match args.first() {
                Some(v) => valeur_chaine_comptee(v, c, st)?,
                None => valeur_noeud(c, f.node, st)?,
            };
            Ok(ValeurXPath::Chaine(
                s.split(blanc)
                    .filter(|x| !x.is_empty())
                    .collect::<Vec<_>>()
                    .join(" "),
            ))
        }
        "substring-before" | "substring-after" => {
            arity(2, 2)?;
            let (s, needle) = (args[0].en_chaine(c)?, args[1].en_chaine(c)?);
            let value = match s.find(&needle) {
                Some(i) if n == "substring-before" => s[..i].to_owned(),
                Some(i) => s[i + needle.len()..].to_owned(),
                None => String::new(),
            };
            Ok(ValeurXPath::Chaine(value))
        }
        "substring" => {
            arity(2, 3)?;
            let s = args[0].en_chaine(c)?;
            let start = xpath_round(args[1].en_nombre(c)?);
            let end = if args.len() == 3 {
                start + xpath_round(args[2].en_nombre(c)?)
            } else {
                f64::INFINITY
            };
            let chars: Vec<char> = s.chars().collect();
            let value: String = chars
                .iter()
                .enumerate()
                .filter_map(|(i, ch)| {
                    let pos = (i + 1) as f64;
                    (pos >= start && pos < end).then_some(*ch)
                })
                .collect();
            Ok(ValeurXPath::Chaine(value))
        }
        "translate" => {
            arity(3, 3)?;
            let (s, from, to) = (
                args[0].en_chaine(c)?,
                args[1].en_chaine(c)?,
                args[2].en_chaine(c)?,
            );
            let from: Vec<char> = from.chars().collect();
            let to: Vec<char> = to.chars().collect();
            let mut out = String::new();
            for ch in s.chars() {
                if let Some(i) = from.iter().position(|x| *x == ch) {
                    if let Some(replacement) = to.get(i) {
                        out.push(*replacement);
                    }
                } else {
                    out.push(ch);
                }
            }
            Ok(ValeurXPath::Chaine(out))
        }
        "floor" | "ceiling" | "round" => {
            arity(1, 1)?;
            let x = args[0].en_nombre(c)?;
            let value = match n {
                "floor" => x.floor(),
                "ceiling" => x.ceil(),
                _ => (x + 0.5).floor(),
            };
            Ok(ValeurXPath::Nombre(value))
        }
        "sum" => {
            arity(1, 1)?;
            if let ValeurXPath::Noeuds(v) = &args[0] {
                let mut z = 0.0;
                for q in v {
                    z += nombre_depuis_chaine(&valeur_noeud(c, q, st)?);
                }
                Ok(ValeurXPath::Nombre(z))
            } else {
                Err(xpath_type("sum exige un ensemble de nœuds"))
            }
        }
        "name" | "local-name" | "namespace-uri" => {
            arity(0, 1)?;
            let q = match args.first() {
                Some(ValeurXPath::Noeuds(v)) => v.first().cloned(),
                Some(_) => return Err(xpath_type("ensemble de nœuds attendu")),
                None => Some(f.node.clone()),
            };
            let out = q
                .and_then(|q| q.etapes().last().cloned())
                .map_or_else(String::new, |e| match n {
                    "local-name" => e.nom,
                    "namespace-uri" => c
                        .arbre
                        .schema()
                        .module(e.module.as_deref().unwrap_or(""))
                        .map_or_else(String::new, |m| m.espace_de_noms),
                    _ => format!("{}:{}", e.module.unwrap_or_default(), e.nom),
                });
            Ok(ValeurXPath::Chaine(out))
        }
        "id" => {
            arity(1, 1)?;
            Ok(ValeurXPath::Noeuds(vec![]))
        }
        "lang" => {
            arity(1, 1)?;
            Ok(ValeurXPath::Booleen(false))
        }
        "re-match" => {
            arity(2, 2)?;
            let s = args[0].en_chaine(c)?;
            let m = args[1].en_chaine(c)?;
            Ok(ValeurXPath::Booleen(
                c.arbre
                    .schema()
                    .motif_correspond(&m, false, &s)
                    .map_err(|_| xpath_type("motif invalide"))?,
            ))
        }
        "derived-from" | "derived-from-or-self" => {
            arity(2, 2)?;
            let ValeurXPath::Noeuds(nodes) = &args[0] else {
                return Err(xpath_type("ensemble de nœuds attendu"));
            };
            let identity_text = args[1].en_chaine(c)?;
            let identity = identite_depuis_texte(&identity_text, c, p)?
                .ok_or_else(|| xpath_type("identité YANG inconnue"))?;
            let mut matched = false;
            for path in nodes {
                let Some(value) = c.arbre.obtenir(path).and_then(|v| v.valeur()) else {
                    continue;
                };
                let Valeur::Identityref(value) = value else {
                    continue;
                };
                if (n == "derived-from-or-self" && value == &identity)
                    || c.arbre
                        .schema()
                        .identites_derivees(&identity)
                        .contains(value)
                {
                    matched = true;
                }
            }
            Ok(ValeurXPath::Booleen(matched))
        }
        "enum-value" => {
            arity(1, 1)?;
            let ValeurXPath::Noeuds(nodes) = &args[0] else {
                return Err(xpath_type("ensemble de nœuds attendu"));
            };
            let Some(path) = nodes.first() else {
                return Ok(ValeurXPath::Nombre(f64::NAN));
            };
            let Some(value) = c.arbre.obtenir(path).and_then(|v| v.valeur()) else {
                return Ok(ValeurXPath::Nombre(f64::NAN));
            };
            let (Some(schema), Valeur::Enumeration(name)) = (schema_du_noeud(c, path), value)
            else {
                return Ok(ValeurXPath::Nombre(f64::NAN));
            };
            if schema
                .type_feuille()
                .is_none_or(|t| t.genre() != GenreType::Enumeration)
            {
                return Ok(ValeurXPath::Nombre(f64::NAN));
            }
            let value = schema.type_feuille().and_then(|t| {
                t.enumerations()
                    .into_iter()
                    .find(|(n, _)| n == name)
                    .map(|(_, v)| v)
            });
            Ok(ValeurXPath::Nombre(value.map_or(f64::NAN, f64::from)))
        }
        "bit-is-set" => {
            arity(2, 2)?;
            let ValeurXPath::Noeuds(nodes) = &args[0] else {
                return Err(xpath_type("ensemble de nœuds attendu"));
            };
            let bit = args[1].en_chaine(c)?;
            let Some(path) = nodes.first() else {
                return Ok(ValeurXPath::Booleen(false));
            };
            let Some(value) = c.arbre.obtenir(path).and_then(|v| v.valeur()) else {
                return Ok(ValeurXPath::Booleen(false));
            };
            let (Some(schema), Valeur::Bits(bits)) = (schema_du_noeud(c, path), value) else {
                return Ok(ValeurXPath::Booleen(false));
            };
            let is_bits = schema
                .type_feuille()
                .is_some_and(|t| t.genre() == GenreType::Bits);
            Ok(ValeurXPath::Booleen(
                is_bits && bits.iter().any(|b| b == &bit),
            ))
        }
        "deref" => {
            arity(1, 1)?;
            let ValeurXPath::Noeuds(nodes) = &args[0] else {
                return Err(xpath_type("ensemble de nœuds attendu"));
            };
            let Some(source) = nodes.first() else {
                return Ok(ValeurXPath::Noeuds(Vec::new()));
            };
            let Some(node) = c.arbre.obtenir(source) else {
                return Ok(ValeurXPath::Noeuds(Vec::new()));
            };
            let Some(value) = node.valeur() else {
                return Ok(ValeurXPath::Noeuds(Vec::new()));
            };
            let Some(schema) = schema_du_noeud(c, source) else {
                return Ok(ValeurXPath::Noeuds(Vec::new()));
            };
            let Some(ty) = schema.type_feuille() else {
                return Ok(ValeurXPath::Noeuds(Vec::new()));
            };
            if let Valeur::InstanceIdentifier(path) = value {
                return Ok(ValeurXPath::Noeuds(
                    c.arbre
                        .obtenir(path)
                        .filter(|_| accessible(c, path))
                        .map(|_| vec![path.clone()])
                        .unwrap_or_default(),
                ));
            }
            if ty.genre() != GenreType::Leafref {
                return Ok(ValeurXPath::Noeuds(Vec::new()));
            }
            let Some(target) = ty.cible_leafref() else {
                return Ok(ValeurXPath::Noeuds(Vec::new()));
            };
            let Some(target_path) = ty.chemin_leafref() else {
                return Ok(ValeurXPath::Noeuds(Vec::new()));
            };
            let (module, imports) = ty.contexte_leafref().unwrap_or_default();
            let mut prefixes = Prefixes::nouveau().avec_module_courant(&module);
            for (prefix, imported) in imports {
                prefixes = prefixes.avec(&prefix, &imported);
            }
            if let Some(info) = c.arbre.schema().module(&module) {
                prefixes = prefixes.avec(&info.prefixe, &module);
            }
            let expr = Expression::analyser(&target_path, &prefixes)?;
            let mut context = c.clone();
            context.noeud = source.clone();
            context.courant = source.clone();
            let focus = Focus {
                node: source,
                position: 1,
                last: 1,
            };
            let targets = match evaluer_expr(&expr.arbre, &context, &expr.prefixes, st, &focus)? {
                ValeurXPath::Noeuds(v) => v,
                _ => Vec::new(),
            };
            let wanted = valeur_noeud(c, source, st)?;
            let target_module = target.module().to_owned();
            let target_name = target.nom().to_owned();
            let mut out = Vec::new();
            for path in targets {
                st.step(c)?;
                if {
                    path.etapes().last().is_some_and(|e| {
                        e.module.as_deref() == Some(&target_module) && e.nom == target_name
                    }) && valeur_noeud(c, &path, st)? == wanted
                } {
                    out.push(path);
                }
            }
            Ok(ValeurXPath::Noeuds(out))
        }
        _ => c
            .fonction(n)
            .ok_or_else(|| ErreurXPath::FonctionInconnue { nom: n.to_owned() })?
            .appeler(c, args),
    }
}

fn valeur_chaine_comptee(
    v: &ValeurXPath,
    c: &ContexteXPath<'_>,
    st: &mut EtatEval,
) -> Result<String, ErreurXPath> {
    match v {
        ValeurXPath::Noeuds(nodes) => match nodes.first() {
            Some(path) => valeur_noeud(c, path, st),
            None => Ok(String::new()),
        },
        _ => v.en_chaine(c),
    }
}

fn xpath_round(value: f64) -> f64 {
    if value.is_nan() || value.is_infinite() {
        value
    } else {
        (value + 0.5).floor()
    }
}

fn valeur_noeud(
    c: &ContexteXPath<'_>,
    path: &CheminDonnees,
    st: &mut EtatEval,
) -> Result<String, ErreurXPath> {
    valeur_noeud_impl(c, path, Some(st))
}

fn valeur_noeud_impl(
    c: &ContexteXPath<'_>,
    path: &CheminDonnees,
    mut st: Option<&mut EtatEval>,
) -> Result<String, ErreurXPath> {
    let Some(v) = c.arbre.obtenir(path) else {
        return Ok(String::new());
    };
    if c.factices
        .iter()
        .any(|f| path.etapes().starts_with(f.etapes()))
    {
        return Ok(String::new());
    }
    if let Some(x) = v.valeur() {
        return Ok(match x {
            Valeur::Booleen(b) => b.to_string(),
            Valeur::Enumeration(s) => s.clone(),
            Valeur::Bits(bs) => bs.join(" "),
            Valeur::Identityref(id) => {
                let prefix = c
                    .arbre
                    .schema()
                    .module(&id.module)
                    .map_or_else(|| id.module.clone(), |m| m.prefixe);
                format!("{prefix}:{}", id.nom)
            }
            Valeur::Vide => String::new(),
            _ => x.canonique(),
        });
    }
    let mut out = String::new();
    let mut pending = vec![path.clone()];
    while let Some(current) = pending.pop() {
        if let Some(state) = st.as_deref_mut() {
            state.step(c)?;
        }
        if !accessible(c, &current)
            || c.factices
                .iter()
                .any(|f| current.etapes().starts_with(f.etapes()))
        {
            continue;
        }
        if let Some(node) = c.arbre.obtenir(&current) {
            if current != *path
                && let Some(value) = node.valeur()
            {
                out.push_str(&value.canonique());
            } else {
                let mut children = node
                    .enfants()
                    .into_iter()
                    .map(|child| current.joindre(child.etape()))
                    .collect::<Vec<_>>();
                children.reverse();
                pending.extend(children);
            }
        }
    }
    Ok(out)
}

fn schema_du_noeud<'a>(
    c: &'a ContexteXPath<'_>,
    path: &CheminDonnees,
) -> Option<nos_yang::schema::NoeudSchema<'a>> {
    if path.est_racine() {
        return None;
    }
    let mut texte = String::new();
    for step in path.etapes() {
        texte.push('/');
        texte.push_str(step.module.as_deref().unwrap_or(""));
        texte.push(':');
        texte.push_str(&step.nom);
    }
    c.arbre.schema().noeud(&texte).ok()
}

fn identite_depuis_texte(
    texte: &str,
    c: &ContexteXPath<'_>,
    p: &Prefixes,
) -> Result<Option<Identite>, ErreurXPath> {
    let (module, name) = if let Some((prefix, name)) = texte.split_once(':') {
        let module = p.module(prefix).ok_or_else(|| {
            xpath_type(&format!(
                "préfixe d'identité inconnu à l'évaluation : « {prefix} »"
            ))
        })?;
        (module, name)
    } else {
        let Some(module) = p.module_courant() else {
            return Ok(None);
        };
        (module, texte)
    };
    Ok(c.arbre.schema().identite(module, name))
}

// Assertions de compilation : ces types passent d'un fil à l'autre (validation parallèle par
// équipement, lecture concurrente).
const _: fn() = || {
    fn envoyable<T: Send + Sync>() {}
    envoyable::<Expression>();
    envoyable::<Prefixes>();
    envoyable::<LimitesXPath>();
    envoyable::<ValeurXPath>();
    envoyable::<ContexteXPath<'static>>();
};

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use nos_yang::contexte::{ConstructeurContexte, FormatSource};

    use super::{ContexteXPath, Expression, Prefixes};
    use crate::arbre::ArbreDonnees;
    use crate::chemin::CheminDonnees;
    use crate::erreurs::ErreurXPath;

    #[test]
    fn derived_from_prefixe_calcule_inconnu() {
        let module = r#"
            module ex-xp {
              yang-version 1.1;
              namespace "urn:example:xp";
              prefix xp;
              identity lien;
              container interfaces { presence "activation"; }
            }
        "#;
        let contexte_yang = ConstructeurContexte::nouveau()
            .ajouter_module_texte(module, FormatSource::Yang)
            .unwrap()
            .compiler()
            .unwrap();
        let mut arbre = ArbreDonnees::nouveau(Arc::new(contexte_yang));
        let chemin = CheminDonnees::analyser("/ex-xp:interfaces").unwrap();
        arbre.creer(&chemin).unwrap();

        let contexte = ContexteXPath::nouveau(&arbre, &CheminDonnees::racine());
        let prefixes = Prefixes::nouveau()
            .avec("xp", "ex-xp")
            .avec_module_courant("ex-xp");
        let expression = Expression::analyser("derived-from(/, name(//*))", &prefixes).unwrap();

        assert!(matches!(
            expression.evaluer(&contexte),
            Err(ErreurXPath::Type { .. })
        ));
    }
}
