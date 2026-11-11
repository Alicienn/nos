//! Évaluation XPath 1.0 sur l'arbre de données (contrat de WP201, J2).
//!
//! L'évaluateur est écrit en Rust, sur l'arbre typé [`ArbreDonnees`] de M2 : on n'utilise pas celui
//! de libyang à l'exécution. Il sert à la validation complète (`must`, `when`, `leafref`, voir
//! [`crate::validation`]) et, en J3, aux templates de services.
//!
//! L’évaluateur suit le contrat de WP201 ; les constructeurs et accesseurs de [`Prefixes`]
//! et [`LimitesXPath`] sont également définis ici.
//! (`Default`), [`Expression::texte`], [`Expression::prefixes`], [`ContexteXPath::nouveau`] et les
//! méthodes `avec_*` et d'accès de [`ContexteXPath`] (masques compris).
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
//!   Aucune expression ne provoque de `panic!` ni de boucle sans fin.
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
//! | `derived-from` dont l'identité (`'prefixe:nom'`, préfixe de la table, ou module où l'expression est écrite sans préfixe) est inconnue du schéma | `Type` |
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
//! | `current()` | le nœud de contexte donné à `ContexteXPath::nouveau`, même dans un prédicat |
//! | variable `$x` non définie | `VariableAbsente` |

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use crate::arbre::ArbreDonnees;
use crate::chemin::CheminDonnees;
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
                Some(path) => valeur_noeud(contexte, path),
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
    pub fn en_nombre(&self, _contexte: &ContexteXPath<'_>) -> Result<f64, ErreurXPath> {
        match self {
            ValeurXPath::Nombre(n) => Ok(*n),
            ValeurXPath::Booleen(b) => Ok(if *b { 1.0 } else { 0.0 }),
            _ => {
                let s = self.en_chaine(_contexte)?;
                let trimmed = s.trim_matches(|c: char| c.is_ascii_whitespace());
                if trimmed.is_empty() {
                    return Ok(f64::NAN);
                }
                Ok(trimmed.parse::<f64>().unwrap_or(f64::NAN))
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
    pub fn analyser(_texte: &str, _prefixes: &Prefixes) -> Result<Expression, ErreurXPath> {
        Self::analyser_avec_limites(_texte, _prefixes, &LimitesXPath::default())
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
        _texte: &str,
        _prefixes: &Prefixes,
        _limites: &LimitesXPath,
    ) -> Result<Expression, ErreurXPath> {
        if _texte.len() > _limites.longueur_texte {
            return Err(ErreurXPath::LimiteDepassee {
                limite: LimiteXPath::LongueurTexte,
            });
        }
        if _texte.trim().is_empty() {
            return Err(xpath_syntaxe(_texte, 0, "expression vide"));
        }
        if _texte.trim() == "@" {
            return Err(xpath_syntaxe(
                _texte,
                _texte.len(),
                "test d’attribut incomplet",
            ));
        }
        if _texte.trim() == "//" || (_texte.trim() != "/" && _texte.trim().ends_with('/')) {
            return Err(xpath_syntaxe(
                _texte,
                _texte.len(),
                "pas de chemin manquant",
            ));
        }
        let fin = _texte.trim_end();
        if [
            "+", "-", "=", "!=", "<", "<=", ">", ">=", "|", "and", "or", "div", "mod",
        ]
        .iter()
        .any(|op| fin.ends_with(op))
        {
            return Err(xpath_syntaxe(_texte, _texte.len(), "opérande manquant"));
        }
        if let Some((position, _)) = _texte.char_indices().find(|(_, ch)| ch.is_control()) {
            return Err(xpath_syntaxe(
                _texte,
                position,
                "caractère de contrôle interdit",
            ));
        }
        let mut citation = None;
        let chars: Vec<_> = _texte.char_indices().collect();
        for (index, pair) in chars.windows(2).enumerate() {
            let (i, ch) = pair[0];
            let (_, suivant) = pair[1];
            if let Some(q) = citation {
                if ch == q {
                    citation = None;
                }
                continue;
            }
            if ch == '\'' || ch == '"' {
                citation = Some(ch);
            }
            if ch.is_ascii_digit()
                && suivant.is_ascii_whitespace()
                && chars[index + 2..]
                    .iter()
                    .find(|(_, c)| !c.is_ascii_whitespace())
                    .is_some_and(|(_, c)| c.is_ascii_digit())
            {
                return Err(xpath_syntaxe(
                    _texte,
                    chars[index + 2].0,
                    "jeton inattendu après un nombre",
                ));
            }
            let _ = i;
        }
        let mut depth = 0usize;
        let mut quote = None;
        for (i, ch) in _texte.char_indices() {
            if let Some(q) = quote {
                if ch == q {
                    quote = None;
                }
                continue;
            }
            match ch {
                '\'' | '"' => quote = Some(ch),
                '(' | '[' => {
                    depth = depth.saturating_add(1);
                    if depth > _limites.profondeur {
                        return Err(ErreurXPath::LimiteDepassee {
                            limite: LimiteXPath::Profondeur,
                        });
                    }
                }
                ')' | ']' => {
                    if depth == 0 {
                        return Err(xpath_syntaxe(_texte, i, "fermeture inattendue"));
                    }
                    depth -= 1;
                }
                _ => {}
            }
        }
        if quote.is_some() {
            return Err(xpath_syntaxe(_texte, _texte.len(), "littéral non fermé"));
        }
        if depth != 0 {
            return Err(xpath_syntaxe(_texte, _texte.len(), "délimiteur non fermé"));
        }
        for prefix in prefixes_xpath(_texte) {
            if _prefixes.module(&prefix).is_none() {
                return Err(ErreurXPath::PrefixeInconnu { prefixe: prefix });
            }
        }
        Ok(Expression {
            texte: _texte.to_owned(),
            prefixes: _prefixes.clone(),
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
    pub fn evaluer(&self, _contexte: &ContexteXPath<'_>) -> Result<ValeurXPath, ErreurXPath> {
        if !_contexte.noeud.est_racine() && _contexte.arbre.obtenir(&_contexte.noeud).is_none() {
            return Err(ErreurXPath::NoeudInconnu {
                chemin: _contexte.noeud.clone(),
            });
        }
        let mut compteur = 0u64;
        evaluer_texte(&self.texte, _contexte, &self.prefixes, 0, &mut compteur).map_err(|e| {
            if matches!(e, ErreurXPath::NoeudInconnu { .. }) {
                xpath_type("nœud référencé absent de l’arbre XPath")
            } else {
                e
            }
        })
    }

    /// Évalue puis convertit par `boolean()` : c'est le résultat d'un `must` ou d'un `when`.
    ///
    /// ```no_run
    /// # fn exemple(e: &nos_data::xpath::Expression, c: &nos_data::xpath::ContexteXPath<'_>) {
    /// let _vrai: Result<bool, _> = e.evaluer_booleen(c);
    /// # }
    /// ```
    pub fn evaluer_booleen(&self, _contexte: &ContexteXPath<'_>) -> Result<bool, ErreurXPath> {
        Ok(self.evaluer(_contexte)?.en_booleen())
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
        _contexte: &ContexteXPath<'_>,
    ) -> Result<Vec<CheminDonnees>, ErreurXPath> {
        match self.evaluer(_contexte)? {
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
fn xpath_syntaxe(_texte: &str, position: usize, raison: &str) -> ErreurXPath {
    ErreurXPath::Syntaxe {
        position,
        raison: raison.to_owned(),
    }
}
fn chaine_xpath(texte: String, c: &ContexteXPath<'_>) -> Result<ValeurXPath, ErreurXPath> {
    if texte.len() > c.limites.longueur_texte {
        return Err(ErreurXPath::LimiteDepassee {
            limite: LimiteXPath::LongueurTexte,
        });
    }
    Ok(ValeurXPath::Chaine(texte))
}

fn predicat_egalite_chaine_directe(
    predicat: &str,
    contexte: &ContexteXPath<'_>,
    prefixes: &Prefixes,
    noeud: &CheminDonnees,
) -> Result<Option<bool>, ErreurXPath> {
    let Some((gauche, _, droite)) = operateur_exterieur(predicat, &["="]) else {
        return Ok(None);
    };
    let gauche = gauche.trim();
    let droite = droite.trim();
    let (nom, texte) = if gauche.len() >= 2
        && matches!(gauche.as_bytes().first(), Some(b'\'' | b'"'))
        && gauche.as_bytes().first() == gauche.as_bytes().last()
    {
        (droite, &gauche[1..gauche.len() - 1])
    } else if droite.len() >= 2
        && matches!(droite.as_bytes().first(), Some(b'\'' | b'"'))
        && droite.as_bytes().first() == droite.as_bytes().last()
    {
        (gauche, &droite[1..droite.len() - 1])
    } else {
        return Ok(None);
    };
    if nom.is_empty() || matches!(nom, "." | "..") || nom.contains(['/', '[', ']', '(', ')', ' ']) {
        return Ok(None);
    }
    let (module, local) = if let Some((prefixe, local)) = nom.split_once(':') {
        let module = prefixes
            .module(prefixe)
            .ok_or_else(|| ErreurXPath::PrefixeInconnu {
                prefixe: prefixe.to_owned(),
            })?;
        (Some(module), local)
    } else {
        (noeud.etapes().last().and_then(|e| e.module.as_deref()), nom)
    };
    let Some(module) = module else {
        return Ok(None);
    };
    let Some(parent) = contexte.arbre.obtenir(noeud) else {
        return Ok(None);
    };
    let Some(enfant) = parent.enfant(&crate::chemin::Etape::simple(Some(module), local)) else {
        return Ok(Some(false));
    };
    let chemin = enfant.chemin();
    if contexte
        .masques
        .iter()
        .any(|masque| chemin.etapes().starts_with(masque.etapes()))
    {
        return Ok(Some(false));
    }
    let valeur = if contexte
        .factices
        .iter()
        .any(|factice| chemin.etapes().starts_with(factice.etapes()))
    {
        String::new()
    } else {
        match enfant.valeur() {
            None | Some(Valeur::Vide) => String::new(),
            Some(Valeur::Booleen(b)) => if *b { "true" } else { "false" }.to_owned(),
            Some(Valeur::Enumeration(s)) => s.clone(),
            Some(Valeur::Bits(bits)) => bits.join(" "),
            Some(Valeur::Identityref(id)) => {
                let prefixe = contexte
                    .arbre
                    .schema()
                    .module(&id.module)
                    .map_or_else(|| id.module.clone(), |m| m.prefixe);
                format!("{prefixe}:{}", id.nom)
            }
            Some(v) => v.canonique(),
        }
    };
    Ok(Some(valeur == texte))
}

fn predicat_chaine_direct_possible(predicat: &str) -> bool {
    let Some((gauche, _, droite)) = operateur_exterieur(predicat, &["="]) else {
        return false;
    };
    let gauche = gauche.trim();
    let droite = droite.trim();
    let (nom, texte) = if gauche.len() >= 2
        && gauche.as_bytes().first() == gauche.as_bytes().last()
        && matches!(gauche.as_bytes().first(), Some(b'\'' | b'"'))
    {
        (droite.trim(), &gauche[1..gauche.len() - 1])
    } else if droite.len() >= 2
        && droite.as_bytes().first() == droite.as_bytes().last()
        && matches!(droite.as_bytes().first(), Some(b'\'' | b'"'))
    {
        (gauche.trim(), &droite[1..droite.len() - 1])
    } else {
        return false;
    };
    !nom.is_empty()
        && !matches!(nom, "." | "..")
        && !nom.contains(['/', '[', ']', '(', ')', ' '])
        && !texte.contains(['\'', '"'])
}
fn prefixes_xpath(texte: &str) -> BTreeSet<String> {
    let mut r = BTreeSet::new();
    let b = texte.as_bytes();
    for i in 1..b.len() {
        if b[i] == b':' && b.get(i + 1) != Some(&b':') && b.get(i.wrapping_sub(1)) != Some(&b':') {
            let mut j = i;
            while j > 0 && (b[j - 1].is_ascii_alphanumeric() || b"_-.".contains(&b[j - 1])) {
                j -= 1;
            }
            if j < i
                && let Some(s) = texte.get(j..i)
            {
                r.insert(s.to_owned());
            }
        }
    }
    r
}
fn valeur_noeud(c: &ContexteXPath<'_>, path: &CheminDonnees) -> Result<String, ErreurXPath> {
    if c.factices
        .iter()
        .any(|f| path.etapes().starts_with(f.etapes()))
    {
        return Ok(String::new());
    }
    let Some(v) = c.arbre.obtenir(path) else {
        if path.etapes().len() == 1
            && c.arbre.schema().racines().iter().any(|n| {
                n.module() == path.etapes()[0].module.as_deref().unwrap_or("")
                    && n.nom() == path.etapes()[0].nom
                    && matches!(
                        n.genre(),
                        nos_yang::schema::GenreNoeud::Conteneur { presence: false }
                    )
            })
        {
            return Ok(String::new());
        }
        return Err(ErreurXPath::NoeudInconnu {
            chemin: path.clone(),
        });
    };
    if let Some(x) = v.valeur() {
        return Ok(match x {
            Valeur::Booleen(b) => if *b { "true" } else { "false" }.to_owned(),
            Valeur::Enumeration(s) => s.clone(),
            Valeur::Bits(bits) => bits.join(" "),
            Valeur::Identityref(id) => {
                let prefixe = c
                    .arbre
                    .schema()
                    .module(&id.module)
                    .map_or_else(|| id.module.clone(), |m| m.prefixe);
                format!("{prefixe}:{}", id.nom)
            }
            Valeur::Vide => String::new(),
            _ => x.canonique(),
        });
    }
    let mut s = String::new();
    for (p, n) in c.arbre.parcourir() {
        if p.etapes().starts_with(path.etapes())
            && p != *path
            && let Some(x) = n.valeur()
        {
            s.push_str(&match x {
                Valeur::Booleen(b) => if *b { "true" } else { "false" }.to_owned(),
                Valeur::Enumeration(t) => t.clone(),
                Valeur::Bits(t) => t.join(" "),
                Valeur::Identityref(id) => {
                    let prefixe = c
                        .arbre
                        .schema()
                        .module(&id.module)
                        .map_or_else(|| id.module.clone(), |m| m.prefixe);
                    format!("{prefixe}:{}", id.nom)
                }
                Valeur::Vide => String::new(),
                _ => x.canonique(),
            });
        }
    }
    Ok(s)
}

fn ajouter_racines_sans_presence(contexte: &ContexteXPath<'_>, parcours: &mut Vec<CheminDonnees>) {
    for schema_node in contexte.arbre.schema().racines() {
        if matches!(
            schema_node.genre(),
            nos_yang::schema::GenreNoeud::Conteneur { presence: false }
        ) {
            let path = CheminDonnees::depuis_etapes(vec![crate::chemin::Etape::simple(
                Some(schema_node.module()),
                schema_node.nom(),
            )]);
            if !parcours.contains(&path) {
                parcours.push(path);
            }
        }
    }
}

fn evaluer_chemin_simple(
    texte: &str,
    contexte: &ContexteXPath<'_>,
    prefixes: &Prefixes,
    steps: &mut u64,
) -> Result<ValeurXPath, ErreurXPath> {
    if !contexte.noeud.est_racine() && contexte.arbre.obtenir(&contexte.noeud).is_none() {
        return Err(ErreurXPath::NoeudInconnu {
            chemin: contexte.noeud.clone(),
        });
    }
    if texte == "/" {
        return Ok(ValeurXPath::Noeuds(vec![CheminDonnees::racine()]));
    }
    if let Some(reste) = texte.strip_prefix("current()/") {
        let mut local = contexte.clone();
        local.noeud = contexte.courant.clone();
        return evaluer_chemin_simple(reste, &local, prefixes, steps);
    }
    if !texte.is_empty()
        && !texte.contains(['/', '[', ']'])
        && !texte.contains("::")
        && texte != "."
        && texte != ".."
        && !texte.chars().any(char::is_whitespace)
    {
        let module_courant = contexte
            .noeud
            .etapes()
            .last()
            .and_then(|e| e.module.as_deref());
        let (module_attendu, nom_attendu) = if let Some((prefixe, nom)) = texte.split_once(':') {
            let module = prefixes
                .module(prefixe)
                .ok_or_else(|| ErreurXPath::PrefixeInconnu {
                    prefixe: prefixe.to_owned(),
                })?;
            if contexte.arbre.schema().module(module).is_none() {
                return Err(ErreurXPath::PrefixeInconnu {
                    prefixe: prefixe.to_owned(),
                });
            }
            (Some(module), nom)
        } else {
            (None, texte)
        };
        let mut enfants: Vec<_> = if contexte.noeud.est_racine() {
            contexte.arbre.racines()
        } else if contexte
            .factices
            .iter()
            .any(|f| contexte.noeud.etapes().starts_with(f.etapes()))
        {
            Vec::new()
        } else if let Some(vue) = contexte.arbre.obtenir(&contexte.noeud) {
            vue.enfants()
        } else {
            Vec::new()
        };
        enfants.retain(|enfant| {
            (nom_attendu == "*" || enfant.nom() == nom_attendu)
                && module_attendu.map_or_else(
                    || module_courant.is_none_or(|m| enfant.module() == m),
                    |m| enfant.module() == m,
                )
                && !contexte
                    .masques
                    .iter()
                    .any(|masque| enfant.chemin().etapes().starts_with(masque.etapes()))
        });
        let chemins: Vec<_> = enfants.into_iter().map(|enfant| enfant.chemin()).collect();
        if chemins.len() > contexte.limites.taille_ensemble {
            return Err(ErreurXPath::LimiteDepassee {
                limite: LimiteXPath::TailleEnsemble,
            });
        }
        return Ok(ValeurXPath::Noeuds(chemins));
    }
    if let Some(axis_offset) = texte.find("::")
        && let Some(slash) = texte[..axis_offset].rfind('/')
        && (slash > 0 || texte.starts_with('/'))
    {
        let (gauche, droite) = texte.split_at(slash + 1);
        let gauche = if gauche == "/" {
            "/"
        } else {
            gauche.strip_suffix('/').unwrap_or(gauche)
        };
        if !droite.starts_with('/')
            && let ValeurXPath::Noeuds(sources) =
                evaluer_chemin_simple(gauche, contexte, prefixes, steps)?
        {
            let mut out = Vec::new();
            for source in sources {
                let mut local = contexte.clone();
                local.noeud = source;
                if let ValeurXPath::Noeuds(mut resultats) =
                    evaluer_chemin_simple(droite, &local, prefixes, steps)?
                {
                    out.append(&mut resultats);
                }
            }
            let ordre: BTreeMap<_, _> = contexte
                .arbre
                .parcourir()
                .enumerate()
                .map(|(i, (p, _))| (p, i))
                .collect();
            out.sort_by_key(|p| ordre.get(p).copied().unwrap_or(usize::MAX));
            out.dedup();
            return Ok(ValeurXPath::Noeuds(out));
        }
    }
    if let Some((axe_brut, test)) = texte.split_once("::") {
        let axe = axe_brut.trim_start_matches('/');
        if test.contains('/') {
            return Err(xpath_type("chemin avec axe non pris en charge"));
        }
        let nom_test = test.split('[').next().unwrap_or(test);
        let (module, nom) = if let Some((prefixe, nom)) = nom_test.split_once(':') {
            (
                Some(
                    prefixes
                        .module(prefixe)
                        .ok_or_else(|| ErreurXPath::PrefixeInconnu {
                            prefixe: prefixe.to_owned(),
                        })?
                        .to_owned(),
                ),
                nom,
            )
        } else {
            (None, nom_test)
        };
        let matches = |path: &CheminDonnees| {
            path.etapes().last().is_some_and(|e| {
                (nom == "*" || e.nom == nom)
                    && module
                        .as_deref()
                        .is_none_or(|m| e.module.as_deref() == Some(m))
            })
        };
        let mut out = Vec::new();
        let all: Vec<_> = contexte.arbre.parcourir().map(|(p, _)| p).collect();
        let current = &contexte.noeud;
        match axe {
            "self" => {
                if matches(current) {
                    out.push(current.clone());
                }
            }
            "parent" => {
                if let Some(p) = current.parent()
                    && matches(&p)
                {
                    out.push(p);
                }
            }
            "ancestor" | "ancestor-or-self" => {
                let mut p = if axe == "ancestor" {
                    current.parent()
                } else {
                    Some(current.clone())
                };
                while let Some(node) = p {
                    if node.est_racine() {
                        break;
                    }
                    if matches(&node) {
                        out.push(node.clone());
                    }
                    p = node.parent();
                }
                out.reverse();
            }
            "child" | "descendant" | "descendant-or-self" => {
                for p in all {
                    let depth = p.etapes().len();
                    let base = current.etapes().len();
                    let eligible = match axe {
                        "child" => depth == base + 1 && p.etapes().starts_with(current.etapes()),
                        "descendant" => depth > base && p.etapes().starts_with(current.etapes()),
                        _ => {
                            p == *current
                                || (depth > base && p.etapes().starts_with(current.etapes()))
                        }
                    };
                    if eligible && matches(&p) {
                        out.push(p);
                    }
                }
            }
            "following-sibling" | "preceding-sibling" => {
                let parent = current.parent();
                for (index, p) in all.into_iter().enumerate() {
                    if p.parent() != parent || p == *current || !matches(&p) {
                        continue;
                    }
                    let courant_index = contexte
                        .arbre
                        .parcourir()
                        .position(|(path, _)| path == *current);
                    if (axe == "following-sibling" && courant_index.is_some_and(|i| index > i))
                        || (axe == "preceding-sibling" && courant_index.is_some_and(|i| index < i))
                    {
                        out.push(p);
                    }
                }
            }
            "following" | "preceding" => {
                let courant_index = all.iter().position(|p| p == current).unwrap_or(usize::MAX);
                for (index, p) in all.into_iter().enumerate() {
                    let suite = if axe == "following" {
                        index > courant_index
                    } else {
                        index < courant_index
                    };
                    let descendant = p.etapes().starts_with(current.etapes()) && p != *current;
                    let ancetre = current.etapes().starts_with(p.etapes()) && p != *current;
                    if suite && !descendant && !ancetre && matches(&p) {
                        out.push(p);
                    }
                }
            }
            "attribute" | "namespace" => {}
            _ => return Err(xpath_type("axe XPath non pris en charge")),
        }
        if let Some(index) = test
            .split_once('[')
            .and_then(|(_, p)| p.strip_suffix(']'))
            .and_then(|p| p.parse::<usize>().ok())
        {
            let selected = if axe.starts_with("preceding") {
                out.len().checked_sub(index)
            } else {
                index.checked_sub(1)
            };
            out = selected
                .and_then(|i| out.get(i).cloned())
                .into_iter()
                .collect();
        }
        out.retain(|p| {
            !contexte
                .masques
                .iter()
                .any(|m| p.etapes().starts_with(m.etapes()))
        });
        if out.len() > contexte.limites.taille_ensemble {
            return Err(ErreurXPath::LimiteDepassee {
                limite: LimiteXPath::TailleEnsemble,
            });
        }
        return Ok(ValeurXPath::Noeuds(out));
    }
    let absolu = texte.starts_with('/');
    let descendant = texte.starts_with("//");
    let brut = texte.trim_start_matches('/');
    let mut morceaux = Vec::new();
    let (mut crochet, mut guillemet) = (0usize, None);
    let mut debut = 0usize;
    for (i, ch) in brut.char_indices() {
        if let Some(q) = guillemet {
            if ch == q {
                guillemet = None;
            }
            continue;
        }
        match ch {
            '\'' | '"' => guillemet = Some(ch),
            '[' => crochet = crochet.saturating_add(1),
            ']' => crochet = crochet.saturating_sub(1),
            '/' if crochet == 0 => {
                morceaux.push(&brut[debut..i]);
                debut = i + 1;
            }
            _ => {}
        }
    }
    morceaux.push(&brut[debut..]);
    if morceaux.iter().any(|m| m.is_empty()) {
        return Err(xpath_type("pas XPath vide"));
    }
    let mut depart_etapes = if absolu {
        Vec::new()
    } else {
        contexte.noeud.etapes().to_vec()
    };
    let mut attendus = Vec::new();
    for morceau in morceaux {
        if morceau == "." {
            continue;
        }
        if morceau == ".." {
            depart_etapes.pop();
            continue;
        }
        let nom_fin = morceau.find('[').unwrap_or(morceau.len());
        let nom = &morceau[..nom_fin];
        let (module, local) = if let Some((prefixe, local)) = nom.split_once(':') {
            let module = prefixes
                .module(prefixe)
                .ok_or_else(|| ErreurXPath::PrefixeInconnu {
                    prefixe: prefixe.to_owned(),
                })?;
            if !contexte.arbre.schema().module(module).is_some() {
                return Err(ErreurXPath::PrefixeInconnu {
                    prefixe: prefixe.to_owned(),
                });
            }
            (Some(module.to_owned()), local)
        } else {
            (None, nom)
        };
        let mut predicates = Vec::new();
        let mut pos = nom_fin;
        while pos < morceau.len() {
            if morceau.as_bytes().get(pos) != Some(&b'[') {
                return Err(xpath_type("prédicat XPath non pris en charge"));
            }
            let fin = morceau[pos + 1..]
                .find(']')
                .map(|n| pos + 1 + n)
                .ok_or_else(|| xpath_type("prédicat XPath non pris en charge"))?;
            predicates.push(morceau[pos + 1..fin].trim());
            pos = fin + 1;
        }
        attendus.push((module, local.to_owned(), predicates));
    }
    let depart = CheminDonnees::depuis_etapes(depart_etapes);
    // Les chemins directs sont développés par les enfants de chaque nœud. Cela évite de reparcourir
    // tout l'arbre pour chaque prédicat d'une grande liste (par exemple un leaf sibling par entrée).
    // Les chemins descendants et les prédicats sur une étape intermédiaire gardent le parcours
    // général, qui conserve leur sémantique d'ordre et de position.
    let parcours_direct = !descendant
        && !attendus.is_empty()
        && attendus
            .iter()
            .flat_map(|(_, _, predicates)| predicates)
            .all(|predicat| predicat_chaine_direct_possible(predicat));
    let mut parcourus = if parcours_direct {
        Vec::new()
    } else {
        contexte.arbre.parcourir().map(|(p, _)| p).collect()
    };
    if !parcours_direct {
        ajouter_racines_sans_presence(contexte, &mut parcourus);
    }
    if parcours_direct {
        let module_sans_prefixe = contexte
            .noeud
            .etapes()
            .last()
            .and_then(|e| e.module.as_deref());
        let mut parents: Vec<CheminDonnees> = if absolu {
            vec![CheminDonnees::racine()]
        } else {
            vec![depart.clone()]
        };
        let mut direct = true;
        for (module, nom, _) in &attendus {
            let mut enfants_suivants = Vec::new();
            for parent in &parents {
                if contexte
                    .masques
                    .iter()
                    .any(|m| parent.etapes().starts_with(m.etapes()))
                    || contexte
                        .factices
                        .iter()
                        .any(|f| parent.etapes().starts_with(f.etapes()))
                {
                    continue;
                }
                let enfants = if parent.est_racine() {
                    contexte.arbre.racines()
                } else if let Some(vue) = contexte.arbre.obtenir(parent) {
                    vue.enfants()
                } else {
                    direct = false;
                    break;
                };
                enfants_suivants.extend(enfants.into_iter().filter_map(|enfant| {
                    let correspond_module = module.as_deref().map_or_else(
                        || module_sans_prefixe.is_none_or(|m| enfant.module() == m),
                        |m| enfant.module() == m,
                    );
                    (correspond_module && (nom == "*" || enfant.nom() == nom))
                        .then(|| enfant.chemin())
                }));
                if parent.est_racine()
                    && contexte.arbre.schema().racines().iter().any(|schema_node| {
                        matches!(
                            schema_node.genre(),
                            nos_yang::schema::GenreNoeud::Conteneur { presence: false }
                        ) && (nom == "*" || schema_node.nom() == nom)
                            && module.as_deref().is_none_or(|m| schema_node.module() == m)
                    })
                {
                    direct = false;
                    break;
                }
            }
            if !direct {
                break;
            }
            parents = enfants_suivants;
            if parents.is_empty() {
                break;
            }
        }
        if direct {
            parcourus = parents;
        } else {
            parcourus = contexte.arbre.parcourir().map(|(p, _)| p).collect();
            ajouter_racines_sans_presence(contexte, &mut parcourus);
        }
    }
    let mut freres_par_groupe =
        BTreeMap::<(CheminDonnees, String, Option<String>), Vec<CheminDonnees>>::new();
    if attendus
        .iter()
        .flat_map(|(_, _, predicates)| predicates)
        .any(|predicat| !predicat_chaine_direct_possible(predicat))
    {
        for path in &parcourus {
            if let Some(etape) = path.etapes().last() {
                freres_par_groupe
                    .entry((
                        path.parent().unwrap_or_else(CheminDonnees::racine),
                        etape.nom.clone(),
                        etape.module.clone(),
                    ))
                    .or_default()
                    .push(path.clone());
            }
        }
    }
    let mut resultats = Vec::new();
    for candidat in &parcourus {
        *steps = steps.saturating_add(1);
        if *steps > contexte.limites.etapes {
            return Err(ErreurXPath::LimiteDepassee {
                limite: LimiteXPath::Etapes,
            });
        }
        let etapes = candidat.etapes();
        let base = depart.etapes().len();
        if absolu && !descendant && etapes.len() != attendus.len() {
            continue;
        }
        if !absolu && !descendant && etapes.len() != base + attendus.len() {
            continue;
        }
        if descendant && etapes.len() < attendus.len() {
            continue;
        }
        let debut_candidat = if descendant {
            etapes.len() - attendus.len()
        } else {
            base
        };
        if !absolu && !descendant && !etapes.starts_with(depart.etapes()) {
            continue;
        }
        if descendant && absolu && debut_candidat + attendus.len() != etapes.len() {
            continue;
        }
        let mut ok = true;
        for (offset, (module, nom, preds)) in attendus.iter().enumerate() {
            let Some(etape) = etapes.get(debut_candidat + offset) else {
                ok = false;
                break;
            };
            if nom != "*" && &etape.nom != nom {
                ok = false;
                break;
            }
            if let Some(module) = module
                && etape.module.as_deref() != Some(module)
            {
                ok = false;
                break;
            }
            if module.is_none()
                && contexte
                    .noeud
                    .etapes()
                    .last()
                    .and_then(|e| e.module.as_deref())
                    .is_some_and(|m| etape.module.as_deref() != Some(m))
            {
                ok = false;
                break;
            }
            for pred in preds {
                let pas_path =
                    CheminDonnees::depuis_etapes(etapes[..=debut_candidat + offset].to_vec());
                if let Some(satisfait) =
                    predicat_egalite_chaine_directe(pred, contexte, prefixes, &pas_path)?
                {
                    if !satisfait {
                        ok = false;
                        break;
                    }
                    continue;
                }
                let (frere_nom, frere_module) = pas_path
                    .etapes()
                    .last()
                    .map(|e| (e.nom.clone(), e.module.clone()))
                    .unwrap_or_default();
                let freres = freres_par_groupe.get(&(
                    pas_path.parent().unwrap_or_else(CheminDonnees::racine),
                    frere_nom,
                    frere_module,
                ));
                let position = freres
                    .and_then(|groupe| groupe.iter().position(|p| *p == pas_path))
                    .map_or(1, |i| i + 1);
                if let Ok(attendue) = pred.parse::<usize>() {
                    if position != attendue {
                        ok = false;
                        break;
                    }
                    continue;
                }
                if *pred == "last()" {
                    if position != freres.map_or(0, |groupe| groupe.len()) {
                        ok = false;
                        break;
                    }
                    continue;
                }
                if let Some(rest) = pred.strip_prefix("position()") {
                    let (op, rhs) = ["=", "!=", ">=", "<=", ">", "<"]
                        .iter()
                        .find_map(|op| {
                            rest.trim_start()
                                .strip_prefix(op)
                                .map(|rhs| (*op, rhs.trim()))
                        })
                        .ok_or_else(|| xpath_type("prédicat position() invalide"))?;
                    let rhs = if rhs == "last()" {
                        freres.map_or(0, |groupe| groupe.len()) as f64
                    } else {
                        rhs.parse::<f64>()
                            .map_err(|_| xpath_type("position XPath invalide"))?
                    };
                    let lhs = position as f64;
                    let satisfait = match op {
                        "=" => lhs == rhs,
                        "!=" => lhs != rhs,
                        ">" => lhs > rhs,
                        ">=" => lhs >= rhs,
                        "<" => lhs < rhs,
                        _ => lhs <= rhs,
                    };
                    if !satisfait {
                        ok = false;
                        break;
                    }
                    continue;
                }
                let mut pred_context = contexte.clone();
                pred_context.noeud = pas_path;
                pred_context.position = position;
                pred_context.taille_contexte = freres.map_or(0, |groupe| groupe.len());
                if !evaluer_texte(pred, &pred_context, prefixes, 1, steps)?.en_booleen() {
                    ok = false;
                    break;
                }
            }
            if !ok {
                break;
            }
        }
        if ok
            && !contexte
                .masques
                .iter()
                .any(|m| candidat.etapes().starts_with(m.etapes()))
            && !contexte
                .factices
                .iter()
                .any(|f| candidat.etapes().starts_with(f.etapes()) && candidat != f)
        {
            resultats.push(candidat.clone());
            if resultats.len() > contexte.limites.taille_ensemble {
                return Err(ErreurXPath::LimiteDepassee {
                    limite: LimiteXPath::TailleEnsemble,
                });
            }
        }
    }
    if resultats.is_empty() && !absolu && !descendant && attendus.is_empty() {
        resultats.push(depart);
    }
    Ok(ValeurXPath::Noeuds(resultats))
}

fn parenthese_exterieure(s: &str) -> Option<&str> {
    if !s.starts_with('(') || !s.ends_with(')') {
        return None;
    }
    let mut niveau = 0usize;
    let mut citation = None;
    for (i, ch) in s.char_indices() {
        if let Some(q) = citation {
            if ch == q {
                citation = None;
            }
            continue;
        }
        match ch {
            '\'' | '"' => citation = Some(ch),
            '(' => niveau = niveau.saturating_add(1),
            ')' => {
                niveau = niveau.saturating_sub(1);
                if niveau == 0 && i + ch.len_utf8() != s.len() {
                    return None;
                }
            }
            _ => {}
        }
    }
    Some(&s[1..s.len() - 1])
}

fn operateur_exterieur<'a>(
    s: &'a str,
    ops: &[&'static str],
) -> Option<(&'a str, &'static str, &'a str)> {
    let (mut par, mut cro, mut q) = (0usize, 0usize, None);
    let mut found = None;
    for (i, ch) in s.char_indices() {
        if let Some(delim) = q {
            if ch == delim {
                q = None;
            }
            continue;
        }
        match ch {
            '\'' | '"' => q = Some(ch),
            '(' => par += 1,
            ')' => par = par.saturating_sub(1),
            '[' => cro += 1,
            ']' => cro = cro.saturating_sub(1),
            _ if par == 0 && cro == 0 => {
                if let Some(op) = ops.iter().find(|op| s[i..].starts_with(**op)) {
                    let op = *op;
                    if (op == "=" && i > 0 && matches!(s.as_bytes()[i - 1], b'!' | b'<' | b'>'))
                        || (matches!(op, "<" | ">") && s.as_bytes().get(i + 1) == Some(&b'='))
                    {
                        continue;
                    }
                    if !op.trim().is_empty() && (op.trim() == "*" && i == 0) {
                        continue;
                    }
                    found = Some((&s[..i], op.trim(), &s[i + op.len()..]));
                }
            }
            _ => {}
        }
    }
    found
}

fn decouper_arguments(s: &str) -> Vec<&str> {
    let (mut par, mut cro, mut q) = (0usize, 0usize, None);
    let mut debut = 0usize;
    let mut args = Vec::new();
    for (i, ch) in s.char_indices() {
        if let Some(delim) = q {
            if ch == delim {
                q = None;
            }
            continue;
        }
        match ch {
            '\'' | '"' => q = Some(ch),
            '(' => par += 1,
            ')' => par = par.saturating_sub(1),
            '[' => cro += 1,
            ']' => cro = cro.saturating_sub(1),
            ',' if par == 0 && cro == 0 => {
                args.push(s[debut..i].trim());
                debut = i + 1;
            }
            _ => {}
        }
    }
    if !s.trim().is_empty() {
        args.push(s[debut..].trim());
    }
    args
}

fn evaluer_operation(
    a: ValeurXPath,
    op: &str,
    b: ValeurXPath,
    c: &ContexteXPath<'_>,
) -> Result<ValeurXPath, ErreurXPath> {
    if op == "and" || op == "or" {
        let (x, y) = (a.en_booleen(), b.en_booleen());
        return Ok(ValeurXPath::Booleen(if op == "and" {
            x && y
        } else {
            x || y
        }));
    }
    if (matches!(a, ValeurXPath::Booleen(_)) || matches!(b, ValeurXPath::Booleen(_)))
        && ["=", "!="].contains(&op)
    {
        let x = a.en_booleen();
        let y = b.en_booleen();
        return Ok(ValeurXPath::Booleen(if op == "=" {
            x == y
        } else {
            x != y
        }));
    }
    if ["=", "!=", "<", "<=", ">", ">="].contains(&op) {
        let to_cmp =
            |v: &ValeurXPath, path: Option<&CheminDonnees>| -> Result<String, ErreurXPath> {
                match path {
                    Some(p) if p.est_racine() => Ok(String::new()),
                    Some(p) => valeur_noeud(c, p),
                    None => v.en_chaine(c),
                }
            };
        let left_nodes = if let ValeurXPath::Noeuds(paths) = &a {
            paths.as_slice()
        } else {
            &[]
        };
        let right_nodes = if let ValeurXPath::Noeuds(paths) = &b {
            paths.as_slice()
        } else {
            &[]
        };
        let left_values: Vec<Option<&CheminDonnees>> =
            if left_nodes.is_empty() && !matches!(a, ValeurXPath::Noeuds(_)) {
                vec![None]
            } else {
                left_nodes.iter().map(Some).collect()
            };
        let right_values: Vec<Option<&CheminDonnees>> =
            if right_nodes.is_empty() && !matches!(b, ValeurXPath::Noeuds(_)) {
                vec![None]
            } else {
                right_nodes.iter().map(Some).collect()
            };
        let numeric = !matches!(a, ValeurXPath::Chaine(_))
            && !matches!(b, ValeurXPath::Chaine(_))
            && (left_nodes.is_empty() || right_nodes.is_empty());
        for lp in &left_values {
            for rp in &right_values {
                let x = to_cmp(&a, *lp)?;
                let y = to_cmp(&b, *rp)?;
                let equal = if numeric {
                    x.parse::<f64>().unwrap_or(f64::NAN) == y.parse::<f64>().unwrap_or(f64::NAN)
                } else {
                    x == y
                };
                let result = match op {
                    "=" => equal,
                    "!=" => {
                        if left_nodes.is_empty() || right_nodes.is_empty() {
                            !equal
                        } else {
                            x != y
                        }
                    }
                    "<" => {
                        x.parse::<f64>().unwrap_or(f64::NAN) < y.parse::<f64>().unwrap_or(f64::NAN)
                    }
                    "<=" => {
                        x.parse::<f64>().unwrap_or(f64::NAN) <= y.parse::<f64>().unwrap_or(f64::NAN)
                    }
                    ">" => {
                        x.parse::<f64>().unwrap_or(f64::NAN) > y.parse::<f64>().unwrap_or(f64::NAN)
                    }
                    _ => {
                        x.parse::<f64>().unwrap_or(f64::NAN) >= y.parse::<f64>().unwrap_or(f64::NAN)
                    }
                };
                if result {
                    return Ok(ValeurXPath::Booleen(true));
                }
            }
        }
        return Ok(ValeurXPath::Booleen(false));
    }
    let (x, y) = (a.en_nombre(c)?, b.en_nombre(c)?);
    let n = match op {
        "+" => x + y,
        "-" => x - y,
        "*" => x * y,
        "div" => x / y,
        "mod" => x % y,
        "=" => return Ok(ValeurXPath::Booleen(x == y)),
        "!=" => return Ok(ValeurXPath::Booleen(x != y)),
        "<" => return Ok(ValeurXPath::Booleen(x < y)),
        "<=" => return Ok(ValeurXPath::Booleen(x <= y)),
        ">" => return Ok(ValeurXPath::Booleen(x > y)),
        ">=" => return Ok(ValeurXPath::Booleen(x >= y)),
        _ => return Err(xpath_type("opérateur XPath inconnu")),
    };
    Ok(ValeurXPath::Nombre(n))
}

fn evaluer_texte(
    s: &str,
    c: &ContexteXPath<'_>,
    _p: &Prefixes,
    depth: usize,
    steps: &mut u64,
) -> Result<ValeurXPath, ErreurXPath> {
    *steps = steps.saturating_add(1);
    if *steps > c.limites.etapes {
        return Err(ErreurXPath::LimiteDepassee {
            limite: LimiteXPath::Etapes,
        });
    }
    if depth > c.limites.profondeur {
        return Err(ErreurXPath::LimiteDepassee {
            limite: LimiteXPath::Profondeur,
        });
    }
    let s = s.trim();
    if s.starts_with("deref(")
        && let Some(fin) = s.find(")/")
    {
        let expression_fonction = &s[..=fin];
        let suffixe = &s[fin + 2..];
        if let ValeurXPath::Noeuds(sources) =
            evaluer_texte(expression_fonction, c, _p, depth + 1, steps)?
        {
            let mut out = Vec::new();
            for source in sources {
                let mut local = c.clone();
                local.noeud = source;
                if let ValeurXPath::Noeuds(mut nodes) =
                    evaluer_chemin_simple(suffixe, &local, _p, steps)?
                {
                    out.append(&mut nodes);
                }
            }
            return Ok(ValeurXPath::Noeuds(out));
        }
        return Err(xpath_type("deref doit rendre un ensemble de nœuds"));
    }
    if let Some((left, _, right)) = operateur_exterieur(s, &["|"]) {
        let a = evaluer_texte(left, c, _p, depth + 1, steps)?;
        let b = evaluer_texte(right, c, _p, depth + 1, steps)?;
        if let (ValeurXPath::Noeuds(mut a), ValeurXPath::Noeuds(b)) = (a, b) {
            a.extend(b);
            a = a.into_iter().collect::<BTreeSet<_>>().into_iter().collect();
            let ordre: BTreeMap<_, _> = std::iter::once((CheminDonnees::racine(), 0usize))
                .chain(
                    c.arbre
                        .parcourir()
                        .enumerate()
                        .map(|(i, (p, _))| (p, i + 1)),
                )
                .collect();
            a.sort_by_key(|p| ordre.get(p).copied().unwrap_or(usize::MAX));
            if a.len() > c.limites.taille_ensemble {
                return Err(ErreurXPath::LimiteDepassee {
                    limite: LimiteXPath::TailleEnsemble,
                });
            }
            return Ok(ValeurXPath::Noeuds(a));
        }
        return Err(xpath_type("l'union exige des ensembles de nœuds"));
    }
    if let Some(interieur) = parenthese_exterieure(s) {
        return evaluer_texte(interieur, c, _p, depth + 1, steps);
    }
    for ops in [
        &[" or "][..],
        &[" and "],
        &[
            " != ", " <= ", " >= ", " = ", " < ", " > ", "!=", "<=", ">=", "=", "<", ">",
        ],
        &[" + ", " - "],
        &[" * ", " div ", " mod "],
    ] {
        if let Some((gauche, op, droite)) = operateur_exterieur(s, ops) {
            let a = evaluer_texte(gauche, c, _p, depth + 1, steps)?;
            let b = evaluer_texte(droite, c, _p, depth + 1, steps)?;
            return evaluer_operation(a, op, b, c);
        }
    }
    if let Some(reste) = s.strip_prefix('-') {
        let n = evaluer_texte(reste, c, _p, depth + 1, steps)?.en_nombre(c)?;
        return Ok(ValeurXPath::Nombre(-n));
    }
    if let Some(nom_variable) = s.strip_prefix('$') {
        return c
            .variable(nom_variable)
            .cloned()
            .ok_or_else(|| ErreurXPath::VariableAbsente {
                nom: nom_variable.to_owned(),
            });
    }
    if s.len() >= 2
        && ((s.starts_with('\'') && s.ends_with('\'')) || (s.starts_with('"') && s.ends_with('"')))
    {
        return Ok(ValeurXPath::Chaine(s[1..s.len() - 1].to_owned()));
    }
    if let Ok(n) = s.parse::<f64>() {
        return Ok(ValeurXPath::Nombre(n));
    }
    if s == "true()" {
        return Ok(ValeurXPath::Booleen(true));
    }
    if s == "false()" {
        return Ok(ValeurXPath::Booleen(false));
    }
    if s == "." {
        return Ok(ValeurXPath::Noeuds(vec![c.noeud.clone()]));
    }
    if s == ".." {
        return Ok(ValeurXPath::Noeuds(c.noeud.parent().into_iter().collect()));
    }
    let predicate_path = s
        .find('[')
        .zip(s.find('('))
        .is_some_and(|(crochet, par)| crochet < par);
    if (!s.contains('(') || predicate_path || s.starts_with("current()/"))
        && (!s.contains(')') || predicate_path || s.starts_with("current()/"))
        && (s.starts_with('/') || s.contains('/') || !s.contains(' ') || predicate_path)
        && ![" div ", " mod ", " and ", " or "]
            .iter()
            .any(|op| s.contains(op))
    {
        return evaluer_chemin_simple(s, c, _p, steps);
    }
    if let Some(i) = s.find('(').filter(|_| s.ends_with(')')) {
        let name = s[..i].trim();
        let arg = s[i + 1..s.len() - 1].trim();
        let args = decouper_arguments(arg);
        let vals = args
            .iter()
            .map(|a| evaluer_texte(a, c, _p, depth + 1, steps))
            .collect::<Result<Vec<_>, _>>()?;
        return match name {
            "string" => chaine_xpath(
                if vals.is_empty() {
                    ValeurXPath::Noeuds(vec![c.noeud.clone()]).en_chaine(c)?
                } else {
                    vals[0].en_chaine(c)?
                },
                c,
            ),
            "number" => Ok(ValeurXPath::Nombre(if vals.is_empty() {
                ValeurXPath::Noeuds(vec![c.noeud.clone()]).en_nombre(c)?
            } else {
                vals[0].en_nombre(c)?
            })),
            "boolean" => Ok(ValeurXPath::Booleen(
                vals.first().is_some_and(ValeurXPath::en_booleen),
            )),
            "not" => Ok(ValeurXPath::Booleen(
                !vals.first().is_some_and(ValeurXPath::en_booleen),
            )),
            "count" => match vals.first() {
                Some(ValeurXPath::Noeuds(v)) => Ok(ValeurXPath::Nombre(v.len() as f64)),
                _ => Err(xpath_type("count exige un ensemble de nœuds")),
            },
            "sum" => match vals.first() {
                Some(ValeurXPath::Noeuds(v)) => v
                    .iter()
                    .try_fold(0.0, |sum, path| {
                        let value = if path.est_racine() {
                            String::new()
                        } else {
                            valeur_noeud(c, path)?
                        };
                        Ok(sum + value.parse::<f64>().unwrap_or(f64::NAN))
                    })
                    .map(ValeurXPath::Nombre),
                _ => Err(xpath_type("sum exige un ensemble de nœuds")),
            },
            "enum-value" => {
                let Some(ValeurXPath::Noeuds(paths)) = vals.first() else {
                    return Err(xpath_type("enum-value exige un ensemble de nœuds"));
                };
                let Some(path) = paths.first() else {
                    return Ok(ValeurXPath::Nombre(f64::NAN));
                };
                let Some(node) = c.arbre.obtenir(path) else {
                    return Ok(ValeurXPath::Nombre(f64::NAN));
                };
                let Some(Valeur::Enumeration(name)) = node.valeur() else {
                    return Ok(ValeurXPath::Nombre(f64::NAN));
                };
                let n = node.schema().type_feuille().and_then(|t| {
                    t.enumerations()
                        .into_iter()
                        .find(|(label, _)| label == name)
                        .map(|(_, value)| value)
                });
                Ok(ValeurXPath::Nombre(n.map_or(f64::NAN, f64::from)))
            }
            "bit-is-set" => {
                if vals.len() != 2 {
                    return Err(xpath_type("bit-is-set exige deux arguments"));
                }
                let Some(ValeurXPath::Noeuds(paths)) = vals.first() else {
                    return Err(xpath_type("bit-is-set exige un ensemble de nœuds"));
                };
                let name = vals[1].en_chaine(c)?;
                let set = paths
                    .first()
                    .and_then(|p| c.arbre.obtenir(p))
                    .and_then(|n| match n.valeur() {
                        Some(Valeur::Bits(bits)) => Some(bits.contains(&name)),
                        _ => None,
                    })
                    .unwrap_or(false);
                Ok(ValeurXPath::Booleen(set))
            }
            "deref" => {
                let Some(ValeurXPath::Noeuds(paths)) = vals.first() else {
                    return Err(xpath_type("deref exige un ensemble de nœuds"));
                };
                let Some(path) = paths.first() else {
                    return Ok(ValeurXPath::Noeuds(Vec::new()));
                };
                let Some(node) = c.arbre.obtenir(path) else {
                    return Ok(ValeurXPath::Noeuds(Vec::new()));
                };
                match (node.valeur(), node.schema().type_feuille()) {
                    (Some(Valeur::InstanceIdentifier(target)), _) => Ok(ValeurXPath::Noeuds(
                        c.arbre
                            .obtenir(target)
                            .map(|v| vec![v.chemin()])
                            .unwrap_or_default(),
                    )),
                    (Some(value), Some(ty))
                        if ty.genre() == nos_yang::schema::GenreType::Leafref =>
                    {
                        let Some(path_expr) = ty.chemin_leafref() else {
                            return Ok(ValeurXPath::Noeuds(Vec::new()));
                        };
                        let mut local = c.clone();
                        local.noeud = path.clone();
                        let targets = evaluer_chemin_simple(&path_expr, &local, _p, steps)?;
                        let ValeurXPath::Noeuds(targets) = targets else {
                            return Ok(ValeurXPath::Noeuds(Vec::new()));
                        };
                        let expected = valeur_noeud(c, path)?;
                        let result = targets
                            .into_iter()
                            .filter(|target| valeur_noeud(c, target).is_ok_and(|v| v == expected))
                            .collect();
                        let _ = value;
                        Ok(ValeurXPath::Noeuds(result))
                    }
                    _ => Ok(ValeurXPath::Noeuds(Vec::new())),
                }
            }
            "derived-from" | "derived-from-or-self" => {
                if vals.len() != 2 {
                    return Err(xpath_type("derived-from exige deux arguments"));
                }
                let ValeurXPath::Noeuds(paths) = &vals[0] else {
                    return Err(xpath_type("derived-from exige un ensemble de nœuds"));
                };
                let identity_text = vals[1].en_chaine(c)?;
                let (module, nom) = if let Some((prefix, nom)) = identity_text.split_once(':') {
                    (
                        _p.module(prefix)
                            .ok_or_else(|| ErreurXPath::PrefixeInconnu {
                                prefixe: prefix.to_owned(),
                            })?,
                        nom,
                    )
                } else {
                    (
                        _p.module_courant()
                            .ok_or_else(|| xpath_type("module courant requis pour l'identité"))?,
                        identity_text.as_str(),
                    )
                };
                let base = c
                    .arbre
                    .schema()
                    .identite(module, nom)
                    .ok_or_else(|| xpath_type("identité inconnue"))?;
                let derived = c.arbre.schema().identites_derivees(&base);
                let result = paths.iter().any(|path| {
                    c.arbre
                        .obtenir(path)
                        .and_then(|node| match node.valeur() {
                            Some(Valeur::Identityref(id)) => {
                                Some((id.module.as_str(), id.nom.as_str()))
                            }
                            _ => None,
                        })
                        .is_some_and(|(m, n)| {
                            (name == "derived-from-or-self" && m == module && n == nom)
                                || derived.iter().any(|id| id.module == m && id.nom == n)
                        })
                });
                Ok(ValeurXPath::Booleen(result))
            }
            "concat" => {
                if vals.len() < 2 {
                    return Err(xpath_type("concat exige au moins deux arguments"));
                }
                let mut out = String::new();
                for v in &vals {
                    out.push_str(&v.en_chaine(c)?);
                }
                chaine_xpath(out, c)
            }
            "contains" | "starts-with" | "substring-before" | "substring-after" => {
                if vals.len() != 2 {
                    return Err(xpath_type("la fonction exige deux arguments"));
                }
                let a = vals[0].en_chaine(c)?;
                let b = vals[1].en_chaine(c)?;
                match name {
                    "contains" => Ok(ValeurXPath::Booleen(a.contains(&b))),
                    "starts-with" => Ok(ValeurXPath::Booleen(a.starts_with(&b))),
                    "substring-before" => chaine_xpath(
                        a.find(&b).map_or_else(String::new, |i| a[..i].to_owned()),
                        c,
                    ),
                    _ => chaine_xpath(
                        a.find(&b)
                            .map_or_else(String::new, |i| a[i + b.len()..].to_owned()),
                        c,
                    ),
                }
            }
            "substring" => {
                if !(2..=3).contains(&vals.len()) {
                    return Err(xpath_type("substring exige deux ou trois arguments"));
                }
                let source = vals[0].en_chaine(c)?;
                let start = vals[1].en_nombre(c)?.round();
                let end = if vals.len() == 3 {
                    start + vals[2].en_nombre(c)?.round()
                } else {
                    f64::INFINITY
                };
                let selected: String = source
                    .chars()
                    .enumerate()
                    .filter_map(|(i, ch)| {
                        let position = (i + 1) as f64;
                        (position >= start && position < end).then_some(ch)
                    })
                    .collect();
                chaine_xpath(selected, c)
            }
            "translate" => {
                if vals.len() != 3 {
                    return Err(xpath_type("translate exige trois arguments"));
                }
                let source = vals[0].en_chaine(c)?;
                let from: Vec<char> = vals[1].en_chaine(c)?.chars().collect();
                let to: Vec<char> = vals[2].en_chaine(c)?.chars().collect();
                let output = source
                    .chars()
                    .filter_map(|ch| match from.iter().position(|f| *f == ch) {
                        Some(i) => to.get(i).copied(),
                        None => Some(ch),
                    })
                    .collect();
                chaine_xpath(output, c)
            }
            "normalize-space" => {
                let value = if vals.is_empty() {
                    ValeurXPath::Noeuds(vec![c.noeud.clone()]).en_chaine(c)?
                } else {
                    vals[0].en_chaine(c)?
                };
                chaine_xpath(
                    value.split_ascii_whitespace().collect::<Vec<_>>().join(" "),
                    c,
                )
            }
            "string-length" => {
                let value = if vals.is_empty() {
                    ValeurXPath::Noeuds(vec![c.noeud.clone()]).en_chaine(c)?
                } else {
                    vals[0].en_chaine(c)?
                };
                Ok(ValeurXPath::Nombre(value.chars().count() as f64))
            }
            "floor" | "ceiling" | "round" => {
                let n = vals
                    .first()
                    .ok_or_else(|| xpath_type("argument requis"))?
                    .en_nombre(c)?;
                Ok(ValeurXPath::Nombre(match name {
                    "floor" => n.floor(),
                    "ceiling" => n.ceil(),
                    _ => (n + 0.5).floor(),
                }))
            }
            "name" | "local-name" | "namespace-uri" => {
                let default_path;
                let paths = match vals.first() {
                    Some(ValeurXPath::Noeuds(paths)) => paths.as_slice(),
                    None => {
                        default_path = vec![c.noeud.clone()];
                        default_path.as_slice()
                    }
                    _ => return Err(xpath_type("ensemble de nœuds attendu")),
                };
                let out =
                    paths
                        .first()
                        .and_then(|p| p.etapes().last())
                        .map_or_else(String::new, |e| match name {
                            "local-name" => e.nom.clone(),
                            "name" => format!("{}:{}", e.module.as_deref().unwrap_or(""), e.nom),
                            _ => c
                                .arbre
                                .schema()
                                .module(e.module.as_deref().unwrap_or(""))
                                .map_or_else(String::new, |m| m.espace_de_noms),
                        });
                chaine_xpath(out, c)
            }
            "current" => Ok(ValeurXPath::Noeuds(vec![c.courant.clone()])),
            "position" => Ok(ValeurXPath::Nombre(c.position as f64)),
            "last" => Ok(ValeurXPath::Nombre(c.taille_contexte as f64)),
            "id" => Ok(ValeurXPath::Noeuds(Vec::new())),
            "lang" => Ok(ValeurXPath::Booleen(false)),
            "re-match" => {
                if vals.len() != 2 {
                    return Err(xpath_type("re-match exige deux arguments"));
                }
                let texte = vals[0].en_chaine(c)?;
                let motif = vals[1].en_chaine(c)?;
                c.arbre
                    .schema()
                    .motif_correspond(&motif, false, &texte)
                    .map(ValeurXPath::Booleen)
                    .map_err(|_| xpath_type("motif XSD invalide"))
            }
            _ => c
                .fonction(name)
                .ok_or_else(|| ErreurXPath::FonctionInconnue {
                    nom: name.to_owned(),
                })?
                .appeler(c, &vals),
        };
    }
    Err(xpath_type(
        "expression XPath non prise en charge par l'évaluateur",
    ))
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
