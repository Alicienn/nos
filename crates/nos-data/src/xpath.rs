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
        let mut compteur = 0u64;
        evaluer_texte(&self.texte, _contexte, &self.prefixes, 0, &mut compteur)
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
fn prefixes_xpath(texte: &str) -> BTreeSet<String> {
    let mut r = BTreeSet::new();
    let b = texte.as_bytes();
    for i in 1..b.len() {
        if b[i] == b':' && b.get(i + 1) != Some(&b':') {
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
    let v = c
        .arbre
        .obtenir(path)
        .ok_or_else(|| ErreurXPath::NoeudInconnu {
            chemin: path.clone(),
        })?;
    if let Some(x) = v.valeur() {
        return Ok(match x {
            Valeur::Booleen(b) => if *b { "true" } else { "false" }.to_owned(),
            Valeur::Enumeration(s) => s.clone(),
            Valeur::Bits(bits) => bits.join(" "),
            Valeur::Identityref(id) => format!("{}:{}", id.module, id.nom),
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
                Valeur::Identityref(id) => format!("{}:{}", id.module, id.nom),
                Valeur::Vide => String::new(),
                _ => x.canonique(),
            });
        }
    }
    Ok(s)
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
    if (s.starts_with('/') || s.contains('/')) && !s.contains('(') {
        let path = if s == "/" {
            CheminDonnees::racine()
        } else {
            let raw = s.trim_start_matches('/');
            let mut etapes = Vec::new();
            let mut module = String::new();
            for part in raw.split('/') {
                if part.is_empty() || part == "." {
                    continue;
                }
                if part == ".." {
                    if !etapes.is_empty() {
                        etapes.pop();
                    }
                    continue;
                }
                let nom_part = part.split_once('[').map_or(part, |(nom, _)| nom);
                let nom_part = nom_part.rsplit_once("::").map_or(nom_part, |(_, nom)| nom);
                let (m, n) = if let Some((pre, nom)) = nom_part.split_once(':') {
                    (
                        Some(
                            _p.module(pre)
                                .ok_or_else(|| ErreurXPath::PrefixeInconnu {
                                    prefixe: pre.to_owned(),
                                })?
                                .to_owned(),
                        ),
                        nom,
                    )
                } else {
                    (
                        if module.is_empty() {
                            None
                        } else {
                            Some(module.clone())
                        },
                        nom_part,
                    )
                };
                if let Some(m) = &m {
                    module = m.clone();
                }
                etapes.push(crate::chemin::Etape::nouvelle(
                    m.as_deref(),
                    n,
                    crate::chemin::Predicat::Aucun,
                ));
            }
            CheminDonnees::depuis_etapes(etapes)
        };
        if path.est_racine() {
            return Ok(ValeurXPath::Noeuds(vec![path]));
        }
        return Ok(ValeurXPath::Noeuds(
            c.arbre
                .obtenir(&path)
                .map(|v| vec![v.chemin()])
                .unwrap_or_default(),
        ));
    }
    if let Some(i) = s.find('(').filter(|_| s.ends_with(')')) {
        let name = s[..i].trim();
        let arg = s[i + 1..s.len() - 1].trim();
        let vals = if arg.is_empty() {
            Vec::new()
        } else {
            vec![evaluer_texte(arg, c, _p, depth + 1, steps)?]
        };
        return match name {
            "string" => Ok(ValeurXPath::Chaine(if vals.is_empty() {
                ValeurXPath::Noeuds(vec![c.noeud.clone()]).en_chaine(c)?
            } else {
                vals[0].en_chaine(c)?
            })),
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
            "current" => Ok(ValeurXPath::Noeuds(vec![c.noeud.clone()])),
            "position" | "last" => Ok(ValeurXPath::Nombre(1.0)),
            // WP224 fournira motif_correspond dans nos-yang ; aucun moteur regex n’est ajouté ici.
            "re-match" => Err(ErreurXPath::FonctionInconnue {
                nom: name.to_owned(),
            }),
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
