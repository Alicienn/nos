//! Évaluation XPath 1.0 sur l'arbre de données (contrat de WP201, J2).
//!
//! L'évaluateur est écrit en Rust, sur l'arbre typé [`ArbreDonnees`] de M2 : on n'utilise pas celui
//! de libyang à l'exécution. Il sert à la validation complète (`must`, `when`, `leafref`, voir
//! [`crate::validation`]) et, en J3, aux templates de services.
//!
//! Les corps sont à écrire par WP210 (`unimplemented!("WP210")`) ; seuls les constructeurs sans
//! contrôle et les accesseurs sont écrits : [`Prefixes`] (tous ses éléments), [`LimitesXPath`]
//! (`Default`), [`Expression::texte`], [`Expression::prefixes`], [`ContexteXPath::nouveau`] et les
//! méthodes `avec_*` et d'accès de [`ContexteXPath`].
//!
//! # Règles
//!
//! - **Arbre accessible** : l'arbre fourni à [`ContexteXPath::nouveau`], tel quel (RFC 7950 §6.4.1).
//!   Les nœuds marqués « défaut » y sont des nœuds comme les autres ; aucun défaut n'est inventé.
//! - **Ordre** : tout ensemble de nœuds est rendu sans doublon, dans l'**ordre du document**, c'est
//!   l'ordre de l'arbre (I5 de WP102 : clés, puis nœuds dans l'ordre du schéma, entrées
//!   `ordered-by system` triées par clés, entrées `ordered-by user` dans l'ordre de l'utilisateur).
//!   Aucune règle ne doit en dépendre (RFC 7950 §6.4) ; le projet l'impose quand même.
//! - **Noms** : `prefixe:nom` désigne le nœud de ce nom du module que la table [`Prefixes`] associe
//!   au préfixe ; un nom sans préfixe désigne le nœud de ce nom du module courant de la table (ou
//!   d'un module quelconque si la table n'en a pas). Les axes `attribute` et `namespace` rendent
//!   toujours l'ensemble vide (un arbre de données n'a ni attribut ni espace de noms).
//! - **Fonctions** : les 27 fonctions de base de XPath 1.0 (`id()` rend toujours l'ensemble vide,
//!   `lang()` toujours faux), puis celles de RFC 7950 §10 (`current()`, `re-match()`, `deref()`,
//!   `derived-from()`, `derived-from-or-self()`, `enum-value()`, `bit-is-set()`). Les fonctions
//!   propres à NSO (`sort-by`, `compare`, `max`, `min`) ne sont **pas** fournies : elles s'ajoutent
//!   par [`ContexteXPath::avec_fonction`] (J3). Une fonction ajoutée ne remplace jamais une fonction
//!   de base : la fonction de base gagne.
//! - **Limites** : [`LimitesXPath`] ; tout dépassement rend [`ErreurXPath::LimiteDepassee`]. Aucune
//!   expression ne provoque de `panic!` ni de boucle sans fin.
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
//! | `derived-from(n, 'x')` avec une identité non dérivée de `x` | `false` |
//! | `derived-from(n, 'x')` avec `n` ensemble vide | `false` |
//! | `derived-from` dont l'identité (`'prefixe:nom'`) est inconnue du schéma | `Type` |
//! | `derived-from-or-self(n, 'x')` avec `n` = `x` | `true` |
//! | `deref(n)` : `n` n'est pas une feuille `leafref` ou `instance-identifier` | `Type` |
//! | `deref(n)` : la cible n'existe pas | ensemble vide |
//! | `re-match(s, motif)` | le motif doit couvrir toute la chaîne (ancré) ; motif invalide : `Type` |
//! | `enum-value(n)` : `n` n'est pas une feuille `enumeration` | `Nombre(NaN)` |
//! | `bit-is-set(n, 'b')` : `n` n'est pas une feuille `bits` | `false` |
//! | `current()` | le nœud de contexte donné à `ContexteXPath::nouveau`, même dans un prédicat |
//! | variable `$x` non définie | `VariableAbsente` |

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use crate::arbre::ArbreDonnees;
use crate::chemin::CheminDonnees;
use crate::erreurs::ErreurXPath;

/// Table des préfixes d'une expression : préfixe → nom de module (RFC 7950 §6.4.1).
///
/// Une expression de modèle YANG est écrite dans un module ; M1 donne la table de ce module (ses
/// `import` plus son propre préfixe, voir la demande à M1 de la proposition de contrat). Un
/// préfixe absent de la table est une erreur ([`ErreurXPath::PrefixeInconnu`], RFC 7950 §6.4,
/// `RFC7950-6.4-MUST-2`). Le **module courant** est celui où l'expression est écrite : un nom sans
/// préfixe lui appartient. Sans module courant, un nom sans préfixe désigne un nœud de ce nom dans
/// n'importe quel module (usage des templates de J3).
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
    /// Imbrication maximale des sous-expressions (parenthèses, prédicats, appels de fonction) ;
    /// contrôlée à l'analyse et à l'évaluation.
    pub profondeur: usize,
    /// Nombre maximal d'étapes d'évaluation (un nœud examiné par un pas, une opération, un appel
    /// de fonction comptent chacun pour une étape).
    pub etapes: u64,
    /// Nombre maximal de nœuds dans un ensemble de nœuds, résultat intermédiaire compris.
    pub taille_ensemble: usize,
    /// Longueur maximale, en octets, du texte d'une expression et de toute chaîne calculée.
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
    pub fn en_chaine(&self, _contexte: &ContexteXPath<'_>) -> Result<String, ErreurXPath> {
        unimplemented!("WP210")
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
        unimplemented!("WP210")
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
        unimplemented!("WP210")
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
        unimplemented!("WP210")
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
        unimplemented!("WP210")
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
        unimplemented!("WP210")
    }

    /// Évalue puis convertit par `boolean()` : c'est le résultat d'un `must` ou d'un `when`.
    ///
    /// ```no_run
    /// # fn exemple(e: &nos_data::xpath::Expression, c: &nos_data::xpath::ContexteXPath<'_>) {
    /// let _vrai: Result<bool, _> = e.evaluer_booleen(c);
    /// # }
    /// ```
    pub fn evaluer_booleen(&self, _contexte: &ContexteXPath<'_>) -> Result<bool, ErreurXPath> {
        unimplemented!("WP210")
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
        unimplemented!("WP210")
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
