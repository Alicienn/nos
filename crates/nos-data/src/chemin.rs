//! Chemins d'instance dans l'arbre de données (contrat de WP102).
//!
//! Un [`CheminDonnees`] désigne une **instance** (un nœud précis de l'arbre) : une suite d'[`Etape`]s
//! depuis la racine, avec les valeurs des clés des listes (RFC 7950 §9.13).
//!
//! # Forme texte
//!
//! `/module:noeud/liste[cle='v']/feuille`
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
//! Tout chemin **produit** par la bibliothèque (`VueNoeud::chemin`, `Changement::chemin`,
//! `parcourir`, résultat de [`CheminDonnees::resoudre`]) est normalisé : chaque pas a
//! `module: Some(..)`, les clés d'une liste sont dans l'ordre de `key`, leurs valeurs sont en forme
//! canonique. `Eq`, `Hash` et `Ord` comparent des chemins tels quels : deux chemins équivalents mais
//! non normalisés sont différents.

use std::fmt;
use std::str::FromStr;

use nos_yang::contexte::ContexteYang;
use nos_yang::schema::NoeudSchema;

use crate::erreurs::ErreurDonnees;

/// Prédicat d'un pas de chemin.
///
/// L'ordre `Ord` est celui de la déclaration (`Aucun` < `Cles` < `Valeur`), puis celui du contenu :
/// pour `Cles`, les couples sont comparés dans l'ordre du vecteur (donc dans l'ordre de `key`), chaque
/// couple par nom puis par valeur **textuelle**.
///
/// ```
/// use nos_data::chemin::Predicat;
///
/// let p = Predicat::Cles(vec![("id".to_owned(), "1".to_owned())]);
/// assert!(Predicat::Aucun < p);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Predicat {
    /// Pas sans prédicat (conteneur, feuille).
    Aucun,
    /// Entrée de liste : couples `(nom de la clé, valeur canonique)`, dans l'ordre de `key`.
    Cles(Vec<(String, String)>),
    /// Entrée de liste de feuilles : valeur canonique (`[.='v']`).
    Valeur(String),
}

/// Un pas d'un chemin.
///
/// L'ordre `Ord` compare `module` (`None` avant `Some`), puis `nom`, puis `predicat`.
///
/// ```
/// use nos_data::chemin::{Etape, Predicat};
///
/// let e = Etape::nouvelle(Some("ex-reseau"), "interface", Predicat::Cles(vec![("nom".to_owned(), "eth0".to_owned())]));
/// assert_eq!(e.nom, "interface");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Etape {
    /// Nom du module qui définit le nœud ; `None` seulement dans un chemin non normalisé construit
    /// à la main (`resoudre` le renseigne).
    pub module: Option<String>,
    /// Nom local du nœud.
    pub nom: String,
    /// Prédicat du pas.
    pub predicat: Predicat,
}

impl Etape {
    /// Construit un pas.
    ///
    /// ```
    /// use nos_data::chemin::{Etape, Predicat};
    ///
    /// let e = Etape::nouvelle(Some("m"), "n", Predicat::Aucun);
    /// assert_eq!(e.module.as_deref(), Some("m"));
    /// ```
    pub fn nouvelle(module: Option<&str>, nom: &str, predicat: Predicat) -> Etape {
        Etape {
            module: module.map(str::to_owned),
            nom: nom.to_owned(),
            predicat,
        }
    }

    /// Pas sans prédicat.
    ///
    /// ```
    /// use nos_data::chemin::{Etape, Predicat};
    ///
    /// assert_eq!(Etape::simple(Some("m"), "n").predicat, Predicat::Aucun);
    /// ```
    pub fn simple(module: Option<&str>, nom: &str) -> Etape {
        Etape::nouvelle(module, nom, Predicat::Aucun)
    }
}

/// Chemin d'instance : suite de pas depuis la racine. Le chemin vide est la racine (`/`).
///
/// `Eq + Hash + Ord` : ordre pas à pas (voir [`Etape`]). Cet ordre est **textuel** sur les valeurs
/// de clés (`'10'` < `'9'`) ; il ne sert qu'à trier de façon déterministe (`chemins_touches`,
/// rapports). L'ordre des entrées dans l'arbre, lui, est celui de `Valeur`.
///
/// ```no_run
/// use nos_data::chemin::CheminDonnees;
/// # fn main() -> Result<(), nos_data::erreurs::ErreurDonnees> {
/// let c = CheminDonnees::analyser("/ex-reseau:reseau/interface[nom='eth0']/mtu")?;
/// assert_eq!(c.profondeur(), 3);
/// assert_eq!(c.to_string(), "/ex-reseau:reseau/interface[nom='eth0']/mtu");
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CheminDonnees {
    etapes: Vec<Etape>,
}

impl CheminDonnees {
    /// Le chemin vide : la racine de l'arbre (ce n'est pas un nœud).
    ///
    /// ```
    /// use nos_data::chemin::CheminDonnees;
    ///
    /// assert_eq!(CheminDonnees::racine().profondeur(), 0);
    /// ```
    pub fn racine() -> CheminDonnees {
        CheminDonnees { etapes: Vec::new() }
    }

    /// Construit un chemin à partir de pas, sans aucune vérification.
    ///
    /// ```
    /// use nos_data::chemin::{CheminDonnees, Etape};
    ///
    /// let c = CheminDonnees::depuis_etapes(vec![Etape::simple(Some("m"), "n")]);
    /// assert_eq!(c.profondeur(), 1);
    /// ```
    pub fn depuis_etapes(etapes: Vec<Etape>) -> CheminDonnees {
        CheminDonnees { etapes }
    }

    /// Analyse la forme texte (voir la documentation du module). Ne connaît pas le schéma : aucune
    /// vérification des noms, des clés ni des valeurs.
    ///
    /// Le résultat a `module: Some(..)` à chaque pas (héritage du pas précédent) ; les prédicats
    /// sont gardés tels qu'écrits (ordre et valeurs non normalisés).
    ///
    /// Erreurs : `CheminSyntaxe` (texte vide, pas de `/` initial, premier pas sans préfixe de module,
    /// nom ou prédicat mal formé, guillemet non fermé, prédicat de position `[1]`, caractère après
    /// le dernier pas...).
    ///
    /// ```no_run
    /// use nos_data::chemin::CheminDonnees;
    /// # fn main() -> Result<(), nos_data::erreurs::ErreurDonnees> {
    /// let c = CheminDonnees::analyser("/ex-reseau:reseau/regle[id='1']")?;
    /// assert_eq!(c.etapes()[1].module.as_deref(), Some("ex-reseau"));
    /// assert!(CheminDonnees::analyser("reseau").is_err());
    /// # Ok(()) }
    /// ```
    pub fn analyser(_texte: &str) -> Result<CheminDonnees, ErreurDonnees> {
        unimplemented!()
    }

    /// Vérifie le chemin contre le schéma et rend sa **forme normalisée** avec le nœud de schéma du
    /// dernier pas (`NoeudSchema` de la racine : erreur, la racine n'est pas un nœud).
    ///
    /// Règles : un pas sans module (`None`) prend le module du pas précédent (le premier : erreur
    /// `CheminInconnu`) ; chaque nœud doit exister (`CheminInconnu` avec le chemin jusqu'au pas
    /// fautif) ; `Choix` et `Cas` sont transparents ; les nœuds qui ne sont pas des données
    /// (`anydata`, `anyxml`, `rpc`, `action`, `notification`, `input`, `output`) et les listes sans
    /// clé donnent `GenreIncompatible` ; une `Liste` exige **toutes** ses clés (RFC 7950 §9.13) :
    /// `ClesManquantes` (prédicat absent ou incomplet), `PredicatInvalide` (nom inconnu, clé
    /// répétée, prédicat `Valeur`) ; une `ListeFeuilles` exige `Valeur` (`ClesManquantes` avec
    /// `["."]` si absent, `PredicatInvalide` pour `Cles`) ; conteneur et feuille n'acceptent pas de
    /// prédicat (`PredicatInvalide`). Les clés sont remises dans l'ordre de `key` ; leurs valeurs
    /// sont canonisées par `NoeudSchema::canoniser` (`ValeurInvalide`, `chemin` = chemin déjà
    /// normalisé du pas). Idempotent : `resoudre` d'un chemin normalisé le rend inchangé.
    ///
    /// ```no_run
    /// use nos_data::chemin::CheminDonnees;
    /// # fn exemple(ctx: &nos_yang::contexte::ContexteYang) -> Result<(), nos_data::erreurs::ErreurDonnees> {
    /// let c = CheminDonnees::analyser("/ex-reseau:reseau/interface[nom='eth0']/mtu")?;
    /// let (normalise, noeud) = c.resoudre(ctx)?;
    /// assert_eq!(noeud.nom(), "mtu");
    /// assert_eq!(normalise.etapes()[2].module.as_deref(), Some("ex-reseau"));
    /// # Ok(()) }
    /// ```
    pub fn resoudre<'c>(
        &self,
        _contexte: &'c ContexteYang,
    ) -> Result<(CheminDonnees, NoeudSchema<'c>), ErreurDonnees> {
        unimplemented!()
    }

    /// Les pas, de la racine vers le nœud.
    ///
    /// ```
    /// use nos_data::chemin::CheminDonnees;
    ///
    /// assert!(CheminDonnees::racine().etapes().is_empty());
    /// ```
    pub fn etapes(&self) -> &[Etape] {
        &self.etapes
    }

    /// Nombre de pas.
    ///
    /// ```
    /// use nos_data::chemin::CheminDonnees;
    ///
    /// assert_eq!(CheminDonnees::racine().profondeur(), 0);
    /// ```
    pub fn profondeur(&self) -> usize {
        self.etapes.len()
    }

    /// `true` pour le chemin vide.
    ///
    /// ```
    /// use nos_data::chemin::CheminDonnees;
    ///
    /// assert!(CheminDonnees::racine().est_racine());
    /// ```
    pub fn est_racine(&self) -> bool {
        self.etapes.is_empty()
    }

    /// Le chemin sans son dernier pas ; `None` pour la racine. Le parent d'un chemin d'un pas est la
    /// racine.
    ///
    /// ```
    /// use nos_data::chemin::{CheminDonnees, Etape};
    ///
    /// let c = CheminDonnees::racine().joindre(Etape::simple(Some("m"), "n"));
    /// assert_eq!(c.parent(), Some(CheminDonnees::racine()));
    /// assert_eq!(CheminDonnees::racine().parent(), None);
    /// ```
    pub fn parent(&self) -> Option<CheminDonnees> {
        let (_, reste) = self.etapes.split_last()?;
        Some(CheminDonnees {
            etapes: reste.to_vec(),
        })
    }

    /// Le chemin prolongé d'un pas (sans vérification).
    ///
    /// ```
    /// use nos_data::chemin::{CheminDonnees, Etape};
    ///
    /// let c = CheminDonnees::racine().joindre(Etape::simple(Some("m"), "n"));
    /// assert_eq!(c.profondeur(), 1);
    /// ```
    pub fn joindre(&self, etape: Etape) -> CheminDonnees {
        let mut etapes = self.etapes.clone();
        etapes.push(etape);
        CheminDonnees { etapes }
    }

    /// Dernier pas ; `None` pour la racine.
    ///
    /// ```
    /// use nos_data::chemin::CheminDonnees;
    ///
    /// assert!(CheminDonnees::racine().derniere_etape().is_none());
    /// ```
    pub fn derniere_etape(&self) -> Option<&Etape> {
        self.etapes.last()
    }

    /// `true` si `self` est un préfixe de `autre` au sens des pas (égal compris : un chemin est
    /// préfixe de lui-même ; la racine est préfixe de tout).
    ///
    /// ```
    /// use nos_data::chemin::{CheminDonnees, Etape};
    ///
    /// let a = CheminDonnees::racine().joindre(Etape::simple(Some("m"), "a"));
    /// let b = a.joindre(Etape::simple(None, "b"));
    /// assert!(a.est_prefixe_de(&b));
    /// assert!(!b.est_prefixe_de(&a));
    /// ```
    pub fn est_prefixe_de(&self, autre: &CheminDonnees) -> bool {
        autre.etapes.starts_with(&self.etapes)
    }
}

impl fmt::Display for CheminDonnees {
    /// Forme texte du module : la racine s'écrit `/`. Le module n'est écrit qu'au premier pas et
    /// quand il change d'un pas à l'autre ; un pas dont `module` est `None` est écrit sans préfixe
    /// (l'aller-retour avec `analyser` n'est garanti que pour les chemins normalisés). Les valeurs
    /// des prédicats sont entre apostrophes, ou entre guillemets (avec `\\` et `\"` échappés) si
    /// elles contiennent une apostrophe.
    fn fmt(&self, _f: &mut fmt::Formatter<'_>) -> fmt::Result {
        unimplemented!()
    }
}

impl FromStr for CheminDonnees {
    type Err = ErreurDonnees;

    /// Identique à [`CheminDonnees::analyser`].
    fn from_str(_s: &str) -> Result<Self, Self::Err> {
        unimplemented!()
    }
}
