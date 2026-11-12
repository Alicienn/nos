//! Paramètres de requête RESTCONF (contrat de WP402, J4) : `content`, `depth`, `fields`, `exclude`,
//! `with-defaults`, `insert`, `point` (RFC 8040 §4.8 ; `exclude` est l'extension de NSO,
//! `NSO-NB-RCPARAM-06`). Le paramètre `params` de NSO est reporté à J6.
//!
//! Lecteur **pur** (aucun cœur, aucun réseau) : [`analyser`] est appelée par `donnees` et se fuzze
//! seule. Corps : WP413.
//!
//! ```no_run
//! use nos_north::restconf::requete::{analyser, GenreCible, MethodeHttp};
//!
//! # fn exemple() -> Result<(), nos_north::erreurs::ErreurNord> {
//! let p = analyser("depth=2&content=config", MethodeHttp::Get, GenreCible::Donnees)?;
//! assert!(p.profondeur.is_some());
//! # Ok(()) }
//! ```

use nos_data::chemin::CheminDonnees;
use nos_data::defauts::ModeDefauts;

use crate::erreurs::ErreurNord;

/// Méthode HTTP d'une requête RESTCONF.
///
/// ```
/// use nos_north::restconf::requete::MethodeHttp;
///
/// assert_eq!(MethodeHttp::depuis_texte("PATCH"), Some(MethodeHttp::Patch));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MethodeHttp {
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

impl MethodeHttp {
    /// Lit le nom d'une méthode (majuscules exactes). `None` pour toute autre. Fonction écrite.
    ///
    /// ```
    /// use nos_north::restconf::requete::MethodeHttp;
    ///
    /// assert_eq!(MethodeHttp::depuis_texte("GET"), Some(MethodeHttp::Get));
    /// assert_eq!(MethodeHttp::depuis_texte("get"), None);
    /// ```
    pub fn depuis_texte(texte: &str) -> Option<MethodeHttp> {
        match texte {
            "GET" => Some(MethodeHttp::Get),
            "HEAD" => Some(MethodeHttp::Head),
            "POST" => Some(MethodeHttp::Post),
            "PUT" => Some(MethodeHttp::Put),
            "PATCH" => Some(MethodeHttp::Patch),
            "DELETE" => Some(MethodeHttp::Delete),
            "OPTIONS" => Some(MethodeHttp::Options),
            _ => None,
        }
    }
}

/// Genre de la ressource visée : les paramètres permis en dépendent.
///
/// ```
/// use nos_north::restconf::requete::GenreCible;
///
/// assert_ne!(GenreCible::Donnees, GenreCible::Operation);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenreCible {
    /// Le datastore ou un nœud de données (`/restconf/data/...`).
    Donnees,
    /// Une RPC ou une action (`POST`).
    Operation,
    /// La découverte et le monitoring (aucun paramètre sauf `depth`, `fields`).
    Decouverte,
}

/// Valeur de `content`.
///
/// ```
/// use nos_north::restconf::requete::Contenu;
///
/// assert_eq!(Contenu::default(), Contenu::Tout);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Contenu {
    /// `config` : données de configuration seulement.
    Config,
    /// `nonconfig` : données d'état seulement.
    NonConfig,
    /// `all` : les deux (défaut).
    #[default]
    Tout,
}

/// Position d'une insertion (`insert`, `point`) dans une liste ou une liste de feuilles ordonnée par
/// l'utilisateur (RFC 8040 §4.8.5).
///
/// ```
/// use nos_north::restconf::requete::PositionInsertion;
///
/// assert_eq!(PositionInsertion::Premier, PositionInsertion::Premier);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PositionInsertion {
    /// `first`.
    Premier,
    /// `last` (défaut).
    Dernier,
    /// `before`, avec `point`.
    Avant(CheminDonnees),
    /// `after`, avec `point`.
    Apres(CheminDonnees),
}

/// Un sélecteur de `fields` ou `exclude` : un chemin de noms séparés par `/`, suivi de sous-sélecteurs
/// entre parenthèses séparés par `;` (`a/b(c;d/e)`).
///
/// ```
/// use nos_north::restconf::requete::ElementChamps;
///
/// let e = ElementChamps { chemin: vec!["interface".to_owned()], sous: Vec::new() };
/// assert_eq!(e.chemin.len(), 1);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElementChamps {
    /// Noms (avec préfixe de module éventuel) du chemin.
    pub chemin: Vec<String>,
    /// Sous-sélecteurs.
    pub sous: Vec<ElementChamps>,
}

/// Les paramètres reconnus d'une requête, dans une forme décodée.
///
/// ```
/// use nos_north::restconf::requete::ParametresRequete;
///
/// let p = ParametresRequete::default();
/// assert!(p.champs.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ParametresRequete {
    /// `content`.
    pub contenu: Contenu,
    /// `depth` : `None` pour `unbounded` ou absent ; sinon 1 à 65 535.
    pub profondeur: Option<u16>,
    /// `fields` : ne garder que ces nœuds.
    pub champs: Option<Vec<ElementChamps>>,
    /// `exclude` (NSO) : retirer ces nœuds. Même syntaxe que `fields`.
    pub exclure: Option<Vec<ElementChamps>>,
    /// `with-defaults` : `None` si absent (le mode de base `explicit` s'applique).
    pub avec_defauts: Option<ModeDefauts>,
    /// `insert` (et `point`).
    pub insertion: Option<PositionInsertion>,
}

/// Décode la partie requête d'un URI (après `?`, sans le `?`), selon la méthode et le genre de
/// ressource.
///
/// Règles : un paramètre inconnu, répété, ou non permis pour cette méthode / ce genre, une valeur
/// hors domaine, un `point` sans `insert` ou un `insert` `before` / `after` sans `point` donnent
/// `Protocole` (`invalid-value`, `400`, `RFC8040-4.8`). `exclude` et `fields` ensemble : permis.
/// `filter` et `start-time` (flux d'événements) sont **refusés** en `400` avant J7. Les ressources de
/// découverte (`GenreCible::Decouverte`) n'acceptent que `depth` et `fields`.
/// Les valeurs sont décodées en pourcentage (UTF-8). Aucune entrée ne fait paniquer le lecteur.
///
/// # Erreurs
///
/// [`ErreurNord::Protocole`] comme ci-dessus.
///
/// ```no_run
/// use nos_north::restconf::requete::{analyser, GenreCible, MethodeHttp};
///
/// # fn exemple() -> Result<(), nos_north::erreurs::ErreurNord> {
/// let p = analyser("fields=name;mtu", MethodeHttp::Get, GenreCible::Donnees)?;
/// assert!(p.champs.is_some());
/// # Ok(()) }
/// ```
pub fn analyser(
    _requete: &str,
    _methode: MethodeHttp,
    _genre: GenreCible,
) -> Result<ParametresRequete, ErreurNord> {
    unimplemented!("WP413")
}
