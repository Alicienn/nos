//! Contexte YANG : construction, compilation et interrogation des modules (contrat de WP101).
//!
//! Tous les corps sont `unimplemented!()` (sauf quelques accesseurs triviaux) : l'implémentation
//! est le travail de WP110. Aucun type de `yang3` n'apparaît dans une signature publique.
//!
//! # Vue d'ensemble
//!
//! 1. [`ConstructeurContexte`] réunit des modules (texte, fichier, chemin de recherche), des
//!    fonctionnalités à activer, puis `compiler()` produit un [`ContexteYang`].
//! 2. [`ContexteYang`] est **immuable**, `Send + Sync`, et se partage par `Arc<ContexteYang>`.
//! 3. Les nœuds se lisent par [`ContexteYang::noeud`], [`ContexteYang::racines`] ou
//!    [`ContexteYang::noeud_par_id`] (voir [`crate::schema`]).
//!
//! # Règles de construction
//!
//! - Les appels du constructeur n'ont pas besoin d'être dans un ordre particulier : le résultat de
//!   `compiler()` ne dépend que de l'**ensemble** des modules, des chemins de recherche et des
//!   fonctionnalités demandés, jamais de l'ordre des appels (sauf pour dire quelle erreur est
//!   rendue en premier : la première dans l'ordre des appels).
//! - Un module ajouté par `ajouter_module_texte`, `ajouter_fichier` ou `charger_module` est
//!   **implémenté**. Un module qui n'est que *importé* est `implemente == false`, sauf si la
//!   compilation oblige libyang à l'implémenter (cible d'`augment` ou de `deviation`, référence
//!   de `leafref`, `when`, `must`) : `InfoModule::implemente` dit l'état **final**.
//! - Les `import` et `include` sont résolus d'abord parmi les modules ajoutés par `ajouter_*`,
//!   puis dans les chemins de recherche, dans l'ordre donné. Le répertoire courant du processus
//!   n'est **jamais** cherché, et le répertoire d'un fichier ajouté n'est pas ajouté d'office.
//! - Règle de nommage des fichiers d'un chemin de recherche (RFC 7950 §5.2) : voir
//!   [`RepertoireModules`](crate::bibliotheque::RepertoireModules), qui applique les mêmes règles.
//! - Un `import` avec `revision-date` exige exactement cette révision ; absente, elle est une
//!   erreur [`ErreurYang::ModuleIntrouvable`]. Sans `revision-date`, le contexte prend la
//!   révision **la plus récente** disponible (choix du projet ; la RFC laisse ce point indéfini).
//! - Les modules YANG 1.0 (RFC 6020) et 1.1 (RFC 7950) se chargent dans le même contexte.
//! - Les modules internes de libyang (types IETF embarqués, `ietf-yang-metadata`...) ne sont
//!   listés par [`ContexteYang::modules`] que s'ils sont importés par un autre module listé.
//!
//! # Doublons, sous-modules et formats
//!
//! - Le même (nom, révision) ajouté deux fois avec un texte **identique** (octet pour octet) est
//!   un seul module (idempotent) ; avec deux textes **différents** : `Compilation { module, chemin:
//!   None, message }` (le message cite `nom@révision`), quelle que soit la façon dont les deux
//!   textes sont arrivés. Un module ajouté à la fois par `ajouter_*` et comme simple import est
//!   implémenté. Un texte de sous-module suit les mêmes règles de doublon.
//! - Un texte de **sous-module** passé seul à `ajouter_*` ou `charger_module` n'est pas un module :
//!   `Compilation`. Un module qui `include` un sous-module dont le `belongs-to` désigne un autre
//!   module (RFC 7950 §7.2.2) : `Compilation`.
//! - Un texte YIN contenant une déclaration `<!DOCTYPE` est refusé (`Syntaxe`) ; aucune entité
//!   n'est jamais développée. Un texte YIN mal formé est une `Syntaxe`, avec `ligne: None` si la
//!   position n'est pas connue.
//! - `Syntaxe.ligne` vaut `Some(n)` (n >= 1) pour toute erreur d'analyse d'un texte YANG que le
//!   parseur localise (exemple : un `}` en trop à la ligne 3 donne `Some(3)`) ; elle vaut `None`
//!   pour un texte vide ou une erreur non localisée.
//!
//! # Où une erreur est rendue
//!
//! Syntaxe, import absent, compilation, conflit de révisions et fonctionnalité inconnue sont
//! rendus par la méthode qui introduit le module **ou** par `compiler()`. Les tests chaînent les
//! deux. La première erreur dans l'ordre des appels gagne. `chemin_recherche` ne peut pas échouer
//! (elle rend `Self`) : un répertoire inexistant ou illisible est signalé par
//! [`ErreurYang::Io`] au plus tard par `compiler()`, même s'il ne sert à rien.

use std::fmt;
use std::path::Path;

use crate::bibliotheque::JeuDeModules;
use crate::erreurs::ErreurYang;
use crate::schema::{NoeudSchema, TypeFeuille, ValeurCanonique};

/// Format d'écriture d'un module.
///
/// ```
/// use nos_yang::contexte::FormatSource;
/// assert_ne!(FormatSource::Yang, FormatSource::Yin);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FormatSource {
    /// Syntaxe YANG (extension `.yang`).
    Yang,
    /// Syntaxe XML YIN (extension `.yin`).
    Yin,
}

/// Version du langage YANG d'un module (énoncé `yang-version`).
///
/// ```
/// use nos_yang::contexte::VersionYang;
/// assert!(VersionYang::V1_0 < VersionYang::V1_1);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum VersionYang {
    /// YANG 1.0 (RFC 6020). C'est la valeur d'un module sans `yang-version`.
    V1_0,
    /// YANG 1.1 (RFC 7950).
    V1_1,
}

/// Empreinte d'un jeu de modules : 32 octets opaques.
///
/// # Calcul (stable, écrit sur disque par M3)
///
/// `SHA-256` (FIPS 180-4) du texte UTF-8 suivant, dont chaque ligne finit par `\n` :
///
/// ```text
/// nos-yang-empreinte-v1
/// module <nom> <revision ou -> <implemente ou import>
/// feature <fonctionnalité>        (une ligne par fonctionnalité active, triées)
/// deviation <module de déviation> (une ligne par module de déviation, triées)
/// ```
///
/// Les blocs `module` sont triés par nom, puis par révision (absente = chaîne vide, avant toutes
/// les autres), en ordre d'octets UTF-8. Les lignes `feature` précèdent les lignes `deviation`.
/// Ni l'espace de noms, ni le préfixe, ni les sous-modules, ni l'ordre de chargement n'entrent
/// dans le calcul : deux contextes (ou un contexte et un [`JeuDeModules`]) qui décrivent le même
/// ensemble ont la même empreinte. Toute fonctionnalité, déviation, révision ou état
/// « implémenté » différent donne une empreinte différente.
///
/// ```
/// use nos_yang::contexte::EmpreinteSchema;
/// let e = EmpreinteSchema::depuis_octets([0xAB; 32]);
/// assert_eq!(e.to_string(), "ab".repeat(32));
/// assert_eq!(e.octets(), [0xAB; 32]);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EmpreinteSchema([u8; 32]);

impl EmpreinteSchema {
    /// Reconstruit une empreinte lue sur disque.
    ///
    /// ```
    /// use nos_yang::contexte::EmpreinteSchema;
    /// let e = EmpreinteSchema::depuis_octets([1; 32]);
    /// assert_eq!(e.octets()[0], 1);
    /// ```
    pub fn depuis_octets(octets: [u8; 32]) -> EmpreinteSchema {
        EmpreinteSchema(octets)
    }

    /// Les 32 octets de l'empreinte.
    ///
    /// ```
    /// use nos_yang::contexte::EmpreinteSchema;
    /// assert_eq!(EmpreinteSchema::depuis_octets([7; 32]).octets(), [7; 32]);
    /// ```
    pub fn octets(&self) -> [u8; 32] {
        self.0
    }
}

impl fmt::Display for EmpreinteSchema {
    /// 64 caractères hexadécimaux **minuscules**.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for o in self.0 {
            write!(f, "{o:02x}")?;
        }
        Ok(())
    }
}

/// Identité stockable d'un nœud de schéma : son **rang** dans l'ordre canonique du schéma.
///
/// `Copy`, `Eq`, `Hash`, `Ord`, `'static`. Le rang est la position (à partir de 0) du nœud dans le
/// parcours en profondeur, préfixe, des modules **implémentés** : modules triés par (nom,
/// révision) ; pour chaque module, ses nœuds de premier niveau (données, `Choix` et `Cas`
/// compris, puis `rpc`, puis `notification`, chacun dans l'ordre de définition) ; sous chaque
/// nœud, `NoeudSchema::enfants` dans son ordre. Cet ordre ne dépend ni de l'ordre de chargement ni
/// du processus.
///
/// # Validité
///
/// - Deux contextes de **même empreinte** ([`ContexteYang::empreinte`]) ont les mêmes rangs : un
///   identifiant produit par l'un désigne le **même nœud** dans l'autre
///   ([`ContexteYang::noeud_par_id`] le rend). Cela suppose que les modules de même (nom,
///   révision) ont le même texte, hypothèse de l'empreinte.
/// - Un identifiant dont le rang n'existe pas dans le contexte (contexte d'empreinte différente,
///   plus petit) donne `None`. Pour deux contextes d'empreintes différentes, le résultat
///   n'est pas garanti : M2 compare les empreintes avant d'utiliser un identifiant
///   (`SchemaDifferent`).
/// - Le rang n'est pas un format de stockage : M3 écrit des chemins de schéma, jamais des rangs.
///
/// L'ordre `Ord` est celui des rangs.
///
/// ```
/// use std::collections::BTreeSet;
/// use nos_yang::contexte::IdNoeudSchema;
/// let mut ensemble: BTreeSet<IdNoeudSchema> = BTreeSet::new();
/// ensemble.insert(IdNoeudSchema::nouveau(3));
/// assert_eq!(ensemble.iter().next().map(IdNoeudSchema::rang), Some(3));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IdNoeudSchema {
    rang: u32,
}

impl IdNoeudSchema {
    /// Construit un identifiant à partir d'un rang (réservé à l'implémentation de la crate).
    #[doc(hidden)]
    pub fn nouveau(rang: u32) -> IdNoeudSchema {
        IdNoeudSchema { rang }
    }

    /// Rang du nœud dans l'ordre canonique du schéma.
    ///
    /// ```
    /// use nos_yang::contexte::IdNoeudSchema;
    /// assert_eq!(IdNoeudSchema::nouveau(7).rang(), 7);
    /// ```
    pub fn rang(&self) -> u32 {
        self.rang
    }
}

/// Identité YANG (`identity`), désignée par le module qui la définit et son nom.
///
/// L'ordre `Ord` est celui du module puis du nom. `Display` donne `module:nom`.
///
/// ```
/// use nos_yang::contexte::Identite;
/// let i = Identite::nouvelle("ex-types", "ethernet");
/// assert_eq!(i.to_string(), "ex-types:ethernet");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Identite {
    /// Nom du module qui définit l'identité (sous-module compris : le module parent).
    pub module: String,
    /// Nom de l'identité.
    pub nom: String,
}

impl Identite {
    /// Construit une identité.
    ///
    /// ```
    /// use nos_yang::contexte::Identite;
    /// let i = Identite::nouvelle("m", "n");
    /// assert_eq!((i.module.as_str(), i.nom.as_str()), ("m", "n"));
    /// ```
    pub fn nouvelle(module: &str, nom: &str) -> Identite {
        Identite {
            module: module.to_owned(),
            nom: nom.to_owned(),
        }
    }
}

impl fmt::Display for Identite {
    /// `module:nom`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.module, self.nom)
    }
}

/// Description d'un module du contexte compilé.
///
/// Toutes les listes sont **triées** (ordre d'octets) et sans doublon.
///
/// ```
/// use nos_yang::contexte::ContexteYang;
/// # fn exemple(ctx: &ContexteYang) {
/// for m in ctx.modules() {
///     println!("{} {:?} implémenté={}", m.nom, m.revision, m.implemente);
/// }
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InfoModule {
    /// Nom du module.
    pub nom: String,
    /// Révision la plus récente déclarée par le module (`AAAA-MM-JJ`), `None` sans énoncé `revision`.
    pub revision: Option<String>,
    /// Espace de noms XML.
    pub espace_de_noms: String,
    /// Préfixe déclaré par le module.
    pub prefixe: String,
    /// Version du langage YANG.
    pub version: VersionYang,
    /// `true` si le module est implémenté (ses données existent), `false` s'il est seulement
    /// importé (RFC 7950 §5.6.5).
    pub implemente: bool,
    /// Fonctionnalités actives. Toujours vide pour un module non implémenté.
    pub fonctionnalites_actives: Vec<String>,
    /// Noms des modules **de déviation** appliqués à ce module. Vide pour un module non implémenté.
    pub deviations: Vec<String>,
    /// Sous-modules inclus : `(nom, révision)`.
    pub sous_modules: Vec<(String, Option<String>)>,
}

/// Construit un [`ContexteYang`].
///
/// Le constructeur se consomme à chaque appel (style « builder » par valeur). Voir la
/// documentation du module pour les règles de résolution et de rendu des erreurs.
///
/// ```no_run
/// use std::path::Path;
/// use nos_yang::contexte::ConstructeurContexte;
/// # fn main() -> Result<(), nos_yang::erreurs::ErreurYang> {
/// let ctx = ConstructeurContexte::nouveau()
///     .chemin_recherche(Path::new("/modeles"))
///     .charger_module("ex-reseau", None)?
///     .activer_fonctionnalites("ex-option", &["chiffrement"])
///     .compiler()?;
/// assert!(ctx.module("ex-reseau").is_some());
/// # Ok(()) }
/// ```
#[derive(Debug, Default)]
pub struct ConstructeurContexte {
    _prive: (),
}

impl ConstructeurContexte {
    /// Constructeur vide : aucun module, aucun chemin de recherche.
    ///
    /// ```no_run
    /// use nos_yang::contexte::ConstructeurContexte;
    /// let _c = ConstructeurContexte::nouveau();
    /// ```
    pub fn nouveau() -> ConstructeurContexte {
        unimplemented!()
    }

    /// Ajoute un répertoire de recherche (après les précédents). Ne lit rien.
    ///
    /// Le chemin est conservé tel quel ; s'il n'existe pas ou n'est pas lisible,
    /// `ErreurYang::Io { chemin }` (avec ce chemin exact) est rendue au plus tard par `compiler()`.
    ///
    /// ```no_run
    /// use std::path::Path;
    /// use nos_yang::contexte::ConstructeurContexte;
    /// let _c = ConstructeurContexte::nouveau().chemin_recherche(Path::new("/modeles"));
    /// ```
    pub fn chemin_recherche(self, _chemin: &Path) -> ConstructeurContexte {
        unimplemented!()
    }

    /// Ajoute et **implémente** un module donné par son texte.
    ///
    /// Le nom et la révision viennent du texte. Un texte vide ou qui n'est pas du YANG/YIN rend
    /// `Syntaxe` (jamais de panique), avec `ligne` selon la règle du module ; un texte YIN avec
    /// `<!DOCTYPE` rend `Syntaxe`. Taille maximale du texte : 16 Mio (`16 * 1024 * 1024` octets),
    /// au-delà `Syntaxe`. Le texte est refusé s'il
    /// contient un caractère interdit en XML 1.0 (dont NUL) : `Syntaxe`.
    ///
    /// ```no_run
    /// use nos_yang::contexte::{ConstructeurContexte, FormatSource};
    /// # fn main() -> Result<(), nos_yang::erreurs::ErreurYang> {
    /// let texte = "module ex-court { namespace \"urn:ex:court\"; prefix c; }";
    /// let _c = ConstructeurContexte::nouveau().ajouter_module_texte(texte, FormatSource::Yang)?;
    /// # Ok(()) }
    /// ```
    pub fn ajouter_module_texte(
        self,
        _texte: &str,
        _format: FormatSource,
    ) -> Result<ConstructeurContexte, ErreurYang> {
        unimplemented!()
    }

    /// Ajoute et **implémente** un module lu dans un fichier.
    ///
    /// Le format vient de l'extension : `.yang` ou `.yin` (casse indifférente). Fichier illisible :
    /// `Io { chemin }` (le chemin donné). Autre extension : `Syntaxe` (module = nom du fichier sans
    /// extension). Contenu non UTF-8 : `Syntaxe`.
    ///
    /// ```no_run
    /// use std::path::Path;
    /// use nos_yang::contexte::ConstructeurContexte;
    /// # fn main() -> Result<(), nos_yang::erreurs::ErreurYang> {
    /// let _c = ConstructeurContexte::nouveau()
    ///     .ajouter_fichier(Path::new("/modeles/ex-types@2024-01-10.yang"))?;
    /// # Ok(()) }
    /// ```
    pub fn ajouter_fichier(self, _chemin: &Path) -> Result<ConstructeurContexte, ErreurYang> {
        unimplemented!()
    }

    /// Charge et **implémente** un module depuis les chemins de recherche.
    ///
    /// `revision: Some(r)` exige exactement `r`. `None` prend la révision la plus récente
    /// disponible. Module absent des chemins : `ModuleIntrouvable { nom, revision }` (rendu par cet
    /// appel). Ses `import` sont résolus comme décrit dans la documentation du module.
    ///
    /// ```no_run
    /// use nos_yang::contexte::ConstructeurContexte;
    /// # fn main() -> Result<(), nos_yang::erreurs::ErreurYang> {
    /// let _c = ConstructeurContexte::nouveau()
    ///     .chemin_recherche(std::path::Path::new("/modeles"))
    ///     .charger_module("ex-types", Some("2024-01-10"))?;
    /// # Ok(()) }
    /// ```
    pub fn charger_module(
        self,
        _nom: &str,
        _revision: Option<&str>,
    ) -> Result<ConstructeurContexte, ErreurYang> {
        unimplemented!()
    }

    /// Demande l'activation de fonctionnalités d'un module (cumulatif, sans doublon).
    ///
    /// Une liste vide ne fait rien. Rien n'est vérifié ici : à `compiler()`, un nom absent du module
    /// rend `FonctionnaliteInconnue { module, nom }` ; un module absent du contexte rend
    /// `ModuleIntrouvable { nom: module, revision: None }` ; un module non implémenté rend
    /// `Compilation`. Sans appel, **aucune** fonctionnalité n'est active (RFC 7950 §7.20.1).
    ///
    /// ```no_run
    /// use nos_yang::contexte::ConstructeurContexte;
    /// let _c = ConstructeurContexte::nouveau().activer_fonctionnalites("ex-option", &["chiffrement"]);
    /// ```
    pub fn activer_fonctionnalites(
        self,
        _module: &str,
        _fonctionnalites: &[&str],
    ) -> ConstructeurContexte {
        unimplemented!()
    }

    /// Demande l'activation de **toutes** les fonctionnalités du module (l'emporte sur
    /// `activer_fonctionnalites`).
    ///
    /// ```no_run
    /// use nos_yang::contexte::ConstructeurContexte;
    /// let _c = ConstructeurContexte::nouveau().toutes_fonctionnalites("ex-option");
    /// ```
    pub fn toutes_fonctionnalites(self, _module: &str) -> ConstructeurContexte {
        unimplemented!()
    }

    /// Compile l'ensemble et rend le contexte immuable.
    ///
    /// Erreurs possibles : toutes celles de [`ErreurYang`] qui concernent les modules. Les modules
    /// sont traités dans l'ordre d'ajout ; la première erreur est rendue. Deux révisions
    /// implémentées d'un même module : `RevisionEnConflit` (RFC 7950 §5.6.5). Une déviation dont la
    /// cible n'existe pas, ou qui rendrait le modèle invalide : `Compilation` (RFC 7950 §7.20.3).
    ///
    /// ```no_run
    /// use nos_yang::contexte::ConstructeurContexte;
    /// # fn main() -> Result<(), nos_yang::erreurs::ErreurYang> {
    /// let ctx = ConstructeurContexte::nouveau()
    ///     .chemin_recherche(std::path::Path::new("/modeles"))
    ///     .charger_module("ex-reseau", None)?
    ///     .compiler()?;
    /// assert!(ctx.module("ex-reseau").is_some());
    /// # Ok(()) }
    /// ```
    pub fn compiler(self) -> Result<ContexteYang, ErreurYang> {
        unimplemented!()
    }
}

/// Contexte YANG compilé : immuable, `Send + Sync`, partagé par `Arc<ContexteYang>`.
///
/// Toutes les méthodes sont déterministes : mêmes modules, mêmes résultats, dans le même ordre.
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_yang::contexte::ConstructeurContexte;
/// # fn main() -> Result<(), nos_yang::erreurs::ErreurYang> {
/// let ctx = Arc::new(ConstructeurContexte::nouveau().charger_module("ex-reseau", None)?.compiler()?);
/// let ctx2 = Arc::clone(&ctx);
/// std::thread::spawn(move || ctx2.modules().len());
/// # Ok(()) }
/// ```
#[derive(Debug)]
pub struct ContexteYang {
    _prive: (),
}

impl ContexteYang {
    /// Tous les modules listés, triés par nom puis révision (absente avant les autres).
    ///
    /// ```no_run
    /// # fn exemple(ctx: &nos_yang::contexte::ContexteYang) {
    /// let noms: Vec<String> = ctx.modules().into_iter().map(|m| m.nom).collect();
    /// # let _ = noms; }
    /// ```
    pub fn modules(&self) -> Vec<InfoModule> {
        unimplemented!()
    }

    /// Les mêmes modules que [`ContexteYang::modules`], **par référence** (aucune copie), pour
    /// l'usage répété par élément. Temps constant.
    ///
    /// ```no_run
    /// # fn exemple(ctx: &nos_yang::contexte::ContexteYang) {
    /// let n = ctx.modules_ref().len();
    /// # let _ = n; }
    /// ```
    pub fn modules_ref(&self) -> &[InfoModule] {
        unimplemented!()
    }

    /// Comme [`ContexteYang::module`], par référence ; temps constant ou logarithmique.
    ///
    /// ```no_run
    /// # fn exemple(ctx: &nos_yang::contexte::ContexteYang) {
    /// let _m = ctx.module_ref("ex-reseau");
    /// # }
    /// ```
    pub fn module_ref(&self, _nom: &str) -> Option<&InfoModule> {
        unimplemented!()
    }

    /// Le module de ce nom : sa révision **implémentée** si elle existe, sinon la plus récente.
    ///
    /// ```no_run
    /// # fn exemple(ctx: &nos_yang::contexte::ContexteYang) {
    /// let _m = ctx.module("ex-reseau");
    /// # }
    /// ```
    pub fn module(&self, _nom: &str) -> Option<InfoModule> {
        unimplemented!()
    }

    /// Le module d'un espace de noms XML (même règle de choix que [`ContexteYang::module`]).
    ///
    /// ```no_run
    /// # fn exemple(ctx: &nos_yang::contexte::ContexteYang) {
    /// let _m = ctx.module_par_espace_de_noms("urn:ex:reseau");
    /// # }
    /// ```
    pub fn module_par_espace_de_noms(&self, _espace_de_noms: &str) -> Option<InfoModule> {
        unimplemented!()
    }

    /// Nœud désigné par un chemin de schéma texte.
    ///
    /// # Format du chemin
    ///
    /// `/module:noeud/noeud/autre-module:noeud`.
    ///
    /// - Il commence par `/`. Chaque pas est un identifiant YANG (`[A-Za-z_][A-Za-z0-9_.-]*`),
    ///   éventuellement précédé de `module:` (nom du **module**, jamais le préfixe).
    /// - Le premier pas porte **toujours** le nom du module. Un pas suivant ne le porte que si le
    ///   module change par rapport au pas précédent ; un préfixe redondant (égal au module du pas
    ///   précédent) est toléré en entrée, jamais produit par `chemin_schema`.
    /// - `choice` et `case` n'apparaissent jamais dans le chemin (on passe de `interface` à `vlan`
    ///   sans nommer le choix). `input` et `output` d'un `rpc` ou d'une `action` sont de vrais pas.
    /// - Sont refusés (`CheminSchemaInvalide`, avec une raison) : chaîne vide, `/` seul, chemin
    ///   relatif, pas vide (`//`, `/` final), premier pas sans module, identifiant mal formé,
    ///   espace, prédicat (`[`), `*`, `.`, `..`.
    ///
    /// Un chemin bien formé qui ne désigne rien (module inconnu, nœud absent ou supprimé par une
    /// déviation, nœud d'une fonctionnalité inactive, préfixe manquant après un changement de
    /// module) rend `NoeudIntrouvable { chemin }`.
    ///
    /// Complexité : temps constant ou logarithmique (index construit à la compilation).
    ///
    /// ```no_run
    /// # fn main() -> Result<(), nos_yang::erreurs::ErreurYang> {
    /// # let ctx = nos_yang::contexte::ConstructeurContexte::nouveau().compiler()?;
    /// let mtu = ctx.noeud("/ex-reseau:reseau/interface/mtu")?;
    /// let cout = ctx.noeud("/ex-reseau:reseau/interface/ex-augment:cout")?;
    /// # let _ = (mtu, cout); Ok(()) }
    /// ```
    pub fn noeud(&self, _chemin_schema: &str) -> Result<NoeudSchema<'_>, ErreurYang> {
        unimplemented!()
    }

    /// Nœud d'un identifiant (voir [`IdNoeudSchema`] pour la validité). Un identifiant produit par un
    /// contexte de **même empreinte** rend le même nœud ; un rang inexistant rend `None`. Temps
    /// constant.
    ///
    /// ```no_run
    /// # fn main() -> Result<(), nos_yang::erreurs::ErreurYang> {
    /// # let ctx = nos_yang::contexte::ConstructeurContexte::nouveau().compiler()?;
    /// let n = ctx.noeud("/ex-reseau:reseau")?;
    /// assert_eq!(ctx.noeud_par_id(n.id()), Some(n));
    /// # Ok(()) }
    /// ```
    pub fn noeud_par_id(&self, _id: IdNoeudSchema) -> Option<NoeudSchema<'_>> {
        unimplemented!()
    }

    /// Nœuds de données de premier niveau des modules **implémentés**.
    ///
    /// Ni `rpc` ni `notification`. Un `choice` de premier niveau est traversé : ses nœuds de
    /// données sont des racines, jamais le `choice` ni ses `case`. Tri : nom de module, puis ordre
    /// de définition dans le schéma compilé.
    ///
    /// ```no_run
    /// # fn exemple(ctx: &nos_yang::contexte::ContexteYang) {
    /// for r in ctx.racines() { println!("{}", r.chemin_schema()); }
    /// # }
    /// ```
    pub fn racines(&self) -> Vec<NoeudSchema<'_>> {
        unimplemented!()
    }

    /// L'identité `module:nom` (nom du module qui la définit), ou `None` si elle n'existe pas.
    ///
    /// ```no_run
    /// # fn exemple(ctx: &nos_yang::contexte::ContexteYang) {
    /// let _i = ctx.identite("ex-types", "ethernet");
    /// # }
    /// ```
    pub fn identite(&self, _module: &str, _nom: &str) -> Option<Identite> {
        unimplemented!()
    }

    /// Identités dérivées de `base`, directement ou non : fermeture transitive, triée (ordre de
    /// [`Identite`]), sans doublon, **sans la base elle-même**. Vide pour une identité inconnue.
    ///
    /// ```no_run
    /// # fn exemple(ctx: &nos_yang::contexte::ContexteYang) {
    /// use nos_yang::contexte::Identite;
    /// let derivees = ctx.identites_derivees(&Identite::nouvelle("ex-types", "type-interface"));
    /// # let _ = derivees; }
    /// ```
    pub fn identites_derivees(&self, _base: &Identite) -> Vec<Identite> {
        unimplemented!()
    }

    /// Empreinte du jeu de modules (voir [`EmpreinteSchema`] pour le calcul). Calculée à la
    /// compilation ; temps constant.
    ///
    /// Invariant exact : `ctx.bibliotheque().empreinte() == ctx.empreinte()` (toujours). Les modules
    /// internes de libyang qui sont importés sont listés, donc comptés ; leur révision dépend de la
    /// version de libyang embarquée, qui est donc figée avec la version de `yang3`.
    ///
    /// ```no_run
    /// # fn exemple(ctx: &nos_yang::contexte::ContexteYang) {
    /// println!("{}", ctx.empreinte());
    /// # }
    /// ```
    pub fn empreinte(&self) -> EmpreinteSchema {
        unimplemented!()
    }
}

// ---------------------------------------------------------------------------------------------
// Aides partagées avec `bibliotheque.rs` (WP111). Celles qui restent `doc(hidden)`
// (`ModuleEmpreinte`, `calculer_empreinte`, `ajouter_import_texte`, `IdNoeudSchema::nouveau`) sont
// `pub` et non `pub(crate)` pour éviter les avertissements `dead_code` du squelette sans
// `#[allow]` ; WP110 les restreint à `pub(crate)` une fois utilisées. `analyser_module` et ses
// types sont, eux, des API publiques documentées (consommateurs M6).
// ---------------------------------------------------------------------------------------------

/// Une ligne du calcul d'empreinte (réservé à l'implémentation de la crate).
#[doc(hidden)]
#[derive(Debug, Clone, Copy)]
pub struct ModuleEmpreinte<'a> {
    /// Nom du module.
    pub nom: &'a str,
    /// Révision, si connue.
    pub revision: Option<&'a str>,
    /// `true` si implémenté.
    pub implemente: bool,
    /// Fonctionnalités actives (ordre quelconque).
    pub fonctionnalites: &'a [String],
    /// Modules de déviation (ordre quelconque).
    pub deviations: &'a [String],
}

/// Calcule l'empreinte de modules dans un ordre quelconque. **Précondition** : les noms,
/// révisions, fonctionnalités et déviations sont déjà validés (identifiants YANG, révision
/// `AAAA-MM-JJ`, aucun espace ni saut de ligne) ; `Some("")` est normalisé en `None` **avant** (par
/// les constructeurs de `JeuDeModules` et par `ContexteYang`). La fonction ne valide rien. Calcul : trie une copie, construit le texte
/// décrit sur [`EmpreinteSchema`] puis le hache en SHA-256. Partagé par
/// [`ContexteYang::empreinte`] et `JeuDeModules::empreinte` pour garantir l'égalité des deux.
///
/// ```no_run
/// use nos_yang::contexte::{calculer_empreinte, ModuleEmpreinte};
/// let m = ModuleEmpreinte { nom: "ex", revision: Some("2024-01-01"), implemente: true,
///                           fonctionnalites: &[], deviations: &[] };
/// let _e = calculer_empreinte(&[m]);
/// ```
#[doc(hidden)]
pub fn calculer_empreinte(_modules: &[ModuleEmpreinte<'_>]) -> EmpreinteSchema {
    unimplemented!()
}

/// Nature d'une dépendance d'un module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenreDependance {
    /// Énoncé `import`.
    Import,
    /// Énoncé `include`.
    Inclusion,
}

/// Dépendance (`import` ou `include`) lue dans le texte d'un module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DependanceModule {
    /// Nom du module ou sous-module visé.
    pub nom: String,
    /// `revision-date` demandée, si présente.
    pub revision: Option<String>,
    /// Import ou inclusion.
    pub genre: GenreDependance,
}

/// En-tête d'un module lu sans le compiler : API publique pour M6 (téléchargement des dépendances
/// d'un module, WP104 / WP105 / WP120).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnalyseModule {
    /// Nom du module ou du sous-module.
    pub nom: String,
    /// Révision la plus récente déclarée.
    pub revision: Option<String>,
    /// `import` et `include`, dans l'ordre du texte.
    pub dependances: Vec<DependanceModule>,
}

/// Lit le nom, la révision et les dépendances d'un texte YANG ou YIN **sans** le compiler (sans
/// résoudre aucun import). Sert à `depuis_jeu` (fermeture des dépendances), à `RepertoireModules`
/// (vérification de la révision d'un fichier sans révision dans son nom) et à M6
/// (`CacheSchemas::remplir` télécharge, après les entrées d'un jeu, les modules que leurs
/// `import` / `include` désignent hors du jeu : voir [`ConstructeurContexte::depuis_jeu`]).
///
/// Les commentaires et les chaînes sont respectés ; `AnalyseModule::dependances` suit l'ordre du
/// texte, sans doublon exact. Erreurs : `Syntaxe` (dont YIN avec `<!DOCTYPE`). Un sous-module est
/// analysé comme un module (son nom est celui du sous-module).
///
/// ```no_run
/// use nos_yang::contexte::{analyser_module, FormatSource};
/// # fn main() -> Result<(), nos_yang::erreurs::ErreurYang> {
/// let a = analyser_module("module m { namespace \"urn:m\"; prefix m; }", FormatSource::Yang)?;
/// assert_eq!(a.nom, "m");
/// # Ok(()) }
/// ```
pub fn analyser_module(_texte: &str, _format: FormatSource) -> Result<AnalyseModule, ErreurYang> {
    unimplemented!()
}

impl ConstructeurContexte {
    /// Met un module à disposition des `import`/`include` **sans l'implémenter** (réservé à
    /// `depuis_jeu`). Nom et révision viennent du texte. Même erreurs que `ajouter_module_texte`.
    ///
    /// ```no_run
    /// use nos_yang::contexte::{ConstructeurContexte, FormatSource};
    /// # fn main() -> Result<(), nos_yang::erreurs::ErreurYang> {
    /// let _c = ConstructeurContexte::nouveau()
    ///     .ajouter_import_texte("module t { namespace \"urn:t\"; prefix t; }", FormatSource::Yang)?;
    /// # Ok(()) }
    /// ```
    #[doc(hidden)]
    pub fn ajouter_import_texte(
        self,
        _texte: &str,
        _format: FormatSource,
    ) -> Result<ConstructeurContexte, ErreurYang> {
        unimplemented!()
    }
}

/// Ne sert qu'à vérifier à la compilation que le contexte et les nœuds sont partageables entre
/// fils. WP110 conserve cette vérification.
const fn exige_send_sync<T: Send + Sync>() {}
const _: () = exige_send_sync::<ContexteYang>();
const _: () = exige_send_sync::<NoeudSchema<'static>>();
const _: () = exige_send_sync::<JeuDeModules>();
const _: () = exige_send_sync::<InfoModule>();
const _: () = exige_send_sync::<TypeFeuille<'static>>();
const _: () = exige_send_sync::<ValeurCanonique>();
