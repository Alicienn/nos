//! Extensions YANG reconnues par le module M1 (contrat de WP301).
//!
//! Une **extension** (RFC 7950 §6.3.1, §7.19) est un mot-clé ajouté à YANG par un module :
//! `extension servicepoint { argument name; }`. Elle s'utilise toujours avec le préfixe du module
//! qui la définit : `ncs:servicepoint "l3vpn";`.
//!
//! Ce fichier donne trois choses :
//!
//! - les types [`DefinitionExtension`] (ce qu'un module déclare) et [`UsageExtension`] (une
//!   instance écrite sur un nœud) ;
//! - des méthodes ajoutées à [`NoeudSchema`] et à [`ContexteYang`] pour retrouver les instances
//!   d'extension d'un schéma, dont `ncs:servicepoint` ([`NoeudSchema::point_de_service`]) ;
//! - les constantes [`MODULE_TAILF_NCS`] et [`EXTENSION_SERVICEPOINT`].
//!
//! # Ce que M1 fait et ne fait pas
//!
//! M1 **lit** les extensions et vérifie leur forme à `compiler()` (extension définie, argument
//! présent ou absent selon la définition : [`ErreurYang::ExtensionInvalide`](crate::erreurs::ErreurYang::ExtensionInvalide)). Il n'interprète
//! que `servicepoint` ; toute autre extension est seulement listée, sans aucun effet sur le
//! schéma ni sur l'empreinte du contexte.
//!
//! Les règles complètes (ordre, `uses`, `augment`, cas limites) sont dans la proposition de contrat
//! WP301, section 2 ; les invariants `E1` à `E8` y sont numérotés.
//!
//! # Exemple
//!
//! ```no_run
//! use nos_yang::extensions::{EXTENSION_SERVICEPOINT, MODULE_TAILF_NCS};
//! # fn exemple(ctx: &nos_yang::contexte::ContexteYang) {
//! for (point, noeud) in ctx.points_de_service() {
//!     println!("{point} -> {}", noeud.chemin_schema());
//! }
//! let memes = ctx.noeuds_avec_extension(MODULE_TAILF_NCS, EXTENSION_SERVICEPOINT);
//! assert!(memes.len() >= ctx.points_de_service().len());
//! # }
//! ```

use std::collections::{BTreeMap, HashMap, HashSet};
use std::rc::Rc;

use crate::contexte::ContexteYang;
use crate::erreurs::{ErreurYang, RaisonExtension};
use crate::schema::{GenreNoeud, NoeudSchema};

/// Nom du module qui définit `servicepoint` (le **nom du module**, pas son préfixe `ncs`).
pub const MODULE_TAILF_NCS: &str = "tailf-ncs";

/// Nom local de l'extension qui désigne un point de service.
pub const EXTENSION_SERVICEPOINT: &str = "servicepoint";

/// Une extension déclarée par un module (`extension nom { argument arg; }`).
///
/// ```
/// use nos_yang::extensions::DefinitionExtension;
///
/// let d = DefinitionExtension::nouvelle("tailf-ncs", "servicepoint", Some("name"));
/// assert_eq!(d.module(), "tailf-ncs");
/// assert_eq!(d.nom(), "servicepoint");
/// assert_eq!(d.argument(), Some("name"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefinitionExtension {
    /// Module qui déclare l'extension.
    module: String,
    /// Nom local de l'extension.
    nom: String,
    /// Nom de l'argument déclaré, `None` si l'extension n'a pas d'`argument`.
    argument: Option<String>,
}

impl DefinitionExtension {
    /// Construit une définition, sans aucun contrôle (pour les tests et les appelants qui
    /// fabriquent des valeurs à la main).
    ///
    /// ```
    /// use nos_yang::extensions::DefinitionExtension;
    ///
    /// let d = DefinitionExtension::nouvelle("ex", "marque", None);
    /// assert_eq!(d.argument(), None);
    /// ```
    pub fn nouvelle(module: &str, nom: &str, argument: Option<&str>) -> DefinitionExtension {
        DefinitionExtension {
            module: module.to_owned(),
            nom: nom.to_owned(),
            argument: argument.map(str::to_owned),
        }
    }

    /// Nom du module qui déclare l'extension (pour une extension déclarée dans un sous-module :
    /// le module auquel il appartient).
    ///
    /// ```
    /// use nos_yang::extensions::DefinitionExtension;
    ///
    /// assert_eq!(DefinitionExtension::nouvelle("m", "e", None).module(), "m");
    /// ```
    pub fn module(&self) -> &str {
        &self.module
    }

    /// Nom local de l'extension (sans préfixe).
    ///
    /// ```
    /// use nos_yang::extensions::DefinitionExtension;
    ///
    /// assert_eq!(DefinitionExtension::nouvelle("m", "e", None).nom(), "e");
    /// ```
    pub fn nom(&self) -> &str {
        &self.nom
    }

    /// Nom de l'argument déclaré par `argument`, `None` si l'extension n'en a pas.
    ///
    /// ```
    /// use nos_yang::extensions::DefinitionExtension;
    ///
    /// assert_eq!(DefinitionExtension::nouvelle("m", "e", Some("a")).argument(), Some("a"));
    /// ```
    pub fn argument(&self) -> Option<&str> {
        self.argument.as_deref()
    }
}

/// Une instance d'extension écrite dans un modèle, par exemple `ncs:servicepoint "l3vpn";`.
///
/// L'instance est désignée par le module qui **définit** l'extension, jamais par le préfixe écrit
/// dans le texte : deux modèles qui importent `tailf-ncs` sous des préfixes différents donnent la
/// même valeur. L'argument est la chaîne finale (guillemets retirés, morceaux `"a" + "b"`
/// concaténés), sans autre transformation : la chaîne vide et l'UTF-8 sont conservés tels quels.
///
/// ```
/// use nos_yang::extensions::UsageExtension;
///
/// let u = UsageExtension::nouvelle(
///     "tailf-ncs",
///     "servicepoint",
///     "http://tail-f.com/ns/ncs",
///     Some("l3vpn"),
///     Vec::new(),
///     Vec::new(),
/// );
/// assert_eq!(u.module(), "tailf-ncs");
/// assert_eq!(u.argument(), Some("l3vpn"));
/// assert!(u.sous_instructions().is_empty());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageExtension {
    /// Module qui définit l'extension.
    module: String,
    /// Nom local de l'extension.
    nom: String,
    /// Espace de noms du module qui définit l'extension.
    espace_de_noms: String,
    /// Argument de l'instance, `None` si l'instance n'en a pas.
    argument: Option<String>,
    /// Sous-instructions qui sont elles-mêmes des instances d'extension, dans l'ordre du texte.
    sous_instructions: Vec<UsageExtension>,
    /// Sous-instructions YANG ordinaires (mot-clé, argument), dans l'ordre du texte.
    instructions_yang: Vec<(String, Option<String>)>,
}

impl UsageExtension {
    /// Construit une instance, sans aucun contrôle (pour les tests et les appelants qui
    /// fabriquent des valeurs à la main).
    ///
    /// ```
    /// use nos_yang::extensions::UsageExtension;
    ///
    /// let u = UsageExtension::nouvelle("m", "e", "urn:m", None, Vec::new(), Vec::new());
    /// assert_eq!(u.nom(), "e");
    /// ```
    pub fn nouvelle(
        module: &str,
        nom: &str,
        espace_de_noms: &str,
        argument: Option<&str>,
        sous_instructions: Vec<UsageExtension>,
        instructions_yang: Vec<(String, Option<String>)>,
    ) -> UsageExtension {
        UsageExtension {
            module: module.to_owned(),
            nom: nom.to_owned(),
            espace_de_noms: espace_de_noms.to_owned(),
            argument: argument.map(str::to_owned),
            sous_instructions,
            instructions_yang,
        }
    }

    /// Nom du module qui **définit** l'extension (jamais le préfixe écrit dans le texte).
    ///
    /// ```
    /// use nos_yang::extensions::UsageExtension;
    ///
    /// let u = UsageExtension::nouvelle("m", "e", "urn:m", None, Vec::new(), Vec::new());
    /// assert_eq!(u.module(), "m");
    /// ```
    pub fn module(&self) -> &str {
        &self.module
    }

    /// Nom local de l'extension (sans préfixe).
    ///
    /// ```
    /// use nos_yang::extensions::UsageExtension;
    ///
    /// let u = UsageExtension::nouvelle("m", "e", "urn:m", None, Vec::new(), Vec::new());
    /// assert_eq!(u.nom(), "e");
    /// ```
    pub fn nom(&self) -> &str {
        &self.nom
    }

    /// Espace de noms du module qui définit l'extension.
    ///
    /// ```
    /// use nos_yang::extensions::UsageExtension;
    ///
    /// let u = UsageExtension::nouvelle("m", "e", "urn:m", None, Vec::new(), Vec::new());
    /// assert_eq!(u.espace_de_noms(), "urn:m");
    /// ```
    pub fn espace_de_noms(&self) -> &str {
        &self.espace_de_noms
    }

    /// Argument de l'instance : `None` si l'extension n'a pas d'argument, `Some("")` pour un
    /// argument vide écrit `""`.
    ///
    /// ```
    /// use nos_yang::extensions::UsageExtension;
    ///
    /// let u = UsageExtension::nouvelle("m", "e", "urn:m", Some(""), Vec::new(), Vec::new());
    /// assert_eq!(u.argument(), Some(""));
    /// ```
    pub fn argument(&self) -> Option<&str> {
        self.argument.as_deref()
    }

    /// Les sous-instructions qui sont elles-mêmes des instances d'extension, dans l'ordre du texte.
    ///
    /// ```
    /// use nos_yang::extensions::UsageExtension;
    ///
    /// let u = UsageExtension::nouvelle("m", "e", "urn:m", None, Vec::new(), Vec::new());
    /// assert!(u.sous_instructions().is_empty());
    /// ```
    pub fn sous_instructions(&self) -> &[UsageExtension] {
        &self.sous_instructions
    }

    /// Les sous-instructions YANG ordinaires (mot-clé, argument), dans l'ordre du texte. Seul le
    /// premier niveau est rendu : les enfants de ces instructions ne le sont pas.
    ///
    /// ```
    /// use nos_yang::extensions::UsageExtension;
    ///
    /// let u = UsageExtension::nouvelle(
    ///     "m",
    ///     "e",
    ///     "urn:m",
    ///     None,
    ///     Vec::new(),
    ///     vec![("description".to_owned(), Some("texte".to_owned()))],
    /// );
    /// assert_eq!(u.instructions_yang().len(), 1);
    /// ```
    pub fn instructions_yang(&self) -> &[(String, Option<String>)] {
        &self.instructions_yang
    }
}

impl<'c> NoeudSchema<'c> {
    /// Toutes les instances d'extension portées par le nœud, après expansion de `uses` et
    /// d'`augment`. Jamais d'erreur : liste vide si le nœud n'en porte aucune.
    ///
    /// Ordre : d'abord les instances écrites sur le nœud lui-même (ordre du texte), puis celles
    /// venues d'un `uses` (écrites sous `uses` ou sous un `refine`), puis celles venues d'un
    /// `augment` qui cible le nœud (dans l'ordre de [`ContexteYang::modules`]). Voir la section 2
    /// de la proposition WP301.
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NoeudSchema<'_>) {
    /// for e in n.extensions() {
    ///     println!("{}:{} = {:?}", e.module(), e.nom(), e.argument());
    /// }
    /// # }
    /// ```
    pub fn extensions(&self) -> Vec<UsageExtension> {
        self.extensions_donnees().to_vec()
    }

    /// La première instance de [`NoeudSchema::extensions`] dont le module qui définit l'extension
    /// est `module` et dont le nom local est `nom`. `None` si aucune.
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NoeudSchema<'_>) {
    /// let e = n.extension("tailf-ncs", "servicepoint");
    /// assert!(e.is_none() || e.is_some_and(|u| u.argument().is_some()));
    /// # }
    /// ```
    pub fn extension(&self, module: &str, nom: &str) -> Option<UsageExtension> {
        self.extensions_donnees()
            .iter()
            .find(|u| u.module == module && u.nom == nom)
            .cloned()
    }

    /// L'argument de `ncs:servicepoint` (module `tailf-ncs`, extension `servicepoint`) quand le
    /// nœud est une `list` ou un `container` qui la porte ; `None` sinon (autre genre de nœud,
    /// extension absente, argument absent). Si le nœud porte plusieurs `servicepoint`, c'est la
    /// première de [`NoeudSchema::extensions`].
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NoeudSchema<'_>) {
    /// if let Some(point) = n.point_de_service() {
    ///     println!("point de service : {point}");
    /// }
    /// # }
    /// ```
    pub fn point_de_service(&self) -> Option<String> {
        if !matches!(
            self.genre(),
            GenreNoeud::Liste | GenreNoeud::Conteneur { .. }
        ) {
            return None;
        }
        self.extension(MODULE_TAILF_NCS, EXTENSION_SERVICEPOINT)
            .and_then(|u| u.argument().map(str::to_owned))
    }
}

impl ContexteYang {
    /// Tous les nœuds du schéma qui portent l'extension (`module` = module qui la définit, `nom` =
    /// nom local), **dans l'ordre croissant de [`IdNoeudSchema::rang`](crate::contexte::IdNoeudSchema::rang)**
    /// (ordre du document, déterministe). Vide si aucun nœud ne la porte, ou si le module est
    /// inconnu (jamais d'erreur).
    ///
    /// ```no_run
    /// # fn exemple(ctx: &nos_yang::contexte::ContexteYang) {
    /// let noeuds = ctx.noeuds_avec_extension("tailf-ncs", "servicepoint");
    /// assert!(noeuds.windows(2).all(|p| p[0].id().rang() < p[1].id().rang()));
    /// # }
    /// ```
    pub fn noeuds_avec_extension(&self, module: &str, nom: &str) -> Vec<NoeudSchema<'_>> {
        self.schema()
            .noeuds_avec_extension(module, nom)
            .iter()
            .map(|&i| NoeudSchema::nouveau(self, i))
            .collect()
    }

    /// Les points de service du schéma : couples (argument de `ncs:servicepoint`, nœud), dans
    /// l'ordre de [`ContexteYang::noeuds_avec_extension`]. Deux nœuds qui portent le même point
    /// sont tous deux rendus (ce n'est pas une erreur de M1).
    ///
    /// ```no_run
    /// # fn exemple(ctx: &nos_yang::contexte::ContexteYang) {
    /// let noms: Vec<String> = ctx.points_de_service().into_iter().map(|(p, _)| p).collect();
    /// println!("{noms:?}");
    /// # }
    /// ```
    pub fn points_de_service(&self) -> Vec<(String, NoeudSchema<'_>)> {
        self.noeuds_avec_extension(MODULE_TAILF_NCS, EXTENSION_SERVICEPOINT)
            .into_iter()
            .filter_map(|n| n.point_de_service().map(|p| (p, n)))
            .collect()
    }

    /// Les extensions déclarées par un module (`extension` de son texte, puis de ses
    /// sous-modules dans l'ordre des `include`), dans l'ordre du texte. Vide si le module n'existe
    /// pas (jamais d'erreur). Le module est choisi comme par [`ContexteYang::module`].
    ///
    /// ```no_run
    /// # fn exemple(ctx: &nos_yang::contexte::ContexteYang) {
    /// for d in ctx.definitions_extensions("tailf-ncs") {
    ///     println!("{} (argument : {:?})", d.nom(), d.argument());
    /// }
    /// # }
    /// ```
    pub fn definitions_extensions(&self, module: &str) -> Vec<DefinitionExtension> {
        match self.module_ref(module) {
            Some(info) => self
                .schema()
                .definitions(&info.nom, info.revision.as_deref())
                .to_vec(),
            None => Vec::new(),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Copie de l'arbre parsé (remplie par `liaison.rs`) et calcul des instances de chaque nœud
// ---------------------------------------------------------------------------------------------
//
// Cette partie est du code sûr : `liaison.rs` copie, pendant `compiler()`, ce qu'il lit dans
// l'arbre parsé de libyang (instances d'extension, `uses`, `refine`, `augment`, groupements,
// `import`, définitions d'`extension`), puis tout le calcul se fait ici, sur des données Rust.
// Les clés `usize` ne sont que des identités de structures libyang, jamais déréférencées.

/// Une instruction copiée : instance d'extension, ou sous-instruction (générique) d'une instance.
#[derive(Debug, Clone, Default)]
pub(crate) struct InstructionBrute {
    /// Mot-clé tel qu'écrit (`préfixe:nom` pour une instance d'extension).
    pub mot: String,
    /// Argument, `None` s'il n'y en a pas.
    pub argument: Option<String>,
    /// Clé du module (ou sous-module) dans le texte duquel l'instruction est écrite.
    pub module: usize,
    /// Sous-instructions, dans l'ordre du texte.
    pub enfants: Vec<InstructionBrute>,
}

/// Les énoncés de l'arbre parsé dont le calcul a besoin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GenreBrut {
    /// `grouping`.
    Grouping,
    /// `uses`.
    Uses,
    /// `augment`.
    Augment,
    /// Tout autre énoncé (conteneur, liste, `choice`, entrée, sortie...).
    Autre,
}

/// Un énoncé de l'arbre parsé : nom, parent, instances d'extension qu'il porte.
#[derive(Debug, Clone)]
pub(crate) struct NoeudBrut {
    /// Genre.
    pub genre: GenreBrut,
    /// Nom ; pour un `uses`, le nom du groupement ; pour un `augment`, la cible.
    pub nom: String,
    /// Énoncé parent (clé), `None` au premier niveau d'un module.
    pub parent: Option<usize>,
    /// Clé du module (ou sous-module) où l'énoncé est écrit.
    pub module: usize,
    /// Groupements déclarés directement sous l'énoncé.
    pub groupings: Vec<usize>,
    /// Instances d'extension écrites sur l'énoncé.
    pub exts: Vec<InstructionBrute>,
    /// Pour un `uses` : `(cible, instances)` de chaque `refine`.
    pub refines: Vec<(String, Vec<InstructionBrute>)>,
}

/// Un module ou un sous-module parsé.
#[derive(Debug, Clone, Default)]
pub(crate) struct ModuleBrut {
    /// Nom du module ou du sous-module.
    pub nom: String,
    /// Préfixe propre (pour un sous-module : celui de `belongs-to`).
    pub prefixe: String,
    /// Espace de noms du module (celui du module principal pour un sous-module).
    pub espace_de_noms: String,
    /// Clé du module principal (la sienne pour un module).
    pub principal: usize,
    /// `(préfixe, clé du module principal importé)`.
    pub imports: Vec<(String, usize)>,
    /// Sous-modules inclus (clés), dans l'ordre des `include`.
    pub inclus: Vec<usize>,
    /// `(nom, nom de l'argument)` de chaque `extension` déclarée, dans l'ordre du texte.
    pub extensions: Vec<(String, Option<String>)>,
    /// Groupements de premier niveau.
    pub groupings: Vec<usize>,
}

/// Arbre parsé copié : tous les modules chargés et leurs énoncés.
#[derive(Debug, Default)]
pub(crate) struct ArbreBrut {
    modules: HashMap<usize, ModuleBrut>,
    noeuds: HashMap<usize, NoeudBrut>,
    /// Énoncés `augment`, dans l'ordre de copie.
    augments: Vec<usize>,
    /// Énoncés `uses`, dans l'ordre de copie.
    uses: Vec<usize>,
    /// Groupement (clé) vers les `uses` qui le désignent.
    uses_de: HashMap<usize, Vec<usize>>,
}

/// Un nœud de la chaîne compilée, de la racine au nœud courant.
#[derive(Debug, Clone)]
pub(crate) struct CadreCompile {
    /// Clé de l'énoncé parsé du nœud compilé (0 : aucun).
    pub cle: usize,
    /// Nom du nœud compilé.
    pub nom: String,
    /// Nœud implicite (`case` abrégé) : invisible dans une cible de `refine`.
    pub implicite: bool,
}

/// Une instance venue d'un `augment`, vue côté schéma compilé.
#[derive(Debug, Clone)]
pub(crate) struct ExtensionCompilee {
    /// Module dans le texte duquel l'`augment` est écrit.
    pub module_ecriture: String,
    /// Module qui définit l'extension.
    pub module: String,
    /// Nom local de l'extension.
    pub nom: String,
    /// Espace de noms du module qui définit l'extension.
    pub espace_de_noms: String,
    /// Argument.
    pub argument: Option<String>,
}

/// Profondeur maximale suivie dans les chaînes de `uses` et les instances imbriquées.
const PROFONDEUR_EXT: usize = 64;

/// Dernier pas d'un identifiant de nœud de schéma, sans préfixe : `/a:b/c:d` donne `d`.
fn dernier_pas(cible: &str) -> &str {
    let pas = cible.rsplit('/').next().unwrap_or(cible);
    pas.rsplit(':').next().unwrap_or(pas)
}

impl ArbreBrut {
    /// Ajoute un module ou un sous-module.
    pub(crate) fn ajouter_module(&mut self, cle: usize, module: ModuleBrut) {
        self.modules.insert(cle, module);
    }

    /// Ajoute un énoncé.
    pub(crate) fn ajouter_noeud(&mut self, cle: usize, noeud: NoeudBrut) {
        match noeud.genre {
            GenreBrut::Augment => self.augments.push(cle),
            GenreBrut::Uses => self.uses.push(cle),
            GenreBrut::Grouping | GenreBrut::Autre => {}
        }
        self.noeuds.insert(cle, noeud);
    }

    /// Termine la copie : relie chaque `uses` à son groupement.
    pub(crate) fn finir(&mut self) {
        let mut liens: Vec<(usize, usize)> = Vec::new();
        for &u in &self.uses {
            if let Some(g) = self.grouping_de(u) {
                liens.push((g, u));
            }
        }
        for (g, u) in liens {
            self.uses_de.entry(g).or_default().push(u);
        }
    }

    /// Le module principal et ses sous-modules (en profondeur, dans l'ordre des `include`).
    fn famille(&self, cle: usize) -> Vec<usize> {
        let Some(m) = self.modules.get(&cle) else {
            return Vec::new();
        };
        let mut pile = vec![m.principal];
        let mut vus: Vec<usize> = Vec::new();
        while let Some(k) = pile.pop() {
            if vus.contains(&k) || vus.len() > 4096 {
                continue;
            }
            vus.push(k);
            if let Some(mk) = self.modules.get(&k) {
                for &i in mk.inclus.iter().rev() {
                    pile.push(i);
                }
            }
        }
        vus
    }

    /// Le groupement que désigne le `uses` `u`.
    fn grouping_de(&self, u: usize) -> Option<usize> {
        let nu = self.noeuds.get(&u)?;
        let m = self.modules.get(&nu.module)?;
        let (autre_module, local) = match nu.nom.split_once(':') {
            Some((p, l)) if p != m.prefixe => {
                let cible = m.imports.iter().find(|(x, _)| x == p)?.1;
                (Some(cible), l)
            }
            Some((_, l)) => (None, l),
            None => (None, nu.nom.as_str()),
        };
        let cherche = |liste: &[usize]| {
            liste
                .iter()
                .copied()
                .find(|g| self.noeuds.get(g).is_some_and(|n| n.nom == local))
        };
        let au_premier_niveau = |cle: usize| {
            self.famille(cle)
                .iter()
                .find_map(|k| self.modules.get(k).and_then(|m| cherche(&m.groupings)))
        };
        if let Some(cible) = autre_module {
            return au_premier_niveau(cible);
        }
        let mut courant = nu.parent;
        let mut garde = 0;
        while let Some(x) = courant {
            garde += 1;
            if garde > 4096 {
                break;
            }
            let nx = self.noeuds.get(&x)?;
            if let Some(g) = cherche(&nx.groupings) {
                return Some(g);
            }
            courant = nx.parent;
        }
        au_premier_niveau(nu.module)
    }

    fn est_grouping(&self, cle: usize) -> bool {
        self.noeuds
            .get(&cle)
            .is_some_and(|n| n.genre == GenreBrut::Grouping)
    }

    /// Résout `préfixe:nom` écrit dans le module `module` : clé du module principal qui définit,
    /// et nom local. `None` si le préfixe ne mène à rien.
    fn resoudre(&self, module: usize, ecrit: &str) -> Option<(usize, String)> {
        let (p, l) = ecrit.split_once(':')?;
        let m = self.modules.get(&module)?;
        let cible = if p == m.prefixe {
            m.principal
        } else {
            m.imports.iter().find(|(x, _)| x == p)?.1
        };
        Some((cible, l.to_owned()))
    }

    /// Une instance copiée, résolue : module qui définit, nom local, espace de noms, argument et
    /// sous-instructions. `None` si l'extension n'est pas définie (ce qui n'arrive pas pour un
    /// module que libyang a accepté).
    fn usage(&self, e: &InstructionBrute, profondeur: usize) -> Option<UsageExtension> {
        if profondeur > PROFONDEUR_EXT {
            return None;
        }
        let (cible, local) = self.resoudre(e.module, &e.mot)?;
        let defini = self.famille(cible).iter().any(|k| {
            self.modules
                .get(k)
                .is_some_and(|m| m.extensions.iter().any(|(n, _)| *n == local))
        });
        if !defini {
            return None;
        }
        let principal = self.modules.get(&self.modules.get(&cible)?.principal)?;
        let mut sous = Vec::new();
        let mut yang = Vec::new();
        for c in &e.enfants {
            if c.mot.contains(':') {
                if let Some(u) = self.usage(c, profondeur + 1) {
                    sous.push(u);
                }
            } else {
                yang.push((c.mot.clone(), c.argument.clone()));
            }
        }
        Some(UsageExtension {
            module: principal.nom.clone(),
            nom: local,
            espace_de_noms: principal.espace_de_noms.clone(),
            argument: e.argument.clone(),
            sous_instructions: sous,
            instructions_yang: yang,
        })
    }

    /// Les `extension` déclarées par le module de clé `cle` puis par ses sous-modules.
    pub(crate) fn definitions(&self, cle: usize) -> Vec<DefinitionExtension> {
        let Some(principal) = self
            .modules
            .get(&cle)
            .and_then(|m| self.modules.get(&m.principal))
        else {
            return Vec::new();
        };
        let mut sortie = Vec::new();
        for k in self.famille(cle) {
            if let Some(m) = self.modules.get(&k) {
                for (nom, argument) in &m.extensions {
                    sortie.push(DefinitionExtension::nouvelle(
                        &principal.nom,
                        nom,
                        argument.as_deref(),
                    ));
                }
            }
        }
        sortie
    }

    /// La chaîne de `uses` qui a ajouté, au niveau `site`, un nœud de premier niveau du groupement
    /// `g`, du plus proche au plus éloigné. `None` si aucun `uses` n'est retrouvé.
    fn chaine_uses(
        &self,
        g: usize,
        site: Option<&CadreCompile>,
        module_noeud: &str,
        profondeur: usize,
    ) -> Option<Vec<usize>> {
        if profondeur > PROFONDEUR_EXT {
            return None;
        }
        for &u in self.uses_de.get(&g)? {
            let nu = self.noeuds.get(&u)?;
            match nu.parent {
                Some(pp) if self.est_grouping(pp) => {
                    if let Some(reste) = self.chaine_uses(pp, site, module_noeud, profondeur + 1) {
                        let mut v = vec![u];
                        v.extend(reste);
                        return Some(v);
                    }
                }
                _ => {
                    if self.site_correspond(u, site, module_noeud) {
                        return Some(vec![u]);
                    }
                }
            }
        }
        None
    }

    /// Le `uses` `u` est-il écrit à l'endroit `site` (nœud compilé parent, `None` : premier niveau
    /// d'un module) ?
    fn site_correspond(&self, u: usize, site: Option<&CadreCompile>, module_noeud: &str) -> bool {
        let Some(nu) = self.noeuds.get(&u) else {
            return false;
        };
        let nom_module = |cle: usize| {
            self.modules
                .get(&cle)
                .and_then(|m| self.modules.get(&m.principal))
                .map(|p| p.nom.as_str())
        };
        match (nu.parent, site) {
            (Some(p), Some(s)) => {
                p == s.cle
                    || self.noeuds.get(&p).is_some_and(|a| {
                        a.genre == GenreBrut::Augment
                            && dernier_pas(&a.nom) == s.nom
                            && nom_module(a.module) == Some(module_noeud)
                    })
            }
            (None, None) => nom_module(nu.module) == Some(module_noeud),
            _ => false,
        }
    }

    /// Les instances du nœud dont la pile compilée est `pile` (de la racine au nœud), dans l'ordre
    /// du contrat : celles écrites sur le nœud, celles venues d'un `uses` ou d'un `refine`, puis
    /// celles venues d'un `augment` (`augments`, déjà lues côté compilé).
    pub(crate) fn extensions_du_noeud(
        &self,
        pile: &[CadreCompile],
        module_noeud: &str,
        augments: &[ExtensionCompilee],
    ) -> Vec<UsageExtension> {
        let mut sortie = Vec::new();
        let Some(dernier) = pile.last() else {
            return sortie;
        };
        if let Some(p) = self.noeuds.get(&dernier.cle) {
            sortie.extend(p.exts.iter().filter_map(|e| self.usage(e, 0)));
        }
        self.ajouter_uses(pile, module_noeud, &mut sortie);
        self.ajouter_augments(&dernier.nom, augments, &mut sortie);
        sortie
    }

    /// Classe (b) : instances écrites sous les `uses` et les `refine` qui ont produit le nœud.
    fn ajouter_uses(
        &self,
        pile: &[CadreCompile],
        module_noeud: &str,
        sortie: &mut Vec<UsageExtension>,
    ) {
        for j in (0..pile.len()).rev() {
            let cj = &pile[j];
            if cj.implicite {
                continue;
            }
            let Some(g) = self
                .noeuds
                .get(&cj.cle)
                .and_then(|p| p.parent)
                .filter(|&p| self.est_grouping(p))
            else {
                continue;
            };
            let site = pile[..j].iter().rev().find(|c| !c.implicite);
            let Some(chaine) = self.chaine_uses(g, site, module_noeud, 0) else {
                continue;
            };
            let chemin: Vec<&str> = pile[j..]
                .iter()
                .filter(|c| !c.implicite)
                .map(|c| c.nom.as_str())
                .collect();
            let est_dernier = j + 1 == pile.len();
            for u in chaine {
                let Some(nu) = self.noeuds.get(&u) else {
                    continue;
                };
                if est_dernier {
                    sortie.extend(nu.exts.iter().filter_map(|e| self.usage(e, 0)));
                }
                for (cible, exts) in &nu.refines {
                    let pas: Vec<&str> = cible
                        .split('/')
                        .map(|s| s.rsplit(':').next().unwrap_or(s))
                        .collect();
                    if pas == chemin {
                        sortie.extend(exts.iter().filter_map(|e| self.usage(e, 0)));
                    }
                }
            }
        }
    }

    /// Classe (c) : instances venues d'un `augment`, dans l'ordre du module qui contient chaque
    /// `augment`. Les sous-instructions sont reprises du texte parsé quand l'`augment` est retrouvé.
    fn ajouter_augments(
        &self,
        nom_noeud: &str,
        augments: &[ExtensionCompilee],
        sortie: &mut Vec<UsageExtension>,
    ) {
        let mut tri: Vec<&ExtensionCompilee> = augments.iter().collect();
        tri.sort_by(|a, b| a.module_ecriture.cmp(&b.module_ecriture));
        let mut utilisees: HashSet<(usize, usize)> = HashSet::new();
        for e in tri {
            let trouve = self.augment_retrouve(nom_noeud, e, &mut utilisees);
            sortie.push(trouve.unwrap_or_else(|| {
                UsageExtension::nouvelle(
                    &e.module,
                    &e.nom,
                    &e.espace_de_noms,
                    e.argument.as_deref(),
                    Vec::new(),
                    Vec::new(),
                )
            }));
        }
    }

    /// L'instance du texte parsé qui correspond à `e`, dans un `augment` du module d'écriture dont
    /// la cible se termine par `nom_noeud` ; chaque instance du texte ne sert qu'une fois.
    fn augment_retrouve(
        &self,
        nom_noeud: &str,
        e: &ExtensionCompilee,
        utilisees: &mut HashSet<(usize, usize)>,
    ) -> Option<UsageExtension> {
        for &a in &self.augments {
            let Some(na) = self.noeuds.get(&a) else {
                continue;
            };
            let ecrit_dans = self
                .modules
                .get(&na.module)
                .and_then(|m| self.modules.get(&m.principal))
                .map(|p| p.nom.as_str());
            if ecrit_dans != Some(e.module_ecriture.as_str()) || dernier_pas(&na.nom) != nom_noeud {
                continue;
            }
            for (i, x) in na.exts.iter().enumerate() {
                if utilisees.contains(&(a, i)) {
                    continue;
                }
                if let Some(u) = self.usage(x, 0)
                    && u.module == e.module
                    && u.nom == e.nom
                    && u.argument == e.argument
                {
                    utilisees.insert((a, i));
                    return Some(u);
                }
            }
        }
        None
    }
}

// ---------------------------------------------------------------------------------------------
// Contrôle de forme des instances d'extension, sur le texte YANG
// ---------------------------------------------------------------------------------------------
//
// libyang refuse déjà beaucoup de cas (extension non définie, argument manquant), mais avec un
// message qui ne dit ni le sous-module ni l'extension entière, et il accepte un argument en trop.
// Le contrôle de `ExtensionInvalide` (contrat WP301, §2.4) se fait donc ici, sur le texte des
// modules : un énoncé dont le mot-clé porte un préfixe est une instance d'extension, où qu'il soit.

/// Une instruction YANG lue dans un texte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Instruction {
    /// Mot-clé.
    pub mot: String,
    /// Argument (morceaux `"a" + "b"` joints), `None` s'il n'y en a pas.
    pub argument: Option<String>,
    /// Ligne du mot-clé, à partir de 1.
    pub ligne: u32,
    /// Sous-instructions, dans l'ordre du texte.
    pub enfants: Vec<Instruction>,
}

/// Un jeton lexical YANG.
enum Jeton {
    /// Mot sans guillemets.
    Mot(String),
    /// Chaîne entre guillemets.
    Texte(String),
    /// `;`.
    Fin,
    /// `{`.
    Ouvre,
    /// `}`.
    Ferme,
    /// `+` (concaténation de chaînes).
    Plus,
}

/// Imbrication maximale acceptée d'un texte YANG.
const IMBRICATION_MAX: usize = 256;

fn est_separateur(c: char) -> bool {
    c.is_whitespace() || matches!(c, ';' | '{' | '}' | '"' | '\'')
}

/// Coupe un texte YANG en jetons (commentaires retirés). `None` si le texte est mal formé
/// (chaîne ou commentaire non fermé).
fn jetons(texte: &str) -> Option<Vec<(Jeton, u32)>> {
    let c: Vec<char> = texte.chars().collect();
    let mut i = 0;
    let mut ligne: u32 = 1;
    let mut sortie: Vec<(Jeton, u32)> = Vec::new();
    while i < c.len() {
        let ch = c[i];
        let suivant = c.get(i + 1).copied();
        match ch {
            '\n' => {
                ligne = ligne.saturating_add(1);
                i += 1;
            }
            ';' => {
                sortie.push((Jeton::Fin, ligne));
                i += 1;
            }
            '{' => {
                sortie.push((Jeton::Ouvre, ligne));
                i += 1;
            }
            '}' => {
                sortie.push((Jeton::Ferme, ligne));
                i += 1;
            }
            '/' if suivant == Some('/') => {
                while i < c.len() && c[i] != '\n' {
                    i += 1;
                }
            }
            '/' if suivant == Some('*') => {
                i += 2;
                loop {
                    match (c.get(i), c.get(i + 1)) {
                        (Some('*'), Some('/')) => {
                            i += 2;
                            break;
                        }
                        (Some(x), _) => {
                            if *x == '\n' {
                                ligne = ligne.saturating_add(1);
                            }
                            i += 1;
                        }
                        (None, _) => return None,
                    }
                }
            }
            '"' | '\'' => {
                let debut = ligne;
                let mut s = String::new();
                i += 1;
                loop {
                    match c.get(i) {
                        None => return None,
                        Some(&q) if q == ch => {
                            i += 1;
                            break;
                        }
                        Some('\\') if ch == '"' => {
                            match c.get(i + 1) {
                                Some('n') => s.push('\n'),
                                Some('t') => s.push('\t'),
                                Some('"') => s.push('"'),
                                Some('\\') => s.push('\\'),
                                Some(&x) => {
                                    s.push('\\');
                                    s.push(x);
                                }
                                None => return None,
                            }
                            i += 2;
                        }
                        Some(&x) => {
                            if x == '\n' {
                                ligne = ligne.saturating_add(1);
                            }
                            s.push(x);
                            i += 1;
                        }
                    }
                }
                sortie.push((Jeton::Texte(s), debut));
            }
            x if x.is_whitespace() => i += 1,
            _ => {
                let debut = i;
                while i < c.len()
                    && !est_separateur(c[i])
                    && !(c[i] == '/' && matches!(c.get(i + 1), Some('/' | '*')))
                {
                    i += 1;
                }
                let mot: String = c[debut..i].iter().collect();
                if mot == "+" {
                    sortie.push((Jeton::Plus, ligne));
                } else {
                    sortie.push((Jeton::Mot(mot), ligne));
                }
            }
        }
    }
    Some(sortie)
}

fn rattacher(
    fini: Instruction,
    pile: &mut [Instruction],
    racine: &mut Option<Instruction>,
) -> Option<()> {
    if let Some(parent) = pile.last_mut() {
        parent.enfants.push(fini);
        Some(())
    } else if racine.is_none() {
        *racine = Some(fini);
        Some(())
    } else {
        None
    }
}

/// Lit un texte YANG : l'unique énoncé de premier niveau (`module` ou `submodule`), avec tous ses
/// descendants. `None` si le texte n'a pas la forme d'un énoncé YANG.
pub(crate) fn analyser(texte: &str) -> Option<Instruction> {
    let jt = jetons(texte)?;
    let mut i = 0;
    let mut pile: Vec<Instruction> = Vec::new();
    let mut racine: Option<Instruction> = None;
    while i < jt.len() {
        match &jt[i].0 {
            Jeton::Ferme => {
                let fini = pile.pop()?;
                i += 1;
                rattacher(fini, &mut pile, &mut racine)?;
            }
            Jeton::Mot(m) => {
                let mut st = Instruction {
                    mot: m.clone(),
                    argument: None,
                    ligne: jt[i].1,
                    enfants: Vec::new(),
                };
                i += 1;
                if let Some((Jeton::Mot(a) | Jeton::Texte(a), _)) = jt.get(i) {
                    let mut arg = a.clone();
                    i += 1;
                    while matches!(jt.get(i), Some((Jeton::Plus, _))) {
                        match jt.get(i + 1) {
                            Some((Jeton::Texte(b) | Jeton::Mot(b), _)) => {
                                arg.push_str(b);
                                i += 2;
                            }
                            _ => return None,
                        }
                    }
                    st.argument = Some(arg);
                }
                match jt.get(i) {
                    Some((Jeton::Fin, _)) => {
                        i += 1;
                        rattacher(st, &mut pile, &mut racine)?;
                    }
                    Some((Jeton::Ouvre, _)) => {
                        i += 1;
                        if pile.len() >= IMBRICATION_MAX {
                            return None;
                        }
                        pile.push(st);
                    }
                    _ => return None,
                }
            }
            _ => return None,
        }
    }
    if pile.is_empty() { racine } else { None }
}

/// Les textes YANG des modules et sous-modules disponibles.
pub(crate) trait SourceTextes {
    /// Le texte du module ou du sous-module `nom`, à la révision demandée, sinon la plus récente.
    /// `None` si ce texte n'est pas disponible.
    fn texte(&self, nom: &str, revision: Option<&str>) -> Option<String>;
}

/// Argument du premier sous-énoncé de mot-clé `mot`.
fn argument_de<'a>(i: &'a Instruction, mot: &str) -> Option<&'a str> {
    i.enfants
        .iter()
        .find(|c| c.mot == mot)
        .and_then(|c| c.argument.as_deref())
}

/// Révision la plus récente d'un module ou sous-module lu.
fn revision_de(i: &Instruction) -> Option<String> {
    i.enfants
        .iter()
        .filter(|c| c.mot == "revision")
        .filter_map(|c| c.argument.clone())
        .max()
}

/// `(préfixe, module, révision)` de chaque `import`.
fn imports_de(i: &Instruction) -> Vec<(String, String, Option<String>)> {
    i.enfants
        .iter()
        .filter(|c| c.mot == "import")
        .filter_map(|c| {
            let nom = c.argument.clone()?;
            let prefixe = argument_de(c, "prefix")?.to_owned();
            Some((
                prefixe,
                nom,
                argument_de(c, "revision-date").map(str::to_owned),
            ))
        })
        .collect()
}

/// `(nom, révision)` de chaque `include`.
fn includes_de(i: &Instruction) -> Vec<(String, Option<String>)> {
    i.enfants
        .iter()
        .filter(|c| c.mot == "include")
        .filter_map(|c| {
            Some((
                c.argument.clone()?,
                argument_de(c, "revision-date").map(str::to_owned),
            ))
        })
        .collect()
}

/// Lecteur de textes avec mémoire.
struct Controle<'a> {
    source: &'a dyn SourceTextes,
    cache: HashMap<(String, Option<String>), Option<Rc<Instruction>>>,
    avec_lignes: bool,
}

impl Controle<'_> {
    fn charger(&mut self, nom: &str, revision: Option<&str>) -> Option<Rc<Instruction>> {
        let cle = (nom.to_owned(), revision.map(str::to_owned));
        if let Some(v) = self.cache.get(&cle) {
            return v.clone();
        }
        let lu = self
            .source
            .texte(nom, revision)
            .and_then(|t| analyser(&t))
            .map(Rc::new);
        self.cache.insert(cle, lu.clone());
        lu
    }

    /// Les sous-modules d'un texte (en profondeur, dans l'ordre des `include`).
    fn sous_modules(&mut self, racine: &Instruction) -> Vec<Rc<Instruction>> {
        let mut vus: HashSet<String> = HashSet::new();
        let mut sortie = Vec::new();
        let mut pile: Vec<(String, Option<String>)> =
            includes_de(racine).into_iter().rev().collect();
        while let Some((nom, rev)) = pile.pop() {
            if sortie.len() >= 1024 || !vus.insert(nom.clone()) {
                continue;
            }
            if let Some(sub) = self.charger(&nom, rev.as_deref()) {
                pile.extend(includes_de(&sub).into_iter().rev());
                sortie.push(sub);
            }
        }
        sortie
    }

    /// Les `extension` d'un module (et de ses sous-modules) : `(nom, a un argument)`. `None` si le
    /// texte du module n'est pas disponible.
    fn definitions(&mut self, nom: &str, revision: Option<&str>) -> Option<Vec<(String, bool)>> {
        let arbre = self.charger(nom, revision)?;
        let mut textes = vec![Rc::clone(&arbre)];
        textes.extend(self.sous_modules(&arbre));
        let mut sortie = Vec::new();
        for t in textes {
            for c in t.enfants.iter().filter(|c| c.mot == "extension") {
                if let Some(n) = &c.argument {
                    sortie.push((n.clone(), c.enfants.iter().any(|x| x.mot == "argument")));
                }
            }
        }
        Some(sortie)
    }

    /// Contrôle toutes les instances d'un texte (module ou sous-module).
    fn verifier_texte(
        &mut self,
        arbre: &Instruction,
        principal: &str,
        revision_principal: Option<&str>,
    ) -> Option<ErreurYang> {
        let nom_texte = arbre.argument.clone().unwrap_or_default();
        let prefixe_propre: Option<String> = if arbre.mot == "submodule" {
            arbre
                .enfants
                .iter()
                .find(|c| c.mot == "belongs-to")
                .and_then(|b| argument_de(b, "prefix"))
                .map(str::to_owned)
        } else {
            argument_de(arbre, "prefix").map(str::to_owned)
        };
        let imports = imports_de(arbre);
        let mut pile: Vec<&Instruction> = arbre.enfants.iter().rev().collect();
        while let Some(s) = pile.pop() {
            if let Some((p, local)) = s.mot.split_once(':')
                && let Some(e) = self.verifier_instance(
                    s,
                    (p, local),
                    &nom_texte,
                    (prefixe_propre.as_deref(), principal, revision_principal),
                    &imports,
                )
            {
                return Some(e);
            }
            pile.extend(s.enfants.iter().rev());
        }
        None
    }

    fn verifier_instance(
        &mut self,
        s: &Instruction,
        (prefixe, local): (&str, &str),
        nom_texte: &str,
        (prefixe_propre, principal, revision_principal): (Option<&str>, &str, Option<&str>),
        imports: &[(String, String, Option<String>)],
    ) -> Option<ErreurYang> {
        let avec_lignes = self.avec_lignes;
        let erreur = |raison: RaisonExtension| ErreurYang::ExtensionInvalide {
            module: nom_texte.to_owned(),
            extension: s.mot.clone(),
            raison,
            ligne: avec_lignes.then_some(s.ligne),
        };
        let (module, revision): (String, Option<String>) = if Some(prefixe) == prefixe_propre {
            (principal.to_owned(), revision_principal.map(str::to_owned))
        } else if let Some((_, nom, rev)) = imports.iter().find(|(x, _, _)| x == prefixe) {
            (nom.clone(), rev.clone())
        } else {
            return Some(erreur(RaisonExtension::NonDefinie));
        };
        // Module dont le texte manque (module interne de libyang, par exemple) : on ne juge pas.
        let definitions = self.definitions(&module, revision.as_deref())?;
        let Some((_, avec_argument)) = definitions.iter().find(|(n, _)| n == local) else {
            return Some(erreur(RaisonExtension::NonDefinie));
        };
        match (*avec_argument, s.argument.is_some()) {
            (true, false) => Some(erreur(RaisonExtension::ArgumentManquant)),
            (false, true) => Some(erreur(RaisonExtension::ArgumentInattendu)),
            _ => None,
        }
    }
}

/// Contrôle de forme de toutes les instances d'extension des modules `racines` et de leurs
/// imports (`(nom, révision)`), dans l'ordre de `ContexteYang::modules()` (nom puis révision),
/// puis dans l'ordre du texte (module, puis sous-modules dans l'ordre des `include`).
///
/// Les modules dont le texte n'est pas disponible sont ignorés : on ne juge que ce qu'on lit.
/// `avec_lignes` : le texte lu est celui de l'auteur (les numéros de ligne sont fiables).
pub(crate) fn controler(
    source: &dyn SourceTextes,
    racines: &[(String, Option<String>)],
    avec_lignes: bool,
) -> Option<ErreurYang> {
    let mut c = Controle {
        source,
        cache: HashMap::new(),
        avec_lignes,
    };
    let mut a_voir: Vec<(String, Option<String>)> = racines.to_vec();
    let mut vus: HashSet<(String, Option<String>)> = HashSet::new();
    let mut modules: BTreeMap<(String, Option<String>), Rc<Instruction>> = BTreeMap::new();
    while let Some(k) = a_voir.pop() {
        if !vus.insert(k.clone()) {
            continue;
        }
        let Some(arbre) = c.charger(&k.0, k.1.as_deref()) else {
            continue;
        };
        if arbre.mot != "module" {
            continue;
        }
        let nom = arbre.argument.clone().unwrap_or_else(|| k.0.clone());
        for (_, imp, rev) in imports_de(&arbre) {
            a_voir.push((imp, rev));
        }
        let rev = revision_de(&arbre);
        modules.entry((nom, rev)).or_insert(arbre);
    }
    for ((nom, rev), arbre) in &modules {
        let mut textes = vec![Rc::clone(arbre)];
        textes.extend(c.sous_modules(arbre));
        for t in textes {
            if let Some(e) = c.verifier_texte(&t, nom, rev.as_deref()) {
                return Some(e);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contexte::{ConstructeurContexte, FormatSource};

    /// Textes en mémoire : `(nom, révision, texte)`.
    struct Memoire(Vec<(String, Option<String>, String)>);

    impl Memoire {
        fn nouvelle(textes: &[(&str, &str)]) -> Memoire {
            Memoire(
                textes
                    .iter()
                    .map(|(n, t)| ((*n).to_owned(), None, (*t).to_owned()))
                    .collect(),
            )
        }
    }

    impl SourceTextes for Memoire {
        fn texte(&self, nom: &str, revision: Option<&str>) -> Option<String> {
            self.0
                .iter()
                .filter(|(n, r, _)| n == nom && (revision.is_none() || r.as_deref() == revision))
                .max_by(|a, b| a.1.cmp(&b.1))
                .map(|(_, _, t)| t.clone())
        }
    }

    const DEF: &str = "module d {\n  namespace \"urn:d\";\n  prefix d;\n  extension avec { argument a; }\n  extension sans;\n}\n";

    fn texte_module(nom: &str, corps: &str) -> String {
        format!(
            "module {nom} {{\n  namespace \"urn:{nom}\";\n  prefix own;\n  import d {{ prefix p; }}\n{corps}\n}}\n"
        )
    }

    fn erreur_de(
        textes: &[(&str, &str)],
        racines: &[&str],
    ) -> Option<(String, String, RaisonExtension, Option<u32>)> {
        let m = Memoire::nouvelle(textes);
        let racines: Vec<(String, Option<String>)> =
            racines.iter().map(|r| ((*r).to_owned(), None)).collect();
        match controler(&m, &racines, true) {
            Some(ErreurYang::ExtensionInvalide {
                module,
                extension,
                raison,
                ligne,
            }) => Some((module, extension, raison, ligne)),
            Some(autre) => panic!("autre erreur : {autre:?}"),
            None => None,
        }
    }

    // exigence: BRIEF-TEST-1
    #[test]
    fn analyser_lit_commentaires_chaines_et_concatenation() {
        let t = "// commentaire\nmodule m { /* bloc\n sur deux lignes */\n  a \"x\" + 'y' + z;\n  b \"l1\\nl2 \\\"q\\\" \\\\\";\n  c { d; }\n}\n";
        let m = analyser(t).expect("texte lisible");
        assert_eq!(m.mot, "module");
        assert_eq!(m.argument, Some("m".to_owned()));
        assert_eq!(m.ligne, 2);
        assert_eq!(m.enfants.len(), 3);
        assert_eq!(m.enfants[0].argument, Some("xyz".to_owned()));
        assert_eq!(m.enfants[0].ligne, 4);
        assert_eq!(m.enfants[1].argument, Some("l1\nl2 \"q\" \\".to_owned()));
        assert_eq!(m.enfants[2].argument, None);
        assert_eq!(m.enfants[2].enfants.len(), 1);
        assert_eq!(m.enfants[2].enfants[0].mot, "d");
        // Un faux commentaire dans une chaîne ne coupe rien.
        let u = analyser("module m { a \"http://x\"; }").expect("lisible");
        assert_eq!(u.enfants[0].argument, Some("http://x".to_owned()));
    }

    // exigence: BRIEF-TEST-1
    #[test]
    fn analyser_refuse_les_textes_mal_formes() {
        let trop_profond = format!("{}{}", "a {".repeat(300), "}".repeat(300));
        for t in [
            "module m { a \"non fermée; }",
            "module m { /* non fermé }",
            "module m { a; ",
            "module m { a; } }",
            "module m { a; } module n { }",
            "; module m { }",
            "module m { a + ; }",
            "module m { a \"x\" + ; }",
            "module m { a \"x\\",
            "",
            trop_profond.as_str(),
        ] {
            assert!(analyser(t).is_none(), "devrait être refusé : {t:?}");
        }
    }

    // exigence: RFC7950-7.19-MUST-2
    #[test]
    fn controle_argument_manquant_inattendu_et_non_definie() {
        let fautes = [
            (
                "container c { p:avec; }",
                "p:avec",
                RaisonExtension::ArgumentManquant,
            ),
            (
                "container c { p:sans \"x\"; }",
                "p:sans",
                RaisonExtension::ArgumentInattendu,
            ),
            (
                "container c { p:inconnue; }",
                "p:inconnue",
                RaisonExtension::NonDefinie,
            ),
            (
                "container c { q:avec \"x\"; }",
                "q:avec",
                RaisonExtension::NonDefinie,
            ),
            (
                "own:locale \"x\";",
                "own:locale",
                RaisonExtension::NonDefinie,
            ),
            (
                "description \"p:sans x\"; container c { leaf f { type string; p:avec \"1\" { p:sans \"2\"; } } }",
                "p:sans",
                RaisonExtension::ArgumentInattendu,
            ),
        ];
        for (corps, ecrite, raison) in fautes {
            let m = texte_module("m", corps);
            let (module, extension, r, ligne) =
                erreur_de(&[("d", DEF), ("m", &m)], &["m"]).expect("une erreur");
            assert_eq!(module, "m", "{corps}");
            assert_eq!(extension, ecrite, "{corps}");
            assert_eq!(r, raison, "{corps}");
            assert_eq!(ligne, Some(5), "{corps}");
        }
        // Aucune faute : extensions bien formées, y compris une extension locale.
        let ok = texte_module(
            "m",
            "extension loc { argument x; }\ncontainer c { p:avec \"1\"; p:sans; own:loc \"2\"; }",
        );
        assert!(erreur_de(&[("d", DEF), ("m", &ok)], &["m"]).is_none());
        // Un module sans extension ni import n'a rien à contrôler.
        assert!(
            erreur_de(
                &[("n", "module n { namespace \"urn:n\"; prefix n; }")],
                &["n"]
            )
            .is_none()
        );
    }

    // exigence: RFC7950-6.3.1-MUST-1
    #[test]
    fn controle_ignore_ce_qu_il_ne_peut_pas_lire() {
        // Le module importé n'a pas de texte (module interne de libyang, par exemple) : on ne juge pas.
        let m = texte_module("m", "container c { p:quelconque \"x\"; }");
        assert!(erreur_de(&[("m", &m)], &["m"]).is_none());
        // Racine absente, ou texte qui n'est pas un module : ignorés.
        assert!(erreur_de(&[], &["absent"]).is_none());
        assert!(
            erreur_de(
                &[("s", "submodule s { belongs-to m { prefix m; } }")],
                &["s"]
            )
            .is_none()
        );
        assert!(erreur_de(&[("x", "module x { a ")], &["x"]).is_none());
    }

    // exigence: RFC7950-6.3.1-MUST-2
    #[test]
    fn controle_sous_module_et_ordre_des_modules() {
        let parent = "module par {\n namespace \"urn:par\";\n prefix par;\n import d { prefix p; }\n include sub;\n container z { p:avec \"1\"; }\n}\n";
        // Le sous-module n'a pas l'import du parent : `p` y est inconnu.
        let sub =
            "submodule sub {\n belongs-to par { prefix par; }\n container y { p:avec \"1\"; }\n}\n";
        let (module, extension, raison, ligne) =
            erreur_de(&[("d", DEF), ("par", parent), ("sub", sub)], &["par"]).expect("une erreur");
        assert_eq!((module.as_str(), extension.as_str()), ("sub", "p:avec"));
        assert_eq!(raison, RaisonExtension::NonDefinie);
        assert_eq!(ligne, Some(3));
        // Le préfixe de `belongs-to` désigne le module parent, qui déclare l'extension.
        let parent_ok = "module par {\n namespace \"urn:par\";\n prefix par;\n include sub;\n extension e { argument a; }\n}\n";
        let sub_ok =
            "submodule sub {\n belongs-to par { prefix par; }\n container y { par:e; }\n}\n";
        let (module, _, raison, _) =
            erreur_de(&[("par", parent_ok), ("sub", sub_ok)], &["par"]).expect("une erreur");
        assert_eq!(module, "sub");
        assert_eq!(raison, RaisonExtension::ArgumentManquant);
        // Deux modules fautifs : le premier par nom, quel que soit l'ordre des racines.
        let b = texte_module("b", "container c { p:sans \"x\"; }");
        let a = texte_module("a", "container c { p:avec; }");
        for racines in [["b", "a"], ["a", "b"]] {
            let (module, _, raison, _) =
                erreur_de(&[("d", DEF), ("b", &b), ("a", &a)], &racines).expect("une erreur");
            assert_eq!(module, "a");
            assert_eq!(raison, RaisonExtension::ArgumentManquant);
        }
    }

    /// Un arbre parsé à la main : module `m` (clé 1) qui importe `d` (clé 2, extension `e`).
    fn arbre_a_la_main() -> ArbreBrut {
        let mut arbre = ArbreBrut::default();
        arbre.ajouter_module(
            2,
            ModuleBrut {
                nom: "d".to_owned(),
                prefixe: "d".to_owned(),
                espace_de_noms: "urn:d".to_owned(),
                principal: 2,
                extensions: vec![
                    ("e".to_owned(), Some("a".to_owned())),
                    ("f".to_owned(), None),
                ],
                ..ModuleBrut::default()
            },
        );
        arbre.ajouter_module(
            1,
            ModuleBrut {
                nom: "m".to_owned(),
                prefixe: "m".to_owned(),
                espace_de_noms: "urn:m".to_owned(),
                principal: 1,
                imports: vec![("d".to_owned(), 2)],
                groupings: vec![10],
                ..ModuleBrut::default()
            },
        );
        arbre
    }

    fn ext(mot: &str, argument: Option<&str>, enfants: Vec<InstructionBrute>) -> InstructionBrute {
        InstructionBrute {
            mot: mot.to_owned(),
            argument: argument.map(str::to_owned),
            module: 1,
            enfants,
        }
    }

    fn noeud(genre: GenreBrut, nom: &str, parent: Option<usize>) -> NoeudBrut {
        NoeudBrut {
            genre,
            nom: nom.to_owned(),
            parent,
            module: 1,
            groupings: Vec::new(),
            exts: Vec::new(),
            refines: Vec::new(),
        }
    }

    fn cadre(cle: usize, nom: &str) -> CadreCompile {
        CadreCompile {
            cle,
            nom: nom.to_owned(),
            implicite: false,
        }
    }

    // exigence: RFC7950-7.19-MUST-1
    #[test]
    fn arbre_resout_les_instances_et_leurs_sous_instructions() {
        let mut arbre = arbre_a_la_main();
        let mut c = noeud(GenreBrut::Autre, "", None);
        // Trois niveaux d'instances imbriquées, une instruction ordinaire, une instance inconnue.
        c.exts = vec![
            ext(
                "d:e",
                Some("a1"),
                vec![
                    ext(
                        "d:e",
                        Some("a2"),
                        vec![ext("d:e", Some("a3"), vec![ext("d:f", None, Vec::new())])],
                    ),
                    ext("description", Some("texte"), Vec::new()),
                    ext("d:absente", None, Vec::new()),
                ],
            ),
            ext("inconnu:e", None, Vec::new()),
            ext("sansdeuxpoints", None, Vec::new()),
        ];
        arbre.ajouter_noeud(5, c);
        arbre.finir();
        let u = arbre.extensions_du_noeud(&[cadre(5, "c")], "m", &[]);
        assert_eq!(u.len(), 1, "{u:?}");
        assert_eq!(u[0].module(), "d");
        assert_eq!(u[0].espace_de_noms(), "urn:d");
        assert_eq!(u[0].argument(), Some("a1"));
        assert_eq!(
            u[0].instructions_yang(),
            [("description".to_owned(), Some("texte".to_owned()))]
        );
        let niveau2 = &u[0].sous_instructions()[0];
        assert_eq!(niveau2.argument(), Some("a2"));
        let niveau3 = &niveau2.sous_instructions()[0];
        assert_eq!(niveau3.argument(), Some("a3"));
        assert_eq!(niveau3.sous_instructions()[0].nom(), "f");
        assert_eq!(niveau3.sous_instructions()[0].argument(), None);
        // Un nœud sans énoncé parsé, ou une pile vide, n'a aucune instance.
        assert!(
            arbre
                .extensions_du_noeud(&[cadre(99, "x")], "m", &[])
                .is_empty()
        );
        assert!(arbre.extensions_du_noeud(&[], "m", &[]).is_empty());
        // Définitions : dans l'ordre du texte ; module inconnu : aucune.
        let defs = arbre.definitions(2);
        assert_eq!(defs.len(), 2);
        assert_eq!((defs[0].nom(), defs[0].argument()), ("e", Some("a")));
        assert_eq!((defs[1].nom(), defs[1].argument()), ("f", None));
        assert!(arbre.definitions(777).is_empty());
    }

    // exigence: RFC7950-7.19-MUST-1
    #[test]
    fn arbre_uses_refine_et_augment_dans_l_ordre_du_contrat() {
        let mut arbre = arbre_a_la_main();
        // grouping g (10) { container c (11) { leaf x (12) } }
        let mut g = noeud(GenreBrut::Grouping, "g", None);
        g.groupings = Vec::new();
        arbre.ajouter_noeud(10, g);
        arbre.ajouter_noeud(11, noeud(GenreBrut::Autre, "", Some(10)));
        arbre.ajouter_noeud(12, noeud(GenreBrut::Autre, "", Some(11)));
        // container r (20) { uses g { d:e "du-uses"; refine "c/x" { d:e "du-refine"; } } }
        arbre.ajouter_noeud(20, noeud(GenreBrut::Autre, "", None));
        let mut u = noeud(GenreBrut::Uses, "g", Some(20));
        u.exts = vec![ext("d:e", Some("du-uses"), Vec::new())];
        u.refines = vec![(
            "m:c/m:x".to_owned(),
            vec![ext("d:e", Some("du-refine"), Vec::new())],
        )];
        arbre.ajouter_noeud(21, u);
        // augment "/m:r/c" { d:f; } écrit dans le module m.
        let mut a = noeud(GenreBrut::Augment, "/m:r/m:c", None);
        a.exts = vec![ext("d:f", None, vec![ext("d:f", None, Vec::new())])];
        arbre.ajouter_noeud(30, a);
        arbre.finir();
        let pile_c = [cadre(20, "r"), cadre(11, "c")];
        let pile_x = [cadre(20, "r"), cadre(11, "c"), cadre(12, "x")];
        let augment = ExtensionCompilee {
            module_ecriture: "m".to_owned(),
            module: "d".to_owned(),
            nom: "f".to_owned(),
            espace_de_noms: "urn:d".to_owned(),
            argument: None,
        };
        let sur_c = arbre.extensions_du_noeud(&pile_c, "m", std::slice::from_ref(&augment));
        let noms: Vec<_> = sur_c.iter().map(|e| (e.nom(), e.argument())).collect();
        assert_eq!(noms, [("e", Some("du-uses")), ("f", None)]);
        // Les sous-instructions de l'`augment` viennent du texte parsé.
        assert_eq!(sur_c[1].sous_instructions().len(), 1);
        // Le `refine` ne touche que `x`, le `uses` seulement le nœud de premier niveau.
        let sur_x = arbre.extensions_du_noeud(&pile_x, "m", &[]);
        let noms: Vec<_> = sur_x.iter().map(|e| e.argument()).collect();
        assert_eq!(noms, [Some("du-refine")]);
        // Un `augment` qu'on ne retrouve pas dans le texte garde ses champs compilés.
        let autre = ExtensionCompilee {
            argument: Some("v".to_owned()),
            ..augment
        };
        let seul = arbre.extensions_du_noeud(&[cadre(99, "zz")], "m", &[autre]);
        assert_eq!(seul.len(), 1);
        assert_eq!(seul[0].argument(), Some("v"));
        assert!(seul[0].sous_instructions().is_empty());
        // Un `case` abrégé (implicite) entre le site et le nœud ne change rien.
        let implicite = CadreCompile {
            cle: 0,
            nom: "cas".to_owned(),
            implicite: true,
        };
        let avec_cas = [cadre(20, "r"), implicite, cadre(11, "c")];
        let sur_c = arbre.extensions_du_noeud(&avec_cas, "m", &[]);
        assert_eq!(
            sur_c.iter().map(|e| e.argument()).collect::<Vec<_>>(),
            [Some("du-uses")]
        );
        // `uses` écrit au premier niveau du module : il ne vaut que pour les nœuds de ce module.
        let mut racine = noeud(GenreBrut::Uses, "g", None);
        racine.exts = vec![ext("d:e", Some("racine"), Vec::new())];
        arbre.ajouter_noeud(40, racine);
        arbre.finir();
        let premier_niveau = [cadre(11, "c")];
        let chez_m = arbre.extensions_du_noeud(&premier_niveau, "m", &[]);
        assert_eq!(
            chez_m.iter().map(|e| e.argument()).collect::<Vec<_>>(),
            [Some("racine")]
        );
        assert!(
            arbre
                .extensions_du_noeud(&premier_niveau, "autre", &[])
                .is_empty()
        );
    }

    // exigence: RFC7950-6.3.1-MUST-1
    #[test]
    fn dernier_pas_ignore_prefixes_et_chemin() {
        assert_eq!(dernier_pas("/a:b/c:d"), "d");
        assert_eq!(dernier_pas("d"), "d");
        assert_eq!(dernier_pas("a/b"), "b");
        assert_eq!(dernier_pas(""), "");
    }

    /// Contexte compilé depuis des textes (module `d` des extensions + corps du module `m`).
    fn contexte(corps: &str) -> crate::contexte::ContexteYang {
        let m = texte_module("m", corps);
        ConstructeurContexte::nouveau()
            .ajouter_module_texte(DEF, FormatSource::Yang)
            .and_then(|b| b.ajouter_module_texte(&m, FormatSource::Yang))
            .and_then(ConstructeurContexte::compiler)
            .expect("modules valides")
    }

    // exigence: BRIEF-TEST-1
    #[test]
    fn noeud_sans_extension_et_module_sans_extension() {
        let c = contexte("container c { leaf f { type string; } }");
        let n = c.noeud("/m:c").expect("nœud");
        assert!(n.extensions().is_empty());
        assert!(n.extension("d", "avec").is_none());
        assert_eq!(n.point_de_service(), None);
        assert!(c.points_de_service().is_empty());
        assert!(c.noeuds_avec_extension("d", "avec").is_empty());
        // `m` ne déclare aucune extension ; `d` en déclare deux, dans l'ordre du texte.
        assert!(c.definitions_extensions("m").is_empty());
        let defs = c.definitions_extensions("d");
        assert_eq!(
            defs,
            [
                DefinitionExtension::nouvelle("d", "avec", Some("a")),
                DefinitionExtension::nouvelle("d", "sans", None),
            ]
        );
    }

    // exigence: RFC7950-7.19-MUST-1
    #[test]
    fn extension_imbriquee_sur_trois_niveaux_argument_vide_et_utf8() {
        let c = contexte(
            "container c {\n  p:avec \"\" {\n    p:avec \"é–ß\" {\n      p:avec \"\" { p:sans; }\n    }\n  }\n  leaf f { type string; }\n}",
        );
        let e = c
            .noeud("/m:c")
            .expect("nœud")
            .extension("d", "avec")
            .expect("extension");
        assert_eq!(e.argument(), Some(""));
        let n2 = &e.sous_instructions()[0];
        assert_eq!(n2.argument(), Some("é–ß"));
        let n3 = &n2.sous_instructions()[0];
        assert_eq!(n3.argument(), Some(""));
        assert_eq!(n3.sous_instructions()[0].nom(), "sans");
        assert!(n3.sous_instructions()[0].sous_instructions().is_empty());
        assert_eq!(c.noeuds_avec_extension("d", "avec").len(), 1);
        assert_eq!(c.noeuds_avec_extension("d", "sans").len(), 0);
    }
}
